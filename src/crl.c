/* crl.c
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

/*
CRL Options:
 * CRL_STATIC_REVOKED_LIST:                                        default: off
 *                         Enables fixed static list of RevokedCerts to allow
 *                         for a binary search.
 * CRL_MAX_REVOKED_CERTS:                                          default: 4
 *                         Specifies the number of buffers to hold RevokedCerts.
 *                         The default value is set to 4.
 * CRL_REPORT_LOAD_ERRORS:                                         default: off
 *                         Return any errors encountered during loading CRL
 *                         from a directory.
*/

#ifndef WOLFCRYPT_ONLY
#ifdef HAVE_CRL

#include <wolfssl/internal.h>
#include <wolfssl/error-ssl.h>
#include <wolfssl/wolfcrypt/logging.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/rsa.h>
#if defined(OPENSSL_EXTRA)
#include <wolfssl/openssl/x509v3.h>
#endif

#ifndef NO_STRING_H
    #include <string.h>
#endif

#ifdef HAVE_CRL_MONITOR
    #if defined(__MACH__) || defined(__FreeBSD__) || defined(__linux__) || \
         defined(_MSC_VER)
        static int StopMonitor(wolfSSL_CRL_mfd_t mfd);
    #else
        #error "CRL monitor only currently supported on linux or mach or windows"
    #endif
#endif /* HAVE_CRL_MONITOR */

/* A CRL missing from the list is loaded from the X509_STORE hash directory
 * by the certificate's issuer X509_NAME. */
#if defined(OPENSSL_ALL) && defined(WOLFSSL_CERT_GEN) && \
    (defined(WOLFSSL_CERT_REQ) || defined(WOLFSSL_CERT_EXT)) && \
    !defined(NO_FILESYSTEM) && !defined(NO_WOLFSSL_DIR) && \
    !defined(NO_STDIO_FILESYSTEM) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
    #define CRL_LOAD_BY_ISSUER
#endif


/* Initialize CRL members */
int InitCRL(WOLFSSL_CRL* crl, WOLFSSL_CERT_MANAGER* cm)
{
    WOLFSSL_ENTER("InitCRL");
    if(cm != NULL)
        crl->heap = cm->heap;
    else
        crl->heap = NULL;
    crl->cm = cm;
    crl->crlList  = NULL;
#ifdef HAVE_CRL_MONITOR
    crl->monitors[0].path = NULL;
    crl->monitors[1].path = NULL;
    crl->tid = INVALID_THREAD_VAL;
    crl->mfd = WOLFSSL_CRL_MFD_INIT_VAL;
    crl->setup = 0; /* thread setup done predicate */
    if (wolfSSL_CondInit(&crl->cond) != 0) {
        WOLFSSL_MSG("thread condition init failed");
        return BAD_COND_E;
    }
#endif
#ifdef HAVE_CRL_IO
    crl->crlIOCb = NULL;
#endif
    if (wc_InitRwLock(&crl->crlLock) != 0) {
        WOLFSSL_MSG("Init Mutex failed");
    #ifdef HAVE_CRL_MONITOR
        /* Undo the condition variable created above: a failed InitCRL() must
         * leave nothing behind, since callers only free the memory. */
        wolfSSL_CondFree(&crl->cond);
    #endif
        return BAD_MUTEX_E;
    }
#ifdef OPENSSL_ALL
    {
        int ret;
        wolfSSL_RefInit(&crl->ref, &ret);
    #ifdef WOLFSSL_REFCNT_ERROR_RETURN
        if (ret != 0) {
            WOLFSSL_MSG("wolfSSL_RefInit failed");
            wc_FreeRwLock(&crl->crlLock);
        #ifdef HAVE_CRL_MONITOR
            wolfSSL_CondFree(&crl->cond);
        #endif
            return ret;
        }
    #else
        (void)ret;
    #endif
    }
#endif
#if defined(OPENSSL_EXTRA)
    crl->revokedStack = NULL;
#endif
#ifdef WOLFSSL_CERT_VERIFY_DETAIL
    /* Callers that do not zero the object still start at depth 0.
     * A garbage depth would restore detail from a call that did not happen. */
#ifndef WC_THREAD_LS_T_IS_REAL
    crl->error_cbDepth = 0;
#endif
    crl->error_field = WC_CEV_FIELD_NONE;
    crl->error_condition = WC_CEV_COND_NONE;
    crl->error_role = WC_CEV_ROLE_CANDIDATE;
    crl->error_extOid = 0;
    crl->error_extOidData = NULL;
    crl->error_extOidSz = 0;
#endif

    return 0;
}


#ifdef CRL_STATIC_REVOKED_LIST
/* Compare two RevokedCert entries by (serialSz, serialNumber) for sorting.
 * Returns < 0, 0, or > 0 like memcmp. */
static int CompareRevokedCert(const RevokedCert* a, const RevokedCert* b)
{
    if (a->serialSz != b->serialSz)
        return a->serialSz - b->serialSz;
    return XMEMCMP(a->serialNumber, b->serialNumber, (size_t)a->serialSz);
}

/* Chain the used entries of the revoked cert array through next, so it can be
 * walked the same way as the dynamic list. Anything that moves or copies
 * entries leaves next stale and has to call this afterwards. */
static void LinkCRL_CertList(RevokedCert* certs, int totalCerts)
{
    int i;

    for (i = 0; i < totalCerts - 1; i++) {
        certs[i].next = &certs[i + 1];
    }
    if (totalCerts > 0) {
        certs[totalCerts - 1].next = NULL;
    }
}

/* Sort revoked cert array in-place using insertion sort and relink it. The
 * array is bounded by CRL_MAX_REVOKED_CERTS so O(n^2) is fine. */
static void SortCRL_CertList(RevokedCert* certs, int totalCerts)
{
    int i, j;
    RevokedCert tmp;

    for (i = 1; i < totalCerts; i++) {
        XMEMCPY(&tmp, &certs[i], sizeof(RevokedCert));
        j = i - 1;
        while (j >= 0 && CompareRevokedCert(&certs[j], &tmp) > 0) {
            XMEMCPY(&certs[j + 1], &certs[j], sizeof(RevokedCert));
            j--;
        }
        XMEMCPY(&certs[j + 1], &tmp, sizeof(RevokedCert));
    }

    LinkCRL_CertList(certs, totalCerts);
}
#endif /* CRL_STATIC_REVOKED_LIST */

#if defined(OPENSSL_EXTRA)
/* Get length of date string. The parsed date is not guaranteed to be
 * NUL-terminated, so stop at the end of the buffer. */
static int GetDateLen(const byte* date)
{
    int len = 0;
    while (len < MAX_DATE_SIZE && date[len] != 0)
        len++;
    return len;
}
#endif

/* Initialize CRL Entry */
static int InitCRL_Entry(CRL_Entry* crle, DecodedCRL* dcrl, const byte* buff,
                         int verified, void* heap)
{
    WOLFSSL_ENTER("InitCRL_Entry");

    XMEMCPY(crle->issuerHash, dcrl->issuerHash, CRL_DIGEST_SIZE);
    /* XMEMCPY(crle->crlHash, dcrl->crlHash, CRL_DIGEST_SIZE);
     * copy the hash here if needed for optimized comparisons */
    XMEMCPY(crle->lastDate, dcrl->lastDate, MAX_DATE_SIZE);
    XMEMCPY(crle->nextDate, dcrl->nextDate, MAX_DATE_SIZE);
    crle->lastDateFormat = dcrl->lastDateFormat;
    crle->nextDateFormat = dcrl->nextDateFormat;
    crle->version = dcrl->version;

#if defined(OPENSSL_EXTRA)
    /* Set the actual date length, not MAX_DATE_SIZE. */
    crle->lastDateAsn1.length = GetDateLen(crle->lastDate);
    XMEMCPY (crle->lastDateAsn1.data, crle->lastDate, MAX_DATE_SIZE);
    crle->lastDateAsn1.type = crle->lastDateFormat;
    crle->nextDateAsn1.length = GetDateLen(crle->nextDate);
    XMEMCPY (crle->nextDateAsn1.data, crle->nextDate, MAX_DATE_SIZE);
    crle->nextDateAsn1.type = crle->nextDateFormat;

    crle->issuer = NULL;
    wolfSSL_d2i_X509_NAME(&crle->issuer, (unsigned char**)&dcrl->issuer,
                          dcrl->issuerSz);
    if (crle->issuer == NULL) {
        return WOLFSSL_FATAL_ERROR;
    }
#endif
#ifdef CRL_STATIC_REVOKED_LIST
    /* ParseCRL_CertList() has already cached the Revoked certs into
       the crle->certs array. Sort it so binary search in
       FindRevokedSerial works correctly. */
    crle->totalCerts = dcrl->totalCerts;
    SortCRL_CertList(crle->certs, crle->totalCerts);
#else
    crle->certs = dcrl->certs;   /* take ownership */
    crle->totalCerts = dcrl->totalCerts;
#endif
    dcrl->certs = NULL;
    crle->crlNumberSet = dcrl->crlNumberSet;
    if (crle->crlNumberSet) {
        XMEMCPY(crle->crlNumber, dcrl->crlNumber, sizeof(crle->crlNumber));
    }
    crle->verified = verified;
    if (!verified) {
        crle->tbsSz = dcrl->sigIndex - dcrl->certBegin;
        crle->signatureSz = dcrl->sigLength;
        crle->signatureOID = dcrl->signatureOID;
        crle->toBeSigned = (byte*)XMALLOC(crle->tbsSz, heap,
                                          DYNAMIC_TYPE_CRL_ENTRY);
        if (crle->toBeSigned == NULL)
            return WOLFSSL_FATAL_ERROR;
        crle->signature = (byte*)XMALLOC(crle->signatureSz, heap,
                                         DYNAMIC_TYPE_CRL_ENTRY);
        if (crle->signature == NULL) {
            XFREE(crle->toBeSigned, heap, DYNAMIC_TYPE_CRL_ENTRY);
            crle->toBeSigned = NULL;
            return WOLFSSL_FATAL_ERROR;
        }

    #ifdef WC_RSA_PSS
        crle->sigParamsSz = dcrl->sigParamsLength;
        if (dcrl->sigParamsLength > 0) {
            crle->sigParams = (byte*)XMALLOC(crle->sigParamsSz, heap,
                                             DYNAMIC_TYPE_CRL_ENTRY);
            if (crle->sigParams== NULL) {
                XFREE(crle->toBeSigned, heap, DYNAMIC_TYPE_CRL_ENTRY);
                crle->toBeSigned = NULL;
                XFREE(crle->signature, heap, DYNAMIC_TYPE_CRL_ENTRY);
                crle->signature = NULL;
                return WOLFSSL_FATAL_ERROR;
            }
            XMEMCPY(crle->sigParams, buff + dcrl->sigParamsIndex,
                crle->sigParamsSz);
        }
    #endif
        XMEMCPY(crle->toBeSigned, buff + dcrl->certBegin, crle->tbsSz);
        XMEMCPY(crle->signature, dcrl->signature, crle->signatureSz);
    #ifndef NO_SKID
        crle->extAuthKeyIdSet = dcrl->extAuthKeyIdSet;
        if (crle->extAuthKeyIdSet) {
            XMEMCPY(crle->extAuthKeyId, dcrl->extAuthKeyId, KEYID_SIZE);
            /* Key id lies within the TBS, keep its position for printing. */
            if (dcrl->extAuthKeyIdRawIdx >= dcrl->certBegin) {
                crle->extAuthKeyIdRawIdx =
                    dcrl->extAuthKeyIdRawIdx - dcrl->certBegin;
                crle->extAuthKeyIdRawSz = dcrl->extAuthKeyIdRawSz;
            }
        }
    #endif
    }
    else {
        crle->toBeSigned = NULL;
        crle->signature = NULL;
    }

    (void)verified;
    (void)heap;

    return 0;
}

static CRL_Entry* CRL_Entry_new(void* heap)
{
    CRL_Entry* crle = (CRL_Entry*)XMALLOC(sizeof(CRL_Entry), heap,
                                          DYNAMIC_TYPE_CRL_ENTRY);
    if (crle != NULL) {
        XMEMSET(crle, 0, sizeof(CRL_Entry));
        if (wc_InitMutex(&crle->verifyMutex) != 0) {
            XFREE(crle, heap, DYNAMIC_TYPE_CRL_ENTRY);
            crle = NULL;
        }
    }
    (void)heap;
    return crle;
}

/* Free all CRL Entry resources */
static void CRL_Entry_free(CRL_Entry* crle, void* heap)
{
    WOLFSSL_ENTER("CRL_Entry_free");
    if (crle == NULL) {
        WOLFSSL_MSG("CRL Entry is null");
        return;
    }
#ifdef CRL_STATIC_REVOKED_LIST
#if defined(OPENSSL_EXTRA)
    {
        int i;
        for (i = 0; i < CRL_MAX_REVOKED_CERTS; i++) {
            XFREE(crle->certs[i].extensions, heap, DYNAMIC_TYPE_REVOKED);
        }
    }
#endif
    XMEMSET(crle->certs, 0, CRL_MAX_REVOKED_CERTS*sizeof(RevokedCert));
#else
    {
        RevokedCert* tmp;
        RevokedCert* next;

        for (tmp = crle->certs; tmp != NULL; tmp = next) {
            next = tmp->next;
#if defined(OPENSSL_EXTRA)
            XFREE(tmp->extensions, heap, DYNAMIC_TYPE_REVOKED);
#endif
            XFREE(tmp, heap, DYNAMIC_TYPE_REVOKED);
        }

    }
#endif
    XFREE(crle->signature, heap, DYNAMIC_TYPE_CRL_ENTRY);
    XFREE(crle->toBeSigned, heap, DYNAMIC_TYPE_CRL_ENTRY);
#ifdef WC_RSA_PSS
    XFREE(crle->sigParams, heap, DYNAMIC_TYPE_CRL_ENTRY);
#endif
#if defined(OPENSSL_EXTRA)
    if (crle->issuer != NULL) {
        FreeX509Name(crle->issuer);
        XFREE(crle->issuer, heap, DYNAMIC_TYPE_X509);
    }
#endif
    wc_FreeMutex(&crle->verifyMutex);
    XFREE(crle, heap, DYNAMIC_TYPE_CRL_ENTRY);
    (void)heap;
}


/* Free all CRL resources */
void FreeCRL(WOLFSSL_CRL* crl, int dynamic)
{
    CRL_Entry* tmp;

    WOLFSSL_ENTER("FreeCRL");

    if (crl == NULL)
        return;

#ifdef OPENSSL_ALL
    {
        int ret;
        int doFree = 0;
        wolfSSL_RefDec(&crl->ref, &doFree, &ret);
        if (ret != 0)
            WOLFSSL_MSG("Couldn't lock x509 mutex");
        if (!doFree)
            return;
    }
#endif

#ifdef HAVE_CRL_MONITOR
    if (crl->tid != INVALID_THREAD_VAL) {
        WOLFSSL_MSG("stopping monitor thread");
        if (StopMonitor(crl->mfd) == 0) {
            if (wolfSSL_JoinThread(crl->tid) != 0)
                WOLFSSL_MSG("stop monitor failed in wolfSSL_JoinThread");
        }
        else {
            WOLFSSL_MSG("stop monitor failed");
        }
    }
    if (wolfSSL_CondFree(&crl->cond) != 0)
        WOLFSSL_MSG("wolfSSL_CondFree failed in FreeCRL");
#endif

#ifdef OPENSSL_ALL
    wolfSSL_RefFree(&crl->ref);
#endif

    tmp = crl->crlList;
#ifdef HAVE_CRL_MONITOR
    if (crl->monitors[0].path)
        XFREE(crl->monitors[0].path, crl->heap, DYNAMIC_TYPE_CRL_MONITOR);

    if (crl->monitors[1].path)
        XFREE(crl->monitors[1].path, crl->heap, DYNAMIC_TYPE_CRL_MONITOR);
#endif

#if defined(OPENSSL_EXTRA)
    if (crl->revokedStack != NULL) {
        wolfSSL_sk_pop_free(crl->revokedStack, NULL);
        crl->revokedStack = NULL;
    }
#endif
    while(tmp) {
        CRL_Entry* next = tmp->next;
        CRL_Entry_free(tmp, crl->heap);
        tmp = next;
    }

    wc_FreeRwLock(&crl->crlLock);
    if (dynamic)   /* free self */
        XFREE(crl, crl->heap, DYNAMIC_TYPE_CRL);
}

static int FindRevokedSerial(RevokedCert* rc, byte* serial, int serialSz,
        byte* serialHash, int totalCerts)
{
    int ret = 0;
    byte hash[SIGNER_DIGEST_SIZE];
#ifdef CRL_STATIC_REVOKED_LIST
    if (serialHash == NULL) {
        /* Binary search by (serialSz, serialNumber). The array was sorted in
         * InitCRL_Entry by the same comparison key. */
        int low = 0;
        int high = totalCerts - 1;

        while (low <= high) {
            int mid = (low + high) / 2;
            int cmp;

            /* Compare by serial size first, then by serial content. Shorter
             * serials sort before longer ones. */
            if (rc[mid].serialSz != serialSz) {
                cmp = rc[mid].serialSz - serialSz;
            }
            else {
                cmp = XMEMCMP(rc[mid].serialNumber, serial,
                              (size_t)rc[mid].serialSz);
            }

            if (cmp < 0) {
                low = mid + 1;
            }
            else if (cmp > 0) {
                high = mid - 1;
            }
            else {
                WOLFSSL_MSG("Cert revoked");
                ret = CRL_CERT_REVOKED;
                break;
            }
        }
    }
    else {
        /* Hash-based lookup -- linear scan required since the array is sorted
         * by serial number, not by hash. */
        int i;
        for (i = 0; i < totalCerts; i++) {
            ret = CalcHashId(rc[i].serialNumber, (word32)rc[i].serialSz, hash);
            if (ret != 0)
                break;
            if (XMEMCMP(hash, serialHash, SIGNER_DIGEST_SIZE) == 0) {
                WOLFSSL_MSG("Cert revoked");
                ret = CRL_CERT_REVOKED;
                break;
            }
        }
    }
#else
    (void)totalCerts;
    /* search in the linked list*/
    while (rc) {
        if (serialHash == NULL) {
            if (rc->serialSz == serialSz &&
                   XMEMCMP(rc->serialNumber, serial, (size_t)rc->serialSz) == 0) {
                WOLFSSL_MSG("Cert revoked");
                ret = CRL_CERT_REVOKED;
                break;
            }
        }
        else {
            ret = CalcHashId(rc->serialNumber, (word32)rc->serialSz, hash);
            if (ret != 0)
                break;
            if (XMEMCMP(hash, serialHash, SIGNER_DIGEST_SIZE) == 0) {
                WOLFSSL_MSG("Cert revoked");
                ret = CRL_CERT_REVOKED;
                break;
            }
        }
        rc = rc->next;
    }
#endif
    return ret;
}

/* cacheResult should only be set when cm is the owning cm of crl. A cached
 * result is not valid for other cms because they can trust different CAs.
 * signerKu is set when the issuer was found and lacks cRLSign. */
static int VerifyCRLE(const WOLFSSL_CRL* crl, CRL_Entry* crle,
        WOLFSSL_CERT_MANAGER* cm, Signer* extraCa, int cacheResult,
        int* signerKu)
{
    Signer* ca = NULL;
    SignatureCtx sigCtx;
    int ret = 0;

#ifndef NO_SKID
    if (crle->extAuthKeyIdSet)
        ca = GetCA(cm, crle->extAuthKeyId);
    /* The AKID only picks out a key. Without a matching name the CRL belongs
     * to another issuer and this CA cannot speak for it. */
    if ((ca != NULL) && (XMEMCMP(crle->issuerHash, ca->subjectNameHash,
            CRL_DIGEST_SIZE) != 0)) {
        ca = NULL;
    }
    if (ca == NULL) {
        ca = GetCAByName(cm, crle->issuerHash);
        if ((ca != NULL) && crle->extAuthKeyIdSet) {
            WOLFSSL_MSG("CA SKID doesn't match AKID");
            ca = NULL;
        }
    }
#else /* NO_SKID */
    ca = GetCA(cm, crle->issuerHash);
#endif /* NO_SKID */
    if (ca == NULL && extraCa != NULL) {
        ca = findSignerByName(extraCa, crle->issuerHash);
    #ifndef NO_SKID
        if ((ca != NULL) && crle->extAuthKeyIdSet &&
                (XMEMCMP(ca->subjectKeyIdHash, crle->extAuthKeyId,
                    SIGNER_DIGEST_SIZE) != 0)) {
            ca = NULL;
        }
    #endif
        if (ca != NULL)
            cacheResult = 0;
    }
    if (ca == NULL) {
        WOLFSSL_MSG("Did NOT find CRL issuer CA");
        return ASN_CRL_NO_SIGNER_E;
    }

    ret = VerifyCRL_Signature(&sigCtx, crle->toBeSigned, crle->tbsSz,
            crle->signature, crle->signatureSz, crle->signatureOID,
        #ifdef WC_RSA_PSS
            crle->sigParams, (int)crle->sigParamsSz,
        #else
            NULL, 0,
        #endif
            ca, crl->heap);

    /* The issuer was found. ASN_CRL_NO_SIGNER_E here is a missing cRLSign. */
    if ((ret == WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E)) && (signerKu != NULL)) {
        *signerKu = 1;
    }

    if (cacheResult) {
        if (ret == 0) {
            crle->verified = 1;
#ifdef WOLFSSL_CERT_VERIFY_DETAIL
            crle->crlSignerKu = 0;
#endif
        }
        else {
            crle->verified = ret;
#ifdef WOLFSSL_CERT_VERIFY_DETAIL
            crle->crlSignerKu = (byte)((signerKu != NULL) && (*signerKu != 0));
#endif
        }
    }

    return ret;
}

static int CheckCertCRLList(WOLFSSL_CRL* crl, byte* issuerHash, byte* serial,
        int serialSz, byte* serialHash, int *pFoundEntry,
        WOLFSSL_CERT_MANAGER* cm, Signer* extraCa, int* signerKu)
{
    CRL_Entry* crle;
    int        foundEntry = 0;
    int        ret = 0;

    if (signerKu != NULL) {
        *signerKu = 0;
    }

    if (wc_LockRwLock_Rd(&crl->crlLock) != 0) {
        WOLFSSL_MSG("wc_LockRwLock_Rd failed");
        return BAD_MUTEX_E;
    }

    for (crle = crl->crlList; crle != NULL; crle = crle->next) {
        if (XMEMCMP(crle->issuerHash, issuerHash, CRL_DIGEST_SIZE) == 0) {
            int nextDateValid = 1;

            WOLFSSL_MSG("Found CRL Entry on list");

            if (cm != crl->cm) {
                /* cm is not the owning cm of crl. The cached result is only
                 * valid for the owning cm. Verify again without caching. */
                ret = VerifyCRLE(crl, crle, cm, extraCa, 0, signerKu);
                if (ret != 0) {
                    WOLFSSL_MSG("Cannot use CRL as it didn't verify");
                    break;
                }
            }
            else {
                if (crle->verified == 0) {
                    if (wc_LockMutex(&crle->verifyMutex) != 0) {
                        WOLFSSL_MSG("wc_LockMutex failed");
                        break;
                    }

                    /* A different thread may have verified the entry while we
                     * were waiting for the mutex. */
                    if (crle->verified == 0)
                        ret = VerifyCRLE(crl, crle, cm, extraCa, 1, signerKu);

                    wc_UnLockMutex(&crle->verifyMutex);

                    if (ret != 0)
                        break;
                }

                if (crle->verified < 0) {
                    WOLFSSL_MSG("Cannot use CRL as it didn't verify");
                    ret = crle->verified;
#ifdef WOLFSSL_CERT_VERIFY_DETAIL
                    if ((signerKu != NULL) && crle->crlSignerKu &&
                            (ret == WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E))) {
                        *signerKu = 1;
                    }
#endif
                    break;
                }
            }

            WOLFSSL_MSG("Checking next date validity");

        #ifdef WOLFSSL_NO_CRL_NEXT_DATE
            if (crle->nextDateFormat != ASN_OTHER_TYPE)
        #endif
            {
            #if !defined(NO_ASN_TIME) && !defined(WOLFSSL_NO_CRL_DATE_CHECK)
                if (!XVALIDATE_DATE(crle->nextDate, crle->nextDateFormat,
                                   ASN_AFTER, MAX_DATE_SIZE)) {
                    WOLFSSL_MSG("CRL next date is no longer valid");
                    nextDateValid = 0;
                }
            #endif
            }
            if (nextDateValid) {
                foundEntry = 1;
                ret = FindRevokedSerial(crle->certs, serial, serialSz,
                        serialHash, crle->totalCerts);
                if (ret != 0)
                    break;
            }
            else if (foundEntry == 0) {
                ret = CRL_CERT_DATE_ERR;
            }
        }
    }

    wc_UnLockRwLock(&crl->crlLock);

    *pFoundEntry = foundEntry;

    return ret;
}

#ifdef WOLFSSL_CERT_VERIFY_DETAIL
/* Detail the CRL error callback reads. With real thread-local storage the
 * active copy is per thread, so two threads can check one CRL. With one
 * thread, the detail lives on the CRL for the duration of crlErrorCb.
 * A threaded build whose THREAD_LS_T is empty does not publish the detail.
 * The callback still receives the error code, and the getters return 0. */
typedef struct CrlErrSnap {
    int field;
    int condition;
    int role;
    word32 extOid;
    byte extBuf[WOLFSSL_ERROR_OID_SZ];
    word32 extSz;
} CrlErrSnap;

typedef struct CrlErrActive {
    WOLFSSL_CRL* crl;
    CrlErrSnap snap;
    int active;
} CrlErrActive;

#ifdef WC_THREAD_LS_T_IS_REAL
static THREAD_LS_T CrlErrActive crlErrActive;
#endif

/* Record the CRL failure the CRL error callback reads. */
static void CrlFailSet(CrlErrSnap* snap, int field, int condition)
{
    if (snap == NULL) {
        return;
    }
    snap->field = field;
    snap->condition = condition;
    snap->role = WC_CEV_ROLE_CRL;
    snap->extOid = 0;
    snap->extSz = 0;
}

/* Copy snap onto the CRL. One thread only, and only when thread-local
 * storage is not real. A threaded build does not share this detail. */
#if !defined(WC_THREAD_LS_T_IS_REAL) && defined(SINGLE_THREADED)
static void CrlPublish(WOLFSSL_CRL* crl, const CrlErrSnap* snap)
{
    if (crl == NULL) {
        return;
    }
    crl->error_field = snap->field;
    crl->error_condition = snap->condition;
    crl->error_role = snap->role;
    WOLFSSL_KEEP_ERROR_OID(crl->error_extOidBuf, crl->error_extOid,
        crl->error_extOidData, crl->error_extOidSz, snap->extOid,
        (snap->extSz > 0) ? snap->extBuf : NULL, snap->extSz);
}
#endif

/* Call crlErrorCb with this detail. Real thread-local storage keeps the
 * detail per thread for the call. One thread keeps it on the CRL, and a
 * nested call restores the caller. Other threaded builds pass the error
 * code only. */
static int CrlReport(WOLFSSL_CRL* crl, WOLFSSL_CERT_MANAGER* cm, int ret,
    const CrlErrSnap* snap)
{
    int cbRet;
#ifdef WC_THREAD_LS_T_IS_REAL
    CrlErrActive saved;

    saved = crlErrActive;
    crlErrActive.crl = crl;
    crlErrActive.snap = *snap;
    crlErrActive.active = 1;
#elif defined(SINGLE_THREADED)
    CrlErrSnap savedSnap;
    int nested = 0;

    if (crl != NULL) {
        nested = crl->error_cbDepth;
        savedSnap.field = crl->error_field;
        savedSnap.condition = crl->error_condition;
        savedSnap.role = crl->error_role;
        savedSnap.extOid = crl->error_extOid;
        savedSnap.extSz = 0;
        if ((crl->error_extOidData != NULL) && (crl->error_extOidSz > 0) &&
                (crl->error_extOidSz <= sizeof(savedSnap.extBuf))) {
            XMEMCPY(savedSnap.extBuf, crl->error_extOidData,
                crl->error_extOidSz);
            savedSnap.extSz = crl->error_extOidSz;
        }
        crl->error_cbDepth = nested + 1;
    }
    CrlPublish(crl, snap);
#else
    (void)snap;
#endif

    cbRet = cm->crlCb(ret, crl, cm, cm->crlCbCtx);

#ifdef WC_THREAD_LS_T_IS_REAL
    crlErrActive = saved;
#elif defined(SINGLE_THREADED)
    if (crl != NULL) {
        crl->error_cbDepth = nested;
        if (nested > 0) {
            CrlPublish(crl, &savedSnap);
        }
    }
#endif
    return cbRet;
}

#ifdef WC_THREAD_LS_T_IS_REAL
static int CrlSnapActive(WOLFSSL_CRL* crl)
{
    return (crl != NULL) && crlErrActive.active &&
        (crlErrActive.crl == crl);
}
#endif

/* Classify a CRL load error. signerFound selects a missing cRLSign bit. */
static void CrlFailFromLoad(CrlErrSnap* snap, int error, int signerFound,
    DecodedCRL* dcrl)
{
    int field = WC_CEV_FIELD_ENCODING;
    int condition = WC_CEV_COND_CRL_FORMAT;

    /* The template parser returns ASN_PARSE_E for an inner and outer
     * algorithm mismatch and records that fact on the decoded CRL. */
    if ((error == WC_NO_ERR_TRACE(ASN_SIG_OID_E)) ||
            ((error == WC_NO_ERR_TRACE(ASN_PARSE_E)) && (dcrl != NULL) &&
             dcrl->crlSigAlgMismatch)) {
        field = WC_CEV_FIELD_SIGALG;
        condition = WC_CEV_COND_CERT_SIG_ALG_MISMATCH;
    }
    else if (error == WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E)) {
        field = WC_CEV_FIELD_SIGNATURE;
        condition = WC_CEV_COND_CRL_SIG_INVALID;
    }
    else if (error == WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E)) {
        field = WC_CEV_FIELD_CHAIN;
        if (signerFound) {
            condition = WC_CEV_COND_CRL_SIGNER_KU;
        }
        else {
            condition = WC_CEV_COND_CRL_NO_SIGNER;
        }
    }
    else if (error == WC_NO_ERR_TRACE(ASN_CRIT_EXT_E)) {
        field = WC_CEV_FIELD_EXTENSION;
        condition = WC_CEV_COND_CRL_EXT_UNKNOWN_CRITICAL;
    }
    else if (error == WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR)) {
        field = WC_CEV_FIELD_CRL_NEXT_UPDATE;
        condition = WC_CEV_COND_CRL_EXPIRED;
    }

    /* The original parser reports an unknown critical extension as
     * ASN_PARSE_E. The saved OID still names that extension. */
    if ((dcrl != NULL) && (dcrl->crlExtOidData != NULL) &&
            (condition != WC_CEV_COND_CERT_SIG_ALG_MISMATCH) &&
            ((error == WC_NO_ERR_TRACE(ASN_CRIT_EXT_E)) ||
             (error == WC_NO_ERR_TRACE(ASN_PARSE_E)))) {
        field = WC_CEV_FIELD_EXTENSION;
        condition = WC_CEV_COND_CRL_EXT_UNKNOWN_CRITICAL;
    }

    CrlFailSet(snap, field, condition);
    if ((dcrl != NULL) && (dcrl->crlExtOidData != NULL) &&
            (condition == WC_CEV_COND_CRL_EXT_UNKNOWN_CRITICAL)) {
        snap->extOid = dcrl->crlExtOid;
        snap->extSz = 0;
        if ((dcrl->crlExtOidSz > 0) &&
                (dcrl->crlExtOidSz <= sizeof(snap->extBuf))) {
            XMEMCPY(snap->extBuf, dcrl->crlExtOidData, dcrl->crlExtOidSz);
            snap->extSz = dcrl->crlExtOidSz;
        }
    }
}

/* Classify the CRL check that is about to be passed to crlErrorCb.
 * listRet is the lookup result before a failure is reported as CRL_MISSING.
 * signerKu selects a missing cRLSign bit. */
static void CrlFailFromCheck(CrlErrSnap* snap, int ret, int listRet,
    int signerKu)
{
    int error = ret;

    if ((ret == WC_NO_ERR_TRACE(CRL_MISSING)) &&
            ((listRet == WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E)) ||
             (listRet == WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E)) ||
             (listRet == WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR)))) {
        error = listRet;
    }

    if (error == WC_NO_ERR_TRACE(CRL_CERT_REVOKED)) {
        CrlFailSet(snap, WC_CEV_FIELD_CRL_REVOKED, WC_CEV_COND_CERT_REVOKED);
    }
    else if (error == WC_NO_ERR_TRACE(CRL_MISSING)) {
        CrlFailSet(snap, WC_CEV_FIELD_CHAIN, WC_CEV_COND_CRL_MISSING);
    }
    else if (error == WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR)) {
        CrlFailSet(snap, WC_CEV_FIELD_CRL_NEXT_UPDATE, WC_CEV_COND_CRL_EXPIRED);
    }
    else if (error == WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E)) {
        CrlFailSet(snap, WC_CEV_FIELD_SIGNATURE, WC_CEV_COND_CRL_SIG_INVALID);
    }
    else if (error == WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E)) {
        if (signerKu) {
            CrlFailSet(snap, WC_CEV_FIELD_CHAIN, WC_CEV_COND_CRL_SIGNER_KU);
        }
        else {
            CrlFailSet(snap, WC_CEV_FIELD_CHAIN, WC_CEV_COND_CRL_NO_SIGNER);
        }
    }
}

/* A load error the CRL callback should see. A missing issuer with
 * NO_VERIFY is left for the first use of the CRL. */
static int CrlLoadShouldReport(int ret, int verify)
{
    if (ret >= 0) {
        return 0;
    }
    if ((ret == WC_NO_ERR_TRACE(MEMORY_E)) ||
            (ret == WC_NO_ERR_TRACE(BAD_FUNC_ARG)) ||
            (ret == WC_NO_ERR_TRACE(WC_PENDING_E))) {
        return 0;
    }
    if ((ret == WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E)) && (verify == NO_VERIFY)) {
        return 0;
    }
    return 1;
}
#endif /* WOLFSSL_CERT_VERIFY_DETAIL */

/* cm is the CertManager to use for CRL signature verification and
 * callbacks. It can differ from crl->cm when checking CRLs the app supplied
 * with X509_STORE_CTX_set0_crls. The caller-owned crl is not modified.
 * reportMissing is 0 while a stack of CRLs is scanned. A CRL for another
 * issuer is then not reported as a missing CRL. */
static int CheckCertCRLCm(WOLFSSL_CRL* crl, byte* issuerHash, byte* serial,
        int serialSz, byte* serialHash, const byte* extCrlInfo,
        int extCrlInfoSz, void* issuerName, WOLFSSL_CERT_MANAGER* cm,
        int canRetry, Signer* extraCa, int reportMissing)
{
    int        foundEntry = 0;
    int        ret = 0;
    int        signerKu = 0;

    WOLFSSL_ENTER("CheckCertCRL");
    (void)issuerName;
    (void)canRetry;
#ifndef WOLFSSL_CERT_VERIFY_DETAIL
    (void)reportMissing;
#endif

    if ((serial == NULL || serialSz == 0) && serialHash == NULL) {
        WOLFSSL_MSG("Either serial or hash has to be provided");
        return BUFFER_ERROR;
    }

#ifdef WOLFSSL_CRL_ALLOW_MISSING_CDP
    /* Skip CRL verification in case no CDP in peer cert */
    if (!extCrlInfo) {
        return ret;
    }
#endif

    if (crl != NULL) {
        ret = CheckCertCRLList(crl, issuerHash, serial, serialSz, serialHash,
                &foundEntry, cm, extraCa, &signerKu);
    }

#ifdef HAVE_CRL_IO
    if (foundEntry == 0 && crl != NULL) {
        /* perform embedded lookup */
        if (crl->crlIOCb) {
            int cbRet = crl->crlIOCb(crl, (const char*)extCrlInfo,
                                     extCrlInfoSz);
            if (cbRet == WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_READ)) {
                ret = OCSP_WANT_READ;
            }
            else if (cbRet >= 0) {
                /* try again */
                ret = CheckCertCRLList(crl, issuerHash, serial, serialSz,
                        serialHash, &foundEntry, cm, extraCa, &signerKu);
            }
        }
    }
#endif

#ifdef CRL_LOAD_BY_ISSUER
    /* if not find entry in the CRL list, it looks at the folder that sets  */
    /* by LOOKUP_ctrl because user would want to use hash_dir.              */
    /* Loading <issuer-hash>.rN form CRL file if find at the folder,        */
    /* and try again checking Cert in the CRL list.                         */
    /* When not set the folder or not use hash_dir, do nothing.             */
    if ((foundEntry == 0) && (ret != WC_NO_ERR_TRACE(OCSP_WANT_READ))) {
        if (crl != NULL && cm != NULL && cm->x509_store_p != NULL) {
            int loadRet = LoadCertByIssuer(cm->x509_store_p,
                          (WOLFSSL_X509_NAME*)issuerName, X509_LU_CRL);
            if (loadRet == WOLFSSL_SUCCESS) {
                /* try again */
                ret = CheckCertCRLList(crl, issuerHash, serial, serialSz,
                        serialHash, &foundEntry, cm, extraCa, &signerKu);
            }
        }
    }
#endif
    /* A fetch that would block is retried, not a CRL found missing. */
    if (foundEntry == 0
    #ifdef WOLFSSL_NONBLOCK_OCSP
            && (!canRetry || ret != WC_NO_ERR_TRACE(OCSP_WANT_READ))
    #endif
            ) {
        WOLFSSL_MSG("Couldn't find CRL for status check");
#ifdef WOLFSSL_CERT_VERIFY_DETAIL
        {
        int listRet = ret;
#endif
        if (ret != WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR)) {
            ret = CRL_MISSING;
        }

        if (cm != NULL && cm->cbMissingCRL) {
            char url[256];

            WOLFSSL_MSG("Issuing missing CRL callback");
            url[0] = '\0';
            if (extCrlInfo) {
                if (extCrlInfoSz < (int)sizeof(url) -1 ) {
                    XMEMCPY(url, extCrlInfo, (size_t)extCrlInfoSz);
                    url[extCrlInfoSz] = '\0';
                }
                else  {
                    WOLFSSL_MSG("CRL url too long");
                }
            }

            cm->cbMissingCRL(url);
        }

        /* A CRL for another issuer is not a missing CRL. A bad signature,
         * a missing issuer, a missing cRLSign bit, and nextUpdate still are. */
#ifdef WOLFSSL_CERT_VERIFY_DETAIL
        if (!((reportMissing == 0) &&
                (ret == WC_NO_ERR_TRACE(CRL_MISSING)) &&
                (listRet != WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E)) &&
                (listRet != WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E)) &&
                (listRet != WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR))) &&
                (cm != NULL) && (cm->crlCb != NULL)) {
            CrlErrSnap snap;

            XMEMSET(&snap, 0, sizeof(snap));
            CrlFailFromCheck(&snap, ret, listRet, signerKu);
            if (CrlReport(crl, cm, ret, &snap)) {
                if (ret != 0)
                    WOLFSSL_MSG("Overriding CRL error");
                ret = 0;
            }
        }
#else
        (void)signerKu;
        if (cm != NULL && cm->crlCb &&
                cm->crlCb(ret, crl, cm, cm->crlCbCtx)) {
            if (ret != 0)
                WOLFSSL_MSG("Overriding CRL error");
            ret = 0;
        }
#endif
#ifdef WOLFSSL_CERT_VERIFY_DETAIL
        }
#endif
    }

    return ret;
}

int CheckCertCRL_ex(WOLFSSL_CERT_MANAGER* cm, byte* issuerHash, byte* serial,
        int serialSz, byte* serialHash, const byte* extCrlInfo,
        int extCrlInfoSz, void* issuerName, Signer* extraCa)
{
    return CheckCertCRLCm((cm != NULL) ? cm->crl : NULL, issuerHash, serial,
            serialSz, serialHash, extCrlInfo, extCrlInfoSz, issuerName, cm, 1,
            extraCa, 1);
}

/* Get the issuer X509_NAME of cert to pass to CheckCertCRLCm(). */
static void* CertCrlIssuerName(DecodedCert* cert)
{
#ifdef CRL_LOAD_BY_ISSUER
    /* Used to load a CRL from the hash directory. The cert may have been
     * parsed without its X509_NAMEs. */
    (void)GetCertX509Name(cert, ASN_ISSUER, NULL);
    return cert->issuerName;
#elif defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
    return cert->issuerName;
#else
    (void)cert;
    return NULL;
#endif
}

static int CheckDecodedCertCRL(WOLFSSL_CRL* crl, DecodedCert* cert,
        WOLFSSL_CERT_MANAGER* cm, int canRetry, Signer* extraCa,
        int reportMissing)
{
    void* issuerName = CertCrlIssuerName(cert);

    return CheckCertCRLCm(crl, cert->issuerHash, cert->serial, cert->serialSz,
            NULL, cert->extCrlInfo, cert->extCrlInfoSz, issuerName, cm,
            canRetry, extraCa, reportMissing);
}

/* Is the cert ok with cm's CRL, return 0 on success */
int CheckCertCRL(WOLFSSL_CERT_MANAGER* cm, DecodedCert* cert, Signer* extraCa)
{
    return CheckDecodedCertCRL((cm != NULL) ? cm->crl : NULL, cert, cm, 1,
            extraCa, 1);
}

/* Check cert against crl using cm for CRL signature verification. Does not
 * modify crl, so crl can be a caller-owned object shared between threads.
 * Return 0 on success. reportMissing is 0 while a stack of CRLs is scanned. */
int CheckCertCRLFromCm(WOLFSSL_CERT_MANAGER* cm, WOLFSSL_CRL* crl,
        DecodedCert* cert, Signer* extraCa, int reportMissing)
{
    return CheckDecodedCertCRL(crl, cert, cm, 0, extraCa, reportMissing);
}

#ifdef HAVE_CRL_UPDATE_CB
static void SetCrlInfo(CRL_Entry* entry, CrlInfo *info)
{
    /* Ensure the copy below stays within bounds. */
    wc_static_assert(sizeof(info->issuerHashData) == sizeof(entry->issuerHash));

    /* Copy into info's own buffers so the pointers stay valid for the
     * lifetime of the CrlInfo, not just that of the source entry. */
    info->issuerHashLen = sizeof(info->issuerHashData);
    XMEMCPY(info->issuerHashData, entry->issuerHash,
            sizeof(info->issuerHashData));
    info->issuerHash = info->issuerHashData;
    info->lastDateMaxLen = sizeof(info->lastDateData);
    XMEMCPY(info->lastDateData, entry->lastDate, sizeof(info->lastDateData));
    info->lastDate = info->lastDateData;
    info->lastDateFormat = entry->lastDateFormat;
    info->nextDateMaxLen = sizeof(info->nextDateData);
    XMEMCPY(info->nextDateData, entry->nextDate, sizeof(info->nextDateData));
    info->nextDate = info->nextDateData;
    info->nextDateFormat = entry->nextDateFormat;
    info->crlNumberSet = entry->crlNumberSet;
    if (info->crlNumberSet)
        XMEMCPY(info->crlNumber, entry->crlNumber, sizeof(entry->crlNumber));
}

static void SetCrlInfoFromDecoded(DecodedCRL* entry, CrlInfo *info)
{
    /* Copy into info's own buffers so the pointers stay valid after the
     * decoded CRL is freed by the caller. */
    info->issuerHashLen = sizeof(info->issuerHashData);
    XMEMCPY(info->issuerHashData, entry->issuerHash,
            sizeof(info->issuerHashData));
    info->issuerHash = info->issuerHashData;
    info->lastDateMaxLen = sizeof(info->lastDateData);
    XMEMCPY(info->lastDateData, entry->lastDate, sizeof(info->lastDateData));
    info->lastDate = info->lastDateData;
    info->lastDateFormat = entry->lastDateFormat;
    info->nextDateMaxLen = sizeof(info->nextDateData);
    XMEMCPY(info->nextDateData, entry->nextDate, sizeof(info->nextDateData));
    info->nextDate = info->nextDateData;
    info->nextDateFormat = entry->nextDateFormat;
    info->crlNumberSet = entry->crlNumberSet;
    if (info->crlNumberSet)
        XMEMCPY(info->crlNumber, entry->crlNumber, sizeof(entry->crlNumber));
}
#endif

/* Returns MP_GT if prev crlNumber is smaller
 *         MP_EQ if equal
 *         MP_LT if prev crlNumber is larger */
static int CompareCRLnumber(CRL_Entry* prev, CRL_Entry* curr)
{
    int ret = 0;
    DECL_MP_INT_SIZE_DYN(prev_num, CRL_MAX_NUM_SZ_BITS,
                                   CRL_MAX_NUM_SZ_BITS);
    DECL_MP_INT_SIZE_DYN(curr_num, CRL_MAX_NUM_SZ_BITS,
                                   CRL_MAX_NUM_SZ_BITS);

    NEW_MP_INT_SIZE(prev_num, CRL_MAX_NUM_SZ_BITS, NULL,
                                   DYNAMIC_TYPE_TMP_BUFFER);
    NEW_MP_INT_SIZE(curr_num, CRL_MAX_NUM_SZ_BITS, NULL,
                                   DYNAMIC_TYPE_TMP_BUFFER);
#ifdef MP_INT_SIZE_CHECK_NULL
    if ((prev_num == NULL) || (curr_num == NULL)) {
        ret = MEMORY_E;
    }
#endif

    if (ret == 0 && ((INIT_MP_INT_SIZE(prev_num, CRL_MAX_NUM_SZ_BITS)
                != MP_OKAY) || (INIT_MP_INT_SIZE(curr_num,
                CRL_MAX_NUM_SZ_BITS)) != MP_OKAY)) {
        ret = MP_INIT_E;
    }

    if (ret == 0 && (mp_read_radix(prev_num, (char*)prev->crlNumber,
                MP_RADIX_HEX) != MP_OKAY ||
                mp_read_radix(curr_num, (char*)curr->crlNumber,
                MP_RADIX_HEX) != MP_OKAY)) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0)
        ret = mp_cmp(prev_num, curr_num);

    FREE_MP_INT_SIZE(prev_num, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    FREE_MP_INT_SIZE(curr_num, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

/* Add or replace a decoded CRL, 0 on success */
static int AddCRL(WOLFSSL_CRL* crl, DecodedCRL* dcrl, CRL_Entry* crle,
                  const byte* buff, int verified)
{
    CRL_Entry* curr = NULL;
    CRL_Entry* prev = NULL;
#if defined(OPENSSL_EXTRA)
    CRL_Entry* oldHead;
#endif
#ifdef HAVE_CRL_UPDATE_CB
    CrlInfo old;
    CrlInfo cnew;
#endif
    int ret = 0;

    WOLFSSL_ENTER("AddCRL");

    if (crl == NULL)
        return WOLFSSL_FATAL_ERROR;

    if (InitCRL_Entry(crle, dcrl, buff, verified, crl->heap) < 0) {
        WOLFSSL_MSG("Init CRL Entry failed");
        return WOLFSSL_FATAL_ERROR;
    }

    if (wc_LockRwLock_Wr(&crl->crlLock) != 0) {
        WOLFSSL_MSG("wc_LockRwLock_Wr failed");
        return BAD_MUTEX_E;
    }

#if defined(OPENSSL_EXTRA)
    oldHead = crl->crlList;
#endif

    for (curr = crl->crlList; curr != NULL; curr = curr->next) {
        if (XMEMCMP(curr->issuerHash, crle->issuerHash, CRL_DIGEST_SIZE) == 0) {
            int failedStored = 0;

            /* A negative incoming value is unexpected. Keep the verified
             * entry, as for a CRL that is not yet verified. */
            if ((curr->verified > 0) && (crle->verified <= 0)) {
                WOLFSSL_MSG("Unverified CRL cannot replace a verified entry");
                wc_UnLockRwLock(&crl->crlLock);
                return DUPE_ENTRY_E;
            }

            ret = CompareCRLnumber(crle, curr);
            /* A stored CRL that already failed verification has a negative
             * value. The compare result stays MP_LT, and the duplicate gate
             * allows that case. A newer CRL that is still waiting is checked
             * once a signer is available. A missing signer leaves it waiting.
             * A failed check stores a negative value, and only then does the
             * older CRL replace it. Two CRLs that are both waiting keep
             * number order. The same number is still a duplicate. */
            if ((ret == MP_LT) && (curr->verified < 0)) {
                failedStored = 1;
            }
            else if ((ret == MP_LT) && (crle->verified > 0) &&
                    (curr->verified == 0) && (crl->cm != NULL)) {
                int verifyRet = VerifyCRLE(crl, curr, crl->cm, NULL, 1, NULL);

                /* A missing signer returns before the result is stored, so
                 * verified stays 0 and the newer CRL stays. A missing
                 * cRLSign bit stores the same error. */
                if ((verifyRet != 0) &&
                        ((verifyRet != WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E)) ||
                         (curr->verified != 0))) {
                    failedStored = 1;
                }
            }
            /* Error out if the CRL we're attempting to add isn't more
             * authoritative than the existing entry. MP_LT is -1, so the
             * allowed stored-failure case must skip the ret < 0 return. */
            if (!failedStored) {
                if (ret == MP_LT || ret == MP_EQ) {
                    WOLFSSL_MSG("Same or newer CRL entry already exists");
                    wc_UnLockRwLock(&crl->crlLock);
                    return DUPE_ENTRY_E;
                }
                else if (ret < 0) {
                    WOLFSSL_MSG("Error comparing CRL Numbers");
                    wc_UnLockRwLock(&crl->crlLock);
                    return ret;
                }
            }

            /* Insert the new entry after the current entry. */
            crle->next = curr->next;
            if (prev != NULL) {
                prev->next = crle;
            }
            else {
                crl->crlList = crle;
            }

#ifdef HAVE_CRL_UPDATE_CB
            if (crl->cm && crl->cm->cbUpdateCRL != NULL) {
                SetCrlInfo(curr, &old);
                SetCrlInfo(crle, &cnew);
                crl->cm->cbUpdateCRL(&old, &cnew);
            }
#endif

            /* Remove the current entry which was replaced */
            CRL_Entry_free(curr, crl->heap);

            break;
        }
        prev = curr;
    }

    if (curr == NULL) {
        /* No replacement occurred, prepend the new entry. */
        crle->next = crl->crlList;
        crl->crlList = crle;
    }

#if defined(OPENSSL_EXTRA)
    /* Cached STACK_OF(X509_REVOKED) is built from the head entry only */
    if ((crl->crlList != oldHead) && (crl->revokedStack != NULL)) {
        wolfSSL_sk_pop_free(crl->revokedStack, NULL);
        crl->revokedStack = NULL;
    }
#endif

    wc_UnLockRwLock(&crl->crlLock);
    return 0;
}

#ifdef WOLFSSL_CERT_VERIFY_DETAIL
/* A non-zero CRL callback may keep this load failure. Encoding and an
 * unknown critical extension stay failures: the signature was not checked. */
static int CrlLoadCanWaive(int error, int sigChecked)
{
    if (error == WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E)) {
        return sigChecked;
    }
    return (error == WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E)) ||
           (error == WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR));
}
#endif /* WOLFSSL_CERT_VERIFY_DETAIL */


/* Load CRL File of type, WOLFSSL_SUCCESS on ok */
int BufferLoadCRL(WOLFSSL_CRL* crl, const byte* buff, long sz, int type,
                  int verify)
{
    int          ret = WOLFSSL_SUCCESS;
    const byte*  myBuffer = buff;    /* if DER ok, otherwise switch */
    DerBuffer*   der = NULL;
    CRL_Entry*   currentEntry = NULL;
    WC_DECLARE_VAR(dcrl, DecodedCRL, 1, 0);

    WOLFSSL_ENTER("BufferLoadCRL");

    if (crl == NULL || buff == NULL || sz <= 0)
        return BAD_FUNC_ARG;

    if (type == WOLFSSL_FILETYPE_PEM) {
    #ifdef WOLFSSL_PEM_TO_DER
        ret = PemToDer(buff, sz, CRL_TYPE, &der, NULL, NULL, NULL);
        if (ret == 0) {
            myBuffer = der->buffer;
            sz = der->length;
        }
        else {
            WOLFSSL_MSG("Pem to Der failed");
            FreeDer(&der);
            return WOLFSSL_FATAL_ERROR;
        }
    #else
        ret = NOT_COMPILED_IN;
    #endif
    }

#ifdef WOLFSSL_SMALL_STACK
    dcrl = (DecodedCRL*)XMALLOC(sizeof(DecodedCRL), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (dcrl == NULL) {
        FreeDer(&der);
        return MEMORY_E;
    }
#endif

    currentEntry = CRL_Entry_new(crl->heap);
    if (currentEntry == NULL) {
        WOLFSSL_MSG_CERT_LOG("alloc CRL Entry failed");
        WC_FREE_VAR_EX(dcrl, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        FreeDer(&der);
        return MEMORY_E;
    }

    InitDecodedCRL(dcrl, crl->heap);
#ifdef WC_ASN_UNKNOWN_EXT_CB
    if (crl->cm != NULL) {
        dcrl->unknownExtCallback      = crl->cm->crlUnknownExtCallback;
        dcrl->unknownExtCallback32    = crl->cm->crlUnknownExtCallback32;
        dcrl->unknownExtCallbackEx    = crl->cm->crlUnknownExtCallbackEx;
        dcrl->unknownExtCallback32Ex  = crl->cm->crlUnknownExtCallback32Ex;
        dcrl->unknownExtCallbackExCtx = crl->cm->crlUnknownExtCallbackExCtx;
        dcrl->unknownExtCallback32ExCtx =
            crl->cm->crlUnknownExtCallback32ExCtx;
    }
#endif
    ret = ParseCRL(currentEntry->certs, dcrl, myBuffer, (word32)sz,
                   verify, crl->cm);

    /* verified is 1 only when ParseCRL returned 0. A waived signature
     * stays unverified. */
    {
        int loadErr = ret;

#ifdef WOLFSSL_CERT_VERIFY_DETAIL
        /* A non-zero return keeps a CRL whose signature, signer, or
         * nextUpdate failed. A bad encoding, an algorithm mismatch, and
         * an unknown critical extension stay failures. */
        if (CrlLoadShouldReport(ret, verify) && (crl->cm != NULL) &&
                (crl->cm->crlCb != NULL)) {
            CrlErrSnap snap;

            XMEMSET(&snap, 0, sizeof(snap));
            CrlFailFromLoad(&snap, ret, dcrl->crlSignerFound, dcrl);
            if (CrlReport(crl, crl->cm, ret, &snap) &&
                    CrlLoadCanWaive(loadErr, dcrl->crlSigChecked)) {
                WOLFSSL_MSG("Overriding CRL load error");
                ret = 0;
            }
        }
#endif

        if (ret != 0 && !(ret == WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E)
                          && verify == NO_VERIFY)) {
            WOLFSSL_MSG_CERT_LOG("ParseCRL error");
            WOLFSSL_MSG_CERT_EX("ParseCRL verify = %d, ret = %d", verify, ret);
            CRL_Entry_free(currentEntry, crl->heap);
        }
        else {
            /* verified is 1 only when ParseCRL returned 0. A waived
             * signature stays unverified. */
            ret = AddCRL(crl, dcrl, currentEntry, myBuffer, loadErr == 0);
            if (ret != 0) {
                WOLFSSL_MSG_CERT_LOG("AddCRL error");
                CRL_Entry_free(currentEntry, crl->heap);
            }
            /* Entry now is in the list, or has been freed due to error */
        }
    }

    FreeDecodedCRL(dcrl);

    WC_FREE_VAR_EX(dcrl, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    FreeDer(&der);

    return ret ? ret : WOLFSSL_SUCCESS; /* convert 0 to WOLFSSL_SUCCESS */
}

#ifdef WOLFSSL_CERT_VERIFY_DETAIL
int wolfSSL_CRL_get_error_field(WOLFSSL_CRL* crl)
{
#ifdef WC_THREAD_LS_T_IS_REAL
    if (CrlSnapActive(crl)) {
        return crlErrActive.snap.field;
    }
#elif defined(SINGLE_THREADED)
    if (crl != NULL) {
        return crl->error_field;
    }
#else
    (void)crl;
#endif
    return 0;
}

int wolfSSL_CRL_get_error_condition(WOLFSSL_CRL* crl)
{
#ifdef WC_THREAD_LS_T_IS_REAL
    if (CrlSnapActive(crl)) {
        return crlErrActive.snap.condition;
    }
#elif defined(SINGLE_THREADED)
    if (crl != NULL) {
        return crl->error_condition;
    }
#else
    (void)crl;
#endif
    return 0;
}

int wolfSSL_CRL_get_error_role(WOLFSSL_CRL* crl)
{
#ifdef WC_THREAD_LS_T_IS_REAL
    if (CrlSnapActive(crl)) {
        return crlErrActive.snap.role;
    }
#elif defined(SINGLE_THREADED)
    if (crl != NULL) {
        return crl->error_role;
    }
#else
    (void)crl;
#endif
    return 0;
}

const unsigned char* wolfSSL_CRL_get_error_ext_oid(WOLFSSL_CRL* crl, int* sz)
{
    const byte* data = NULL;
    word32 dataSz = 0;

#ifdef WC_THREAD_LS_T_IS_REAL
    if (CrlSnapActive(crl)) {
        data = (crlErrActive.snap.extSz > 0) ?
            crlErrActive.snap.extBuf : NULL;
        dataSz = crlErrActive.snap.extSz;
    }
#elif defined(SINGLE_THREADED)
    if (crl != NULL) {
        data = crl->error_extOidData;
        dataSz = crl->error_extOidSz;
    }
#else
    (void)crl;
#endif
    if (sz != NULL) {
        *sz = (data != NULL) ? (int)dataSz : 0;
    }
    return data;
}
#endif /* WOLFSSL_CERT_VERIFY_DETAIL */

/* Store CRL into a buffer in DER or PEM format.
 * If buff is NULL, updates inOutSz with required size and returns success.
 * Returns WOLFSSL_SUCCESS on success, negative on failure.
 */
int BufferStoreCRL(WOLFSSL_CRL* crl, byte* buff, long* inOutSz, int type)
{
    int ret = 0;
    CRL_Entry* ent = NULL;
    const byte* tbs = NULL;
    word32 tbsSz = 0;
    const byte* sig = NULL;
    word32 sigSz = 0;
    word32 sigOID = 0;
#ifdef WC_RSA_PSS
    const byte* sigParams = NULL;
    word32 sigParamsSz = 0;
#endif
    word32 algoLen = 0;
    word32 bitHdrLen = 0;
    word32 totalContentLen = 0;
    word32 outerHdrLen = 0;
    word32 derNeeded = 0;
    long outSz = 0;

    WOLFSSL_ENTER("BufferStoreCRL");

    if (crl == NULL || inOutSz == NULL) {
        return BAD_FUNC_ARG;
    }

    outSz = *inOutSz;

    /* Access the first CRL entry. Lock is held until encoding is complete
     * to prevent the entry from being freed by another thread. */
    if (wc_LockRwLock_Rd(&crl->crlLock) != 0) {
        WOLFSSL_MSG("wc_LockRwLock_Rd failed");
        return BAD_MUTEX_E;
    }
    ent = crl->crlList;
    if (ent != NULL) {
        tbs = ent->toBeSigned;
        tbsSz = ent->tbsSz;
        sig = ent->signature;
        sigSz = ent->signatureSz;
        sigOID = ent->signatureOID;
#ifdef WC_RSA_PSS
        sigParams = ent->sigParams;
        sigParamsSz = ent->sigParamsSz;
#endif
    }

    if (ent == NULL || tbs == NULL || tbsSz == 0 || sig == NULL || sigSz == 0) {
        WOLFSSL_MSG("CRL entry missing toBeSigned/signature data");
        ret = BAD_FUNC_ARG;
    }

    /* Calculate encoded lengths for AlgorithmIdentifier. */
    if (ret == 0) {
#ifdef WC_RSA_PSS
        if (sigParams != NULL && sigParamsSz > 0) {
            /* OID + explicit parameters inside SEQUENCE */
            word32 oidSz = 0;
            word32 idLen;
            const byte* oid = OidFromId(sigOID, oidSigType, &oidSz);
            if (oid == NULL) {
                WOLFSSL_MSG("Unknown signature OID for CRL");
                ret = WOLFSSL_FATAL_ERROR;
            }
            else {
                /* OBJECT IDENTIFIER header */
                idLen = (word32)SetObjectId((int)oidSz, NULL);
                algoLen = SetSequence(idLen + oidSz + sigParamsSz, NULL)
                        + idLen + oidSz + sigParamsSz;
            }
        }
        else
#endif
        {
            algoLen = SetAlgoID((int)sigOID, NULL, oidSigType, 0);
            if (algoLen == 0) {
                WOLFSSL_MSG("SetAlgoID failed");
                ret = WOLFSSL_FATAL_ERROR;
            }
        }
    }

    if (ret == 0) {
        /* BIT STRING header for signature */
        bitHdrLen = SetBitString(sigSz, 0, NULL);

        /* Compute total DER size. */
        totalContentLen = tbsSz + algoLen + bitHdrLen + sigSz;
        outerHdrLen = SetSequence(totalContentLen, NULL);
        derNeeded = outerHdrLen + totalContentLen;
    }

    if (ret == 0 && type == WOLFSSL_FILETYPE_ASN1) {
        if (buff == NULL) {
            *inOutSz = (long)derNeeded;
            ret = WOLFSSL_SUCCESS;
        }
        else if ((long)derNeeded > outSz) {
            WOLFSSL_MSG("Output buffer too small for DER CRL");
            ret = BUFFER_E;
        }
        else {
            /* Encode DER CRL directly into caller buffer. */
            word32 pos = 0;
#ifdef WC_RSA_PSS
            word32 oidSz = 0;
            const byte* oid = NULL;
#endif
            /* Outer SEQUENCE header */
            pos += SetSequence(totalContentLen, buff + pos);
            /* tbsCertList */
            XMEMCPY(buff + pos, tbs, tbsSz);
            pos += tbsSz;

            /* signatureAlgorithm AlgorithmIdentifier */
#ifdef WC_RSA_PSS
            if (sigParams != NULL && sigParamsSz > 0) {
                /* Lookup OID bytes for signature algorithm. */
                oid = OidFromId(sigOID, oidSigType, &oidSz);
                if (oid == NULL) {
                    WOLFSSL_MSG("Unknown signature OID for CRL");
                    ret = WOLFSSL_FATAL_ERROR;
                }
                else {
                    /* SEQUENCE header for AlgorithmIdentifier */
                    pos += SetSequence((word32)SetObjectId((int)oidSz, NULL) +
                                       oidSz + sigParamsSz, buff + pos);
                    /* OBJECT IDENTIFIER header and content */
                    pos += (word32)SetObjectId((int)oidSz, buff + pos);
                    XMEMCPY(buff + pos, oid, oidSz);
                    pos += oidSz;
                    /* Parameters as captured (already DER encoded) */
                    XMEMCPY(buff + pos, sigParams, sigParamsSz);
                    pos += sigParamsSz;
                }
            }
            else
#endif
            {
                pos += SetAlgoID((int)sigOID, buff + pos, oidSigType, 0);
            }

#ifdef WC_RSA_PSS
            if (ret == 0)
#endif
            {
                /* signature BIT STRING and bytes */
                pos += SetBitString(sigSz, 0, buff + pos);
                XMEMCPY(buff + pos, sig, sigSz);

                *inOutSz = (long)derNeeded;
                ret = WOLFSSL_SUCCESS;
            }
            (void)pos; /* pos not used after this point */
        }
    }
#ifdef WOLFSSL_DER_TO_PEM
    else if (ret == 0 && type == WOLFSSL_FILETYPE_PEM) {
        byte* derTmp = NULL;
        int pemSz;
        /* Build DER first in a temporary buffer. */
        derTmp = (byte*)XMALLOC(derNeeded, crl->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (derTmp == NULL) {
            ret = MEMORY_E;
        }

        if (ret == 0) {
            /* Encode DER CRL into temporary buffer. */
            word32 pos = 0;
#ifdef WC_RSA_PSS
            word32 oidSz = 0;
            const byte* oid = NULL;
#endif
            pos += SetSequence(totalContentLen, derTmp + pos);
            XMEMCPY(derTmp + pos, tbs, tbsSz);
            pos += tbsSz;
#ifdef WC_RSA_PSS
            if (sigParams != NULL && sigParamsSz > 0) {
                oid = OidFromId(sigOID, oidSigType, &oidSz);
                if (oid == NULL) {
                    ret = WOLFSSL_FATAL_ERROR;
                }
                else {
                    pos += SetSequence((word32)SetObjectId((int)oidSz, NULL) +
                                       oidSz + sigParamsSz, derTmp + pos);
                    pos += (word32)SetObjectId((int)oidSz, derTmp + pos);
                    XMEMCPY(derTmp + pos, oid, oidSz);
                    pos += oidSz;
                    XMEMCPY(derTmp + pos, sigParams, sigParamsSz);
                    pos += sigParamsSz;
                }
            }
            else
#endif
            {
                pos += SetAlgoID((int)sigOID, derTmp + pos, oidSigType, 0);
            }
#ifdef WC_RSA_PSS
            if (ret == 0)
#endif
            {
                pos += SetBitString(sigSz, 0, derTmp + pos);
                XMEMCPY(derTmp + pos, sig, sigSz);
            }
            (void)pos; /* pos not used after this point */
        }

        /* Determine required PEM size. */
        if (ret == 0) {
            pemSz = wc_DerToPemEx(derTmp, derNeeded, NULL, 0, NULL, CRL_TYPE);
            if (pemSz < 0) {
                ret = WOLFSSL_FATAL_ERROR;
            }
            else if (buff == NULL) {
                *inOutSz = pemSz;
                ret = WOLFSSL_SUCCESS;
            }
            else if (outSz < pemSz) {
                WOLFSSL_MSG("Output buffer too small for PEM CRL");
                ret = BUFFER_E;
            }
            else if (wc_DerToPemEx(derTmp, derNeeded, buff, (word32)pemSz,
                                   NULL, CRL_TYPE) < 0) {
                ret = WOLFSSL_FATAL_ERROR;
            }
            else {
                *inOutSz = pemSz;
                ret = WOLFSSL_SUCCESS;
            }
        }

        XFREE(derTmp, crl->heap, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif /* WOLFSSL_DER_TO_PEM */
    else if (ret == 0) {
        ret = BAD_FUNC_ARG;
    }

    wc_UnLockRwLock(&crl->crlLock);
    return ret;
}

#ifdef HAVE_CRL_UPDATE_CB
/* Fill out CRL info structure, WOLFSSL_SUCCESS on ok */
int GetCRLInfo(WOLFSSL_CRL* crl, CrlInfo* info, const byte* buff,
    long sz, int type)
{
    int          ret = WOLFSSL_SUCCESS;
    const byte*  myBuffer = buff;    /* if DER ok, otherwise switch */
    DerBuffer*   der = NULL;
    CRL_Entry*   crle = NULL;
    WC_DECLARE_VAR(dcrl, DecodedCRL, 1, 0);

    WOLFSSL_ENTER("GetCRLInfo");

    if (crl == NULL || info == NULL || buff == NULL || sz <= 0)
        return BAD_FUNC_ARG;

    if (type == WOLFSSL_FILETYPE_PEM) {
    #ifdef WOLFSSL_PEM_TO_DER
        ret = PemToDer(buff, sz, CRL_TYPE, &der, NULL, NULL, NULL);
        if (ret == 0) {
            myBuffer = der->buffer;
            sz = der->length;
        }
        else {
            WOLFSSL_MSG("Pem to Der failed");
            FreeDer(&der);
            return -1;
        }
    #else
        ret = NOT_COMPILED_IN;
    #endif
    }

#ifdef WOLFSSL_SMALL_STACK
    dcrl = (DecodedCRL*)XMALLOC(sizeof(DecodedCRL), NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    if (dcrl == NULL) {
        FreeDer(&der);
        return MEMORY_E;
    }
#endif

    crle = CRL_Entry_new(crl->heap);
    if (crle == NULL) {
        WOLFSSL_MSG("alloc CRL Entry failed");
        WC_FREE_VAR_EX(dcrl, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        FreeDer(&der);
        return MEMORY_E;
    }

    InitDecodedCRL(dcrl, crl->heap);
#ifdef WC_ASN_UNKNOWN_EXT_CB
    if (crl->cm != NULL) {
        dcrl->unknownExtCallback      = crl->cm->crlUnknownExtCallback;
        dcrl->unknownExtCallback32    = crl->cm->crlUnknownExtCallback32;
        dcrl->unknownExtCallbackEx    = crl->cm->crlUnknownExtCallbackEx;
        dcrl->unknownExtCallback32Ex  = crl->cm->crlUnknownExtCallback32Ex;
        dcrl->unknownExtCallbackExCtx = crl->cm->crlUnknownExtCallbackExCtx;
        dcrl->unknownExtCallback32ExCtx =
            crl->cm->crlUnknownExtCallback32ExCtx;
    }
#endif
    ret = ParseCRL(crle->certs, dcrl, myBuffer, (word32)sz,
                   0, crl->cm);
    if (ret != 0 && !(ret == WC_NO_ERR_TRACE(ASN_CRL_NO_SIGNER_E))) {
        WOLFSSL_MSG("ParseCRL error");
        CRL_Entry_free(crle, crl->heap);
        crle = NULL;
    }
    else {
        SetCrlInfoFromDecoded((DecodedCRL*)dcrl, info);
    }

    FreeDecodedCRL(dcrl);

    WC_FREE_VAR_EX(dcrl, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    FreeDer(&der);
    CRL_Entry_free(crle, crl->heap);

    return ret ? ret : WOLFSSL_SUCCESS; /* convert 0 to WOLFSSL_SUCCESS */
}
#endif

#if defined(OPENSSL_EXTRA) && defined(HAVE_CRL)
/* helper function to create a new dynamic WOLFSSL_X509_CRL structure */
static WOLFSSL_X509_CRL* wolfSSL_X509_crl_new(WOLFSSL_CERT_MANAGER* cm)
{
    WOLFSSL_X509_CRL* ret;
    void* heap = NULL;

    if (cm != NULL) {
        heap = cm->heap;
    }

    ret = (WOLFSSL_X509_CRL*)XMALLOC(sizeof(WOLFSSL_X509_CRL), heap,
        DYNAMIC_TYPE_CRL);
    if (ret != NULL) {
        if (InitCRL(ret, cm) < 0) {
            WOLFSSL_MSG("Unable to initialize new CRL structure");
            XFREE(ret, heap, DYNAMIC_TYPE_CRL);
            ret = NULL;
        }
    }
    return ret;
}

/* Copy a single revoked cert, deep copying any entry extensions.
 * returns 0 on success and MEMORY_E on fail */
static int DupRevokedCert(RevokedCert* out, const RevokedCert* in, void* heap)
{
    XMEMCPY(out->serialNumber, in->serialNumber, EXTERNAL_SERIAL_SIZE);
    out->serialSz = in->serialSz;
    XMEMCPY(out->revDate, in->revDate, MAX_DATE_SIZE);
    out->revDateFormat = in->revDateFormat;
    out->reasonCode = in->reasonCode;
    out->next = NULL;
#if defined(OPENSSL_EXTRA)
    out->extensions = NULL;
    out->extensionsSz = 0;
    if (in->extensions != NULL && in->extensionsSz > 0) {
        out->extensions = (byte*)XMALLOC(in->extensionsSz, heap,
                                         DYNAMIC_TYPE_REVOKED);
        if (out->extensions == NULL) {
            WOLFSSL_MSG("Failed to allocate revoked cert extensions");
            return MEMORY_E;
        }
        XMEMCPY(out->extensions, in->extensions, in->extensionsSz);
        out->extensionsSz = in->extensionsSz;
    }
#endif

    (void)heap;
    return 0;
}

/* Copy the revoked certs of ent into dupl. On fail the certs copied so far are
 * left owned by dupl, for CRL_Entry_free() to release.
 * returns 0 on success and MEMORY_E on fail */
static int DupRevokedCertList(CRL_Entry* dupl, const CRL_Entry* ent, void* heap)
{
#ifdef CRL_STATIC_REVOKED_LIST
    int i;

    /* CRL_Entry_new() zeroed the array, so only the used entries need to be
     * filled in. */
    for (i = 0; i < ent->totalCerts; i++) {
        if (DupRevokedCert(&dupl->certs[i], &ent->certs[i], heap) != 0)
            return MEMORY_E;
    }
    LinkCRL_CertList(dupl->certs, ent->totalCerts);
#else
    RevokedCert* current;
    RevokedCert* prev = NULL;

    for (current = ent->certs; current != NULL; current = current->next) {
        RevokedCert* tmp = (RevokedCert*)XMALLOC(sizeof(RevokedCert), heap,
                DYNAMIC_TYPE_REVOKED);
        if (tmp == NULL) {
            WOLFSSL_MSG("Failed to allocate new RevokedCert structure");
            return MEMORY_E;
        }
        if (DupRevokedCert(tmp, current, heap) != 0) {
            XFREE(tmp, heap, DYNAMIC_TYPE_REVOKED);
            return MEMORY_E;
        }
        /* link it in before copying the next one so that a later failure
         * doesn't leak it */
        if (prev != NULL)
            prev->next = tmp;
        else
            dupl->certs = tmp;
        prev = tmp;
    }
#endif

    return 0;
}

/* returns a deep copy of ent on success and null on fail */
static CRL_Entry* DupCRL_Entry(const CRL_Entry* ent, void* heap)
{
    CRL_Entry *dupl;
    const size_t copyOffset = WC_OFFSETOF(CRL_Entry, verifyMutex) +
            sizeof(ent->verifyMutex);
#ifdef CRL_STATIC_REVOKED_LIST
    if (ent->totalCerts > CRL_MAX_REVOKED_CERTS) {
        return NULL;
    }
#endif
    dupl = CRL_Entry_new(heap);
    if (dupl == NULL) {
        WOLFSSL_MSG("alloc CRL Entry failed");
        return NULL;
    }

    XMEMCPY((byte*)dupl + copyOffset, (byte*)ent + copyOffset,
            sizeof(CRL_Entry) - copyOffset);

    /* certs is not part of the bulk copy above so we copy it explicitly */
    if (DupRevokedCertList(dupl, ent, heap) != 0) {
        CRL_Entry_free(dupl, heap);
        return NULL;
    }
#ifdef OPENSSL_EXTRA
    dupl->issuer = wolfSSL_X509_NAME_dup(ent->issuer);
    if (ent->issuer != NULL && dupl->issuer == NULL) {
        CRL_Entry_free(dupl, heap);
        return NULL;
    }
#endif

    if (!ent->verified) {
        dupl->toBeSigned = (byte*)XMALLOC(dupl->tbsSz, heap,
                                          DYNAMIC_TYPE_CRL_ENTRY);
        dupl->signature = (byte*)XMALLOC(dupl->signatureSz, heap,
                                         DYNAMIC_TYPE_CRL_ENTRY);
    #ifdef WC_RSA_PSS
        dupl->sigParams = (byte*)XMALLOC(dupl->sigParamsSz, heap,
                                         DYNAMIC_TYPE_CRL_ENTRY);
    #endif
        if (dupl->toBeSigned == NULL || dupl->signature == NULL
        #ifdef WC_RSA_PSS
            /* allow sigParamsSz is zero and XMALLOC(0) to return NULL */
            || (dupl->sigParams == NULL && dupl->sigParamsSz != 0)
        #endif
        ) {
            CRL_Entry_free(dupl, heap);
            return NULL;
        }
        XMEMCPY(dupl->toBeSigned, ent->toBeSigned, dupl->tbsSz);
        XMEMCPY(dupl->signature, ent->signature, dupl->signatureSz);
    #ifdef WC_RSA_PSS
        if (dupl->sigParamsSz > 0) {
            XMEMCPY(dupl->sigParams, ent->sigParams, dupl->sigParamsSz);
        }
    #endif
    }
    else {
        dupl->toBeSigned = NULL;
        dupl->tbsSz = 0;
        dupl->signature = NULL;
        dupl->signatureSz = 0;
#ifdef WC_RSA_PSS
        dupl->sigParams = NULL;
        dupl->sigParamsSz = 0;
#endif
#if !defined(NO_SKID) && !defined(NO_ASN)
        dupl->extAuthKeyIdSet = 0;
#endif
    }

    return dupl;
}


/* returns the head of a deep copy of the list on success and null on fail */
static CRL_Entry* DupCRL_list(CRL_Entry* crl, void* heap)
{
    CRL_Entry* current;
    CRL_Entry* head = NULL;
    CRL_Entry** prev = &head;

    for (current = crl; current != NULL; current = current->next) {
        CRL_Entry* tmp = DupCRL_Entry(current, heap);
        if (tmp != NULL) {
            *prev = tmp;
            prev = &tmp->next;
        }
        else {
            WOLFSSL_MSG("Failed to allocate new CRL_Entry structure");
            /* free up any existing list */
            while (head != NULL) {
                CRL_Entry* next = head->next;
                CRL_Entry_free(head, heap);
                head = next;
            }
            return NULL;
        }
    }

    return head;
}


/* Duplicates everything except the parent cm pointed to.
 * Expects that Init has already been done to 'dupl'
 * return 0 on success */
static int DupX509_CRL(WOLFSSL_X509_CRL *dupl, const WOLFSSL_X509_CRL* crl)
{
    if (dupl == NULL || crl == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef HAVE_CRL_MONITOR
    if (crl->monitors[0].path) {
        size_t pathSz = XSTRLEN(crl->monitors[0].path) + 1;
        dupl->monitors[0].path = (char*)XMALLOC(pathSz, dupl->heap,
                DYNAMIC_TYPE_CRL_MONITOR);
        if (dupl->monitors[0].path != NULL) {
            XSTRNCPY(dupl->monitors[0].path, crl->monitors[0].path, pathSz);
        }
        else {
            return MEMORY_E;
        }
    }

    if (crl->monitors[1].path) {
        size_t pathSz = XSTRLEN(crl->monitors[1].path) + 1;
        dupl->monitors[1].path = (char*)XMALLOC(pathSz, dupl->heap,
                DYNAMIC_TYPE_CRL_MONITOR);
        if (dupl->monitors[1].path != NULL) {
            XSTRNCPY(dupl->monitors[1].path, crl->monitors[1].path, pathSz);
        }
        else {
            if (dupl->monitors[0].path != NULL) {
                XFREE(dupl->monitors[0].path, dupl->heap,
                        DYNAMIC_TYPE_CRL_MONITOR);
                dupl->monitors[0].path = NULL;
            }
            return MEMORY_E;
        }
    }
#endif

    dupl->crlList = DupCRL_list(crl->crlList, dupl->heap);
    if (crl->crlList != NULL && dupl->crlList == NULL)
        return MEMORY_E;
#ifdef HAVE_CRL_IO
    dupl->crlIOCb = crl->crlIOCb;
#endif

    return 0;
}

WOLFSSL_X509_CRL* wolfSSL_X509_CRL_dup(const WOLFSSL_X509_CRL* crl)
{
    WOLFSSL_X509_CRL* ret;

    WOLFSSL_ENTER("wolfSSL_X509_CRL_dup");

    if (crl == NULL)
        return NULL;

    ret = wolfSSL_X509_crl_new(crl->cm);
    if (ret != NULL && DupX509_CRL(ret, crl) != 0) {
        FreeCRL(ret, 1);
        ret = NULL;
    }
    return ret;
}

#ifdef OPENSSL_ALL
int wolfSSL_X509_CRL_up_ref(WOLFSSL_X509_CRL* crl)
{
    int ret;

    if (crl == NULL)
        return WOLFSSL_FAILURE;

    wolfSSL_RefInc(&crl->ref, &ret);
#ifdef WOLFSSL_REFCNT_ERROR_RETURN
    if (ret != 0) {
        WOLFSSL_MSG("Failed to lock x509 mutex");
        return WOLFSSL_FAILURE;
    }
#else
    (void)ret;
#endif

    return WOLFSSL_SUCCESS;
}
#endif

/* returns WOLFSSL_SUCCESS on success. Does not take ownership of newcrl */
int wolfSSL_X509_STORE_add_crl(WOLFSSL_X509_STORE *store, WOLFSSL_X509_CRL *newcrl)
{
    WOLFSSL_X509_CRL *crl;
    int ret = 0;

    WOLFSSL_ENTER("wolfSSL_X509_STORE_add_crl");
    if (store == NULL || newcrl == NULL || store->cm == NULL)
        return BAD_FUNC_ARG;

    if (store->cm->crl == NULL) {
        crl = wolfSSL_X509_crl_new(store->cm);
        if (crl == NULL) {
            WOLFSSL_MSG("wolfSSL_X509_crl_new failed");
            return WOLFSSL_FAILURE;
        }
        if (wc_LockRwLock_Rd(&newcrl->crlLock) != 0) {
            WOLFSSL_MSG("wc_LockRwLock_Rd failed");
            FreeCRL(crl, 1);
            return BAD_MUTEX_E;
        }
        ret = DupX509_CRL(crl, newcrl);
        wc_UnLockRwLock(&newcrl->crlLock);
        if (ret != 0) {
            FreeCRL(crl, 1);
            return WOLFSSL_FAILURE;
        }
        store->crl = store->cm->crl = crl;
        if (wolfSSL_CertManagerEnableCRL(store->cm, WOLFSSL_CRL_CHECKALL)
                != WOLFSSL_SUCCESS) {
            WOLFSSL_MSG("wolfSSL_CertManagerEnableCRL error");
            return WOLFSSL_FAILURE;
        }
        return WOLFSSL_SUCCESS;
    }

    /* find tail of current list and add new list */
    crl  = store->cm->crl;
    if (newcrl->crlList != NULL) {
        CRL_Entry **tail;
        CRL_Entry *toAdd;

        if (wc_LockRwLock_Wr(&crl->crlLock) != 0) {
            WOLFSSL_MSG("wc_LockRwLock_Wr failed");
            return BAD_MUTEX_E;
        }

        if (crl != newcrl && wc_LockRwLock_Rd(&newcrl->crlLock) != 0) {
            WOLFSSL_MSG("wc_LockRwLock_Rd failed");
            wc_UnLockRwLock(&crl->crlLock);
            return BAD_MUTEX_E;
        }
        toAdd = DupCRL_list(newcrl->crlList, crl->heap);
        if (crl != newcrl)
            wc_UnLockRwLock(&newcrl->crlLock);
        if (toAdd == NULL) {
            WOLFSSL_MSG("DupCRL_list failed");
            wc_UnLockRwLock(&crl->crlLock);
            return WOLFSSL_FAILURE;
        }

        tail = &crl->crlList;
        while (*tail != NULL)
            tail = &(*tail)->next;
        *tail = toAdd;
        wc_UnLockRwLock(&crl->crlLock);
    }

    if (wolfSSL_CertManagerEnableCRL(store->cm, WOLFSSL_CRL_CHECKALL)
            != WOLFSSL_SUCCESS) {
        WOLFSSL_MSG("wolfSSL_CertManagerEnableCRL error");
        return WOLFSSL_FAILURE;
    }

    WOLFSSL_LEAVE("wolfSSL_X509_STORE_add_crl", WOLFSSL_SUCCESS);

    return WOLFSSL_SUCCESS;
}
#endif

#ifdef HAVE_CRL_MONITOR


/* Signal Monitor thread is setup, save status to setup flag, 0 on success */
static int SignalSetup(WOLFSSL_CRL* crl, int status)
{
    int ret, condRet;

    ret = wolfSSL_CondStart(&crl->cond);
    if (ret != 0)
        return ret;

    crl->setup = status;

    condRet = wolfSSL_CondSignal(&crl->cond);
    ret = wolfSSL_CondEnd(&crl->cond);
    if (ret != 0)
        return ret;

    return condRet;
}


/* read in new CRL entries and save new list */
static int SwapLists(WOLFSSL_CRL* crl)
{
    int        ret;
    CRL_Entry* newList;
    WC_DECLARE_VAR(tmp, WOLFSSL_CRL, 1, 0);

    WC_ALLOC_VAR_EX(tmp, WOLFSSL_CRL, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        return MEMORY_E);

    if (InitCRL(tmp, crl->cm) < 0) {
        WOLFSSL_MSG("Init tmp CRL failed");
        WC_FREE_VAR_EX(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return WOLFSSL_FATAL_ERROR;
    }

    if (crl->monitors[0].path) {
        ret = LoadCRL(tmp, crl->monitors[0].path, WOLFSSL_FILETYPE_PEM, 0);
        if (ret != WOLFSSL_SUCCESS) {
            WOLFSSL_MSG("PEM LoadCRL on dir change failed");
            FreeCRL(tmp, 0);
            WC_FREE_VAR_EX(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            return WOLFSSL_FATAL_ERROR;
        }
    }

    if (crl->monitors[1].path) {
        ret = LoadCRL(tmp, crl->monitors[1].path, WOLFSSL_FILETYPE_ASN1, 0);
        if (ret != WOLFSSL_SUCCESS) {
            WOLFSSL_MSG("DER LoadCRL on dir change failed");
            FreeCRL(tmp, 0);
            WC_FREE_VAR_EX(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            return WOLFSSL_FATAL_ERROR;
        }
    }

    if (wc_LockRwLock_Wr(&crl->crlLock) != 0) {
        WOLFSSL_MSG("wc_LockRwLock_Wr failed");
        FreeCRL(tmp, 0);
        WC_FREE_VAR_EX(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return WOLFSSL_FATAL_ERROR;
    }

    newList = tmp->crlList;

    /* swap lists */
    tmp->crlList  = crl->crlList;
    crl->crlList = newList;

#if defined(OPENSSL_EXTRA)
    /* Head entry changed, cached STACK_OF(X509_REVOKED) is stale */
    if (crl->revokedStack != NULL) {
        wolfSSL_sk_pop_free(crl->revokedStack, NULL);
        crl->revokedStack = NULL;
    }
#endif

    wc_UnLockRwLock(&crl->crlLock);

    FreeCRL(tmp, 0);

    WC_FREE_VAR_EX(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}


#if (defined(__MACH__) || defined(__FreeBSD__))

#include <sys/types.h>
#include <sys/event.h>
#include <sys/time.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>

#ifdef __MACH__
    #define XEVENT_MODE O_EVTONLY
#elif defined(__FreeBSD__)
    #define XEVENT_MODE O_RDONLY
#endif



/* we need a unique kqueue user filter fd for crl in case user is doing custom
 * events too */
#ifndef CRL_CUSTOM_FD
    #define CRL_CUSTOM_FD 123456
#endif


/* shutdown monitor thread, 0 on success */
static int StopMonitor(wolfSSL_CRL_mfd_t mfd)
{
    struct kevent change;

    /* trigger custom shutdown */
#if defined(NOTE_TRIGGER)
    EV_SET(&change, CRL_CUSTOM_FD, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
#elif defined(EV_TRIGGER)
    EV_SET(&change, CRL_CUSTOM_FD, EVFILT_USER, EV_TRIGGER, 0, 0, NULL);
#endif
    if (kevent(mfd, &change, 1, NULL, 0, NULL) < 0) {
        WOLFSSL_MSG("kevent trigger customer event failed");
        return WOLFSSL_FATAL_ERROR;
    }

    return 0;
}


/* OS X  monitoring */
static THREAD_RETURN WOLFSSL_THREAD DoMonitor(void* arg)
{
    int fPEM, fDER;
    struct kevent change;

    WOLFSSL_CRL* crl = (WOLFSSL_CRL*)arg;

    WOLFSSL_ENTER("DoMonitor");

    crl->mfd = kqueue();
    if (crl->mfd == -1) {
        WOLFSSL_MSG("kqueue failed");
        SignalSetup(crl, MONITOR_SETUP_E);
        return NULL;
    }
    wc_set_cloexec(crl->mfd);

    /* listen for custom shutdown event */
    EV_SET(&change, CRL_CUSTOM_FD, EVFILT_USER, EV_ADD, 0, 0, NULL);
    if (kevent(crl->mfd, &change, 1, NULL, 0, NULL) < 0) {
        WOLFSSL_MSG("kevent monitor customer event failed");
        SignalSetup(crl, MONITOR_SETUP_E);
        (void)close(crl->mfd);
        return NULL;
    }

    fPEM = -1;
    fDER = -1;

    if (crl->monitors[0].path) {
        fPEM = wc_open_cloexec(crl->monitors[0].path, XEVENT_MODE);
        if (fPEM == -1) {
            WOLFSSL_MSG("PEM event dir open failed");
            SignalSetup(crl, MONITOR_SETUP_E);
            (void)close(crl->mfd);
            return NULL;
        }
    }

    if (crl->monitors[1].path) {
        fDER = wc_open_cloexec(crl->monitors[1].path, XEVENT_MODE);
        if (fDER == -1) {
            WOLFSSL_MSG("DER event dir open failed");
            if (fPEM != -1)
                (void)close(fPEM);
            (void)close(crl->mfd);
            SignalSetup(crl, MONITOR_SETUP_E);
            return NULL;
        }
    }

    if (fPEM != -1)
        EV_SET(&change, fPEM, EVFILT_VNODE, EV_ADD | EV_ENABLE | EV_CLEAR,
                NOTE_DELETE | NOTE_EXTEND | NOTE_WRITE | NOTE_ATTRIB, 0, 0);

    if (fDER != -1)
        EV_SET(&change, fDER, EVFILT_VNODE, EV_ADD | EV_ENABLE | EV_CLEAR,
                NOTE_DELETE | NOTE_EXTEND | NOTE_WRITE | NOTE_ATTRIB, 0, 0);

    /* signal to calling thread we're setup */
    if (SignalSetup(crl, 1) != 0) {
        if (fPEM != -1)
            (void)close(fPEM);
        if (fDER != -1)
            (void)close(fDER);
        (void)close(crl->mfd);
        return NULL;
    }

    for (;;) {
        struct kevent event;
        int           numEvents = kevent(crl->mfd, &change, 1, &event, 1, NULL);

        WOLFSSL_MSG("Got kevent");

        if (numEvents == -1) {
            WOLFSSL_MSG("kevent problem, continue");
            continue;
        }

        if (event.filter == EVFILT_USER) {
            WOLFSSL_MSG("Got user shutdown event, breaking out");
            break;
        }

        if (SwapLists(crl) < 0) {
            WOLFSSL_MSG("SwapLists problem, continue");
        }
    }

    if (fPEM != -1)
        (void)close(fPEM);
    if (fDER != -1)
        (void)close(fDER);

    (void)close(crl->mfd);

    return NULL;
}


#elif defined(__linux__)

#include <sys/types.h>
#include <sys/inotify.h>
#include <sys/eventfd.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

#ifndef max
    static WC_INLINE int max(int a, int b)
    {
        return a > b ? a : b;
    }
#endif /* max */


/* shutdown monitor thread, 0 on success */
static int StopMonitor(wolfSSL_CRL_mfd_t mfd)
{
    word64 w64 = 1;

    /* write to our custom event */
    if (write(mfd, &w64, sizeof(w64)) < 0) {
        WOLFSSL_MSG("StopMonitor write failed");
        return WOLFSSL_FATAL_ERROR;
    }

    return 0;
}


/* linux monitoring */
static THREAD_RETURN WOLFSSL_THREAD DoMonitor(void* arg)
{
    int         notifyFd;
    int         wd  = -1;
    WOLFSSL_CRL* crl = (WOLFSSL_CRL*)arg;
    WC_DECLARE_VAR(buff, char, 8192, 0);

    WOLFSSL_ENTER("DoMonitor");

#ifdef EFD_CLOEXEC
    crl->mfd = eventfd(0, EFD_CLOEXEC);  /* our custom shutdown event */
    if (crl->mfd < 0 && (errno == ENOSYS || errno == EINVAL)) {
        crl->mfd = eventfd(0, 0);
        wc_set_cloexec(crl->mfd);
    }
#else
    crl->mfd = eventfd(0, 0);  /* our custom shutdown event */
    wc_set_cloexec(crl->mfd);
#endif
    if (crl->mfd < 0) {
        WOLFSSL_MSG("eventfd failed");
        SignalSetup(crl, MONITOR_SETUP_E);
        return NULL;
    }

#ifdef IN_CLOEXEC
    notifyFd = inotify_init1(IN_CLOEXEC);
    if (notifyFd < 0 && (errno == ENOSYS || errno == EINVAL)) {
        notifyFd = inotify_init();
        wc_set_cloexec(notifyFd);
    }
#else
    notifyFd = inotify_init();
    wc_set_cloexec(notifyFd);
#endif
    if (notifyFd < 0) {
        WOLFSSL_MSG("inotify failed");
        (void)close(crl->mfd);
        SignalSetup(crl, MONITOR_SETUP_E);
        return NULL;
    }

    if (crl->monitors[0].path) {
        wd = inotify_add_watch(notifyFd, crl->monitors[0].path, IN_CLOSE_WRITE |
                                                                IN_DELETE);
        if (wd < 0) {
            WOLFSSL_MSG("PEM notify add watch failed");
            (void)close(crl->mfd);
            (void)close(notifyFd);
            SignalSetup(crl, MONITOR_SETUP_E);
            return NULL;
        }
    }

    if (crl->monitors[1].path) {
        wd = inotify_add_watch(notifyFd, crl->monitors[1].path, IN_CLOSE_WRITE |
                                                                IN_DELETE);
        if (wd < 0) {
            WOLFSSL_MSG("DER notify add watch failed");
            (void)close(crl->mfd);
            (void)close(notifyFd);
            SignalSetup(crl, MONITOR_SETUP_E);
            return NULL;
        }
    }


    /* signal to calling thread we're setup */
    if (SignalSetup(crl, 1) != 0) {
        if (wd > 0) {
            if (inotify_rm_watch(notifyFd, wd) < 0)
                WOLFSSL_MSG("inotify_rm_watch #1 failed in DoMonitor");
        }
        (void)close(crl->mfd);
        (void)close(notifyFd);
        return NULL;
    }

#ifdef WOLFSSL_SMALL_STACK
    buff = (char*)XMALLOC(8192, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (buff == NULL)
        return NULL;
#endif

    for (;;) {
        fd_set readfds;
        int    result;
        int    length;

        FD_ZERO(&readfds);
        FD_SET(notifyFd, &readfds);
        FD_SET(crl->mfd, &readfds);

        result = select(max(notifyFd, crl->mfd) + 1, &readfds, NULL, NULL,NULL);

        WOLFSSL_MSG("Got notify event");

        if (result < 0) {
            WOLFSSL_MSG("select problem, continue");
            continue;
        }

        if (FD_ISSET(crl->mfd, &readfds)) {
            word64 r64;
            int    rlen;

            WOLFSSL_MSG("got custom shutdown event, breaking out");

            /* read out the bytes written to the event to clean up */
            rlen = (int) read(crl->mfd, &r64, sizeof(r64));
            if (rlen < 0) {
                WOLFSSL_MSG("read custom event failure");
            }

            break;
        }

        length = (int) read(notifyFd, buff, 8192);
        if (length < 0) {
            WOLFSSL_MSG("notify read problem, continue");
            continue;
        }

        if (SwapLists(crl) < 0) {
            WOLFSSL_MSG("SwapLists problem, continue");
        }
    }

    WC_FREE_VAR_EX(buff, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    if (wd > 0) {
        if (inotify_rm_watch(notifyFd, wd) < 0)
            WOLFSSL_MSG("inotify_rm_watch #2 failed in DoMonitor");
    }
    (void)close(crl->mfd);
    (void)close(notifyFd);

    return NULL;
}

#elif defined(_MSC_VER)

/* shutdown monitor thread, 0 on success */
static int StopMonitor(wolfSSL_CRL_mfd_t mfd)
{
    if (SetEvent(mfd) == 0) {
        WOLFSSL_MSG("SetEvent custom event trigger failed");
        return WOLFSSL_FATAL_ERROR;
    }
    return 0;
}

#ifdef DEBUG_WOLFSSL
#define SHOW_WINDOWS_ERROR() do {                               \
    LPVOID lpMsgBuf = NULL;                                     \
    DWORD dw = GetLastError();                                  \
    FormatMessageA(                                             \
        FORMAT_MESSAGE_ALLOCATE_BUFFER |                        \
        FORMAT_MESSAGE_FROM_SYSTEM |                            \
        FORMAT_MESSAGE_IGNORE_INSERTS,                          \
        NULL,                                                   \
        dw,                                                     \
        MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),              \
        (LPSTR) &lpMsgBuf,                                      \
        0, NULL );                                              \
    WOLFSSL_MSG_EX("DoMonitor failed with error %d: %s\n",      \
        dw, lpMsgBuf);                                          \
    LocalFree(lpMsgBuf);                                        \
} while(0)
#else
#define SHOW_WINDOWS_ERROR() WC_DO_NOTHING
#endif

#define DM_ERROR() do {                                         \
    SHOW_WINDOWS_ERROR();                                       \
    status = MONITOR_SETUP_E;                                   \
    goto cleanup;                                               \
} while(0)

/* windows monitoring
 * Tested initially by hand by running
 * .\server.exe -A certs/ca-cert.pem -i -x
 * and connecting to with
 * .\client.exe -C -c certs/server-cert.pem -k certs/server-key.pem
 * This connection succeeds by default. By deleting all files from certs/crl
 * except for crl.revoked we disallow the client to connect. Deleting files
 * is done while the server is running to show that the monitor reacts to
 * changes in the crl directory. */
static THREAD_RETURN WOLFSSL_THREAD DoMonitor(void* arg)
{
    WOLFSSL_CRL* crl = (WOLFSSL_CRL*)arg;
    int status = 0;
    HANDLE handles[WOLFSSL_CRL_MONITORS_LEN + 1];
    DWORD handlesLen = 0;
    int i;

    WOLFSSL_ENTER("DoMonitor");

    handles[0] = crl->mfd = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (crl->mfd == NULL) {
        WOLFSSL_MSG("CreateEventA failed");
        DM_ERROR();
    }
    handlesLen++;

    for (i = 0; i < WOLFSSL_CRL_MONITORS_LEN; i++) {
        if (crl->monitors[i].path) {
            handles[handlesLen] = FindFirstChangeNotificationA(
                crl->monitors[i].path, TRUE,
                /* Watch for any changes that may affect what CRL's we load.
                 * This may trigger on the same file multiple times but this
                 * way we are certain that we have the most up to date and
                 * accurate set of CRL's. We don't expect this to trigger
                 * often enough for it to be a bottleneck. */
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_ATTRIBUTES |
                FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE |
                FILE_NOTIFY_CHANGE_SECURITY);
            if (handles[handlesLen] == INVALID_HANDLE_VALUE) {
                WOLFSSL_MSG("FindFirstChangeNotificationA failed");
                DM_ERROR();
            }
            handlesLen++;
        }
    }

    if (handlesLen == 1) {
        WOLFSSL_MSG("Nothing to watch. Only custom event handle set.");
        DM_ERROR();
    }

    if (SignalSetup(crl, 1) != 0) {
        WOLFSSL_MSG("Call to SignalSetup failed");
        DM_ERROR();
    }

    for (;;) {
        DWORD waitRet = WaitForMultipleObjects(handlesLen, handles, FALSE,
                                               INFINITE);
        WOLFSSL_MSG("Got notify event");

        if (waitRet >= WAIT_OBJECT_0 && waitRet < WAIT_OBJECT_0 + handlesLen) {
            if (waitRet == WAIT_OBJECT_0) {
                WOLFSSL_MSG("got custom shutdown event, breaking out");
                break;
            }
            else if (SwapLists(crl) < 0) {
                WOLFSSL_MSG("SwapLists problem, continue");
            }
        }
        else {
            WOLFSSL_MSG("Unexpected WaitForMultipleObjects return. Continue.");
        }

        for (i = 1; i < (int)handlesLen; i++) {
            if (FindNextChangeNotification(handles[i]) == 0) {
                WOLFSSL_MSG("FindNextChangeNotification failed");
                DM_ERROR();
            }
        }
    }

cleanup:
    if (status != 0)
        SignalSetup(crl, status);
    for (i = 0; i < (int)handlesLen; i++) {
        BOOL closeRet;
        if (i == 0) /* First handle is our custom event */
            closeRet = CloseHandle(handles[i]);
        else
            closeRet = FindCloseChangeNotification(handles[i]);
        if (closeRet == 0) {
            WOLFSSL_MSG("Failed to close handle");
        }
    }
    crl->mfd = INVALID_HANDLE_VALUE;
    return 0;
}

#endif /* MACH or linux or windows */


/* Start Monitoring the CRL path(s) in a thread */
static int StartMonitorCRL(WOLFSSL_CRL* crl)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("StartMonitorCRL");

    if (crl == NULL)
        return BAD_FUNC_ARG;

    if (crl->tid != INVALID_THREAD_VAL) {
        WOLFSSL_MSG("Monitor thread already running");
        return ret;  /* that's ok, someone already started */
    }

    if (wolfSSL_NewThread(&crl->tid, DoMonitor, crl) != 0) {
        WOLFSSL_MSG("Thread creation error");
        return THREAD_CREATE_E;
    }

    /* wait for setup to complete */
    if (wolfSSL_CondStart(&crl->cond) != 0) {
        WOLFSSL_MSG("wolfSSL_CondStart failed");
        return BAD_MUTEX_E;
    }
    while (crl->setup == 0) {
        int condRet;
        condRet = wolfSSL_CondWait(&crl->cond);
        if (condRet != 0) {
            ret = BAD_COND_E;
            break;
        }
    }
    if (ret >= 0 && crl->setup < 0)
        ret = crl->setup;  /* store setup error */

    if (ret < 0) {
        WOLFSSL_MSG("DoMonitor setup failure");
        crl->tid = INVALID_THREAD_VAL;  /* thread already done */
    }
    if (wolfSSL_CondEnd(&crl->cond) != 0) {
        WOLFSSL_MSG("wolfSSL_CondEnd failed");
        return BAD_MUTEX_E;
    }

    return ret;
}

#endif  /* HAVE_CRL_MONITOR */

#if !defined(NO_FILESYSTEM) && !defined(NO_WOLFSSL_DIR)

/* Load CRL path files of type, WOLFSSL_SUCCESS on ok */
int LoadCRL(WOLFSSL_CRL* crl, const char* path, int type, int monitor)
{
    int         ret = WOLFSSL_SUCCESS;
    char*       name = NULL;
    WC_DECLARE_VAR(readCtx, ReadDirCtx, 1, 0);

    WOLFSSL_ENTER("LoadCRL");
    if (crl == NULL)
        return BAD_FUNC_ARG;

    WC_ALLOC_VAR_EX(readCtx, ReadDirCtx, 1, crl->heap,
        DYNAMIC_TYPE_TMP_BUFFER, return MEMORY_E);

    /* try to load each regular file in path */
    ret = wc_ReadDirFirst(readCtx, path, &name);
    while (ret == 0 && name) {
        int skip = 0;
        if (type == WOLFSSL_FILETYPE_PEM) {
            if (XSTRSTR(name, ".pem") == NULL) {
                WOLFSSL_MSG("not .pem file, skipping");
                skip = 1;
            }
        }
        else {
            if (XSTRSTR(name, ".der") == NULL &&
                XSTRSTR(name, ".crl") == NULL)
            {
                WOLFSSL_MSG("not .der or .crl file, skipping");
                skip = 1;
            }
        }

#ifndef CRL_REPORT_LOAD_ERRORS
        if (!skip && ProcessFile(NULL, name, type, CRL_TYPE, NULL, 0, crl,
                                 VERIFY) != WOLFSSL_SUCCESS) {
            WOLFSSL_MSG("CRL file load failed, continuing");
        }
#else
        if (!skip) {
            ret = ProcessFile(NULL, name, type, CRL_TYPE, NULL, 0, crl, VERIFY);
            if (ret != WOLFSSL_SUCCESS) {
                WOLFSSL_MSG("CRL file load failed");
                wc_ReadDirClose(readCtx);
                WC_FREE_VAR_EX(readCtx, crl->heap, DYNAMIC_TYPE_TMP_BUFFER);
                return ret;
            }
        }
#endif

        ret = wc_ReadDirNext(readCtx, path, &name);
    }
    wc_ReadDirClose(readCtx);

    /* load failures not reported, for backwards compat */
    ret = WOLFSSL_SUCCESS;

    WC_FREE_VAR_EX(readCtx, crl->heap, DYNAMIC_TYPE_TMP_BUFFER);

    if (monitor & WOLFSSL_CRL_MONITOR) {
#ifdef HAVE_CRL_MONITOR
        word32 pathLen;
        char* pathBuf;

        WOLFSSL_MSG("monitor path requested");

        pathLen = (word32)XSTRLEN(path);
        pathBuf = (char*)XMALLOC(pathLen+1, crl->heap, DYNAMIC_TYPE_CRL_MONITOR);
        if (pathBuf) {
            XMEMCPY(pathBuf, path, pathLen+1);

            if (type == WOLFSSL_FILETYPE_PEM) {
                /* free old path before setting a new one */
                if (crl->monitors[0].path) {
                    XFREE(crl->monitors[0].path, crl->heap,
                            DYNAMIC_TYPE_CRL_MONITOR);
                }
                crl->monitors[0].path = pathBuf;
                crl->monitors[0].type = WOLFSSL_FILETYPE_PEM;
            } else {
                /* free old path before setting a new one */
                if (crl->monitors[1].path) {
                    XFREE(crl->monitors[1].path, crl->heap,
                            DYNAMIC_TYPE_CRL_MONITOR);
                }
                crl->monitors[1].path = pathBuf;
                crl->monitors[1].type = WOLFSSL_FILETYPE_ASN1;
            }

            if (monitor & WOLFSSL_CRL_START_MON) {
                WOLFSSL_MSG("start monitoring requested");

                ret = StartMonitorCRL(crl);
            }
        }
        else {
            ret = MEMORY_E;
        }
#else
        WOLFSSL_MSG("CRL monitoring requested but not compiled in");
        ret = NOT_COMPILED_IN;
#endif
    }

    return ret;
}

#else
int LoadCRL(WOLFSSL_CRL* crl, const char* path, int type, int monitor)
{
    (void)crl;
    (void)path;
    (void)type;
    (void)monitor;

    /* stub for scenario where file system is not supported */
    return NOT_COMPILED_IN;
}
#endif /* !NO_FILESYSTEM && !NO_WOLFSSL_DIR */

#ifndef NO_FILESYSTEM
/* Store CRL to a file in DER or PEM format.
 * Returns WOLFSSL_SUCCESS on success, negative on failure.
 * @param [in] crl    CRL object.
 * @param [in] path   Path to the file to store the CRL.
 * @param [in] type   Format of encoding. Valid values:
 *                      WOLFSSL_FILETYPE_ASN1, WOLFSSL_FILETYPE_PEM.
 * @return  WOLFSSL_SUCCESS on success, or negative on failure.
 */
int StoreCRL(WOLFSSL_CRL* crl, const char* path, int type)
{
    XFILE fp = XBADFILE;
    int ret = WOLFSSL_SUCCESS;
    long sz = 0;
    byte* mem = NULL;

    WOLFSSL_ENTER("StoreCRL");

    if (crl == NULL || path == NULL)
        return BAD_FUNC_ARG;

    /* Determine required size. */
    ret = BufferStoreCRL(crl, NULL, &sz, type);
    if (ret != WOLFSSL_SUCCESS) {
        return ret;
    }

    /* Allocate temporary buffer. */
    mem = (byte*)XMALLOC((size_t)sz, crl->heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (mem == NULL) {
        return MEMORY_E;
    }

    /* Encode CRL into buffer. */
    ret = BufferStoreCRL(crl, mem, &sz, type);
    if (ret == WOLFSSL_SUCCESS) {
        /* Open destination file for writing. */
        fp = XFOPEN(path, "wb");
        if (fp == XBADFILE) {
            ret = WOLFSSL_BAD_FILE;
        }
        else {
            size_t wrote = XFWRITE(mem, 1, (size_t)sz, fp);
            if (wrote != (size_t)sz) {
                WOLFSSL_MSG("CRL file write failed");
                ret = FWRITE_ERROR;
            }
            XFCLOSE(fp);
        }
    }

    XFREE(mem, crl->heap, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}
#else
int StoreCRL(WOLFSSL_CRL* crl, const char* file, int type)
{
    (void)crl;
    (void)file;
    (void)type;
    return NOT_COMPILED_IN;
}
#endif /* NO_FILESYSTEM */

#if defined(OPENSSL_EXTRA) && !defined(NO_ASN_TIME)
/* Create a new empty CRL object for generation.
 * Version is set to 2 by default. Use wolfSSL_X509_CRL_set_version() to
 * change it.
 * lastUpdate set to current time, nextUpdate set to 500 days from now.
 * Returns a new CRL or NULL on failure.
 */
WOLFSSL_X509_CRL* wolfSSL_X509_CRL_new(void)
{
    WOLFSSL_X509_CRL* crl;
    CRL_Entry* entry;
    WOLFSSL_ASN1_TIME asnTime;

    WOLFSSL_ENTER("wolfSSL_X509_CRL_new");

    crl = (WOLFSSL_X509_CRL*)XMALLOC(sizeof(WOLFSSL_X509_CRL), NULL,
                                      DYNAMIC_TYPE_CRL);
    if (crl == NULL) {
        WOLFSSL_MSG("Memory allocation failed for CRL");
        return NULL;
    }

    if (InitCRL(crl, NULL) < 0) {
        WOLFSSL_MSG("Init CRL failed");
        XFREE(crl, NULL, DYNAMIC_TYPE_CRL);
        return NULL;
    }

    /* Allocate empty CRL entry for setting fields */
    entry = (CRL_Entry*)XMALLOC(sizeof(CRL_Entry), NULL,
                                DYNAMIC_TYPE_CRL_ENTRY);
    if (entry == NULL) {
        WOLFSSL_MSG("Memory allocation failed for CRL entry");
        FreeCRL(crl, 1);
        return NULL;
    }
    XMEMSET(entry, 0, sizeof(CRL_Entry));

    if (wc_InitMutex(&entry->verifyMutex) != 0) {
        XFREE(entry, NULL, DYNAMIC_TYPE_CRL_ENTRY);
        FreeCRL(crl, 1);
        return NULL;
    }

    crl->crlList = entry;

    /* Set thisUpdate to current time */
    if (wolfSSL_ASN1_TIME_adj(&asnTime, XTIME(NULL), 0, 0) == NULL) {
        WOLFSSL_MSG("Failed to get current time");
        FreeCRL(crl, 1);
        return NULL;
    }
    if (wolfSSL_X509_CRL_set_lastUpdate(crl, &asnTime) != WOLFSSL_SUCCESS) {
        WOLFSSL_MSG("Failed to set last update");
        FreeCRL(crl, 1);
        return NULL;
    }

    /* Set next update date to 500 days from now,
     * following convention from wc_InitCert() */
    if (wolfSSL_ASN1_TIME_adj(&asnTime, XTIME(NULL), 500, 0) == NULL) {
        WOLFSSL_MSG("Failed to get next update time");
        FreeCRL(crl, 1);
        return NULL;
    }
    if (wolfSSL_X509_CRL_set_nextUpdate(crl, &asnTime) != WOLFSSL_SUCCESS) {
        WOLFSSL_MSG("Failed to set next update");
        FreeCRL(crl, 1);
        return NULL;
    }

    /* Set default version to v2 (required for extensions) */
    entry->version = 2;

    return crl;
}

#ifdef WOLFSSL_CERT_GEN
/* Add a revoked certificate entry to CRL.
 * crl: target CRL
 * rev: revoked certificate entry (serial, date, reason, etc.)
 * Returns WOLFSSL_SUCCESS on success.
 */
int wolfSSL_X509_CRL_add_revoked(WOLFSSL_X509_CRL* crl,
                                 WOLFSSL_X509_REVOKED* rev)
{
    CRL_Entry* entry;
    RevokedCert* rc;
#ifndef CRL_STATIC_REVOKED_LIST
    RevokedCert* curr;
#endif

    WOLFSSL_ENTER("wolfSSL_X509_CRL_add_revoked");

    if (crl == NULL || rev == NULL || rev->serialNumber == NULL) {
        return BAD_FUNC_ARG;
    }

    if (rev->revocationDate != NULL && (rev->revocationDate->length <= 0 ||
        (unsigned)rev->revocationDate->length > sizeof(rc->revDate))) {
        return BAD_FUNC_ARG;
    }

    entry = crl->crlList;
    if (entry == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef CRL_STATIC_REVOKED_LIST
    if (entry->totalCerts >= CRL_MAX_REVOKED_CERTS) {
        WOLFSSL_MSG("Out of space to add revoked certs");
        return BUFFER_E;
    }
#endif

    {
        /* The value bytes are the serial number. */
        const byte* serial = rev->serialNumber->data;
        int serialSz = rev->serialNumber->length;

        if (serial == NULL || serialSz <= 0) {
            return BAD_FUNC_ARG;
        }

        /* Drop leading zeros so the serial matches a parsed one. */
        while ((serialSz > 0) && (serial[0] == 0)) {
            serial++;
            serialSz--;
        }
        /* All zero serial numbers are invalid per rfc5280 and not supported */
        if (serialSz == 0) {
            return BAD_FUNC_ARG;
        }

        if (serialSz > EXTERNAL_SERIAL_SIZE) {
            return BAD_FUNC_ARG;
        }

#ifdef CRL_STATIC_REVOKED_LIST
        rc = &entry->certs[entry->totalCerts];
#else
        rc = (RevokedCert*)XMALLOC(sizeof(RevokedCert), crl->heap,
                                   DYNAMIC_TYPE_REVOKED);
#endif
        if (rc == NULL) {
            return MEMORY_E;
        }
        XMEMSET(rc, 0, sizeof(RevokedCert));

        XMEMCPY(rc->serialNumber, serial, (size_t)serialSz);
        rc->serialSz = serialSz;
    }

    /* Use caller-provided revocation date, or fall back to current time */
    if (rev->revocationDate != NULL && rev->revocationDate->length > 0) {
        XMEMCPY(rc->revDate, rev->revocationDate->data,
                 (size_t)rev->revocationDate->length);
        rc->revDateFormat = (byte)rev->revocationDate->type;
    }
    else {
        WOLFSSL_ASN1_TIME revDate;
        XMEMSET(&revDate, 0, sizeof(revDate));
        if (wolfSSL_ASN1_TIME_adj(&revDate, XTIME(NULL), 0, 0) == NULL) {
            WOLFSSL_MSG("Failed to get current time");
#ifndef CRL_STATIC_REVOKED_LIST
            XFREE(rc, crl->heap, DYNAMIC_TYPE_REVOKED);
#endif
            return BAD_STATE_E;
        }
        XMEMCPY(rc->revDate, revDate.data, revDate.length);
        rc->revDateFormat = (byte)revDate.type;
    }

    rc->reasonCode = rev->reason;
    rc->next = NULL;

#ifdef CRL_STATIC_REVOKED_LIST
    /* Keep the array sorted, FindRevokedSerial binary searches it. */
    entry->totalCerts++;
    SortCRL_CertList(entry->certs, entry->totalCerts);
#else
    /* Add to end of list */
    if (entry->certs == NULL) {
        entry->certs = rc;
    }
    else {
        for (curr = entry->certs; curr->next != NULL; curr = curr->next)
            ;
        curr->next = rc;
    }
    entry->totalCerts++;
#endif

    /* Invalidate cached STACK_OF(X509_REVOKED) since list changed */
    if (crl->revokedStack != NULL) {
        wolfSSL_sk_pop_free(crl->revokedStack, NULL);
        crl->revokedStack = NULL;
    }

    WOLFSSL_LEAVE("wolfSSL_X509_CRL_add_revoked", WOLFSSL_SUCCESS);
    return WOLFSSL_SUCCESS;
}

/* Add a revoked certificate entry to CRL by parsing a certificate buffer.
 * crl: target CRL
 * certBuf: DER-encoded certificate buffer
 * certSz: size of certificate buffer
 * revDate: revocation date (ASN.1 format), or NULL for
 *          current time
 * revDateFmt: date format (ASN_UTC_TIME or ASN_GENERALIZED_TIME), ignored if
 *             revDate is NULL
 * Returns WOLFSSL_SUCCESS on success.
 * Note: this function is only available when WOLFSSL_CERT_GEN is defined.
 */
int wolfSSL_X509_CRL_add_revoked_cert(WOLFSSL_X509_CRL* crl,
                                      const unsigned char* certBuf, int certSz)
{
    int ret;
    DecodedCert* cert = NULL;
    WOLFSSL_X509_REVOKED revoked;
    WOLFSSL_ASN1_INTEGER* serialInt = NULL;

    WOLFSSL_ENTER("wolfSSL_X509_CRL_add_revoked_cert");

    if (crl == NULL || certBuf == NULL || certSz <= 0) {
        return BAD_FUNC_ARG;
    }

    cert = (DecodedCert*)XMALLOC(sizeof(DecodedCert), NULL, DYNAMIC_TYPE_DCERT);
    if (cert == NULL) {
        return MEMORY_E;
    }

    /* Initialize and parse the certificate */
    InitDecodedCert(cert, certBuf, (word32)certSz, NULL);
    ret = ParseCertRelative(cert, CERT_TYPE, NO_VERIFY, NULL, NULL);
    if (ret != 0) {
        WOLFSSL_MSG("Failed to parse certificate");
        FreeDecodedCert(cert);
        XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
        return ret;
    }

    serialInt = wolfssl_asn1_integer_new_mag(cert->serial, cert->serialSz);
    if (serialInt == NULL) {
        FreeDecodedCert(cert);
        XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
        return MEMORY_E;
    }

    XMEMSET(&revoked, 0, sizeof(revoked));
    revoked.serialNumber = serialInt;
    revoked.reason = CRL_REASON_NONE;

    /* Add the revoked certificate entry */
    ret = wolfSSL_X509_CRL_add_revoked(crl, &revoked);

    FreeDecodedCert(cert);
    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
    wolfSSL_ASN1_INTEGER_free(serialInt);

    return ret;
}

static int GetCrlSignBufSz(int tbsSz, int sigType, RsaKey* rsaKey,
    ecc_key* eccKey)
{
    int sigSz = 0;
    int ret;
    byte sigDummy = 0;

    if (tbsSz <= 0)
        return BAD_FUNC_ARG;

    (void)rsaKey;
    (void)eccKey;
#ifndef NO_RSA
    if (rsaKey != NULL) {
        sigSz = wc_RsaEncryptSize(rsaKey);
    }
#endif
#ifdef HAVE_ECC
    if (sigSz <= 0 && eccKey != NULL) {
        sigSz = wc_ecc_sig_size(eccKey);
    }
#endif
    if (sigSz <= 0) {
        /* Fallback for unexpected key sizes */
        sigSz = 1024;
    }

    /* Estimate total CRL size by asking AddSignature for the DER wrapper
     * size (sequence + algo OID + BIT STRING headers). If it fails (e.g.,
     * unknown sigType), fall back to a conservative headroom of 64 bytes for
     * those headers. This is defensive (size-estimate only); the real sign
     * path will still report any unsupported sigType. */
    ret = AddSignature(NULL, tbsSz, &sigDummy, sigSz, sigType);
    if (ret < 0) {
        ret = tbsSz + sigSz + 64;
    }
    return ret;
}

/* Sign a CRL with a private key, rebuilding TBS from fields.
 * crl: CRL with fields set via setter functions
 * pkey: private key for signing
 * md: digest algorithm (e.g., EVP_sha256())
 * Note: only one entry is supported in the CRL list.
 * Returns WOLFSSL_SUCCESS on success.
 */
int wolfSSL_X509_CRL_sign(WOLFSSL_X509_CRL* crl, WOLFSSL_EVP_PKEY* pkey,
                          const WOLFSSL_EVP_MD* md)
{
    int ret = WOLFSSL_SUCCESS;
    CRL_Entry* entry;
    RevokedCert* certs;
    byte* issuerDer = NULL;
    int issuerSz = 0;
    int sigType = 0;
    int tbsSz = 0;
    int totalSz = 0;
    byte* buf = NULL;
    int bufSz = 0;
    RsaKey* rsaKey = NULL;
    ecc_key* eccKey = NULL;
    WC_RNG rng;
    int rngInit = 0;

    WOLFSSL_ENTER("wolfSSL_X509_CRL_sign");

    if (crl == NULL || pkey == NULL || md == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Fetch only the first entry in the CRL list */
    entry = crl->crlList;
    if (entry == NULL) {
        WOLFSSL_MSG("CRL has no entry");
        return BAD_FUNC_ARG;
    }

    /* With CRL_STATIC_REVOKED_LIST certs is an array and never NULL, so an
     * empty list has to be detected by count. */
    certs = (entry->totalCerts > 0) ? entry->certs : NULL;

    /* Determine signature type from digest and key type */
    if (ret == WOLFSSL_SUCCESS) {
#ifndef NO_RSA
        if (pkey->type == WC_EVP_PKEY_RSA) {
            if (md == wolfSSL_EVP_sha256()) {
                sigType = CTC_SHA256wRSA;
            }
            #ifdef WOLFSSL_SHA384
            else if (md == wolfSSL_EVP_sha384()) {
                sigType = CTC_SHA384wRSA;
            }
            #endif
            #ifdef WOLFSSL_SHA512
            else if (md == wolfSSL_EVP_sha512()) {
                sigType = CTC_SHA512wRSA;
            }
            #endif
            else if (md == wolfSSL_EVP_sha1()) {
                sigType = CTC_SHAwRSA;
            }
            else {
                WOLFSSL_MSG("Unsupported digest for RSA");
                return BAD_FUNC_ARG;
            }
            rsaKey = (RsaKey*)pkey->rsa->internal;
        }
        else
#endif
#ifdef HAVE_ECC
        if (pkey->type == WC_EVP_PKEY_EC) {
            if (md == wolfSSL_EVP_sha256()) {
                sigType = CTC_SHA256wECDSA;
            }
            #ifdef WOLFSSL_SHA384
            else if (md == wolfSSL_EVP_sha384()) {
                sigType = CTC_SHA384wECDSA;
            }
            #endif
            #ifdef WOLFSSL_SHA512
            else if (md == wolfSSL_EVP_sha512()) {
                sigType = CTC_SHA512wECDSA;
            }
            #endif
            else if (md == wolfSSL_EVP_sha1()) {
                sigType = CTC_SHAwECDSA;
            }
            else {
                WOLFSSL_MSG("Unsupported digest for ECDSA");
                return BAD_FUNC_ARG;
            }
            eccKey = (ecc_key*)pkey->ecc->internal;
        }
        else
#endif
        {
            WOLFSSL_MSG("Unsupported key type");
            return BAD_FUNC_ARG;
        }
    }

    /* Get issuer name DER */
    if (ret == WOLFSSL_SUCCESS) {
        if (entry->issuer != NULL) {
            /* Retrieve the issuer in two passes so we can avoid making
             * assumptions about the heap that is used, as we must free
             * this buffer later. */
            issuerSz = wolfSSL_i2d_X509_NAME(entry->issuer, NULL);
            if (issuerSz <= 0) {
                WOLFSSL_MSG("Failed to encode issuer name");
                ret = WOLFSSL_FAILURE;
            }
            else {
                issuerDer = (byte*)XMALLOC((size_t)issuerSz, crl->heap,
                                           DYNAMIC_TYPE_TMP_BUFFER);
                if (issuerDer == NULL) {
                    WOLFSSL_MSG("Memory allocation failed for issuer DER");
                    ret = MEMORY_E;
                }
                else {
                    /* i2d moves the pointer, so use a temp */
                    byte* tempPtr = issuerDer;
                    if (wolfSSL_i2d_X509_NAME(entry->issuer, &tempPtr) <= 0) {
                        WOLFSSL_MSG("Failed to encode issuer name");
                        ret = WOLFSSL_FAILURE;
                    }
                }
            }
        }
        else {
            WOLFSSL_MSG("CRL has no issuer set");
            ret = BAD_FUNC_ARG;
        }
    }

    /* Copy dates from ASN1 time structures to raw fields if needed */
    if (ret == WOLFSSL_SUCCESS) {
        if (entry->lastDateAsn1.length > 0 && entry->lastDateFormat == 0) {
            XMEMCPY(entry->lastDate, entry->lastDateAsn1.data,
                    (size_t)entry->lastDateAsn1.length);
            entry->lastDateFormat = (byte)entry->lastDateAsn1.type;
        }
        if (entry->nextDateAsn1.length > 0 && entry->nextDateFormat == 0) {
            XMEMCPY(entry->nextDate, entry->nextDateAsn1.data,
                    (size_t)entry->nextDateAsn1.length);
            entry->nextDateFormat = (byte)entry->nextDateAsn1.type;
        }
    }

    /* Verify we have valid dates */
    if (ret == WOLFSSL_SUCCESS) {
        if (entry->lastDateFormat == 0) {
            WOLFSSL_MSG("CRL has no lastUpdate date set");
            ret = BAD_FUNC_ARG;
        }
    }

    /* Initialize RNG */
    if (ret == WOLFSSL_SUCCESS) {
        if (wc_InitRng(&rng) != 0) {
            WOLFSSL_MSG("RNG init failed");
            ret = WOLFSSL_FAILURE;
        }
        else {
            rngInit = 1;
        }
    }

    if (ret == WOLFSSL_SUCCESS) {
        const byte* crlNumber = NULL;
        word32 crlNumberSz = 0;

        if (entry->crlNumberSet) {
            crlNumber = (const byte*)entry->crlNumber;
            crlNumberSz = CRL_MAX_NUM_SZ;
        }

        /* Determine TBS size, but this does not include the outer signature
         * wrapper (AlgorithmIdentifier,  BIT STRING and outer SEQUENCE) */
        bufSz = wc_MakeCRL_ex(issuerDer, (word32)issuerSz,
                              entry->lastDate, entry->lastDateFormat,
                              entry->nextDate, entry->nextDateFormat,
                              certs, crlNumber, crlNumberSz,
                              sigType, entry->version, NULL, 0);
        if (bufSz < 0) {
            WOLFSSL_MSG("wc_MakeCRL_ex size check failed");
            ret = bufSz;
        }
    }

    if (ret == WOLFSSL_SUCCESS) {
        bufSz = GetCrlSignBufSz(bufSz, sigType, rsaKey, eccKey);
        if (bufSz <= 0) {
            WOLFSSL_MSG("CRL buffer size calc failed");
            ret = bufSz;
        }
    }

    /* Allocate working buffer for TBS + signature */
    if (ret == WOLFSSL_SUCCESS) {
        buf = (byte*)XMALLOC(bufSz, crl->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (buf == NULL) {
            ret = MEMORY_E;
        }
    }

    /* Build to-be-signed (TBS) portion of the CRL buffer.
     * Note that we pass the fields rather than the CRL_entry struct so
     * wolfcrypt need not know about the openSSL-compatible CRL_entry struct.
     */
    if (ret == WOLFSSL_SUCCESS) {
        const byte* crlNumber = NULL;
        word32 crlNumberSz = 0;

        if (entry->crlNumberSet) {
            crlNumber = (const byte*)entry->crlNumber;
            crlNumberSz = CRL_MAX_NUM_SZ;
        }

        tbsSz = wc_MakeCRL_ex(issuerDer, (word32)issuerSz,
                              entry->lastDate, entry->lastDateFormat,
                              entry->nextDate, entry->nextDateFormat,
                              certs, crlNumber, crlNumberSz,
                              sigType,
                              entry->version, buf, bufSz);
        if (tbsSz < 0) {
            WOLFSSL_MSG("wc_MakeCRL_ex failed");
            ret = tbsSz;
        }
    }

    /* Sign and complete CRL. Note that the output buffer is the same as the
     * input buffer. The signature is added to the end of the buffer.
     */
    if (ret == WOLFSSL_SUCCESS) {
        totalSz = wc_SignCRL_ex(buf, tbsSz, sigType, buf, bufSz,
                                rsaKey, eccKey, &rng);
        if (totalSz < 0) {
            WOLFSSL_MSG("wc_SignCRL_ex failed");
            ret = totalSz;
        }
    }

    /* Update CRL entry with new toBeSigned and signature. Build the new
     * buffers first and only commit to entry on full success. */
    if (ret == WOLFSSL_SUCCESS) {
        byte* newToBeSigned = NULL;
        byte* newSignature = NULL;
        word32 newTbsSz = 0;
        word32 newSignatureSz = 0;
        word32 newSignatureOid = 0;

        /* Extract TBS and signature from the complete CRL buffer.
         * After AddSignature, the buffer layout is:
         * [outer SEQUENCE header][TBS][AlgorithmIdentifier][BIT STRING sig]
         */
        {
            word32 idx = 0;
            int len = 0;
            word32 tbsStart = 0;
            word32 tbsLen = 0;
            int sigLen = 0;

            /* Parse outer SEQUENCE */
            if (GetSequence(buf, &idx, &len, (word32)totalSz) < 0) {
                ret = ASN_PARSE_E;
            }

            /* TBS starts here */
            if (ret == WOLFSSL_SUCCESS) {
                tbsStart = idx;
            }

            /* Parse TBS SEQUENCE to get its length */
            if (ret == WOLFSSL_SUCCESS) {
                if (GetSequence(buf, &idx, &len, (word32)totalSz) < 0) {
                    ret = ASN_PARSE_E;
                }
            }
            if (ret == WOLFSSL_SUCCESS) {
                tbsLen = idx + (word32)len - tbsStart;
                idx = tbsStart + tbsLen; /* Move past TBS */
            }

            /* Allocate and copy TBS */
            if (ret == WOLFSSL_SUCCESS) {
                newToBeSigned = (byte*)XMALLOC(tbsLen, crl->heap,
                                               DYNAMIC_TYPE_CRL_ENTRY);
                if (newToBeSigned == NULL) {
                    ret = MEMORY_E;
                }
            }
            if (ret == WOLFSSL_SUCCESS) {
                XMEMCPY(newToBeSigned, buf + tbsStart, tbsLen);
                newTbsSz = tbsLen;
            }

            /* Skip AlgorithmIdentifier */
            if (ret == WOLFSSL_SUCCESS) {
                if (GetAlgoId(buf, &idx, (word32*)&len, oidSigType,
                        (word32)totalSz) < 0) {
                    ret = ASN_PARSE_E;
                }
            }

            /* Get BIT STRING */
            if (ret == WOLFSSL_SUCCESS) {
                if (GetASNHeader(buf, ASN_BIT_STRING, &idx, &sigLen,
                        (word32)totalSz) < 0) {
                    ret = ASN_PARSE_E;
                }
            }

            /* Skip unused bits byte */
            if (ret == WOLFSSL_SUCCESS) {
                if (idx >= (word32)totalSz || sigLen <= 0 || buf[idx] != 0) {
                    ret = ASN_PARSE_E;
                }
            }
            if (ret == WOLFSSL_SUCCESS) {
                idx++;
                sigLen--;
            }

            if (ret == WOLFSSL_SUCCESS) {
                newSignature = (byte*)XMALLOC((word32)sigLen, crl->heap,
                                              DYNAMIC_TYPE_CRL_ENTRY);
                if (newSignature == NULL) {
                    ret = MEMORY_E;
                }
            }
            if (ret == WOLFSSL_SUCCESS) {
                XMEMCPY(newSignature, buf + idx, (size_t)sigLen);
                newSignatureSz = (word32)sigLen;
                newSignatureOid = (word32)sigType;
            }
        }

        if (ret == WOLFSSL_SUCCESS) {
            if (entry->toBeSigned != NULL) {
                XFREE(entry->toBeSigned, crl->heap, DYNAMIC_TYPE_CRL_ENTRY);
                entry->toBeSigned = NULL;
            }
            if (entry->signature != NULL) {
                XFREE(entry->signature, crl->heap, DYNAMIC_TYPE_CRL_ENTRY);
                entry->signature = NULL;
            }
        #ifdef WC_RSA_PSS
            if (entry->sigParams != NULL) {
                XFREE(entry->sigParams, crl->heap, DYNAMIC_TYPE_CRL_ENTRY);
                entry->sigParams = NULL;
            }
        #endif

            entry->toBeSigned = newToBeSigned;
            entry->tbsSz = newTbsSz;
            entry->signature = newSignature;
            entry->signatureSz = newSignatureSz;
            entry->signatureOID = newSignatureOid;
        #if !defined(NO_SKID) && !defined(NO_ASN)
            /* Re-encoded TBS has no authority key id extension. */
            entry->extAuthKeyIdRawIdx = 0;
            entry->extAuthKeyIdRawSz = 0;
        #endif
        }
        else {
            if (newToBeSigned != NULL) {
                XFREE(newToBeSigned, crl->heap, DYNAMIC_TYPE_CRL_ENTRY);
            }
            if (newSignature != NULL) {
                XFREE(newSignature, crl->heap, DYNAMIC_TYPE_CRL_ENTRY);
            }
        }
    }

    /* Mark the CRL as verified/signed for future reference. */
    if (ret == WOLFSSL_SUCCESS) {
        entry->verified = 1;
    }

    if (issuerDer) {
        XFREE(issuerDer, crl->heap, DYNAMIC_TYPE_TMP_BUFFER);
    }
    if (buf) {
        XFREE(buf, crl->heap, DYNAMIC_TYPE_TMP_BUFFER);
    }
    if (rngInit) {
        wc_FreeRng(&rng);
    }

    return ret;
}
#endif /* WOLFSSL_CERT_GEN */

#endif /* OPENSSL_EXTRA */

#endif /* HAVE_CRL */
#endif /* !WOLFCRYPT_ONLY */
