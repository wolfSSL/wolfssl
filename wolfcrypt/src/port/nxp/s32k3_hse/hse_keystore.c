/* hse_keystore.c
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

/* NXP S32K3 HSE unified key management and KeyStore CryptoCB backend:
 *   - Shared key-slot helpers (ref parsing, ctx binding, key-info setup)
 *   - Core HSE key HAL (EraseKey_ex, GetKeyInfo_ex)
 *   - Generic 3-part HSE IMPORT_KEY / EXPORT_KEY engine (all non-SHE keys:
 *     AES, CMAC, HMAC, SHARED_SECRET, ECC pub/pair, RSA pub/pair)
 *   - WC_ALGO_TYPE_SETKEY and WC_ALGO_TYPE_KEYSTORE CryptoCB handlers
 *   (Public convenience wrappers live in hse_keystore_api.c.) */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#if defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC) || \
    defined(WOLFSSL_S32K3_KEYSTORE) || defined(WOLFSSL_S32K3_ECC) || \
    defined(WOLFSSL_S32K3_KDF) || \
    (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA))

/* =============================================================================
 *  File-Scoped Macros & Helper Declarations
 * ===========================================================================*/

#define WC_HSE_ERASE_KEY_OPT_NONE       0U
#define WC_HSE_SETKEY_OBJ_FIELDS(type, obj, outId, outIdLen, outCtx, outHeap) \
    do {                                                                      \
        type* objPtr = (type*)(obj);                                          \
        (outId)    = objPtr->id;                                              \
        (outIdLen) = (word32)objPtr->idLen;                                   \
        (outCtx)   = &objPtr->devCtx;                                         \
        (outHeap)  = objPtr->heap;                                            \
    } while (0)

#ifdef WC_HSE_NO_ALLOC
    #define WC_HSE_KEY_CRYPTOCB_MODE    WC_HSE_DMA_MODE_NATIVE
    #define WC_HSE_KEY_IS_NATIVE(p)     ((void)(p), 1)
#elif defined(WC_HSE_ZERO_COPY_ENABLED)
    #define WC_HSE_KEY_CRYPTOCB_MODE    WC_HSE_DMA_MODE_AUTO
    #define WC_HSE_KEY_IS_NATIVE(p)     ((p) == WC_HSE_DMA_PATH_NATIVE)
#else
    #define WC_HSE_KEY_CRYPTOCB_MODE    WC_HSE_DMA_MODE_AUTO
    #define WC_HSE_KEY_IS_NATIVE(p)     ((void)(p), 0)
#endif

#ifdef WC_HSE_ZERO_COPY_ENABLED
static int      wc_HSE_KeySelectDmaPath(int canZeroCopy, int mode);
#endif /* WC_HSE_ZERO_COPY_ENABLED */

#if defined(WOLF_CRYPTO_CB) && \
    ((defined(WOLFSSL_S32K3_AES) && defined(WOLF_CRYPTO_CB_SETKEY)) || \
     (defined(WOLF_CRYPTO_CB_KEYSTORE) && \
      defined(WOLFSSL_S32K3_KEYSTORE) && \
      (defined(WOLFSSL_S32K3_AES) || \
       defined(WOLFSSL_S32K3_KDF))))
static int      wc_HSE_ResolveAndImport(
                    uint8_t mu, wc_hseKeyHandle_t handle, uint8_t hseKeyType,
                    uint16_t keyFlags, const byte* key, word32 keySz,
                    void* heap);
#endif

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_KEYSTORE) && \
    defined(WOLFSSL_S32K3_KEYSTORE)
#if defined(WOLFSSL_S32K3_AES) || \
    defined(WOLFSSL_S32K3_KDF)
#define WC_HSE_KS_SUPPORTED_ATTRS \
    (WC_KEYSTORE_ATTR_EXPORTABLE | WC_KEYSTORE_ATTR_PERSISTENT | \
     WC_KEYSTORE_ATTR_ENCRYPT | WC_KEYSTORE_ATTR_DECRYPT)

static WC_NO_INLINE int wc_HSE_KsRunImportPlainCb(const wc_CryptoInfo* info);
#endif
static word32   wc_HSE_KsMapKeyType(const wc_hseKeyInfo_t* keyInfo);
static WC_NO_INLINE int wc_HSE_KsRunDeleteCb(const wc_CryptoInfo* info);
static WC_NO_INLINE int wc_HSE_KsRunGetInfoCb(const wc_CryptoInfo* info);
#ifdef WOLFSSL_S32K3_KDF
#define WC_HSE_KS_MIN_KEY_LEN           16U
#define WC_HSE_KS_MAX_KEY_LEN           (UINT16_MAX / WC_HSE_BITS_PER_BYTE)
#define WC_HSE_KS_HKDF_MAX_BLOCKS       255U
#define WC_HSE_KS_AES_128_SZ            16U
#define WC_HSE_KS_AES_192_SZ            24U
#define WC_HSE_KS_AES_256_SZ            32U
#define WC_HSE_KS_SHA224_SZ             28U
#define WC_HSE_KS_SHA256_SZ             32U
#define WC_HSE_KS_SHA384_SZ             48U
#define WC_HSE_KS_SHA512_SZ             64U

static int      wc_HSE_KsValidTargetSz(uint8_t hseKeyType, word32 keySz);

typedef struct {
    wc_hseKeyHandle_t srcHandle;
    wc_hseKeyHandle_t dstHandle;
    wc_hseKeyHandle_t prkScratch;
    wc_hseKeyHandle_t okmScratch;
    wc_hseKeyHandle_t deriveDst;
    uint8_t           mu;
    uint8_t           hseHash;
    uint8_t           hseKeyType;
    uint16_t          hseFlags;
    word32            kdfType;
    word32            keySz;
    int               needCopy;
} wc_HSE_KsDerivePlan_t;

static int      wc_HSE_KsParseKeyPair(
                    const byte* srcRef, word32 srcRefSz,
                    const byte* dstRef, word32 dstRefSz,
                    wc_hseKeyHandle_t* outSrc, wc_hseKeyHandle_t* outDst,
                    uint8_t* outMu);
static int      wc_HSE_KsIsSupportedKdf(word32 kdfType);
static int      wc_HSE_KsMapHashType(
                    int wcHashType, uint8_t* outHseHash, word32* outDigestSz);
static int      wc_HSE_KsMapKeyTypeAndFlags(
                    word32 wcKeyType, word32 wcAttrs, const byte* dstRef,
                    word32 dstRefSz, uint8_t* outHseKeyType,
                    uint16_t* outHseFlags);
static void     wc_HSE_KsResolveScratch(
                    const void* ctx, wc_hseKeyHandle_t* outPrk,
                    wc_hseKeyHandle_t* outOkm);
static int      wc_HSE_KsCheckDeriveInputs(
                    const wc_CryptoInfo* info,
                    const wc_HSE_KsDerivePlan_t* plan);
static int      wc_HSE_KsValidateDerive(
                    const wc_CryptoInfo* info, wc_HSE_KsDerivePlan_t* plan);
static uint32_t wc_HSE_KsExecDerive(
                    const wc_CryptoInfo* info,
                    const wc_HSE_KsDerivePlan_t* plan, int8_t channel,
                    int* erasePrk, int* eraseOkm);
static uint32_t wc_HSE_KsEraseScratch(
                    uint8_t mu, int8_t channel,
                    const wc_HSE_KsDerivePlan_t* plan, int erasePrk,
                    int eraseOkm);
static WC_NO_INLINE int wc_HSE_KsRunCopyCb(const wc_CryptoInfo* info);
static WC_NO_INLINE int wc_HSE_KsRunDeriveCb(const wc_CryptoInfo* info);
#endif /* WOLFSSL_S32K3_KDF */
#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_KEYSTORE && WOLFSSL_S32K3_KEYSTORE */

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_EXPORT_KEY) && \
    ((defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)) || \
     (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)))
static WC_NO_INLINE int wc_HSE_ExportKeyPrep(const wc_CryptoInfo* info,
    wc_hseKeyHandle_t* outHandle, uint8_t* outMu, void** heap);
#endif /* WOLF_CRYPTO_CB && EXPORT_KEY && (ECC || RSA) */

/* =============================================================================
 *  Shared Key-Slot Helpers (WC_HSE_LOCAL)
 * ===========================================================================*/

/* Decode either a 7-byte WOLF_PRIVATE_KEY_ID or a 4-byte wc_hseKeyHandle_t. */
int wc_HSE_KeyParseRef(const byte* ref, word32 refSz,
                       wc_hseKeyHandle_t* outHandle, uint8_t* outMu,
                       int* outHasMu)
{
    wc_hseKeyHandle_t handle;
    int hasMu;

    if (ref == NULL || outHandle == NULL || outMu == NULL) {
        return BAD_FUNC_ARG;
    }
    if (refSz == (word32)WC_HSE_ID_MIN_LEN &&
        ref[WC_HSE_ID_MU] >= (uint8_t)WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    if (refSz == (word32)WC_HSE_ID_MIN_LEN) {
        handle = WC_HSE_KEY_HANDLE(ref[WC_HSE_ID_CATALOG],
                                   ref[WC_HSE_ID_GROUP],
                                   ref[WC_HSE_ID_SLOT]);
        *outMu = ref[WC_HSE_ID_MU];
        hasMu = 1;
    }
    else if (refSz == (word32)sizeof(wc_hseKeyHandle_t)) {
        XMEMCPY(&handle, ref, sizeof(wc_hseKeyHandle_t));
        *outMu = WC_HSE_MU_DEFAULT;
        hasMu = 0;
    }
    else {
        return BAD_FUNC_ARG;
    }

    if (WC_HSE_IS_INVALID_KEY_HANDLE(handle)) {
        return BAD_FUNC_ARG;
    }
    if (outHasMu != NULL) {
        *outHasMu = hasMu;
    }
    *outHandle = handle;
    return 0;
}

int wc_HSE_KeyBindCtx(void** devCtx, wc_hseKeyHandle_t handle, void* heap)
{
    wc_HSE_Context_t* ctx = NULL;
    int               ret;

    if (devCtx == NULL) {
        return BAD_FUNC_ARG;
    }
    if (*devCtx != NULL) {
        ctx = (wc_HSE_Context_t*)(*devCtx);
        ctx->hseKeyCatalog = (uint8_t)WC_HSE_KEY_HANDLE_CATALOG(handle);
        ctx->hseKeyGroup   = (uint8_t)WC_HSE_KEY_HANDLE_GROUP(handle);
        ctx->hseKeySlot    = (uint8_t)WC_HSE_KEY_HANDLE_SLOT(handle);
        return 0;
    }
    ret = wc_hse_context_init_ext(&ctx,
                                  (uint8_t)WC_HSE_KEY_HANDLE_SLOT(handle),
                                  (uint8_t)WC_HSE_KEY_HANDLE_GROUP(handle),
                                  (uint8_t)WC_HSE_KEY_HANDLE_CATALOG(handle),
                                  heap);
    if (ret == 0) {
        *devCtx = ctx;
    }
    return ret;
}

void wc_HSE_KeySetupInfo(
    wc_hseKeyInfo_t* keyInfo, const uint8_t* parts[WC_HSE_IMPORT_KEY_PARTS],
    uint16_t lens[WC_HSE_IMPORT_KEY_PARTS], uint8_t keyType,
    uint16_t keyBitLen, uint16_t keyFlags, const uint8_t* pPriv,
    uint16_t privLen)
{
    XMEMSET(keyInfo, 0, sizeof(*keyInfo));
    keyInfo->keyType   = keyType;
    keyInfo->keyBitLen = keyBitLen;
    keyInfo->keyFlags  = keyFlags;

    parts[WC_HSE_IMPORT_KEY_PUB_IDX]  = NULL;
    parts[WC_HSE_IMPORT_KEY_EXP_IDX]  = NULL;
    parts[WC_HSE_IMPORT_KEY_PRIV_IDX] = pPriv;
    lens[WC_HSE_IMPORT_KEY_PUB_IDX]   = 0U;
    lens[WC_HSE_IMPORT_KEY_EXP_IDX]   = 0U;
    lens[WC_HSE_IMPORT_KEY_PRIV_IDX]  = privLen;
    return;
}

/* =============================================================================
 *  HSE Key Management HAL (EraseKey_ex, GetKeyInfo_ex)
 * ===========================================================================*/

uint32_t wc_HSE_EraseKey_ex(uint8_t muInstance, int8_t requestedCh,
                            uint32_t keyHandle, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint32_t response;

    if (wc_HSE_IsInitialized() == 0U ||
        WC_HSE_INVALID_MU_CH(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = WC_HSE_PREPARE_DESC(WC_HSE_SRV_ID_ERASE_KEY, muInstance,
                                 requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.eraseKeyReq.keyHandle       = keyHandle;
    srvDesc->hseSrv.eraseKeyReq.eraseKeyOptions = WC_HSE_ERASE_KEY_OPT_NONE;

    (void)wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                    (wc_hseSrvDescriptor_t*)srvDesc,
                                    &response);
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, NULL, 0U,
                                 heap);
    }
    else {
        wc_HSE_Cleanup_ex(srvDesc, heap);
    }
    return response;
}

uint32_t wc_HSE_GetKeyInfo_ex(uint8_t muInstance, int8_t requestedCh,
                              uint32_t keyHandle, wc_hseKeyInfo_t* pKeyInfo,
                              void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*         hseBuf;
    uint32_t         cleanSize = 0U;
    uint32_t         response = WC_HSE_SRV_RSP_GENERAL_ERROR;
    int              sendRet;

    if (pKeyInfo == NULL ||
        wc_HSE_BadMuCh(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = WC_HSE_PREPARE_DESC(WC_HSE_SRV_ID_GET_KEY_INFO,
                                 muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    hseBuf = wc_HSE_BounceAcquire(muInstance, requestedCh,
                                  (uint32_t)sizeof(wc_hseKeyInfo_t), heap,
                                  &cleanSize);
    if (hseBuf == NULL) {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.getKeyInfoReq.keyHandle = keyHandle;
    srvDesc->hseSrv.getKeyInfoReq.pKeyInfo  = WC_HSE_HOST_ADDR(hseBuf);

    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet == 0) {
        WC_HSE_CACHE_INVALIDATE(hseBuf, cleanSize);
        XMEMCPY(pKeyInfo, hseBuf, sizeof(*pKeyInfo));
    }
    wc_HSE_CleanupOrAbandon_ex(muInstance, requestedCh, srvDesc, hseBuf,
        WC_HSE_BOUNCE_ABANDON_SZ((uint32_t)sizeof(wc_hseKeyInfo_t)), heap,
        response);
    return response;
}

/* =============================================================================
 *  Generic Key Import & Export Engine (All Non-SHE Key Types)
 * ===========================================================================*/

uint32_t wc_HSE_ImportKey_ex(
    uint8_t muInstance, int8_t requestedCh, uint32_t keyHandle,
    const wc_hseKeyInfo_t* keyInfo,
    const uint8_t* const pKey[WC_HSE_IMPORT_KEY_PARTS],
    const uint16_t keyLen[WC_HSE_IMPORT_KEY_PARTS],
    int dmaMode, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    uint8_t*       part;
    uint32_t       padded;
    const void*    userBuf = NULL;
    uint32_t       ownedSz = 0U;
    uint32_t       response = WC_HSE_SRV_RSP_GENERAL_ERROR;
    uint32_t       i;
    int            canZc = 1;
    int            dmaPath;

    if (keyInfo == NULL || pKey == NULL || keyLen == NULL ||
        WC_HSE_IS_INVALID_KEY_HANDLE(keyHandle) ||
        wc_HSE_BadMuCh(muInstance, requestedCh) ||
        wc_HSE_IsChannelQuarantined(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    /* Three uint16_t lengths fit in ownedSz, including the key metadata.
     * Validate all nonempty parts before staging or erasing anything. */
    for (i = 0U; i < WC_HSE_IMPORT_KEY_PARTS; i++) {
        if (keyLen[i] == 0U) {
            continue;
        }
        if (pKey[i] == NULL) {
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
        ownedSz += keyLen[i];
#ifdef WC_HSE_ZERO_COPY_ENABLED
        if (canZc && !wc_HSE_CanDmaIn(pKey[i], keyLen[i])) {
            canZc = 0;
        }
#endif
    }
    if (ownedSz == 0U) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    dmaPath = wc_HSE_KeySelectDmaPath(canZc, dmaMode);
    if (dmaPath < 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#else
    (void)canZc;
    (void)dmaMode;
    dmaPath = WC_HSE_DMA_PATH_BOUNCE;
#endif

    if (WC_HSE_KEY_IS_NATIVE(dmaPath)) {
        ownedSz = (uint32_t)sizeof(*keyInfo);
        hseBuf = wc_HSE_BounceAcquire(muInstance, requestedCh, ownedSz,
                                       heap, &padded);
        ownedSz = WC_HSE_BOUNCE_ABANDON_SZ(ownedSz);
    }
#ifndef WC_HSE_NO_ALLOC
    else {
        ownedSz += (uint32_t)sizeof(*keyInfo);
        hseBuf = (uint8_t*)wc_HSE_DmaAlloc(ownedSz, heap, &padded);
    }
#endif
    if (hseBuf == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    XMEMCPY(hseBuf, keyInfo, sizeof(*keyInfo));
    part = hseBuf + sizeof(*keyInfo);
    for (i = 0U; i < WC_HSE_IMPORT_KEY_PARTS; i++) {
        if (keyLen[i] == 0U) {
            continue;
        }
        if (WC_HSE_KEY_IS_NATIVE(dmaPath)) {
            wc_HSE_CleanRange(pKey[i], keyLen[i]);
            if (userBuf == NULL) {
                userBuf = pKey[i];
            }
        }
        else {
            XMEMCPY(part, pKey[i], keyLen[i]);
            part += keyLen[i];
        }
    }
    wc_HSE_CleanRange(hseBuf, padded);

    /* The target may be empty. Only a timeout prevents the following
     * import. Keep the staged data private until the erase has completed. */
    srvDesc = WC_HSE_PREPARE_DESC(WC_HSE_SRV_ID_ERASE_KEY,
                                  muInstance, requestedCh, heap);
    if (srvDesc != NULL) {
        srvDesc->hseSrv.eraseKeyReq.keyHandle = keyHandle;
        srvDesc->hseSrv.eraseKeyReq.eraseKeyOptions = WC_HSE_ERASE_KEY_OPT_NONE;
        (void)wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
        if (response == WC_HSE_SRV_RSP_TIMEOUT) {
            wc_HSE_AbandonChannelUser_ex(muInstance, requestedCh, srvDesc,
                NULL, 0U, heap, NULL, NULL, 0U);
            WC_HSE_BUFFER_CLEANUP_EX(hseBuf, ownedSz, heap);
            return response;
        }
        wc_HSE_Cleanup_ex(srvDesc, heap);
    }

    srvDesc = WC_HSE_PREPARE_DESC(WC_HSE_SRV_ID_IMPORT_KEY, muInstance,
                                 requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, ownedSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.importKeyReq.targetKeyHandle = keyHandle;
    srvDesc->hseSrv.importKeyReq.pKeyInfo        = WC_HSE_HOST_ADDR(hseBuf);
    srvDesc->hseSrv.importKeyReq.cipher.cipherKeyHandle =
        WC_HSE_INVALID_KEY_HANDLE;
    srvDesc->hseSrv.importKeyReq.keyContainer.authKeyHandle =
        WC_HSE_INVALID_KEY_HANDLE;
    if (keyInfo->keyType == WC_HSE_KEY_TYPE_ECC_PAIR ||
        keyInfo->keyType == WC_HSE_KEY_TYPE_ECC_PUB) {
        srvDesc->hseSrv.importKeyReq.keyFormat.eccKeyFormat =
            WC_HSE_KEY_FORMAT_ECC_PUB_RAW;
    }
    part = hseBuf + sizeof(*keyInfo);
    for (i = 0U; i < WC_HSE_IMPORT_KEY_PARTS; i++) {
        if (keyLen[i] > 0U) {
            const uint8_t* key = pKey[i];
            if (!WC_HSE_KEY_IS_NATIVE(dmaPath)) {
                key = part;
                part += keyLen[i];
            }
            srvDesc->hseSrv.importKeyReq.pKey[i] = WC_HSE_HOST_ADDR(key);
            srvDesc->hseSrv.importKeyReq.keyLen[i] = keyLen[i];
        }
    }

    (void)wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                    (wc_hseSrvDescriptor_t*)srvDesc,
                                    &response);
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannelUser_ex(muInstance, requestedCh, srvDesc, hseBuf,
                                     ownedSz, heap, userBuf, NULL, 0U);
#ifdef WC_HSE_ZERO_COPY_ENABLED
        if (dmaPath == WC_HSE_DMA_PATH_NATIVE) {
            for (i = 0U; i < WC_HSE_IMPORT_KEY_PARTS; i++) {
                if (keyLen[i] > 0U) {
                    wc_HSE_AbandonAddUser(muInstance, requestedCh, pKey[i]);
                }
            }
        }
#endif
    }
    else {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, ownedSz, heap);
    }
    return response;
}

#if defined(WOLFSSL_S32K3_CMAC) || defined(WOLFSSL_S32K3_AES)
#if defined(WC_HSE_PUBLIC) || defined(WOLFSSL_S32K3_CMAC)
uint32_t wc_HSE_ImportAesKey_Run(wc_HSE_Context_t* hseCtx,
    uint8_t muInstance, int8_t requestedCh, const uint8_t* pKey,
    uint32_t keyLen, uint16_t keyFlags, int dmaMode, void* heap)
{
    wc_hseKeyInfo_t keyInfo;
    const uint8_t*  parts[WC_HSE_IMPORT_KEY_PARTS];
    uint16_t        lens[WC_HSE_IMPORT_KEY_PARTS];

    if (hseCtx == NULL || pKey == NULL || !WC_HSE_AES_VALID_KEY_SZ(keyLen)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_KeySetupInfo(&keyInfo, parts, lens, WC_HSE_KEY_TYPE_AES,
                        (uint16_t)(keyLen * WC_HSE_BITS_PER_BYTE), keyFlags,
                        pKey, (uint16_t)keyLen);
    return wc_HSE_ImportKey_ex(muInstance, requestedCh,
                               wc_hse_context_get_keyhandle(hseCtx),
                               &keyInfo, parts, lens, dmaMode, heap);
}
#endif
#endif

#if !defined(WC_HSE_NO_ALLOC) && \
    (defined(WOLFSSL_S32K3_ECC) || \
     (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)))
/* Only ECC public coordinates and RSA modulus/exponent are exported.
 * A non-NULL native destination is an ECC public output. All other
 * outputs follow the metadata in one isolated allocation. */
uint32_t wc_HSE_ExportKey_ex(uint8_t mu, int8_t ch, uint32_t handle,
    uint16_t pubCap, uint16_t expCap, uint8_t* native,
    wc_HSE_PublicExport_t** result, void* heap)
{
    volatile wc_hseSrvDescriptor_t* desc;
    wc_HSE_PublicExport_t* data;
    uint8_t* pub = native;
    uint32_t size = sizeof(*data);
    uint32_t padded;
    uint32_t rsp = WC_HSE_SRV_RSP_GENERAL_ERROR;
    int ret;

    if (wc_HSE_BadMuCh(mu, ch) || handle == WC_HSE_INVALID_KEY_HANDLE ||
        pubCap == 0U || result == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (native == NULL) {
        size += (uint32_t)pubCap + expCap;
    }
    else {
#ifdef WC_HSE_ZERO_COPY_ENABLED
        if (expCap != 0U || !wc_HSE_CanDma(native, pubCap)) {
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
#else
        return WC_HSE_SRV_RSP_INVALID_PARAM;
#endif
    }
    desc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_EXPORT_KEY, mu, ch, heap);
    if (desc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    data = (wc_HSE_PublicExport_t*)wc_HSE_DmaAlloc(size, heap, &padded);
    if (data == NULL) {
        wc_HSE_Cleanup_ex(desc, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    data->pubLen = pubCap;
    data->expLen = expCap;
    if (native == NULL) {
        pub = (uint8_t*)(data + 1);
    }
    else {
        WC_HSE_CACHE_CLEAN(native, pubCap);
    }
    WC_HSE_CACHE_CLEAN(data, padded);
    desc->hseSrv.exportKeyReq.targetKeyHandle = handle;
    desc->hseSrv.exportKeyReq.pKeyInfo = WC_HSE_HOST_ADDR(&data->info);
    desc->hseSrv.exportKeyReq.cipher.cipherKeyHandle =
        WC_HSE_INVALID_KEY_HANDLE;
    desc->hseSrv.exportKeyReq.keyContainer.authKeyHandle =
        WC_HSE_INVALID_KEY_HANDLE;
    desc->hseSrv.exportKeyReq.pKey[WC_HSE_IMPORT_KEY_PUB_IDX] =
        WC_HSE_HOST_ADDR(pub);
    desc->hseSrv.exportKeyReq.pKeyLen[WC_HSE_IMPORT_KEY_PUB_IDX] =
        WC_HSE_HOST_ADDR(&data->pubLen);
    if (expCap == 0U) {
        desc->hseSrv.exportKeyReq.keyFormat.eccKeyFormat =
            WC_HSE_KEY_FORMAT_ECC_PUB_RAW;
    }
    else {
        desc->hseSrv.exportKeyReq.pKey[WC_HSE_IMPORT_KEY_EXP_IDX] =
            WC_HSE_HOST_ADDR(pub + pubCap);
        desc->hseSrv.exportKeyReq.pKeyLen[WC_HSE_IMPORT_KEY_EXP_IDX] =
            WC_HSE_HOST_ADDR(&data->expLen);
    }
    ret = wc_HSE_SendServiceRequest(mu, ch, (wc_hseSrvDescriptor_t*)desc,
                                    &rsp);
    if (rsp == WC_HSE_SRV_RSP_TIMEOUT) {
        uint32_t wipeLen = 0U;

        if (native != NULL) {
            wipeLen = pubCap;
        }
        wc_HSE_AbandonChannelUser_ex(mu, ch, desc, (uint8_t*)data, size,
                                     heap, native, native, wipeLen);
        return rsp;
    }
    wc_HSE_Cleanup_ex(desc, heap);
    if (ret == 0) {
        WC_HSE_CACHE_INVALIDATE(data, padded);
        if (native != NULL) {
            WC_HSE_CACHE_INVALIDATE(native, pubCap);
        }
        if (data->pubLen != 0U && data->pubLen <= pubCap &&
            (expCap == 0U || (data->expLen != 0U && data->expLen <= expCap))) {
            *result = data;
            return WC_HSE_SRV_RSP_OK;
        }
        rsp = WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (native != NULL) {
        wc_HSE_WipeDmaOutput(native, pubCap);
    }
#endif
    WC_HSE_BUFFER_CLEANUP_EX(data, size, heap);
    return rsp;
}
#endif /* !WC_HSE_NO_ALLOC && (ECC || RSA) */
/* =============================================================================
 *  CryptoCB SetKey & ExportKey Entry Points
 * ===========================================================================*/

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SETKEY) && \
    (defined(WOLFSSL_S32K3_AES) || \
     (defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)) || \
     (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)))
#ifdef WOLFSSL_S32K3_AES
static WC_NO_INLINE int wc_HSE_SetAesKeyCb(wc_CryptoInfo* info)
{
    wc_hseKeyHandle_t handle;
    byte*             id = NULL;
    void**            devCtx = NULL;
    void*             heap = NULL;
    word32            idLen = 0U;
    uint8_t           mu = WC_HSE_MU_DEFAULT;
    int               skipImport;
    int               ret;

    WC_HSE_SETKEY_OBJ_FIELDS(Aes, info->setkey.obj,
                             id, idLen, devCtx, heap);
    if (idLen == 0U) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (idLen != WC_HSE_ID_MIN_LEN ||
        wc_HSE_KeyParseRef(id, idLen, &handle, &mu, NULL) != 0) {
        return BAD_FUNC_ARG;
    }

    skipImport = (id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) != 0;
    if (info->setkey.type == WC_SETKEY_AES && skipImport &&
        !WC_HSE_AES_VALID_KEY_SZ(info->setkey.keySz)) {
        return BAD_FUNC_ARG;
    }
    id[WC_HSE_ID_CTRL] &= (byte)~WC_HSE_CTRL_SW_KEY;
#ifdef HAVE_AESGCM
    if (info->setkey.type == WC_SETKEY_AES) {
        wc_ForceZero(((Aes*)info->setkey.obj)->gcm.H,
                     sizeof(((Aes*)info->setkey.obj)->gcm.H));
    }
#endif
    ret = wc_HSE_KeyBindCtx(devCtx, handle, heap);
    if (ret != 0) {
        return ret;
    }
    if (skipImport) {
        return 0;
    }

    ret = wc_HSE_ResolveAndImport(mu, handle, WC_HSE_KEY_TYPE_AES,
                                  wc_HSE_IdGetFlags(id),
                                  (const byte*)info->setkey.key,
                                  info->setkey.keySz, heap);
    if (ret != 0) {
        wc_hse_context_free_ext((wc_HSE_Context_t*)*devCtx, heap);
        *devCtx = NULL;
        return ret;
    }
    id[WC_HSE_ID_CTRL] |= WC_HSE_CTRL_SW_KEY;
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

int wc_S32K3_CryptoCb_SetKey(int devId, wc_CryptoInfo* info)
{
    (void)devId;
    if (info == NULL || info->setkey.obj == NULL) {
        return BAD_FUNC_ARG;
    }

    switch (info->setkey.type) {
#ifdef WOLFSSL_S32K3_AES
        case WC_SETKEY_AES:
            return wc_HSE_SetAesKeyCb(info);
#endif
#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)
        case WC_SETKEY_ECC_PRIV:
        case WC_SETKEY_ECC_PUB:
            return wc_s32k3_ecc_setkey((ecc_key*)info->setkey.obj,
                (ecc_key*)info->setkey.key, WC_HSE_SETKEY_FROM_ID |
                WC_HSE_SETKEY_FLAGS(info->setkey.type == WC_SETKEY_ECC_PRIV,
                    0),
                WC_HSE_MU_DEFAULT);
#endif
#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
#ifndef WOLFSSL_RSA_PUBLIC_ONLY
        case WC_SETKEY_RSA_PRIV:
            return wc_s32k3_rsa_setkey((RsaKey*)info->setkey.obj,
                (RsaKey*)info->setkey.key,
                WC_HSE_SETKEY_FROM_ID | WC_HSE_SETKEY_PRIVATE,
                WC_HSE_MU_DEFAULT);
#endif
        case WC_SETKEY_RSA_PUB:
            return wc_s32k3_rsa_setkey((RsaKey*)info->setkey.obj,
                (RsaKey*)info->setkey.key, WC_HSE_SETKEY_FROM_ID,
                WC_HSE_MU_DEFAULT);
#endif
        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
}
#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_SETKEY && (AES || ECC || RSA) */

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_EXPORT_KEY) && \
    ((defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)) || \
     (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)))
int wc_S32K3_CryptoCb_ExportKey(wc_CryptoInfo* info)
{
    wc_hseKeyHandle_t handle = WC_HSE_INVALID_KEY_HANDLE;
    uint8_t mu = WC_HSE_MU_DEFAULT;
    int8_t channel;
    int ret;
    void* heap = NULL;
    void* out;
    uint32_t rsp = WC_HSE_SRV_RSP_NOT_SUPPORTED;

    if (info == NULL) {
        return BAD_FUNC_ARG;
    }
    out = info->export_key.out;
    ret = wc_HSE_ExportKeyPrep(info, &handle, &mu, &heap);
    if (ret != 0) {
        return ret;
    }
    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return ret;
    }
#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)
    if (info->export_key.type == WC_PK_TYPE_ECDSA_SIGN) {
        rsp = wc_HSE_ExportEccPub_Run(mu, channel, handle, (ecc_key*)out,
            NULL, heap);
    }
#endif
#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
    if (info->export_key.type == WC_PK_TYPE_RSA) {
        rsp = wc_HSE_ExportRsaPub_Run(mu, channel, handle, (RsaKey*)out,
            NULL, heap);
    }
#endif
    wc_MU_ReleaseChannel(mu, channel);
    return wc_HSE_MapRsp(rsp);
}
#endif /* WOLF_CRYPTO_CB && EXPORT_KEY && (ECC || RSA) */

/* =============================================================================
 *  CryptoCB KeyStore Entry Point & Handlers
 * ===========================================================================*/

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_KEYSTORE) && \
    defined(WOLFSSL_S32K3_KEYSTORE)
int wc_S32K3_CryptoCb_KeyStore(wc_CryptoInfo* info)
{
    if (info == NULL || info->algo_type != WC_ALGO_TYPE_KEYSTORE) {
        return BAD_FUNC_ARG;
    }

    switch (info->keystore.type) {
#if defined(WOLFSSL_S32K3_AES) || \
    defined(WOLFSSL_S32K3_KDF)
        case WC_KEYSTORE_IMPORT_PLAIN:
            return wc_HSE_KsRunImportPlainCb(info);
#endif
#ifdef WOLFSSL_S32K3_KDF
        case WC_KEYSTORE_DERIVE:
        case WC_KEYSTORE_DERIVE_KDF:
            return wc_HSE_KsRunDeriveCb(info);
        case WC_KEYSTORE_COPY:
            return wc_HSE_KsRunCopyCb(info);
#endif
        case WC_KEYSTORE_DELETE:
            return wc_HSE_KsRunDeleteCb(info);
        case WC_KEYSTORE_GET_INFO:
            return wc_HSE_KsRunGetInfoCb(info);
        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
}

#ifdef WOLFSSL_S32K3_KDF
static int wc_HSE_KsValidTargetSz(uint8_t hseKeyType, word32 keySz)
{
    if (hseKeyType == WC_HSE_KEY_TYPE_AES) {
        return (keySz == WC_HSE_KS_AES_128_SZ ||
                keySz == WC_HSE_KS_AES_192_SZ ||
                keySz == WC_HSE_KS_AES_256_SZ);
    }
    return (keySz >= WC_HSE_KS_MIN_KEY_LEN &&
            keySz <= WC_HSE_KS_MAX_KEY_LEN);
}
#endif

#if defined(WOLFSSL_S32K3_AES) || \
    defined(WOLFSSL_S32K3_KDF)
static WC_NO_INLINE int wc_HSE_KsRunImportPlainCb(const wc_CryptoInfo* info)
{
    wc_hseKeyHandle_t handle;
    uint8_t           mu = WC_HSE_MU_DEFAULT;
    uint8_t           hseKeyType;
    word32            attrs = info->keystore.op.importPlain.attrs;
    uint16_t          keyFlags = 0U;
    uint16_t          defaultUsage = 0U;
    uint16_t          usageMask = WC_HSE_KF_USAGE_ENCRYPT |
                                  WC_HSE_KF_USAGE_DECRYPT |
                                  WC_HSE_KF_USAGE_SIGN |
                                  WC_HSE_KF_USAGE_VERIFY |
                                  WC_HSE_KF_USAGE_EXCHANGE |
                                  WC_HSE_KF_USAGE_DERIVE;

    if (wc_HSE_KeyParseRef(info->keystore.op.importPlain.keyRef,
                           info->keystore.op.importPlain.keyRefSz,
                           &handle, &mu, NULL) != 0) {
        return BAD_FUNC_ARG;
    }

    switch (info->keystore.op.importPlain.keyType) {
#ifdef WOLFSSL_S32K3_AES
        case WC_KEYSTORE_KEY_AES:
            hseKeyType = WC_HSE_KEY_TYPE_AES;
            defaultUsage = WC_HSE_KF_USAGE_ENCRYPT | WC_HSE_KF_USAGE_DECRYPT;
            break;
        case WC_KEYSTORE_KEY_CMAC:
            hseKeyType = WC_HSE_KEY_TYPE_AES;
            defaultUsage = WC_HSE_KF_USAGE_SIGN | WC_HSE_KF_USAGE_VERIFY;
            break;
#endif
#ifdef WOLFSSL_S32K3_KDF
        case WC_KEYSTORE_KEY_HMAC:
            hseKeyType = WC_HSE_KEY_TYPE_HMAC;
            defaultUsage = WC_HSE_KF_USAGE_SIGN | WC_HSE_KF_USAGE_VERIFY;
            break;
        case WC_KEYSTORE_KEY_DERIVE:
            hseKeyType = WC_HSE_KEY_TYPE_HMAC;
            defaultUsage = WC_HSE_KF_USAGE_DERIVE;
            break;
#endif
        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    if ((attrs & ~(word32)WC_HSE_KS_SUPPORTED_ATTRS) != 0U ||
        (info->keystore.op.importPlain.keyType != WC_KEYSTORE_KEY_AES &&
         (attrs & (WC_KEYSTORE_ATTR_ENCRYPT |
                   WC_KEYSTORE_ATTR_DECRYPT)) != 0U)) {
        return BAD_FUNC_ARG;
    }
    if ((attrs & WC_KEYSTORE_ATTR_PERSISTENT) != 0U &&
        WC_HSE_KEY_HANDLE_CATALOG(handle) != WC_HSE_KEY_CATALOG_ID_NVM) {
        return BAD_FUNC_ARG;
    }
    /* Union 7-byte HSE keyRef flags (bytes 4..5) with generic KeyStore attrs;
     * fall back to per-type default usage only when no usage bit is supplied. */
    if (info->keystore.op.importPlain.keyRefSz == (word32)WC_HSE_ID_MIN_LEN) {
        keyFlags = wc_HSE_IdGetFlags(info->keystore.op.importPlain.keyRef);
    }
    if ((attrs & WC_KEYSTORE_ATTR_ENCRYPT) != 0U) {
        keyFlags |= WC_HSE_KF_USAGE_ENCRYPT;
    }
    if ((attrs & WC_KEYSTORE_ATTR_DECRYPT) != 0U) {
        keyFlags |= WC_HSE_KF_USAGE_DECRYPT;
    }
    if ((keyFlags & usageMask) == 0U) {
        keyFlags |= defaultUsage;
    }
    if ((attrs & WC_KEYSTORE_ATTR_EXPORTABLE) != 0U) {
        keyFlags |= WC_HSE_KF_ACCESS_EXPORTABLE;
    }

    return wc_HSE_ResolveAndImport(mu, handle, hseKeyType, keyFlags,
                                   info->keystore.op.importPlain.key,
                                   info->keystore.op.importPlain.keySz, NULL);
}
#endif /* WOLFSSL_S32K3_AES || WOLFSSL_S32K3_KDF */

static WC_NO_INLINE int wc_HSE_KsRunDeleteCb(const wc_CryptoInfo* info)
{
    wc_hseKeyHandle_t handle;
    uint8_t           mu = WC_HSE_MU_DEFAULT;
    int8_t            channel;
    int               ret;
    uint32_t          rsp;

    if (wc_HSE_KeyParseRef(info->keystore.op.deleteKey.keyRef,
                           info->keystore.op.deleteKey.keyRefSz,
                           &handle, &mu, NULL) != 0) {
        return BAD_FUNC_ARG;
    }
    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return ret;
    }
    rsp = wc_HSE_EraseKey_ex(mu, channel, handle, NULL);
    wc_MU_ReleaseChannel(mu, channel);
    return wc_HSE_MapRsp(rsp);
}

static word32 wc_HSE_KsMapKeyType(const wc_hseKeyInfo_t* keyInfo)
{
    switch (keyInfo->keyType) {
        case WC_HSE_KEY_TYPE_AES:
            if ((keyInfo->keyFlags &
                 (WC_HSE_KF_USAGE_SIGN | WC_HSE_KF_USAGE_VERIFY)) != 0U &&
                (keyInfo->keyFlags &
                 (WC_HSE_KF_USAGE_ENCRYPT | WC_HSE_KF_USAGE_DECRYPT)) == 0U) {
                return WC_KEYSTORE_KEY_CMAC;
            }
            return WC_KEYSTORE_KEY_AES;
        case WC_HSE_KEY_TYPE_HMAC:
            if ((keyInfo->keyFlags & WC_HSE_KF_USAGE_DERIVE) != 0U) {
                return WC_KEYSTORE_KEY_DERIVE;
            }
            return WC_KEYSTORE_KEY_HMAC;
        case WC_HSE_KEY_TYPE_SHARED_SECRET:
            return WC_KEYSTORE_KEY_DERIVE;
#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)
        case WC_HSE_KEY_TYPE_ECC_PAIR:
        case WC_HSE_KEY_TYPE_ECC_PUB:
            if ((keyInfo->keyFlags &
                 (WC_HSE_KF_USAGE_SIGN | WC_HSE_KF_USAGE_VERIFY)) != 0U) {
                return WC_KEYSTORE_KEY_ECC_SIGN;
            }
            if ((keyInfo->keyFlags & WC_HSE_KF_USAGE_EXCHANGE) != 0U) {
                return WC_KEYSTORE_KEY_ECC_DH;
            }
            return WC_KEYSTORE_KEY_NONE;
#endif
#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
        case WC_HSE_KEY_TYPE_RSA_PAIR:
        case WC_HSE_KEY_TYPE_RSA_PUB:
            if ((keyInfo->keyFlags &
                 (WC_HSE_KF_USAGE_SIGN | WC_HSE_KF_USAGE_VERIFY)) != 0U) {
                return WC_KEYSTORE_KEY_RSA_SIGN;
            }
            if ((keyInfo->keyFlags &
                 (WC_HSE_KF_USAGE_ENCRYPT | WC_HSE_KF_USAGE_DECRYPT)) != 0U) {
                return WC_KEYSTORE_KEY_RSA_ENC;
            }
            return WC_KEYSTORE_KEY_NONE;
#endif
        default:
            return WC_KEYSTORE_KEY_NONE;
    }
}

static WC_NO_INLINE int wc_HSE_KsRunGetInfoCb(const wc_CryptoInfo* info)
{
    wc_hseKeyHandle_t handle;
    wc_hseKeyInfo_t   keyInfo;
    uint8_t           mu = WC_HSE_MU_DEFAULT;
    word32            wcAttrs = 0U;
    word32            wcType;
    int8_t            channel;
    int               ret;
    uint32_t          rsp;

    if (info->keystore.op.getInfo.keyType != NULL) {
        *info->keystore.op.getInfo.keyType = WC_KEYSTORE_KEY_NONE;
    }
    if (info->keystore.op.getInfo.keyBits != NULL) {
        *info->keystore.op.getInfo.keyBits = 0U;
    }
    if (info->keystore.op.getInfo.attrs != NULL) {
        *info->keystore.op.getInfo.attrs = 0U;
    }

    if (wc_HSE_KeyParseRef(info->keystore.op.getInfo.keyRef,
                           info->keystore.op.getInfo.keyRefSz,
                           &handle, &mu, NULL) != 0) {
        return BAD_FUNC_ARG;
    }
    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return ret;
    }
    XMEMSET(&keyInfo, 0, sizeof(keyInfo));
    rsp = wc_HSE_GetKeyInfo_ex(mu, channel, handle, &keyInfo, NULL);
    wc_MU_ReleaseChannel(mu, channel);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return wc_HSE_MapRsp(rsp);
    }

    wcType = wc_HSE_KsMapKeyType(&keyInfo);
    if ((keyInfo.keyFlags & WC_HSE_KF_ACCESS_EXPORTABLE) != 0U) {
        wcAttrs |= WC_KEYSTORE_ATTR_EXPORTABLE;
    }
    if (WC_HSE_KEY_HANDLE_CATALOG(handle) == WC_HSE_KEY_CATALOG_ID_NVM) {
        wcAttrs |= WC_KEYSTORE_ATTR_PERSISTENT;
    }
    if ((keyInfo.keyFlags & WC_HSE_KF_USAGE_ENCRYPT) != 0U) {
        wcAttrs |= WC_KEYSTORE_ATTR_ENCRYPT;
    }
    if ((keyInfo.keyFlags & WC_HSE_KF_USAGE_DECRYPT) != 0U) {
        wcAttrs |= WC_KEYSTORE_ATTR_DECRYPT;
    }

    if (info->keystore.op.getInfo.keyType != NULL) {
        *info->keystore.op.getInfo.keyType = wcType;
    }
    if (info->keystore.op.getInfo.keyBits != NULL) {
        *info->keystore.op.getInfo.keyBits = (word32)keyInfo.keyBitLen;
    }
    if (info->keystore.op.getInfo.attrs != NULL) {
        *info->keystore.op.getInfo.attrs = wcAttrs;
    }
    return 0;
}

#ifdef WOLFSSL_S32K3_KDF
static int wc_HSE_KsParseKeyPair(const byte* srcRef, word32 srcRefSz,
                                 const byte* dstRef, word32 dstRefSz,
                                 wc_hseKeyHandle_t* outSrc,
                                 wc_hseKeyHandle_t* outDst, uint8_t* outMu)
{
    uint8_t srcMu = WC_HSE_MU_DEFAULT;
    uint8_t dstMu = WC_HSE_MU_DEFAULT;

    if (wc_HSE_KeyParseRef(srcRef, srcRefSz, outSrc, &srcMu, NULL) != 0 ||
        wc_HSE_KeyParseRef(dstRef, dstRefSz, outDst, &dstMu, NULL) != 0) {
        return BAD_FUNC_ARG;
    }
    if (srcMu != dstMu) {
        return BAD_FUNC_ARG;
    }
    *outMu = srcMu;
    return 0;
}

static int wc_HSE_KsIsSupportedKdf(word32 kdfType)
{
    switch (kdfType) {
        case WC_KDF_TYPE_HKDF_EXTRACT:
        case WC_KDF_TYPE_HKDF_EXPAND:
        case WC_KDF_TYPE_HKDF:
        case WC_KDF_TYPE_ONESTEP_HASH:
            return 1;
        default:
            return 0;
    }
}

static int wc_HSE_KsMapHashType(int wcHashType, uint8_t* outHseHash,
                                word32* outDigestSz)
{
    switch (wcHashType) {
        case WC_HASH_TYPE_SHA224:
            *outHseHash = WC_HSE_KDF_SHA2_224;
            *outDigestSz = WC_HSE_KS_SHA224_SZ;
            return 0;
        case WC_HASH_TYPE_NONE:
        case WC_HASH_TYPE_SHA256:
            *outHseHash = WC_HSE_KDF_SHA2_256;
            *outDigestSz = WC_HSE_KS_SHA256_SZ;
            return 0;
        case WC_HASH_TYPE_SHA384:
            *outHseHash = WC_HSE_KDF_SHA2_384;
            *outDigestSz = WC_HSE_KS_SHA384_SZ;
            return 0;
        case WC_HASH_TYPE_SHA512:
            *outHseHash = WC_HSE_KDF_SHA2_512;
            *outDigestSz = WC_HSE_KS_SHA512_SZ;
            return 0;
        default:
            return BAD_FUNC_ARG;
    }
}

static int wc_HSE_KsMapKeyTypeAndFlags(word32 wcKeyType, word32 wcAttrs,
                                       const byte* dstRef, word32 dstRefSz,
                                       uint8_t* outHseKeyType,
                                       uint16_t* outHseFlags)
{
    uint16_t flags = 0U;
    uint16_t defaultUsage = 0U;
    uint16_t usageMask = WC_HSE_KF_USAGE_ENCRYPT |
                         WC_HSE_KF_USAGE_DECRYPT |
                         WC_HSE_KF_USAGE_SIGN |
                         WC_HSE_KF_USAGE_VERIFY |
                         WC_HSE_KF_USAGE_EXCHANGE |
                         WC_HSE_KF_USAGE_DERIVE;

    if ((wcAttrs & ~(word32)WC_HSE_KS_SUPPORTED_ATTRS) != 0U ||
        (wcKeyType != WC_KEYSTORE_KEY_AES &&
         (wcAttrs & (WC_KEYSTORE_ATTR_ENCRYPT |
                     WC_KEYSTORE_ATTR_DECRYPT)) != 0U)) {
        return BAD_FUNC_ARG;
    }

    switch (wcKeyType) {
        case WC_KEYSTORE_KEY_AES:
            *outHseKeyType = WC_HSE_KEY_TYPE_AES;
            defaultUsage = WC_HSE_KF_USAGE_ENCRYPT | WC_HSE_KF_USAGE_DECRYPT;
            break;
        case WC_KEYSTORE_KEY_CMAC:
            *outHseKeyType = WC_HSE_KEY_TYPE_AES;
            defaultUsage = WC_HSE_KF_USAGE_SIGN | WC_HSE_KF_USAGE_VERIFY;
            break;
        case WC_KEYSTORE_KEY_HMAC:
            *outHseKeyType = WC_HSE_KEY_TYPE_HMAC;
            defaultUsage = WC_HSE_KF_USAGE_SIGN | WC_HSE_KF_USAGE_VERIFY;
            break;
        case WC_KEYSTORE_KEY_DERIVE:
            *outHseKeyType = WC_HSE_KEY_TYPE_SHARED_SECRET;
            defaultUsage = WC_HSE_KF_USAGE_DERIVE;
            break;
        default:
            return BAD_FUNC_ARG;
    }

    /* Union 7-byte HSE destination keyRef flags (bytes 4..5) with generic
     * KeyStore attrs; fall back to per-type default usage only when no usage
     * bit is supplied (matching ImportPlain). */
    if (dstRef != NULL && dstRefSz == (word32)WC_HSE_ID_MIN_LEN) {
        flags = wc_HSE_IdGetFlags(dstRef);
    }
    if ((wcAttrs & WC_KEYSTORE_ATTR_ENCRYPT) != 0U) {
        flags |= WC_HSE_KF_USAGE_ENCRYPT;
    }
    if ((wcAttrs & WC_KEYSTORE_ATTR_DECRYPT) != 0U) {
        flags |= WC_HSE_KF_USAGE_DECRYPT;
    }
    if ((flags & usageMask) == 0U) {
        flags |= defaultUsage;
    }
    if ((wcAttrs & WC_KEYSTORE_ATTR_EXPORTABLE) != 0U) {
        flags |= WC_HSE_KF_ACCESS_EXPORTABLE;
    }

    *outHseFlags = flags;
    return 0;
}

static void wc_HSE_KsResolveScratch(const void* ctx,
                                    wc_hseKeyHandle_t* outPrk,
                                    wc_hseKeyHandle_t* outOkm)
{
    if (ctx != NULL) {
        const wc_HSE_KdfCtx_t* kctx = (const wc_HSE_KdfCtx_t*)ctx;
        *outPrk = kctx->prkScratchHandle;
        *outOkm = kctx->okmScratchHandle;
    }
    else {
        *outPrk = WC_HSE_KDF_SCRATCH_PRK_HANDLE;
        *outOkm = WC_HSE_KDF_SCRATCH_OKM_HANDLE;
    }
    return;
}

static int wc_HSE_KsCheckDeriveInputs(const wc_CryptoInfo* info,
                                      const wc_HSE_KsDerivePlan_t* plan)
{
    const byte* salt = info->keystore.op.derive.salt;
    word32      saltSz = info->keystore.op.derive.saltSz;
    const byte* deriv = info->keystore.op.derive.deriv;
    word32      derivSz = info->keystore.op.derive.derivSz;

    if ((salt == NULL && saltSz > 0U) || (deriv == NULL && derivSz > 0U)) {
        return BAD_FUNC_ARG;
    }
    switch (plan->kdfType) {
        case WC_KDF_TYPE_HKDF_EXTRACT:
            if (plan->needCopy || derivSz > 0U) {
                return BAD_FUNC_ARG;
            }
            return 0;
        case WC_KDF_TYPE_HKDF:
            if (derivSz > WC_HSE_KDF_MAX_INFO_LEN ||
                WC_HSE_IS_NON_RAM_HANDLE(plan->prkScratch) ||
                plan->prkScratch == plan->srcHandle ||
                plan->prkScratch == plan->dstHandle ||
                plan->prkScratch == plan->deriveDst) {
                return BAD_FUNC_ARG;
            }
            return 0;
        default:
            if (saltSz > 0U || derivSz > WC_HSE_KDF_MAX_INFO_LEN) {
                return BAD_FUNC_ARG;
            }
            return 0;
    }
}

static int wc_HSE_KsValidateDerive(const wc_CryptoInfo* info,
                                   wc_HSE_KsDerivePlan_t* plan)
{
    word32 hashDigestSz = 0U;

    XMEMSET(plan, 0, sizeof(*plan));
    plan->kdfType = info->keystore.op.derive.kdfType;
    if (!wc_HSE_KsIsSupportedKdf(plan->kdfType)) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (wc_HSE_KsParseKeyPair(info->keystore.op.derive.srcKeyRef,
                              info->keystore.op.derive.srcKeyRefSz,
                              info->keystore.op.derive.keyRef,
                              info->keystore.op.derive.keyRefSz,
                              &plan->srcHandle, &plan->dstHandle,
                              &plan->mu) != 0) {
        return BAD_FUNC_ARG;
    }
    if (wc_HSE_KsMapHashType(info->keystore.op.derive.hashType,
                             &plan->hseHash, &hashDigestSz) != 0 ||
        wc_HSE_KsMapKeyTypeAndFlags(info->keystore.op.derive.keyType,
                                    info->keystore.op.derive.attrs,
                                    info->keystore.op.derive.keyRef,
                                    info->keystore.op.derive.keyRefSz,
                                    &plan->hseKeyType, &plan->hseFlags) != 0) {
        return BAD_FUNC_ARG;
    }
    if ((info->keystore.op.derive.attrs & WC_KEYSTORE_ATTR_PERSISTENT) != 0U &&
        WC_HSE_KEY_HANDLE_CATALOG(plan->dstHandle) !=
            WC_HSE_KEY_CATALOG_ID_NVM) {
        return BAD_FUNC_ARG;
    }

    plan->keySz = info->keystore.op.derive.keySz;
    plan->needCopy = (info->keystore.op.derive.keyType !=
                      WC_KEYSTORE_KEY_DERIVE);
    if (!plan->needCopy &&
        (info->keystore.op.derive.attrs != 0U ||
         plan->hseFlags != WC_HSE_KF_USAGE_DERIVE)) {
        return BAD_FUNC_ARG;
    }
    plan->prkScratch = WC_HSE_INVALID_KEY_HANDLE;
    plan->okmScratch = WC_HSE_INVALID_KEY_HANDLE;
    if (plan->needCopy || plan->kdfType == WC_KDF_TYPE_HKDF) {
        wc_HSE_KsResolveScratch(info->keystore.ctx, &plan->prkScratch,
                                &plan->okmScratch);
    }

    if (plan->kdfType == WC_KDF_TYPE_HKDF_EXTRACT &&
        plan->keySz != 0U && plan->keySz != hashDigestSz) {
        return BAD_FUNC_ARG;
    }
    if (plan->kdfType != WC_KDF_TYPE_HKDF_EXTRACT &&
        !wc_HSE_KsValidTargetSz(plan->hseKeyType, plan->keySz)) {
        return BAD_FUNC_ARG;
    }
    if ((plan->kdfType == WC_KDF_TYPE_HKDF_EXPAND ||
         plan->kdfType == WC_KDF_TYPE_HKDF) &&
        plan->keySz > (WC_HSE_KS_HKDF_MAX_BLOCKS * hashDigestSz)) {
        return BAD_FUNC_ARG;
    }
    if (plan->needCopy &&
        (WC_HSE_IS_NON_WRITABLE_HANDLE(plan->dstHandle) ||
         WC_HSE_IS_NON_RAM_HANDLE(plan->okmScratch) ||
         plan->okmScratch == plan->srcHandle ||
         plan->okmScratch == plan->dstHandle)) {
        return BAD_FUNC_ARG;
    }
    if (!plan->needCopy && WC_HSE_IS_NON_RAM_HANDLE(plan->dstHandle)) {
        return BAD_FUNC_ARG;
    }
    if (plan->needCopy) {
        plan->deriveDst = plan->okmScratch;
    }
    else {
        plan->deriveDst = plan->dstHandle;
    }

    return wc_HSE_KsCheckDeriveInputs(info, plan);
}

static uint32_t wc_HSE_KsExecDerive(const wc_CryptoInfo* info,
                                    const wc_HSE_KsDerivePlan_t* plan,
                                    int8_t channel, int* erasePrk,
                                    int* eraseOkm)
{
    uint32_t rsp = WC_HSE_SRV_RSP_GENERAL_ERROR;

    switch (plan->kdfType) {
        case WC_KDF_TYPE_HKDF_EXTRACT:
            rsp = wc_HSE_KdfExtract_ex(
                plan->mu, channel, plan->srcHandle, plan->deriveDst,
                plan->hseHash, info->keystore.op.derive.salt,
                info->keystore.op.derive.saltSz, NULL);
            break;
        case WC_KDF_TYPE_HKDF_EXPAND:
            rsp = wc_HSE_KdfHkdfExpand_ex(
                plan->mu, channel, plan->srcHandle, plan->deriveDst,
                plan->hseHash, info->keystore.op.derive.deriv,
                info->keystore.op.derive.derivSz, (uint16_t)plan->keySz, NULL);
            break;
        case WC_KDF_TYPE_HKDF:
            rsp = wc_HSE_KdfExtract_ex(
                plan->mu, channel, plan->srcHandle, plan->prkScratch,
                plan->hseHash, info->keystore.op.derive.salt,
                info->keystore.op.derive.saltSz, NULL);
            if (rsp == WC_HSE_SRV_RSP_OK) {
                *erasePrk = 1;
                rsp = wc_HSE_KdfHkdfExpand_ex(
                    plan->mu, channel, plan->prkScratch, plan->deriveDst,
                    plan->hseHash, info->keystore.op.derive.deriv,
                    info->keystore.op.derive.derivSz, (uint16_t)plan->keySz,
                    NULL);
            }
            break;
        default:
            rsp = wc_HSE_KdfSp800_56cOneStep_ex(
                plan->mu, channel, plan->srcHandle, plan->deriveDst,
                plan->hseHash, info->keystore.op.derive.deriv,
                info->keystore.op.derive.derivSz, (uint16_t)plan->keySz, NULL);
            break;
    }

    if (plan->needCopy && rsp == WC_HSE_SRV_RSP_OK) {
        *eraseOkm = 1;
        rsp = wc_HSE_KeyDeriveCopyKey_ex(
            plan->mu, channel, plan->deriveDst, 0U, plan->dstHandle,
            plan->hseKeyType, (uint16_t)(plan->keySz * WC_HSE_BITS_PER_BYTE),
            plan->hseFlags, NULL);
    }
    return rsp;
}

static uint32_t wc_HSE_KsEraseScratch(uint8_t mu, int8_t channel,
                                      const wc_HSE_KsDerivePlan_t* plan,
                                      int erasePrk, int eraseOkm)
{
    uint32_t eraseRsp = WC_HSE_SRV_RSP_OK;
    uint32_t prkRsp;

    if (eraseOkm) {
        eraseRsp = wc_HSE_EraseKey_ex(mu, channel, plan->okmScratch, NULL);
    }
    if (eraseRsp == WC_HSE_SRV_RSP_TIMEOUT || !erasePrk) {
        return eraseRsp;
    }
    prkRsp = wc_HSE_EraseKey_ex(mu, channel, plan->prkScratch, NULL);
    if (prkRsp == WC_HSE_SRV_RSP_TIMEOUT || eraseRsp == WC_HSE_SRV_RSP_OK) {
        return prkRsp;
    }
    return eraseRsp;
}

static WC_NO_INLINE int wc_HSE_KsRunCopyCb(const wc_CryptoInfo* info)
{
    wc_hseKeyHandle_t srcHandle;
    wc_hseKeyHandle_t dstHandle;
    uint8_t           mu = WC_HSE_MU_DEFAULT;
    uint8_t           hseKeyType;
    uint16_t          hseFlags;
    int8_t            channel;
    int               ret;
    uint32_t          rsp;

    if (wc_HSE_KsParseKeyPair(info->keystore.op.copy.srcKeyRef,
                              info->keystore.op.copy.srcKeyRefSz,
                              info->keystore.op.copy.keyRef,
                              info->keystore.op.copy.keyRefSz,
                              &srcHandle, &dstHandle, &mu) != 0) {
        return BAD_FUNC_ARG;
    }
    if (WC_HSE_IS_NON_RAM_HANDLE(srcHandle) ||
        WC_HSE_IS_NON_WRITABLE_HANDLE(dstHandle) ||
        info->keystore.op.copy.startOffset > UINT16_MAX ||
        (info->keystore.op.copy.startOffset &
         WC_HSE_KDF_COPY_ALIGN_MASK) != 0U) {
        return BAD_FUNC_ARG;
    }
    if (wc_HSE_KsMapKeyTypeAndFlags(info->keystore.op.copy.keyType,
                                    info->keystore.op.copy.attrs,
                                    info->keystore.op.copy.keyRef,
                                    info->keystore.op.copy.keyRefSz,
                                    &hseKeyType, &hseFlags) != 0 ||
        !wc_HSE_KsValidTargetSz(hseKeyType, info->keystore.op.copy.keySz)) {
        return BAD_FUNC_ARG;
    }
    if ((info->keystore.op.copy.attrs & WC_KEYSTORE_ATTR_PERSISTENT) != 0U &&
        WC_HSE_KEY_HANDLE_CATALOG(dstHandle) != WC_HSE_KEY_CATALOG_ID_NVM) {
        return BAD_FUNC_ARG;
    }

    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return ret;
    }
    rsp = wc_HSE_KeyDeriveCopyKey_ex(
        mu, channel, srcHandle, (uint16_t)info->keystore.op.copy.startOffset,
        dstHandle, hseKeyType,
        (uint16_t)(info->keystore.op.copy.keySz * WC_HSE_BITS_PER_BYTE),
        hseFlags, NULL);
    wc_MU_ReleaseChannel(mu, channel);
    return wc_HSE_MapRsp(rsp);
}

static WC_NO_INLINE int wc_HSE_KsRunDeriveCb(const wc_CryptoInfo* info)
{
    wc_HSE_KsDerivePlan_t plan;
    int                   erasePrk = 0;
    int                   eraseOkm = 0;
    int8_t                channel;
    int                   ret;
    uint32_t              rsp;
    uint32_t              eraseRsp;

    ret = wc_HSE_KsValidateDerive(info, &plan);
    if (ret != 0) {
        return ret;
    }
    ret = wc_MU_AcquireChannel(plan.mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return ret;
    }

    rsp = wc_HSE_KsExecDerive(info, &plan, channel, &erasePrk, &eraseOkm);
    eraseRsp = WC_HSE_SRV_RSP_OK;
    if (rsp != WC_HSE_SRV_RSP_TIMEOUT) {
        eraseRsp = wc_HSE_KsEraseScratch(plan.mu, channel, &plan, erasePrk,
                                         eraseOkm);
    }
    if (eraseRsp == WC_HSE_SRV_RSP_TIMEOUT ||
        (rsp == WC_HSE_SRV_RSP_OK && eraseRsp != WC_HSE_SRV_RSP_OK)) {
        rsp = eraseRsp;
    }

    wc_MU_ReleaseChannel(plan.mu, channel);
    return wc_HSE_MapRsp(rsp);
}
#endif /* WOLFSSL_S32K3_KDF */
#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_KEYSTORE && WOLFSSL_S32K3_KEYSTORE */

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_EXPORT_KEY) && \
    ((defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)) || \
     (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)))
static WC_NO_INLINE int wc_HSE_ExportKeyPrep(const wc_CryptoInfo* info,
    wc_hseKeyHandle_t* outHandle, uint8_t* outMu, void** heap)
{
    const byte* id;
    int idLen;
    const wc_HSE_Context_t* devCtx;
    uint8_t failMarker;
    int failRet;
    int ret;

    switch (info->export_key.type) {
#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)
        case WC_PK_TYPE_ECDSA_SIGN:
        {
            const ecc_key* src = (const ecc_key*)info->export_key.obj;

            if (src == NULL || info->export_key.out == NULL) {
                return BAD_FUNC_ARG;
            }
            *heap = src->heap;
            id = src->id;
            idLen = src->idLen;
            devCtx = (const wc_HSE_Context_t*)src->devCtx;
            failMarker = WC_HSE_ECC_CTX_FAILED;
            failRet = WC_HW_E;
            break;
        }
#endif
#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
        case WC_PK_TYPE_RSA:
        {
            const RsaKey* src = (const RsaKey*)info->export_key.obj;

            if (src == NULL || info->export_key.out == NULL) {
                return BAD_FUNC_ARG;
            }
            *heap = src->heap;
            id = src->id;
            idLen = src->idLen;
            devCtx = (const wc_HSE_Context_t*)src->devCtx;
            failMarker = WC_HSE_RSA_CTX_FAILED;
            failRet = MISSING_KEY;
            break;
        }
#endif
        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    ret = wc_s32k3_pk_check_id(id, (word32)idLen, outHandle, outMu);
    if (ret != 0) {
        return ret;
    }
    if ((id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SW_KEY) != 0U) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (devCtx != NULL) {
        if (devCtx->hseContextValid == failMarker) {
            return failRet;
        }
        *outHandle = wc_hse_context_get_keyhandle(devCtx);
    }
    return 0;
}

#endif /* WOLF_CRYPTO_CB && EXPORT_KEY && (ECC || RSA) */

#if defined(WOLF_CRYPTO_CB) && \
    ((defined(WOLFSSL_S32K3_AES) && defined(WOLF_CRYPTO_CB_SETKEY)) || \
     (defined(WOLF_CRYPTO_CB_KEYSTORE) && \
      defined(WOLFSSL_S32K3_KEYSTORE) && \
      (defined(WOLFSSL_S32K3_AES) || \
       defined(WOLFSSL_S32K3_KDF))))
static int wc_HSE_ResolveAndImport(
    uint8_t mu, wc_hseKeyHandle_t handle, uint8_t hseKeyType,
    uint16_t keyFlags, const byte* key, word32 keySz, void* heap)
{
    wc_hseKeyInfo_t keyInfo;
    const uint8_t*  parts[WC_HSE_IMPORT_KEY_PARTS];
    uint16_t        lens[WC_HSE_IMPORT_KEY_PARTS];
    int8_t          channel;
    int             ret;
    uint32_t        rsp;

    if (key == NULL || WC_HSE_IS_NON_WRITABLE_HANDLE(handle)) {
        return BAD_FUNC_ARG;
    }

    switch (hseKeyType) {
#ifdef WOLFSSL_S32K3_AES
        case WC_HSE_KEY_TYPE_AES:
            if (!WC_HSE_AES_VALID_KEY_SZ(keySz)) {
                return BAD_FUNC_ARG;
            }
            break;
#endif
#ifdef WOLFSSL_S32K3_KDF
        case WC_HSE_KEY_TYPE_HMAC:
            if (keySz < (WC_HSE_KDF_HMAC_MIN_LEN) ||
                keySz > (WC_HSE_KDF_HMAC_MAX_LEN)) {
                return BAD_FUNC_ARG;
            }
            break;
#endif
        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    wc_HSE_KeySetupInfo(&keyInfo, parts, lens, hseKeyType,
                        (uint16_t)(keySz * WC_HSE_BITS_PER_BYTE),
                        keyFlags, key, (uint16_t)keySz);

    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return ret;
    }
    rsp = wc_HSE_ImportKey_ex(mu, channel, handle, &keyInfo, parts, lens,
                              WC_HSE_KEY_CRYPTOCB_MODE, heap);
    wc_MU_ReleaseChannel(mu, channel);
    return wc_HSE_MapRsp(rsp);
}
#endif

#ifdef WC_HSE_ZERO_COPY_ENABLED
static int wc_HSE_KeySelectDmaPath(int canZeroCopy, int mode)
{
#ifdef WC_HSE_NO_ALLOC
    (void)mode;
    if (!canZeroCopy) {
        return WC_HSE_DMA_PATH_INVALID;
    }
    return WC_HSE_DMA_PATH_NATIVE;
#else
    if (mode == WC_HSE_DMA_MODE_BOUNCE) {
        return WC_HSE_DMA_PATH_BOUNCE;
    }
    if (canZeroCopy) {
        return WC_HSE_DMA_PATH_NATIVE;
    }
    if (mode == WC_HSE_DMA_MODE_NATIVE) {
        return WC_HSE_DMA_PATH_INVALID;
    }
    return WC_HSE_DMA_PATH_BOUNCE;
#endif
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

#endif /* AES || CMAC || KEYSTORE || ECC || KDF || RSA */

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
