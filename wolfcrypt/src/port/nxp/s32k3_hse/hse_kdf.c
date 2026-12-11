/* hse_kdf.c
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

/* NXP S32K3 HSE Key Derivation HAL: HKDF Extract/Expand, SP800-56C One-Step
 * ConcatKDF, KeyDeriveCopyKey, and HMAC/derivation key import. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#ifdef WOLFSSL_S32K3_KDF

/* =============================================================================
 *  File-Scoped Macros, Types & Static Storage
 * ===========================================================================*/

#define WC_HSE_KDF_MIN_COPY_BITS     128U
#define WC_HSE_KDF_STAGE_SEG_DATA    0U
#define WC_HSE_KDF_HKDF_MAX_BLOCKS   255U
#define WC_HSE_KDF_SHA224_DIGEST_SZ  28U
#define WC_HSE_KDF_SHA256_DIGEST_SZ  32U
#define WC_HSE_KDF_SHA384_DIGEST_SZ  48U
#define WC_HSE_KDF_SHA512_DIGEST_SZ  64U

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

static uint32_t wc_HSE_KdfCheckMuCh(uint8_t muInstance, int8_t requestedCh);
static uint32_t wc_HSE_KdfHashDigestSz(uint8_t hashAlgo);
static int wc_HSE_KdfIsValidHash(uint8_t hashAlgo);
static uint32_t wc_HSE_KdfStageBytes(const uint8_t* pData, uint32_t dataLen,
                                     uint8_t** outBuf, void* heap);
static void wc_HSE_KdfFillCommon(volatile wc_hseKdfCommonParams_t* common,
                                 wc_hseKeyHandle_t srcKeyHandle,
                                 wc_hseKeyHandle_t targetKeyHandle,
                                 uint16_t keyMatLen, uint8_t kdfPrf,
                                 const uint8_t* infoBuf, uint32_t infoLen);
static uint32_t wc_HSE_KdfPrepCommon_ex(
    uint8_t muInstance, int8_t requestedCh, wc_hseKeyHandle_t srcKeyHandle,
    wc_hseKeyHandle_t targetKeyHandle, uint8_t hashAlgo, const uint8_t* pInfo,
    uint32_t infoLen, uint16_t keyMatLen,
    volatile wc_hseSrvDescriptor_t** outDesc, uint8_t** outBuf, void* heap);
static uint32_t wc_HSE_KdfSendAndFinish(uint8_t muInstance, int8_t requestedCh,
                                        volatile wc_hseSrvDescriptor_t* srvDesc,
                                        uint8_t* dmaBuf, uint32_t dmaLen,
                                        void* heap);

/* =============================================================================
 *  Callable Functions
 * ===========================================================================*/

uint32_t wc_HSE_KdfExtract_ex(uint8_t muInstance, int8_t requestedCh,
                              wc_hseKeyHandle_t srcKeyHandle,
                              wc_hseKeyHandle_t targetKeyHandle,
                              uint8_t hashAlgo, const uint8_t* pSalt,
                              uint32_t saltLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t* saltBuf = NULL;
    uint32_t response;

    if (wc_HSE_KdfCheckMuCh(muInstance, requestedCh) != WC_HSE_SRV_RSP_OK ||
        WC_HSE_IS_INVALID_KEY_HANDLE(srcKeyHandle) ||
        WC_HSE_IS_NON_RAM_HANDLE(targetKeyHandle) ||
        !wc_HSE_KdfIsValidHash(hashAlgo)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (pSalt == NULL && saltLen > 0U) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_KEY_DERIVE,
                                          muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    response = wc_HSE_KdfStageBytes(pSalt, saltLen, &saltBuf, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        return response;
    }

    srvDesc->hseSrv.keyDeriveReq.kdfAlgo = WC_HSE_KDF_ALGO_EXTRACT_STEP;
    srvDesc->hseSrv.keyDeriveReq.sch.extractStep.secretKeyHandle = srcKeyHandle;
    srvDesc->hseSrv.keyDeriveReq.sch.extractStep.targetKeyHandle =
        targetKeyHandle;
    srvDesc->hseSrv.keyDeriveReq.sch.extractStep.kdfPrf = WC_HSE_KDF_PRF_HMAC;
    srvDesc->hseSrv.keyDeriveReq.sch.extractStep.prfAlgo.hmacHash = hashAlgo;
    srvDesc->hseSrv.keyDeriveReq.sch.extractStep.salt.saltKeyHandle =
        WC_HSE_INVALID_KEY_HANDLE;
    srvDesc->hseSrv.keyDeriveReq.sch.extractStep.salt.saltLength = saltLen;
    srvDesc->hseSrv.keyDeriveReq.sch.extractStep.salt.pSalt =
        WC_HSE_HOST_ADDR(saltBuf);

    return wc_HSE_KdfSendAndFinish(muInstance, requestedCh, srvDesc, saltBuf,
                                   saltLen, heap);
}

uint32_t wc_HSE_KdfHkdfExpand_ex(uint8_t muInstance, int8_t requestedCh,
                                 wc_hseKeyHandle_t srcKeyHandle,
                                 wc_hseKeyHandle_t targetKeyHandle,
                                 uint8_t hashAlgo, const uint8_t* pInfo,
                                 uint32_t infoLen, uint16_t keyMatLen,
                                 void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc = NULL;
    uint8_t* infoBuf = NULL;
    uint32_t digestSz;
    uint32_t response;

    digestSz = wc_HSE_KdfHashDigestSz(hashAlgo);
    if (digestSz == 0U ||
        (uint32_t)keyMatLen > (WC_HSE_KDF_HKDF_MAX_BLOCKS * digestSz)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    response = wc_HSE_KdfPrepCommon_ex(
        muInstance, requestedCh, srcKeyHandle, targetKeyHandle, hashAlgo,
        pInfo, infoLen, keyMatLen, &srvDesc, &infoBuf, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    srvDesc->hseSrv.keyDeriveReq.kdfAlgo = WC_HSE_KDF_ALGO_HKDF_EXPAND;
    wc_HSE_KdfFillCommon(
        &srvDesc->hseSrv.keyDeriveReq.sch.HKDF_Expand.kdfCommon,
        srcKeyHandle, targetKeyHandle, keyMatLen, WC_HSE_KDF_PRF_HMAC,
        infoBuf, infoLen);
    srvDesc->hseSrv.keyDeriveReq.sch.HKDF_Expand.kdfCommon.prfAlgo.hmacHash =
        hashAlgo;
    srvDesc->hseSrv.keyDeriveReq.sch.HKDF_Expand.pIvOutput = 0U;

    return wc_HSE_KdfSendAndFinish(muInstance, requestedCh, srvDesc, infoBuf,
                                   infoLen, heap);
}

uint32_t wc_HSE_KdfSp800_56cOneStep_ex(uint8_t muInstance, int8_t requestedCh,
                                       wc_hseKeyHandle_t srcKeyHandle,
                                       wc_hseKeyHandle_t targetKeyHandle,
                                       uint8_t hashAlgo,
                                       const uint8_t* pFixedInfo,
                                       uint32_t fixedInfoLen,
                                       uint16_t keyMatLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc = NULL;
    uint8_t* infoBuf = NULL;
    uint32_t response;

    response = wc_HSE_KdfPrepCommon_ex(
        muInstance, requestedCh, srcKeyHandle, targetKeyHandle, hashAlgo,
        pFixedInfo, fixedInfoLen, keyMatLen, &srvDesc, &infoBuf, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        return response;
    }

    srvDesc->hseSrv.keyDeriveReq.kdfAlgo = WC_HSE_KDF_ALGO_SP800_56C_ONE_STEP;
    wc_HSE_KdfFillCommon(
        &srvDesc->hseSrv.keyDeriveReq.sch.SP800_56COneStep.kdfCommon,
        srcKeyHandle, targetKeyHandle, keyMatLen, WC_HSE_KDF_PRF_HASH,
        infoBuf, fixedInfoLen);
    srvDesc->hseSrv.keyDeriveReq.sch.SP800_56COneStep.kdfCommon.prfAlgo.hash =
        hashAlgo;
    srvDesc->hseSrv.keyDeriveReq.sch.SP800_56COneStep.salt.saltKeyHandle =
        WC_HSE_INVALID_KEY_HANDLE;
    srvDesc->hseSrv.keyDeriveReq.sch.SP800_56COneStep.salt.saltLength = 0U;
    srvDesc->hseSrv.keyDeriveReq.sch.SP800_56COneStep.salt.pSalt = 0U;

    return wc_HSE_KdfSendAndFinish(muInstance, requestedCh, srvDesc, infoBuf,
                                   fixedInfoLen, heap);
}

uint32_t wc_HSE_KeyDeriveCopyKey_ex(uint8_t muInstance, int8_t requestedCh,
                                    wc_hseKeyHandle_t srcKeyHandle,
                                    uint16_t startOffset,
                                    wc_hseKeyHandle_t targetKeyHandle,
                                    uint8_t keyType, uint16_t keyBitLen,
                                    uint16_t keyFlags, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;

    if (wc_HSE_KdfCheckMuCh(muInstance, requestedCh) != WC_HSE_SRV_RSP_OK ||
        WC_HSE_IS_NON_RAM_HANDLE(srcKeyHandle) ||
        WC_HSE_IS_NON_WRITABLE_HANDLE(targetKeyHandle) ||
        ((startOffset & WC_HSE_KDF_COPY_ALIGN_MASK) != 0U) ||
        (keyBitLen < WC_HSE_KDF_MIN_COPY_BITS) ||
        ((keyBitLen % WC_HSE_BITS_PER_BYTE) != 0U)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_KEY_DERIVE_COPY,
                                          muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.keyDeriveCopyKeyReq.keyHandle = srcKeyHandle;
    srvDesc->hseSrv.keyDeriveCopyKeyReq.startOffset = startOffset;
    srvDesc->hseSrv.keyDeriveCopyKeyReq.targetKeyHandle = targetKeyHandle;
    srvDesc->hseSrv.keyDeriveCopyKeyReq.keyInfo.keyType = keyType;
    srvDesc->hseSrv.keyDeriveCopyKeyReq.keyInfo.keyBitLen = keyBitLen;
    srvDesc->hseSrv.keyDeriveCopyKeyReq.keyInfo.keyFlags = keyFlags;

    return wc_HSE_KdfSendAndFinish(muInstance, requestedCh, srvDesc, NULL, 0U,
                                   heap);
}

uint32_t wc_HSE_ImportHmacKey_ex(uint8_t muInstance, int8_t requestedCh,
                                 wc_hseKeyHandle_t keyHandle,
                                 const uint8_t* pKey, uint32_t keyLen,
                                 uint16_t keyFlags, void* heap)
{
    wc_hseKeyInfo_t keyInfo;
    const uint8_t*  parts[WC_HSE_IMPORT_KEY_PARTS];
    uint16_t        lens[WC_HSE_IMPORT_KEY_PARTS];

    if (wc_HSE_KdfCheckMuCh(muInstance, requestedCh) != WC_HSE_SRV_RSP_OK ||
        WC_HSE_IS_NON_WRITABLE_HANDLE(keyHandle) || pKey == NULL ||
        keyLen < (WC_HSE_KDF_HMAC_MIN_LEN) ||
        keyLen > (WC_HSE_KDF_HMAC_MAX_LEN)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_KeySetupInfo(&keyInfo, parts, lens, WC_HSE_KEY_TYPE_HMAC,
                        (uint16_t)(keyLen * WC_HSE_BITS_PER_BYTE), keyFlags,
                        pKey, (uint16_t)keyLen);
    return wc_HSE_ImportKey_ex(muInstance, requestedCh, keyHandle, &keyInfo,
                               parts, lens, WC_HSE_DMA_MODE_BOUNCE, heap);
}

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

static uint32_t wc_HSE_KdfCheckMuCh(uint8_t muInstance, int8_t requestedCh)
{
    if (wc_HSE_IsInitialized() == 0U ||
        WC_HSE_INVALID_MU_CH(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    return WC_HSE_SRV_RSP_OK;
}

static uint32_t wc_HSE_KdfHashDigestSz(uint8_t hashAlgo)
{
    switch (hashAlgo) {
        case WC_HSE_KDF_SHA2_224:
            return WC_HSE_KDF_SHA224_DIGEST_SZ;
        case WC_HSE_KDF_SHA2_256:
            return WC_HSE_KDF_SHA256_DIGEST_SZ;
        case WC_HSE_KDF_SHA2_384:
            return WC_HSE_KDF_SHA384_DIGEST_SZ;
        case WC_HSE_KDF_SHA2_512:
            return WC_HSE_KDF_SHA512_DIGEST_SZ;
        default:
            return 0U;
    }
}

static int wc_HSE_KdfIsValidHash(uint8_t hashAlgo)
{
    return (wc_HSE_KdfHashDigestSz(hashAlgo) != 0U);
}

static uint32_t wc_HSE_KdfStageBytes(const uint8_t* pData, uint32_t dataLen,
                                     uint8_t** outBuf, void* heap)
{
    uint32_t segSizes[WC_HSE_SEG_SINGLE];
    const uint8_t* segSrcs[WC_HSE_SEG_SINGLE];
    uint8_t* segPtrs[WC_HSE_SEG_SINGLE];

    *outBuf = NULL;
    if (dataLen == 0U) {
        return WC_HSE_SRV_RSP_OK;
    }
    segSizes[WC_HSE_KDF_STAGE_SEG_DATA] = dataLen;
    segSrcs[WC_HSE_KDF_STAGE_SEG_DATA] = pData;
    if (wc_HSE_BufferSetup_ex(WC_HSE_SEG_SINGLE, segSizes, segSrcs, outBuf,
                              segPtrs, heap) != WC_HSE_SRV_RSP_OK) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    return WC_HSE_SRV_RSP_OK;
}

static void wc_HSE_KdfFillCommon(volatile wc_hseKdfCommonParams_t* common,
                                 wc_hseKeyHandle_t srcKeyHandle,
                                 wc_hseKeyHandle_t targetKeyHandle,
                                 uint16_t keyMatLen, uint8_t kdfPrf,
                                 const uint8_t* infoBuf, uint32_t infoLen)
{
    common->srcKeyHandle = srcKeyHandle;
    common->targetKeyHandle = targetKeyHandle;
    common->keyMatLen = keyMatLen;
    common->kdfPrf = kdfPrf;
    common->infoLength = infoLen;
    common->pInfo = WC_HSE_HOST_ADDR(infoBuf);
    return;
}

static uint32_t wc_HSE_KdfPrepCommon_ex(
    uint8_t muInstance, int8_t requestedCh, wc_hseKeyHandle_t srcKeyHandle,
    wc_hseKeyHandle_t targetKeyHandle, uint8_t hashAlgo, const uint8_t* pInfo,
    uint32_t infoLen, uint16_t keyMatLen,
    volatile wc_hseSrvDescriptor_t** outDesc, uint8_t** outBuf, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint32_t response;

    if (wc_HSE_KdfCheckMuCh(muInstance, requestedCh) != WC_HSE_SRV_RSP_OK ||
        WC_HSE_IS_INVALID_KEY_HANDLE(srcKeyHandle) ||
        WC_HSE_IS_NON_RAM_HANDLE(targetKeyHandle) ||
        !wc_HSE_KdfIsValidHash(hashAlgo) ||
        keyMatLen < WC_HSE_KDF_MIN_KEY_MAT_LEN ||
        infoLen > WC_HSE_KDF_MAX_INFO_LEN) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (pInfo == NULL && infoLen > 0U) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_KEY_DERIVE,
                                          muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    response = wc_HSE_KdfStageBytes(pInfo, infoLen, outBuf, heap);
    if (response != WC_HSE_SRV_RSP_OK) {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        return response;
    }
    *outDesc = srvDesc;
    return WC_HSE_SRV_RSP_OK;
}

static uint32_t wc_HSE_KdfSendAndFinish(uint8_t muInstance, int8_t requestedCh,
                                        volatile wc_hseSrvDescriptor_t* srvDesc,
                                        uint8_t* dmaBuf, uint32_t dmaLen,
                                        void* heap)
{
    uint32_t response = WC_HSE_SRV_RSP_GENERAL_ERROR;

    (void)wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                    (wc_hseSrvDescriptor_t*)srvDesc, &response);
    wc_HSE_CleanupOrAbandon_ex(muInstance, requestedCh, srvDesc, dmaBuf, dmaLen,
                               heap, response);
    return response;
}

#endif /* WOLFSSL_S32K3_KDF */
#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
