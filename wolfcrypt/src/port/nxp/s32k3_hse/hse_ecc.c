/* hse_ecc.c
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

/* NXP S32K3 HSE ECC HAL engines (import/export/keygen, ECDSA bounce/native)
 * and wolfCrypt CryptoCB helpers. Public HAL wrappers live in hse_ecc_api.c. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>
#include <wolfssl/wolfcrypt/memory.h>

#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)

#include <wolfssl/wolfcrypt/random.h>
#ifndef NO_ASN
    #include <wolfssl/wolfcrypt/asn.h>
#endif

/* =============================================================================
 *  File-Scoped Macros, Types & Static Storage
 * ===========================================================================*/

#define WC_HSE_ECC_CURVES           2U
#define WC_HSE_ECC_COORDS           2U
#define WC_HSE_ECC_RAW_PARTS        3U
#define WC_HSE_ECC_PUB_MAX \
    (WC_HSE_ECC_COORDS * WC_HSE_ECC_P521_BYTES)
#define WC_HSE_ECC_RAW_MAX \
    (WC_HSE_ECC_RAW_PARTS * WC_HSE_ECC_P521_BYTES)
#define WC_HSE_ECC_SIG_COMPS        2U
#define WC_HSE_ECC_SIG_R            0U
#define WC_HSE_ECC_SIG_S            1U
#define WC_HSE_ECC_INPUT_HASHED     1U
#define WC_HSE_ECC_NO_PRIV_LEN      0U
#define WC_HSE_ECC_TYPE_NONE        0
#define WC_HSE_ECC_VERIFY_FAIL      0
#define WC_HSE_ECC_VERIFY_OK        1
#define WC_HSE_ECC_DER_SIG          0
#define WC_HSE_ECC_SIGN_BIT_SHIFT   31U
#define WC_HSE_ECC_Z_ONE            1
#define WC_HSE_ECC_CURVE_AUTO_SZ    0
#define WC_HSE_ECC_SETKEY_PRIV      1
#define WC_HSE_ECC_DO_IMPORT        0
#define WC_HSE_ECC_NO_ERASE         0
#define WC_HSE_ERASE_KEY_OPT_NONE   0U
#define WC_HSE_ECC_ERASE_RAM        1
#define WC_HSE_ECC_VALID_SZ(sz) \
    ((sz) == WC_HSE_ECC_P256_BYTES || (sz) == WC_HSE_ECC_P521_BYTES)
#define WC_HSE_ECC_VALID_DIR(d) \
    ((d) == WC_HSE_AUTH_DIR_GENERATE || (d) == WC_HSE_AUTH_DIR_VERIFY)
#define WC_HSE_ECC_SIG_LEN_BAD(len, maxSz) \
    ((len) == 0U || (len) > (maxSz))

typedef struct {
    int      wolfCurveId;
    uint8_t  hseCurveId;
    uint16_t keyBitLen;
    uint32_t byteSize;
} wc_HSE_EccCurveEntry_t;

typedef struct {
    uint8_t*       hseBuf;
    uint32_t*      hseRLen;
    uint32_t*      hseSLen;
    const uint8_t* dmaHash;
    const uint8_t* dmaSigR;
    const uint8_t* dmaSigS;
    uint32_t       ownedSz;
    uint32_t       cleanSz;
#ifdef WC_HSE_ZERO_COPY_ENABLED
    const void*    userBuf;
    uint8_t*       userWipe;
    uint32_t       userWipeLen;
#endif
} wc_HSE_EcdsaDma_t;

static const wc_HSE_EccCurveEntry_t s_eccCurves[WC_HSE_ECC_CURVES] = {
    { ECC_SECP256R1, WC_HSE_EC_SEC_SECP256R1, WC_HSE_KEY256_BITS,
      WC_HSE_ECC_P256_BYTES },
    { ECC_SECP521R1, WC_HSE_EC_SEC_SECP521R1, WC_HSE_KEY521_BITS,
      WC_HSE_ECC_P521_BYTES }
};

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

static const wc_HSE_EccCurveEntry_t* wc_HSE_EccCurveInfo(int curveId);
static uint32_t wc_HSE_SetEccPubCoords(ecc_key* key, int curveId,
    const uint8_t* xy, uint32_t byteSz, int keyType);
static int      wc_HSE_EccExportScalar(ecc_key* key, uint8_t* dst, uint32_t sz);
#ifdef WC_HSE_ZERO_COPY_ENABLED
static WC_NO_INLINE uint32_t wc_HSE_EcdsaPrepNative(uint8_t mu, int8_t ch,
    const wc_HSE_EcdsaArgs_t* args, wc_HSE_EcdsaDma_t* dma, void* heap);
#endif
static uint32_t wc_HSE_CheckEcdsaArgs(const wc_HSE_Context_t* ctx, uint8_t mu,
    int8_t ch, const wc_HSE_EcdsaArgs_t* a, uint8_t* hashAlgo);
static uint32_t wc_HSE_DecodeEcdsaSig(const uint8_t* sig, uint32_t sigLen,
    uint8_t* rBuf, uint8_t* sBuf, uint16_t bits, uint32_t byteSz, void* heap);
static WC_NO_INLINE uint32_t wc_HSE_EcdsaPrepBounce(
    const wc_HSE_EcdsaArgs_t* args, wc_HSE_EcdsaDma_t* dma, void* heap);
static WC_NO_INLINE uint32_t wc_HSE_EcdsaFinishGen(
    const wc_HSE_EcdsaArgs_t* args, const wc_HSE_EcdsaDma_t* dma, int sendRet,
    uint32_t rsp);
static void     wc_s32k3_ecc_clear_meta(ecc_key* obj);
static int      wc_s32k3_ecc_fail(ecc_key* obj, int ret, uint32_t rsp,
    int allowErase, uint8_t mu, int8_t ch);
#ifdef WOLF_CRYPTO_CB_SETKEY
static WC_NO_INLINE int wc_s32k3_ecc_setkey_skip(ecc_key* obj,
    const ecc_key* tmpKey, int isPriv, uint8_t mu);
static int wc_s32k3_ecc_finish_setkey(ecc_key* obj, ecc_key* tmp,
    int isPriv, uint8_t mu, int8_t ch);
#endif
static int      wc_s32k3_ecc_resolve_curve(const ecc_key* key, int size,
    int curveId);
static int      wc_s32k3_ecc_keygen_skip(ecc_key* key, int curveId);
#ifdef WOLFSSL_S32K3_ECC_NATIVE_KEYGEN
static int      wc_s32k3_ecc_keygen_native(ecc_key* key, int curveId);
#else
#if !defined(WC_NO_RNG) && defined(WOLF_CRYPTO_CB_SETKEY)
static int      wc_s32k3_ecc_keygen_local_rng(ecc_key* key, int size,
    int curveId, ecc_key* tmp);
#endif
static int      wc_s32k3_ecc_keygen_sw(WC_RNG* rng, ecc_key* key, int size,
    int curveId);
#endif

/* =============================================================================
 *  Callable Functions (Level-2 HSE HAL Engines & CryptoCB Helpers)
 * ===========================================================================*/

static const wc_HSE_EccCurveEntry_t* wc_HSE_EccSlotCurve(
    const wc_hseKeyInfo_t* ki)
{
    uint32_t i;

    if (ki->keyType != WC_HSE_KEY_TYPE_ECC_PAIR &&
        ki->keyType != WC_HSE_KEY_TYPE_ECC_PUB) {
        return NULL;
    }
    for (i = 0U; i < WC_HSE_ECC_CURVES; i++) {
        if (ki->keyBitLen == s_eccCurves[i].keyBitLen &&
            ki->specific.eccCurveId == s_eccCurves[i].hseCurveId) {
            return &s_eccCurves[i];
        }
    }
    return NULL;
}

int wc_HSE_EccKeyInfoToCurve(const wc_hseKeyInfo_t* ki, int* wolfCurveId,
    uint32_t* byteSize)
{
    const wc_HSE_EccCurveEntry_t* curve;

    if (ki == NULL || wolfCurveId == NULL || byteSize == NULL) {
        return BAD_FUNC_ARG;
    }
    curve = wc_HSE_EccSlotCurve(ki);
    if (curve == NULL) {
        return ECC_CURVE_OID_E;
    }
    *wolfCurveId = curve->wolfCurveId;
    *byteSize = curve->byteSize;
    return 0;
}

static WC_NO_INLINE int wc_HSE_EccEncodeKey(ecc_key* key, uint8_t* rawKey,
    const wc_HSE_EccCurveEntry_t* curve, int isPair, uint16_t keyFlags,
    wc_hseKeyInfo_t* ki, const uint8_t** parts, uint16_t* lens)
{
    uint32_t byteSz = curve->byteSize;
    uint32_t pubLen = WC_HSE_ECC_COORDS * byteSz;

    XMEMSET(rawKey, 0, WC_HSE_ECC_RAW_MAX);
    if (mp_to_unsigned_bin_len(key->pubkey.x, rawKey, (int)byteSz) != MP_OKAY ||
        mp_to_unsigned_bin_len(key->pubkey.y, rawKey + byteSz,
            (int)byteSz) != MP_OKAY ||
        (isPair && wc_HSE_EccExportScalar(key, rawKey + pubLen, byteSz) !=
            MP_OKAY)) {
        return BAD_FUNC_ARG;
    }
    if (isPair) {
        wc_HSE_KeySetupInfo(ki, parts, lens, WC_HSE_KEY_TYPE_ECC_PAIR,
            curve->keyBitLen, keyFlags, rawKey + pubLen, (uint16_t)byteSz);
    }
    else {
        wc_HSE_KeySetupInfo(ki, parts, lens, WC_HSE_KEY_TYPE_ECC_PUB,
            curve->keyBitLen, keyFlags, NULL, 0U);
    }
    ki->specific.eccCurveId = curve->hseCurveId;
    parts[WC_HSE_IMPORT_KEY_PUB_IDX] = rawKey;
    lens[WC_HSE_IMPORT_KEY_PUB_IDX] = (uint16_t)pubLen;
    return 0;
}

int wc_HSE_EccEnsurePub(ecc_key* key, WC_RNG* fallbackRng)
{
    int     savedDevId;
    int     ret;
#ifdef ECC_TIMING_RESISTANT
    WC_RNG* rng;
#endif

    if (key == NULL || key->dp == NULL) {
        return BAD_FUNC_ARG;
    }
    if (!mp_iszero(key->pubkey.x) || !mp_iszero(key->pubkey.y)) {
        return 0;
    }
    savedDevId = key->devId;
    key->devId = INVALID_DEVID;
#ifdef ECC_TIMING_RESISTANT
    rng = key->rng;
    if (rng == NULL) {
        rng = fallbackRng;
    }
    ret = wc_ecc_make_pub_ex(key, NULL, rng);
#else
    (void)fallbackRng;
    ret = wc_ecc_make_pub_ex(key, NULL, NULL);
#endif
    key->devId = savedDevId;
    return ret;
}

WC_NO_INLINE uint32_t wc_HSE_EccLoadKey_Run(ecc_key* key, uint16_t keyFlags,
    int isPair, void* heap, wc_HSE_Context_t* hseCtx, uint8_t muInstance,
    int8_t requestedCh)
{
    const wc_HSE_EccCurveEntry_t* curve;
    wc_hseKeyInfo_t ki;
    const uint8_t*  parts[WC_HSE_IMPORT_KEY_PARTS];
    uint16_t        lens[WC_HSE_IMPORT_KEY_PARTS];
    WC_DECLARE_VAR(rawKey, uint8_t, WC_HSE_ECC_RAW_MAX, NULL);
    uint32_t       rsp;

    if (hseCtx == NULL || key == NULL || key->dp == NULL ||
        wc_HSE_BadMuCh(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    curve = wc_HSE_EccCurveInfo(key->dp->id);
    if (curve == NULL) {
        return WC_HSE_SRV_RSP_NOT_SUPPORTED;
    }
    if (isPair && wc_HSE_EccEnsurePub(key, NULL) != 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    WC_ALLOC_VAR_EX(rawKey, uint8_t, WC_HSE_ECC_RAW_MAX, heap,
        DYNAMIC_TYPE_TMP_BUFFER, return WC_HSE_SRV_RSP_GENERAL_ERROR);
    if (wc_HSE_EccEncodeKey(key, rawKey, curve, isPair, keyFlags, &ki,
            parts, lens) != 0) {
        rsp = WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    else {
        rsp = wc_HSE_ImportKey_ex(muInstance, requestedCh,
            wc_hse_context_get_keyhandle(hseCtx), &ki, parts, lens,
            WC_HSE_DMA_MODE_BOUNCE, heap);
    }
    wc_ForceZero(rawKey, WC_HSE_ECC_RAW_MAX);
    WC_FREE_VAR_EX(rawKey, heap, DYNAMIC_TYPE_TMP_BUFFER);
    return rsp;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_EccLoadRaw_Run(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
    int8_t requestedCh, const uint8_t* pPubKey, uint32_t pubKeyLen,
    const uint8_t* pPrivKey, uint32_t privKeyLen, uint16_t keyFlags,
    int wolfCurveId, void* heap)
{
    const wc_HSE_EccCurveEntry_t* curve;
    wc_hseKeyInfo_t ki;
    const uint8_t*  parts[WC_HSE_IMPORT_KEY_PARTS];
    uint16_t        lens[WC_HSE_IMPORT_KEY_PARTS];
    uint8_t         keyType = WC_HSE_KEY_TYPE_ECC_PUB;
    uint32_t        byteSz;
    uint16_t privLenU16 = WC_HSE_ECC_NO_PRIV_LEN;

    if (hseCtx == NULL || pPubKey == NULL ||
        wc_HSE_BadMuCh(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    curve = wc_HSE_EccCurveInfo(wolfCurveId);
    if (curve == NULL) {
        return WC_HSE_SRV_RSP_NOT_SUPPORTED;
    }
    byteSz = curve->byteSize;
    if (pubKeyLen != WC_HSE_ECC_COORDS * byteSz ||
        (pPrivKey != NULL && privKeyLen != byteSz)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (pPrivKey != NULL) {
        privLenU16 = (uint16_t)privKeyLen;
        keyType = WC_HSE_KEY_TYPE_ECC_PAIR;
    }
    wc_HSE_KeySetupInfo(&ki, parts, lens, keyType, curve->keyBitLen,
        keyFlags, pPrivKey, privLenU16);
    ki.specific.eccCurveId = curve->hseCurveId;
    parts[WC_HSE_IMPORT_KEY_PUB_IDX] = pPubKey;
    lens[WC_HSE_IMPORT_KEY_PUB_IDX] = (uint16_t)pubKeyLen;
    return wc_HSE_ImportKey_ex(muInstance, requestedCh,
        wc_hse_context_get_keyhandle(hseCtx), &ki, parts, lens,
        WC_HSE_DMA_MODE_NATIVE, heap);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_ExportEccPub_Run(uint8_t muInstance, int8_t requestedCh,
    uint32_t keyHandle, ecc_key* keyOut, uint8_t* keyTypeOut, void* heap)
{
    wc_HSE_PublicExport_t* data = NULL;
    const wc_HSE_EccCurveEntry_t* curve;
    uint32_t rsp;

    if (keyOut == NULL || WC_HSE_IS_INVALID_KEY_HANDLE(keyHandle)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    rsp = wc_HSE_ExportKey_ex(muInstance, requestedCh, keyHandle,
        (uint16_t)WC_HSE_ECC_PUB_MAX, 0U, NULL, &data, heap);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return rsp;
    }
    curve = wc_HSE_EccSlotCurve(&data->info);
    if (curve == NULL) {
        rsp = WC_HSE_SRV_RSP_NOT_SUPPORTED;
    }
    else if (data->pubLen != WC_HSE_ECC_COORDS * curve->byteSize) {
        rsp = WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    else {
        rsp = wc_HSE_SetEccPubCoords(keyOut, curve->wolfCurveId,
            (const uint8_t*)(data + 1), curve->byteSize, ECC_PUBLICKEY);
    }
    if (rsp == WC_HSE_SRV_RSP_OK && keyTypeOut != NULL) {
        *keyTypeOut = data->info.keyType;
    }
    WC_HSE_BUFFER_CLEANUP_EX(data,
        (uint32_t)sizeof(*data) + WC_HSE_ECC_PUB_MAX, heap);
    return rsp;
}

uint32_t wc_HSE_GenerateEccKeyPairPub_ex(wc_HSE_Context_t* hseCtx,
    uint8_t muInstance, int8_t requestedCh, int wolfCurveId, uint16_t keyFlags,
    ecc_key* keyOut, void* heap)
{
    const wc_HSE_EccCurveEntry_t* curve;
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t*       hseBuf = NULL;
    const uint8_t* segSrc = NULL;
    uint8_t*       pubPtr = NULL;
    uint32_t       pubSz = 0U;
    uint32_t       handle;
    uint32_t       rsp;
    int            sendRet;

    if (hseCtx == NULL || wc_HSE_BadMuCh(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    curve = wc_HSE_EccCurveInfo(wolfCurveId);
    if (curve == NULL) {
        return WC_HSE_SRV_RSP_NOT_SUPPORTED;
    }
    handle = wc_hse_context_get_keyhandle(hseCtx);
    if (keyOut != NULL) {
        if (wc_ecc_get_curve_idx(wolfCurveId) < 0 ||
            curve->keyBitLen > (uint16_t)MAX_ECC_BITS) {
            return WC_HSE_SRV_RSP_NOT_SUPPORTED;
        }
        pubSz = WC_HSE_ECC_COORDS * curve->byteSize;
        rsp   = wc_HSE_BufferSetup_ex(WC_HSE_SEG_SINGLE, &pubSz, &segSrc,
            &hseBuf, &pubPtr, heap);
        if (rsp != WC_HSE_SRV_RSP_OK) {
            return rsp;
        }
    }
    srvDesc = WC_HSE_PREPARE_DESC(WC_HSE_SRV_ID_ERASE_KEY, muInstance,
        requestedCh, heap);
    if (srvDesc == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, pubSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    srvDesc->hseSrv.eraseKeyReq.keyHandle       = handle;
    srvDesc->hseSrv.eraseKeyReq.eraseKeyOptions = WC_HSE_ERASE_KEY_OPT_NONE;
    (void)wc_HSE_SendServiceRequest(muInstance, requestedCh,
        (wc_hseSrvDescriptor_t*)srvDesc, &rsp);
    if (rsp == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, NULL, 0U,
            heap);
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, pubSz, heap);
        return rsp;
    }
    XMEMSET((void*)srvDesc, 0, sizeof(*srvDesc));
    srvDesc->srvId = WC_HSE_SRV_ID_KEY_GENERATE;
    rsp = WC_HSE_SRV_RSP_OK;
    srvDesc->hseSrv.keyGenReq.targetKeyHandle   = handle;
    srvDesc->hseSrv.keyGenReq.keyInfo.keyType   = WC_HSE_KEY_TYPE_ECC_PAIR;
    srvDesc->hseSrv.keyGenReq.keyInfo.keyFlags  = keyFlags;
    srvDesc->hseSrv.keyGenReq.keyInfo.keyBitLen = curve->keyBitLen;
    srvDesc->hseSrv.keyGenReq.keyInfo.specific.eccCurveId = curve->hseCurveId;
    srvDesc->hseSrv.keyGenReq.keyGenScheme      = WC_HSE_KEY_GEN_ECC_KEY_PAIR;
    srvDesc->hseSrv.keyGenReq.sch.eccKey.pPubKey = WC_HSE_HOST_ADDR(pubPtr);
    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
        (wc_hseSrvDescriptor_t*)srvDesc, &rsp);
    if (sendRet == 0 && keyOut != NULL) {
        WC_HSE_CACHE_INVALIDATE(hseBuf, WC_HSE_CACHE_ALIGN_UP(pubSz));
        rsp = wc_HSE_SetEccPubCoords(keyOut, wolfCurveId, pubPtr,
            curve->byteSize, ECC_PRIVATEKEY);
        wc_HSE_Cleanup_ex(srvDesc, heap);
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, pubSz, heap);
        if (rsp != WC_HSE_SRV_RSP_OK &&
            WC_HSE_KEY_HANDLE_CATALOG(handle) == WC_HSE_KEY_CATALOG_ID_RAM) {
            uint32_t eraseRsp = wc_HSE_EraseKey_ex(muInstance, requestedCh,
                handle, heap);
            if (eraseRsp == WC_HSE_SRV_RSP_TIMEOUT) {
                rsp = WC_HSE_SRV_RSP_TIMEOUT;
            }
        }
        return rsp;
    }
    wc_HSE_CleanupOrAbandon_ex(muInstance, requestedCh, srvDesc, hseBuf, pubSz,
        heap, rsp);
    return rsp;
}

uint32_t wc_HSE_Ecdsa_Run(const wc_HSE_Context_t* hseCtx, uint8_t muInstance,
    int8_t requestedCh, const wc_HSE_EcdsaArgs_t* args, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    wc_HSE_EcdsaDma_t dma;
    uint32_t          rsp;
    uint8_t           hashAlgo = 0U;
    int               sendRet;

    if (args != NULL && args->authDir == WC_HSE_AUTH_DIR_VERIFY &&
        args->verifyResult != NULL) {
        *args->verifyResult = WC_HSE_ECC_VERIFY_FAIL;
    }
    rsp = wc_HSE_CheckEcdsaArgs(hseCtx, muInstance, requestedCh, args,
        &hashAlgo);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return rsp;
    }
    srvDesc = wc_HSE_PrepareDescriptor_ex(WC_HSE_SRV_ID_SIGN, muInstance,
        requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    XMEMSET(&dma, 0, sizeof(dma));
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (args->dmaMode == WC_HSE_ECC_MODE_NATIVE) {
        rsp = wc_HSE_EcdsaPrepNative(muInstance, requestedCh, args, &dma, heap);
    }
    else {
        rsp = wc_HSE_EcdsaPrepBounce(args, &dma, heap);
    }
#else
    rsp = wc_HSE_EcdsaPrepBounce(args, &dma, heap);
#endif
    if (rsp != WC_HSE_SRV_RSP_OK) {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        return rsp;
    }
    srvDesc->hseSrv.signReq.accessMode     = WC_HSE_ACCESS_MODE_ONE_PASS;
    srvDesc->hseSrv.signReq.streamId       = WC_HSE_STREAM_ID_UNUSED;
    srvDesc->hseSrv.signReq.authDir        = args->authDir;
    srvDesc->hseSrv.signReq.keyHandle      =
        wc_hse_context_get_keyhandle(hseCtx);
    srvDesc->hseSrv.signReq.sgtOption      = WC_HSE_SGT_OPTION_NONE;
    srvDesc->hseSrv.signReq.bInputIsHashed = WC_HSE_ECC_INPUT_HASHED;
    srvDesc->hseSrv.signReq.signScheme.signSch = WC_HSE_SIGN_ECDSA;
    srvDesc->hseSrv.signReq.signScheme.sch.ecdsa.hashAlgo = hashAlgo;
    srvDesc->hseSrv.signReq.inputLength    = args->hashLen;
    srvDesc->hseSrv.signReq.pInput         = WC_HSE_HOST_ADDR(dma.dmaHash);
    srvDesc->hseSrv.signReq.pSignature[WC_HSE_ECC_SIG_R] =
        WC_HSE_HOST_ADDR(dma.dmaSigR);
    srvDesc->hseSrv.signReq.pSignature[WC_HSE_ECC_SIG_S] =
        WC_HSE_HOST_ADDR(dma.dmaSigS);
    srvDesc->hseSrv.signReq.pSignatureLength[WC_HSE_ECC_SIG_R] =
        WC_HSE_HOST_ADDR(dma.hseRLen);
    srvDesc->hseSrv.signReq.pSignatureLength[WC_HSE_ECC_SIG_S] =
        WC_HSE_HOST_ADDR(dma.hseSLen);
    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
        (wc_hseSrvDescriptor_t*)srvDesc, &rsp);
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (rsp == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannelUser_ex(muInstance, requestedCh, srvDesc,
            dma.hseBuf, dma.ownedSz, heap, dma.userBuf, dma.userWipe,
            dma.userWipeLen);
        return rsp;
    }
#else
    if (rsp == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(muInstance, requestedCh, srvDesc, dma.hseBuf,
            dma.ownedSz, heap);
        return rsp;
    }
#endif
    if (args->authDir == WC_HSE_AUTH_DIR_VERIFY && sendRet == 0) {
        *args->verifyResult = WC_HSE_ECC_VERIFY_OK;
        rsp                 = WC_HSE_SRV_RSP_OK;
    }
    else if (args->authDir == WC_HSE_AUTH_DIR_VERIFY &&
             rsp == WC_HSE_SRV_RSP_VERIFY_FAILED) {
        rsp = WC_HSE_SRV_RSP_OK;
    }
    else if (args->authDir == WC_HSE_AUTH_DIR_GENERATE) {
        rsp = wc_HSE_EcdsaFinishGen(args, &dma, sendRet, rsp);
    }
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(dma.hseBuf, dma.ownedSz, heap);
    return rsp;
}

uint32_t wc_HSE_EccQueryKeyBits_ex(const wc_HSE_Context_t* hseCtx,
    uint8_t muInstance, int8_t requestedCh, const ecc_key* key,
    uint32_t* keyByteSize, uint16_t* keyBitLen, void* heap)
{
    wc_hseKeyInfo_t ki;
    const wc_HSE_EccCurveEntry_t* curve;
    uint32_t        rsp;

    if (hseCtx == NULL || keyByteSize == NULL || keyBitLen == NULL ||
        wc_HSE_IsInitialized() == 0U ||
        WC_HSE_INVALID_MU_CH(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    XMEMSET(&ki, 0, sizeof(ki));
    rsp = wc_HSE_GetKeyInfo_ex(muInstance, requestedCh,
        wc_hse_context_get_keyhandle(hseCtx), &ki, heap);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return rsp;
    }
    curve = wc_HSE_EccSlotCurve(&ki);
    if (curve == NULL) {
        return WC_HSE_SRV_RSP_NOT_SUPPORTED;
    }
    if (key != NULL && key->dp != NULL && key->dp->id != curve->wolfCurveId) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    *keyByteSize = curve->byteSize;
    *keyBitLen   = ki.keyBitLen;
    return WC_HSE_SRV_RSP_OK;
}

int wc_s32k3_ecc_ensure_ctx(ecc_key* key)
{
    wc_hseKeyHandle_t handle;

    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    if (key->devCtx != NULL) {
        return 0;
    }
    if (key->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    handle = WC_HSE_KEY_HANDLE(key->id[WC_HSE_ID_CATALOG],
        key->id[WC_HSE_ID_GROUP], key->id[WC_HSE_ID_SLOT]);
    if (WC_HSE_IS_INVALID_KEY_HANDLE(handle)) {
        return BAD_FUNC_ARG;
    }
    return wc_HSE_KeyBindCtx(&key->devCtx, handle, key->heap);
}

int wc_s32k3_ecc_sw_check(const ecc_key* key)
{
    if (key == NULL || key->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if ((key->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SW_KEY) != 0U) {
        WOLFSSL_S32K3_SW_FALLBACK_PRINTF(
            "WARNING: ECC falling back to software\n");
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    return WC_NO_ERR_TRACE(MISSING_KEY);
}

int wc_s32k3_ecc_sw_pub_check(const ecc_key* key)
{
    if (key == NULL || key->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if ((key->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SW_KEY) != 0U ||
        (key->dp != NULL &&
         (!mp_iszero(key->pubkey.x) || !mp_iszero(key->pubkey.y)))) {
        WOLFSSL_S32K3_SW_FALLBACK_PRINTF(
            "WARNING: ECC verify falling back to software\n");
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    return WC_NO_ERR_TRACE(MISSING_KEY);
}

#ifdef WOLF_CRYPTO_CB_SETKEY
int wc_s32k3_ecc_setkey(ecc_key* obj, ecc_key* tmpKey, unsigned int flags,
    uint8_t mu)
{
    int isPriv = (flags & WC_HSE_SETKEY_PRIVATE) != 0U;
    int8_t   ch;
    int      ret;
    uint32_t rsp;

    if (obj == NULL || mu >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    if ((flags & WC_HSE_SETKEY_FROM_ID) != 0U) {
        ret = wc_s32k3_pk_check_id(obj->id, (word32)obj->idLen, NULL, NULL);
        if (ret != 0) {
            return ret;
        }
        if (tmpKey == NULL) {
            return BAD_FUNC_ARG;
        }
        mu = obj->id[WC_HSE_ID_MU];
        if ((obj->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) != 0U) {
            flags |= WC_HSE_SETKEY_SKIP;
        }
    }
    if (obj->devCtx == NULL && obj->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if ((flags & WC_HSE_SETKEY_SKIP) != 0U) {
        ret = wc_s32k3_ecc_ensure_ctx(obj);
        if (ret != 0) {
            return ret;
        }
        return wc_s32k3_ecc_setkey_skip(obj, tmpKey, isPriv, mu);
    }
    if (tmpKey == NULL || tmpKey->dp == NULL ||
        wc_HSE_EccCurveInfo(tmpKey->dp->id) == NULL) {
        return BAD_FUNC_ARG;
    }
    /* Derive missing public point before acquiring the MU channel so
     * ECC_TIMING_RESISTANT with an HSE-backed RNG cannot deadlock against
     * wolfSSL_CryptHwMutex in WC_HSE_SINGLE_THREADED RTOS builds. */
    if (!isPriv) {
        ret = wc_ecc_check_key(tmpKey);
    }
    else {
#ifdef ECC_TIMING_RESISTANT
        ret = wc_HSE_EccEnsurePub(tmpKey, obj->rng);
#else
        ret = wc_HSE_EccEnsurePub(tmpKey, NULL);
#endif
    }
    if (ret != 0) {
        return ret;
    }
    ret = wc_s32k3_ecc_ensure_ctx(obj);
    if (ret != 0) {
        return ret;
    }
    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &ch);
    if (ret != 0) {
        return ret;
    }
    obj->id[WC_HSE_ID_CTRL] &= (byte)~WC_HSE_CTRL_SW_KEY;
    ecc_forcezero_k(obj);
    rsp = wc_HSE_EccLoadKey_Run(tmpKey, wc_HSE_IdGetFlags(obj->id), isPriv,
        obj->heap, (wc_HSE_Context_t*)obj->devCtx, mu, ch);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        ret = wc_s32k3_ecc_fail(obj, wc_HSE_MapRsp(rsp), rsp,
            WC_HSE_ECC_NO_ERASE, mu, ch);
        wc_MU_ReleaseChannel(mu, ch);
        return ret;
    }
    ret = wc_s32k3_ecc_finish_setkey(obj, tmpKey, isPriv, mu, ch);
    wc_MU_ReleaseChannel(mu, ch);
    return ret;
}
#endif /* WOLF_CRYPTO_CB_SETKEY */

int wc_s32k3_ecc_keygen_ex(WC_RNG* rng, ecc_key* key, int size, int curveId)
{
    int      ret;

    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    if (key->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (key->id[WC_HSE_ID_MU] >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    key->id[WC_HSE_ID_CTRL] &= (byte)~WC_HSE_CTRL_SW_KEY;
    ecc_forcezero_k(key);
    curveId = wc_s32k3_ecc_resolve_curve(key, size, curveId);
    if (wc_HSE_EccCurveInfo(curveId) == NULL) {
        return ECC_CURVE_OID_E;
    }
    if ((key->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) != 0U) {
        ret = wc_s32k3_ecc_keygen_skip(key, curveId);
    }
    else {
#ifdef WOLFSSL_S32K3_ECC_NATIVE_KEYGEN
        (void)rng;
        (void)size;
        ret = wc_s32k3_ecc_keygen_native(key, curveId);
#else
        ret = wc_s32k3_ecc_keygen_sw(rng, key, size, curveId);
#endif
    }
    if (ret != 0) {
        key->id[WC_HSE_ID_CTRL] &= (byte)~WC_HSE_CTRL_SW_KEY;
        ecc_forcezero_k(key);
    }
    return ret;
}

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

static const wc_HSE_EccCurveEntry_t* wc_HSE_EccCurveInfo(int curveId)
{
    uint32_t i;

    for (i = 0U; i < WC_HSE_ECC_CURVES; i++) {
        if (curveId == s_eccCurves[i].wolfCurveId) {
            return &s_eccCurves[i];
        }
    }
    return NULL;
}

static uint32_t wc_HSE_SetEccPubCoords(ecc_key* key, int curveId,
    const uint8_t* xy, uint32_t byteSz, int keyType)
{
    if (wc_ecc_set_curve(key, WC_HSE_ECC_CURVE_AUTO_SZ, curveId) != 0) {
        return WC_HSE_SRV_RSP_NOT_SUPPORTED;
    }
    if (mp_read_unsigned_bin(key->pubkey.x, xy, byteSz) != MP_OKAY ||
        mp_read_unsigned_bin(key->pubkey.y, xy + byteSz, byteSz) != MP_OKAY) {
        wc_s32k3_ecc_clear_meta(key);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    (void)mp_set(key->pubkey.z, WC_HSE_ECC_Z_ONE);
    ecc_forcezero_k(key);
    key->type = keyType;
    return WC_HSE_SRV_RSP_OK;
}

static int wc_HSE_EccExportScalar(ecc_key* key, uint8_t* dst, uint32_t sz)
{
    mp_int* k = wc_ecc_key_get_priv(key);
    int     ret;
#ifndef USE_INTEGER_HEAP_MATH
    unsigned int bits = (unsigned int)sz * WC_HSE_BITS_PER_BYTE;
    unsigned int top = (bits - 1U) / (unsigned int)DIGIT_BIT;
    unsigned int topBits = bits - (top * (unsigned int)DIGIT_BIT);
    mp_digit     over = 0;
    unsigned int i;
#endif

    if (k == NULL) {
        ecc_put_k(key);
        return MP_VAL;
    }
#ifndef USE_INTEGER_HEAP_MATH
    /* Constant-time bounds check matching ecc_export_fits() in ecc.c. */
    for (i = top + 1U; i < (unsigned int)k->used; i++) {
        over |= k->dp[i];
    }
    if (topBits < (unsigned int)DIGIT_BIT) {
        volatile uint32_t lt =
            ((uint32_t)top - (uint32_t)k->used) >> WC_HSE_ECC_SIGN_BIT_SHIFT;
        mp_digit inUse = (mp_digit)0 - (mp_digit)lt;
        over |= (k->dp[top] & inUse) >> topBits;
    }
    if (over != 0) {
        ecc_put_k(key);
        return MP_VAL;
    }
    ret = mp_to_unsigned_bin_len_ct(k, dst, (int)sz);
#else
    ret = mp_to_unsigned_bin_len(k, dst, (int)sz);
#endif
    /* Zeroize unblinded scratch scalar under WOLFSSL_ECC_BLIND_K. */
    ecc_put_k(key);
    return ret;
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
static WC_NO_INLINE uint32_t wc_HSE_EcdsaPrepNative(uint8_t mu, int8_t ch,
    const wc_HSE_EcdsaArgs_t* args, wc_HSE_EcdsaDma_t* dma, void* heap)
{
    uint32_t metaSz = (uint32_t)(WC_HSE_ECC_SIG_COMPS * sizeof(uint32_t));
    uint32_t cleanR = args->keyByteSize;
    uint32_t cleanS = args->keyByteSize;

    dma->hseBuf = wc_HSE_BounceAcquire(mu, ch, metaSz, heap, &dma->cleanSz);
    if (dma->hseBuf == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    dma->ownedSz = WC_HSE_BOUNCE_ABANDON_SZ(metaSz);
    dma->hseRLen = (uint32_t*)(void*)dma->hseBuf;
    dma->hseSLen = (uint32_t*)(void*)(dma->hseBuf + sizeof(uint32_t));
    dma->dmaHash = args->hash;
    dma->dmaSigR = (const uint8_t*)args->sigA;
    dma->dmaSigS = (const uint8_t*)args->sigB;
    dma->userBuf = args->sigA;
    if (args->authDir == WC_HSE_AUTH_DIR_GENERATE) {
        dma->userWipe    = (uint8_t*)args->sigA;
        dma->userWipeLen = args->keyByteSize;
    }
    else {
        cleanR = *args->sigALen;
        cleanS = *args->sigBLen;
    }
    *dma->hseRLen = cleanR;
    *dma->hseSLen = cleanS;
    WC_HSE_CACHE_CLEAN(args->sigA, cleanR);
    WC_HSE_CACHE_CLEAN(args->sigB, cleanS);
    WC_HSE_CACHE_CLEAN(dma->hseBuf, dma->cleanSz);
    WC_HSE_CACHE_CLEAN(args->hash, args->hashLen);
    return WC_HSE_SRV_RSP_OK;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

static uint32_t wc_HSE_CheckEcdsaArgs(const wc_HSE_Context_t* ctx, uint8_t mu,
    int8_t ch, const wc_HSE_EcdsaArgs_t* a, uint8_t* hashAlgo)
{
    int hashRet;

    if (ctx == NULL || a == NULL || a->hash == NULL || a->sigA == NULL ||
        a->sigALen == NULL || wc_HSE_BadMuCh(mu, ch) ||
        !WC_HSE_ECC_VALID_SZ(a->keyByteSize) ||
        !WC_HSE_ECC_VALID_DIR(a->authDir) ||
        (a->authDir == WC_HSE_AUTH_DIR_VERIFY && a->verifyResult == NULL) ||
        (a->dmaMode != WC_HSE_ECC_MODE_BOUNCE &&
         a->dmaMode != WC_HSE_ECC_MODE_NATIVE)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (a->dmaMode == WC_HSE_ECC_MODE_BOUNCE &&
        a->authDir == WC_HSE_AUTH_DIR_VERIFY && *a->sigALen == 0U) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#ifndef WC_HSE_ZERO_COPY_ENABLED
    if (a->dmaMode == WC_HSE_ECC_MODE_NATIVE) {
        return WC_HSE_SRV_RSP_NOT_SUPPORTED;
    }
#else
    if (a->dmaMode == WC_HSE_ECC_MODE_NATIVE &&
        (a->sigB == NULL || a->sigBLen == NULL ||
         (a->authDir == WC_HSE_AUTH_DIR_GENERATE &&
          (*a->sigALen < a->keyByteSize || *a->sigBLen < a->keyByteSize)) ||
         (a->authDir == WC_HSE_AUTH_DIR_VERIFY &&
          (WC_HSE_ECC_SIG_LEN_BAD(*a->sigALen, a->keyByteSize) ||
           WC_HSE_ECC_SIG_LEN_BAD(*a->sigBLen, a->keyByteSize))))) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#endif
    hashRet = wc_HSE_HashLenToAlgo(a->hashLen, hashAlgo);
    if (hashRet != 0) {
        return (uint32_t)hashRet;
    }
#ifdef NO_ASN
    if (a->dmaMode == WC_HSE_ECC_MODE_BOUNCE &&
        a->authDir == WC_HSE_AUTH_DIR_GENERATE &&
        *a->sigALen < WC_HSE_ECC_SIG_COMPS * a->keyByteSize) {
        *a->sigALen = WC_HSE_ECC_SIG_COMPS * a->keyByteSize;
        return (uint32_t)BUFFER_E;
    }
#endif
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (a->dmaMode == WC_HSE_ECC_MODE_NATIVE &&
        (!wc_HSE_CanDmaIn(a->hash, a->hashLen) ||
         (a->authDir == WC_HSE_AUTH_DIR_GENERATE &&
          (!wc_HSE_CanDma(a->sigA, a->keyByteSize) ||
           !wc_HSE_CanDma(a->sigB, a->keyByteSize))) ||
         (a->authDir == WC_HSE_AUTH_DIR_VERIFY &&
          (!wc_HSE_CanDmaIn(a->sigA, *a->sigALen) ||
           !wc_HSE_CanDmaIn(a->sigB, *a->sigBLen))))) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#endif
    return WC_HSE_SRV_RSP_OK;
}

static uint32_t wc_HSE_DecodeEcdsaSig(const uint8_t* sig, uint32_t sigLen,
    uint8_t* rBuf, uint8_t* sBuf, uint16_t bits, uint32_t byteSz, void* heap)
{
#ifndef NO_ASN
    DECL_MP_INT_SIZE(r, MAX_ECC_BITS);
    DECL_MP_INT_SIZE(s, MAX_ECC_BITS);
    uint32_t ret = (uint32_t)ASN_PARSE_E;
    int      decRet;

    (void)heap;
    if (bits > (uint16_t)MAX_ECC_BITS) {
        return WC_HSE_SRV_RSP_NOT_SUPPORTED;
    }
    NEW_MP_INT_SIZE(r, MAX_ECC_BITS, heap, DYNAMIC_TYPE_ECC);
    NEW_MP_INT_SIZE(s, MAX_ECC_BITS, heap, DYNAMIC_TYPE_ECC);
#ifdef MP_INT_SIZE_CHECK_NULL
    if (r == NULL || s == NULL) {
        FREE_MP_INT_SIZE(s, heap, DYNAMIC_TYPE_ECC);
        FREE_MP_INT_SIZE(r, heap, DYNAMIC_TYPE_ECC);
        return (uint32_t)MEMORY_E;
    }
#endif
#ifdef USE_INTEGER_HEAP_MATH
    if (INIT_MP_INT_SIZE(r, MAX_ECC_BITS) != MP_OKAY) {
        FREE_MP_INT_SIZE(s, heap, DYNAMIC_TYPE_ECC);
        FREE_MP_INT_SIZE(r, heap, DYNAMIC_TYPE_ECC);
        return (uint32_t)MEMORY_E;
    }
    if (INIT_MP_INT_SIZE(s, MAX_ECC_BITS) != MP_OKAY) {
        mp_clear(r);
        FREE_MP_INT_SIZE(s, heap, DYNAMIC_TYPE_ECC);
        FREE_MP_INT_SIZE(r, heap, DYNAMIC_TYPE_ECC);
        return (uint32_t)MEMORY_E;
    }
#else
    /* MAX_ECC_BITS <= SP_INT_BITS, so INIT_MP_INT_SIZE succeeds on SP/TFM. */
    (void)INIT_MP_INT_SIZE(r, MAX_ECC_BITS);
    (void)INIT_MP_INT_SIZE(s, MAX_ECC_BITS);
#endif
    decRet = DecodeECC_DSA_Sig_Ex(sig, sigLen, r, s, WC_HSE_ECC_DER_SIG);
    if (decRet != 0) {
        ret = (uint32_t)decRet;
    }
    else if (mp_to_unsigned_bin_len(r, rBuf, (int)byteSz) == MP_OKAY &&
             mp_to_unsigned_bin_len(s, sBuf, (int)byteSz) == MP_OKAY) {
        ret = WC_HSE_SRV_RSP_OK;
    }
    mp_clear(r);
    mp_clear(s);
    FREE_MP_INT_SIZE(s, heap, DYNAMIC_TYPE_ECC);
    FREE_MP_INT_SIZE(r, heap, DYNAMIC_TYPE_ECC);
    return ret;
#else
    (void)bits;
    (void)heap;
    if (sigLen != WC_HSE_ECC_SIG_COMPS * byteSz) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    XMEMCPY(rBuf, sig, byteSz);
    XMEMCPY(sBuf, sig + byteSz, byteSz);
    return WC_HSE_SRV_RSP_OK;
#endif
}

static WC_NO_INLINE uint32_t wc_HSE_EcdsaPrepBounce(
    const wc_HSE_EcdsaArgs_t* args, wc_HSE_EcdsaDma_t* dma, void* heap)
{
    uint32_t totalSz = WC_HSE_ECC_SIG_COMPS * sizeof(uint32_t);
    uint32_t rsp = WC_HSE_SRV_RSP_OK;
    uint8_t* hash;
    uint8_t* r;
    uint8_t* s;

    /* The curve size has already been validated. Keep both lengths at
     * the aligned base, followed by the hash and fixed-width scalars. */
    totalSz += WC_HSE_ECC_SIG_COMPS * args->keyByteSize;
    if (args->hashLen > UINT32_MAX - totalSz) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    totalSz += args->hashLen;
    dma->hseBuf = (uint8_t*)wc_HSE_DmaAlloc(totalSz, heap, &dma->cleanSz);
    if (dma->hseBuf == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    dma->ownedSz = totalSz;
    dma->hseRLen = (uint32_t*)(void*)dma->hseBuf;
    dma->hseSLen = dma->hseRLen + 1;
    *dma->hseRLen = args->keyByteSize;
    *dma->hseSLen = args->keyByteSize;
    hash = dma->hseBuf + WC_HSE_ECC_SIG_COMPS * sizeof(uint32_t);
    r = hash + args->hashLen;
    s = r + args->keyByteSize;
    XMEMCPY(hash, args->hash, args->hashLen);
    dma->dmaHash = hash;
    dma->dmaSigR = r;
    dma->dmaSigS = s;
    if (args->authDir == WC_HSE_AUTH_DIR_VERIFY) {
        rsp = wc_HSE_DecodeEcdsaSig((const uint8_t*)args->sigA, *args->sigALen,
            r, s, args->keyBitLen, args->keyByteSize, heap);
    }
    if (rsp != WC_HSE_SRV_RSP_OK) {
        WC_HSE_BUFFER_CLEANUP_EX(dma->hseBuf, totalSz, heap);
        dma->hseBuf = NULL;
        return rsp;
    }
    WC_HSE_CACHE_CLEAN(dma->hseBuf, dma->cleanSz);
    return WC_HSE_SRV_RSP_OK;
}

static WC_NO_INLINE uint32_t wc_HSE_EcdsaFinishGen(
    const wc_HSE_EcdsaArgs_t* args, const wc_HSE_EcdsaDma_t* dma, int sendRet,
    uint32_t rsp)
{
#ifndef NO_ASN
    word32 derLen;
    int    encRet;
#else
    uint32_t rawSz;
#endif

    if (sendRet == 0) {
        WC_HSE_CACHE_INVALIDATE(dma->hseBuf, dma->cleanSz);
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (args->dmaMode == WC_HSE_ECC_MODE_NATIVE && sendRet == 0) {
        WC_HSE_CACHE_INVALIDATE(args->sigA, args->keyByteSize);
        WC_HSE_CACHE_INVALIDATE(args->sigB, args->keyByteSize);
    }
#endif
    if (sendRet == 0 &&
        (WC_HSE_ECC_SIG_LEN_BAD(*dma->hseRLen, args->keyByteSize) ||
         WC_HSE_ECC_SIG_LEN_BAD(*dma->hseSLen, args->keyByteSize))) {
        rsp     = WC_HSE_SRV_RSP_INVALID_PARAM;
        sendRet = -1;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (args->dmaMode == WC_HSE_ECC_MODE_NATIVE && sendRet != 0) {
        wc_HSE_WipeDmaOutput((uint8_t*)args->sigA, args->keyByteSize);
        wc_HSE_WipeDmaOutput((uint8_t*)args->sigB, args->keyByteSize);
        *args->sigALen = 0U;
        *args->sigBLen = 0U;
        return rsp;
    }
    if (args->dmaMode == WC_HSE_ECC_MODE_NATIVE) {
        *args->sigALen = *dma->hseRLen;
        *args->sigBLen = *dma->hseSLen;
        return WC_HSE_SRV_RSP_OK;
    }
#endif
    if (sendRet != 0) {
        return rsp;
    }
#ifndef NO_ASN
    derLen = (word32)(*args->sigALen);
    encRet = wc_ecc_rs_raw_to_sig(dma->dmaSigR, (word32)(*dma->hseRLen),
        dma->dmaSigS, (word32)(*dma->hseSLen), (uint8_t*)args->sigA, &derLen);
    if (encRet != 0) {
        return (uint32_t)encRet;
    }
    *args->sigALen = (uint32_t)derLen;
    return WC_HSE_SRV_RSP_OK;
#else
    rawSz = WC_HSE_ECC_SIG_COMPS * args->keyByteSize;
    XMEMSET(args->sigA, 0, rawSz);
    XMEMCPY((uint8_t*)args->sigA + (args->keyByteSize - *dma->hseRLen),
        dma->dmaSigR, *dma->hseRLen);
    XMEMCPY((uint8_t*)args->sigA + args->keyByteSize +
        (args->keyByteSize - *dma->hseSLen), dma->dmaSigS, *dma->hseSLen);
    *args->sigALen = rawSz;
    return WC_HSE_SRV_RSP_OK;
#endif
}

static void wc_s32k3_ecc_clear_meta(ecc_key* obj)
{
    obj->dp   = NULL;
    obj->idx  = 0;
    obj->type = WC_HSE_ECC_TYPE_NONE;
    mp_zero(obj->pubkey.x);
    mp_zero(obj->pubkey.y);
    mp_zero(obj->pubkey.z);
    return;
}

static int wc_s32k3_ecc_fail(ecc_key* obj, int ret, uint32_t rsp,
    int allowErase, uint8_t mu, int8_t ch)
{
    wc_s32k3_ecc_clear_meta(obj);
    ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid = WC_HSE_ECC_CTX_FAILED;
    if (allowErase && rsp != WC_HSE_SRV_RSP_TIMEOUT &&
        obj->id[WC_HSE_ID_CATALOG] == WC_HSE_KEY_CATALOG_ID_RAM) {
        uint32_t eraseRsp = wc_HSE_EraseKey_ex(mu, ch,
            wc_hse_context_get_keyhandle((wc_HSE_Context_t*)obj->devCtx),
            obj->heap);
        if (eraseRsp == WC_HSE_SRV_RSP_TIMEOUT) {
            return WC_TIMEOUT_E;
        }
    }
    return ret;
}

#ifdef WOLF_CRYPTO_CB_SETKEY
static int wc_s32k3_ecc_finish_setkey(ecc_key* obj, ecc_key* tmp, int isPriv,
    uint8_t mu, int8_t ch)
{
    int ret = wc_ecc_set_curve(obj, wc_ecc_size(tmp), tmp->dp->id);
#ifdef WC_HSE_ECC_KEEP_SW_PRIV
    mp_int* privK;
#endif

    if (ret == 0) {
        ret = wc_ecc_copy_point(&tmp->pubkey, &obj->pubkey);
    }
    if (ret != 0) {
        return wc_s32k3_ecc_fail(obj, ret, WC_HSE_SRV_RSP_OK,
            WC_HSE_ECC_ERASE_RAM, mu, ch);
    }
    obj->type = ECC_PUBLICKEY;
    if (isPriv) {
        obj->type = ECC_PRIVATEKEY;
    }
#ifdef WC_HSE_ECC_KEEP_SW_PRIV
    if (!isPriv) {
        ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid = WC_HSE_ECC_CTX_NONE;
        return 0;
    }
    privK = wc_ecc_key_get_priv(tmp);
    ret   = MP_VAL;
    if (privK != NULL) {
        ret = mp_copy(privK, ecc_get_k_raw(obj));
    }
    ecc_put_k(tmp);
    if (ret != MP_OKAY) {
        ecc_forcezero_k(obj);
        return wc_s32k3_ecc_fail(obj, ret, WC_HSE_SRV_RSP_OK,
            WC_HSE_ECC_ERASE_RAM, mu, ch);
    }
    obj->id[WC_HSE_ID_CTRL] |= WC_HSE_CTRL_SW_KEY;
#endif
    ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid = WC_HSE_ECC_CTX_NONE;
    return 0;
}

static WC_NO_INLINE int wc_s32k3_ecc_setkey_skip(ecc_key* obj,
    const ecc_key* tmpKey, int isPriv, uint8_t mu)
{
    wc_hseKeyInfo_t ki;
    uint32_t        byteSz = 0U;
    uint32_t        rsp;
    int8_t          ch;
    int             slotCurve = ECC_CURVE_DEF;
    int             ret;

    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &ch);
    if (ret != 0) {
        return ret;
    }
    XMEMSET(&ki, 0, sizeof(ki));
    rsp = wc_HSE_GetKeyInfo_ex(mu, ch,
        wc_hse_context_get_keyhandle((wc_HSE_Context_t*)obj->devCtx),
        &ki, obj->heap);
    wc_MU_ReleaseChannel(mu, ch);
    obj->id[WC_HSE_ID_CTRL] &= (byte)~WC_HSE_CTRL_SW_KEY;
    ecc_forcezero_k(obj);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return wc_s32k3_ecc_fail(obj, wc_HSE_MapRsp(rsp), rsp,
            WC_HSE_ECC_NO_ERASE, 0U, 0);
    }
    if ((isPriv && ki.keyType != WC_HSE_KEY_TYPE_ECC_PAIR) ||
        (ki.keyType != WC_HSE_KEY_TYPE_ECC_PAIR &&
         ki.keyType != WC_HSE_KEY_TYPE_ECC_PUB)) {
        return wc_s32k3_ecc_fail(obj, BAD_FUNC_ARG, WC_HSE_SRV_RSP_OK,
            WC_HSE_ECC_NO_ERASE, 0U, 0);
    }
    if (wc_HSE_EccKeyInfoToCurve(&ki, &slotCurve, &byteSz) != 0 ||
        (tmpKey != NULL && tmpKey->dp != NULL && tmpKey->dp->id != slotCurve)) {
        return wc_s32k3_ecc_fail(obj, ECC_CURVE_OID_E, WC_HSE_SRV_RSP_OK,
            WC_HSE_ECC_NO_ERASE, 0U, 0);
    }
    wc_s32k3_ecc_clear_meta(obj);
    ret = wc_ecc_set_curve(obj, WC_HSE_ECC_CURVE_AUTO_SZ, slotCurve);
    if (ret != 0) {
        return wc_s32k3_ecc_fail(obj, ret, WC_HSE_SRV_RSP_OK,
            WC_HSE_ECC_NO_ERASE, 0U, 0);
    }
    obj->type = isPriv ? ECC_PRIVATEKEY : ECC_PUBLICKEY;
    ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid = WC_HSE_ECC_CTX_NONE;
    return 0;
}
#endif /* WOLF_CRYPTO_CB_SETKEY */

#if defined(WC_S32_CRYPTOCB_ECDSA_SIGN) || defined(WC_S32_CRYPTOCB_ECDSA_VERIFY)
int wc_s32k3_ecdsa_op_ex(const wc_CryptoInfo* info, ecc_key* key,
    uint8_t authDir, int8_t ch)
{
    wc_HSE_EcdsaArgs_t args;
    uint32_t           bounceLen = 0U;
    uint32_t           rsp;
    word32*            sigOutLen = NULL;
    int                ret;

    /* The PK dispatcher has validated the selected union member. */
    XMEMSET(&args, 0, sizeof(args));
#ifdef WC_S32_CRYPTOCB_ECDSA_SIGN
    if (authDir == WC_HSE_AUTH_DIR_GENERATE) {
        args.hash = info->pk.eccsign.in;
        args.hashLen = info->pk.eccsign.inlen;
        args.sigA = info->pk.eccsign.out;
        sigOutLen = info->pk.eccsign.outlen;
        bounceLen = (uint32_t)*sigOutLen;
    }
#endif
#ifdef WC_S32_CRYPTOCB_ECDSA_VERIFY
    if (authDir == WC_HSE_AUTH_DIR_VERIFY) {
        args.hash = info->pk.eccverify.hash;
        args.hashLen = info->pk.eccverify.hashlen;
        args.sigA = (void*)info->pk.eccverify.sig;
        args.verifyResult = info->pk.eccverify.res;
        bounceLen = (uint32_t)info->pk.eccverify.siglen;
    }
#endif
    ret = wc_s32k3_ecc_ensure_ctx(key);
    if (ret != 0) {
        return ret;
    }
    if (((const wc_HSE_Context_t*)key->devCtx)->hseContextValid ==
        WC_HSE_ECC_CTX_FAILED) {
        return WC_HW_E;
    }
    rsp = wc_HSE_EccQueryKeyBits_ex((const wc_HSE_Context_t*)key->devCtx,
        key->id[WC_HSE_ID_MU], ch, key, &args.keyByteSize, &args.keyBitLen,
        key->heap);
    if (rsp == WC_HSE_SRV_RSP_NOT_SUPPORTED) {
        return (authDir == WC_HSE_AUTH_DIR_VERIFY) ?
               wc_s32k3_ecc_sw_pub_check(key) : wc_s32k3_ecc_sw_check(key);
    }
    if (rsp == WC_HSE_SRV_RSP_INVALID_PARAM) {
        return BAD_FUNC_ARG;
    }
    if (rsp != WC_HSE_SRV_RSP_OK && rsp != WC_HSE_SRV_RSP_TIMEOUT &&
        (key->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SW_KEY) != 0U) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (rsp != WC_HSE_SRV_RSP_OK) {
        if (rsp != WC_HSE_SRV_RSP_TIMEOUT && rsp >= 0xFFFF0000UL) {
            return (int)rsp;
        }
        return wc_HSE_MapRsp(rsp);
    }
    args.sigALen      = &bounceLen;
    args.authDir      = authDir;
    args.dmaMode      = WC_HSE_ECC_MODE_BOUNCE;
    rsp = wc_HSE_Ecdsa_Run((const wc_HSE_Context_t*)key->devCtx,
        key->id[WC_HSE_ID_MU], ch, &args, key->heap);
    if (rsp == (uint32_t)WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
        return (authDir == WC_HSE_AUTH_DIR_VERIFY) ?
               wc_s32k3_ecc_sw_pub_check(key) : wc_s32k3_ecc_sw_check(key);
    }
    if (rsp == (uint32_t)WC_NO_ERR_TRACE(BUFFER_E) &&
        sigOutLen != NULL) {
        *sigOutLen = (word32)bounceLen;
        return BUFFER_E;
    }
    if (rsp != WC_HSE_SRV_RSP_OK) {
        if (rsp != WC_HSE_SRV_RSP_TIMEOUT && rsp >= 0xFFFF0000UL) {
            return (int)rsp;
        }
        return wc_HSE_MapRsp(rsp);
    }
    if (sigOutLen != NULL) {
        *sigOutLen = (word32)bounceLen;
    }
    return 0;
}
#endif /* WC_S32_CRYPTOCB_ECDSA_SIGN || WC_S32_CRYPTOCB_ECDSA_VERIFY */

static int wc_s32k3_ecc_resolve_curve(const ecc_key* key, int size, int curveId)
{
    uint32_t i;

    if (curveId != ECC_CURVE_DEF && curveId != 0) {
        return curveId;
    }
    if (key->dp != NULL && size == 0) {
        return key->dp->id;
    }
    for (i = 0U; i < WC_HSE_ECC_CURVES; i++) {
        if (size > 0 && (uint32_t)size == s_eccCurves[i].byteSize) {
            return s_eccCurves[i].wolfCurveId;
        }
    }
    return curveId;
}

static int wc_s32k3_ecc_keygen_skip(ecc_key* key, int curveId)
{
    int8_t   ch;
    uint8_t  keyType = 0U;
    uint32_t rsp;
    int      ret;
    int      failRet = 0;

    ret = wc_s32k3_ecc_ensure_ctx(key);
    if (ret != 0) {
        return ret;
    }
    ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY, &ch);
    if (ret != 0) {
        return ret;
    }
    rsp = wc_HSE_ExportEccPub_Run(key->id[WC_HSE_ID_MU], ch,
        wc_hse_context_get_keyhandle((wc_HSE_Context_t*)key->devCtx), key,
        &keyType, key->heap);
    wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], ch);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        failRet = wc_HSE_MapRsp(rsp);
    }
    else if (key->dp == NULL || key->dp->id != curveId) {
        failRet = ECC_CURVE_OID_E;
    }
    else if (keyType != WC_HSE_KEY_TYPE_ECC_PAIR) {
        failRet = BAD_FUNC_ARG;
    }
    if (failRet != 0) {
        return wc_s32k3_ecc_fail(key, failRet, WC_HSE_SRV_RSP_OK,
            WC_HSE_ECC_NO_ERASE, 0U, 0);
    }
    key->type = ECC_PRIVATEKEY;
    ((wc_HSE_Context_t*)key->devCtx)->hseContextValid = WC_HSE_ECC_CTX_NONE;
    return 0;
}

#ifdef WOLFSSL_S32K3_ECC_NATIVE_KEYGEN
static int wc_s32k3_ecc_keygen_native(ecc_key* key, int curveId)
{
    int8_t   ch;
    uint32_t rsp;
    int      ret;

    ret = wc_s32k3_ecc_ensure_ctx(key);
    if (ret != 0) {
        return ret;
    }
    ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY, &ch);
    if (ret != 0) {
        return ret;
    }
    rsp = wc_HSE_GenerateEccKeyPairPub_ex((wc_HSE_Context_t*)key->devCtx,
        key->id[WC_HSE_ID_MU], ch, curveId, wc_HSE_IdGetFlags(key->id), key,
        key->heap);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        ret = wc_s32k3_ecc_fail(key, wc_HSE_MapRsp(rsp), rsp,
            WC_HSE_ECC_NO_ERASE, key->id[WC_HSE_ID_MU], ch);
        wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], ch);
        return ret;
    }
    ((wc_HSE_Context_t*)key->devCtx)->hseContextValid = WC_HSE_ECC_CTX_NONE;
    wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], ch);
    return 0;
}
#else
#if !defined(WC_NO_RNG) && defined(WOLF_CRYPTO_CB_SETKEY)
static int wc_s32k3_ecc_keygen_local_rng(ecc_key* key, int size, int curveId,
    ecc_key* tmp)
{
    WC_DECLARE_VAR(localRng, WC_RNG, 1, NULL);
    int ret;

    WC_ALLOC_VAR_EX(localRng, WC_RNG, 1, key->heap, DYNAMIC_TYPE_RNG,
        return MEMORY_E);
    ret = wc_InitRng_ex(localRng, key->heap, key->devId);
    if (ret == 0) {
        (void)wc_ecc_set_rng(tmp, localRng);
        ret = wc_ecc_make_key_ex(localRng, size, tmp, curveId);
        (void)wc_ecc_set_rng(tmp, NULL);
        wc_FreeRng(localRng);
    }
    WC_FREE_VAR_EX(localRng, key->heap, DYNAMIC_TYPE_RNG);
    return ret;
}
#endif

static int wc_s32k3_ecc_keygen_sw(WC_RNG* rng, ecc_key* key, int size,
    int curveId)
{
#if defined(WC_NO_RNG) || !defined(WOLF_CRYPTO_CB_SETKEY)
    (void)rng;
    (void)key;
    (void)size;
    (void)curveId;
    return NOT_COMPILED_IN;
#else
    ecc_key* tmp;
    int      ret;

    tmp = (ecc_key*)XMALLOC(sizeof(ecc_key), key->heap, DYNAMIC_TYPE_ECC);
    if (tmp == NULL) {
        return MEMORY_E;
    }
    ret = wc_ecc_init_ex(tmp, key->heap, INVALID_DEVID);
    if (ret != 0) {
        XFREE(tmp, key->heap, DYNAMIC_TYPE_ECC);
        return ret;
    }
    if (rng != NULL) {
        (void)wc_ecc_set_rng(tmp, rng);
        ret = wc_ecc_make_key_ex(rng, size, tmp, curveId);
        (void)wc_ecc_set_rng(tmp, NULL);
    }
    else {
        ret = wc_s32k3_ecc_keygen_local_rng(key, size, curveId, tmp);
    }
    if (ret == 0) {
        ret = wc_s32k3_ecc_setkey_ex(key, tmp, WC_HSE_ECC_SETKEY_PRIV,
            WC_HSE_ECC_DO_IMPORT, key->id[WC_HSE_ID_MU]);
    }
    wc_ecc_free(tmp);
    wc_ForceZero(tmp, sizeof(*tmp));
    XFREE(tmp, key->heap, DYNAMIC_TYPE_ECC);
    return ret;
#endif /* WC_NO_RNG || !WOLF_CRYPTO_CB_SETKEY */
}
#endif /* WOLFSSL_S32K3_ECC_NATIVE_KEYGEN */

#endif /* HAVE_ECC && WOLFSSL_S32K3_ECC */
#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
