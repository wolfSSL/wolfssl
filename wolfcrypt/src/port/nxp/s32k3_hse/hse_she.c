/* hse_she.c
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

/* S32K3 HSE SHE (Secure Hardware Extension) HAL and CryptoCB backend. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#if defined(WOLFSSL_SHE) && defined(WOLFSSL_S32K3_SHE)

#define WC_S32K3_SHE_INTERNAL
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_she_source_cb.h>

#ifndef WOLFSSL_SHE_EXTENDED
    #error "WOLFSSL_S32K3_SHE requires WOLFSSL_SHE_EXTENDED"
#endif
#ifndef WOLF_PRIVATE_KEY_ID
    #error "WOLFSSL_S32K3_SHE requires WOLF_PRIVATE_KEY_ID"
#endif

/* =============================================================================
 *  File-Scoped Macros, Types & Static Storage
 * ===========================================================================*/

#define WC_HSE_SHE_CHALL_SZ         16U
#define WC_HSE_SHE_SREG_SZ          1U
#define WC_HSE_SHE_MAC_SZ           16U

#define WC_HSE_SHE_GETID_SEGS       4U
#define WC_HSE_SHE_GETID_SEG_CHALL  0U
#define WC_HSE_SHE_GETID_SEG_UID    1U
#define WC_HSE_SHE_GETID_SEG_SREG   2U
#define WC_HSE_SHE_GETID_SEG_MAC    3U

#define WC_HSE_SHE_LOAD_SEGS        5U
#define WC_HSE_SHE_LOAD_SEG_M1      0U
#define WC_HSE_SHE_LOAD_SEG_M2      1U
#define WC_HSE_SHE_LOAD_SEG_M3      2U
#define WC_HSE_SHE_LOAD_SEG_M4      3U
#define WC_HSE_SHE_LOAD_SEG_M5      4U

#define WC_HSE_SHE_MAX_SEGS         5U

#ifdef WC_HSE_ZERO_COPY_ENABLED
    #define WC_HSE_SHE_IS_NATIVE(p) ((p) == WC_HSE_DMA_PATH_NATIVE)
#else
    #define WC_HSE_SHE_IS_NATIVE(p) ((void)(p), 0)
#endif

#if defined(WC_HSE_SHE_CRYPTOCB_ZERO_COPY) && defined(WC_HSE_ZERO_COPY_ENABLED)
    #define WC_HSE_SHE_CRYPTOCB_LOAD_MODE WC_HSE_SHE_MODE_AUTO
#else
    #define WC_HSE_SHE_CRYPTOCB_LOAD_MODE WC_HSE_SHE_MODE_BOUNCE
#endif

typedef struct {
    uint32_t        srvId;
    uint8_t         nSegs;
    uint8_t         nIn;
    uint8_t         sheGroupIndex;
    const uint32_t* sizes;
    const void*     userPtrs[WC_HSE_SHE_MAX_SEGS];
} wc_HSE_SheOp_t;

static const uint32_t s_sheGetIdSizes[WC_HSE_SHE_GETID_SEGS] = {
    WC_HSE_SHE_CHALL_SZ, WC_SHE_UID_SZ, WC_HSE_SHE_SREG_SZ, WC_HSE_SHE_MAC_SZ
};
static const uint32_t s_sheLoadSizes[WC_HSE_SHE_LOAD_SEGS] = {
    WC_SHE_M1_SZ, WC_SHE_M2_SZ, WC_SHE_M3_SZ, WC_SHE_M4_SZ, WC_SHE_M5_SZ
};

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

#ifdef WC_HSE_ZERO_COPY_ENABLED
static int      wc_HSE_SheSelectBounce(int canZc, int dmaMode);
static int      wc_HSE_SheCanZeroCopy(const wc_HSE_SheOp_t* op);
#endif
static void     wc_HSE_SheFillDesc(volatile wc_hseSrvDescriptor_t* srvDesc,
                                   const wc_HSE_SheOp_t* op,
                                   const void* const dmaPtrs[
                                       WC_HSE_SHE_MAX_SEGS]);
static uint32_t wc_HSE_SheExec(uint8_t muInstance, int8_t requestedCh,
                               const wc_HSE_SheOp_t* op, int dmaMode,
                               void* heap);
static int      wc_s32k3_she_slot_to_keyid(uint8_t catalog, uint8_t group,
                                           uint8_t slot);
static int      wc_s32k3_she_target_matches(byte reqTargetId, int targetId,
                                            uint8_t groupIdx);
static WC_NO_INLINE int wc_S32K3_SheGenerateM1M2M3(
    wc_SHE* she, wc_CryptoInfo* info);
static WC_NO_INLINE int wc_S32K3_SheGenerateM4M5(
    wc_SHE* she, wc_CryptoInfo* info);
static WC_NO_INLINE int wc_S32K3_SheGetUid(
    wc_SHE* she, wc_CryptoInfo* info);

/* =============================================================================
 *  Callable Functions
 * ===========================================================================*/

/* Core SHE GetId HAL engine (cross-TU with hse_she_api.c and CryptoCB). */
uint32_t wc_HSE_SheGetId_Run(uint8_t muInstance, int8_t requestedCh,
                             const byte* challenge, byte* uid,
                             byte* sreg, byte* mac, int dmaMode, void* heap)
{
    wc_HSE_SheOp_t op;

    XMEMSET(&op, 0, sizeof(op));
    op.srvId = WC_HSE_SRV_ID_SHE_GET_ID;
    op.nSegs = WC_HSE_SHE_GETID_SEGS;
    op.nIn = WC_HSE_SHE_GETID_SEG_UID;
    op.sizes = s_sheGetIdSizes;
    op.sheGroupIndex = WC_S32K3_SHE_GRP_0;

    op.userPtrs[WC_HSE_SHE_GETID_SEG_CHALL] = challenge;
    op.userPtrs[WC_HSE_SHE_GETID_SEG_UID] = uid;
    op.userPtrs[WC_HSE_SHE_GETID_SEG_SREG] = sreg;
    op.userPtrs[WC_HSE_SHE_GETID_SEG_MAC] = mac;

    return wc_HSE_SheExec(muInstance, requestedCh, &op, dmaMode, heap);
}

/* Core SHE LoadKey HAL engine (cross-TU with hse_she_api.c and CryptoCB). */
uint32_t wc_HSE_SheLoadKey_Run(uint8_t muInstance, int8_t requestedCh,
                               uint8_t sheGroupIndex, const byte* m1,
                               const byte* m2, const byte* m3, byte* m4,
                               byte* m5, int dmaMode, void* heap)
{
    wc_HSE_SheOp_t op;

    XMEMSET(&op, 0, sizeof(op));
    op.srvId = WC_HSE_SRV_ID_SHE_LOAD_KEY;
    op.nSegs = WC_HSE_SHE_LOAD_SEGS;
    op.nIn = WC_HSE_SHE_LOAD_SEG_M4;
    op.sizes = s_sheLoadSizes;
    op.sheGroupIndex = sheGroupIndex;

    op.userPtrs[WC_HSE_SHE_LOAD_SEG_M1] = m1;
    op.userPtrs[WC_HSE_SHE_LOAD_SEG_M2] = m2;
    op.userPtrs[WC_HSE_SHE_LOAD_SEG_M3] = m3;
    op.userPtrs[WC_HSE_SHE_LOAD_SEG_M4] = m4;
    op.userPtrs[WC_HSE_SHE_LOAD_SEG_M5] = m5;

    return wc_HSE_SheExec(muInstance, requestedCh, &op, dmaMode, heap);
}

int wc_S32K3_CryptoCb_SHE(wc_CryptoInfo* info)
{
    wc_SHE* she;

    if (info == NULL || info->algo_type != WC_ALGO_TYPE_SHE ||
        info->she.she == NULL) {
        return BAD_FUNC_ARG;
    }

    she = (wc_SHE*)info->she.she;

    /* Require exact 7-byte HSE id[]; other lengths fall back to SW. */
    if (she->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    switch (info->she.type) {
        case WC_SHE_GENERATE_M1M2M3:
            WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(
                "\t==> CryptoCB: SHE GenerateM1M2M3\n");
            return wc_S32K3_SheGenerateM1M2M3(she, info);

        case WC_SHE_GENERATE_M4M5:
            WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(
                "\t==> CryptoCB: SHE GenerateM4M5\n");
            return wc_S32K3_SheGenerateM4M5(she, info);

        case WC_SHE_GET_UID:
            WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(
                "\t==> CryptoCB: SHE GetUID\n");
            return wc_S32K3_SheGetUid(she, info);

        case WC_SHE_GET_COUNTER:
        case WC_SHE_EXPORT_KEY:
        default:
            WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(
                "\t==> CryptoCB: SHE unsupported type=%d\n", info->she.type);
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
}

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

#ifdef WC_HSE_ZERO_COPY_ENABLED
/* Select SHE DMA path: BOUNCE, NATIVE, or INVALID. */
static int wc_HSE_SheSelectBounce(int canZc, int dmaMode)
{
    if (dmaMode == WC_HSE_SHE_MODE_BOUNCE) {
        return WC_HSE_DMA_PATH_BOUNCE;
    }
    if (canZc) {
        return WC_HSE_DMA_PATH_NATIVE;
    }
    if (dmaMode == WC_HSE_SHE_MODE_NATIVE) {
        return WC_HSE_DMA_PATH_INVALID;
    }
    return WC_HSE_DMA_PATH_BOUNCE;
}

static int wc_HSE_SheCanZeroCopy(const wc_HSE_SheOp_t* op)
{
    uint32_t i;

    for (i = 0U; i < op->nIn; i++) {
        if (!wc_HSE_CanDmaIn(op->userPtrs[i], op->sizes[i])) {
            return 0;
        }
    }
    for (i = op->nIn; i < op->nSegs; i++) {
#ifdef WC_HSE_DISABLE_CACHE_MANAGEMENT
        if (!wc_HSE_CanDma(op->userPtrs[i], op->sizes[i])) {
            return 0;
        }
#else
        if (!wc_HSE_CanDmaIn(op->userPtrs[i], op->sizes[i])) {
            return 0;
        }
#endif
    }
    return 1;
}

#endif /* WC_HSE_ZERO_COPY_ENABLED */

static void wc_HSE_SheFillDesc(volatile wc_hseSrvDescriptor_t* srvDesc,
                               const wc_HSE_SheOp_t* op,
                               const void* const dmaPtrs[WC_HSE_SHE_MAX_SEGS])
{
    if (op->srvId == WC_HSE_SRV_ID_SHE_GET_ID) {
        srvDesc->hseSrv.sheGetIdReq.pChallenge =
            WC_HSE_HOST_ADDR(dmaPtrs[WC_HSE_SHE_GETID_SEG_CHALL]);
        srvDesc->hseSrv.sheGetIdReq.pId =
            WC_HSE_HOST_ADDR(dmaPtrs[WC_HSE_SHE_GETID_SEG_UID]);
        srvDesc->hseSrv.sheGetIdReq.pSreg =
            WC_HSE_HOST_ADDR(dmaPtrs[WC_HSE_SHE_GETID_SEG_SREG]);
        srvDesc->hseSrv.sheGetIdReq.pMac =
            WC_HSE_HOST_ADDR(dmaPtrs[WC_HSE_SHE_GETID_SEG_MAC]);
        return;
    }
    srvDesc->hseSrv.sheLoadKeyReq.sheGroupIndex = op->sheGroupIndex;
    srvDesc->hseSrv.sheLoadKeyReq.pM1 =
        WC_HSE_HOST_ADDR(dmaPtrs[WC_HSE_SHE_LOAD_SEG_M1]);
    srvDesc->hseSrv.sheLoadKeyReq.pM2 =
        WC_HSE_HOST_ADDR(dmaPtrs[WC_HSE_SHE_LOAD_SEG_M2]);
    srvDesc->hseSrv.sheLoadKeyReq.pM3 =
        WC_HSE_HOST_ADDR(dmaPtrs[WC_HSE_SHE_LOAD_SEG_M3]);
    srvDesc->hseSrv.sheLoadKeyReq.pM4 =
        WC_HSE_HOST_ADDR(dmaPtrs[WC_HSE_SHE_LOAD_SEG_M4]);
    srvDesc->hseSrv.sheLoadKeyReq.pM5 =
        WC_HSE_HOST_ADDR(dmaPtrs[WC_HSE_SHE_LOAD_SEG_M5]);
    return;
}

static uint32_t wc_HSE_SheExec(uint8_t muInstance, int8_t requestedCh,
                               const wc_HSE_SheOp_t* op, int dmaMode,
                               void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    const void* dmaPtrs[WC_HSE_SHE_MAX_SEGS];
    uint8_t* hseBuf = NULL;
    const void* userBuf = NULL;
    uint8_t* userWipe = NULL;
    uint32_t userWipeLen = 0U;
    uint32_t bounceSz = 0U;
    uint32_t paddedSz = 0U;
    uint32_t firstBounce = 0U;
    uint8_t* part;
    uint32_t response = WC_HSE_SRV_RSP_GENERAL_ERROR;
    uint32_t i;
    int dmaPath = WC_HSE_DMA_PATH_BOUNCE;
#ifdef WC_HSE_ZERO_COPY_ENABLED
    int canZc = 0;
#endif

    if (wc_HSE_BadMuCh(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    for (i = 0U; i < op->nSegs; i++) {
        if (op->userPtrs[i] == NULL) {
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
    }

#ifdef WC_HSE_ZERO_COPY_ENABLED
    canZc = wc_HSE_SheCanZeroCopy(op);
    dmaPath = wc_HSE_SheSelectBounce(canZc, dmaMode);
    if (dmaPath == WC_HSE_DMA_PATH_INVALID) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#else
    (void)dmaMode;
#endif

    srvDesc = wc_HSE_PrepareDescriptor_ex(op->srvId, muInstance, requestedCh,
                                          heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    /* Native inputs stay in place. With cache management, isolate
     * even small native outputs from neighbouring cache lines. */
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (WC_HSE_SHE_IS_NATIVE(dmaPath)) {
#ifdef WC_HSE_DISABLE_CACHE_MANAGEMENT
        firstBounce = op->nSegs;
#else
        firstBounce = op->nIn;
#endif
    }
#else
    (void)dmaPath;
#endif
    for (i = 0U; i < firstBounce; i++) {
        dmaPtrs[i] = op->userPtrs[i];
        WC_HSE_CACHE_CLEAN(dmaPtrs[i], op->sizes[i]);
    }
    /* Both layouts consist exclusively of fixed SHE field sizes. */
    for (i = firstBounce; i < op->nSegs; i++) {
        bounceSz += op->sizes[i];
    }
    if (bounceSz != 0U) {
        hseBuf = (uint8_t*)wc_HSE_DmaAlloc(bounceSz, heap, &paddedSz);
        if (hseBuf == NULL) {
            wc_HSE_Cleanup_ex(srvDesc, heap);
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
        part = hseBuf;
        for (i = firstBounce; i < op->nSegs; i++) {
            dmaPtrs[i] = part;
            if (i < op->nIn) {
                XMEMCPY(part, op->userPtrs[i], op->sizes[i]);
            }
            part += op->sizes[i];
        }
        WC_HSE_CACHE_CLEAN(hseBuf, paddedSz);
    }

    wc_HSE_SheFillDesc(srvDesc, op, dmaPtrs);
    (void)wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                    (wc_hseSrvDescriptor_t*)srvDesc, &response);
    /* Only indices at or above nIn refer to writable caller buffers. */
    if (response == WC_HSE_SRV_RSP_OK) {
        if (hseBuf != NULL) {
            WC_HSE_CACHE_INVALIDATE(hseBuf, paddedSz);
            for (i = op->nIn; i < op->nSegs; i++) {
                XMEMCPY((byte*)(uintptr_t)op->userPtrs[i], dmaPtrs[i],
                        op->sizes[i]);
            }
        }
    }
    else {
        WOLFSSL_HSE_DEBUG_PRINTF("ERROR: SHE op 0x%08X failed: 0x%08X\n",
                                 (unsigned int)op->srvId,
                                 (unsigned int)response);
#if defined(WC_HSE_ZERO_COPY_ENABLED) && \
    defined(WC_HSE_DISABLE_CACHE_MANAGEMENT)
        if (WC_HSE_SHE_IS_NATIVE(dmaPath) &&
            response != WC_HSE_SRV_RSP_TIMEOUT) {
            for (i = op->nIn; i < op->nSegs; i++) {
                wc_HSE_WipeDmaOutput((byte*)(uintptr_t)op->userPtrs[i],
                                     op->sizes[i]);
            }
        }
#endif
    }

#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (WC_HSE_SHE_IS_NATIVE(dmaPath) &&
        response == WC_HSE_SRV_RSP_TIMEOUT) {
#ifdef WC_HSE_DISABLE_CACHE_MANAGEMENT
        userBuf = op->userPtrs[op->nIn];
        userWipe = (byte*)(uintptr_t)op->userPtrs[op->nIn];
        userWipeLen = op->sizes[op->nIn];
#else
        userBuf = op->userPtrs[0];
#endif
    }
#endif
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannelUser_ex(muInstance, requestedCh, srvDesc,
                                     hseBuf, bounceSz, heap, userBuf, userWipe,
                                     userWipeLen);
        return response;
    }
    wc_HSE_Cleanup_ex(srvDesc, heap);
    WC_HSE_BUFFER_CLEANUP_EX(hseBuf, bounceSz, heap);
    return response;
}

/* Map (catalog, group, slot) to SHE protocol key ID:
 * - RAM catalog (group 0..4 = auth-key sheGroupIndex, slot 0) -> 0x0E (RAM_KEY)
 * - NVM catalog (group 0..4, slot) -> 0x01, 0x02, 0x03 (slot 0xFF), or
 *   0x04..0x0D. */
static int wc_s32k3_she_slot_to_keyid(uint8_t catalog, uint8_t group,
                                      uint8_t slot)
{
    if (catalog == WC_HSE_KEY_CATALOG_ID_RAM &&
        group < WC_S32K3_SHE_NUM_GROUPS && slot == 0U) {
        return WC_S32K3_SHE_RAM_KEY_ID;
    }
    if (catalog != WC_HSE_KEY_CATALOG_ID_NVM) {
        return -1;
    }
    return wc_s32k3_she_nvm_slot_to_keyid((int)group, (int)slot);
}

/* Verify optional non-zero targetKeyId matches id[]'s decoded (targetId,
 * groupIdx); returns 1 if reqTargetId == 0 or matches, else 0. */
static int wc_s32k3_she_target_matches(byte reqTargetId, int targetId,
                                       uint8_t groupIdx)
{
    int decReq;
    int reqSheId;
    int reqGrp;

    if (reqTargetId == 0U) {
        return 1;
    }
    decReq = wc_s32k3_she_decode_keyid(reqTargetId);
    if (decReq < 0) {
        return 0;
    }
    reqSheId = WC_S32K3_SHE_DEC_ID(decReq);
    reqGrp = WC_S32K3_SHE_DEC_GRP(decReq);
    if (reqSheId != targetId ||
        (targetId != WC_S32K3_SHE_RAM_KEY_ID && reqGrp != (int)groupIdx)) {
        return 0;
    }
    return 1;
}

/* Generate M1/M2/M3 with group KDF + 6-bit FID header overrides in software. */
static WC_NO_INLINE int wc_S32K3_SheGenerateM1M2M3(
    wc_SHE* she, wc_CryptoInfo* info)
{
    uint8_t catalog = she->id[WC_HSE_ID_CATALOG];
    uint8_t groupIdx = she->id[WC_HSE_ID_GROUP];
    uint8_t slot = she->id[WC_HSE_ID_SLOT];
    byte    reqTargetId = info->she.op.generateM1M2M3.targetKeyId;
    byte    reqAuthId = info->she.op.generateM1M2M3.authKeyId;
    byte    sheFlags = info->she.op.generateM1M2M3.flags;
    word32  counter = info->she.op.generateM1M2M3.counter;
    int     targetId;
    int     decAuth;
    int     authSheId;
    int     authGrp;

    targetId = wc_s32k3_she_slot_to_keyid(catalog, groupIdx, slot);
    decAuth = wc_s32k3_she_decode_keyid(reqAuthId);
    if (targetId < 0 || decAuth < 0 ||
        sheFlags > WC_HSE_SHE_FLAGS_MAX ||
        counter > WC_SHE_COUNTER_MAX) {
        return BAD_FUNC_ARG;
    }
    authSheId = WC_S32K3_SHE_DEC_ID(decAuth);
    authGrp = WC_S32K3_SHE_DEC_GRP(decAuth);

    /* For RAM_KEY, id[GROUP] selects the auth key's sheGroupIndex (0..4); for
     * NVM targets, reject an explicitly group-qualified authId from another
     * extended group while allowing group-0 MASTER_ECU_KEY / bare IDs. */
    if ((targetId == WC_S32K3_SHE_RAM_KEY_ID || authGrp != 0) &&
        authGrp != (int)groupIdx) {
        return BAD_FUNC_ARG;
    }

    if (!wc_s32k3_she_target_matches(reqTargetId, targetId, groupIdx)) {
        return BAD_FUNC_ARG;
    }

    return wc_s32k3_she_gen_m1m2m3_sw(
        she, info, targetId, (int)groupIdx, authSheId,
        (groupIdx > WC_S32K3_SHE_GRP_0) ||
            ((she->kdfEncOverride | she->kdfMacOverride) != 0U));
}

/* Send imported M1-M3 to HSE via SHE_LOAD_KEY and return M4/M5 proof. */
static WC_NO_INLINE int wc_S32K3_SheGenerateM4M5(
    wc_SHE* she, wc_CryptoInfo* info)
{
    uint8_t catalog = she->id[WC_HSE_ID_CATALOG];
    uint8_t groupIdx = she->id[WC_HSE_ID_GROUP];
    uint8_t slot = she->id[WC_HSE_ID_SLOT];
    uint8_t mu = she->id[WC_HSE_ID_MU];
    byte reqTargetId = info->she.op.generateM4M5.targetKeyId;
    int targetId;
    int m1Auth;
    int8_t channel;
    uint32_t status;
    int ret;

    targetId = wc_s32k3_she_slot_to_keyid(catalog, groupIdx, slot);
    if (targetId < 0 || mu >= WC_HSE_NUM_MU_INSTANCES ||
        !wc_s32k3_she_target_matches(reqTargetId, targetId, groupIdx) ||
        info->she.op.generateM4M5.m4 == NULL ||
        info->she.op.generateM4M5.m4Sz < WC_SHE_M4_SZ ||
        info->she.op.generateM4M5.m5 == NULL ||
        info->she.op.generateM4M5.m5Sz < WC_SHE_M5_SZ) {
        return BAD_FUNC_ARG;
    }

    if (!she->generated) {
        return BAD_STATE_E;
    }

    if (((she->m1[WC_SHE_M1_KID_OFFSET] >> WC_SHE_M1_KID_SHIFT) &
         WC_S32K3_SHE_NIBBLE_MASK) != (byte)targetId) {
        return BAD_FUNC_ARG;
    }
    /* Non-zero RAM_KEY sheGroupIndex is valid only for KEY_1..50 authIDs. */
    m1Auth = (int)(she->m1[WC_SHE_M1_KID_OFFSET] & WC_S32K3_SHE_NIBBLE_MASK);
    if (targetId == WC_S32K3_SHE_RAM_KEY_ID && groupIdx > WC_S32K3_SHE_GRP_0 &&
        (m1Auth < WC_S32K3_SHE_KEY_1_ID || m1Auth > WC_S32K3_SHE_KEY_10_ID)) {
        return BAD_FUNC_ARG;
    }

    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return ret;
    }

    WOLFSSL_S32K3_DEBUG_PRINTF("SHE LoadKey: group=%u, slot=%u\n",
                               (unsigned)groupIdx,
                               (unsigned)she->id[WC_HSE_ID_SLOT]);
    WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(
        "\tHSE on MU_%u (SHE LoadKey)\n", (unsigned)mu);

    /* Default to quarantined BOUNCE mode so a late HSE completion after timeout
     * cannot DMA into caller m4/m5 or freed wc_SHE memory; opt into AUTO via
     * WC_HSE_SHE_CRYPTOCB_ZERO_COPY when zero-copy caller buffers are used. */
    status = wc_HSE_SheLoadKey_Run(mu, channel, groupIdx,
                                   she->m1, she->m2, she->m3,
                                   info->she.op.generateM4M5.m4,
                                   info->she.op.generateM4M5.m5,
                                   WC_HSE_SHE_CRYPTOCB_LOAD_MODE, she->heap);
    wc_MU_ReleaseChannel(mu, channel);

    ret = wc_HSE_MapRsp(status);
    if (ret == WC_NO_ERR_TRACE(WC_HW_E)) {
        wc_ForceZero(info->she.op.generateM4M5.m4, WC_SHE_M4_SZ);
        wc_ForceZero(info->she.op.generateM4M5.m5, WC_SHE_M5_SZ);
        WOLFSSL_S32K3_DEBUG_PRINTF("SHE LoadKey failed: 0x%08X\n",
                                   (unsigned int)status);
    }
    return ret;
}

/* Retrieve device UID from HSE via SHE_GET_ID using 16B challenge in ctx. */
static WC_NO_INLINE int wc_S32K3_SheGetUid(
    wc_SHE* she, wc_CryptoInfo* info)
{
    uint8_t mu = she->id[WC_HSE_ID_MU];
    int8_t  channel;
    int     ret;
    byte    sreg = 0U;
    byte    mac[WC_HSE_SHE_MAC_SZ];
    uint32_t status;

    if (info->she.ctx == NULL) {
        return BAD_FUNC_ARG;
    }
    if (mu >= WC_HSE_NUM_MU_INSTANCES ||
        info->she.op.getUid.uid == NULL ||
        info->she.op.getUid.uidSz < WC_SHE_UID_SZ) {
        return BAD_FUNC_ARG;
    }

    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return ret;
    }
    /* Forced bounce copies the challenge before submission and publishes
     * the UID only on success. No stack address is exposed to DMA. */
    WOLFSSL_S32K3_DEBUG_CRYPTOCB_PRINTF(
        "\tHSE on MU_%u (SHE GetId)\n", (unsigned)mu);
    status = wc_HSE_SheGetId_Run(mu, channel, (const byte*)info->she.ctx,
        info->she.op.getUid.uid, &sreg, mac, WC_HSE_SHE_MODE_BOUNCE,
        she->heap);
    ret = wc_HSE_MapRsp(status);
    wc_ForceZero(&sreg, sizeof(sreg));
    wc_ForceZero(mac, sizeof(mac));
    wc_MU_ReleaseChannel(mu, channel);
    return ret;
}

#endif /* WOLFSSL_SHE && WOLFSSL_S32K3_SHE */
#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
