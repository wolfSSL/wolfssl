/* hse_mu.c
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

/* Low-level Messaging Unit (MU) transport, IRQ/polling response handling,
 * D-flash wait, core HSE bring-up/attribute queries, and stream context
 * export/import for NXP S32K3 HSE. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_port.h>

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#ifndef WC_HSE_DISABLE_IRQ
    #include <IntCtrl_Ip.h>
#endif

/* GHS #68-D: sign change when converting negative wolfSSL error codes to
 * uint32_t HSE response returns. */
#if defined(__ghs__)
    #pragma ghs nowarning 68
#endif

/* =============================================================================
 *  File-Scoped Macros, Types & Static Storage
 * ===========================================================================*/

#define WC_MU_CH_MASK(ch)        (1UL << (uint32_t)(ch))
#define WC_MU_TR_ADDR(base, ch)  ((base) + WC_MU_TR_OFFSET + \
                                  ((uint32_t)(ch) * 4U))
#define WC_MU_RR_ADDR(base, ch)  ((base) + WC_MU_RR_OFFSET + \
                                  ((uint32_t)(ch) * 4U))
/* True when TX register is empty (TSR set) and channel is not busy (FSR 0). */
#define WC_MU_TX_IDLE(base, mask) \
    (((WC_MU_REG_READ32((base) + WC_MU_TSR_OFFSET) & (mask)) != 0UL) && \
     ((WC_MU_REG_READ32((base) + WC_MU_FSR_OFFSET) & (mask)) == 0UL))
/* True when a receive response is pending in RSR for mask. */
#define WC_MU_RX_READY(base, mask) \
    ((WC_MU_REG_READ32((base) + WC_MU_RSR_OFFSET) & (mask)) != 0UL)
/* Extract bit ch (0 or 1) from 32-bit MU register at (base + offset). */
#define WC_MU_REG_BIT(base, offset, ch) \
    ((uint8_t)((WC_MU_REG_READ32((base) + (offset)) >> (uint32_t)(ch)) & 1UL))
#define WC_MU_REG_SET_BITS(addr, mask) \
    WC_MU_REG_WRITE32((addr), WC_MU_REG_READ32(addr) | (mask))
#define WC_MU_REG_CLEAR_BITS(addr, mask) \
    WC_MU_REG_WRITE32((addr), WC_MU_REG_READ32(addr) & ~(mask))
#define WC_MU_CLIP_CHANNEL_MASK(mask)  ((mask) & WC_MU_CHANNEL_MASK)
#define WC_HSE_FSR_GET_STATUS(fsr) \
    ((uint16_t)(((fsr) & WC_HSE_FSR_HSE_STATUS_MASK) >> \
                WC_HSE_FSR_HSE_STATUS_SHIFT))
/* Wait for a bit in the HSE status field (upper 16 bits of MU FSR). */
#define WC_HSE_WAIT_STATUS_BIT(mu, statusBit, timeout) \
    wc_HSE_WaitRegBitsSet( \
        wc_MU_GetBaseAddr(mu) + WC_MU_FSR_OFFSET, \
        ((uint32_t)(statusBit)) << WC_HSE_FSR_HSE_STATUS_SHIFT, (timeout))

#define WC_MU_INT_MASK_ALL   0xFFFFFFFFUL
#define WC_MU_INT_TYPE_COUNT 3U

/* Indexed by wc_MU_InterruptType_t (ACK_REQUEST=0, RESPONSE=1, SYS_EVENT=2). */
static const uint16_t s_muIntRegOffset[WC_MU_INT_TYPE_COUNT] = {
    WC_MU_TCR_OFFSET,
    WC_MU_RCR_OFFSET,
    WC_MU_GIER_OFFSET
};

#ifndef WC_HSE_DISABLE_IRQ
/* CPU-only RX state. Keep each MU isolated from its neighbors. The ISR
 * stores the reply before publishing the corresponding completion flag. */
typedef struct {
    volatile uint32_t resp[WC_HSE_MU_NUM_CHANNELS];
    volatile uint8_t flags[WC_HSE_MU_NUM_CHANNELS];
} WC_HSE_ALIGNED(WC_HSE_CACHE_LINE_BYTES) wc_HSE_RxRow_t;

wc_static_assert((sizeof(wc_HSE_RxRow_t) % WC_HSE_CACHE_LINE_BYTES) == 0U);

typedef struct {
    IRQn_Type                 irqn;
    IntCtrl_Ip_IrqHandlerType handler;
} wc_HSE_MuIrqMap_t;

static wc_HSE_RxRow_t s_muRx[WC_HSE_NUM_MU_INSTANCES];

static const wc_HSE_MuIrqMap_t s_muIrqs[WC_HSE_NUM_MU_INSTANCES] = {
    { HSE_MU0_RX_IRQn, &wc_HSE_MU0_IRQHandler }
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
    , { HSE_MU1_RX_IRQn, &wc_HSE_MU1_IRQHandler }
#endif
};

#define WC_HSE_RX_FLAG(mu, ch)              (s_muRx[(mu)].flags[(ch)])
#define WC_HSE_RX_RESP(mu, ch)              (s_muRx[(mu)].resp[(ch)])
#define WC_HSE_MU_RX_INIT()                 wc_HSE_MuRxInit()
#define WC_HSE_MU_RX_DEINIT()               wc_HSE_MuRxDeInit()
#else
/* Polling mode: responses are read directly from RSR/RR, no IRQ to arm. */
#define WC_HSE_MU_RX_INIT()                 ((void)0)
#define WC_HSE_MU_RX_DEINIT()               ((void)0)
#endif /* !WC_HSE_DISABLE_IRQ */

#ifndef WC_HSE_NO_DFLASH_WAIT
#define WC_HSE_WAIT_DFLASH_IF_NEEDED(pDesc)  wc_HSE_WaitDflashIfNeeded(pDesc)
#else
/* Data-flash busy wait disabled: nothing to poll before MU TX. */
#define WC_HSE_WAIT_DFLASH_IF_NEEDED(pDesc)  0
#endif /* !WC_HSE_NO_DFLASH_WAIT */

static volatile unsigned int s_hseInitialized = 0U;
#ifndef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
/* Per-(MU, channel) quarantine record for timed-out requests whose DMA
 * descriptor and bounce/attribute buffer may still be owned by HSE until
 * the late response is drained in wc_MU_AcquireChannel(). */
#ifdef WC_HSE_ZERO_COPY_ENABLED
#define WC_HSE_MAX_EXTRA_USER_PTRS  6U
#endif
typedef struct {
    volatile wc_hseSrvDescriptor_t* desc;
    uint8_t*    buf;
    uint32_t    bufOrigSize;
    void*       heap;
    const void* userBuf;
    uint8_t*    userWipe;
    uint32_t    userWipeLen;
    const void* userBuf2;
    uint8_t*    userWipe2;
    uint32_t    userWipeLen2;
#ifdef WC_HSE_ZERO_COPY_ENABLED
    const void* extraUserBufs[WC_HSE_MAX_EXTRA_USER_PTRS];
#endif
    int8_t      streamId;
    uint8_t     active;
} wc_HSE_AbandonedSlot_t;
static wc_HSE_AbandonedSlot_t
    s_abandoned[WC_HSE_NUM_MU_INSTANCES][WC_HSE_MU_NUM_CHANNELS];
#endif

#if defined(WOLFSSL_S32K3_SHA) || defined(WOLFSSL_S32K3_CMAC)
#define WC_HSE_STREAM_CTX_ALIGN_SZ \
    WC_HSE_CACHE_ALIGN_UP(WC_MAX_STREAMING_CONTEXT_SIZE)
#if defined(WC_HSE_ZERO_COPY_ENABLED) && \
    (!defined(WC_HSE_STRICT_CACHE_ALIGN) || \
     (((WC_MAX_STREAMING_CONTEXT_SIZE) % (WC_HSE_CACHE_LINE_BYTES)) == 0U))
    #define WC_HSE_STREAM_CTX_NATIVE_OK     1
    #define WC_HSE_STREAM_CTX_IS_BOUNCE(p)  ((p) != WC_HSE_DMA_PATH_NATIVE)
    #define WC_HSE_STREAM_CTX_IS_NATIVE(p)  ((p) == WC_HSE_DMA_PATH_NATIVE)
#else
    #define WC_HSE_STREAM_CTX_NATIVE_OK     0
    #define WC_HSE_STREAM_CTX_IS_BOUNCE(p)  ((void)(p), 1)
    #define WC_HSE_STREAM_CTX_IS_NATIVE(p)  ((void)(p), 0)
#endif
#endif /* WOLFSSL_S32K3_SHA || WOLFSSL_S32K3_CMAC */

#if defined(WOLFSSL_S32K3_ECC) || \
    (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA))
#define WC_HSE_HASH_LEN_SHA1    20U
#define WC_HSE_HASH_LEN_SHA224  28U
#define WC_HSE_HASH_LEN_SHA256  32U
#define WC_HSE_HASH_LEN_SHA384  48U
#define WC_HSE_HASH_LEN_SHA512  64U
#endif /* WOLFSSL_S32K3_ECC || (!NO_RSA && WOLFSSL_S32K3_RSA) */

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

static uint32_t wc_MU_GetChannelBase(uint8_t muInstance, int8_t channel);
static WC_NO_INLINE int wc_HSE_WaitRegBitsSet(uint32_t regAddr,
                                               uint32_t mask,
                                               uint32_t timeout);
#ifndef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
static int      wc_HSE_MuRxTryDrain(uint8_t muInstance, int8_t channel,
                                    uint32_t muBase, uint32_t mask);
#endif
#ifndef WC_HSE_DISABLE_IRQ
static void     wc_HSE_MuRxInit(void);
static void     wc_HSE_MuRxDeInit(void);
#endif
static int      wc_HSE_SrvUsesRng(uint32_t srvId);
static WC_NO_INLINE int wc_HSE_RNG_retry(uint8_t muInstance,
                                          uint32_t response,
                                          uint32_t srvId);
#ifndef WC_HSE_NO_DFLASH_WAIT
static int      wc_HSE_SrvUsesDflash(const wc_hseSrvDescriptor_t *pDescriptor);
static WC_NO_INLINE int wc_HSE_WaitDflashIfNeeded(
                    const wc_hseSrvDescriptor_t *pDescriptor);
#endif
static uint32_t wc_HSE_GetAttrOnChannel(int8_t channel, uint16_t attrId,
                                        void* outBuf, uint32_t outLen,
                                        uint8_t* attrBuf, uint32_t paddedSize);
static uint32_t wc_HSE_GetAttr(uint16_t attrId, void* outBuf, uint32_t outLen);
#ifndef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
static int      wc_HSE_LockQueryMu(uint8_t mu);
static void     wc_HSE_UnlockQueryMu(uint8_t mu, int locked);
static void     wc_HSE_ReclaimAllPostDeInit(void);
static int      wc_HSE_MuHasQuarantinedPtr(uint8_t mu, const void* ptr);
#endif
static void     wc_HSE_DisableAllMuInterrupts(void);
#if defined(WOLFSSL_S32K3_SHA) || defined(WOLFSSL_S32K3_CMAC)
#ifdef WC_HSE_ZERO_COPY_ENABLED
static int      wc_HSE_StreamCtxSelectBounce(const void* ctxPtr, int mode);
#endif
static void     wc_HSE_StreamCtxFinishOut(uint8_t* outCtx,
                                          const uint8_t* ownedBuf, int sendRet,
                                          int dmaPath);
static WC_NO_INLINE void wc_HSE_StreamCtxAbandon(
    uint8_t muInstance, int8_t requestedCh,
    volatile wc_hseSrvDescriptor_t* srvDesc, uint8_t* ownedBuf, void* heap,
    const void* ctxPtr, uint8_t* outCtx, int dmaPath);
#ifdef WC_HSE_PUBLIC
static uint32_t wc_HSE_StreamCtxAutoChannel(uint8_t operation,
                                            uint8_t streamId,
                                            const uint8_t* inCtx,
                                            uint8_t* outCtx);
#endif
#endif /* WOLFSSL_S32K3_SHA || WOLFSSL_S32K3_CMAC */

/* =============================================================================
 *  Callable Functions
 * ===========================================================================*/

#ifndef WC_HSE_DISABLE_IRQ
WC_NO_INLINE void wc_HSE_MU_IRQHandler(uint8_t muInstance)
{
    uint32_t muBase;
    uint32_t rsr;
    int8_t   ch;

    if (muInstance >= WC_HSE_NUM_MU_INSTANCES) {
        return;
    }
    muBase = wc_MU_GetBaseAddr(muInstance);
    /* Only drain channels whose RX interrupt this port enabled in RCR so we
     * never steal polled responses owned by another driver (e.g. channel 0). */
    rsr    = WC_MU_REG_READ32(muBase + WC_MU_RSR_OFFSET) &
             WC_MU_REG_READ32(muBase + WC_MU_RCR_OFFSET);
    if (rsr == 0UL) {
        return;
    }

    wc_MU_DisableInterrupts(muInstance, WC_MU_INT_RESPONSE, rsr);
    for (ch = 0; ch < WC_HSE_MU_NUM_CHANNELS; ch++) {
        if ((rsr & 1U) != 0U) {
            WC_HSE_RX_RESP(muInstance, ch) =
                WC_MU_REG_READ32(WC_MU_RR_ADDR(muBase, ch));
            WC_HSE_BARRIER_DSB();
            WC_HSE_RX_FLAG(muInstance, ch) = 1;
        }
        rsr >>= 1;
    }
    return;
}

void wc_HSE_MU0_IRQHandler(void)
{
    wc_HSE_MU_IRQHandler(0);
    return;
}

#if (WC_HSE_NUM_MU_INSTANCES >= 2)
void wc_HSE_MU1_IRQHandler(void)
{
    wc_HSE_MU_IRQHandler(1);
    return;
}
#endif
#endif /* !WC_HSE_DISABLE_IRQ */

int wc_HSE_ValidateChannelAcquire(uint8_t muInstance, int8_t requestedCh,
                                  const int8_t* outChannel, int8_t outScan[2])
{
    if (!WC_HSE_VALID_MU_OUT(muInstance, outChannel)) {
        return BAD_FUNC_ARG;
    }
    if (requestedCh == WC_HSE_CHANNEL_ANY) {
        outScan[WC_HSE_SCAN_START] = (int8_t)WC_HSE_AUTO_SCAN_FIRST;
        outScan[WC_HSE_SCAN_END]   = (int8_t)(WC_HSE_AUTO_SCAN_LAST + 1);
    }
    else {
        if ((uint8_t)requestedCh >= WC_HSE_MU_NUM_CHANNELS ||
            !WC_HSE_IS_CHANNEL_ALLOWED(requestedCh)) {
            return BAD_FUNC_ARG;
        }
        outScan[WC_HSE_SCAN_START] = requestedCh;
        outScan[WC_HSE_SCAN_END]   = (int8_t)(requestedCh + 1);
    }
    if (s_hseInitialized == 0U) {
        return WC_HW_E;
    }
    return 0;
}

/* Drain/reclaim a timed-out channel (caller holds CryptHwMutex or s_mu_mutex).
 * Marks the static slot WC_HSE_SLOT_RECLAIMING and stores channel in
 * *reclaimedChOut for deferred free outside the mutex (zero stack copy).
 * When not quarantined, checks TX/RX status if checkClean != 0, else
 * returns 1. Returns 1 if usable/reclaimed, 0 if still busy. */
int wc_HSE_TryReclaimAbandoned(uint8_t muInstance, int8_t channel,
                               int8_t* reclaimedChOut, int checkClean)
{
#ifdef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
    (void)reclaimedChOut;
    if (checkClean) {
#ifdef WC_HSE_DISABLE_IRQ
        uint32_t muBase = wc_MU_GetChannelBase(muInstance, channel);
        uint32_t mask   = WC_MU_CH_MASK(channel);

        if (muBase == 0U || !WC_MU_TX_IDLE(muBase, mask)) {
            return 0;
        }
        /* In polling mode without quarantine, no ISR drains late responses;
         * discard any stale RRn on an unclaimed TX-idle channel so RSR does
         * not wedge the channel forever. */
        if (WC_MU_RX_READY(muBase, mask)) {
            (void)WC_MU_REG_READ32(WC_MU_RR_ADDR(muBase, channel));
        }
        return 1;
#else
        return (int)wc_MU_IsChannelClean(muInstance, channel);
#endif
    }
    return 1;
#else
    wc_HSE_AbandonedSlot_t* slot = &s_abandoned[muInstance][channel];
    uint32_t muBase;
    uint32_t mask;

    if (slot->active == WC_HSE_SLOT_INACTIVE && !checkClean) {
        return 1;
    }
    if (slot->active != WC_HSE_SLOT_INACTIVE &&
        slot->active != WC_HSE_SLOT_ACTIVE) {
        return 0;
    }

    muBase = wc_MU_GetChannelBase(muInstance, channel);
    mask   = WC_MU_CH_MASK(channel);
    if (muBase == 0U || !WC_MU_TX_IDLE(muBase, mask)) {
        return 0;
    }
    if (slot->active == WC_HSE_SLOT_INACTIVE) {
        return !WC_MU_RX_READY(muBase, mask);
    }

    if (!wc_HSE_MuRxTryDrain(muInstance, channel, muBase, mask)) {
        return 0;
    }

    slot->active    = WC_HSE_SLOT_RECLAIMING;
    *reclaimedChOut = channel;
    return 1;
#endif
}

#ifdef WC_HSE_USE_RTD_CACHE_IP
/* Share the five-argument RTD call across descriptor and payload paths. */
WC_NO_INLINE void wc_HSE_CleanRange(const void* ptr, uint32_t len)
{
    WC_HSE_CACHE_CLEAN(ptr, len);
}
#endif

WC_NO_INLINE void wc_HSE_WipeDmaOutput(uint8_t* ptr, uint32_t len)
{
    if (ptr == NULL || len == 0U) {
        return;
    }
    wc_ForceZero(ptr, len);
    wc_HSE_CleanRange(ptr, len);
    return;
}

void wc_HSE_FreeReclaimed(uint8_t muInstance, int8_t reclaimedCh)
{
#ifdef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
    (void)muInstance;
    (void)reclaimedCh;
    return;
#else
    wc_HSE_AbandonedSlot_t* slot;
    int     locked;
    int8_t  reclaimedStream;

    if (WC_HSE_INVALID_MU_CH(muInstance, reclaimedCh)) {
        return;
    }
    /* Slot is in WC_HSE_SLOT_RECLAIMING: no other writer can touch it until we
     * zero it under s_mu_mutex below; concurrent ptr-quarantine queries only
     * read it while active != 0. */
    slot            = &s_abandoned[muInstance][reclaimedCh];
    reclaimedStream = slot->streamId;
    wc_HSE_Cleanup_ex(slot->desc, slot->heap);
    wc_HSE_DmaFree(slot->buf, slot->bufOrigSize, slot->heap);
    wc_HSE_WipeDmaOutput(slot->userWipe, slot->userWipeLen);
    wc_HSE_WipeDmaOutput(slot->userWipe2, slot->userWipeLen2);
    locked = WC_HSE_LOCK_MU_IF_INIT(muInstance);
    wc_ForceZero(slot, sizeof(*slot));
    WC_HSE_UNLOCK_MU(muInstance, locked);
    if (reclaimedStream != WC_HSE_STREAM_NONE) {
        WC_HSE_RELEASE_STREAM_RECLAIMED(muInstance, reclaimedStream);
    }
    return;
#endif
}

void wc_HSE_AbandonChannel(uint8_t muInstance, int8_t channel)
{
    wc_HSE_AbandonChannel_ex(muInstance, channel, NULL, NULL, 0U, NULL);
    return;
}

void wc_HSE_AbandonChannelUser_ex(uint8_t muInstance, int8_t channel,
                                  volatile wc_hseSrvDescriptor_t *srvDesc,
                                  uint8_t *dmaBuf, uint32_t dmaBufOrigSize,
                                  void* heap, const void* userBuf,
                                  uint8_t* userWipe, uint32_t userWipeLen)
{
#ifdef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
    (void)muInstance;
    (void)channel;
    (void)srvDesc;
    (void)dmaBuf;
    (void)dmaBufOrigSize;
    (void)heap;
    (void)userBuf;
    /* Intentionally leak heap-backed srvDesc/dmaBuf on timeout when the
     * quarantine table is compiled out: HSE still references them until late
     * completion, so freeing them here would risk DMA use-after-free. */
    wc_HSE_WipeDmaOutput(userWipe, userWipeLen);
    return;
#else
    wc_HSE_AbandonedSlot_t* slot;
    int locked;

    if ((uint8_t)channel >= WC_HSE_MU_NUM_CHANNELS ||
        wc_MU_GetBaseAddr(muInstance) == 0U) {
        return;
    }
    locked = WC_HSE_LOCK_MU_IF_INIT(muInstance);
    slot = &s_abandoned[muInstance][channel];
    if (!slot->active) {
        slot->desc        = srvDesc;
        slot->buf         = dmaBuf;
        slot->bufOrigSize = dmaBufOrigSize;
        slot->heap        = heap;
        slot->userBuf     = userBuf;
        slot->userWipe    = userWipe;
        slot->userWipeLen = userWipeLen;
        slot->userBuf2    = NULL;
        slot->userWipe2   = NULL;
        slot->userWipeLen2 = 0U;
#ifdef WC_HSE_ZERO_COPY_ENABLED
        XMEMSET(slot->extraUserBufs, 0, sizeof(slot->extraUserBufs));
#endif
        slot->streamId    = WC_HSE_STREAM_NONE;
        WC_HSE_MEMORY_BARRIER();
        slot->active      = WC_HSE_SLOT_ACTIVE;
    }
    WC_HSE_UNLOCK_MU(muInstance, locked);
    return;
#endif
}

void wc_HSE_AbandonSetUser2(uint8_t muInstance, int8_t channel,
                            const void* userBuf2, uint8_t* userWipe2,
                            uint32_t userWipeLen2)
{
#ifdef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
    (void)muInstance;
    (void)channel;
    (void)userBuf2;
    wc_HSE_WipeDmaOutput(userWipe2, userWipeLen2);
    return;
#else
    wc_HSE_AbandonedSlot_t* slot;
    int locked;

    if (wc_MU_GetChannelBase(muInstance, channel) == 0U ||
        (userBuf2 == NULL && (userWipe2 == NULL || userWipeLen2 == 0U))) {
        return;
    }
    locked = WC_HSE_LOCK_MU_IF_INIT(muInstance);
    slot = &s_abandoned[muInstance][channel];
    if (slot->active == WC_HSE_SLOT_ACTIVE) {
        slot->userBuf2     = userBuf2;
        slot->userWipe2    = userWipe2;
        slot->userWipeLen2 = userWipeLen2;
    }
    WC_HSE_UNLOCK_MU(muInstance, locked);
    return;
#endif
}

#ifdef WC_HSE_ZERO_COPY_ENABLED
void wc_HSE_AbandonAddUser(uint8_t muInstance, int8_t channel,
                           const void* userPtr)
{
#ifdef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
    (void)muInstance;
    (void)channel;
    (void)userPtr;
    return;
#else
    wc_HSE_AbandonedSlot_t* slot;
    uint32_t i;
    int locked;

    if (userPtr == NULL || wc_MU_GetChannelBase(muInstance, channel) == 0U) {
        return;
    }
    locked = WC_HSE_LOCK_MU_IF_INIT(muInstance);
    slot = &s_abandoned[muInstance][channel];
    if (slot->active == WC_HSE_SLOT_ACTIVE && slot->userBuf != NULL &&
        slot->userBuf != userPtr && slot->userBuf2 != userPtr) {
        for (i = 0U; i < WC_HSE_MAX_EXTRA_USER_PTRS; i++) {
            if (slot->extraUserBufs[i] == userPtr) {
                break;
            }
            if (slot->extraUserBufs[i] == NULL) {
                slot->extraUserBufs[i] = userPtr;
                break;
            }
        }
    }
    WC_HSE_UNLOCK_MU(muInstance, locked);
    return;
#endif
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

void wc_HSE_AbandonSetStream(uint8_t muInstance, int8_t channel,
                             int8_t streamId)
{
#ifdef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
    (void)muInstance;
    (void)channel;
    (void)streamId;
    return;
#else
    wc_HSE_AbandonedSlot_t* slot;
    int locked;

    if (wc_MU_GetChannelBase(muInstance, channel) == 0U ||
        !WC_HSE_VALID_STREAM_ID(streamId)) {
        return;
    }
    locked = WC_HSE_LOCK_MU_IF_INIT(muInstance);
    slot = &s_abandoned[muInstance][channel];
    if (slot->active == WC_HSE_SLOT_ACTIVE) {
        slot->streamId = streamId;
    }
    WC_HSE_UNLOCK_MU(muInstance, locked);
    return;
#endif
}

#ifndef WC_HSE_SINGLE_THREADED
void wc_HSE_RestoreAbandonedStreams(uint8_t muInstance,
                                    volatile uint8_t* claims)
{
#ifdef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
    (void)muInstance;
    (void)claims;
    return;
#else
    int8_t ch;

    if (muInstance >= (uint8_t)WC_HSE_NUM_MU_INSTANCES || claims == NULL) {
        return;
    }
    for (ch = 0; ch < (int8_t)WC_HSE_MU_NUM_CHANNELS; ch++) {
        if (s_abandoned[muInstance][ch].active != WC_HSE_SLOT_INACTIVE &&
            WC_HSE_VALID_STREAM_ID(s_abandoned[muInstance][ch].streamId)) {
            claims[s_abandoned[muInstance][ch].streamId] = WC_HSE_SLOT_ACTIVE;
        }
    }
    return;
#endif
}
#endif

void wc_HSE_AbandonChannel_ex(uint8_t muInstance, int8_t channel,
                              volatile wc_hseSrvDescriptor_t *srvDesc,
                              uint8_t *dmaBuf, uint32_t dmaBufOrigSize,
                              void* heap)
{
    wc_HSE_AbandonChannelUser_ex(muInstance, channel, srvDesc, dmaBuf,
                                 dmaBufOrigSize, heap, NULL, NULL, 0U);
    return;
}

unsigned int wc_HSE_ReclaimAbandoned(void)
{
#ifdef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
    return 0U;
#else
    unsigned int pending = 0U;
    uint8_t      mu;
    int8_t       ch;

    if (s_hseInitialized != 0U) {
        WC_HSE_RECLAIM_ALL_ABANDONED();
    }
    else {
        wc_HSE_ReclaimAllPostDeInit();
    }
    for (mu = 0U; mu < (uint8_t)WC_HSE_NUM_MU_INSTANCES; mu++) {
        int locked = wc_HSE_LockQueryMu(mu);
        for (ch = 0; ch < (int8_t)WC_HSE_MU_NUM_CHANNELS; ch++) {
            if (s_abandoned[mu][ch].active) {
                pending++;
            }
        }
        wc_HSE_UnlockQueryMu(mu, locked);
    }
    return pending;
#endif
}

int wc_HSE_IsPtrQuarantined(const void* ptr)
{
#ifdef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
    if (ptr == NULL) {
        return BAD_FUNC_ARG;
    }
    return 0;
#else
    uint8_t mu;

    if (ptr == NULL) {
        return BAD_FUNC_ARG;
    }
    for (mu = 0U; mu < (uint8_t)WC_HSE_NUM_MU_INSTANCES; mu++) {
        if (wc_HSE_MuHasQuarantinedPtr(mu, ptr)) {
            return 1;
        }
    }
    return 0;
#endif
}

#if defined(WC_HSE_PUBLIC) && \
    (defined(WOLFSSL_S32K3_SHA) || defined(WOLFSSL_S32K3_CMAC))
/* Requests with no separate DMA buffer transfer descriptor ownership
 * to the quarantine on timeout, just like data-bearing requests. */
uint32_t wc_HSE_SendDescriptor(uint8_t mu, int8_t channel,
    volatile wc_hseSrvDescriptor_t* desc, void* heap)
{
    uint32_t response;

    (void)wc_HSE_SendServiceRequest(mu, channel,
                                    (wc_hseSrvDescriptor_t*)desc, &response);
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannelUser_ex(mu, channel, desc, NULL, 0U, heap,
                                     NULL, NULL, 0U);
    }
    else {
        wc_HSE_Cleanup_ex(desc, heap);
    }
    return response;
}
#endif

void wc_HSE_CleanupOrAbandon_ex(uint8_t muInstance, int8_t channel,
                                volatile wc_hseSrvDescriptor_t *srvDesc,
                                uint8_t *dmaBuf, uint32_t dmaBufOrigSize,
                                void* heap, uint32_t response)
{
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(muInstance, channel, srvDesc, dmaBuf,
                                 dmaBufOrigSize, heap);
    }
    else {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        wc_HSE_DmaFree(dmaBuf, dmaBufOrigSize, heap);
    }
    return;
}

volatile wc_hseSrvDescriptor_t*
    wc_HSE_PrepareDescriptor_ex(uint32_t serviceId, uint8_t muInstance,
                                int8_t channel, void* heap)
{
#ifdef WC_HSE_CHECK_DESC_QUARANTINE
    if (wc_MU_GetChannelBase(muInstance, channel) != 0U) {
        WC_HSE_MEMORY_BARRIER();
        if (s_abandoned[muInstance][channel].active) {
            return NULL;
        }
    }
#endif
    return wc_HSE_AllocDescriptor(serviceId, muInstance, channel, heap);
}

uint8_t wc_MU_ReadChannelBit(uint8_t muInstance, int8_t channel,
                             uint32_t regOffset)
{
    uint32_t muBase = wc_MU_GetChannelBase(muInstance, channel);

    if (muBase == 0U) {
        return 0U;
    }
    return WC_MU_REG_BIT(muBase, regOffset, channel);
}

uint8_t wc_MU_IsChannelClean(uint8_t muInstance, int8_t channel)
{
    uint32_t muBase = wc_MU_GetBaseAddr(muInstance);
    uint32_t mask;

    if (muBase == 0U || (uint8_t)channel >= WC_HSE_MU_NUM_CHANNELS) {
        return 0;
    }
    mask = WC_MU_CH_MASK(channel);
    if (!WC_MU_TX_IDLE(muBase, mask) || WC_MU_RX_READY(muBase, mask)) {
        return 0;
    }
    return 1;
}

void wc_MU_SetInterruptMask(uint8_t muInstance,
                            wc_MU_InterruptType_t type,
                            uint32_t mask, int enable)
{
    uint32_t muBase;
    uint32_t regAddr;
    uint32_t primask;

    if ((unsigned int)type >= WC_MU_INT_TYPE_COUNT) {
        return;
    }
    muBase = wc_MU_GetBaseAddr(muInstance);
    if (muBase == 0U) {
        return;
    }
    if (enable && type != WC_MU_INT_SYS_EVENT) {
        mask = WC_MU_CLIP_CHANNEL_MASK(mask);
    }

    regAddr = muBase + (uint32_t)s_muIntRegOffset[type];
    WC_HSE_IRQ_SAVE_DISABLE(primask);
    if (enable) {
        WC_MU_REG_SET_BITS(regAddr, mask);
    }
    else {
        WC_MU_REG_CLEAR_BITS(regAddr, mask);
    }
    WC_HSE_IRQ_RESTORE(primask);
    return;
}

static WC_NO_INLINE int wc_MU_TxIdle(uint32_t muBase, uint32_t mask)
{
    return WC_MU_TX_IDLE(muBase, mask);
}

int wc_MU_SendRequest(uint8_t muInstance, int8_t channel,
                      wc_hseSrvDescriptor_t *pDescriptor)
{
    uint32_t muBase = wc_MU_GetChannelBase(muInstance, channel);
    uint32_t chMask;
    uint32_t count = 0U;

    if (muBase == 0U || pDescriptor == NULL) {
        return -1;
    }
#ifndef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
    WC_HSE_MEMORY_BARRIER();
    if (s_abandoned[muInstance][channel].active) {
        return -1;
    }
#endif
    chMask = WC_MU_CH_MASK(channel);

    /* Wait for TX empty and channel idle before reuse or retry. */
    while (!wc_MU_TxIdle(muBase, chMask)) {
        count++;
        if (count >= WC_HSE_MU_TIMEOUT) {
            WOLFSSL_HSE_DEBUG_PRINTF(
                "ERROR: MU Transmit timeout on channel %d\n", channel);
            return -1;
        }
        WC_HSE_YIELD();
    }

#ifndef WC_HSE_DISABLE_IRQ
    {
        uint32_t primask;

        /* The channel is validated. Arm its response IRQ before writing TR
         * so an immediate response cannot race the flag reset. */
        WC_HSE_RX_FLAG(muInstance, channel) = 0;
        WC_HSE_BARRIER_DSB();
        WC_HSE_IRQ_SAVE_DISABLE(primask);
        WC_MU_REG_SET_BITS(muBase + WC_MU_RCR_OFFSET, chMask);
        WC_HSE_IRQ_RESTORE(primask);
        WC_HSE_BARRIER_DSB();
    }
#endif
    WC_MU_REG_WRITE32(WC_MU_TR_ADDR(muBase, channel),
                      (uint32_t)(uintptr_t)pDescriptor);

    return 0;
}

uint32_t wc_MU_ReceiveResponse(uint8_t muInstance, int8_t channel)
{
    uint32_t muBase = wc_MU_GetChannelBase(muInstance, channel);

#ifndef WC_HSE_DISABLE_IRQ
    uint32_t count = 0U;
#endif

    if (muBase == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
#ifndef WC_HSE_DISABLE_IRQ
    while (WC_HSE_RX_FLAG(muInstance, channel) == 0) {
        count++;
        if (count >= WC_HSE_MU_IRQ_TIMEOUT) {
            WOLFSSL_HSE_DEBUG_PRINTF(
                "ERROR: MU IRQ Receive timeout on channel %d\n", channel);
            return WC_HSE_SRV_RSP_TIMEOUT;
        }
        WC_HSE_YIELD();
    }
    WC_HSE_RX_FLAG(muInstance, channel) = 0;
    return WC_HSE_RX_RESP(muInstance, channel);
#else
    if (wc_HSE_WaitRegBitsSet(muBase + WC_MU_RSR_OFFSET,
                              WC_MU_CH_MASK(channel),
                              WC_HSE_MU_TIMEOUT) != 0) {
        WOLFSSL_HSE_DEBUG_PRINTF(
            "ERROR: MU Receive timeout on channel %d\n", channel);
        return WC_HSE_SRV_RSP_TIMEOUT;
    }
    return WC_MU_REG_READ32(WC_MU_RR_ADDR(muBase, channel));
#endif
}

uint16_t wc_HSE_MU_GetHseStatus(uint8_t muInstance)
{
    uint32_t muBase = wc_MU_GetBaseAddr(muInstance);

    if (muBase == 0U) {
        return 0U;
    }
    return WC_HSE_FSR_GET_STATUS(WC_MU_REG_READ32(muBase + WC_MU_FSR_OFFSET));
}

WC_NO_INLINE int wc_HSE_SendServiceRequest(uint8_t muInstance,
    int8_t requestedCh, wc_hseSrvDescriptor_t* pDescriptor,
    uint32_t* pResponse)
{
    int retry;

    if (pResponse == NULL) {
        return -1;
    }
    *pResponse = WC_HSE_SRV_RSP_GENERAL_ERROR;
    if (pDescriptor == NULL ||
        wc_MU_GetChannelBase(muInstance, requestedCh) == 0U ||
        s_hseInitialized == 0U) {
        return -1;
    }
#ifndef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
    /* Fail closed if this channel is quarantined after a prior timeout so a
     * retry on a still-held channel cannot match a stale response or alias
     * in-flight HSE DMA. */
    WC_HSE_MEMORY_BARRIER();
    if (s_abandoned[muInstance][requestedCh].active) {
        return -1;
    }
#endif

    retry = 0;
    do {
        if (retry > 0) {
            WOLFSSL_HSE_DEBUG_PRINTF(
                "HSE srv 0x%08X RNG-busy on MU%u: retry %d/%d\n",
                (unsigned)pDescriptor->srvId, (unsigned)muInstance,
                retry, WC_HSE_RNG_RETRY_MAX);
        }

        /* Always maintain the cache. External callers passing cacheable
         * descriptors must ensure WC_HSE_CACHE_LINE_BYTES alignment and
         * line-isolated storage (see hse_port.h). */
        wc_HSE_CleanRange(pDescriptor, sizeof(wc_hseSrvDescriptor_t));
        WC_HSE_MEMORY_BARRIER();

        *pResponse = WC_HSE_SRV_RSP_GENERAL_ERROR;
        if (WC_HSE_WAIT_DFLASH_IF_NEEDED(pDescriptor) != 0 ||
            wc_MU_SendRequest(muInstance, requestedCh, pDescriptor) != 0) {
            return -1;
        }
        *pResponse = wc_MU_ReceiveResponse(muInstance, requestedCh);

        WC_HSE_MEMORY_BARRIER();
        if (*pResponse == WC_HSE_SRV_RSP_TIMEOUT) {
            /* Leave descriptor untouched while HSE may still own it. */
            return -1;
        }
        WC_HSE_CACHE_INVALIDATE(pDescriptor, sizeof(wc_hseSrvDescriptor_t));

        retry++;
    } while ((retry < WC_HSE_RNG_RETRY_MAX) &&
             wc_HSE_RNG_retry(muInstance, *pResponse, pDescriptor->srvId));

    WOLFSSL_HSE_SRVRSP_DEBUG_PRINTF(
        "HSE srv 0x%08X on MU%u: response=0x%08X\n",
        (unsigned)pDescriptor->srvId, (unsigned)muInstance,
        (unsigned)*pResponse);

    if (*pResponse == WC_HSE_SRV_RSP_OK) {
        return 0;
    }
    return -1;
}

uint32_t wc_HSE_GetFwVersion(uint8_t* pMajor, uint8_t* pMinor, uint16_t* pPatch)
{
    wc_hseAttrFwVersion_t fwVersion;
    uint32_t rsp;

    if ((pMajor == NULL) || (pMinor == NULL) || (pPatch == NULL)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    rsp = wc_HSE_GetAttr(HSE_FW_VERSION_ATTR_ID, &fwVersion,
                         (uint32_t)sizeof(fwVersion));
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return rsp;
    }

    *pMajor = fwVersion.majorVersion;
    *pMinor = fwVersion.minorVersion;
    *pPatch = fwVersion.patchVersion;
    return WC_HSE_SRV_RSP_OK;
}

uint32_t wc_HSE_GetLifecycle(uint8_t* lifecycleState)
{
    if (lifecycleState == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    return wc_HSE_GetAttr(HSE_SECURE_LIFECYCLE_ATTR_ID, lifecycleState,
                          (uint32_t)sizeof(wc_hseAttrSecureLifecycle_t));
}

unsigned int wc_HSE_IsInitialized(void)
{
    return s_hseInitialized;
}

/* Replaces legacy out-of-tree wc_HSE_Init() (which returned 1/0): returns 0
 * on success or a negative wolfCrypt error (WC_HW_E, BAD_MUTEX_E). */
int wc_HSE_TransportInit(void)
{
    int ret;

    /* Lock-free fast path once initialized. */
    if (s_hseInitialized) {
        return 0;
    }
    if (wolfSSL_CryptHwMutexLock() != 0) {
        return BAD_MUTEX_E;
    }
    if (s_hseInitialized) {
        wolfSSL_CryptHwMutexUnLock();
        return 0;
    }
    if (WC_HSE_WAIT_STATUS_BIT(0, WC_HSE_STATUS_INIT_OK,
                               WC_HSE_INIT_TIMEOUT) != 0) {
        wolfSSL_CryptHwMutexUnLock();
        return WC_HW_E;
    }
    ret = WC_HSE_INIT_MU_MUTEXES();
    if (ret != 0) {
        wolfSSL_CryptHwMutexUnLock();
        return BAD_MUTEX_E;
    }
    wc_HSE_DisableAllMuInterrupts();
    WC_HSE_MU_RX_INIT();
    WC_HSE_MEMORY_BARRIER();
    s_hseInitialized = 1U;
    wolfSSL_CryptHwMutexUnLock();
    return 0;
}

/* Replaces legacy out-of-tree wc_HSE_DeInit(). */
void wc_HSE_TransportDeInit(void)
{
    if (wolfSSL_CryptHwMutexLock() != 0) {
        return;
    }
    if (s_hseInitialized) {
        wc_HSE_DisableAllMuInterrupts();
        WC_HSE_DEINIT_RECLAIM_ABANDONED();
        WC_HSE_MU_RX_DEINIT();
        WC_HSE_DEINIT_MU_MUTEXES();
        WC_HSE_MEMORY_BARRIER();
        s_hseInitialized = 0U;
    }
    wolfSSL_CryptHwMutexUnLock();
    return;
}

#if defined(WOLFSSL_S32K3_SHA) || defined(WOLFSSL_S32K3_CMAC)
#ifdef WC_HSE_PUBLIC
uint32_t wc_HSE_ExportStreamContext_ex(uint8_t muInstance, int8_t requestedCh,
                                       uint8_t streamId,
                                       uint8_t* pStreamContext, void* heap)
{
    return wc_HSE_StreamCtxRun(muInstance, requestedCh,
                               WC_HSE_EXPORT_STREAMING_CONTEXT, streamId,
                               NULL, pStreamContext, WC_HSE_DMA_MODE_AUTO,
                               heap);
}

uint32_t wc_HSE_ExportStreamContext(uint8_t streamId, uint8_t* pStreamContext)
{
    return wc_HSE_StreamCtxAutoChannel(WC_HSE_EXPORT_STREAMING_CONTEXT,
                                       streamId, NULL, pStreamContext);
}

uint32_t wc_HSE_ExportStreamContext_alloc_ex(uint8_t muInstance,
                                             int8_t requestedCh,
                                             uint8_t streamId,
                                             uint8_t* pStreamContext,
                                             void* heap)
{
    return wc_HSE_StreamCtxRun(muInstance, requestedCh,
                               WC_HSE_EXPORT_STREAMING_CONTEXT, streamId,
                               NULL, pStreamContext, WC_HSE_DMA_MODE_BOUNCE,
                               heap);
}
#endif /* WC_HSE_PUBLIC */

#if defined(WC_HSE_PUBLIC) && defined(WC_HSE_ZERO_COPY_ENABLED)
uint32_t wc_HSE_ExportStreamContext_native_ex(uint8_t muInstance,
                                              int8_t requestedCh,
                                              uint8_t streamId,
                                              uint8_t* pStreamContext,
                                              void* heap)
{
    return wc_HSE_StreamCtxRun(muInstance, requestedCh,
                               WC_HSE_EXPORT_STREAMING_CONTEXT, streamId,
                               NULL, pStreamContext, WC_HSE_DMA_MODE_NATIVE,
                               heap);
}
#endif /* WC_HSE_PUBLIC && WC_HSE_ZERO_COPY_ENABLED */

#ifdef WC_HSE_PUBLIC
uint32_t wc_HSE_ImportStreamContext_ex(uint8_t muInstance, int8_t requestedCh,
                                       uint8_t streamId,
                                       const uint8_t* pStreamContext,
                                       void* heap)
{
    return wc_HSE_StreamCtxRun(muInstance, requestedCh,
                               WC_HSE_IMPORT_STREAMING_CONTEXT, streamId,
                               pStreamContext, NULL, WC_HSE_DMA_MODE_AUTO,
                               heap);
}

uint32_t wc_HSE_ImportStreamContext(uint8_t streamId,
                                    const uint8_t* pStreamContext)
{
    return wc_HSE_StreamCtxAutoChannel(WC_HSE_IMPORT_STREAMING_CONTEXT,
                                       streamId, pStreamContext, NULL);
}

uint32_t wc_HSE_ImportStreamContext_alloc_ex(uint8_t muInstance,
                                             int8_t requestedCh,
                                             uint8_t streamId,
                                             const uint8_t* pStreamContext,
                                             void* heap)
{
    return wc_HSE_StreamCtxRun(muInstance, requestedCh,
                               WC_HSE_IMPORT_STREAMING_CONTEXT, streamId,
                               pStreamContext, NULL, WC_HSE_DMA_MODE_BOUNCE,
                               heap);
}
#endif /* WC_HSE_PUBLIC */

#if defined(WC_HSE_PUBLIC) && defined(WC_HSE_ZERO_COPY_ENABLED)
uint32_t wc_HSE_ImportStreamContext_native_ex(uint8_t muInstance,
                                              int8_t requestedCh,
                                              uint8_t streamId,
                                              const uint8_t* pStreamContext,
                                              void* heap)
{
    return wc_HSE_StreamCtxRun(muInstance, requestedCh,
                               WC_HSE_IMPORT_STREAMING_CONTEXT, streamId,
                               pStreamContext, NULL, WC_HSE_DMA_MODE_NATIVE,
                               heap);
}
#endif /* WC_HSE_PUBLIC && WC_HSE_ZERO_COPY_ENABLED */
#endif /* WOLFSSL_S32K3_SHA || WOLFSSL_S32K3_CMAC */

#if defined(WOLFSSL_S32K3_SHA) || defined(WOLFSSL_S32K3_AES) || \
    defined(WOLFSSL_S32K3_CMAC)
int wc_HSE_AcquireStreamChannel(uint8_t mu, int needStream,
                                int8_t* outCh, int8_t* outStreamId)
{
    int ret = 0;

    *outStreamId = WC_HSE_STREAM_NONE;
    if (s_hseInitialized == 0U) {
        return WC_HW_E;
    }
    if (needStream) {
        ret = wc_HSE_AcquireStream(mu, outStreamId);
    }
    if (ret != 0) {
        return ret;
    }
    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, outCh);
    if (ret != 0 && needStream) {
        wc_HSE_ReleaseStream(mu, *outStreamId);
        *outStreamId = WC_HSE_STREAM_NONE;
    }
    return ret;
}

void wc_HSE_ReleaseStreamChannel(uint8_t mu, int needStream,
                                 int8_t ch, int8_t streamId, int opRet)
{
#ifdef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
    (void)opRet;
    wc_MU_ReleaseChannel(mu, ch);
    if (needStream) {
        wc_HSE_ReleaseStream(mu, streamId);
    }
#else
    if (needStream && opRet == WC_TIMEOUT_E) {
        wc_HSE_AbandonSetStream(mu, ch, streamId);
    }
    wc_MU_ReleaseChannel(mu, ch);
    if (needStream && opRet != WC_TIMEOUT_E) {
        wc_HSE_ReleaseStream(mu, streamId);
    }
#endif
    return;
}
#endif /* WOLFSSL_S32K3_SHA || WOLFSSL_S32K3_AES || WOLFSSL_S32K3_CMAC */

int wc_HSE_IsChannelQuarantined(uint8_t muInstance, int8_t channel)
{
#ifdef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
    (void)muInstance;
    (void)channel;
    return 0;
#else
    if (wc_MU_GetChannelBase(muInstance, channel) == 0U) {
        return 0;
    }
    WC_HSE_MEMORY_BARRIER();
    return (s_abandoned[muInstance][channel].active != WC_HSE_SLOT_INACTIVE);
#endif
}

#if defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC) || \
    defined(WOLFSSL_S32K3_KEYSTORE) || defined(WOLFSSL_S32K3_KDF) || \
    defined(WOLFSSL_S32K3_ECC) || \
    (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)) || \
    (defined(WOLFSSL_SHE) && defined(WOLFSSL_S32K3_SHE))
int wc_HSE_BadMuCh(uint8_t muInstance, int8_t requestedCh)
{
    return wc_HSE_IsInitialized() == 0U ||
           WC_HSE_INVALID_MU_CH(muInstance, requestedCh);
}

uint32_t wc_HSE_AcquireDefChannel(int8_t* outCh)
{
    int acqRet;

    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY, outCh);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    return WC_HSE_SRV_RSP_OK;
}
#endif /* AES || CMAC || KEYSTORE || KDF || ECC || RSA || SHE */

#if defined(WOLFSSL_S32K3_ECC) || \
    (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA))
int wc_HSE_HashLenToAlgo(word32 hashLen, uint8_t* hseAlgo)
{
    if (hseAlgo == NULL) {
        return BAD_FUNC_ARG;
    }
    /* HSE signs/verifies pre-hashed digests (bInputIsHashed=1), so all five
     * FIPS 180-4 digest lengths are supported regardless of SW SHA options. */
    switch (hashLen) {
        case WC_HSE_HASH_LEN_SHA1:
            *hseAlgo = WC_HSE_HASH_ALGO_SHA_1;
            break;
        case WC_HSE_HASH_LEN_SHA224:
            *hseAlgo = WC_HSE_HASH_ALGO_SHA2_224;
            break;
        case WC_HSE_HASH_LEN_SHA256:
            *hseAlgo = WC_HSE_HASH_ALGO_SHA2_256;
            break;
        case WC_HSE_HASH_LEN_SHA384:
            *hseAlgo = WC_HSE_HASH_ALGO_SHA2_384;
            break;
        case WC_HSE_HASH_LEN_SHA512:
            *hseAlgo = WC_HSE_HASH_ALGO_SHA2_512;
            break;
        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    return 0;
}
#endif /* WOLFSSL_S32K3_ECC || (!NO_RSA && WOLFSSL_S32K3_RSA) */

#ifdef WC_HSE_ZERO_COPY_ENABLED
int wc_HSE_CanDmaIn(const void *p, uint32_t len)
{
    uintptr_t base = (uintptr_t)(uint32_t)WC_HSE_DMA_REACHABLE_BASE;
    uintptr_t end  = (uintptr_t)(uint32_t)WC_HSE_DMA_REACHABLE_END;
    uintptr_t off;

    if (end <= base) {
        return 0;
    }
    off = (uintptr_t)p - base;
    return (off <= (end - base)) &&
           ((uintptr_t)len <= ((end - base) - off));
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

static uint32_t wc_MU_GetChannelBase(uint8_t muInstance, int8_t channel)
{
    /* Resolve both indices in one frame on the send and receive paths. */
    if (WC_HSE_INVALID_MU_CH(muInstance, channel)) {
        return 0U;
    }
#if WC_HSE_NUM_MU_INSTANCES >= 2
    if (muInstance != 0U) {
        return IP_MU_1__MUB_BASE;
    }
#endif
    return IP_MU_0__MUB_BASE;
}

#ifndef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
static int wc_HSE_LockQueryMu(uint8_t mu)
{
#ifdef WC_HSE_SINGLE_THREADED
    (void)mu;
    if (s_hseInitialized != 0U && wolfSSL_CryptHwMutexLock() == 0) {
        return 1;
    }
    WC_HSE_MEMORY_BARRIER();
    return 0;
#else
    if (WC_HSE_LOCK_MU_IF_INIT(mu)) {
        return 1;
    }
    WC_HSE_MEMORY_BARRIER();
    return 0;
#endif
}

static void wc_HSE_UnlockQueryMu(uint8_t mu, int locked)
{
#ifdef WC_HSE_SINGLE_THREADED
    (void)mu;
    if (locked) {
        wolfSSL_CryptHwMutexUnLock();
    }
#else
    WC_HSE_UNLOCK_MU(mu, locked);
#endif
    return;
}

static void wc_HSE_ReclaimAllPostDeInit(void)
{
    uint32_t i;

    for (i = 0; i < WC_HSE_TOTAL_CHANNELS; i++) {
        int8_t   reclaimedCh = WC_HSE_CHANNEL_NONE;
        uint32_t primask;

        WC_HSE_IRQ_SAVE_DISABLE(primask);
        (void)wc_HSE_TryReclaimAbandoned(WC_HSE_SLOT_MU(i), WC_HSE_SLOT_CH(i),
                                         &reclaimedCh, WC_HSE_RECLAIM_ONLY);
        WC_HSE_IRQ_RESTORE(primask);
        if (reclaimedCh >= 0) {
            wc_HSE_FreeReclaimed(WC_HSE_SLOT_MU(i), reclaimedCh);
        }
    }
    return;
}

static int wc_HSE_MuHasQuarantinedPtr(uint8_t mu, const void* ptr)
{
    int8_t ch;
    int    found = 0;
    int    locked = wc_HSE_LockQueryMu(mu);

    for (ch = 0; ch < (int8_t)WC_HSE_MU_NUM_CHANNELS; ch++) {
        const wc_HSE_AbandonedSlot_t* slot = &s_abandoned[mu][ch];
        if (!slot->active) {
            continue;
        }
        if (slot->heap == ptr || slot->userBuf == ptr ||
            slot->userBuf2 == ptr) {
            found = 1;
            break;
        }
#ifdef WC_HSE_ZERO_COPY_ENABLED
        {
            uint32_t i;
            for (i = 0U; i < WC_HSE_MAX_EXTRA_USER_PTRS; i++) {
                if (slot->extraUserBufs[i] == ptr) {
                    found = 1;
                    break;
                }
            }
            if (found) {
                break;
            }
        }
#endif
    }
    wc_HSE_UnlockQueryMu(mu, locked);
    return found;
}
#endif /* !WC_HSE_DISABLE_TIMEOUT_QUARANTINE */

/* Poll a 32-bit MMIO register until any bit in mask sets, yielding each lap. */
static WC_NO_INLINE int wc_HSE_WaitRegBitsSet(uint32_t regAddr,
                                               uint32_t mask,
                                               uint32_t timeout)
{
    while ((WC_MU_REG_READ32(regAddr) & mask) == 0UL) {
        if (timeout <= 1U) {
            return -1;
        }
        timeout--;
        WC_HSE_YIELD();
    }
    return 0;
}

#ifndef WC_HSE_DISABLE_IRQ
#ifndef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
static int wc_HSE_MuRxTryDrain(uint8_t muInstance, int8_t channel,
                               uint32_t muBase, uint32_t mask)
{
    uint32_t primask;
    int      drained = 0;

    WC_HSE_IRQ_SAVE_DISABLE(primask);
    if (WC_MU_RX_READY(muBase, mask)) {
        (void)WC_MU_REG_READ32(WC_MU_RR_ADDR(muBase, channel));
        WC_MU_REG_CLEAR_BITS(muBase + WC_MU_RCR_OFFSET, mask);
        drained = 1;
    }
    else if (WC_HSE_RX_FLAG(muInstance, channel) != 0) {
        /* Late ISR already drained RR and masked RCR. */
        drained = 1;
    }
    if (drained) {
        WC_HSE_RX_FLAG(muInstance, channel) = 0;
    }
    WC_HSE_IRQ_RESTORE(primask);
    return drained;
}
#endif


static void wc_HSE_MuRxInit(void)
{
    uint8_t mu;

    /* Install handlers, set NVIC priority, and enable the NVIC vector while
     * leaving MU RCR masked; wc_MU_SendRequest() unmasks each channel only
     * when wolfSSL submits a request on an acquired channel. */
    for (mu = 0; mu < WC_HSE_NUM_MU_INSTANCES; mu++) {
        IntCtrl_Ip_InstallHandler(s_muIrqs[mu].irqn, s_muIrqs[mu].handler,
                                  NULL_PTR);
        IntCtrl_Ip_SetPriority(s_muIrqs[mu].irqn, WC_HSE_MU_IRQ_PRIO);
        IntCtrl_Ip_EnableIrq(s_muIrqs[mu].irqn);
    }
    return;
}

static void wc_HSE_MuRxDeInit(void)
{
    uint8_t mu;
    int8_t  ch;

    for (mu = 0; mu < WC_HSE_NUM_MU_INSTANCES; mu++) {
        IntCtrl_Ip_DisableIrq(s_muIrqs[mu].irqn);
        for (ch = 0; ch < (int8_t)WC_HSE_MU_NUM_CHANNELS; ch++) {
#ifndef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
            if (!s_abandoned[mu][ch].active)
#endif
            {
                WC_HSE_RX_FLAG(mu, ch) = 0;
            }
        }
        wc_ForceZero((void*)s_muRx[mu].resp, sizeof(s_muRx[mu].resp));
    }
    return;
}
#else /* WC_HSE_DISABLE_IRQ (polling mode) */
#ifndef WC_HSE_DISABLE_TIMEOUT_QUARANTINE
static int wc_HSE_MuRxTryDrain(uint8_t muInstance, int8_t channel,
                               uint32_t muBase, uint32_t mask)
{
    (void)muInstance;
    if (WC_MU_RX_READY(muBase, mask)) {
        (void)WC_MU_REG_READ32(WC_MU_RR_ADDR(muBase, channel));
        return 1;
    }
    return 0;
}
#endif

#endif /* !WC_HSE_DISABLE_IRQ */

static int wc_HSE_SrvUsesRng(uint32_t srvId)
{
#ifdef WC_HSE_RNG_RETRY_SRV_USES_RNG
    if (WC_HSE_RNG_RETRY_SRV_USES_RNG(srvId)) {
        return 1;
    }
    return 0;
#else
    switch (srvId) {
        case WC_HSE_SRV_ID_GET_RANDOM_NUM:
#ifdef HSE_SRV_ID_SIGN
        case HSE_SRV_ID_SIGN:
#endif
#ifdef HSE_SRV_ID_KEY_GENERATE
        case HSE_SRV_ID_KEY_GENERATE:
#endif
#ifdef HSE_SRV_ID_IMPORT_KEY
        case HSE_SRV_ID_IMPORT_KEY:
#endif
#ifdef HSE_SRV_ID_DH_COMPUTE_SHARED_SECRET
        case HSE_SRV_ID_DH_COMPUTE_SHARED_SECRET:
#endif
            return 1;
        default:
            return 0;
    }
#endif
}

static WC_NO_INLINE int wc_HSE_RNG_retry(uint8_t muInstance,
                                          uint32_t response,
                                          uint32_t srvId)
{
    if (!wc_HSE_SrvUsesRng(srvId)) {
        return 0;
    }
#ifdef WC_HSE_SRV_RSP_RNG_INIT_IN_PROGRESS
    if (response == WC_HSE_SRV_RSP_RNG_INIT_IN_PROGRESS) {
        if (WC_HSE_WAIT_STATUS_BIT(muInstance, WC_HSE_STATUS_RNG_INIT_OK,
                                   WC_HSE_RNG_INIT_TIMEOUT) != 0) {
            return 0;
        }
        return 1;
    }
#else
    (void)muInstance;
#endif
    if (response == WC_HSE_SRV_RSP_GENERAL_ERROR) {
        return 1;
    }
    return 0;
}

#ifndef WC_HSE_NO_DFLASH_WAIT
/* Returns 1 if this request may access NVM/data flash (wait on
 * FLASH->MCRS[DONE] per NXP AN13388, hal_nxp S32K344_FLASH.h, and
 * mcux-devices-mcx MCXE31B_COMMON.h; service IDs from public hal_nxp /
 * nxp-mcuxpresso/ele_hseb hse_interface.h, including KHTT/PUSH_MSC_KEYS). */
static int wc_HSE_SrvUsesDflash(const wc_hseSrvDescriptor_t *pDescriptor)
{
    hseKeyHandle_t keyHandle = HSE_INVALID_KEY_HANDLE;

#ifdef WC_HSE_DFLASH_SRV_EXTRA
    if (WC_HSE_DFLASH_SRV_EXTRA(pDescriptor->srvId)) {
        return 1;
    }
#endif
    switch (pDescriptor->srvId) {
#ifdef HSE_SRV_ID_SET_ATTR
        case HSE_SRV_ID_SET_ATTR:
#endif
#ifdef HSE_SRV_ID_GET_ATTR
        case HSE_SRV_ID_GET_ATTR:
#endif
#ifdef HSE_SRV_ID_SBAF_UPDATE
        case HSE_SRV_ID_SBAF_UPDATE:
#endif
#ifdef HSE_SRV_ID_ERASE_HSE_NVM_DATA
        case HSE_SRV_ID_ERASE_HSE_NVM_DATA:
#endif
#ifdef HSE_SRV_ID_ERASE_FW
        case HSE_SRV_ID_ERASE_FW:
#endif
#ifdef HSE_SRV_ID_ACTIVATE_PASSIVE_BLOCK
        case HSE_SRV_ID_ACTIVATE_PASSIVE_BLOCK:
#endif
#ifdef HSE_SRV_ID_PUBLISH_NVM_KEYSTORE_RAM_TO_FLASH
        case HSE_SRV_ID_PUBLISH_NVM_KEYSTORE_RAM_TO_FLASH:
#endif
#ifdef HSE_SRV_ID_CONFIG_KHTT
        case HSE_SRV_ID_CONFIG_KHTT:
#endif
#ifdef HSE_SRV_ID_PUSH_MSC_KEYS
        case HSE_SRV_ID_PUSH_MSC_KEYS:
#endif
#ifdef HSE_SRV_ID_LOAD_ECC_CURVE
        case HSE_SRV_ID_LOAD_ECC_CURVE:
#endif
#ifdef HSE_SRV_ID_FORMAT_KEY_CATALOGS
        case HSE_SRV_ID_FORMAT_KEY_CATALOGS:
#endif
#ifdef HSE_SRV_ID_ERASE_KEY
        case HSE_SRV_ID_ERASE_KEY:
#endif
#ifdef HSE_SRV_ID_GET_KEY_INFO
        case HSE_SRV_ID_GET_KEY_INFO:
#endif
#ifdef HSE_SRV_ID_IMPORT_KEY
        case HSE_SRV_ID_IMPORT_KEY:
#endif
#ifdef HSE_SRV_ID_EXPORT_KEY
        case HSE_SRV_ID_EXPORT_KEY:
#endif
#ifdef HSE_SRV_ID_KEY_GENERATE
        case HSE_SRV_ID_KEY_GENERATE:
#endif
#ifdef HSE_SRV_ID_DH_COMPUTE_SHARED_SECRET
        case HSE_SRV_ID_DH_COMPUTE_SHARED_SECRET:
#endif
#ifdef HSE_SRV_ID_KEY_DERIVE
        case HSE_SRV_ID_KEY_DERIVE:
#endif
#ifdef HSE_SRV_ID_KEY_DERIVE_COPY
        case HSE_SRV_ID_KEY_DERIVE_COPY:
#endif
#ifdef HSE_SRV_ID_KEY_VERIFY
        case HSE_SRV_ID_KEY_VERIFY:
#endif
#ifdef HSE_SRV_ID_SHE_LOAD_KEY
        case HSE_SRV_ID_SHE_LOAD_KEY:
#endif
#ifdef HSE_SRV_ID_SHE_GET_ID
        case HSE_SRV_ID_SHE_GET_ID:
#endif
#ifdef HSE_SRV_ID_INCREMENT_COUNTER
        case HSE_SRV_ID_INCREMENT_COUNTER:
#endif
#ifdef HSE_SRV_ID_CONFIG_COUNTER
        case HSE_SRV_ID_CONFIG_COUNTER:
#endif
#ifdef HSE_SRV_ID_SMR_ENTRY_INSTALL
        case HSE_SRV_ID_SMR_ENTRY_INSTALL:
#endif
#ifdef HSE_SRV_ID_SMR_VERIFY
        case HSE_SRV_ID_SMR_VERIFY:
#endif
#ifdef HSE_SRV_ID_CORE_RESET_ENTRY_INSTALL
        case HSE_SRV_ID_CORE_RESET_ENTRY_INSTALL:
#endif
#ifdef HSE_SRV_ID_SMR_ENTRY_ERASE
        case HSE_SRV_ID_SMR_ENTRY_ERASE:
#endif
#ifdef HSE_SRV_ID_CORE_RESET_ENTRY_ERASE
        case HSE_SRV_ID_CORE_RESET_ENTRY_ERASE:
#endif
            return 1;
#ifdef HSE_SRV_ID_MAC
        case HSE_SRV_ID_MAC:
            keyHandle = pDescriptor->hseSrv.macReq.keyHandle;
            break;
#endif
#ifdef HSE_SRV_ID_FAST_CMAC
        case HSE_SRV_ID_FAST_CMAC:
            keyHandle = pDescriptor->hseSrv.fastCmacReq.keyHandle;
            break;
#endif
#ifdef HSE_SRV_ID_SYM_CIPHER
        case HSE_SRV_ID_SYM_CIPHER:
            keyHandle = pDescriptor->hseSrv.symCipherReq.keyHandle;
            break;
#endif
#ifdef HSE_SRV_ID_AEAD
        case HSE_SRV_ID_AEAD:
            keyHandle = pDescriptor->hseSrv.aeadReq.keyHandle;
            break;
#endif
#ifdef HSE_SRV_ID_SIGN
        case HSE_SRV_ID_SIGN:
            keyHandle = pDescriptor->hseSrv.signReq.keyHandle;
            break;
#endif
#ifdef HSE_SRV_ID_RSA_CIPHER
        case HSE_SRV_ID_RSA_CIPHER:
            keyHandle = pDescriptor->hseSrv.rsaCipherReq.keyHandle;
            break;
#endif
        default:
            return 0;
    }

    if (GET_CATALOG_ID(keyHandle) == HSE_KEY_CATALOG_ID_NVM) {
        return 1;
    }
    return 0;
}

static WC_NO_INLINE int wc_HSE_WaitDflashIfNeeded(
    const wc_hseSrvDescriptor_t *pDescriptor)
{
    if (!wc_HSE_SrvUsesDflash(pDescriptor)) {
        return 0;
    }
    if (wc_HSE_WaitRegBitsSet(WC_HSE_FLASH_MCRS_ADDR,
                              WC_HSE_FLASH_MCRS_DONE,
                              WC_HSE_DFLASH_TIMEOUT) != 0) {
        WOLFSSL_HSE_DEBUG_PRINTF("ERROR: Data Flash busy timeout\n");
        return -1;
    }
    return 0;
}
#endif /* !WC_HSE_NO_DFLASH_WAIT */

static uint32_t wc_HSE_GetAttrOnChannel(int8_t channel, uint16_t attrId,
                                        void* outBuf, uint32_t outLen,
                                        uint8_t* attrBuf, uint32_t paddedSize)
{
    volatile wc_hseSrvDescriptor_t *srvDesc;
    uint32_t response = WC_HSE_SRV_RSP_INVALID_PARAM;
    int      sendRet;

    srvDesc = WC_HSE_PREPARE_DESC(WC_HSE_SRV_ID_GET_ATTR,
                                 WC_HSE_MU_DEFAULT, channel, NULL);
    if (srvDesc == NULL) {
        wc_HSE_DmaFree(attrBuf, outLen, NULL);
        return response;
    }

    srvDesc->hseSrv.getAttrReq.attrId  = attrId;
    srvDesc->hseSrv.getAttrReq.attrLen = outLen;
    srvDesc->hseSrv.getAttrReq.pAttr   = (HOST_ADDR)(uintptr_t)attrBuf;

    wc_HSE_CleanRange(attrBuf, paddedSize);
    sendRet = wc_HSE_SendServiceRequest(WC_HSE_MU_DEFAULT, channel,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (response != WC_HSE_SRV_RSP_TIMEOUT) {
        WC_HSE_CACHE_INVALIDATE(attrBuf, paddedSize);
        if (sendRet == 0) {
            XMEMCPY(outBuf, attrBuf, outLen);
        }
        else {
            WOLFSSL_HSE_DEBUG_PRINTF(
                "wc_HSE_GetAttr(0x%04X) failed: 0x%08X\r\n",
                (unsigned)attrId, (unsigned)response);
        }
    }
    wc_HSE_CleanupOrAbandon_ex(WC_HSE_MU_DEFAULT, channel, srvDesc,
                               attrBuf, outLen, NULL, response);
    return response;
}

static uint32_t wc_HSE_GetAttr(uint16_t attrId, void* outBuf, uint32_t outLen)
{
    uint8_t* attrBuf;
    uint32_t paddedSize = 0;
    uint32_t response;
    int8_t   channel;

    if (s_hseInitialized == 0U) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }

    if (wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                             &channel) != 0) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    attrBuf = (uint8_t*)wc_HSE_DmaAlloc(outLen, NULL, &paddedSize);
    if (attrBuf == NULL) {
        wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    response = wc_HSE_GetAttrOnChannel(channel, attrId, outBuf, outLen,
                                       attrBuf, paddedSize);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return response;
}

static void wc_HSE_DisableAllMuInterrupts(void)
{
    uint8_t mu;
    int     t;

    for (mu = 0; mu < WC_HSE_NUM_MU_INSTANCES; mu++) {
        for (t = (int)WC_MU_INT_ACK_REQUEST;
             t <= (int)WC_MU_INT_SYS_EVENT; t++) {
            wc_MU_SetInterruptMask(mu, (wc_MU_InterruptType_t)t,
                                   WC_MU_INT_MASK_ALL, WC_MU_INT_DISABLE);
        }
    }
    return;
}

#if defined(WOLFSSL_S32K3_SHA) || defined(WOLFSSL_S32K3_CMAC)
#ifdef WC_HSE_ZERO_COPY_ENABLED
/* Select stream-ctx DMA path: BOUNCE, NATIVE, or INVALID. */
static int wc_HSE_StreamCtxSelectBounce(const void* ctxPtr, int mode)
{
    if (mode == WC_HSE_DMA_MODE_BOUNCE) {
        return WC_HSE_DMA_PATH_BOUNCE;
    }
#if WC_HSE_STREAM_CTX_NATIVE_OK
    if (wc_HSE_CanDma(ctxPtr, WC_MAX_STREAMING_CONTEXT_SIZE)) {
        return WC_HSE_DMA_PATH_NATIVE;
    }
#else
    (void)ctxPtr;
#endif
    if (mode == WC_HSE_DMA_MODE_NATIVE) {
        return WC_HSE_DMA_PATH_INVALID;
    }
    return WC_HSE_DMA_PATH_BOUNCE;
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

/* Finalize an Export stream-ctx output buffer after a non-timeout reply. */
static void wc_HSE_StreamCtxFinishOut(uint8_t* outCtx, const uint8_t* ownedBuf,
                                      int sendRet, int dmaPath)
{
    if (outCtx == NULL) {
        return;
    }
    if (sendRet != 0 && WC_HSE_STREAM_CTX_IS_NATIVE(dmaPath)) {
        wc_HSE_WipeDmaOutput(outCtx, WC_MAX_STREAMING_CONTEXT_SIZE);
    }
    if (sendRet != 0) {
        return;
    }
    if (WC_HSE_STREAM_CTX_IS_BOUNCE(dmaPath)) {
        WC_HSE_CACHE_INVALIDATE(ownedBuf, WC_HSE_STREAM_CTX_ALIGN_SZ);
        XMEMCPY(outCtx, ownedBuf, WC_MAX_STREAMING_CONTEXT_SIZE);
    }
    else {
        WC_HSE_CACHE_INVALIDATE(outCtx, WC_MAX_STREAMING_CONTEXT_SIZE);
    }
    return;
}

static WC_NO_INLINE void wc_HSE_StreamCtxAbandon(uint8_t muInstance,
    int8_t requestedCh, volatile wc_hseSrvDescriptor_t* srvDesc,
    uint8_t* ownedBuf, void* heap, const void* ctxPtr, uint8_t* outCtx,
    int dmaPath)
{
    uint32_t ownedSz = 0U;
    uint32_t wipeLen = 0U;

    if (WC_HSE_STREAM_CTX_IS_BOUNCE(dmaPath)) {
        ownedSz = WC_MAX_STREAMING_CONTEXT_SIZE;
        ctxPtr = NULL;
        outCtx = NULL;
    }
    else if (outCtx != NULL) {
        wipeLen = WC_MAX_STREAMING_CONTEXT_SIZE;
    }
    wc_HSE_AbandonChannelUser_ex(muInstance, requestedCh, srvDesc,
        ownedBuf, ownedSz, heap, ctxPtr, outCtx, wipeLen);
    return;
}

/* Stream contexts use a single fixed-size DMA buffer. */
uint32_t wc_HSE_StreamCtxRun(uint8_t muInstance, int8_t requestedCh,
                             uint8_t operation, uint8_t streamId,
                             const uint8_t* inCtx, uint8_t* outCtx,
                             int mode, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    const void* ctxPtr = inCtx;
    const void* dmaPtr;
    uint8_t* ownedBuf = NULL;
    uint32_t response = WC_HSE_SRV_RSP_GENERAL_ERROR;
    int dmaPath = WC_HSE_DMA_PATH_BOUNCE;
    int sendRet;

    if (outCtx != NULL) {
        ctxPtr = outCtx;
    }
    if (ctxPtr == NULL || streamId >= (uint8_t)WC_HSE_STREAMS_PER_MU ||
        wc_MU_GetChannelBase(muInstance, requestedCh) == 0U) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (s_hseInitialized == 0U ||
        wc_HSE_IsChannelQuarantined(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    dmaPath = wc_HSE_StreamCtxSelectBounce(ctxPtr, mode);
    if (dmaPath == WC_HSE_DMA_PATH_INVALID) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#else
    (void)mode;
#endif

    srvDesc = WC_HSE_PREPARE_DESC(
        WC_HSE_SRV_ID_IMPORT_EXPORT_STREAM_CTX, muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    if (WC_HSE_STREAM_CTX_IS_BOUNCE(dmaPath)) {
        uint32_t padded;

        ownedBuf = (uint8_t*)wc_HSE_DmaAlloc(WC_MAX_STREAMING_CONTEXT_SIZE,
                                             heap, &padded);
        if (ownedBuf == NULL) {
            wc_HSE_Cleanup_ex(srvDesc, heap);
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
        if (inCtx != NULL) {
            XMEMCPY(ownedBuf, inCtx, WC_MAX_STREAMING_CONTEXT_SIZE);
        }
        wc_HSE_CleanRange(ownedBuf, padded);
        dmaPtr = ownedBuf;
    }
    else {
        dmaPtr = ctxPtr;
        wc_HSE_CleanRange(dmaPtr, WC_MAX_STREAMING_CONTEXT_SIZE);
    }

    srvDesc->hseSrv.importExportStreamCtx.operation = operation;
    srvDesc->hseSrv.importExportStreamCtx.streamId = streamId;
    srvDesc->hseSrv.importExportStreamCtx.pStreamContext =
        WC_HSE_HOST_ADDR(dmaPtr);
    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_StreamCtxAbandon(muInstance, requestedCh, srvDesc, ownedBuf,
            heap, ctxPtr, outCtx, dmaPath);
        return response;
    }
    wc_HSE_StreamCtxFinishOut(outCtx, ownedBuf, sendRet, dmaPath);
    wc_HSE_Cleanup_ex(srvDesc, heap);
    wc_HSE_DmaFree(ownedBuf, WC_MAX_STREAMING_CONTEXT_SIZE, heap);
    return response;
}

#ifdef WC_HSE_PUBLIC
static uint32_t wc_HSE_StreamCtxAutoChannel(uint8_t operation,
                                            uint8_t streamId,
                                            const uint8_t* inCtx,
                                            uint8_t* outCtx)
{
    int8_t channel;
    uint32_t ret;

    if (wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                             &channel) != 0) {
        return WC_HSE_SRV_RSP_GENERAL_ERROR;
    }
    ret = wc_HSE_StreamCtxRun(WC_HSE_MU_DEFAULT, channel, operation, streamId,
                              inCtx, outCtx, WC_HSE_DMA_MODE_AUTO, NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_PUBLIC */
#endif /* WOLFSSL_S32K3_SHA || WOLFSSL_S32K3_CMAC */

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
