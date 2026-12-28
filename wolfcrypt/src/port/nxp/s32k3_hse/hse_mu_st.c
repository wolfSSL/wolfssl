/* hse_mu_st.c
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

/* Single-threaded MU channel/stream pool and quarantine helpers. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_port.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    defined(WC_HSE_SINGLE_THREADED)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#ifdef SINGLE_THREADED
    #define WC_HSE_ST_STREAM_TRIES 1U
#else
    #define WC_HSE_ST_STREAM_TRIES WC_HSE_MU_TIMEOUT
#endif

static volatile uint8_t s_stChClaim[WC_HSE_NUM_MU_INSTANCES]
                                   [WC_HSE_MU_NUM_CHANNELS];
static volatile uint8_t s_stStreamClaim[WC_HSE_NUM_MU_INSTANCES]
                                       [WC_HSE_STREAMS_PER_MU];
static uint8_t          s_stNextChOff[WC_HSE_NUM_MU_INSTANCES];

/* Helper declarations */
static int8_t wc_HSE_TryClaimStChannel(uint8_t muInstance, int8_t scanStart,
                                       int8_t span, int8_t start);
static int8_t wc_HSE_TryClaimStStream(uint8_t muInstance);

/* Sweep all completed quarantined channels. When lockHeld == 0 (unregister),
 * acquires wolfSSL_CryptHwMutex once around the sweep; when lockHeld != 0
 * (wc_HSE_DeInit), caller already holds wolfSSL_CryptHwMutex. */
void wc_HSE_ReclaimAll(int lockHeld)
{
    uint32_t i;

    if (!lockHeld && wolfSSL_CryptHwMutexLock() != 0) {
        return;
    }
    for (i = 0; i < WC_HSE_TOTAL_CHANNELS; i++) {
        int8_t reclaimedCh = WC_HSE_CHANNEL_NONE;
        (void)wc_HSE_TryReclaimAbandoned(WC_HSE_SLOT_MU(i), WC_HSE_SLOT_CH(i),
                                         &reclaimedCh, WC_HSE_RECLAIM_ONLY);
        if (reclaimedCh >= 0) {
            wc_HSE_FreeReclaimed(WC_HSE_SLOT_MU(i), reclaimedCh);
        }
    }
    if (!lockHeld) {
        wolfSSL_CryptHwMutexUnLock();
    }
    return;
}

int wc_MU_AcquireChannel(uint8_t muInstance, int8_t requestedCh,
                         int8_t* outChannel)
{
    int ret;
    int8_t ch;
    int8_t span;
    int8_t start;
    int8_t scan[2];
    uint32_t waitCount;

    ret = wc_HSE_ValidateChannelAcquire(muInstance, requestedCh, outChannel,
                                        scan);
    if (ret != 0) {
        return ret;
    }
    ret = wolfSSL_CryptHwMutexLock();
    if (ret != 0) {
        return ret;
    }
    span  = WC_HSE_SCAN_SPAN(scan[WC_HSE_SCAN_START], scan[WC_HSE_SCAN_END]);
    start = WC_HSE_RR_START(s_stNextChOff[muInstance], span);
    for (waitCount = 0U; waitCount < WC_HSE_MU_TIMEOUT; waitCount++) {
        ch = wc_HSE_TryClaimStChannel(muInstance, scan[WC_HSE_SCAN_START],
                                      span, start);
        if (ch >= 0) {
            *outChannel = ch;
            return 0;
        }
        WC_HSE_YIELD();
    }
    wolfSSL_CryptHwMutexUnLock();
    return WC_HW_E;
}

void wc_MU_ReleaseChannel(uint8_t muInstance, int8_t channel)
{
    if (muInstance >= WC_HSE_NUM_MU_INSTANCES ||
        channel < 0 ||
        (uint8_t)channel >= WC_HSE_MU_NUM_CHANNELS) {
        return;
    }
    if (!WC_HSE_SLOT_IS_CLAIMED(s_stChClaim[muInstance][channel])) {
        return;
    }
    s_stChClaim[muInstance][channel] = WC_HSE_SLOT_INACTIVE;
    wolfSSL_CryptHwMutexUnLock();
    return;
}

int wc_HSE_AcquireStream(uint8_t muInstance, int8_t* outStreamId)
{
    int ret;
    int8_t sid;
    uint32_t waitCount;

    if (!WC_HSE_VALID_MU_OUT(muInstance, outStreamId)) {
        return BAD_FUNC_ARG;
    }
    if (wc_HSE_IsInitialized() == 0U) {
        return WC_HW_E;
    }
    for (waitCount = 0U; waitCount < WC_HSE_ST_STREAM_TRIES; waitCount++) {
        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0) {
            return ret;
        }
        sid = wc_HSE_TryClaimStStream(muInstance);
        if (sid < 0) {
            wc_HSE_ReclaimAll(WC_HSE_LOCK_HELD);
            sid = wc_HSE_TryClaimStStream(muInstance);
        }
        wolfSSL_CryptHwMutexUnLock();
        if (sid >= 0) {
            *outStreamId = sid;
            return 0;
        }
        WC_HSE_YIELD();
    }
    return WC_HW_E;
}

void wc_HSE_ReleaseStream(uint8_t muInstance, int8_t streamId)
{
    int locked;

    if (muInstance >= WC_HSE_NUM_MU_INSTANCES || streamId < 0 ||
        (uint8_t)streamId >= (uint8_t)WC_HSE_STREAMS_PER_MU) {
        return;
    }
    locked = (wolfSSL_CryptHwMutexLock() == 0);
    s_stStreamClaim[muInstance][(uint8_t)streamId] = WC_HSE_SLOT_INACTIVE;
    if (locked) {
        wolfSSL_CryptHwMutexUnLock();
    }
    else {
        WC_HSE_MEMORY_BARRIER();
    }
    return;
}

void wc_HSE_ReleaseStStreamLocked(uint8_t muInstance, int8_t streamId)
{
    if (muInstance >= WC_HSE_NUM_MU_INSTANCES ||
        !WC_HSE_VALID_STREAM_ID(streamId)) {
        return;
    }
    s_stStreamClaim[muInstance][(uint8_t)streamId] = WC_HSE_SLOT_INACTIVE;
    WC_HSE_MEMORY_BARRIER();
    return;
}

/* Helper functions */

static int8_t wc_HSE_TryClaimStChannel(uint8_t muInstance, int8_t scanStart,
                                       int8_t span, int8_t start)
{
    int8_t i;

    for (i = 0; i < span; i++) {
        int8_t reclaimedCh = WC_HSE_CHANNEL_NONE;
        int8_t ch = WC_HSE_RR_SLOT(scanStart, start, i, span);

        if (WC_HSE_SLOT_IS_CLAIMED(s_stChClaim[muInstance][ch])) {
            continue;
        }
        if (!wc_HSE_TryReclaimAbandoned(muInstance, ch, &reclaimedCh,
                                        WC_HSE_RECLAIM_CHECK_CLEAN)) {
            continue;
        }
        s_stChClaim[muInstance][ch] = WC_HSE_SLOT_ACTIVE;
        s_stNextChOff[muInstance]++;
        if (reclaimedCh >= 0) {
            wc_HSE_FreeReclaimed(muInstance, reclaimedCh);
        }
        return ch;
    }
    return -1;
}

static int8_t wc_HSE_TryClaimStStream(uint8_t muInstance)
{
    uint8_t s;

    for (s = 0U; s < (uint8_t)WC_HSE_STREAMS_PER_MU; s++) {
        if (!WC_HSE_SLOT_IS_CLAIMED(s_stStreamClaim[muInstance][s])) {
            s_stStreamClaim[muInstance][s] = WC_HSE_SLOT_ACTIVE;
            return (int8_t)s;
        }
    }
    return -1;
}

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && WC_HSE_SINGLE_THREADED */
