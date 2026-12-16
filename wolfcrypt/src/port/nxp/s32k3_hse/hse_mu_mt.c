/* hse_mu_mt.c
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

/* Multi-threaded MU channel/stream FIFO ticket-lock pool and quarantine
 * helpers. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_port.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    !defined(WC_HSE_SINGLE_THREADED)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

/* =============================================================================
 *  File-Scoped Macros, Types & Static Storage
 * ===========================================================================*/

#define WC_HSE_MAX_TICKET_QUEUE          64U
#define WC_HSE_POOL_STREAM               0
#define WC_HSE_POOL_CHANNEL              1
#define WC_HSE_POOL_COUNT                2
#define WC_HSE_TICKET_CANCEL(tl, ticket) \
    ((tl)->cancelled_mask |= (1ULL << (uint32_t)((ticket) - (tl)->now_serving)))
#define WC_HSE_TICKET_HEAD_CANCELLED(tl) (((tl)->cancelled_mask & 1ULL) != 0ULL)
#define WC_HSE_TICKET_IS_TURN(tl, ticket) ((tl)->now_serving == (ticket))
#define WC_HSE_CHANNEL_CLAIM(mu, ch)     (s_channel_claims[(mu)].claims[(ch)])
#define WC_HSE_CHANNEL_READY(mu, ch, out) \
    wc_HSE_TryReclaimAbandoned((mu), (ch), (out), WC_HSE_RECLAIM_CHECK_CLEAN)
#define WC_HSE_SLOT_IS_READY(mu, isCh, claims, slot, out) \
    (!WC_HSE_SLOT_IS_CLAIMED((claims)[(slot)]) && \
     (!(isCh) || WC_HSE_CHANNEL_READY((mu), (slot), (out))))
#define WC_HSE_MU_LOCK_OK(mu)            (wc_LockMutex(&s_mu_mutex[(mu)]) == 0)
#define WC_HSE_MU_LOCK_FAILED(mu)        (wc_LockMutex(&s_mu_mutex[(mu)]) != 0)
#define WC_HSE_MU_UNLOCK(mu)             wc_UnLockMutex(&s_mu_mutex[(mu)])

/* Per-MU FIFO ticket lock. Trailing pad + alignment keep locks[0] and
 * locks[1] on different cache lines. cancelled_mask bit k (1..63) marks a
 * timed-out waiter at ticket (now_serving + k) so head retirement skips it. */
typedef struct {
    volatile uint32_t next_ticket;
    volatile uint32_t now_serving;
    uint64_t          cancelled_mask;
    uint8_t           _pad[WC_HSE_CACHE_LINE_BYTES -
                           (2U * sizeof(uint32_t)) - sizeof(uint64_t)];
} WC_HSE_ALIGNED(WC_HSE_CACHE_LINE_BYTES) wc_HSE_TicketLock_t;

/* Per-channel claim byte (0=free, 1=claimed). */
typedef struct {
    volatile uint8_t claims[WC_HSE_MU_NUM_CHANNELS];
    uint8_t          _pad[WC_HSE_CACHE_LINE_BYTES - WC_HSE_MU_NUM_CHANNELS];
} WC_HSE_ALIGNED(WC_HSE_CACHE_LINE_BYTES) wc_HSE_ChannelClaimRow_t;

/* Per-stream-slot claim byte. */
typedef struct {
    volatile uint8_t claims[WC_HSE_STREAMS_PER_MU];
    uint8_t          _pad[WC_HSE_CACHE_LINE_BYTES - WC_HSE_STREAMS_PER_MU];
} WC_HSE_ALIGNED(WC_HSE_CACHE_LINE_BYTES) wc_HSE_StreamClaimRow_t;

static wolfSSL_Mutex             s_mu_mutex[WC_HSE_NUM_MU_INSTANCES];
static int                       s_mu_mutex_init = 0;
static wc_HSE_TicketLock_t       s_channel_locks[WC_HSE_NUM_MU_INSTANCES];
static wc_HSE_ChannelClaimRow_t  s_channel_claims[WC_HSE_NUM_MU_INSTANCES];
static wc_HSE_TicketLock_t       s_stream_locks[WC_HSE_NUM_MU_INSTANCES];
static wc_HSE_StreamClaimRow_t   s_stream_claims[WC_HSE_NUM_MU_INSTANCES];
static uint8_t                   s_rr_off[WC_HSE_NUM_MU_INSTANCES]
                                         [WC_HSE_POOL_COUNT];

#ifdef WOLFSSL_S32K3_DEBUG_TICKETS
/* Cache-line isolated flight counter so DCIMVAC never clobbers adjacent .bss */
typedef struct {
    uint32_t count;
    uint8_t  _pad[WC_HSE_CACHE_LINE_BYTES - sizeof(uint32_t)];
} WC_HSE_ALIGNED(WC_HSE_CACHE_LINE_BYTES) wc_HSE_FlightCounter_t;

static wc_HSE_FlightCounter_t s_channel_flight_count[WC_HSE_NUM_MU_INSTANCES];

#define WC_HSE_PROBE_CHANNEL_SATURATION(mu, isCh) \
    do { if (isCh) { wc_HSE_ProbeChannelSaturation(mu); } } while (0)
#else
/* Debug ticket instrumentation disabled: skip channel saturation probe. */
#define WC_HSE_PROBE_CHANNEL_SATURATION(mu, isCh)  ((void)0)
#endif /* WOLFSSL_S32K3_DEBUG_TICKETS */

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

#ifdef WOLFSSL_S32K3_DEBUG_TICKETS
static uint32_t wc_HSE_DebugReadTicket(const wc_HSE_TicketLock_t* locks,
                                       uint8_t muInstance);
static void     wc_HSE_ProbeChannelSaturation(uint8_t muInstance);
#endif
static void   wc_HSE_ResetTicketLock(wc_HSE_TicketLock_t *lock,
                                     uint32_t value);
static int    wc_HSE_LockOrBarrier(uint8_t muInstance);
static void   wc_HSE_ReclaimChannel(uint8_t mu, int8_t ch);
static void   wc_HSE_TicketRetireHeadLocked(wc_HSE_TicketLock_t* tl);
static void   wc_HSE_TicketCancelOrRetireLocked(wc_HSE_TicketLock_t* tl,
                                                uint32_t my_ticket);
static int    wc_HSE_WaitForTicketTurn(uint8_t muInstance,
                                       wc_HSE_TicketLock_t* tl,
                                       uint32_t my_ticket,
                                       uint32_t* waitCountOut);
static int    wc_HSE_AcquireTicket(uint8_t muInstance,
                                   wc_HSE_TicketLock_t* tl,
                                   uint32_t* waitCountOut);
static int8_t wc_HSE_TryClaimSlotLocked(uint8_t muInstance, int isChannel,
                                        int8_t scanStart, int8_t scanEnd,
                                        wc_HSE_TicketLock_t* tl,
                                        int8_t* reclaimedChOut);
static int    wc_HSE_AcquirePooledSlot(uint8_t muInstance, int isChannel,
                                       int8_t scanStart, int8_t scanEnd,
                                       int8_t* outSlot);
static void   wc_HSE_ReleaseSlot(uint8_t muInstance, int isChannel,
                                 int8_t slot);

/* =============================================================================
 *  Callable Functions
 * ===========================================================================*/

int wc_HSE_InitMuMutexes(void)
{
    int ret;
    uint8_t i;

    for (i = 0; i < WC_HSE_NUM_MU_INSTANCES; i++) {
        ret = wc_InitMutex(&s_mu_mutex[i]);
        if (ret != 0) {
            while (i > 0U) {
                i--;
                (void)wc_FreeMutex(&s_mu_mutex[i]);
            }
            return ret;
        }
    }
    for (i = 0; i < WC_HSE_NUM_MU_INSTANCES; i++) {
        wc_HSE_ResetTicketLock(&s_channel_locks[i], 0U);
        wc_HSE_ResetTicketLock(&s_stream_locks[i], 0U);
        XMEMSET((void*)s_channel_claims[i].claims, 0,
                sizeof(s_channel_claims[i].claims));
        XMEMSET((void*)s_stream_claims[i].claims, 0,
                sizeof(s_stream_claims[i].claims));
        s_rr_off[i][WC_HSE_POOL_STREAM]  = 0U;
        s_rr_off[i][WC_HSE_POOL_CHANNEL] = 0U;
    }
    s_mu_mutex_init = 1;
    return 0;
}

void wc_HSE_DeInitMuMutexes(void)
{
    uint8_t i;

    for (i = 0; i < WC_HSE_NUM_MU_INSTANCES; i++) {
        (void)wc_FreeMutex(&s_mu_mutex[i]);
    }
    s_mu_mutex_init = 0;
    return;
}

#ifdef WOLFSSL_S32K3_DEBUG_TICKETS
uint32_t wc_HSE_DebugChannelTickets(uint8_t muInstance)
{
    return wc_HSE_DebugReadTicket(s_channel_locks, muInstance);
}

uint32_t wc_HSE_DebugStreamTickets(uint8_t muInstance)
{
    return wc_HSE_DebugReadTicket(s_stream_locks, muInstance);
}

int wc_debug_channel_flight_hse(uint8_t muInstance, int cmd, uint32_t *out)
{
    uint32_t value;
    int      locked;

    if (muInstance >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    if (cmd == WC_HSE_DEBUG_FLIGHT_INCREMENT) {
        locked = wc_HSE_LockOrBarrier(muInstance);
        s_channel_flight_count[muInstance].count++;
        wc_HSE_UnlockMu(muInstance, locked);
        return 0;
    }
    if (cmd == WC_HSE_DEBUG_FLIGHT_READ) {
        if (out == NULL) {
            return BAD_FUNC_ARG;
        }
        locked = wc_HSE_LockOrBarrier(muInstance);
        value = s_channel_flight_count[muInstance].count;
        wc_HSE_UnlockMu(muInstance, locked);
        *out = value;
        return 0;
    }
    return BAD_FUNC_ARG;
}

void wc_HSE_DebugSeedTickets(uint8_t muInstance, uint32_t value)
{
    if (muInstance >= WC_HSE_NUM_MU_INSTANCES || !s_mu_mutex_init) {
        return;
    }
    if (WC_HSE_MU_LOCK_FAILED(muInstance)) {
        return;
    }

    XMEMSET((void*)s_channel_claims[muInstance].claims, 0,
            sizeof(s_channel_claims[muInstance].claims));
    XMEMSET((void*)s_stream_claims[muInstance].claims, 0,
            sizeof(s_stream_claims[muInstance].claims));
    wc_HSE_ResetTicketLock(&s_channel_locks[muInstance], value);
    wc_HSE_ResetTicketLock(&s_stream_locks[muInstance], value);

    WC_HSE_MU_UNLOCK(muInstance);
    return;
}
#endif /* WOLFSSL_S32K3_DEBUG_TICKETS */

int wc_HSE_LockMuIfInit(uint8_t muInstance)
{
    if (s_mu_mutex_init && WC_HSE_MU_LOCK_OK(muInstance)) {
        return 1;
    }
    return 0;
}

void wc_HSE_UnlockMu(uint8_t muInstance, int locked)
{
    if (locked) {
        WC_HSE_MU_UNLOCK(muInstance);
    }
    else {
        WC_HSE_MEMORY_BARRIER();
    }
    return;
}

void wc_HSE_ReclaimAllAbandoned(void)
{
    uint32_t i;

    if (!s_mu_mutex_init) {
        return;
    }
    for (i = 0; i < WC_HSE_TOTAL_CHANNELS; i++) {
        wc_HSE_ReclaimChannel(WC_HSE_SLOT_MU(i), WC_HSE_SLOT_CH(i));
    }
    return;
}

int wc_MU_AcquireChannel(uint8_t muInstance, int8_t requestedCh,
                         int8_t* outChannel)
{
    int8_t scan[2];
    int    ret;

    ret = wc_HSE_ValidateChannelAcquire(muInstance, requestedCh, outChannel,
                                        scan);
    if (ret != 0) {
        return ret;
    }

    return wc_HSE_AcquirePooledSlot(muInstance, WC_HSE_POOL_CHANNEL,
                                    scan[WC_HSE_SCAN_START],
                                    scan[WC_HSE_SCAN_END], outChannel);
}

void wc_MU_ReleaseChannel(uint8_t muInstance, int8_t channel)
{
    wc_HSE_ReleaseSlot(muInstance, WC_HSE_POOL_CHANNEL, channel);
    return;
}

int wc_HSE_AcquireStream(uint8_t muInstance, int8_t* outStreamId)
{
    if (!WC_HSE_VALID_MU_OUT(muInstance, outStreamId)) {
        return BAD_FUNC_ARG;
    }
    if (wc_HSE_IsInitialized() == 0U) {
        return WC_HW_E;
    }

    return wc_HSE_AcquirePooledSlot(muInstance, WC_HSE_POOL_STREAM, 0,
                                    (int8_t)WC_HSE_STREAMS_PER_MU,
                                    outStreamId);
}

void wc_HSE_ReleaseStream(uint8_t muInstance, int8_t streamId)
{
    wc_HSE_ReleaseSlot(muInstance, WC_HSE_POOL_STREAM, streamId);
    return;
}

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

#ifdef WOLFSSL_S32K3_DEBUG_TICKETS
static uint32_t wc_HSE_DebugReadTicket(const wc_HSE_TicketLock_t* locks,
                                       uint8_t muInstance)
{
    if (muInstance >= WC_HSE_NUM_MU_INSTANCES) {
        return 0U;
    }
    return locks[muInstance].next_ticket;
}

static void wc_HSE_ProbeChannelSaturation(uint8_t muInstance)
{
    int8_t scan_ch;

    for (scan_ch = (int8_t)WC_HSE_AUTO_SCAN_FIRST;
         scan_ch <= (int8_t)WC_HSE_AUTO_SCAN_LAST;
         scan_ch++) {
        if (!WC_HSE_SLOT_IS_CLAIMED(WC_HSE_CHANNEL_CLAIM(muInstance,
                                                         scan_ch))) {
            return;
        }
    }
    s_channel_flight_count[muInstance].count++;
    return;
}
#endif /* WOLFSSL_S32K3_DEBUG_TICKETS */

static void wc_HSE_ResetTicketLock(wc_HSE_TicketLock_t *lock, uint32_t value)
{
    lock->next_ticket    = value;
    lock->now_serving    = value;
    lock->cancelled_mask = 0ULL;
    return;
}

static int wc_HSE_LockOrBarrier(uint8_t muInstance)
{
    if (wc_HSE_LockMuIfInit(muInstance)) {
        return 1;
    }
    WC_HSE_MEMORY_BARRIER();
    return 0;
}

static void wc_HSE_ReclaimChannel(uint8_t mu, int8_t ch)
{
    int8_t reclaimedCh = WC_HSE_CHANNEL_NONE;

    if (WC_HSE_MU_LOCK_FAILED(mu)) {
        return;
    }
    if (WC_HSE_SLOT_IS_CLAIMED(WC_HSE_CHANNEL_CLAIM(mu, ch))) {
        WC_HSE_MU_UNLOCK(mu);
        return;
    }

    (void)wc_HSE_TryReclaimAbandoned(mu, ch, &reclaimedCh, WC_HSE_RECLAIM_ONLY);
    if (reclaimedCh < 0) {
        WC_HSE_MU_UNLOCK(mu);
        return;
    }

    /* Hold channel claim across wc_HSE_FreeReclaimed so no concurrent acquirer
     * reuses a static slot while wc_ForceZero() runs outside the lock. */
    WC_HSE_CHANNEL_CLAIM(mu, ch) = WC_HSE_SLOT_ACTIVE;
    WC_HSE_MU_UNLOCK(mu);

    wc_HSE_FreeReclaimed(mu, reclaimedCh);
    wc_MU_ReleaseChannel(mu, ch);
    return;
}

/* Caller holds s_mu_mutex[muInstance] and owns head-of-queue ticket (or is the
 * sole head owner retiring under a broken mutex). Advance now_serving past our
 * ticket and any already-cancelled successor tickets. */
static void wc_HSE_TicketRetireHeadLocked(wc_HSE_TicketLock_t* tl)
{
    do {
        tl->now_serving++;
        tl->cancelled_mask >>= 1;
    } while (WC_HSE_TICKET_HEAD_CANCELLED(tl));
    return;
}

/* Caller holds s_mu_mutex[muInstance]. Retire head if our ticket reached
 * now_serving, otherwise mark it cancelled so the head retires past it. */
static void wc_HSE_TicketCancelOrRetireLocked(wc_HSE_TicketLock_t* tl,
                                              uint32_t my_ticket)
{
    if (WC_HSE_TICKET_IS_TURN(tl, my_ticket)) {
        wc_HSE_TicketRetireHeadLocked(tl);
    }
    else {
        WC_HSE_TICKET_CANCEL(tl, my_ticket);
    }
    return;
}

/* Spin-yield until my_ticket reaches head of queue, counting queue residence
 * toward WC_HSE_MU_TIMEOUT (*waitCountOut). Returns 0 with s_mu_mutex held;
 * on timeout/error unlocks and returns WC_HW_E or BAD_MUTEX_E. */
static int wc_HSE_WaitForTicketTurn(uint8_t muInstance,
                                    wc_HSE_TicketLock_t* tl,
                                    uint32_t my_ticket,
                                    uint32_t* waitCountOut)
{
    uint32_t waitCount = 0;
    int      locked;

    do {
        locked = WC_HSE_MU_LOCK_OK(muInstance);
        if (locked && WC_HSE_TICKET_IS_TURN(tl, my_ticket)) {
            *waitCountOut = waitCount;
            return 0;
        }
        waitCount++;
        if (waitCount < WC_HSE_MU_TIMEOUT) {
            if (locked) {
                WC_HSE_MU_UNLOCK(muInstance);
            }
            WC_HSE_YIELD();
        }
    } while (waitCount < WC_HSE_MU_TIMEOUT);

    if (locked) {
        WC_HSE_TICKET_CANCEL(tl, my_ticket);
        WC_HSE_MU_UNLOCK(muInstance);
        return WC_HW_E;
    }

    /* Mutex lock failed on final poll: retry lock to cancel/retire cleanly on
     * a transient failure, or retire at head under barriers if persistently
     * broken (bounded so we never hang forever). */
    WC_HSE_MEMORY_BARRIER();
    for (waitCount = 0; waitCount < WC_HSE_MU_TIMEOUT; waitCount++) {
        if (WC_HSE_MU_LOCK_OK(muInstance)) {
            wc_HSE_TicketCancelOrRetireLocked(tl, my_ticket);
            WC_HSE_MU_UNLOCK(muInstance);
            return BAD_MUTEX_E;
        }
        if (WC_HSE_TICKET_IS_TURN(tl, my_ticket)) {
            wc_HSE_TicketRetireHeadLocked(tl);
            WC_HSE_MEMORY_BARRIER();
            return BAD_MUTEX_E;
        }
        WC_HSE_YIELD();
        WC_HSE_MEMORY_BARRIER();
    }
    return BAD_MUTEX_E;
}

/* Caller holds s_mu_mutex[muInstance] and owns head-of-queue ticket.
 * Claims a free (and for channels, clean or reclaimed) slot using round-robin
 * channel order so higher-numbered abandoned slots drain without starvation,
 * then advances now_serving. */
static int8_t wc_HSE_TryClaimSlotLocked(
    uint8_t muInstance, int isChannel, int8_t scanStart, int8_t scanEnd,
    wc_HSE_TicketLock_t* tl, int8_t* reclaimedChOut)
{
    volatile uint8_t* claims;
    int8_t            span  = WC_HSE_SCAN_SPAN(scanStart, scanEnd);
    int8_t            start = WC_HSE_RR_START(s_rr_off[muInstance][isChannel],
                                              span);
    int8_t            i;
    int8_t            slot;

    *reclaimedChOut = WC_HSE_CHANNEL_NONE;
    if (isChannel) {
        claims = s_channel_claims[muInstance].claims;
    }
    else {
        claims = s_stream_claims[muInstance].claims;
    }

    for (i = 0; i < span; i++) {
        slot = WC_HSE_RR_SLOT(scanStart, start, i, span);
        if (!WC_HSE_SLOT_IS_READY(muInstance, isChannel, claims, slot,
                                  reclaimedChOut)) {
            continue;
        }
        claims[slot] = WC_HSE_SLOT_ACTIVE;
        s_rr_off[muInstance][isChannel]++;
        wc_HSE_TicketRetireHeadLocked(tl);
        WC_HSE_PROBE_CHANNEL_SATURATION(muInstance, isChannel);
        return slot;
    }
    return -1;
}

/* Take a FIFO ticket and wait our turn; returns 0 with mutex held. */
static int wc_HSE_AcquireTicket(uint8_t muInstance, wc_HSE_TicketLock_t* tl,
                                uint32_t* waitCountOut)
{
    uint32_t my_ticket;
    uint32_t depth;

    *waitCountOut = 0U;
    if (WC_HSE_MU_LOCK_FAILED(muInstance)) {
        return BAD_MUTEX_E;
    }
    my_ticket = tl->next_ticket;
    depth     = (uint32_t)(my_ticket - tl->now_serving);
    if (depth >= WC_HSE_MAX_TICKET_QUEUE) {
        WC_HSE_MU_UNLOCK(muInstance);
        return WC_HW_E;
    }
    tl->next_ticket = my_ticket + 1U;
    if (depth == 0U) {
        return 0;
    }
    WC_HSE_MU_UNLOCK(muInstance);
    return wc_HSE_WaitForTicketTurn(muInstance, tl, my_ticket, waitCountOut);
}

/* Shared FIFO ticket-lock acquire for both MU channels and streams. */
static int wc_HSE_AcquirePooledSlot(uint8_t muInstance, int isChannel,
                                    int8_t scanStart, int8_t scanEnd,
                                    int8_t* outSlot)
{
    wc_HSE_TicketLock_t* tl;
    uint32_t waitCount;
    int8_t   slot;
    int8_t   reclaimedCh;
    int      haveLock = 1;
    int      locked;
    int      ret;

    if (isChannel) {
        tl = &s_channel_locks[muInstance];
    }
    else {
        tl = &s_stream_locks[muInstance];
    }

    ret = wc_HSE_AcquireTicket(muInstance, tl, &waitCount);
    if (ret != 0) {
        return ret;
    }

    /* Head of queue (mutex held on entry): claim a free slot and retire our
     * ticket within the remaining timeout budget. */
    do {
        slot        = -1;
        reclaimedCh = WC_HSE_CHANNEL_NONE;
        if (haveLock || WC_HSE_MU_LOCK_OK(muInstance)) {
            haveLock = 0;
            slot = wc_HSE_TryClaimSlotLocked(muInstance, isChannel, scanStart,
                                             scanEnd, tl, &reclaimedCh);
            WC_HSE_MU_UNLOCK(muInstance);
        }
        if (slot >= 0) {
            if (reclaimedCh >= 0) {
                wc_HSE_FreeReclaimed(muInstance, reclaimedCh);
            }
            *outSlot = slot;
            return 0;
        }
        waitCount++;
        WC_HSE_YIELD();
    } while (waitCount < WC_HSE_MU_TIMEOUT);

    /* Timed out at head: retire our ticket under lock or barriers. */
    locked = wc_HSE_LockOrBarrier(muInstance);
    wc_HSE_TicketRetireHeadLocked(tl);
    wc_HSE_UnlockMu(muInstance, locked);
    if (locked) {
        return WC_HW_E;
    }
    return BAD_MUTEX_E;
}

static void wc_HSE_ReleaseSlot(uint8_t muInstance, int isChannel, int8_t slot)
{
    volatile uint8_t* claim;
    int               locked;

    if (muInstance >= WC_HSE_NUM_MU_INSTANCES || slot < 0) {
        return;
    }
    if (isChannel) {
        if ((uint8_t)slot >= WC_HSE_MU_NUM_CHANNELS) {
            return;
        }
        claim = &s_channel_claims[muInstance].claims[slot];
    }
    else {
        if ((uint8_t)slot >= WC_HSE_STREAMS_PER_MU) {
            return;
        }
        claim = &s_stream_claims[muInstance].claims[slot];
    }
    locked = wc_HSE_LockOrBarrier(muInstance);
    *claim = WC_HSE_SLOT_INACTIVE;
    wc_HSE_UnlockMu(muInstance, locked);
    return;
}

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && !WC_HSE_SINGLE_THREADED */
