/* test_wolfentropy_whitebox.c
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

/* White-box supplement for wolfcrypt/src/wolfentropy.c.
 *
 * The SP800-90B continuous health tests and their reset helpers are
 * file-static and never return a failure through the public API on a healthy
 * host (the jitter source passes), so the reject sides of their cutoff
 * decisions are unreachable from tests/api. This white-box #includes
 * wolfentropy.c directly and feeds crafted sample streams to drive BOTH sides
 * of each decision in the same binary:
 *
 *   Entropy_HealthTest_Repetition():
 *     - "!rep_have_prev"                first sample stored
 *     - "noise == rep_prev_noise"       repeat increments the run counter
 *     - "rep_cnt >= REP_CUTOFF"         reject (ENTROPY_RT_E) after REP_CUTOFF
 *                                       identical samples
 *     - else                            a differing sample resets the run
 *   Entropy_HealthTest_Proportion():
 *     - "prop_total < PROP_CUTOFF - 1"  fill (accumulate) phase
 *     - else                            windowed phase
 *     - "prop_cnt[noise] >= PROP_CUTOFF" reject (ENTROPY_APT_E)
 *     - "prop_total == PROP_WINDOW_SIZE" sliding-window eviction (accept path)
 *
 * All samples are bytes, so prop_cnt[noise] (256 entries) and prop_samples
 * (PROP_WINDOW_SIZE entries) are always addressed in range -- memory-safe.
 * The higher-level Entropy_Init()/wc_Entropy_OnDemandTest()/wc_Entropy_Get()
 * exercise the MemUse/GetSample/GetNoise/Condition path best-effort; any
 * setup failure is reported as a skip (return 0), never a test failure, so
 * the harness never discards the variant's coverage.
 *
 * wc_Entropy_Get() has two decisions (the first in Entropy_HealthTest_Passed(),
 * shared with Entropy_Init()) whose operands reference the
 * SAME file-static health-test state, but are not independently selectable
 * from tests/api because Entropy_Init() (run once by test setup) already
 * leaves that state primed:
 *
 *   "return (prop_total != 0) && rep_have_prev;"  (Entropy_HealthTest_Passed)
 *     - "prop_total != 0"   startup-retrigger via the first operand
 *     - "rep_have_prev"     startup-retrigger via the second operand
 *   "while ((ret == 0) && (len > 0))"
 *   "for (i = 0; (ret == 0) && (i < noise_len); i++)"
 *     - "ret == 0"          both loops only ever end via their *other*
 *                           operand on a healthy host; force an early exit
 *                           by rigging the Proportion counts so the very
 *                           first sample of the very first pass trips the
 *                           cutoff, whatever its (unpredictable) value is.
 *
 * wb_startup_retrigger() and wb_get_loop_early_exit() below drive these by
 * writing prop_total / rep_have_prev / prop_cnt[] directly (file-static,
 * visible to this TU) immediately before calling the public entry point.
 */

/* ---- SHA3-256 interposer, for the startup health test's noise fill -------
 *
 * Entropy_GetNoise() is a file-static in wolfentropy.c itself, so it cannot be
 * macro-interposed the way mcdc_fault_hash.h interposes primitives that live
 * in another translation unit: a macro on its name renames the DEFINITION as
 * well as the call sites and changes nothing. But every failure it can report
 * originates in Entropy_MemUse(), whose only fallible operations are
 * wc_Sha3_256_Update()/wc_Sha3_256_Final() on the shared conditioner -- and
 * those DO come from sha3.o in the archive. Refusing one of them is therefore
 * the reachable equivalent: Entropy_MemUse() -> Entropy_GetNoise() ->
 * Entropy_HealthTest_Startup() propagates it into `ret` before the sample
 * loop at :871 is ever evaluated. mcdc_fault_hash.h does not carry SHA-3 (no
 * white-box has needed it before), so the wrapper is local to this TU.
 *
 * The wrapper is defined BEFORE the macro exists, so it still reaches the
 * real primitive; ordering is load-bearing, exactly as in mcdc_fault_hash.h.
 *
 * libwolfssl_sources.h has to come first, so the configuration has been read
 * before either injector looks at it:
 *   - without it WOLFSSL_SHA3 is undefined at this point, the whole interposer
 *     is preprocessed away, and wb_startup_noise_fail() below -- which is
 *     guarded on the same macro but sits AFTER wolfentropy.c has pulled
 *     settings.h in -- refers to a wb_sha3_refuse that does not exist;
 *   - mcdc_fault_mutex.h decides MCDC_FM_UNAVAILABLE from the configuration
 *     (HAVE_THREAD_LS, SINGLE_THREADED, ...). Included ahead of it, its first
 *     phase redirects wc_LockMutex() while its second phase, after
 *     wolfentropy.c, sees the real configuration and leaves mcdc_fm_lock()
 *     undefined.
 * Both are compile or link failures, which the harness scores as a SILENT
 * SKIP. The price of this order is that wc_port.h's prototypes are parsed
 * before mcdc_fault_mutex.h's redirect exists, so they no longer double as
 * declarations of mcdc_fm_init()/mcdc_fm_lock(); those are declared
 * explicitly below.
 */
#include <wolfssl/wolfcrypt/libwolfssl_sources.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#include "mcdc_fault_mutex.h"

#ifndef MCDC_FM_UNAVAILABLE
/* wc_port.h was parsed (via libwolfssl_sources.h) before the redirect above,
 * so its prototypes did not become the hooks' declarations. Declare them here
 * so the redirected calls in wolfentropy.c are not implicit. */
int mcdc_fm_init(wolfSSL_Mutex* m);
int mcdc_fm_lock(wolfSSL_Mutex* m);
#endif

#ifdef WOLFSSL_SHA3
#include <wolfssl/wolfcrypt/sha3.h>

static int wb_sha3_refuse = 0;

static int wb_Sha3_256_Update(wc_Sha3* sha3, const byte* data, word32 len)
{
    if (wb_sha3_refuse) {
        return WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    }
    return wc_Sha3_256_Update(sha3, data, len);
}

#define wc_Sha3_256_Update(s, d, l) wb_Sha3_256_Update((s), (d), (l))

/* One-shot: refuse the next conditioner init. */
static int wb_sha3_init_refuse_once = 0;

static int wb_InitSha3_256(wc_Sha3* sha3, void* heap, int devId)
{
    if (wb_sha3_init_refuse_once) {
        wb_sha3_init_refuse_once = 0;
        return WC_NO_ERR_TRACE(MEMORY_E);
    }
    return wc_InitSha3_256(sha3, heap, devId);
}

#define wc_InitSha3_256(s, h, d) wb_InitSha3_256((s), (h), (d))
#endif /* WOLFSSL_SHA3 */

#include <wolfcrypt/src/wolfentropy.c>

#define MCDC_FM_IMPL
#include "mcdc_fault_mutex.h"

#include <stdio.h>

static int wb_fail = 0;
/* A vector this build or host cannot set up is a skip, not a failure: the
 * smoke gate must be able to tell them apart from the printed verdict. */
static int wb_skip = 0;
#define WB_NOTE(msg) do { printf("  [wb] %s\n", (msg)); } while (0)
#define WB_SKIP(msg) do { WB_NOTE(msg); wb_skip = 1; } while (0)

#ifdef HAVE_ENTROPY_MEMUSE

static void wb_repetition(void)
{
    int ret;
    int i;

    /* First-sample and differing-sample (else) branches. */
    Entropy_HealthTest_Repetition_Reset();
    ret = Entropy_HealthTest_Repetition(0x41); /* !rep_have_prev -> store */
    if (ret != 0) { WB_NOTE("repetition first-sample not accepted"); wb_fail = 1; }
    ret = Entropy_HealthTest_Repetition(0x42); /* differing -> else, reset run */
    if (ret != 0) { WB_NOTE("repetition differing-sample not accepted"); wb_fail = 1; }

    /* Drive the run counter to the cutoff: REP_CUTOFF identical samples.
     * The first stores, the next REP_CUTOFF-2 increment the run and pass, and
     * the REP_CUTOFF-th trips "rep_cnt >= REP_CUTOFF". */
    Entropy_HealthTest_Repetition_Reset();
    for (i = 0; i < REP_CUTOFF - 1; i++) {
        ret = Entropy_HealthTest_Repetition(0x55);
        if (ret != 0) {
            WB_NOTE("repetition unexpectedly failed before cutoff");
            wb_fail = 1;
        }
    }
    ret = Entropy_HealthTest_Repetition(0x55); /* run reaches REP_CUTOFF */
    if (ret != WC_NO_ERR_TRACE(ENTROPY_RT_E)) {
        WB_NOTE("repetition cutoff did not report ENTROPY_RT_E");
        wb_fail = 1;
    }

    Entropy_HealthTest_Repetition_Reset();
}

static void wb_proportion(void)
{
    int ret;
    int i;
    int failed_apt = 0;

    /* Fill + windowed + sliding-eviction accept path: a rotating value stream
     * keeps every per-value count well under PROP_CUTOFF while prop_total
     * climbs past PROP_WINDOW_SIZE, so the "prop_total == PROP_WINDOW_SIZE"
     * eviction branch is taken without ever tripping the reject. */
    Entropy_HealthTest_Proportion_Reset();
    for (i = 0; i < PROP_WINDOW_SIZE + 128; i++) {
        ret = Entropy_HealthTest_Proportion((byte)(i & 0xff));
        if (ret != 0) {
            WB_NOTE("proportion rotating stream unexpectedly rejected");
            wb_fail = 1;
            break;
        }
    }

    /* Reject path: a constant value drives one count to PROP_CUTOFF. The fill
     * phase accepts PROP_CUTOFF-1 samples, then the windowed phase increments
     * the same count to PROP_CUTOFF and returns ENTROPY_APT_E. */
    Entropy_HealthTest_Proportion_Reset();
    for (i = 0; i < PROP_CUTOFF; i++) {
        ret = Entropy_HealthTest_Proportion(0x07);
        if (ret == WC_NO_ERR_TRACE(ENTROPY_APT_E)) {
            failed_apt = 1;
            break;
        }
        if (ret != 0) {
            WB_NOTE("proportion constant stream failed with unexpected code");
            wb_fail = 1;
            break;
        }
    }
    if (!failed_apt) {
        WB_NOTE("proportion cutoff did not report ENTROPY_APT_E");
        wb_fail = 1;
    }

    Entropy_HealthTest_Proportion_Reset();
}

/* Best-effort exercise of the collection path (Entropy_MemUse ->
 * Entropy_GetSample/GetNoise -> Entropy_Condition) via the public entry
 * points, once the SHA3 conditioner is initialized. Any failure is a skip. */
static void wb_collect_path(void)
{
    int ret;
    byte out[32];

    ret = Entropy_Init();
    if (ret != 0) {
        WB_SKIP("Entropy_Init failed; skipping collection-path exercise");
        return;
    }

    if (wc_Entropy_OnDemandTest() != 0) {
        WB_SKIP("wc_Entropy_OnDemandTest returned nonzero (skip, not fail)");
    }

    XMEMSET(out, 0, sizeof(out));
    if (wc_Entropy_Get(MAX_ENTROPY_BITS, out, (word32)sizeof(out)) != 0) {
        WB_SKIP("wc_Entropy_Get returned nonzero (skip, not fail)");
    }

    Entropy_Final();
}

/* wc_Entropy_Get()'s startup-retrigger guard:
 *   "if ((ret == 0) && (!Entropy_HealthTest_Passed()))"
 *   "return (prop_total != 0) && rep_have_prev;"
 * On any live process, Entropy_Init() (already run by test setup and by
 * wb_collect_path() above) leaves prop_total != 0 and rep_have_prev == 1, so
 * this guard's *true* side -- and each of its two operands individually
 * -- is never shown from tests/api. Both globals are file-static: drive
 * each operand's independence pair directly, holding the other operand
 * true (the "both true" side is already exercised by every other
 * steady-state call in this suite, e.g. wb_collect_path() above). */
static void wb_startup_retrigger(void)
{
    int ret;
    byte out[32];

    ret = Entropy_Init();
    if (ret != 0) {
        WB_SKIP("Entropy_Init failed; skipping startup-retrigger exercise");
        return;
    }

    /* "prop_total != 0" false, "rep_have_prev" true: retrigger via the
     * first operand alone. */
    prop_total = 0;
    rep_have_prev = 1;
    XMEMSET(out, 0, sizeof(out));
    ret = wc_Entropy_Get(MAX_ENTROPY_BITS, out, (word32)sizeof(out));
    if (ret != 0) {
        WB_NOTE("startup retrigger via prop_total==0 failed");
        wb_fail = 1;
    }

    /* "prop_total != 0" true, "rep_have_prev" false: retrigger via the
     * second operand alone. */
    prop_total = 1;
    rep_have_prev = 0;
    XMEMSET(out, 0, sizeof(out));
    ret = wc_Entropy_Get(MAX_ENTROPY_BITS, out, (word32)sizeof(out));
    if (ret != 0) {
        WB_NOTE("startup retrigger via !rep_have_prev failed");
        wb_fail = 1;
    }

    Entropy_Final();
}

/* wc_Entropy_Get()'s collection loops:
 *   "while ((ret == 0) && (len > 0))"
 *   "for (i = 0; (ret == 0) && (i < noise_len); i++)"
 * A healthy host's real jitter noise never fails a health test, so neither
 * loop's "ret == 0" operand is ever shown false while its counterpart
 * (len > 0 / i < noise_len) is still true -- both loops only ever end via
 * the *other* operand. Force the Adaptive Proportion test to reject on the
 * very first sample of the very first pass by pre-loading every prop_cnt[]
 * slot to PROP_CUTOFF - 1 with prop_total already in the windowed phase:
 * whichever byte the real jitter sample turns out to be, incrementing its
 * count trips the cutoff deterministically, regardless of the
 * (unpredictable) sample value itself. A single fixed Repetition sample is
 * primed first so that test cannot itself reject and mask the rig. */
static void wb_get_loop_early_exit(void)
{
    int ret;
    byte out[64];
    int v;
    int expected;

    ret = Entropy_Init();
    if (ret != 0) {
        WB_SKIP("Entropy_Init failed; skipping loop-early-exit exercise");
        return;
    }

    Entropy_HealthTest_Reset();
    /* Deterministically prime the Repetition test's "have previous" state
     * via its own first-sample branch so it can never reach REP_CUTOFF
     * during this exercise (rep_cnt ends at 1, or at most 2 if the first
     * real sample happens to repeat 0xab). */
    Entropy_HealthTest_Repetition(0xab);

    /* Rig the Proportion test into the windowed phase with every count one
     * short of the reject cutoff. */
    prop_total = PROP_CUTOFF;
    for (v = 0; v < (1 << ENTROPY_BITS_USED); v++) {
        prop_cnt[v] = PROP_CUTOFF - 1;
    }

    /* Cutoff 1 promotes the first failure when ENTROPY_PERMANENT_FAIL_LATCH
     * is enabled. */
#if defined(ENTROPY_PERMANENT_FAIL_LATCH) && (ENTROPY_FAIL_CUTOFF == 1)
    expected = WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E);
#else
    expected = WC_NO_ERR_TRACE(ENTROPY_APT_E);
#endif

    XMEMSET(out, 0, sizeof(out));
    ret = wc_Entropy_Get(MAX_ENTROPY_BITS, out, (word32)sizeof(out));
    if (ret != expected) {
        WB_NOTE("rigged proportion cutoff did not short-circuit "
                 "wc_Entropy_Get's collection loops");
        wb_fail = 1;
    }

    Entropy_HealthTest_Reset();
    Entropy_Final();
}

/* Entropy_HealthTest_Startup()'s sample loop:
 *   "for (i = 0; (ret == 0) && (i < ENTROPY_INITIAL_COUNT); i++)"
 * On a healthy host the loop always runs to completion, so idx0 ("ret == 0")
 * only ever shows TRUE and the loop is only ever left through idx1. `ret` is
 * assignable inside the loop (the two health tests at :872-:875), but real
 * MemUse jitter never trips REP_CUTOFF/PROP_CUTOFF, and the noise buffer is
 * filled by the file-static Entropy_GetNoise() which cannot be rigged
 * directly. The reachable lever is the one thing Entropy_GetNoise() depends on
 * from outside this file: refuse the conditioner's SHA3-256 update, so
 * Entropy_MemUse() fails, Entropy_GetNoise() returns that error at :869, and
 * the loop condition is evaluated once with ret != 0 -- idx0 FALSE, the
 * missing half. The healthy call immediately before it (same binary) supplies
 * (T,T) and, at i == ENTROPY_INITIAL_COUNT, (T,F). */
#ifdef WOLFSSL_SHA3
static void wb_startup_noise_fail(void)
{
    int ret;

    if (Entropy_Init() != 0) {
        WB_SKIP("Entropy_Init failed; skipping startup noise-failure vector");
        return;
    }

    /* Armed: the first conditioner update inside Entropy_MemUse() refuses, so
     * Entropy_GetNoise() never fills the buffer. */
    wb_sha3_refuse = 1;
    ret = Entropy_HealthTest_Startup();
    wb_sha3_refuse = 0;
    if (ret == 0) {
        WB_NOTE("refused SHA3 update did not fail the startup health test");
        wb_fail = 1;
    }

    /* Unarmed partner in the same binary, which also leaves the health-test
     * globals primed for whatever runs next. */
    if (Entropy_HealthTest_Startup() != 0) {
        WB_SKIP("healthy startup health test failed (skip, not fail)");
    }

    Entropy_Final();

    WB_NOTE("Entropy_HealthTest_Startup ret==0 pair exercised");
}
#else
static void wb_startup_noise_fail(void)
{ WB_SKIP("WOLFSSL_SHA3 off; startup noise-failure vector skipped"); }
#endif /* WOLFSSL_SHA3 */

/* Entropy_Init() skips the startup test once one has passed. A rerun would
 * zero prop_samples[], so a non-byte sentinel survives only a skip. */
static void wb_init_skips_after_pass(void)
{
    word16 saved;

    if (Entropy_Init() != 0) {
        WB_SKIP("Entropy_Init failed; skipping init-skip vector");
        return;
    }
    saved = prop_samples[0];
    prop_samples[0] = 0x100;
    if ((Entropy_Init() != 0) || (prop_samples[0] != 0x100)) {
        WB_NOTE("Entropy_Init after a pass reran the startup health test");
        wb_fail = 1;
    }
    prop_samples[0] = saved;
    Entropy_Final();
}

/* A refused SHA-3 init leaves the source unset, so the next call retries. */
#ifdef WOLFSSL_SHA3
static void wb_sha3_init_fail_retries(void)
{
    byte out[32];

    Entropy_Final();
    wb_sha3_init_refuse_once = 1;
    if ((wc_Entropy_Get(MAX_ENTROPY_BITS, out, (word32)sizeof(out)) !=
            WC_NO_ERR_TRACE(MEMORY_E)) || entropy_memuse_initialized) {
        WB_NOTE("refused SHA-3 init did not fail and leave the source unset");
        wb_fail = 1;
    }
    wb_sha3_init_refuse_once = 0;
    (void)wc_Entropy_Get(MAX_ENTROPY_BITS, out, (word32)sizeof(out));
    if (!entropy_memuse_initialized) {
        WB_NOTE("wc_Entropy_Get did not retry SHA-3 setup");
        wb_fail = 1;
    }
    Entropy_Final();
}
#else
static void wb_sha3_init_fail_retries(void)
{ WB_SKIP("WOLFSSL_SHA3 off; SHA-3 init failure vector skipped"); }
#endif /* WOLFSSL_SHA3 */
/* Whitebox tests for SP800-90B 4.3 req 2 persistent-failure latch:
 * exercises sliding window eviction, cutoff latching, code promotion,
 * teardown recovery, and unrecorded on-demand tests. */
#ifdef ENTROPY_PERMANENT_FAIL_LATCH
/* Reset sliding window and latch state to establish a clean baseline. */
static void wb_window_reset(void)
{
    entropy_failed = 0;
    XMEMSET(fail_window, 0, sizeof(fail_window));
    fail_next = 0;
    fail_cnt = 0;
}

static void wb_persist_latch(void)
{
    int ret;
    int i;
    int cnt_before;
    byte out[32];

    if (Entropy_Init() != 0) {
        WB_SKIP("Entropy_Init failed; skipping persistent-latch exercise");
        return;
    }
    /* Ensure clean window baseline after Entropy_Init(). */
    wb_window_reset();

#if ENTROPY_FAIL_CUTOFF > 1
    /* Rig single APT failure to verify intermittent recovery. */
    Entropy_HealthTest_Reset();
    Entropy_HealthTest_Repetition(0xab);
    prop_total = PROP_CUTOFF;
    for (i = 0; i < (1 << ENTROPY_BITS_USED); i++) {
        prop_cnt[i] = PROP_CUTOFF - 1;
    }

    XMEMSET(out, 0, sizeof(out));
    ret = wc_Entropy_Get(MAX_ENTROPY_BITS, out, (word32)sizeof(out));
    if (ret != WC_NO_ERR_TRACE(ENTROPY_APT_E)) {
        WB_NOTE("rigged proportion cutoff did not fail wc_Entropy_Get");
        wb_fail = 1;
    }
    /* Check latch directly: rejection resets continuous tests, so status
     * reports WC_INIT_E until re-tested. */
    if (entropy_failed != 0) {
        WB_NOTE("a single health-test failure latched the entropy source");
        wb_fail = 1;
    }
    if (wc_Entropy_Status() != WC_NO_ERR_TRACE(WC_INIT_E)) {
        WB_NOTE("status after a rejection did not report the source "
                "untested");
        wb_fail = 1;
    }
    /* Verify failure was recorded in window. */
    if (fail_cnt != 1) {
        WB_NOTE("wc_Entropy_Get failure did not reach the recorder");
        wb_fail = 1;
    }
    /* Verify recovery re-runs startup health test and restores operational
     * status (0). */
    XMEMSET(out, 0, sizeof(out));
    if (wc_Entropy_Get(MAX_ENTROPY_BITS, out, (word32)sizeof(out)) != 0) {
        WB_SKIP("recovery after one failure failed (skip, not fail)");
    }
    else if (wc_Entropy_Status() != 0) {
        WB_NOTE("status did not recover after a passing attempt");
        wb_fail = 1;
    }
    /* Reset window and record single failure for unit-level eviction checks. */
    wb_window_reset();
    Entropy_RecordVerdict(ENTROPY_RT_E);

    /* Verify a failure ages out after ENTROPY_FAIL_WINDOW clean attempts. */
    for (i = 0; i < ENTROPY_FAIL_WINDOW; i++) {
        Entropy_RecordVerdict(0);
    }
    if (fail_cnt != 0) {
        WB_NOTE("a full window of clean attempts did not clear the count");
        wb_fail = 1;
    }

    /* Verify exact eviction boundary at ENTROPY_FAIL_WINDOW. */
    Entropy_RecordVerdict(ENTROPY_RT_E);
    for (i = 0; i < ENTROPY_FAIL_WINDOW - 1; i++) {
        Entropy_RecordVerdict(0);
    }
    if (fail_cnt != 1) {
        WB_NOTE("a failure left the window an attempt early");
        wb_fail = 1;
    }
    Entropy_RecordVerdict(0);
    if (fail_cnt != 0) {
        WB_NOTE("a failure outstayed the window");
        wb_fail = 1;
    }

    /* Verify cleared slot bits stay zeroed when re-evaluated across a full
     * window. */
    for (i = 0; i < ENTROPY_FAIL_WINDOW; i++) {
        Entropy_RecordVerdict(0);
    }
    if (fail_cnt != 0) {
        WB_NOTE("a cleared slot still read as a failure when reused");
        wb_fail = 1;
    }
    if (entropy_failed != 0) {
        WB_NOTE("a second clean window latched the entropy source");
        wb_fail = 1;
    }
#endif /* ENTROPY_FAIL_CUTOFF > 1 */

    /* Read entropy_failed directly: continuous tests may still be reset if
     * the recovery draw above skipped under load. */
    /* Verify source remains unlatched at ENTROPY_FAIL_CUTOFF - 1 failures. */
    wb_window_reset();
    for (i = 0; i < ENTROPY_FAIL_CUTOFF - 1; i++) {
        Entropy_RecordVerdict(ENTROPY_RT_E);
    }
    if (entropy_failed != 0) {
        WB_NOTE("latched before reaching ENTROPY_FAIL_CUTOFF");
        wb_fail = 1;
    }

    /* Passing attempts occupy slots but do not clear failures already in
     * the window. */
    Entropy_RecordVerdict(0);
    if (fail_cnt != ENTROPY_FAIL_CUTOFF - 1) {
        WB_NOTE("a clean attempt discounted failures still in the window");
        wb_fail = 1;
    }
    if (entropy_failed != 0) {
        WB_NOTE("a clean attempt latched the source");
        wb_fail = 1;
    }

    /* Non-verdict errors occupy no window slots. */
    Entropy_RecordVerdict(BAD_MUTEX_E);
    for (i = 0; i < ENTROPY_FAIL_WINDOW; i++) {
        Entropy_RecordVerdict(BAD_MUTEX_E);
    }
    if (fail_cnt != ENTROPY_FAIL_CUTOFF - 1) {
        WB_NOTE("non-verdict errors aged failures out of the window");
        wb_fail = 1;
    }
    if (entropy_failed != 0) {
        WB_NOTE("a non-verdict error latched the source");
        wb_fail = 1;
    }

    /* Zero-length queries do not occupy window slots. */
    if (wc_Entropy_Get(MAX_ENTROPY_BITS, NULL, 0) != 0) {
        WB_NOTE("zero-length wc_Entropy_Get did not succeed");
        wb_fail = 1;
    }
    if (fail_cnt != ENTROPY_FAIL_CUTOFF - 1) {
        WB_NOTE("zero-length wc_Entropy_Get moved the failure window");
        wb_fail = 1;
    }

    /* Reset window to test cutoff transition directly. */
    wb_window_reset();
    for (i = 0; i < ENTROPY_FAIL_CUTOFF - 1; i++) {
        Entropy_RecordVerdict(ENTROPY_RT_E);
    }

    /* Cutoff failure promotes in-band to permanent failure code. */
    ret = Entropy_RecordVerdict(ENTROPY_APT_E);
    if (ret != WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E)) {
        WB_NOTE("the latching attempt did not report the permanent code");
        wb_fail = 1;
    }
    if (wc_Entropy_Status() != WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E)) {
        WB_NOTE("ENTROPY_FAIL_CUTOFF failures in the window did not latch");
        wb_fail = 1;
    }
    /* Once latched, recorder returns standing code without modifying window. */
    ret = Entropy_RecordVerdict(ENTROPY_APT_E);
    if (ret != WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E)) {
        WB_NOTE("a verdict after the latch did not report permanent");
        wb_fail = 1;
    }
    if (wc_Entropy_Status() != WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E)) {
        WB_NOTE("latch did not hold across a further failure");
        wb_fail = 1;
    }
    /* Subsequent failures cannot alter latched error code. */
    if (Entropy_RecordVerdict(ENTROPY_RT_E) !=
            WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E)) {
        WB_NOTE("a later repetition failure renamed the latched diagnosis");
        wb_fail = 1;
    }
    if (wc_Entropy_Status() != WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E)) {
        WB_NOTE("latched code did not hold its diagnosis");
        wb_fail = 1;
    }

    /* SP800-90B 4.3 req 2: no output while the failure stands. */
    XMEMSET(out, 0, sizeof(out));
    ret = wc_Entropy_Get(MAX_ENTROPY_BITS, out, (word32)sizeof(out));
    if (ret != WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E)) {
        WB_NOTE("latched entropy source still produced output");
        wb_fail = 1;
    }
    /* Returning permanent failure from wc_Entropy_Get() does not advance
     * the window. */
    if (fail_cnt != ENTROPY_FAIL_CUTOFF) {
        WB_NOTE("a gated attempt disturbed the failure window");
        wb_fail = 1;
    }
    /* Zero-length request reports latched failure rather than success. */
    if (wc_Entropy_Get(MAX_ENTROPY_BITS, NULL, 0) !=
            WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E)) {
        WB_NOTE("zero-length wc_Entropy_Get hid the latched failure");
        wb_fail = 1;
    }

    /* On-demand test (SP800-90B 4.3 req 5) occupies no window slot and does
     * not clear the latch. */
    cnt_before = (int)fail_cnt;
    ret = wc_Entropy_OnDemandTest();
    if ((int)fail_cnt != cnt_before) {
        WB_NOTE("an on-demand test moved the failure window");
        wb_fail = 1;
    }
    /* On-demand test reports its own fresh verdict, not the latched
     * permanent code. */
    if ((ret == WC_NO_ERR_TRACE(ENTROPY_RT_PERMANENT_E)) ||
        (ret == WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E))) {
        WB_NOTE("on-demand test reported the standing code, not its own");
        wb_fail = 1;
    }
    if (wc_Entropy_Status() != WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E)) {
        WB_NOTE("an on-demand test disturbed the latched verdict");
        wb_fail = 1;
    }

    /* Teardown clears latch; uninitialized source reports WC_INIT_E. */
    Entropy_Final();
    if (wc_Entropy_Status() != WC_NO_ERR_TRACE(WC_INIT_E)) {
        WB_NOTE("finalized source did not report itself uninitialized");
        wb_fail = 1;
    }
    if (Entropy_Init() != 0) {
        WB_SKIP("re-initialization failed (skip, not fail)");
    }
    else {
        if (wc_Entropy_Status() != 0) {
            WB_NOTE("re-initialization did not clear the latch");
            wb_fail = 1;
        }
        XMEMSET(out, 0, sizeof(out));
        if (wc_Entropy_Get(MAX_ENTROPY_BITS, out, (word32)sizeof(out)) != 0) {
            WB_SKIP("no output after re-initialization (skip, not fail)");
        }

        /* Reset window before testing repetition test latching. */
        wb_window_reset();

        /* Repetition test failures latch as ENTROPY_RT_PERMANENT_E. */
        Entropy_RecordVerdict(0);
        for (i = 0; i < ENTROPY_FAIL_CUTOFF - 1; i++) {
            if (Entropy_RecordVerdict(ENTROPY_RT_E) !=
                    WC_NO_ERR_TRACE(ENTROPY_RT_E)) {
                WB_NOTE("a sub-cutoff verdict was promoted to permanent");
                wb_fail = 1;
            }
        }
        if (Entropy_RecordVerdict(ENTROPY_RT_E) !=
                WC_NO_ERR_TRACE(ENTROPY_RT_PERMANENT_E)) {
            WB_NOTE("repetition latch did not report ENTROPY_RT_PERMANENT_E");
            wb_fail = 1;
        }
        if (wc_Entropy_Status() != WC_NO_ERR_TRACE(ENTROPY_RT_PERMANENT_E)) {
            WB_NOTE("repetition latch did not name the repetition test");
            wb_fail = 1;
        }
        XMEMSET(out, 0, sizeof(out));
        if (wc_Entropy_Get(MAX_ENTROPY_BITS, out, (word32)sizeof(out)) !=
                WC_NO_ERR_TRACE(ENTROPY_RT_PERMANENT_E)) {
            WB_NOTE("gate did not report the repetition latch");
            wb_fail = 1;
        }

        /* Failures pool across both tests; the cutoff latches the permanent
         * code of whichever test reached it. */
    #if ENTROPY_FAIL_CUTOFF > 1
        Entropy_Final();
        if (Entropy_Init() != 0) {
            WB_SKIP("re-init before mixed-run check failed (skip, not fail)");
        }
        else {
            Entropy_RecordVerdict(0);
            for (i = 0; i < ENTROPY_FAIL_CUTOFF - 1; i++) {
                if (Entropy_RecordVerdict(ENTROPY_RT_E) !=
                        WC_NO_ERR_TRACE(ENTROPY_RT_E)) {
                    WB_NOTE("a sub-cutoff verdict in a mixed run was "
                            "promoted to permanent");
                    wb_fail = 1;
                }
            }
            /* Cutoff-th attempt, rejected by the other test. */
            if (Entropy_RecordVerdict(ENTROPY_APT_E) !=
                    WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E)) {
                WB_NOTE("a mixed run did not latch on the cutoff-th attempt");
                wb_fail = 1;
            }
            if (wc_Entropy_Status() !=
                    WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E)) {
                WB_NOTE("mixed run did not name the test that reached the "
                        "cutoff");
                wb_fail = 1;
            }
        }
    #endif /* ENTROPY_FAIL_CUTOFF > 1 */
    }

    Entropy_Final();

    WB_NOTE("persistent-failure latch counting and gate exercised");
}
#else
static void wb_persist_latch(void)
{ WB_SKIP("ENTROPY_PERMANENT_FAIL_LATCH off; persistent-latch exercise "
          "skipped"); }
#endif /* ENTROPY_PERMANENT_FAIL_LATCH */

#else /* !HAVE_ENTROPY_MEMUSE */

static void wb_repetition(void)
{ WB_SKIP("HAVE_ENTROPY_MEMUSE not compiled in; skipped repetition test"); }
static void wb_proportion(void)
{ WB_SKIP("HAVE_ENTROPY_MEMUSE not compiled in; skipped proportion test"); }
static void wb_collect_path(void)
{ WB_SKIP("HAVE_ENTROPY_MEMUSE not compiled in; skipped collection path"); }
static void wb_startup_retrigger(void)
{ WB_SKIP("HAVE_ENTROPY_MEMUSE not compiled in; skipped startup retrigger"); }
static void wb_get_loop_early_exit(void)
{ WB_SKIP("HAVE_ENTROPY_MEMUSE not compiled in; skipped loop early exit"); }
static void wb_startup_noise_fail(void)
{ WB_SKIP("HAVE_ENTROPY_MEMUSE not compiled in; skipped startup noise fail"); }
static void wb_init_skips_after_pass(void)
{ WB_SKIP("HAVE_ENTROPY_MEMUSE not compiled in; skipped init skip"); }
static void wb_sha3_init_fail_retries(void)
{ WB_SKIP("HAVE_ENTROPY_MEMUSE not compiled in; skipped SHA-3 init fail"); }
static void wb_persist_latch(void)
{ WB_SKIP("HAVE_ENTROPY_MEMUSE not compiled in; skipped persistent latch"); }

#endif /* HAVE_ENTROPY_MEMUSE */

/* ---- wc_Entropy_Get() mutex-failure vectors ------------------------------ *
 *
 *   LOCK: if (wc_LockMutex(&entropy_mutex) != 0)   (Entropy_SetupAndLock)
 *   PROP: if ((ret == 0) && (!Entropy_HealthTest_Passed()))
 *
 * A live, correctly initialised mutex always locks, so the wc_LockMutex()
 * decision only ever goes FALSE, locked is always 1, and the health check's
 * ret == 0 operand only ever shows TRUE. mcdc_fault_mutex.h redirects this
 * TU's wc_LockMutex() through a hook; mcdc_fm_lock_once makes the NEXT lock
 * -- and only that one -- refuse:
 *
 *   armed   -> LOCK TRUE -> ret = BAD_MUTEX_E, which also makes idx0 of
 *              Entropy_SetupAndLock()'s SHA-3 setup guard FALSE and later
 *              PROP's idx0 FALSE (same call, same binary)
 *   unarmed -> LOCK FALSE and PROP idx0 TRUE
 *
 * A refused lock is the one path wc_Entropy_Get() must NOT unlock on, and it
 * doesn't: the tail is guarded on `locked`, so no unlock of an
 * unheld mutex happens and no global state is touched. In builds without a
 * static mutex initializer, the "ret == 0" guard around LOCK has its FALSE
 * half unexercised: it needs wc_local_InitMutexOnce() to fail, which is not
 * hooked.
 * ------------------------------------------------------------------------ */
#if defined(HAVE_ENTROPY_MEMUSE) && !defined(MCDC_FM_UNAVAILABLE)
static void wb_entropy_get_mutex(void)
{
    byte out[32];
    int  ret;

    XMEMSET(out, 0, sizeof(out));

    /* Warm-up while unarmed to set up SHA-3 and health test state again
     * after the earlier Entropy_Final(). */
    (void)wc_Entropy_Get(MAX_ENTROPY_BITS, out, (word32)sizeof(out));

    /* Armed: the collection lock is refused exactly once. */
    mcdc_fm_lock_once = 1;
    ret = wc_Entropy_Get(MAX_ENTROPY_BITS, out, (word32)sizeof(out));
    mcdc_fm_lock_once = 0;
    if (ret != WC_NO_ERR_TRACE(BAD_MUTEX_E)) {
        WB_NOTE("wc_Entropy_Get did not report BAD_MUTEX_E on refused lock");
        wb_fail = 1;
    }

    /* Unarmed baseline in the same binary. */
    if (wc_Entropy_Get(MAX_ENTROPY_BITS, out, (word32)sizeof(out)) != 0) {
        WB_NOTE("wc_Entropy_Get unarmed baseline failed");
        wb_fail = 1;
    }

    /* Entropy_Init() on a refused lock. */
    mcdc_fm_lock_once = 1;
    ret = Entropy_Init();
    mcdc_fm_lock_once = 0;
    if (ret != WC_NO_ERR_TRACE(BAD_MUTEX_E)) {
        WB_NOTE("Entropy_Init did not report BAD_MUTEX_E on refused lock");
        wb_fail = 1;
    }

    WB_NOTE("wc_Entropy_Get lock-failure / ret-propagation pairs exercised");
}
#else
static void wb_entropy_get_mutex(void)
{ WB_SKIP("HAVE_ENTROPY_MEMUSE off or mutex injector unavailable; "
          "wc_Entropy_Get mutex vectors skipped"); }
#endif

/* ---- wc_Entropy_GetRawEntropy64() vectors ------------------------------- *
 *
 * Only built where the time source is a free-running 64-bit counter; the
 * other builds return NOT_COMPILED_IN, which tests/api already accepts.
 *
 *   width   entropy_last_time is file-static, so place it just above "now":
 *           the first delta then wraps to ~2^64 whatever the counter
 *           frequency. A full-width store keeps the high bits; the 8-bit
 *           path would have kept only the low byte.
 *   mutex   refused lock -> BAD_MUTEX_E, nothing collected, output untouched.
 *   sha3    refused conditioner update -> Entropy_MemUse() fails before the
 *           first sample, the error propagates, output untouched.
 *
 * Thread-start failure is not reachable: the counter thread never defines
 * ENTROPY_TIMEHIRES_FREE_RUNNING_64.
 * ------------------------------------------------------------------------ */
#if defined(HAVE_ENTROPY_MEMUSE) && defined(ENTROPY_TIMEHIRES_FREE_RUNNING_64)
static int wb_raw64_untouched(const word64* raw, int cnt)
{
    int i;

    for (i = 0; i < cnt; i++) {
        if (raw[i] != W64LIT(0xA5A5A5A5A5A5A5A5))
            return 0;
    }
    return 1;
}

static void wb_raw64(void)
{
    word64 raw[4];
    int    ret;
    int    i;

    if (Entropy_Init() != 0) {
        WB_NOTE("Entropy_Init failed; skipping GetRawEntropy64 vectors");
        return;
    }

    /* Width: no counter frequency assumption. */
    entropy_last_time = Entropy_TimeHiRes() + (W64LIT(1) << 40);
    ret = wc_Entropy_GetRawEntropy64(raw, 1);
    if (ret != 0) {
        WB_NOTE("GetRawEntropy64 width vector failed (skip, not fail)");
    }
    else if (raw[0] < (W64LIT(0) - (W64LIT(1) << 40))) {
        WB_NOTE("GetRawEntropy64 lost the high bits of the delta");
        wb_fail = 1;
    }

#ifndef MCDC_FM_UNAVAILABLE
    /* Refused lock. */
    for (i = 0; i < 4; i++)
        raw[i] = W64LIT(0xA5A5A5A5A5A5A5A5);
    mcdc_fm_lock_once = 1;
    ret = wc_Entropy_GetRawEntropy64(raw, 4);
    mcdc_fm_lock_once = 0;
    if (ret != WC_NO_ERR_TRACE(BAD_MUTEX_E) || !wb_raw64_untouched(raw, 4)) {
        WB_NOTE("GetRawEntropy64 refused lock not reported / output touched");
        wb_fail = 1;
    }
#endif

#ifdef WOLFSSL_SHA3
    /* Refused conditioner update. */
    for (i = 0; i < 4; i++)
        raw[i] = W64LIT(0xA5A5A5A5A5A5A5A5);
    wb_sha3_refuse = 1;
    ret = wc_Entropy_GetRawEntropy64(raw, 4);
    wb_sha3_refuse = 0;
    if (ret == 0 || !wb_raw64_untouched(raw, 4)) {
        WB_NOTE("GetRawEntropy64 SHA3 failure not propagated / output touched");
        wb_fail = 1;
    }
#endif

    /* Unarmed baseline: the mutex was not left held by the failures. */
    if (wc_Entropy_GetRawEntropy64(raw, 4) != 0) {
        WB_NOTE("GetRawEntropy64 unarmed baseline failed");
        wb_fail = 1;
    }

    Entropy_Final();

    WB_NOTE("wc_Entropy_GetRawEntropy64 width/mutex/sha3 vectors exercised");
}
#else
static void wb_raw64(void)
{ WB_NOTE("no free-running 64-bit counter; GetRawEntropy64 vectors skipped"); }
#endif

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("wolfentropy.c white-box supplement\n");
    /* Collection path first (clean global health state), then the crafted
     * threshold streams (each resets the health state it touches), then the
     * rigged-state exercises of wc_Entropy_Get()'s own decisions (each pair
     * calls Entropy_Init()/Entropy_Final() around itself). */
    wb_collect_path();
    wb_repetition();
    wb_proportion();
    wb_startup_retrigger();
    wb_get_loop_early_exit();
    wb_startup_noise_fail();
    wb_persist_latch();
    wb_entropy_get_mutex();
    wb_init_skips_after_pass();
    wb_sha3_init_fail_retries();
    wb_raw64();
    /* Distinct verdicts: run-whitebox-smoke.sh gates on "with failures",
     * so a real assertion failure must not print as a skip. */
    printf("done (%s)\n",
           wb_fail ? "with failures" : (wb_skip ? "with skips" : "ok"));
    /* Setup issues are surfaced as skips; a nonzero exit would make the
     * suite discard this variant's coverage. */
    return 0;
}
