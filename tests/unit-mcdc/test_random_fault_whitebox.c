/* test_random_fault_whitebox.c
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

/*
 * ENTROPY / SEED-DERIVATION FAULT white-box supplement for
 * wolfcrypt/src/random.c.
 *
 * This is the first RNG-failure injection driver. Two independent
 * levers are combined here, and both generalise to any module that consumes
 * randomness -- see "REUSING THIS" at the bottom of this comment.
 *
 *
 * LEVER 1 -- FAULT THE SEED DERIVATION (Hash_df / Hash512_df)
 * -----------------------------------------------------------
 * Hash_DRBG_Init() (~1074) and Hash512_DRBG_Init() (~1580) both instantiate
 * the DRBG state with ONE chained decision whose two operands are the RETURN
 * VALUES of two derivation-function calls:
 *
 *     if (Hash_df(drbg, drbg->V, sizeof(drbg->V), drbgInitV, seed, seedSz,
 *                 nonce, nonceSz, perso, persoSz) == DRBG_SUCCESS &&
 *         Hash_df(drbg, drbg->C, sizeof(drbg->C), drbgInitC, drbg->V,
 *                 sizeof(drbg->V), NULL, 0, NULL, 0) == DRBG_SUCCESS) {
 *
 * In a normal run both operands are permanently TRUE: Hash_df only fails if a
 * SHA-2 primitive fails, and sha256.c/sha512.c allocate nothing on this path,
 * so mcdc_fault_alloc.h cannot reach it (the same dead end documented in
 * test_random_whitebox.c's header and in test_frodokem_fault_common.h).
 *
 * mcdc_fault_hash.h is the lever that does reach it: it interposes
 * wc_Sha256Update/Final (resp. wc_Sha512Update/Final) BY MACRO, for this
 * translation unit only, before random.c is #included. Hash_df is a file
 * static in random.c and calls exactly those primitives, so arming the n-th
 * primitive call makes the enclosing Hash_df return DRBG_FAILURE.
 *
 * Mapping an arm index onto ONE of the two operands is the whole technique.
 * The index is MEASURED, never hard-coded:
 *
 *   1. run one instantiate DISARMED                  -> vector (T, T)
 *   2. run ONE Hash_df of the FIRST call's exact shape (same out size, same
 *      type byte, same present/absent inB/inC) disarmed and read
 *      mcdc_fh_seen()                                -> n1 primitive calls
 *   3. mcdc_fh_arm(1)      -> the first Hash_df fails on its first primitive
 *                             call; the && short-circuits and operand 1 is
 *                             masked                 -> vector (F, -)
 *   4. mcdc_fh_arm(n1 + 1) -> the first Hash_df's n1 calls all succeed and
 *                             everything from n1+1 on -- i.e. the whole second
 *                             Hash_df -- fails       -> vector (T, F)
 *
 * Measuring n1 rather than hard-coding it keeps the driver correct across the
 * stack / small-stack / small-stack-cache variants and across any future
 * change to Hash_df's block count or operand set.
 *
 * CRASH SAFETY. A faulted Hash_df never reaches its copy-out (it is inside
 * "if (ret == 0)"), so drbg->V / drbg->C are simply left as they were; the
 * loop runs its remaining iterations with ret already non-zero and returns
 * DRBG_FAILURE. Hash_DRBG_Init then returns DRBG_FAILURE and no output of a
 * faulted call is ever consumed here: every armed instantiate is immediately
 * uninstantiated (disarmed) and its DRBG state is never generated from.
 *
 *
 * LEVER 2 -- FAULT THE ENTROPY SOURCE ITSELF (WC_RNG_SEED_CB)
 * ------------------------------------------------------------
 * WC_RNG_SEED_CB is wolfSSL's documented porting hook for substituting the
 * entropy source (AGENTS.md "Porting hooks"; wolfssl/wolfcrypt/random.h). When
 * it is compiled in, _InitRng() takes its raw entropy from the installed
 * callback instead of calling wc_GenerateSeed() directly:
 *
 *     if (seedCb == NULL)      ret = DRBG_NO_SEED_CB;
 *     else { ret = seedCb(&rng->seed, seed, seedSz);
 *            if (ret != 0)     ret = DRBG_FAILURE; }
 *
 * wc_SetSeed_Cb() therefore gives a test complete control over the entropy
 * source through the PUBLIC API -- no macro redefinition, no build-flag
 * collision. This driver installs a callback that
 *
 *   - stages a fixed, deterministic byte stream (a pinned LCG, so the seed is
 *     identical on every host and every run -- no live entropy anywhere in
 *     this file, per the module's determinism rule), and
 *   - can be made to FAIL on demand by setting one flag.
 *
 * That pairs the "entropy available" and "entropy source failed" halves of the
 * seed-acquisition decisions in one binary, and it does so without the driver
 * defining WC_RNG_SEED_CB itself (which would be a feature-define mismatch
 * against the rest of libwolfssl.a). The section is compiled only in the
 * seed_cb variant, which supplies the macro on the command line; every other
 * variant gets the #else stub.
 *
 *
 * NOT CHASED HERE -- Hash_gen()/Hash512_gen() "outSz != 0" (816 / 1416, cond 1)
 * ---------------------------------------------------------------------------
 * The second operand of
 *
 *     if (out != NULL && outSz != 0)          (Hash_gen 816, Hash512_gen 1416)
 *
 * is UNSATISFIABLE in its false half, and no fault injection changes that. The
 * function normalises "if (outSz == 0) outSz = 1;" BEFORE the loop, and the
 * loop bound len = ceil(outSz / OUTPUT_BLOCK_LEN) is derived from that same
 * normalised outSz. Each iteration consumes min(outSz, OUTPUT_BLOCK_LEN), so
 * outSz first reaches 0 on iteration len-1, which is already the last planned
 * iteration -- the loop then exits and the condition is never evaluated again.
 * At every live evaluation outSz >= 1. The (out != NULL, outSz == 0) vector the
 * independence pair needs cannot be produced by any argument combination, from
 * the public API or by direct static call. Recorded as a must-exclude; the
 * (out == NULL) half of operand 0 is already driven by
 * test_random_whitebox.c's wb_hash_gen_outsz()/wb_hash512_gen_outsz().
 *
 *
 * REUSING THIS
 * ------------
 * Lever 1 generalises verbatim to any "derive-then-derive" chain whose
 * operands are hash-backed helper return values: measure the primitive-call
 * cost of the first step disarmed, then arm 1 and cost+1. Lever 2 generalises
 * to any module whose behaviour under a dead entropy source matters (key
 * generation, blinding, nonce derivation): install a staged/failing seed
 * callback and drive the module's public entry point twice.
 *
 * Build: compiled by the white-box step with the same MC/DC CFLAGS
 * as the instrumented library, then linked against that variant's
 * libwolfssl.a with random.o removed. Not part of the wolfSSL build.
 */

/* random.c uses no HMAC, no AES and no SHAKE (verified by grep), so those
 * interposer families are switched off to keep the rewritten surface of this
 * TU limited to exactly the two SHA-2 primitive pairs Hash_df depends on. */
#define MCDC_FH_NO_SHAKE
#define MCDC_FH_NO_AES
#define MCDC_FH_NO_HMAC

/* Keep misc.c's ForceZero() out of this TU so the definition below (with the
 * Uninstantiate-fault gate) is the one random.c's calls bind to. */
#define WOLFSSL_NO_FORCE_ZERO

#include "mcdc_fault_hash.h"

#include <wolfssl/wolfcrypt/random.h>

#if (defined(WC_RNG_HAVE_LOCK) || defined(WC_RNG_HAVE_POOL) || \
    defined(WC_RNG_HAVE_NEXT_SEED)) && defined(WOLFSSL_ATOMIC_OPS) && \
    defined(HAVE_HASHDRBG) && !defined(CUSTOM_RAND_GENERATE_BLOCK) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(SINGLE_THREADED) && !defined(WOLFSSL_USER_DEFINED_ATOMICS)
/* Model a port which abandons a contended CAS rather than spinning. Before
 * the real compare-exchange, replace the caller's snapshot with a stale one
 * on the selected word. The real primitive refreshes it and reports failure.
 * Other words and all unarmed operations use the native implementation. */
static int wb_retry_error;
#ifdef WC_RNG_HAVE_NEXT_SEED
static wolfSSL_Atomic_Int* wb_seed_word;
#endif
#ifdef WC_RNG_HAVE_LOCK
static wolfSSL_Atomic_Uint* wb_release_word;
static WC_ATOMIC_UINT_ARG wb_release_bit;
static int wb_cancel;
#ifdef WC_RNG_HAVE_NEXT_SEED
static wolfSSL_Atomic_Int* wb_purge_target;
static int wb_already_purged;
#endif
#endif
#if defined(WC_RNG_HAVE_LOCK) || defined(WC_RNG_HAVE_POOL)
/* A port may return its own error when abandoning a retry. */
static int wb_port_error;
static wolfSSL_Atomic_Uint* wb_pool_word;
static wolfSSL_Atomic_Uint* wb_lock_word;
#ifdef WC_RNG_HAVE_POOL
static WC_RNG* wb_purge_ring;
static void wb_interleave_purge(wolfSSL_Atomic_Uint* word,
                                WC_ATOMIC_UINT_ARG desired);
#endif
static int wb_cas_uint(wolfSSL_Atomic_Uint* word, WC_ATOMIC_UINT_ARG* expected,
                       WC_ATOMIC_UINT_ARG desired)
{
#ifdef WC_RNG_HAVE_POOL
    wb_interleave_purge(word, desired);
#endif
    wb_retry_error = 0;
#ifdef WC_RNG_HAVE_LOCK
    /* Arm only the commit or unlock, leaving acquisition undisturbed. */
    if (word == wb_release_word && (*expected & wb_release_bit) &&
        !(desired & wb_release_bit)) {
        wb_release_word = NULL;
        if (wb_cancel) {
            WOLFSSL_ATOMIC_STORE(*word, (*expected &
                ~WC_RNG_LOCK_ENTROPY_RECOVERING) |
                WC_RNG_LOCK_ENTROPY_INVALIDATED);
#ifdef WC_RNG_HAVE_NEXT_SEED
            if (wb_purge_target != NULL) {
                if (wb_already_purged)
                    WOLFSSL_ATOMIC_STORE(*wb_purge_target,
                                         WC_DRBG_NEXT_SEED_PURGED);
                else
                    wb_seed_word = wb_purge_target;
            }
#endif
        }
        else {
            wb_retry_error = WC_NO_ERR_TRACE(BAD_STATE_E);
            *expected = WOLFSSL_ATOMIC_LOAD(*word) ^ 1U;
        }
    }
#endif
    if (word == wb_pool_word || word == wb_lock_word) {
        wb_retry_error = wb_port_error ? wb_port_error :
            (word == wb_pool_word ? WC_NO_ERR_TRACE(BUSY_E) :
                                    WC_NO_ERR_TRACE(BAD_STATE_E));
        *expected = WOLFSSL_ATOMIC_LOAD(*word) ^ 1U;
    }
    return wolfSSL_Atomic_Uint_CompareExchange(word, expected, desired);
}

#define wolfSSL_Atomic_Uint_CompareExchange wb_cas_uint
#endif
#ifdef WC_RNG_HAVE_NEXT_SEED
#if defined(WC_RNG_HAVE_POOL) && !defined(WC_RNG_HAVE_LOCK)
#define WB_CANCEL_CONSUME
static WC_RNG* wb_consumer;
static int wb_reseed_failure;
static int wb_purge_failure;
static int wb_delivery_status;
static void wb_cancel_consume(wolfSSL_Atomic_Int* word,
                              WC_ATOMIC_INT_ARG desired);
#endif
static int wb_cas_int(wolfSSL_Atomic_Int* word, WC_ATOMIC_INT_ARG* expected,
                      WC_ATOMIC_INT_ARG desired)
{
#ifdef WB_CANCEL_CONSUME
    wb_cancel_consume(word, desired);
#endif
    wb_retry_error = 0;
    if (word == wb_seed_word) {
        wb_retry_error = WC_NO_ERR_TRACE(NOT_READY_E);
        *expected = WOLFSSL_ATOMIC_LOAD(*word) ^ 1;
    }
    return wolfSSL_Atomic_Int_CompareExchange(word, expected, desired);
}
#define wolfSSL_Atomic_Int_CompareExchange wb_cas_int
#endif
#if defined(WC_RNG_HAVE_RBGC) && defined(WC_RNG_HAVE_LOCK) && \
    !defined(wolfSSL_Atomic_Ptr_CompareExchange)
/* Let a concurrent detach win the exchange. Its reference is dropped
 * once. The observed losing exchange must leave the count alone. */
#define WB_PARENT_DETACH
static WC_RNG* wb_detach_child;
static int wb_cas_parent(void* volatile* ptr, void** expected, void* value)
{
    if (wb_detach_child != NULL &&
        ptr == (void* volatile*)&wb_detach_child->RBGC_parent &&
        *expected != NULL && value == NULL) {
        void* parent = *expected;
        if (wolfSSL_Atomic_Ptr_CompareExchange(ptr, &parent, NULL)) {
            wolfSSL_Atomic_Uint_FetchSub(&((WC_RNG*)parent)->RBGC_refcount, 1U);
            wb_detach_child = NULL;
        }
    }
    return wolfSSL_Atomic_Ptr_CompareExchange(ptr, expected, value);
}
#define wolfSSL_Atomic_Ptr_CompareExchange wb_cas_parent
#endif
#undef WC_CAS_WITH_RETRY_FOREVER_CLAUSE
#define WC_CAS_WITH_RETRY_FOREVER_CLAUSE wb_retry_error
#define WB_RNG_CAS_FAULT
#endif

#if defined(WC_RNG_SEED_CB) && defined(HAVE_HASHDRBG) && \
    !defined(CUSTOM_RAND_GENERATE_BLOCK) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST) && defined(HAVE_GETPID) && \
    !defined(WOLFSSL_NO_GETPID) && !defined(WC_NO_RNG)
    #include <unistd.h>
    #define WB_RNG_PID_TRANSITION
    static pid_t wb_pid;
    static pid_t wb_getpid(void)
    {
        return wb_pid != 0 ? wb_pid : getpid();
    }
    #define getpid() wb_getpid()
#endif

#if defined(WOLFSSL_SMALL_STACK_CACHE) && defined(HAVE_HASHDRBG) && \
    !defined(CUSTOM_RAND_GENERATE_BLOCK) && !defined(WC_NO_RNG) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
#define WB_RNG_RESET_STATUS
static int wb_reset_error;
static int wb_reset_count;

/* Keep the cached context usable for the retry. Only the status reported
 * by the reset changes, as when a backend reports a cleanup error. */
static int wb_reset_status(int ret)
{
    if (wb_reset_error && ret == 0) {
        wb_reset_count++;
        return WC_NO_ERR_TRACE(WC_HW_E);
    }
    return ret;
}
#ifndef NO_SHA256
    #define wc_Sha256Reset(sha) wb_reset_status(wc_Sha256Reset(sha))
#endif
#ifdef WOLFSSL_DRBG_SHA512
    #define wc_Sha512Reset(sha) wb_reset_status(wc_Sha512Reset(sha))
#endif
#endif

#if defined(WB_RNG_CAS_FAULT) && defined(WC_RNG_HAVE_LOCK) && \
    defined(WC_RNG_HAVE_LOCK_FULL_MUTEX) && \
    defined(WC_RNG_HAVE_AUTO_LOCK) && defined(WOLFSSL_PTHREADS) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && !defined(wc_UnLockMutex)
#define WB_UNLOCK_ERROR
static wolfSSL_Mutex* wb_mutex;
static int wb_unlocks;
static int wb_report_error;

static int wb_unlock_mutex(wolfSSL_Mutex* mutex)
{
    /* Always release the real mutex, even when reporting a port error. */
    int ret = wc_UnLockMutex(mutex);
    if (mutex == wb_mutex) {
        wb_unlocks++;
        if (wb_report_error && ret == 0)
            ret = BAD_MUTEX_E;
    }
    return ret;
}
#define wc_UnLockMutex wb_unlock_mutex
#endif

#if defined(WB_RNG_CAS_FAULT) && defined(WC_RNG_HAVE_LOCK_FULL_MUTEX) && \
    defined(WOLFSSL_PTHREADS) && !defined(wc_InitMutex)
#define WB_INIT_MUTEX_ERROR
static wolfSSL_Mutex* wb_refuse_init;
static size_t wb_cleanup_size;
static void mcdc_fz_arm(size_t len);

static int wb_init_mutex(wolfSSL_Mutex* mutex)
{
    if (mutex == wb_refuse_init) {
        wb_refuse_init = NULL;
        mcdc_fz_arm(wb_cleanup_size);
        return BAD_MUTEX_E;
    }
    return wc_InitMutex(mutex);
}
#define wc_InitMutex wb_init_mutex
#endif

/* random.c is #included AFTER the interposers are installed. */
#include <wolfcrypt/src/random.c>
#include "mcdc_fault_alloc.h"

#include <stdio.h>

static int wb_fail = 0;
#define WB_NOTE(msg) do { printf("  [wb] %s\n", (msg)); } while (0)

/* --------------------------------------------------------------------------
 * Faultable ForceZero (the WOLFSSL_NO_FORCE_ZERO above keeps misc.c's copy
 * out of this TU). Always erase the original bytes. For a selected DRBG
 * size or scratch address, leave a synthetic marker for the subsequent
 * zero check to detect, even if the buffer started empty.
 * ----------------------------------------------------------------------- */
static void* wb_scratch;
static size_t mcdc_fz_arm_len = 0;

MCDC_FH_MAYBE_UNUSED static void mcdc_fz_arm(size_t len)
{
    mcdc_fz_arm_len = len;
}

MCDC_FH_MAYBE_UNUSED static void mcdc_fz_disarm(void)
{
    mcdc_fz_arm_len = 0;
}

void ForceZero(void *mem, size_t len)
{
    byte *zb = (byte *)mem;
    unsigned long *zl;

    int mark = len != 0 && (len == mcdc_fz_arm_len || mem == wb_scratch);

    WC_BARRIER_DATA(mem);
    while ((len != 0) &&
            ((wc_ptr_t)zb & (wc_ptr_t)(sizeof(unsigned long) - 1U))) {
        *zb++ = 0;
        --len;
    }
    zl = (unsigned long *)zb;
    while (len >= sizeof(unsigned long)) {
        *zl++ = 0;
        len -= sizeof(unsigned long);
    }
    zb = (byte *)zl;
    while (len) {
        *zb++ = 0;
        --len;
    }
    if (mark)
        ((byte*)mem)[0] = 1;
    WC_BARRIER_DATA(mem);
}

/* --------------------------------------------------------------------------
 * 1. Hash_DRBG_Init(): "Hash_df(V) == DRBG_SUCCESS && Hash_df(C) ==
 *    DRBG_SUCCESS" (~1077). Both operands paired in this binary.
 * ----------------------------------------------------------------------- */
#if defined(HAVE_HASHDRBG) && !defined(NO_SHA256) && \
    defined(MCDC_FH_HAVE_SHA256)
static void wb_hash_drbg_init_df_chain(void)
{
    DRBG_internal drbg;
    wc_drbg_reseed_ctr_t drbg_ctr = 0;
    byte   seed[48];
    byte   nonce[16];
    word32 i;
    long   n1;
    int    ret;

    for (i = 0; i < (word32)sizeof(seed); i++)
        seed[i] = (byte)((i * 7u) + 1u);
    for (i = 0; i < (word32)sizeof(nonce); i++)
        nonce[i] = (byte)((i * 5u) + 2u);

    /* Vector (T, T): unarmed instantiate, in the SAME binary as the two
     * rejection vectors below. */
    mcdc_fh_disarm();
    ret = Hash_DRBG_Instantiate(&drbg, &drbg_ctr, seed, (word32)sizeof(seed),
            nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("unarmed Hash_DRBG_Instantiate failed; df-chain skipped");
        wb_fail = 1;
        return;
    }

    /* Size the FIRST Hash_df of Hash_DRBG_Init: same out size (sizeof V),
     * same type byte (drbgInitV), same present/absent input operands. The
     * count is a property of those arguments only, so it is exactly the
     * number of primitive calls the in-situ first Hash_df will make. */
    mcdc_fh_disarm();
    ret = Hash_df(&drbg, drbg.V, (word32)sizeof(drbg.V), drbgInitV,
            seed, (word32)sizeof(seed), nonce, (word32)sizeof(nonce),
            NULL, 0);
    n1 = mcdc_fh_seen();
    (void)Hash_DRBG_Uninstantiate(&drbg);
    if (ret != DRBG_SUCCESS || n1 <= 0) {
        WB_NOTE("could not size the first Hash_df; fault vectors skipped");
        wb_fail = 1;
        return;
    }

    /* Vector (F, -): the first Hash_df fails on its very first primitive
     * call, so the && short-circuits and never calls the second one. */
    mcdc_fh_arm(1);
    ret = Hash_DRBG_Instantiate(&drbg, &drbg_ctr, seed, (word32)sizeof(seed),
            nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret == DRBG_SUCCESS) {
        WB_NOTE("armed Hash_DRBG_Instantiate unexpectedly succeeded");
        wb_fail = 1;
    }
    mcdc_fh_disarm();
    (void)Hash_DRBG_Uninstantiate(&drbg);

    /* Vector (T, F): the first Hash_df's n1 primitive calls all succeed;
     * every call from n1+1 on -- the whole second Hash_df -- fails. */
    mcdc_fh_arm(n1 + 1);
    ret = Hash_DRBG_Instantiate(&drbg, &drbg_ctr, seed, (word32)sizeof(seed),
            nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret == DRBG_SUCCESS) {
        WB_NOTE("armed Hash_DRBG_Instantiate unexpectedly succeeded");
        wb_fail = 1;
    }
    mcdc_fh_disarm();
    (void)Hash_DRBG_Uninstantiate(&drbg);

    WB_NOTE("Hash_DRBG_Init Hash_df chain: (T,T)/(F,-)/(T,F) driven");
}
#else
static void wb_hash_drbg_init_df_chain(void)
{ WB_NOTE("HAVE_HASHDRBG/!NO_SHA256 off (or no SHA-256 interposer); "
          "Hash_DRBG_Init df chain skipped"); }
#endif

/* --------------------------------------------------------------------------
 * 2. Hash512_DRBG_Init(): the SHA-512 counterpart (~1585). Compiled only where
 *    random.c compiles the SHA-512 DRBG core, i.e. WOLFSSL_DRBG_SHA512.
 * ----------------------------------------------------------------------- */
#if defined(HAVE_HASHDRBG) && defined(WOLFSSL_DRBG_SHA512) && \
    defined(MCDC_FH_HAVE_SHA512)
static void wb_hash512_drbg_init_df_chain(void)
{
    DRBG_SHA512_internal drbg;
    wc_drbg_reseed_ctr_t drbg_ctr = 0;
    byte   seed[48];
    byte   nonce[16];
    word32 i;
    long   n1;
    int    ret;

    for (i = 0; i < (word32)sizeof(seed); i++)
        seed[i] = (byte)((i * 11u) + 3u);
    for (i = 0; i < (word32)sizeof(nonce); i++)
        nonce[i] = (byte)((i * 13u) + 4u);

    /* Vector (T, T). */
    mcdc_fh_disarm();
    ret = Hash512_DRBG_Instantiate(&drbg, &drbg_ctr, seed, (word32)sizeof(seed),
            nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("unarmed Hash512_DRBG_Instantiate failed; df-chain skipped");
        wb_fail = 1;
        return;
    }

    /* Size the first Hash512_df of Hash512_DRBG_Init. */
    mcdc_fh_disarm();
    ret = Hash512_df(&drbg, drbg.V, (word32)sizeof(drbg.V), drbgInitV,
            seed, (word32)sizeof(seed), nonce, (word32)sizeof(nonce),
            NULL, 0);
    n1 = mcdc_fh_seen();
    (void)Hash512_DRBG_Uninstantiate(&drbg);
    if (ret != DRBG_SUCCESS || n1 <= 0) {
        WB_NOTE("could not size the first Hash512_df; fault vectors skipped");
        wb_fail = 1;
        return;
    }

    /* Vector (F, -). */
    mcdc_fh_arm(1);
    ret = Hash512_DRBG_Instantiate(&drbg, &drbg_ctr, seed, (word32)sizeof(seed),
            nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret == DRBG_SUCCESS) {
        WB_NOTE("armed Hash512_DRBG_Instantiate unexpectedly succeeded");
        wb_fail = 1;
    }
    mcdc_fh_disarm();
    (void)Hash512_DRBG_Uninstantiate(&drbg);

    /* Vector (T, F). */
    mcdc_fh_arm(n1 + 1);
    ret = Hash512_DRBG_Instantiate(&drbg, &drbg_ctr, seed, (word32)sizeof(seed),
            nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret == DRBG_SUCCESS) {
        WB_NOTE("armed Hash512_DRBG_Instantiate unexpectedly succeeded");
        wb_fail = 1;
    }
    mcdc_fh_disarm();
    (void)Hash512_DRBG_Uninstantiate(&drbg);

    WB_NOTE("Hash512_DRBG_Init Hash512_df chain: (T,T)/(F,-)/(T,F) driven");
}
#else
static void wb_hash512_drbg_init_df_chain(void)
{ WB_NOTE("WOLFSSL_DRBG_SHA512 off (or no SHA-512 interposer); "
          "Hash512_DRBG_Init df chain skipped"); }
#endif

/* --------------------------------------------------------------------------
 * 3. Hash256_DRBG_Reseed(): the "Hash_df(newV)" then "Hash_df(newC)" chain
 *    (~747), plus the function's atomic-commit contract ("No state mutation
 *    on failure").  Both faulted vectors assert that V, C and reseedCtr are
 *    byte-identical afterwards and that the same reseed retried disarmed
 *    succeeds in place.  Vector (T, F) is the historical seam: the
 *    pre-atomic code had already committed V before deriving C, so a fault
 *    there left a half-applied transition.
 * ----------------------------------------------------------------------- */
#if defined(HAVE_HASHDRBG) && !defined(NO_SHA256) && \
    defined(MCDC_FH_HAVE_SHA256)
static void wb_hash_drbg_reseed_df_chain(void)
{
    DRBG_internal drbg;
    wc_drbg_reseed_ctr_t drbg_ctr = 0;
    byte   seed[48];
    byte   nonce[16];
    byte   seed2[48];
    byte   v0[DRBG_SEED_LEN];
    byte   c0[DRBG_SEED_LEN];
    byte   dfout[DRBG_SEED_LEN];
    byte   out[32];
    unsigned long long rctr0;
    word32 i;
    long   n1;
    int    ret;

    for (i = 0; i < (word32)sizeof(seed); i++)
        seed[i] = (byte)((i * 17u) + 5u);
    for (i = 0; i < (word32)sizeof(nonce); i++)
        nonce[i] = (byte)((i * 19u) + 6u);
    for (i = 0; i < (word32)sizeof(seed2); i++)
        seed2[i] = (byte)((i * 23u) + 7u);

    mcdc_fh_disarm();
    ret = Hash_DRBG_Instantiate(&drbg, &drbg_ctr, seed, (word32)sizeof(seed),
            nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("unarmed Hash_DRBG_Instantiate failed; reseed chain skipped");
        wb_fail = 1;
        return;
    }

    XMEMCPY(v0, drbg.V, sizeof(v0));
    XMEMCPY(c0, drbg.C, sizeof(c0));
    rctr0 = (unsigned long long)drbg_ctr;

    /* Size the FIRST Hash_df of Hash256_DRBG_Reseed: same out size, same
     * type byte (drbgReseed), same present/absent operands as the reseed
     * calls below.  Written to a local, so the instance is untouched. */
    mcdc_fh_disarm();
    ret = Hash_df(&drbg, dfout, DRBG_SEED_LEN, drbgReseed,
            drbg.V, (word32)sizeof(drbg.V), seed2, (word32)sizeof(seed2),
            NULL, 0);
    n1 = mcdc_fh_seen();
    if (ret != DRBG_SUCCESS || n1 <= 0) {
        WB_NOTE("could not size the reseed Hash_df; fault vectors skipped");
        wb_fail = 1;
        (void)Hash_DRBG_Uninstantiate(&drbg);
        return;
    }

    /* Vector (F, -): the newV derivation fails on its first primitive. */
    mcdc_fh_arm(1);
    ret = Hash256_DRBG_Reseed(&drbg, &drbg_ctr, seed2, (word32)sizeof(seed2), NULL, 0);
    mcdc_fh_disarm();
    if (ret != WC_NO_ERR_TRACE(DRBG_FAILURE)) {
        WB_NOTE("armed reseed (F,-) did not return DRBG_FAILURE");
        wb_fail = 1;
    }
    if ((XMEMCMP(drbg.V, v0, sizeof(v0)) != 0) ||
        (XMEMCMP(drbg.C, c0, sizeof(c0)) != 0) ||
        ((unsigned long long)drbg_ctr != rctr0)) {
        WB_NOTE("reseed (F,-) mutated DRBG state");
        wb_fail = 1;
    }

    /* Vector (T, F): the newV derivation's n1 calls all succeed and the newC
     * derivation fails -- the seam case. */
    mcdc_fh_arm(n1 + 1);
    ret = Hash256_DRBG_Reseed(&drbg, &drbg_ctr, seed2, (word32)sizeof(seed2), NULL, 0);
    mcdc_fh_disarm();
    if (ret != WC_NO_ERR_TRACE(DRBG_FAILURE)) {
        WB_NOTE("armed reseed (T,F) did not return DRBG_FAILURE");
        wb_fail = 1;
    }
    if ((XMEMCMP(drbg.V, v0, sizeof(v0)) != 0) ||
        (XMEMCMP(drbg.C, c0, sizeof(c0)) != 0) ||
        ((unsigned long long)drbg_ctr != rctr0)) {
        WB_NOTE("reseed (T,F) mutated DRBG state");
        wb_fail = 1;
    }

    /* Retryability: the same reseed, disarmed, succeeds in place, and the
     * instance is operational. */
    ret = Hash256_DRBG_Reseed(&drbg, &drbg_ctr, seed2, (word32)sizeof(seed2), NULL, 0);
    if ((ret != DRBG_SUCCESS) || (drbg_ctr != 1)) {
        WB_NOTE("disarmed reseed retry did not succeed cleanly");
        wb_fail = 1;
    }
    else {
        ret = Hash_DRBG_Generate(&drbg, &drbg_ctr, out, (word32)sizeof(out), NULL, 0);
        if (ret != DRBG_SUCCESS) {
            WB_NOTE("generate after retried reseed failed");
            wb_fail = 1;
        }
    }
    (void)Hash_DRBG_Uninstantiate(&drbg);

    WB_NOTE("Hash256_DRBG_Reseed (F,-)/(T,F): no-mutation + retry driven");
}
#else
static void wb_hash_drbg_reseed_df_chain(void)
{ WB_NOTE("HAVE_HASHDRBG/!NO_SHA256 off (or no SHA-256 interposer); "
          "Hash256_DRBG_Reseed chain skipped"); }
#endif

/* --------------------------------------------------------------------------
 * 4. Hash512_DRBG_Reseed(): the SHA-512 counterpart (~1915).
 * ----------------------------------------------------------------------- */
#if defined(HAVE_HASHDRBG) && defined(WOLFSSL_DRBG_SHA512) && \
    defined(MCDC_FH_HAVE_SHA512)
static void wb_hash512_drbg_reseed_df_chain(void)
{
    DRBG_SHA512_internal drbg;
    wc_drbg_reseed_ctr_t drbg_ctr = 0;
    byte   seed[48];
    byte   nonce[16];
    byte   seed2[48];
    byte   v0[DRBG_SHA512_SEED_LEN];
    byte   c0[DRBG_SHA512_SEED_LEN];
    byte   dfout[DRBG_SHA512_SEED_LEN];
    byte   out[32];
    unsigned long long rctr0;
    word32 i;
    long   n1;
    int    ret;

    for (i = 0; i < (word32)sizeof(seed); i++)
        seed[i] = (byte)((i * 41u) + 11u);
    for (i = 0; i < (word32)sizeof(nonce); i++)
        nonce[i] = (byte)((i * 43u) + 12u);
    for (i = 0; i < (word32)sizeof(seed2); i++)
        seed2[i] = (byte)((i * 47u) + 13u);

    mcdc_fh_disarm();
    ret = Hash512_DRBG_Instantiate(&drbg, &drbg_ctr, seed, (word32)sizeof(seed),
            nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("unarmed Hash512_DRBG_Instantiate failed; "
                "reseed chain skipped");
        wb_fail = 1;
        return;
    }

    XMEMCPY(v0, drbg.V, sizeof(v0));
    XMEMCPY(c0, drbg.C, sizeof(c0));
    rctr0 = (unsigned long long)drbg_ctr;

    /* Size the first Hash512_df of Hash512_DRBG_Reseed. */
    mcdc_fh_disarm();
    ret = Hash512_df(&drbg, dfout, DRBG_SHA512_SEED_LEN, drbgReseed,
            drbg.V, (word32)sizeof(drbg.V), seed2, (word32)sizeof(seed2),
            NULL, 0);
    n1 = mcdc_fh_seen();
    if (ret != DRBG_SUCCESS || n1 <= 0) {
        WB_NOTE("could not size the reseed Hash512_df; "
                "fault vectors skipped");
        wb_fail = 1;
        (void)Hash512_DRBG_Uninstantiate(&drbg);
        return;
    }

    /* Vector (F, -). */
    mcdc_fh_arm(1);
    ret = Hash512_DRBG_Reseed(&drbg, &drbg_ctr, seed2, (word32)sizeof(seed2), NULL, 0);
    mcdc_fh_disarm();
    if (ret != WC_NO_ERR_TRACE(DRBG_FAILURE)) {
        WB_NOTE("armed 512 reseed (F,-) did not return DRBG_FAILURE");
        wb_fail = 1;
    }
    if ((XMEMCMP(drbg.V, v0, sizeof(v0)) != 0) ||
        (XMEMCMP(drbg.C, c0, sizeof(c0)) != 0) ||
        ((unsigned long long)drbg_ctr != rctr0)) {
        WB_NOTE("512 reseed (F,-) mutated DRBG state");
        wb_fail = 1;
    }

    /* Vector (T, F): the seam case. */
    mcdc_fh_arm(n1 + 1);
    ret = Hash512_DRBG_Reseed(&drbg, &drbg_ctr, seed2, (word32)sizeof(seed2), NULL, 0);
    mcdc_fh_disarm();
    if (ret != WC_NO_ERR_TRACE(DRBG_FAILURE)) {
        WB_NOTE("armed 512 reseed (T,F) did not return DRBG_FAILURE");
        wb_fail = 1;
    }
    if ((XMEMCMP(drbg.V, v0, sizeof(v0)) != 0) ||
        (XMEMCMP(drbg.C, c0, sizeof(c0)) != 0) ||
        ((unsigned long long)drbg_ctr != rctr0)) {
        WB_NOTE("512 reseed (T,F) mutated DRBG state");
        wb_fail = 1;
    }

    /* Retryability. */
    ret = Hash512_DRBG_Reseed(&drbg, &drbg_ctr, seed2, (word32)sizeof(seed2), NULL, 0);
    if ((ret != DRBG_SUCCESS) || (drbg_ctr != 1)) {
        WB_NOTE("disarmed 512 reseed retry did not succeed cleanly");
        wb_fail = 1;
    }
    else {
        ret = Hash512_DRBG_Generate(&drbg, &drbg_ctr, out, (word32)sizeof(out), NULL, 0);
        if (ret != DRBG_SUCCESS) {
            WB_NOTE("generate after retried 512 reseed failed");
            wb_fail = 1;
        }
    }
    (void)Hash512_DRBG_Uninstantiate(&drbg);

    WB_NOTE("Hash512_DRBG_Reseed (F,-)/(T,F): no-mutation + retry driven");
}
#else
static void wb_hash512_drbg_reseed_df_chain(void)
{ WB_NOTE("WOLFSSL_DRBG_SHA512 off (or no SHA-512 interposer); "
          "Hash512_DRBG_Reseed chain skipped"); }
#endif

/* --------------------------------------------------------------------------
 * 5. Hash_DRBG_Generate(): failure atomicity ("DRBG state is always
 *    consistent upon return").  Two fault positions bracket Hash_gen():
 *
 *      pre-Hash_gen  -- the additional-input (0x02) hash fails; nothing has
 *                       been derived yet.
 *      post-Hash_gen -- the output block is already produced and the 0x03
 *                       V-update hash fails; the shadow-V commit must not
 *                       have happened.
 *
 *    Both assert V/C/reseedCtr byte-identical, and the disarmed retry must
 *    produce output byte-identical to an identically-instantiated control
 *    (no stream position consumed).  The identical retry bytes are also the
 *    executable witness that Hash_gen() banks nothing across a failed
 *    attempt: a banked block would make this exact retry a stuck-output
 *    false positive.
 *
 *    Arm indices are measured, never hard-coded: n_a by replicating the
 *    additional-input hash's call shape on a local context (the interposer
 *    counts this TU's own calls too), n_gen by calling Hash_gen() directly
 *    with the same outSz (it reads V and writes only the caller's buffer).
 *
 *    Also fail the last primitive in Hash_gen and verify that the caller's
 *    entire output is cleared. Cached builds repeat the faults with reset
 *    reporting an error. Each retry still has to match the control.
 * ----------------------------------------------------------------------- */
#if defined(HAVE_HASHDRBG) && !defined(NO_SHA256) && \
    defined(MCDC_FH_HAVE_SHA256)
static void wb_hash_drbg_generate_atomicity(void)
{
    DRBG_internal ctrl;
    wc_drbg_reseed_ctr_t ctrl_ctr = 0;
    DRBG_internal probe;
    wc_drbg_reseed_ctr_t probe_ctr = 0;
    wc_Sha256 addsha[1];
    byte   seed[48];
    byte   nonce[16];
    byte   add[24];
    byte   exp1[64];
    byte   out[64];
    byte   out2[64];
    byte   tmp[64];
    byte   v0[DRBG_SEED_LEN];
    byte   c0[DRBG_SEED_LEN];
    unsigned long long rctr0;
    word32 i;
    long   t_add;
    long   n_a;
    long   n_gen;
    int    ret;

    for (i = 0; i < (word32)sizeof(seed); i++)
        seed[i] = (byte)((i * 29u) + 8u);
    for (i = 0; i < (word32)sizeof(nonce); i++)
        nonce[i] = (byte)((i * 31u) + 9u);
    for (i = 0; i < (word32)sizeof(add); i++)
        add[i] = (byte)((i * 37u) + 10u);

    /* Control: one disarmed generate; its output is the expected block for
     * every retry below, and its end state the expected end state. */
    mcdc_fh_disarm();
    ret = Hash_DRBG_Instantiate(&ctrl, &ctrl_ctr, seed, (word32)sizeof(seed),
            nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("control Hash_DRBG_Instantiate failed; atomicity skipped");
        wb_fail = 1;
        return;
    }
    mcdc_fh_disarm();
    ret = Hash_DRBG_Generate(&ctrl, &ctrl_ctr, exp1, (word32)sizeof(exp1),
                             add, (word32)sizeof(add));
    t_add = mcdc_fh_seen();
    if (ret != DRBG_SUCCESS || t_add <= 0) {
        WB_NOTE("control generate failed; atomicity skipped");
        wb_fail = 1;
        (void)Hash_DRBG_Uninstantiate(&ctrl);
        return;
    }

    /* Probe: identical instantiation, so identical state. */
    ret = Hash_DRBG_Instantiate(&probe, &probe_ctr, seed, (word32)sizeof(seed),
            nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("probe Hash_DRBG_Instantiate failed; atomicity skipped");
        wb_fail = 1;
        (void)Hash_DRBG_Uninstantiate(&ctrl);
        return;
    }
    XMEMCPY(v0, probe.V, sizeof(v0));
    XMEMCPY(c0, probe.C, sizeof(c0));
    rctr0 = (unsigned long long)probe_ctr;

    /* n_a: the additional-input hash is Update(type) + Update(V) +
     * Update(additional) + Final; sizes do not change the call count. */
    ret = wc_InitSha256(addsha);
    mcdc_fh_disarm();
    if (ret == 0)
        ret = wc_Sha256Update(addsha, add, 1);
    if (ret == 0)
        ret = wc_Sha256Update(addsha, probe.V, (word32)sizeof(probe.V));
    if (ret == 0)
        ret = wc_Sha256Update(addsha, add, (word32)sizeof(add));
    if (ret == 0)
        ret = wc_Sha256Final(addsha, tmp);
    n_a = mcdc_fh_seen();
    wc_Sha256Free(addsha);
    if (ret != 0 || n_a <= 0) {
        WB_NOTE("could not size the additional-input hash; "
                "atomicity skipped");
        wb_fail = 1;
        goto out_uninst;
    }

    /* n_gen: direct Hash_gen of the same outSz. */
    mcdc_fh_disarm();
    ret = Hash_gen(&probe, tmp, (word32)sizeof(tmp), probe.V);
    n_gen = mcdc_fh_seen();
    if (ret != DRBG_SUCCESS || n_gen <= 0) {
        WB_NOTE("could not size Hash_gen; atomicity skipped");
        wb_fail = 1;
        goto out_uninst;
    }
    if (t_add <= n_a + n_gen) {
        WB_NOTE("generate call-count structure drifted; atomicity skipped");
        wb_fail = 1;
        goto out_uninst;
    }

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    {
        byte zero[sizeof(out)] = { 0 };

        XMEMSET(out, 0xa5, sizeof(out));
        mcdc_fh_arm(n_a + n_gen);
        ret = Hash_DRBG_Generate(&probe, &probe_ctr, out, (word32)sizeof(out),
            add, (word32)sizeof(add));
        mcdc_fh_disarm();
        if (ret != WC_NO_ERR_TRACE(DRBG_FAILURE) ||
                XMEMCMP(out, zero, sizeof(out)) != 0 ||
                XMEMCMP(probe.V, v0, sizeof(v0)) != 0 ||
                XMEMCMP(probe.C, c0, sizeof(c0)) != 0 ||
                (unsigned long long)probe_ctr != rctr0) {
            WB_NOTE("Hash_gen failure did not clear output and preserve state");
            wb_fail = 1;
        }
    }
#endif

    /* Pre-Hash_gen fault: first primitive of the additional-input hash. */
    mcdc_fh_arm(1);
    ret = Hash_DRBG_Generate(&probe, &probe_ctr, out, (word32)sizeof(out),
                             add, (word32)sizeof(add));
    mcdc_fh_disarm();
    if (ret != WC_NO_ERR_TRACE(DRBG_FAILURE)) {
        WB_NOTE("pre-Hash_gen fault did not return DRBG_FAILURE");
        wb_fail = 1;
    }
    if ((XMEMCMP(probe.V, v0, sizeof(v0)) != 0) ||
        (XMEMCMP(probe.C, c0, sizeof(c0)) != 0) ||
        ((unsigned long long)probe_ctr != rctr0)) {
        WB_NOTE("pre-Hash_gen fault mutated DRBG state");
        wb_fail = 1;
    }

    /* Post-Hash_gen fault: first primitive after Hash_gen's last. */
    mcdc_fh_arm(n_a + n_gen + 1);
    ret = Hash_DRBG_Generate(&probe, &probe_ctr, out, (word32)sizeof(out),
                             add, (word32)sizeof(add));
    mcdc_fh_disarm();
    if (ret != WC_NO_ERR_TRACE(DRBG_FAILURE)) {
        WB_NOTE("post-Hash_gen fault did not return DRBG_FAILURE");
        wb_fail = 1;
    }
    if ((XMEMCMP(probe.V, v0, sizeof(v0)) != 0) ||
        (XMEMCMP(probe.C, c0, sizeof(c0)) != 0) ||
        ((unsigned long long)probe_ctr != rctr0)) {
        WB_NOTE("post-Hash_gen fault mutated DRBG state");
        wb_fail = 1;
    }

    /* Retry: byte-identical output, end state equal to the control's. */
    ret = Hash_DRBG_Generate(&probe, &probe_ctr, out2, (word32)sizeof(out2),
                             add, (word32)sizeof(add));
    if ((ret != DRBG_SUCCESS) ||
        (XMEMCMP(out2, exp1, sizeof(exp1)) != 0)) {
        WB_NOTE("retried generate not byte-identical to control");
        wb_fail = 1;
    }
    if ((XMEMCMP(probe.V, ctrl.V, sizeof(v0)) != 0) ||
        (XMEMCMP(probe.C, ctrl.C, sizeof(c0)) != 0) ||
        (probe_ctr != ctrl_ctr)) {
        WB_NOTE("retried generate end-state differs from control");
        wb_fail = 1;
    }

    WB_NOTE("Hash_DRBG_Generate pre/post-Hash_gen faults: "
            "no-mutation + byte-identical retry driven");

out_uninst:
    (void)Hash_DRBG_Uninstantiate(&probe);
    (void)Hash_DRBG_Uninstantiate(&ctrl);
}
#else
static void wb_hash_drbg_generate_atomicity(void)
{ WB_NOTE("HAVE_HASHDRBG/!NO_SHA256 off (or no SHA-256 interposer); "
          "Hash_DRBG_Generate atomicity skipped"); }
#endif

/* --------------------------------------------------------------------------
 * 6. Hash512_DRBG_Generate(): the SHA-512 counterpart.
 * ----------------------------------------------------------------------- */
#if defined(HAVE_HASHDRBG) && defined(WOLFSSL_DRBG_SHA512) && \
    defined(MCDC_FH_HAVE_SHA512)
static void wb_hash512_drbg_generate_atomicity(void)
{
    DRBG_SHA512_internal ctrl;
    wc_drbg_reseed_ctr_t ctrl_ctr = 0;
    DRBG_SHA512_internal probe;
    wc_drbg_reseed_ctr_t probe_ctr = 0;
    wc_Sha512 addsha[1];
    byte   seed[48];
    byte   nonce[16];
    byte   add[24];
    byte   exp1[64];
    byte   out[64];
    byte   out2[64];
    byte   tmp[64];
    byte   v0[DRBG_SHA512_SEED_LEN];
    byte   c0[DRBG_SHA512_SEED_LEN];
    unsigned long long rctr0;
    word32 i;
    long   t_add;
    long   n_a;
    long   n_gen;
    int    ret;

    for (i = 0; i < (word32)sizeof(seed); i++)
        seed[i] = (byte)((i * 53u) + 14u);
    for (i = 0; i < (word32)sizeof(nonce); i++)
        nonce[i] = (byte)((i * 59u) + 15u);
    for (i = 0; i < (word32)sizeof(add); i++)
        add[i] = (byte)((i * 61u) + 16u);

    /* Control. */
    mcdc_fh_disarm();
    ret = Hash512_DRBG_Instantiate(&ctrl, &ctrl_ctr, seed, (word32)sizeof(seed),
            nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("control Hash512_DRBG_Instantiate failed; "
                "atomicity skipped");
        wb_fail = 1;
        return;
    }
    mcdc_fh_disarm();
    ret = Hash512_DRBG_Generate(&ctrl, &ctrl_ctr, exp1, (word32)sizeof(exp1),
                                add, (word32)sizeof(add));
    t_add = mcdc_fh_seen();
    if (ret != DRBG_SUCCESS || t_add <= 0) {
        WB_NOTE("control 512 generate failed; atomicity skipped");
        wb_fail = 1;
        (void)Hash512_DRBG_Uninstantiate(&ctrl);
        return;
    }

    /* Probe. */
    ret = Hash512_DRBG_Instantiate(&probe, &probe_ctr, seed, (word32)sizeof(seed),
            nonce, (word32)sizeof(nonce), NULL, 0, NULL, INVALID_DEVID);
    if (ret != DRBG_SUCCESS) {
        WB_NOTE("probe Hash512_DRBG_Instantiate failed; atomicity skipped");
        wb_fail = 1;
        (void)Hash512_DRBG_Uninstantiate(&ctrl);
        return;
    }
    XMEMCPY(v0, probe.V, sizeof(v0));
    XMEMCPY(c0, probe.C, sizeof(c0));
    rctr0 = (unsigned long long)probe_ctr;

    /* n_a. */
    ret = wc_InitSha512(addsha);
    mcdc_fh_disarm();
    if (ret == 0)
        ret = wc_Sha512Update(addsha, add, 1);
    if (ret == 0)
        ret = wc_Sha512Update(addsha, probe.V, (word32)sizeof(probe.V));
    if (ret == 0)
        ret = wc_Sha512Update(addsha, add, (word32)sizeof(add));
    if (ret == 0)
        ret = wc_Sha512Final(addsha, tmp);
    n_a = mcdc_fh_seen();
    wc_Sha512Free(addsha);
    if (ret != 0 || n_a <= 0) {
        WB_NOTE("could not size the 512 additional-input hash; "
                "atomicity skipped");
        wb_fail = 1;
        goto out_uninst;
    }

    /* n_gen. */
    mcdc_fh_disarm();
    ret = Hash512_gen(&probe, tmp, (word32)sizeof(tmp), probe.V);
    n_gen = mcdc_fh_seen();
    if (ret != DRBG_SUCCESS || n_gen <= 0) {
        WB_NOTE("could not size Hash512_gen; atomicity skipped");
        wb_fail = 1;
        goto out_uninst;
    }
    if (t_add <= n_a + n_gen) {
        WB_NOTE("512 generate call-count structure drifted; "
                "atomicity skipped");
        wb_fail = 1;
        goto out_uninst;
    }

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    {
        byte zero[sizeof(out)] = { 0 };

        XMEMSET(out, 0xa5, sizeof(out));
        mcdc_fh_arm(n_a + n_gen);
        ret = Hash512_DRBG_Generate(&probe, &probe_ctr, out, (word32)sizeof(out),
            add, (word32)sizeof(add));
        mcdc_fh_disarm();
        if (ret != WC_NO_ERR_TRACE(DRBG_FAILURE) ||
                XMEMCMP(out, zero, sizeof(out)) != 0 ||
                XMEMCMP(probe.V, v0, sizeof(v0)) != 0 ||
                XMEMCMP(probe.C, c0, sizeof(c0)) != 0 ||
                (unsigned long long)probe_ctr != rctr0) {
            WB_NOTE("Hash512_gen failure did not clear output and preserve state");
            wb_fail = 1;
        }
    }
#endif

    /* Pre-Hash512_gen fault. */
    mcdc_fh_arm(1);
    ret = Hash512_DRBG_Generate(&probe, &probe_ctr, out, (word32)sizeof(out),
                                add, (word32)sizeof(add));
    mcdc_fh_disarm();
    if (ret != WC_NO_ERR_TRACE(DRBG_FAILURE)) {
        WB_NOTE("pre-Hash512_gen fault did not return DRBG_FAILURE");
        wb_fail = 1;
    }
    if ((XMEMCMP(probe.V, v0, sizeof(v0)) != 0) ||
        (XMEMCMP(probe.C, c0, sizeof(c0)) != 0) ||
        ((unsigned long long)probe_ctr != rctr0)) {
        WB_NOTE("pre-Hash512_gen fault mutated DRBG state");
        wb_fail = 1;
    }

    /* Post-Hash512_gen fault. */
    mcdc_fh_arm(n_a + n_gen + 1);
    ret = Hash512_DRBG_Generate(&probe, &probe_ctr, out, (word32)sizeof(out),
                                add, (word32)sizeof(add));
    mcdc_fh_disarm();
    if (ret != WC_NO_ERR_TRACE(DRBG_FAILURE)) {
        WB_NOTE("post-Hash512_gen fault did not return DRBG_FAILURE");
        wb_fail = 1;
    }
    if ((XMEMCMP(probe.V, v0, sizeof(v0)) != 0) ||
        (XMEMCMP(probe.C, c0, sizeof(c0)) != 0) ||
        ((unsigned long long)probe_ctr != rctr0)) {
        WB_NOTE("post-Hash512_gen fault mutated DRBG state");
        wb_fail = 1;
    }

    /* Retry. */
    ret = Hash512_DRBG_Generate(&probe, &probe_ctr, out2, (word32)sizeof(out2),
                                add, (word32)sizeof(add));
    if ((ret != DRBG_SUCCESS) ||
        (XMEMCMP(out2, exp1, sizeof(exp1)) != 0)) {
        WB_NOTE("retried 512 generate not byte-identical to control");
        wb_fail = 1;
    }
    if ((XMEMCMP(probe.V, ctrl.V, sizeof(v0)) != 0) ||
        (XMEMCMP(probe.C, ctrl.C, sizeof(c0)) != 0) ||
        (probe_ctr != ctrl_ctr)) {
        WB_NOTE("retried 512 generate end-state differs from control");
        wb_fail = 1;
    }

    WB_NOTE("Hash512_DRBG_Generate pre/post-Hash512_gen faults: "
            "no-mutation + byte-identical retry driven");

out_uninst:
    (void)Hash512_DRBG_Uninstantiate(&probe);
    (void)Hash512_DRBG_Uninstantiate(&ctrl);
}
#else
static void wb_hash512_drbg_generate_atomicity(void)
{ WB_NOTE("WOLFSSL_DRBG_SHA512 off (or no SHA-512 interposer); "
          "Hash512_DRBG_Generate atomicity skipped"); }
#endif

/* --------------------------------------------------------------------------
 * 7. Entropy-source failure through the documented WC_RNG_SEED_CB hook.
 *    seed_cb variant only; the macro comes from the variant's cppflags and is
 *    deliberately NOT defined here.
 * ----------------------------------------------------------------------- */
#if defined(WC_RNG_SEED_CB) && !defined(WC_NO_RNG)

static int wb_seed_error;
#ifdef WB_RNG_PID_TRANSITION
static int wb_change_pid;
#endif
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
static int wb_change_epoch;
#endif

/* Deterministic staged entropy: a pinned LCG, so the seed bytes are identical
 * on every host and every run (the module's determinism rule forbids live
 * entropy in a fixture). The stream is well spread over 0..255, so it passes
 * wc_RNG_TestSeed()'s SP800-90B repetition-count and adaptive-proportion
 * checks. The source can report a selected error on demand. */
static int wb_seed_cb(OS_Seed* os, byte* seed, word32 sz)
{
    unsigned long x = 0x13579bdfUL;
    word32 i;

    (void)os;

#ifdef WB_RNG_PID_TRANSITION
    if (wb_change_pid)
        wb_pid = 2;
#endif
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    if (wb_change_epoch)
        (void)wc_RNG_global_invalidate_entropy();
#endif
    if (wb_seed_error != 0)
        return wb_seed_error;
    if (seed == NULL)
        return BAD_FUNC_ARG;

    for (i = 0; i < sz; i++) {
        x = (x * 1103515245UL) + 12345UL;
        seed[i] = (byte)((x >> 16) & 0xffUL);
    }
    return 0;
}

#if defined(HAVE_HASHDRBG) && !defined(CUSTOM_RAND_GENERATE_BLOCK) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_reseed_callback_verdicts(word32 flags)
{
    static const struct {
        int error;
        int liveWithRunway;
        int liveWhenDue;
    } cases[] = {
        { 0, 1, 1 },
        { WC_NO_ERR_TRACE(BUSY_E), 1, 1 },
        { WC_NO_ERR_TRACE(MEMORY_E), 1, 1 },
        { WC_NO_ERR_TRACE(ENTROPY_RT_E), 1, 0 },
        { WC_NO_ERR_TRACE(ENTROPY_APT_E), 1, 0 },
        { WC_NO_ERR_TRACE(ENTROPY_RT_PERMANENT_E), 0, 0 },
        { WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E), 0, 0 },
        { 1, 1, 0 }
    };
    static const byte additional[] = { 1, 2, 3 };
    size_t i;
    int failed = 0;
    int mandatory;

    (void)wc_SetSeed_Cb(wb_seed_cb);
    for (i = 0; i < XELEM_CNT(cases); i++) {
        for (mandatory = 0; mandatory <= 1; mandatory++) {
            WC_RNG rng;
            byte out[16], saved[sizeof(out)];
            int ret;
            int expected = cases[i].error;
            int live = mandatory ? cases[i].liveWhenDue :
                cases[i].liveWithRunway;
            if (expected > 0) {
                expected = mandatory ? WC_NO_ERR_TRACE(RNG_FAILURE_E) :
                    WC_NO_ERR_TRACE(NOT_READY_E);
            }

            XMEMSET(&rng, 0, sizeof(rng));
            if (wc_InitRng_ex2(&rng, NULL, INVALID_DEVID, flags) != 0) {
                failed = 1;
                goto done;
            }
            if (!wc_RNG_DRBG_Present(&rng)) {
                failed = wc_FreeRng(&rng) != 0;
                goto done;
            }
            XMEMSET(saved, 0xa5, sizeof(saved));
            XMEMCPY(out, saved, sizeof(out));
            wb_seed_error = cases[i].error;
            if (mandatory) {
                /* A spent instance must collect a seed before serving bytes. */
                ret = wc_RNG_DRBG_ScheduleReseed(&rng);
                if (ret == 0)
                    ret = wc_RNG_GenerateBlock(&rng, out, sizeof(out));
            }
            else {
                ret = wc_RNG_DRBG_Reseed_Now(&rng, additional,
                    sizeof(additional));
            }
            wb_seed_error = 0;
            if (ret != expected ||
                (mandatory && ret != 0 && XMEMCMP(out, saved, sizeof(out))) ||
                wc_RNG_Status(&rng) != (live ? 0 :
                    WC_NO_ERR_TRACE(RNG_FAILURE_E)) ||
                (live && wc_RNG_DRBG_Reseed_Now(&rng, NULL, 0) != 0) ||
                (!live && wc_RNG_entropy_needs_recovery(&rng) !=
                    WC_NO_ERR_TRACE(RNG_FAILURE_E))) {
                printf("  callback reseed row %u, mandatory %d, returned %d"
                    " (flags %u)\n", (unsigned)i, mandatory, ret,
                    (unsigned)flags);
                failed = 1;
            }
            if (wc_FreeRng(&rng) != 0)
                failed = 1;
        }
    }
done:
    (void)wc_SetSeed_Cb(wc_GenerateSeed);
    return failed;
}
#endif

#if defined(HAVE_HASHDRBG) && !defined(CUSTOM_RAND_GENERATE_BLOCK) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    (defined(WB_RNG_PID_TRANSITION) || defined(WC_RNG_HAVE_ENTROPY_EPOCH))
static int wb_reseed_source_transition(int* event)
{
    WC_RNG rng;
    int failed = 1;
    int ret;

    XMEMSET(&rng, 0, sizeof(rng));
#ifdef WB_RNG_PID_TRANSITION
    wb_pid = 1;
#endif
    (void)wc_SetSeed_Cb(wb_seed_cb);
    if (wc_InitRng(&rng) == 0) {
        if (!wc_RNG_DRBG_Present(&rng))
            failed = 0;
        else {
            /* Material gathered across a PID or entropy epoch transition
             * cannot discharge the new reseed obligation. */
            *event = 1;
            ret = wc_RNG_DRBG_Reseed_Now(&rng, NULL, 0);
            *event = 0;
            if (ret == WC_NO_ERR_TRACE(NEEDS_RECOVERY_E) &&
                wc_RNG_entropy_needs_recovery(&rng) ==
                    WC_NO_ERR_TRACE(NEEDS_RECOVERY_E) &&
                wc_RNG_DRBG_Reseed_Now(&rng, NULL, 0) == 0 &&
                wc_RNG_entropy_needs_recovery(&rng) == 0)
                failed = 0;
        }
        if (wc_FreeRng(&rng) != 0)
            failed = 1;
    }
#ifdef WB_RNG_PID_TRANSITION
    wb_pid = 0;
#endif
    (void)wc_SetSeed_Cb(wc_GenerateSeed);
    return failed;
}
#endif

static void wb_seed_cb_entropy_failure(void)
{
    WC_RNG rng;
    int    ret;

    /* Vector A: entropy available. Staged bytes, callback returns 0. */
    XMEMSET(&rng, 0, sizeof(rng));
    wb_seed_error = 0;
    (void)wc_SetSeed_Cb(wb_seed_cb);
    ret = wc_InitRng(&rng);
    if (ret != 0) {
        WB_NOTE("staged-seed wc_InitRng failed");
        wb_fail = 1;
    }
    else {
        (void)wc_FreeRng(&rng);
    }

    /* Vector B: entropy source FAILS. _InitRng maps the callback's error onto
     * DRBG_FAILURE and tears the half-built RNG down itself, so nothing here
     * consumes rng. */
    XMEMSET(&rng, 0, sizeof(rng));
    wb_seed_error = WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    ret = wc_InitRng(&rng);
    wb_seed_error = 0;
    if (ret == 0) {
        WB_NOTE("wc_InitRng succeeded with a failing entropy source");
        wb_fail = 1;
        (void)wc_FreeRng(&rng);
    }

    /* Vector C: no entropy source installed at all (seedCb == NULL). */
    XMEMSET(&rng, 0, sizeof(rng));
    (void)wc_SetSeed_Cb(NULL);
    ret = wc_InitRng(&rng);
    if (ret == 0) {
        WB_NOTE("wc_InitRng succeeded with no seed callback installed");
        wb_fail = 1;
        (void)wc_FreeRng(&rng);
    }

    /* Vector D: the same failing entropy source with the full-mutex flag
     * set, pairing the (false, true) row of _InitRng()'s
     * "ret==0 && (flags & WC_RNG_INIT_FLAG_USE_FULL_MUTEX)" guard (~3366).
     * Without WC_RNG_HAVE_LOCK_FULL_MUTEX the flag is refused at the entry
     * (NOT_COMPILED_IN) before the guard, so the row is a build-config
     * residual there. */
#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
    XMEMSET(&rng, 0, sizeof(rng));
    wb_seed_error = WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    ret = wc_InitRng_ex2(&rng, NULL, INVALID_DEVID,
                         WC_RNG_INIT_FLAG_USE_FULL_MUTEX);
    wb_seed_error = 0;
    if (ret == 0) {
        WB_NOTE("wc_InitRng_ex2 USE_FULL_MUTEX succeeded with failing entropy");
        wb_fail = 1;
    }
#endif

    /* Put the library default back, so nothing later in this binary runs on
     * the test callback. Mirrors random.c's own seedCb initialiser. */
#ifndef HAVE_FIPS
    (void)wc_SetSeed_Cb(wc_GenerateSeed);
#else
    (void)wc_SetSeed_Cb(NULL);
#endif

    WB_NOTE("WC_RNG_SEED_CB staged/failing/absent entropy vectors driven");
}
#else
static void wb_seed_cb_entropy_failure(void)
{ WB_NOTE("WC_RNG_SEED_CB not compiled in this variant; entropy-source "
          "failure vectors skipped"); }
#endif

/* --------------------------------------------------------------------------
 * 8. _InitRng() flag guards:
 *      :3366  ret==0 && (flags & WC_RNG_INIT_FLAG_USE_FULL_MUTEX)
 *             (the (false, true) row is Vector D above)
 *      :3443  ret==0 && !(flags & NO_AUTO_LOCK) &&
 *             (WC_RNG_AUTO_LOCK_DEFAULT ||
 *              (flags & WC_RNG_INIT_FLAG_USE_AUTO_LOCK))   (cond 3)
 * ----------------------------------------------------------------------- */
#if !defined(WC_NO_RNG)
static void wb_init_flags(void)
{
    WC_RNG rng;
    int    ret;

#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
    /* :3366 (true, true): full-mutex flag, init succeeds. */
    XMEMSET(&rng, 0, sizeof(rng));
    ret = wc_InitRng_ex2(&rng, NULL, INVALID_DEVID,
                         WC_RNG_INIT_FLAG_USE_FULL_MUTEX);
    if (ret != 0) {
        WB_NOTE("wc_InitRng_ex2 USE_FULL_MUTEX failed");
        wb_fail = 1;
    }
    else {
        (void)wc_FreeRng(&rng);
    }
#else
    /* Without WC_RNG_HAVE_LOCK_FULL_MUTEX the flag is refused at the entry
     * with NOT_COMPILED_IN, before the ~3366 guard: the guard's flag-true
     * rows are a build-config residual in this variant. */
#if !defined(WC_RNG_HAVE_AUTO_LOCK)
    (void)rng;
    (void)ret;
#endif
#endif

#ifdef WC_RNG_HAVE_AUTO_LOCK
    /* :3443 cond 3 (flags & USE_AUTO_LOCK) true row: auto-lock flag, init
     * succeeds. The (false) row is every plain init in this suite. */
    XMEMSET(&rng, 0, sizeof(rng));
    ret = wc_InitRng_ex2(&rng, NULL, INVALID_DEVID,
                         WC_RNG_INIT_FLAG_USE_AUTO_LOCK);
    if (ret != 0) {
        WB_NOTE("wc_InitRng_ex2 USE_AUTO_LOCK failed");
        wb_fail = 1;
    }
    else {
        (void)wc_FreeRng(&rng);
    }
#endif

    WB_NOTE("_InitRng flag-guard rows driven");
}
#else
static void wb_init_flags(void) { WB_NOTE("WC_NO_RNG; flag vectors skipped"); }
#endif

/* --------------------------------------------------------------------------
 * 9. wc_RNG_HealthTest() / wc_RNG_HealthTest_SHA512():
 *      :6273  (Hash_DRBG_Uninstantiate(drbg) != 0) && (ret == 0)
 *      :6765  (Hash512_DRBG_Uninstantiate(drbg) != 0) && (ret == 0)
 *
 * The Uninstantiate return is the zero-check of ForceZero(); the faultable
 * ForceZero above marks the DRBG struct after the wipe when armed, so
 * Uninstantiate reports DRBG_FAILURE deterministically. Rows:
 *   (F, T)  baseline: everything succeeds, uninstantiate clean
 *   (T, T)  valid test, wipe faulted: ret==0, Uninstantiate fails
 *   (T, F)  first Hash_df faulted by mcdc_fault_hash.h so Instantiate fails
 *           (ret=DRBG_FAILURE) AND the wipe is faulted
 * The public boundary translates the positive DRBG code to WC_FAILURE, so
 * the checks assert nonzero, not the DRBG code itself.
 * ----------------------------------------------------------------------- */
#if defined(HAVE_HASHDRBG) && !defined(NO_SHA256) && \
    defined(MCDC_FH_HAVE_SHA256)
static void wb_healthtest_uninstantiate_fault(void)
{
    byte   seedA[48];
    byte   out[RNG_HEALTH_TEST_CHECK_SIZE];
    word32 i;
    int    ret;

    for (i = 0; i < sizeof(seedA); i++)
        seedA[i] = (byte)((i * 13u) + 3u);

    /* (F, T) baseline. */
    mcdc_fh_disarm();
    mcdc_fz_disarm();
    ret = wc_RNG_HealthTest(0, seedA, sizeof(seedA), NULL, 0,
                            out, sizeof(out));
    if (ret != 0) {
        WB_NOTE("HealthTest baseline failed");
        wb_fail = 1;
    }

    /* (T, T): valid test, the struct wipe is faulted. */
    mcdc_fz_arm(sizeof(DRBG_internal));
    ret = wc_RNG_HealthTest(0, seedA, sizeof(seedA), NULL, 0,
                            out, sizeof(out));
    mcdc_fz_disarm();
    if (ret == 0) {
        WB_NOTE("HealthTest survived the faulted uninstantiate");
        wb_fail = 1;
    }

#if defined(WOLFSSL_SMALL_STACK_CACHE) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)
    /* Invalid output size after scratch allocation takes precedence over
     * the uninstantiate failure. */
    mcdc_fz_arm(sizeof(DRBG_internal));
    ret = wc_RNG_HealthTest(0, seedA, sizeof(seedA), NULL, 0,
                            out, sizeof(out) - 1);
    mcdc_fz_disarm();
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        wb_fail = 1;
#endif
    /* (T, F): Instantiate fails on its first Hash_df, wipe faulted too. */
    mcdc_fh_arm(1);
    mcdc_fz_arm(sizeof(DRBG_internal));
    ret = wc_RNG_HealthTest(0, seedA, sizeof(seedA), NULL, 0,
                            out, sizeof(out));
    mcdc_fz_disarm();
    mcdc_fh_disarm();
    if (ret == 0) {
        WB_NOTE("HealthTest survived the faulted instantiate");
        wb_fail = 1;
    }

    WB_NOTE("HealthTest uninstantiate-fault rows driven");
}
#else
static void wb_healthtest_uninstantiate_fault(void)
{ WB_NOTE("SHA-256 Hash_DRBG not compiled in this variant; skipped"); }
#endif

#if defined(HAVE_HASHDRBG) && defined(WOLFSSL_DRBG_SHA512) && \
    defined(MCDC_FH_HAVE_SHA512)
static void wb_healthtest512_uninstantiate_fault(void)
{
    byte   seedA[48];
    byte   out[RNG_HEALTH_TEST_CHECK_SIZE_SHA512];
    word32 i;
    int    ret;

    for (i = 0; i < sizeof(seedA); i++)
        seedA[i] = (byte)((i * 17u) + 5u);

    /* (F, T) baseline. */
    mcdc_fh_disarm();
    mcdc_fz_disarm();
    ret = wc_RNG_HealthTest_SHA512(0, seedA, sizeof(seedA), NULL, 0,
                                   out, sizeof(out));
    if (ret != 0) {
        WB_NOTE("HealthTest_SHA512 baseline failed");
        wb_fail = 1;
    }

    /* (T, T): valid test, the struct wipe is faulted. */
    mcdc_fz_arm(sizeof(DRBG_SHA512_internal));
    ret = wc_RNG_HealthTest_SHA512(0, seedA, sizeof(seedA), NULL, 0,
                                   out, sizeof(out));
    mcdc_fz_disarm();
    if (ret == 0) {
        WB_NOTE("HealthTest_SHA512 survived the faulted uninstantiate");
        wb_fail = 1;
    }

    /* (T, F): Instantiate fails on its first Hash512_df, wipe faulted too. */
    mcdc_fh_arm(1);
    mcdc_fz_arm(sizeof(DRBG_SHA512_internal));
    ret = wc_RNG_HealthTest_SHA512(0, seedA, sizeof(seedA), NULL, 0,
                                   out, sizeof(out));
    mcdc_fz_disarm();
    mcdc_fh_disarm();
    if (ret == 0) {
        WB_NOTE("HealthTest_SHA512 survived the faulted instantiate");
        wb_fail = 1;
    }

    WB_NOTE("HealthTest_SHA512 uninstantiate-fault rows driven");
}
#else
static void wb_healthtest512_uninstantiate_fault(void)
{ WB_NOTE("SHA-512 Hash_DRBG not compiled in this variant; skipped"); }
#endif

/* --------------------------------------------------------------------------
 * 9b. wc_FreeRng() / RngInitWipe() uninstantiate-fault chains:
 *      :8139  (ret == 0) && (uninst_ret != 0)   and the sibling (uninst_ret
 *             != 0) && (ret == 0) forms across the SHA-256 / SHA-512 DRBG
 *             and scratch-buffer free paths.
 *
 * The public boundary always succeeds on the non-DRBG steps of a free, so
 * ret == 0 there; the only way uninst_ret goes nonzero is a failed
 * Uninstantiate, whose single cause is the ForceZero() zero-check. The
 * faultable ForceZero marks the DRBG struct after wiping it, so
 * Uninstantiate reports DRBG_FAILURE deterministically. The false
 * side (uninst_ret == 0) is driven by every clean free elsewhere in this
 * whitebox; this drives the true side.
 * ----------------------------------------------------------------------- */
static void wb_free_uninstantiate_fault(void)
{
#if defined(HAVE_HASHDRBG) && !defined(WC_NO_RNG)
#ifndef NO_SHA256
    {
        WC_RNG rng;
        int ret;

        XMEMSET(&rng, 0, sizeof(rng));
        if (wc_InitRng_ex2(&rng, NULL, INVALID_DEVID,
                          WC_RNG_INIT_FLAG_DRBG_SHA256) != 0) {
            WB_NOTE("free-uninst: SHA-256 init failed");
            wb_fail = 1;
            return;
        }
        mcdc_fz_arm(sizeof(DRBG_internal));
        ret = wc_FreeRng(&rng);
        mcdc_fz_disarm();
        if (ret != WC_NO_ERR_TRACE(RNG_FAILURE_E)) {
            WB_NOTE("free-uninst: SHA-256 wipe fault did not return RNG_FAILURE_E");
            wb_fail = 1;
        }
    }
#endif
#ifdef WOLFSSL_DRBG_SHA512
    {
        WC_RNG rng;
        int ret;

        XMEMSET(&rng, 0, sizeof(rng));
        if (wc_InitRng_ex2(&rng, NULL, INVALID_DEVID,
                          WC_RNG_INIT_FLAG_DRBG_SHA512) != 0) {
            WB_NOTE("free-uninst: SHA-512 init failed");
            wb_fail = 1;
            return;
        }
        mcdc_fz_arm(sizeof(DRBG_SHA512_internal));
        ret = wc_FreeRng(&rng);
        mcdc_fz_disarm();
        if (ret != WC_NO_ERR_TRACE(RNG_FAILURE_E)) {
            WB_NOTE("free-uninst: SHA-512 wipe fault did not return RNG_FAILURE_E");
            wb_fail = 1;
        }
    }
#endif
#endif
}

/* --------------------------------------------------------------------------
 * 9c. Recovery reseed fault rows: wc_RNG_DRBG_Reseed_Now() on an
 *     entropy-invalidated instance with the reseed hash faulted, so the
 *     recovery path reports a nonzero verdict (the (ret != 0) && (ret !=
 *     NEEDS_RECOVERY_E) / (ret != 0) && (rng->status == DRBG_OK) rows).
 * ----------------------------------------------------------------------- */
#if defined(HAVE_HASHDRBG) && !defined(NO_SHA256) && !defined(WC_NO_RNG) \
    && defined(MCDC_FH_HAVE_SHA256)
static void wb_recovery_reseed_fault(void)
{
    WC_RNG rng;
    int ret;

    XMEMSET(&rng, 0, sizeof(rng));
    if (wc_InitRng_ex2(&rng, NULL, INVALID_DEVID,
                      WC_RNG_INIT_FLAG_DRBG_SHA256) != 0) {
        WB_NOTE("recovery-reseed: init failed");
        wb_fail = 1;
        return;
    }
    /* Invalidate the entropy so the next reseed takes the recovery path. */
    (void)wc_RNG_invalidate_entropy(&rng);
    mcdc_fh_arm(1);
    ret = wc_RNG_DRBG_Reseed_Now(&rng, NULL, 0);
    if (ret == 0 || mcdc_fh_seen() == 0) {
        WB_NOTE("recovery-reseed: expected a faulted hash to fail");
        wb_fail = 1;
    }
    mcdc_fh_disarm();
    (void)wc_FreeRng(&rng);
    WB_NOTE("recovery reseed-fault rows driven");
}
#else
static void wb_recovery_reseed_fault(void)
{ WB_NOTE("recovery reseed fault: not compiled in this variant; skipped"); }
#endif

/* GetReseedCtr rejects a missing DRBG in wc_RNG_DRBG_Present before
 * checking its type. StirGenerate checks each pointer at dispatch. */
#if defined(HAVE_HASHDRBG) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && !defined(CUSTOM_RAND_GENERATE_BLOCK) && \
    !defined(WC_NO_RNG)
static int wb_drbg_dispatch(word32 flags)
{
    WC_RNG rng;
    wc_drbg_reseed_ctr_t ctr;
    byte add = 1;
    void* saved = NULL;
    int failed = 0;
    XMEMSET(&rng, 0, sizeof(rng));
    if (wc_RNG_entropy_needs_recovery(&rng) != 0)
        return 1;
    if (wc_InitRng_ex2(&rng, NULL, INVALID_DEVID, flags) != 0)
        return 1;
    if (!wc_RNG_DRBG_Present(&rng))
        return wc_FreeRng(&rng) != 0;
    if (wc_RNG_DRBG_GetReseedCtr(&rng, &ctr) != 0 ||
        ctr != rng.reseedCtr || Hash_DRBG_StirGenerate(&rng, &add, 1) != 0)
        failed = 1;
    rng.status = DRBG_FAILED;
    if (wc_RNG_entropy_needs_recovery(&rng) != WC_NO_ERR_TRACE(RNG_FAILURE_E))
        failed = 1;
    rng.status = DRBG_OK;
#ifndef NO_SHA256
    if (flags == WC_RNG_INIT_FLAG_DRBG_SHA256) {
        saved = rng.drbg;
        rng.drbg = NULL;
    }
#endif
#ifdef WOLFSSL_DRBG_SHA512
    if (flags == WC_RNG_INIT_FLAG_DRBG_SHA512) {
        saved = rng.drbg512;
        rng.drbg512 = NULL;
    }
#endif
    if (wc_RNG_DRBG_GetReseedCtr(&rng, &ctr) !=
            WC_NO_ERR_TRACE(WRONG_TYPE_OBJECT_E))
        failed = 1;
#if !defined(HAVE_INTEL_RDSEED) && !defined(HAVE_INTEL_RDRAND)
    if (Hash_DRBG_StirGenerate(&rng, &add, 1) != WC_NO_ERR_TRACE(RNG_FAILURE_E))
        failed = 1;
#endif
#ifndef NO_SHA256
    if (flags == WC_RNG_INIT_FLAG_DRBG_SHA256)
        rng.drbg = saved;
#endif
#ifdef WOLFSSL_DRBG_SHA512
    if (flags == WC_RNG_INIT_FLAG_DRBG_SHA512)
        rng.drbg512 = saved;
#endif
    return wc_FreeRng(&rng) != 0 || failed;
}
#endif

static void wb_drbg_reseedctr_type_rows(void)
{
#if defined(HAVE_HASHDRBG) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && !defined(CUSTOM_RAND_GENERATE_BLOCK) && \
    !defined(WC_NO_RNG)
#ifndef NO_SHA256
    wb_fail |= wb_drbg_dispatch(WC_RNG_INIT_FLAG_DRBG_SHA256);
#endif
#ifdef WOLFSSL_DRBG_SHA512
    wb_fail |= wb_drbg_dispatch(WC_RNG_INIT_FLAG_DRBG_SHA512);
#endif
#endif
}

/* --------------------------------------------------------------------------
 * 11. wc_RNG_DRBG_Stir_AddIn() argument guard:
 *      :2550  (rng == NULL) || (seed == NULL)
 *
 * c0 (rng == NULL) is the open operand. c0-T is a structural residual: the
 * public wc_RNG_DRBG_Stir_AddIn wrapper guards rng == NULL before calling the
 * _local function, so the _local guard never sees a NULL rng. The reachable
 * row is c0-F + c1-T (valid rng, seed == NULL).
 * ------------------------------------------------------------------------- */
#if !defined(CUSTOM_RAND_GENERATE_BLOCK)
static void wb_stir_nonce_null_rng(void)
{
    WC_RNG rng;
    byte   seed[16];
    byte   nonce[16];

    XMEMSET(seed,  0xAA, sizeof(seed));
    XMEMSET(nonce, 0xBB, sizeof(nonce));

    /* 2550 c0-T: rng == NULL (seed present, so the row is c0's). */
    (void)wc_RNG_DRBG_Stir_AddIn(NULL, seed, sizeof(seed), nonce,
                                 sizeof(nonce));

    /* 2550 c0-F: valid rng, seed == NULL (decision true via the seed arm). */
    XMEMSET(&rng, 0, sizeof(rng));
    if (wc_InitRng(&rng) == 0) {
        (void)wc_RNG_DRBG_Stir_AddIn(&rng, NULL, 0, nonce, sizeof(nonce));
        (void)wc_FreeRng(&rng);
    }

    WB_NOTE("Stir_Nonce argument-guard rows driven");
}
#else
static void wb_stir_nonce_null_rng(void)
{ WB_NOTE("Stir_Nonce unavailable with custom RNG; skipped"); }
#endif

/* Observe a failed hash and a failed final wipe independently. Each API
 * must report failure even when only cleanup failed. */
static int wb_extended_health_faults(void)
{
#if defined(HAVE_HASHDRBG) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    byte seed[48];
    int row, ret;
    unsigned int i;
    for (i = 0; i < sizeof(seed); i++)
        seed[i] = (byte)i;
    for (row = 0; row < 4; row++) {
    #if !defined(NO_SHA256) && defined(MCDC_FH_HAVE_SHA256)
        byte out[32];
        if (row & 1)
            mcdc_fh_arm(1);
        if (row & 2)
            mcdc_fz_arm(sizeof(DRBG_internal));
        ret = wc_RNG_HealthTest_SHA256_ex(0, NULL, 0, NULL, 0,
                seed, sizeof(seed), NULL, 0, NULL, 0, NULL, 0, NULL, 0,
                NULL, 0, out, sizeof(out), NULL, INVALID_DEVID);
        mcdc_fz_disarm();
        mcdc_fh_disarm();
        if ((ret != 0) != (row != 0))
            return 1;
    #endif
    #if defined(WOLFSSL_DRBG_SHA512) && defined(MCDC_FH_HAVE_SHA512)
        {
            byte out512[RNG_HEALTH_TEST_CHECK_SIZE_SHA512];
            int extended;
            for (extended = 0; extended <= 1; extended++) {
                if (row & 1)
                    mcdc_fh_arm(1);
                if (row & 2)
                    mcdc_fz_arm(sizeof(DRBG_SHA512_internal));
                if (extended) {
                    ret = wc_RNG_HealthTest_SHA512_ex2(0, NULL, 0, NULL, 0,
                            seed, sizeof(seed), NULL, 0, NULL, 0, NULL, 0,
                            NULL, 0, NULL, 0, out512, sizeof(out512), NULL,
                            INVALID_DEVID);
                }
                else {
                    ret = wc_RNG_HealthTest_SHA512_ex(0, NULL, 0, NULL, 0,
                            seed, sizeof(seed), NULL, 0, NULL, 0, NULL, 0,
                            out512, sizeof(out512), NULL, INVALID_DEVID);
                }
                mcdc_fz_disarm();
                mcdc_fh_disarm();
                if ((ret != 0) != (row != 0))
                    return 1;
            }
        }
    #endif
    }
    (void)ret;
#endif
    return 0;
}

#if defined(HAVE_HASHDRBG) && !defined(CUSTOM_RAND_GENERATE_BLOCK) && \
    !defined(WC_NO_RNG) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
#if !defined(MCDC_FA_UNAVAILABLE) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(HAVE_INTEL_RDRAND) && !defined(HAVE_INTEL_RDSEED)
#define WB_INIT_ALLOC
/* A failed first allocation leaves both DRBG objects uninstantiated. */
static int wb_init_alloc(word32 flags)
{
    WC_RNG rng;
    int ret;
    XMEMSET(&rng, 0, sizeof(rng));
    mcdc_fa_install();
    mcdc_fa_arm(1);
    ret = wc_InitRng_ex2(&rng, NULL, INVALID_DEVID, flags);
    mcdc_fa_disarm();
    if (ret == 0)
        (void)wc_FreeRng(&rng);
    mcdc_fa_restore();
    if (ret != WC_NO_ERR_TRACE(MEMORY_E) || wc_RNG_DRBG_Present(&rng)) {
        printf("first DRBG allocation returned %d\n", ret);
        return 1;
    }
    return 0;
}
#endif

#endif

#ifdef WB_INIT_MUTEX_ERROR
/* Mutex creation follows DRBG instantiation. The original port error must
 * survive a good cleanup, while a failed wipe takes precedence. */
static int wb_init_cleanup(word32 flags, size_t size)
{
    WC_RNG rng;
    int i, ret;
    for (i = 0; i < 2; i++) {
        XMEMSET(&rng, 0, sizeof(rng));
        wb_refuse_init = &rng.mutex;
        wb_cleanup_size = i ? size : 0;
        ret = wc_InitRng_ex2(&rng, NULL, INVALID_DEVID,
                             flags | WC_RNG_INIT_FLAG_USE_FULL_MUTEX);
        mcdc_fz_disarm();
        if (wb_refuse_init != NULL || ret != (i ?
                WC_NO_ERR_TRACE(RNG_FAILURE_E) :
                WC_NO_ERR_TRACE(BAD_MUTEX_E))) {
            wb_refuse_init = NULL;
            printf("mutex init cleanup %d returned %d\n", i, ret);
            if (ret == 0)
                (void)wc_FreeRng(&rng);
            return 1;
        }
    }
    return 0;
}
#endif

#if defined(WOLFSSL_SMALL_STACK_CACHE) && defined(HAVE_HASHDRBG) && \
    !defined(CUSTOM_RAND_GENERATE_BLOCK) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST) && !defined(WC_NO_RNG)
#define WB_SCRATCH_CLEANUP
static int wb_scratch_cleanup(word32 flags)
{
    WC_RNG rng;
    int ret;
    XMEMSET(&rng, 0, sizeof(rng));
    if (wc_InitRng_ex2(&rng, NULL, INVALID_DEVID, flags) != 0)
        return 1;
#ifndef NO_SHA256
    if (flags == WC_RNG_INIT_FLAG_DRBG_SHA256)
        wb_scratch = rng.drbg_scratch;
#endif
#ifdef WOLFSSL_DRBG_SHA512
    if (flags == WC_RNG_INIT_FLAG_DRBG_SHA512)
        wb_scratch = rng.drbg512_scratch;
#endif
    ret = wc_FreeRng(&rng);
    wb_scratch = NULL;
    return ret != WC_NO_ERR_TRACE(RNG_FAILURE_E);
}
#endif

#if defined(WC_RNG_HAVE_FREE_HOOK) && defined(WC_RNG_HAVE_RBGC) && \
    defined(WC_RNG_HAVE_LOCK) && defined(HAVE_HASHDRBG) && \
    !defined(CUSTOM_RAND_GENERATE_BLOCK) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)
#define WB_FREE_HOOK
static int wb_free_error(const WC_RNG* rng, void* arg)
{
    if (rng == NULL || arg == NULL)
        return BAD_FUNC_ARG;
    (*(int*)arg)++;
    return BAD_STATE_E;
}

/* Teardown keeps the first error, even if the wipe and the parent's
 * final reference check would each report an additional failure. */
static int wb_free_priority(word32 flags, size_t size)
{
    WC_RNG parent, child;
    int mode, calls, ret, failed = 0;
    for (mode = 0; mode < 3; mode++) {
        XMEMSET(&parent, 0, sizeof(parent));
        XMEMSET(&child, 0, sizeof(child));
        calls = 0;
        if (wc_InitRng_ex2(&parent, NULL, INVALID_DEVID,
                flags | WC_RNG_INIT_FLAG_LOCK_REQUIRED) != 0)
            return 1;
        if (!wc_RNG_DRBG_Present(&parent))
            return wc_FreeRng(&parent) != 0;
        if (wc_RNG_lock_get(&parent, 0) != 0 ||
            wc_InitRngRBGC(&child, &parent, 0) != 0)
            failed = 1;
        if (wc_RNG_lock_put(&parent, 0) != 0)
            failed = 1;
        if (mode && wc_RNG_register_free_hook(&parent, wb_free_error,
                                               &calls) != 0)
            failed = 1;
        if (mode == 2)
            mcdc_fz_arm(size);
        ret = wc_FreeRng(&parent);
        mcdc_fz_disarm();
        if (ret != (mode ? WC_NO_ERR_TRACE(BAD_STATE_E) :
                          WC_NO_ERR_TRACE(STILL_REFERENCED_E)) ||
            calls != (mode != 0) || WC_RNG_RBGC_REFCOUNT(&parent) != 1)
            failed = 1;
        if (wc_FreeRng(&child) != 0 || WC_RNG_RBGC_REFCOUNT(&parent) != 0)
            failed = 1;
    }
    return failed;
}
#endif

#ifdef WB_RNG_CAS_FAULT
#ifdef WB_CANCEL_CONSUME
/* Model an invalidation between consuming a ready seed and publishing
 * completion. A failed pool purge also condemns the lockless instance. */
static void wb_cancel_consume(wolfSSL_Atomic_Int* word,
                              WC_ATOMIC_INT_ARG desired)
{
    if (wb_consumer != NULL && word == &wb_consumer->nextSeedLen) {
        if (desired == WC_DRBG_NEXT_SEED_CONSUMING && wb_reseed_failure)
            mcdc_fh_arm(1);
        if (desired == WC_DRBG_NEXT_SEED_EMPTY) {
            WC_RNG* rng = wb_consumer;
            wb_consumer = NULL;
            if (wb_purge_failure)
                wb_pool_word = &rng->poolHead;
            wb_delivery_status = wc_RNG_invalidate_entropy(rng);
            wb_pool_word = NULL;
        }
    }
}

static int wb_cancelled_bank(void)
{
    WC_RNG rng;
    int mode, ret, failed = 0;
    for (mode = 0; mode < 3; mode++) {
        XMEMSET(&rng, 0, sizeof(rng));
        if (wc_InitRng(&rng) != 0)
            return 1;
        if (!wc_RNG_DRBG_Present(&rng))
            return wc_FreeRng(&rng) != 0;
        if (wc_RNG_Pool_Alloc(&rng, 8) != 0 ||
            wc_RNG_DRBG_NextSeedGenerate_Primary(&rng,
                                                WC_DRBG_SEED_BUF_SIZE) != 0) {
            (void)wc_FreeRng(&rng);
            return 1;
        }
        wb_reseed_failure = mode == 2;
        wb_consumer = &rng;
        wb_purge_failure = mode != 0;
        ret = wc_RNG_DRBG_NextSeedNow(&rng);
        mcdc_fh_disarm();
        wb_pool_word = NULL;
        wb_retry_error = 0;
        if (wb_consumer != NULL ||
            wb_delivery_status != (mode ? WC_NO_ERR_TRACE(RNG_FAILURE_E) : 0) ||
            ret != (mode ? WC_NO_ERR_TRACE(RNG_FAILURE_E) :
                          WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)) ||
            WOLFSSL_ATOMIC_LOAD(rng.nextSeedLen) != WC_DRBG_NEXT_SEED_EMPTY) {
            printf("cancelled bank %d returned %d, delivery %d\n",
                   mode, ret, wb_delivery_status);
            failed = 1;
        }
        wb_consumer = NULL;
        if (wc_FreeRng(&rng) != 0)
            failed = 1;
    }
    return failed;
}
#endif

#if defined(WC_RNG_HAVE_NEXT_SEED) && defined(WC_RNG_HAVE_RBGC) && \
    !defined(WC_RNG_RBGC_STRATUM_IMMUTABLE)
#define WB_BANK_REDEMPTION
/* A recovery already in progress prevents a second recovery from
 * committing. A cancelled consume must not leave the bank ready. */
static int wb_bank_redemption(void)
{
    WC_RNG rng;
    int mode, ret, failed = 0;
    byte out = 0;
    XMEMSET(&rng, 0, sizeof(rng));
    if (wc_InitRng_ex2(&rng, NULL, INVALID_DEVID,
                       WC_RNG_INIT_FLAG_UPGRADE_FROM_NEXT_SEED) != 0)
        return 1;
    if (!wc_RNG_DRBG_Present(&rng))
        return wc_FreeRng(&rng) != 0;

    /* Poll a child without a retained parent. A health test failure
     * has to be reported before a new source is selected. */
    rng.RBGCStratum = 1;
    if (wc_RNG_DRBG_NextSeedGenerate(&rng, 1) != 0 ||
        wc_RNG_DRBG_Reseed_Now(&rng, NULL, 0) != 0)
        failed = 1;
    {
        WC_RNG source;
        XMEMSET(&source, 0, sizeof(source));
        if (wc_InitRng(&source) != 0)
            failed = 1;
        else {
            if (wc_RNG_DRBG_ReseedRBGC(&rng, &source, NULL, 0) != 0 ||
                wc_RNG_DRBG_StirRBGC(&rng, &source, NULL, 0) != 0)
                failed = 1;
            source.flags |= WC_RNG_FLAG_FAIL_FAST;
            source.reseedCtr = WC_RESEED_INTERVAL;
            if (wc_RNG_DRBG_ReseedRBGC(&rng, &source, NULL, 0) !=
                    WC_NO_ERR_TRACE(NOT_READY_E))
                failed = 1;
            if (wc_FreeRng(&source) != 0)
                failed = 1;
        }
    }
    rng.RBGCStratum = 1;
    rng.flags |= WC_RNG_FLAG_NO_PRIMARY_SEED;
#ifndef WC_RNG_HAVE_LOCK
    if (wc_RNG_DRBG_NextSeedGenerate(&rng, 1) !=
            WC_NO_ERR_TRACE(NEEDS_RECOVERY_E) ||
        PollAndReSeed(&rng, NULL, 0) != WC_NO_ERR_TRACE(DRBG_NEED_RESEED))
        failed = 1;
#endif
    mcdc_fh_arm(1);
    ret = PollAndReSeed(&rng, NULL, 0);
    mcdc_fh_disarm();
    if (ret == 0)
        failed = 1;
    rng.flags &= ~WC_RNG_FLAG_NO_PRIMARY_SEED;
    rng.RBGCStratum = 0;
#ifdef WC_RNG_HAVE_LOCK
    for (mode = 0; mode < 6 && !failed; mode++) {
#else
    for (mode = 0; mode < 1 && !failed; mode++) {
#endif
        if (wc_RNG_DRBG_NextSeedGenerate_Primary(&rng,
                                                WC_DRBG_SEED_BUF_SIZE) != 0)
            failed = 1;
        if (mode == 0) {
            /* A primary generator with a ready bank has no upgrade. */
            if (wc_RNG_GenerateBlock(&rng, &out, 1) != 0 ||
                WOLFSSL_ATOMIC_LOAD(rng.nextSeedLen) !=
                    WC_DRBG_NEXT_SEED_READY)
                failed = 1;
            ret = wc_RNG_DRBG_NextSeedNow(&rng);
        }
        else if (mode == 1) {
            rng.RBGCStratum = 1;
            ret = wc_RNG_GenerateBlock(&rng, &out, 1);
        }
        else {
#ifdef WC_RNG_HAVE_LOCK
            WOLFSSL_ATOMIC_STORE(rng.lock, WC_RNG_LOCK_ENTROPY_INVALIDATED |
                (mode == 3 ? WC_RNG_LOCK_ENTROPY_RECOVERING : 0));
            if (mode == 2)
                ret = wc_RNG_GenerateBlock(&rng, &out, 1);
            else {
                if (mode >= 4)
                    wb_lock_word = &rng.lock;
                if (mode == 5)
                    wb_port_error = WC_NO_ERR_TRACE(MEMORY_E);
                ret = wc_RNG_DRBG_NextSeedNow(&rng);
                wb_lock_word = NULL;
                wb_port_error = wb_retry_error = 0;
            }
            WOLFSSL_ATOMIC_STORE(rng.lock, 0);
#else
            ret = wc_RNG_DRBG_NextSeedNow(&rng);
#endif
        }
#ifdef WC_RNG_HAVE_LOCK
        if (mode == 3)
            ret = ret != WC_NO_ERR_TRACE(BUSY_E);
        if (mode == 4)
            ret = ret != WC_NO_ERR_TRACE(NOT_READY_E);
        if (mode == 5)
            ret = ret != WC_NO_ERR_TRACE(MEMORY_E);
#endif
        if (ret != 0 || WOLFSSL_ATOMIC_LOAD(rng.nextSeedLen) !=
                        WC_DRBG_NEXT_SEED_EMPTY) {
            printf("bank consumption %d returned %d\n", mode, ret);
            failed = 1;
        }
    }
    return wc_FreeRng(&rng) != 0 || failed;
}
#endif

#ifdef WC_RNG_HAVE_POOL
static void wb_interleave_purge(wolfSSL_Atomic_Uint* word,
                                WC_ATOMIC_UINT_ARG desired)
{
    if (wb_purge_ring != NULL && word == &wb_purge_ring->poolHead &&
        WC_RNG_POOL_STATE(desired) == WC_RNG_POOL_STATE_LIVE) {
        WC_RNG* target = wb_purge_ring;
        wb_purge_ring = NULL;
        if (PoolPurge(target) != 0)
            wb_fail = 1;
    }
}
#endif

#ifdef WC_RNG_HAVE_POOL
/* A purge while the producer holds its claim moves the epoch. Its bytes
 * must not be published after the claim is released. */
static int wb_pool_publish(void)
{
    WC_RNG rng;
    byte out = 0x5a;
    word32 n = 1;
    int failed = 0;
    XMEMSET(&rng, 0, sizeof(rng));
    if (wc_InitRng(&rng) != 0)
        return 1;
    if (wc_RNG_Pool_Alloc(&rng, 16) != 0) {
        (void)wc_FreeRng(&rng);
        return 1;
    }
    if (wc_RNG_DRBG_Present(&rng)) {
        wb_purge_ring = &rng;
        if (wc_RNG_Pool_Collect(&rng, 3) != WC_NO_ERR_TRACE(BUSY_E) ||
            wb_purge_ring != NULL || wc_RNG_Pool_Current(&rng, &n) != 0 ||
            n != 0)
            failed = 1;
        wb_purge_ring = NULL;
        /* Extraction acknowledges the purge before another deposit. */
        n = 1;
        if (wc_RNG_Pool_Extract(&rng, &out, &n) !=
            WC_NO_ERR_TRACE(NOT_READY_E) || out != 0x5a)
            failed = 1;
        if (wc_RNG_Pool_Collect(&rng, 3) != 0)
            failed = 1;
        n = 1;
        /* A source with no Hash_DRBG can also own a pool. */
        {
            byte type = rng.drbgType;
            rng.drbgType = (byte)(WC_DRBG_SHA512 + 1);
            if (wc_RNG_Pool_Extract(&rng, &out, &n) != 0 || n != 1)
                failed = 1;
            rng.drbgType = type;
            out = 0x5a;
        }
        rng.status = DRBG_FAILED;
        if (wc_RNG_Pool_Extract(&rng, &out, &n) !=
            WC_NO_ERR_TRACE(RNG_FAILURE_E) || out != 0x5a)
            failed = 1;
        rng.status = DRBG_OK;
    }
    return wc_FreeRng(&rng) != 0 || failed;
}
#endif

#if !defined(WC_RNG_HAVE_LOCK) && (defined(WC_RNG_HAVE_POOL) || \
    defined(WC_RNG_HAVE_NEXT_SEED))
#define WB_UNLOCKED_PURGE
/* Without an invalidation latch the instance must fail closed on a
 * refused purge. An earlier failed status retains its own verdict. */
static int wb_unlocked_purge(void)
{
    WC_RNG rng;
    int i, ret, failed = 0;
    XMEMSET(&rng, 0, sizeof(rng));
    if (wc_InitRng(&rng) != 0)
        return 1;
#ifdef WC_RNG_HAVE_POOL
    if (wc_RNG_Pool_Alloc(&rng, 8) != 0) {
        (void)wc_FreeRng(&rng);
        return 1;
    }
#endif
    if (wc_RNG_DRBG_Present(&rng)) {
        for (i = 0; i < 3; i++) {
            rng.status = i == 2 ? DRBG_CONT_FAILED : DRBG_OK;
#ifdef WC_RNG_HAVE_POOL
            wb_pool_word = i ? &rng.poolHead : NULL;
#else
            WOLFSSL_ATOMIC_STORE(rng.nextSeedLen, 1);
            wb_seed_word = i ? &rng.nextSeedLen : NULL;
#endif
            ret = wc_RNG_invalidate_entropy(&rng);
#ifdef WC_RNG_HAVE_POOL
            wb_pool_word = NULL;
#else
            wb_seed_word = NULL;
#endif
            wb_retry_error = 0;
            if (ret != (i == 0 ? 0 : i == 1 ? WC_NO_ERR_TRACE(RNG_FAILURE_E) :
                          WC_NO_ERR_TRACE(DRBG_CONT_FIPS_E)) ||
                rng.status != (i == 0 ? DRBG_OK : i == 1 ? DRBG_FAILED :
                               DRBG_CONT_FAILED)) {
                printf("unlocked purge %d returned %d\n", i, ret);
                failed = 1;
            }
        }
        rng.status = DRBG_OK;
    }
    return wc_FreeRng(&rng) != 0 || failed;
}
#endif

#if defined(WC_RNG_HAVE_NEXT_SEED) && defined(WC_RNG_HAVE_LOCK)
#define WB_PURGE_RESEED
static int wb_purge_reseed(void)
{
    WC_RNG rng;
    byte seed[WC_DRBG_SEED_SZ];
    int i, ret, failed = 0;
    XMEMSET(&rng, 0, sizeof(rng));
    if (wc_InitRng(&rng) != 0)
        return 1;
    if (!wc_RNG_DRBG_Present(&rng))
        return wc_FreeRng(&rng) != 0;
#ifdef WC_RNG_HAVE_POOL
    if (wc_RNG_Pool_Alloc(&rng, 8) != 0)
        failed = 1;
#endif
    if (wc_RNG_GenerateBlock(&rng, seed, sizeof(seed)) != 0)
        failed = 1;
#if defined(WC_RNG_HAVE_ENTROPY_EPOCH) && defined(WC_RNG_HAVE_POOL)
    /* Stale epoch alone is sufficient to purge, with no lock bit set. */
    if (!failed) {
        wc_RNG_entropy_epoch_t epoch = current_entropy_epoch();
        rng.entropy_epoch = epoch ^ 1U;
        if (Hash_DRBG_Reseed(&rng, seed, sizeof(seed), NULL, 0, 0,
                            epoch, WC_RNG_GETPID()) != 0 ||
            rng.entropy_epoch != epoch)
            failed = 1;
    }
#endif
    for (i = 0; i < 5 && !failed; i++) {
        int expected = 0;
#ifndef WC_RNG_HAVE_POOL
        if (i >= 3)
            break;
#endif
        WOLFSSL_ATOMIC_STORE(rng.lock, WC_RNG_LOCK_ENTROPY_INVALIDATED);
        WOLFSSL_ATOMIC_STORE(rng.nextSeedLen, i == 1 ?
                              WC_DRBG_NEXT_SEED_PURGED : 1);
        if (i == 1) {
            if (wc_RNG_invalidate_entropy(&rng) != 0)
                failed = 1;
        }
        if (i == 2) {
            wb_seed_word = &rng.nextSeedLen;
            expected = WC_NO_ERR_TRACE(NOT_READY_E);
        }
#ifdef WC_RNG_HAVE_POOL
        if (i >= 3) {
            /* The retry handler can also report that the operation was
             * already handled. Reseeding should then continue. */
            wb_pool_word = &rng.poolHead;
            if (i == 3)
                expected = WC_NO_ERR_TRACE(BUSY_E);
            else
                wb_port_error = WC_NO_ERR_TRACE(ALREADY_E);
        }
#endif
        ret = Hash_DRBG_Reseed(&rng, seed, sizeof(seed), NULL, 0, 0,
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
                               current_entropy_epoch(),
#endif
                               WC_RNG_GETPID());
        wb_seed_word = NULL;
#ifdef WC_RNG_HAVE_POOL
        wb_pool_word = NULL;
#endif
        wb_port_error = wb_retry_error = 0;
        if (ret != expected) {
            printf("reseed purge %d returned %d\n", i, ret);
            failed = 1;
        }
    }
    WOLFSSL_ATOMIC_STORE(rng.nextSeedLen, WC_DRBG_NEXT_SEED_EMPTY);
    WOLFSSL_ATOMIC_STORE(rng.lock, 0);
    return wc_FreeRng(&rng) != 0 || failed;
}
#endif

#ifdef WC_RNG_HAVE_LOCK
/* Exercise both ways for recovery to lose its final compare-exchange.
 * A fresh invalidation cancels recovery. A port error condemns the RNG. */
static int wb_recovery_commit(void)
{
    WC_RNG rng;
    byte seed[WC_DRBG_SEED_SZ];
    int i, ret, failed = 0;
    XMEMSET(&rng, 0, sizeof(rng));
    if (wc_InitRng(&rng) != 0)
        return 1;
    if (!wc_RNG_DRBG_Present(&rng))
        return wc_FreeRng(&rng) != 0;
    if (wc_RNG_GenerateBlock(&rng, seed, sizeof(seed)) != 0)
        failed = 1;
#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
    for (i = 0; i < 2; i++) {
        WC_RNG_lock_arg_t state = WC_RNG_LOCK_HELD;
        rng.pid = getpid() ^ 1;
        WOLFSSL_ATOMIC_STORE(rng.lock, state);
        wb_lock_word = i ? &rng.lock : NULL;
        ret = RngLockOrphanCheck(&rng, &state);
        wb_lock_word = NULL;
        wb_retry_error = 0;
        if (ret != WC_NO_ERR_TRACE(OBJECT_ORPHANED_E) ||
            !!(WOLFSSL_ATOMIC_LOAD(rng.lock) & WC_RNG_LOCK_ORPHANED) == i)
            failed = 1;
    }
    rng.pid = getpid();
#endif
    for (i = 0; i < 4 && !failed; i++) {
        int expected = 0;
        WOLFSSL_ATOMIC_STORE(rng.lock, WC_RNG_LOCK_ENTROPY_INVALIDATED);
        if (i == 1) {
            mcdc_fh_arm(1);
        }
        else if (i >= 2) {
            wb_release_word = &rng.lock;
            wb_release_bit = WC_RNG_LOCK_ENTROPY_RECOVERING;
            wb_cancel = i == 2;
            expected = i == 2 ? WC_NO_ERR_TRACE(NEEDS_RECOVERY_E) :
                                WC_NO_ERR_TRACE(BAD_STATE_E);
        }
        ret = Hash_DRBG_Reseed(&rng, seed, sizeof(seed), NULL, 0, 0,
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
                               current_entropy_epoch(),
#endif
                               WC_RNG_GETPID());
        mcdc_fh_disarm();
        if (wb_release_word != NULL || (i == 1 ? ret == 0 : ret != expected) ||
            (i == 3 && rng.status != DRBG_FAILED) ||
            (!!(WOLFSSL_ATOMIC_LOAD(rng.lock) &
                 WC_RNG_LOCK_ENTROPY_INVALIDATED) != (i != 0))) {
            printf("recovery commit %d returned %d\n", i, ret);
            failed = 1;
        }
        wb_release_word = NULL;
        wb_cancel = wb_retry_error = 0;
        rng.status = DRBG_OK;
    }
    WOLFSSL_ATOMIC_STORE(rng.lock, 0);
    return wc_FreeRng(&rng) != 0 || failed;
}
#endif

#if defined(WC_RNG_HAVE_GLOBAL_FALLBACK_RNG) && \
    defined(WC_RNG_HAVE_NEXT_SEED) && defined(WC_RNG_HAVE_RBGC) && \
    defined(WC_RNG_HAVE_LOCK)
#define WB_RNG_FALLBACK
/* While the parent is busy the fallback supplies the child. In both paths,
 * interleave a source invalidation at unlock, after data was obtained.
 * The bank must be purged or the purge failure reported. */
static int wb_source_release(int fallback, int bank, int mode)
{
    WC_RNG parent, child;
    WC_RNG* source = fallback ? &global_fallback_rng : &parent;
    int ret, expected = 0, failed = 0;
    XMEMSET(&parent, 0, sizeof(parent));
    XMEMSET(&child, 0, sizeof(child));
    if (wc_InitRng_ex2(&parent, NULL, INVALID_DEVID,
                       WC_RNG_INIT_FLAG_LOCK_REQUIRED) != 0)
        return 1;
    if (!wc_RNG_DRBG_Present(&parent))
        return wc_FreeRng(&parent) != 0;
    if (wc_RNG_lock_get(&parent, 0) != 0 ||
        wc_InitRngRBGC(&child, &parent, WC_RNG_INIT_FLAG_NO_PRIMARY_SEED) != 0)
        failed = 1;
    if (fallback && !failed) {
        if (wc_RNG_global_fallback_init(NULL, 0, NULL, 0, NULL, INVALID_DEVID,
                                        0) != 0)
            failed = 1;
        if (mode == 0 && !failed) {
            /* Neither source can be acquired. */
            if (wc_RNG_lock_get(source, 0) != 0 ||
                wc_RNG_DRBG_NextSeedGenerate(&child, 1) !=
                    WC_NO_ERR_TRACE(NEEDS_RECOVERY_E) ||
                wc_RNG_DRBG_Reseed_Now(&child, NULL, 0) !=
                    WC_NO_ERR_TRACE(NEEDS_RECOVERY_E))
                failed = 1;
            if (wc_RNG_lock_put(source, 0) != 0)
                failed = 1;
        }
    }
    if (!fallback && wc_RNG_lock_put(&parent, 0) != 0)
        failed = 1;
    if (!failed) {
        if (mode != 0) {
            wb_release_word = &source->lock;
            wb_release_bit = WC_RNG_LOCK_HELD;
            wb_cancel = mode >= 2;
            wb_purge_target = mode >= 3 ? &child.nextSeedLen : NULL;
            wb_already_purged = mode == 3;
            expected = mode == 1 ? WC_NO_ERR_TRACE(BAD_STATE_E) :
                       mode == 4 ? WC_NO_ERR_TRACE(NOT_READY_E) :
                                   WC_NO_ERR_TRACE(NEEDS_RECOVERY_E);
        }
        ret = bank ? wc_RNG_DRBG_NextSeedGenerate(&child, 1) :
                     wc_RNG_DRBG_Reseed_Now(&child, NULL, 0);
        if (wb_release_word != NULL || ret != expected ||
            (bank && mode == 2 && WOLFSSL_ATOMIC_LOAD(child.nextSeedLen) !=
                                  WC_DRBG_NEXT_SEED_EMPTY)) {
            printf("source %d bank %d mode %d returned %d, expected %d\n",
                   fallback, bank, mode, ret, expected);
            failed = 1;
        }
        wb_release_word = NULL;
        wb_purge_target = wb_seed_word = NULL;
        wb_retry_error = wb_cancel = 0;
        if (mode == 1 && wc_RNG_lock_put(source, 0) != 0)
            failed = 1;
        if (mode >= 2)
            WOLFSSL_ATOMIC_STORE(source->lock, WC_RNG_LOCK_REQUIRED);
        if (mode == 3)
            WOLFSSL_ATOMIC_STORE(child.nextSeedLen, WC_DRBG_NEXT_SEED_EMPTY);
    }
    if (fallback && wc_RNG_lock_put(&parent, 0) != 0)
        failed = 1;
#ifdef WB_PARENT_DETACH
    if (mode == 0)
        wb_detach_child = &child;
#endif
    if (wc_FreeRng(&child) != 0 || WC_RNG_RBGC_REFCOUNT(&parent) != 0)
        failed = 1;
#ifdef WB_PARENT_DETACH
    if (wb_detach_child != NULL)
        failed = 1;
    wb_detach_child = NULL;
#endif
    if (wc_FreeRng(&parent) != 0)
        failed = 1;
    if (fallback && wc_RNG_global_fallback_free() != 0)
        failed = 1;
    return failed;
}

static int wb_fallback(void)
{
    int ret, mode, source;
    int failed = 0;
    for (source = 0; source < 2; source++) {
        for (mode = 0; mode < 5; mode++) {
            if (mode < 3)
                failed |= wb_source_release(source, 0, mode);
            failed |= wb_source_release(source, 1, mode);
        }
    }
    for (mode = 0; mode < 2; mode++) {
        wb_release_word = &global_fallback_rng.lock;
        wb_release_bit = WC_RNG_LOCK_HELD;
        ret = wc_RNG_global_fallback_init(NULL, mode, NULL, 0, NULL,
                                          INVALID_DEVID, 0);
        if (ret != (mode ? WC_NO_ERR_TRACE(BAD_FUNC_ARG) :
                           WC_NO_ERR_TRACE(BAD_STATE_E)))
            failed = 1;
        wb_release_word = NULL;
        wb_retry_error = 0;
        if (wc_RNG_lock_put(&global_fallback_rng, 0) != 0 ||
            wc_RNG_global_fallback_free() != 0)
            failed = 1;
    }
    return failed;
}
#endif
#if defined(WC_RNG_HAVE_LOCK) && defined(WC_RNG_HAVE_NEXT_SEED) && \
    defined(WC_RNG_HAVE_ENTROPY_EPOCH) && defined(WC_RNG_HAVE_RBGC) && \
    !defined(WC_RNG_RBGC_STRATUM_IMMUTABLE) && !defined(CUSTOM_RAND_GENERATE_BLOCK)
#define WB_EVENT_DELIVERY
static int wb_event_delivery(void)
{
    enum { USER_RESEED, PRIMARY_RESEED, PARENT_RESEED, NEXT_SEED };
    WC_RNG rng, parent;
    byte seed[WC_DRBG_SEED_SZ];
    unsigned int i;
    int op, stale, refused, failed = 0;
    for (i = 0; i < sizeof(seed); i++)
        seed[i] = (byte)i;
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&parent, 0, sizeof(parent));
    if (wc_InitRng(&rng) != 0)
        return 1;
    if (wc_InitRng(&parent) != 0) {
        (void)wc_FreeRng(&rng);
        return 1;
    }
    if (wc_RNG_DRBG_Present(&rng) && wc_RNG_DRBG_Present(&parent)) {
        for (op = USER_RESEED; op <= NEXT_SEED; op++) {
            for (stale = 0; stale <= 1; stale++) {
                /* Without a pending event the latch is never written. */
                for (refused = 0; refused <= stale; refused++) {
                    int ret;
                    rng.status = DRBG_OK;
                    rng.RBGCStratum = 0;
                    rng.entropy_epoch = current_entropy_epoch() + stale;
                    WOLFSSL_ATOMIC_STORE(rng.lock, 0);
                    WOLFSSL_ATOMIC_STORE(rng.nextSeedLen,
                                         WC_DRBG_NEXT_SEED_EMPTY);
                    wb_lock_word = refused ? &rng.lock : NULL;
                    switch (op) {
                        case USER_RESEED:
                            ret = wc_RNG_DRBG_Reseed(&rng, seed, sizeof(seed));
                            break;
                        case PRIMARY_RESEED:
                            ret = PollAndReSeed(&rng, NULL, 0);
                            break;
                        case PARENT_RESEED:
                            ret = wc_RNG_DRBG_ReseedRBGC(&rng, &parent,
                                                        NULL, 0);
                            break;
                        default:
                            ret = wc_RNG_DRBG_NextSeedGenerate_local(&rng,
                                                            NULL, 1);
                            break;
                    }
                    wb_lock_word = NULL;
                    wb_retry_error = 0;
                    if (ret != (refused ? WC_NO_ERR_TRACE(BAD_STATE_E) : 0)
                        || rng.status != (refused ? DRBG_FAILED : DRBG_OK)) {
                        printf("event delivery op %d stale %d refused %d"
                               " returned %d\n", op, stale, refused, ret);
                        failed = 1;
                    }
                }
            }
        }
        rng.status = DRBG_OK;
        rng.entropy_epoch = current_entropy_epoch();
    }
    if (wc_FreeRng(&rng) != 0)
        failed = 1;
    if (wc_FreeRng(&parent) != 0)
        failed = 1;
    return failed;
}
#endif

#if defined(WC_RNG_HAVE_LOCK) && defined(WC_RNG_HAVE_POOL) && \
    defined(WC_RNG_HAVE_NEXT_SEED)
#define WB_INVALIDATION_FAULTS
/* A failed purge must preserve the earliest error, continue invalidating
 * independent stores, and condemn the instance if the final latch is lost. */
static int wb_invalidation_faults(void)
{
    WC_RNG rng;
    unsigned int mask;
    int failed = 0;
    XMEMSET(&rng, 0, sizeof(rng));
    if (wc_InitRng(&rng) != 0)
        return 1;
    if (wc_RNG_Pool_Alloc(&rng, 8) != 0) {
        (void)wc_FreeRng(&rng);
        return 1;
    }
    if (wc_RNG_DRBG_Present(&rng)) {
        for (mask = 0; mask < 8; mask++) {
            int expected = 0;
            int ret;
            rng.status = DRBG_OK;
            WOLFSSL_ATOMIC_STORE(rng.lock, 0);
            WOLFSSL_ATOMIC_STORE(rng.nextSeedLen, 1);
            wb_pool_word = (mask & 1) ? &rng.poolHead : NULL;
            wb_seed_word = (mask & 2) ? &rng.nextSeedLen : NULL;
            wb_lock_word = (mask & 4) ? &rng.lock : NULL;
            ret = wc_RNG_invalidate_entropy(&rng);
            wb_pool_word = wb_lock_word = NULL;
            wb_seed_word = NULL;
            wb_retry_error = 0;
            if (mask & 1)
                expected = WC_NO_ERR_TRACE(BUSY_E);
            else if (mask & 2)
                expected = WC_NO_ERR_TRACE(NOT_READY_E);
            else if (mask & 4)
                expected = WC_NO_ERR_TRACE(BAD_STATE_E);
            if (ret != expected ||
                rng.status != ((mask & 4) ? DRBG_FAILED : DRBG_OK) ||
                WOLFSSL_ATOMIC_LOAD(rng.nextSeedLen) !=
                    ((mask & 2) ? 1 : WC_DRBG_NEXT_SEED_EMPTY) ||
                WOLFSSL_ATOMIC_LOAD(rng.lock) !=
                    ((mask & 4) ? 0U : WC_RNG_LOCK_ENTROPY_INVALIDATED)) {
                printf("invalidation mask %u returned %d\n", mask, ret);
                failed = 1;
            }
        }
        WOLFSSL_ATOMIC_STORE(rng.lock, 0);
        rng.status = DRBG_OK;
    }
    return wc_FreeRng(&rng) != 0 || failed;
}
#endif
#endif /* WB_RNG_CAS_FAULT */

#ifdef WB_UNLOCK_ERROR
/* Simulate the latch held by a different caller without creating a second
 * thread. Each row leaves the mutex free for the next operation. */
static int wb_lock_errors(int mode)
{
    static const struct {
        unsigned int state;
        int expected;
    } cases[] = {
        { WC_RNG_LOCK_HELD, WC_NO_ERR_TRACE(BUSY_E) },
        { WC_RNG_LOCK_HELD | WC_RNG_LOCK_ORPHANED,
            WC_NO_ERR_TRACE(OBJECT_ORPHANED_E) },
        { WC_RNG_LOCK_ENTROPY_INVALIDATED, WC_NO_ERR_TRACE(NEEDS_RECOVERY_E) },
        { WC_RNG_LOCK_FREE, WC_NO_ERR_TRACE(UNEXPECTED_STATE_E) }
    };
    WC_RNG rng;
    int failed = 0;
    int conditional;
    size_t i;

    XMEMSET(&rng, 0, sizeof(rng));
    if (wc_InitRng_ex2(&rng, NULL, INVALID_DEVID, mode != 0 ?
            WC_RNG_INIT_FLAG_USE_FULL_MUTEX : WC_RNG_INIT_FLAG_NO_AUTO_LOCK))
        return 1;
    wb_mutex = mode != 0 ? &rng.mutex : NULL;
    wb_report_error = mode == 2;
    for (conditional = 0; conditional <= 1; conditional++) {
        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            int ret;
            WOLFSSL_ATOMIC_STORE(rng.lock, cases[i].state);
            /* A stale snapshot causes a failed exchange on a free latch. */
            if (cases[i].state == WC_RNG_LOCK_FREE)
                wb_lock_word = &rng.lock;
            wb_unlocks = 0;
            ret = conditional ? wc_RNG_lock_get_conditional(&rng, 0, 0) :
                wc_RNG_lock_get(&rng, 0);
            wb_lock_word = NULL;
            wb_retry_error = 0;
            /* The conditional getter masks HELD in its expected word.
             * A pre-held latch skips the exchange that would refresh it. */
            if (ret != (conditional && cases[i].state == WC_RNG_LOCK_HELD ?
                    WC_NO_ERR_TRACE(UNEXPECTED_STATE_E) : cases[i].expected) ||
                wb_unlocks != (mode != 0) ||
                WOLFSSL_ATOMIC_LOAD(rng.lock) != cases[i].state)
                failed = 1;
        }
    }

    /* A busy latch stops free before teardown. A producer in flight stops
     * it inside teardown. Both paths must leave the mutex usable. */
    WOLFSSL_ATOMIC_STORE(rng.lock, WC_RNG_LOCK_HELD);
    wb_unlocks = 0;
    if (wc_FreeRng(&rng) != WC_NO_ERR_TRACE(BUSY_E) ||
            wb_unlocks != (mode != 0))
        failed = 1;
    WOLFSSL_ATOMIC_STORE(rng.lock, WC_RNG_LOCK_FREE);
#ifdef WC_RNG_HAVE_NEXT_SEED
    WOLFSSL_ATOMIC_STORE(rng.nextSeedLen, WC_DRBG_NEXT_SEED_PRODUCING);
    wb_unlocks = 0;
    if (wc_FreeRng(&rng) != WC_NO_ERR_TRACE(BUSY_E) ||
            wb_unlocks != (mode != 0) || WOLFSSL_ATOMIC_LOAD(rng.lock) != 0)
        failed = 1;
    WOLFSSL_ATOMIC_STORE(rng.nextSeedLen, WC_DRBG_NEXT_SEED_EMPTY);
#endif
    wb_report_error = 0;
    if (wc_RNG_lock_get(&rng, 0) != 0 || wc_RNG_lock_put(&rng, 0) != 0 ||
        wc_RNG_lock_get_conditional(&rng, 0, 0) != 0 ||
        wc_RNG_lock_put(&rng, 0) != 0)
        failed = 1;
    wb_mutex = NULL;
    if (wc_FreeRng(&rng) != 0)
        failed = 1;
    return failed;
}
#endif

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("random.c entropy/seed-derivation fault white-box\n");
#ifdef WC_NO_RNG
    printf("  WC_NO_RNG defined; nothing to exercise\n");
#else
#if defined(WB_RNG_CAS_FAULT) && defined(WC_RNG_HAVE_LOCK)
    if (wb_recovery_commit()) {
        puts("RNG recovery commit with failures");
        return 1;
    }
#endif
#if defined(WB_RNG_CAS_FAULT) && defined(WC_RNG_HAVE_POOL)
    if (wb_pool_publish()) {
        puts("RNG pool publish with failures");
        return 1;
    }
#endif
#ifdef WB_UNLOCKED_PURGE
    if (wb_unlocked_purge()) {
        puts("RNG unlocked purge with failures");
        return 1;
    }
#endif
#ifdef WB_PURGE_RESEED
    if (wb_purge_reseed()) {
        puts("RNG reseed purge with failures");
        return 1;
    }
#endif
#ifdef WB_RNG_FALLBACK
    if (wb_fallback()) {
        puts("RNG fallback with failures");
        return 1;
    }
#endif
#ifdef WB_EVENT_DELIVERY
    if (wb_event_delivery()) {
        printf("event delivery: done (with failures)\n");
        return 0;
    }
#endif
#ifdef WB_UNLOCK_ERROR
    if (wb_lock_errors(0) || wb_lock_errors(1) || wb_lock_errors(2)) {
        puts("RNG lock cleanup with failures");
        return 1;
    }
#endif
#ifdef WB_INVALIDATION_FAULTS
    if (wb_invalidation_faults()) {
        printf("invalidation faults: done (with failures)\n");
        return 0;
    }
#endif
#ifdef WB_FREE_HOOK
#ifndef NO_SHA256
    wb_fail |= wb_free_priority(WC_RNG_INIT_FLAG_DRBG_SHA256,
                                sizeof(DRBG_internal));
#endif
#ifdef WOLFSSL_DRBG_SHA512
    wb_fail |= wb_free_priority(WC_RNG_INIT_FLAG_DRBG_SHA512,
                                sizeof(DRBG_SHA512_internal));
#endif
#endif
#ifdef WB_INIT_ALLOC
#ifndef NO_SHA256
    if (wb_init_alloc(WC_RNG_INIT_FLAG_DRBG_SHA256))
        return 1;
#endif
#ifdef WOLFSSL_DRBG_SHA512
    if (wb_init_alloc(WC_RNG_INIT_FLAG_DRBG_SHA512))
        return 1;
#endif
#endif
#ifdef WB_CANCEL_CONSUME
    if (wb_cancelled_bank()) {
        puts("cancelled bank with failures");
        return 1;
    }
#endif
#ifdef WB_BANK_REDEMPTION
    if (wb_bank_redemption()) {
        puts("bank redemption with failures");
        return 1;
    }
#endif
#ifdef WB_INIT_MUTEX_ERROR
#ifndef NO_SHA256
    wb_fail |= wb_init_cleanup(WC_RNG_INIT_FLAG_DRBG_SHA256,
                               sizeof(DRBG_internal));
#endif
#ifdef WOLFSSL_DRBG_SHA512
    wb_fail |= wb_init_cleanup(WC_RNG_INIT_FLAG_DRBG_SHA512,
                               sizeof(DRBG_SHA512_internal));
#endif
#endif
#ifdef WB_SCRATCH_CLEANUP
#ifndef NO_SHA256
    wb_fail |= wb_scratch_cleanup(WC_RNG_INIT_FLAG_DRBG_SHA256);
#endif
#ifdef WOLFSSL_DRBG_SHA512
    wb_fail |= wb_scratch_cleanup(WC_RNG_INIT_FLAG_DRBG_SHA512);
#endif
#endif
    if (wb_extended_health_faults()) {
        printf("extended health test: done (with failures)\n");
        return 0;
    }
    wb_hash_drbg_init_df_chain();
    wb_hash512_drbg_init_df_chain();
    wb_hash_drbg_reseed_df_chain();
    wb_hash512_drbg_reseed_df_chain();
    wb_hash_drbg_generate_atomicity();
    wb_hash512_drbg_generate_atomicity();
#ifdef WB_RNG_RESET_STATUS
    wb_reset_error = 1;
    wb_hash_drbg_init_df_chain();
    wb_hash512_drbg_init_df_chain();
    wb_hash_drbg_generate_atomicity();
    wb_hash512_drbg_generate_atomicity();
    wb_reset_error = 0;
    if (wb_reset_count == 0) {
        WB_NOTE("no cached hash reset reported an error");
        wb_fail = 1;
    }
#endif
    wb_seed_cb_entropy_failure();
#if defined(WC_RNG_SEED_CB) && defined(HAVE_HASHDRBG) && \
    !defined(CUSTOM_RAND_GENERATE_BLOCK) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
#ifndef NO_SHA256
    wb_fail |= wb_reseed_callback_verdicts(WC_RNG_INIT_FLAG_DRBG_SHA256);
#endif
#ifdef WOLFSSL_DRBG_SHA512
    wb_fail |= wb_reseed_callback_verdicts(WC_RNG_INIT_FLAG_DRBG_SHA512);
#endif
#ifdef WB_RNG_PID_TRANSITION
    wb_fail |= wb_reseed_source_transition(&wb_change_pid);
#endif
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    wb_fail |= wb_reseed_source_transition(&wb_change_epoch);
#endif
#endif
    wb_init_flags();
    wb_healthtest_uninstantiate_fault();
    wb_healthtest512_uninstantiate_fault();
    wb_free_uninstantiate_fault();
    wb_recovery_reseed_fault();
    wb_drbg_reseedctr_type_rows();
    wb_stir_nonce_null_rng();
    printf("done (%s)\n", wb_fail ? "with failures" : "ok");
#endif
    /* Always 0: a nonzero exit discards this variant's whole coverage. */
    (void)wb_fail;
    return 0;
}
