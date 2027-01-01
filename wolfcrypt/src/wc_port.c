/* port.c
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

#if (defined(__linux__) || defined(__ANDROID__)) && \
    !defined(WOLFSSL_LINUXKM) && !defined(WOLFSSL_ZEPHYR) && \
    !defined(_GNU_SOURCE)
    #define _GNU_SOURCE 1
#elif defined(__FreeBSD__)
    /* for __FreeBSD_version */
    #include <sys/param.h>
#elif (defined(__CYGWIN__) || defined(__MSYS__)) && !defined(_GNU_SOURCE)
    /* dladdr and Dl_info, for the RNG fork handler pin, hide behind it */
    #define _GNU_SOURCE 1
#elif defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
    /* issetugid() is not declared in a strict POSIX namespace without it */
    #define _DARWIN_C_SOURCE 1
#endif

/*
wolfCrypt Porting Build Options:

Threading/Mutex options:
 * SINGLE_THREADED:     No-op mutex/threading implementations   default: off
 * WOLFSSL_PTHREADS:    Use pthread-based mutex/threading       default: off
 *                      (auto-detected on most POSIX systems)
 * WOLFSSL_MUTEX_INITIALIZER: Use static mutex initialization   default: off
 * WC_MUTEX_OPS_INLINE: Use inlined mutex operations            default: off
 * WOLFSSL_USER_MUTEX:  User-provided mutex implementation      default: off
 * WOLFSSL_COND:        Enable condition variable support       default: off
 * WOLFSSL_USE_RWLOCK:  Enable reader-writer lock support       default: off
 * WOLFSSL_THREAD_NO_JOIN: Create threads without join          default: off
 * WOLFSSL_ALGO_HW_MUTEX: Per-algorithm hardware mutex locks    default: off
 *                      Controls AES, hash, PK, and RNG mutexes.
 * WOLFSSL_CRYPT_HW_MUTEX: Cryptography hardware mutex          default: off
 *                      Master control for all HW mutex init.
 * NO_AES_MUTEX:        Disable AES hardware mutex              default: off
 * NO_HASH_MUTEX:       Disable hash hardware mutex             default: off
 * NO_PK_MUTEX:         Disable public-key hardware mutex       default: off
 * NO_RNG_MUTEX:        Disable RNG hardware mutex              default: off
 *
 * Memory options:
 * USE_WOLFSSL_MEMORY:  Enable custom memory allocation hooks   default: on
 * WOLFSSL_STATIC_MEMORY: Use static memory pools instead of    default: off
 *                      dynamic allocation.
 * WOLFSSL_TRACK_MEMORY: Enable memory allocation tracking      default: off
 * WOLFSSL_TRACK_MEMORY_VERBOSE: Verbose memory tracking output default: off
 * WOLFSSL_FORCE_MALLOC_FAIL_TEST: Force malloc failures for    default: off
 *                      testing error handling paths.
 * WOLFSSL_MEM_FAIL_COUNT: Count malloc failures for testing    default: off
 * WOLFSSL_CHECK_MEM_ZERO: Verify sensitive memory is zeroed    default: off
 *                      on free. Debug tool for key material.
 *
 * Filesystem options:
 * NO_FILESYSTEM:       Disable all filesystem operations       default: off
 * NO_WOLFSSL_DIR:      Disable directory listing/iteration     default: off
 *
 * Time options:
 * WOLFSSL_GMTIME:      Provide custom gmtime implementation    default: off
 * HAVE_TIME_T_TYPE:    Platform provides time_t                default: auto
 * TIME_OVERRIDES:      Application provides custom time funcs  default: off
 * USER_TICKS:          Application provides tick counter       default: off
 * USE_WOLF_TM:         Use wolfSSL struct tm definition        default: off
 *
 * String function options:
 * STRING_USER:         User provides all string functions      default: off
 * USE_WOLF_STRTOK:     Use wolfSSL strtok implementation       default: off
 * USE_WOLF_STRSEP:     Use wolfSSL strsep implementation       default: off
 * USE_WOLF_STRLCPY:    Use wolfSSL strlcpy implementation      default: off
 * USE_WOLF_STRLCAT:    Use wolfSSL strlcat implementation      default: off
 * USE_WOLF_STRCASECMP: Use wolfSSL strcasecmp implementation   default: off
 * USE_WOLF_STRNCASECMP:Use wolfSSL strncasecmp implementation  default: off
 * USE_WOLF_STRDUP:     Use wolfSSL strdup implementation       default: off
 * USE_WOLF_MEMSET:     Use wolfSSL word-store memset for       default: off
 *                      XMEMSET
 * USE_WOLF_MEMCPY:     Use wolfSSL word-copy memcpy for        default: off
 *                      XMEMCPY
 *
 * Atomic operation options:
 * WOLFSSL_ATOMIC_OPS:  Enable atomic operations for thread     default: off
 *                      safety without full mutexes.
 * WOLFSSL_USER_DEFINED_ATOMICS: User-provided atomic impl     default: off
 * WOLFSSL_HAVE_ATOMIC_H: Has C11 atomic.h header              default: off
 *
 * Socket options:
 * HAVE_ACCEPT4:        Use accept4() for close-on-exec accept  default: auto
 *                      (configure/CMake detect it; set it for
 *                      musl or another unrecognised libc)
 *
 * General options:
 * WOLFCRYPT_ONLY:      Exclude TLS/SSL, wolfCrypt only build   default: off
 * WOLFSSL_LEANPSK:     Lean PSK build, minimal features        default: off
 * WOLF_C89:            C89 compatibility mode                  default: off
 * WOLFSSL_SMALL_STACK: Reduce stack usage by allocating from   default: off
 *                      heap instead. Slower but needed for
 *                      constrained environments.
 * DEBUG_WOLFSSL_VERBOSE: Enable verbose debug logging           default: off
 */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

/* ForceZero() for the scrubbing reallocator below */
#if defined(USE_INTEGER_HEAP_MATH) || defined(OPENSSL_EXTRA)
#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif
#endif

#ifdef __APPLE__
    #include <AvailabilityMacros.h>
#endif

#include <wolfssl/wolfcrypt/cpuid.h>
#ifdef HAVE_ENTROPY_MEMUSE
    #include <wolfssl/wolfcrypt/wolfentropy.h>
#endif
#ifdef HAVE_ECC
    #include <wolfssl/wolfcrypt/ecc.h>
#endif
#ifdef WOLFSSL_ASYNC_CRYPT
    #include <wolfssl/wolfcrypt/async.h>
#endif
#ifndef WC_NO_RNG
    /* random.h defines HAVE_HASHDRBG itself, so no HAVE_HASHDRBG test here */
    #include <wolfssl/wolfcrypt/random.h>
    #ifdef WC_RNG_LOCK_ATFORK
        #include <dlfcn.h>      /* the pin, which the handlers require */
        #include <pthread.h>    /* pthread_atfork, cancel state */
        #include <semaphore.h>  /* the one unlock a fork child may call */
        #include <errno.h>      /* EINTR from sem_wait */
        #include <time.h>       /* nanosleep, the bounded wait for a fork */
    #endif
#endif

#ifdef MAXQ10XX_MUTEX
    #include <errno.h>      /* EINTR from fcntl, EOWNERDEAD */
    #include <sys/stat.h>   /* fstat */
#endif

#ifdef FREESCALE_LTC_TFM
    #include <wolfssl/wolfcrypt/port/nxp/ksdk_port.h>
#endif

#if defined(WOLFSSL_MAX3266X) || defined(WOLFSSL_MAX3266X_OLD)
    #include <wolfssl/wolfcrypt/port/maxim/max3266x.h>
#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/port/maxim/max3266x-cryptocb.h>
#endif
#endif

#ifdef WOLFSSL_PSOC6_CRYPTO
    #include <wolfssl/wolfcrypt/port/cypress/psoc6_crypto.h>
#endif

#ifdef MAXQ10XX_MODULE_INIT
    #include <wolfssl/wolfcrypt/port/maxim/maxq10xx.h>
#endif

#if defined(WOLFSSL_ATMEL) || defined(WOLFSSL_ATECC508A) || \
    defined(WOLFSSL_ATECC608A) || \
    defined(WOLFSSL_MICROCHIP_TA100)
    #include <wolfssl/wolfcrypt/port/atmel/atmel.h>
#endif
#if defined(WOLFSSL_RENESAS_TSIP)
    #include <wolfssl/wolfcrypt/port/Renesas/renesas_tsip_internal.h>
#endif
#if defined(WOLFSSL_RENESAS_FSPSM)
    #include <wolfssl/wolfcrypt/port/Renesas/renesas_fspsm_internal.h>
#endif
#if defined(WOLFSSL_RENESAS_RX64_HASH)
    #include <wolfssl/wolfcrypt/port/Renesas/renesas-rx64-hw-crypt.h>
#endif
#ifdef WOLFSSL_STSAFE
    #include <wolfssl/wolfcrypt/port/st/stsafe.h>
#endif

#if defined(WOLFSSL_TROPIC01)
    #include <wolfssl/wolfcrypt/port/tropicsquare/tropic01.h>
#endif

#if defined(WOLFSSL_SILABS_CRYPTOCB)
    #include <wolfssl/wolfcrypt/port/silabs/silabs_cryptocb.h>
#endif

#if (defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER)) \
    && !defined(WOLFCRYPT_ONLY)
    #include <wolfssl/openssl/evp.h>
#endif

#include <wolfssl/wolfcrypt/memory.h>
#if defined(USE_WOLFSSL_MEMORY) && defined(WOLFSSL_TRACK_MEMORY)
    #include <wolfssl/wolfcrypt/mem_track.h>
#endif

#if defined(WOLFSSL_CAAM)
    #include <wolfssl/wolfcrypt/port/caam/wolfcaam.h>
#endif
#if defined(WOLFSSL_SEC_QORIQ)
    #include <wolfssl/wolfcrypt/port/nxp/sec_qoriq.h>
#endif
#if defined(HAVE_ARIA)
    #include <wolfssl/wolfcrypt/port/aria/aria-cryptocb.h>
#endif
#if defined(WOLFSSL_DEVCRYPTO)
    #include <wolfssl/wolfcrypt/port/devcrypto/wc_devcrypto.h>
#endif
#ifdef WOLFSSL_IMXRT_DCP
    #include <wolfssl/wolfcrypt/port/nxp/dcp_port.h>
#endif

#ifdef WOLFSSL_NXP_CASPER
    #include <wolfssl/wolfcrypt/port/nxp/casper_port.h>
#endif
#ifdef WOLFSSL_NXP_HASHCRYPT
    #include <wolfssl/wolfcrypt/port/nxp/hashcrypt_port.h>
#endif

#ifdef WOLFSSL_TI_AM64X_R5
    #include <wolfssl/wolfcrypt/port/ti/ti-sa2ul_r5_port.h>
#endif

#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif

#if defined(WOLFSSL_VERSAL_GEN2_ASU)
    #include <wolfssl/wolfcrypt/port/xilinx/versal_gen2_asu/asu_cryptocb.h>
#endif
#if defined(WOLFSSL_S32K3) && defined(WOLF_CRYPTO_CB)
    #include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_cryptocb.h>
#endif
#if defined(WOLFSSL_ALTERA_FCS) && defined(WOLF_CRYPTO_CB)
#include <wolfssl/wolfcrypt/port/altera/altera_fcs.h>
#endif

#ifdef HAVE_INTEL_QA_SYNC
    #include <wolfssl/wolfcrypt/port/intel/quickassist_sync.h>
#endif

#ifdef HAVE_CAVIUM_OCTEON_SYNC
    #include <wolfssl/wolfcrypt/port/cavium/cavium_octeon_sync.h>
#endif

#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_INIT)
#include <wolfssl/wolfcrypt/port/nxp/se050_port.h>
#endif

#ifdef WOLFSSL_ELS_PKC
#include <wolfssl/wolfcrypt/port/nxp/els_pkc_port.h>
#endif

#ifdef WOLFSSL_SCE
    #include "hal_data.h"
#endif

#if defined(WOLFSSL_DSP) && !defined(WOLFSSL_DSP_BUILD)
    #include "rpcmem.h"
#endif

#ifdef _MSC_VER
    /* 4996 warning to use MS extensions e.g., strcpy_s instead of strncpy */
    #pragma warning(disable: 4996)
#endif

#if defined(WOLFSSL_HAVE_PSA)
    #include <wolfssl/wolfcrypt/port/psa/psa.h>
#endif


#if defined(FREERTOS) && defined(WOLFSSL_ESPIDF)
    #include <freertos/FreeRTOS.h>
    #include <freertos/task.h>
    /* The Espressif-specific platform include: */
    #include <pthread.h>
#endif

#if defined(WOLFSSL_ZEPHYR)
#if defined(CONFIG_BOARD_NATIVE_POSIX) || defined(CONFIG_BOARD_NATIVE_SIM)
#include "native_rtc.h"
#endif
#endif

/* Internal APIs for counting initialization depth, with initialization/cleanup
 * races fully mitigated
 */
int wc_local_InitUp(wc_init_state_t *s)
{
    union wc_init_state_bitfields exp_wc_init_state, new_wc_init_state;
    exp_wc_init_state.u = WOLFSSL_ATOMIC_LOAD(*s);

    /* Mitigate races on init/shutdown by looping, unless
     * WC_INIT_ERROR_WHEN_CONTENDED.
     */
    for (;;) {
        wc_static_assert(WC_INIT_STATE_STATE_BITS < sizeof(WC_ATOMIC_UINT_ARG) * 8);
#ifdef CHAR_BIT
        wc_static_assert(WC_INIT_STATE_STATE_BITS + WC_INIT_STATE_COUNT_BITS <=
                         sizeof(WC_ATOMIC_UINT_ARG) * CHAR_BIT);
#endif
        if (exp_wc_init_state.c.count ==
            (((WC_ATOMIC_UINT_ARG)1 << WC_INIT_STATE_COUNT_BITS)
             - (WC_ATOMIC_UINT_ARG)1))
        {
            return SEQ_OVERFLOW_E;
        }
        new_wc_init_state = exp_wc_init_state;
        if (exp_wc_init_state.c.state == WC_INIT_STATE_UNINITED) {
            if (exp_wc_init_state.c.count != 0)
                return BAD_STATE_E;
            new_wc_init_state.c.state = WC_INIT_STATE_INITING;
        }
        else if (exp_wc_init_state.c.state >= WC_INIT_STATE_BAD_STATE) {
            wc_static_assert(WC_INIT_STATE_BAD_STATE > WC_INIT_STATE_UNINITED &&
                             WC_INIT_STATE_BAD_STATE > WC_INIT_STATE_INITING &&
                             WC_INIT_STATE_BAD_STATE > WC_INIT_STATE_INITED &&
                             WC_INIT_STATE_BAD_STATE > WC_INIT_STATE_CLEANING_UP);
            return BAD_STATE_E;
        }
        else {
            if (exp_wc_init_state.c.count == 0)
                return BAD_STATE_E;
            /* Force expected state to _INITED -- if actual value upon cmpxchg
             * doesn't match (normally either _INITING or _CLEANING_UP), we'll
             * spin until the transient state resolves to _INITED or _UNINITED
             * (when the competing thread calls wc_local_InitUpDone() or
             * wc_local_InitDownDone(), respectively).
             */
            exp_wc_init_state.c.state = WC_INIT_STATE_INITED;
            new_wc_init_state.c.state = WC_INIT_STATE_INITED;
        }
        ++new_wc_init_state.c.count;
        /* if another thread entered _STATE_INITING or _CLEANING_UP, this will
         * fail and spin.
         */
        if (wolfSSL_Atomic_Uint_CompareExchange(s,
                                                &exp_wc_init_state.u,
                                                new_wc_init_state.u))
            break;
#ifdef WC_INIT_ERROR_WHEN_CONTENDED
        return BUSY_E;
#else
        WC_RELAX_LONG_LOOP(); /* not really long. */
#endif
    }
    return new_wc_init_state.c.state;
}

int wc_local_InitUpDone(wc_init_state_t *s)
{
    union wc_init_state_bitfields cur_wc_init_state;
    cur_wc_init_state.u = WOLFSSL_ATOMIC_LOAD(*s);
    if (cur_wc_init_state.c.state != WC_INIT_STATE_INITING)
        return BAD_FUNC_ARG;
    cur_wc_init_state.c.state = WC_INIT_STATE_INITED;
    /* Note, because WC_INIT_STATE_INITING functions as a mutex on the module
     * state, we can use a plain _STORE() to release the module into its _INITED
     * state.
     */
    WOLFSSL_ATOMIC_STORE(*s, cur_wc_init_state.u);
    return 0;
}

int wc_local_InitDown(wc_init_state_t *s)
{
    union wc_init_state_bitfields exp_wc_init_state, new_wc_init_state;

    exp_wc_init_state.u = WOLFSSL_ATOMIC_LOAD(*s);

    /* Mitigate races on init/shutdown by looping, unless
     * WC_INIT_ERROR_WHEN_CONTENDED.
     */
    for (;;) {
        if (exp_wc_init_state.c.state >= WC_INIT_STATE_BAD_STATE) {
            /* wc_static_assert above in wc_local_InitUp() protects the logic of
             * the inequality test.
             */
            return BAD_STATE_E;
        }
        else if (exp_wc_init_state.c.state == WC_INIT_STATE_UNINITED) {
            if (exp_wc_init_state.c.count == 0) {
                /* thread attempted to wc_local_InitDown() without a matching
                 * previous wc_local_InitUp().
                 */
                return ALREADY_E; /* backward compat */
            }
            else {
                /* nonzero .count with _STATE_UNINITED is impossible. */
                return BAD_STATE_E;
            }
        }
        else if (exp_wc_init_state.c.state == WC_INIT_STATE_INITING) {
            /* _INITING is impossible here unless a thread calls
             * wc_local_InitDown() before (or without) successfully calling
             * wc_local_InitUpDone().
             */
            return BAD_FUNC_ARG;
        }
        else if (exp_wc_init_state.c.state == WC_INIT_STATE_CLEANING_UP) {
            if (exp_wc_init_state.c.count == 1) {
                /* thread attempted to wc_local_InitDown() without a matching
                 * previous wc_local_InitUp().
                 */
                return ALREADY_E; /* backward compat */
            }
            else {
                /* _CLEANING_UP is impossible with .count != 1. */
                return BAD_STATE_E;
            }
        }
        else if (exp_wc_init_state.c.count == 0) {
            /* zero count with state != _UNINITED is impossible. */
            return BAD_STATE_E;
        }
        new_wc_init_state = exp_wc_init_state;
        if (exp_wc_init_state.c.count == 1) {
            new_wc_init_state.c.state = WC_INIT_STATE_CLEANING_UP;
            /* don't zero until end. */
        }
        else
            --new_wc_init_state.c.count;
        if (wolfSSL_Atomic_Uint_CompareExchange(s,
                                                &exp_wc_init_state.u,
                                                new_wc_init_state.u))
            break;
#ifdef WC_INIT_ERROR_WHEN_CONTENDED
        return BUSY_E;
#else
        WC_RELAX_LONG_LOOP(); /* not really long. */
#endif
    }

    return new_wc_init_state.c.state;
}

int wc_local_InitDownDone(wc_init_state_t *s)
{
    union wc_init_state_bitfields cur_wc_init_state;
    cur_wc_init_state.u = WOLFSSL_ATOMIC_LOAD(*s);
    if (cur_wc_init_state.c.state != WC_INIT_STATE_CLEANING_UP)
        return BAD_FUNC_ARG;
    cur_wc_init_state.c.state = WC_INIT_STATE_UNINITED;
    cur_wc_init_state.c.count = 0;
    /* Note, because WC_INIT_STATE_CLEANING_UP functions as a mutex on the
     * module state, we can use a plain _STORE() to release the module into its
     * _UNINITED state.
     */
    WOLFSSL_ATOMIC_STORE(*s, cur_wc_init_state.u);
    return 0;
}

#ifdef WOLF_CRYPTO_CB
static int wc_local_InitDownAbort(wc_init_state_t* s)
{
    union wc_init_state_bitfields cur_wc_init_state;

    cur_wc_init_state.u = WOLFSSL_ATOMIC_LOAD(*s);
    if (cur_wc_init_state.c.state != WC_INIT_STATE_CLEANING_UP ||
        cur_wc_init_state.c.count != 1) {
        return BAD_STATE_E;
    }
    cur_wc_init_state.c.state = WC_INIT_STATE_INITED;
    WOLFSSL_ATOMIC_STORE(*s, cur_wc_init_state.u);
    return 0;
}
#endif /* WOLF_CRYPTO_CB */

static WC_DECLARE_INIT_STATE(wolfcrypt_init_state);

#if defined(__aarch64__) && defined(WOLFSSL_ARMASM_BARRIER_DETECT)
int aarch64_use_sb = 0;
#endif

#if defined(WC_RNG_HAVE_AUTO_LOCK) || \
    (defined(OPENSSL_EXTRA) && !defined(SINGLE_THREADED))
/* Cancellation off while a lock is held, so a cancel cannot strand it.  Where
 * the platform has no cancellation both are empty and the value is unused.
 */
WOLFSSL_LOCAL int wc_CancelDisable(void)
{
#ifdef PTHREAD_CANCEL_DISABLE
    int old = PTHREAD_CANCEL_ENABLE;   /* what a failed call leaves behind */
    (void)pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old);
#else
    int old = 0;
#endif
    return old;
}

WOLFSSL_LOCAL void wc_CancelRestore(int state)
{
#ifdef PTHREAD_CANCEL_DISABLE
    (void)pthread_setcancelstate(state, NULL);
#else
    (void)state;
#endif
}
#endif /* WC_RNG_HAVE_AUTO_LOCK || (OPENSSL_EXTRA && !SINGLE_THREADED) */

#ifdef WC_RNG_LOCK_ATFORK
#if !defined(RTLD_NOLOAD) || !defined(RTLD_NODELETE)
    #error "WC_RNG_AUTOFORK needs RTLD_NOLOAD and RTLD_NODELETE"
#endif
/* The fork handlers can never be unregistered, so the image that holds them
 * is pinned against dlclose() before they are registered. */
WOLFSSL_LOCAL void wc_PinImage(void* fn)
{
    Dl_info info;
    const char* name;   /* a pointer on most libcs, an array on Cygwin */
    if (dladdr(fn, &info) == 0 || (name = info.dli_fname) == NULL ||
        name[0] == '\0' ||
        dlopen(name, RTLD_NOLOAD | RTLD_NODELETE | RTLD_LAZY) == NULL) {
        /* no dlopen() handle means no dlclose() can reach this image */
        WOLFSSL_MSG("RNG fork handlers: no dlopen handle, nothing to pin");
    }
}

/* One lock per object, held with an unnamed semaphore so a fork child can
 * release it: sem_post() is async-signal-safe, pthread_mutex_unlock() is not. */
/* The handover shares an id between threads, so it needs real atomics. */
#ifndef WOLFSSL_NO_ATOMICS
    #define WC_FORK_HANDOVER
#endif

struct wc_ForkLock {
    sem_t sem;
    void* heap;
    struct wc_ForkLock* next;
    struct wc_ForkLock** prev;   /* the link that leads here */
    /* Read once per lock acquire, written once per fork: a load, never a
     * read-modify-write, so no contended line and no bus traffic. */
    wolfSSL_Atomic_Int broken;   /* fails closed; a lone child or dead sem */
    /* Set by prepare, cleared by parent and child: no other thread reads it. */
    int forkState;   /* one of the WC_FORK_LOCK_* values */
    int cancel;   /* the holder's cancel state, back on exit */
    int outer;   /* on forkOuterList, never changed */
#ifdef WC_FORK_HANDOVER
    int id;   /* no other live lock's, never 0, never changed */
#endif
};

/* Real thread local storage, not the do-nothing THREAD_LS_T fallback. */
#if defined(HAVE_THREAD_LS) && !defined(NO_THREAD_LS) && \
    !defined(FREERTOS) && !defined(FREERTOS_TCP) && !defined(WOLFSSL_ZEPHYR)
    #define WC_FORK_LOCK_HAVE_TLS
#endif

#ifndef WC_FORK_LOCK_HAVE_TLS
    /* Without it the prepare handler cannot tell which locks this thread
     * holds, and a fork() from a seed callback would wait on itself. */
    #error "the RNG fork handlers need thread local storage"
#endif
/* What this thread holds.  Only this thread touches it, so no atomics.
 * The library never nests these; the spare slots cover a callback that does. */
#define WC_FORK_MINE_MAX 4   /* past this, taking the lock is refused */
static THREAD_LS_T wc_ForkLock* forkMine[WC_FORK_MINE_MAX];

/* Returns 0 when there is no slot left to record it in. */
static int ForkMineAdd(wc_ForkLock* lock)
{
    int i;
    for (i = 0; i < WC_FORK_MINE_MAX; i++) {
        if (forkMine[i] == NULL) {
            forkMine[i] = lock;
            return 1;
        }
    }
    return 0;
}

static void ForkMineDrop(wc_ForkLock* lock)
{
    int i;
    for (i = 0; i < WC_FORK_MINE_MAX; i++) {
        if (forkMine[i] == lock) {
            forkMine[i] = NULL;
            return;
        }
    }
}

/* Does the calling thread hold this one? */
static int ForkMineHeld(const wc_ForkLock* lock)
{
    int i;
    for (i = 0; i < WC_FORK_MINE_MAX; i++) {
        if (forkMine[i] == lock) {
            return 1;
        }
    }
    return 0;
}

/* Does this thread hold an inner lock, one an outer holder may wait on? */
static int ForkMineInner(void)
{
    int i;
    for (i = 0; i < WC_FORK_MINE_MAX; i++) {
        if (forkMine[i] != NULL && !forkMine[i]->outer) {
            return 1;
        }
    }
    return 0;
}

/* Does this thread hold none? */
static int ForkMineNone(void)
{
    int i;
    for (i = 0; i < WC_FORK_MINE_MAX; i++) {
        if (forkMine[i] != NULL) {
            return 0;
        }
    }
    return 1;
}

static wc_ForkLock* forkList = NULL;   /* the rest, under forkListSem */
static sem_t forkListSem;
/* Locks held while making or using an RNG. Prepare takes them all before
 * forkListSem, so a holder never waits on a fork that waits on it. */
static wc_ForkLock* forkOuterList = NULL;   /* under forkOuterSem */
static sem_t forkOuterSem;
/* Held by prepare, which sets forkPending: a thread holding no lock waits a
 * while, or retaking a busy lock in a loop could starve the fork() forever. */
static sem_t forkGateSem;
static wolfSSL_Atomic_Int forkPending = WOLFSSL_ATOMIC_INITIALIZER(0);
#define WC_FORK_GATE_POLLS 100   /* 1 ms apart */
/* Prepare's tries at taking every lock; then it takes the free ones only,
 * and the child fails closed on the rest. */
#define WC_FORK_PREPARE_TRIES 1000   /* 1 ms apart */
#ifdef WC_FORK_HANDOVER
/* The lock prepare last found busy, by id: a thread that gets it hands it
 * back, as threads blocked on it would otherwise take it ahead of prepare. */
static wolfSSL_Atomic_Int forkWantId = WOLFSSL_ATOMIC_INITIALIZER(0);
#define WC_FORK_ID_MAX 0x3fffffff
static int forkLastId[2];   /* per list, under its sem */
static byte forkIdWrapped[2];
    #define ForkWant(id) WOLFSSL_ATOMIC_STORE(forkWantId, (id))
#else
    #define ForkWant(id) WC_DO_NOTHING
#endif
static wolfSSL_Atomic_Int forkListDead =
    WOLFSSL_ATOMIC_INITIALIZER(0);   /* registry unusable: handlers back off */
static pthread_once_t forkOnce = PTHREAD_ONCE_INIT;
static int forkOnceRet = 0;

/* sem_wait() is a cancellation point; a cancel here would strand the lock. */
static int ForkSemWait(sem_t* s)
{
    int ret = 0;
    int old = wc_CancelDisable();
    while (sem_wait(s) != 0) {
        if (errno != EINTR) {
            ret = BAD_MUTEX_E;
            break;
        }
    }
    wc_CancelRestore(old);
    return ret;
}

/* 0 when taken, 1 when another thread holds it. */
static int ForkSemTryWait(sem_t* s)
{
    int ret = 0;
    while (sem_trywait(s) != 0) {
        if (errno == EAGAIN) {
            ret = 1;
            break;
        }
        if (errno != EINTR) {
            ret = BAD_MUTEX_E;
            break;
        }
    }
    return ret;
}

/* Take every lock on the list that this thread does not already hold.
 * Without wait, take only the free ones: the child fails closed on the rest. */
static void ForkTakeList(wc_ForkLock* n, int wait)
{
    int ret;

    for (; n != NULL; n = n->next) {
        if (WOLFSSL_ATOMIC_LOAD(n->broken)) {
            continue;
        }
        /* Waiting on one this thread already holds would never return.  The
         * child's only thread is this one, and it releases it as usual. */
        if (ForkMineHeld(n)) {
            n->forkState = WC_FORK_LOCK_OWNED;
            continue;
        }
        ret = wait ? ForkSemWait(&n->sem) : ForkSemTryWait(&n->sem);
        if (ret == 0) {
            n->forkState = WC_FORK_LOCK_TAKEN;
        }
        else if (ret != 1) {
            WOLFSSL_ATOMIC_STORE(n->broken, 1);
        }
    }
}

/* Give back exactly what prepare took.
 * Re-reading broken here could post a lock prepare never held. */
static void ForkGiveBackList(wc_ForkLock* n)
{
    for (; n != NULL; n = n->next) {
        if (n->forkState == WC_FORK_LOCK_TAKEN) {
            (void)sem_post(&n->sem);
        }
        /* An owned one needs nothing: its holder still has it. */
        n->forkState = WC_FORK_LOCK_UNTAKEN;
    }
}

/* In the child: an untaken lock fails closed. */
static void ForkChildList(wc_ForkLock* n)
{
    for (; n != NULL; n = n->next) {   /* forward links stay whole */
        if (n->forkState == WC_FORK_LOCK_TAKEN) {
            (void)sem_post(&n->sem);
        }
        else if (n->forkState == WC_FORK_LOCK_UNTAKEN) {
            WOLFSSL_ATOMIC_STORE(n->broken, 1);
        }
        n->forkState = WC_FORK_LOCK_UNTAKEN;
    }
}

/* Take every lock on the list that this thread does not already hold, or
 * none: on a busy one, give back what was taken and return 1. */
static int ForkTryList(wc_ForkLock* list)
{
    wc_ForkLock* n;
    int ret = 0;

    for (n = list; (n != NULL) && (ret == 0); n = n->next) {
        if (WOLFSSL_ATOMIC_LOAD(n->broken)) {
            continue;
        }
        if (ForkMineHeld(n)) {
            n->forkState = WC_FORK_LOCK_OWNED;
            continue;
        }
        ret = ForkSemTryWait(&n->sem);
        if (ret == 0) {
            n->forkState = WC_FORK_LOCK_TAKEN;
        }
        else if (ret == 1) {
            ForkWant(n->id);
        }
        else {
            WOLFSSL_ATOMIC_STORE(n->broken, 1);
            ret = 0;
        }
    }
    if (ret != 0) {
        ForkGiveBackList(list);
    }
    return ret;
}

/* nanosleep() is a cancellation point; a cancel here would strand the gate. */
static void ForkNap(void)
{
    struct timespec ts;
    int old = wc_CancelDisable();

    ts.tv_sec = 0;
    ts.tv_nsec = 1000000;   /* 1 ms */
    (void)nanosleep(&ts, NULL);
    wc_CancelRestore(old);
}

#ifdef WC_FORK_HANDOVER
/* Under the list's sem: an id no live lock has, odd on the outer list and
 * even on the other. */
static int ForkNewId(const wc_ForkLock* list, int outer)
{
    const wc_ForkLock* n;
    int id;

    do {
        if (forkLastId[outer] >= WC_FORK_ID_MAX) {
            forkLastId[outer] = 0;
            forkIdWrapped[outer] = 1;
        }
        forkLastId[outer]++;
        id = (2 * forkLastId[outer]) - outer;
        n = forkIdWrapped[outer] ? list : NULL;
        while ((n != NULL) && (n->id != id)) {
            n = n->next;
        }
    } while (n != NULL);
    return id;
}

/* Bounded by prepare, which names another lock or none at each try. */
static void ForkWantWait(const wc_ForkLock* n)
{
    while (WOLFSSL_ATOMIC_LOAD(forkWantId) == n->id) {
        ForkNap();
    }
}
#endif

/* Bounded: this thread may hold a mutex that the holder of a lock prepare
 * waits on needs, such as one a crypto callback takes. */
static void ForkGateWait(void)
{
    int i;

    for (i = 0; (i < WC_FORK_GATE_POLLS) && WOLFSSL_ATOMIC_LOAD(forkPending);
            i++) {
        ForkNap();
    }
}

static void ForkGateOpen(void)
{
    WOLFSSL_ATOMIC_STORE(forkPending, 0);
    (void)sem_post(&forkGateSem);
}

/* With forkOuterSem held, take every lock or none: 0 when all are held, with
 * forkListSem, 1 when one was busy and all were given back. On the last try,
 * take the free ones only. */
static int ForkTakeAll(int inner, int last)
{
    int ret = 0;

    /* An outer holder may wait on an RNG this thread holds, a fork() from a
     * seed callback: take the free outer locks only, then wait for the RNGs. */
    if (inner || last) {
        ForkTakeList(forkOuterList, 0);
    }
    else {
        ret = ForkTryList(forkOuterList);
    }
    if (ret == 0) {
        ret = ForkSemWait(&forkListSem);
        if (ret != 0) {
            ForkGiveBackList(forkOuterList);
        }
        else if (inner || last) {
            ForkTakeList(forkList, inner);
        }
        else if (ForkTryList(forkList) != 0) {
            (void)sem_post(&forkListSem);
            ForkGiveBackList(forkOuterList);
            ret = 1;
        }
    }
    return ret;
}

/* Before fork(): the forking thread takes the registry and every lock at once,
 * never holding one while it waits for another, as that holder may in turn
 * wait on a thread blocked on the first. */
static void ForkPrepare(void)
{
    int inner;
    int tries = 0;
    int ret = 1;

    if (WOLFSSL_ATOMIC_LOAD(forkListDead))
        return;
    if (ForkSemWait(&forkGateSem) != 0) {
        WOLFSSL_ATOMIC_STORE(forkListDead, 1); /* none held, and never again */
        return;
    }
    WOLFSSL_ATOMIC_STORE(forkPending, 1);
    inner = ForkMineInner();
    while (ret == 1) {
        ret = ForkSemWait(&forkOuterSem);
        if (ret == 0) {
            tries++;
            ret = ForkTakeAll(inner, tries >= WC_FORK_PREPARE_TRIES);
            if (ret != 0) {
                (void)sem_post(&forkOuterSem);
            }
        }
        if (ret == 1) {
            ForkNap();
        }
    }
    ForkWant(0);
    if (ret != 0) {
        ForkGateOpen();
        WOLFSSL_ATOMIC_STORE(forkListDead, 1); /* none held, and never again */
    }
}

/* After fork() in the parent: give back exactly what prepare took. */
static void ForkParent(void)
{
    if (WOLFSSL_ATOMIC_LOAD(forkListDead))
        return;
    ForkGiveBackList(forkList);
    (void)sem_post(&forkListSem);
    ForkGiveBackList(forkOuterList);
    (void)sem_post(&forkOuterSem);
    ForkGateOpen();
}

/* Child after fork(): stores and sem_post() only, all POSIX allows here.
 * An untaken lock fails closed; an owned one is freed by this thread. */
static void ForkChild(void)
{
    ForkChildList(forkList);
    ForkChildList(forkOuterList);
    if (!WOLFSSL_ATOMIC_LOAD(forkListDead)) {
        (void)sem_post(&forkListSem);
        (void)sem_post(&forkOuterSem);
        ForkGateOpen();
    }
}

static void ForkLockInitOnce(void)
{
    /* pin first: the handlers can never be unregistered */
    wc_PinImage((void*)(wc_ptr_t)ForkPrepare);
    forkOnceRet = (sem_init(&forkListSem, 0, 1) == 0) ? 0 : BAD_MUTEX_E;
    if (forkOnceRet == 0 && sem_init(&forkOuterSem, 0, 1) != 0) {
        (void)sem_destroy(&forkListSem);
        forkOnceRet = BAD_MUTEX_E;
    }
    if (forkOnceRet == 0 && sem_init(&forkGateSem, 0, 1) != 0) {
        (void)sem_destroy(&forkOuterSem);
        (void)sem_destroy(&forkListSem);
        forkOnceRet = BAD_MUTEX_E;
    }
    if (forkOnceRet == 0 &&
        pthread_atfork(ForkPrepare, ForkParent, ForkChild) != 0)
    {
        (void)sem_destroy(&forkGateSem);
        (void)sem_destroy(&forkOuterSem);
        (void)sem_destroy(&forkListSem);
        forkOnceRet = MEMORY_E;
    }
}

WOLFSSL_LOCAL int wc_ForkLockInit(void)
{
    (void)pthread_once(&forkOnce, ForkLockInitOnce);
    return forkOnceRet;
}

/* outer: the holder may make or use an RNG while it holds the lock. */
WOLFSSL_LOCAL int wc_ForkLock_New_ex(wc_ForkLock** lock, void* heap, int outer)
{
    wc_ForkLock* n;
    wc_ForkLock** list = outer ? &forkOuterList : &forkList;
    sem_t* listSem = outer ? &forkOuterSem : &forkListSem;
    int ret = wc_ForkLockInit();
    if (ret != 0)
        return ret;
    if (WOLFSSL_ATOMIC_LOAD(forkListDead)) {
        WOLFSSL_MSG("wc_ForkLock_New: registry dead since a fork");
        return BAD_MUTEX_E;
    }
    n = (wc_ForkLock*)XMALLOC(sizeof(*n), heap, DYNAMIC_TYPE_RNG);
    if (n == NULL)
        return MEMORY_E;
    XMEMSET(n, 0, sizeof(*n));
    n->heap = heap;
    n->outer = (outer != 0);
    if (ForkSemWait(listSem) != 0) {
        XFREE(n, heap, DYNAMIC_TYPE_RNG);
        return BAD_MUTEX_E;
    }
    ret = (sem_init(&n->sem, 0, 1) == 0) ? 0 : BAD_MUTEX_E;
    if (ret == 0) {
#ifdef WC_FORK_HANDOVER
        n->id = ForkNewId(*list, n->outer);
#endif
        n->next = *list;
        n->prev = list;
        if (*list != NULL)
            (*list)->prev = &n->next;
        *list = n;
    }
    (void)sem_post(listSem);
    if (ret != 0) {
        XFREE(n, heap, DYNAMIC_TYPE_RNG);
        return ret;
    }
    *lock = n;
    return 0;
}

WOLFSSL_LOCAL int wc_ForkLock_New(wc_ForkLock** lock, void* heap)
{
    return wc_ForkLock_New_ex(lock, heap, 0);
}

/* Safe on a NULL lock that was never created. */
WOLFSSL_LOCAL void wc_ForkLock_Free(wc_ForkLock** lock)
{
    wc_ForkLock* n;
    sem_t* listSem;
    if (lock == NULL || *lock == NULL)
        return;
    n = *lock;
    listSem = n->outer ? &forkOuterSem : &forkListSem;
    if (WOLFSSL_ATOMIC_LOAD(forkListDead) || ForkSemWait(listSem) != 0) {
        /* No registry to unlink under, so the node stays on the list and
         * is leaked; broken keeps every later handler off it. */
        WOLFSSL_ATOMIC_STORE(n->broken, 1);
        WOLFSSL_MSG("wc_ForkLock_Free: registry unavailable, node leaked");
        *lock = NULL;
        return;
    }
    *n->prev = n->next;
    if (n->next != NULL)
        n->next->prev = n->prev;
    (void)sem_post(listSem);
    (void)sem_destroy(&n->sem);
    XFREE(n, n->heap, DYNAMIC_TYPE_RNG);
    *lock = NULL;
}

/* Cancellation stays off while the lock is held: a reseed reads a device,
 * a cancellation point, and a cancelled holder would strand every fork(). */
WOLFSSL_API int wc_ForkLock_Enter(wc_ForkLock* lock)
{
    int old;
    int ret;
    if (lock == NULL)
        return 0;
    if (WOLFSSL_ATOMIC_LOAD(lock->broken))
        return BAD_MUTEX_E;
    old = wc_CancelDisable();
    /* Holding one, this thread may be what prepare waits for: never wait. */
    if (WOLFSSL_ATOMIC_LOAD(forkPending) && ForkMineNone()) {
        ForkGateWait();
    }
    ret = ForkSemWait(&lock->sem);
#ifdef WC_FORK_HANDOVER
    while ((ret == 0) && (WOLFSSL_ATOMIC_LOAD(forkWantId) == lock->id)) {
        (void)sem_post(&lock->sem);
        ForkWantWait(lock);
        ret = ForkSemWait(&lock->sem);
    }
#endif
    if (ret != 0) {
        wc_CancelRestore(old);
    }
    else if (!ForkMineAdd(lock)) {
        /* Unrecorded means prepare would wait on a lock this thread holds,
         * so refuse it here rather than hand back a fork() that hangs. */
        (void)sem_post(&lock->sem);
        wc_CancelRestore(old);
        ret = BAD_MUTEX_E;
    }
    else {
        lock->cancel = old;
    }
    return ret;
}

WOLFSSL_API   void wc_ForkLock_Exit(wc_ForkLock* lock)
{
    int old;
    if (lock == NULL)
        return;
    old = lock->cancel;
    ForkMineDrop(lock);
    (void)sem_post(&lock->sem);
    wc_CancelRestore(old);
}

WOLFSSL_API   void wc_ForkLock_SetBroken(wc_ForkLock* lock, int broken)
{
    if (lock != NULL)
        WOLFSSL_ATOMIC_STORE(lock->broken, broken);
}

WOLFSSL_LOCAL int wc_ForkLock_Broken(wc_ForkLock* lock)
{
    return (lock != NULL) && WOLFSSL_ATOMIC_LOAD(lock->broken);
}
#endif

#ifdef WC_BARRIER_DATA_USES_SINK
/* Callee of the portable WC_BARRIER_DATA() arm. It is reached through a
 * pointer read with a volatile load, so link time optimization cannot see
 * that the body is empty and drop the escape of the buffer address. */
static void wc_BarrierDataSinkImpl(void* p)
{
    (void)p;
}
static void (* const wc_BarrierDataSinkPtr)(void*) = wc_BarrierDataSinkImpl;

WC_NO_INLINE void wc_BarrierDataSink(void* p)
{
    void (*fn)(void*) =
        *(void (* const volatile *)(void*))&wc_BarrierDataSinkPtr;
    fn(p);
}
#endif /* WC_BARRIER_DATA_USES_SINK */

#if defined(USE_INTEGER_HEAP_MATH) || defined(OPENSSL_EXTRA)
/* Make sure we zero memory even when we do not have ForceZero. */
static void wc_ReallocScrub(void* mem, size_t len)
{
#ifndef WOLFSSL_NO_FORCE_ZERO
    ForceZero(mem, len);
#else
    volatile byte* z = (volatile byte*)mem;
    while (len--) {
        *z++ = 0;
    }
#endif
}

/* Allocates a new buffer on allocation success we copy over the data
 * to the new buffer and zero the old one we return NULL on failure leaving
 * original data untouched */
void *wc_ReallocScrubbed(void *ptr, size_t oldSz, size_t size,
                         void *heap, int type)
{
    void *newPtr;

    (void)heap;
    (void)type;

    if (size == 0) {
        /* rejected: freeing here would make NULL ambiguous with failure */
        return NULL;
    }
    if (ptr == NULL) {
        return XMALLOC(size, heap, type);
    }
    newPtr = XMALLOC(size, heap, type);
    if (newPtr == NULL)
        return NULL; /* original intact and unscrubbed */
    if (newPtr == ptr) {
        /* fixed IO pools hand back the block already in use */
        if (oldSz > size) {
            wc_ReallocScrub((byte*)ptr + size, oldSz - size);
        }
    }
    else {
        XMEMCPY(newPtr, ptr, (oldSz < size) ? oldSz : size);
        wc_ReallocScrub(ptr, oldSz);
    }
    XFREE(ptr, heap, type);
    return newPtr;
}
#endif /* USE_INTEGER_HEAP_MATH || OPENSSL_EXTRA */

/* Used to initialize state for wolfcrypt
   return 0 on success
 */
WOLFSSL_ABI
int wolfCrypt_Init(void)
{
    int ret;
#if defined(HAVE_THREAD_LS) && !defined(NO_THREAD_LS) && defined(__GNUC__)
    /* If thread-local storage is available, use it to prevent deadlock on
     * recursion.  We only do this when __GNUC__ -- this code is known to cause
     * internal compiler faults on Watcom, and is probably problematic on other
     * non-_GNUC__ targets besides.
     */
    static THREAD_LS_T int in_init = 0;
    if (in_init)
        return DEADLOCK_AVERTED_E;
    #define WOLFCRYPT_INIT_RAISE_BAD_STATE() do {                \
            in_init = 0;                                         \
            WC_INIT_STATE_RAISE_BAD_STATE(wolfcrypt_init_state); \
            return ret;                                          \
    } while (0)
#else
    #define WOLFCRYPT_INIT_RAISE_BAD_STATE() do {                \
            WC_INIT_STATE_RAISE_BAD_STATE(wolfcrypt_init_state); \
            return ret;                                          \
    } while (0)
#endif

    ret = wc_local_InitUp(&wolfcrypt_init_state);
    if (ret < 0)
        return ret;
    else if (ret == WC_INIT_STATE_INITED)
        return 0;
    else {
        WOLFSSL_ENTER("wolfCrypt_Init");

#if defined(HAVE_THREAD_LS) && !defined(NO_THREAD_LS) && defined(__GNUC__)
        in_init = 1;
#endif

    #if defined(__aarch64__) && defined(WOLFSSL_ARMASM_BARRIER_DETECT)
        aarch64_use_sb = IS_AARCH64_SB(cpuid_get_flags());
    #endif

    #ifdef WOLFSSL_CHECK_MEM_ZERO
        /* Initialize the mutex for access to the list of memory locations that
         * must be freed. */
        wc_MemZero_Init();
    #endif
    #ifdef WOLFSSL_MEM_FAIL_COUNT
        wc_MemFailCount_Init();
    #endif

    #ifdef WOLFSSL_FORCE_MALLOC_FAIL_TEST
        {
            word32 rngMallocFail;
            time_t seed = time(NULL);
            srand((word32)seed);
            rngMallocFail = rand() % 2000; /* max 2000 */
            fprintf(stderr, "\n--- RNG MALLOC FAIL AT %u ---\n", rngMallocFail);
            wolfSSL_SetMemFailCount(rngMallocFail);
        }
    #endif

    #ifdef WOLF_CRYPTO_CB
        wc_CryptoCb_Init();
    #endif

    #ifdef WOLFSSL_ASYNC_CRYPT
        ret = wolfAsync_HardwareStart();
        if (ret != 0) {
            WOLFSSL_MSG("Async hardware start failed");
            /* don't return failure, allow operation to continue */
        }
    #endif

    #if defined(WOLFSSL_RENESAS_TSIP)
        ret = tsip_Open( );
        if( ret != TSIP_SUCCESS ) {
            WOLFSSL_MSG("RENESAS TSIP Open failed");
            /* not return 1 since WOLFSSL_SUCCESS=1*/
            ret = WC_FAILURE;
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    #if defined(WOLFSSL_RENESAS_RX64_HASH)
    ret = rx64_hw_Open();
    if( ret != 0 ) {
        WOLFSSL_MSG("Renesas RX64 HW Open failed");
        /* not return 1 since WOLFSSL_SUCCESS=1*/
        ret = WC_FAILURE;
        WOLFCRYPT_INIT_RAISE_BAD_STATE();
    }
    #endif

    #if defined(WOLFSSL_RENESAS_FSPSM)
        ret = wc_fspsm_Open( );
        if( ret != FSP_SUCCESS ) {
            WOLFSSL_MSG("RENESAS SCE Open failed");
            /* not return 1 since WOLFSSL_SUCCESS=1*/
            ret = WC_FAILURE;
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    #if defined(WOLFSSL_TRACK_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY)
        ret = InitMemoryTracker();
        if (ret != 0) {
            WOLFSSL_MSG("InitMemoryTracker failed");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    #if defined(WOLFSSL_USE_SAVE_VECTOR_REGISTERS) && defined(WOLFSSL_LINUXKM)
        ret = wc_linuxkm_allocate_svr_states();
        if (ret != 0) {
            WOLFSSL_MSG("wc_linuxkm_allocate_svr_states failed");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    #if WOLFSSL_CRYPT_HW_MUTEX
        /* If crypto hardware mutex protection is enabled, then initialize it */
        ret = wolfSSL_CryptHwMutexInit();
        if (ret != 0) {
            WOLFSSL_MSG("Hw crypt mutex init failed");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    /* The Agilex 5 SDM is an optional accelerator: contexts on its devId use
     * software when it is absent, and its device key APIs report the error. */
    #if defined(WOLFSSL_ALTERA_FCS) && defined(WOLF_CRYPTO_CB)
        ret = wc_AlteraFcsCryptoCb_RegisterDeviceMask(
                WOLFSSL_ALTERA_FCS_DEVID, WOLFSSL_ALTERA_FCS_AUTO_MASK);
        if (ret != 0) {
            WOLFSSL_MSG("Altera FCS unavailable; using software fallback");
            ret = 0;
        }
    #endif

    #ifdef WC_RNG_LOCK_ATFORK
        /* here, before the app has threads, so no fork can race it; after the
         * Altera FCS handlers, as its callbacks run under these locks */
        ret = wc_ForkLockInit();
        if (ret != 0) {
            WOLFSSL_MSG("RNG fork handler registration failed");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    #if defined(FREESCALE_LTC_TFM) || defined(FREESCALE_LTC_ECC)
        ret = ksdk_port_init();
        if (ret != 0) {
            WOLFSSL_MSG("KSDK port init failed");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    /* Crypto Callbacks only works on AES for MAX32666/5 HW */
    #if defined(MAX3266X_AES) && defined(WOLF_CRYPTO_CB)
        ret = wc_CryptoCb_RegisterDevice(WOLFSSL_MAX3266X_DEVID, wc_MxcCryptoCb,
                                            NULL);
        if (ret != 0) {
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    /* Register the Versal Gen2 ASU device so wolfCrypt operations route to the
     * ASU hardware. Registering also brings the ASU client up. */
    #if defined(WOLFSSL_VERSAL_GEN2_ASU) && defined(WOLF_CRYPTO_CB)
        ret = wc_AsuCryptoCb_RegisterDevice(WOLFSSL_VERSAL_GEN2_ASU_DEVID);
        if (ret != 0) {
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    /* Optional S32K3 HSE auto-registration: best-effort so software crypto
     * stays usable if HSE firmware has not raised INIT_OK yet. */
    #if defined(WOLFSSL_S32K3) && defined(WOLF_CRYPTO_CB) && \
        defined(WOLFSSL_S32K3_AUTO_REGISTER)
        if (wc_S32K3_CryptoCb_RegisterDevice(WOLFSSL_S32_DEVID) != 0) {
            WOLFSSL_MSG("S32K3 HSE unavailable; auto-register skipped");
        }
    #endif

    /* Register the Silicon Labs Secure Element device so wolfCrypt operations
     * route to the SE. sl_se_init() runs further down in this function. */
    #if defined(WOLFSSL_SILABS_CRYPTOCB) && defined(WOLF_CRYPTO_CB)
        ret = wc_SilabsCryptoCb_RegisterDevice(WOLFSSL_SILABS_DEVID);
        if (ret != 0) {
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif
    #if defined(MAX3266X_RTC)
        ret = wc_MXC_RTC_Init();
        if (ret != 0) {
            WOLFSSL_MSG("MXC RTC Init Failed");
            ret = WC_HW_E;
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    #if defined(WOLFSSL_TI_AM64X_R5)
        ret = ti_sa2ul_port_init();
        if (ret != 0) {
            WOLFSSL_MSG("TI AM64x Init Failed");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    #if defined(WOLFSSL_ATMEL) || defined(WOLFSSL_ATECC508A) || \
        defined(WOLFSSL_ATECC608A) || defined(WOLFSSL_MICROCHIP_TA100)
        ret = atmel_init();
        if (ret != 0) {
            WOLFSSL_MSG("CryptoAuthLib init failed");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif
    #ifdef WOLFSSL_STSAFE
        ret = stsafe_interface_init();
        if (ret != 0) {
            WOLFSSL_MSG("STSAFE init failed");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif
    #if defined(WOLFSSL_TROPIC01)
        ret = Tropic01_Init();
        if (ret != 0) {
            WOLFSSL_MSG("Tropic01 init failed");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif
    #if defined(WOLFSSL_PSOC6_CRYPTO)
        ret = psoc6_crypto_port_init();
        if (ret != 0) {
            WOLFSSL_MSG("PSoC6 crypto engine init failed");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    #ifdef MAXQ10XX_MODULE_INIT
        ret = maxq10xx_port_init();
        if (ret != 0) {
            WOLFSSL_MSG("MAXQ10xx port init failed");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    #ifdef WOLFSSL_SILABS_SE_TYPES
        /* init handles if it is already initialized */
        ret = sl_se_init();
        if (ret != 0) {
            WOLFSSL_MSG("SiLabs SE Manager init failed");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    #if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_INIT)
        /* An application may need runtime SCP03 keys to open the SE05x
         * before calling wolfCrypt_Init(). Keep that configured session
         * instead of trying to replace it with the compiled-in defaults. */
        if (wc_se050_get_session() == NULL) {
            ret = wc_se050_init(NULL);
            if (ret != 0) {
                WOLFSSL_MSG("SE050 init failed");
                WOLFCRYPT_INIT_RAISE_BAD_STATE();
            }
        }
    #endif

    #ifdef WOLFSSL_ELS_PKC
        ret = wc_ElsPkc_Init();
        if (ret != 0) {
            WOLFSSL_MSG("EdgeLock (ELS/PKC) init failed");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    #ifdef WOLFSSL_ARMASM
        WOLFSSL_MSG("Using ARM hardware acceleration");
    #endif

    #ifdef WOLFSSL_AFALG
        WOLFSSL_MSG("Using AF_ALG for crypto acceleration");
    #endif

    #if !defined(WOLFCRYPT_ONLY) && defined(OPENSSL_EXTRA)
        wolfSSL_EVP_init();
    #endif

    #if defined(OPENSSL_EXTRA) || defined(DEBUG_WOLFSSL_VERBOSE)
        if ((ret = wc_LoggingInit()) != 0) {
            WOLFSSL_MSG("Error creating logging mutex");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    #if defined(WOLFSSL_HAVE_PSA)
        if ((ret = wc_psa_init()) != 0) {
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

    #if defined(USE_WINDOWS_API) && defined(WIN_REUSE_CRYPT_HANDLE) && \
        !defined(CUSTOM_RAND_GENERATE_BLOCK)
        /* A failure here should not happen, but if it does the actual RNG seed
         * call will fail. This init is for a shared crypt provider handle for
         * RNG */
        (void)wc_WinCryptHandleInit();
    #endif

    #ifdef HAVE_ENTROPY_MEMUSE
        ret = Entropy_Init();
        if (ret != 0) {
            WOLFSSL_MSG("Error initializing entropy");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif

#ifdef HAVE_ECC
    #ifdef FP_ECC
        wc_ecc_fp_init();
    #endif
    #ifdef ECC_CACHE_CURVE
        if ((ret = wc_ecc_curve_cache_init()) != 0) {
            WOLFSSL_MSG("Error creating curve cache");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif
    #if defined(HAVE_OID_ENCODING) && (!defined(HAVE_FIPS) || \
            (defined(FIPS_VERSION_GE) && FIPS_VERSION_GE(6,0)))
        if ((ret = wc_ecc_oid_cache_init()) != 0) {
            WOLFSSL_MSG("Error creating ECC oid cache");
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
    #endif
#endif

#ifdef WOLFSSL_SCE
        ret = (int)WOLFSSL_SCE_GSCE_HANDLE.p_api->open(
                WOLFSSL_SCE_GSCE_HANDLE.p_ctrl, WOLFSSL_SCE_GSCE_HANDLE.p_cfg);
        if (ret == SSP_ERR_CRYPTO_SCE_ALREADY_OPEN) {
            WOLFSSL_MSG("SCE already open");
            ret = 0;
        }
        if (ret != SSP_SUCCESS) {
            WOLFSSL_MSG("Error opening SCE");
            ret = WC_FAILURE;
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
#endif

#if defined(WOLFSSL_DEVCRYPTO)
        if ((ret = wc_DevCryptoInit()) != 0) {
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
#endif

#if defined(WOLFSSL_CAAM)
        if ((ret = wc_caamInit()) != 0) {
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
#endif

#if defined(WOLFSSL_SEC_QORIQ)
        /* A part without the security engine is not an error: the SEC is
         * only fitted on the "E" orderable variants, and everything simply
         * stays in software there. */
        ret = wc_SecQoriqInit();
        if (ret == WC_NO_ERR_TRACE(NOT_COMPILED_IN)) {
            ret = 0;
        }
        else if (ret != 0) {
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
#endif

#if defined(HAVE_ARIA)
        if ((ret = wc_AriaInit()) != 0) {
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
#endif

#ifdef WOLFSSL_IMXRT_DCP
        if ((ret = wc_dcp_init()) != 0) {
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
#endif

#ifdef WOLFSSL_NXP_CASPER
        if ((ret = wc_casper_init()) != 0) {
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
#endif
#ifdef WOLFSSL_NXP_HASHCRYPT
        if ((ret = wc_hashcrypt_init()) != 0) {
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
#endif

#if defined(WOLFSSL_DSP) && !defined(WOLFSSL_DSP_BUILD)
        if ((ret = wolfSSL_InitHandle()) != 0) {
            WOLFCRYPT_INIT_RAISE_BAD_STATE();
        }
        rpcmem_init();
#endif


#undef WOLFCRYPT_INIT_RAISE_BAD_STATE

#if defined(HAVE_THREAD_LS) && !defined(NO_THREAD_LS) && defined(__GNUC__)
        in_init = 0;
#endif
        return wc_local_InitUpDone(&wolfcrypt_init_state);
    }
    /* not reached */
}

#if defined(WOLFSSL_TRACK_MEMORY_VERBOSE) && !defined(WOLFSSL_STATIC_MEMORY)
long wolfCrypt_heap_peakAllocs_checkpoint(void) {
    long ret = ourMemStats.peakAllocsTripOdometer;
    ourMemStats.peakAllocsTripOdometer = ourMemStats.totalAllocs -
        ourMemStats.totalDeallocs;
    return ret;
}
long wolfCrypt_heap_peakBytes_checkpoint(void) {
    long ret = ourMemStats.peakBytesTripOdometer;
    ourMemStats.peakBytesTripOdometer = ourMemStats.currentBytes;
    return ret;
}
#endif

/* return success value is the same as wolfCrypt_Init */
WOLFSSL_ABI
int wolfCrypt_Cleanup(void)
{
    int ret;

    ret = wc_local_InitDown(&wolfcrypt_init_state);
    if (ret < 0) {
        if (ret == WC_NO_ERR_TRACE(ALREADY_E))
            WOLFSSL_MSG("wolfCrypt_Cleanup() called during or after prior final cleanup.");
        else if (ret == WC_NO_ERR_TRACE(BAD_STATE_E))
            WOLFSSL_MSG("wolfCrypt_Cleanup() failed: bad internal state.");
#ifdef WC_INIT_ERROR_WHEN_CONTENDED
        else if (ret == WC_NO_ERR_TRACE(BUSY_E))
            WOLFSSL_MSG("wolfCrypt_Cleanup() failed with BUSY_E -- retry.");
#endif
        else
            WOLFSSL_MSG("wolfCrypt_Cleanup() failed with unexpected error.");
        return ret;
    }
    else if (ret == WC_INIT_STATE_INITED)
        return 0;
    else {
#ifdef WOLF_CRYPTO_CB
        /* Altera FCS unregisters through this loop too, so an abort on a
         * different device's BUSY_E leaves its SDM session intact. */
        ret = wc_CryptoCb_Cleanup();
        if (ret != 0) {
            int ret2 = wc_local_InitDownAbort(&wolfcrypt_init_state);
            return (ret2 == 0) ? ret : ret2;
        }
#endif
        ret = 0;

        WOLFSSL_ENTER("wolfCrypt_Cleanup");

#ifdef HAVE_ECC
    #ifdef FP_ECC
        wc_ecc_fp_free();
    #endif
    #ifdef ECC_CACHE_CURVE
        wc_ecc_curve_cache_free();
    #endif
    #if defined(HAVE_OID_ENCODING) && (!defined(HAVE_FIPS) || \
            (defined(FIPS_VERSION_GE) && FIPS_VERSION_GE(6,0)))
        wc_ecc_oid_cache_free();
    #endif
#endif /* HAVE_ECC */

    #ifdef WC_RNG_HAVE_GLOBAL_FALLBACK_RNG
        (void)wc_RNG_global_fallback_free();
    #endif

    #if defined(OPENSSL_EXTRA) || defined(DEBUG_WOLFSSL_VERBOSE)
        {
            int ret2 = wc_LoggingCleanup();
            if (ret == 0)
                ret = ret2;
        }
    #endif

    #if defined(WOLFSSL_TRACK_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY)
        ShowMemoryTracker();
    #endif

    #ifdef WOLFSSL_ASYNC_CRYPT
        wolfAsync_HardwareStop();
    #endif

    #ifdef WOLFSSL_RENESAS_TSIP
        tsip_Close();
    #endif

    #if defined(WOLFSSL_RENESAS_RX64_HASH)
        rx64_hw_Close();
    #endif

    #if defined(WOLFSSL_RENESAS_FSPSM)
        wc_fspsm_Close();
    #endif

    #ifdef WOLFSSL_SCE
        WOLFSSL_SCE_GSCE_HANDLE.p_api->close(WOLFSSL_SCE_GSCE_HANDLE.p_ctrl);
    #endif

    #ifdef WOLFSSL_ELS_PKC
        {
            int ret2 = wc_ElsPkc_Cleanup();
            if (ret == 0)
                ret = ret2;
        }
    #endif
    #if defined(WOLFSSL_CAAM)
        wc_caamFree();
    #endif
    #if defined(WOLFSSL_SEC_QORIQ)
        wc_SecQoriqFree();
    #endif
    #if defined(WOLFSSL_S32K3) && defined(WOLF_CRYPTO_CB)
        wc_HSE_TransportDeInit();
    #endif
    #if defined(WOLFSSL_TI_AM64X_R5)
        ti_sa2ul_port_cleanup();
    #endif
    /* Unregister before sl_se_deinit(). wc_CryptoCb_Cleanup() further down
     * would also clear the device, but it runs after the SE is torn down, so
     * the unregister command would reach the callback with no SE behind it. */
    #if defined(WOLFSSL_SILABS_CRYPTOCB) && defined(WOLF_CRYPTO_CB)
        {
            int ret2 = wc_SilabsCryptoCb_UnRegisterDevice(WOLFSSL_SILABS_DEVID);
            if (ret == 0)
                ret = ret2;
        }
    #endif
    #ifdef WOLFSSL_SILABS_SE_TYPES
        {
            int ret2 = sl_se_deinit();
            if (ret == 0)
                ret = ret2;
        }
    #endif
    #if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_INIT)
        if (wc_se050_get_session() != NULL) {
            int ret2 = wc_se050_close();

            /* A session installed with wc_se050_set_config() is owned by the
             * application and wc_se050_close() deliberately rejects it. */
            if ((ret == 0) && (ret2 != WC_NO_ERR_TRACE(BAD_STATE_E)))
                ret = ret2;
        }
    #endif
    #if defined(WOLFSSL_TROPIC01)
        Tropic01_Deinit();
    #endif
    #if defined(WOLFSSL_RENESAS_TSIP)
        tsip_Close();
    #endif
    #if defined(WOLFSSL_DEVCRYPTO)
        wc_DevCryptoCleanup();
    #endif
    #if defined(WOLFSSL_DSP) && !defined(WOLFSSL_DSP_BUILD)
        rpcmem_deinit();
        wolfSSL_CleanupHandle();
    #endif
    #if defined(WOLFSSL_USE_SAVE_VECTOR_REGISTERS) && defined(WOLFSSL_LINUXKM)
        wc_linuxkm_free_svr_states();
    #endif

    #ifdef HAVE_ENTROPY_MEMUSE
        Entropy_Final();
    #endif

    #if defined(USE_WINDOWS_API) && defined(WIN_REUSE_CRYPT_HANDLE) && \
        !defined(CUSTOM_RAND_GENERATE_BLOCK)
        wc_WinCryptHandleCleanup();
    #endif

    #if defined(WOLFSSL_MEM_FAIL_COUNT) && defined(WOLFCRYPT_ONLY)
        wc_MemFailCount_Free();
    #endif
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        /* Free the mutex for access to the list of memory locations that
         * must be freed. */
        wc_MemZero_Free();
    #endif


        {
            int ret2 = wc_local_InitDownDone(&wolfcrypt_init_state);
            if (ret == 0)
                ret = ret2;
        }

        return ret;
    }

    /* not reached */
}

#ifndef NO_FILESYSTEM

/* Helpful function to load file into allocated buffer */
int wc_FileLoad(const char* fname, unsigned char** buf, size_t* bufLen,
    void* heap)
{
    int ret;
    ssize_t fileSz;
    XFILE f;

    if (fname == NULL || buf == NULL || bufLen == NULL) {
        return BAD_FUNC_ARG;
    }

    /* set defaults */
    *buf = NULL;
    *bufLen = 0;

    /* open file (read-only binary) */
    f = XFOPEN(fname, "rb");
    if (!f) {
        WOLFSSL_MSG("wc_LoadFile file load error");
        return BAD_PATH_ERROR;
    }

    if (XFSEEK(f, 0, XSEEK_END) != 0) {
        WOLFSSL_MSG("wc_LoadFile file seek error");
        XFCLOSE(f);
        return BAD_PATH_ERROR;
    }
    fileSz = XFTELL(f);
    if (fileSz < 0) {
        WOLFSSL_MSG("wc_LoadFile ftell error");
        XFCLOSE(f);
        return BAD_PATH_ERROR;
    }
    if (XFSEEK(f, 0, XSEEK_SET) != 0) {
        WOLFSSL_MSG("wc_LoadFile file seek error");
        XFCLOSE(f);
        return BAD_PATH_ERROR;
    }
    if (fileSz > 0) {
        *bufLen = (size_t)fileSz;
        *buf = (byte*)XMALLOC(*bufLen, heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (*buf == NULL) {
            WOLFSSL_MSG("wc_LoadFile memory error");
            ret = MEMORY_E;
        }
        else {
            size_t readLen = XFREAD(*buf, 1, *bufLen, f);

            /* check response code */
            ret = (readLen == *bufLen) ? 0 : -1;
        }
    }
    else {
        ret = BUFFER_E;
    }
    XFCLOSE(f);

    (void)heap;

    return ret;
}

#if !defined(NO_WOLFSSL_DIR) && \
    !defined(WOLFSSL_NUCLEUS) && !defined(WOLFSSL_NUCLEUS_1_2)
/* File Handling Helper */
/* returns 0 if file exists, WC_ISFILEEXIST_NOFILE if file doesn't exist */
int wc_FileExists(const char* fname)
{
    struct ReadDirCtx ctx;

    XMEMSET(&ctx, 0, sizeof(ctx));

    if (fname == NULL)
        return 0;

    if (XSTAT(fname, &ctx.s) != 0) {
         WOLFSSL_MSG("stat on name failed");
         return BAD_PATH_ERROR;
    } else {
#if defined(USE_WINDOWS_API)
        if (XS_ISREG(ctx.s.st_mode)) {
            return 0;
        }
#elif defined(WOLFSSL_ZEPHYR)
        if (XS_ISREG(ctx.s.type)) {
            return 0;
        }
#elif defined(WOLFSSL_TELIT_M2MB)
        if (XS_ISREG(ctx.s.st_mode)) {
            return 0;
        }
#else
        if (XS_ISREG(ctx.s.st_mode)) {
            return 0;
        }
#endif
    }
    return WC_ISFILEEXIST_NOFILE;
}

/* File Handling Helpers */
/* returns 0 if file found, WC_READDIR_NOFILE if no files or negative error */
int wc_ReadDirFirst(ReadDirCtx* ctx, const char* path, char** name)
{
    int ret = WC_READDIR_NOFILE; /* default to no files found */
    int pathLen = 0;

    if (name)
        *name = NULL;

    if (ctx != NULL)
        XMEMSET(ctx, 0, sizeof(ReadDirCtx));

    if (ctx == NULL || path == NULL) {
        return BAD_FUNC_ARG;
    }

    pathLen = (int)XSTRLEN(path);

#ifdef USE_WINDOWS_API
    if (pathLen > MAX_FILENAME_SZ - 3)
        return BAD_PATH_ERROR;

    XSTRNCPY(ctx->name, path, MAX_FILENAME_SZ - 3);
    XSTRNCPY(ctx->name + pathLen, "\\*", (size_t)(MAX_FILENAME_SZ - pathLen));

    ctx->hFind = FindFirstFileA(ctx->name, &ctx->FindFileData);
    if (ctx->hFind == INVALID_HANDLE_VALUE) {
        WOLFSSL_MSG("FindFirstFile for path verify locations failed");
        return BAD_PATH_ERROR;
    }

    do {
        if (!(ctx->FindFileData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            int dnameLen = (int)XSTRLEN(ctx->FindFileData.cFileName);

            if (pathLen + dnameLen + 2 > MAX_FILENAME_SZ) {
                return BAD_PATH_ERROR;
            }
            XSTRNCPY(ctx->name, path, (size_t)pathLen + 1);
            ctx->name[pathLen] = '\\';
            XSTRNCPY(ctx->name + pathLen + 1,
                     ctx->FindFileData.cFileName,
                     (size_t)(MAX_FILENAME_SZ - pathLen - 1));
            if (name)
                *name = ctx->name;
            return 0;
        }
    } while (FindNextFileA(ctx->hFind, &ctx->FindFileData));

#elif defined(INTIME_RTOS)
    if (pathLen > MAX_FILENAME_SZ - 3)
        return BAD_PATH_ERROR;

    XSTRNCPY(ctx->name, path, MAX_FILENAME_SZ - 3);
    XSTRNCPY(ctx->name + pathLen, "\\*", MAX_FILENAME_SZ - pathLen);

    if (!IntimeFindFirst(ctx->name, &ctx->FindFileData)) {
        WOLFSSL_MSG("FindFirstFile for path verify locations failed");
        return BAD_PATH_ERROR;
    }

    do {
        int dnameLen = (int)XSTRLEN(IntimeFilename(ctx));

        if (pathLen + dnameLen + 2 > MAX_FILENAME_SZ) {
            return BAD_PATH_ERROR;
        }
        XSTRNCPY(ctx->name, path, pathLen + 1);
        ctx->name[pathLen] = '\\';
        XSTRNCPY(ctx->name + pathLen + 1,
                 IntimeFilename(ctx),
                 MAX_FILENAME_SZ - pathLen - 1);
        if (0 == wc_FileExists(ctx->name)) {
            if (name)
                *name = ctx->name;
            return 0;
        }
    } while (IntimeFindNext(&ctx->FindFileData));

#elif defined(WOLFSSL_ZEPHYR)
    if (fs_opendir(&ctx->dir, path) != 0) {
        WOLFSSL_MSG("opendir path verify locations failed");
        return BAD_PATH_ERROR;
    }
    ctx->dirp = &ctx->dir;

    while ((fs_readdir(&ctx->dir, &ctx->entry)) != 0) {
        int dnameLen = (int)XSTRLEN(ctx->entry.name);

        if (pathLen + dnameLen + 2 >= MAX_FILENAME_SZ) {
            ret = BAD_PATH_ERROR;
            break;
        }
        XSTRNCPY(ctx->name, path, pathLen + 1);
        ctx->name[pathLen] = '/';

        /* Use dnameLen + 1 for GCC 8 warnings of truncating d_name. Because
         * of earlier check it is known that dnameLen is less than
         * MAX_FILENAME_SZ - (pathLen + 2)  so dnameLen +1 will fit */
        XSTRNCPY(ctx->name + pathLen + 1, ctx->entry.name, dnameLen + 1);
        if ((ret = wc_FileExists(ctx->name)) == 0) {
            if (name)
                *name = ctx->name;
            return 0;
        }
    }
#elif defined(WOLFSSL_TELIT_M2MB)
    ctx->dir = m2mb_fs_opendir((const CHAR*)path);
    if (ctx->dir == NULL) {
        WOLFSSL_MSG("opendir path verify locations failed");
        return BAD_PATH_ERROR;
    }

    while ((ctx->entry = m2mb_fs_readdir(ctx->dir)) != NULL) {
        int dnameLen = (int)XSTRLEN(ctx->entry->d_name);

        if (pathLen + dnameLen + 2 >= MAX_FILENAME_SZ) {
            ret = BAD_PATH_ERROR;
            break;
        }
        XSTRNCPY(ctx->name, path, pathLen + 1);
        ctx->name[pathLen] = '/';

        /* Use dnameLen + 1 for GCC 8 warnings of truncating d_name. Because
         * of earlier check it is known that dnameLen is less than
         * MAX_FILENAME_SZ - (pathLen + 2)  so dnameLen +1 will fit */
        XSTRNCPY(ctx->name + pathLen + 1, ctx->entry->d_name, dnameLen + 1);

        if ((ret = wc_FileExists(ctx->name)) == 0) {
            if (name)
                *name = ctx->name;
            return 0;
        }
    }
#else
    ctx->dir = opendir(path);
    if (ctx->dir == NULL) {
        WOLFSSL_MSG("opendir path verify locations failed");
        return BAD_PATH_ERROR;
    }

    while ((ctx->entry = readdir(ctx->dir)) != NULL) {
        int dnameLen = (int)XSTRLEN(ctx->entry->d_name);

        if (pathLen + dnameLen + 2 >= MAX_FILENAME_SZ) {
            ret = BAD_PATH_ERROR;
            break;
        }
        XSTRNCPY(ctx->name, path, (size_t)pathLen + 1);
        ctx->name[pathLen] = '/';

        /* Use dnameLen + 1 for GCC 8 warnings of truncating d_name. Because
         * of earlier check it is known that dnameLen is less than
         * MAX_FILENAME_SZ - (pathLen + 2)  so dnameLen +1 will fit */
        XSTRNCPY(ctx->name + pathLen + 1, ctx->entry->d_name, (size_t)dnameLen + 1);
        if ((ret = wc_FileExists(ctx->name)) == 0) {
            if (name)
                *name = ctx->name;
            return 0;
        }
    }
#endif
    wc_ReadDirClose(ctx);

    return ret;
}

/* returns 0 if file found, WC_READDIR_NOFILE if no more files */
int wc_ReadDirNext(ReadDirCtx* ctx, const char* path, char** name)
{
    int ret = WC_READDIR_NOFILE; /* default to no file found */
    int pathLen = 0;

    if (name)
        *name = NULL;

    if (ctx == NULL || path == NULL) {
        return BAD_FUNC_ARG;
    }

    XMEMSET(ctx->name, 0, MAX_FILENAME_SZ);
    pathLen = (int)XSTRLEN(path);

#ifdef USE_WINDOWS_API
    while (FindNextFileA(ctx->hFind, &ctx->FindFileData)) {
        if (!(ctx->FindFileData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            int dnameLen = (int)XSTRLEN(ctx->FindFileData.cFileName);

            if (pathLen + dnameLen + 2 > MAX_FILENAME_SZ) {
                return BAD_PATH_ERROR;
            }
            XSTRNCPY(ctx->name, path, (size_t)pathLen + 1);
            ctx->name[pathLen] = '\\';
            XSTRNCPY(ctx->name + pathLen + 1,
                     ctx->FindFileData.cFileName,
                     (size_t)(MAX_FILENAME_SZ - pathLen - 1));
            if (name)
                *name = ctx->name;
            return 0;
        }
    }

#elif defined(INTIME_RTOS)
    while (IntimeFindNext(&ctx->FindFileData)) {
        int dnameLen = (int)XSTRLEN(IntimeFilename(ctx));

        if (pathLen + dnameLen + 2 > MAX_FILENAME_SZ) {
            return BAD_PATH_ERROR;
        }
        XSTRNCPY(ctx->name, path, pathLen + 1);
        ctx->name[pathLen] = '\\';
        XSTRNCPY(ctx->name + pathLen + 1,
                 IntimeFilename(ctx),
                 MAX_FILENAME_SZ - pathLen - 1);
        if (0 == wc_FileExists(ctx->name)) {
            if (name)
                *name = ctx->name;
            return 0;
        }
    }

#elif defined(WOLFSSL_ZEPHYR)
    while ((fs_readdir(&ctx->dir, &ctx->entry)) != 0) {
        int dnameLen = (int)XSTRLEN(ctx->entry.name);

        if (pathLen + dnameLen + 2 >= MAX_FILENAME_SZ) {
            ret = BAD_PATH_ERROR;
            break;
        }
        XSTRNCPY(ctx->name, path, pathLen + 1);
        ctx->name[pathLen] = '/';
        /* Use dnameLen + 1 for GCC 8 warnings of truncating d_name. Because
         * of earlier check it is known that dnameLen is less than
         * MAX_FILENAME_SZ - (pathLen + 2) so that dnameLen +1 will fit */
        XSTRNCPY(ctx->name + pathLen + 1, ctx->entry.name, dnameLen + 1);

       if ((ret = wc_FileExists(ctx->name)) == 0) {
            if (name)
                *name = ctx->name;
            return 0;
        }
    }
#elif defined(WOLFSSL_TELIT_M2MB)
    while ((ctx->entry = m2mb_fs_readdir(ctx->dir)) != NULL) {
        int dnameLen = (int)XSTRLEN(ctx->entry->d_name);

        if (pathLen + dnameLen + 2 >= MAX_FILENAME_SZ) {
            ret = BAD_PATH_ERROR;
            break;
        }
        XSTRNCPY(ctx->name, path, pathLen + 1);
        ctx->name[pathLen] = '/';

        /* Use dnameLen + 1 for GCC 8 warnings of truncating d_name. Because
         * of earlier check it is known that dnameLen is less than
         * MAX_FILENAME_SZ - (pathLen + 2)  so dnameLen +1 will fit */
        XSTRNCPY(ctx->name + pathLen + 1, ctx->entry->d_name, dnameLen + 1);

        if ((ret = wc_FileExists(ctx->name)) == 0) {
            if (name)
                *name = ctx->name;
            return 0;
        }
    }
#else
    while ((ctx->entry = readdir(ctx->dir)) != NULL) {
        int dnameLen = (int)XSTRLEN(ctx->entry->d_name);

        if (pathLen + dnameLen + 2 >= MAX_FILENAME_SZ) {
            ret = BAD_PATH_ERROR;
            break;
        }
        XSTRNCPY(ctx->name, path, (size_t)pathLen + 1);
        ctx->name[pathLen] = '/';
        /* Use dnameLen + 1 for GCC 8 warnings of truncating d_name. Because
         * of earlier check it is known that dnameLen is less than
         * MAX_FILENAME_SZ - (pathLen + 2) so that dnameLen +1 will fit */
        XSTRNCPY(ctx->name + pathLen + 1, ctx->entry->d_name, (size_t)dnameLen + 1);

        if ((ret = wc_FileExists(ctx->name)) == 0) {
            if (name)
                *name = ctx->name;
            return 0;
        }
    }
#endif

    wc_ReadDirClose(ctx);

    return ret;
}

void wc_ReadDirClose(ReadDirCtx* ctx)
{
    if (ctx == NULL) {
        return;
    }

#ifdef USE_WINDOWS_API
    if (ctx->hFind != INVALID_HANDLE_VALUE) {
        FindClose(ctx->hFind);
        ctx->hFind = INVALID_HANDLE_VALUE;
    }

#elif defined(INTIME_RTOS)
    IntimeFindClose(&ctx->FindFileData);

#elif defined(WOLFSSL_ZEPHYR)
    if (ctx->dirp) {
        fs_closedir(ctx->dirp);
        ctx->dirp = NULL;
    }
#elif defined(WOLFSSL_TELIT_M2MB)
    if (ctx->dir) {
        m2mb_fs_closedir(ctx->dir);
        ctx->dir = NULL;
    }
#else
    if (ctx->dir) {
        if (closedir(ctx->dir) < 0)
            WOLFSSL_MSG("closedir() failed");
        ctx->dir = NULL;
    }
#endif
}

#endif /* !NO_WOLFSSL_DIR */
#endif /* !NO_FILESYSTEM */

#if !defined(NO_FILESYSTEM) && defined(WOLFSSL_ZEPHYR)
XFILE z_fs_open(const char* filename, const char* mode)
{
    XFILE file;
    fs_mode_t flags = 0;

    if (mode == NULL)
        return NULL;

    /* Parse mode */
    switch (*mode++) {
        case 'r':
            flags |= FS_O_READ;
            break;
        case 'w':
            flags |= FS_O_WRITE|FS_O_CREATE;
            break;
        case 'a':
            flags |= FS_O_APPEND|FS_O_CREATE;
            break;
        default:
            return NULL;
    }

    /* Ignore binary flag */
    if (*mode == 'b')
        mode++;
    if (*mode == '+') {
        flags |= FS_O_READ;
        /* Don't add write flag if already appending */
        if (!(flags & FS_O_APPEND))
            flags |= FS_O_RDWR;
    }
    /* Ignore binary flag */
    if (*mode == 'b')
        mode++;
    /* Incorrect mode string */
    if (*mode != '\0')
        return NULL;

    file = (XFILE)XMALLOC(sizeof(*file), NULL, DYNAMIC_TYPE_FILE);
    if (file != NULL) {
        fs_file_t_init(file);
        if (fs_open(file, filename, flags) != 0) {
            XFREE(file, NULL, DYNAMIC_TYPE_FILE);
            file = NULL;
        }
    }

    return file;
}

int z_fs_close(XFILE file)
{
    int ret;

    if (file == NULL)
        return -1;
    ret = (fs_close(file) == 0) ? 0 : -1;

    XFREE(file, NULL, DYNAMIC_TYPE_FILE);

    return ret;
}

/* Rewind the file pointer to the beginning of the file */
/* This is not a 'rewind' is not supported in Zephyr so */
/* use fs_seek to move the file pointer to the beginning of the file */
/* calling it z_fs_rewind to avoid future conflicts if rewind is added */
int z_fs_rewind(XFILE file)
{
    return fs_seek(file, 0, FS_SEEK_SET);
}

#endif /* !NO_FILESYSTEM && !WOLFSSL_ZEPHYR */

#if !defined(WOLFSSL_USER_MUTEX)
wolfSSL_Mutex* wc_InitAndAllocMutex(void)
{
    wolfSSL_Mutex* m = (wolfSSL_Mutex*) XMALLOC(sizeof(wolfSSL_Mutex), NULL,
            DYNAMIC_TYPE_MUTEX);
    if (m != NULL) {
        if (wc_InitMutex(m) != 0) {
            WOLFSSL_MSG("Init Mutex failed");
            XFREE(m, NULL, DYNAMIC_TYPE_MUTEX);
            m = NULL;
        }
    }
    else {
        WOLFSSL_MSG("Memory error with Mutex allocation");
    }

    return m;
}
#endif

#ifdef USE_WOLF_STRTOK
/* String token (delim) search. If str is null use nextp. */
char* wc_strtok(char *str, const char *delim, char **nextp)
{
    char* ret;
    int i, j;

    /* Use next if str is NULL */
    if (str == NULL && nextp)
        str = *nextp;

    /* verify str input */
    if (str == NULL || *str == '\0')
        return NULL;

    /* match on entire delim */
    for (i = 0; str[i]; i++) {
        for (j = 0; delim[j]; j++) {
            if (delim[j] == str[i])
                break;
        }
        if (!delim[j])
            break;
    }
    str += i;
    /* if end of string, not found so return NULL */
    if (*str == '\0')
        return NULL;

    ret = str;

    /* match on first delim */
    for (i = 0; str[i]; i++) {
        for (j = 0; delim[j]; j++) {
            if (delim[j] == str[i])
                break;
        }
        if (delim[j] == str[i])
            break;
    }
    str += i;

    /* null terminate found string */
    if (*str)
        *str++ = '\0';

    /* return pointer to next */
    if (nextp)
        *nextp = str;

    return ret;
}
#endif /* USE_WOLF_STRTOK */

#ifdef USE_WOLF_STRSEP
char* wc_strsep(char **stringp, const char *delim)
{
    char *s, *tok;
    const char *spanp;

    /* null check */
    if (stringp == NULL || *stringp == NULL)
        return NULL;

    s = *stringp;
    for (tok = s; *tok; ++tok) {
        for (spanp = delim; *spanp; ++spanp) {
            /* found delimiter */
            if (*tok == *spanp) {
                *tok = '\0'; /* replace delim with null term */
                *stringp = tok + 1; /* return past delim */
                return s;
            }
        }
    }

    *stringp = NULL;
    return s;
}
#endif /* USE_WOLF_STRSEP */

#if defined(USE_WOLF_MEMSET) || defined(USE_WOLF_MEMCPY)
/* Stops the compiler from turning the loops below back into libc calls. */
#if defined(__clang__) && defined(__has_attribute)
    #if __has_attribute(no_builtin)
        #define WC_MEM_FN __attribute__((no_builtin))
    #endif
#elif defined(__GNUC__) && !defined(__CC_ARM) && !defined(__INTEL_COMPILER)
    #define WC_MEM_FN \
        __attribute__((optimize("no-tree-loop-distribute-patterns")))
#endif
#ifndef WC_MEM_FN
    #define WC_MEM_FN
#endif
#ifdef __GNUC__
    #define WC_MEM_ALIAS __attribute__((may_alias))
#else
    #define WC_MEM_ALIAS
#endif
#if defined(__ARM_FEATURE_UNALIGNED) && !defined(__aarch64__) && \
    defined(__GNUC__) && defined(WORD64_AVAILABLE)
    #define WC_MEM_UNALIGNED
    typedef word32 WC_MEM_ALIAS wc_mem_w32;
    typedef word64 WC_MEM_ALIAS wc_mem_w64;
    typedef word32 WC_MEM_ALIAS MAYBE_UNALIGNED wc_mem_uw32;
#else
    typedef wolfssl_word WC_MEM_ALIAS wc_mem_word;
#endif
#endif /* USE_WOLF_MEMSET || USE_WOLF_MEMCPY */

#ifdef USE_WOLF_MEMSET
#ifdef WC_MEM_UNALIGNED
WC_MEM_FN void* wc_memset(void* dst, int c, size_t len)
{
    byte* d = (byte*)dst;
    byte* e = d + len;
    word32 v = (byte)c * 0x01010101U;
    word64 v64;
    wc_mem_w64* q;
    size_t n;

    if (len < 4) {
        while (len != 0) {
            d[--len] = (byte)c;
        }
    }
    else if (len <= 16) {
        *(wc_mem_uw32*)d = v;
        *(wc_mem_uw32*)(e - 4) = v;
        if (len > 8) {
            *(wc_mem_uw32*)(d + 4) = v;
            *(wc_mem_uw32*)(e - 8) = v;
        }
    }
    else {
        v64 = ((word64)v << 32) | v;
        *(wc_mem_uw32*)d = v;
        *(wc_mem_uw32*)(d + 4) = v;
        q = (wc_mem_w64*)(((wc_ptr_t)d + 8) & ~(wc_ptr_t)7);
        n = (size_t)(e - (byte*)q);
        while (n >= 32) {
            q[0] = v64;
            q[1] = v64;
            q[2] = v64;
            q[3] = v64;
            q += 4;
            n -= 32;
        }
        while (n >= 8) {
            *q++ = v64;
            n -= 8;
        }
        *(wc_mem_uw32*)(e - 8) = v;
        *(wc_mem_uw32*)(e - 4) = v;
    }
    return dst;
}
#else
WC_MEM_FN void* wc_memset(void* dst, int c, size_t len)
{
    byte* d = (byte*)dst;
    wc_mem_word v;
    wc_mem_word* w;

    if (len >= 4 * WOLFSSL_WORD_SIZE) {
        v = (wc_mem_word)(byte)c * ((wc_mem_word)-1 / (byte)-1);
        while (((wc_ptr_t)d & (WOLFSSL_WORD_SIZE - 1)) != 0) {
            *d++ = (byte)c;
            len--;
        }
        w = (wc_mem_word*)d;
        while (len >= 4 * WOLFSSL_WORD_SIZE) {
            w[0] = v;
            w[1] = v;
            w[2] = v;
            w[3] = v;
            w += 4;
            len -= 4 * WOLFSSL_WORD_SIZE;
        }
        while (len >= WOLFSSL_WORD_SIZE) {
            *w++ = v;
            len -= WOLFSSL_WORD_SIZE;
        }
        d = (byte*)w;
    }
    while (len != 0) {
        *d++ = (byte)c;
        len--;
    }
    return dst;
}
#endif /* WC_MEM_UNALIGNED */
#endif /* USE_WOLF_MEMSET */

#ifdef USE_WOLF_MEMCPY
#ifdef WC_MEM_UNALIGNED
WC_MEM_FN void* wc_memcpy(void* dst, const void* src, size_t len)
{
    byte* d = (byte*)dst;
    const byte* s = (const byte*)src;
    word32 a;
    word32 b;
    word32 b2;
    word32 c2;
    word32 d2;
    size_t off;
    wc_mem_w32* w;
    const wc_mem_uw32* r;

    if (len < 4) {
        while (len != 0) {
            len--;
            d[len] = s[len];
        }
    }
    else if (len <= 16) {
        a = *(const wc_mem_uw32*)s;
        b = *(const wc_mem_uw32*)(s + len - 4);
        if (len > 8) {
            *(wc_mem_uw32*)(d + 4) = *(const wc_mem_uw32*)(s + 4);
            *(wc_mem_uw32*)(d + len - 8) = *(const wc_mem_uw32*)(s + len - 8);
        }
        *(wc_mem_uw32*)d = a;
        *(wc_mem_uw32*)(d + len - 4) = b;
    }
    else {
        b = *(const wc_mem_uw32*)(s + len - 4);
        *(wc_mem_uw32*)d = *(const wc_mem_uw32*)s;
        *(wc_mem_uw32*)(d + 4) = *(const wc_mem_uw32*)(s + 4);
        off = 8U - ((wc_ptr_t)d & 7U);
        w = (wc_mem_w32*)(d + off);
        r = (const wc_mem_uw32*)(s + off);
        len -= off;
        while (len >= 16) {
            a = r[0];
            b2 = r[1];
            c2 = r[2];
            d2 = r[3];
            w[0] = a;
            w[1] = b2;
            w[2] = c2;
            w[3] = d2;
            w += 4;
            r += 4;
            len -= 16;
        }
        while (len >= 4) {
            *w++ = *r++;
            len -= 4;
        }
        *(wc_mem_uw32*)((byte*)w + len - 4) = b;
    }
    return dst;
}
#else
WC_MEM_FN void* wc_memcpy(void* dst, const void* src, size_t len)
{
    byte* d = (byte*)dst;
    const byte* s = (const byte*)src;
    wc_mem_word* w;
    const wc_mem_word* r;

    if ((len >= 4 * WOLFSSL_WORD_SIZE) &&
            ((((wc_ptr_t)d ^ (wc_ptr_t)s) & (WOLFSSL_WORD_SIZE - 1)) == 0)) {
        while (((wc_ptr_t)d & (WOLFSSL_WORD_SIZE - 1)) != 0) {
            *d++ = *s++;
            len--;
        }
        w = (wc_mem_word*)d;
        r = (const wc_mem_word*)s;
        while (len >= 4 * WOLFSSL_WORD_SIZE) {
            w[0] = r[0];
            w[1] = r[1];
            w[2] = r[2];
            w[3] = r[3];
            w += 4;
            r += 4;
            len -= 4 * WOLFSSL_WORD_SIZE;
        }
        while (len >= WOLFSSL_WORD_SIZE) {
            *w++ = *r++;
            len -= WOLFSSL_WORD_SIZE;
        }
        d = (byte*)w;
        s = (const byte*)r;
    }
    while (len != 0) {
        *d++ = *s++;
        len--;
    }
    return dst;
}
#endif /* WC_MEM_UNALIGNED */
#endif /* USE_WOLF_MEMCPY */

#ifdef USE_WOLF_STRLCPY
size_t wc_strlcpy(char *dst, const char *src, size_t dstSize)
{
    size_t i = 0;

    if (dstSize != 0) {
        /* Always have to leave a space for NULL */
        for (; i < (dstSize - 1) && *src != '\0'; i++) {
            *dst++ = *src++;
        }
        *dst = '\0';
    }

    /* strlcpy() returns the length of src, not the number of bytes copied, so
     * that a caller can detect truncation with (ret >= dstSize). Walk whatever
     * did not fit -- src already points at the first byte not copied, and at
     * the whole string when dstSize was 0 (which writes nothing). */
    while (*src != '\0') {
        i++;
        src++;
    }

    return i; /* length of src, excluding the NULL */
}
#endif /* USE_WOLF_STRLCPY */

#ifdef USE_WOLF_STRLCAT
size_t wc_strlcat(char *dst, const char *src, size_t dstSize)
{
    size_t dstLen = 0;

    /* Find the end of dst without going past dstSize. XSTRLEN() would run off
     * the end of a dst that holds no NUL within dstSize -- the very case this
     * bound exists to contain. */
    while (dstLen < dstSize && dst[dstLen] != '\0') {
        dstLen++;
    }

    if (dstLen == dstSize) {
        /* No NUL within dstSize: the length of dst is taken to be dstSize,
         * nothing is appended, and dst is left un-terminated because there is
         * no room for the NUL. Only reachable when dstSize is wrong or dst is
         * not a C string; returning here is what stops the append from running
         * off the end. */
        return dstSize + XSTRLEN(src);
    }

    /* Total length attempted: the initial length of dst plus the length of
     * src, which is what wc_strlcpy() returns. */
    return dstLen + wc_strlcpy(dst + dstLen, src, dstSize - dstLen);
}
#endif /* USE_WOLF_STRLCAT */

#ifdef USE_WOLF_STRCASECMP
int wc_strcasecmp(const char *s1, const char *s2)
{
    char c1, c2;
    for (;;++s1, ++s2) {
        c1 = *s1;
        if ((c1 >= 'a') && (c1 <= 'z'))
            c1 = (char)(c1 - ('a' - 'A'));
        c2 = *s2;
        if ((c2 >= 'a') && (c2 <= 'z'))
            c2 = (char)(c2 - ('a' - 'A'));
        if ((c1 != c2) || (c1 == 0))
            break;
    }
    return (c1 - c2);
}
#endif /* USE_WOLF_STRCASECMP */

#ifdef USE_WOLF_STRNCASECMP
int wc_strncasecmp(const char *s1, const char *s2, size_t n)
{
    char c1, c2;
    for (c1 = 0, c2 = 0; n > 0; --n, ++s1, ++s2) {
        c1 = *s1;
        if ((c1 >= 'a') && (c1 <= 'z'))
            c1 = (char)(c1 - ('a' - 'A'));
        c2 = *s2;
        if ((c2 >= 'a') && (c2 <= 'z'))
            c2 = (char)(c2 - ('a' - 'A'));
        if ((c1 != c2) || (c1 == 0))
            break;
    }
    return (c1 - c2);
}
#endif /* USE_WOLF_STRNCASECMP */

#ifdef USE_WOLF_STRDUP
char* wc_strdup_ex(const char *src, int memType) {
    char *ret = NULL;
    word32 len = 0;

    if (src) {
        len = (word32)XSTRLEN(src) + 1; /* Add one for null terminator */
        ret = (char*)XMALLOC(len, NULL, memType);
        if (ret != NULL) {
            XMEMCPY(ret, src, len);
        }
    }

    return ret;
}
#endif

#ifdef HAVE_WC_SECURE_GETENV
#include <unistd.h>
#if defined(WC_SECURE_EXEC_AUXV)
    #include <sys/auxv.h>
    #ifndef AT_SECURE
        /* An elf.h earlier on the include path can hide the system one. */
        #define AT_SECURE 23
    #endif
    /* Set by the kernel for an exec that gave the process privileges. */
    #define WC_SECURE_EXEC() (getauxval(AT_SECURE) != 0)
#elif defined(WC_SECURE_EXEC_ISSETUGID)
    #if !defined(__APPLE__) && \
        (defined(_POSIX_C_SOURCE) || defined(_XOPEN_SOURCE))
        /* unistd.h does not declare it in a strict POSIX namespace. */
        extern int issetugid(void);
    #endif
    /* Set by an exec that changed IDs, even once they are equal again. */
    #define WC_SECURE_EXEC() (issetugid() != 0)
#endif

static int secureGetenvRestricted = 0;

/* Make wc_secure_getenv() behave as in a privileged process, for testing. */
void wc_SecureGetenvSetRestricted(int on)
{
    secureGetenvRestricted = (on != 0);
}

/* getenv() for a variable that names a file to trust. Gives NULL while the
 * real and effective IDs differ or after an exec that gave privileges, and
 * always when the build cannot tell about the exec. */
char* wc_secure_getenv(const char* name)
{
    char* val = NULL;

#ifdef WC_SECURE_EXEC
    if ((!secureGetenvRestricted) && (getuid() == geteuid()) &&
            (getgid() == getegid()) && (!WC_SECURE_EXEC())) {
        /* // NOLINTNEXTLINE(concurrency-mt-unsafe) */
        val = getenv(name);
    }
#else
    /* IDs made equal again can still hide privileges an exec gave. */
    (void)name;
#endif

    return val;
}
#endif /* HAVE_WC_SECURE_GETENV */

#ifdef WOLFSSL_WIDE_BYTE

/* Packed octet stream -> one octet per byte cell.  See WC_OCTETS_PER_BYTE in
 * types.h.  in holds the packed stream, low octet of a cell first, and must not
 * overlap out.  Returns 0, BAD_FUNC_ARG on NULL, BUFFER_E if either buffer is
 * short. */
int wc_UnpackOctets(byte* out, word32 outSz, const byte* in, word32 inSz,
    word32 octetSz)
{
    word32 i;

    if ((out == NULL) || (in == NULL)) {
        return BAD_FUNC_ARG;
    }
    if ((outSz < octetSz) || (inSz < WC_PACKED_CELLS(octetSz))) {
        return BUFFER_E;
    }

    for (i = 0; i < octetSz; i++) {
        out[i] = WC_OCTET((word32)in[i / WC_OCTETS_PER_BYTE] >>
            ((i % WC_OCTETS_PER_BYTE) * 8));
    }

    return 0;
}

/* Inverse of wc_UnpackOctets(), for flash or a byte-oriented peripheral.  in
 * holds one octet per cell and must not overlap out. */
int wc_PackOctets(byte* out, word32 outSz, const byte* in, word32 inSz,
    word32 octetSz)
{
    word32 i;

    if ((out == NULL) || (in == NULL)) {
        return BAD_FUNC_ARG;
    }
    if ((outSz < WC_PACKED_CELLS(octetSz)) || (inSz < octetSz)) {
        return BUFFER_E;
    }

    XMEMSET(out, 0, WC_PACKED_CELLS(octetSz));   /* zero-fill partial tail */
    for (i = 0; i < octetSz; i++) {
        out[i / WC_OCTETS_PER_BYTE] |= (byte)((word32)WC_OCTET(in[i]) <<
            ((i % WC_OCTETS_PER_BYTE) * 8));
    }

    return 0;
}

#endif /* WOLFSSL_WIDE_BYTE */

#ifdef WOLFSSL_ATOMIC_OPS

#if defined(WOLFSSL_USER_DEFINED_ATOMICS)

#elif defined(SINGLE_THREADED)

#elif defined(WOLFSSL_BSDKM)
/* Note: using compiler built-ins like __atomic_fetch_add will technically
 * build in FreeBSD kernel, but are not commonly used in FreeBSD kernel and
 * might not be safe or portable.
 * */
void wolfSSL_Atomic_Int_Init(wolfSSL_Atomic_Int* c, WC_ATOMIC_INT_ARG i)
{
    *c = i;
}

void wolfSSL_Atomic_Uint_Init(wolfSSL_Atomic_Uint* c, WC_ATOMIC_UINT_ARG i)
{
    *c = i;
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_FetchAdd(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG i)
{
    return atomic_fetchadd_int(c, i);
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_FetchSub(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG i)
{
    return atomic_fetchadd_int(c, -i);
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_AddFetch(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG i)
{
    int val = atomic_fetchadd_int(c, i);
    return val + i;
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_SubFetch(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG i)
{
    int val = atomic_fetchadd_int(c, -i);
    return val - i;
}

WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_FetchAdd(wolfSSL_Atomic_Uint* c,
                                                WC_ATOMIC_UINT_ARG i)
{
    return atomic_fetchadd_int(c, i);
}

WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_FetchSub(wolfSSL_Atomic_Uint* c,
                                                WC_ATOMIC_UINT_ARG i)
{
    return atomic_fetchadd_int(c, -i);
}

WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_AddFetch(wolfSSL_Atomic_Uint* c,
                                                WC_ATOMIC_UINT_ARG i)
{
    WC_ATOMIC_UINT_ARG val = atomic_fetchadd_int(c, i);
    return val + i;
}

WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_SubFetch(wolfSSL_Atomic_Uint* c,
                                                WC_ATOMIC_UINT_ARG i)
{
    unsigned int val = atomic_fetchadd_int(c, -i);
    return val - i;
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_Exchange(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG new_i)
{
    return atomic_swap_int(c, new_i);
}

int wolfSSL_Atomic_Int_CompareExchange(wolfSSL_Atomic_Int* c,
                                       WC_ATOMIC_INT_ARG *expected_i,
                                       WC_ATOMIC_INT_ARG new_i)
{
    u_int exp = (u_int) *expected_i;
    int ret = atomic_fcmpset_int(c, &exp, new_i);
    *expected_i = (int)exp;
    return ret;
}

int wolfSSL_Atomic_Uint_CompareExchange(
    wolfSSL_Atomic_Uint* c, WC_ATOMIC_UINT_ARG *expected_i,
    WC_ATOMIC_UINT_ARG new_i)
{
    u_int exp = (u_int)*expected_i;
    int ret = atomic_fcmpset_int(c, &exp, new_i);
    *expected_i = (unsigned int)exp;
    return ret;
}

int wolfSSL_Atomic_Ptr_CompareExchange(
    void * volatile *c, void **expected_ptr, void *new_ptr)
{
    uintptr_t exp = (uintptr_t)*expected_ptr;
    int ret = atomic_fcmpset_ptr((uintptr_t *)c, &exp, (uintptr_t)new_ptr);
    *expected_ptr = (void *)exp;
    return ret;
}

#elif defined(HAVE_C___ATOMIC) && defined(WOLFSSL_HAVE_ATOMIC_H) && \
      !defined(__cplusplus) && !defined(NO_STDATOMIC_H)

/* Default C Implementation */
void wolfSSL_Atomic_Int_Init(wolfSSL_Atomic_Int* c, WC_ATOMIC_INT_ARG i)
{
    atomic_init(c, i);
}

void wolfSSL_Atomic_Uint_Init(wolfSSL_Atomic_Uint* c, WC_ATOMIC_UINT_ARG i)
{
    atomic_init(c, i);
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_FetchAdd(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG i)
{
    return atomic_fetch_add_explicit(c, i, memory_order_relaxed);
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_FetchSub(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG i)
{
    return atomic_fetch_sub_explicit(c, i, memory_order_relaxed);
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_AddFetch(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG i)
{
    WC_ATOMIC_INT_ARG ret =
        atomic_fetch_add_explicit(c, i, memory_order_relaxed);
    return ret + i;
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_SubFetch(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG i)
{
    WC_ATOMIC_INT_ARG ret =
        atomic_fetch_sub_explicit(c, i, memory_order_relaxed);
    return ret - i;
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_Exchange(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG new_i)
{
    return atomic_exchange_explicit(c, new_i, memory_order_seq_cst);
}

int wolfSSL_Atomic_Int_CompareExchange(
    wolfSSL_Atomic_Int* c, WC_ATOMIC_INT_ARG *expected_i,
    WC_ATOMIC_INT_ARG new_i)
{
    /* For the success path, use full synchronization with barriers --
     * "Sequentially-consistent ordering" -- so that all threads see the same
     * "single total modification order of all atomic operations" -- but on
     * failure we just need to be sure we acquire the value that changed out
     * from under us.
     */
    return atomic_compare_exchange_strong_explicit(
        c, expected_i, new_i, memory_order_seq_cst, memory_order_acquire);
}

WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_FetchAdd(wolfSSL_Atomic_Uint* c,
                                                WC_ATOMIC_UINT_ARG i)
{
    return atomic_fetch_add_explicit(c, i, memory_order_relaxed);
}

WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_FetchSub(wolfSSL_Atomic_Uint* c,
                                                WC_ATOMIC_UINT_ARG i)
{
    return atomic_fetch_sub_explicit(c, i, memory_order_relaxed);
}

WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_AddFetch(wolfSSL_Atomic_Uint* c,
                                                WC_ATOMIC_UINT_ARG i)
{
    WC_ATOMIC_UINT_ARG ret =
        atomic_fetch_add_explicit(c, i, memory_order_relaxed);
    return ret + i;
}

WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_SubFetch(wolfSSL_Atomic_Uint* c,
                                                WC_ATOMIC_UINT_ARG i)
{
    WC_ATOMIC_UINT_ARG ret =
        atomic_fetch_sub_explicit(c, i, memory_order_relaxed);
    return ret - i;
}

int wolfSSL_Atomic_Uint_CompareExchange(
    wolfSSL_Atomic_Uint* c, WC_ATOMIC_UINT_ARG *expected_i,
    WC_ATOMIC_UINT_ARG new_i)
{
    /* For the success path, use full synchronization with barriers --
     * "Sequentially-consistent ordering" -- so that all threads see the same
     * "single total modification order of all atomic operations" -- but on
     * failure we just need to be sure we acquire the value that changed out
     * from under us.
     */
    return atomic_compare_exchange_strong_explicit(
        c, expected_i, new_i, memory_order_seq_cst, memory_order_acquire);
}

int wolfSSL_Atomic_Ptr_CompareExchange(
    void * volatile *c, void **expected_ptr, void *new_ptr)
{
    /* use gcc-built-in __atomic_compare_exchange_n(), not
     * atomic_compare_exchange_strong_explicit(), to sidestep _Atomic type
     * requirements.
     */
     if (__atomic_compare_exchange_n(
             c, expected_ptr, new_ptr,
#ifdef WOLF_C89
             0 /* weak */,
#else
             (_Bool)0 /* weak */,
#endif
             __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE))
         return 1;
     else
         return 0;
}

#elif defined(__GNUC__) && defined(__ATOMIC_RELAXED)
/* direct calls using gcc-style compiler built-ins */

void wolfSSL_Atomic_Int_Init(wolfSSL_Atomic_Int* c, WC_ATOMIC_INT_ARG i)
{
    *c = i;
}

void wolfSSL_Atomic_Uint_Init(wolfSSL_Atomic_Uint* c, WC_ATOMIC_UINT_ARG i)
{
    *c = i;
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_FetchAdd(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG i)
{
    return __atomic_fetch_add(c, i, __ATOMIC_RELAXED);
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_FetchSub(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG i)
{
    return __atomic_fetch_sub(c, i, __ATOMIC_RELAXED);
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_AddFetch(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG i)
{
    return __atomic_add_fetch(c, i, __ATOMIC_RELAXED);
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_SubFetch(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG i)
{
    return __atomic_sub_fetch(c, i, __ATOMIC_RELAXED);
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_Exchange(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG new_i)
{
    return __atomic_exchange_n(c, new_i, __ATOMIC_SEQ_CST);
}

int wolfSSL_Atomic_Int_CompareExchange(wolfSSL_Atomic_Int* c,
                                       WC_ATOMIC_INT_ARG *expected_i,
                                       WC_ATOMIC_INT_ARG new_i)
{
    /* For the success path, use full synchronization with barriers --
     * "Sequentially-consistent ordering" -- so that all threads see the same
     * "single total modification order of all atomic operations" -- but on
     * failure we just need to be sure we acquire the value that changed out
     * from under us.
     */
    return __atomic_compare_exchange_n(c, expected_i, new_i, 0 /* weak */,
                                       __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE);
}

WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_FetchAdd(wolfSSL_Atomic_Uint* c,
                                                WC_ATOMIC_UINT_ARG i)
{
    return __atomic_fetch_add(c, i, __ATOMIC_RELAXED);
}

WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_FetchSub(wolfSSL_Atomic_Uint* c,
                                                WC_ATOMIC_UINT_ARG i)
{
    return __atomic_fetch_sub(c, i, __ATOMIC_RELAXED);
}

WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_AddFetch(wolfSSL_Atomic_Uint* c,
                                                WC_ATOMIC_UINT_ARG i)
{
    return __atomic_add_fetch(c, i, __ATOMIC_RELAXED);
}

WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_SubFetch(wolfSSL_Atomic_Uint* c,
                                                WC_ATOMIC_UINT_ARG i)
{
    return __atomic_sub_fetch(c, i, __ATOMIC_RELAXED);
}

int wolfSSL_Atomic_Uint_CompareExchange(
    wolfSSL_Atomic_Uint* c, WC_ATOMIC_UINT_ARG *expected_i,
    WC_ATOMIC_UINT_ARG new_i)
{
    /* For the success path, use full synchronization with barriers --
     * "Sequentially-consistent ordering" -- so that all threads see the same
     * "single total modification order of all atomic operations" -- but on
     * failure we just need to be sure we acquire the value that changed out
     * from under us.
     */
    return __atomic_compare_exchange_n(
        c, expected_i, new_i, 0 /* weak */, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE);
}

int wolfSSL_Atomic_Ptr_CompareExchange(
    void * volatile *c, void **expected_ptr, void *new_ptr)
{
    return __atomic_compare_exchange_n(
        c, expected_ptr, new_ptr, 0 /* weak */,
        __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE);
}

#elif defined(_MSC_VER) && !defined(WOLFSSL_NOT_WINDOWS_API)

void wolfSSL_Atomic_Int_Init(wolfSSL_Atomic_Int* c, WC_ATOMIC_INT_ARG i)
{
    *c = i;
}

void wolfSSL_Atomic_Uint_Init(wolfSSL_Atomic_Uint* c, WC_ATOMIC_UINT_ARG i)
{
    *c = i;
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_FetchAdd(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG i)
{
    return (int)_InterlockedExchangeAdd(c, (long)i);
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_FetchSub(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG i)
{
    return (int)_InterlockedExchangeAdd(c, (long)-i);
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_AddFetch(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG i)
{
    WC_ATOMIC_INT_ARG ret =
        (WC_ATOMIC_INT_ARG)_InterlockedExchangeAdd(c, (long)i);
    return ret + i;
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_SubFetch(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG i)
{
    WC_ATOMIC_INT_ARG ret =
        (WC_ATOMIC_INT_ARG)_InterlockedExchangeAdd(c, (long)-i);
    return ret - i;
}

WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_Exchange(wolfSSL_Atomic_Int* c,
                                              WC_ATOMIC_INT_ARG new_i)
{
    long actual_i = InterlockedExchange(c, (long)new_i);
    return (WC_ATOMIC_INT_ARG)actual_i;
}

int wolfSSL_Atomic_Int_CompareExchange(wolfSSL_Atomic_Int* c,
                                       WC_ATOMIC_INT_ARG *expected_i,
                                       WC_ATOMIC_INT_ARG new_i)
{
    long actual_i = InterlockedCompareExchange(c, (long)new_i,
                                               (long)*expected_i);
    if (actual_i == (long)*expected_i) {
        return 1;
    }
    else {
        *expected_i = (WC_ATOMIC_INT_ARG)actual_i;
        return 0;
    }
}

WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_FetchAdd(wolfSSL_Atomic_Uint* c,
                                                WC_ATOMIC_UINT_ARG i)
{
    return (WC_ATOMIC_UINT_ARG)_InterlockedExchangeAdd((wolfSSL_Atomic_Int *)c,
                                                       (long)i);
}

WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_FetchSub(wolfSSL_Atomic_Uint* c,
                                                WC_ATOMIC_UINT_ARG i)
{
    return (WC_ATOMIC_UINT_ARG)_InterlockedExchangeAdd((wolfSSL_Atomic_Int *)c,
                                                       -(long)i);
}

WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_AddFetch(wolfSSL_Atomic_Uint* c,
                                                WC_ATOMIC_UINT_ARG i)
{
    WC_ATOMIC_UINT_ARG ret = (WC_ATOMIC_UINT_ARG)_InterlockedExchangeAdd
        ((wolfSSL_Atomic_Int *)c, (long)i);
    return ret + i;
}

WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_SubFetch(wolfSSL_Atomic_Uint* c,
                                                WC_ATOMIC_UINT_ARG i)
{
    WC_ATOMIC_UINT_ARG ret = (WC_ATOMIC_UINT_ARG)_InterlockedExchangeAdd
        ((wolfSSL_Atomic_Int *)c, -(long)i);
    return ret - i;
}

int wolfSSL_Atomic_Uint_CompareExchange(
    wolfSSL_Atomic_Uint* c, WC_ATOMIC_UINT_ARG *expected_i,
    WC_ATOMIC_UINT_ARG new_i)
{
    long actual_i = InterlockedCompareExchange(
        (wolfSSL_Atomic_Int *)c, (long)new_i, (long)*expected_i);
    if (actual_i == (long)*expected_i) {
        return 1;
    }
    else {
        *expected_i = (WC_ATOMIC_UINT_ARG)actual_i;
        return 0;
    }
}

int wolfSSL_Atomic_Ptr_CompareExchange(
    void * volatile * c, void **expected_ptr, void *new_ptr)
{
#ifdef _WIN64
    LONG64 actual_ptr = InterlockedCompareExchange64(
        (LONG64 *)c, (LONG64)new_ptr, (LONG64)*expected_ptr);
    if (actual_ptr == (LONG64)*expected_ptr) {
        return 1;
    }
    else {
        *expected_ptr = (void *)actual_ptr;
        return 0;
    }
#else /* !_WIN64 */
    LONG actual_ptr = InterlockedCompareExchange(
        (LONG *)c, (LONG)new_ptr, (LONG)*expected_ptr);
    if (actual_ptr == (LONG)*expected_ptr) {
        return 1;
    }
    else {
        *expected_ptr = (void *)actual_ptr;
        return 0;
    }
#endif /* !_WIN64 */
}

#endif

#endif /* WOLFSSL_ATOMIC_OPS */

/* Make sure the pointer size assumptions of
 * wolfSSL_Atomic_Func_Ptr_CompareExchange() are met. */
#ifdef wolfSSL_Atomic_Func_Ptr_CompareExchange
    wc_static_assert(sizeof(void (*)(void)) == sizeof(void *));
#endif

#if !defined(SINGLE_THREADED)

void wolfSSL_RefWithMutexInit(wolfSSL_RefWithMutex* ref, int* err)
{
    int ret = wc_InitMutex(&ref->mutex);
    if (ret != 0) {
        WOLFSSL_MSG("Failed to create mutex for reference counting!");
    }
    ref->count = 1;

    *err = ret;
}

void wolfSSL_RefWithMutexFree(wolfSSL_RefWithMutex* ref)
{
    if (wc_FreeMutex(&ref->mutex) != 0) {
        WOLFSSL_MSG("Failed to free mutex of reference counting!");
    }
    ref->count = 0;
}

void wolfSSL_RefWithMutexInc(wolfSSL_RefWithMutex* ref, int* err)
{
    int ret = wc_LockMutex(&ref->mutex);
    if (ret != 0) {
        WOLFSSL_MSG("Failed to lock mutex for reference increment!");
    }
    else {
        ref->count++;
        wc_UnLockMutex(&ref->mutex);
    }
    *err = ret;
}

void wolfSSL_RefWithMutexInc2(wolfSSL_RefWithMutex* ref, int *new_count,
                              int* err)
{
    int ret = wc_LockMutex(&ref->mutex);
    if (ret != 0) {
        WOLFSSL_MSG("Failed to lock mutex for reference increment!");
        *new_count = -1;
    }
    else {
        *new_count = ++ref->count;
        wc_UnLockMutex(&ref->mutex);
    }
    *err = ret;
}

void wolfSSL_RefWithMutexInc_IfAtLeast(wolfSSL_RefWithMutex* ref,
                                       int cur_at_least, int *new_count,
                                       int* err)
{
    *err = wc_LockMutex(&ref->mutex);
    if (*err != 0) {
        WOLFSSL_MSG("Failed to lock mutex for reference increment!");
        *new_count = -1;
    }
    else {
        if (ref->count < cur_at_least) {
            *new_count = ref->count;
            *err = BAD_STATE_E;
        }
        else {
            *new_count = ++ref->count;
            *err = 0;
        }
        wc_UnLockMutex(&ref->mutex);
    }
}

int wolfSSL_RefWithMutexLock(wolfSSL_RefWithMutex* ref)
{
    return wc_LockMutex(&ref->mutex);
}

int wolfSSL_RefWithMutexUnlock(wolfSSL_RefWithMutex* ref)
{
    return wc_UnLockMutex(&ref->mutex);
}

void wolfSSL_RefWithMutexDec(wolfSSL_RefWithMutex* ref, int* isZero, int* err)
{
    int ret = wc_LockMutex(&ref->mutex);
    if (ret != 0) {
        WOLFSSL_MSG("Failed to lock mutex for reference decrement!");
        /* Can't say count is zero. */
        *isZero = 0;
    }
    else {
        if (ref->count > 0) {
            ref->count--;
        }
        *isZero = (ref->count == 0);
        wc_UnLockMutex(&ref->mutex);
    }
    *err = ret;
}

void wolfSSL_RefWithMutexDec2(wolfSSL_RefWithMutex* ref, int* new_count,
                              int* err)
{
    int ret = wc_LockMutex(&ref->mutex);
    if (ret != 0) {
        WOLFSSL_MSG("Failed to lock mutex for reference decrement!");
        *new_count = -1;
    }
    else {
        if (ref->count > 0) {
            ref->count--;
        }
        *new_count = ref->count;
        wc_UnLockMutex(&ref->mutex);
    }
    *err = ret;
}

void wolfSSL_RefWithMutexDec_IfEquals(wolfSSL_RefWithMutex* ref,
                                      int current_count, int* new_count,
                                      int* err)
{
    *err = wc_LockMutex(&ref->mutex);
    if (*err != 0) {
        WOLFSSL_MSG("Failed to lock mutex for reference decrement!");
        *new_count = -1;
    }
    else {
        if (ref->count != current_count) {
            *new_count = ref->count;
            *err = BAD_STATE_E;
        }
        else {
            *new_count = --ref->count;
            *err = 0;
        }
        wc_UnLockMutex(&ref->mutex);
    }
}

#endif /* ! SINGLE_THREADED */

#if WOLFSSL_CRYPT_HW_MUTEX
/* Mutex for protection of cryptography hardware */
static wolfSSL_Mutex wcCryptHwMutex
    WOLFSSL_MUTEX_INITIALIZER_CLAUSE(wcCryptHwMutex);
#ifndef WOLFSSL_MUTEX_INITIALIZER
static int wcCryptHwMutexInit = 0;
#endif

int wolfSSL_CryptHwMutexInit(void)
{
    int ret = 0;
#ifndef WOLFSSL_MUTEX_INITIALIZER
    if (wcCryptHwMutexInit == 0) {
        ret = wc_InitMutex(&wcCryptHwMutex);
        if (ret == 0) {
            wcCryptHwMutexInit = 1;
        }
    }
#endif
    return ret;
}
int wolfSSL_CryptHwMutexLock(void)
{
    /* Make sure HW Mutex has been initialized */
    int ret = wolfSSL_CryptHwMutexInit();
    if (ret == 0) {
        ret = wc_LockMutex(&wcCryptHwMutex);
    }
    return ret;
}
int wolfSSL_CryptHwMutexUnLock(void)
{
#ifndef WOLFSSL_MUTEX_INITIALIZER
    if (wcCryptHwMutexInit) {
        return wc_UnLockMutex(&wcCryptHwMutex);
    }
    else {
        return BAD_MUTEX_E;
    }
#else
    /* statically initialized (no runtime init flag) -- always valid to unlock */
    return wc_UnLockMutex(&wcCryptHwMutex);
#endif
}
#endif /* WOLFSSL_CRYPT_HW_MUTEX */


#if WOLFSSL_CRYPT_HW_MUTEX && defined(WOLFSSL_ALGO_HW_MUTEX)
/* Mutex for protection of cryptography hardware */
#ifndef NO_RNG_MUTEX
static wolfSSL_Mutex wcCryptHwRngMutex
    WOLFSSL_MUTEX_INITIALIZER_CLAUSE(wcCryptHwRngMutex);
#endif /* NO_RNG_MUTEX */
#ifndef NO_AES_MUTEX
static wolfSSL_Mutex wcCryptHwAesMutex
    WOLFSSL_MUTEX_INITIALIZER_CLAUSE(wcCryptHwAesMutex);
#endif /* NO_AES_MUTEX */
#ifndef NO_HASH_MUTEX
static wolfSSL_Mutex wcCryptHwHashMutex
    WOLFSSL_MUTEX_INITIALIZER_CLAUSE(wcCryptHwHashMutex);
#endif /* NO_HASH_MUTEX */
#ifndef NO_PK_MUTEX
static wolfSSL_Mutex wcCryptHwPkMutex
    WOLFSSL_MUTEX_INITIALIZER_CLAUSE(wcCryptHwPkMutex);
#endif /* NO_PK_MUTEX */

#ifndef WOLFSSL_MUTEX_INITIALIZER
#ifndef NO_RNG_MUTEX
static int wcCryptHwRngMutexInit = 0;
#endif /* NO_RNG_MUTEX */
#ifndef NO_AES_MUTEX
static int wcCryptHwAesMutexInit = 0;
#endif /* NO_AES_MUTEX */
#ifndef NO_HASH_MUTEX
static int wcCryptHwHashMutexInit = 0;
#endif /* NO_HASH_MUTEX */
#ifndef NO_PK_MUTEX
static int wcCryptHwPkMutexInit = 0;
#endif /* NO_PK_MUTEX */
#endif /* WOLFSSL_MUTEX_INITIALIZER */


/* Allows ability to switch to different mutex based on enum type */
/* hw_mutex_algo, expects the dereferenced Ptrs to be set to NULL */
static int hwAlgoPtrSet(hw_mutex_algo hwAlgo, wolfSSL_Mutex** wcHwAlgoMutexPtr,
                                int** wcHwAlgoInitPtr)
{
    if (*wcHwAlgoMutexPtr != NULL || *wcHwAlgoInitPtr != NULL) {
        return BAD_FUNC_ARG;
    }
    switch (hwAlgo) {
        #ifndef NO_RNG_MUTEX
        case rng_mutex:
            *wcHwAlgoMutexPtr = &wcCryptHwRngMutex;
            *wcHwAlgoInitPtr = &wcCryptHwRngMutexInit;
            break;
        #endif
        #ifndef NO_AES_MUTEX
        case aes_mutex:
            *wcHwAlgoMutexPtr = &wcCryptHwAesMutex;
            *wcHwAlgoInitPtr = &wcCryptHwAesMutexInit;
            break;
        #endif
        #ifndef NO_HASH_MUTEX
        case hash_mutex:
            *wcHwAlgoMutexPtr = &wcCryptHwHashMutex;
            *wcHwAlgoInitPtr = &wcCryptHwHashMutexInit;
            break;
        #endif
        #ifndef NO_PK_MUTEX
        case pk_mutex:
            *wcHwAlgoMutexPtr = &wcCryptHwPkMutex;
            *wcHwAlgoInitPtr = &wcCryptHwPkMutexInit;
            break;
        #endif
        default:
            return BAD_FUNC_ARG;
    }
    return 0;
}

static int hwAlgoMutexInit(hw_mutex_algo hwAlgo)
{
    int ret = 0;
#ifndef WOLFSSL_MUTEX_INITIALIZER
    wolfSSL_Mutex* wcHwAlgoMutexPtr = NULL;
    int* wcHwAlgoInitPtr = NULL;
    ret = hwAlgoPtrSet(hwAlgo, &wcHwAlgoMutexPtr, &wcHwAlgoInitPtr);
    if (ret != 0) {
        return ret;
    }
    if (*wcHwAlgoInitPtr == 0) {
        ret = wc_InitMutex(wcHwAlgoMutexPtr);
        if (ret == 0) {
            *wcHwAlgoInitPtr = 1;
        }
    }
#endif
    return ret;
}

static int hwAlgoMutexLock(hw_mutex_algo hwAlgo)
{
    /* Make sure HW Mutex has been initialized */
    int ret = 0;
    wolfSSL_Mutex* wcHwAlgoMutexPtr = NULL;
    int* wcHwAlgoInitPtr = NULL;
    ret = hwAlgoPtrSet(hwAlgo, &wcHwAlgoMutexPtr, &wcHwAlgoInitPtr);
    if (ret != 0) {
        return ret;
    }
    ret = hwAlgoMutexInit(hwAlgo);
    if (ret == 0) {
        ret = wc_LockMutex(wcHwAlgoMutexPtr);
    }
    return ret;
}

static int hwAlgoMutexUnLock(hw_mutex_algo hwAlgo)
{
    wolfSSL_Mutex* wcHwAlgoMutexPtr = NULL;
    int* wcHwAlgoInitPtr = NULL;
    if (hwAlgoPtrSet(hwAlgo, &wcHwAlgoMutexPtr, &wcHwAlgoInitPtr) != 0) {
        return BAD_FUNC_ARG;
    }
    if (*wcHwAlgoInitPtr) {
        return wc_UnLockMutex(wcHwAlgoMutexPtr);
    }
    else {
        return BAD_MUTEX_E;
    }
}

/* Wrap around generic hwAlgo* functions and use correct */
/* global mutex to determine if it can be unlocked/locked */
#ifndef NO_RNG_MUTEX
int wolfSSL_HwRngMutexInit(void)
{
    return hwAlgoMutexInit(rng_mutex);
}
int wolfSSL_HwRngMutexLock(void)
{
    return hwAlgoMutexLock(rng_mutex);
}
int wolfSSL_HwRngMutexUnLock(void)
{
    return hwAlgoMutexUnLock(rng_mutex);
}
#endif /* NO_RNG_MUTEX */

#ifndef NO_AES_MUTEX
int wolfSSL_HwAesMutexInit(void)
{
    return hwAlgoMutexInit(aes_mutex);
}
int wolfSSL_HwAesMutexLock(void)
{
    return hwAlgoMutexLock(aes_mutex);
}
int wolfSSL_HwAesMutexUnLock(void)
{
    return hwAlgoMutexUnLock(aes_mutex);
}
#endif /* NO_AES_MUTEX */

#ifndef NO_HASH_MUTEX
int wolfSSL_HwHashMutexInit(void)
{
    return hwAlgoMutexInit(hash_mutex);
}
int wolfSSL_HwHashMutexLock(void)
{
    return hwAlgoMutexLock(hash_mutex);
}
int wolfSSL_HwHashMutexUnLock(void)
{
    return hwAlgoMutexUnLock(hash_mutex);
}
#endif /* NO_HASH_MUTEX */

#ifndef NO_PK_MUTEX
int wolfSSL_HwPkMutexInit(void)
{
    return hwAlgoMutexInit(pk_mutex);
}
int wolfSSL_HwPkMutexLock(void)
{
    return hwAlgoMutexLock(pk_mutex);
}
int wolfSSL_HwPkMutexUnLock(void)
{
    return hwAlgoMutexUnLock(pk_mutex);
}
#endif /* NO_PK_MUTEX */

#endif /* WOLFSSL_CRYPT_HW_MUTEX && defined(WOLFSSL_ALGO_HW_MUTEX) */

/* ---------------------------------------------------------------------------*/
/* Mutex Ports */
/* ---------------------------------------------------------------------------*/
#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER)
    static mutex_cb*     compat_mutex_cb = NULL;

    /* Function that locks or unlocks a mutex based on the flag passed in.
     *
     * flag lock or unlock i.e. CRYPTO_LOCK
     * type the type of lock to unlock or lock
     * file name of the file calling
     * line the line number from file calling
     */
    int wc_LockMutex_ex(int flag, int type, const char* file, int line)
    {
        if (compat_mutex_cb != NULL) {
            compat_mutex_cb(flag, type, file, line);
            return 0;
        }
        else {
            WOLFSSL_MSG("Mutex call back function not set. Call wc_SetMutexCb");
            return BAD_STATE_E;
        }
    }


    /* Set the callback function to use for locking/unlocking mutex
     *
     * cb callback function to use
     */
    int wc_SetMutexCb(mutex_cb* cb)
    {
        compat_mutex_cb = cb;
        return 0;
    }

    /* Gets the current callback function in use for locking/unlocking mutex
     *
     */
    mutex_cb* wc_GetMutexCb(void)
    {
        return compat_mutex_cb;
    }
#endif /* defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) */

#ifndef WOLFSSL_MUTEX_INITIALIZER
/* Initialize a static mutex exactly once.
 *
 * Backstop for callers that reach a subsystem without wolfCrypt_Init(). One
 * atomic with three states: 0 = uninitialized, 1 = in progress, 2 = ready.
 * Losers of the race wait for the winner rather than failing, so callers do
 * not need a retry path. Same pattern as the SP ECC cache locks.
 *
 * @param [in]      m     Mutex to initialize.
 * @param [in, out] flag  Election state, statically zero initialized.
 * @return  0 on success, or when the mutex is already initialized.
 * @return  Error from wc_InitMutex() otherwise.
 */
int wc_local_InitMutexOnce(wolfSSL_Mutex* m, wc_MutexOnceFlag* flag)
{
    int ret = 0;
#if defined(WOLFSSL_ATOMIC_OPS) && !defined(SINGLE_THREADED)
    WC_ATOMIC_UINT_ARG expected;

    if (WOLFSSL_ATOMIC_LOAD(*flag) == WC_MUTEX_READY_ONCE) {
        return 0;
    }

    for (;;) {
        expected = WC_MUTEX_UNINIT_ONCE;
        if (wolfSSL_Atomic_Uint_CompareExchange(flag, &expected,
                WC_MUTEX_BUSY_ONCE) == 1) {
            /* Won the race. On failure reset so a later call retries. */
            ret = wc_InitMutex(m);
            WOLFSSL_ATOMIC_STORE(*flag,
                (ret == 0) ? WC_MUTEX_READY_ONCE : WC_MUTEX_UNINIT_ONCE);
            break;
        }
        if (expected == WC_MUTEX_READY_ONCE) {
            /* Another thread completed the initialization. */
            break;
        }
        /* Initialization in progress in another thread. */
        WC_RELAX_LONG_LOOP();
    }
#else
    /* No atomics to elect with: single-threaded cannot race, and opt-out
     * builds keep their existing behavior. */
    if (*flag != WC_MUTEX_READY_ONCE) {
        ret = wc_InitMutex(m);
        if (ret == 0) {
            *flag = WC_MUTEX_READY_ONCE;
        }
    }
#endif
    return ret;
}
#endif /* !WOLFSSL_MUTEX_INITIALIZER */

#if defined(WC_MUTEX_OPS_INLINE)

    /* defined in headers */

#elif defined(SINGLE_THREADED)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        (void)m;
        return 0;
    }

    int wc_FreeMutex(wolfSSL_Mutex *m)
    {
        (void)m;
        return 0;
    }


    int wc_LockMutex(wolfSSL_Mutex *m)
    {
        (void)m;
        return 0;
    }


    int wc_UnLockMutex(wolfSSL_Mutex *m)
    {
        (void)m;
        return 0;
    }

#elif defined(__WATCOMC__)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
    #ifdef __OS2__
        DosCreateMutexSem( NULL, m, 0, FALSE );
    #elif defined(__NT__)
        InitializeCriticalSection(m);
    #elif defined(__LINUX__)
        if (pthread_mutex_init(m, NULL) )
            return BAD_MUTEX_E;
    #endif
        return 0;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
    #ifdef __OS2__
        DosCloseMutexSem(*m);
    #elif defined(__NT__)
        DeleteCriticalSection(m);
    #elif defined(__LINUX__)
        if (pthread_mutex_destroy(m) )
            return BAD_MUTEX_E;
    #endif
        return 0;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
    #ifdef __OS2__
        DosRequestMutexSem(*m, SEM_INDEFINITE_WAIT);
    #elif defined(__NT__)
        EnterCriticalSection(m);
    #elif defined(__LINUX__)
        if (pthread_mutex_lock(m) )
            return BAD_MUTEX_E;
    #endif
        return 0;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
    #ifdef __OS2__
        DosReleaseMutexSem(*m);
    #elif defined(__NT__)
        LeaveCriticalSection(m);
    #elif defined(__LINUX__)
        if (pthread_mutex_unlock(m) )
            return BAD_MUTEX_E;
    #endif
        return 0;
    }

    #if defined(WOLFSSL_USE_RWLOCK) && defined(__LINUX__)

    int wc_InitRwLock(wolfSSL_RwLock* m)
    {
        if (pthread_rwlock_init(m, NULL) )
             return BAD_MUTEX_E;
        return 0;
    }

    int wc_FreeRwLock(wolfSSL_RwLock* m)
    {
        if (pthread_rwlock_destroy(m) )
            return BAD_MUTEX_E;
        return 0;
    }

    int wc_LockRwLock_Wr(wolfSSL_RwLock* m)
    {
        if (pthread_rwlock_wrlock(m) )
            return BAD_MUTEX_E;
        return 0;
    }

    int wc_LockRwLock_Rd(wolfSSL_RwLock* m)
    {
        if (pthread_rwlock_rdlock(m) )
            return BAD_MUTEX_E;
        return 0;
    }

    int wc_UnLockRwLock(wolfSSL_RwLock* m)
    {
        if (pthread_rwlock_unlock(m) == 0)
            return BAD_MUTEX_E;
        return 0;
    }

    #endif

#elif defined(FREERTOS) || defined(FREERTOS_TCP) || \
  defined(FREESCALE_FREE_RTOS)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        int iReturn;

        *m = ( wolfSSL_Mutex ) xSemaphoreCreateMutex();
        if( *m != NULL )
            iReturn = 0;
        else
            iReturn = BAD_MUTEX_E;

        return iReturn;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        vSemaphoreDelete( *m );
        return 0;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        /* Assume an infinite block, or should there be zero block? */
        xSemaphoreTake( *m, portMAX_DELAY );
        return 0;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        xSemaphoreGive( *m );
        return 0;
    }

#elif defined(RTTHREAD)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        int iReturn;

        *m = ( wolfSSL_Mutex ) rt_mutex_create("mutex",RT_IPC_FLAG_FIFO);
        if( *m != NULL )
            iReturn = 0;
        else
            iReturn = BAD_MUTEX_E;


        return iReturn;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        rt_mutex_delete( *m );
        return 0;
    }


    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        /* Assume an infinite block, or should there be zero block? */
        return rt_mutex_take( *m, RT_WAITING_FOREVER );
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        return rt_mutex_release( *m );
    }

#elif defined(WOLFSSL_SAFERTOS)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        vSemaphoreCreateBinary(m->mutexBuffer, m->mutex);
        if (m->mutex == NULL)
            return BAD_MUTEX_E;

        return 0;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        (void)m;
        return 0;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        /* Assume an infinite block */
        xSemaphoreTake(m->mutex, portMAX_DELAY);
        return 0;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        xSemaphoreGive(m->mutex);
        return 0;
    }

#elif defined(USE_WINDOWS_API) && !defined(WOLFSSL_PTHREADS)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        InitializeCriticalSection(m);
        return 0;
    }


    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        DeleteCriticalSection(m);
        return 0;
    }


    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        EnterCriticalSection(m);
        return 0;
    }


    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        LeaveCriticalSection(m);
        return 0;
    }

#elif defined(MAXQ10XX_MUTEX)
    /* The hardware mutex lives in a POSIX shared memory object so that every
     * process using the MAXQ10xx shares it. Creating that object and
     * initializing the mutex in it is serialized between processes by a
     * record lock on the object, which is released when its holder exits,
     * and between the threads of a process by maxqInitLock.
     *
     * The size of the object records whether the mutex in it is ready: it is
     * MAXQ_MUTEX_INIT_SIZE while the mutex is being initialized, and
     * MAXQ_MUTEX_SIZE once it is ready. A process that exits part way through
     * initializing it leaves the object to be initialized again.
     *
     * The mutex is robust, so a process that exits while holding it does not
     * block the others: the next process to lock it takes it over. */
    #define MAXQ_MUTEX_SHM_NAME  "/maxq-mutex"
    #define MAXQ_MUTEX_SIZE      ((off_t)sizeof(pthread_mutex_t))
    #define MAXQ_MUTEX_INIT_SIZE (MAXQ_MUTEX_SIZE + 1)

    static pthread_mutex_t maxqInitLock = PTHREAD_MUTEX_INITIALIZER;
    static pthread_mutex_t *wcCryptHwSharedMutexPtr;
    static pthread_once_t key_once_own_hw_mutex = PTHREAD_ONCE_INIT;
    static pthread_key_t key_own_hw_mutex;

    static void destruct_key(void *buf)
    {
        if (buf != NULL) {
            XFREE(buf, NULL, DYNAMIC_TYPE_OS_BUF);
        }
    }

    static void make_key_own_hw_mutex(void)
    {
        (void)pthread_key_create(&key_own_hw_mutex, destruct_key);
    }

    static int maxq_InitSharedMutex(pthread_mutex_t *mutex)
    {
        int ret = 0;
        pthread_mutexattr_t attr;

        if (pthread_mutexattr_init(&attr)) {
            WOLFSSL_MSG("wc_InitMutex: pthread_mutexattr_init() failed");
            return BAD_MUTEX_E;
        }

        if (pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED)) {
            WOLFSSL_MSG("wc_InitMutex: pthread_mutexattr_setpshared() failed");
            ret = BAD_MUTEX_E;
        }
        else if (pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST)) {
            WOLFSSL_MSG("wc_InitMutex: pthread_mutexattr_setrobust() failed");
            ret = BAD_MUTEX_E;
        }
        else if (pthread_mutex_init(mutex, &attr)) {
            WOLFSSL_MSG("wc_InitMutex: pthread_mutex_init() failed");
            ret = BAD_MUTEX_E;
        }

        (void)pthread_mutexattr_destroy(&attr);
        return ret;
    }

    /* Map the shared hardware mutex, creating the shared memory object and
     * initializing the mutex in it if that has not been done yet. The caller
     * must hold maxqInitLock. */
    static int maxq_MapSharedMutex(pthread_mutex_t **mutex)
    {
        int ret = 0;
        int initNeeded = 0;
        int shm_fd;
        struct stat st;
        struct flock lock;
        void *addr = MAP_FAILED;

        shm_fd = shm_open(MAXQ_MUTEX_SHM_NAME, O_RDWR | O_CREAT, 0666);
        if (shm_fd < 0) {
            WOLFSSL_MSG("wc_InitMutex: shm_open() failed");
            return BAD_MUTEX_E;
        }

        /* Wait for any other process that is initializing the mutex. The lock
         * is released when the descriptor is closed below, or when the
         * process holding it exits. */
        XMEMSET(&lock, 0, sizeof(lock));
        lock.l_type = F_WRLCK;
        lock.l_whence = SEEK_SET;
        do {
            ret = fcntl(shm_fd, F_SETLKW, &lock);
        } while ((ret != 0) && (errno == EINTR));
        if (ret != 0) {
            WOLFSSL_MSG("wc_InitMutex: fcntl() lock failed");
            ret = BAD_MUTEX_E;
        }

        if ((ret == 0) && fstat(shm_fd, &st)) {
            WOLFSSL_MSG("wc_InitMutex: fstat() failed");
            ret = BAD_MUTEX_E;
        }
        if (ret == 0) {
            if ((st.st_size == 0) || (st.st_size == MAXQ_MUTEX_INIT_SIZE)) {
                /* Just created, or a process exited while initializing it. */
                initNeeded = 1;
                if (ftruncate(shm_fd, MAXQ_MUTEX_INIT_SIZE)) {
                    WOLFSSL_MSG("wc_InitMutex: ftruncate() failed");
                    ret = BAD_MUTEX_E;
                }
            }
            else if (st.st_size != MAXQ_MUTEX_SIZE) {
                WOLFSSL_MSG("wc_InitMutex: shared memory object wrong size");
                ret = BAD_MUTEX_E;
            }
        }

        if (ret == 0) {
            addr = mmap(NULL, sizeof(pthread_mutex_t), PROT_READ | PROT_WRITE,
                        MAP_SHARED, shm_fd, 0);
            if (addr == MAP_FAILED) {
                WOLFSSL_MSG("wc_InitMutex: mmap() failed");
                ret = BAD_MUTEX_E;
            }
        }

        if ((ret == 0) && initNeeded) {
            ret = maxq_InitSharedMutex((pthread_mutex_t *)addr);
            /* Mark the mutex as ready to use. */
            if ((ret == 0) && ftruncate(shm_fd, MAXQ_MUTEX_SIZE)) {
                WOLFSSL_MSG("wc_InitMutex: ftruncate() failed");
                ret = BAD_MUTEX_E;
            }
        }

        /* Closing the descriptor releases the lock. The mapping stays valid
         * once it is closed. */
        if (close(shm_fd)) {
            WOLFSSL_MSG("wc_InitMutex: close() failed");
            ret = BAD_MUTEX_E;
        }

        if (ret == 0) {
            *mutex = (pthread_mutex_t *)addr;
        }
        else if (addr != MAP_FAILED) {
            (void)munmap(addr, sizeof(pthread_mutex_t));
        }

        return ret;
    }

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        int ret;
        pthread_mutex_t *mutex = NULL;

        if (m != &wcCryptHwMutex) {
            if (pthread_mutex_init(m, 0) == 0) {
                return 0;
            }
            return BAD_MUTEX_E;
        }

        /* Record locks are held by a process, so they do not exclude the
         * other threads of this one. */
        if (pthread_mutex_lock(&maxqInitLock)) {
            WOLFSSL_MSG("wc_InitMutex: pthread_mutex_lock() failed");
            return BAD_MUTEX_E;
        }
        ret = maxq_MapSharedMutex(&mutex);
        (void)pthread_mutex_unlock(&maxqInitLock);

        if ((ret == 0) &&
                pthread_once(&key_once_own_hw_mutex, make_key_own_hw_mutex)) {
            WOLFSSL_MSG("wc_InitMutex: pthread_once() failed");
            ret = BAD_MUTEX_E;
        }

        if (ret == 0) {
            /* Only make the mutex visible once it is ready to use. */
            wcCryptHwSharedMutexPtr = mutex;
        }
        else if (mutex != NULL) {
            (void)munmap((void *)mutex, sizeof(pthread_mutex_t));
        }

        return ret;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        void *key_ptr = NULL;
        if (m != &wcCryptHwMutex) {
            if (pthread_mutex_destroy(m) == 0) {
                return 0;
            }
            return BAD_MUTEX_E;
        }

        if (wcCryptHwSharedMutexPtr) {
            if (munmap((void *)wcCryptHwSharedMutexPtr,
                       sizeof(pthread_mutex_t))) {
                WOLFSSL_MSG("wc_FreeMutex: munmap() failed");
                return BAD_MUTEX_E;
            }

            wcCryptHwSharedMutexPtr = NULL;
        }

        key_ptr = pthread_getspecific(key_own_hw_mutex);
        if (key_ptr) {
            *((int *)key_ptr) = 0;
        }

        return 0;
    }

    static int maxq_LockMutex(wolfSSL_Mutex* m, int trylock)
    {
        void *key_ptr = NULL;
        int ret = 0;

        if (m != &wcCryptHwMutex) {
            if (pthread_mutex_lock(m) == 0) {
                return 0;
            }
            return BAD_MUTEX_E;
        }

        if (wcCryptHwSharedMutexPtr == NULL) {
            return BAD_MUTEX_E;
        }

        key_ptr = pthread_getspecific(key_own_hw_mutex);
        if (key_ptr == NULL) {
            key_ptr = XMALLOC(sizeof(int), NULL, DYNAMIC_TYPE_OS_BUF);
            if (key_ptr == NULL) {
                return MEMORY_E;
            }

            XMEMSET(key_ptr, 0, sizeof(int));

            if (pthread_setspecific(key_own_hw_mutex, key_ptr)) {
                XFREE(key_ptr, NULL, DYNAMIC_TYPE_OS_BUF);
                return THREAD_STORE_SET_E;
            }
        }
        else {
            if ((trylock == 0) && (*((int *)key_ptr) > 0)) {
                *((int *)key_ptr) = *((int *)key_ptr) + 1;
                return 0;
            }
        }

        if (trylock) {
            ret = pthread_mutex_trylock(wcCryptHwSharedMutexPtr);
        }
        else {
            ret = pthread_mutex_lock(wcCryptHwSharedMutexPtr);
        }

        if (ret == EOWNERDEAD) {
            /* The holder exited without unlocking, part way through using the
             * hardware. This thread now holds the mutex: mark it consistent so
             * that it can go on being used. */
            WOLFSSL_MSG("maxq_LockMutex: previous holder exited holding mutex");
            ret = pthread_mutex_consistent(wcCryptHwSharedMutexPtr);
            if (ret != 0) {
                WOLFSSL_MSG("maxq_LockMutex: pthread_mutex_consistent() failed");
                /* Leaves the mutex unusable, so that locking it fails. */
                (void)pthread_mutex_unlock(wcCryptHwSharedMutexPtr);
            }
        }

        if (ret != 0) {
            return BAD_MUTEX_E;
        }

        *((int *)key_ptr) = 1;
        return 0;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        return maxq_LockMutex(m, 0);
    }

    int maxq_CryptHwMutexTryLock(void)
    {
        /* Make sure HW Mutex has been initialized */
        int ret = wolfSSL_CryptHwMutexInit();
        if (ret == 0) {
            ret = maxq_LockMutex(&wcCryptHwMutex, 1);
        }
        return ret;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        void *key_ptr = NULL;

        if (m != &wcCryptHwMutex) {
            if (pthread_mutex_unlock(m) == 0) {
                return 0;
            }
            return BAD_MUTEX_E;
        }

        if (wcCryptHwSharedMutexPtr == NULL) {
            return BAD_MUTEX_E;
        }

        key_ptr = pthread_getspecific(key_own_hw_mutex);
        if (key_ptr) {
            if (*((int *)key_ptr) > 0) {
                *((int *)key_ptr) = *((int *)key_ptr) - 1;
                if (*((int *)key_ptr) > 0) {
                    return 0;
                }
            }
        }

        if (pthread_mutex_unlock(wcCryptHwSharedMutexPtr) != 0) {
            return BAD_MUTEX_E;
        }
        return 0;
    }

#elif defined(WOLFSSL_PTHREADS)

    #ifdef WOLFSSL_USE_RWLOCK
        int wc_InitRwLock(wolfSSL_RwLock* m)
        {
            if (pthread_rwlock_init(m, NULL) == 0)
                return 0;
            else
                return BAD_MUTEX_E;
        }

        int wc_FreeRwLock(wolfSSL_RwLock* m)
        {
            if (pthread_rwlock_destroy(m) == 0)
                return 0;
            else
                return BAD_MUTEX_E;
        }

        int wc_LockRwLock_Wr(wolfSSL_RwLock* m)
        {
            if (pthread_rwlock_wrlock(m) == 0)
                return 0;
            else
                return BAD_MUTEX_E;
        }

        int wc_LockRwLock_Rd(wolfSSL_RwLock* m)
        {
            if (pthread_rwlock_rdlock(m) == 0)
                return 0;
            else
                return BAD_MUTEX_E;
        }

        int wc_UnLockRwLock(wolfSSL_RwLock* m)
        {
            if (pthread_rwlock_unlock(m) == 0)
                return 0;
            else
                return BAD_MUTEX_E;
        }
    #endif

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        if (pthread_mutex_init(m, NULL) == 0)
            return 0;
        else
            return BAD_MUTEX_E;
    }


    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        if (pthread_mutex_destroy(m) == 0)
            return 0;
        else
            return BAD_MUTEX_E;
    }


    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        if (pthread_mutex_lock(m) == 0)
            return 0;
        else
            return BAD_MUTEX_E;
    }


    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        if (pthread_mutex_unlock(m) == 0)
            return 0;
        else
            return BAD_MUTEX_E;
    }
#elif defined(WOLFSSL_VXWORKS)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        if (m) {
            if ((*m = semMCreate(0)) != SEM_ID_NULL)
                return 0;
        }
        return BAD_MUTEX_E;
    }


    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        if (m) {
            if (semDelete(*m) == OK)
                return 0;
        }
        return BAD_MUTEX_E;
    }


    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        if (m) {
            if (semTake(*m, WAIT_FOREVER) == OK)
                return 0;
        }
        return BAD_MUTEX_E;
    }


    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        if (m) {
            if (semGive(*m) == OK)
                return 0;
        }
        return BAD_MUTEX_E;
    }

#elif defined(THREADX)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        if (tx_mutex_create(m, (CHAR*)"wolfSSL Mutex", TX_NO_INHERIT) == 0)
            return 0;
        else
            return BAD_MUTEX_E;
    }


    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        if (tx_mutex_delete(m) == 0)
            return 0;
        else
            return BAD_MUTEX_E;
    }


    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        if (tx_mutex_get(m, TX_WAIT_FOREVER) == 0)
            return 0;
        else
            return BAD_MUTEX_E;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        if (tx_mutex_put(m) == 0)
            return 0;
        else
            return BAD_MUTEX_E;
    }

#elif defined(WOLFSSL_DEOS)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        mutexStatus mutStat;
        /*
        The empty string "" denotes an anonymous mutex, so objects do not cause name collisions.
        `protectWolfSSLTemp` in an XML configuration element template describing a mutex.
        */
        if (m) {
            mutStat = createMutex("", "protectWolfSSLTemp", m);
            if (mutStat == mutexSuccess)
                return 0;
            else{
                WOLFSSL_MSG("wc_InitMutex failed");
                return mutStat;
            }
        }
        return BAD_MUTEX_E;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        mutexStatus mutStat;
        if (m) {
            mutStat = deleteMutex(*m);
            if (mutStat == mutexSuccess)
                return 0;
            else{
                WOLFSSL_MSG("wc_FreeMutex failed");
                return mutStat;
            }
        }
        return BAD_MUTEX_E;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        mutexStatus mutStat;
        if (m) {
            mutStat = lockMutex(*m);
            if (mutStat == mutexSuccess)
                return 0;
            else{
                WOLFSSL_MSG("wc_LockMutex failed");
                return mutStat;
            }
        }
        return BAD_MUTEX_E;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        mutexStatus mutStat;
        if (m) {
            mutStat = unlockMutex(*m);
            if (mutStat== mutexSuccess)
                return 0;
            else{
                WOLFSSL_MSG("wc_UnLockMutex failed");
                return mutStat;
            }
        }
        return BAD_MUTEX_E;
    }

#elif defined(MICRIUM)
    #if (OS_VERSION < 50000)
        #define MICRIUM_ERR_TYPE OS_ERR
        #define MICRIUM_ERR_NONE OS_ERR_NONE
        #define MICRIUM_ERR_CODE(err) err
    #else
        #define MICRIUM_ERR_TYPE RTOS_ERR
        #define MICRIUM_ERR_NONE RTOS_ERR_NONE
        #define MICRIUM_ERR_CODE(err)    RTOS_ERR_CODE_GET(err)
    #endif

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        MICRIUM_ERR_TYPE err;

        OSMutexCreate(m, "wolfSSL Mutex", &err);

        if (MICRIUM_ERR_CODE(err) == MICRIUM_ERR_NONE)
            return 0;
        else
            return BAD_MUTEX_E;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        #if (OS_CFG_MUTEX_DEL_EN == DEF_ENABLED)
            MICRIUM_ERR_TYPE err;

            OSMutexDel(m, OS_OPT_DEL_ALWAYS, &err);

            if (MICRIUM_ERR_CODE(err) == MICRIUM_ERR_NONE)
                return 0;
            else
                return BAD_MUTEX_E;
        #else
            (void)m;
            return 0;
        #endif
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        MICRIUM_ERR_TYPE err;

        OSMutexPend(m, 0, OS_OPT_PEND_BLOCKING, NULL, &err);

        if (MICRIUM_ERR_CODE(err) == MICRIUM_ERR_NONE)
            return 0;
        else
            return BAD_MUTEX_E;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        MICRIUM_ERR_TYPE err;

        OSMutexPost(m, OS_OPT_POST_NONE, &err);

        if (MICRIUM_ERR_CODE(err) == MICRIUM_ERR_NONE)
            return 0;
        else
            return BAD_MUTEX_E;
    }

#elif defined(EBSNET)
    #if (defined(RTPLATFORM) && (RTPLATFORM != 0))
    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        if (rtp_sig_mutex_alloc(m, "wolfSSL Mutex") == -1)
            return BAD_MUTEX_E;
        else
            return 0;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        rtp_sig_mutex_free(*m);
        return 0;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        if (rtp_sig_mutex_claim_timed(*m, RTIP_INF) == 0)
            return 0;
        else
            return BAD_MUTEX_E;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        rtp_sig_mutex_release(*m);
        return 0;
    }

    int ebsnet_fseek(int a, long b, int c)
    {
        int retval;

        retval = vf_lseek(a, b, c);
        if (retval > 0)
            retval = 0;
        else
            retval =  -1;

        return(retval);
    }
    #else
    static int rtip_semaphore_build(wolfSSL_Mutex *m)
    {
        KS_SEMAPHORE_BUILD(m)
        return(RTP_TRUE);
    }

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        if (rtip_semaphore_build(m) == RTP_FALSE)
            return BAD_MUTEX_E;
        else
            return 0;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        KS_SEMAPHORE_FREE(*m);
        return 0;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        if (KS_SEMAPHORE_GET(*m))
            return 0;
        else
            return BAD_MUTEX_E;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        KS_SEMAPHORE_GIVE(*m);
        return 0;
    }
    #endif
    int ebsnet_fseek(int a, long b, int c)
    {
        int retval;

        retval = (int)vf_lseek(a, b, c);
        if (retval > 0)
            retval = 0;
        else
            retval =  -1;

        return(retval);
    }

    int strcasecmp(const char *s1, const char *s2)
    {
        while (rtp_tolower(*s1) == rtp_tolower(*s2)) {
            if (*s1 == '\0' || *s2 == '\0')
                break;
            s1++;
            s2++;
        }

        return rtp_tolower(*(unsigned char *) s1) -
               rtp_tolower(*(unsigned char *) s2);
    }

#elif defined(FREESCALE_MQX) || defined(FREESCALE_KSDK_MQX)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
    #if (defined(HAVE_FIPS) && FIPS_VERSION_EQ(5,2))
        if (wolfCrypt_GetMode_fips() == FIPS_MODE_INIT)
            return 0;
    #endif
        if (_mutex_init(m, NULL) == MQX_EOK)
            return 0;
        else
            return BAD_MUTEX_E;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        if (_mutex_destroy(m) == MQX_EOK)
            return 0;
        else
            return BAD_MUTEX_E;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
    #if (defined(HAVE_FIPS) && FIPS_VERSION_EQ(5,2))
        if (m->VALID != MUTEX_VALID) {
            if (_mutex_init(m, NULL) != MQX_EOK)
                return BAD_MUTEX_E;
        }
    #endif

        if (_mutex_lock(m) == MQX_EOK)
            return 0;
        else
            return BAD_MUTEX_E;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
    #if (defined(HAVE_FIPS) && FIPS_VERSION_EQ(5,2))
        if (m->VALID != MUTEX_VALID) {
            if (_mutex_init(m, NULL) != MQX_EOK)
                return BAD_MUTEX_E;
        }
    #endif

        if (_mutex_unlock(m) == MQX_EOK)
            return 0;
        else
            return BAD_MUTEX_E;
    }

#elif defined(WOLFSSL_TIRTOS)
    #include <xdc/runtime/Error.h>

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        Semaphore_Params params;
        Error_Block eb;

        Error_init(&eb);
        Semaphore_Params_init(&params);
        params.mode = Semaphore_Mode_BINARY;

        *m = Semaphore_create(1, &params, &eb);
        if (Error_check(&eb)) {
            Error_raise(&eb, Error_E_generic, "Failed to Create the semaphore.",
                NULL);
            return BAD_MUTEX_E;
        }
        else
            return 0;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        Semaphore_delete(m);

        return 0;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        Semaphore_pend(*m, BIOS_WAIT_FOREVER);

        return 0;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        Semaphore_post(*m);

        return 0;
    }

#elif defined(WOLFSSL_uITRON4)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        int iReturn;
        m->sem.sematr  = TA_TFIFO;
        m->sem.isemcnt = 1;
        m->sem.maxsem  = 1;
        m->sem.name    = NULL;

        m->id = acre_sem(&m->sem);
        if( m->id != E_OK )
            iReturn = 0;
        else
            iReturn = BAD_MUTEX_E;

        return iReturn;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        del_sem( m->id );
        return 0;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        wai_sem(m->id);
        return 0;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        sig_sem(m->id);
        return 0;
    }

    /****  uITRON malloc/free ***/
    static ID ID_wolfssl_MPOOL = 0;
    static T_CMPL wolfssl_MPOOL = {TA_TFIFO, 0, NULL, "wolfSSL_MPOOL"};

    int uITRON4_minit(size_t poolsz) {
        ER ercd;
        wolfssl_MPOOL.mplsz = poolsz;
        ercd = acre_mpl(&wolfssl_MPOOL);
        if (ercd > 0) {
            ID_wolfssl_MPOOL = ercd;
            return 0;
        } else {
            return -1;
        }
    }

    void *uITRON4_malloc(size_t sz) {
        ER ercd;
        void *p = NULL;
        ercd = get_mpl(ID_wolfssl_MPOOL, sz, (VP)&p);
        if (ercd == E_OK) {
            return p;
        } else {
            return 0;
        }
    }

    void *uITRON4_realloc(void *p, size_t sz) {
      ER ercd;
      void *newp = NULL;
      if(p) {
          ercd = get_mpl(ID_wolfssl_MPOOL, sz, (VP)&newp);
          if ((ercd == E_OK) && (newp != NULL)) {
              XMEMCPY(newp, p, sz);
              ercd = rel_mpl(ID_wolfssl_MPOOL, (VP)p);
              if (ercd == E_OK) {
                  return newp;
              }
          }
      }
      return 0;
    }

    void uITRON4_free(void *p) {
        ER ercd;
        ercd = rel_mpl(ID_wolfssl_MPOOL, (VP)p);
        if (ercd == E_OK) {
            return;
        } else {
            return;
        }
    }

#elif defined(WOLFSSL_uTKERNEL2)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        int iReturn;
        m->sem.sematr  = TA_TFIFO;
        m->sem.isemcnt = 1;
        m->sem.maxsem  = 1;

        m->id = tk_cre_sem(&m->sem);
        if( m->id != NULL )
            iReturn = 0;
        else
            iReturn = BAD_MUTEX_E;

        return iReturn;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        tk_del_sem(m->id);
        return 0;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        tk_wai_sem(m->id, 1, TMO_FEVR);
        return 0;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        tk_sig_sem(m->id, 1);
        return 0;
    }

    /****  uT-Kernel malloc/free ***/
    static ID ID_wolfssl_MPOOL = 0;
    static T_CMPL wolfssl_MPOOL = {
        NULL,       /* Extended information */
        TA_TFIFO,   /* Memory pool attribute */
        0,          /* Size of whole memory pool (byte) */
        "wolfSSL"   /* Object name (max 8-char) */
    };

    int uTKernel_init_mpool(unsigned int sz) {
        ER ercd;
        wolfssl_MPOOL.mplsz = sz;
        ercd = tk_cre_mpl(&wolfssl_MPOOL);
        if (ercd > 0) {
            ID_wolfssl_MPOOL = ercd;
            return 0;
        } else {
            return (int)ercd;
        }
    }

    void *uTKernel_malloc(unsigned int sz) {
        ER ercd;
        void *p = NULL;
        ercd = tk_get_mpl(ID_wolfssl_MPOOL, sz, (VP)&p, TMO_FEVR);
        if (ercd == E_OK) {
            return p;
        } else {
            return 0;
        }
    }

    void *uTKernel_realloc(void *p, unsigned int sz) {
      ER ercd;
      void *newp = NULL;
      if (p) {
          ercd = tk_get_mpl(ID_wolfssl_MPOOL, sz, (VP)&newp, TMO_FEVR);
          if ((ercd == E_OK) && (newp != NULL)) {
              XMEMCPY(newp, p, sz);
              ercd = tk_rel_mpl(ID_wolfssl_MPOOL, (VP)p);
              if (ercd == E_OK) {
                  return newp;
              }
          }
      }
      return 0;
    }

    void uTKernel_free(void *p) {
        ER ercd;
        ercd = tk_rel_mpl(ID_wolfssl_MPOOL, (VP)p);
        if (ercd == E_OK) {
            return;
        } else {
            return;
        }
    }

#elif defined(WOLFSSL_CMSIS_RTOS)

    #ifndef CMSIS_NMUTEX
        #define CMSIS_NMUTEX 10
    #endif
    osMutexDef(wolfSSL_mt0);  osMutexDef(wolfSSL_mt1);  osMutexDef(wolfSSL_mt2);
    osMutexDef(wolfSSL_mt3);  osMutexDef(wolfSSL_mt4);  osMutexDef(wolfSSL_mt5);
    osMutexDef(wolfSSL_mt6);  osMutexDef(wolfSSL_mt7);  osMutexDef(wolfSSL_mt8);
    osMutexDef(wolfSSL_mt9);

    static const osMutexDef_t *CMSIS_mutex[] = { osMutex(wolfSSL_mt0),
        osMutex(wolfSSL_mt1),    osMutex(wolfSSL_mt2),   osMutex(wolfSSL_mt3),
        osMutex(wolfSSL_mt4),    osMutex(wolfSSL_mt5),   osMutex(wolfSSL_mt6),
        osMutex(wolfSSL_mt7),    osMutex(wolfSSL_mt8),   osMutex(wolfSSL_mt9) };

    static osMutexId CMSIS_mutexID[CMSIS_NMUTEX] = {0};

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        int i;

        if(!osKernelRunning()) {
            return 0;
        }

        for (i=0; i<CMSIS_NMUTEX; i++) {
            if(CMSIS_mutexID[i] == 0) {
                CMSIS_mutexID[i] = osMutexCreate(CMSIS_mutex[i]);
                (*m) = CMSIS_mutexID[i];
            return 0;
            }
        }
        return -1;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        int i;

        if(!osKernelRunning()) {
            return 0;
        }

        osMutexDelete   (*m);
        for (i=0; i<CMSIS_NMUTEX; i++) {
            if(CMSIS_mutexID[i] == (*m)) {
                CMSIS_mutexID[i] = 0;
                return(0);
            }
        }
        return(-1);
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        if(osKernelRunning()) {
            osMutexWait(*m, osWaitForever);
        }
        return(0);
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        if(osKernelRunning()) {
            osMutexRelease (*m);
        }
        return 0;
    }

#elif defined(WOLFSSL_CMSIS_RTOSv2)
    int wc_InitMutex(wolfSSL_Mutex *m)
    {
        static const osMutexAttr_t attr = {
            "wolfSSL_mutex", osMutexRecursive, NULL, 0};

        if ((*m = osMutexNew(&attr)) != NULL)
            return 0;
        else
            return BAD_MUTEX_E;
    }

    int wc_FreeMutex(wolfSSL_Mutex *m)
    {
        if (osMutexDelete(*m) == osOK)
            return 0;
        else
            return BAD_MUTEX_E;
    }


    int wc_LockMutex(wolfSSL_Mutex *m)
    {
        if (osMutexAcquire(*m, osWaitForever) == osOK)
            return 0;
        else
            return BAD_MUTEX_E;
    }

    int wc_UnLockMutex(wolfSSL_Mutex *m)
    {
        if (osMutexRelease(*m) == osOK)
            return 0;
        else
            return BAD_MUTEX_E;
    }

#elif defined(WOLFSSL_MDK_ARM)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        os_mut_init (m);
        return 0;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        return(0);
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        os_mut_wait (m, 0xffff);
        return(0);
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        os_mut_release (m);
        return 0;
    }

#elif defined(INTIME_RTOS)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        int ret = 0;

        if (m == NULL)
            return BAD_FUNC_ARG;

        *m = CreateRtSemaphore(
            1,                      /* initial unit count */
            1,                      /* maximum unit count */
            PRIORITY_QUEUING        /* creation flags: FIFO_QUEUING or PRIORITY_QUEUING */
        );
        if (*m == BAD_RTHANDLE) {
            ret = GetLastRtError();
            if (ret != E_OK)
                ret = BAD_MUTEX_E;
        }
        return ret;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        int ret = 0;
        BOOLEAN del;

        if (m == NULL)
            return BAD_FUNC_ARG;

        del = DeleteRtSemaphore(
            *m                      /* handle for RT semaphore */
        );
        if (del != TRUE)
            ret = BAD_MUTEX_E;

        return ret;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        int ret = 0;
        DWORD lck;

        if (m == NULL)
            return BAD_FUNC_ARG;

        lck = WaitForRtSemaphore(
            *m,                     /* handle for RT semaphore */
            1,                      /* number of units to wait for */
            WAIT_FOREVER            /* number of milliseconds to wait for units */
        );
        if (lck == WAIT_FAILED) {
            ret = GetLastRtError();
            if (ret != E_OK)
                ret = BAD_MUTEX_E;
        }
        return ret;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        int ret = 0;
        BOOLEAN rel;

        if (m == NULL)
            return BAD_FUNC_ARG;

        rel = ReleaseRtSemaphore(
            *m,                     /* handle for RT semaphore */
            1                       /* number of units to release to semaphore */
        );
        if (rel != TRUE)
            ret = BAD_MUTEX_E;

        return ret;
    }

#elif defined(WOLFSSL_NUCLEUS_1_2)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        /* Call the Nucleus function to create the semaphore */
        if (NU_Create_Semaphore(m, "WOLFSSL_MTX", 1,
                                NU_PRIORITY) == NU_SUCCESS) {
            return 0;
        }

        return BAD_MUTEX_E;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        if (NU_Delete_Semaphore(m) == NU_SUCCESS)
            return 0;

        return BAD_MUTEX_E;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        /* passing suspend task option */
        if (NU_Obtain_Semaphore(m, NU_SUSPEND) == NU_SUCCESS)
            return 0;

        return BAD_MUTEX_E;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        if (NU_Release_Semaphore(m) == NU_SUCCESS)
            return 0;

        return BAD_MUTEX_E;
    }

#elif defined(WOLFSSL_ZEPHYR)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        k_mutex_init(m);

        return 0;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        return 0;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        int ret = 0;

        if (k_mutex_lock(m, K_FOREVER) != 0)
            ret = BAD_MUTEX_E;

        return ret;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        k_mutex_unlock(m);

        return 0;
    }

#elif defined(WOLFSSL_TELIT_M2MB)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        M2MB_OS_RESULT_E        osRes;
        M2MB_OS_MTX_ATTR_HANDLE mtxAttrHandle;
        UINT32                  inheritVal = 1;

        osRes = m2mb_os_mtx_setAttrItem(&mtxAttrHandle,
                                    CMDS_ARGS(
                                      M2MB_OS_MTX_SEL_CMD_CREATE_ATTR, NULL,
                                      M2MB_OS_MTX_SEL_CMD_NAME, "wolfMtx",
                                      M2MB_OS_MTX_SEL_CMD_INHERIT, inheritVal
                                    )
                                );
        if (osRes != M2MB_OS_SUCCESS) {
            return BAD_MUTEX_E;
        }

        osRes = m2mb_os_mtx_init(m, &mtxAttrHandle);
        if (osRes != M2MB_OS_SUCCESS) {
            return BAD_MUTEX_E;
        }

        return 0;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        M2MB_OS_RESULT_E osRes;

        if (m == NULL)
            return BAD_MUTEX_E;

        osRes = m2mb_os_mtx_deinit(*m);
        if (osRes != M2MB_OS_SUCCESS) {
            return BAD_MUTEX_E;
        }

        return 0;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        M2MB_OS_RESULT_E osRes;

        if (m == NULL)
            return BAD_MUTEX_E;

        osRes = m2mb_os_mtx_get(*m, M2MB_OS_WAIT_FOREVER);
        if (osRes != M2MB_OS_SUCCESS) {
            return BAD_MUTEX_E;
        }

        return 0;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        M2MB_OS_RESULT_E osRes;

        if (m == NULL)
            return BAD_MUTEX_E;

        osRes = m2mb_os_mtx_put(*m);
        if (osRes != M2MB_OS_SUCCESS) {
            return BAD_MUTEX_E;
        }

        return 0;
    }

#elif defined(WOLFSSL_EMBOS)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        int ret;

        OS_MUTEX_Create((OS_MUTEX*) m);
        if (m != NULL)
            ret = 0;
        else
            ret = BAD_MUTEX_E;

        return ret;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        OS_MUTEX_Delete((OS_MUTEX*) m);
        return 0;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {
        OS_MUTEX_LockBlocked((OS_MUTEX*) m);
        return 0;
    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {
        OS_MUTEX_Unlock((OS_MUTEX*) m);
        return 0;
    }

#elif defined(NETOS)

    int wc_InitMutex(wolfSSL_Mutex* m)
    {
        if (tx_mutex_create(&ready->mutex, "wolfSSL Lock", TX_INHERIT)
                == TX_SUCCESS)
            return 0;
        else
            return BAD_MUTEX_E;
    }

    int wc_FreeMutex(wolfSSL_Mutex* m)
    {
        if (tx_mutex_delete(&ready->mutex) == TX_SUCCESS)
            return 0;
        else
            return BAD_MUTEX_E;
    }

    int wc_LockMutex(wolfSSL_Mutex* m)
    {

    }

    int wc_UnLockMutex(wolfSSL_Mutex* m)
    {

    }

#elif defined(WOLFSSL_USER_MUTEX)

    /* Use user own mutex */

    /*
    int wc_InitMutex(wolfSSL_Mutex* m) { ... }
    int wc_FreeMutex(wolfSSL_Mutex *m) { ... }
    int wc_LockMutex(wolfSSL_Mutex *m) { ... }
    int wc_UnLockMutex(wolfSSL_Mutex *m) { ... }
    */

#else
    #warning No mutex handling defined

#endif
#if !defined(WOLFSSL_USE_RWLOCK) || defined(SINGLE_THREADED) || \
    (defined(WC_MUTEX_OPS_INLINE) && !defined(WC_RWLOCK_OPS_INLINE))
    int wc_InitRwLock(wolfSSL_RwLock* m)
    {
        return wc_InitMutex(m);
    }

    int wc_FreeRwLock(wolfSSL_RwLock* m)
    {
        return wc_FreeMutex(m);
    }

    int wc_LockRwLock_Wr(wolfSSL_RwLock* m)
    {
        return wc_LockMutex(m);
    }

    int wc_LockRwLock_Rd(wolfSSL_RwLock* m)
    {
        return wc_LockMutex(m);
    }

    int wc_UnLockRwLock(wolfSSL_RwLock* m)
    {
        return wc_UnLockMutex(m);
    }
#endif

#ifndef NO_ASN_TIME
#if defined(_WIN32_WCE)
time_t windows_time(time_t* timer)
{
    SYSTEMTIME     sysTime;
    FILETIME       fTime;
    ULARGE_INTEGER intTime;


    GetSystemTime(&sysTime);
    SystemTimeToFileTime(&sysTime, &fTime);

    XMEMCPY(&intTime, &fTime, sizeof(FILETIME));
    /* subtract EPOCH */
    intTime.QuadPart -= 0x19db1ded53e8000;
    /* to secs */
    intTime.QuadPart /= 10000000;

    if (timer != NULL)
        *timer = (time_t)intTime.QuadPart;

    return (time_t)intTime.QuadPart;
}
#endif /*  _WIN32_WCE */

#if defined(WOLFSSL_GMTIME)
struct tm* gmtime_r(const time_t* timer, struct tm *ret)
{
    #define YEAR0          1900
    #define EPOCH_YEAR     1970
    #define SECS_DAY       (24L * 60L * 60L)
    #define LEAPYEAR(year) (!((year) % 4) && (((year) % 100) || !((year) %400)))
    #define YEARSIZE(year) (LEAPYEAR(year) ? 366 : 365)

    static const int _ytab[2][12] =
    {
        {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31},
        {31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
    };

    time_t secs = *timer;
    unsigned long dayclock, dayno;
    int year = EPOCH_YEAR;

    dayclock = (unsigned long)secs % SECS_DAY;
    dayno    = (unsigned long)secs / SECS_DAY;

    ret->tm_sec  = (int) dayclock % 60;
    ret->tm_min  = (int)(dayclock % 3600) / 60;
    ret->tm_hour = (int) dayclock / 3600;
    ret->tm_wday = (int) (dayno + 4) % 7;        /* day 0 a Thursday */

    while(dayno >= (unsigned long)YEARSIZE(year)) {
        dayno -= YEARSIZE(year);
        year++;
    }

    ret->tm_year = year - YEAR0;
    ret->tm_yday = (int)dayno;
    ret->tm_mon  = 0;

    while(dayno >= (unsigned long)_ytab[LEAPYEAR(year)][ret->tm_mon]) {
        dayno -= _ytab[LEAPYEAR(year)][ret->tm_mon];
        ret->tm_mon++;
    }

    ret->tm_mday  = (int)++dayno;
#ifndef WOLFSSL_LINUXKM
    ret->tm_isdst = 0;
#endif

    return ret;
}

struct tm* gmtime(const time_t* timer) {
    static struct tm st_time;
    return gmtime_r(timer, &st_time);
}

#endif /* WOLFSSL_GMTIME */


#if defined(HAVE_RTP_SYS)
#define YEAR0          1900

struct tm* rtpsys_gmtime(const time_t* timer)       /* has a gmtime() but hangs */
{
    static struct tm st_time;
    struct tm* ret = &st_time;

    DC_RTC_CALENDAR cal;
    dc_rtc_time_get(&cal, TRUE);

    ret->tm_year  = cal.year - YEAR0;       /* gm starts at 1900 */
    ret->tm_mon   = cal.month - 1;          /* gm starts at 0 */
    ret->tm_mday  = cal.day;
    ret->tm_hour  = cal.hour;
    ret->tm_min   = cal.minute;
    ret->tm_sec   = cal.second;

    return ret;
}

#endif /* HAVE_RTP_SYS */


#if defined(MICROCHIP_TCPIP_V5) || defined(MICROCHIP_TCPIP)

/*
 * time() is just a stub in Microchip libraries. We need our own
 * implementation. Use SNTP client to get seconds since epoch.
 */
time_t pic32_time(time_t* timer)
{
#ifdef MICROCHIP_TCPIP_V5
    DWORD sec = 0;
#else
    word32 sec = 0;
#endif

#ifdef MICROCHIP_MPLAB_HARMONY
    sec = TCPIP_SNTP_UTCSecondsGet();
#else
    sec = SNTPGetUTCSeconds();
#endif

    if (timer != NULL)
        *timer = (time_t)sec;

    return (time_t)sec;
}

#endif /* MICROCHIP_TCPIP || MICROCHIP_TCPIP_V5 */

#if defined(WOLFSSL_DEOS) || defined(WOLFSSL_DEOS_RTEMS)

time_t deos_time(time_t* timer)
{
    const word32 systemTickTimeInHz = 1000000 / systemTickInMicroseconds();
    const volatile word32 *systemTickPtr = systemTickPointer();

    if (timer != NULL)
        *timer = *systemTickPtr/systemTickTimeInHz;

    #if defined(CURRENT_UNIX_TIMESTAMP)
        /* CURRENT_UNIX_TIMESTAMP is seconds since Jan 01 1970. (UTC) */
        return (time_t) (*systemTickPtr/systemTickTimeInHz) + CURRENT_UNIX_TIMESTAMP;
    #else
        return (time_t) *systemTickPtr/systemTickTimeInHz;
    #endif
}
#endif /* WOLFSSL_DEOS || WOLFSSL_DEOS_RTEMS */

#if defined(FREESCALE_RTC)
#include "fsl_rtc.h"
time_t fsl_time(time_t* t)
{
    *t = RTC_GetSecondsTimerCount(RTC);
    return *t;
}
#endif

#if defined(FREESCALE_SNVS_RTC)
time_t fsl_time(time_t* t)
{
    struct tm tm_time;
    time_t ret;

    snvs_hp_rtc_datetime_t rtcDate;
    snvs_hp_rtc_config_t snvsRtcConfig;

    SNVS_HP_RTC_GetDefaultConfig(&snvsRtcConfig);
    SNVS_HP_RTC_Init(SNVS, &snvsRtcConfig);

    SNVS_HP_RTC_GetDatetime(SNVS, &rtcDate);

    tm_time.tm_year  = rtcDate.year;
    tm_time.tm_mon   = rtcDate.month;
    tm_time.tm_mday  = rtcDate.day;
    tm_time.tm_hour  = rtcDate.hour;
    tm_time.tm_min   = rtcDate.minute;
    tm_time.tm_sec   = rtcDate.second;

    ret = mktime(&tm_time);
    if (t != NULL)
        *t = ret;
    return ret;
}
#endif

/* Matches the XTIME mapping's gate in wc_port.h, so this is not built when
 * that mapping is excluded. */
#if defined(WOLFSSL_OPTEE) && !defined(NO_ASN_TIME)

time_t optee_time(time_t* timer)
{
    TEE_Time reeTime;

    /* Normal-world clock, so not a trusted time source. See wc_port.h. */
    TEE_GetREETime(&reeTime);

    if (timer != NULL)
        *timer = (time_t)reeTime.seconds;

    return (time_t)reeTime.seconds;
}

#endif /* WOLFSSL_OPTEE && !NO_ASN_TIME */

#if defined(MICRIUM)

time_t micrium_time(time_t* timer)
{
    CLK_TS_SEC sec;

    Clk_GetTS_Unix(&sec);

    if (timer != NULL)
        *timer = sec;

    return (time_t) sec;
}

#endif /* MICRIUM */

#if defined(FREESCALE_MQX) || defined(FREESCALE_KSDK_MQX)

time_t mqx_time(time_t* timer)
{
    TIME_STRUCT time_s;

    _time_get(&time_s);

    if (timer != NULL)
        *timer = (time_t)time_s.SECONDS;

    return (time_t)time_s.SECONDS;
}

#endif /* FREESCALE_MQX || FREESCALE_KSDK_MQX */

#if defined(MAX3266X_RTC)
    #define XTIME wc_MXC_RTC_Time
#endif

#if defined(WOLFSSL_TIRTOS) && defined(USER_TIME)

time_t XTIME(time_t * timer)
{
    time_t sec = 0;

    sec = (time_t) Seconds_get();

    if (timer != NULL)
        *timer = sec;

    return sec;
}

#endif /* WOLFSSL_TIRTOS */

#if defined(WOLFSSL_XILINX)
#include "xrtcpsu.h"

time_t xilinx_time(time_t * timer)
{
    time_t sec = 0;
    XRtcPsu_Config* con;
    XRtcPsu         rtc;

    con = XRtcPsu_LookupConfig(XPAR_XRTCPSU_0_DEVICE_ID);
    if (con != NULL) {
        if (XRtcPsu_CfgInitialize(&rtc, con, con->BaseAddr) == XST_SUCCESS) {
            sec = (time_t)XRtcPsu_GetCurrentTime(&rtc);
        }
        else {
            WOLFSSL_MSG("Unable to initialize RTC");
        }
    }

    if (timer != NULL)
        *timer = sec;

    return sec;
}

#endif /* WOLFSSL_XILINX */

#if defined(WOLFSSL_ZEPHYR)

time_t z_time(time_t * timer)
{
    #if defined(CONFIG_BOARD_NATIVE_POSIX) || defined(CONFIG_BOARD_NATIVE_SIM)

    /* native_sim: read the simulator RTC for a real host wall-clock. The
     * real-target RTC/libc gate below is compiled out under the host libc. */
    uint32_t nsec = 0;
    uint64_t sec = 0;

    native_rtc_gettime(RTC_CLOCK_PSEUDOHOSTREALTIME, &nsec, &sec);

    if (timer != NULL)
        *timer = sec;

    return sec;

    #else

    struct timespec ts = { 0 };

    #if defined(CONFIG_RTC) && \
        (defined(CONFIG_PICOLIBC) || defined(CONFIG_NEWLIB_LIBC))

    /* Try to obtain the actual time from an RTC */
    static const struct device *rtc = DEVICE_DT_GET(DT_NODELABEL(rtc));

    if (device_is_ready(rtc)) {
        struct rtc_time rtc_time;
        struct tm *tm_time = rtc_time_to_tm(&rtc_time);

        int ret = rtc_get_time(rtc, &rtc_time);

        if (ret == 0) {
            time_t epochTime = mktime(tm_time);

            if (timer != NULL)
                *timer = epochTime;

            return epochTime;
        }
    }
    #endif /* CONFIG_RTC && (CONFIG_PICOLIBC || CONFIG_NEWLIB_LIBC) */

    /* Fallback to uptime since boot. This works for relative times, but
     * not for ASN.1 date validation */
    #ifdef SYS_CLOCK_REALTIME
    if (sys_clock_gettime(SYS_CLOCK_REALTIME, &ts) == 0)
    #else
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0)
    #endif
        if (timer != NULL)
            *timer = ts.tv_sec;

    return ts.tv_sec;

    #endif /* CONFIG_BOARD_NATIVE_POSIX || CONFIG_BOARD_NATIVE_SIM */
}

#endif /* WOLFSSL_ZEPHYR */


#if defined(WOLFSSL_WICED)
    #ifndef WOLFSSL_WICED_PSEUDO_UNIX_EPOCH_TIME
        #error Please define WOLFSSL_WICED_PSEUDO_UNIX_EPOCH_TIME at build time.
    #endif /* WOLFSSL_WICED_PSEUDO_UNIX_EPOCH_TIME */

time_t wiced_pseudo_unix_epoch_time(time_t * timer)
{
    time_t epoch_time;
    /* The time() function return uptime on WICED platform. */
    epoch_time = time(NULL) + WOLFSSL_WICED_PSEUDO_UNIX_EPOCH_TIME;

    if (timer != NULL) {
        *timer = epoch_time;
    }
    return epoch_time;
}
#endif /* WOLFSSL_WICED */

#ifdef WOLFSSL_TELIT_M2MB
    time_t m2mb_xtime(time_t * timer)
    {
        time_t myTime = 0;
        INT32 fd = m2mb_rtc_open("/dev/rtc0", 0);
        if (fd != -1) {
            M2MB_RTC_TIMEVAL_T timeval;

            m2mb_rtc_ioctl(fd, M2MB_RTC_IOCTL_GET_TIMEVAL, &timeval);

            myTime = timeval.sec;

            m2mb_rtc_close(fd);
        }
        return myTime;
    }
    #ifdef WOLFSSL_TLS13
    time_t m2mb_xtime_ms(time_t * timer)
    {
        time_t myTime = 0;
        INT32 fd = m2mb_rtc_open("/dev/rtc0", 0);
        if (fd != -1) {
            M2MB_RTC_TIMEVAL_T timeval;

            m2mb_rtc_ioctl(fd, M2MB_RTC_IOCTL_GET_TIMEVAL, &timeval);

            myTime = timeval.sec + timeval.msec;

            m2mb_rtc_close(fd);
        }
        return myTime;
    }
    #endif /* WOLFSSL_TLS13 */
    #ifndef NO_CRYPT_BENCHMARK
    double m2mb_xtime_bench(int reset)
    {
        double myTime = 0;
        INT32 fd = m2mb_rtc_open("/dev/rtc0", 0);
        if (fd != -1) {
            M2MB_RTC_TIMEVAL_T timeval;

            m2mb_rtc_ioctl(fd, M2MB_RTC_IOCTL_GET_TIMEVAL, &timeval);

            myTime = (double)timeval.sec + ((double)timeval.msec / 1000);

            m2mb_rtc_close(fd);
        }
        return myTime;
    }
    #endif /* !NO_CRYPT_BENCHMARK */
#endif /* WOLFSSL_TELIT_M2MB */


#if defined(WOLFSSL_LINUXKM)
/* linuxkm XTIME() implementation lives in linuxkm/module_hooks.c */
#endif /* WOLFSSL_LINUXKM */

#ifdef HAL_RTC_MODULE_ENABLED
extern RTC_HandleTypeDef hrtc;
time_t stm32_hal_time(time_t *t1)
{
    struct tm tm_time;
    time_t ret;
    RTC_TimeTypeDef time;
    RTC_DateTypeDef date;

    XMEMSET(&tm_time, 0, sizeof(struct tm));

    /* order of GetTime followed by GetDate required here due to STM32 HW
     * requirement */
    HAL_RTC_GetTime(&hrtc, &time, FORMAT_BIN);
    HAL_RTC_GetDate(&hrtc, &date, FORMAT_BIN);

    /* RTC year is 0-99 and "struct tm" is 1900+, so assume after year 2000 */
    tm_time.tm_year  = date.Year + 100;
    /* RTC month is 1-12 and "struct tm" is 0-12, so subtract 1 */
    tm_time.tm_mon   = date.Month - 1;
    tm_time.tm_mday  = date.Date;
    tm_time.tm_hour  = time.Hours;
    tm_time.tm_min   = time.Minutes;
    tm_time.tm_sec   = time.Seconds;

    ret = mktime(&tm_time);
    if (t1 != NULL)
        *t1 = ret;
    return ret;
}
#endif /* HAL_RTC_MODULE_ENABLED */

#endif /* !NO_ASN_TIME */

#if (!defined(WOLFSSL_LEANPSK) && !defined(STRING_USER)) || \
    defined(USE_WOLF_STRNSTR)
char* wolfSSL_strnstr(const char* s1, const char* s2, size_t n)
{
    size_t s2_len = XSTRLEN(s2);

    if (s2_len == 0)
        return (char *)(wc_ptr_t)s1;

    while (n >= s2_len && s1[0]) {
        if (s1[0] == s2[0])
            if (XMEMCMP(s1, s2, s2_len) == 0)
                return (char *)(wc_ptr_t)s1;
        s1++;
        n--;
    }

    return NULL;
}
#endif


/* custom memory wrappers */
#ifdef WOLFSSL_NUCLEUS_1_2

    /* system memory pool */
    extern NU_MEMORY_POOL System_Memory;

    void* nucleus_malloc(unsigned long size, void* heap, int type)
    {
        STATUS status;
        void*  stack_ptr;

        status = NU_Allocate_Memory(&System_Memory, &stack_ptr, size,
                                    NU_NO_SUSPEND);
        if (status == NU_SUCCESS) {
            return 0;
        } else {
            return stack_ptr;
        }
    }

    void* nucleus_realloc(void* ptr, unsigned long size, void* heap, int type)
    {
        DM_HEADER* old_header;
        word32     old_size, copy_size;
        void*      new_mem;

        /* if ptr is NULL, behave like malloc */
        new_mem = nucleus_malloc(size, NULL, 0);
        if (new_mem == 0 || ptr == 0) {
            return new_mem;
        }

        /* calculate old memory block size */
        /* mem pointers stored in block headers (ref dm_defs.h) */
        old_header = (DM_HEADER*) ((byte*)ptr - DM_OVERHEAD);
        old_size   = (byte*)old_header->dm_next_memory - (byte*)ptr;

        /* copy old to new */
        if (old_size < size) {
            copy_size = old_size;
        } else {
            copy_size = size;
        }
        XMEMCPY(new_mem, ptr, copy_size);

        /* free old */
        nucleus_free(ptr, NULL, 0);

        return new_mem;
    }

    void nucleus_free(void* ptr, void* heap, int type)
    {
        if (ptr != NULL)
            NU_Deallocate_Memory(ptr);
    }

#endif /* WOLFSSL_NUCLEUS_1_2 */

#if defined(WOLFSSL_TI_CRYPT) || defined(WOLFSSL_TI_HASH)
    #include <wolfcrypt/src/port/ti/ti-ccm.c>  /* initialize and Mutex for TI Crypt Engine */
    #include <wolfcrypt/src/port/ti/ti-hash.c> /* md5, sha1, sha224, sha256 */
#endif

#ifndef SINGLE_THREADED

/* Environment-specific multi-thread implementation check  */
#if defined(__WATCOMC__)

    int wolfSSL_NewThread(THREAD_TYPE* thread,
        THREAD_CB cb, void* arg)
    {
        if (thread == NULL || cb == NULL)
            return BAD_FUNC_ARG;
    #if defined(__OS2__)
        *thread = _beginthread(cb, NULL, 0, arg);
        if (*thread == INVALID_THREAD_VAL) {
            return MEMORY_E;
        }
    #elif defined(__NT__)
        /* Use _beginthreadex instead of _beginthread because of:
         *   _beginthreadex is safer to use than _beginthread. If the thread
         *   that's generated by _beginthread exits quickly, the handle that's
         *   returned to the caller of _beginthread might be invalid or point
         *   to another thread. However, the handle that's returned by
         *   _beginthreadex has to be closed by the caller of _beginthreadex,
         *   so it's guaranteed to be a valid handle if _beginthreadex didn't
         *   return an error.*/
        *thread = _beginthreadex(NULL, 0, cb, arg, 0, NULL);
        if (*thread == 0) {
            *thread = INVALID_THREAD_VAL;
            return MEMORY_E;
        }
    #elif defined(__LINUX__)
        if (pthread_create(thread, NULL, cb, arg))
            return MEMORY_E;
    #endif
        return 0;
    }

    int wolfSSL_JoinThread(THREAD_TYPE thread)
    {
        int ret = 0;

        if (thread == INVALID_THREAD_VAL)
            return BAD_FUNC_ARG;
    #if defined(__OS2__)
        DosWaitThread(&thread, DCWW_WAIT);
    #elif defined(__NT__)
        /* We still want to attempt to close the thread handle even on error */
        if (WaitForSingleObject((HANDLE)thread, INFINITE) == WAIT_FAILED)
            ret = MEMORY_E;
        if (CloseHandle((HANDLE)thread) == 0)
            ret = MEMORY_E;
    #elif defined(__LINUX__)
        if (pthread_join(thread, NULL) != 0)
            ret = MEMORY_E;
    #endif
        return ret;
    }

    #if defined(WOLFSSL_THREAD_NO_JOIN)
    int wolfSSL_NewThreadNoJoin(THREAD_CB_NOJOIN cb, void* arg)
    {
        THREAD_TYPE thread;
        int ret = 0;

        if (cb == NULL)
            return BAD_FUNC_ARG;
    #if defined(__OS2__)
        thread = _beginthread(cb, NULL, 0, arg);
        if (thread == INVALID_THREAD_VAL)
            ret = MEMORY_E;
    #elif defined(__NT__)
        thread = _beginthread(cb, 0, arg);
        if (thread == -1L)
            ret = MEMORY_E;
    #elif defined(__LINUX__)
        XMEMSET(&thread, 0, sizeof(thread));
        ret = wolfSSL_NewThread(&thread, cb, arg);
        if (ret == 0)
            ret = pthread_detach(thread);
    #endif
        return ret;
    }
    #endif

    #ifdef WOLFSSL_COND
    int wolfSSL_CondInit(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;
    #if defined(__MACH__)
        cond->cond = dispatch_semaphore_create(0);
        if (cond->cond == NULL)
            return MEMORY_E;

        /* dispatch_release() fails hard, with Trace/BPT trap signal, if the
         * sem's internal count is less than the value passed in with
         * dispatch_semaphore_create().  work around this by initializing
         * with 0, then incrementing it afterwards.
         */
        if (dispatch_semaphore_signal(s->sem) < 0) {
            dispatch_release(s->sem);
            return MEMORY_E;
        }
    #elif defined(__OS2__)
        DosCreateMutexSem( NULL, &cond->mutex, 0, FALSE );
        DosCreateEventSem( NULL, &cond->cond, DCE_POSTONE, FALSE );
    #elif defined(__NT__)
        cond->cond = CreateEventA(NULL, FALSE, FALSE, NULL);
        if (cond->cond == NULL)
            return MEMORY_E;

        if (wc_InitMutex(&cond->mutex) != 0) {
            if (CloseHandle(cond->cond) == 0)
                return MEMORY_E;
            return MEMORY_E;
        }
    #elif defined(__LINUX__)
        if (pthread_mutex_init(&cond->mutex, NULL) != 0)
            return MEMORY_E;

        if (pthread_cond_init(&cond->cond, NULL) != 0) {
            /* Keep compilers happy that we are using the return code */
            if (pthread_mutex_destroy(&cond->mutex) != 0)
                return MEMORY_E;
            return MEMORY_E;
        }
    #endif
        return 0;
    }

    int wolfSSL_CondFree(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;
    #if defined(__MACH__)
        dispatch_release(cond->cond);
    #elif defined(__OS2__)
        DosCloseMutexSem(cond->mutex);
        DosCloseEventSem(cond->cond);
    #elif defined(__NT__)
        if (CloseHandle(cond->cond) == 0)
            return MEMORY_E;
    #elif defined(__LINUX__)
        if (pthread_mutex_destroy(&cond->mutex) != 0)
            return MEMORY_E;

        if (pthread_cond_destroy(&cond->cond) != 0)
            return MEMORY_E;
    #endif
        return 0;
    }

    int wolfSSL_CondStart(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;
    #if defined(__MACH__)
    #elif defined(__OS2__)
    #elif defined(__NT__)
        if (wc_LockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;
    #elif defined(__LINUX__)
        if (pthread_mutex_lock(&cond->mutex) != 0)
            return BAD_MUTEX_E;
    #endif
        return 0;
    }

    int wolfSSL_CondSignal(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;
    #if defined(__MACH__)
        dispatch_semaphore_signal(cond->cond);
    #elif defined(__OS2__)
    #elif defined(__NT__)
        if (wc_UnLockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;

        if (SetEvent(cond->cond) == 0)
            return MEMORY_E;

        if (wc_LockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;
    #elif defined(__LINUX__)
        if (pthread_cond_signal(&cond->cond) != 0)
            return MEMORY_E;
    #endif
        return 0;
    }

    int wolfSSL_CondWait(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;
    #if defined(__MACH__)
        dispatch_semaphore_wait(cond->cond, DISPATCH_TIME_FOREVER);
    #elif defined(__OS2__)
    #elif defined(__NT__)
        if (wc_UnLockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;

        if (WaitForSingleObject(cond->cond, INFINITE) == WAIT_FAILED)
            return MEMORY_E;

        if (wc_LockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;
    #elif defined(__LINUX__)
        if (pthread_cond_wait(&cond->cond, &cond->mutex) != 0)
            return MEMORY_E;
    #endif
        return 0;
    }

    int wolfSSL_CondEnd(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;
    #if defined(__OS2__)
    #elif defined(__NT__)
        if (wc_UnLockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;
    #elif defined(__LINUX__)
        if (pthread_mutex_unlock(&cond->mutex) != 0)
            return BAD_MUTEX_E;
    #endif
        return 0;
    }
    #endif /* WOLFSSL_COND */


#elif defined(USE_WINDOWS_API) && !defined(WOLFSSL_PTHREADS) && \
    !defined(_WIN32_WCE)
    int wolfSSL_NewThread(THREAD_TYPE* thread,
        THREAD_CB cb, void* arg)
    {
        if (thread == NULL || cb == NULL)
            return BAD_FUNC_ARG;

        /* Use _beginthreadex instead of _beginthread because of:
         *   _beginthreadex is safer to use than _beginthread. If the thread
         *   that's generated by _beginthread exits quickly, the handle that's
         *   returned to the caller of _beginthread might be invalid or point
         *   to another thread. However, the handle that's returned by
         *   _beginthreadex has to be closed by the caller of _beginthreadex,
         *   so it's guaranteed to be a valid handle if _beginthreadex didn't
         *   return an error.*/
        *thread = _beginthreadex(NULL, 0, cb, arg, 0, NULL);
        if (*thread == 0) {
            *thread = INVALID_THREAD_VAL;
            return MEMORY_E;
        }

        return 0;
    }

#ifdef WOLFSSL_THREAD_NO_JOIN
    int wolfSSL_NewThreadNoJoin(THREAD_CB_NOJOIN cb, void* arg)
    {
        THREAD_TYPE thread;

        if (cb == NULL)
            return BAD_FUNC_ARG;

        thread = _beginthread(cb, 0, arg);
        if (thread == -1L) {
            return MEMORY_E;
        }

        return 0;
    }
#endif

    int wolfSSL_JoinThread(THREAD_TYPE thread)
    {
        int ret = 0;

        if (thread == INVALID_THREAD_VAL)
            return BAD_FUNC_ARG;

        /* We still want to attempt to close the thread handle even on error */
        if (WaitForSingleObject((HANDLE)thread, INFINITE) == WAIT_FAILED)
            ret = MEMORY_E;

        if (CloseHandle((HANDLE)thread) == 0)
            ret = MEMORY_E;

        return ret;
    }

#ifdef WOLFSSL_COND
    int wolfSSL_CondInit(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        cond->cond = CreateEventA(NULL, FALSE, FALSE, NULL);
        if (cond->cond == NULL)
            return MEMORY_E;

        if (wc_InitMutex(&cond->mutex) != 0) {
            if (CloseHandle(cond->cond) == 0)
                return MEMORY_E;
            return MEMORY_E;
        }

        return 0;
    }

    int wolfSSL_CondFree(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        if (CloseHandle(cond->cond) == 0)
            return MEMORY_E;

        return 0;
    }

    int wolfSSL_CondStart(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        if (wc_LockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;

        return 0;
    }

    int wolfSSL_CondSignal(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        if (wc_UnLockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;

        if (SetEvent(cond->cond) == 0)
            return MEMORY_E;

        if (wc_LockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;

        return 0;
    }

    int wolfSSL_CondWait(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        if (wc_UnLockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;

        if (WaitForSingleObject(cond->cond, INFINITE) == WAIT_FAILED)
            return MEMORY_E;

        if (wc_LockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;

        return 0;
    }

    int wolfSSL_CondEnd(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        if (wc_UnLockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;

        return 0;
    }
#endif /* WOLFSSL_COND */

#elif defined(WOLFSSL_TIRTOS)

    int wolfSSL_NewThread(THREAD_TYPE* thread,
        THREAD_CB cb, void* arg)
    {
        /* Initialize the defaults and set the parameters. */
        Task_Params taskParams;
        Task_Params_init(&taskParams);
        taskParams.arg0 = (UArg)arg;
        taskParams.stackSize = 65535;
        *thread = Task_create((Task_FuncPtr)cb, &taskParams, NULL);
        if (*thread == NULL) {
            return MEMORY_E;
        }
        Task_yield();
        return 0;
    }

    int wolfSSL_JoinThread(THREAD_TYPE thread)
    {
        while(1) {
            if (Task_getMode(thread) == Task_Mode_TERMINATED) {
                Task_sleep(5);
                break;
            }
            Task_yield();
        }
        return 0;
    }

#elif defined(NETOS)

    int wolfSSL_NewThread(THREAD_TYPE* thread,
        THREAD_CB cb, void* arg)
    {
        /* For backwards compatibility allow using this declaration as well. */
        #ifdef TESTSUITE_THREAD_STACK_SZ
            #define WOLFSSL_NETOS_STACK_SZ TESTSUITE_THREAD_STACK_SZ
        #endif
        /* This can be adjusted by defining in user_settings.h, will default to
         * 65k in the event it is undefined */
        #ifndef WOLFSSL_NETOS_STACK_SZ
            #define WOLFSSL_NETOS_STACK_SZ 65535
        #endif
        int result;

        if (thread == NULL || cb == NULL)
            return BAD_FUNC_ARG;

        XMEMSET(thread, 0, sizeof(*thread));

        thread->tid = (TX_THREAD *)XMALLOC(sizeof(TX_THREAD), NULL,
                DYNAMIC_TYPE_OS_BUF);
        if (thread->tid == NULL)
            return MEMORY_E;
        XMEMSET(thread->tid, 0, sizeof(TX_THREAD));

        thread->threadStack = (void *)XMALLOC(WOLFSSL_NETOS_STACK_SZ, NULL,
                DYNAMIC_TYPE_OS_BUF);
        if (thread->threadStack == NULL) {
            XFREE(thread->tid, NULL, DYNAMIC_TYPE_OS_BUF);
            thread->tid = NULL;
            return MEMORY_E;
        }

        /* first create the idle thread:
         * ARGS:
         * Param1: pointer to thread
         * Param2: name
         * Param3 and 4: entry function and input
         * Param5: pointer to thread stack
         * Param6: stack size
         * Param7 and 8: priority level and preempt threshold
         * Param9 and 10: time slice and auto-start indicator */
        result = tx_thread_create(thread->tid,
                           "wolfSSL thread",
                           (entry_functionType)cb, (ULONG)arg,
                           thread->threadStack,
                           WOLFSSL_NETOS_STACK_SZ,
                           2, 2,
                           1, TX_AUTO_START);
        if (result != TX_SUCCESS) {
            XFREE(thread->threadStack, NULL, DYNAMIC_TYPE_OS_BUF);
            thread->threadStack = NULL;
            XFREE(thread->tid, NULL, DYNAMIC_TYPE_OS_BUF);
            thread->tid = NULL;
            return MEMORY_E;
        }

        return 0;
    }

    int wolfSSL_JoinThread(THREAD_TYPE thread)
    {
        UINT state = TX_READY;
        int ret = 0;

        if (thread.tid == NULL)
            return BAD_FUNC_ARG;

        /* The thread runs on threadStack, so it has to be done with it before
         * the stack is released. Wait for the entry function to return, or for
         * the thread to be terminated by someone else. */
        while (ret == 0 && state != TX_COMPLETED && state != TX_TERMINATED) {
            if (tx_thread_info_get(thread.tid, TX_NULL, &state, TX_NULL,
                        TX_NULL, TX_NULL, TX_NULL, TX_NULL, TX_NULL)
                    != TX_SUCCESS) {
                /* The control block is not a thread ThreadX knows about, so
                 * nothing is running on the stack either. */
                ret = BAD_STATE_E;
            }
            else if (state != TX_COMPLETED && state != TX_TERMINATED) {
                tx_thread_sleep(1);
            }
        }

        /* Unregister the thread before its control block and stack go away. */
        if (ret == 0 && tx_thread_delete(thread.tid) != TX_SUCCESS) {
            /* ThreadX still owns the control block and the thread may still be
             * running on the stack, so neither can be released here. */
            WOLFSSL_MSG("tx_thread_delete failed, leaking thread resources");
            return BAD_STATE_E;
        }

        XFREE(thread.threadStack, NULL, DYNAMIC_TYPE_OS_BUF);
        thread.threadStack = NULL;
        XFREE(thread.tid, NULL, DYNAMIC_TYPE_OS_BUF);
        thread.tid = NULL;

        return ret;
    }

#elif defined(WOLFSSL_ZEPHYR)

    void* wolfsslThreadHeapHint = NULL;

    int wolfSSL_NewThread(THREAD_TYPE* thread,
        THREAD_CB cb, void* arg)
    {
        #ifndef WOLFSSL_ZEPHYR_STACK_SZ
            #define WOLFSSL_ZEPHYR_STACK_SZ (48*1024)
        #endif

        if (thread == NULL || cb == NULL)
            return BAD_FUNC_ARG;

        XMEMSET(thread, 0, sizeof(*thread));

        thread->tid = (struct k_thread*)XMALLOC(
                Z_KERNEL_STACK_SIZE_ADJUST(sizeof(struct k_thread)),
                wolfsslThreadHeapHint, DYNAMIC_TYPE_TMP_BUFFER);
        if (thread->tid == NULL) {
            WOLFSSL_MSG("error: XMALLOC thread->tid failed");
            return MEMORY_E;
        }

        /* TODO: Use the following once k_thread_stack_alloc makes it into a
         * release.
         * thread->threadStack = k_thread_stack_alloc(WOLFSSL_ZEPHYR_STACK_SZ,
         *                                            0);
         */
        thread->threadStack = (void*)XMALLOC(
                Z_KERNEL_STACK_SIZE_ADJUST(WOLFSSL_ZEPHYR_STACK_SZ),
                wolfsslThreadHeapHint, DYNAMIC_TYPE_TMP_BUFFER);
        if (thread->threadStack == NULL) {
            XFREE(thread->tid, wolfsslThreadHeapHint,
                    DYNAMIC_TYPE_TMP_BUFFER);
            thread->tid = NULL;

            WOLFSSL_MSG("error: XMALLOC thread->threadStack failed");
            return MEMORY_E;
        }

        /* k_thread_create does not return any error codes */
        /* Casting to k_thread_entry_t should be fine since we just ignore the
         * extra arguments being passed in */
        k_thread_create(thread->tid, thread->threadStack,
                WOLFSSL_ZEPHYR_STACK_SZ, (k_thread_entry_t)cb, arg, NULL, NULL,
                5, 0, K_NO_WAIT);

        return 0;
    }

    int wolfSSL_JoinThread(THREAD_TYPE thread)
    {
        int ret = 0;
        int err;

        err = k_thread_join(thread.tid, K_FOREVER);
        if (err != 0)
            ret = MEMORY_E;

        XFREE(thread.tid, wolfsslThreadHeapHint,
                DYNAMIC_TYPE_TMP_BUFFER);
        thread.tid = NULL;

        /* TODO: Use the following once k_thread_stack_free makes it into a
         * release.
         * err = k_thread_stack_free(thread.threadStack);
         * if (err != 0)
         *     ret = MEMORY_E;
         */
        XFREE(thread.threadStack, wolfsslThreadHeapHint,
                DYNAMIC_TYPE_TMP_BUFFER);
        thread.threadStack = NULL;

        /* No thread resources to free. Everything is stored in thread.tid */

        return ret;
    }

#ifdef WOLFSSL_COND
    /* Native Zephyr condition variables (k_condvar) over a k_mutex; no POSIX
     * pthread layer required. Semantics mirror the pthread implementation. */
    int wolfSSL_CondInit(COND_TYPE* cond)
    {
        int ret;

        if (cond == NULL)
            return BAD_FUNC_ARG;

        ret = wc_InitMutex(&cond->mutex);
        if (ret == 0) {
            /* k_condvar_init always returns 0 on Zephyr. */
            (void)k_condvar_init(&cond->cond);
        }

        return ret;
    }

    int wolfSSL_CondFree(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        /* k_condvar has no destroy; just release the backing mutex. */
        return wc_FreeMutex(&cond->mutex);
    }

    int wolfSSL_CondStart(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        if (wc_LockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;

        return 0;
    }

    int wolfSSL_CondSignal(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        /* Caller holds cond->mutex; wake a single waiter. */
        (void)k_condvar_signal(&cond->cond);

        return 0;
    }

    int wolfSSL_CondWait(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        /* Atomically releases the mutex, blocks, and re-acquires it on wake,
         * matching pthread_cond_wait semantics. */
        if (k_condvar_wait(&cond->cond, &cond->mutex, K_FOREVER) != 0)
            return BAD_MUTEX_E;

        return 0;
    }

    int wolfSSL_CondEnd(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        if (wc_UnLockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;

        return 0;
    }
#endif /* WOLFSSL_COND */

#elif defined(WOLFSSL_PTHREADS) || \
     (defined(FREERTOS) && defined(WOLFSSL_ESPIDF))

    int wolfSSL_NewThread(THREAD_TYPE* thread,
        THREAD_CB cb, void* arg)
    {
        if (thread == NULL || cb == NULL)
            return BAD_FUNC_ARG;

        if (pthread_create(thread, NULL, cb, arg) != 0)
            return MEMORY_E;

        return 0;
    }

    #ifdef WOLFSSL_THREAD_NO_JOIN
        int wolfSSL_NewThreadNoJoin(THREAD_CB_NOJOIN cb, void* arg)
        {
            THREAD_TYPE thread;
            int ret;
            XMEMSET(&thread, 0, sizeof(thread));
            ret = wolfSSL_NewThread(&thread, cb, arg);
            if (ret == 0)
                ret = pthread_detach(thread);
            return ret;
        }
    #endif

    int wolfSSL_JoinThread(THREAD_TYPE thread)
    {
        if (thread == INVALID_THREAD_VAL)
            return BAD_FUNC_ARG;

        if (pthread_join(thread, NULL) != 0)
            return MEMORY_E;

        return 0;
    }

#ifdef WOLFSSL_COND
    #if defined(__APPLE__) && MAC_OS_X_VERSION_MIN_REQUIRED >= 1060 \
        && !defined(__ppc__)
    /* Apple style dispatch semaphore */
    int wolfSSL_CondInit(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        /* dispatch_release() fails hard, with Trace/BPT trap signal, if the
         * sem's internal count is less than the value passed in with
         * dispatch_semaphore_create().  work around this by initing
         * with 0, then incrementing it afterwards.
         */
        cond->cond = dispatch_semaphore_create(0);
        if (cond->cond == NULL)
            return MEMORY_E;

        if (wc_InitMutex(&cond->mutex) != 0) {
            dispatch_release(cond->cond);
            return MEMORY_E;
        }

        return 0;
    }

    int wolfSSL_CondFree(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        dispatch_release(cond->cond);
        cond->cond = NULL;

        if (wc_FreeMutex(&cond->mutex) != 0) {
            return MEMORY_E;
        }

        return 0;
    }

    int wolfSSL_CondStart(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        if (wc_LockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;

        return 0;
    }

    int wolfSSL_CondSignal(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        /* Never blocks, so signal with the mutex held. */
        dispatch_semaphore_signal(cond->cond);

        return 0;
    }

    int wolfSSL_CondWait(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        if (wc_UnLockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;

        dispatch_semaphore_wait(cond->cond, DISPATCH_TIME_FOREVER);

        if (wc_LockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;

        return 0;
    }

    int wolfSSL_CondEnd(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        if (wc_UnLockMutex(&cond->mutex) != 0)
            return BAD_MUTEX_E;

        return 0;
    }

    #else /* Generic POSIX conditional */

    int wolfSSL_CondInit(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        if (pthread_mutex_init(&cond->mutex, NULL) != 0)
            return MEMORY_E;

        if (pthread_cond_init(&cond->cond, NULL) != 0) {
            /* Keep compilers happy that we are using the return code */
            if (pthread_mutex_destroy(&cond->mutex) != 0)
                return MEMORY_E;
            return MEMORY_E;
        }

        return 0;
    }

    int wolfSSL_CondFree(COND_TYPE* cond)
    {
        int ret = 0;

        if (cond == NULL)
            return BAD_FUNC_ARG;

        if (pthread_mutex_destroy(&cond->mutex) != 0)
            ret = MEMORY_E;

        if (pthread_cond_destroy(&cond->cond) != 0)
            ret = MEMORY_E;

        return ret;
    }

    int wolfSSL_CondStart(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        if (pthread_mutex_lock(&cond->mutex) != 0)
            return BAD_MUTEX_E;

        return 0;
    }

    int wolfSSL_CondSignal(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        if (pthread_cond_signal(&cond->cond) != 0)
            return MEMORY_E;

        return 0;
    }

    int wolfSSL_CondWait(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        if (pthread_cond_wait(&cond->cond, &cond->mutex) != 0)
            return MEMORY_E;

        return 0;
    }

    int wolfSSL_CondEnd(COND_TYPE* cond)
    {
        if (cond == NULL)
            return BAD_FUNC_ARG;

        if (pthread_mutex_unlock(&cond->mutex) != 0)
            return BAD_MUTEX_E;

        return 0;
    }

    #endif /* __MACH__ */
#endif /* WOLFSSL_COND */

#endif /* Environment check */

#endif /* not SINGLE_THREADED */

#if (defined(__unix__) || defined(__APPLE__)) && \
    !defined(WOLFSSL_KERNEL_MODE) && !defined(WOLFSSL_ZEPHYR) && \
    !defined(WOLFSSL_SGX) && !defined(WOLFSSL_OPTEE)

#include <fcntl.h>
#include <errno.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef O_CLOEXEC
    #define O_CLOEXEC 0
#endif
#ifndef SOCK_CLOEXEC
    #define SOCK_CLOEXEC 0
#endif

/* accept4(): HAVE_ACCEPT4 is set by the configure/CMake probe, or in
 * user_settings.h for a libc not recognised here, such as musl. Recognised:
 * glibc 2.10, uClibc-ng, bionic API 21, FreeBSD 10. */
#if (defined(__linux__) || defined(__ANDROID__)) && \
    (defined(HAVE_ACCEPT4) || \
     (defined(__USE_GNU) && \
      ((defined(__GLIBC__) && \
        (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 10))) || \
       (defined(__UCLIBC_LINUX_SPECIFIC__) && (__UCLIBC_MAJOR__ >= 1)) || \
       (defined(__ANDROID_API__) && (__ANDROID_API__ >= 21)))))
    #define WC_HAVE_ACCEPT4
#elif defined(__FreeBSD__) && defined(__BSD_VISIBLE) && __BSD_VISIBLE && \
    (__FreeBSD_version >= 1000000)
    #define WC_HAVE_ACCEPT4
#endif

void wc_set_cloexec(int fd)
{
#ifdef FD_CLOEXEC
    int fdFlags;
    if (fd < 0)
        return;
    fdFlags = fcntl(fd, F_GETFD);
    if (fdFlags >= 0)
        (void)fcntl(fd, F_SETFD, fdFlags | FD_CLOEXEC);
#else
    (void)fd;
#endif
}

int wc_open_cloexec(const char* path, int flags)
{
    int fd = open(path, flags | O_CLOEXEC);
#ifdef FD_CLOEXEC
    if (fd < 0 && errno == EINVAL) {
        fd = open(path, flags);
        wc_set_cloexec(fd);
    }
#endif
    return fd;
}

/* As wc_open_cloexec(), for flags with O_CREAT, where open() needs a mode. */
int wc_open_cloexec_mode(const char* path, int flags, int mode)
{
    int fd = open(path, flags | O_CLOEXEC, mode);
#ifdef FD_CLOEXEC
    if (fd < 0 && errno == EINVAL) {
        fd = open(path, flags, mode);
        wc_set_cloexec(fd);
    }
#endif
    return fd;
}

#if !defined(NO_FILESYSTEM) && defined(XFDOPEN)
#include <sys/stat.h>

/* Truncate or create path for writing, owner read/write only. */
XFILE wc_fopen_owner_only(const char* path)
{
    XFILE file;
    int fd = wc_open_cloexec_mode(path, O_RDWR | O_CREAT | O_TRUNC,
                                  S_IRUSR | S_IWUSR);
    if (fd < 0)
        return XBADFILE;

#ifndef WOLFSSL_NO_FCHMOD
    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        close(fd);
        return XBADFILE;
    }
#endif

    file = XFDOPEN(fd, "w+b");
    if (file == XBADFILE)
        close(fd);

    return file;
}
#endif /* !NO_FILESYSTEM && XFDOPEN */

int wc_socket_cloexec(int domain, int type, int protocol)
{
    int fd = socket(domain, type | SOCK_CLOEXEC, protocol);
#ifdef FD_CLOEXEC
    if (fd < 0 && errno == EINVAL) {
        fd = socket(domain, type, protocol);
        wc_set_cloexec(fd);
    }
#endif
    return fd;
}

int wc_accept_cloexec(int sockfd, void* addr, void* addrlen)
{
    int fd;
#ifdef WC_HAVE_ACCEPT4
    fd = accept4(sockfd, (struct sockaddr*)addr, (socklen_t*)addrlen,
                 SOCK_CLOEXEC);
    if (fd >= 0)
        return fd;
    if (errno != ENOSYS && errno != EINVAL)
        return fd;
#endif
    fd = accept(sockfd, (struct sockaddr*)addr, (socklen_t*)addrlen);
    wc_set_cloexec(fd);
    return fd;
}

#endif /* (__unix__ || __APPLE__) && !WOLFSSL_KERNEL_MODE && !WOLFSSL_ZEPHYR &&
        * !WOLFSSL_SGX */

#if defined(WOLFSSL_LINUXKM) && defined(CONFIG_ARM64) && \
    defined(WC_SYM_RELOC_TABLES)
#ifndef CONFIG_ARCH_TEGRA

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
noinstr void my__alt_cb_patch_nops(struct alt_instr *alt, __le32 *origptr,
                                   __le32 *updptr, int nr_inst)
{
    return WC_PIE_INDIRECT_SYM(alt_cb_patch_nops)
        (alt, origptr, updptr, nr_inst);
}
#endif /* LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0) */

void my__queued_spin_lock_slowpath(struct qspinlock *lock, u32 val)
{
    return WC_PIE_INDIRECT_SYM(queued_spin_lock_slowpath)
        (lock, val);
}
#endif
#endif
