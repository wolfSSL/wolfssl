/* random.c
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

DESCRIPTION
This library contains implementation for the random number generator.

*/

/*
 * Random Number Generator Build Options:
 *
 * Core RNG:
 * WC_NO_RNG:               Disable RNG support entirely         default: off
 * HAVE_HASHDRBG:            Enable Hash-based DRBG (SP 800-90A) default: on
 * WC_RNG_BLOCKING:          Make RNG operations blocking         default: off
 * WC_VERBOSE_RNG:           Enable verbose RNG debug output      default: off
 * WC_RNG_SEED_CB:           Use custom seed callback function    default: off
 * WC_HAVE_RNG_BANKREF:      Enable RNG bank indirect RNG         default: off
 *                            support
 * WC_RNG_NO_AUTO_LOCK:      Leave out the lock that lets threads default: off
 *                            share one WC_RNG (lock on unless set)
 * WC_RNG_WANT_AUTO_LOCK:    Keep that lock even where this build default: off
 *                            would otherwise skip it
 * WC_RNG_AUTOFORK:          pthread_atfork handlers so a forked  default: on
 *                            child can keep using its WC_RNG     where found
 * WOLFSSL_RNG_USE_FULL_SEED: Use full-length seed for DRBG       default: off
 * WOLFSSL_GENSEED_FORTEST:  Use deterministic seed for testing   default: off
 *                            WARNING: not for production use
 * WOLFSSL_KEEP_RNG_SEED_FD_OPEN: Keep /dev/random fd open        default: off
 *                            between seed operations
 *
 * Custom RNG Sources:
 * CUSTOM_RAND_GENERATE:     Custom random word generator func    default: off
 * CUSTOM_RAND_GENERATE_BLOCK: Custom block random generator      default: off
 * CUSTOM_RAND_GENERATE_SEED: Custom seed generator function      default: off
 * CUSTOM_RAND_GENERATE_SEED_OS: Custom OS-level seed generator   default: off
 *
 * Entropy Sources:
 * HAVE_ENTROPY_MEMUSE:      Enable memory-use based entropy      default: off
 *                            source for DRBG seeding
 * ENTROPY_MEMUSE_FORCE_FAILURE: Force entropy failure (testing)  default: off
 * HAVE_GETRANDOM:           Use Linux getrandom() syscall        default: auto
 * WOLFSSL_GETRANDOM:        Use getrandom() for seed source      default: auto
 * FORCE_FAILURE_GETRANDOM:  Force getrandom failure (testing)    default: off
 * NO_DEV_RANDOM:            Don't use /dev/random for seeding    default: off
 * NO_DEV_URANDOM:           Don't use /dev/urandom for seeding   default: off
 * WC_RNG_SEED_DEVICE:       Device tried before the usual seed   default: off
 *                            sources. Must be a quoted string,
 *                            e.g. -DWC_RNG_SEED_DEVICE='"/dev/hwrng"'
 * HAVE_INTEL_RDRAND:        Use Intel RDRAND instruction         default: off
 * HAVE_INTEL_RDSEED:        Use Intel RDSEED instruction         default: off
 * HAVE_AMD_RDSEED:          Use AMD RDSEED instruction           default: off
 * IDIRECT_DEV_RANDOM:       iDirect custom /dev/random path      default: off
 * WIN_REUSE_CRYPT_HANDLE:   Reuse Windows CryptContext handle    default: off
 *
 * Entropy Tuning (for HAVE_ENTROPY_MEMUSE):
 * ENTROPY_NUM_UPDATE:       Number of updates per sample         default: 18
 *                            More updates = better entropy but slower
 * ENTROPY_NUM_UPDATES_BITS: Bits to represent ENTROPY_NUM_UPDATE default: 5
 *                            = upper(log2(ENTROPY_NUM_UPDATE))
 * ENTROPY_NUM_WORDS_BITS:   State size as 2^N entries            default: 14
 *                            Range: 8-30. Base on cache sizes.
 *                            Larger = more cache misses = better entropy
 *                            but more static memory usage.
 *
 * DRBG Health Tests:
 * WC_RNG_SEED_APT_CUTOFF:  Adaptive proportion test cutoff      default: auto
 * WC_RNG_SEED_APT_WINDOW:  Adaptive proportion test window size  default: auto
 * WC_RNG_SEED_RCT_CUTOFF:  Repetition count test cutoff         default: auto
 * WC_RNG_SEED_CT_BARRIER:  Optimization barriers in the tests    default: auto
 *                            On for targets with no conditional select
 *                            (Thumb-1, RISC-V without Zicond, MSP430, AVR),
 *                            where the compiler otherwise branches on seed
 *                            bytes.  Define to force on for other targets.
 *
 * Hardware RNG:
 * STM32_RNG:                STM32 hardware RNG                   default: off
 * STM32_NUTTX_RNG:          STM32 RNG via NuttX                  default: off
 * WOLFSSL_STM32F427_RNG:    STM32F427 hardware RNG               default: off
 * WOLFSSL_STM32_RNG_NOLIB:  STM32 RNG without HAL library        default: off
 * WOLFSSL_PIC32MZ_RNG:      PIC32MZ hardware RNG                 default: off
 * FREESCALE_RNGA:           Freescale RNGA                       default: off
 * FREESCALE_K70_RNGA:       Freescale K70 RNGA                   default: off
 * FREESCALE_RNGB:           Freescale RNGB                       default: off
 * FREESCALE_KSDK_2_0_RNGA:  Freescale KSDK 2.0 RNGA              default: off
 * FREESCALE_KSDK_2_0_TRNG:  Freescale KSDK 2.0 TRNG              default: off
 * MAX3266X_RNG:             MAX3266X hardware RNG                default: off
 * QAT_ENABLE_RNG:           Intel QAT hardware RNG               default: off
 * WOLFSSL_ATECC_RNG:        ATECC508/608 hardware RNG            default: off
 * WOLFSSL_SILABS_TRNG:      Silicon Labs TRNG                    default: off
 * WOLFSSL_SCE_NO_TRNG:      Disable Renesas SCE TRNG             default: off
 * WOLFSSL_SCE_TRNG_HANDLE:  Renesas SCE TRNG handle              default: off
 * WOLFSSL_SE050_NO_TRNG:    Disable SE050 TRNG                   default: off
 * WOLFSSL_PSA_NO_RNG:       Disable PSA RNG                      default: off
 * HAVE_IOTSAFE_HWRNG:       IoT-Safe hardware RNG                default: off
 * WOLFSSL_XILINX_CRYPT_VERSAL: Xilinx Versal crypto RNG          default: off
 * WOLFSSL_VA416X0_TRNG:     Vorago VA416x0 hardware TRNG         default: off
 *                           (seeds Hash-DRBG; needs the VA416xx
 *                           SDK header va416xx.h on the include
 *                           path). See the wc_GenerateSeed()
 *                           implementation below for SDK API and
 *                           tuning details.
 */

#define WC_FIPS_LL_CRYPTO
#define _WC_BUILDING_RANDOM_C

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

/* on HPUX 11 you may need to install /dev/random see
   http://h20293.www2.hp.com/portal/swdepot/displayProductInfo.do?productNumber=KRNG11I

*/
#if defined(ESP_IDF_VERSION_MAJOR) && ESP_IDF_VERSION_MAJOR >= 5
    #include <esp_random.h>
#endif

#if defined(HAVE_FIPS) && \
    defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2)

    #if defined(USE_WINDOWS_API) && defined(_MSC_VER)
        #pragma code_seg(".fipsA$i")
        #pragma const_seg(".fipsB$i")
    #endif
#endif


#include <wolfssl/wolfcrypt/random.h>
#ifdef WC_RNG_LOCK_ATFORK
    #include <errno.h>   /* for the fork handlers, whatever the seed source */
#endif
#ifdef WC_HAVE_RNG_BANKREF
    #if defined(HAVE_FIPS) && !defined(WOLFSSL_EXPERIMENTAL_SETTINGS) && \
        !defined(WOLFSSL_FIPS_DEV)
        #error WC_HAVE_RNG_BANKREF is unsupported in FIPS configurations.
    #endif
    #include <wolfssl/wolfcrypt/rng_bank.h>
#endif
#include <wolfssl/wolfcrypt/cpuid.h>
#ifdef WOLFSSL_PSOC6_CRYPTO
    #include <wolfssl/wolfcrypt/port/cypress/psoc6_crypto.h>
#endif

#ifndef WC_NO_RNG /* if not FIPS and RNG is disabled then do not compile */

#ifndef NO_SHA256
    #include <wolfssl/wolfcrypt/sha256.h>
#endif
#ifdef WOLFSSL_DRBG_SHA512
    #include <wolfssl/wolfcrypt/sha512.h>
#endif
#ifdef WOLFSSL_DRBG_CTR
    #include <wolfssl/wolfcrypt/aes.h>
#endif

#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#ifdef WC_RNG_HAVE_GLOBAL_FALLBACK_RNG
    static WC_RNG global_fallback_rng = WC_RNG_STATIC_INITIALIZER;
    /* global_fallback_rng.lock arbitrates access */
    wc_static_assert(WC_RNG_LOCK_FREE == 0);
#endif

#if defined(WOLFSSL_SGX)
    #include <sgx_trts.h>
#elif defined(USE_WINDOWS_API)
    #ifndef _WIN32_WINNT
        #define _WIN32_WINNT 0x0400
    #endif
    #define _WINSOCKAPI_ /* block inclusion of winsock.h header file */
    #include <windows.h>
    #include <wincrypt.h>
    #undef _WINSOCKAPI_ /* undefine it for MINGW winsock2.h header file */
#elif defined(FREESCALE_KSDK_2_0_TRNG)
    #include "fsl_trng.h"
#elif defined(FREESCALE_KSDK_2_0_RNGA)
    #include "fsl_rnga.h"
#elif defined(WOLFSSL_WICED)
    #include "wiced_crypto.h"
#elif defined(WOLFSSL_NETBURNER)
    #include <predef.h>
    #include <basictypes.h>
    #include <random.h>
#elif defined(WOLFSSL_XILINX_CRYPT_VERSAL)
    #include "wolfssl/wolfcrypt/port/xilinx/xil-versal-trng.h"
#elif defined(WOLFSSL_RPIPICO)
    #include "wolfssl/wolfcrypt/port/rpi_pico/pico.h"
#elif defined(WOLFSSL_C2000_ENTROPY)
    #include "wolfssl/wolfcrypt/port/ti/ti-c2000-entropy.h"
#elif defined(NO_DEV_RANDOM)
#elif defined(CUSTOM_RAND_GENERATE)
#elif defined(CUSTOM_RAND_GENERATE_BLOCK)
#elif defined(CUSTOM_RAND_GENERATE_SEED)
#elif defined(WOLFSSL_GENSEED_FORTEST)
#elif defined(WOLFSSL_MDK_ARM)
#elif defined(WOLFSSL_IAR_ARM)
#elif defined(WOLFSSL_ROWLEY_ARM)
#elif defined(WOLFSSL_EMBOS)
#elif defined(WOLFSSL_DEOS)
#elif defined(MICRIUM)
#elif defined(WOLFSSL_NUCLEUS)
#elif defined(WOLFSSL_OPTEE)
#elif defined(WOLFSSL_PB)
#elif defined(WOLFSSL_ZEPHYR)
#elif defined(WOLFSSL_TELIT_M2MB)
#elif defined(WOLFSSL_RENESAS_TSIP)
    /* for wc_tsip_GenerateRandBlock */
    #include "wolfssl/wolfcrypt/port/Renesas/renesas_tsip_internal.h"
#elif defined(WOLFSSL_SCE) && !defined(WOLFSSL_SCE_NO_TRNG)
#elif defined(WOLFSSL_IMXRT1170_CAAM)
#elif defined(CY_USING_HAL) && defined(COMPONENT_WOLFSSL)
    #include "cyhal_trng.h" /* Infineon/Cypress HAL RNG implementation */
#elif defined(PSOC6_CRYPTO_TRNG)
#elif defined(WOLFSSL_MAX3266X) || defined(WOLFSSL_MAX3266X_OLD)
    #include "wolfssl/wolfcrypt/port/maxim/max3266x.h"
#else
    #include <errno.h>
    #if defined(WOLFSSL_GETRANDOM) || defined(HAVE_GETRANDOM)
        #include <sys/random.h>
    #endif
    /* include headers that may be needed to get good seed */
    #include <fcntl.h>
    #ifndef EBSNET
        #include <unistd.h>
    #endif
#endif

#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
    /* For getpid(): not every seed source above includes unistd.h. */
    #include <unistd.h>
#endif

#if defined(WOLFSSL_TI_AM64X_R5)
    #include <wolfssl/wolfcrypt/port/ti/ti-sa2ul_r5_port.h>
#endif

#if defined(WOLFSSL_SILABS_SE_TYPES)
#include <wolfssl/wolfcrypt/port/silabs/silabs_random.h>
#endif

#if defined(WOLFSSL_IOTSAFE) && defined(HAVE_IOTSAFE_HWRNG)
#include <wolfssl/wolfcrypt/port/iotsafe/iotsafe.h>
#endif

#if defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_RNG)
#include <wolfssl/wolfcrypt/port/psa/psa.h>
#endif

#ifdef WOLFSSL_MPFS_ATHENA
#include <wolfssl/wolfcrypt/port/microchip/mpfs_athena.h>
#endif

#if FIPS_VERSION3_GE(6,0,0)
    const unsigned int wolfCrypt_FIPS_drbg_ro_sanity[2] =
                                                     { 0x1a2b3c4d, 0x00000011 };
    int wolfCrypt_FIPS_DRBG_sanity(void)
    {
        return 0;
    }
#endif

#if defined(HAVE_INTEL_RDRAND) || defined(HAVE_INTEL_RDSEED) || \
    defined(HAVE_AMD_RDSEED)
    static cpuid_flags_t intel_flags = WC_CPUID_INITIALIZER;
    static void wc_InitRng_IntelRD(void)
    {
        cpuid_get_flags_ex(&intel_flags);
    }
    #if defined(HAVE_INTEL_RDSEED) || defined(HAVE_AMD_RDSEED)
    static WC_MAYBE_UNUSED int wc_GenerateSeed_IntelRD(OS_Seed* os, byte* output,
        word32 sz);
    #endif
    #ifdef HAVE_INTEL_RDRAND
    static int wc_GenerateRand_IntelRD(OS_Seed* os, byte* output, word32 sz);
    #endif

#ifdef USE_WINDOWS_API
    #define USE_INTEL_INTRINSICS
#elif !defined __GNUC__ || defined __clang__ || __GNUC__ > 4
    #define USE_INTEL_INTRINSICS
#else
    #undef USE_INTEL_INTRINSICS
#endif

#ifdef USE_INTEL_INTRINSICS
    #include <immintrin.h>
    /* Before clang 7 or GCC 9, immintrin.h did not define _rdseed64_step() */
    #ifndef HAVE_INTEL_RDSEED
    #elif defined __clang__ && __clang_major__ > 6
    #elif !defined __GNUC__
    #elif __GNUC__ > 8
    #else
        #ifndef __clang__
            #pragma GCC push_options
            #pragma GCC target("rdseed")
        #else
            #define __RDSEED__
        #endif
        #include <x86intrin.h>
        #ifndef __clang__
            #pragma GCC pop_options
        #endif
    #endif
#endif /* USE_WINDOWS_API */
#endif

/* Internal return codes */
enum {
    DRBG_SUCCESS = 0,
    DRBG_FAILURE = 1,
    DRBG_NEED_RESEED = 2,
    DRBG_CONT_FAILURE = 3,
    DRBG_NO_SEED_CB = 4
};

/* Numerous existing code points assume DRBG_SUCCESS is 0 -- for now, just
 * assert safety around that. */
wc_static_assert(DRBG_SUCCESS == 0);

#ifdef WOLFSSL_DEBUG_TRACE_ERROR_CODES
    enum {
        CONST_NUM_ERR_DRBG_FAILURE = DRBG_FAILURE,
        CONST_NUM_ERR_DRBG_NEED_RESEED = DRBG_NEED_RESEED,
        CONST_NUM_ERR_DRBG_CONT_FAILURE = DRBG_CONT_FAILURE,
        CONST_NUM_ERR_DRBG_NO_SEED_CB = DRBG_NO_SEED_CB,
        CONST_NUM_ERR_WC_DRBG_FAILED = WC_DRBG_FAILED,
        CONST_NUM_ERR_WC_DRBG_CONT_FAILED = WC_DRBG_CONT_FAILED
    };
    /* DRBG_SUCCESS needs to be macroized to avoid "enumerated and
     * non-enumerated type in conditional expression" in C++. */
    #define DRBG_SUCCESS (byte)DRBG_SUCCESS
    #define DRBG_FAILURE (byte)WC_ERR_TRACE(DRBG_FAILURE)
    #define DRBG_NEED_RESEED (byte)WC_ERR_TRACE(DRBG_NEED_RESEED)
    #define DRBG_CONT_FAILURE (byte)WC_ERR_TRACE(DRBG_CONT_FAILURE)
    #define DRBG_NO_SEED_CB (byte)WC_ERR_TRACE(DRBG_NO_SEED_CB)
    #define WC_DRBG_FAILED (byte)WC_ERR_TRACE(WC_DRBG_FAILED)
    #define WC_DRBG_CONT_FAILED (byte)WC_ERR_TRACE(WC_DRBG_CONT_FAILED)
#endif

/* RNG health states */
#define DRBG_NOT_INIT     WC_DRBG_NOT_INIT
#define DRBG_OK           WC_DRBG_OK
#define DRBG_FAILED       WC_DRBG_FAILED
#define DRBG_CONT_FAILED  WC_DRBG_CONT_FAILED

/* v7 module-state escalation hooks (IG D.U GenRBG.5):
 * (a) a condemned instance -- a DRBG health-test (continuity/KAT)
 *     failure -- latches the module error state through the
 *     boundary's SetConTestFailure(), matching the wrapper paths'
 *     semantics on the direct paths the kernel glue uses;
 * (b) entropy-source health-test verdicts on module-gathered
 *     material raise and clear the boundary's recoverable
 *     entropy-source hold (90C 3.1 item 4 termination/recovery).
 * Pre-v7 and non-FIPS builds compile these away. */
#if defined(WC_FIPS_HAVE_RNG_ESCALATION) && \
    !defined(WOLFSSL_FIPS_DEV_NO_POST)
    #include <wolfssl/wolfcrypt/fips.h>
    #define WC_RNG_ESCALATE_CONT_FAILURE() (void)SetConTestFailure()
    #define WC_RNG_ENTROPY_DOWN(cause) \
        (void)wc_EntropySourceDown_fips(cause)
    #define WC_RNG_ENTROPY_UP()        wc_EntropySourceUp_fips()
#else
    #define WC_RNG_ESCALATE_CONT_FAILURE() WC_DO_NOTHING
    #define WC_RNG_ENTROPY_DOWN(cause)     WC_DO_NOTHING
    #define WC_RNG_ENTROPY_UP()            WC_DO_NOTHING
#endif

#if defined(WC_FIPS_HAVE_RNG_ESCALATION) && \
    !defined(WOLFSSL_FIPS_DEV_NO_POST)
/* The entropy-source hold tracks the outcome of the most recent
 * module-gathered entropy generation (IG D.U GenRBG.5, SP 800-90C 3.1
 * item 4).  Only an SP 800-90B source-health verdict raises it:
 * ENTROPY_RT_E (repetition count test) and ENTROPY_APT_E (adaptive
 * proportion test), the complete verdict vocabulary of
 * wc_RNG_TestSeed() and of the source-side health tests whose codes
 * percolate through the gather chain.  Every other failure is
 * plumbing, not a judgment of the source, and leaves the hold
 * unchanged.  The allowlist polarity is security-critical, not just
 * taxonomy: much of what a gather chain can return is inducible on
 * demand by an unprivileged caller (memory pressure, lock contention,
 * signal delivery, descriptor exhaustion, a seed device that would
 * block), and out-of-boundary conditioning components can percolate
 * module gate refusals that judge the conditioner, not the source.  A
 * code that is not a source-health verdict must never paint
 * module-global entropy state, else it is an on-demand
 * spurious-degradation lever against every RNG consumer -- and a
 * denylist of such codes can only ever be complete until the next
 * port.  Only a completed generation -- gathered and passed by
 * wc_RNG_TestSeed() -- clears the hold: the gather sites raise only,
 * the health-test sites raise or clear.
 * User-supplied seed material neither raises nor clears (see
 * _InitRng()), instances carrying the user-seed provenance marker
 * (RBGCStratum >= WC_RNG_RBGC_USER_SEED_STRATUM) are oblivious to the
 * hold at generate (see wc_local_RNG_GenerateBlock()), and RBGC-spawn
 * seeding draws from the parent DRBG, not the source, so it is not
 * tracked here. */
/* Raise-only arm, for the gather sites: a verdict surfaced by a
 * failed gather raises the hold, but a successful gather proves
 * nothing until the material passes its health test, so success here
 * clears nothing -- else a persistently failing source would open the
 * hold for the length of each health test, and partial next-seed
 * banks would clear it chunk by chunk. */
static void RngEntropyRaise(int ret)
{
    if ((ret == WC_NO_ERR_TRACE(ENTROPY_RT_E)) ||
        (ret == WC_NO_ERR_TRACE(ENTROPY_APT_E)))
    {
        WC_RNG_ENTROPY_DOWN(ret);
    }
}

/* Full-outcome arm, for the health-test sites only: a completed
 * generation -- gathered and passed -- is what clears the hold. */
static void RngEntropyOutcome(int ret)
{
    if (ret == 0)
        WC_RNG_ENTROPY_UP();
    else
        RngEntropyRaise(ret);
}
#if defined(HAVE_HASHDRBG) && !defined(CUSTOM_RAND_GENERATE_BLOCK)
/* Single-flight guard for the reseed-path primary gathers attempted
 * while the hold stands, taken at the gather leaf in PollAndReSeed():
 * every reseed-path contender funnels here -- root instances, RBGC
 * children falling through to their own primary gather, bank roots
 * reached through a child's chain -- so one failing source is probed
 * by one caller at a time instead of queueing every process-context
 * caller on the source's own locking.  Instantiate-time gathers
 * (_InitRng()) and next-seed banking are separate recovery routes,
 * deliberately outside the single flight, and user-stratum interval
 * reseeds are exempt (oblivious to the hold).  Guarding the leaf
 * rather than the recovery entry also removes any recursion concern:
 * an RBGC recovery chain reaches this leaf exactly once, at the
 * root.  Losers refuse with BUSY_E -- unconditionally retryable,
 * exempt from RngGenerateFailure()'s reseed-runway accounting, so
 * losing the race can never condemn an instance that happens to be
 * at its reseed interval.  Gathers with no hold standing are never
 * serialized here.  A fork while a probe is in flight strands the
 * guard set in the child, whose recovery routes are then the
 * out-of-band ones (wc_RNG_DRBG_Reseed_Now(), fresh instantiates) --
 * the same process-global residual class as the rest of the fork
 * story. */
static wolfSSL_Atomic_Int entropy_hold_gather_inflight = 0;
static int RngEntropyHoldGatherEnter(void)
{
    int expected = 0;
    if (! wolfSSL_Atomic_Int_CompareExchange(
            &entropy_hold_gather_inflight, &expected, 1))
    {
        return BUSY_E;
    }
    return 0;
}
static void RngEntropyHoldGatherExit(void)
{
    WOLFSSL_ATOMIC_STORE(entropy_hold_gather_inflight, 0);
}
#endif /* HAVE_HASHDRBG && !CUSTOM_RAND_GENERATE_BLOCK */
    #define WC_RNG_ENTROPY_RAISE(ret)   RngEntropyRaise(ret)
    #define WC_RNG_ENTROPY_OUTCOME(ret) RngEntropyOutcome(ret)
    #define WC_RNG_ENTROPY_HELD()       wc_EntropySourceHeld_fips()
    #if defined(HAVE_HASHDRBG) && !defined(CUSTOM_RAND_GENERATE_BLOCK)
        #define WC_RNG_ENTROPY_GATHER_ENTER() RngEntropyHoldGatherEnter()
        #define WC_RNG_ENTROPY_GATHER_EXIT()  RngEntropyHoldGatherExit()
    #endif
#else
    #define WC_RNG_ENTROPY_RAISE(ret)   (void)(ret)
    #define WC_RNG_ENTROPY_OUTCOME(ret) (void)(ret)
    #define WC_RNG_ENTROPY_HELD()       0
    #define WC_RNG_ENTROPY_GATHER_ENTER() 0
    #define WC_RNG_ENTROPY_GATHER_EXIT()  WC_DO_NOTHING
#endif

#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    static struct wc_RNG_entropy_epoch_atomic global_entropy_epoch =
        WC_RNG_ENTROPY_EPOCH_ATOMIC_INITIALIZER;
    static struct wc_RNG_entropy_epoch_atomic extra_entropy_epoch_local =
        WC_RNG_ENTROPY_EPOCH_ATOMIC_INVALID;
    static wc_RNG_extra_entropy_epoch_get_handler_t
        extra_entropy_epoch_get_handler = NULL;
    static byte invalid_arg_sentinel;
    static void *extra_entropy_epoch_get_arg = &invalid_arg_sentinel;

    int wc_RNG_extra_entropy_epoch_init(
        wc_RNG_extra_entropy_epoch_get_handler_t handler,
        void *arg)
    {
        wc_RNG_extra_entropy_epoch_get_handler_t
            cur_extra_entropy_epoch_get_handler =
            extra_entropy_epoch_get_handler;
        wc_RNG_entropy_epoch_t init_extra_entropy_epoch;
        if (handler == NULL)
            return BAD_FUNC_ARG;
        if (extra_entropy_epoch_get_handler != NULL)
            return ALREADY_E;
        init_extra_entropy_epoch = handler(arg);
        if (init_extra_entropy_epoch == WC_RNG_ENTROPY_EPOCH_INVALID)
            return BAD_FUNC_ARG;
        if (wolfSSL_Atomic_Func_Ptr_CompareExchange(
                &extra_entropy_epoch_get_handler,
                &cur_extra_entropy_epoch_get_handler,
                handler))
        {
            wc_RNG_entropy_epoch_import(WC_RNG_ENTROPY_EPOCH_INVALID,
                                        init_extra_entropy_epoch,
                                        &extra_entropy_epoch_local);
            extra_entropy_epoch_get_arg = arg;
            return 0;
        }
        else
            return BUSY_E;
    }

    /* _TEST_VIS routine to allow swapping of handlers.  Minimal safety
     * provisions -- only safe to use where no threads need synchronizing, due
     * to tearing of handler from arg. */
    int wc_RNG_extra_entropy_epoch_reset(
        wc_RNG_extra_entropy_epoch_get_handler_t *handler,
        void **arg)
    {
        wc_RNG_entropy_epoch_t init_extra_entropy_epoch;
        if ((handler == NULL) || (arg == NULL))
            return BAD_FUNC_ARG;
        *handler = extra_entropy_epoch_get_handler;
        if (*handler == NULL)
            return BAD_STATE_E;
        *arg = extra_entropy_epoch_get_arg;
        init_extra_entropy_epoch =
            wc_RNG_entropy_epoch_export(&extra_entropy_epoch_local);
        if (! wolfSSL_Atomic_Func_Ptr_CompareExchange(
                &extra_entropy_epoch_get_handler,
                handler,
                NULL))
            return BUSY_E;
        if (! wc_RNG_entropy_epoch_import(init_extra_entropy_epoch,
                                          WC_RNG_ENTROPY_EPOCH_INVALID,
                                          &extra_entropy_epoch_local))
        {
            wc_RNG_extra_entropy_epoch_get_handler_t expected_null = NULL;
            wolfSSL_Atomic_Func_Ptr_CompareExchange(
                &extra_entropy_epoch_get_handler,
                &expected_null,
                *handler);
            return BUSY_E;
        }
        extra_entropy_epoch_get_arg = &invalid_arg_sentinel;
        return 0;
    }

    static WC_INLINE wc_RNG_entropy_epoch_t current_entropy_epoch(void) {
        if ((extra_entropy_epoch_get_handler != NULL) &&
            (extra_entropy_epoch_get_arg != &invalid_arg_sentinel))
        {
            wc_RNG_entropy_epoch_t cur_extra_entropy_epoch =
                extra_entropy_epoch_get_handler(extra_entropy_epoch_get_arg);
            if (cur_extra_entropy_epoch != WC_RNG_ENTROPY_EPOCH_INVALID) {
                wc_RNG_entropy_epoch_t cur_extra_entropy_epoch_local =
                    wc_RNG_entropy_epoch_export(&extra_entropy_epoch_local);
                if (cur_extra_entropy_epoch != cur_extra_entropy_epoch_local) {
                    wc_RNG_global_invalidate_entropy();
                    wc_RNG_entropy_epoch_import(
                        cur_extra_entropy_epoch_local,
                        cur_extra_entropy_epoch,
                        &extra_entropy_epoch_local);
                }
            }
        }
        return wc_RNG_entropy_epoch_export(&global_entropy_epoch);
    }

    wc_RNG_entropy_epoch_t wc_RNG_get_global_entropy_epoch(void) {
        return current_entropy_epoch();
    }

    static wc_RNG_entropy_epoch_extra_inv_handler_t
        entropy_epoch_extra_inv_handler = NULL;
    static void *entropy_epoch_extra_inv_arg = &invalid_arg_sentinel;
    int wc_RNG_entropy_epoch_extra_inv_init(
        wc_RNG_entropy_epoch_extra_inv_handler_t handler, void *arg)
    {
        wc_RNG_entropy_epoch_extra_inv_handler_t
            cur_entropy_epoch_extra_inv_handler =
            entropy_epoch_extra_inv_handler;
        if (handler == NULL)
            return BAD_FUNC_ARG;
        if (cur_entropy_epoch_extra_inv_handler != NULL)
            return ALREADY_E;
        if (wolfSSL_Atomic_Func_Ptr_CompareExchange(
                &entropy_epoch_extra_inv_handler,
                &cur_entropy_epoch_extra_inv_handler,
                handler))
        {
            entropy_epoch_extra_inv_arg = arg;
            return 0;
        }
        else
            return BUSY_E;
    }

    /* _TEST_VIS routine to allow swapping of handlers.  Minimal safety
     * provisions -- only safe to use where no threads need synchronizing, due
     * to tearing of handler from arg. */
    int wc_RNG_entropy_epoch_extra_inv_reset(
        wc_RNG_entropy_epoch_extra_inv_handler_t *handler, void **arg)
    {
        if ((handler == NULL) || (arg == NULL))
            return BAD_FUNC_ARG;
        *handler = entropy_epoch_extra_inv_handler;
        if (*handler == NULL)
            return BAD_STATE_E;
        *arg = entropy_epoch_extra_inv_arg;
        if (! wolfSSL_Atomic_Func_Ptr_CompareExchange(
                &entropy_epoch_extra_inv_handler,
                handler,
                NULL))
            return BUSY_E;
        entropy_epoch_extra_inv_arg = &invalid_arg_sentinel;
        return 0;
    }

    wc_RNG_entropy_epoch_t wc_RNG_global_invalidate_entropy(void) {
        wc_RNG_entropy_epoch_t new_epoch =
            wc_RNG_entropy_epoch_increment_atomic(&global_entropy_epoch);
        /* Note that extra invalidation propagation is only guaranteed after
         * wc_RNG_entropy_epoch_extra_inv_init() has returned with success --
         * for guaranteed propagation, callers must defer normal service until
         * after completion.  The handler must not call back into wolfCrypt:
         * any epoch read from inside it re-detects the same event and
         * recurses. */
        if ((entropy_epoch_extra_inv_handler != NULL) &&
            (entropy_epoch_extra_inv_arg != &invalid_arg_sentinel))
        {
            entropy_epoch_extra_inv_handler(
                new_epoch,
                entropy_epoch_extra_inv_arg);
        }
        return new_epoch;
    }
#endif /* WC_RNG_HAVE_ENTROPY_EPOCH */

/* enforcement helper for WC_RNG_LOCK_REQUIRED: instance-consuming public APIs
 * call this on entry.  (WC_RNG_LOCK_ENTROPY_INVALIDATED is deliberately not
 * enforced here -- see the body.) */
static WC_MAYBE_UNUSED WC_INLINE int rng_lock_required_check(const WC_RNG* rng)
{
    if (rng == NULL)
        return BAD_FUNC_ARG;
#ifndef WC_RNG_HAVE_LOCK
    return 0;
#else /* WC_RNG_HAVE_LOCK */
    else {
    #ifdef WOLFSSL_NO_ATOMICS
        WC_RNG_lock_t lock_state = rng->lock;
    #else
        WC_RNG_lock_arg_t lock_state = WOLFSSL_ATOMIC_LOAD(rng->lock);
    #endif
        if ((lock_state & WC_RNG_LOCK_REQUIRED) &&
            (! (lock_state & WC_RNG_LOCK_HELD)))
        {
            return OBJECT_NOT_LOCKED_E;
        }
        /* WC_RNG_LOCK_ENTROPY_INVALIDATED deliberately does not gate entry
         * here: on lock-required instances the lock API refuses new leases, and
         * on unlocked instances the conditions in
         * wc_RNG_entropy_needs_recovery() force a credited reseed before the
         * next generate.  Refusing here would brick unlocked instances, with no
         * path to recovery. */
        return 0;
    }
#endif /* WC_RNG_HAVE_LOCK */
}

/* Read-only accessor for the RNG health status (enum wc_RngHealthState).
 * Returns the status, or BAD_FUNC_ARG for a NULL rng. */
int wc_RNG_GetStatus(const WC_RNG* rng)
{
    if (rng == NULL)
        return BAD_FUNC_ARG;
    return (int)rng->status;
}

/* Like wc_RNG_GetStatus(), but precomputes an appropriate return code. */
int wc_RNG_Status(const WC_RNG *rng) {
    if (rng == NULL)
        return BAD_FUNC_ARG;
    switch (rng->status) {
    case WC_DRBG_NOT_INIT:
        return NOT_READY_E;
    case WC_DRBG_OK:
        return 0;
    case WC_NO_ERR_TRACE(WC_DRBG_FAILED):
        return RNG_FAILURE_E;
    case WC_NO_ERR_TRACE(WC_DRBG_CONT_FAILED):
        return DRBG_CONT_FIPS_E;
    default:
        return BAD_FUNC_ARG;
    }
    /* not reached */
}

/* Returns 1 if rng has an instantiated DRBG, else 0.  An in-service WC_RNG can
 * lack one: _InitRng() in HAVE_INTEL_RDRAND configurations bypasses DRBG
 * instantiation when the CPU has RDRAND (). */
int wc_RNG_DRBG_Present(const WC_RNG* rng)
{
    if (rng == NULL)
        return 0;
#if defined(HAVE_HASHDRBG) && !defined(NO_SHA256)
    if ((rng->drbgType == WC_DRBG_SHA256) && (rng->drbg != NULL))
        return 1;
#endif
#if defined(HAVE_HASHDRBG) && defined(WOLFSSL_DRBG_SHA512)
    if ((rng->drbgType == WC_DRBG_SHA512) && (rng->drbg512 != NULL))
        return 1;
#endif
#if defined(HAVE_HASHDRBG) && defined(WOLFSSL_DRBG_CTR)
    if ((rng->drbgType == WC_DRBG_CTR) && (rng->drbgctr != NULL))
        return 1;
#endif
    return 0;
}

/* Post-init flag policy, shared by wc_RNG_{Set,Clear}Flags(): a flag RMW is
 * legal only under exclusive ownership -- the same precondition as the
 * transient RMW in wc_RNG_DRBG_Reseed_Now_Primary() -- and only on the bits
 * declared mutable (WC_RNG_FLAGS_SETTABLE / _CLEARABLE); the rest are
 * structural, fixed by init or by the module. */
static int RngFlagsPolicyCheck(const WC_RNG* rng, word32 flags, word32 allowed)
{
    int ret;
    if (rng == NULL)
        return BAD_FUNC_ARG;
    if ((flags == 0) || (flags & ~allowed))
        return BAD_FUNC_ARG;
    ret = rng_lock_required_check(rng);
    if (ret != 0)
        return ret;
#ifdef WC_RNG_HAVE_LOCK
    if (! (WOLFSSL_ATOMIC_LOAD(rng->lock) & WC_RNG_LOCK_REQUIRED))
        return WRONG_TYPE_OBJECT_E;
    return 0;
#elif !defined(SINGLE_THREADED)
    return NOT_COMPILED_IN;
#else
    return 0;
#endif
}

int wc_RNG_SetFlags(WC_RNG* rng, word32 flags)
{
    int ret = RngFlagsPolicyCheck(rng, flags, WC_RNG_FLAGS_SETTABLE);
    if (ret != 0)
        return ret;
    /* the two seed-source policies are mutually exclusive. */
    if (((flags | rng->flags) & WC_RNG_FLAG_NO_PRIMARY_SEED) &&
        ((flags | rng->flags) & WC_RNG_FLAG_ONLY_PRIMARY_SEED))
    {
        return BAD_FUNC_ARG;
    }
#ifdef WC_RNG_HAVE_RBGC
    /* _NO_PRIMARY_SEED on an instance with no chain parent to defer to would
     * leave it with no credited source at all -- same rule as _InitRng(). */
    if ((flags & WC_RNG_FLAG_NO_PRIMARY_SEED) &&
        (rng->RBGCStratum == 0))
    {
        return MISSING_RNG_E;
    }
#else
    if (flags & WC_RNG_FLAG_NO_PRIMARY_SEED)
        return NOT_COMPILED_IN;
#endif
    rng->flags |= flags;
    return 0;
}

int wc_RNG_ClearFlags(WC_RNG* rng, word32 flags)
{
    int ret = RngFlagsPolicyCheck(rng, flags, WC_RNG_FLAGS_CLEARABLE);
    if (ret != 0)
        return ret;
    rng->flags &= ~flags;
    return 0;
}

/* Read-only: no ownership precondition (a plain load, like wc_RNG_Status()).
 * Authoritative under the caller's own lease; otherwise a snapshot. */
int wc_RNG_GetFlags(const WC_RNG* rng, word32 *flags)
{
    if ((rng == NULL) || (flags == NULL))
        return BAD_FUNC_ARG;
    *flags = rng->flags;
    return 0;
}

#ifdef WC_RNG_HAVE_POOL
static WARN_UNUSED_RESULT int PoolPurge(WC_RNG* rng);

/* poolHead = {state:2, epoch:14, pos:16}; poolTail = {0, epoch:14, pos:16}. */
#define WC_RNG_POOL_POS(w)   ((word32)((word32)(w) & 0xFFFFU))
#define WC_RNG_POOL_EPOCH(w) ((word32)(((word32)(w) >> 16) & 0x3FFFU))
#define WC_RNG_POOL_PACK(pos, epoch)                                     \
    ((WC_ATOMIC_UINT_ARG)((((word32)(pos)) & 0xFFFFU) |                  \
                          ((((word32)(epoch)) & 0x3FFFU) << 16)))
#define WC_RNG_POOL_STATE_MASK     0xC0000000U
#define WC_RNG_POOL_STATE_UNALLOC  0x00000000U
#define WC_RNG_POOL_STATE_LIVE     0x40000000U
#define WC_RNG_POOL_STATE_CLAIMED  0x80000000U
#define WC_RNG_POOL_STATE_TORNDOWN 0xC0000000U
#define WC_RNG_POOL_STATE(w) ((WC_ATOMIC_UINT_ARG)(w) & WC_RNG_POOL_STATE_MASK)
/* the two sentinels carry no position or epoch */
#define WC_RNG_POOL_HAS_RING(w)                                          \
    ((WC_RNG_POOL_STATE(w) == WC_RNG_POOL_STATE_LIVE) ||                 \
     (WC_RNG_POOL_STATE(w) == WC_RNG_POOL_STATE_CLAIMED))

#endif

static WC_MAYBE_UNUSED int rng_entropy_event_propagate(WC_RNG* rng);

/* A seeding operation captures the PID before acquiring material, as it does
 * the entropy epoch, and stamps the captured value at completion: a fork in
 * between then leaves a stale stamp for the next propagation to find. */
#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
    #define WC_RNG_PID_ARG pid_t
    #define WC_RNG_GETPID() getpid()
#else
    #define WC_RNG_PID_ARG int
    #define WC_RNG_GETPID() 0
#endif

/* BAD_FUNC_ARG for a NULL buffer with a length, or a length over the maximum.
 * SP 800-90A Rev. 1 sec 9.1 step 3, sec 9.2 step 3, sec 9.3.1 step 4. */
static WARN_UNUSED_RESULT WC_INLINE int DrbgInputCheck(const byte* in,
                                                       word32 inSz)
{
    if ((in == NULL && inSz > 0) || inSz > WC_DRBG_MAX_INPUT_SZ) {
        return BAD_FUNC_ARG;
    }
    return 0;
}

/* Start NIST DRBG code */
#ifdef HAVE_HASHDRBG

#define OUTPUT_BLOCK_LEN  (WC_SHA256_DIGEST_SIZE)
#define MAX_REQUEST_LEN   0x10000

#ifdef WC_RNG_SEED_CB

#ifndef HAVE_FIPS
static wc_RngSeed_Cb seedCb = wc_GenerateSeed;
#else
static wc_RngSeed_Cb seedCb = NULL;
#endif

int wc_SetSeed_Cb(wc_RngSeed_Cb cb)
{
    seedCb = cb;
    return 0;
}

#endif

#define SEED_SZ           WC_DRBG_SEED_SZ
#define MAX_SEED_SZ       WC_DRBG_MAX_SEED_SZ

/* Verify max gen block len */
#if RNG_MAX_BLOCK_LEN > MAX_REQUEST_LEN
    #error RNG_MAX_BLOCK_LEN is larger than NIST DBRG max request length
#endif

/* the seed device is read through the filesystem API */
#if defined(WC_RNG_SEED_DEVICE) && defined(NO_FILESYSTEM)
    #error WC_RNG_SEED_DEVICE requires filesystem support
#endif

enum {
    drbgInitC     = 0,
    drbgReseed    = 1,
    drbgGenerateW = 2,
    drbgGenerateH = 3,
    drbgInitV     = 4
};

#ifndef NO_SHA256
typedef struct DRBG_internal DRBG_internal;
#endif

#ifdef WOLFSSL_DRBG_SHA512
typedef struct DRBG_SHA512_internal DRBG_SHA512_internal;

static WARN_UNUSED_RESULT int Hash512_DRBG_Reseed(DRBG_SHA512_internal* drbg,
                               wc_drbg_reseed_ctr_t *reseedCtr,
                               const byte* seed, word32 seedSz,
                               const byte* additional, word32 additionalSz);
static WARN_UNUSED_RESULT int Hash512_DRBG_Generate(DRBG_SHA512_internal* drbg,
                                 wc_drbg_reseed_ctr_t *reseedCtr,
                                 byte* out, word32 outSz,
                                 const byte* additional, word32 additionalSz);
static WARN_UNUSED_RESULT int Hash512_DRBG_Instantiate(
                                    DRBG_SHA512_internal* drbg,
                                    wc_drbg_reseed_ctr_t *reseedCtr,
                                    const byte* seed, word32 seedSz,
                                    const byte* nonce, word32 nonceSz,
                                    const byte* perso, word32 persoSz,
                                    void* heap, int devId);
static int Hash512_DRBG_Uninstantiate(DRBG_SHA512_internal* drbg);
#endif

#ifdef WOLFSSL_DRBG_CTR
typedef struct DRBG_CTR_internal DRBG_CTR_internal;

static WARN_UNUSED_RESULT int Ctr_DRBG_Reseed(DRBG_CTR_internal* drbg,
                               wc_drbg_reseed_ctr_t *reseedCtr,
                               const byte* seed, word32 seedSz,
                               const byte* additional, word32 additionalSz);
static WARN_UNUSED_RESULT int Ctr_DRBG_Generate(DRBG_CTR_internal* drbg,
                                 wc_drbg_reseed_ctr_t *reseedCtr,
                                 byte* out, word32 outSz,
                                 const byte* additional, word32 additionalSz);
static WARN_UNUSED_RESULT int Ctr_DRBG_Instantiate(DRBG_CTR_internal* drbg,
                                    word32 keySz,
                                    wc_drbg_reseed_ctr_t *reseedCtr,
                                    const byte* seed, word32 seedSz,
                                    const byte* nonce, word32 nonceSz,
                                    const byte* perso, word32 persoSz,
                                    void* heap, int devId);
static int Ctr_DRBG_Uninstantiate(DRBG_CTR_internal* drbg);
static WARN_UNUSED_RESULT int Ctr_DRBG_HealthTest_run(DRBG_CTR_internal* drbg,
    int reuse, word32 keySz, int predResistance,
    const byte* nonce, word32 nonceSz,
    const byte* perso, word32 persoSz,
    const byte* entropyA, word32 entropyASz,
    const byte* entropyB, word32 entropyBSz,
    const byte* entropyC, word32 entropyCSz,
    const byte* additionalA, word32 additionalASz,
    const byte* additionalB, word32 additionalBSz,
    const byte* additionalReseed, word32 additionalReseedSz,
    byte* output, word32 outputSz, void* heap, int devId);
#endif

/* Runtime DRBG default flavor: which DRBG new WC_RNG instances use, switchable
 * at runtime (e.g. NSA Suite 2.0 threads disable SHA-256, and CTR_DRBG when it
 * is AES-128).  _InitRng() uses getDrbgFlavorFlag() unless the flags argument
 * names a flavor.
 */
#if !defined(NO_SHA256) && !defined(WOLFSSL_NO_SHA256_DRBG)
    #define WC_DRBG_MASK_INIT_SHA256 (1U << WC_DRBG_SHA256)
#else
    #define WC_DRBG_MASK_INIT_SHA256 0U
#endif
#ifdef WOLFSSL_DRBG_SHA512
    #define WC_DRBG_MASK_INIT_SHA512 (1U << WC_DRBG_SHA512)
#else
    #define WC_DRBG_MASK_INIT_SHA512 0U
#endif
#ifdef WOLFSSL_DRBG_CTR
    #define WC_DRBG_MASK_INIT_CTR    (1U << WC_DRBG_CTR)
#else
    #define WC_DRBG_MASK_INIT_CTR    0U
#endif
#if (defined(NO_SHA256) || defined(WOLFSSL_NO_SHA256_DRBG)) && \
    !defined(WOLFSSL_DRBG_SHA512) && !defined(WOLFSSL_DRBG_CTR)
    #error WOLFSSL_NO_SHA256_DRBG requires WOLFSSL_DRBG_SHA512 or \
           WOLFSSL_DRBG_CTR.
#endif
static wolfSSL_Atomic_Uint DrbgType_mask =
    WOLFSSL_ATOMIC_INITIALIZER(WC_DRBG_MASK_INIT_SHA256 |
                               WC_DRBG_MASK_INIT_SHA512 |
                               WC_DRBG_MASK_INIT_CTR);

/* Disable one DRBG flavor at runtime; refused (BAD_STATE_E) when it is the
 * last one enabled, so that _InitRng() always has a flavor to choose. */
static WC_MAYBE_UNUSED int DrbgFlavorDisable(word32 type)
{
    WC_ATOMIC_UINT_ARG cur_DrbgType_mask;
    int ret;
    WC_CAS_WITH_RETRY_BEGIN_INIT_CUR(&DrbgType_mask, cur_DrbgType_mask, ret) {
        if (! (cur_DrbgType_mask & ~(1U << type)))
            return BAD_STATE_E;
        WC_CAS_WITH_RETRY_LOOP_FOREVER(
            wolfSSL_Atomic_Uint_CompareExchange, &DrbgType_mask,
            cur_DrbgType_mask, cur_DrbgType_mask & ~(1U << type), ret);
    } WC_CAS_WITH_RETRY_END;
    return ret;
}

static WC_MAYBE_UNUSED int DrbgFlavorEnable(word32 type)
{
    WC_ATOMIC_UINT_ARG cur_DrbgType_mask;
    int ret;
    WC_CAS_WITH_RETRY_BEGIN_INIT_CUR(&DrbgType_mask, cur_DrbgType_mask, ret) {
        if (cur_DrbgType_mask & (1U << type))
            return 0;
        WC_CAS_WITH_RETRY_LOOP_FOREVER(
            wolfSSL_Atomic_Uint_CompareExchange, &DrbgType_mask,
            cur_DrbgType_mask, cur_DrbgType_mask | (1U << type), ret);
    } WC_CAS_WITH_RETRY_END;
    return ret;
}

/* Default flavor, in order of preference: CTR_DRBG (compiled in only when
 * chosen as the build's DRBG), then SHA-512, then SHA-256. */
static int getDrbgFlavorFlag(word32 *flags) {
    WC_ATOMIC_UINT_ARG cur_DrbgType_mask = WOLFSSL_ATOMIC_LOAD(DrbgType_mask);
    if (cur_DrbgType_mask & (1U << WC_DRBG_CTR)) {
        *flags = WC_RNG_INIT_FLAG_DRBG_CTR;
        return 0;
    }
    if (cur_DrbgType_mask & (1U << WC_DRBG_SHA512)) {
        *flags = WC_RNG_INIT_FLAG_DRBG_SHA512;
        return 0;
    }
    if (cur_DrbgType_mask & (1U << WC_DRBG_SHA256)) {
        *flags = WC_RNG_INIT_FLAG_DRBG_SHA256;
        return 0;
    }
    return BAD_STATE_E;
}

#ifndef NO_SHA256
int wc_Sha256Drbg_Disable(void)
{
#if defined(WOLFSSL_DRBG_SHA512) || defined(WOLFSSL_DRBG_CTR)
    return DrbgFlavorDisable(WC_DRBG_SHA256);
#else
    return NOT_COMPILED_IN;
#endif
}

int wc_Sha256Drbg_Enable(void)
{
    return DrbgFlavorEnable(WC_DRBG_SHA256);
}

int wc_Sha256Drbg_IsDisabled(void)
{
    return !(WOLFSSL_ATOMIC_LOAD(DrbgType_mask) & (1U << WC_DRBG_SHA256));
}
#else
int wc_Sha256Drbg_Disable(void) { return NOT_COMPILED_IN; }
int wc_Sha256Drbg_Enable(void) { return 0; }
int wc_Sha256Drbg_IsDisabled(void) { return 1; } /* always disabled */
#endif /* !NO_SHA256 */

#ifdef WOLFSSL_DRBG_SHA512
int wc_Sha512Drbg_Disable(void)
{
#if !defined(NO_SHA256) || defined(WOLFSSL_DRBG_CTR)
    return DrbgFlavorDisable(WC_DRBG_SHA512);
#else
    return NOT_COMPILED_IN;  /* can't disable the only one */
#endif
}

int wc_Sha512Drbg_Enable(void)
{
    return DrbgFlavorEnable(WC_DRBG_SHA512);
}

int wc_Sha512Drbg_IsDisabled(void)
{
    return !(WOLFSSL_ATOMIC_LOAD(DrbgType_mask) & (1U << WC_DRBG_SHA512));
}
#endif /* WOLFSSL_DRBG_SHA512 */

#ifdef WOLFSSL_DRBG_CTR
int wc_CtrDrbg_Disable(void)
{
#if !defined(NO_SHA256) || defined(WOLFSSL_DRBG_SHA512)
    return DrbgFlavorDisable(WC_DRBG_CTR);
#else
    return NOT_COMPILED_IN;  /* can't disable the only one */
#endif
}

int wc_CtrDrbg_Enable(void)
{
    return DrbgFlavorEnable(WC_DRBG_CTR);
}

int wc_CtrDrbg_IsDisabled(void)
{
    return !(WOLFSSL_ATOMIC_LOAD(DrbgType_mask) & (1U << WC_DRBG_CTR));
}
#endif /* WOLFSSL_DRBG_CTR */

#ifdef WC_RNG_LOCK_ATFORK
/* The lock and its fork handlers live in wc_port.c, outside the FIPS module
 * boundary.  Only the DRBG's reaction to a fork belongs in here. */
static int RngAutoLockInit(WC_RNG* rng)
{
#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
    /* A full mutex instance is locked by its caller for the whole call, so
     * the automatic lock leaves that instance alone, as it does without the
     * fork handlers.  Such an instance is not fork covered either. */
    if (rng->flags & WC_RNG_FLAG_FULL_MUTEX)
        return 0;
#endif
    return wc_ForkLock_New(&rng->autoLock, rng->heap);
}

/* Safe on a zeroed WC_RNG that never got a lock. */
static void RngAutoLockFree(WC_RNG* rng)
{
    wc_ForkLock_Free(&rng->autoLock);
}

/* The child's stale DRBG state is dealt with by wc_RNG_entropy_needs_recovery()
 * on the generate path, which the fork handlers require. */
static int RngAutoLockEnter(WC_RNG* rng)
{
    return wc_ForkLock_Enter(rng->autoLock);
}

static void RngAutoLockExit(WC_RNG* rng)
{
    wc_ForkLock_Exit(rng->autoLock);
}
#elif defined(WC_RNG_HAVE_AUTO_LOCK)
/* Without fork handlers the lock lives in the WC_RNG itself: no heap. */
static int RngAutoLockInit(WC_RNG* rng)
{
#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
    /* A full mutex instance is locked by its caller, which holds rng->mutex
     * for the whole call, so the automatic lock leaves that instance alone. */
    if (rng->flags & WC_RNG_FLAG_FULL_MUTEX)
        return 0;
#endif
    if (wc_InitMutex(&rng->mutex) != 0)
        return BAD_MUTEX_E;
    rng->autoLockInited = 1;
    return 0;
}

/* Safe on a zeroed WC_RNG that never got a lock. */
static void RngAutoLockFree(WC_RNG* rng)
{
    if (rng->autoLockInited) {
        if (wc_FreeMutex(&rng->mutex) != 0)
            WOLFSSL_MSG("RNG auto lock: mutex not freed");
        rng->autoLockInited = 0;
    }
}

/* Cancellation stays off while the lock is held: a reseed reads a device,
 * which is a cancellation point.  wc_port.c owns the platform side. */
static int RngAutoLockEnter(WC_RNG* rng)
{
    int old;
    if (!rng->autoLockInited)
        return 0;
    old = wc_CancelDisable();
    if (wc_LockMutex(&rng->mutex) != 0) {
        wc_CancelRestore(old);
        return BAD_MUTEX_E;
    }
    rng->autoLockCancel = old;
    return 0;
}

static void RngAutoLockExit(WC_RNG* rng)
{
    int old;
    if (!rng->autoLockInited)
        return;
    old = rng->autoLockCancel;   /* read before the unlock hands the slot on */
    if (wc_UnLockMutex(&rng->mutex) != 0)
        WOLFSSL_MSG("RNG auto lock: mutex not unlocked");
    wc_CancelRestore(old);
}
#else
#define RngAutoLockEnter(rng) 0
#define RngAutoLockExit(rng)  WC_DO_NOTHING
#endif /* WC_RNG_HAVE_AUTO_LOCK */

#ifndef CUSTOM_RAND_GENERATE_BLOCK
static WARN_UNUSED_RESULT int wc_RNG_HealthTestLocal(WC_RNG* rng, int reseed,
                                  void* heap, int devId);
#endif

#ifdef WOLFSSL_DRBG_SHA512
static WARN_UNUSED_RESULT int wc_RNG_HealthTest_SHA512_ex_internal(
                                  DRBG_SHA512_internal* drbg,
                                  int reseed, const byte* nonce, word32 nonceSz,
                                  const byte* perso, word32 persoSz,
                                  const byte* seedA, word32 seedASz,
                                  const byte* seedB, word32 seedBSz,
                                  const byte* additionalA, word32 additionalASz,
                                  const byte* additionalB, word32 additionalBSz,
                                  byte* output, word32 outputSz,
                                  void* heap, int devId);
#endif

/* The SHA-256 Hash_DRBG core (Hash_df, Hash_DRBG_*) operates on
 * DRBG_internal, which random.h defines only when SHA-256 is compiled in.
 * Wrap the whole block so a NO_SHA256 + WOLFSSL_DRBG_SHA512 build (the
 * SHA-512-only DRBG configuration) still compiles. The SHA-512 DRBG core
 * lives below in its own #ifdef WOLFSSL_DRBG_SHA512 section. */
#ifndef NO_SHA256

/* Initialize one of the DRBG's SHA-256 objects. */
static WARN_UNUSED_RESULT int Hash_DRBG_InitSha256(DRBG_internal* drbg,
                                                   wc_Sha256* sha)
{
    int ret;

#if defined(WOLFSSL_ASYNC_CRYPT) || defined(WOLF_CRYPTO_CB)
    ret = wc_InitSha256_ex(sha, drbg->heap, drbg->devId);
#else
    (void)drbg;
    ret = wc_InitSha256(sha);
#endif
#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    /* Hash on the host, not the SE05x.  On the SE05x, V, C and the seed
     * material would cross the bus (in clear without SCP03), every generate
     * would cost APDUs, and a fork() child could not reseed: the port
     * refuses it the parent's session. */
    if (ret == 0) {
        sha->useSWCrypt = 1;
    }
#endif
    return ret;
}

/* Hash Derivation Function */
/* Returns: DRBG_SUCCESS or DRBG_FAILURE */
static WARN_UNUSED_RESULT int Hash_df(DRBG_internal* drbg, byte* out,
                                                  word32 outSz, byte type,
                                                  const byte* inA, word32 inASz,
                                                  const byte* inB, word32 inBSz,
                                                  const byte* inC, word32 inCSz)
{
    int ret = WC_NO_ERR_TRACE(DRBG_FAILURE);
    byte ctr;
    word32 i;
    word32 len;
    word32 bits = (outSz * 8);
#ifdef WOLFSSL_WIDE_BYTE
    byte bitsBuf[4]; /* the 32-bit length as four big-endian octets */
#endif
#ifdef WOLFSSL_SMALL_STACK_CACHE
    wc_Sha256* sha = &drbg->sha256;
#else
    wc_Sha256 sha[1];
#endif
#if defined(WOLFSSL_SMALL_STACK_CACHE)
    byte* digest = drbg->digest_scratch;
#elif defined(WOLFSSL_SMALL_STACK)
    byte* digest;
#else
    byte digest[WC_SHA256_DIGEST_SIZE];
#endif

    if (drbg == NULL) {
        return DRBG_FAILURE;
    }

#if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_CACHE)
    digest = (byte*)XMALLOC(WC_SHA256_DIGEST_SIZE, drbg->heap,
        DYNAMIC_TYPE_DIGEST);
    if (digest == NULL)
        return DRBG_FAILURE;
#endif

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* poison so a missed ForceZero on any path is caught by the check */
    XMEMSET(digest, 0xff, WC_SHA256_DIGEST_SIZE);
    wc_MemZero_Add("Hash_df digest", digest, WC_SHA256_DIGEST_SIZE);
#endif

#ifdef WOLFSSL_WIDE_BYTE
    /* A word32 cannot be aliased as an octet stream where a C byte is wider
     * than 8 bits; emit the length as four big-endian octets (shared helper). */
    BytesFromWordsBE32(bitsBuf, &bits, 4);
#elif defined(LITTLE_ENDIAN_ORDER)
    bits = ByteReverseWord32(bits);
#endif
    len = (outSz / OUTPUT_BLOCK_LEN)
        + ((outSz % OUTPUT_BLOCK_LEN) ? 1 : 0);

    ctr = 1;
    for (i = 0; i < len; i++) {
#ifndef WOLFSSL_SMALL_STACK_CACHE
        ret = Hash_DRBG_InitSha256(drbg, sha);
        if (ret != 0)
            break;
#endif
        ret = wc_Sha256Update(sha, &ctr, sizeof(ctr));
        if (ret == 0) {
            ctr++;
#ifdef WOLFSSL_WIDE_BYTE
            ret = wc_Sha256Update(sha, bitsBuf, sizeof(bitsBuf));
#else
            ret = wc_Sha256Update(sha, (byte*)&bits, sizeof(bits));
#endif
        }

        if (ret == 0) {
            /* churning V is the only string that doesn't have the type added */
            if (type != drbgInitV)
                ret = wc_Sha256Update(sha, &type, sizeof(type));
        }
        if (ret == 0)
            ret = wc_Sha256Update(sha, inA, inASz);
        if (ret == 0) {
            if (inB != NULL && inBSz > 0)
                ret = wc_Sha256Update(sha, inB, inBSz);
        }
        if (ret == 0) {
            if (inC != NULL && inCSz > 0)
                ret = wc_Sha256Update(sha, inC, inCSz);
        }
        if (ret == 0)
            ret = wc_Sha256Final(sha, digest);

#ifdef WOLFSSL_SMALL_STACK_CACHE
        if ((ret != 0) && (wc_Sha256Reset(sha) != 0))
            WOLFSSL_MSG("SHA-256 reset failed");
#else
        wc_Sha256Free(sha);
#endif
        if (ret == 0) {
            if (outSz > OUTPUT_BLOCK_LEN) {
                XMEMCPY(out, digest, OUTPUT_BLOCK_LEN);
                outSz -= OUTPUT_BLOCK_LEN;
                out += OUTPUT_BLOCK_LEN;
            }
            else {
                XMEMCPY(out, digest, outSz);
            }
        }
        else {
            break;
        }
    }

    ForceZero(digest, WC_SHA256_DIGEST_SIZE);
    /* Explicit check only where the buffer is NOT XFREEd (XFREE auto-checks):
     * the stack build and the small-stack-cache build (drbg member). */
#if (!defined(WOLFSSL_SMALL_STACK) || defined(WOLFSSL_SMALL_STACK_CACHE)) && \
    defined(WOLFSSL_CHECK_MEM_ZERO)
    wc_MemZero_Check(digest, WC_SHA256_DIGEST_SIZE);
#endif

#if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_CACHE)
    XFREE(digest, drbg->heap, DYNAMIC_TYPE_DIGEST);
#endif

#ifdef WC_VERBOSE_RNG
    if (ret != 0)
        WOLFSSL_DEBUG_PRINTF("ERROR: %s failed with err = %d\n", __func__,
                             ret);
#endif

    return (ret == 0) ? DRBG_SUCCESS : DRBG_FAILURE;
}

/* Returns: DRBG_SUCCESS or DRBG_FAILURE.  No state mutation on failure. */
static WARN_UNUSED_RESULT int Hash256_DRBG_Reseed(DRBG_internal* drbg,
                               wc_drbg_reseed_ctr_t *reseedCtr,
                               const byte* seed,
                               word32 seedSz, const byte* additional,
                               word32 additionalSz)
{
    int ret;
    WC_DECLARE_VAR(newV_C, byte, DRBG_SEED_LEN * 2, 0);
    byte *newV, *newC;

    if (drbg == NULL) {
        return DRBG_FAILURE;
    }

#ifdef WOLFSSL_SMALL_STACK_CACHE
    newV_C = drbg->seed_scratch;
#else
    WC_ALLOC_VAR_EX(newV_C, byte, DRBG_SEED_LEN * 2, drbg->heap,
        DYNAMIC_TYPE_TMP_BUFFER, return DRBG_FAILURE);
#endif
    XMEMSET(newV_C, 0, DRBG_SEED_LEN * 2);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("Hash256_DRBG_Reseed newV_C", newV_C, DRBG_SEED_LEN * 2);
#endif

    newV = newV_C;
    newC = newV + DRBG_SEED_LEN;

    ret = Hash_df(drbg, newV, DRBG_SEED_LEN, drbgReseed,
                drbg->V, sizeof(drbg->V), seed, seedSz,
                additional, additionalSz);
    if (ret == DRBG_SUCCESS) {
        ret = Hash_df(drbg, newC, DRBG_SEED_LEN, drbgInitC, newV,
                                    DRBG_SEED_LEN, NULL, 0, NULL, 0);
    }
    if (ret == DRBG_SUCCESS) {
        XMEMCPY(drbg->V, newV, DRBG_SEED_LEN);
        XMEMCPY(drbg->C, newC, DRBG_SEED_LEN);
        *reseedCtr = 1;
    }

    ForceZero(newV_C, DRBG_SEED_LEN * 2);
#if (!defined(WOLFSSL_SMALL_STACK) || defined(WOLFSSL_SMALL_STACK_CACHE)) && \
    defined(WOLFSSL_CHECK_MEM_ZERO)
    wc_MemZero_Check(newV_C, DRBG_SEED_LEN * 2);
#endif

#ifndef WOLFSSL_SMALL_STACK_CACHE
    WC_FREE_VAR_EX(newV_C, drbg->heap, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    return ret;
}

#endif /* !NO_SHA256 */

#ifdef WC_RNG_HAVE_NEXT_SEED
/* Purge the credited next-seed aperture.  A plain store would race an in-flight
 * producer: the producer's publish must lose against a purge, never the
 * reverse, or material generated before a state-invalidation event could
 * surface READY after it -- exactly the resurrection the provenance guarantee
 * forbids.  A producer mid-fill (PRODUCING) owns the buffer, so the purge only
 * repaints the sentinel (PRODUCING -> PURGED); the producer's failed
 * publish-CAS observes the repaint and reopens the aperture EMPTY (see
 * NextSeedProducerRelease()) -- the sentinel alone suppresses the pre-event
 * material; abandoned seed-aperture buffers are zeroized as explained below.
 * All other states purge directly to EMPTY.  (The uncredited stir aperture
 * is purged by NextStirPurge(): stirs carry no claims, so resurrection there
 * is benign by the three-no-ops doctrine.)
 *
 * Zeroization doctrine for purges: abandonment here is event-driven (fork,
 * VM clone/resume, credited reseed), and the event that abandons bytes in
 * this lineage is the same event that created a sibling lineage that may
 * consume its identical copy of them.  Abandoned-here can be consumed-there,
 * so purged material is treated as CSP and wiped -- under ownership only:
 * READY or parked-fill words are claimed _CONSUMING first (the same CAS a
 * consumer uses; producers claim only non-negative words, so the claim
 * cannot collide), then wiped, then reopened EMPTY.  A claimed word
 * (_PRODUCING or _CONSUMING) is repainted _PURGED instead: the holder
 * still owns the buffer, so it is the holder that wipes and reopens --
 * the producer in NextSeedProducerRelease(), the consumer in
 * wc_RNG_DRBG_NextSeedNow_AddIn_local()'s failed-release arm.  Reopening
 * EMPTY from under a live holder would let a producer claim and begin a
 * fill that the holder's own trailing wipe then tears.
 * The health-test burn arm wipes under its own PRODUCING claim.
 */
static WARN_UNUSED_RESULT int NextSeedPurge(WC_RNG *rng)
{
    int ret;
    wolfSSL_Atomic_Int *lenp = &rng->nextSeedLen;
    WC_ATOMIC_INT_ARG cur_len, want_len;

    WC_CAS_WITH_RETRY_BEGIN_INIT_CUR(lenp, cur_len, ret) {
        if ((cur_len == WC_DRBG_NEXT_SEED_PURGED) ||
            (cur_len == WC_DRBG_NEXT_SEED_TORNDOWN))
        {
            return ALREADY_E; /* already handed off to the holder's unwind. */
        }
        if ((cur_len == WC_DRBG_NEXT_SEED_READY) || (cur_len > 0)) {
            /* Published or parked bytes with no owner: claim, wipe as
             * owner, reopen. */
            WC_CAS_WITH_RETRY_LOOP_FOREVER(wolfSSL_Atomic_Int_CompareExchange,
                                          lenp, cur_len,
                                          WC_DRBG_NEXT_SEED_CONSUMING, ret);
            ForceZero(rng->nextSeed, WC_DRBG_SEED_BUF_SIZE);
            /* Reopen by CAS, never by store: a concurrent purge can have
             * repainted this claim _PURGED (the reopen is then still ours,
             * from _PURGED), and a constructor can have painted it _TORNDOWN
             * (the reopen is then its, not ours). */
            {
                WC_ATOMIC_INT_ARG expected = WC_DRBG_NEXT_SEED_CONSUMING;
                if (! wolfSSL_Atomic_Int_CompareExchange(
                        lenp, &expected, WC_DRBG_NEXT_SEED_EMPTY))
                {
                    expected = WC_DRBG_NEXT_SEED_PURGED;
                    wolfSSL_Atomic_Int_CompareExchange(
                        lenp, &expected, WC_DRBG_NEXT_SEED_EMPTY);
                }
            }
        }
        else {
            want_len = ((cur_len == WC_DRBG_NEXT_SEED_PRODUCING) ||
                        (cur_len == WC_DRBG_NEXT_SEED_CONSUMING)) ?
                WC_DRBG_NEXT_SEED_PURGED : WC_DRBG_NEXT_SEED_EMPTY;
            WC_CAS_WITH_RETRY_LOOP_FOREVER(wolfSSL_Atomic_Int_CompareExchange,
                                          lenp, cur_len, want_len, ret);
        }
    } WC_CAS_WITH_RETRY_END;

    /* percolate the CAS result -- if the loop was aborted by user logic, the
     * caller needs to know that the purge failed. */
    return ret;
}

/* Release a producer claim (PRODUCING) on the credited aperture,
 * installing val (a fill offset, the full length, READY, or EMPTY).
 * Returns 0 on release, else BUSY_E: the release CAS can fail for
 * exactly one reason -- a concurrent NextSeedPurge() repainted the
 * claim PURGED (producers cannot claim a PRODUCING word, consumers
 * only exchange from READY, and the purge is the sole writer against
 * a claim).  The producer's material then predates the invalidation
 * event and must not surface: the aperture reopens EMPTY, which is
 * the whole suppression -- an EMPTY aperture is never consumed, and
 * the next fill overwrites from offset zero.  The bytes themselves are
 * wiped before the reopen, while this producer still owns the buffer:
 * the purge that repainted the claim marks an event that created a
 * sibling lineage, and the sibling's copy of a completed fill may be
 * consumed there (see the doctrine at NextSeedPurge()). */
static int NextSeedProducerRelease(wolfSSL_Atomic_Int *lenp,
                                   byte *seed_buf, word32 seed_buf_sz,
                                   WC_ATOMIC_INT_ARG val)
{
    /* No epoch check at publish: a fill that straddles an event is caught
     * either by a concurrent propagation (NextSeedPurge() overwrites the
     * PRODUCING claim, failing this CAS) or, absent one, by the consumer's own
     * entry propagation (every writer of rng->entropy_epoch also purges this
     * lane, so a stale stamp and a READY pre-event bank cannot coexist with a
     * current stamp).
     */
    WC_ATOMIC_INT_ARG expected = WC_DRBG_NEXT_SEED_PRODUCING;
    if (wolfSSL_Atomic_Int_CompareExchange(lenp, &expected, val))
        return 0;
    ForceZero(seed_buf, seed_buf_sz);
    expected = WC_DRBG_NEXT_SEED_PURGED;
    wolfSSL_Atomic_Int_CompareExchange(lenp, &expected,
                                       WC_DRBG_NEXT_SEED_EMPTY);
    return BUSY_E;
}

/* Purge the uncredited stir accumulator.  Claimed CONSUMING first so the wipe
 * runs under ownership; a holder's burn-before-release covers the CONSUMING
 * case, and a constructor's _TORNDOWN is never claimed or repainted (the
 * reopen is its to make).  Blind depositors can tear the wipe, which is
 * harmless. */
static WC_MAYBE_UNUSED void NextStirPurge(WC_RNG* rng)
{
    WC_ATOMIC_INT_ARG cur;
    int ret;

    WC_CAS_WITH_RETRY_BEGIN_INIT_CUR(&rng->nextStirLen, cur, ret) {
        if ((cur == WC_DRBG_NEXT_SEED_CONSUMING) ||
            (cur == WC_DRBG_NEXT_SEED_TORNDOWN))
        {
            return;
        }
        WC_CAS_WITH_RETRY_LOOP_FOREVER(wolfSSL_Atomic_Int_CompareExchange,
                                      &rng->nextStirLen, cur,
                                      WC_DRBG_NEXT_SEED_CONSUMING, ret);
    } WC_CAS_WITH_RETRY_END;
    if (ret != 0) {
        /* Aborted claim (a port's retry clause): no claim, so no wipe --
         * and no store either, which could repaint a live claim or a
         * constructor's _TORNDOWN.  The stale fill stands; resurrection
         * of uncredited stir material is benign by the three-no-ops
         * doctrine, and the next purge or teardown collects it. */
        return;
    }
    ForceZero(rng->nextStir, (word32)sizeof(rng->nextStir));
    /* Reopen by CAS, never by plain store: a blind depositor can have
     * stored a fill length over the claim (discarded, as before --
     * length only; its bytes lie in place until the next wipe or
     * full-buffer fold, benign for the uncredited stir), and a
     * constructor can have painted the word _TORNDOWN at any point, the
     * reopen then being its to make, not ours. */
    WC_CAS_WITH_RETRY_BEGIN_INIT_CUR(&rng->nextStirLen, cur, ret) {
        if (cur == WC_DRBG_NEXT_SEED_TORNDOWN)
            return;
        WC_CAS_WITH_RETRY_LOOP_FOREVER(wolfSSL_Atomic_Int_CompareExchange,
                                      &rng->nextStirLen, cur,
                                      WC_DRBG_NEXT_SEED_EMPTY, ret);
    } WC_CAS_WITH_RETRY_END;
    if (ret != 0) {
        /* Aborted reopen: leaving the word CONSUMING would silence the
         * stir aperture on this instance, so store EMPTY -- the
         * _TORNDOWN-repaint risk on this already-exotic path is accepted,
         * and teardown's own wipe and sentinel follow regardless. */
        WOLFSSL_ATOMIC_STORE(rng->nextStirLen, WC_DRBG_NEXT_SEED_EMPTY);
    }
}
#endif /* WC_RNG_HAVE_NEXT_SEED */

/* in_bracketed_consume: nonzero when the caller feeds this reseed from its own
 * _CONSUMING claim on the credited aperture (wc_RNG_DRBG_NextSeedNow_AddIn()).
 * The invalidated-entry purges below must then exempt that aperture: purging
 * it would steal the caller's claim and defeat its release CAS, converting
 * the caller's own recovery into a false epoch violation.  An external
 * (event) purge still repaints the claim, which is exactly what the
 * caller's release CAS exists to detect. */
static WARN_UNUSED_RESULT int Hash_DRBG_Reseed(WC_RNG* rng, const byte* seed,
                            word32 seedSz,
                            const byte* additional, word32 additionalSz,
                            int in_bracketed_consume,
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
                            wc_RNG_entropy_epoch_t cur_epoch,
#endif
                            WC_RNG_PID_ARG my_pid)
{
    int ret;
#ifdef WC_RNG_HAVE_LOCK
    WC_RNG_lock_arg_t cur_lock;
#endif

#if !defined(HAVE_GETPID) || defined(WOLFSSL_NO_GETPID)
    (void)my_pid;
#endif

    if (rng == NULL)
        return BAD_FUNC_ARG;

    /* Never allow an undersized seed to clear an invalidated state. */
    if ((seedSz < WC_DRBG_SEED_SZ) &&
        (wc_RNG_entropy_needs_recovery(rng) != 0))
    {
        return BAD_LENGTH_E;
    }

#ifdef WC_RNG_HAVE_LOCK
    cur_lock = WOLFSSL_ATOMIC_LOAD(rng->lock);

    /* Iff _ENTROPY_INVALIDATED, assert the _ENTROPY_RECOVERING bit now -- if we
     * are re-invalidated in the meantime, it will have been cleared by the
     * invalidation at exit time, signaling that we are still invalidated. */

    WC_CAS_WITH_RETRY_BEGIN(&rng->lock, cur_lock, ret) {
        if (! (cur_lock & WC_RNG_LOCK_ENTROPY_INVALIDATED)) {
            /* Not invalidated -- no recovery mutex needed.  Explicit
             * success: BEGIN initializes ret to a failure code. */
            ret = 0;
            break;
        }
        if (cur_lock & WC_RNG_LOCK_ENTROPY_RECOVERING) {
            /* Must short-circuit return here, so that we don't improperly clear
             * the _RECOVERING bit. */
            return BUSY_E;
        }
        WC_CAS_WITH_RETRY_LOOP_FOREVER(wolfSSL_Atomic_Uint_CompareExchange,
                                      &rng->lock, cur_lock,
                                      cur_lock | WC_RNG_LOCK_ENTROPY_RECOVERING,
                                      ret);
        /* We now have the _RECOVERING mutex -- record that fact. */
        cur_lock |= WC_RNG_LOCK_ENTROPY_RECOVERING;
    } WC_CAS_WITH_RETRY_END;
    if (ret != 0) {
        /* Aborted acquire (a port's retry clause): the lock word is
         * untouched and no state has moved -- bail before the purges,
         * which must not run unserialized against a concurrent
         * recovery. */
        return ret;
    }
#endif /* WC_RNG_HAVE_LOCK */

#ifdef WC_RNG_HAVE_POOL
    /* Purge the pool when recovering from invalidation, or if reseeding without
     * locks (i.e. without an internal mechanism for tracking invalidation).
     *
     * The reseed counter tracks generates since the last reseed, and every
     * pooled byte is itself a generate that incremented it. So the pool's
     * contents are within the budget the counter enforces -- indeed they were
     * authorized by the same accounting that later demanded the
     * reseed. Discarding them treats output as retroactively over-budget when
     * it was under-budget when produced.
     */
    #ifdef WC_RNG_HAVE_LOCK
    if ((cur_lock & WC_RNG_LOCK_ENTROPY_INVALIDATED)
    #ifdef WC_RNG_HAVE_ENTROPY_EPOCH
        /* An epoch increment not yet propagated to the latch retires
         * pre-increment pooled output exactly as a latched event does.  If
         * !WC_RNG_HAVE_LOCK, we purge unconditionally anyway, no need to check
         * the entropy epoch. */
        || (rng->entropy_epoch != cur_epoch)
    #endif
        )
    #endif
    {
        ret = PoolPurge(rng);
        if ((ret != 0) &&
            (ret != WC_NO_ERR_TRACE(ALREADY_E)))
        {
            goto out;
        }
    }
#endif /* WC_RNG_HAVE_POOL */

#ifdef WC_RNG_HAVE_NEXT_SEED
        if (! in_bracketed_consume) {
            int purge_next_seed = 0;
    #ifdef WC_RNG_HAVE_LOCK
            if (cur_lock & WC_RNG_LOCK_ENTROPY_INVALIDATED)
                purge_next_seed = 1;
    #endif
    #ifdef WC_RNG_HAVE_ENTROPY_EPOCH
            /* see the pool-purge arm re unpropagated epoch increments */
            if (rng->entropy_epoch != cur_epoch)
                purge_next_seed = 1;
    #endif
            if (purge_next_seed) {
                ret = NextSeedPurge(rng);
                if ((ret != 0) &&
                    (ret != WC_NO_ERR_TRACE(ALREADY_E)))
                {
                    goto out;
                }
                /* the uncredited stir aperture is purged too, for provenance
                 * uniformity; best-effort (an in-flight depositor may
                 * resurrect a partial fill -- benign, stirs carry no
                 * divergence burden). */
                NextStirPurge(rng);
            }
        }
#else
        (void)in_bracketed_consume;
#endif

#ifndef NO_SHA256
    if (rng->drbgType == WC_DRBG_SHA256) {
        DRBG_internal* drbg = (DRBG_internal *)rng->drbg;

        if (drbg == NULL) {
        #if defined(HAVE_INTEL_RDSEED) || defined(HAVE_INTEL_RDRAND)
            if (IS_INTEL_RDRAND(intel_flags)) {
                /* using RDRAND not DRBG, so return success */
                ret = 0;
                goto out;
            }
        #endif
            ret = BAD_FUNC_ARG;
            goto out;
        }

        ret = Hash256_DRBG_Reseed(drbg, &rng->reseedCtr, seed, seedSz,
                                  additional, additionalSz);
#ifdef WC_RNG_DEBUG_STATS
        if (ret == 0) {
            ++rng->_stats_reseeds;
        }
#endif
        goto out;
    }
#endif

#ifdef WOLFSSL_DRBG_SHA512
    if (rng->drbgType == WC_DRBG_SHA512) {
        DRBG_SHA512_internal* drbg512 =
            (DRBG_SHA512_internal *)rng->drbg512;

        if (drbg512 == NULL) {
        #if defined(HAVE_INTEL_RDSEED) || defined(HAVE_INTEL_RDRAND)
            if (IS_INTEL_RDRAND(intel_flags)) {
                /* using RDRAND not DRBG, so return success */
                ret = 0;
                goto out;
            }
        #endif
            ret = BAD_FUNC_ARG;
            goto out;
        }

        ret = Hash512_DRBG_Reseed(drbg512, &rng->reseedCtr, seed, seedSz,
                                  additional, additionalSz);
#ifdef WC_RNG_DEBUG_STATS
        if (ret == 0) {
            ++rng->_stats_reseeds;
        }
#endif
        goto out;
    }
#endif

#ifdef WOLFSSL_DRBG_CTR
    if (rng->drbgType == WC_DRBG_CTR) {
        DRBG_CTR_internal* drbgctr = (DRBG_CTR_internal *)rng->drbgctr;

        if (drbgctr == NULL) {
        #if defined(HAVE_INTEL_RDSEED) || defined(HAVE_INTEL_RDRAND)
            if (IS_INTEL_RDRAND(intel_flags)) {
                /* using RDRAND not DRBG, so return success */
                ret = 0;
                goto out;
            }
        #endif
            ret = BAD_FUNC_ARG;
            goto out;
        }

        ret = Ctr_DRBG_Reseed(drbgctr, &rng->reseedCtr, seed, seedSz,
                              additional, additionalSz);
#ifdef WC_RNG_DEBUG_STATS
        if (ret == 0) {
            ++rng->_stats_reseeds;
        }
#endif
        goto out;
    }
#endif

    /* No DRBG type matched; if using RDRAND, that's OK */
    #if defined(HAVE_INTEL_RDSEED) || defined(HAVE_INTEL_RDRAND)
    if (IS_INTEL_RDRAND(intel_flags)) {
        /* using RDRAND not DRBG, so return success */
        ret = 0;
        goto out;
    }
    #endif

    ret = WRONG_TYPE_OBJECT_E;

    out:

#ifdef WC_RNG_HAVE_LOCK
    /* The _RECOVERING bit functions as a mutex -- if it's set here, *we*
     * set it, and must clear it.
     *
     * If we were invalidated on entry, and reseed succeeded, and provided we
     * weren't re-invalidated in the meantime, clear the _INVALIDATED bit
     * alongside the _RECOVERING bit.
     *
     * Otherwise, just clear the _RECOVERING bit (releasing the recovery mutex),
     * and return with the success or failure code from above.
     *
     * With the entropy epoch, the clear additionally requires that the
     * caller's capture still be current: the latch vouches that the state
     * derives from post-event material, and a capture that predates an
     * increment cannot vouch for that.  Keeping the latch here is also what
     * makes the propagator's latch-then-stamp pair safe against this
     * lease-holder: a propagator stamp landing after our (stale) stamp
     * below would otherwise leave the instance current-and-unlatched with
     * pre-event state -- a persistently lost invalidation.  The reseed
     * itself stands, and ret is unaffected (callers' bookkeeping proceeds);
     * the standing obligation surfaces through PollAndReSeed()'s exit
     * verdict and the next wc_RNG_entropy_needs_recovery().
     */
    if ((ret == 0) && (cur_lock & WC_RNG_LOCK_ENTROPY_INVALIDATED)
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
        && (cur_epoch == current_entropy_epoch())
#endif
       )
    {
        WC_CAS_WITH_RETRY_BEGIN(&rng->lock, cur_lock, ret) {
            if (! (cur_lock & WC_RNG_LOCK_ENTROPY_RECOVERING)) {
                ret = NEEDS_RECOVERY_E;
                break;
            }
            /* _ORPHANED clears with the latch: a holder completing a
             * recovery is a live holder, whatever a post-fork contender
             * concluded before the pid was restamped. */
            WC_CAS_WITH_RETRY_LOOP_FOREVER(
                wolfSSL_Atomic_Uint_CompareExchange, &rng->lock, cur_lock,
                cur_lock & ~(WC_RNG_LOCK_ENTROPY_INVALIDATED |
                             WC_RNG_LOCK_ENTROPY_RECOVERING |
                             WC_RNG_LOCK_ORPHANED),
                ret);
        } WC_CAS_WITH_RETRY_END;
        if ((ret != 0) && (ret != WC_NO_ERR_TRACE(NEEDS_RECOVERY_E))) {
            /* Aborted clear (a port's retry clause) strands _RECOVERING with no
             * in-band path back: every future recovery would refuse BUSY_E.
             * Condemn -- in kernel, DRBG_FAILED has an automated exit (the
             * entropy daemon's recovery pass), and the owner can always reinit.
             * A wedged mutex bit would have no visible indication that reinit
             * is required.
             */
            rng->status = DRBG_FAILED;
        }
    }
    else if (cur_lock & WC_RNG_LOCK_ENTROPY_RECOVERING) {
        /* ret carries the reseed's status here and must survive, so the
         * release gets its own result variable. */
        int release_ret;
        WC_CAS_WITH_RETRY_BEGIN(&rng->lock, cur_lock, release_ret) {
            WC_CAS_WITH_RETRY_LOOP_FOREVER(
                wolfSSL_Atomic_Uint_CompareExchange, &rng->lock, cur_lock,
                cur_lock & ~WC_RNG_LOCK_ENTROPY_RECOVERING, release_ret);
        } WC_CAS_WITH_RETRY_END;
        if (release_ret != 0) {
            /* Same stranded-_RECOVERING condemnation as the clear arm
             * above; the reseed's own status still wins the return. */
            rng->status = DRBG_FAILED;
            if (ret == 0)
                ret = release_ret;
        }
    }
#endif /* WC_RNG_HAVE_LOCK */

#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    if (ret == 0)
        rng->entropy_epoch = cur_epoch;
#endif
#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
    if (ret == 0)
        rng->pid = my_pid;
#endif

    return ret;
}

int wc_RNG_DRBG_Reseed_AddIn(WC_RNG* rng, const byte* seed, word32 seedSz,
                             const byte *addIn, word32 addInSz)
{
    int ret;
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    wc_RNG_entropy_epoch_t cur_epoch = current_entropy_epoch();
#endif
    WC_RNG_PID_ARG my_pid = WC_RNG_GETPID();
    if (rng == NULL || seed == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Hash_df() would skip a NULL input whatever its length, so NULL with a
     * length is refused, as is a length over WC_DRBG_MAX_INPUT_SZ. */
    ret = DrbgInputCheck(seed, seedSz);
    if (ret == 0)
        ret = DrbgInputCheck(addIn, addInSz);
    if (ret != 0)
        return ret;

#if defined(WC_RNG_HAVE_RBGC) && defined(WC_RNG_RBGC_STRATUM_IMMUTABLE)
    /* When build settings forbid updating the RBGC stratum, we must refuse
     * here, lest an RNG carrying the vetted ESV provenance marker be reseeded
     * with an unvetted user seed. */
    if (rng->RBGCStratum < WC_RNG_RBGC_USER_SEED_STRATUM)
        return WRONG_TYPE_OBJECT_E;
#endif
#if defined(WC_FIPS_HAVE_NATIVE_TAINT_TRACKING) && !defined(WC_RNG_HAVE_RBGC)
    /* SP 800-90Ar1 sec 8.6.5: a caller reseed makes the instance's output
     * non-approved; without WC_RNG_HAVE_RBGC there is no stratum to mark
     * that, so the reseed itself is refused, as in the v7.0.0-user-space
     * line (fips.c RngSourceAllowed()). */
    if (seedSz > 0)
        return FIPS_BAD_VALUE_E;
#endif

    ret = rng_lock_required_check(rng);
    if (ret != 0)
        return ret;

    /* These checks read state a generate writes under the lock, so the lock
     * comes first.  The internal reseed paths already hold it. */
    ret = RngAutoLockEnter(rng);
    if (ret != 0)
        return ret;

    /* A condemned instance does not accept a credited reseed: DRBG_FAILED's
     * designed exit is wc_FreeRng()/wc_InitRng() (or the daemon's recovery
     * pass), not in-place resurrection that would reset the counter, purge
     * the pool, and clear quarantine on unvetted authority. */
    if (rng->status != DRBG_OK) {
        ret = RNG_FAILURE_E;
        goto out;
    }

    ret = rng_entropy_event_propagate(rng);
    if ((ret != 0) && (ret != WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)))
        goto out;   /* delivery failed: condemned, verdict via
                       wc_RNG_Status() */
    /* NEEDS_RECOVERY_E is what we're here to discharge. */

    /* Never allow an undersized seed to clear an invalidated state.  Note that
     * the user seed is not evaluated by wc_RNG_TestSeed() -- calling
     * wc_RNG_TestSeed() is the user's responsibility, and is inapplicable when
     * wc_InitRngNonce_UserSeed() and wc_RNG_DRBG_Reseed_AddIn() are called from
     * KAT tests, or are seeded by another healthy DRBG.
     *
     * Historically, wc_RNG_DRBG_Reseed() has never imposed wc_RNG_TestSeed(),
     * i.e. it has always succeeded deterministically when passed valid
     * arguments.  wc_RNG_DRBG_Reseed_AddIn() continues that semantic whether
     * called directly or via wc_RNG_DRBG_Reseed().  wc_InitRngNonce_UserSeed()
     * likewise runs wc_RNG_TestSeed() only with
     * WC_RNG_INIT_FLAG_TEST_USER_SEED.
     */
    {
        if ((seedSz < WC_DRBG_SEED_SZ) &&
            ((rng->reseedCtr >= WC_RESEED_INTERVAL)
#ifdef WC_RNG_HAVE_LOCK
             || (WOLFSSL_ATOMIC_LOAD(rng->lock) & WC_RNG_LOCK_ENTROPY_INVALIDATED)
#endif
            ))
        {
            ret = BAD_LENGTH_E;
            goto out;
        }
    }

    ret = Hash_DRBG_Reseed(rng, seed, seedSz, addIn, addInSz,
                           0 /* in_bracketed_consume */,
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
                           cur_epoch,
#endif
                           my_pid);
    if (ret > 0) /* DRBG-internal code: translate at the API */
        ret = RNG_FAILURE_E;
#if defined(WC_RNG_HAVE_RBGC) && !defined(WC_RNG_RBGC_STRATUM_IMMUTABLE)
    if (ret == 0) {
        /* User-supplied entropy is of unknown provenance.  In RBGC builds,
         * represent that fact using WC_RNG_RBGC_USER_SEED_STRATUM, preventing
         * confusion with RNGs seeded by the ESV.  (When
         * WC_RNG_RBGC_STRATUM_IMMUTABLE, user reseeds of instances below the
         * sentinel are refused above instead.) */
        rng->RBGCStratum = WC_RNG_RBGC_USER_SEED_STRATUM;
    }
#endif

    out:

    if (ret == 0)
        ret = rng_entropy_event_propagate(rng);

    RngAutoLockExit(rng);
    return ret;
}

int wc_RNG_DRBG_Reseed(WC_RNG* rng, const byte* seed, word32 seedSz) {
    return wc_RNG_DRBG_Reseed_AddIn(rng, seed, seedSz, NULL, 0);
}

#ifdef WC_RNG_HAVE_RBGC

int wc_RNG_DRBG_GetRBGCStratum(const WC_RNG* rng)
{
    if (rng)
        return rng->RBGCStratum;
    else
        return BAD_FUNC_ARG;
}

#ifdef WC_RNG_HAVE_NEXT_SEED
int wc_RNG_DRBG_GetNextSeedRBGCStratum(const WC_RNG* rng)
{
    int ret = wc_RNG_Status(rng);
    if (ret != 0)
        return ret;
    if (! wc_RNG_DRBG_Present(rng))
        return WRONG_TYPE_OBJECT_E;

    /* Race-free via the NextSeed aperture protocol.  If called with rng locked,
     * and ->nextSeedLen == WC_DRBG_NEXT_SEED_READY, then competing producers
     * and consumers are all excluded, unambiguously marking
     * ->nextSeedRBGCStratum as strictly reliable and stable.  nextSeedLen
     * functions as the synchronizer -- the producer writes
     * ->nextSeedRBGCStratum before publishing WC_DRBG_NEXT_SEED_READY to
     * nextSeedLen with release semantics.
     */

    if (WOLFSSL_ATOMIC_LOAD(rng->nextSeedLen) != WC_DRBG_NEXT_SEED_READY)
        return NOT_READY_E;
    else
        return rng->nextSeedRBGCStratum;
}
#endif /* WC_RNG_HAVE_NEXT_SEED */

#endif /* WC_RNG_HAVE_RBGC */

/* Read-only accessor for the DRBG reseed counter: WRONG_TYPE_OBJECT_E when no
 * DRBG is instantiated (see wc_RNG_DRBG_Present()), BAD_STATE_E when the DRBG
 * is not in service.  The read is unleased and advisory: reseedCtr is written
 * only under the lease, and a caller without one (e.g. the kernel entropy
 * daemon judging a bonus reseed) sees a value that is stale or, on a 32-bit
 * target with a 64-bit counter, torn -- costing at worst one spurious or one
 * deferred heuristic reseed, never unsound output.  Leased callers read
 * exactly. */
int wc_RNG_DRBG_GetReseedCtr(const WC_RNG* rng,
                             wc_drbg_reseed_ctr_t* reseedCtr)
{
    if ((rng == NULL) || (reseedCtr == NULL))
        return BAD_FUNC_ARG;
    if (! wc_RNG_DRBG_Present(rng))
        return WRONG_TYPE_OBJECT_E;
    if (rng->status != DRBG_OK)
        return BAD_STATE_E;
    if ((rng->drbgType == WC_DRBG_SHA256) ||
        (rng->drbgType == WC_DRBG_SHA512) ||
        (rng->drbgType == WC_DRBG_CTR))
    {
        *reseedCtr = rng->reseedCtr;
        return 0;
    }
    return BAD_FUNC_ARG;
}

#if defined(WC_RESEED_INTERVAL) && !defined(WORD64_AVAILABLE)
    wc_static_assert((WC_RESEED_INTERVAL) <= 0xFFFFFFFFUL);
#endif

/* Mark rng due for reseed: the next generate operation reseeds from the
 * module's built-in or registered seed source before producing output (see also
 * wc_RNG_DRBG_Reseed_Now()).  This can only shorten the current seed's
 * remaining lifetime, never extend it.  When no DRBG is instantiated (RDRAND et
 * al.) commanded reseed is not supported and the call returns
 * WRONG_TYPE_OBJECT_E. */
/* Every public entry below locks the instance, with a _local core for the
 * generate path, which already holds the lock.
 *
 * Why they lock at all: they mutate the same DRBG state a generate does.
 * Unlocked, a second thread reads and writes the reseed counter and the hash
 * context mid-update, which ThreadSanitizer reports as a data race: 48 of them
 * before this change, none after.  Nothing crashes and the output still looks
 * random, which is what makes it easy to ship by mistake.
 */
static WARN_UNUSED_RESULT int wc_RNG_DRBG_ScheduleReseed_local(WC_RNG* rng)
{
    int ret = wc_RNG_Status(rng);
    if (ret != 0)
        return ret;
    /* No DRBG (RDRAND et al.): nothing to schedule, and success without
     * action, as for every seed operation on such an instance --
     * wc_RNG_DRBG_Present() is the caller's disambiguator. */
    if (! wc_RNG_DRBG_Present(rng))
        return 0;
    rng->reseedCtr = (wc_drbg_reseed_ctr_t)WC_RESEED_INTERVAL;
    return 0;
}

/* Note, _ScheduleReseed() is racy (best effort) unless the rng is
 * WC_RNG_LOCK_REQUIRED (or handled by callers as though _LOCK_REQUIRED) and the
 * _ScheduleReseed() caller holds the lock. */
int wc_RNG_DRBG_ScheduleReseed(WC_RNG* rng)
{
    int ret;

    if (rng == NULL)
        return BAD_FUNC_ARG;
    ret = RngAutoLockEnter(rng);
    if (ret != 0)
        return ret;
    ret = wc_RNG_DRBG_ScheduleReseed_local(rng);
    RngAutoLockExit(rng);
    return ret;
}

/* Generic byte-array helper -- shared by both SHA-256 and SHA-512 DRBG
 * cores. Lives outside the NO_SHA256 guard so SHA-512-only builds
 * still build. */
static WC_INLINE void array_add_one(byte* data, word32 dataSz)
{
    int i;
    for (i = (int)dataSz - 1; i >= 0; i--) {
        data[i] = WC_OCTET(data[i] + 1);
        if (data[i] != 0) break;
    }
}

#ifndef NO_SHA256 /* re-open SHA-256 Hash_DRBG core */

/* Returns: DRBG_SUCCESS or DRBG_FAILURE */
static WARN_UNUSED_RESULT int Hash_gen(DRBG_internal* drbg, byte* out,
                                       word32 outSz, const byte* V)
{
    int ret = WC_NO_ERR_TRACE(DRBG_FAILURE);
    word32 i;
    word32 len;
#if defined(WOLFSSL_SMALL_STACK_CACHE)
    wc_Sha256* sha = &drbg->sha256;
    byte* data = drbg->seed_scratch; /* Note, top half of seed_scratch is used
                                      * by Hash_DRBG_Generate(). */
    byte* digest = drbg->digest_scratch;
#elif defined(WOLFSSL_SMALL_STACK)
    wc_Sha256 sha[1];
    byte* data = NULL;
    byte* digest = NULL;
#else
    wc_Sha256 sha[1];
    byte data[DRBG_SEED_LEN];
    byte digest[WC_SHA256_DIGEST_SIZE];
#endif

    if (drbg == NULL) {
        return DRBG_FAILURE;
    }

#if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_CACHE)
    data = (byte*)XMALLOC(DRBG_SEED_LEN, drbg->heap, DYNAMIC_TYPE_TMP_BUFFER);
    digest = (byte*)XMALLOC(WC_SHA256_DIGEST_SIZE, drbg->heap,
        DYNAMIC_TYPE_DIGEST);
    if (data == NULL || digest == NULL) {
        XFREE(digest, drbg->heap, DYNAMIC_TYPE_DIGEST);
        XFREE(data, drbg->heap, DYNAMIC_TYPE_TMP_BUFFER);
        return DRBG_FAILURE;
    }
#endif

    /* Special case: outSz is 0 and out is NULL (Hash_DRBG_StirGenerate()): run
     * a single Hashgen iteration with the block discarded, so the caller gets
     * Generate's V-advance side effects without emitting output.  This
     * preserves standard SP 800-90A sequencing, while presenting call semantics
     * that are convenient for the stir. */
    if (outSz == 0) {
        outSz = 1;
    }

    len = (outSz / OUTPUT_BLOCK_LEN) + ((outSz % OUTPUT_BLOCK_LEN) ? 1 : 0);

    XMEMCPY(data, V, DRBG_SEED_LEN);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("Hash_gen data", data, DRBG_SEED_LEN);
#ifndef WOLFSSL_SMALL_STACK_CACHE
    /* cached digest is the caller's drbg->digest_scratch, already registered */
    XMEMSET(digest, 0, WC_SHA256_DIGEST_SIZE);
    wc_MemZero_Add("Hash_gen digest", digest, WC_SHA256_DIGEST_SIZE);
#endif
#endif
    for (i = 0; i < len; i++) {
#ifndef WOLFSSL_SMALL_STACK_CACHE
        ret = Hash_DRBG_InitSha256(drbg, sha);
        if (ret == 0)
#endif
            ret = wc_Sha256Update(sha, data, DRBG_SEED_LEN);
        if (ret == 0)
            ret = wc_Sha256Final(sha, digest);
#ifdef WOLFSSL_SMALL_STACK_CACHE
        if ((ret != 0) && (wc_Sha256Reset(sha) != 0))
            WOLFSSL_MSG("SHA-256 reset failed");
#else
        wc_Sha256Free(sha);
#endif

        if (ret == 0) {
            if (out != NULL && outSz != 0) {
                if (outSz >= OUTPUT_BLOCK_LEN) {
                    XMEMCPY(out, digest, OUTPUT_BLOCK_LEN);
                    outSz -= OUTPUT_BLOCK_LEN;
                    out += OUTPUT_BLOCK_LEN;
                    array_add_one(data, DRBG_SEED_LEN);
                }
                else {
                    XMEMCPY(out, digest, outSz);
                    outSz = 0;
                }
            }
        }
        else {
            /* wc_Sha256Update or wc_Sha256Final returned error */
            break;
        }
    }
    ForceZero(data, DRBG_SEED_LEN);
    ForceZero(digest, WC_SHA256_DIGEST_SIZE);
#if (!defined(WOLFSSL_SMALL_STACK) || defined(WOLFSSL_SMALL_STACK_CACHE)) && \
    defined(WOLFSSL_CHECK_MEM_ZERO)
    wc_MemZero_Check(data, DRBG_SEED_LEN);
#ifndef WOLFSSL_SMALL_STACK_CACHE
    wc_MemZero_Check(digest, WC_SHA256_DIGEST_SIZE);
#endif
#endif

#ifndef WOLFSSL_SMALL_STACK_CACHE
    WC_FREE_VAR_EX(digest, drbg->heap, DYNAMIC_TYPE_DIGEST);
    WC_FREE_VAR_EX(data, drbg->heap, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    #ifdef WC_VERBOSE_RNG
    if ((ret != DRBG_SUCCESS) && (ret != WC_NO_ERR_TRACE(DRBG_FAILURE))) {
        /* Note, if we're just going to return DRBG_FAILURE to the caller, then
         * there's no point printing it out here because (1) the lower-level
         * code that was remapped to DRBG_FAILURE already got printed before the
         * remapping, so a DRBG_FAILURE message would just be spamming the log,
         * and (2) the caller will actually see the DRBG_FAILURE code, and is
         * free to (and probably will) log it itself.
         */
        WOLFSSL_DEBUG_PRINTF("ERROR: Hash_gen failed with err %d.\n", ret);
    }
    #endif

    return (ret == 0) ? DRBG_SUCCESS : DRBG_FAILURE;
}

#endif /* !NO_SHA256 - close to expose array_add to SHA-512 below */

/* Generic multi-byte add. Shared by SHA-256 and SHA-512 DRBG cores;
 * lives outside the NO_SHA256 guard so SHA-512-only builds still link. */
static WC_INLINE void array_add(byte* d, word32 dLen, const byte* s, word32 sLen)
{
    if (dLen > 0 && sLen > 0 && dLen >= sLen) {
        int sIdx, dIdx;
        word16 carry = 0;

        dIdx = (int)dLen - 1;
        for (sIdx = (int)sLen - 1; sIdx >= 0; sIdx--) {
            carry = (word16)(carry + d[dIdx] + s[sIdx]);
            d[dIdx] = WC_OCTET(carry);
            carry >>= 8;
            dIdx--;
        }

        for (; dIdx >= 0; dIdx--) {
            carry = (word16)(carry + d[dIdx]);
            d[dIdx] = WC_OCTET(carry);
            carry >>= 8;
        }
    }
}

#ifndef NO_SHA256 /* re-open SHA-256 Hash_DRBG core */

/* Returns: DRBG_SUCCESS, DRBG_NEED_RESEED, or DRBG_FAILURE.  DRBG state is
 * always consistent upon return, whether success or failure. */
static WARN_UNUSED_RESULT int Hash_DRBG_Generate(DRBG_internal* drbg,
                              wc_drbg_reseed_ctr_t *reseedCtr_ptr,
                              byte* out, word32 outSz,
                              const byte* additional, word32 additionalSz)
{
    int ret;
#ifdef WOLFSSL_SMALL_STACK_CACHE
    wc_Sha256* sha = &drbg->sha256;
#else
    wc_Sha256 sha[1];
#endif
    byte type;
    wc_drbg_reseed_ctr_t reseedCtr;
#ifdef WOLFSSL_WIDE_BYTE
    byte ctrBuf[8]; /* reseed counter as big-endian octets */
#endif
    byte *thisV = NULL;
    WC_DECLARE_VAR(shadowV, byte, DRBG_SEED_LEN, 0);

    if ((drbg == NULL) || (reseedCtr_ptr == NULL)) {
        return DRBG_FAILURE;
    }

    if (*reseedCtr_ptr >= WC_RESEED_INTERVAL) {
    #if (defined(DEBUG_WOLFSSL) || defined(DEBUG_DRBG_RESEEDS)) && \
        defined(WOLFSSL_DEBUG_PRINTF)
        WOLFSSL_DEBUG_PRINTF("DRBG reseed triggered, reseedCtr == %lu\n",
                (unsigned long)*reseedCtr_ptr);
    #endif
        return DRBG_NEED_RESEED;
    }
    else {
    #if defined(WOLFSSL_SMALL_STACK_CACHE)
        byte* digest = drbg->digest_scratch;
    #elif defined(WOLFSSL_SMALL_STACK)
        byte* digest = (byte*)XMALLOC(WC_SHA256_DIGEST_SIZE, drbg->heap,
            DYNAMIC_TYPE_DIGEST);
        if (digest == NULL)
            return DRBG_FAILURE;
    #else
        byte digest[WC_SHA256_DIGEST_SIZE];
    #endif

    #ifdef WOLFSSL_CHECK_MEM_ZERO
        /* baseline 0 (not 0xff): a pre-write early exit on this path checks
         * digest, so it must read zero.  Registered across the whole generate;
         * every exit below force-zeros+checks (or XFREEs) it. */
        XMEMSET(digest, 0, WC_SHA256_DIGEST_SIZE);
        wc_MemZero_Add("Hash_DRBG_Generate digest", digest,
            WC_SHA256_DIGEST_SIZE);
    #endif

        type = drbgGenerateH;
        reseedCtr = *reseedCtr_ptr;

        /* SP 800-90A 10.1.1.4 step 2: if additional_input != Null,
         * w = Hash(0x02 || V || additional_input), V = (V + w) mod 2^seedlen */
        if (additional != NULL && additionalSz > 0) {
            byte addType = drbgGenerateW;
#ifndef WOLFSSL_SMALL_STACK_CACHE
            ret = 0;
            WC_ALLOC_VAR_EX(shadowV, byte, DRBG_SEED_LEN, drbg->heap,
                            DYNAMIC_TYPE_TMP_BUFFER, ret = MEMORY_E);
            if (ret == 0) {
                thisV = shadowV;
                ret = Hash_DRBG_InitSha256(drbg, sha);
            }

            if (ret != 0) {
                WC_FREE_VAR_EX(shadowV, drbg->heap, DYNAMIC_TYPE_TMP_BUFFER);
                /* digest holds only the 0 baseline here (never written) */
            #if (!defined(WOLFSSL_SMALL_STACK) || \
                 defined(WOLFSSL_SMALL_STACK_CACHE)) && \
                defined(WOLFSSL_CHECK_MEM_ZERO)
                wc_MemZero_Check(digest, WC_SHA256_DIGEST_SIZE);
            #endif
            #if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_CACHE)
                XFREE(digest, drbg->heap, DYNAMIC_TYPE_DIGEST);
            #endif
                return DRBG_FAILURE;
            }
#else
            (void)shadowV;
            /* use the upper half of drbg->seed_scratch -- the lower half is
             * used by Hash_gen() for its "data" work buffer. */
            thisV = drbg->seed_scratch + DRBG_SEED_LEN;
            ret = 0;
#endif
            if (ret == 0)
                ret = wc_Sha256Update(sha, &addType, sizeof(addType));
            if (ret == 0)
                ret = wc_Sha256Update(sha, drbg->V, sizeof(drbg->V));
            if (ret == 0)
                ret = wc_Sha256Update(sha, additional, additionalSz);
            if (ret == 0)
                ret = wc_Sha256Final(sha, digest);
#ifdef WOLFSSL_SMALL_STACK_CACHE
            if ((ret != 0) && (wc_Sha256Reset(sha) != 0))
                WOLFSSL_MSG("SHA-256 reset failed");
#else
            wc_Sha256Free(sha);
#endif
            if (ret == 0) {
                XMEMCPY(thisV, drbg->V, DRBG_SEED_LEN);
                array_add(thisV, DRBG_SEED_LEN, digest,
                          WC_SHA256_DIGEST_SIZE);
            }
            else {
                WC_FREE_VAR_EX(shadowV, drbg->heap, DYNAMIC_TYPE_TMP_BUFFER);
                ForceZero(digest, WC_SHA256_DIGEST_SIZE);
            #if (!defined(WOLFSSL_SMALL_STACK) || \
                 defined(WOLFSSL_SMALL_STACK_CACHE)) && \
                defined(WOLFSSL_CHECK_MEM_ZERO)
                wc_MemZero_Check(digest, WC_SHA256_DIGEST_SIZE);
            #endif
            #if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_CACHE)
                XFREE(digest, drbg->heap, DYNAMIC_TYPE_DIGEST);
            #endif
                return DRBG_FAILURE;
            }
        }
        else {
            thisV = drbg->V;
        }

        ret = Hash_gen(drbg, out, outSz, thisV);
        if (ret == DRBG_SUCCESS) {
#ifndef WOLFSSL_SMALL_STACK_CACHE
            ret = Hash_DRBG_InitSha256(drbg, sha);
            if (ret == 0)
#endif
                ret = wc_Sha256Update(sha, &type, sizeof(type));
            if (ret == 0)
                ret = wc_Sha256Update(sha, thisV, DRBG_SEED_LEN);
            if (ret == 0)
                ret = wc_Sha256Final(sha, digest);

#ifdef WOLFSSL_SMALL_STACK_CACHE
            if ((ret != 0) && (wc_Sha256Reset(sha) != 0))
                WOLFSSL_MSG("SHA-256 reset failed");
#else
            wc_Sha256Free(sha);
#endif

            if (ret == 0) {
                /* No failure possible from here -- commit thisV if needed. */
                if (thisV != drbg->V)
                    XMEMCPY(drbg->V, thisV, DRBG_SEED_LEN);
                array_add(drbg->V, sizeof(drbg->V), digest, WC_SHA256_DIGEST_SIZE);
                array_add(drbg->V, sizeof(drbg->V), drbg->C, sizeof(drbg->C));
#ifdef WOLFSSL_WIDE_BYTE
                /* A word cannot be aliased as an octet stream where a C byte is
                 * wider than 8 bits; add the counter as big-endian octets. */
            #ifdef WORD64_AVAILABLE
                BytesFromWordsBE64(ctrBuf, &reseedCtr, 8);
                array_add(drbg->V, sizeof(drbg->V), ctrBuf, 8);
            #else
                BytesFromWordsBE32(ctrBuf, &reseedCtr, 4);
                array_add(drbg->V, sizeof(drbg->V), ctrBuf, 4);
            #endif
#else
            #ifdef LITTLE_ENDIAN_ORDER
                #ifdef WORD64_AVAILABLE
                reseedCtr = ByteReverseWord64(reseedCtr);
                #else
                reseedCtr = ByteReverseWord32(reseedCtr);
                #endif
            #endif
                array_add(drbg->V, sizeof(drbg->V),
                                          (byte*)&reseedCtr, sizeof(reseedCtr));
#endif
                ret = DRBG_SUCCESS;
                (*reseedCtr_ptr)++;
            }
            /* else no state mutation, hence no reseed counter increment. */
        }
        ForceZero(digest, WC_SHA256_DIGEST_SIZE);
    #if (!defined(WOLFSSL_SMALL_STACK) || \
         defined(WOLFSSL_SMALL_STACK_CACHE)) && \
        defined(WOLFSSL_CHECK_MEM_ZERO)
        wc_MemZero_Check(digest, WC_SHA256_DIGEST_SIZE);
    #endif
    #if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_CACHE)
        XFREE(digest, drbg->heap, DYNAMIC_TYPE_DIGEST);
    #endif
    }

    #ifdef WC_VERBOSE_RNG
    if ((ret != DRBG_SUCCESS) && (ret != WC_NO_ERR_TRACE(DRBG_FAILURE))) {
        /* see note above regarding log spam reduction */
        WOLFSSL_DEBUG_PRINTF("ERROR: Hash_DRBG_Generate failed with err %d.\n",
                             ret);
    }
    #endif

    if ((thisV != drbg->V) && (thisV != NULL))
        ForceZero(thisV, DRBG_SEED_LEN);
    WC_FREE_VAR_EX(shadowV, drbg->heap, DYNAMIC_TYPE_TMP_BUFFER);

    if (ret == 0)
        return DRBG_SUCCESS;
    else {
        /* wipe the stranded output, which would otherwise be repeated
         * on a subsequent successful call.
         */
        ForceZero(out, outSz);
        return DRBG_FAILURE;
    }
}

/* Returns: DRBG_SUCCESS or DRBG_FAILURE */
static WARN_UNUSED_RESULT int Hash_DRBG_Init(DRBG_internal* drbg,
                                             wc_drbg_reseed_ctr_t *reseedCtr,
                                             const byte* seed, word32 seedSz,
                                             const byte* nonce, word32 nonceSz,
                                             const byte* perso, word32 persoSz)
{
    if ((seed == NULL) || (reseedCtr == NULL))
        return DRBG_FAILURE;

    if (Hash_df(drbg, drbg->V, sizeof(drbg->V), drbgInitV, seed, seedSz,
                                              nonce, nonceSz,
                                              perso, persoSz) == DRBG_SUCCESS &&
        Hash_df(drbg, drbg->C, sizeof(drbg->C), drbgInitC, drbg->V,
                                    sizeof(drbg->V), NULL, 0,
                                    NULL, 0) == DRBG_SUCCESS) {

        *reseedCtr = 1;
        return DRBG_SUCCESS;
    }
    else {
        return DRBG_FAILURE;
    }
}

/* Returns: DRBG_SUCCESS or DRBG_FAILURE */
static WARN_UNUSED_RESULT int Hash_DRBG_Instantiate(DRBG_internal* drbg,
                                 wc_drbg_reseed_ctr_t *reseedCtr,
                                 const byte* seed, word32 seedSz,
                                 const byte* nonce, word32 nonceSz,
                                 const byte* perso, word32 persoSz,
                                 void* heap, int devId)
{
    int ret = WC_NO_ERR_TRACE(DRBG_FAILURE);

    XMEMSET(drbg, 0, sizeof(DRBG_internal));
    drbg->heap = heap;
#if defined(WOLFSSL_ASYNC_CRYPT) || defined(WOLF_CRYPTO_CB)
    drbg->devId = devId;
#else
    (void)devId;
#endif

#ifdef WOLFSSL_SMALL_STACK_CACHE
    ret = Hash_DRBG_InitSha256(drbg, &drbg->sha256);
    if (ret != 0)
        return ret;
#endif

    if (seed != NULL)
        ret = Hash_DRBG_Init(drbg, reseedCtr, seed, seedSz, nonce, nonceSz,
                             perso, persoSz);
    return ret;
}

/* Returns: DRBG_SUCCESS or DRBG_FAILURE */
static int Hash_DRBG_Uninstantiate(DRBG_internal* drbg)
{
    word32 i;
    int    compareSum = 0;
    byte*  compareDrbg = (byte*)drbg;

#ifdef WOLFSSL_SMALL_STACK_CACHE
    wc_Sha256Free(&drbg->sha256);
#endif

    ForceZero(drbg, sizeof(DRBG_internal));

    for (i = 0; i < sizeof(DRBG_internal); i++) {
        compareSum |= compareDrbg[i] ^ 0;
    }

    return (compareSum == 0) ? DRBG_SUCCESS : DRBG_FAILURE;
}

#endif /* !NO_SHA256 - SHA-256 Hash_DRBG core block */

/* ====================================================================== */
/* SHA-512 Hash_DRBG (SP 800-90A Rev 1, Table 2)                          */
/*                                                                        */
/* Internal state (V, C): seedlen = 888 bits = 111 bytes each             */
/* Output block length:   512 bits = 64 bytes (WC_SHA512_DIGEST_SIZE)     */
/* Security strength:     256 bits                                        */
/*                                                                        */
/* NOTE: The raw entropy seed gathered at instantiation / reseed is       */
/* WC_DRBG_SEED_SZ (1024 bits in FIPS builds), NOT seedlen.  We overseed  */
/* to tolerate weak entropy sources.  Hash_df then compresses the seed    */
/* material down to the 888-bit V and derives C from V.  See random.h.    */
/* ====================================================================== */
#ifdef WOLFSSL_DRBG_SHA512

#define OUTPUT_BLOCK_LEN_SHA512  (WC_SHA512_DIGEST_SIZE)  /* 64 bytes */

/* Initialize one of the SHA-512 DRBG's SHA-512 objects. */
static WARN_UNUSED_RESULT int Hash512_DRBG_InitSha512(
    DRBG_SHA512_internal* drbg, wc_Sha512* sha)
{
    int ret;

#if defined(WOLFSSL_ASYNC_CRYPT) || defined(WOLF_CRYPTO_CB)
    ret = wc_InitSha512_ex(sha, drbg->heap, drbg->devId);
#else
    (void)drbg;
    ret = wc_InitSha512(sha);
#endif
#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    /* Hash on the host, as Hash_DRBG_InitSha256() does. */
    if (ret == 0) {
        sha->useSWCrypt = 1;
    }
#endif
    return ret;
}

/* Hash Derivation Function using SHA-512 */
/* Returns: DRBG_SUCCESS or DRBG_FAILURE */
static WARN_UNUSED_RESULT int Hash512_df(DRBG_SHA512_internal* drbg, byte* out,
                                         word32 outSz,
                      byte type,
                      const byte* inA, word32 inASz,
                      const byte* inB, word32 inBSz,
                      const byte* inC, word32 inCSz)
{
    int ret = WC_NO_ERR_TRACE(DRBG_FAILURE);
    byte ctr;
    word32 i;
    word32 len;
    word32 bits = (outSz * 8);
#ifdef WOLFSSL_WIDE_BYTE
    byte bitsBuf[4]; /* the 32-bit length as four big-endian octets */
#endif
#ifdef WOLFSSL_SMALL_STACK_CACHE
    wc_Sha512* sha = &drbg->sha512;
#else
    wc_Sha512 sha[1];
#endif
#if defined(WOLFSSL_SMALL_STACK_CACHE)
    byte* digest = drbg->digest_scratch;
#elif defined(WOLFSSL_SMALL_STACK)
    byte* digest;
#else
#if defined(__GNUC__) && !defined(__clang__) && defined(__AVX512F__)
    /* Use a jumbo alignment to work around a gcc compiler/optimizer bug that
     * assumes AVX512 alignment in an object sized correctly for AVX512 passed
     * to builtin memcpy(), which promptly crashes if not thus aligned.
     */
    byte digest[WC_SHA512_DIGEST_SIZE] WOLFSSL_ALIGN(WC_SHA512_DIGEST_SIZE);
#else
    byte digest[WC_SHA512_DIGEST_SIZE];
#endif
#endif

    if (drbg == NULL) {
        return DRBG_FAILURE;
    }

#if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_CACHE)
    digest = (byte*)XMALLOC(WC_SHA512_DIGEST_SIZE, drbg->heap,
        DYNAMIC_TYPE_DIGEST);
    if (digest == NULL)
        return DRBG_FAILURE;
#endif

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* poison so a missed ForceZero on any path is caught by the check */
    XMEMSET(digest, 0xff, WC_SHA512_DIGEST_SIZE);
    wc_MemZero_Add("Hash512_df digest", digest, WC_SHA512_DIGEST_SIZE);
#endif

#ifdef WOLFSSL_WIDE_BYTE
    BytesFromWordsBE32(bitsBuf, &bits, 4);   /* see Hash_df */
#elif defined(LITTLE_ENDIAN_ORDER)
    bits = ByteReverseWord32(bits);
#endif
    len = (outSz / OUTPUT_BLOCK_LEN_SHA512)
        + ((outSz % OUTPUT_BLOCK_LEN_SHA512) ? 1 : 0);

    ctr = 1;
    for (i = 0; i < len; i++) {
#ifndef WOLFSSL_SMALL_STACK_CACHE
        ret = Hash512_DRBG_InitSha512(drbg, sha);
        if (ret != 0)
            break;
#endif
        ret = wc_Sha512Update(sha, &ctr, sizeof(ctr));
        if (ret == 0) {
            ctr++;
#ifdef WOLFSSL_WIDE_BYTE
            ret = wc_Sha512Update(sha, bitsBuf, sizeof(bitsBuf));
#else
            ret = wc_Sha512Update(sha, (byte*)&bits, sizeof(bits));
#endif
        }

        if (ret == 0) {
            /* churning V is the only string that doesn't have the type added */
            if (type != drbgInitV)
                ret = wc_Sha512Update(sha, &type, sizeof(type));
        }
        if (ret == 0)
            ret = wc_Sha512Update(sha, inA, inASz);
        if (ret == 0) {
            if (inB != NULL && inBSz > 0)
                ret = wc_Sha512Update(sha, inB, inBSz);
        }
        if (ret == 0) {
            if (inC != NULL && inCSz > 0)
                ret = wc_Sha512Update(sha, inC, inCSz);
        }
        if (ret == 0)
            ret = wc_Sha512Final(sha, digest);
#ifdef WOLFSSL_SMALL_STACK_CACHE
        if ((ret != 0) && (wc_Sha512Reset(sha) != 0))
            WOLFSSL_MSG("SHA-512 reset failed");
#else
        wc_Sha512Free(sha);
#endif
        if (ret == 0) {
            if (outSz > OUTPUT_BLOCK_LEN_SHA512) {
                XMEMCPY(out, digest, OUTPUT_BLOCK_LEN_SHA512);
                outSz -= OUTPUT_BLOCK_LEN_SHA512;
                out += OUTPUT_BLOCK_LEN_SHA512;
            }
            else {
                XMEMCPY(out, digest, outSz);
            }
        }
        else {
            break;
        }
    }

    ForceZero(digest, WC_SHA512_DIGEST_SIZE);
    /* Explicit check only where the buffer is NOT XFREEd (XFREE auto-checks):
     * the stack build and the small-stack-cache build (drbg member). */
#if (!defined(WOLFSSL_SMALL_STACK) || defined(WOLFSSL_SMALL_STACK_CACHE)) && \
    defined(WOLFSSL_CHECK_MEM_ZERO)
    wc_MemZero_Check(digest, WC_SHA512_DIGEST_SIZE);
#endif

#if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_CACHE)
    XFREE(digest, drbg->heap, DYNAMIC_TYPE_DIGEST);
#endif

#ifdef WC_VERBOSE_RNG
    if (ret != 0)
        WOLFSSL_DEBUG_PRINTF("ERROR: %s failed with err = %d\n", __func__,
                             ret);
#endif

    return (ret == 0) ? DRBG_SUCCESS : DRBG_FAILURE;
}

/* Returns: DRBG_SUCCESS or DRBG_FAILURE.  No state mutation on failure. */
static WARN_UNUSED_RESULT int Hash512_DRBG_Reseed(DRBG_SHA512_internal* drbg,
                               wc_drbg_reseed_ctr_t *reseedCtr,
                               const byte* seed, word32 seedSz,
                               const byte* additional, word32 additionalSz)
{
    int ret;
    WC_DECLARE_VAR(newV_C, byte, DRBG_SHA512_SEED_LEN * 2, 0);
    byte *newV, *newC;

    if (drbg == NULL) {
        return DRBG_FAILURE;
    }

#ifdef WOLFSSL_SMALL_STACK_CACHE
    newV_C = drbg->seed_scratch;
#else
    WC_ALLOC_VAR_EX(newV_C, byte, DRBG_SHA512_SEED_LEN * 2, drbg->heap,
        DYNAMIC_TYPE_TMP_BUFFER, return DRBG_FAILURE);
#endif
    XMEMSET(newV_C, 0, DRBG_SHA512_SEED_LEN * 2);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("Hash512_DRBG_Reseed newV_C", newV_C,
                   DRBG_SHA512_SEED_LEN * 2);
#endif

    newV = newV_C;
    newC = newV + DRBG_SHA512_SEED_LEN;

    ret = Hash512_df(drbg, newV, DRBG_SHA512_SEED_LEN, drbgReseed,
                drbg->V, sizeof(drbg->V), seed, seedSz,
                additional, additionalSz);
    if (ret == DRBG_SUCCESS) {
        ret = Hash512_df(drbg, newC, DRBG_SHA512_SEED_LEN, drbgInitC, newV,
                                    DRBG_SHA512_SEED_LEN, NULL, 0,
                                    NULL, 0);
    }
    if (ret == DRBG_SUCCESS) {
        XMEMCPY(drbg->V, newV, DRBG_SHA512_SEED_LEN);
        XMEMCPY(drbg->C, newC, DRBG_SHA512_SEED_LEN);
        *reseedCtr = 1;
    }

    ForceZero(newV_C, DRBG_SHA512_SEED_LEN * 2);
#if (!defined(WOLFSSL_SMALL_STACK) || defined(WOLFSSL_SMALL_STACK_CACHE)) && \
    defined(WOLFSSL_CHECK_MEM_ZERO)
    wc_MemZero_Check(newV_C, DRBG_SHA512_SEED_LEN * 2);
#endif

#ifndef WOLFSSL_SMALL_STACK_CACHE
    WC_FREE_VAR_EX(newV_C, drbg->heap, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    return ret;
}

/* Returns: DRBG_SUCCESS or DRBG_FAILURE */
static WARN_UNUSED_RESULT int Hash512_gen(DRBG_SHA512_internal* drbg,
                                          byte* out, word32 outSz,
                                          const byte* V)
{
    int ret = WC_NO_ERR_TRACE(DRBG_FAILURE);
    word32 i;
    word32 len;
#if defined(WOLFSSL_SMALL_STACK_CACHE)
    wc_Sha512* sha = &drbg->sha512;
    byte* data = drbg->seed_scratch; /* Note, top half of seed_scratch is used
                                      * by Hash_DRBG_Generate(). */
    byte* digest = drbg->digest_scratch;
#elif defined(WOLFSSL_SMALL_STACK)
    wc_Sha512 sha[1];
    byte* data = NULL;
    byte* digest = NULL;
#else
    wc_Sha512 sha[1];
    byte data[DRBG_SHA512_SEED_LEN];
    byte digest[WC_SHA512_DIGEST_SIZE];
#endif

    if (drbg == NULL) {
        return DRBG_FAILURE;
    }

#if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_CACHE)
    data = (byte*)XMALLOC(DRBG_SHA512_SEED_LEN, drbg->heap,
        DYNAMIC_TYPE_TMP_BUFFER);
    digest = (byte*)XMALLOC(WC_SHA512_DIGEST_SIZE, drbg->heap,
        DYNAMIC_TYPE_DIGEST);
    if (data == NULL || digest == NULL) {
        XFREE(digest, drbg->heap, DYNAMIC_TYPE_DIGEST);
        XFREE(data, drbg->heap, DYNAMIC_TYPE_TMP_BUFFER);
        return DRBG_FAILURE;
    }
#endif

    /* Special case: outSz is 0 and out is NULL (Hash_DRBG_StirGenerate()): run
     * a single Hashgen iteration with the block discarded, so the caller gets
     * Generate's V-advance side effects without emitting output.  This
     * preserves standard SP 800-90A sequencing, while presenting call semantics
     * that are convenient for the stir. */
    if (outSz == 0) {
        outSz = 1;
    }

    len = (outSz / OUTPUT_BLOCK_LEN_SHA512)
        + ((outSz % OUTPUT_BLOCK_LEN_SHA512) ? 1 : 0);

    XMEMCPY(data, V, DRBG_SHA512_SEED_LEN);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("Hash512_gen data", data, DRBG_SHA512_SEED_LEN);
#ifndef WOLFSSL_SMALL_STACK_CACHE
    wc_MemZero_Add("Hash512_gen digest", digest, WC_SHA512_DIGEST_SIZE);
#endif
#endif
    for (i = 0; i < len; i++) {
#ifndef WOLFSSL_SMALL_STACK_CACHE
        ret = Hash512_DRBG_InitSha512(drbg, sha);
        if (ret == 0)
#endif
            ret = wc_Sha512Update(sha, data, DRBG_SHA512_SEED_LEN);
        if (ret == 0)
            ret = wc_Sha512Final(sha, digest);
#ifdef WOLFSSL_SMALL_STACK_CACHE
        if ((ret != 0) && (wc_Sha512Reset(sha) != 0))
            WOLFSSL_MSG("SHA-512 reset failed");
#else
        wc_Sha512Free(sha);
#endif

        if (ret == 0) {
            if (out != NULL && outSz != 0) {
                if (outSz >= OUTPUT_BLOCK_LEN_SHA512) {
                    XMEMCPY(out, digest, OUTPUT_BLOCK_LEN_SHA512);
                    outSz -= OUTPUT_BLOCK_LEN_SHA512;
                    out += OUTPUT_BLOCK_LEN_SHA512;
                    array_add_one(data, DRBG_SHA512_SEED_LEN);
                }
                else {
                    XMEMCPY(out, digest, outSz);
                    outSz = 0;
                }
            }
        }
        else {
            break;
        }
    }
    ForceZero(data, DRBG_SHA512_SEED_LEN);
    ForceZero(digest, WC_SHA512_DIGEST_SIZE);
#if (!defined(WOLFSSL_SMALL_STACK) || defined(WOLFSSL_SMALL_STACK_CACHE)) && \
    defined(WOLFSSL_CHECK_MEM_ZERO)
    wc_MemZero_Check(data, DRBG_SHA512_SEED_LEN);
#ifndef WOLFSSL_SMALL_STACK_CACHE
    wc_MemZero_Check(digest, WC_SHA512_DIGEST_SIZE);
#endif
#endif

#ifndef WOLFSSL_SMALL_STACK_CACHE
    WC_FREE_VAR_EX(digest, drbg->heap, DYNAMIC_TYPE_DIGEST);
    WC_FREE_VAR_EX(data, drbg->heap, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    return (ret == 0) ? DRBG_SUCCESS : DRBG_FAILURE;
}

/* Returns: DRBG_SUCCESS, DRBG_NEED_RESEED, or DRBG_FAILURE.  DRBG state is
 * always consistent upon return, whether success or failure. */
static WARN_UNUSED_RESULT int Hash512_DRBG_Generate(DRBG_SHA512_internal* drbg,
                                 wc_drbg_reseed_ctr_t *reseedCtr_ptr,
                                 byte* out, word32 outSz,
                                 const byte* additional, word32 additionalSz)
{
    int ret;
#ifdef WOLFSSL_SMALL_STACK_CACHE
    wc_Sha512* sha = &drbg->sha512;
#else
    wc_Sha512 sha[1];
#endif
    byte type;
    wc_drbg_reseed_ctr_t reseedCtr;
#ifdef WOLFSSL_WIDE_BYTE
    byte ctrBuf[8]; /* reseed counter as big-endian octets */
#endif
    byte *thisV = NULL;
    WC_DECLARE_VAR(shadowV, byte, DRBG_SHA512_SEED_LEN, 0);

    if (drbg == NULL) {
        return DRBG_FAILURE;
    }

    if (*reseedCtr_ptr >= WC_RESEED_INTERVAL) {
        return DRBG_NEED_RESEED;
    }
    else {
    #if defined(WOLFSSL_SMALL_STACK_CACHE)
        byte* digest = drbg->digest_scratch;
    #elif defined(WOLFSSL_SMALL_STACK)
        byte* digest = (byte*)XMALLOC(WC_SHA512_DIGEST_SIZE, drbg->heap,
            DYNAMIC_TYPE_DIGEST);
        if (digest == NULL)
            return DRBG_FAILURE;
    #else
        byte digest[WC_SHA512_DIGEST_SIZE];
    #endif

    #ifdef WOLFSSL_CHECK_MEM_ZERO
        /* baseline 0; registered across the whole generate, force-zeroed and
         * checked at the single exit below (all paths funnel there). */
        XMEMSET(digest, 0, WC_SHA512_DIGEST_SIZE);
        wc_MemZero_Add("Hash512_DRBG_Generate digest", digest,
            WC_SHA512_DIGEST_SIZE);
    #endif

        type = drbgGenerateH;
        reseedCtr = *reseedCtr_ptr;

        /* SP 800-90A Section 10.1.1.4 step 2:
         * If additional_input != Null, w = Hash(0x02 || V || additional_input),
         * V = (V + w) mod 2^seedlen */
        ret = DRBG_SUCCESS;
        if (additional != NULL && additionalSz > 0) {
            byte addType = drbgGenerateW; /* 0x02 */
#ifndef WOLFSSL_SMALL_STACK_CACHE
            ret = 0;
            WC_ALLOC_VAR_EX(shadowV, byte, DRBG_SHA512_SEED_LEN, drbg->heap,
                            DYNAMIC_TYPE_TMP_BUFFER, ret = MEMORY_E);
            if (ret == 0) {
                thisV = shadowV;
                ret = Hash512_DRBG_InitSha512(drbg, sha);
            }

            if (ret != 0) {
                WC_FREE_VAR_EX(shadowV, drbg->heap, DYNAMIC_TYPE_TMP_BUFFER);
                /* digest holds only the 0 baseline here (never written) */
            #if (!defined(WOLFSSL_SMALL_STACK) || \
                 defined(WOLFSSL_SMALL_STACK_CACHE)) && \
                defined(WOLFSSL_CHECK_MEM_ZERO)
                wc_MemZero_Check(digest, WC_SHA512_DIGEST_SIZE);
            #endif
            #if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_CACHE)
                XFREE(digest, drbg->heap, DYNAMIC_TYPE_DIGEST);
            #endif
                return DRBG_FAILURE;
            }
#else
            (void)shadowV;
            /* use the upper half of drbg->seed_scratch -- the lower half is
             * used by Hash512_gen() for its "data" work buffer. */
            thisV = drbg->seed_scratch + DRBG_SHA512_SEED_LEN;
            ret = 0;
#endif
            if (ret == 0)
                ret = wc_Sha512Update(sha, &addType, sizeof(addType));
            if (ret == 0)
                ret = wc_Sha512Update(sha, drbg->V, sizeof(drbg->V));
            if (ret == 0)
                ret = wc_Sha512Update(sha, additional, additionalSz);
            if (ret == 0)
                ret = wc_Sha512Final(sha, digest);
#ifdef WOLFSSL_SMALL_STACK_CACHE
            if ((ret != 0) && (wc_Sha512Reset(sha) != 0))
                WOLFSSL_MSG("SHA-512 reset failed");
#else
            wc_Sha512Free(sha);
#endif
            if (ret == 0) {
                XMEMCPY(thisV, drbg->V, DRBG_SHA512_SEED_LEN);
                array_add(thisV, DRBG_SHA512_SEED_LEN, digest,
                          WC_SHA512_DIGEST_SIZE);
            }
            else {
                WC_FREE_VAR_EX(shadowV, drbg->heap, DYNAMIC_TYPE_TMP_BUFFER);
                ForceZero(digest, WC_SHA512_DIGEST_SIZE);
            #if (!defined(WOLFSSL_SMALL_STACK) || \
                 defined(WOLFSSL_SMALL_STACK_CACHE)) && \
                defined(WOLFSSL_CHECK_MEM_ZERO)
                wc_MemZero_Check(digest, WC_SHA512_DIGEST_SIZE);
            #endif
            #if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_CACHE)
                XFREE(digest, drbg->heap, DYNAMIC_TYPE_DIGEST);
            #endif
                return DRBG_FAILURE;
            }
        }
        else {
            thisV = drbg->V;
        }

        if (ret == 0)
            ret = Hash512_gen(drbg, out, outSz, thisV);
        if (ret == DRBG_SUCCESS) {
#ifndef WOLFSSL_SMALL_STACK_CACHE
            ret = Hash512_DRBG_InitSha512(drbg, sha);
            if (ret == 0)
#endif
                ret = wc_Sha512Update(sha, &type, sizeof(type));
            if (ret == 0)
                ret = wc_Sha512Update(sha, thisV, DRBG_SHA512_SEED_LEN);
            if (ret == 0)
                ret = wc_Sha512Final(sha, digest);
#ifdef WOLFSSL_SMALL_STACK_CACHE
            if ((ret != 0) && (wc_Sha512Reset(sha) != 0))
                WOLFSSL_MSG("SHA-512 reset failed");
#else
            wc_Sha512Free(sha);
#endif

            if (ret == 0) {
                /* No failure possible from here -- commit thisV if needed. */
                if (thisV != drbg->V)
                    XMEMCPY(drbg->V, thisV, DRBG_SHA512_SEED_LEN);
                array_add(drbg->V, sizeof(drbg->V), digest,
                          WC_SHA512_DIGEST_SIZE);
                array_add(drbg->V, sizeof(drbg->V), drbg->C, sizeof(drbg->C));
#ifdef WOLFSSL_WIDE_BYTE
                /* See Hash_DRBG_Generate. */
                BytesFromWordsBE64(ctrBuf, &reseedCtr, 8);
                array_add(drbg->V, sizeof(drbg->V), ctrBuf, 8);
#else
            #ifdef LITTLE_ENDIAN_ORDER
                reseedCtr = ByteReverseWord64(reseedCtr);
            #endif
                array_add(drbg->V, sizeof(drbg->V),
                                          (byte*)&reseedCtr, sizeof(reseedCtr));
#endif
                ret = DRBG_SUCCESS;
                (*reseedCtr_ptr)++;
            }
            /* else no state mutation, hence no reseed counter increment. */
        }
        ForceZero(digest, WC_SHA512_DIGEST_SIZE);
    #if (!defined(WOLFSSL_SMALL_STACK) || \
         defined(WOLFSSL_SMALL_STACK_CACHE)) && \
        defined(WOLFSSL_CHECK_MEM_ZERO)
        wc_MemZero_Check(digest, WC_SHA512_DIGEST_SIZE);
    #endif
    #if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_CACHE)
        XFREE(digest, drbg->heap, DYNAMIC_TYPE_DIGEST);
    #endif
    }

    if ((thisV != drbg->V) && (thisV != NULL))
        ForceZero(thisV, DRBG_SHA512_SEED_LEN);
    WC_FREE_VAR_EX(shadowV, drbg->heap, DYNAMIC_TYPE_TMP_BUFFER);

    if (ret == 0)
        return DRBG_SUCCESS;
    else {
        /* wipe the stranded output, which would otherwise be repeated
         * on a subsequent successful call.
         */
        ForceZero(out, outSz);
        return DRBG_FAILURE;
    }
}

/* Returns: DRBG_SUCCESS or DRBG_FAILURE */
static WARN_UNUSED_RESULT int Hash512_DRBG_Init(DRBG_SHA512_internal* drbg,
                             wc_drbg_reseed_ctr_t *reseedCtr,
                             const byte* seed, word32 seedSz,
                             const byte* nonce, word32 nonceSz,
                             const byte* perso, word32 persoSz)
{
    if ((seed == NULL) || (reseedCtr == NULL))
        return DRBG_FAILURE;

    if (Hash512_df(drbg, drbg->V, sizeof(drbg->V), drbgInitV, seed, seedSz,
                                              nonce, nonceSz,
                                              perso, persoSz) == DRBG_SUCCESS &&
        Hash512_df(drbg, drbg->C, sizeof(drbg->C), drbgInitC, drbg->V,
                                    sizeof(drbg->V), NULL, 0,
                                    NULL, 0) == DRBG_SUCCESS) {

        *reseedCtr = 1;
        return DRBG_SUCCESS;
    }
    else {
        return DRBG_FAILURE;
    }
}

/* Returns: DRBG_SUCCESS or DRBG_FAILURE */
static WARN_UNUSED_RESULT int Hash512_DRBG_Instantiate(
                                    DRBG_SHA512_internal* drbg,
                                    wc_drbg_reseed_ctr_t *reseedCtr,
                                    const byte* seed, word32 seedSz,
                                    const byte* nonce, word32 nonceSz,
                                    const byte* perso, word32 persoSz,
                                    void* heap, int devId)
{
    int ret = WC_NO_ERR_TRACE(DRBG_FAILURE);

    XMEMSET(drbg, 0, sizeof(DRBG_SHA512_internal));
    drbg->heap = heap;
#if defined(WOLFSSL_ASYNC_CRYPT) || defined(WOLF_CRYPTO_CB)
    drbg->devId = devId;
#else
    (void)devId;
#endif

#ifdef WOLFSSL_SMALL_STACK_CACHE
    ret = Hash512_DRBG_InitSha512(drbg, &drbg->sha512);
    if (ret != 0)
        return ret;
#endif

    if (seed != NULL)
        ret = Hash512_DRBG_Init(drbg, reseedCtr, seed, seedSz, nonce, nonceSz,
                                perso, persoSz);
    return ret;
}

/* Returns: DRBG_SUCCESS or DRBG_FAILURE */
static int Hash512_DRBG_Uninstantiate(DRBG_SHA512_internal* drbg)
{
    word32 i;
    int    compareSum = 0;
    byte*  compareDrbg = (byte*)drbg;

#ifdef WOLFSSL_SMALL_STACK_CACHE
    wc_Sha512Free(&drbg->sha512);
#endif

    ForceZero(drbg, sizeof(DRBG_SHA512_internal));

    for (i = 0; i < sizeof(DRBG_SHA512_internal); i++) {
        compareSum |= compareDrbg[i] ^ 0;
    }

    return (compareSum == 0) ? DRBG_SUCCESS : DRBG_FAILURE;
}

#endif /* WOLFSSL_DRBG_SHA512 */

#ifdef WOLFSSL_DRBG_CTR
/* AES CTR_DRBG: SP 800-90A Rev. 1 10.2.1 with Block_Cipher_df (10.3.2).
 * AES runs through the CBC and CTR APIs so the fastest compiled-in
 * implementation does the block work. */

/* BCC input is staged in, and encrypted from, a buffer of this size. */
#define CTR_DRBG_BCC_BUF_SZ     (4 * WC_DRBG_CTR_BLOCK_SZ)

/* Requests up to this size (a multiple of the block size) get their output
 * and the final Update's keystream from one AES-CTR call, as the Update's
 * counters follow on from the output's (10.2.1.5.2 steps 4 and 6). */
#ifndef CTR_DRBG_FUSED_MAX
    #define CTR_DRBG_FUSED_MAX  (8 * WC_DRBG_CTR_BLOCK_SZ)
#endif

/* SP 800-90A 10.3.2 step 8: K = leftmost keylen bits of 0x00010203...1F. */
static const byte ctrDrbgDfKey[WC_DRBG_CTR_MAX_KEY_SZ] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};

#if defined(WOLFSSL_AES_COUNTER) && defined(HAVE_AES_ECB)
/* Zero input for raw keystream: a multiple of the block size. */
#define CTR_DRBG_ZEROS_SZ       (16 * WC_DRBG_CTR_BLOCK_SZ)
static const byte ctrDrbgZeros[CTR_DRBG_ZEROS_SZ] = { 0 };
#endif

/* Valid key sizes are the ones compiled in. */
static int Ctr_DRBG_KeySzValid(word32 keySz)
{
#ifdef WOLFSSL_AES_128
    if (keySz == 16)
        return 1;
#endif
#ifdef WOLFSSL_AES_256
    if (keySz == 32)
        return 1;
#endif
    return 0;
}

/* V = (V + n) mod 2^128, V big-endian.  Every byte is visited so the timing
 * does not depend on the carry chain. */
static void Ctr_DRBG_AddV(byte* V, word32 n)
{
    int i;
    word32 carry = n;

    for (i = WC_DRBG_CTR_BLOCK_SZ - 1; i >= 0; i--) {
        carry += (word32)WC_OCTET(V[i]);
        V[i] = WC_OCTET(carry);
        carry >>= 8;
    }
}

/* With WOLFSSL_DRBG_CTR_ASYNC, AES uses the RNG's async device and each call
 * is waited on.  Otherwise AES runs synchronously in software. */
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WOLFSSL_DRBG_CTR_ASYNC)
    #define CTR_DRBG_AES_WAIT(aes, ret) \
        ((ret) = wc_AsyncWait((ret), &(aes)->asyncDev, WC_ASYNC_FLAG_NONE))
#else
    #define CTR_DRBG_AES_WAIT(aes, ret) WC_DO_NOTHING
#endif

/* Register a secret stack buffer for WOLFSSL_CHECK_MEM_ZERO, poisoned so a
 * missed ForceZero on any path is caught by the check. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    #define CTR_DRBG_MEMZERO_ADD(name, p, sz) \
        do { XMEMSET((p), 0xff, (sz)); wc_MemZero_Add((name), (p), (sz)); \
        } while (0)
    #define CTR_DRBG_MEMZERO_CHECK(p, sz)   wc_MemZero_Check((p), (sz))
#else
    #define CTR_DRBG_MEMZERO_ADD(name, p, sz) WC_DO_NOTHING
    #define CTR_DRBG_MEMZERO_CHECK(p, sz)   WC_DO_NOTHING
#endif

/* Allocate a CTR_DRBG state with the alignment its Aes needs, which XMALLOC
 * need not give. */
#ifdef WC_ALIGNED_ALLOC
    #define CTR_DRBG_STATE_ALLOC(heap, type) \
        ((DRBG_CTR_internal*)wc_alloc_aligned((heap), \
            sizeof(DRBG_CTR_internal), WC_ALIGNOF(DRBG_CTR_internal), (type)))
    #define CTR_DRBG_STATE_FREE(p, heap, type) \
        wc_free_aligned((p), (heap), (type))
#else
    #define CTR_DRBG_STATE_ALLOC(heap, type) \
        ((DRBG_CTR_internal*)XMALLOC(sizeof(DRBG_CTR_internal), (heap), \
                                     (type)))
    #define CTR_DRBG_STATE_FREE(p, heap, type)  XFREE((p), (heap), (type))
#endif

/* The KAT state holds an Aes: on the heap with WOLFSSL_SMALL_STACK, or when
 * the Aes is large (GCM_TABLE, WC_AES_BITSLICED) and malloc is available. */
#if defined(WOLFSSL_SMALL_STACK) || \
    ((!defined(WOLFSSL_NO_MALLOC) || defined(WOLFSSL_STATIC_MEMORY)) && \
     (defined(WC_AES_BITSLICED) || defined(GCM_TABLE)))
    #define CTR_DRBG_KAT_DECLARE(v)  DRBG_CTR_internal* v = NULL
    #define CTR_DRBG_KAT_ALLOC(v, heap, type, onFail) \
        do { \
            (v) = CTR_DRBG_STATE_ALLOC((heap), (type)); \
            if ((v) == NULL) { onFail; } \
        } while (0)
    #define CTR_DRBG_KAT_FREE(v, heap, type) \
        CTR_DRBG_STATE_FREE((v), (heap), (type))
#else
    #define CTR_DRBG_KAT_DECLARE(v)  WC_DECLARE_VAR(v, DRBG_CTR_internal, 1, 0)
    #define CTR_DRBG_KAT_ALLOC(v, heap, type, onFail) \
        WC_ALLOC_VAR_EX(v, DRBG_CTR_internal, 1, heap, type, onFail)
    #define CTR_DRBG_KAT_FREE(v, heap, type)  WC_FREE_VAR_EX(v, heap, type)
#endif

/* Set the AES encryption key schedule for key. */
static WARN_UNUSED_RESULT int Ctr_DRBG_SetKey(Aes* aes, const byte* key,
                                              word32 keySz)
{
    return wc_AesSetKey(aes, key, keySz, NULL, AES_ENCRYPTION);
}

#ifndef WOLFSSL_AES_COUNTER
/* out = E(K, in) for one block.  Only used when AES-CTR is not compiled in. */
static WARN_UNUSED_RESULT int Ctr_DRBG_EncryptBlock(Aes* aes, byte* out,
                                                    const byte* in)
{
    int ret;
#if defined(WOLFSSL_AES_DIRECT)
    ret = wc_AesEncryptDirect(aes, out, in);
#elif defined(HAVE_AES_ECB)
    ret = wc_AesEcbEncrypt(aes, out, in, WC_DRBG_CTR_BLOCK_SZ);
#else
    /* CBC with a zero IV over one block is the block cipher. */
    ret = wc_AesSetIV(aes, NULL);
    if (ret == 0)
        ret = wc_AesCbcEncrypt(aes, out, in, WC_DRBG_CTR_BLOCK_SZ);
#endif
    CTR_DRBG_AES_WAIT(aes, ret);
    return ret;
}
#endif

/* out = in XOR (E(K, V+1) || E(K, V+2) || ...), truncated to sz bytes; in
 * NULL means zeros.  V is left as the last counter block used.  The key
 * schedule must be set on entry.  in may equal out. */
static WARN_UNUSED_RESULT int Ctr_DRBG_Keystream(Aes* aes, byte* V, byte* out,
                                                 const byte* in, word32 sz)
{
    int ret = 0;
    word32 blocks = (sz + WC_DRBG_CTR_BLOCK_SZ - 1) / WC_DRBG_CTR_BLOCK_SZ;
    /* Aligned: the block fallback's cipher input (see Ctr_DRBG_Bcc). */
    ALIGN16 byte ctr[WC_DRBG_CTR_BLOCK_SZ];
#ifndef WOLFSSL_AES_COUNTER
    byte blk[WC_DRBG_CTR_BLOCK_SZ];
    word32 i;
#endif
#if !defined(WOLFSSL_AES_COUNTER) || defined(HAVE_AES_ECB)
    word32 n;
#endif

    if (sz == 0)
        return 0;

#ifdef WOLFSSL_AES_COUNTER
    CTR_DRBG_MEMZERO_ADD("CTR_DRBG Keystream ctr", ctr, sizeof(ctr));
    /* AES-CTR increments the whole 128-bit block, matching
     * ctr_len == blocklen. */
    XMEMCPY(ctr, V, WC_DRBG_CTR_BLOCK_SZ);
    Ctr_DRBG_AddV(ctr, 1);
    ret = wc_AesSetIV(aes, ctr);
    if ((ret == 0) && (in != NULL)) {
        ret = wc_AesCtrEncrypt(aes, out, in, sz);
        CTR_DRBG_AES_WAIT(aes, ret);
    }
  #ifdef HAVE_AES_ECB
    else if (ret == 0) {
        /* Zeros come from a constant as AES-CTR batches blocks only when
         * in and out differ.  Each chunk sets its own counter, as a backend
         * need not leave the next one in the context. */
        for (;;) {
            n = (sz < CTR_DRBG_ZEROS_SZ) ? sz : CTR_DRBG_ZEROS_SZ;
            ret = wc_AesCtrEncrypt(aes, out, ctrDrbgZeros, n);
            CTR_DRBG_AES_WAIT(aes, ret);
            out += n;
            sz -= n;
            if ((ret != 0) || (sz == 0))
                break;
            Ctr_DRBG_AddV(ctr, CTR_DRBG_ZEROS_SZ / WC_DRBG_CTR_BLOCK_SZ);
            ret = wc_AesSetIV(aes, ctr);
            if (ret != 0)
                break;
        }
    }
  #else
    else if (ret == 0) {
        XMEMSET(out, 0, sz);
        ret = wc_AesCtrEncrypt(aes, out, out, sz);
        CTR_DRBG_AES_WAIT(aes, ret);
    }
  #endif
    ForceZero(ctr, sizeof(ctr));
    CTR_DRBG_MEMZERO_CHECK(ctr, sizeof(ctr));
#else
    CTR_DRBG_MEMZERO_ADD("CTR_DRBG Keystream ctr", ctr, sizeof(ctr));
    CTR_DRBG_MEMZERO_ADD("CTR_DRBG Keystream blk", blk, sizeof(blk));
    XMEMCPY(ctr, V, WC_DRBG_CTR_BLOCK_SZ);
    for (i = 0; (ret == 0) && (i < blocks); i++) {
        Ctr_DRBG_AddV(ctr, 1);
        ret = Ctr_DRBG_EncryptBlock(aes, blk, ctr);
        if (ret == 0) {
            n = (sz < WC_DRBG_CTR_BLOCK_SZ) ? sz : WC_DRBG_CTR_BLOCK_SZ;
            if (in != NULL) {
                xorbufout(out, in, blk, n);
                in += n;
            }
            else {
                XMEMCPY(out, blk, n);
            }
            out += n;
            sz -= n;
        }
    }
    ForceZero(blk, sizeof(blk));
    ForceZero(ctr, sizeof(ctr));
    CTR_DRBG_MEMZERO_CHECK(blk, sizeof(blk));
    CTR_DRBG_MEMZERO_CHECK(ctr, sizeof(ctr));
#endif

    if (ret == 0)
        Ctr_DRBG_AddV(V, blocks);
    return ret;
}

/* Streaming BCC (SP 800-90A 10.3.3) over a byte string built from several
 * pieces: a CBC-MAC with a zero IV, computed with the CBC API so a whole
 * buffer of blocks goes to the cipher at once. */
typedef struct Ctr_DRBG_Bcc {
    /* Staging, then ciphertext.  Aligned so AES-NI doesn't copy it through
     * an unwiped heap buffer. */
    ALIGN16 byte buf[CTR_DRBG_BCC_BUF_SZ];
    Aes* aes;
    word32 len;                       /* bytes staged in buf */
} Ctr_DRBG_Bcc;

static WARN_UNUSED_RESULT int Ctr_DRBG_BccUpdate(Ctr_DRBG_Bcc* bcc,
                                                 const byte* in, word32 inSz)
{
    int ret = 0;

    while ((ret == 0) && (inSz > 0)) {
        word32 n = CTR_DRBG_BCC_BUF_SZ - bcc->len;
        if (n > inSz)
            n = inSz;
        XMEMCPY(bcc->buf + bcc->len, in, n);
        bcc->len += n;
        in += n;
        inSz -= n;
        if (bcc->len == CTR_DRBG_BCC_BUF_SZ) {
            ret = wc_AesCbcEncrypt(bcc->aes, bcc->buf, bcc->buf,
                                   CTR_DRBG_BCC_BUF_SZ);
            CTR_DRBG_AES_WAIT(bcc->aes, ret);
            bcc->len = 0;
            /* Set the chaining value explicitly, as a backend need not
             * leave it in the context's IV. */
            if (ret == 0) {
                ret = wc_AesSetIV(bcc->aes, bcc->buf + CTR_DRBG_BCC_BUF_SZ -
                                  WC_DRBG_CTR_BLOCK_SZ);
            }
        }
    }
    return ret;
}

/* Output the chaining value.  The df pads S, so the staged length is a
 * multiple of the block size. */
static WARN_UNUSED_RESULT int Ctr_DRBG_BccFinal(Ctr_DRBG_Bcc* bcc, byte* out)
{
    int ret = 0;
    word32 end = CTR_DRBG_BCC_BUF_SZ;

    if ((bcc->len % WC_DRBG_CTR_BLOCK_SZ) != 0)
        return BAD_STATE_E;
    if (bcc->len > 0) {
        ret = wc_AesCbcEncrypt(bcc->aes, bcc->buf, bcc->buf, bcc->len);
        CTR_DRBG_AES_WAIT(bcc->aes, ret);
        end = bcc->len;
    }
    if (ret == 0)
        XMEMCPY(out, bcc->buf + end - WC_DRBG_CTR_BLOCK_SZ,
                WC_DRBG_CTR_BLOCK_SZ);
    return ret;
}

/* Block_Cipher_df (SP 800-90A 10.3.2) of inA || inB || inC, returning outSz
 * bytes (a multiple of the block size, at most seedlen).  Leaves the AES key
 * schedule set to the df's own key K; the caller rekeys. */
static WARN_UNUSED_RESULT int Ctr_DRBG_df(const DRBG_CTR_internal* drbg,
                                          Aes* aes, byte* out, word32 outSz,
                                          const byte* inA, word32 inASz,
                                          const byte* inB, word32 inBSz,
                                          const byte* inC, word32 inCSz)
{
    int ret;
    word32 keySz = drbg->keySz;
    word32 seedLen = keySz + WC_DRBG_CTR_BLOCK_SZ;
    word32 L;
    word32 i;
    word32 padSz;
    byte LN[8];
    byte iv[WC_DRBG_CTR_BLOCK_SZ];
    byte temp[WC_DRBG_CTR_MAX_SEED_LEN];
    static const byte pad[WC_DRBG_CTR_BLOCK_SZ] = { 0x80 };
    /* On the stack: the reseed path must not allocate. */
    Ctr_DRBG_Bcc bcc[1];

    if ((outSz == 0) || (outSz > seedLen) ||
        ((outSz % WC_DRBG_CTR_BLOCK_SZ) != 0)) {
        return BAD_FUNC_ARG;
    }
    if (((inA == NULL) && (inASz != 0)) || ((inB == NULL) && (inBSz != 0)) ||
        ((inC == NULL) && (inCSz != 0))) {
        return BAD_FUNC_ARG;
    }
    /* L is a 32-bit byte count (step 2). */
    L = inASz + inBSz;
    if (L < inASz)
        return BAD_LENGTH_E;
    L += inCSz;
    if (L < inCSz)
        return BAD_LENGTH_E;

    CTR_DRBG_MEMZERO_ADD("CTR_DRBG df temp", temp, sizeof(temp));
    CTR_DRBG_MEMZERO_ADD("CTR_DRBG df bcc", bcc, sizeof(bcc));

    /* S = L || N || input_string || 0x80, zero padded to a block multiple
     * (steps 2-4); the IV block prefixes S for each BCC (step 9.2). */
    c32toa(L, LN);
    c32toa(outSz, LN + 4);
    padSz = WC_DRBG_CTR_BLOCK_SZ -
            ((word32)(sizeof(LN) + (L % WC_DRBG_CTR_BLOCK_SZ)) %
             WC_DRBG_CTR_BLOCK_SZ);
    /* padSz counts the 0x80 octet too: 1..16 */

    bcc->aes = aes;
    ret = Ctr_DRBG_SetKey(aes, ctrDrbgDfKey, keySz);

    /* Steps 9-10: temp = BCC(K, IV_0 || S) || BCC(K, IV_1 || S) || ... */
    for (i = 0; (ret == 0) && (i * WC_DRBG_CTR_BLOCK_SZ < seedLen); i++) {
        XMEMSET(iv, 0, sizeof(iv));
        c32toa(i, iv);
        bcc->len = 0;
        ret = wc_AesSetIV(aes, NULL);
        if (ret == 0)
            ret = Ctr_DRBG_BccUpdate(bcc, iv, sizeof(iv));
        if (ret == 0)
            ret = Ctr_DRBG_BccUpdate(bcc, LN, sizeof(LN));
        if (ret == 0)
            ret = Ctr_DRBG_BccUpdate(bcc, inA, inASz);
        if (ret == 0)
            ret = Ctr_DRBG_BccUpdate(bcc, inB, inBSz);
        if (ret == 0)
            ret = Ctr_DRBG_BccUpdate(bcc, inC, inCSz);
        if (ret == 0)
            ret = Ctr_DRBG_BccUpdate(bcc, pad, padSz);
        if (ret == 0)
            ret = Ctr_DRBG_BccFinal(bcc, temp + i * WC_DRBG_CTR_BLOCK_SZ);
    }

    /* Steps 11-15: K = temp[0..keylen), X = next block;
     * output X = E(K, X), repeatedly -- a CBC encryption of zeros with IV X. */
    if (ret == 0)
        ret = Ctr_DRBG_SetKey(aes, temp, keySz);
    if (ret == 0)
        ret = wc_AesSetIV(aes, temp + keySz);
    if (ret == 0) {
        XMEMSET(out, 0, outSz);
        ret = wc_AesCbcEncrypt(aes, out, out, outSz);
        CTR_DRBG_AES_WAIT(aes, ret);
    }
    if (ret != 0)
        ForceZero(out, outSz);

    ForceZero(temp, sizeof(temp));
    ForceZero(bcc, sizeof(bcc));
    CTR_DRBG_MEMZERO_CHECK(temp, sizeof(temp));
    CTR_DRBG_MEMZERO_CHECK(bcc, sizeof(bcc));
    return ret;
}

/* CTR_DRBG_Update (SP 800-90A 10.2.1.2) on the working copies Key and V,
 * with provided == NULL meaning seedlen zero bytes.  The AES key schedule
 * must be set to Key on entry; it is not updated to the new Key. */
static WARN_UNUSED_RESULT int Ctr_DRBG_Update(const DRBG_CTR_internal* drbg,
                                              Aes* aes, const byte* provided,
                                              byte* Key, byte* V)
{
    int ret;
    word32 keySz = drbg->keySz;
    byte temp[WC_DRBG_CTR_MAX_SEED_LEN];

    CTR_DRBG_MEMZERO_ADD("CTR_DRBG Update temp", temp, sizeof(temp));
    ret = Ctr_DRBG_Keystream(aes, V, temp, provided,
                             keySz + WC_DRBG_CTR_BLOCK_SZ);
    if (ret == 0) {
        XMEMCPY(Key, temp, keySz);
        XMEMCPY(V, temp + keySz, WC_DRBG_CTR_BLOCK_SZ);
    }
    ForceZero(temp, sizeof(temp));
    CTR_DRBG_MEMZERO_CHECK(temp, sizeof(temp));
    return ret;
}

/* End an operation: key the cipher context with the state's Key and zero
 * the IV.  Left with the old Key and counter, it would let a compromise of
 * the state recompute past output (backtracking resistance, SP 800-90A
 * 8.6.6).  The next generate needs this key schedule anyway. */
static int Ctr_DRBG_AesRest(DRBG_CTR_internal* drbg, Aes* aes,
                            const byte* Key)
{
    int ret;

    drbg->aesKeyed = 0;
    ret = Ctr_DRBG_SetKey(aes, Key, drbg->keySz);
    if (wc_AesSetIV(aes, NULL) != 0)
        ret = BAD_STATE_E;
    if (ret == 0)
        drbg->aesKeyed = 1;
    return ret;
}

/* Seed the state from seed_material = df(inA || inB || inC): Instantiate
 * (10.2.1.3.2, from the zero Key and V) when fromZero, else Reseed
 * (10.2.1.4.2).  Returns: DRBG_SUCCESS or DRBG_FAILURE; no state mutation on
 * failure. */
static WARN_UNUSED_RESULT int Ctr_DRBG_Seed(DRBG_CTR_internal* drbg,
                                            wc_drbg_reseed_ctr_t *reseedCtr,
                                            int fromZero,
                                            const byte* inA, word32 inASz,
                                            const byte* inB, word32 inBSz,
                                            const byte* inC, word32 inCSz)
{
    int ret;
    /* Aligned: the df encrypts in place in it (see Ctr_DRBG_Bcc). */
    ALIGN16 byte seedMaterial[WC_DRBG_CTR_MAX_SEED_LEN];
    byte Key[WC_DRBG_CTR_MAX_KEY_SZ];
    byte V[WC_DRBG_CTR_BLOCK_SZ];
    word32 keySz;
    Aes* aes;

    if ((drbg == NULL) || (reseedCtr == NULL))
        return DRBG_FAILURE;
    keySz = drbg->keySz;
    if (keySz == 0)
        return DRBG_FAILURE;  /* not set up */
    aes = &drbg->aes;
    CTR_DRBG_MEMZERO_ADD("CTR_DRBG Seed seedMaterial", seedMaterial,
                         sizeof(seedMaterial));
    CTR_DRBG_MEMZERO_ADD("CTR_DRBG Seed Key", Key, sizeof(Key));
    CTR_DRBG_MEMZERO_ADD("CTR_DRBG Seed V", V, sizeof(V));

    if (fromZero) {
        XMEMSET(Key, 0, sizeof(Key));
        XMEMSET(V, 0, sizeof(V));
    }
    else {
        XMEMCPY(Key, drbg->Key, sizeof(Key));
        XMEMCPY(V, drbg->V, sizeof(V));
    }

    ret = Ctr_DRBG_df(drbg, aes, seedMaterial, keySz + WC_DRBG_CTR_BLOCK_SZ,
                      inA, inASz, inB, inBSz, inC, inCSz);
    if (ret == 0)
        ret = Ctr_DRBG_SetKey(aes, Key, keySz);
    if (ret == 0)
        ret = Ctr_DRBG_Update(drbg, aes, seedMaterial, Key, V);
    if (ret == 0)
        ret = Ctr_DRBG_AesRest(drbg, aes, Key);
    if (ret == 0) {
        XMEMCPY(drbg->Key, Key, sizeof(Key));
        XMEMCPY(drbg->V, V, sizeof(V));
        *reseedCtr = 1;
    }
    else {
        /* best effort: the state is unchanged */
        (void)Ctr_DRBG_AesRest(drbg, aes, drbg->Key);
    }

    ForceZero(seedMaterial, sizeof(seedMaterial));
    ForceZero(Key, sizeof(Key));
    ForceZero(V, sizeof(V));
    CTR_DRBG_MEMZERO_CHECK(seedMaterial, sizeof(seedMaterial));
    CTR_DRBG_MEMZERO_CHECK(Key, sizeof(Key));
    CTR_DRBG_MEMZERO_CHECK(V, sizeof(V));

#ifdef WC_VERBOSE_RNG
    if (ret != 0)
        WOLFSSL_DEBUG_PRINTF("ERROR: %s failed with err = %d", __func__, ret);
#endif
    return (ret == 0) ? DRBG_SUCCESS : DRBG_FAILURE;
}

/* CTR_DRBG_Reseed_algorithm (10.2.1.4.2).
 * Returns: DRBG_SUCCESS or DRBG_FAILURE.  No state mutation on failure. */
static WARN_UNUSED_RESULT int Ctr_DRBG_Reseed(DRBG_CTR_internal* drbg,
                               wc_drbg_reseed_ctr_t *reseedCtr,
                               const byte* seed, word32 seedSz,
                               const byte* additional, word32 additionalSz)
{
    if (seed == NULL)
        return DRBG_FAILURE;
    return Ctr_DRBG_Seed(drbg, reseedCtr, 0, seed, seedSz,
                         additional, additionalSz, NULL, 0);
}

/* CTR_DRBG_Generate_algorithm (10.2.1.5.2).  outSz may be 0, which runs the
 * additional-input and final Update steps alone (a stir).
 * Returns: DRBG_SUCCESS, DRBG_NEED_RESEED, or DRBG_FAILURE.  The state is
 * unchanged on any failure, and the output is wiped. */
static WARN_UNUSED_RESULT int Ctr_DRBG_Generate(DRBG_CTR_internal* drbg,
                                 wc_drbg_reseed_ctr_t *reseedCtr,
                                 byte* out, word32 outSz,
                                 const byte* additional, word32 additionalSz)
{
    int ret = 0;
    int haveAdditional = ((additional != NULL) && (additionalSz > 0));
    /* Aligned: the df encrypts in place in it (see Ctr_DRBG_Bcc). */
    ALIGN16 byte addInput[WC_DRBG_CTR_MAX_SEED_LEN];
    byte Key[WC_DRBG_CTR_MAX_KEY_SZ];
    byte V[WC_DRBG_CTR_BLOCK_SZ];
    /* the end of the output and the final Update's keystream */
    byte ks[CTR_DRBG_FUSED_MAX + WC_DRBG_CTR_BLOCK_SZ +
            WC_DRBG_CTR_MAX_SEED_LEN];
    word32 keySz;
    word32 seedLen;
    word32 directSz;
    word32 restSz;
    word32 restBlkSz;
    Aes* aes;

    if ((drbg == NULL) || (reseedCtr == NULL) ||
        ((out == NULL) && (outSz != 0))) {
        return DRBG_FAILURE;
    }
    /* max_number_of_bits_per_request is 2^19 (Table 3). */
    if (outSz > MAX_REQUEST_LEN)
        return DRBG_FAILURE;
    if (*reseedCtr >= WC_RESEED_INTERVAL)
        return DRBG_NEED_RESEED;
    keySz = drbg->keySz;
    if (keySz == 0) {  /* not set up */
        if (out != NULL)
            ForceZero(out, outSz);
        return DRBG_FAILURE;
    }
    seedLen = keySz + WC_DRBG_CTR_BLOCK_SZ;
    aes = &drbg->aes;
    CTR_DRBG_MEMZERO_ADD("CTR_DRBG Generate addInput", addInput,
                         sizeof(addInput));
    CTR_DRBG_MEMZERO_ADD("CTR_DRBG Generate Key", Key, sizeof(Key));
    CTR_DRBG_MEMZERO_ADD("CTR_DRBG Generate V", V, sizeof(V));
    CTR_DRBG_MEMZERO_ADD("CTR_DRBG Generate ks", ks, sizeof(ks));

    XMEMCPY(Key, drbg->Key, sizeof(Key));
    XMEMCPY(V, drbg->V, sizeof(V));

    if (haveAdditional) {
        /* Step 2: additional_input = df(additional_input, seedlen);
         * (Key, V) = Update(additional_input, Key, V). */
        ret = Ctr_DRBG_df(drbg, aes, addInput, seedLen,
                          additional, additionalSz, NULL, 0, NULL, 0);
        if (ret == 0)
            ret = Ctr_DRBG_SetKey(aes, Key, keySz);
        if (ret == 0)
            ret = Ctr_DRBG_Update(drbg, aes, addInput, Key, V);
        if (ret == 0)
            ret = Ctr_DRBG_SetKey(aes, Key, keySz);
    }
    else if (! drbg->aesKeyed) {
        ret = Ctr_DRBG_SetKey(aes, Key, keySz);
    }

    /* Steps 4-6.  Large requests' whole blocks go straight to out.  The rest,
     * and the final Update's keystream, come from one call into ks. */
    directSz = (outSz > CTR_DRBG_FUSED_MAX) ?
               (outSz & ~(word32)(WC_DRBG_CTR_BLOCK_SZ - 1)) : 0;
    restSz = outSz - directSz;
    restBlkSz = (restSz + WC_DRBG_CTR_BLOCK_SZ - 1) &
                ~(word32)(WC_DRBG_CTR_BLOCK_SZ - 1);
    if ((ret == 0) && (directSz > 0))
        ret = Ctr_DRBG_Keystream(aes, V, out, NULL, directSz);
    if (ret == 0)
        ret = Ctr_DRBG_Keystream(aes, V, ks, NULL, restBlkSz + seedLen);
    if (ret == 0) {
        byte* temp = ks + restBlkSz;
        if (restSz > 0)
            XMEMCPY(out + directSz, ks, restSz);
        if (haveAdditional)
            xorbuf(temp, addInput, seedLen);
        XMEMCPY(Key, temp, keySz);
        XMEMCPY(V, temp + keySz, WC_DRBG_CTR_BLOCK_SZ);
    }
    ForceZero(ks, sizeof(ks));

    if (ret == 0)
        ret = Ctr_DRBG_AesRest(drbg, aes, Key);
    if (ret == 0) {
        XMEMCPY(drbg->Key, Key, sizeof(Key));
        XMEMCPY(drbg->V, V, sizeof(V));
        (*reseedCtr)++;
    }
    else {
        /* best effort: the state is unchanged */
        (void)Ctr_DRBG_AesRest(drbg, aes, drbg->Key);
        /* wipe the output: a later successful call would repeat it */
        if (out != NULL)
            ForceZero(out, outSz);
    }

    ForceZero(addInput, sizeof(addInput));
    ForceZero(Key, sizeof(Key));
    ForceZero(V, sizeof(V));
    CTR_DRBG_MEMZERO_CHECK(ks, sizeof(ks));
    CTR_DRBG_MEMZERO_CHECK(addInput, sizeof(addInput));
    CTR_DRBG_MEMZERO_CHECK(V, sizeof(V));
    CTR_DRBG_MEMZERO_CHECK(Key, sizeof(Key));

#ifdef WC_VERBOSE_RNG
    if (ret != 0)
        WOLFSSL_DEBUG_PRINTF("ERROR: %s failed with err = %d", __func__, ret);
#endif
    return (ret == 0) ? DRBG_SUCCESS : DRBG_FAILURE;
}

/* Set up the state for keySz and, when seed is not NULL, instantiate it
 * (10.2.1.3.2): seed_material = df(entropy || nonce || perso).
 * Returns: DRBG_SUCCESS, DRBG_FAILURE, or a negative error code. */
static WARN_UNUSED_RESULT int Ctr_DRBG_Instantiate(DRBG_CTR_internal* drbg,
                                    word32 keySz,
                                    wc_drbg_reseed_ctr_t *reseedCtr,
                                    const byte* seed, word32 seedSz,
                                    const byte* nonce, word32 nonceSz,
                                    const byte* perso, word32 persoSz,
                                    void* heap, int devId)
{
    int ret = DRBG_SUCCESS;

    if (drbg == NULL)
        return BAD_FUNC_ARG;

    XMEMSET(drbg, 0, sizeof(DRBG_CTR_internal));
    if (! Ctr_DRBG_KeySzValid(keySz))
        return BAD_FUNC_ARG;
    /* The Aes keeps heap and devId; the CTR_DRBG itself never allocates. */
#if defined(WOLFSSL_ASYNC_CRYPT) && !defined(WOLFSSL_DRBG_CTR_ASYNC)
    /* synchronous, in software: see CTR_DRBG_AES_WAIT */
    (void)devId;
    ret = wc_AesInit(&drbg->aes, heap, INVALID_DEVID);
#else
    ret = wc_AesInit(&drbg->aes, heap, devId);
#endif
    if (ret != 0)
        return ret;
#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_CRYPT)
    /* Encrypt on the host, not the SE05x, as Hash_DRBG_InitSha256() hashes:
     * on the SE05x, Key, V and the seed material would cross the bus (in
     * clear without SCP03), and a fork() child could not reseed. */
    drbg->aes.useSWCrypt = 1;
#endif
    /* nonzero keySz marks the context initialized */
    drbg->keySz = keySz;

    if (seed != NULL) {
        ret = Ctr_DRBG_Seed(drbg, reseedCtr, 1, seed, seedSz, nonce, nonceSz,
                            perso, persoSz);
    }
    return ret;
}

/* Wipe a set-up state to uninstantiated, for keySz, keeping its cipher
 * context so it can be instantiated again without allocating. */
static int Ctr_DRBG_Reset(DRBG_CTR_internal* drbg, word32 keySz)
{
    if ((drbg == NULL) || (! Ctr_DRBG_KeySzValid(keySz)))
        return BAD_FUNC_ARG;
    ForceZero(drbg->Key, sizeof(drbg->Key));
    ForceZero(drbg->V, sizeof(drbg->V));
    if (drbg->keySz == 0)
        return BAD_STATE_E;  /* never set up: no context to keep */
    drbg->keySz = keySz;
    drbg->aesKeyed = 0;
    (void)wc_AesSetIV(&drbg->aes, NULL);
    return 0;
}

/* Returns: DRBG_SUCCESS or DRBG_FAILURE */
static int Ctr_DRBG_Uninstantiate(DRBG_CTR_internal* drbg)
{
    word32 i;
    int    compareSum = 0;
    byte*  compareDrbg = (byte*)drbg;

    if (drbg == NULL)
        return DRBG_FAILURE;

    if (drbg->keySz != 0)
        wc_AesFree(&drbg->aes);

    /* the cipher context included */
    ForceZero(drbg, sizeof(DRBG_CTR_internal));

    for (i = 0; i < sizeof(DRBG_CTR_internal); i++) {
        compareSum |= compareDrbg[i] ^ 0;
    }

    return (compareSum == 0) ? DRBG_SUCCESS : DRBG_FAILURE;
}

#endif /* WOLFSSL_DRBG_CTR */

/* Uncredited stirring, per SP 800-90A 10.1.1.4 generate with additional_input
 * (step 2: V += Hash(0x02 || V || additional_input)).  The generate is
 * zero-length: Hash_gen() and Hash512_gen() run one Hashgen iteration and
 * discard the block when outSz is 0, and out is never dereferenced.  The
 * reseed counter is incremented as for any generate, and quarantine/stratum
 * are untouched, so the no-claims doctrine holds as a theorem of the standard
 * rather than a property of a custom transition.  Refused with the
 * wc_RNG_entropy_needs_recovery() verdict (NEEDS_RECOVERY_E) when the
 * instance is quarantined, due for a credited reseed, or carries a stale
 * entropy epoch, and with NOT_READY_E when the reseed interval trips within
 * the call: a generate must not run past the reseed interval, and a stir is
 * not the credited reseed that clears it. */

static WARN_UNUSED_RESULT int Hash_DRBG_StirGenerate(WC_RNG* rng,
                                                     const byte* add,
                                                     word32 addSz)
{
    int ret;

    ret = wc_RNG_entropy_needs_recovery(rng);
    if (ret != 0)
        return ret;

#if defined(HAVE_INTEL_RDSEED) || defined(HAVE_INTEL_RDRAND)
    /* As in Hash_DRBG_Reseed(): an RDRAND instantiation has no DRBG state, so
     * the material is dropped and success returned. */
    if ((! wc_RNG_DRBG_Present(rng)) && IS_INTEL_RDRAND(intel_flags))
        return 0;
#endif

    ret = WC_NO_ERR_TRACE(RNG_FAILURE_E);
#ifndef NO_SHA256
    if ((rng->drbgType == WC_DRBG_SHA256) && (rng->drbg != NULL)) {
        ret = Hash_DRBG_Generate((DRBG_internal *)rng->drbg, &rng->reseedCtr, NULL, 0,
                                 add, addSz);
    }
#endif
#ifdef WOLFSSL_DRBG_SHA512
    if ((rng->drbgType == WC_DRBG_SHA512) && (rng->drbg512 != NULL)) {
        ret = Hash512_DRBG_Generate((DRBG_SHA512_internal *)rng->drbg512,
                                    &rng->reseedCtr, NULL, 0, add, addSz);
    }
#endif
#ifdef WOLFSSL_DRBG_CTR
    /* CTR_DRBG generate with no output: steps 2 and 6 alone. */
    if ((rng->drbgType == WC_DRBG_CTR) && (rng->drbgctr != NULL)) {
        ret = Ctr_DRBG_Generate((DRBG_CTR_internal *)rng->drbgctr,
                                &rng->reseedCtr, NULL, 0, add, addSz);
    }
#endif
#ifdef WC_RNG_DEBUG_STATS
    if (ret == 0)
        ++rng->_stats_stirs; /* counts uncredited stir-generates. */
#endif

    if (ret == WC_NO_ERR_TRACE(DRBG_NEED_RESEED))
        return NOT_READY_E;
    else if (ret > 0)
        return RNG_FAILURE_E;
    else
        return ret;
}

static WARN_UNUSED_RESULT int wc_RNG_DRBG_Stir_AddIn_local(WC_RNG* rng,
                                        const byte* seed, word32 seedSz,
                                        const byte *addIn, word32 addInSz)
{
    int ret;

    if (rng == NULL || seed == NULL)
        return BAD_FUNC_ARG;
    ret = DrbgInputCheck(seed, seedSz);
    if (ret == 0)
        ret = DrbgInputCheck(addIn, addInSz);
    if (ret != 0)
        return ret;

    if (rng->status != WC_DRBG_OK)
        return RNG_FAILURE_E;

    {
        int lock_ret = rng_lock_required_check(rng);
        if (lock_ret != 0)
            return lock_ret;
    }

    {
        ret = Hash_DRBG_StirGenerate(rng, seed, seedSz);
        if ((ret == 0) && (addIn != NULL) && (addInSz > 0)) {
            /* Second chunk as its own specified generate: additional
             * input is per-call, and chunking beats concatenation
             * scratch. */
            ret = Hash_DRBG_StirGenerate(rng, addIn, addInSz);
        }
        return ret;
    }
}

int wc_RNG_DRBG_Stir_AddIn(WC_RNG* rng, const byte* seed, word32 seedSz,
                           const byte *addIn, word32 addInSz)
{
    int ret;

    if (rng == NULL)
        return BAD_FUNC_ARG;
    ret = RngAutoLockEnter(rng);
    if (ret != 0)
        return ret;
    ret = wc_RNG_DRBG_Stir_AddIn_local(rng, seed, seedSz, addIn, addInSz);
    RngAutoLockExit(rng);
    return ret;
}

int wc_RNG_DRBG_Stir(WC_RNG* rng, const byte* seed, word32 seedSz)
{
    return wc_RNG_DRBG_Stir_AddIn(rng, seed, seedSz, NULL, 0);
}

/* SP800-90B 4.4 health tests run over conditioned seed material, which makes
 * them the developer-defined additional tests 4.3 Req 1c allows: 4.2 puts the
 * noise source's own tests in that source, not here.  A seed shorter than the
 * 512 byte window is one window of its own length, with the cutoff for that
 * length. */

/* SP800-90B 4.4.1 - Repetition Count Test
 * Detects if the noise source becomes "stuck" producing repeated output.
 *
 * C = 1 + ceil(-log2(alpha) / H)
 * For alpha = 2^-30 (false positive probability) and H = 1 (min entropy):
 * C = 1 + ceil(30 / 1) = 31
 *
 * H = 1 bit per byte is a deliberate floor, recorded in the Security Policy:
 * the seed source is a build choice and the module is not told the assessed
 * rate of the one in use, so it assumes the weakest. */
#ifndef WC_RNG_SEED_RCT_CUTOFF
    #define WC_RNG_SEED_RCT_CUTOFF 31
#endif
/* The run starts at 1, so a cutoff below 2 fails every seed. */
#if WC_RNG_SEED_RCT_CUTOFF < 2
    #error WC_RNG_SEED_RCT_CUTOFF must be at least 2
#endif

/* SP800-90B 4.4.2 - Adaptive Proportion Test
 * Monitors if a particular sample value appears too frequently within a
 * window of samples, indicating loss of entropy.
 *
 * Window size W = 512 for non-binary alphabet (byte values 0-255)
 * C = 1 + CRITBINOM(W, 2^(-H), 1-alpha)
 * For alpha = 2^-30 and H = 1, W = 512:
 * C = 1 + CRITBINOM(512, 0.5, 1-2^-30) = 325
 */
#ifndef WC_RNG_SEED_APT_WINDOW
    #define WC_RNG_SEED_APT_WINDOW 512
#endif
#if WC_RNG_SEED_APT_WINDOW < 1
    #error WC_RNG_SEED_APT_WINDOW must be at least 1
#endif
/* Per-window counts (votes, matches) stay below 2^31, which the
 * constant-time helpers in wc_RNG_TestSeed() rely on. */
#if WC_RNG_SEED_APT_WINDOW > 0x7fffffff
    #error WC_RNG_SEED_APT_WINDOW must be below 2^31
#endif
#ifndef WC_RNG_SEED_APT_CUTOFF
    /* No caller-supplied cutoff: take one per window size from the table. */
    #define WC_RNG_SEED_APT_CUTOFF_PER_WINDOW
    /* The published W = 512 value, kept for readers and for tests. */
    #define WC_RNG_SEED_APT_CUTOFF 325
#endif
/* Only the tables cap the window; a caller-supplied cutoff has no such
 * limit, so this bound belongs to the table build alone. */
#if defined(WC_RNG_SEED_APT_CUTOFF_PER_WINDOW) && (WC_RNG_SEED_APT_WINDOW > 512)
    #error WC_RNG_SEED_APT_WINDOW must be 1 to 512 unless WC_RNG_SEED_APT_CUTOFF is set
#endif
/* A caller-supplied cutoff above the window can never be reached at any seed
 * size, so it is refused here.  A cutoff the window allows but a given seed
 * does not is not a build-time property: the window is min(seedSz, WINDOW) and
 * seedSz is the caller's, so that case is left to the runtime skip below. */
#ifndef WC_RNG_SEED_APT_CUTOFF_PER_WINDOW
    #if WC_RNG_SEED_APT_CUTOFF < 2
        #error WC_RNG_SEED_APT_CUTOFF must be at least 2
    #endif
    #if WC_RNG_SEED_APT_CUTOFF > WC_RNG_SEED_APT_WINDOW
        #error WC_RNG_SEED_APT_CUTOFF exceeds the window and can never fire
    #endif
#endif

#ifdef WC_RNG_SEED_APT_CUTOFF_PER_WINDOW
/* C for every window size, not only 512: a seed shorter than the window is one
 * window of its own length, and 325 can never be reached in 132 or 196 bytes.
 * 1 + CRITBINOM(W, 2^-H, 1 - alpha), H = 1, alpha = 2^-30, W = 1..512, held as
 * the exact distance above W / 2 so a byte covers every window. */
static const byte aptCutoffDelta[512] = {
      2,   2,   3,   3,   4,   4,   5,   5,   6,   6,   7,   7,   8,   8,   9,   9,
     10,  10,  11,  11,  12,  12,  13,  13,  14,  14,  15,  15,  16,  15,  16,  16,
     17,  17,  18,  17,  18,  18,  19,  18,  19,  19,  20,  19,  20,  20,  21,  20,
     21,  21,  22,  21,  22,  22,  22,  22,  23,  23,  23,  23,  24,  23,  24,  24,
     25,  24,  25,  25,  25,  25,  26,  25,  26,  26,  26,  26,  27,  26,  27,  27,
     28,  27,  28,  28,  28,  28,  29,  28,  29,  29,  29,  29,  30,  29,  30,  29,
     30,  30,  30,  30,  31,  30,  31,  31,  31,  31,  32,  31,  32,  32,  32,  32,
     33,  32,  33,  33,  33,  33,  33,  33,  34,  33,  34,  34,  34,  34,  35,  34,
     35,  34,  35,  35,  35,  35,  36,  35,  36,  36,  36,  36,  36,  36,  37,  36,
     37,  37,  37,  37,  37,  37,  38,  37,  38,  38,  38,  38,  38,  38,  39,  38,
     39,  39,  39,  39,  39,  39,  40,  39,  40,  39,  40,  40,  40,  40,  41,  40,
     41,  40,  41,  41,  41,  41,  41,  41,  42,  41,  42,  42,  42,  42,  42,  42,
     43,  42,  43,  42,  43,  43,  43,  43,  43,  43,  44,  43,  44,  43,  44,  44,
     44,  44,  45,  44,  45,  44,  45,  45,  45,  45,  45,  45,  46,  45,  46,  45,
     46,  46,  46,  46,  46,  46,  47,  46,  47,  46,  47,  47,  47,  47,  47,  47,
     48,  47,  48,  47,  48,  48,  48,  48,  48,  48,  49,  48,  49,  48,  49,  49,
     49,  49,  49,  49,  49,  49,  50,  49,  50,  49,  50,  50,  50,  50,  50,  50,
     51,  50,  51,  50,  51,  51,  51,  51,  51,  51,  52,  51,  52,  51,  52,  51,
     52,  52,  52,  52,  52,  52,  53,  52,  53,  52,  53,  53,  53,  53,  53,  53,
     53,  53,  54,  53,  54,  53,  54,  54,  54,  54,  54,  54,  54,  54,  55,  54,
     55,  54,  55,  55,  55,  55,  55,  55,  56,  55,  56,  55,  56,  55,  56,  56,
     56,  56,  56,  56,  57,  56,  57,  56,  57,  56,  57,  57,  57,  57,  57,  57,
     57,  57,  58,  57,  58,  57,  58,  58,  58,  58,  58,  58,  58,  58,  59,  58,
     59,  58,  59,  58,  59,  59,  59,  59,  59,  59,  60,  59,  60,  59,  60,  59,
     60,  60,  60,  60,  60,  60,  60,  60,  61,  60,  61,  60,  61,  60,  61,  61,
     61,  61,  61,  61,  62,  61,  62,  61,  62,  61,  62,  62,  62,  62,  62,  62,
     62,  62,  63,  62,  63,  62,  63,  62,  63,  63,  63,  63,  63,  63,  63,  63,
     64,  63,  64,  63,  64,  63,  64,  64,  64,  64,  64,  64,  64,  64,  65,  64,
     65,  64,  65,  64,  65,  65,  65,  65,  65,  65,  65,  65,  66,  65,  66,  65,
     66,  65,  66,  66,  66,  66,  66,  66,  66,  66,  67,  66,  67,  66,  67,  66,
     67,  67,  67,  67,  67,  67,  67,  67,  68,  67,  68,  67,  68,  67,  68,  68,
     68,  68,  68,  68,  68,  68,  68,  68,  69,  68,  69,  68,  69,  68,  69,  69
};
    #define WC_RNG_SEED_APT_CUTOFF_FOR(w) \
        (((word32)(w) / 2) + (word32)aptCutoffDelta[(w) - 1])

/* Cutoff for the all-values test below, at alpha/256 so that scanning the
 * whole alphabet keeps the same 2^-30 budget per window.  Same W / 2 delta
 * form as the table above.
 * 1 + CRITBINOM(W, 2^-H, 1 - alpha/256), H = 1, alpha = 2^-30, W = 1..512. */
static const byte aptAllCutoffDelta[512] = {
      2,   2,   3,   3,   4,   4,   5,   5,   6,   6,   7,   7,   8,   8,   9,   9,
     10,  10,  11,  11,  12,  12,  13,  13,  14,  14,  15,  15,  16,  16,  17,  17,
     18,  18,  19,  19,  20,  19,  20,  20,  21,  21,  22,  21,  22,  22,  23,  23,
     23,  23,  24,  24,  24,  24,  25,  25,  25,  25,  26,  26,  26,  26,  27,  27,
     27,  27,  28,  28,  28,  28,  29,  28,  29,  29,  30,  29,  30,  30,  30,  30,
     31,  30,  31,  31,  32,  31,  32,  32,  32,  32,  33,  32,  33,  33,  33,  33,
     34,  34,  34,  34,  35,  34,  35,  35,  35,  35,  36,  35,  36,  36,  36,  36,
     37,  36,  37,  37,  37,  37,  38,  37,  38,  38,  38,  38,  39,  38,  39,  39,
     39,  39,  40,  39,  40,  39,  40,  40,  40,  40,  41,  40,  41,  41,  41,  41,
     42,  41,  42,  42,  42,  42,  42,  42,  43,  42,  43,  43,  43,  43,  44,  43,
     44,  44,  44,  44,  44,  44,  45,  44,  45,  45,  45,  45,  46,  45,  46,  45,
     46,  46,  46,  46,  47,  46,  47,  46,  47,  47,  47,  47,  48,  47,  48,  47,
     48,  48,  48,  48,  49,  48,  49,  48,  49,  49,  49,  49,  50,  49,  50,  49,
     50,  50,  50,  50,  51,  50,  51,  50,  51,  51,  51,  51,  52,  51,  52,  51,
     52,  52,  52,  52,  52,  52,  53,  52,  53,  53,  53,  53,  53,  53,  54,  53,
     54,  53,  54,  54,  54,  54,  54,  54,  55,  54,  55,  55,  55,  55,  55,  55,
     56,  55,  56,  55,  56,  56,  56,  56,  56,  56,  57,  56,  57,  56,  57,  57,
     57,  57,  58,  57,  58,  57,  58,  58,  58,  58,  58,  58,  59,  58,  59,  58,
     59,  59,  59,  59,  59,  59,  60,  59,  60,  59,  60,  60,  60,  60,  60,  60,
     61,  60,  61,  60,  61,  61,  61,  61,  61,  61,  62,  61,  62,  61,  62,  62,
     62,  62,  62,  62,  63,  62,  63,  62,  63,  63,  63,  63,  63,  63,  63,  63,
     64,  63,  64,  63,  64,  64,  64,  64,  64,  64,  65,  64,  65,  64,  65,  65,
     65,  65,  65,  65,  66,  65,  66,  65,  66,  65,  66,  66,  66,  66,  66,  66,
     67,  66,  67,  66,  67,  67,  67,  67,  67,  67,  68,  67,  68,  67,  68,  67,
     68,  68,  68,  68,  68,  68,  69,  68,  69,  68,  69,  69,  69,  69,  69,  69,
     69,  69,  70,  69,  70,  69,  70,  70,  70,  70,  70,  70,  70,  70,  71,  70,
     71,  70,  71,  71,  71,  71,  71,  71,  71,  71,  72,  71,  72,  71,  72,  72,
     72,  72,  72,  72,  72,  72,  73,  72,  73,  72,  73,  73,  73,  73,  73,  73,
     73,  73,  74,  73,  74,  73,  74,  74,  74,  74,  74,  74,  74,  74,  75,  74,
     75,  74,  75,  75,  75,  75,  75,  75,  75,  75,  76,  75,  76,  75,  76,  75,
     76,  76,  76,  76,  76,  76,  77,  76,  77,  76,  77,  76,  77,  77,  77,  77,
     77,  77,  77,  77,  78,  77,  78,  77,  78,  77,  78,  78,  78,  78,  78,  78
};
    #define WC_RNG_SEED_APT_ALL_CUTOFF_FOR(w) \
        (((word32)(w) / 2) + (word32)aptAllCutoffDelta[(w) - 1])
#else
    /* A caller-supplied cutoff is a threshold, so it serves both tests; the
     * all-values scan still runs only where its majority precondition holds. */
    #define WC_RNG_SEED_APT_CUTOFF_FOR(w) ((word32)WC_RNG_SEED_APT_CUTOFF)
    #define WC_RNG_SEED_APT_ALL_CUTOFF_FOR(w) ((word32)WC_RNG_SEED_APT_CUTOFF)
#endif

/* Constant-time helpers for the seed health tests.  Writing (a == b) as an
 * integer is not enough on a target with no conditional select: there Clang
 * lowers it, or a mask select built from it, to a compare-and-branch, leaking
 * where seed bytes repeat.  On those targets RNG_SEED_HIDE() is ctHide32():
 * inputs are hidden so the compiler cannot prove that a formula equals a
 * comparison (each is exact only for values below 2^31), and results are
 * hidden so a mask built from them stays arithmetic.  Targets with a
 * conditional select (cmov, csel, IT blocks, movz) keep it branch-free without
 * the barriers, which cost speed by blocking vectorization. */
#if !defined(WC_RNG_SEED_CT_BARRIER) && \
    ((defined(__thumb__) && !defined(__thumb2__)) || \
     (defined(__riscv) && !defined(__riscv_zicond)) || \
     defined(__MSP430__) || defined(__AVR__))
    #define WC_RNG_SEED_CT_BARRIER
#endif
#ifdef WC_RNG_SEED_CT_BARRIER
#define RNG_SEED_HIDE(v) ctHide32(v)

/* 1 when v is zero, else 0; v must be below 2^31. */
static WC_INLINE word32 RngSeedCtIsZero(word32 v)
{
    return ctHide32((ctHide32(v) - 1U) >> 31);
}

/* 1 when a == b, else 0. */
static WC_INLINE word32 RngSeedCtEq(byte a, byte b)
{
    return RngSeedCtIsZero((word32)a ^ (word32)b);
}

/* 1 when b equals the byte value held in h, else 0.  h must already have
 * passed through RNG_SEED_HIDE(): with h opaque, (b ^ h) has no known range,
 * so the compiler cannot prove the formula is a comparison.  That makes one
 * barrier per reference value enough, and the loops that use this can be
 * vectorized. */
static WC_INLINE word32 RngSeedCtEqHidden(byte b, word32 h)
{
    return (((word32)b ^ h) - 1U) >> 31;
}

/* 1 when a >= b, else 0, for any word32 a and b: the result is the inverse
 * of the borrow out of a - b.  Full range because the cutoffs compared
 * against are configurable with no upper bound. */
static WC_INLINE word32 RngSeedCtGTE(word32 a, word32 b)
{
    word32 h = ctHide32(a);
    word32 borrow = ((~h & b) | (~(h ^ b) & (h - b))) >> 31;
    return ctHide32(borrow ^ 1U);
}
#else
/* With a conditional select available, plain comparisons compile to
 * cmov/csel/IT/movz and stay branch-free; the bit tricks above are slower. */
#define RNG_SEED_HIDE(v) (v)
#define RngSeedCtIsZero(v)         ((word32)((v) == 0U))
#define RngSeedCtEq(a, b)          ((word32)((a) == (b)))
#define RngSeedCtEqHidden(b, h)    ((word32)((word32)(b) == (h)))
#define RngSeedCtGTE(a, b)         ((word32)((a) >= (b)))
#endif

int wc_RNG_TestSeed(const byte* seed, word32 seedSz)
{
    int ret = 0;

    word32 i;
    int rctFailed = 0;
    int aptFailed = 0;

    if (seed == NULL || seedSz < SEED_BLOCK_SZ ||
        seedSz > WC_DRBG_MAX_INPUT_SZ) {
        return BAD_FUNC_ARG;
    }

    /* SP800-90B 4.4.1 - Repetition Count Test (RCT)
     * Check for consecutive identical bytes that would indicate a stuck
     * entropy source. Fail if we see WC_RNG_SEED_RCT_CUTOFF or more
     * consecutive identical values.
     *
     * Constant-time implementation: always process full seed, accumulate
     * failure status without early exit to prevent timing side-channels.
     */
    {
        word32 repCount = 1;
        byte prevByte = seed[0];

        for (i = 1; i < seedSz; i++) {
            /* All ones on a repeat, zero otherwise. */
            word32 mask = 0U - RngSeedCtEq(seed[i], prevByte);
            /* If match, increment count, if not, reset to 1 */
            repCount = ((repCount + 1U) & mask) | (1U & ~mask);
            /* A repeat leaves prevByte unchanged, so always take the byte. */
            prevByte = seed[i];
            /* Accumulate failure flag - once set, stays set.  repCount
             * cannot exceed seedSz, a word32, so a wider cutoff is never
             * reached and must not be truncated into a reachable one. */
#if WC_RNG_SEED_RCT_CUTOFF <= 0xffffffffU
            rctFailed |= (int)RngSeedCtGTE(repCount,
                                           (word32)WC_RNG_SEED_RCT_CUTOFF);
#endif
        }
        ForceZero(&prevByte, sizeof(prevByte));
    }

    /* SP800-90B 4.4.2 Adaptive Proportion Test: the first byte of each window
     * is the reference value, and a window fails when matches reach the cutoff
     * for that window size.  Windows do not overlap except the last, which
     * slides back to full length and so re-judges the bytes it covers; that
     * only adds windows, so it can raise the false alarm rate but never mask a
     * failure.  A frequent value that is not the reference is left to the
     * all-values test below. */
    {
        word32 start;
        word32 window = min(seedSz, (word32)WC_RNG_SEED_APT_WINDOW);
        word32 cutoff = WC_RNG_SEED_APT_CUTOFF_FOR(window);

        /* A cutoff above the window can never be reached (IG D.K Res 16); that
         * is every window under 30 bytes at alpha 2^-30, and such a seed gets
         * no APT and rests on the RCT above. */
        if (cutoff <= window) {
            /* Constant time: every window is scanned in full, no early exit. */
            for (start = 0; start < seedSz; start += window) {
                word32 matches = 1;
                word32 refByte;

                /* A trailing piece shorter than the window slides back to a
                 * full window instead of forming a short one. */
                if ((seedSz - start) < window)
                    start = seedSz - window;

                refByte = RNG_SEED_HIDE((word32)seed[start]);
                for (i = 1; i < window; i++) {
                    matches += RngSeedCtEqHidden(seed[start + i], refByte);
                }

                aptFailed |= (int)RngSeedCtGTE(matches, cutoff);
                ForceZero(&refByte, sizeof(refByte));
            }
        }
    }

    /* Additional developer-defined test (SP800-90B 4.3 Req 1c): 4.4.2 watches
     * only the window's first byte, this watches whichever value is the
     * window's majority, wherever it falls.  Its cutoff uses alpha/256 for the
     * alphabet, so it catches a near-majority (334 of 512) and not bias in
     * general, and it needs a 38 byte window before it can fire at all. */
    {
        word32 start;
        word32 window = min(seedSz, (word32)WC_RNG_SEED_APT_WINDOW);
        word32 cutoff = WC_RNG_SEED_APT_ALL_CUTOFF_FOR(window);

        if ((cutoff <= window) && (cutoff > (window / 2))) {
            for (start = 0; start < seedSz; start += window) {
                byte cand = 0;
                word32 hCand;
                word32 votes = 0;
                word32 count = 0;

                if ((seedSz - start) < window)
                    start = seedSz - window;

                /* A count above half the window makes that value the window's
                 * majority, which this vote finds without a histogram. */
                for (i = 0; i < window; i++) {
                    /* 1 when there is no candidate yet, so this byte is
                     * taken, and taking it is itself a match.  Comparing
                     * against the old candidate lets both run in parallel
                     * rather than chaining the compare after the select. */
                    word32 take = RngSeedCtIsZero(votes);
                    word32 same = take | RngSeedCtEq(seed[start + i], cand);
                    word32 takeMask = 0U - take;

                    cand = (byte)(((word32)seed[start + i] & takeMask) |
                                  ((word32)cand & ~takeMask));
                    /* A match adds a vote, a mismatch takes one away. */
                    votes = votes + (same << 1) - 1U;
                }

                hCand = RNG_SEED_HIDE((word32)cand);
                for (i = 0; i < window; i++) {
                    count += RngSeedCtEqHidden(seed[start + i], hCand);
                }

                aptFailed |= (int)RngSeedCtGTE(count, cutoff);
                ForceZero(&cand, sizeof(cand));
                ForceZero(&hCand, sizeof(hCand));
            }
        }
    }

    /* Set return code based on accumulated failure flags */
    if (rctFailed) {
        ret = ENTROPY_RT_E;
    }
    else if (aptFailed) {
        ret = ENTROPY_APT_E;
    }

    return ret;
}
#else /* !HAVE_HASHDRBG */
    /* no Hash DRBG, so no lock for the backends to hold */
    #define RngAutoLockEnter(rng) 0
    #define RngAutoLockExit(rng)  WC_DO_NOTHING
#endif /* HAVE_HASHDRBG */
/* End NIST DRBG Code */

/* Preserve transient codes (for caller retry loops) and permanent SP800-90B
 * codes (4.3 req 2; avoids flattening latched failure into RNG_FAILURE_E).
 * Other errors map to DRBG_FAILURE (Hash_DRBG only). */
#if defined(HAVE_HASHDRBG) && !defined(CUSTOM_RAND_GENERATE_BLOCK)
static int ReseedSourceFailure(int ret)
{
    if (WC_RNG_ERR_IS_TRANSIENT(ret) ||
        (ret == WC_NO_ERR_TRACE(ENTROPY_RT_PERMANENT_E)) ||
        (ret == WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E)))
    {
        return ret;
    }
    return DRBG_FAILURE;
}
#endif

#if defined(WC_RNG_HAVE_LOCK) || defined(WC_RNG_HAVE_POOL) || \
    defined(WC_RNG_HAVE_NEXT_SEED)

/* The WC_RNG members excluded from RngInitWipe()'s zeroization: the atomic
 * words, which can have lease-free concurrent observers (pool collectors,
 * blind stir depositors, aperture accessors, lock contenders) and so are
 * never XMEMSET().  Each is instead atomically (re)initialized: the
 * fixed-initial-value words by RngInitWipe() itself, and the
 * _INIT_-flag-contingent words (.lock, .RBGC_refcount) by _InitRng()
 * immediately after the wipe.  No ordering assumption is made on the
 * offsets -- the wipe loop selects each next span by scanning -- and the
 * spans need only be non-overlapping. */
static const struct {
    size_t offset;
    size_t size;
} wc_rng_wipe_skips[] = {
#ifdef WC_RNG_HAVE_LOCK
    { WC_OFFSETOF(WC_RNG, lock),
      WC_SIZEOFMEMBER(WC_RNG, lock) },
  #ifdef WC_RNG_HAVE_RBGC
    { WC_OFFSETOF(WC_RNG, RBGC_refcount),
      WC_SIZEOFMEMBER(WC_RNG, RBGC_refcount) },
  #endif
#endif
#ifdef WC_RNG_HAVE_POOL
    { WC_OFFSETOF(WC_RNG, poolHead),
      WC_SIZEOFMEMBER(WC_RNG, poolHead) },
    { WC_OFFSETOF(WC_RNG, poolTail),
      WC_SIZEOFMEMBER(WC_RNG, poolTail) },
#endif
#ifdef WC_RNG_HAVE_NEXT_SEED
    { WC_OFFSETOF(WC_RNG, nextStirLen),
      WC_SIZEOFMEMBER(WC_RNG, nextStirLen) },
  #ifdef HAVE_HASHDRBG
    { WC_OFFSETOF(WC_RNG, nextSeedLen),
      WC_SIZEOFMEMBER(WC_RNG, nextSeedLen) },
  #endif
#endif
};

/* _InitRng()'s zeroization of the target object: wipe everything except the
 * atomic words in wc_rng_wipe_skips[], then atomically store the
 * fixed-initial-value words.  Stores, not wolfSSL_Atomic_*_Init(): the
 * excluded words are excluded precisely because lease-free observers can
 * race the constructor, and an atomic store is observer-safe where an
 * atomic init is not.  In particular the pool aperture word never carries a
 * ring-bearing value across the transition: a reinstantiation arrives with
 * it TORNDOWN, which refuses rings throughout the wipe, until the UNALLOC
 * store below reopens allocation.  (UNALLOC is the all-zeros word, so a
 * memset would in fact land on the right value -- the exclusion stands on
 * observer atomicity, not on the value.)
 * The flag-contingent words (.lock, .RBGC_refcount) are the caller's to
 * initialize -- or, under the _PRESERVE_ flags, to leave exactly as
 * found. */
static void RngInitWipe(WC_RNG* rng)
{
    size_t cursor = 0;

    /* mark the apertures unusable unless+until initialization succeeds. */
#ifdef WC_RNG_HAVE_POOL
    WOLFSSL_ATOMIC_STORE(rng->poolHead, WC_RNG_POOL_STATE_TORNDOWN);
    WOLFSSL_ATOMIC_STORE(rng->poolTail, WC_RNG_POOL_PACK(0, 0));
#endif
#ifdef WC_RNG_HAVE_NEXT_SEED
    WOLFSSL_ATOMIC_STORE(rng->nextStirLen, WC_DRBG_NEXT_SEED_TORNDOWN);
  #ifdef HAVE_HASHDRBG
    WOLFSSL_ATOMIC_STORE(rng->nextSeedLen, WC_DRBG_NEXT_SEED_TORNDOWN);
  #endif
#endif

    for (;;) {
        size_t next = sizeof(*rng);
        int idx = -1;
        int i;
        for (i = 0;
             i < (int)(sizeof(wc_rng_wipe_skips) /
                       sizeof(wc_rng_wipe_skips[0]));
             i++)
        {
            if ((wc_rng_wipe_skips[i].offset >= cursor) &&
                (wc_rng_wipe_skips[i].offset < next))
            {
                next = wc_rng_wipe_skips[i].offset;
                idx = i;
            }
        }
        if (next > cursor)
            XMEMSET((byte *)rng + cursor, 0, next - cursor);
        if (idx < 0)
            break;
        cursor = wc_rng_wipe_skips[idx].offset + wc_rng_wipe_skips[idx].size;
    }

}

#else /* no excluded members: the degenerate whole-object wipe */

#define RngInitWipe(rng) XMEMSET((rng), 0, sizeof(*(rng)))

#endif

/* Semantics of "flags":
 *
 * Security attributes are fixed at instantiation and caller-declared -- the
 * constructor never reads the target object.  _LOCK_REQUIRED sets the sticky
 * WC_RNG_LOCK_REQUIRED latch bit at birth, so there is no reachable state in
 * which the instance serves without its lock policy.  _LOCK_INITIALLY sets
 * WC_RNG_LOCK_HELD at birth: the caller is the lease holder from the first
 * instruction -- the flag for constructing into a held lease (a lease-holding
 * reinitialization keeps the instance invariantly locked across the reinit), to
 * be released by wc_RNG_lock_put() as usual.  _USE_FULL_MUTEX layers a blocking
 * wolfSSL_Mutex outermost around wc_RNG_lock_get() and wc_RNG_lock_put*() --
 * for user-mode sharing of one instance among threads, where spinning on the
 * CAS would be wrong; contending getters sleep in wc_LockMutex().  The inner
 * latch (and every other wc_RNG_lock_*() operation) is unchanged.
 * NOT_COMPILED_IN unless WC_RNG_HAVE_LOCK_FULL_MUTEX; composes with
 * _LOCK_INITIALLY (born held at both layers).  wc_FreeRng() releases (if the
 * latch is held) and frees the mutex.
 */
static WARN_UNUSED_RESULT int _InitRng(WC_RNG* rng,
                    const byte* nonce, word32 nonceSz,
                    const byte *perso, word32 persoSz,
                    const byte* userSeed, word32 userSeedSz,
                    void* heap, int devId, WC_RNG* seedRng, word32 flags)
{
    int ret = 0;
#if defined(HAVE_HASHDRBG) && !defined(CUSTOM_RAND_GENERATE_BLOCK)
#if !defined(HAVE_FIPS) && defined(WOLFSSL_RNG_USE_FULL_SEED)
    word32 seedSz = SEED_SZ;
#else
    word32 seedSz = SEED_SZ + SEED_BLOCK_SZ;
#endif
    WC_DECLARE_VAR(seed, byte, MAX_SEED_SZ, rng->heap);
    int drbg_instantiated = 0;
#ifdef WOLFSSL_SMALL_STACK_CACHE
    int drbg_scratch_instantiated = 0;
#endif
#endif

    /* seed-related parameters are consumed only in the seed-acquisition arm;
     * cast for configurations that compile that arm out: */
    (void)seedRng;

    if (rng == NULL)
        return BAD_FUNC_ARG;
    ret = DrbgInputCheck(userSeed, userSeedSz);
    if (ret == 0)
        ret = DrbgInputCheck(nonce, nonceSz);
    if (ret == 0)
        ret = DrbgInputCheck(perso, persoSz);
    if (ret != 0)
        return ret;
    if ((userSeedSz > 0) && (seedRng != NULL))
        return BAD_FUNC_ARG;

    {
        /* At most one DRBG flavor may be requested. */
        word32 flavors = flags & (WC_RNG_INIT_FLAG_DRBG_SHA256 |
                                  WC_RNG_INIT_FLAG_DRBG_SHA512 |
                                  WC_RNG_INIT_FLAG_DRBG_CTR);
        if ((flavors & (flavors - 1U)) != 0)
            return BAD_FUNC_ARG;
    }
#ifdef NO_SHA256
    if (flags & WC_RNG_INIT_FLAG_DRBG_SHA256)
        return NOT_COMPILED_IN;
#endif
#ifndef WOLFSSL_DRBG_SHA512
    if (flags & WC_RNG_INIT_FLAG_DRBG_SHA512)
        return NOT_COMPILED_IN;
#endif
#ifndef WOLFSSL_DRBG_CTR
    if (flags & WC_RNG_INIT_FLAG_DRBG_CTR)
        return NOT_COMPILED_IN;
#endif

#ifdef HAVE_HASHDRBG
    if (! (flags & (WC_RNG_INIT_FLAG_DRBG_SHA256 |
                    WC_RNG_INIT_FLAG_DRBG_SHA512 |
                    WC_RNG_INIT_FLAG_DRBG_CTR)))
    {
        word32 flavor_flag;
        ret = getDrbgFlavorFlag(&flavor_flag);
        if (ret < 0)
            return ret;
        flags |= flavor_flag;
    }
#else
    if (flags & (WC_RNG_INIT_FLAG_DRBG_SHA256 |
                 WC_RNG_INIT_FLAG_DRBG_SHA512 |
                 WC_RNG_INIT_FLAG_DRBG_CTR))
    {
        return NOT_COMPILED_IN;
    }
#endif

#ifdef WC_RNG_HAVE_RBGC
  #ifdef WC_RNG_HAVE_GLOBAL_FALLBACK_RNG
    /* The global fallback RBGC seed source is forbidden as a parent, otherwise
     * the wc_RNG_global_fallback_free() in wolfCrypt_Cleanup() might fail.  No
     * such limitation applies to its explicit use as a root in
     * wc_RNG_DRBG_ReseedRBGC() of course (that would rather defeat the
     * point). */
    if (seedRng == &global_fallback_rng)
        return BAD_FUNC_ARG;
  #endif

  #ifdef HAVE_FIPS
    /* For FIPS, arrange to persist RBGC lineage, which requires locking on the
     * parent.  FIPS also forces on WC_RNG_RBGC_STRATUM_IMMUTABLE, so this is a
     * coherent picture -- persisted parentage, with immutable strata. */
    if (seedRng != NULL) {
    #ifndef WC_RNG_HAVE_LOCK
        return NOT_COMPILED_IN;
    #else
        if (! (WOLFSSL_ATOMIC_LOAD(seedRng->lock) & WC_RNG_LOCK_REQUIRED))
            return WRONG_TYPE_OBJECT_E;
        if (seedRng->flags & WC_RNG_FLAG_NO_RBGC_PARENT)
            return WRONG_TYPE_OBJECT_E;
    #endif
    }
  #endif

    if ((flags & WC_RNG_INIT_FLAG_NO_PRIMARY_SEED) &&
        (seedRng == NULL) && (userSeedSz == 0))
    {
        return MISSING_RNG_E;
    }
#else
    if (seedRng != NULL)
        return NOT_COMPILED_IN;
    if (flags & WC_RNG_INIT_FLAG_NO_PRIMARY_SEED)
        return NOT_COMPILED_IN;
#endif

    if ((flags & WC_RNG_INIT_FLAG_TEST_USER_SEED) && (userSeedSz == 0))
        return BAD_FUNC_ARG;

#ifdef HAVE_HASHDRBG
    /* Backstop only: the strength floors on user seed material are the public
     * entry points' (UserSeedSzFloor()), so that the library-internal
     * wc_InitRngFixedSeed() is bound by nothing but its own guard.  Under
     * WC_RNG_INIT_FLAG_TEST_USER_SEED the first SEED_BLOCK_SZ bytes are the
     * health-test block, not DRBG input, so a seed of one block or less would
     * instantiate on nothing. */
    if ((userSeedSz > 0) && (userSeedSz <= SEED_BLOCK_SZ))
        return BAD_LENGTH_E;
#else
    (void)userSeed;
    (void)userSeedSz;
#endif

    if ((flags & WC_RNG_INIT_FLAG_USE_AUTO_LOCK) &&
        (flags & (WC_RNG_INIT_FLAG_NO_AUTO_LOCK |
                  WC_RNG_INIT_FLAG_LOCK_REQUIRED |
                  WC_RNG_INIT_FLAG_USE_FULL_MUTEX)))
    {
        return BAD_FUNC_ARG;
    }
#ifndef WC_RNG_HAVE_NEXT_SEED
    if (flags & WC_RNG_INIT_FLAG_UPGRADE_FROM_NEXT_SEED)
        return NOT_COMPILED_IN;
#endif
#ifndef WC_RNG_HAVE_LOCK
    if (flags & (WC_RNG_INIT_FLAG_LOCK_INITIALLY |
                 WC_RNG_INIT_FLAG_LOCK_REQUIRED |
                 WC_RNG_INIT_FLAG_PRESERVE_LOCK))
    {
        return NOT_COMPILED_IN;
    }
#endif
#ifndef WC_RNG_HAVE_LOCK_FULL_MUTEX
    if (flags & WC_RNG_INIT_FLAG_USE_FULL_MUTEX)
        return NOT_COMPILED_IN;
#endif
#ifndef WC_RNG_HAVE_AUTO_LOCK
    /* Refuse rather than return an instance the caller believes is locked.
     * Turning it off where there is none to turn off stays a no-op. */
    if (flags & WC_RNG_INIT_FLAG_USE_AUTO_LOCK)
        return NOT_COMPILED_IN;
#endif

#ifdef WC_RNG_HAVE_RBGC
    if (seedRng != NULL) {
        if (seedRng->RBGCStratum >= WC_MAX_SINT_OF(int))
            return SEQ_OVERFLOW_E;
        else if (seedRng->RBGCStratum == WC_RNG_RBGC_USER_SEED_STRATUM - 1)
            return SEQ_OVERFLOW_E;
    }
#endif

#ifdef WC_RNG_HAVE_LOCK
    if (flags & WC_RNG_INIT_FLAG_PRESERVE_LOCK) {
        WC_ATOMIC_UINT_ARG cur_lock = WOLFSSL_ATOMIC_LOAD(rng->lock);
        if (flags & WC_RNG_INIT_FLAG_LOCK_INITIALLY)
            return BAD_FUNC_ARG;
        /* The mutex would be born unlocked under a preserved _HELD, so the
         * holder's release would unlock a mutex it never took. */
        if (flags & WC_RNG_INIT_FLAG_USE_FULL_MUTEX)
            return BAD_FUNC_ARG;
        if ((flags & WC_RNG_INIT_FLAG_LOCK_REQUIRED) &&
            (! (cur_lock & WC_RNG_LOCK_HELD)))
        {
            return OBJECT_NOT_LOCKED_E;
        }
        /* when preserving the lock across a reinit, the requirement bits need
         * to be self-consistent: */
        if ((cur_lock & WC_RNG_LOCK_REQUIRED) &&
            (! (flags & WC_RNG_INIT_FLAG_LOCK_REQUIRED)))
        {
            return UNEXPECTED_STATE_E;
        }
        if ((flags & WC_RNG_INIT_FLAG_LOCK_REQUIRED) &&
            (! (cur_lock & WC_RNG_LOCK_REQUIRED)))
        {
            return UNEXPECTED_STATE_E;
        }

        /* state invalidation may be inherited from the previous lock, but needs
         * to be cleared unconditionally for the new RNG.  Clear rng->status
         * before clearing the lock bits, for seamless unusability of the RNG
         * unless+until successfully initialized. */
        if (cur_lock & (WC_RNG_LOCK_ENTROPY_INVALIDATED |
                        WC_RNG_LOCK_ENTROPY_RECOVERING |
                        WC_RNG_LOCK_ORPHANED))
        {
            int cas_ret;
            rng->status = WC_DRBG_NOT_INIT;
            /* _ORPHANED clears here too: this reinit under the preserved
             * hold is the adoption of an orphaned lease. */
            WC_CAS_WITH_RETRY_BEGIN(&rng->lock, cur_lock, cas_ret) {
                WC_CAS_WITH_RETRY_LOOP_FOREVER(
                    wolfSSL_Atomic_Uint_CompareExchange, &rng->lock, cur_lock,
                    cur_lock & ~(WC_RNG_LOCK_ENTROPY_INVALIDATED |
                                 WC_RNG_LOCK_ENTROPY_RECOVERING |
                                 WC_RNG_LOCK_ORPHANED),
                    cas_ret);
            } WC_CAS_WITH_RETRY_END;
            /* An aborted clear leaves the latch: with both bits still set,
             * no reseed can ever discharge them (Hash_DRBG_Reseed() refuses
             * with BUSY_E), so the reborn instance would be unrecoverable.
             * Nothing is mutated yet beyond the status, so refuse. */
            if (cas_ret != 0)
                return cas_ret;
        }
    }

#endif /* WC_RNG_HAVE_LOCK */

    RngInitWipe(rng);

#ifdef WC_RNG_HAVE_LOCK
    /* .lock is excluded from the wipe (see wc_rng_wipe_skips[]) and
     * (re)initializes per the _INIT_ flags: born held, born free, or
     * (_PRESERVE_LOCK) left exactly as found.  .RBGC_refcount, likewise
     * excluded and likewise preserved by _PRESERVE_LOCK, is handled below
     * with the other RBGC members. */
    if (flags & WC_RNG_INIT_FLAG_LOCK_INITIALLY) {
        word32 initial_flags =
            ((flags & WC_RNG_INIT_FLAG_LOCK_REQUIRED) ?
             WC_RNG_LOCK_REQUIRED : 0) |
            WC_RNG_LOCK_HELD;
      #ifdef WC_RNG_DEBUG_STATS
        rng->_stats_locks_taken = 1;
      #endif
        wolfSSL_Atomic_Uint_Init(&rng->lock, initial_flags);
    }
    else if (! (flags & WC_RNG_INIT_FLAG_PRESERVE_LOCK)) {
        wolfSSL_Atomic_Uint_Init(
            &rng->lock,
            (flags & WC_RNG_INIT_FLAG_LOCK_REQUIRED)
            ? WC_RNG_LOCK_REQUIRED
            : 0);
    }

#endif /* WC_RNG_HAVE_LOCK */

#ifdef WC_RNG_HAVE_RBGC
    if (userSeedSz > 0) {
        rng->RBGCStratum = WC_RNG_RBGC_USER_SEED_STRATUM;
    }
    else if (seedRng != NULL) {
        rng->RBGCStratum = seedRng->RBGCStratum + 1;
    }
    else {
        rng->RBGCStratum = 0;
    }
    #ifdef WC_RNG_HAVE_LOCK
    /* The refcount is live for exactly as long as the lock word is: a
     * reachable instance may have spawned children whose release decrements
     * it, so _PRESERVE_LOCK covers both arbitration words. */
    if (! (flags & WC_RNG_INIT_FLAG_PRESERVE_LOCK))
        wolfSSL_Atomic_Uint_Init(&rng->RBGC_refcount, 0);
    rng->RBGC_parent = NULL;
    #endif

    if (flags & WC_RNG_INIT_FLAG_NO_PRIMARY_SEED)
        rng->flags |= WC_RNG_FLAG_NO_PRIMARY_SEED;
#endif

    if (flags & WC_RNG_INIT_FLAG_FAIL_FAST)
        rng->flags |= WC_RNG_FLAG_FAIL_FAST;

    if (flags & WC_RNG_INIT_FLAG_KAT_SEED)
        rng->flags |= WC_RNG_FLAG_KAT_SEED;
#ifdef WOLFSSL_HEAP_TEST
    rng->heap = (void*)WOLFSSL_HEAP_TEST;
    (void)heap;
#else
    rng->heap = heap;
#endif

#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    /* note this assignment must precede the later seed operation. */
    rng->entropy_epoch = current_entropy_epoch();
#endif

#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
    rng->pid = getpid();
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) || defined(WOLF_CRYPTO_CB)
    rng->devId = devId;
    #if defined(WOLF_CRYPTO_CB)
        rng->seed.devId = devId;
    #endif
#else
    (void)devId;
#endif

#ifdef HAVE_HASHDRBG
    /* init the DBRG to known values */
#ifndef NO_SHA256
    rng->drbg = NULL;
    #ifdef WOLFSSL_SMALL_STACK_CACHE
    rng->drbg_scratch = NULL;
    #endif
#endif /* !NO_SHA256 */
#ifdef WOLFSSL_DRBG_SHA512
    rng->drbg512 = NULL;
    #ifdef WOLFSSL_SMALL_STACK_CACHE
    rng->drbg512_scratch = NULL;
    rng->health_check_scratch_512 = NULL;
    #endif
#endif /* WOLFSSL_DRBG_SHA512 */
#ifdef WOLFSSL_DRBG_CTR
    rng->drbgctr = NULL;
    #ifdef WOLFSSL_SMALL_STACK_CACHE
    rng->drbgctr_scratch = NULL;
    #endif
#endif /* WOLFSSL_DRBG_CTR */
#ifdef WOLFSSL_SMALL_STACK_CACHE
    #ifndef NO_SHA256
    rng->health_check_scratch = NULL;
    #endif /* !NO_SHA256 */
#endif /* WOLFSSL_SMALL_STACK_CACHE */
    rng->status = DRBG_NOT_INIT;

    /* Select DRBG type from the flavor flag, falling back to SHA-512. */
    #ifdef WOLFSSL_DRBG_CTR
    if (flags & WC_RNG_INIT_FLAG_DRBG_CTR) {
        rng->drbgType = WC_DRBG_CTR;
    }
    else
    #endif
    #ifdef WOLFSSL_DRBG_SHA512
    if ((flags & WC_RNG_INIT_FLAG_DRBG_SHA512) ||
        !(flags & WC_RNG_INIT_FLAG_DRBG_SHA256))
    {
        rng->drbgType = WC_DRBG_SHA512;
    }
    else
    #endif
    #ifndef NO_SHA256
    {
        rng->drbgType = WC_DRBG_SHA256;
    }
    #else /* NO_SHA256 */
    {
        return BAD_STATE_E; /* no DRBG available */
    }
    #endif /* NO_SHA256 */

#endif /* HAVE_HASHDRBG */

#if defined(HAVE_INTEL_RDSEED) || defined(HAVE_INTEL_RDRAND) || \
    defined(HAVE_AMD_RDSEED)
    /* init the intel RD seed and/or rand */
    wc_InitRng_IntelRD();
#endif

    /* configure async RNG source if available */
#ifdef WOLFSSL_ASYNC_CRYPT
    ret = wolfAsync_DevCtxInit(&rng->asyncDev, WOLFSSL_ASYNC_MARKER_RNG,
                                                        rng->heap, rng->devId);
    if (ret != 0) {
        rng->status = DRBG_FAILED;
        return ret;
    }
#endif

#ifdef HAVE_INTEL_RDRAND
    /* if CPU supports RDRAND, use it directly and bypass DRBG init */
    if (IS_INTEL_RDRAND(intel_flags)) {
        /* No DRBG, so nothing for caller-supplied seed material to feed:
         * generation would come from RDRAND with the seed silently dropped,
         * minting a primary-class (stratum-0) instance the caller believes
         * is user-seeded.  Refused with the no-DRBG verdict, the instance
         * left uninstantiated. */
        if (userSeedSz > 0)
            return WRONG_TYPE_OBJECT_E;
#ifdef WC_RNG_HAVE_RBGC
        /* undo stratum, if any */
        rng->RBGCStratum = 0;
#endif
        /* Aperture reopening is the last act before publication, as below.
         * The credited seed aperture stays _TORNDOWN: there is no DRBG to
         * reseed and no buffer behind it.  The stir aperture reopens, so that
         * deposits accumulate and a stir consumes them as the no-op it is on
         * an RDRAND instantiation (see Hash_DRBG_StirGenerate()). */
#ifdef WC_RNG_HAVE_POOL
        WOLFSSL_ATOMIC_STORE(rng->poolHead, WC_RNG_POOL_STATE_UNALLOC);
#endif
#ifdef WC_RNG_HAVE_NEXT_SEED
        WOLFSSL_ATOMIC_STORE(rng->nextStirLen, WC_DRBG_NEXT_SEED_EMPTY);
#endif
        rng->status = DRBG_OK;
        return 0;
    }
#endif

#ifdef WOLFSSL_XILINX_CRYPT_VERSAL
    ret = wc_VersalTrngInit(nonce, nonceSz);
    if (ret) {
        rng->status = DRBG_FAILED;
        return ret;
    }
#endif

#if defined(WOLFSSL_KEEP_RNG_SEED_FD_OPEN) && !defined(USE_WINDOWS_API)
    if (!rng->seed.seedFdOpen)
        rng->seed.fd = XBADFD;
#endif

#ifdef CUSTOM_RAND_GENERATE_BLOCK
    ret = 0; /* success */
#else

 /* not CUSTOM_RAND_GENERATE_BLOCK follows */
#ifdef HAVE_HASHDRBG
    if (nonceSz == 0) {
        seedSz = MAX_SEED_SZ;
    }

#ifndef NO_SHA256
    if (rng->drbgType == WC_DRBG_SHA256) {
    #if !defined(WOLFSSL_NO_MALLOC) || defined(WOLFSSL_STATIC_MEMORY)
        rng->drbg =
            (struct DRBG*)XMALLOC(sizeof(DRBG_internal), rng->heap,
                                  DYNAMIC_TYPE_RNG);
        if (rng->drbg == NULL) {
        #if defined(DEBUG_WOLFSSL)
            WOLFSSL_MSG_EX("_InitRng XMALLOC failed to allocate %d bytes",
                           sizeof(DRBG_internal));
        #endif
            ret = MEMORY_E;
            rng->status = DRBG_FAILED;
        }
    #else
        rng->drbg = (struct DRBG*)&rng->drbg_data;
    #endif /* WOLFSSL_NO_MALLOC or WOLFSSL_STATIC_MEMORY */

    #ifdef WOLFSSL_SMALL_STACK_CACHE
        if (ret == 0) {
            rng->drbg_scratch =
                (DRBG_internal *)XMALLOC(sizeof(DRBG_internal), rng->heap,
                                         DYNAMIC_TYPE_RNG);
            if (rng->drbg_scratch == NULL) {
    #if defined(DEBUG_WOLFSSL)
                WOLFSSL_MSG_EX("_InitRng XMALLOC failed to allocate %d bytes",
                               sizeof(DRBG_internal));
    #endif
                ret = MEMORY_E;
                rng->status = DRBG_FAILED;
            }
        }

        if (ret == 0) {
            /* Set before the call, as for drbg_instantiated: a failed
             * instantiate still leaves V in the state, and the failure
             * arm below must uninstantiate it.  (The scratch is
             * NULL-seeded, so the stranded state would be a public
             * constant -- wiped anyway, for uniformity of the
             * invariant.) */
            drbg_scratch_instantiated = 1;
            ret = Hash_DRBG_Instantiate((DRBG_internal *)rng->drbg_scratch,
                        NULL, NULL, 0, NULL, 0, NULL, 0, rng->heap, devId);
        }

        if (ret == 0) {
            rng->health_check_scratch =
                (byte *)XMALLOC(RNG_HEALTH_TEST_CHECK_SIZE, rng->heap,
                                DYNAMIC_TYPE_TMP_BUFFER);
            if (rng->health_check_scratch == NULL) {
                ret = MEMORY_E;
                rng->status = DRBG_FAILED;
            }
        }
    #endif /* WOLFSSL_SMALL_STACK_CACHE */
    } /* WC_DRBG_SHA256 */
#endif /* !NO_SHA256 */

#ifdef WOLFSSL_DRBG_SHA512
    if (rng->drbgType == WC_DRBG_SHA512) {
    #if !defined(WOLFSSL_NO_MALLOC) || defined(WOLFSSL_STATIC_MEMORY)
        rng->drbg512 =
            (struct DRBG_SHA512*)XMALLOC(sizeof(DRBG_SHA512_internal),
                                         rng->heap, DYNAMIC_TYPE_RNG);
        if (rng->drbg512 == NULL) {
        #if defined(DEBUG_WOLFSSL)
            WOLFSSL_MSG_EX("_InitRng XMALLOC failed to allocate %d bytes",
                           sizeof(DRBG_SHA512_internal));
        #endif
            ret = MEMORY_E;
            rng->status = DRBG_FAILED;
        }
    #else
        rng->drbg512 = (struct DRBG_SHA512*)&rng->drbg512_data;
    #endif

    #ifdef WOLFSSL_SMALL_STACK_CACHE
        if (ret == 0) {
            rng->drbg512_scratch =
                (DRBG_SHA512_internal *)XMALLOC(sizeof(DRBG_SHA512_internal),
                    rng->heap, DYNAMIC_TYPE_RNG);
            if (rng->drbg512_scratch == NULL) {
                ret = MEMORY_E;
                rng->status = DRBG_FAILED;
            }
        }

        if (ret == 0) {
            /* Set before the call -- see the SHA-256 scratch arm. */
            drbg_scratch_instantiated = 1;
            ret = Hash512_DRBG_Instantiate(rng->drbg512_scratch,
                        NULL, NULL, 0, NULL, 0, NULL, 0, rng->heap, devId);
        }

        if (ret == 0) {
            rng->health_check_scratch_512 =
                (byte *)XMALLOC(RNG_HEALTH_TEST_CHECK_SIZE_SHA512, rng->heap,
                                DYNAMIC_TYPE_TMP_BUFFER);
            if (rng->health_check_scratch_512 == NULL) {
                ret = MEMORY_E;
                rng->status = DRBG_FAILED;
            }
        }
    #endif /* WOLFSSL_SMALL_STACK_CACHE */
    } /* WC_DRBG_SHA512 */
#endif /* WOLFSSL_DRBG_SHA512 */

#ifdef WOLFSSL_DRBG_CTR
    if (rng->drbgType == WC_DRBG_CTR) {
    #if !defined(WOLFSSL_NO_MALLOC) || defined(WOLFSSL_STATIC_MEMORY)
        rng->drbgctr = (struct DRBG_CTR*)CTR_DRBG_STATE_ALLOC(rng->heap,
                                                              DYNAMIC_TYPE_RNG);
        if (rng->drbgctr == NULL) {
        #if defined(DEBUG_WOLFSSL)
            WOLFSSL_MSG_EX("_InitRng XMALLOC failed to allocate %d bytes",
                           sizeof(DRBG_CTR_internal));
        #endif
            ret = MEMORY_E;
            rng->status = DRBG_FAILED;
        }
    #else
        rng->drbgctr = (struct DRBG_CTR*)&rng->drbgctr_data;
    #endif

    #ifdef WOLFSSL_SMALL_STACK_CACHE
        /* Set up the health-test state now: reseed must not allocate. */
        if (ret == 0) {
            rng->drbgctr_scratch = CTR_DRBG_STATE_ALLOC(rng->heap,
                                                        DYNAMIC_TYPE_RNG);
            if (rng->drbgctr_scratch == NULL) {
                ret = MEMORY_E;
                rng->status = DRBG_FAILED;
            }
        }
        if (ret == 0) {
            /* Set before the call -- see the SHA-256 scratch arm. */
            drbg_scratch_instantiated = 1;
            ret = Ctr_DRBG_Instantiate(rng->drbgctr_scratch,
                        WC_DRBG_CTR_KEY_SZ, NULL, NULL, 0, NULL, 0, NULL, 0,
                        rng->heap, devId);
            if (ret != 0)
                rng->status = DRBG_FAILED;
        }
    #endif /* WOLFSSL_SMALL_STACK_CACHE */
    } /* WC_DRBG_CTR */
#endif /* WOLFSSL_DRBG_CTR */

#ifdef WC_RNG_HAVE_NEXT_SEED
    if (ret == 0) {
    #if !defined(WOLFSSL_NO_MALLOC) || defined(WOLFSSL_STATIC_MEMORY)
        rng->nextSeed = (byte *)XMALLOC(WC_DRBG_SEED_BUF_SIZE, rng->heap,
                                        DYNAMIC_TYPE_RNG);
        if (rng->nextSeed == NULL) {
            ret = MEMORY_E;
            rng->status = DRBG_FAILED;
        }
    #else
        rng->nextSeed = rng->nextSeed_data;
    #endif
    }
#endif

    if (ret == 0) {
        ret = wc_RNG_HealthTestLocal(rng, 0, rng->heap, devId);
        if (ret != 0) {
        #if defined(DEBUG_WOLFSSL)
            WOLFSSL_MSG_EX("wc_RNG_HealthTestLocal failed err = %d", ret);
        #endif
        }
    }

    #ifdef WOLFSSL_SMALL_STACK
    if (ret == 0) {
        WC_ALLOC_VAR_EX(seed, byte, MAX_SEED_SZ, rng->heap, DYNAMIC_TYPE_SEED,
                        WC_DO_NOTHING);
        if (seed == NULL) {
            ret = MEMORY_E;
            rng->status = DRBG_FAILED;
        }
    }
    #endif

    if (ret != 0) {
#if defined(DEBUG_WOLFSSL)
        WOLFSSL_MSG_EX("_InitRng failed. err = %d", ret);
#endif
    }
    else {
        if (userSeedSz > 0) {
            /* User-seeded instantiation -- no provenance. */
            if (flags & WC_RNG_INIT_FLAG_TEST_USER_SEED) {
                /* Verbatim, unpadded, at offset 0, and the supplied length is
                 * the instantiation length: the material is laid out exactly
                 * as module-gathered seed material is, so the first
                 * SEED_BLOCK_SZ bytes are the health-test block, which the
                 * instantiate below skips (FIPS and non-FULL_SEED builds).
                 * Material beyond the buffer is not consumed. */
                if (userSeedSz < seedSz)
                    seedSz = userSeedSz;
                XMEMCPY(seed, userSeed, seedSz);
            }
            else {
                /* Zero-padded, with the copy offset equal to the instantiate
                 * offset: the caller's byte 0 is the DRBG's byte 0, no
                 * supplied byte is discarded, and no health test runs. */
                XMEMSET(seed, 0, seedSz);
#if !defined(HAVE_FIPS) && defined(WOLFSSL_RNG_USE_FULL_SEED)
                XMEMCPY(seed, userSeed,
                        (userSeedSz > seedSz) ? seedSz : userSeedSz);
#else
                XMEMCPY(seed + SEED_BLOCK_SZ, userSeed,
                        (userSeedSz > (seedSz - SEED_BLOCK_SZ))
                        ?
                        (seedSz - SEED_BLOCK_SZ)
                        :
                        userSeedSz);
#endif
            }
        }
        else if (seedRng != NULL) {
            /* RBGC spawn: draw the seed material from the parent DRBG's
             * generate function in place of the module's seed source -- the SP
             * 800-90C RBG chain construction.  The root DRBG is implicitly
             * healthy, so the seed Health test is omitted; all subsequent
             * handling (seed byte accounting, instantiate, failure disposition)
             * is then identical to the primary seed path. */
            ret = wc_RNG_GenerateBlock(seedRng, seed, seedSz);
        }
        else {
#ifdef HAVE_FIPS
            /* The caller nonce cannot be checked, so FIPS always draws the 3/2
             * strength entropy input of SP 800-90A Rev1 8.6.7 case 1. */
            seedSz = MAX_SEED_SZ;
#endif
#ifdef WC_RNG_SEED_CB
            if (seedCb == NULL) {
                ret = DRBG_NO_SEED_CB;
            }
            else {
                ret = seedCb(&rng->seed, seed, seedSz);
                /* The operative seed source (a registered callback
                 * included -- it stands in for the module's source).
                 * Raise-only: the health test below is what can clear.
                 * The NULL-cb branch above is configuration absence,
                 * not a source verdict, and does not paint. */
                WC_RNG_ENTROPY_RAISE(ret);
#ifdef WC_VERBOSE_RNG
                if ((ret != 0) && !WC_RNG_ERR_IS_TRANSIENT(ret) &&
                    (ret != WC_NO_ERR_TRACE(DRBG_NEED_RESEED)))
                {
                    WOLFSSL_DEBUG_PRINTF(
                        "ERROR: seedCb in _InitRng() failed with err = %d\n",
                        ret);
                }
#endif
            }
#else
            ret = wc_GenerateSeed(&rng->seed, seed, seedSz);
            /* Module seed source; raise-only, as above.  The user-seed
             * and RBGC-spawn arms never reach these hooks. */
            WC_RNG_ENTROPY_RAISE(ret);
#endif /* WC_RNG_SEED_CB */
            if (ret != 0) {
                /* A verdict from the source survives here as it does on the
                 * reseed path, so instantiate and reseed classify it alike. */
                ret = ReseedSourceFailure(ret);
            }
        }

#ifdef WOLFSSL_CHECK_MEM_ZERO
        /* seed now holds entropy; register across DRBG instantiation */
        wc_MemZero_Add("_InitRng seed", seed, seedSz);
#endif

        if (ret != 0) {
    #if defined(DEBUG_WOLFSSL)
            WOLFSSL_MSG_EX("Seed generation failed... %d", ret);
    #elif defined(WC_VERBOSE_RNG)
            if ((! WC_RNG_ERR_IS_TRANSIENT(ret)) &&
                    (ret != WC_NO_ERR_TRACE(DRBG_NEED_RESEED)))
            {
                WOLFSSL_DEBUG_PRINTF(
                    "ERROR: seed acquisition in _InitRng() failed with err %d\n",
                    ret);
            }
    #endif
            rng->status = DRBG_FAILED;
        }

        /* Health-check the primary seed -- RBGC seed is implicitly healthy,
         * and a user-supplied seed claims no entropy, so the source health
         * tests don't govern it (and would spuriously refuse structured
         * material) -- unless the caller asked for them with
         * WC_RNG_INIT_FLAG_TEST_USER_SEED, in which case the material is
         * judged exactly as the module's own would be. */

        if ((ret == 0) && (seedRng == NULL) &&
            ((userSeedSz == 0) ||
             (flags & WC_RNG_INIT_FLAG_TEST_USER_SEED)))
        {
            ret = wc_RNG_TestSeed(seed, seedSz);
            /* Module-gathered material only: a user-supplied seed,
             * even when tested at the user's request, neither raises
             * nor clears the module's entropy-source hold. */
            if (userSeedSz == 0)
                WC_RNG_ENTROPY_OUTCOME(ret);
            #if defined(DEBUG_WOLFSSL)
            if (ret != 0) {
                WOLFSSL_MSG_EX("wc_RNG_TestSeed failed... %d", ret);
            }
            #elif defined(WC_VERBOSE_RNG)
            if ((ret != DRBG_SUCCESS) && !WC_RNG_ERR_IS_TRANSIENT(ret)) {
                WOLFSSL_DEBUG_PRINTF(
                    "ERROR: wc_RNG_TestSeed() in _InitRng() returned err %d.\n",
                    ret);
            }
            #endif
        }

        /* Instantiate the DRBG */

        if (ret == DRBG_SUCCESS) {
            /* Set before the call: a failed instantiate still leaves V in
             * the state, and the failure arm below must uninstantiate it. */
            drbg_instantiated = 1;
#ifndef NO_SHA256
            if (rng->drbgType == WC_DRBG_SHA256)
                ret = Hash_DRBG_Instantiate((DRBG_internal *)rng->drbg,
                            &rng->reseedCtr,
                #if defined(HAVE_FIPS) || !defined(WOLFSSL_RNG_USE_FULL_SEED)
                            seed + SEED_BLOCK_SZ, seedSz - SEED_BLOCK_SZ,
                #else
                            seed, seedSz,
                #endif
                            nonce, nonceSz, perso, persoSz, rng->heap, devId);
#endif
#ifdef WOLFSSL_DRBG_SHA512
            if (rng->drbgType == WC_DRBG_SHA512)
                ret = Hash512_DRBG_Instantiate(
                    (DRBG_SHA512_internal *)rng->drbg512,
                    &rng->reseedCtr,
                #if defined(HAVE_FIPS) || !defined(WOLFSSL_RNG_USE_FULL_SEED)
                    seed + SEED_BLOCK_SZ, seedSz - SEED_BLOCK_SZ,
                #else
                    seed, seedSz,
                #endif
                    nonce, nonceSz, perso, persoSz, rng->heap, devId);
#endif
#ifdef WOLFSSL_DRBG_CTR
            if (rng->drbgType == WC_DRBG_CTR)
                ret = Ctr_DRBG_Instantiate(
                    (DRBG_CTR_internal *)rng->drbgctr, WC_DRBG_CTR_KEY_SZ,
                    &rng->reseedCtr,
                #if defined(HAVE_FIPS) || !defined(WOLFSSL_RNG_USE_FULL_SEED)
                    seed + SEED_BLOCK_SZ, seedSz - SEED_BLOCK_SZ,
                #else
                    seed, seedSz,
                #endif
                    nonce, nonceSz, perso, persoSz, rng->heap, devId);
#endif
        }
    } /* ret == 0 */

    /* Unconditionally burn the seed data. */

    #ifdef WOLFSSL_SMALL_STACK
    if (seed)
    #endif
    {
        ForceZero(seed, seedSz);
    #if !defined(WOLFSSL_SMALL_STACK) && defined(WOLFSSL_CHECK_MEM_ZERO)
        /* heap build's WC_FREE_VAR_EX/XFREE auto-checks; stack build needs it */
        wc_MemZero_Check(seed, seedSz);
    #endif
    }
    WC_FREE_VAR_EX(seed, rng->heap, DYNAMIC_TYPE_SEED);

    if (ret == DRBG_SUCCESS) {
#ifdef WOLFSSL_CHECK_MEM_ZERO
    #ifndef NO_SHA256
        if (rng->drbgType == WC_DRBG_SHA256) {
            struct DRBG_internal* drbg = (struct DRBG_internal*)rng->drbg;
            wc_MemZero_Add("DRBG V", &drbg->V, sizeof(drbg->V));
            wc_MemZero_Add("DRBG C", &drbg->C, sizeof(drbg->C));
        }
    #endif
    #ifdef WOLFSSL_DRBG_CTR
        if (rng->drbgType == WC_DRBG_CTR) {
            struct DRBG_CTR_internal* drbgctr =
                (struct DRBG_CTR_internal*)rng->drbgctr;
            wc_MemZero_Add("CTR_DRBG Key", drbgctr->Key,
                           sizeof(drbgctr->Key));
            wc_MemZero_Add("CTR_DRBG V", drbgctr->V, sizeof(drbgctr->V));
        }
    #endif
#endif

        /* rng->status is set to DRBG_OK at the very end, iff nothing goes wrong
         * between here and there. */

        ret = 0;
    }
    else if (ret == WC_NO_ERR_TRACE(DRBG_CONT_FAILURE)) {
        rng->status = DRBG_CONT_FAILED;
        WC_RNG_ESCALATE_CONT_FAILURE();
        ret = DRBG_CONT_FIPS_E;
    }
    else if (ret == WC_NO_ERR_TRACE(DRBG_FAILURE)) {
        rng->status = DRBG_FAILED;
        ret = RNG_FAILURE_E;
    }
    else {
        rng->status = DRBG_FAILED;
    }
#endif /* HAVE_HASHDRBG */
#endif /* CUSTOM_RAND_GENERATE_BLOCK */

#ifdef WC_RNG_HAVE_NEXT_SEED
    if ((ret == 0) &&
        (flags & WC_RNG_INIT_FLAG_UPGRADE_FROM_NEXT_SEED))
    {
        rng->flags |= WC_RNG_FLAG_UPGRADE_FROM_NEXT_SEED;
    }
#endif
    if ((ret == 0) && (flags & WC_RNG_INIT_FLAG_USE_FULL_MUTEX)) {
#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
        /* deliberately the last init step: no failure path can strand an
         * initialized mutex. */
        ret = wc_InitMutex(&rng->mutex);
        if (ret == 0) {
            rng->flags |= WC_RNG_FLAG_FULL_MUTEX;
            if (flags & WC_RNG_INIT_FLAG_LOCK_INITIALLY) {
                /* born held at both layers: the constructor's caller holds
                 * the whole latch, mutex included. */
                ret = wc_LockMutex(&rng->mutex);
                if (ret != 0) {
                    if (wc_FreeMutex(&rng->mutex) != 0)
                        WOLFSSL_MSG("RNG mutex free failed");
                    rng->flags &= ~WC_RNG_FLAG_FULL_MUTEX;
                }
            }
        }
#endif
    }

    if (ret != 0) {
    #if defined(HAVE_HASHDRBG) && !defined(CUSTOM_RAND_GENERATE_BLOCK)
    #ifndef NO_SHA256
        if (rng->drbgType == WC_DRBG_SHA256) {
            /* A failed wipe outranks the error that led here. */
            if (drbg_instantiated &&
                (Hash_DRBG_Uninstantiate((DRBG_internal *)rng->drbg) !=
                 DRBG_SUCCESS)) {
                ret = RNG_FAILURE_E;
            }
            #if !defined(WOLFSSL_NO_MALLOC) || defined(WOLFSSL_STATIC_MEMORY)
            XFREE(rng->drbg, rng->heap, DYNAMIC_TYPE_RNG);
            #endif
            rng->drbg = NULL;
            #ifdef WOLFSSL_SMALL_STACK_CACHE
            XFREE(rng->health_check_scratch, rng->heap,
                   DYNAMIC_TYPE_TMP_BUFFER);
            rng->health_check_scratch = NULL;
            if (drbg_scratch_instantiated &&
                (Hash_DRBG_Uninstantiate(
                     (DRBG_internal *)rng->drbg_scratch) != DRBG_SUCCESS)) {
                ret = RNG_FAILURE_E;
            }
            XFREE(rng->drbg_scratch, rng->heap, DYNAMIC_TYPE_RNG);
            rng->drbg_scratch = NULL;
            #endif /* WOLFSSL_SMALL_STACK_CACHE */
        }
    #endif /* !NO_SHA256 */
    #ifdef WOLFSSL_DRBG_SHA512
        if (rng->drbgType == WC_DRBG_SHA512) {
            if (drbg_instantiated &&
                (Hash512_DRBG_Uninstantiate(
                     (DRBG_SHA512_internal *)rng->drbg512) != DRBG_SUCCESS)) {
                ret = RNG_FAILURE_E;
            }
            #if !defined(WOLFSSL_NO_MALLOC) || defined(WOLFSSL_STATIC_MEMORY)
            XFREE(rng->drbg512, rng->heap, DYNAMIC_TYPE_RNG);
            #endif
            rng->drbg512 = NULL;
            #ifdef WOLFSSL_SMALL_STACK_CACHE
            XFREE(rng->health_check_scratch_512, rng->heap,
                   DYNAMIC_TYPE_TMP_BUFFER);
            rng->health_check_scratch_512 = NULL;
            if (drbg_scratch_instantiated &&
                (Hash512_DRBG_Uninstantiate(rng->drbg512_scratch) !=
                 DRBG_SUCCESS)) {
                ret = RNG_FAILURE_E;
            }
            XFREE(rng->drbg512_scratch, rng->heap, DYNAMIC_TYPE_RNG);
            rng->drbg512_scratch = NULL;
            #endif /* WOLFSSL_SMALL_STACK_CACHE */
        }
    #endif /* WOLFSSL_DRBG_SHA512 */
    #ifdef WOLFSSL_DRBG_CTR
        if (rng->drbgType == WC_DRBG_CTR) {
            /* Uninstantiate even if instantiate failed, to free the cipher
             * context.  A failed wipe outranks the error that led here. */
            if ((rng->drbgctr != NULL) && drbg_instantiated &&
                (Ctr_DRBG_Uninstantiate(
                     (DRBG_CTR_internal *)rng->drbgctr) != DRBG_SUCCESS)) {
                ret = RNG_FAILURE_E;
            }
            #if !defined(WOLFSSL_NO_MALLOC) || defined(WOLFSSL_STATIC_MEMORY)
            CTR_DRBG_STATE_FREE(rng->drbgctr, rng->heap, DYNAMIC_TYPE_RNG);
            #endif
            rng->drbgctr = NULL;
            #ifdef WOLFSSL_SMALL_STACK_CACHE
            if ((rng->drbgctr_scratch != NULL) && drbg_scratch_instantiated &&
                (Ctr_DRBG_Uninstantiate(rng->drbgctr_scratch) !=
                 DRBG_SUCCESS)) {
                ret = RNG_FAILURE_E;
            }
            CTR_DRBG_STATE_FREE(rng->drbgctr_scratch, rng->heap,
                                DYNAMIC_TYPE_RNG);
            rng->drbgctr_scratch = NULL;
            #endif
        }
    #endif /* WOLFSSL_DRBG_CTR */
    #ifdef WC_RNG_HAVE_NEXT_SEED
        #if !defined(WOLFSSL_NO_MALLOC) || defined(WOLFSSL_STATIC_MEMORY)
        XFREE(rng->nextSeed, rng->heap, DYNAMIC_TYPE_RNG);
        #endif
        rng->nextSeed = NULL;
    #endif
    #endif /* HAVE_HASHDRBG && !CUSTOM_RAND_GENERATE_BLOCK */
    }

#ifdef WC_RNG_HAVE_AUTO_LOCK
    if ((ret == 0) &&
        ! (flags & (WC_RNG_INIT_FLAG_NO_AUTO_LOCK |
                    WC_RNG_INIT_FLAG_LOCK_REQUIRED |
                    WC_RNG_INIT_FLAG_USE_FULL_MUTEX)) &&
        (WC_RNG_AUTO_LOCK_DEFAULT ||
         (flags & WC_RNG_INIT_FLAG_USE_AUTO_LOCK))) {
        ret = RngAutoLockInit(rng);
        if (ret != 0) {
            int free_ret;
            /* Unpublished instance: no latch needed, and the latch may be
             * born held (_LOCK_INITIALLY), which wc_FreeRng() would refuse. */
#ifdef WC_RNG_HAVE_LOCK
            free_ret = wc_FreeRng_PreLocked(rng);
#else
            free_ret = wc_FreeRng(rng);
#endif
            if (free_ret != 0)
                ret = free_ret;
        }
    }
#endif

#if defined(WC_RNG_HAVE_RBGC) && defined(WC_RNG_HAVE_LOCK)
    if ((ret == 0) && (seedRng != NULL) &&
        (WOLFSSL_ATOMIC_LOAD(seedRng->lock) & WC_RNG_LOCK_REQUIRED) &&
        (! (seedRng->flags & WC_RNG_FLAG_NO_RBGC_PARENT)))
    {
        wolfSSL_Atomic_Uint_FetchAdd(&seedRng->RBGC_refcount, 1U);
        rng->RBGC_parent = seedRng;
    }
#endif

    if (ret == 0) {
        /* open the apertures */
#ifdef WC_RNG_HAVE_POOL
        WOLFSSL_ATOMIC_STORE(rng->poolHead, WC_RNG_POOL_STATE_UNALLOC);
#endif
#ifdef WC_RNG_HAVE_NEXT_SEED
        WOLFSSL_ATOMIC_STORE(rng->nextStirLen, WC_DRBG_NEXT_SEED_EMPTY);
    #ifdef HAVE_HASHDRBG
        WOLFSSL_ATOMIC_STORE(rng->nextSeedLen, WC_DRBG_NEXT_SEED_EMPTY);
    #endif
#endif

        rng->status = DRBG_OK;
    }

    return ret;
}


WOLFSSL_ABI
WC_RNG* wc_rng_new(byte* nonce, word32 nonceSz, void* heap)
{
    int ret = 0;
    WC_RNG* rng = NULL;

    /* Assume if WC_USE_DEVID it is intended for default usage */
#ifdef WC_USE_DEVID
    ret = wc_rng_new_ex(&rng, nonce, nonceSz, heap, WC_USE_DEVID);
#else
    ret = wc_rng_new_ex(&rng, nonce, nonceSz, heap, INVALID_DEVID);
#endif

    if (ret != 0) {
        return NULL;
    }

    return rng;
}


int wc_rng_new_ex(WC_RNG **rng, byte* nonce, word32 nonceSz,
                  void* heap, int devId)
{
    int ret;

    if (rng == NULL) {
        return BAD_FUNC_ARG;
    }

    *rng = (WC_RNG*)XMALLOC(sizeof(WC_RNG), heap, DYNAMIC_TYPE_RNG);
    if (*rng == NULL) {
        return MEMORY_E;
    }

    ret = _InitRng(*rng, nonce, nonceSz, NULL, 0, NULL, 0, heap, devId, NULL,
                   WC_RNG_INIT_FLAG_NONE);
    if (ret != 0) {
        XFREE(*rng, heap, DYNAMIC_TYPE_RNG);
        *rng = NULL;
    }
    else {
        /* wc_rng_free() is a void -- no way to cope with STILL_REFERENCED_E.
         */
        (*rng)->flags |= WC_RNG_FLAG_NO_RBGC_PARENT;
    }

    return ret;
}


WOLFSSL_ABI
void wc_rng_free(WC_RNG* rng)
{
    if (rng) {
        void* heap = rng->heap;

        if (wc_FreeRng(rng) == 0) {
            ForceZero(rng, sizeof(WC_RNG));
            XFREE(rng, heap, DYNAMIC_TYPE_RNG);
        }
        else {
            /* BUSY_E (a live lease) or STILL_REFERENCED_E (RBGC children
             * still pin the shell): zeroing or freeing here would be a
             * use-after-free against the lessee's lock word or the
             * children's retained parent pointers.  The void WOLFSSL_ABI
             * signature cannot report, so the allocation is deliberately
             * leaked -- the documented worst case.  Sensitive state was
             * already wiped by wc_FreeRng() in the STILL_REFERENCED_E
             * case, and left intact (with the instance) in the BUSY_E
             * case. */
#ifdef WC_VERBOSE_RNG
            WOLFSSL_DEBUG_PRINTF(
                "wc_rng_free(): wc_FreeRng() failed; leaking the instance "
                "rather than freeing referenced memory.\n");
#endif
        }
        (void)heap;
    }
}

#ifdef HAVE_HASHDRBG
/* The strength floor on caller-supplied seed material at the public user-seed
 * entry points.  Without WC_RNG_INIT_FLAG_TEST_USER_SEED every supplied byte
 * is DRBG input (the copy offset is the instantiate offset), so the floor is
 * the DRBG's own.  With it, the first SEED_BLOCK_SZ bytes are the health-test
 * block, excluded from DRBG input in FIPS and non-FULL_SEED builds, so the
 * floor grows by a block to keep the DRBG's share whole. */
static WC_INLINE word32 UserSeedSzFloor(word32 flags)
{
#if defined(HAVE_FIPS) || !defined(WOLFSSL_RNG_USE_FULL_SEED)
    if (flags & WC_RNG_INIT_FLAG_TEST_USER_SEED)
        return (word32)(WC_DRBG_SEED_SZ + SEED_BLOCK_SZ);
#else
    (void)flags;
#endif
    return (word32)WC_DRBG_SEED_SZ;
}
#endif /* HAVE_HASHDRBG */

#if FIPS_VERSION3_GE(7,0,0) && defined(HAVE_HASHDRBG)
/* Start a WC_RNG from a fixed seed so a known answer test gets the same answer
 * every time.  Library internal, for known answer tests.  The
 * seed is health-tested and laid out exactly as module-gathered material
 * (WC_RNG_INIT_FLAG_TEST_USER_SEED), and is bound by no strength floor: the
 * only requirement is something beyond the test block.  The instance is
 * marked WC_RNG_FLAG_KAT_SEED (WC_RNG_INIT_FLAG_KAT_SEED), exempt from the
 * native taint-tracking regime's RNG-source gates: the public instantiation
 * entries refuse that flag, so the exemption is reachable only from inside
 * the library. */
int wc_InitRngFixedSeed(WC_RNG* rng, const byte* seed, word32 seedSz)
{
    int ret;

    /* The first SEED_BLOCK_SZ bytes are the seed test block, not DRBG input. */
    if ((rng == NULL) || (seed == NULL) || (seedSz <= SEED_BLOCK_SZ) ||
        (seedSz > MAX_SEED_SZ)) {
        return BAD_FUNC_ARG;
    }

    ret = _InitRng(rng, NULL, 0, NULL, 0, seed, seedSz, NULL, INVALID_DEVID,
                   NULL, WC_RNG_INIT_FLAG_TEST_USER_SEED |
                   WC_RNG_INIT_FLAG_KAT_SEED);
    /* Backstop: an RDRAND host is refused by _InitRng() itself, but a build
     * with another DRBG-less source (CUSTOM_RAND_GENERATE_BLOCK) returns 0
     * with no DRBG and would then generate without the seed. */
    if ((ret == 0) && !wc_RNG_DRBG_Present(rng)) {
        ret = wc_FreeRng(rng);
        if (ret == 0)
            ret = WRONG_TYPE_OBJECT_E;
    }

    return ret;
}
#endif /* FIPS_VERSION3_GE(7,0,0) && HAVE_HASHDRBG */

WOLFSSL_ABI
int wc_InitRng(WC_RNG* rng)
{
    return _InitRng(rng, NULL, 0, NULL, 0, NULL, 0, NULL, INVALID_DEVID, NULL,
                    WC_RNG_INIT_FLAG_NONE);
}


int wc_InitRng_ex(WC_RNG* rng, void* heap, int devId)
{
    return _InitRng(rng, NULL, 0, NULL, 0, NULL, 0, heap, devId, NULL,
                    WC_RNG_INIT_FLAG_NONE);
}


int wc_InitRngNonce(WC_RNG* rng, const byte* nonce, word32 nonceSz)
{
    return _InitRng(rng, nonce, nonceSz, NULL, 0, NULL, 0, NULL, INVALID_DEVID,
                    NULL, WC_RNG_INIT_FLAG_NONE);
}


int wc_InitRngNonce_ex(WC_RNG* rng, const byte* nonce, word32 nonceSz,
                       void* heap, int devId)
{
    return _InitRng(rng, nonce, nonceSz, NULL, 0, NULL, 0, heap, devId, NULL,
                    WC_RNG_INIT_FLAG_NONE);
}

int wc_InitRng_ex2(WC_RNG* rng, void* heap, int devId, word32 flags)
{
    /* Reachable only through the library-internal instantiations
     * (wc_InitRngFixedSeed()). */
    if (flags & WC_RNG_INIT_FLAG_KAT_SEED)
        return BAD_FUNC_ARG;
    return _InitRng(rng, NULL, 0, NULL, 0, NULL, 0, heap, devId, NULL, flags);
}

int wc_InitRngNonce_ex2(WC_RNG* rng, const byte* nonce, word32 nonceSz,
                        const byte *perso, word32 persoSz,
                        void* heap, int devId, word32 flags)
{
    /* Reachable only through the library-internal instantiations
     * (wc_InitRngFixedSeed()). */
    if (flags & WC_RNG_INIT_FLAG_KAT_SEED)
        return BAD_FUNC_ARG;
    return _InitRng(rng, nonce, nonceSz, perso, persoSz, NULL, 0,
                    heap, devId, NULL, flags);
}

int wc_InitRngNonce_UserSeed(WC_RNG* rng,
                             const byte* seed, word32 seedSz,
                             const byte* nonce, word32 nonceSz,
                             const byte *perso, word32 persoSz,
                             void* heap, int devId, word32 flags)
{
    /* Reachable only through the library-internal instantiations
     * (wc_InitRngFixedSeed()). */
    if (flags & WC_RNG_INIT_FLAG_KAT_SEED)
        return BAD_FUNC_ARG;
    if (seed == NULL)
        return BAD_FUNC_ARG;
    if (rng == NULL)
        return BAD_FUNC_ARG;
    if (nonce == NULL && nonceSz != 0)
        return BAD_FUNC_ARG;
    if (perso == NULL && persoSz != 0)
        return BAD_FUNC_ARG;
#ifdef HAVE_HASHDRBG
    if (seedSz < UserSeedSzFloor(flags))
        return BAD_LENGTH_E;
#else
    (void)seedSz;
#endif
#ifndef WC_RNG_HAVE_RBGC
    /* argument-legal calls must be refused if provenance tracking (RBGC) isn't
     * available. */
    (void)heap;
    (void)devId;
    (void)flags;
    return NOT_COMPILED_IN;
#else
    return _InitRng(rng, nonce, nonceSz, perso, persoSz, seed, seedSz,
                    heap, devId, NULL, flags);
#endif
}

static WC_MAYBE_UNUSED int RngGenerateFailure(WC_RNG* rng, int ret)
{
    if (! wc_RNG_DRBG_Present(rng)) {
        if (ret < 0)
            return ret;
        else if (ret > 0)
            return RNG_FAILURE_E;
        else
            return WRONG_TYPE_OBJECT_E;
    }

    /* DRBG_CONT_FAILURE signals a KAT failure (effectively, runtime detection
     * of UB) and is always fatal, ultimately forcing the module into error
     * state. */
    if (ret == WC_NO_ERR_TRACE(DRBG_CONT_FAILURE)) {
        rng->status = DRBG_CONT_FAILED;
        WC_RNG_ESCALATE_CONT_FAILURE();
        return DRBG_CONT_FIPS_E;
    }

    /* BUSY_E and MEMORY_E signify that a context that can't wait (e.g.
     * kernel atomic context) encountered a resource that requires waiting --
     * a holder's release, or the allocator's reclaim -- and are
     * unconditionally retryable: the same call a moment later succeeds, so
     * neither is a verdict on the DRBG, with or without reseed runway.
     */
    if ((ret == WC_NO_ERR_TRACE(BUSY_E)) || (ret == WC_NO_ERR_TRACE(MEMORY_E)))
        return ret;

    /* Permanent entropy failure (SP800-90B 4.3 req 2) condemns RNG immediately,
     * regardless of remaining reseed runway. */
    if ((ret == WC_NO_ERR_TRACE(ENTROPY_RT_PERMANENT_E)) ||
        (ret == WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E)))
    {
        rng->status = DRBG_FAILED;
        return ret;
    }

#ifdef HAVE_HASHDRBG
    /* Other failures with reseed runway remaining are returned without
     * additional action.  Internal protocol codes are mapped to NOT_READY_E.
     * Typical percolated error here is MEMORY_E. */
    if (rng->reseedCtr < WC_RESEED_INTERVAL) {
        if (ret <= 0)
            return ret;
        else if (ret == WC_NO_ERR_TRACE(DRBG_NEED_RESEED))
            return NEEDS_RECOVERY_E;
        else
            return NOT_READY_E;
    }
#endif

    /* When no reseed runway remains, we condemn the RNG for any failure, even
     * retryable ones (except BUSY_E), necessitating full recovery by the
     * caller.  This is not required by SP-800-90, but is allowed by it, and is
     * a useful heuristic. */
    rng->status = DRBG_FAILED;

    /* SP 800-90B RCT and APT failures keep their own code.  (The
     * entropy-source hold is painted at the gather and health-test
     * sites themselves -- WC_RNG_ENTROPY_OUTCOME() -- never in this
     * funnel, which also receives non-entropy percolations.) */
    if ((ret == WC_NO_ERR_TRACE(ENTROPY_RT_E)) ||
        (ret == WC_NO_ERR_TRACE(ENTROPY_APT_E)))
    {
        return ret;
    }

    return RNG_FAILURE_E;
}

#ifdef WC_RNG_HAVE_GLOBAL_FALLBACK_RNG

static int wc_RNG_global_fallback_init_local(const byte* seed, word32 seedSz,
                                     const byte* nonce, word32 nonceSz,
                                     const byte *perso, word32 persoSz,
                                     void* heap, int devId, WC_RNG* seedRng,
                                     word32 flags)
{
    int ret;

    /* Reachable only through the library-internal instantiations
     * (wc_InitRngFixedSeed()). */
    if (flags & WC_RNG_INIT_FLAG_KAT_SEED)
        return BAD_FUNC_ARG;

    /* Unconditional: a standing latch is the usual reason the instance was
     * freed, and the reinit below discharges it. */
    ret = wc_RNG_lock_get_unconditional(&global_fallback_rng);
    if (ret != 0)
        return ret;
    switch (global_fallback_rng.status) {
    case WC_DRBG_NOT_INIT:
        ret = 0;
        break;
    case WC_DRBG_OK:
        ret = ALREADY_E;
        break;
    case WC_NO_ERR_TRACE(WC_DRBG_FAILED):
        ret = RNG_FAILURE_E;
        break;
    case WC_NO_ERR_TRACE(WC_DRBG_CONT_FAILED):
        ret = DRBG_CONT_FIPS_E;
        break;
    default:
        ret = BAD_FUNC_ARG;
        break;
    }
    if (ret != 0) {
        if (wc_RNG_lock_put(&global_fallback_rng, 0) != 0)
            WOLFSSL_MSG("global fallback RNG unlock failed");
        return ret;
    }

    /* The hold taken above must stay live across the initialization, so the
     * continuously asserted _HELD excludes contending callers until the
     * explicit _lock_put below.  On the first initialization the lock word is
     * born here (_LOCK_INITIALLY); on every later one it is preserved
     * (_PRESERVE_LOCK), which discharges an inherited latch by CAS at entry
     * rather than erasing it: the instance is reachable by lease-free
     * invalidation, so an initialized lock word is never reinitialized. */
    ret = _InitRng(&global_fallback_rng,
                   nonce, nonceSz, perso, persoSz,
                   seed, seedSz, heap, devId, seedRng,
                   flags |
                   WC_RNG_INIT_FLAG_LOCK_REQUIRED |
                   ((WOLFSSL_ATOMIC_LOAD(global_fallback_rng.lock) &
                     WC_RNG_LOCK_REQUIRED) ?
                    WC_RNG_INIT_FLAG_PRESERVE_LOCK :
                    WC_RNG_INIT_FLAG_LOCK_INITIALLY)
#ifdef WC_RNG_HAVE_NEXT_SEED
                   | WC_RNG_INIT_FLAG_UPGRADE_FROM_NEXT_SEED
#endif
                  );
    {
        int put_ret = wc_RNG_lock_put(&global_fallback_rng, 0);
        if ((ret == 0) && (put_ret != 0))
            ret = put_ret;
    }

    return ret;
}

int wc_RNG_global_fallback_init(const byte* nonce, word32 nonceSz,
                        const byte *perso, word32 persoSz,
                        void* heap, int devId, word32 flags)
{
    return wc_RNG_global_fallback_init_local(NULL, 0, nonce, nonceSz,
                                            perso, persoSz, heap, devId,
                                            NULL /* seedRng */, flags);
}

int wc_RNG_global_fallback_init_user_seed(const byte* seed, word32 seedSz,
                             const byte* nonce, word32 nonceSz,
                             const byte *perso, word32 persoSz,
                             void* heap, int devId, word32 flags)
{
    if (seed == NULL)
        return BAD_FUNC_ARG;
#ifdef HAVE_HASHDRBG
    /* as for wc_InitRngNonce_UserSeed(): zero included, so an argument
     * mistake can't mint a primary-seeded fallback. */
    if (seedSz < UserSeedSzFloor(flags))
        return BAD_LENGTH_E;
#endif
    return wc_RNG_global_fallback_init_local(seed, seedSz, nonce, nonceSz,
                                            perso, persoSz, heap, devId,
                                            NULL /* seedRng */, flags);
}

/* Note, wc_RNG_global_fallback_get() doesn't lock the RNG, but it does enforce
 * that it has been inited, which is therefore only possible with
 * wc_RNG_global_fallback_init() or wc_RNG_global_fallback_init_user_seed().
 */
WOLFSSL_API int wc_RNG_global_fallback_get(WC_RNG **rng) {
    int ret;
    if (rng == NULL)
        return BAD_FUNC_ARG;
    ret = wc_RNG_Status(&global_fallback_rng);
    if (ret != 0)
        return ret;
    *rng = &global_fallback_rng;
    return 0;
}

int wc_RNG_global_fallback_free(void)
{
    return wc_FreeRng(&global_fallback_rng);
}

#endif /* WC_RNG_HAVE_GLOBAL_FALLBACK_RNG */

#ifdef WC_RNG_HAVE_LOCK

/* Note, in CAS updates here, the stored value derives only from expected and
 * the caller's arguments, never from a prior load.  This assures no race with
 * unlocked changes to any bits.
 */

/* The orphan verdict for a held word.  A _HELD word carrying _ORPHANED, or
 * stamped with another process's pid, was held across a fork() by a holder
 * absent here: a thread of the parent, or (by contract, equally void) the
 * forking thread itself, which must neither use nor release a lease it held
 * across the fork.  The first contender to find the stale pid marks the word
 * _ORPHANED, so the verdict is sticky after wc_RNG_invalidate_entropy()
 * restamps the pid, and -- as the CAS winner, once -- applies the
 * invalidation (purge-then-latch) so the aperture cannot serve a
 * fork-duplicated seed.  Returns OBJECT_ORPHANED_E for an orphan, 0
 * otherwise; *cur_lock is refreshed if the word moved underneath (a release
 * by a live holder makes it no orphan, and the caller proceeds on the live
 * word).
 *
 * The verdict licenses nothing to the contender: the instance's owner adopts
 * the lease (wc_FreeRng_PreLocked(), then wc_InitRng_ex2() with
 * WC_RNG_INIT_FLAG_PRESERVE_LOCK, which clears _ORPHANED with the latch);
 * every other caller treats it as BUSY_E with no expectation that the hold
 * will clear.  A post-fork acquirer that has not yet restamped the pid can
 * draw the verdict too; its first use recovers inline (the recovery's exit
 * CAS clears _ORPHANED), so the false positive costs nothing. */
static WC_MAYBE_UNUSED int RngLockOrphanCheck(WC_RNG* rng,
                                               WC_RNG_lock_arg_t* cur_lock)
{
    if (! (*cur_lock & WC_RNG_LOCK_HELD))
        return 0;
    if (*cur_lock & WC_RNG_LOCK_ORPHANED)
        return OBJECT_ORPHANED_E;
#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
    if (rng->pid != getpid()) {
        int cas_ret;
        /* cas_ret is 0 iff this call landed the mark: _BEGIN seeds it
         * nonzero, the breaks below leave it so, and an aborted CAS (a
         * port's retry clause) reports its own nonzero code. */
        WC_CAS_WITH_RETRY_BEGIN(&rng->lock, *cur_lock, cas_ret) {
            if ((! (*cur_lock & WC_RNG_LOCK_HELD)) ||
                (*cur_lock & WC_RNG_LOCK_ORPHANED))
            {
                /* released meanwhile (a live holder after all), or already
                 * marked by another contender */
                break;
            }
            WC_CAS_WITH_RETRY_LOOP_FOREVER(
                wolfSSL_Atomic_Uint_CompareExchange, &rng->lock, *cur_lock,
                *cur_lock | WC_RNG_LOCK_ORPHANED, cas_ret);
        } WC_CAS_WITH_RETRY_END;
        if (! (*cur_lock & WC_RNG_LOCK_HELD))
            return 0;
        /* The invalidation goes with the mark: ours if we landed it,
         * otherwise the marker's (or, after an abort, the next contender's
         * -- the stale pid still stands and it will retry). */
        if ((cas_ret == 0) &&
            (! (*cur_lock & WC_RNG_LOCK_ENTROPY_INVALIDATED)))
        {
            if (wc_RNG_invalidate_entropy(rng) != 0)
                WOLFSSL_MSG("orphaned RNG entropy invalidation failed");
        }
        return OBJECT_ORPHANED_E;
    }
#else
    (void)rng;
#endif
    return 0;
}

int wc_RNG_lock_get(WC_RNG* rng, WC_RNG_lock_arg_t extra_bits)
{
    WC_RNG_lock_arg_t cur_lock;

    if (rng == NULL)
        return BAD_FUNC_ARG;

#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
    /* outermost blocking layer, when constructed with _USE_FULL_MUTEX:
     * contending getters sleep here rather than seeing BUSY_E. */
    if (rng->flags & WC_RNG_FLAG_FULL_MUTEX) {
        if (wc_LockMutex(&rng->mutex) != 0) {
            #ifdef WC_RNG_DEBUG_STATS
            ++rng->_stats_locks_refused; /* racy */
            #endif
            return BAD_MUTEX_E;
        }
    }
#endif

    /* extra_bits is allowed to assert WC_RNG_LOCK_REQUIRED, which is in the
     * reserved section. */
    extra_bits &= ~((1U << WC_RNG_LOCK_EXTRA_SHIFT) - 1U) |
        WC_RNG_LOCK_REQUIRED;

    cur_lock = WOLFSSL_ATOMIC_LOAD(rng->lock);

    {
        int orphan_ret = RngLockOrphanCheck(rng, &cur_lock);
        if (orphan_ret != 0) {
            #ifdef WC_RNG_DEBUG_STATS
            ++rng->_stats_locks_refused; /* racy */
            #endif
#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
            if ((rng->flags & WC_RNG_FLAG_FULL_MUTEX) &&
                (wc_UnLockMutex(&rng->mutex) != 0))
                WOLFSSL_MSG("RNG mutex unlock failed");
#endif
            return orphan_ret;
        }
    }

    if (cur_lock & WC_RNG_LOCK_ENTROPY_INVALIDATED) {
#ifdef WC_RNG_HAVE_NEXT_SEED
        WC_ATOMIC_INT_ARG NextSeedCurrent;
        if ((rng->flags & WC_RNG_FLAG_UPGRADE_FROM_NEXT_SEED) &&
            (wc_RNG_DRBG_NextSeedCurrent(rng, &NextSeedCurrent) == 0) &&
            (NextSeedCurrent == WC_DRBG_NEXT_SEED_READY)
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
            && (rng->entropy_epoch == current_entropy_epoch())
#endif
#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
            && (rng->pid == getpid())
#endif
           )
        {
            /* cheap inline recovery available. */
        }
        else
#endif
        {
            #ifdef WC_RNG_DEBUG_STATS
            ++rng->_stats_locks_refused; /* racy */
            #endif
#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
            if ((rng->flags & WC_RNG_FLAG_FULL_MUTEX) &&
                (wc_UnLockMutex(&rng->mutex) != 0))
                WOLFSSL_MSG("RNG mutex unlock failed");
#endif
            return NEEDS_RECOVERY_E;
        }
    }

    if ((! (cur_lock & WC_RNG_LOCK_HELD)) &&
        (wolfSSL_Atomic_Uint_CompareExchange(
            &rng->lock, &cur_lock,
            cur_lock | WC_RNG_LOCK_HELD | extra_bits)))
    {
        #ifdef WC_RNG_DEBUG_STATS
        ++rng->_stats_locks_taken;
        #endif

        /* If we arrived here via _UPGRADE_FROM_NEXT_SEED with a
         * pending NextSeed, there is a finite though minuscule chance that a
         * second invalidation left the RNG without a banked seed to consume.
         * In that case, the holder's generate falls through to the regular
         * inline forced-reseed machinery.  This is the same outcome as an
         * invalidation landing immediately after a successful acquire.
         */

        return 0;
    }

    #ifdef WC_RNG_DEBUG_STATS
    ++rng->_stats_locks_refused;
    #endif

#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
    /* CAS failure with the mutex held means a non-mutex claimant holds
     * the latch (mixed-discipline use); back out the mutex. */
    if ((rng->flags & WC_RNG_FLAG_FULL_MUTEX) &&
        (wc_UnLockMutex(&rng->mutex) != 0))
        WOLFSSL_MSG("RNG mutex unlock failed");
#endif

    if (cur_lock & WC_RNG_LOCK_HELD)
        return BUSY_E;
    else if (cur_lock & WC_RNG_LOCK_ENTROPY_INVALIDATED)
        return NEEDS_RECOVERY_E;
    else /* not reachable */
        return UNEXPECTED_STATE_E;
}

int wc_RNG_lock_get_conditional(WC_RNG* rng,
                                WC_RNG_lock_arg_t expected_extra_bits,
                                WC_RNG_lock_arg_t want_extra_bits)
{
    WC_RNG_lock_arg_t cur_lock, expected;

    if (rng == NULL)
        return BAD_FUNC_ARG;

#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
    /* outermost blocking layer, when constructed with _USE_FULL_MUTEX:
     * contending getters sleep here rather than seeing BUSY_E. */
    if (rng->flags & WC_RNG_FLAG_FULL_MUTEX) {
        if (wc_LockMutex(&rng->mutex) != 0) {
            #ifdef WC_RNG_DEBUG_STATS
            ++rng->_stats_locks_refused; /* racy */
            #endif
            return BAD_MUTEX_E;
        }
    }
#endif

    /* *_extra_bits are allowed to assert WC_RNG_LOCK_REQUIRED, which is in the
     * reserved section.  Additionally, expected_extra_bits is allowed to
     * include WC_RNG_LOCK_ENTROPY_INVALIDATED, for purposes of recovery. */
    expected_extra_bits &= ~((1U << WC_RNG_LOCK_EXTRA_SHIFT) - 1U) |
        WC_RNG_LOCK_REQUIRED | WC_RNG_LOCK_ENTROPY_INVALIDATED;
    want_extra_bits &= ~((1U << WC_RNG_LOCK_EXTRA_SHIFT) - 1U) |
        WC_RNG_LOCK_REQUIRED;

    cur_lock = WOLFSSL_ATOMIC_LOAD(rng->lock);

    {
        int orphan_ret = RngLockOrphanCheck(rng, &cur_lock);
        if (orphan_ret != 0) {
            #ifdef WC_RNG_DEBUG_STATS
            ++rng->_stats_locks_refused; /* racy */
            #endif
#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
            if ((rng->flags & WC_RNG_FLAG_FULL_MUTEX) &&
                (wc_UnLockMutex(&rng->mutex) != 0))
                WOLFSSL_MSG("RNG mutex unlock failed");
#endif
            return orphan_ret;
        }
    }

    if ((cur_lock & WC_RNG_LOCK_ENTROPY_INVALIDATED) &&
        (! (expected_extra_bits & WC_RNG_LOCK_ENTROPY_INVALIDATED)))
    {
        #ifdef WC_RNG_DEBUG_STATS
        ++rng->_stats_locks_refused; /* racy */
        #endif
#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
        if ((rng->flags & WC_RNG_FLAG_FULL_MUTEX) &&
            (wc_UnLockMutex(&rng->mutex) != 0))
            WOLFSSL_MSG("RNG mutex unlock failed");
#endif
        return NEEDS_RECOVERY_E;
    }

    expected = (cur_lock & (((1U << WC_RNG_LOCK_EXTRA_SHIFT) - 1U) &
                            ~(WC_RNG_LOCK_HELD |
                              WC_RNG_LOCK_ENTROPY_INVALIDATED))) |
        expected_extra_bits;

    if ((! (cur_lock & WC_RNG_LOCK_HELD)) &&
        (wolfSSL_Atomic_Uint_CompareExchange(
            &rng->lock, &expected,
            expected | WC_RNG_LOCK_HELD | want_extra_bits)))
    {
        #ifdef WC_RNG_DEBUG_STATS
        ++rng->_stats_locks_taken;
        #endif
        return 0;
    }

    #ifdef WC_RNG_DEBUG_STATS
    ++rng->_stats_locks_refused; /* racy */
    #endif

#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
    /* CAS failure with the mutex held means a non-mutex claimant holds
     * the latch (mixed-discipline use); back out the mutex. */
    if ((rng->flags & WC_RNG_FLAG_FULL_MUTEX) &&
        (wc_UnLockMutex(&rng->mutex) != 0))
        WOLFSSL_MSG("RNG mutex unlock failed");
#endif

    if ((cur_lock & WC_RNG_LOCK_ENTROPY_INVALIDATED) !=
        (expected & WC_RNG_LOCK_ENTROPY_INVALIDATED))
    {
        return NEEDS_RECOVERY_E;
    }
    else if (expected & WC_RNG_LOCK_HELD)
        return BUSY_E;
    else
        return UNEXPECTED_STATE_E;
}

/* Trivial lock-getter for internal use: no policy conditions (latched and
 * condemned instances are accepted); fails only on contention. */
int wc_RNG_lock_get_unconditional(WC_RNG* rng) {
    WC_RNG_lock_arg_t cur_lock;
    if (rng == NULL)
        return BAD_FUNC_ARG;
    cur_lock = WOLFSSL_ATOMIC_LOAD(rng->lock);
    if (cur_lock & WC_RNG_LOCK_HELD) {
        int orphan_ret = RngLockOrphanCheck(rng, &cur_lock);
        return (orphan_ret != 0) ? orphan_ret : BUSY_E;
    }
    if (! wolfSSL_Atomic_Uint_CompareExchange(
            &rng->lock, &cur_lock,
            cur_lock | WC_RNG_LOCK_HELD))
    {
        return BUSY_E;
    }
    return 0;
}

/* Trivial lock-putter for internal use.  WC_RNG_LOCK_HELD is guaranteed set
 * here (we hold it, and only the holder clears it), so the subtraction is an
 * exact bit-clear with no borrow -- concurrent writes to other bits (e.g. a
 * latch arrival) are preserved by the atomic RMW.  Do not copy this idiom to
 * any bit a leaseless actor can strip (e.g. _ENTROPY_RECOVERING): without the
 * guaranteed-set precondition, the subtraction borrows and corrupts the
 * word. */
void wc_RNG_lock_put_unconditional(WC_RNG* rng) {
    if (rng == NULL)
        return;
    wolfSSL_Atomic_Uint_FetchSub(&rng->lock, WC_RNG_LOCK_HELD);
}

/* Finish a release whose CAS committed: unlock, then report the recovery
 * obligation ahead of an unlock error so the caller still purges. */
static int rng_lock_put_result(WC_RNG* rng, WC_RNG_lock_arg_t new_lock)
{
    int ret = 0;

    (void)rng;

#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
    if (rng->flags & WC_RNG_FLAG_FULL_MUTEX) {
        ret = wc_UnLockMutex(&rng->mutex);
        if (ret != 0)
            WOLFSSL_MSG("RNG mutex unlock failed");
    }
#endif
    if (new_lock & WC_RNG_LOCK_ENTROPY_INVALIDATED)
        return NEEDS_RECOVERY_E;
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    /* An epoch not yet propagated here is the latch's obligation, delivered
     * lazily; the read is unleased (see rng_entropy_event_propagate()). */
    if (rng->entropy_epoch != current_entropy_epoch())
        return NEEDS_RECOVERY_E;
#endif
    return ret;
}

int wc_RNG_lock_put(WC_RNG* rng, WC_RNG_lock_arg_t extra_bits)
{
    WC_RNG_lock_arg_t cur_lock, new_lock;
    int cas_ret;
    if (rng == NULL)
        return BAD_FUNC_ARG;
    cur_lock = WOLFSSL_ATOMIC_LOAD(rng->lock);
    if (! (cur_lock & WC_RNG_LOCK_HELD))
        return OBJECT_NOT_LOCKED_E;

    #ifdef WC_RNG_DEBUG_STATS
    ++rng->_stats_locks_released;
    #endif

    WC_CAS_WITH_RETRY_BEGIN(&rng->lock, cur_lock, cas_ret) {
        /* _ORPHANED clears with _HELD: a release is a live holder's act, so
         * a post-fork contender's verdict was premature. */
        new_lock = cur_lock & (((1U << WC_RNG_LOCK_EXTRA_SHIFT) - 1U) &
                               ~(WC_RNG_LOCK_HELD | WC_RNG_LOCK_ORPHANED));
        /* extra_bits is allowed to assert WC_RNG_LOCK_REQUIRED, which is in the
         * reserved section. */
        extra_bits &= ~((1U << WC_RNG_LOCK_EXTRA_SHIFT) - 1U) |
            WC_RNG_LOCK_REQUIRED;
        new_lock |= extra_bits;
        WC_CAS_WITH_RETRY_LOOP_FOREVER(wolfSSL_Atomic_Uint_CompareExchange,
                                      &rng->lock, cur_lock, new_lock, cas_ret);
    } WC_CAS_WITH_RETRY_END;

    if (cas_ret != 0) {
        /* Aborted release (a port's retry clause): the latch is still ours
         * and new_lock was never installed.  Keep ownership consistent --
         * mutex included -- and percolate so the caller can retry the
         * put. */
        return cas_ret;
    }

    return rng_lock_put_result(rng, new_lock);
}

int wc_RNG_lock_put_conditional(WC_RNG* rng,
                                WC_RNG_lock_arg_t expected_extra_bits,
                                WC_RNG_lock_arg_t want_extra_bits)
{
    int cas_ret;
    WC_CAS_WITH_RETRY_EXTRA_DECLS;
    WC_RNG_lock_arg_t cur_lock, expected, new_lock;

    if (rng == NULL)
        return BAD_FUNC_ARG;

    cur_lock = WOLFSSL_ATOMIC_LOAD(rng->lock);
    if (! (cur_lock & WC_RNG_LOCK_HELD))
        return OBJECT_NOT_LOCKED_E;

    #ifdef WC_RNG_DEBUG_STATS
    ++rng->_stats_locks_released;
    #endif

    /* Note this CAS loop doesn't use WC_CAS_WITH_RETRY_*() (non-conformant code
     * pattern), so the WC_CAS_WITH_RETRY_* hook macros are invoked directly. */
    for (;;) {
        /* as in wc_RNG_lock_put(), _ORPHANED clears with _HELD */
        new_lock = cur_lock & (((1U << WC_RNG_LOCK_EXTRA_SHIFT) - 1U) &
                               ~(WC_RNG_LOCK_HELD | WC_RNG_LOCK_ORPHANED));
        /* want_extra_bits is allowed to assert WC_RNG_LOCK_REQUIRED, which is
         * in the reserved section. */
        want_extra_bits &= ~((1U << WC_RNG_LOCK_EXTRA_SHIFT) - 1U) |
            WC_RNG_LOCK_REQUIRED;
        new_lock |= want_extra_bits;

        /* The latch bits (and _ORPHANED, a post-fork contender's mark) are
         * transient and lease-free callers may flip them under the holder,
         * so they are carried through from the live word rather than
         * compared. */
        expected = WC_RNG_LOCK_HELD | expected_extra_bits |
            (cur_lock & (WC_RNG_LOCK_ENTROPY_INVALIDATED |
                         WC_RNG_LOCK_ENTROPY_RECOVERING |
                         WC_RNG_LOCK_ORPHANED));

        new_lock |= (expected_extra_bits & WC_RNG_LOCK_REQUIRED) |
            (cur_lock & (WC_RNG_LOCK_ENTROPY_INVALIDATED |
                         WC_RNG_LOCK_ENTROPY_RECOVERING));

        /* release preserves the sticky bit if the caller reports it held */
        if (wolfSSL_Atomic_Uint_CompareExchange(
                &rng->lock, &expected,
                new_lock))
        {
            return rng_lock_put_result(rng, new_lock);
        }
        /* Retry only when the mismatch is confined to the transient latch
         * bits; a mismatch anywhere else (_HELD, _REQUIRED, the extra
         * section) is the caller's error. */
        if ((expected & ~(WC_RNG_LOCK_ENTROPY_INVALIDATED |
                          WC_RNG_LOCK_ENTROPY_RECOVERING |
                          WC_RNG_LOCK_ORPHANED)) !=
            ((WC_RNG_LOCK_HELD | expected_extra_bits) &
             ~(WC_RNG_LOCK_ENTROPY_INVALIDATED |
               WC_RNG_LOCK_ENTROPY_RECOVERING |
               WC_RNG_LOCK_ORPHANED)))
        {
            break;
        }

        cur_lock = expected;

        cas_ret = WC_CAS_WITH_RETRY_FOREVER_CLAUSE;
        if (cas_ret != 0)
            return cas_ret;
        WC_CAS_WITH_RETRY_ITER_CLAUSE(&rng->lock, cur_lock, new_lock, cas_ret);
    }

    /* conditional release failed: the caller is still the holder, at both
     * layers -- the mutex stays held. */

    #ifdef WC_RNG_DEBUG_STATS
    --rng->_stats_locks_released;
    #endif

    return UNEXPECTED_STATE_E;
}

int wc_RNG_lock_read(const WC_RNG* rng, WC_RNG_lock_arg_t* state)
{
    if ((rng == NULL) || (state == NULL))
        return BAD_FUNC_ARG;
    *state = WOLFSSL_ATOMIC_LOAD(rng->lock);
    return 0;
}

int wc_RNG_lock_set_extra(WC_RNG* rng, WC_RNG_lock_arg_t extra_bits)
{
    WC_RNG_lock_arg_t cur_lock, new_lock;
    int cas_ret;
    if (rng == NULL)
        return BAD_FUNC_ARG;
    cur_lock = WOLFSSL_ATOMIC_LOAD(rng->lock);

    WC_CAS_WITH_RETRY_BEGIN(&rng->lock, cur_lock, cas_ret) {
        new_lock = cur_lock & ((1U << WC_RNG_LOCK_EXTRA_SHIFT) - 1U);
        /* extra_bits is allowed to assert WC_RNG_LOCK_REQUIRED, which is in the
         * reserved section. */
        extra_bits &= ~((1U << WC_RNG_LOCK_EXTRA_SHIFT) - 1U) |
            WC_RNG_LOCK_REQUIRED;
        new_lock |= extra_bits;

        WC_CAS_WITH_RETRY_LOOP_FOREVER(wolfSSL_Atomic_Uint_CompareExchange,
                                      &rng->lock, cur_lock, new_lock, cas_ret);
    } WC_CAS_WITH_RETRY_END;
    /* 0 unless a port's retry clause aborted; the lock word is then
     * untouched, so percolation is the whole handling. */
    return cas_ret;
}

int wc_RNG_lock_add_extra(WC_RNG* rng, WC_RNG_lock_arg_t extra_bits)
{
    WC_RNG_lock_arg_t cur_lock;
    int cas_ret;
    if (rng == NULL)
        return BAD_FUNC_ARG;
    cur_lock = WOLFSSL_ATOMIC_LOAD(rng->lock);

    /* extra_bits is allowed to assert WC_RNG_LOCK_REQUIRED, which is in the
     * reserved section. */
    extra_bits &= ~((1U << WC_RNG_LOCK_EXTRA_SHIFT) - 1U) |
        WC_RNG_LOCK_REQUIRED;

    WC_CAS_WITH_RETRY_BEGIN(&rng->lock, cur_lock, cas_ret) {
        WC_CAS_WITH_RETRY_LOOP_FOREVER(wolfSSL_Atomic_Uint_CompareExchange,
                                      &rng->lock, cur_lock,
                                      cur_lock | extra_bits, cas_ret);
    } WC_CAS_WITH_RETRY_END;
    /* see wc_RNG_lock_set_extra() re nonzero cas_ret. */
    return cas_ret;
}

int wc_RNG_lock_clear_extra(WC_RNG* rng, WC_RNG_lock_arg_t extra_bits)
{
    WC_RNG_lock_arg_t cur_lock;
    int cas_ret;
    if (rng == NULL)
        return BAD_FUNC_ARG;
    if (extra_bits & WC_RNG_LOCK_REQUIRED) {
        /* WC_RNG_LOCK_REQUIRED is sticky by contract */
        return BAD_FUNC_ARG;
    }
    cur_lock = WOLFSSL_ATOMIC_LOAD(rng->lock);

    extra_bits &= ~((1U << WC_RNG_LOCK_EXTRA_SHIFT) - 1U);

    WC_CAS_WITH_RETRY_BEGIN(&rng->lock, cur_lock, cas_ret) {
        WC_CAS_WITH_RETRY_LOOP_FOREVER(wolfSSL_Atomic_Uint_CompareExchange,
                                      &rng->lock, cur_lock,
                                      cur_lock & ~extra_bits, cas_ret);
    } WC_CAS_WITH_RETRY_END;
    /* see wc_RNG_lock_set_extra() re nonzero cas_ret. */
    return cas_ret;
}
#endif /* WC_RNG_HAVE_LOCK */

WOLFSSL_API int wc_RNG_invalidate_entropy(WC_RNG* rng) {
    int ret = 0;
    word32 status_at_start;
#ifdef WC_RNG_HAVE_LOCK
  #ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    /* Load the event epoch before any purge: an increment mid-delivery leaves
     * the stamp stale, forcing a conservative propagation. */
    wc_RNG_entropy_epoch_t ev_epoch = current_entropy_epoch();
  #endif
  #if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
    pid_t my_pid = getpid();
  #endif
#endif

    if (rng == NULL)
        return BAD_FUNC_ARG;

    status_at_start = rng->status;
    if (status_at_start == WC_DRBG_NOT_INIT) {
#ifdef WC_RNG_HAVE_LOCK
        /* no state to purge, but the lock word is live across a _PRESERVE_LOCK
         * reinit and is the record: mark it, so an event that lands mid-reinit
         * latches the reborn object.  _InitRng() clears an inherited latch
         * before it acquires any material, so a latch set before the reinit
         * began is discharged by the fresh instantiation, and one set after the
         * reinit began survives it, forcing the first generate on the reborn
         * instance to reseed.  Either way the event is not lost.
         */
        goto only_mark_lock_word;
#else
        /* not a usable instance, nothing instantiated, nothing to mark stale,
         * vacuously complete. */
        return 0;
#endif
    }

#if defined(HAVE_HASHDRBG) && !defined(WC_RNG_HAVE_LOCK)
    /* Without the lock facility there is no latch, so a saturated reseedCtr
     * (and, if configured, entropy_epoch) is the only way to force invalidation
     * semantics on the consumer.  With it, the latch asserted below in the
     * WC_RNG_HAVE_LOCK CAS is tested by every generate, leased or not, so the
     * counter stays what SP 800-90A says it is -- reseed budget -- and
     * invalidation never spends runway.  Either way the purges here are best
     * effort, and are followed by deterministic purges in Hash_DRBG_Reseed()
     *
     * If a lock is held, the holder will learn of the invalidation no later
     * than unlock time (wc_RNG_lock_put() reports both the latch and, with
     * the entropy epoch, an unpropagated increment), whereupon it can
     * implement its own mitigation strategy.
     *
     * In practical terms, the holder's first post-invalidation call to
     * wc_RNG_GenerateBlock() is likely to detect the invalidation via the
     * wc_RNG_entropy_needs_recovery() check in wc_RNG_GenerateBlock(), and
     * recover inline.
     *
     * In either case, the state purges here are best effort, and are followed
     * by deterministic purges in Hash_DRBG_Reseed() (the sole recovery path
     * from _ENTROPY_INVALIDATED), strictly serialized against concurrent
     * recovery attempts.
     */
    /* (No DRBG -- direct-RDRAND et al. -- schedules nothing and succeeds:
     * nothing whose staleness the mark would record.  Any applicable
     * auxiliary-state purges below still run.) */
    ret = wc_RNG_DRBG_ScheduleReseed_local(rng);
#endif /* HAVE_HASHDRBG && !WC_RNG_HAVE_LOCK */

#ifdef WC_RNG_HAVE_POOL
    {
        int ret2 = PoolPurge(rng);
        if ((ret2 != 0) && (ret == 0))
            ret = ret2;
    }
#endif

#ifdef WC_RNG_HAVE_NEXT_SEED
    NextStirPurge(rng);

    {
        int ret2 = NextSeedPurge(rng);
        if ((ret2 != 0) &&
            (ret2 != WC_NO_ERR_TRACE(ALREADY_E)) &&
            (ret == 0))
        {
            ret = ret2;
        }
    }
#endif /* WC_RNG_HAVE_NEXT_SEED */

#ifdef WC_RNG_HAVE_LOCK
only_mark_lock_word:

    /* Assert _ENTROPY_INVALIDATED last: latch-after-purge makes the latch a
     * provenance marker.  Any consumer that observes the latch observes
     * post-purge apertures, so a READY it then claims necessarily postdates
     * this event; a consumer that raced ahead of the latch loses its claim
     * to the purge above and is refused at its release CAS (see
     * wc_RNG_DRBG_NextSeedNow_AddIn()); and an event landing mid-reseed
     * strips _ENTROPY_RECOVERING here, so the recovery's exit CAS refuses
     * the clear.  No interleaving recovers from pre-event material. */

    {
        WC_RNG_lock_arg_t cur_lock;
        int cas_ret;
        WC_CAS_WITH_RETRY_BEGIN_INIT_CUR(&rng->lock, cur_lock, cas_ret) {
            WC_CAS_WITH_RETRY_LOOP_FOREVER(
                wolfSSL_Atomic_Uint_CompareExchange, &rng->lock, cur_lock,
                (cur_lock & ~WC_RNG_LOCK_ENTROPY_RECOVERING) |
                WC_RNG_LOCK_ENTROPY_INVALIDATED,
                cas_ret);
        } WC_CAS_WITH_RETRY_END;
        if ((cas_ret != 0) && (ret == 0))
            ret = cas_ret;
    #ifdef WC_RNG_HAVE_ENTROPY_EPOCH
        if (cas_ret == 0) {
            /* Stamp the propagated epoch: one increment delivers once, and the
             * latch carries the recovery obligation from here (see
             * wc_RNG_entropy_needs_recovery()).  Plain write, racing a
             * lease-holder's own stamp in Hash_DRBG_Reseed(): benign both
             * ways -- the loser costs at worst one extra propagation or
             * one extra recovery, never unsound output.  The member is a
             * plain word rather than an atomic by design: some target
             * toolchains reject the atomic accessors on a non-atomic struct
             * member, the single writer under the lease needs no RMW, and
             * leaseless readers tolerate staleness as above. */
            rng->entropy_epoch = ev_epoch;
        }
    #endif
#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
        if (cas_ret == 0) {
            /* Update the PID: one change delivers once, and the latch carries
             * the recovery obligation from here. */
            rng->pid = my_pid;
        }
#endif
        if (cas_ret != 0) {
            /* If the latch failed, the RNG must be condemned, because the latch
             * is the only race-free mark of invalidation (the reseedCtr is
             * subject to lost-update races).  DRBG_FAILED is the remaining stop
             * no interleaving can lift: sticky until a full recovery.
             *
             * This is the one leaseless outsider write of DRBG_FAILED; the race
             * against a lease-holder is benign both ways (a completing reseed's
             * OK overwrite means the state was genuinely re-derived from
             * post-event material; a FAILED overwrite of OK costs one spurious
             * reinit, never unsound output).  In the kernel build, bank
             * instances are retired and recovered by the entropy daemon's
             * out-of-service pass; a leaf's owner sees hard RNG_FAILURE_E and
             * reinitializes.
             */
            if (status_at_start != WC_DRBG_NOT_INIT)
                rng->status = DRBG_FAILED;
        }
    }
#else /* !WC_RNG_HAVE_LOCK */
    if ((ret != 0) && (rng->status == DRBG_OK)) {
        rng->status = DRBG_FAILED; /* no latch exists, and the purge encountered
                                    * a complication -- shut down the RNG. */
        return RNG_FAILURE_E;
    }
#endif /* !WC_RNG_HAVE_LOCK */

    return ret;
}

/* Propagate any pending global entropy event (epoch increment or PID change)
 * into this instance, converting {stale epoch, unlatched} to {latched, swept}:
 * wc_RNG_invalidate_entropy() purges the pool and both apertures, asserts the
 * latch last (latch-after-purge), and stamps the propagated epoch, so one
 * increment delivers once.  Idempotent, and callable without owning the
 * instance.  Returns 0 when no event is pending; otherwise NEEDS_RECOVERY_E --
 * if delivery failed, the instance was condemned (latch-or-condemn), and that
 * verdict surfaces via wc_RNG_Status(). */
static WC_MAYBE_UNUSED int rng_entropy_event_propagate(WC_RNG* rng)
{
    int ret = 0;
    if (! wc_RNG_DRBG_Present(rng))
        return 0;
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    if (rng->entropy_epoch != current_entropy_epoch())
        ret = NEEDS_RECOVERY_E;
#endif
#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
    if (rng->pid != getpid())
        ret = NEEDS_RECOVERY_E;
#endif

    if (ret == 0)
        return 0;

    ret = wc_RNG_invalidate_entropy(rng);
    if (ret == 0)
        return NEEDS_RECOVERY_E;
    else
        return ret;
}

WOLFSSL_API int wc_RNG_entropy_needs_recovery(WC_RNG* rng) {
    int ret;
    if (rng == NULL)
        return BAD_FUNC_ARG;
    ret = wc_RNG_Status(rng);
    if ((ret != 0) && (ret != WC_NO_ERR_TRACE(NOT_READY_E)))
        return ret;
    if (! wc_RNG_DRBG_Present(rng))
        return 0;
#if defined(WC_RNG_HAVE_ENTROPY_EPOCH) || \
    (defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID))
  #if defined(WC_RNG_HAVE_LOCK) && defined(HAVE_HASHDRBG)
    /* Detection is also delivery: a stale epoch is materialized into the
     * latched, swept state here, so that every aperture consulted after a
     * nonzero return is post-purge. */
    ret = rng_entropy_event_propagate(rng);
    if (ret != 0)
        return ret;
  #else
    #ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    if (rng->entropy_epoch != current_entropy_epoch())
        return NEEDS_RECOVERY_E;
    #endif
    #if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
    if (rng->pid != getpid())
        return NEEDS_RECOVERY_E;
    #endif
  #endif
#endif
#ifdef WC_RNG_HAVE_LOCK
    if (WOLFSSL_ATOMIC_LOAD(rng->lock) & WC_RNG_LOCK_ENTROPY_INVALIDATED)
        return NEEDS_RECOVERY_E;
#endif
#ifdef HAVE_HASHDRBG
    if (rng->reseedCtr >= WC_RESEED_INTERVAL)
        return NEEDS_RECOVERY_E;
#endif

    return 0;
}

#ifdef WC_RNG_HAVE_FREE_HOOK
/* This routine is used for mitigation of RNG cloning events, particularly by
 * hypervisors. */
WOLFSSL_API int wc_RNG_register_free_hook(WC_RNG* rng,
                                          wc_RNG_free_hook_cb_t free_hook,
                                          void *arg)
{
    if (rng == NULL)
        return BAD_FUNC_ARG;
    rng->free_hook = free_hook;
    rng->free_hook_arg = arg;
    return 0;
}
#endif /* WC_RNG_HAVE_FREE_HOOK */

#ifdef WC_RNG_HAVE_POOL

    /* In-boundary asynchronous DRBG output pool (wc_RNG_Pool_*()): a circular
     * buffer of pre-generated output, held and zeroized under the module's CSP
     * discipline and consumed destructively (each delivered or discarded byte
     * is burned).
     *
     * Writer state coherence is enforced with a CAS; reader exclusivity is
     * enforced by the umbrella WC_RNG.lock, or absent that, by caller contract.
     *
     * The reader is lock-free -- two plain loads of {head, epoch} bracketing
     * the copy, then a plain store of {tail, epoch} exclusively written by the
     * reader.  The writer CASes its publication, carrying the epoch it read; a
     * purge during its generate results in an epoch mismatch, whereupon BUSY_E
     * is returned to the caller.
     *
     * _Alloc() sizes the ring (2..32767 bytes), with positions running in [0,
     * 2*size) and packing into 16 bits.  _Collect() tops up the pool from rng's
     * own DRBG; _Collect2() tops dest's ring up from an independent src
     * instance, generating directly into the free span and publishing with a
     * single CAS -- callable WITHOUT any lease on dest (contending writers
     * return BUSY_E on CAS failure; the final write of every published byte is
     * certified DRBG output).  _Extract() (lease-holder only) delivers up to *n
     * bytes destructively, burning each byte on the way out, and fails closed
     * on an out-of-service DRBG; *n = 0 on empty, for fall-through to a direct
     * generate.  _Current() reports the published count (racy snapshot).  No
     * special free API: the ring lives until wc_FreeRng(), eliminating
     * deallocation races by construction.
     *
     * Two words track FIFO state:
     *
     *   poolHead = {head, epoch}   written by the writer (publish, CAS) and by
     *                               PoolPurge() (epoch bump, CAS)
     *   poolTail = {tail, epoch}   written by the reader alone, plain store
     *
     * Position and epoch share one word, so the pairs are always mutually
     * consistent -- there is no torn snapshot to reason about.
     *
     * head and tail are free-running positions in [0, 2*poolSize), advanced by
     * conditional subtraction -- no division, and no modulus constraint on
     * poolSize.  The writer publishes only into free space, so head can never
     * pass tail + poolSize and the two can never lap.
     *
     * wc_RNG_lock_put{,_conditional}() return NEEDS_RECOVERY_E to the reader if
     * an invalidation occurred after lock but before release (contingent on
     * WC_RNG_HAVE_LOCK).  State coherence for the lock-free writers and purgers
     * hinges on the CAS and epoch counter protocol in PoolPurge() and
     * wc_RNG_Pool_Collect2().
     *
     * The reader never writes poolHead and never CASes anything, leveraging
     * exclusivity enforced by WC_RNG.lock or arranged by caller contract.  It
     * brackets its copy with leading and trailing loads of poolHead and
     * compares the epoch: a purge that landed anywhere in between is caught,
     * providing for early, pre-unlock failure upon invalidation.  The epoch is
     * 16 bits, so defeating this early failure requires exactly k * 65536
     * purges (k a positive integer) inside one copy-and-burn of at most
     * poolSize bytes (implausible).
     *
     * PoolPurge() bumps epoch and touches nothing else.  It does not reset the
     * counters: leaving them monotonic keeps the reader's burn span [tail,
     * tail+m) and the writer's generate span [head, head+m') disjoint across
     * the event, so a purge can never cause one to erase the other's bytes.
     * Stale pre-purge material is discarded by the reader instead, which
     * resynchronizes tail to head on any epoch change -- whether it observed
     * the purge mid-serve or merely arrives afterwards.
     *
     * The writer still CASes, and its publication carries the epoch it read.  A
     * purge during its generate makes that CAS fail, and it abandons rather
     * than publishing material that predates the event.  This protocol is
     * airtight in the same sense as the credited next-seed aperture
     * (NextSeedPurge()): no invalidation can go unobserved by either side.
     *
     * Lifecycle is arbitrated by the same word.  poolHead carries a 2-bit
     * state above the epoch:
     *
     *   LIVE      the ring is allocated and idle;
     *   CLAIMED   a party is mutating the buffer or the pointer -- a
     *             writer across its generate, or _Alloc() across its two
     *             stores;
     *   UNALLOC   no ring (the sentinel _InitRng() installs, atomically and
     *             outside its wipe, so the word never transits a forgeable
     *             LIVE-and-empty 0);
     *   TORNDOWN  freed by wc_FreeRng(); refuses _Alloc() until the next
     *             _InitRng() installs UNALLOC, so a collector cannot
     *             re-equip an instance between its free and its wipe.
     *
     * A writer claims by one CAS at entry (CLAIMED already set: BUSY_E, no
     * generate wasted -- writers are mutually exclusive by construction) and
     * releases by CAS at every exit.  Only PoolPurge() may change the word
     * while it is CLAIMED, and it preserves the state bits.  wc_FreeRng()
     * takes LIVE -> TORNDOWN by one CAS before any irreversible teardown
     * step; a held claim makes that CAS fail and wc_FreeRng() returns
     * BUSY_E having mutated nothing -- the established "try once, caller
     * retries" contract, never a spin (the writer may be a preemptible
     * kthread; a spin from atomic context on it is the one spin the kernel
     * forbids).  The writer's hold is bounded because it generates under
     * WC_RNG_FLAG_FAIL_FAST: one Hash_DRBG_Generate(), no in-line reseed.
     * Nothing here contends with the reader: the reader never touches the
     * state bits, and the extract side of a lock-required instance is the
     * lease holder, exactly as before.
     */

wc_static_assert(sizeof(WC_ATOMIC_UINT_ARG) >= 4);

/* position -> ring index.  Positions run in [0, 2*poolSize). */
static WC_INLINE word32 PoolAt(word32 pos, word32 poolSize)
{
    return (pos >= poolSize) ? (pos - poolSize) : pos;
}

/* advance a position, wrapping at 2*poolSize. */
static WC_INLINE word32 PoolAdvance(word32 pos, word32 by, word32 poolSize)
{
    word32 lim = poolSize * 2U;
    pos += by;
    return (pos >= lim) ? (pos - lim) : pos;
}

static WC_INLINE word32 PoolUsed(word32 head, word32 tail, word32 poolSize)
{
    /* Note, the modular subtraction is unambiguous because the only publisher
     * (wc_RNG_Pool_Collect2()) carefully bounds itself to the free span, so
     * head never passes tail + poolSize. */
    return (head >= tail) ? (head - tail) : (head + (poolSize * 2U) - tail);
}

/* Wipe the retired span [tail, head): pooled bytes are finished DRBG output
 * at rest, and a retiring event (invalidation, fork, credited reseed) has a
 * sibling lineage that may serve its identical copy -- CSP by the doctrine
 * at NextSeedPurge().  Race-free by ownership: the single reader is the
 * only mover of tail, and writers write only past head. */
static WC_INLINE void PoolWipeRetired(WC_RNG *rng, word32 tail, word32 head)
{
    word32 used = PoolUsed(head, tail, (word32)rng->poolSize);
    word32 t = (tail >= (word32)rng->poolSize) ?
        (tail - (word32)rng->poolSize) : tail;
    word32 seg = (word32)rng->poolSize - t;
    if (seg > used)
        seg = used;
    if (seg > 0)
        ForceZero(rng->pool + t, seg);
    if (used > seg)
        ForceZero(rng->pool, used - seg);
}

/* Retire pooled output: any event after which pre-event bytes must not be
 * served -- state invalidation, fork, a credited reseed recovering from
 * invalidation, the reader's
 * fail-closed path.  Bumping epoch is the whole operation; see above for why
 * the counters are deliberately left alone. */
static WARN_UNUSED_RESULT int PoolPurge(WC_RNG* rng)
{
    WC_ATOMIC_UINT_ARG cur, want;
    int ret;

    WC_CAS_WITH_RETRY_BEGIN_INIT_CUR(&rng->poolHead, cur, ret) {
        if (! WC_RNG_POOL_HAS_RING(cur)) {
            /* no ring: nothing to retire */
            ret = 0;
            break;
        }
        /* state bits (a held claim) are preserved: the claimant's release
         * CAS then fails on the epoch and it abandons. */
        want = WC_RNG_POOL_STATE(cur) |
               WC_RNG_POOL_PACK(WC_RNG_POOL_POS(cur),
                                WC_RNG_POOL_EPOCH(cur) + 1U);
        WC_CAS_WITH_RETRY_LOOP_FOREVER(wolfSSL_Atomic_Uint_CompareExchange,
                                      &rng->poolHead, cur, want, ret);
    } WC_CAS_WITH_RETRY_END;

    return ret;
}

/* Map a non-UNALLOC poolHead state to the code _Alloc() reports for it. */
static WC_INLINE int PoolAllocRefusal(WC_ATOMIC_UINT_ARG w)
{
    if (WC_RNG_POOL_STATE(w) == WC_RNG_POOL_STATE_TORNDOWN)
        return BAD_STATE_E; /* freed; awaiting (re)instantiation */
    else
        return ALREADY_E;   /* LIVE, or CLAIMED by a writer or allocator */
}

int wc_RNG_Pool_Alloc(WC_RNG* rng, word32 size)
{
    WC_ATOMIC_UINT_ARG cur, want;
    byte *buf;
    int ret;

    if ((rng == NULL) || (size < 2) || (size > 32767U))
        return BAD_FUNC_ARG; /* halves are word16; current in [0, size] */

    cur = WOLFSSL_ATOMIC_LOAD(rng->poolHead);
    if (WC_RNG_POOL_STATE(cur) != WC_RNG_POOL_STATE_UNALLOC)
        return PoolAllocRefusal(cur);

    /* Allocate unclaimed (XMALLOC may sleep), then claim for the two stores.
     * A losing allocator frees its own buffer; the winner's pointer is never
     * clobbered. */
    buf = (byte*)XMALLOC(size, rng->heap, DYNAMIC_TYPE_RNG);
    if (buf == NULL)
        return MEMORY_E;

    cur = WC_RNG_POOL_STATE_UNALLOC;
    if (! wolfSSL_Atomic_Uint_CompareExchange(
            &rng->poolHead, &cur,
            WC_RNG_POOL_STATE_CLAIMED | WC_RNG_POOL_PACK(0, 0)))
    {
        XFREE(buf, rng->heap, DYNAMIC_TYPE_RNG);
        return PoolAllocRefusal(cur);
    }

    rng->pool = buf;
    rng->poolSize = (word16)size;
    WOLFSSL_ATOMIC_STORE(rng->poolTail, WC_RNG_POOL_PACK(0, 0));

    /* publish LIVE.  A purge can land while we hold the claim (epoch
     * bump, state preserved), so release by CAS loop, carrying whatever
     * epoch is there; the ring is empty either way. */
    WC_CAS_WITH_RETRY_BEGIN_INIT_CUR(&rng->poolHead, cur, ret) {
        want = WC_RNG_POOL_STATE_LIVE |
               WC_RNG_POOL_PACK(0, WC_RNG_POOL_EPOCH(cur));
        WC_CAS_WITH_RETRY_LOOP_FOREVER(wolfSSL_Atomic_Uint_CompareExchange,
                                      &rng->poolHead, cur, want, ret);
    } WC_CAS_WITH_RETRY_END;
    if (ret != 0) {
        /* unreachable with a forever loop; keep the ring consistent. */
        return ret;
    }
    /* tail may now trail head's epoch by a purge that landed under the
     * claim -- the reader resyncs on its next visit, as for any purge. */

    return 0;
}

int wc_RNG_Pool_Collect2(WC_RNG* rng_dest, WC_RNG* rng_src, word32 n)
{
    if ((rng_dest == NULL) || (rng_src == NULL))
        return BAD_FUNC_ARG;

    /* The writer holds the dest claim across its generate, so the generate
     * must be bounded: it runs under WC_RNG_FLAG_FAIL_FAST on the source (no
     * in-line reseed, no KAT), set transiently here if the source does not
     * carry it.  The transient RMW on src->flags is legal exactly when
     * generating from src is: on a lock-required source the caller holds the
     * lease (checked here, and again by the generate); on an unlocked source
     * the caller's own exclusivity contract covers the generate and covers
     * this.  Source upkeep is the source owner's job: _Collect2() never
     * reseeds it. */
    {
        int lock_ret = rng_lock_required_check(rng_src);
        if (lock_ret != 0)
            return lock_ret;
    }

#ifdef WC_RNG_HAVE_RBGC
    /* Pool data is served directly as DRBG output, via wc_RNG_Pool_Extract().
     * To preserve the destination's provenance guarantee (SP 800-90C
     * sect. 7.3.1 item 16, no output to a predecessor), the generator stratum
     * must not be deeper than the destination stratum.  Contrast with stir data
     * (wc_RNG_DRBG_ReseedRBGC_local() uncredited path), which has and imparts
     * no provenance. */
    if (rng_src->RBGCStratum > rng_dest->RBGCStratum)
        return BAD_FUNC_ARG;

  #ifdef HAVE_FIPS
    /* When FIPS and rng_src != rng_dest, use a narrowed subset of the
     * SP-800-90C RBGC seed source criteria to determine eligibility of
     * rng_src */
    if ((rng_src != rng_dest) && (rng_src != rng_dest->RBGC_parent)) {
        return WRONG_TYPE_OBJECT_E;
    }
  #endif /* HAVE_FIPS */

#else /* !WC_RNG_HAVE_RBGC */

  #ifdef HAVE_FIPS
    /* No RBGC tree, hence no seed-source relation to validate: only self-pool
     * allowed. */
    if (rng_src != rng_dest)
        return WRONG_TYPE_OBJECT_E;
  #endif /* HAVE_FIPS */

#endif /* !WC_RNG_HAVE_RBGC */

    {
        WC_ATOMIC_UINT_ARG snap, cur, want;
        word32 head, epoch, tail, free_sz, m, done = 0;
        word32 poolSize;
        byte *pool;
        word32 restore_flag_bits;
        int ret;

        WC_ATOMIC_UINT_ARG tw;

        snap = WOLFSSL_ATOMIC_LOAD(rng_dest->poolHead);
        if (! WC_RNG_POOL_HAS_RING(snap))
            return BAD_STATE_E;
        if (WC_RNG_POOL_STATE(snap) == WC_RNG_POOL_STATE_CLAIMED)
            return BUSY_E; /* another writer, or an allocator, is active */

        if (n == 0)
            return 0;

        head = WC_RNG_POOL_POS(snap);
        epoch = WC_RNG_POOL_EPOCH(snap);
        tw = WOLFSSL_ATOMIC_LOAD(rng_dest->poolTail);

        if (WC_RNG_POOL_EPOCH(tw) != epoch) {
            /* A purge landed and the reader has not yet acknowledged it.  Its
             * resync discards everything published before the purge -- which
             * would include anything we published now -- so there is no useful
             * work here until a read happens.  Reporting NOT_READY_E rather
             * than success also keeps a collector that polls fullness from
             * spinning: wc_RNG_Pool_Current() reports empty across this
             * window, while tail still describes the retired span, so a
             * free-span computation from it would say full.  Those two
             * disagree only here, and only until the reader resyncs. */
            return NOT_READY_E;
        }

        tail = WC_RNG_POOL_POS(tw);

        /* Free span from the pre-claim snapshot.  Conservative: the reader
         * can only enlarge it, and head cannot move under our claim. */
        free_sz = (word32)rng_dest->poolSize
                  - PoolUsed(head, tail, (word32)rng_dest->poolSize);
        if (free_sz == 0)
            return 0; /* full: success no-op, no claim taken */
        m = (free_sz > n) ? n : free_sz;

        /* Claim.  From here to the release, the pointer and size are stable
         * (wc_FreeRng() and _Alloc() refuse while CLAIMED), so snapshot them
         * once: a reinstantiation that lands after our release must not be
         * able to tear the loop. */
        if (! wolfSSL_Atomic_Uint_CompareExchange(
                &rng_dest->poolHead, &snap,
                WC_RNG_POOL_STATE_CLAIMED |
                WC_RNG_POOL_PACK(WC_RNG_POOL_POS(snap),
                                 WC_RNG_POOL_EPOCH(snap))))
        {
            return BUSY_E; /* lost to a writer, an allocator, or a purge */
        }
        pool = rng_dest->pool;
        poolSize = (word32)rng_dest->poolSize;

        if (! (rng_src->flags & WC_RNG_FLAG_FAIL_FAST)) {
            restore_flag_bits = WC_RNG_FLAG_FAIL_FAST;
            rng_src->flags |= restore_flag_bits;
        }
        else
            restore_flag_bits = 0U;

        /* generate directly into the unpublished span (up to two contiguous
         * segments), then publish the whole of it with one CAS. */
        ret = 0;
        while (done < m) {
            word32 at = PoolAt(PoolAdvance(head, done, poolSize), poolSize);
            word32 chunk = poolSize - at;
            if (chunk > m - done)
                chunk = m - done;
            ret = wc_RNG_GenerateBlock(rng_src, pool + at, chunk);
            if (ret != 0) {
                /* Abandon in place.  The written bytes lie beyond head and
                 * are therefore unpublished -- benign in-boundary content
                 * awaiting overwrite.  Not burned: the reader's burn span and
                 * ours are disjoint, and zeroing here would be
                 * indistinguishable from published zeros to the next writer. */
                break;
            }
            done += chunk;
        }

        if (restore_flag_bits)
            rng_src->flags &= ~restore_flag_bits;

        /* Release, on every path.  Only PoolPurge() can have moved the word
         * while we held the claim, and it preserves the state bits, so the
         * loop can only see CLAIMED with our pos and some epoch.  Our epoch
         * intact and the generate complete: publish.  Otherwise the bytes are
         * pre-event (or incomplete) and stay unpublished. */
        {
            int published = 0;
            int cas_ret;
            WC_CAS_WITH_RETRY_BEGIN_INIT_CUR(&rng_dest->poolHead, cur, cas_ret) {
                if ((ret == 0) && (WC_RNG_POOL_EPOCH(cur) == epoch)) {
                    want = WC_RNG_POOL_STATE_LIVE |
                           WC_RNG_POOL_PACK(PoolAdvance(head, m, poolSize),
                                            epoch);
                    published = 1;
                }
                else {
                    want = WC_RNG_POOL_STATE_LIVE |
                           WC_RNG_POOL_PACK(WC_RNG_POOL_POS(cur),
                                            WC_RNG_POOL_EPOCH(cur));
                    published = 0;
                }
                WC_CAS_WITH_RETRY_LOOP_FOREVER(
                    wolfSSL_Atomic_Uint_CompareExchange,
                    &rng_dest->poolHead, cur, want, cas_ret);
            } WC_CAS_WITH_RETRY_END;
            if (cas_ret != 0)
                return cas_ret; /* unreachable with a forever loop */
            if (ret != 0)
                return ret;     /* the source's verdict is most salient */
            if (! published)
                return BUSY_E;  /* a purge landed during the generate */
        }

        return 0;
    }
}

int wc_RNG_Pool_Collect(WC_RNG* rng, word32 n)
{
    return wc_RNG_Pool_Collect2(rng, rng, n);
}

int wc_RNG_Pool_Extract(WC_RNG* rng, byte* out, word32* n)
{
    WC_ATOMIC_UINT_ARG w1, w2, tw;
    word32 head, epoch, tail, avail, m, done = 0;
    int ret;

    if ((rng == NULL) || (out == NULL) || (n == NULL))
        return BAD_FUNC_ARG;
    {
        int lock_ret = rng_lock_required_check(rng);
        if (lock_ret != 0)
            return lock_ret;
    }
    /* The reader never consults or changes the state bits beyond this: on a
     * lock-required instance it is the lease holder, and the lease is what
     * serializes it against teardown; a claim (writer or allocator) is
     * invisible to it by design. */
    if (! WC_RNG_POOL_HAS_RING(WOLFSSL_ATOMIC_LOAD(rng->poolHead)))
        return BAD_STATE_E;

#if defined(HAVE_HASHDRBG) && \
    (defined(WC_RNG_HAVE_ENTROPY_EPOCH) || \
     (defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)))
    /* Propagate any pending epoch increment or PID change before serving:
     * pre-increment pooled bytes are pre-event output.  We short circuit return
     * when a propagation occurs, because NEEDS_RECOVERY_E is the more
     * informative error.
     */
    ret = rng_entropy_event_propagate(rng);
    if (ret != 0)
        return ret;
#endif /* HAVE_HASHDRBG && (WC_RNG_HAVE_ENTROPY_EPOCH || HAVE_GETPID) */

    /* Fail closed: no serving output on behalf of an out-of-service DRBG, and
     * its pooled output is unusable material at rest.  A writer mid-fill sees
     * the epoch move and abandons rather than publishing. */
    if (wc_RNG_DRBG_Present(rng) && (rng->status != DRBG_OK)) {
        ret = PoolPurge(rng);
        if (ret != 0)
            return ret;
        /* Reader-owned fail-closed wipe and resync of whatever was
         * pending. */
        tw = WOLFSSL_ATOMIC_LOAD(rng->poolTail);
        w1 = WOLFSSL_ATOMIC_LOAD(rng->poolHead);
        PoolWipeRetired(rng, WC_RNG_POOL_POS(tw), WC_RNG_POOL_POS(w1));
        WOLFSSL_ATOMIC_STORE(rng->poolTail,
                             WC_RNG_POOL_PACK(WC_RNG_POOL_POS(w1),
                                              WC_RNG_POOL_EPOCH(w1)));
        return RNG_FAILURE_E;
    }

    /* GenRBG.5(b), in band: pooled bytes are finished RBG output,
     * generated on certifications a standing entropy-source hold holds
     * suspect, and pre-generated output admits no in-band recovery --
     * refuse retryably.  Enforced here at the emission path itself, like
     * the generate-path hold, so unwrapped callers (FIPS_NO_WRAPPERS
     * harness builds, boundary-internal consumers) get it too; the
     * service wrapper's own refusal remains for boundaries paired with
     * an older random.c.  After the fail-closed block above, so an
     * out-of-service instance is never masked by the hold's retryable
     * refusal.  User-stratum instances are oblivious to the hold: their
     * pooled output draws no credit from the module source.  A single
     * atomic load when clear; dormant arms compile it away. */
    if (
#ifdef WC_RNG_HAVE_RBGC
        (rng->RBGCStratum < WC_RNG_RBGC_USER_SEED_STRATUM) &&
#endif
        WC_RNG_ENTROPY_HELD())
    {
#ifdef WC_RNG_DEBUG_STATS
        rng->_stats_pool_bytes_missed += *n;
#endif
        return NOT_READY_E;
    }

    tw = WOLFSSL_ATOMIC_LOAD(rng->poolTail);
    w1 = WOLFSSL_ATOMIC_LOAD(rng->poolHead);
    head = WC_RNG_POOL_POS(w1);
    epoch = WC_RNG_POOL_EPOCH(w1);

    if (WC_RNG_POOL_EPOCH(tw) != epoch) {
        /* A purge landed since our last visit.  Everything published before
         * it is retired: resynchronize to head and report empty.  Anything
         * the writer publishes after this point is post-event and stands. */
        PoolWipeRetired(rng, WC_RNG_POOL_POS(tw), head);
        WOLFSSL_ATOMIC_STORE(rng->poolTail, WC_RNG_POOL_PACK(head, epoch));
#ifdef WC_RNG_DEBUG_STATS
        rng->_stats_pool_bytes_missed += *n;
#endif
        return NOT_READY_E;
    }

    tail = WC_RNG_POOL_POS(tw);
    avail = PoolUsed(head, tail, (word32)rng->poolSize);
    if (avail == 0) {
#ifdef WC_RNG_DEBUG_STATS
        rng->_stats_pool_bytes_missed += *n;
#endif
        return NOT_READY_E;
    }
    m = (avail > *n) ? *n : avail;

    while (done < m) {
        word32 at = PoolAt(PoolAdvance(tail, done, (word32)rng->poolSize),
                           (word32)rng->poolSize);
        word32 chunk = (word32)rng->poolSize - at;
        if (chunk > m - done)
            chunk = m - done;
        XMEMCPY(out + done, rng->pool + at, chunk);
        /* burn on the way out the door, before the span is republished.
         * [tail, tail+m) and the writer's [head, head+m') are disjoint by
         * construction, so this can never erase published bytes. */
        ForceZero(rng->pool + at, chunk);
        done += chunk;
    }

    /* The linearization point.  Both loads read head and epoch as one word,
     * so a purge anywhere in our window is caught here -- epoch moves and
     * never moves back.  Our bytes then predate the event and must not be
     * served, so discard the whole pre-event span rather than advancing. */
    w2 = WOLFSSL_ATOMIC_LOAD(rng->poolHead);
    if (WC_RNG_POOL_EPOCH(w2) != epoch) {
        /* We own [tail, old head) exclusively; the purged span is wiped
         * before it is skipped. */
        PoolWipeRetired(rng, tail, head);
        WOLFSSL_ATOMIC_STORE(rng->poolTail,
                             WC_RNG_POOL_PACK(WC_RNG_POOL_POS(w2),
                                              WC_RNG_POOL_EPOCH(w2)));
        /* The copied bytes predate the event too. */
        ForceZero(out, done);
#ifdef WC_RNG_DEBUG_STATS
        rng->_stats_pool_bytes_missed += *n;
#endif
        return BUSY_E;
    }

    /* Sole writer of poolTail: a plain store, no CAS on the reader path. */
    WOLFSSL_ATOMIC_STORE(rng->poolTail,
                         WC_RNG_POOL_PACK(
                             PoolAdvance(tail, m, (word32)rng->poolSize),
                             epoch));

#ifdef WC_RNG_DEBUG_STATS
    rng->_stats_pool_bytes_produced += m;
    rng->_stats_pool_bytes_missed += *n - m; /* shortfall on partial serve */
#endif
    *n = m;

    return 0;
}

int wc_RNG_Pool_Current(const WC_RNG* rng, word32* n)
{
    if ((rng == NULL) || (n == NULL))
        return BAD_FUNC_ARG;
    {
        WC_ATOMIC_UINT_ARG w = WOLFSSL_ATOMIC_LOAD(rng->poolHead);
        WC_ATOMIC_UINT_ARG tw = WOLFSSL_ATOMIC_LOAD(rng->poolTail);
        /* no ring, or a purge not yet observed by the reader (which retires
         * everything published before it): report empty. */
        if ((! WC_RNG_POOL_HAS_RING(w)) ||
            (WC_RNG_POOL_EPOCH(tw) != WC_RNG_POOL_EPOCH(w)))
        {
            *n = 0;
        }
        else {
            *n = PoolUsed(WC_RNG_POOL_POS(w), WC_RNG_POOL_POS(tw),
                          (word32)rng->poolSize);
        }
    }
    return 0;
}
#endif /* WC_RNG_HAVE_POOL */

#ifdef WC_RNG_HAVE_RBGC

/* Unified mechanics for the four wc_InitRng*RBGC() APIs: instantiate a child
 * DRBG subordinate to parent in an SP 800-90C RBG chain, drawing its seed
 * material from parent's generate function in place of the module's seed
 * source; every other aspect of instantiation -- seed byte accounting, nonce
 * handling, failure disposition -- is _InitRng()'s, identically to
 * wc_InitRngNonce_ex() with the omission of health testing, which is
 * superfluous when a healthy DRBG generates the seed data.
 *
 * SP 800-90C accounting: the child's claimable security strength is capped by
 * the parent's, and the child has no formal prediction resistance.  The child's
 * own reseeds default to the module's seed source (the reseed-interval
 * backstop, wc_RNG_DRBG_Reseed_Now()); wc_RNG_DRBG_ReseedRBGC() reseeds it from
 * a supplied root instead.  In configurations with no DRBG (RDRAND et al.), the
 * child comes up as _InitRng() dictates for such configurations and the parent
 * is not consulted.
 *
 * Exactly one of new_child_stack (caller-provided WC_RNG, uninitialized) and
 * new_child_heap (callee-allocated from parent's heap, to be released with
 * wc_rng_free()) must be non-NULL.  The caller must hold exclusive access
 * to parent for the duration of the call, as for all WC_RNG operations; the
 * spawn debits parent's reseed counter by one generate.
 */
static WARN_UNUSED_RESULT int SpawnRngRBGC(
                        WC_RNG* new_child_stack, WC_RNG** new_child_heap,
                        WC_RNG* parent, const byte* nonce, word32 nonceSz,
                        const byte *perso, word32 persoSz,
                        word32 flags)
{
    WC_RNG* child = new_child_stack;
    int ret;

    /* Reachable only through the library-internal instantiations
     * (wc_InitRngFixedSeed()). */
    if (flags & WC_RNG_INIT_FLAG_KAT_SEED)
        return BAD_FUNC_ARG;

    if (parent == NULL)
        return BAD_FUNC_ARG;

    if ((new_child_stack == NULL) == (new_child_heap == NULL))
        return BAD_FUNC_ARG;

    if (new_child_stack == parent)
        return BAD_FUNC_ARG;

    if ((nonce == NULL) && (nonceSz > 0))
        return BAD_FUNC_ARG;

    if (new_child_heap != NULL) {
        *new_child_heap = (WC_RNG*)XMALLOC(sizeof(WC_RNG), parent->heap,
        DYNAMIC_TYPE_RNG);
        if (*new_child_heap == NULL)
            return MEMORY_E;
        child = *new_child_heap;
    }

    ret = _InitRng(child, nonce, nonceSz, perso, persoSz, NULL, 0, parent->heap,
    #if defined(WOLF_CRYPTO_CB)
                   parent->devId,
    #else
                   INVALID_DEVID,
    #endif
                   parent, flags);

    if (new_child_heap != NULL) {
        if (ret == 0) {
            /* wc_rng_free() is a void -- no way to cope with
             * STILL_REFERENCED_E. */
            child->flags |= WC_RNG_FLAG_NO_RBGC_PARENT;
        }
        else {
            XFREE(child, parent->heap, DYNAMIC_TYPE_RNG);
            *new_child_heap = child = NULL;
        }
    }

    return ret;
}

int wc_InitRngRBGC(WC_RNG* child, WC_RNG* parent, word32 flags)
{
    return SpawnRngRBGC(child, NULL, parent, NULL, 0, NULL, 0, flags);
}

int wc_InitRngNonceRBGC(WC_RNG* child, WC_RNG* parent, const byte* nonce,
                        word32 nonceSz, const byte *perso, word32 persoSz,
                        word32 flags)
{
    return SpawnRngRBGC(child, NULL, parent, nonce, nonceSz, perso, persoSz,
                        flags);
}

#ifndef WC_NO_CONSTRUCTORS
int wc_InitRngRBGC_New(WC_RNG** child, WC_RNG* parent, word32 flags)
{
    return SpawnRngRBGC(NULL, child, parent, NULL, 0, NULL, 0, flags);
}

int wc_InitRngNonceRBGC_New(WC_RNG** child, WC_RNG* parent, const byte* nonce,
                            word32 nonceSz, const byte *perso, word32 persoSz,
                            word32 flags)
{
    return SpawnRngRBGC(NULL, child, parent, nonce, nonceSz, perso, persoSz,
                        flags);
}
#endif /* !WC_NO_CONSTRUCTORS */

/* Immediately reseed rng from root's generate output -- the reseed counterpart
 * of the wc_InitRng*RBGC() spawn.  The reseed counter is reset iff the reseed
 * succeeds and credited.  The nonce, if any, rides the same reseed derivation
 * as (uncredited) additional input.  The caller must hold exclusive access to
 * BOTH rng and root.  On credited success, rng is (or remains) a chain RNG:
 * its current seed period is chain-backed, so RBGCStratum is set, and it is not
 * usable as a reseed root.
 *
 * By default, consistent with SP 800-90C 7.1.2.2, reseed by an RBGC root is
 * allowed, provided its stratum is less than the child's stratum (no stratum
 * downgrade allowed, no cycles possible); build-time option
 * WC_RNG_NO_RBGC_RESEED restricts credited reseeds to primary-seeded roots.
 *
 * Uncredited reseeds by wc_RNG_DRBG_ReseedRBGC_local() are unconditionally
 * permitted (these are just stirs).
 */

/* safe (bounded-at-once) recursion for RBGC reseed. */
/* NOLINTNEXTLINE(misc-no-recursion) */
static WARN_UNUSED_RESULT int wc_RNG_DRBG_ReseedRBGC_local(
                                        WC_RNG* rng, WC_RNG* root,
                                        const byte* nonce, word32 nonceSz,
                                        int credited)
{
#ifdef WOLFSSL_SMALL_STACK_CACHE
    byte *seed = NULL;
#else
    byte seed[SEED_SZ];
#endif
    int ret;
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    wc_RNG_entropy_epoch_t cur_epoch = current_entropy_epoch();
#endif
    WC_RNG_PID_ARG my_pid = WC_RNG_GETPID();

    if ((rng == NULL) || (root == NULL) || (rng == root)) {
        return BAD_FUNC_ARG;
    }
    ret = DrbgInputCheck(nonce, nonceSz);
    if (ret != 0)
        return ret;

#ifdef WC_RNG_RBGC_STRATUM_IMMUTABLE
    if (credited && (rng->RBGCStratum == 0))
        return WRONG_TYPE_OBJECT_E;
#endif

#ifdef HAVE_FIPS
    /* SP-800-90C requires that an RBGC seed source be the original parent, or
     * in the alternative, "a sibling of the parent, an ancestor, or the initial
     * randomness source".  We can't safely ascend through multiple links,
     * because the tree may have been broken by a wc_FreeRng(), so we use a
     * criterion similar to that used in PollAndReSeed() to qualify the
     * global_fallback_rng. */
    if (credited &&
        (rng->RBGC_parent != NULL) &&
        (rng->RBGC_parent != root) &&
        ((rng->RBGC_parent->RBGCStratum > 0) ||
         (root->RBGCStratum > 0)))
    {
        return WRONG_TYPE_OBJECT_E;
    }
#endif

    ret = rng_lock_required_check(rng);
    if (ret != 0)
        return ret;

    ret = rng_lock_required_check(root);
    if (ret != 0)
        return ret;

    ret = rng_entropy_event_propagate(rng);
    if ((ret != 0) && (ret != WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)))
        return ret;   /* delivery failed: condemned, verdict via
                         wc_RNG_Status() */
    /* NEEDS_RECOVERY_E is what we're here to discharge. */

    if (credited) {
        if (root->RBGCStratum >= WC_MAX_SINT_OF(int))
            return SEQ_OVERFLOW_E;
        else if (root->RBGCStratum == WC_RNG_RBGC_USER_SEED_STRATUM - 1)
            return SEQ_OVERFLOW_E;
    }
    /* else the RBGC strata are irrelevant -- stir data has no implication of
     * provenance, and can legitimately be wall clock time or even strings of
     * zeros. */

    if (credited && (root->RBGCStratum > 0)
#ifndef WC_RNG_NO_RBGC_RESEED
        && (root->RBGCStratum >= rng->RBGCStratum)
#else
    /* Credited reseed from root only, by policy. */
#endif
        )
    {
        return BAD_FUNC_ARG;
    }

    ret = wc_RNG_Status(root);
    if (ret != 0)
        return ret;

    ret = wc_RNG_Status(rng);
    if (ret != 0)
        return ret;

    if (! wc_RNG_DRBG_Present(rng)) {
        return 0;
    }

#ifdef WOLFSSL_SMALL_STACK_CACHE
#ifdef WOLFSSL_DRBG_CTR
    if (rng->drbgType == WC_DRBG_CTR) {
        if (rng->drbgctr == NULL)
            return BAD_FUNC_ARG;
        seed = ((DRBG_CTR_internal*)rng->drbgctr)->newSeed_buf;
    }
#endif
#ifdef WOLFSSL_DRBG_SHA512
    if (rng->drbgType == WC_DRBG_SHA512) {
        if (rng->drbg512 == NULL)
            return BAD_FUNC_ARG;
        seed = ((DRBG_SHA512_internal*)rng->drbg512)->newSeed_buf;
    }
  #ifndef NO_SHA256
    else
  #endif
#endif
#ifndef NO_SHA256
    if (rng->drbgType == WC_DRBG_SHA256) {
        if (rng->drbg == NULL)
            return BAD_FUNC_ARG;
        seed = ((DRBG_internal*)rng->drbg)->newSeed_buf;
    }
#endif /* NO_SHA256 */

    if (seed == NULL)
        return WRONG_TYPE_OBJECT_E;
#endif /* WOLFSSL_SMALL_STACK_CACHE */

    ret = wc_RNG_GenerateBlock(root, seed, SEED_SZ);
    if (ret == 0) {
        if (credited) {
            ret = Hash_DRBG_Reseed(rng, seed, SEED_SZ, nonce, nonceSz,
                                   0 /* in_bracketed_consume */,
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
                                   cur_epoch,
#endif
                                   my_pid);
            if (ret > 0) /* DRBG-internal code: translate at the API */
                ret = RNG_FAILURE_E;
            if (ret == 0) {
    #ifndef WC_RNG_RBGC_STRATUM_IMMUTABLE
                rng->RBGCStratum = root->RBGCStratum + 1;
    #endif
    #ifdef WC_RNG_DEBUG_STATS
                ++rng->_stats_RBGC_reseeds;
    #endif
            }
        }
        else {
            ret = wc_RNG_DRBG_Stir_AddIn_local(rng, seed, SEED_SZ, nonce,
                                                      nonceSz);
        }
    }
    ForceZero(seed, SEED_SZ);

    if ((ret == 0) && credited)
        ret = rng_entropy_event_propagate(rng);

    return ret;
}

/* safe (bounded-at-once) recursion for RBGC reseed. */
/* NOLINTNEXTLINE(misc-no-recursion) */
int wc_RNG_DRBG_ReseedRBGC(WC_RNG* rng, WC_RNG* root, const byte* addIn,
                           word32 addInSz)
{
    return wc_RNG_DRBG_ReseedRBGC_local(rng, root, addIn, addInSz, 1);
}

int wc_RNG_DRBG_StirRBGC(WC_RNG* rng, WC_RNG* root,
                                      const byte* addIn, word32 addInSz)
{
    return wc_RNG_DRBG_ReseedRBGC_local(rng, root, addIn, addInSz, 0);
}

#endif /* WC_RNG_HAVE_RBGC */

#if defined(HAVE_HASHDRBG) && !defined(CUSTOM_RAND_GENERATE_BLOCK)

/* A failed seed source reports DRBG_FAILURE, except an SP 800-90B RCT or APT
 * verdict, which keeps its own code so the caller can tell the two apart. */
/* safe (bounded-at-once) recursion for RBGC reseed. */
/* NOLINTNEXTLINE(misc-no-recursion) */
static WARN_UNUSED_RESULT int PollAndReSeed(WC_RNG* rng, const byte* additional,
                         word32 additionalSz)
{
    int ret   = WC_NO_ERR_TRACE(DRBG_NEED_RESEED);
    int hold_gather_guard = 0;
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    wc_RNG_entropy_epoch_t cur_epoch = current_entropy_epoch();
#endif
    WC_RNG_PID_ARG my_pid = WC_RNG_GETPID();
    int devId = INVALID_DEVID;
#if defined(WOLFSSL_ASYNC_CRYPT) || defined(WOLF_CRYPTO_CB)
    devId = rng->devId;
#endif

    ret = rng_entropy_event_propagate(rng);
    if ((ret != 0) && (ret != WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)))
        return ret;   /* delivery failed: condemned, verdict via
                         wc_RNG_Status() */
    /* NEEDS_RECOVERY_E is what we're here to discharge. */

    ret = wc_RNG_HealthTestLocal(rng, 1, rng->heap, devId);

#if defined(WC_RNG_HAVE_RBGC) && defined(WC_RNG_HAVE_LOCK)
    if ((ret == 0) && (rng->RBGCStratum > 0) &&
        (! (rng->flags & WC_RNG_FLAG_ONLY_PRIMARY_SEED)))
    {
        if ((wc_RNG_Status(rng->RBGC_parent) == 0) &&
            (wc_RNG_lock_get(rng->RBGC_parent, 0) == 0))
        {
            int put_ret;
            ret = wc_RNG_DRBG_ReseedRBGC(rng, rng->RBGC_parent,
                                         additional, additionalSz);
            put_ret = wc_RNG_lock_put(rng->RBGC_parent, 0);
            if ((put_ret != 0) && (put_ret != WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)))
                return put_ret; /* internal failure is most salient */
            if (ret == 0) {
                if (put_ret == 0)
                    goto out;
                ret = DRBG_NEED_RESEED;
            }
        }
        if ((wc_RNG_Status(&global_fallback_rng) == 0) &&
#ifdef HAVE_FIPS
            /* SP-800-90C requires that an alternative randomness source be "a
             * sibling of the parent, an ancestor, or the initial randomness
             * source". */
            (rng->RBGC_parent != NULL) &&
            ((global_fallback_rng.RBGCStratum == 0) &&
             (global_fallback_rng.RBGCStratum ==
              rng->RBGC_parent->RBGCStratum)) &&
#endif
            (wc_RNG_lock_get(&global_fallback_rng, 0) == 0))
        {
            int put_ret;
            ret = wc_RNG_DRBG_ReseedRBGC(rng, &global_fallback_rng,
                                         additional, additionalSz);
            put_ret = wc_RNG_lock_put(&global_fallback_rng, 0);
            if ((put_ret != 0) && (put_ret != WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)))
                return put_ret; /* internal failure is most salient */
            if (ret == 0) {
                if (put_ret == 0)
                    goto out;
                ret = DRBG_NEED_RESEED;
            }
        }
        if (rng->flags & WC_RNG_FLAG_NO_PRIMARY_SEED) {
            if (ret == 0)
                return DRBG_NEED_RESEED;
            else
                return ret;
        }
        ret = 0;
    }
    /* else fall through to primary reseed. */
#elif defined(WC_RNG_HAVE_RBGC)
    /* Without the lock facility there is no retained parent and no fallback
     * ladder, so an instance barred from the primary seed source can only
     * defer: credited chain maintenance is the caller's own job, via
     * wc_RNG_DRBG_ReseedRBGC(). */
    if ((ret == 0) && (rng->RBGCStratum > 0) &&
        (rng->flags & WC_RNG_FLAG_NO_PRIMARY_SEED))
    {
        return DRBG_NEED_RESEED;
    }
#endif /* WC_RNG_HAVE_RBGC */

    if (ret == 0) {
    #if defined(WOLFSSL_SMALL_STACK_CACHE)
        byte *newSeed = NULL;
      #ifdef WOLFSSL_DRBG_CTR
        if (rng->drbgType == WC_DRBG_CTR) {
            if (rng->drbgctr == NULL)
                ret = BAD_FUNC_ARG;
            else {
                newSeed = ((DRBG_CTR_internal*)rng->drbgctr)->newSeed_buf;
                ret = DRBG_SUCCESS;
            }
        }
        else
      #endif
      #ifdef WOLFSSL_DRBG_SHA512
        if (rng->drbgType == WC_DRBG_SHA512) {
            if (rng->drbg512 == NULL)
                ret = BAD_FUNC_ARG;
            else {
                newSeed = ((DRBG_SHA512_internal*)rng->drbg512)->newSeed_buf;
                ret = DRBG_SUCCESS;
            }
        }
      #ifndef NO_SHA256
        else
      #endif
      #endif
      #ifndef NO_SHA256
        {
            if (rng->drbg == NULL)
                ret = BAD_FUNC_ARG;
            else {
                newSeed = ((DRBG_internal*)rng->drbg)->newSeed_buf;
                ret = DRBG_SUCCESS;
            }
        }
      #else
        if (newSeed == NULL)
            ret = BAD_FUNC_ARG;
      #endif
    #elif defined(WOLFSSL_SMALL_STACK)
        byte* newSeed = (byte*)XMALLOC(SEED_SZ + SEED_BLOCK_SZ, rng->heap,
            DYNAMIC_TYPE_SEED);
        ret = (newSeed == NULL) ? MEMORY_E : DRBG_SUCCESS;
    #else
        byte newSeed[SEED_SZ + SEED_BLOCK_SZ];
        ret = DRBG_SUCCESS;
    #endif
        /* Under a standing hold, serialize the gather-and-test probe
         * (see entropy_hold_gather_inflight above).  User-stratum
         * instances are oblivious to the hold: an interval reseed of
         * one is not a recovery probe and is never refused on the
         * hold's account. */
        if ((ret == DRBG_SUCCESS)
#ifdef WC_RNG_HAVE_RBGC
            && (rng->RBGCStratum < WC_RNG_RBGC_USER_SEED_STRATUM)
#endif
            && WC_RNG_ENTROPY_HELD())
        {
            ret = WC_RNG_ENTROPY_GATHER_ENTER();
            if (ret == 0)
                hold_gather_guard = 1;
        }
        if (ret == DRBG_SUCCESS) {
        #ifdef WC_RNG_SEED_CB
            if (seedCb == NULL) {
                ret = DRBG_NO_SEED_CB;
            }
            else {
                ret = seedCb(&rng->seed, newSeed, SEED_SZ + SEED_BLOCK_SZ);
                WC_RNG_ENTROPY_RAISE(ret);
                if (ret != 0) {
    #ifdef WC_RNG_DEBUG_STATS
                    ++rng->_stats_seed_failures;
    #endif
    #ifdef WC_VERBOSE_RNG
                    if ((ret != WC_NO_ERR_TRACE(BUSY_E)) &&
                        (ret != WC_NO_ERR_TRACE(MEMORY_E)) &&
                        /* ASN_OCSP_CONFIRM_E here is a nonsense error code used
                         * by unit tests for forced failures. */
                        (ret != WC_NO_ERR_TRACE(ASN_OCSP_CONFIRM_E)))
                    {
                        WOLFSSL_DEBUG_PRINTF("ERROR: seedCb() in PollAndReSeed() "
                                             "failed with err %d\n", ret);
                    }
    #endif
                    if (ret > 0) /* app callback: keep negative codes */
                        ret = DRBG_FAILURE;
                }
            }
        #else
            ret = wc_GenerateSeed(&rng->seed, newSeed,
                              SEED_SZ + SEED_BLOCK_SZ);
            WC_RNG_ENTROPY_RAISE(ret);
            if (ret != 0) {
    #ifdef WC_RNG_DEBUG_STATS
                ++rng->_stats_seed_failures;
    #endif
    #ifdef WC_VERBOSE_RNG
                if ((ret != WC_NO_ERR_TRACE(BUSY_E)) &&
                    (ret != WC_NO_ERR_TRACE(MEMORY_E)))
                {
                    WOLFSSL_DEBUG_PRINTF(
                        "ERROR: wc_GenerateSeed() in PollAndReSeed() failed with "
                        "err %d\n", ret);
                }
    #endif
            }
        #endif
        }
        if (ret == DRBG_SUCCESS) {
            ret = wc_RNG_TestSeed(newSeed, SEED_SZ + SEED_BLOCK_SZ);
            WC_RNG_ENTROPY_OUTCOME(ret);
    #ifdef WC_RNG_DEBUG_STATS
            if (ret != DRBG_SUCCESS)
                ++rng->_stats_seed_failures;
    #endif
    #ifdef WC_VERBOSE_RNG
            if ((ret != DRBG_SUCCESS) &&
                (ret != WC_NO_ERR_TRACE(ENTROPY_RT_E)) &&
                (ret != WC_NO_ERR_TRACE(ENTROPY_APT_E)))
            {
                WOLFSSL_DEBUG_PRINTF(
                    "ERROR: wc_RNG_TestSeed() in PollAndReSeed() returned "
                    "err %d.\n", ret);
            }
    #endif
        }
        if (hold_gather_guard)
            WC_RNG_ENTROPY_GATHER_EXIT();
        if (ret == DRBG_SUCCESS) {
            ret = Hash_DRBG_Reseed(rng, newSeed + SEED_BLOCK_SZ, SEED_SZ,
                                   additional, additionalSz,
                                   0 /* in_bracketed_consume */,
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
                                   cur_epoch,
#endif
                                   my_pid);

        #if defined(WC_RNG_HAVE_RBGC) && \
            !defined(WC_RNG_RBGC_STRATUM_IMMUTABLE)
            if (ret == 0)
                rng->RBGCStratum = 0;
        #endif
        }
    #if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_CACHE)
        if (newSeed != NULL) {
            ForceZero(newSeed, SEED_SZ + SEED_BLOCK_SZ);
        }
        XFREE(newSeed, rng->heap, DYNAMIC_TYPE_SEED);
    #else
        /* newSeed is a byte[] in the plain build but a byte* in the
         * SMALL_STACK_CACHE build, so use the explicit buffer length (not
         * sizeof) to zero the whole reseed entropy buffer in both cases. */
    #ifdef WOLFSSL_SMALL_STACK_CACHE
        /* newSeed is NULL when the DRBG state is missing. */
        if (newSeed != NULL)
    #endif
        {
        #ifdef WOLFSSL_CHECK_MEM_ZERO
            wc_MemZero_Add("PollAndReSeed newSeed", newSeed,
                SEED_SZ + SEED_BLOCK_SZ);
        #endif
            ForceZero(newSeed, SEED_SZ + SEED_BLOCK_SZ);
        #ifdef WOLFSSL_CHECK_MEM_ZERO
            wc_MemZero_Check(newSeed, SEED_SZ + SEED_BLOCK_SZ);
        #endif
        }
    #endif
    }
    /* else pass back the failure code from wc_RNG_HealthTestLocal():
     * DRBG_CONT_FAILURE from the KAT means ConstantCompare mismatch, i.e.  a
     * machinery failure; infrastructure codes (MEMORY_E, or DRBG_FAILURE as the
     * internal ops' catch-all) are distinct and retryable.
     */

#if defined(WC_RNG_HAVE_RBGC) && defined(WC_RNG_HAVE_LOCK)
out:
#endif

#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    if ((ret == 0) &&
        (cur_epoch != current_entropy_epoch()))
    {
        /* An event landed between the caller's capture and here: the material
         * reseeded is possibly pre-event.  The reseed stands (the state is no
         * worse than before), but the obligation is not discharged, and
         * the caller must not serve from this state. */
        ret = DRBG_NEED_RESEED;
    }
#endif

#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
    if ((ret == 0) && (my_pid != getpid())) {
        /* See note above re epoch.  (The stamp itself is Hash_DRBG_Reseed()'s,
         * from the same capture.) */
        ret = DRBG_NEED_RESEED;
    }
#endif

    return ret;
}

/* Immediately reseed rng from the module's built-in or previously registered or
 * associated seed source, exactly as the WC_RESEED_INTERVAL backstop does
 * during a generate operation, via PollAndReSeed().  The reseed counter is
 * reset iff the reseed succeeds.  If nonceSz > 0, nonce is incorporated into
 * the same reseed derivation as (uncredited) additional input, with the
 * semantics of wc_RNG_DRBG_Stir(), in a single state transition.  On failure
 * the reseed counter is not reset and rng->status is unchanged, unless the DRBG
 * is out of reseed runway, DRBG_CONT_FAILED occurred, or a permanent
 * SP 800-90B failure (ENTROPY_RT_PERMANENT_E / ENTROPY_APT_PERMANENT_E)
 * occurred, which condemns the instance regardless of remaining runway.
 *
 * The caller must hold exclusive access to rng, as for all WC_RNG operations.
 */
int wc_RNG_DRBG_Reseed_Now(WC_RNG* rng, const byte* addIn, word32 addInSz)
{
    int ret;

    if (rng == NULL)
        return BAD_FUNC_ARG;
    ret = DrbgInputCheck(addIn, addInSz);
    if (ret != 0)
        return ret;
    ret = rng_lock_required_check(rng);
    if (ret != 0)
        return ret;

    /* Not reached from the generate path, so it takes the lock here.  The
     * checks below read state a generate writes under it, so they follow. */
    ret = RngAutoLockEnter(rng);
    if (ret != 0)
        return ret;

    /* Mirror wc_RNG_GenerateBlock(): only an in-service DRBG may reseed. */
    ret = wc_RNG_Status(rng);
    if (ret != 0)
        goto out;

    if (! wc_RNG_DRBG_Present(rng)) {
        /* No DRBG instantiated -- nothing to reseed (RDRAND et al.). */
        ret = 0;
        goto out;
    }

    ret = PollAndReSeed(rng, addIn, addInSz);
    if (ret != DRBG_SUCCESS)
        ret = RngGenerateFailure(rng, ret);

    out:

    RngAutoLockExit(rng);
    return ret;
}

/* wc_RNG_DRBG_Reseed_Now_Primary() allows SP 800-90A prediction resistant
 * constructions even when the underlying RNG was RBGC-initialized.  In
 * _HAVE_LOCK configurations, the RNG must assert _LOCK_REQUIRED, so that the
 * sequence of primary reseed and byte generation is guaranteed atomic.
 * Multithreaded configurations without _HAVE_LOCK cannot support PR and the flag
 * RMW it requires. */
int wc_RNG_DRBG_Reseed_Now_Primary(WC_RNG* rng,
                                   const byte* addIn, word32 addInSz)
{
    int ret;
    if (rng == NULL)
        return BAD_FUNC_ARG;
    ret = rng_lock_required_check(rng);
    if (ret != 0)
        return ret;
#ifdef WC_RNG_HAVE_LOCK
    if (! (WOLFSSL_ATOMIC_LOAD(rng->lock) & WC_RNG_LOCK_REQUIRED))
        return WRONG_TYPE_OBJECT_E;
#endif
#if !defined(WC_RNG_HAVE_LOCK) && !defined(SINGLE_THREADED)
    (void)addIn;
    (void)addInSz;
    return NOT_COMPILED_IN;
#else /* WC_RNG_HAVE_LOCK || SINGLE_THREADED */
    if (rng->flags & WC_RNG_FLAG_NO_PRIMARY_SEED)
        return WRONG_TYPE_OBJECT_E;
    {
        word32 restore_flag_bits;
        if (! (rng->flags & WC_RNG_FLAG_ONLY_PRIMARY_SEED)) {
            restore_flag_bits = WC_RNG_FLAG_ONLY_PRIMARY_SEED;
            rng->flags |= restore_flag_bits;
        }
        else
            restore_flag_bits = 0U;
        ret = wc_RNG_DRBG_Reseed_Now(rng, addIn, addInSz);
        if (restore_flag_bits)
            rng->flags &= ~restore_flag_bits;
    }
    return ret;
#endif /* WC_RNG_HAVE_LOCK || SINGLE_THREADED */
}

#ifdef WC_RNG_HAVE_NEXT_SEED

    /* Banked-next-seed services.  _NextSeedGenerate() banks up to n more
     * bytes from the module's seed source (clamped to the space remaining;
     * ALREADY_E when the bank is ready or being consumed), health-testing
     * and publishing the bank when it completes, burning it on a failed
     * health test (ENTROPY_RT_E / ENTROPY_APT_E); a scheduling daemon may
     * call it without owning the instance.
     * _NextSeedCurrent() reports the raw aperture value (racy snapshot).
     * _NextSeedNow() claims a ready bank and performs a source-free
     * credited reseed with it -- safe in atomic context -- or returns
     * NOT_READY_E when no bank is ready; _NextSeedNow_AddIn() is the same
     * with an addIn as uncredited additional input.  An instance with no
     * DRBG (RDRAND et al.) never opens its seed aperture, and producers
     * and consumers alike refuse it with WRONG_TYPE_OBJECT_E.  The caller
     * must own the instance for _NextSeedNow[_AddIn](). */

/* Banked-next-seed protocol.
 *
 * Entropy is gathered incrementally, in-boundary, from the
 * module's seed source by wc_RNG_DRBG_NextSeedGenerate(), and consumed
 * (source-free, atomic-context-safe) by wc_RNG_DRBG_NextSeedNow().
 * WC_RNG.nextSeedLen is the hand-off aperture, a wolfSSL_Atomic_Int: values
 * in [0, bank length) count banked bytes with no producer in flight;
 * _PRODUCING marks a producer's fill claim; _READY marks a complete,
 * health-tested bank; _CONSUMING marks exclusive ownership by a consumer (or
 * by a purge wiping unowned material); _PURGED marks a live claim repainted
 * by an invalidation, which the holder reopens; _TORNDOWN marks an instance
 * between teardown and reinitialization, which only a constructor reopens.
 *
 * Every ownership transition is a CAS: a producer claims a non-negative word
 * (_PRODUCING) and releases by CAS to the new fill offset, _READY, or
 * _EMPTY; a consumer claims _READY -> _CONSUMING, consumes, zeroizes, and
 * releases by CAS to _EMPTY; a purge (NextSeedPurge()) claims unowned
 * material _CONSUMING and reopens by CAS, or repaints a live claim _PURGED
 * for its holder to unwind.  A failed release is information, never
 * contention: it proves a purge or a teardown intervened.  Gathering draws
 * from the configured / installed entropy source directly, never from
 * rng->seed, so a producer does not race an owner's own source reseed, and
 * touches no other DRBG state. */

/* Bank up to n more bytes of seed material from a supplied root RNG into
 * rng's next-seed bank.  Callable without owning the instance (the scheduling
 * daemon's entry point); deliberately independent of rng->status so that
 * banking can proceed for any instantiated DRBG.  n is clamped to the space
 * remaining; a ready or consuming bank is signaled with ALREADY_E.  On
 * completing the bank, the material is health-tested (wc_RNG_TestSeed()) and
 * published; a failed test consumes the material (use-once) and returns the
 * test's error, leaving an empty bank for the next cycle.  A gather failure
 * leaves the partial bank intact for retry. */
static WARN_UNUSED_RESULT int wc_RNG_DRBG_NextSeedGenerate_local(
                                              WC_RNG* rng, WC_RNG* root,
                                              word32 n)
{
    int claim_ret;
    WC_ATOMIC_INT_ARG cur;
    word32 nextSeedSz = WC_DRBG_SEED_BUF_SIZE;
    int ret;

    if ((rng == NULL) || (n == 0) || (rng == root))
        return BAD_FUNC_ARG;

    if (! wc_RNG_DRBG_Present(rng))
        return WRONG_TYPE_OBJECT_E;

#if defined(WC_RNG_HAVE_RBGC) && defined(WC_RNG_RBGC_STRATUM_IMMUTABLE)
    if ((root != NULL) &&
        (rng->RBGCStratum == 0))
    {
        return WRONG_TYPE_OBJECT_E;
    }
#endif

#if defined(WC_RNG_HAVE_ENTROPY_EPOCH) || \
    (defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID))
    ret = rng_entropy_event_propagate(rng);
    if ((ret != 0) && (ret != WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)))
        return ret;
#endif

    if (root) {
        ret = rng_lock_required_check(root);
        if (ret != 0)
            return ret;
#ifdef WC_RNG_HAVE_RBGC
        if ((root->RBGCStratum > 0)
    #ifndef WC_RNG_NO_RBGC_RESEED
            && (root->RBGCStratum >= rng->RBGCStratum)
    #else
            /* Credited reseed from root only, by policy. */
    #endif
            )
        {
            return BAD_FUNC_ARG;
        }

  #ifdef HAVE_FIPS
        /* SP-800-90C requires that an RBGC seed source be the original parent, or
         * in the alternative, "a sibling of the parent, an ancestor, or the initial
         * randomness source".  We can't safely ascend through multiple links,
         * because the tree may have been broken by a wc_FreeRng(), so we use the
         * same criterion as wc_RNG_DRBG_ReseedRBGC_local() to qualify the supplied
         * root. */
        {
            /* One load: reachable from the unowned-caller entry
             * (wc_RNG_DRBG_NextSeedGenerate()), where a concurrent
             * teardown can CAS-null rng->RBGC_parent between the null
             * check and the dereference. */
            WC_RNG * const parent = rng->RBGC_parent;
            if ((parent != NULL) &&
                (parent != root) &&
                ((parent->RBGCStratum > 0) ||
                 (root->RBGCStratum > 0)))
            {
                return WRONG_TYPE_OBJECT_E;
            }
        }
  #endif /* HAVE_FIPS */

        if (root->RBGCStratum >= WC_MAX_SINT_OF(int))
            return SEQ_OVERFLOW_E;
        else if (root->RBGCStratum == WC_RNG_RBGC_USER_SEED_STRATUM - 1)
            return SEQ_OVERFLOW_E;
#else
        return NOT_COMPILED_IN;
#endif
    }

    cur = WOLFSSL_ATOMIC_LOAD(rng->nextSeedLen);
    {
        /* Producer claim: exactly one banker may fill or publish at a
         * time.  Concurrent fills would be tolerable as BYTES (a torn
         * mix is still entropy) but poisonous as CLAIMS: interleaved
         * primary/RBGC production could publish material under the
         * wrong stratum or health-test disposition.  The claim makes
         * produce-side exclusivity a CAS, matching the consume side's
         * READY -> CONSUMING claim.  This lane only: the uncredited
         * accumulator above stays multi-writer by design. */
        WC_CAS_WITH_RETRY_BEGIN(&rng->nextSeedLen, cur, claim_ret) {
            if ((cur == WC_DRBG_NEXT_SEED_PRODUCING) ||
                (cur == WC_DRBG_NEXT_SEED_PURGED) ||
                (cur == WC_DRBG_NEXT_SEED_TORNDOWN))
            {
                /* A producer is in flight (or unwinding a purge), or
                 * the instance is between teardown and reinitialization
                 * (_TORNDOWN, a constructor's to reopen): retryable on a
                 * later banking cycle.  Traced: the competing producer
                 * -- typically the entropy daemon -- is the diagnosis a
                 * surprised caller needs. */
                return BUSY_E;
            }
            if (cur < 0) {
                /* Ready or consuming -- nothing to do. */
                return WC_NO_ERR_TRACE(ALREADY_E); /* not an error */
            }
            WC_CAS_WITH_RETRY_LOOP_FOREVER(wolfSSL_Atomic_Int_CompareExchange,
                                          &rng->nextSeedLen, cur,
                                          WC_DRBG_NEXT_SEED_PRODUCING,
                                          claim_ret);
        } WC_CAS_WITH_RETRY_END;
        if (claim_ret != 0) {
            /* Aborted claim (a port's retry clause): nothing claimed,
             * nothing moved.  Proceeding would fill and adjudicate an
             * unclaimed aperture -- the torn-claims disease the
             * producer mutex exists to prevent. */
            return claim_ret;
        }
        if (cur == (WC_ATOMIC_INT_ARG)nextSeedSz) {
            /* Complete but unpublished (interrupted between fill
             * completion and publication): retry the health test and
             * publication below. */
            n = 0;
        }
        /* From here to release/publication the aperture word is
         * PRODUCING; fill progress lives only in the local cur, and
         * every exit passes through NextSeedProducerRelease(). */
    }

    if (n > 0) {
#ifdef WC_RNG_HAVE_RBGC
        if (root) {
            /* If primary seed bytes were carried forward, reset now to avoid
             * wc_RNG_TestSeed() at completion.  Local only: the word is
             * held at PRODUCING. */
            if ((cur > 0) && (rng->nextSeedRBGCStratum == 0))
                cur = 0;

            if (n > nextSeedSz - (word32)cur)
                n = nextSeedSz - (word32)cur;

            ret = wc_RNG_GenerateBlock(root, rng->nextSeed + cur, n);
            if (ret != 0) {
                /* Partial bank preserved -- retry on a later cycle.
                 * (If a purge landed meanwhile, the release discards
                 * instead; the draw failure is the more informative
                 * code and wins over the release's BUSY_E.)
                 *
                 * Note, a failed release cannot brick the RNG and needs no
                 * disposition at the logging release sites below: its one cause
                 * is a purge's _PURGED repaint (producers cannot claim a
                 * PRODUCING word, consumers exchange only from READY, and the
                 * purge is the sole other writer), and the BUSY arm is its own
                 * compensation -- it wipes and reopens the aperture EMPTY
                 * before returning.  Afterward the world is fully consistent:
                 * aperture empty and healthy, rng->status untouched, recovery
                 * proceeding through the event's normal channels.  BUSY_E is
                 * information, not a condition awaiting action; the caller's
                 * own error outranks it wherever one is in flight.  Cost of
                 * swallowing it: at worst one silent refill from offset
                 * zero.
                 */
                if (NextSeedProducerRelease(&rng->nextSeedLen, rng->nextSeed,
                                            nextSeedSz, cur) != 0)
                    WOLFSSL_MSG("next seed release refused");
                return ret;
            }

            /* If RBGC seed bytes were carried forward, make sure we're
             * pessimistic about the RBGC stratum. */
            if ((cur == 0) || (rng->nextSeedRBGCStratum < root->RBGCStratum + 1))
                rng->nextSeedRBGCStratum = root->RBGCStratum + 1;
        }
        else
#endif /* WC_RNG_HAVE_RBGC */
        {
            /* wc_GenerateSeed() must be called completely independent of rng,
             * aside from the memory aperture itself.  For safety, we pass a
             * dummy OS_Seed, which will be ignored by the wc_GenerateSeed()
             * typically used in conjunction with WC_RNG_HAVE_NEXT_SEED.
             */
            struct OS_Seed os;

            /* Named-member init: layout-proof against OS_Seed growing or
             * reordering members under its several config axes. */
            XMEMSET(&os, 0, sizeof(os));
#ifndef USE_WINDOWS_API
            os.fd = -1;
#endif
#ifdef WOLF_CRYPTO_CB
            /* devId is config, not state: a callback-only seed source must
             * serve the bank the same way it serves wc_InitRng(). */
            os.devId = rng->seed.devId;
#endif

#ifdef WC_RNG_HAVE_RBGC
            /* If RBGC seed bytes were carried forward, reset now to avoid
             * intermixture and force wc_RNG_TestSeed() at completion.
             * Local only: the word is held at PRODUCING. */
            if ((cur > 0) && (rng->nextSeedRBGCStratum > 0))
                cur = 0;
#endif

            if (n > nextSeedSz - (word32)cur)
                n = nextSeedSz - (word32)cur;

            ret = wc_GenerateSeed(&os, rng->nextSeed + cur, n);
            WC_RNG_ENTROPY_RAISE(ret);
            if (ret != 0) {
                /* Partial bank preserved -- retry on a later cycle.
                 * (If a purge landed meanwhile, the release discards
                 * instead; the seed-gather failure is the more
                 * informative code and wins over the release's
                 * BUSY_E.) */
                if (NextSeedProducerRelease(&rng->nextSeedLen, rng->nextSeed,
                                            nextSeedSz, cur) != 0)
                    WOLFSSL_MSG("next seed release refused");
                return ret;
            }

#ifdef WC_RNG_HAVE_RBGC
            rng->nextSeedRBGCStratum = 0;
#endif
        }

        cur += (int)n;
    }

    if (cur < (WC_ATOMIC_INT_ARG)nextSeedSz) {
        /* Partial credited fill this call: release the claim back to
         * the fill offset for a later cycle to resume.  A purge
         * meanwhile discards instead, and the release's BUSY_E
         * percolates -- returning 0 would claim banked progress the
         * purge just evaporated. */
        return NextSeedProducerRelease(&rng->nextSeedLen, rng->nextSeed,
                                       nextSeedSz, cur);
    }

    if (cur == (WC_ATOMIC_INT_ARG)nextSeedSz) {
#ifdef WC_RNG_HAVE_RBGC
        /* If RBGC bytes were used for the reseed, then we can skip
         * wc_RNG_TestSeed(). */
        if (rng->nextSeedRBGCStratum > 0) {
            ret = NextSeedProducerRelease(&rng->nextSeedLen, rng->nextSeed,
                                          nextSeedSz, WC_DRBG_NEXT_SEED_READY);
            if (ret != 0) {
                /* Purged while producing (BUSY_E): nothing banked;
                 * post-event material wanted.  Retryable. */
                return ret;
            }
            #ifdef WC_RNG_DEBUG_STATS
            ++rng->_stats_nextseedsbanked;
            #endif
            return 0;
        }
#endif
        /* Bank complete: health-test now, in advance of consumption, so
         * that wc_RNG_DRBG_NextSeedNow() is pure computation. */
        ret = wc_RNG_TestSeed(rng->nextSeed, nextSeedSz);
        WC_RNG_ENTROPY_OUTCOME(ret);
        if (ret == 0) {
            ret = NextSeedProducerRelease(&rng->nextSeedLen, rng->nextSeed,
                                          nextSeedSz, WC_DRBG_NEXT_SEED_READY);
            if (ret != 0) {
                /* Purged while producing (BUSY_E): nothing banked;
                 * post-event material wanted.  Retryable. */
                return ret;
            }
            #ifdef WC_RNG_DEBUG_STATS
            ++rng->_stats_nextseedsbanked;
            #endif
            return 0;
        }
        else if ((ret == WC_NO_ERR_TRACE(ENTROPY_RT_E)) ||
                 (ret == WC_NO_ERR_TRACE(ENTROPY_APT_E)))
        {
            /* Use-once: a failed test consumes the material. */
            #ifdef WC_RNG_DEBUG_STATS
            ++rng->_stats_seed_failures;
            #endif
            /* Wiped under the PRODUCING claim: a purge only repaints the
             * sentinel, so the buffer is still ours.  Burn and purge-discard
             * converge on EMPTY, and the health-test failure is the more
             * informative code and wins over the release's BUSY_E. */
            ForceZero(rng->nextSeed, nextSeedSz);
            if (NextSeedProducerRelease(&rng->nextSeedLen, rng->nextSeed,
                    nextSeedSz, WC_DRBG_NEXT_SEED_EMPTY) != 0)
                WOLFSSL_MSG("next seed release refused");

            /* The health-test failure belongs to the depositor's seed
             * collection, not to the destination RNG.  The depositor collects
             * via wc_GenerateSeed(), banks into rng's aperture, and tests
             * before publishing; on failure the aperture is reset to _EMPTY,
             * so nothing untested is ever visible to rng.  rng is a passive
             * destination here -- it did not consume the material, and its
             * state, status and reseed schedule are untouched.  Do not mark it
             * failed.
             *
             * PollAndReSeed() looks similar and is not: there, rng is reseeding
             * itself from its own seed source, the tested material is on the
             * path into its own state, and a failure indeed means that that
             * instance's source has failed.  DRBG_FAILED is correct there and
             * wrong here.  Per-instance attribution is meaningful, not
             * arbitrary: seed sources are frequently core-local (RDSEED among
             * them), so one instance's source can fail while its siblings' are
             * healthy.
             *
             * Bigger picture: An RCT/APT failure is an entropy-source event (SP
             * 800-90B 4.4), and wc_RNG_TestSeed's cutoffs carry a designed
             * false-positive rate.  A terminal response from a thread that is
             * not the instance's owner would effectively be a remote kill
             * primitive on a tuned statistical alarm.
             */

            return ret;
        }
        else {
            /* Buggy or brokey.  Release complete-but-unpublished; the
             * material is untested but intact, and a later cycle
             * re-adjudicates.  The primary error is the more
             * informative code and wins over a purge-discard's
             * BUSY_E. */
            if (NextSeedProducerRelease(
                    &rng->nextSeedLen, rng->nextSeed,
                    nextSeedSz, (WC_ATOMIC_INT_ARG)nextSeedSz) != 0)
                WOLFSSL_MSG("next seed release refused");
            return ret;
        }
    }

    return 0;
}

int wc_RNG_DRBG_NextSeedGenerate_Primary(WC_RNG* rng, word32 n) {
    if (rng == NULL)
        return BAD_FUNC_ARG;
    if (rng->flags & WC_RNG_FLAG_NO_PRIMARY_SEED)
        return WRONG_TYPE_OBJECT_E;
    return wc_RNG_DRBG_NextSeedGenerate_local(rng, NULL, n);
}

#ifdef WC_RNG_HAVE_RBGC
int wc_RNG_DRBG_NextSeedGenerate_RBGC(WC_RNG* rng, WC_RNG *root, word32 n) {
    if (root == NULL)
        return BAD_FUNC_ARG;
    return wc_RNG_DRBG_NextSeedGenerate_local(rng, root, n);
}
#endif

int wc_RNG_DRBG_NextSeedGenerate(WC_RNG* rng, word32 n) {
    if (rng == NULL)
        return BAD_FUNC_ARG;

#if defined(WC_RNG_HAVE_RBGC) && defined(WC_RNG_HAVE_LOCK)
    if (rng->RBGCStratum > 0) {
        int ret = WC_NO_ERR_TRACE(NEEDS_RECOVERY_E);
        int put_ret;
        /* Captured once: this entry admits unowned callers by design (a
         * scheduling daemon synchronizes through the next-seed aperture,
         * not the instance lease), so a concurrent teardown of rng can
         * CAS-null rng->RBGC_parent mid-call, and the put below must
         * release exactly what the get acquired.  Contrast the owned-rng
         * reseed paths (PollAndReSeed() et al.): ownership of rng makes
         * RBGC_parent stable there, and no capture is used.
         *
         * Storage lifetime is the usual shell contract: wc_FreeRng() may
         * retire parent or child at any time (the shells' words stay live
         * and refuse coherently), but free() of either shell requires
         * quiescing unowned callers first.  Every in-tree parent is a
         * bank root or the static global fallback, satisfying this by
         * construction. */
        WC_RNG * const parent = rng->RBGC_parent;
        if ((wc_RNG_Status(parent) == 0) &&
            (wc_RNG_lock_get(parent, 0) == 0))
        {
            ret = wc_RNG_DRBG_NextSeedGenerate_local(rng, parent, n);
            put_ret = wc_RNG_lock_put(parent, 0);
            if (put_ret != 0) {
                if (put_ret == WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)) {
                    int purge_ret = NextSeedPurge(rng);
                    if ((purge_ret != 0) && (purge_ret != WC_NO_ERR_TRACE(ALREADY_E)))
                        return purge_ret;
                }
                else
                    return put_ret; /* internal failure is most salient */
            }
            if (ret == 0) {
                if (put_ret == 0)
                    return 0;
                else
                    ret = put_ret;
            }
        }
        if ((wc_RNG_Status(&global_fallback_rng) == 0) &&
#ifdef HAVE_FIPS
            /* SP-800-90C requires that an alternative randomness source be "a
             * sibling of the parent, an ancestor, or the initial randomness
             * source". */
            (parent != NULL) &&
            ((global_fallback_rng.RBGCStratum == 0) &&
             (global_fallback_rng.RBGCStratum ==
              parent->RBGCStratum)) &&
#endif
            (wc_RNG_lock_get(&global_fallback_rng, 0) == 0))
        {
            ret = wc_RNG_DRBG_NextSeedGenerate_local(rng, &global_fallback_rng, n);
            put_ret = wc_RNG_lock_put(&global_fallback_rng, 0);
            if (put_ret != 0) {
                if (put_ret == WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)) {
                    int purge_ret = NextSeedPurge(rng);
                    if ((purge_ret != 0) && (purge_ret != WC_NO_ERR_TRACE(ALREADY_E)))
                        return purge_ret;
                }
                else
                    return put_ret; /* internal failure is most salient */
            }
            if (ret == 0) {
                if (put_ret == 0)
                    return 0;
                else
                    ret = put_ret;
            }
        }
        if (rng->flags & WC_RNG_FLAG_NO_PRIMARY_SEED)
            return ret;
    }
    /* else fall through to primary reseed. */
#elif defined(WC_RNG_HAVE_RBGC)
    /* see PollAndReSeed(): no ladder without the lock facility -- an
     * instance barred from the primary seed source defers to the caller's
     * own chain maintenance (wc_RNG_DRBG_NextSeedGenerate_RBGC()). */
    if ((rng->RBGCStratum > 0) &&
        (rng->flags & WC_RNG_FLAG_NO_PRIMARY_SEED))
    {
        return NEEDS_RECOVERY_E;
    }
#endif /* WC_RNG_HAVE_RBGC */

    return wc_RNG_DRBG_NextSeedGenerate_local(rng, NULL, n);
}

/* Report the raw aperture value: a racy snapshot by design.  Values in [0, bank
 * length) count banked bytes; WC_DRBG_NEXT_SEED_READY and
 * WC_DRBG_NEXT_SEED_CONSUMING indicate a ready or in-consumption bank,
 * respectively.  With no DRBG instantiated, reports WC_DRBG_NEXT_SEED_EMPTY. */
int wc_RNG_DRBG_NextSeedCurrent(const WC_RNG* rng, WC_ATOMIC_INT_ARG* n)
{
    if ((rng == NULL) || (n == NULL))
        return BAD_FUNC_ARG;
    *n = WOLFSSL_ATOMIC_LOAD(rng->nextSeedLen);
    return 0;
}

/* Consume a ready next-seed bank in an immediate credited reseed.  The caller
 * must own the instance.  Source-free by construction -- the material was
 * gathered from the module's seed source and health-tested at bank time -- so
 * consumption is pure computation and safe in atomic context: the one credited
 * primary reseed shape with that property.  Distinct protocol results:
 * NOT_READY_E when no bank is ready (nothing consumed) or when an elective
 * redemption failed after consuming the bank (use-once); WRONG_TYPE_OBJECT_E
 * when the instance has no DRBG (RDRAND et al.), whose seed aperture never
 * opens -- both deliberately loud, so a direct caller must demonstrate it
 * understands the instance it holds.  (The WC_RNG_BANK_FLAG_CONSUME_NEXT_SEED
 * checkout arm is return-agnostic by construction and needs neither.)
 * Use-once: the bank is consumed by the
 * attempt, success or failure.  Note that a banked reseed can never provide SP
 * 800-90 prediction resistance (the material predates the request by
 * construction); wc_RNG_DRBG_Reseed_Now() remains the live-gather shape. */
/* safe (bounded-at-once) recursion for RBGC reseed. */
/* NOLINTNEXTLINE(misc-no-recursion) */
static WARN_UNUSED_RESULT int wc_RNG_DRBG_NextSeedNow_AddIn_local(
                                  WC_RNG* rng, const byte* addIn,
                                  word32 addInSz)
{
    WC_ATOMIC_INT_ARG expected = WC_DRBG_NEXT_SEED_READY;
    int ret;
    int devId;
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    wc_RNG_entropy_epoch_t cur_epoch = current_entropy_epoch();
#endif
    WC_RNG_PID_ARG my_pid = WC_RNG_GETPID();
#ifdef WC_RNG_HAVE_LOCK
    wc_drbg_reseed_ctr_t baseline_reseedCtr;
#endif

    if (rng == NULL)
        return BAD_FUNC_ARG;

    ret = DrbgInputCheck(addIn, addInSz);
    if (ret != 0)
        return ret;

    ret = rng_lock_required_check(rng);
    if (ret != 0)
        return ret;

    /* Mirror wc_RNG_GenerateBlock(): only an in-service DRBG may reseed. */
    ret = wc_RNG_Status(rng);
    if (ret != 0)
        return ret;

    /* No DRBG (RDRAND et al.): no bank ever opens, so this is a refusal,
     * not a not-yet -- a consumer polling NOT_READY_E would wait forever.
     * (Matches the producer, wc_RNG_DRBG_NextSeedGenerate().) */
    if (! wc_RNG_DRBG_Present(rng))
        return WRONG_TYPE_OBJECT_E;

#ifdef WC_RNG_HAVE_LOCK
    baseline_reseedCtr = rng->reseedCtr;
#endif

#if defined(WC_RNG_HAVE_ENTROPY_EPOCH) || \
    (defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID))
    /* Propagate any pending invalidation before touching the bank: the
     * delivery purges a pre-pivot READY bank.  We short circuit return when a
     * propagation occurs, because NEEDS_RECOVERY_E is the more informative
     * error.
     */
    ret = rng_entropy_event_propagate(rng);
    if (ret != 0)
        return ret;
#endif /* WC_RNG_HAVE_ENTROPY_EPOCH || HAVE_GETPID */

#if defined(WOLFSSL_ASYNC_CRYPT) || defined(WOLF_CRYPTO_CB)
    devId = rng->devId;
#else
    devId = INVALID_DEVID;
#endif
    ret = wc_RNG_HealthTestLocal(rng, 1, rng->heap, devId);
    if (ret != 0) {
        if (ret == WC_NO_ERR_TRACE(DRBG_CONT_FAILURE)) {
            rng->status = DRBG_CONT_FAILED;
            WC_RNG_ESCALATE_CONT_FAILURE();
            return DRBG_CONT_FIPS_E;
        }
        if (ret > 0) /* protocol-domain catch-all: translate at the API */
            ret = RNG_FAILURE_E;
        return ret;
    }

    if (! wolfSSL_Atomic_Int_CompareExchange(&rng->nextSeedLen, &expected,
                                             WC_DRBG_NEXT_SEED_CONSUMING))
    {
        /* No ready bank -- nothing consumed; reported distinctly. */
        return NOT_READY_E;
    }

    /* Identical byte accounting to PollAndReSeed(): the SEED_BLOCK_SZ
     * prefix was consumed by the bank-time health testing. */
    ret = Hash_DRBG_Reseed(rng, rng->nextSeed + SEED_BLOCK_SZ, SEED_SZ,
                           addIn, addInSz, 1 /* in_bracketed_consume */,
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
                           cur_epoch,
#endif
                           my_pid);

    /* Use-once: consumed by the attempt, success or not.  The scrub must be
     * visible before the aperture reopens. */
    ForceZero(rng->nextSeed, WC_DRBG_SEED_BUF_SIZE);

    /* Release by CAS -- one-shot, and its failure is information, not
     * contention: only NextSeedPurge() writes over a _CONSUMING claim, so a
     * failed release proves an invalidation event landed after this consume
     * claimed the material, i.e. the seed just fed to the reseed was banked
     * pre-event.  The reseed's own latch handling could not see that (an epoch
     * crossing shows only at the aperture's claim word, never in the lock
     * word), and if it entered invalidated and ran undisturbed it has already
     * cleared the latch -- so compensate: re-latch, restore the counter (the
     * stale credited reseed reset it, and we restore race-free here, under the
     * exclusive lease).  Claims (stats, stratum adoption) are made only behind
     * a successful release.  Do NOT re-run wc_RNG_invalidate_entropy() here:
     * the event's purges already ran, and re-purging would discard post-event
     * material the banker may have re-banked meanwhile. */
    {
        int cas_ret;
        WC_ATOMIC_INT_ARG expected_out = WC_DRBG_NEXT_SEED_CONSUMING;
        WC_CAS_WITH_RETRY_BEGIN(&rng->nextSeedLen, expected_out, cas_ret) {
            WC_CAS_WITH_RETRY_LOOP_UNTIL(wolfSSL_Atomic_Int_CompareExchange,
                                         &rng->nextSeedLen, expected_out,
                                         WC_DRBG_NEXT_SEED_EMPTY, cas_ret,
                                         NEEDS_RECOVERY_E);
        } WC_CAS_WITH_RETRY_END;
        if (cas_ret != 0) {
            /* The purge repainted our claim _PURGED and left the buffer to
             * us; it was wiped above, so reopen -- but only from _PURGED.
             * Until then producers see _PURGED and back off (BUSY_E), so no
             * fill can begin while we still own the buffer; if a constructor
             * has since repainted the word _TORNDOWN, the reopen is its to
             * make, not ours. */
            {
                WC_ATOMIC_INT_ARG expected_purged = WC_DRBG_NEXT_SEED_PURGED;
                wolfSSL_Atomic_Int_CompareExchange(
                    &rng->nextSeedLen, &expected_purged,
                    WC_DRBG_NEXT_SEED_EMPTY);
            }
    #ifdef WC_RNG_HAVE_LOCK
            {
                WC_RNG_lock_arg_t cur_lock;
                int relatch_ret;
                WC_CAS_WITH_RETRY_BEGIN_INIT_CUR(&rng->lock, cur_lock,
                                                 relatch_ret) {
                    WC_CAS_WITH_RETRY_LOOP_FOREVER(
                        wolfSSL_Atomic_Uint_CompareExchange, &rng->lock,
                        cur_lock,
                        cur_lock | WC_RNG_LOCK_ENTROPY_INVALIDATED,
                        relatch_ret);
                } WC_CAS_WITH_RETRY_END;
                if (relatch_ret != 0) {
                    /* Aborted re-latch: latch down, counter scheduled.
                     * Latch-or-condemn (see wc_RNG_invalidate_entropy()):
                     * condemn. */
                    rng->status = DRBG_FAILED;
                }
            }
            /* The reseed is void: restore the budget it reset.  The latch
             * carries the obligation; the counter stays SP 800-90A budget. */
            rng->reseedCtr = baseline_reseedCtr;
    #else
            /* No latch: the saturated counter is the sole enforcement. */
            {
                int sched_ret = wc_RNG_DRBG_ScheduleReseed_local(rng);
                if ((ret == DRBG_SUCCESS) && (sched_ret != 0))
                    return sched_ret;
            }
    #endif
            if (ret == DRBG_SUCCESS) {
                /* The discarded recovery is the whole story. */
                return cas_ret;
            }
            /* Else the reseed's own failure is the more informative code:
             * fall through to the standard outcome mapping.
             *
             * Note that the ordering here matters.  Without the lock
             * facility, the wc_RNG_DRBG_ScheduleReseed() above has just
             * saturated the reseed counter, so the failed reseed falls
             * through below and the DRBG is condemned by the runway gate.
             * This is intentional: an invalidation-crossed failure is never
             * elective, and the seed just consumed was banked pre-event, so
             * the instance has no trustworthy runway for the gate's leniency
             * to protect, and lenient NOT_READY_E here would misreport a
             * quarantined instance as merely not-yet-ready.  With the lock
             * facility the re-upped latch carries the obligation instead,
             * the counter is restored to the pre-reseed budget, and the gate
             * below judges the failure on that budget; the latch, not the
             * counter, is what refuses service. */
        }
        else {
    #ifdef WC_RNG_DEBUG_STATS
            if (ret == 0) {
        #ifdef WC_RNG_HAVE_RBGC
                if (rng->nextSeedRBGCStratum > 0)
                    ++rng->_stats_nextseedsRBGC_redeemed;
                else
        #endif
                    ++rng->_stats_nextseedsprimary_redeemed;
            }
    #endif
    #ifdef WC_RNG_HAVE_RBGC
            if (ret == 0) {
            #ifndef WC_RNG_RBGC_STRATUM_IMMUTABLE
                rng->RBGCStratum = rng->nextSeedRBGCStratum;
            #endif
                rng->nextSeedRBGCStratum = 0;
            }
    #endif
        }
    }

    if (ret == DRBG_SUCCESS) {
#if defined(WC_RNG_HAVE_ENTROPY_EPOCH) || \
    (defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID))
        /* Double-check that we're still valid, so that the retval is
         * accurate. */
        ret = rng_entropy_event_propagate(rng);
#else
        ret = 0;
#endif
    }
    else {
        wc_drbg_reseed_ctr_t ctr = WC_RESEED_INTERVAL;
        /* On failure ctr keeps the interval, the conservative reading. */
        if (wc_RNG_DRBG_GetReseedCtr(rng, &ctr) != 0)
            WOLFSSL_MSG("RNG reseed counter read failed");
        if (ret == WC_NO_ERR_TRACE(DRBG_CONT_FAILURE)) {
            /* Not reachable here -- retained only for uniformity with
             * wc_RNG_GenerateBlock() and wc_RNG_DRBG_Reseed_Now().  Where
             * reachable, the suspect seed was rejected before use, and the DRBG
             * state and runway are intact. */
            if (ctr >= WC_RESEED_INTERVAL) {
                /* The instance is out of generate runway -- condemn now, matching
                 * wc_RNG_GenerateBlock()'s behavior for mandatory reseeds. */
                rng->status = DRBG_CONT_FAILED;
                WC_RNG_ESCALATE_CONT_FAILURE();
            }
            ret = DRBG_CONT_FIPS_E;
        }
        else if ((ret == WC_NO_ERR_TRACE(BUSY_E)) ||
                 (ret == WC_NO_ERR_TRACE(MEMORY_E)))
        {
            /* A resource that requires waiting, in a context that can't:
             * unconditionally retryable, runway or no, as in
             * RngGenerateFailure(). */
        }
        else if (ctr >= WC_RESEED_INTERVAL) {
            /* The instance is out of generate runway -- condemn now, matching
             * wc_RNG_GenerateBlock()'s behavior for mandatory reseeds. */
            rng->status = DRBG_FAILED;
            ret = RNG_FAILURE_E;
        }
        else {
            ret = NOT_READY_E;
        }
    }

    return ret;
}

int wc_RNG_DRBG_NextSeedNow_AddIn(WC_RNG* rng, const byte* addIn,
                                  word32 addInSz)
{
    int ret;

    if (rng == NULL)
        return BAD_FUNC_ARG;
    ret = RngAutoLockEnter(rng);
    if (ret != 0)
        return ret;
    ret = wc_RNG_DRBG_NextSeedNow_AddIn_local(rng, addIn, addInSz);
    RngAutoLockExit(rng);
    return ret;
}

#if defined(WC_RNG_HAVE_NEXT_SEED) && defined(WC_RNG_HAVE_LOCK) && \
    defined(WC_RNG_HAVE_RBGC)
/* For the generate path, which holds the lock already.  Guarded to match
 * its one call site, which needs the lock and RBGC builds as well. */
/* safe (bounded-at-once) recursion for RBGC reseed. */
/* NOLINTNEXTLINE(misc-no-recursion) */
static WARN_UNUSED_RESULT int wc_RNG_DRBG_NextSeedNow_local(WC_RNG* rng) {
    return wc_RNG_DRBG_NextSeedNow_AddIn_local(rng, NULL, 0);
}
#endif

int wc_RNG_DRBG_NextSeedNow(WC_RNG* rng) {
    return wc_RNG_DRBG_NextSeedNow_AddIn(rng, NULL, 0);
}

/* Deposit raw uncredited stir material into rng's accumulator.  Callable from
 * any context and without owning the instance: the deposit protocol
 * (read-copy-store) is multi-writer-tolerant -- every published span was
 * written by its publisher, lost updates merely drop entropy, and interleaved
 * fragments of compatible provenance are harmless.  A full accumulator
 * publishes WC_DRBG_NEXT_SEED_READY (no health test -- no claim is being made)
 * and shunts further deposits to xorbuf() until consumed. */
int wc_RNG_DRBG_NextStirStore(WC_RNG* rng, const byte *addIn, word32 addInSz)
{
    WC_ATOMIC_INT_ARG cur;

    if ((rng == NULL) || (addIn == NULL) || (addInSz == 0) ||
        (addInSz > WC_DRBG_MAX_INPUT_SZ))
        return BAD_FUNC_ARG;

    /* Note, rng need not be locked -- that's the whole point of the
     * banked-next-stir aperture protocol.
     */

    cur = WOLFSSL_ATOMIC_LOAD(rng->nextStirLen);

    if ((cur >= 0) && (cur < (WC_ATOMIC_INT_ARG)sizeof(rng->nextStir))) {
        word32 fill = (word32)cur;
        word32 room = (word32)sizeof(rng->nextStir) - fill;
        word32 take = (addInSz < room) ? addInSz : room;

        XMEMCPY(rng->nextStir + fill, addIn, take);
        fill += take;
        if (fill == (word32)sizeof(rng->nextStir)) {
            WOLFSSL_ATOMIC_STORE(rng->nextStirLen, WC_DRBG_NEXT_SEED_READY);
            #ifdef WC_RNG_DEBUG_STATS
            ++rng->_stats_nextstirs_banked; /* racy */
            #endif
            addIn += take;
            addInSz -= take; /* spillover falls through to the xorbuf() */
        }
        else {
            WOLFSSL_ATOMIC_STORE(rng->nextStirLen,
                                 cur + (WC_ATOMIC_INT_ARG)take);
            return 0;
        }
        if (addInSz == 0)
            return 0;
    }

    addInSz = min(addInSz, (word32)sizeof(rng->nextStir));
    xorbuf(rng->nextStir, addIn, addInSz);

    return 0;
}

/* Consume a ready uncredited accumulator in an immediate uncredited
 * (stirring) reseed.  The caller must own the instance.  The credited=0
 * path holds the three no-ops by construction: the reseed counter is not
 * reset, WC_RNG_LOCK_ENTROPY_INVALIDATED is not cleared, and RBGCStratum
 * is unchanged -- a stir must never masquerade as recovery or promotion.
 * Use-once: the material is consumed (accumulation reopens) whether or not
 * the reseed succeeds, and the buffer is burned before the reopen (see the
 * note at the burn). */
static WARN_UNUSED_RESULT int wc_RNG_DRBG_NextStirNow_local(WC_RNG* rng)
{
    WC_ATOMIC_INT_ARG expected = WC_DRBG_NEXT_SEED_READY;
    int ret;

    if (rng == NULL)
        return BAD_FUNC_ARG;

    ret = rng_lock_required_check(rng);
    if (ret != 0)
        return ret;

    /* Mirror wc_RNG_GenerateBlock(): only an in-service DRBG may reseed. */
    ret = wc_RNG_Status(rng);
    if (ret != 0)
        return ret;

    ret = wc_RNG_entropy_needs_recovery(rng);
    if (ret != 0)
        return ret;

    if (! wolfSSL_Atomic_Int_CompareExchange(&rng->nextStirLen, &expected,
                                             WC_DRBG_NEXT_SEED_CONSUMING))
    {
        /* Accumulator not READY. */
        if (expected < 0) {
            /* claimed by a racing consumer. */
            return BUSY_E;
        }
        else {
            /* empty or still accumulating -- nothing consumable yet. */
            return NOT_READY_E;
        }
    }

    ret = Hash_DRBG_StirGenerate(rng, rng->nextStir,
                                 (word32)sizeof(rng->nextStir));

#ifdef WC_RNG_DEBUG_STATS
    if (ret == 0)
        ++rng->_stats_nextstirs_redeemed;
#endif

    /* Always burn consumed data before releasing it, even if it's uncredited
     * noise.  Unlike the seed aperture, the stir aperture has no producer
     * claim: lease-free depositors xorbuf() into it at any time during
     * _CONSUMING, so the burn here can only discard an incoming overflow
     * fragment, after the full aperture has already been absorbed by
     * the StirGenerate() above. */
    ForceZero(rng->nextStir, (word32)sizeof(rng->nextStir));
    WOLFSSL_ATOMIC_STORE(rng->nextStirLen, WC_DRBG_NEXT_SEED_EMPTY);

    return ret;
}

int wc_RNG_DRBG_NextStirNow(WC_RNG* rng)
{
    int ret;

    if (rng == NULL)
        return BAD_FUNC_ARG;
    ret = RngAutoLockEnter(rng);
    if (ret != 0)
        return ret;
    ret = wc_RNG_DRBG_NextStirNow_local(rng);
    RngAutoLockExit(rng);
    return ret;
}

#endif /* WC_RNG_HAVE_NEXT_SEED */

#endif /* HAVE_HASHDRBG */

#if defined(HAVE_HASHDRBG) && !defined(CUSTOM_RAND_GENERATE_BLOCK)
/* The WC_RNG_FLAG_FAIL_FAST verdict in place of an in-line reseed: the
 * recovery conditions keep NEEDS_RECOVERY_E, the budget reports NOT_READY_E.
 * wc_RNG_entropy_needs_recovery() has already delivered any pending epoch
 * event (under the lock facility, into the latch), so the latch is
 * authoritative there. */
static WC_INLINE int RngFailFastVerdict(const WC_RNG* rng)
{
    (void)rng;
#ifdef WC_RNG_HAVE_LOCK
    if (WOLFSSL_ATOMIC_LOAD(rng->lock) & WC_RNG_LOCK_ENTROPY_INVALIDATED)
        return NEEDS_RECOVERY_E;
#endif
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    if (rng->entropy_epoch != current_entropy_epoch())
        return NEEDS_RECOVERY_E;
#endif
#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
    if (rng->pid != getpid())
        return NEEDS_RECOVERY_E;
#endif
    return NOT_READY_E;
}
#endif

#if defined(WC_FIPS_HAVE_RNG_ESCALATION) && \
    !defined(WOLFSSL_FIPS_DEV_NO_POST) && defined(HAVE_HASHDRBG) && \
    !defined(CUSTOM_RAND_GENERATE_BLOCK)
/* In-band recovery for the entropy-source hold (GenRBG.5 recovery
 * terms), implemented entirely below the boundary so it rides the
 * generate path wherever the escalation machinery goes: a held
 * generate first reseeds its own instance from the module's source,
 * in place, and proceeds only if that generation completes --
 * gathered and health-tested -- clearing the hold.  The recovering
 * instance is thereby freshly seeded post-episode; other instances
 * resume on the strength of the episode's exoneration (see
 * wc_EntropySourceDown_fips()).  For an RBGC instance the reseed
 * draws through the parent's generate, which runs this same
 * recovery, so the chain recurses to the root and the root reseeds
 * from primary entropy; contention is serialized at the gather leaf
 * itself (entropy_hold_gather_inflight above), which an RBGC chain
 * reaches exactly once.  A failed attempt is classified by
 * RngGenerateFailure(), exactly as the WC_RESEED_INTERVAL backstop's
 * failures are: a DRBG continuity failure escalates module-fatally,
 * RCT/APT verdicts keep their own codes, and retryables surface
 * retryably -- never flattened, so a GenRBG.5(a) condemnation cannot
 * hide behind the hold.  Called under the instance lock, exactly as
 * the backstop reseed is. */
/* NOLINTNEXTLINE(misc-no-recursion) */
static WARN_UNUSED_RESULT int RngEntropyHoldRecovery(WC_RNG* rng)
{
    int ret = PollAndReSeed(rng, NULL, 0);
    if (ret != DRBG_SUCCESS)
        return RngGenerateFailure(rng, ret);
    if (WC_RNG_ENTROPY_HELD())
        return NOT_READY_E;
    return 0;
}
    #define WC_RNG_ENTROPY_RECOVER(rng) RngEntropyHoldRecovery(rng)
#else
    #define WC_RNG_ENTROPY_RECOVER(rng) 0
#endif

/* place a generated block in output */
#ifdef WC_HAVE_RNG_BANKREF
/* safe (bounded-at-once) recursion for RBGC reseed. */
/* NOLINTNEXTLINE(misc-no-recursion) */
static WARN_UNUSED_RESULT int wc_local_RNG_GenerateBlock(WC_RNG* rng,
                                                         byte* output,
                                                         word32 sz)
#else
WOLFSSL_ABI
/* safe (bounded-at-once) recursion for RBGC reseed. */
/* NOLINTNEXTLINE(misc-no-recursion) */
int wc_RNG_GenerateBlock(WC_RNG* rng, byte* output, word32 sz)
#endif
{
    int ret;

    if (rng == NULL || output == NULL)
        return BAD_FUNC_ARG;

    ret = rng_lock_required_check(rng);
    if (ret != 0)
        return ret;

    if (sz == 0)
        return 0;

#ifdef WOLF_CRYPTO_CB
    /* before the lock: a callback may fall back to this same instance */
    #ifndef WOLF_CRYPTO_CB_FIND
    if (rng->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_RandomBlock(rng, output, sz);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
#endif

    /* These read a device, not this instance, so a lock protects nothing here.
     * On RDRAND hardware wc_InitRng() creates no lock at all, as tested. */
#ifdef HAVE_INTEL_RDRAND
    if (IS_INTEL_RDRAND(intel_flags))
        return wc_GenerateRand_IntelRD(NULL, output, sz);
#endif

#if defined(WOLFSSL_SILABS_SE_ACCEL) && defined(WOLFSSL_SILABS_TRNG)
    return silabs_GenerateRand(output, sz);
#endif

    ret = RngAutoLockEnter(rng);   /* held across every other backend */
    if (ret != 0)
        return ret;

#if defined(WOLFSSL_ASYNC_CRYPT)
    if (rng->asyncDev.marker == WOLFSSL_ASYNC_MARKER_RNG) {
        /* these are blocking */
    #ifdef HAVE_CAVIUM
        ret = NitroxRngGenerateBlock(rng, output, sz);
        RngAutoLockExit(rng);
        return ret;
    #elif defined(HAVE_INTEL_QA) && defined(QAT_ENABLE_RNG)
        ret = IntelQaDrbg(&rng->asyncDev, output, sz);
        RngAutoLockExit(rng);
        return ret;
    #else
        /* simulator not supported */
    #endif
    }
#endif

#ifdef CUSTOM_RAND_GENERATE_BLOCK
    XMEMSET(output, 0, sz);
    ret = (int)CUSTOM_RAND_GENERATE_BLOCK(output, sz);
    #ifdef WC_VERBOSE_RNG
    if (ret != 0)
        WOLFSSL_DEBUG_PRINTF(
            "ERROR: CUSTOM_RAND_GENERATE_BLOCK failed with err %d.\n", ret);
    #endif
    RngAutoLockExit(rng);   /* a no-op here today; the gate excludes this build */
#else

#ifdef HAVE_HASHDRBG
    if (sz > RNG_MAX_BLOCK_LEN) {
        RngAutoLockExit(rng);
        return BAD_FUNC_ARG;
    }

    ret = wc_RNG_Status(rng);
    if (ret != 0) {
        RngAutoLockExit(rng);
        return ret;
    }

    /* GenRBG.5(b): no RBG output while the entropy-source hold stands.
     * Recover in band -- see RngEntropyHoldRecovery() -- or refuse
     * retryably.  A fail-fast instance never reseeds in line (its
     * bounded-work contract, e.g. wc_RNG_Pool_Collect2()'s, depends
     * on that), so it takes the fail-fast verdict instead of
     * attempting recovery.  User-seeded instances (stratum at or
     * above the user-seed sentinel) draw no credit from the module
     * source, so the source's episode is not their business: they
     * are oblivious to the hold, which also forecloses hold-triggered
     * inline primary reseeds that would perturb deterministic
     * streams.  Dormant arms compile this away (held is constant
     * 0). */
    if (
#ifdef WC_RNG_HAVE_RBGC
        (rng->RBGCStratum < WC_RNG_RBGC_USER_SEED_STRATUM) &&
#endif
        WC_RNG_ENTROPY_HELD())
    {
        if (rng->flags & WC_RNG_FLAG_FAIL_FAST)
            ret = RngFailFastVerdict(rng);
        else
            ret = WC_RNG_ENTROPY_RECOVER(rng);
        if (ret != 0) {
            RngAutoLockExit(rng);
            return ret;
        }
    }

#ifdef WC_RNG_DEBUG_STATS
    ++rng->_stats_total_requests;
    rng->_stats_total_bytes_requested += sz;
#endif

#if defined(WC_RNG_HAVE_NEXT_SEED) && defined(WC_RNG_HAVE_LOCK) && \
    defined(WC_RNG_HAVE_RBGC)
    if (rng->flags & WC_RNG_FLAG_UPGRADE_FROM_NEXT_SEED) {
        /* externally-refreshed instance: consume a READY banked seed to
         * recover from entropy invalidation (any provenance -- the purge
         * in wc_RNG_invalidate_entropy() guarantees a READY seed is
         * post-event), or to promote a chain-backed instance to primary
         * (the live seed; the stratum label follows only without
         * WC_RNG_RBGC_STRATUM_IMMUTABLE).  Consumption is a credited
         * reseed, clearing the latch and resetting the schedule; failure
         * falls through to the ordinary forced-reseed machinery. */
        int banked_stratum = wc_RNG_DRBG_GetNextSeedRBGCStratum(rng);
        if (banked_stratum >= 0) {
            if (((WOLFSSL_ATOMIC_LOAD(rng->lock) &
                  WC_RNG_LOCK_ENTROPY_INVALIDATED))
                ||
                ((rng->RBGCStratum > 0) && (banked_stratum == 0)))
            {
                ret = wc_RNG_DRBG_NextSeedNow_local(rng);
                /* Key the bail on the instance state, not on a list of codes:
                 * this leg can now also see ENTROPY_RT_E / ENTROPY_APT_E, and
                 * falling through would let a later generate overwrite ret and
                 * report success for a call that already condemned the DRBG. */
                if (rng->status != DRBG_OK) {
                    RngAutoLockExit(rng);
                    return (ret != 0) ? ret : RNG_FAILURE_E;
                }
            }
        }
    }
#endif

#ifdef WC_RNG_HAVE_NEXT_SEED
    /* Universal opportunistic stir: a READY uncredited accumulator is
     * consumed by any generate, unconditionally -- stirs are always
     * harmless, and are invisible to the credited legs above (no counter
     * reset, no flag clear, no stratum change).  One relaxed load when
     * empty. */
    if (WOLFSSL_ATOMIC_LOAD(rng->nextStirLen) == WC_DRBG_NEXT_SEED_READY) {
        int stir_ret = wc_RNG_DRBG_NextStirNow_local(rng);
        if (stir_ret == WC_NO_ERR_TRACE(RNG_FAILURE_E)) {
            /* The DRBG broke while we were stirring it. */
            RngAutoLockExit(rng);
            return stir_ret;
        }
    }
#endif /* WC_RNG_HAVE_NEXT_SEED */

    ret = wc_RNG_entropy_needs_recovery(rng);
    if (ret == WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)) {
        int reseed_ret;
        if (rng->flags & WC_RNG_FLAG_FAIL_FAST) {
            /* No implicit reseed: report the condition and leave the DRBG as it
             * is.  Not condemned -- it needs a reseed, but it's already wiped
             * by the propagation in wc_RNG_entropy_needs_recovery(), and it's
             * otherwise healthy. */
            RngAutoLockExit(rng);
            return RngFailFastVerdict(rng);
        }
        reseed_ret = PollAndReSeed(rng, NULL, 0);
        if (reseed_ret != DRBG_SUCCESS) {
            reseed_ret = RngGenerateFailure(rng, reseed_ret);
            RngAutoLockExit(rng);
            return reseed_ret;
        }
    }
    else if (ret != 0) {
        RngAutoLockExit(rng);
        return ret;
    }

#ifndef NO_SHA256
    if (rng->drbgType == WC_DRBG_SHA256) {
        ret = Hash_DRBG_Generate((DRBG_internal *)rng->drbg, &rng->reseedCtr, output, sz,
                                 NULL, 0);
        if (ret == WC_NO_ERR_TRACE(DRBG_NEED_RESEED)) {
            if (rng->flags & WC_RNG_FLAG_FAIL_FAST) {
                RngAutoLockExit(rng);
                return RngFailFastVerdict(rng); /* state untouched */
            }
            ret = PollAndReSeed(rng, NULL, 0);
            if (ret != DRBG_SUCCESS) {
                ret = RngGenerateFailure(rng, ret);
            }
            else {
                ret = Hash_DRBG_Generate((DRBG_internal *)rng->drbg, &rng->reseedCtr, output,
                                         sz, NULL, 0);
            }
        }
    }
    else
#endif
#ifdef WOLFSSL_DRBG_SHA512
    if (rng->drbgType == WC_DRBG_SHA512) {
        ret = Hash512_DRBG_Generate((DRBG_SHA512_internal *)rng->drbg512, &rng->reseedCtr,
                                    output, sz, NULL, 0);
        if (ret == WC_NO_ERR_TRACE(DRBG_NEED_RESEED)) {
            if (rng->flags & WC_RNG_FLAG_FAIL_FAST) {
                RngAutoLockExit(rng);
                return RngFailFastVerdict(rng); /* state untouched */
            }
            ret = PollAndReSeed(rng, NULL, 0);
            if (ret != DRBG_SUCCESS) {
                ret = RngGenerateFailure(rng, ret);
            }
            else {
                ret = Hash512_DRBG_Generate(
                    (DRBG_SHA512_internal *)rng->drbg512, &rng->reseedCtr, output, sz,
                    NULL, 0);
            }
        }
    }
    else
#endif
#ifdef WOLFSSL_DRBG_CTR
    if (rng->drbgType == WC_DRBG_CTR) {
        ret = Ctr_DRBG_Generate((DRBG_CTR_internal *)rng->drbgctr,
                                &rng->reseedCtr, output, sz, NULL, 0);
        if (ret == WC_NO_ERR_TRACE(DRBG_NEED_RESEED)) {
            if (rng->flags & WC_RNG_FLAG_FAIL_FAST) {
                RngAutoLockExit(rng);
                return RngFailFastVerdict(rng); /* state untouched */
            }
            ret = PollAndReSeed(rng, NULL, 0);
            if (ret != DRBG_SUCCESS) {
                ret = RngGenerateFailure(rng, ret);
            }
            else {
                ret = Ctr_DRBG_Generate((DRBG_CTR_internal *)rng->drbgctr,
                                        &rng->reseedCtr, output, sz, NULL, 0);
            }
        }
    }
    else
#endif
    {
        ret = DRBG_FAILURE;
        rng->status = DRBG_FAILED;
    }

    if (ret == DRBG_SUCCESS) {
        ret = 0;
#ifdef WC_RNG_DEBUG_STATS
        rng->_stats_total_bytes_produced += sz;
    #ifdef WC_RNG_HAVE_RBGC
        /* chain-provenance output: generated while chain-backed */
        if (rng->RBGCStratum > 0)
            rng->_stats_RBGC_bytes_produced += sz;
    #endif
#endif
    }
    else if (ret == WC_NO_ERR_TRACE(DRBG_CONT_FAILURE)) {
        ret = DRBG_CONT_FIPS_E;
        rng->status = DRBG_CONT_FAILED;
        WC_RNG_ESCALATE_CONT_FAILURE();
    }
    else {
        /* A mandatory reseed above can leave a seed health verdict in ret, and
         * that arm has already set rng->status, so keep the SP 800-90B code
         * rather than flattening it.  The unconditionally-retryable codes
         * RngGenerateFailure() deliberately exempts (BUSY_E, MEMORY_E --
         * a contended resource or the allocator's reclaim, the entropy
         * hold's single-flight loser at the backstop included) pass
         * through verbatim too: flattening them reported a healthy
         * instance's momentary wait as RNG_FAILURE_E, which service
         * layers rightly treat as a verdict.  Everything else is
         * unchanged: Hash_DRBG_Generate() stays self-consistent and can
         * fail for retryable causes, so it is not condemned. */
        if ((ret != WC_NO_ERR_TRACE(ENTROPY_RT_E)) &&
            (ret != WC_NO_ERR_TRACE(ENTROPY_APT_E)) &&
            (ret != WC_NO_ERR_TRACE(ENTROPY_RT_PERMANENT_E)) &&
            (ret != WC_NO_ERR_TRACE(ENTROPY_APT_PERMANENT_E)) &&
            (ret != WC_NO_ERR_TRACE(BUSY_E)) &&
            (ret != WC_NO_ERR_TRACE(MEMORY_E)) &&
            /* A continuity failure surfaced by the backstop reseed has
             * already been translated and escalated by
             * RngGenerateFailure() (DRBG_CONT_FIPS_E, status and module
             * state set); the DRBG_CONT_FAILURE arm above only handles
             * the generate's own internal code. */
            (ret != WC_NO_ERR_TRACE(DRBG_CONT_FIPS_E)))
        {
            ret = RNG_FAILURE_E;
        }
    }
    RngAutoLockExit(rng);
#else

    /* if we get here then there is an RNG configuration error */
    ret = RNG_FAILURE_E;
    RngAutoLockExit(rng);   /* a no-op here today; the gate excludes this build */

#endif /* HAVE_HASHDRBG */
#endif /* CUSTOM_RAND_GENERATE_BLOCK */

    return ret;
}

#ifdef WC_HAVE_RNG_BANKREF
WOLFSSL_ABI
/* safe (bounded-at-once) recursion for RBGC reseed. */
/* NOLINTNEXTLINE(misc-no-recursion) */
int wc_RNG_GenerateBlock(WC_RNG* rng, byte* output, word32 sz)
{
    if (rng == NULL)
        return BAD_FUNC_ARG;

    {
        int lock_ret = rng_lock_required_check(rng);
        if (lock_ret != 0)
            return lock_ret;
    }

    if (rng->flags & WC_RNG_FLAG_BANKREF) {
        int ret;
        struct wc_rng_bank_inst *bank_inst = NULL;

        ret = wc_local_rng_bank_checkout_for_bankref(rng->bankref, &bank_inst);
        if (ret != 0)
            return ret;
        if (bank_inst == NULL)
            return BAD_STATE_E;
        ret = wc_local_RNG_GenerateBlock(WC_RNG_BANK_INST_TO_RNG(bank_inst),
                                         output, sz);
        {
            int checkin_ret = wc_rng_bank_inst_checkin(&bank_inst);
            if (checkin_ret != 0) {
#ifdef WC_VERBOSE_RNG
                WOLFSSL_DEBUG_PRINTF(
                    "ERROR: wc_RNG_GenerateBlock() wc_rng_bank_inst_checkin() "
                    "failed with err %d.\n", checkin_ret);
#endif
                if (ret == 0)
                    ret = checkin_ret;
            }
        }
        return ret;
    }
    else
        return wc_local_RNG_GenerateBlock(rng, output, sz);
}
#endif

int wc_RNG_GenerateByte(WC_RNG* rng, byte* b)
{
    return wc_RNG_GenerateBlock(rng, b, 1);
}

#ifdef WC_RNG_HAVE_LOCK
int wc_FreeRng_PreLocked(WC_RNG* rng)
#else
int wc_FreeRng(WC_RNG* rng)
#endif
{
    int ret = 0;
#ifdef WC_RNG_HAVE_POOL
    WC_ATOMIC_UINT_ARG starting_poolhead = WC_RNG_POOL_STATE_TORNDOWN;
#endif

    if (rng == NULL)
        return BAD_FUNC_ARG;

#ifdef WC_HAVE_RNG_BANKREF
    if (rng->flags & WC_RNG_FLAG_BANKREF)
        return wc_BankRef_Release(rng);
#endif /* WC_HAVE_RNG_BANKREF */

#ifdef WC_RNG_HAVE_LOCK
    if ((WOLFSSL_ATOMIC_LOAD(rng->lock) &
         (WC_RNG_LOCK_HELD | WC_RNG_LOCK_REQUIRED))
        == WC_RNG_LOCK_REQUIRED)
    {
        return OBJECT_NOT_LOCKED_E;
    }
#endif

#ifdef WC_RNG_HAVE_POOL
    /* Pool take, before any irreversible step: LIVE -> TORNDOWN by one CAS.
     * A held claim (a writer across its generate, or an allocator across its
     * stores) makes the take fail, and we return BUSY_E having mutated
     * nothing -- the "try once, caller retries" contract, never a spin.  The
     * buffer itself is released below, at the single teardown site; the
     * word stays TORNDOWN so no collector can re-equip the instance before
     * the next _InitRng() installs UNALLOC. */
    {
        WC_CAS_WITH_RETRY_BEGIN_INIT_CUR(&rng->poolHead, starting_poolhead, ret) {
            if (WC_RNG_POOL_STATE(starting_poolhead) == WC_RNG_POOL_STATE_CLAIMED)
                return BUSY_E;
            if (WC_RNG_POOL_STATE(starting_poolhead) == WC_RNG_POOL_STATE_TORNDOWN) {
                ret = 0;
                break;
            }
            WC_CAS_WITH_RETRY_LOOP_FOREVER(
                wolfSSL_Atomic_Uint_CompareExchange, &rng->poolHead,
                starting_poolhead,
                WC_RNG_POOL_STATE_TORNDOWN,
                ret);
        } WC_CAS_WITH_RETRY_END;
        if (ret != 0)
            return ret;
    }
#endif

#ifdef WC_RNG_HAVE_NEXT_SEED
    /* NextSeed take, same logic as above for the pool, except a refusal
     * here must reach the pool-state restore below rather than returning
     * directly -- the pool word is already taken. */
    {
        WC_ATOMIC_INT_ARG starting_nextseedlen;
        WC_CAS_WITH_RETRY_BEGIN_INIT_CUR(&rng->nextSeedLen, starting_nextseedlen, ret) {
            if ((starting_nextseedlen == WC_DRBG_NEXT_SEED_CONSUMING) ||
                (starting_nextseedlen == WC_DRBG_NEXT_SEED_PRODUCING) ||
                (starting_nextseedlen == WC_DRBG_NEXT_SEED_PURGED))
            {
                /* A holder owns the buffer -- for _PURGED, pending its
                 * unwind (see NextSeedPurge()) -- and the ForceZero of
                 * rng->nextSeed below must never race it.  Refuse,
                 * mutating nothing on this word. */
                ret = BUSY_E;
                break;
            }

            if (starting_nextseedlen == WC_DRBG_NEXT_SEED_TORNDOWN) {
                ret = 0;
                break;
            }
            WC_CAS_WITH_RETRY_LOOP_FOREVER(
                wolfSSL_Atomic_Int_CompareExchange, &rng->nextSeedLen,
                starting_nextseedlen,
                WC_DRBG_NEXT_SEED_TORNDOWN,
                ret);
        } WC_CAS_WITH_RETRY_END;
        if (ret != 0) {
    #ifdef WC_RNG_HAVE_POOL
            /* undo pool state mutation, if any, except that it must be emptied
             * in case an invalidation arrived during the window while it was
             * _TORNDOWN. */
            if (WC_RNG_POOL_STATE(starting_poolhead) == WC_RNG_POOL_STATE_LIVE) {
                WOLFSSL_ATOMIC_STORE(
                    rng->poolHead,
                    WC_RNG_POOL_STATE(starting_poolhead) |
                    WC_RNG_POOL_PACK(0, WC_RNG_POOL_EPOCH(starting_poolhead) + 1));
                WOLFSSL_ATOMIC_STORE(rng->poolTail, WC_RNG_POOL_PACK(0, 0));
            }
    #endif
            return ret;
        }
    }
#endif

#if defined(WC_RNG_HAVE_RBGC) && defined(WC_RNG_HAVE_LOCK)
    {
        WC_RNG *parent = rng->RBGC_parent;
        if ((parent != NULL) && wolfSSL_Atomic_Ptr_CompareExchange(
                (void * volatile *)&rng->RBGC_parent, (void **)&parent, NULL))
        {
            wolfSSL_Atomic_Uint_FetchSub(&parent->RBGC_refcount, 1U);
        }
    }
#endif

#ifdef WC_RNG_HAVE_FREE_HOOK
    if (rng->free_hook != NULL) {
        /* one-shot, cleared before firing: re-entrant frees from the hook
         * (not that they would be a good idea) can't loop. */
        wc_RNG_free_hook_cb_t free_hook = rng->free_hook;
        rng->free_hook = NULL;
        ret = free_hook(rng, rng->free_hook_arg);
        rng->free_hook_arg = NULL;
    }
#endif

#ifdef WC_RNG_HAVE_AUTO_LOCK
    RngAutoLockFree(rng);
#endif

#ifdef WC_RNG_HAVE_POOL
    /* The transition to TORNDOWN imparts an obligation to wipe and free() the
     * pool, which is discharged here.  The take above certified that no writer
     * or allocator holds the ring, and TORNDOWN refuses any new one, so these
     * are plain stores. */
    if ((WC_RNG_POOL_STATE(starting_poolhead) != WC_RNG_POOL_STATE_TORNDOWN) && (rng->pool != NULL)) {
        byte *pool_ptr = rng->pool;
        ForceZero(pool_ptr, rng->poolSize);
        rng->pool = NULL;
        XFREE(pool_ptr, rng->heap, DYNAMIC_TYPE_RNG);
        rng->poolSize = 0;
        WOLFSSL_ATOMIC_STORE(rng->poolTail, WC_RNG_POOL_PACK(0, 0));
        /* poolHead stays TORNDOWN */
    }
#endif

#ifdef WC_RNG_HAVE_NEXT_SEED
    /* single-owner teardown, as for the pool */
    if (rng->nextSeed != NULL) {
        ForceZero(rng->nextSeed, WC_DRBG_SEED_BUF_SIZE);
    #if !defined(WOLFSSL_NO_MALLOC) || defined(WOLFSSL_STATIC_MEMORY)
        {
            byte *nextSeed_ptr = rng->nextSeed;
            rng->nextSeed = NULL;
            XFREE(nextSeed_ptr, rng->heap, DYNAMIC_TYPE_RNG);
        }
    #endif
    }

    ForceZero(rng->nextStir, (word32)sizeof(rng->nextStir));
    WOLFSSL_ATOMIC_STORE(rng->nextStirLen, WC_DRBG_NEXT_SEED_TORNDOWN);
#endif

#if defined(WOLFSSL_ASYNC_CRYPT)
    wolfAsync_DevCtxFree(&rng->asyncDev, WOLFSSL_ASYNC_MARKER_RNG);
#endif

#ifdef HAVE_HASHDRBG
#ifndef NO_SHA256
    if ((rng->drbgType == WC_DRBG_SHA256) && (rng->drbg != NULL)) {
        int uninst_ret = Hash_DRBG_Uninstantiate((DRBG_internal *)rng->drbg);
        if ((ret == 0) && (uninst_ret != 0)) {
            if (uninst_ret < 0)
                ret = uninst_ret;
            else
                ret = RNG_FAILURE_E;
        }

    #if !defined(WOLFSSL_NO_MALLOC) || defined(WOLFSSL_STATIC_MEMORY)
        {
            struct DRBG* drbg_ptr = rng->drbg;
            rng->drbg = NULL;
            XFREE(drbg_ptr, rng->heap, DYNAMIC_TYPE_RNG);
        }
    #else
      #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(rng->drbg, sizeof(DRBG_internal));
      #endif
        rng->drbg = NULL;
    #endif
    }
    #if defined(WOLFSSL_NO_MALLOC) && !defined(WOLFSSL_STATIC_MEMORY)
    /* Wipe the inline state, which a failed instantiate leaves behind.  Only
     * for this flavor's: the flavors share a union. */
    if (rng->drbgType == WC_DRBG_SHA256)
        ForceZero(&rng->drbg_data, sizeof(rng->drbg_data));
    #endif

    #ifdef WOLFSSL_SMALL_STACK_CACHE
    /* Scratch buffers are tracked independently of rng->drbg so that a
     * partial-construction failure path that nulled rng->drbg early
     * (or any future restructure that does the same) cannot leak them.
     * Free on their own NULL check rather than nesting under drbg. */
    if ((rng->drbgType == WC_DRBG_SHA256) && (rng->drbg_scratch != NULL)) {
        int uninst_ret = Hash_DRBG_Uninstantiate((DRBG_internal *)rng->drbg_scratch);
        if ((ret == 0) && (uninst_ret != 0)) {
            if (uninst_ret < 0)
                ret = uninst_ret;
            else
                ret = RNG_FAILURE_E;
        }
        {
            struct DRBG_internal *drbg_scratch_ptr = rng->drbg_scratch;
            rng->drbg_scratch = NULL;
            XFREE(drbg_scratch_ptr, rng->heap, DYNAMIC_TYPE_RNG);
        }
    }
    if (rng->health_check_scratch != NULL) {
        byte *health_check_scratch_ptr = rng->health_check_scratch;
        rng->health_check_scratch = NULL;
        XFREE(health_check_scratch_ptr, rng->heap, DYNAMIC_TYPE_TMP_BUFFER);
    }
    #endif
#endif /* !NO_SHA256 */

#ifdef WOLFSSL_DRBG_SHA512
    if ((rng->drbgType == WC_DRBG_SHA512) && (rng->drbg512 != NULL)) {
        int uninst_ret = Hash512_DRBG_Uninstantiate(
            (DRBG_SHA512_internal *)rng->drbg512);
        if ((ret == 0) && (uninst_ret != 0)) {
            if (uninst_ret < 0)
                ret = uninst_ret;
            else
                ret = RNG_FAILURE_E;
        }

    #if !defined(WOLFSSL_NO_MALLOC) || defined(WOLFSSL_STATIC_MEMORY)
        {
            struct DRBG_SHA512* drbg512_ptr = rng->drbg512;
            rng->drbg512 = NULL;
            XFREE(drbg512_ptr, rng->heap, DYNAMIC_TYPE_RNG);
        }
    #else
        rng->drbg512 = NULL;
    #endif
    }
    #if defined(WOLFSSL_NO_MALLOC) && !defined(WOLFSSL_STATIC_MEMORY)
    /* Same per-flavor rule as the SHA-256 wipe above. */
    if (rng->drbgType == WC_DRBG_SHA512)
        ForceZero(&rng->drbg512_data, sizeof(rng->drbg512_data));
    #endif

    #ifdef WOLFSSL_SMALL_STACK_CACHE
    /* Same independence rationale as the SHA-256 scratch above. */
    if ((rng->drbgType == WC_DRBG_SHA512) && (rng->drbg512_scratch != NULL)) {
        int uninst_ret = Hash512_DRBG_Uninstantiate(rng->drbg512_scratch);
        if ((ret == 0) && (uninst_ret != 0)) {
            if (uninst_ret < 0)
                ret = uninst_ret;
            else
                ret = RNG_FAILURE_E;
        }
        {
            struct DRBG_SHA512_internal *drbg512_scratch_ptr = rng->drbg512_scratch;
            rng->drbg512_scratch = NULL;
            XFREE(drbg512_scratch_ptr, rng->heap, DYNAMIC_TYPE_RNG);
        }
    }
    if (rng->health_check_scratch_512 != NULL) {
        byte *health_check_scratch_512_ptr = rng->health_check_scratch_512;
        rng->health_check_scratch_512 = NULL;
        XFREE(health_check_scratch_512_ptr, rng->heap,
               DYNAMIC_TYPE_TMP_BUFFER);
    }
    #endif
#endif /* WOLFSSL_DRBG_SHA512 */

#ifdef WOLFSSL_DRBG_CTR
    if ((rng->drbgType == WC_DRBG_CTR) && (rng->drbgctr != NULL)) {
        int uninst_ret = Ctr_DRBG_Uninstantiate(
            (DRBG_CTR_internal *)rng->drbgctr);
    #if !defined(WOLFSSL_NO_MALLOC) || defined(WOLFSSL_STATIC_MEMORY)
        struct DRBG_CTR* drbgctr_ptr;
    #endif

        if ((ret == 0) && (uninst_ret != 0)) {
            if (uninst_ret < 0)
                ret = uninst_ret;
            else
                ret = RNG_FAILURE_E;
        }

    #if !defined(WOLFSSL_NO_MALLOC) || defined(WOLFSSL_STATIC_MEMORY)
        drbgctr_ptr = rng->drbgctr;
        rng->drbgctr = NULL;
        CTR_DRBG_STATE_FREE(drbgctr_ptr, rng->heap, DYNAMIC_TYPE_RNG);
    #else
      #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(rng->drbgctr, sizeof(DRBG_CTR_internal));
      #endif
        rng->drbgctr = NULL;
    #endif
    }
    #if defined(WOLFSSL_NO_MALLOC) && !defined(WOLFSSL_STATIC_MEMORY)
    /* Same per-flavor rule as the SHA-256 wipe above. */
    if (rng->drbgType == WC_DRBG_CTR)
        ForceZero(&rng->drbgctr_data, sizeof(rng->drbgctr_data));
    #endif

    #ifdef WOLFSSL_SMALL_STACK_CACHE
    /* Same independence rationale as the SHA-256 scratch above. */
    if ((rng->drbgType == WC_DRBG_CTR) && (rng->drbgctr_scratch != NULL)) {
        int uninst_ret = Ctr_DRBG_Uninstantiate(rng->drbgctr_scratch);
        struct DRBG_CTR_internal* drbgctr_scratch_ptr;

        if ((ret == 0) && (uninst_ret != 0)) {
            if (uninst_ret < 0)
                ret = uninst_ret;
            else
                ret = RNG_FAILURE_E;
        }
        drbgctr_scratch_ptr = rng->drbgctr_scratch;
        rng->drbgctr_scratch = NULL;
        CTR_DRBG_STATE_FREE(drbgctr_scratch_ptr, rng->heap, DYNAMIC_TYPE_RNG);
    }
    #endif
#endif /* WOLFSSL_DRBG_CTR */

    rng->status = DRBG_NOT_INIT;
#endif /* HAVE_HASHDRBG */

#ifdef WOLFSSL_XILINX_CRYPT_VERSAL
    /* don't overwrite previously set error */
    if (wc_VersalTrngReset() && !ret)
        ret = WC_HW_E;
#endif

#if defined(WOLFSSL_KEEP_RNG_SEED_FD_OPEN) && defined(XCLOSE) && \
    !defined(USE_WINDOWS_API)
    if(rng->seed.seedFdOpen && rng->seed.fd != XBADFD) {
        XCLOSE(rng->seed.fd);
        rng->seed.fd = XBADFD;
        rng->seed.seedFdOpen = 0;
    }
#endif

#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
    if (rng->flags & WC_RNG_FLAG_FULL_MUTEX) {
        /* If the latch is held, the caller is the holder (enforced when
         * _LOCK_REQUIRED) and owns the mutex: release it before
         * destruction.  A free latch means the mutex is unowned. */
        int unlock_ret = 0;
        int free_ret;
        if (WOLFSSL_ATOMIC_LOAD(rng->lock) & WC_RNG_LOCK_HELD)
            unlock_ret = wc_UnLockMutex(&rng->mutex);
        free_ret = wc_FreeMutex(&rng->mutex);
        if (unlock_ret == 0)
            unlock_ret = free_ret;
        if (ret == 0)
            ret = unlock_ret;
        rng->flags &= ~WC_RNG_FLAG_FULL_MUTEX;
    }
#endif

    /* Note, rng->lock and rng->RBGC_refcount must *not* be cleared -- they may
     * still be arbitrating access even after wc_FreeRng().
     */

#if defined(WC_RNG_HAVE_RBGC) && defined(WC_RNG_HAVE_LOCK)
    if ((ret == 0) &&
        (WOLFSSL_ATOMIC_LOAD(rng->RBGC_refcount) > 0))
    {
        ret = STILL_REFERENCED_E;
    }
#endif

    return ret;
}

#ifdef WC_RNG_HAVE_LOCK
int wc_FreeRng(WC_RNG* rng)
{
    int ret = 0;

    if (rng == NULL)
        return BAD_FUNC_ARG;

#ifdef WC_HAVE_RNG_BANKREF
    if (rng->flags & WC_RNG_FLAG_BANKREF)
        return wc_BankRef_Release(rng);
#endif /* WC_HAVE_RNG_BANKREF */

#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
    /* outermost layer first, as in wc_RNG_lock_get(): _PreLocked() releases
     * and frees the mutex on the strength of _HELD, so _HELD must mean the
     * mutex is ours. */
    if (rng->flags & WC_RNG_FLAG_FULL_MUTEX) {
        if (wc_LockMutex(&rng->mutex) != 0)
            return BAD_MUTEX_E;
    }
#endif

    ret = wc_RNG_lock_get_unconditional(rng);
    if (ret != 0) {
        /* deallocating a held RNG induces undefined behavior.  must return
         * failure. */
#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
        if ((rng->flags & WC_RNG_FLAG_FULL_MUTEX) &&
            (wc_UnLockMutex(&rng->mutex) != 0))
            WOLFSSL_MSG("RNG mutex unlock failed");
#endif
        return ret;
    }

    ret = wc_FreeRng_PreLocked(rng);

    wc_RNG_lock_put_unconditional(rng);

#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
    if ((ret != 0) && (rng->flags & WC_RNG_FLAG_FULL_MUTEX) &&
        (wc_UnLockMutex(&rng->mutex) != 0))
        WOLFSSL_MSG("RNG mutex unlock failed");
#endif

    return ret;
}
#endif /* WC_RNG_HAVE_LOCK */

#ifdef HAVE_HASHDRBG
/* The original wc_RNG_HealthTest{,_ex} entry points operate on the SHA-256
 * Hash_DRBG (DRBG_internal). Gate them out under NO_SHA256; SHA-512-only
 * builds use wc_RNG_HealthTest_SHA512_ex declared further down. */
#ifndef NO_SHA256
int wc_RNG_HealthTest(int reseed, const byte* seedA, word32 seedASz,
                                  const byte* seedB, word32 seedBSz,
                                  byte* output, word32 outputSz)
{
    return wc_RNG_HealthTest_ex(reseed, NULL, 0,
                                seedA, seedASz, seedB, seedBSz,
                                output, outputSz,
                                NULL, INVALID_DEVID);
}


static WARN_UNUSED_RESULT int wc_RNG_HealthTest_ex_internal(DRBG_internal* drbg,
                                  int reseed, const byte* nonce, word32 nonceSz,
                                  const byte* seedA, word32 seedASz,
                                  const byte* seedB, word32 seedBSz,
                                  byte* output, word32 outputSz,
                                  void* heap, int devId)
{
    int ret = WC_NO_ERR_TRACE(DRBG_FAILURE);
    wc_drbg_reseed_ctr_t reseedCtr;

    if (seedA == NULL || output == NULL) {
        return BAD_FUNC_ARG;
    }

    if (reseed != 0 && seedB == NULL) {
        return BAD_FUNC_ARG;
    }

    if (outputSz != RNG_HEALTH_TEST_CHECK_SIZE) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_SMALL_STACK_CACHE
    (void)heap;
    (void)devId;

    if (Hash_DRBG_Init(drbg, &reseedCtr, seedA, seedASz, nonce, nonceSz,
                        NULL, 0) != 0) {
        goto exit_rng_ht;
    }
#else
    if (Hash_DRBG_Instantiate(drbg, &reseedCtr, seedA, seedASz, nonce, nonceSz,
                              NULL, 0, heap, devId) != 0) {
        goto exit_rng_ht;
    }
#endif

    if (reseed) {
        if (Hash256_DRBG_Reseed(drbg, &reseedCtr, seedB, seedBSz, NULL, 0) != 0) {
            goto exit_rng_ht;
        }
    }

    /* This call to generate is prescribed by the NIST DRBGVS
     * procedure. The results are thrown away. The known
     * answer test checks the second block of DRBG out of
     * the generator to ensure the internal state is updated
     * as expected. */
    if (Hash_DRBG_Generate(drbg, &reseedCtr, output, outputSz, NULL, 0) != 0) {
        goto exit_rng_ht;
    }

    if (Hash_DRBG_Generate(drbg, &reseedCtr, output, outputSz, NULL, 0) != 0) {
        goto exit_rng_ht;
    }

    /* Mark success */
    ret = 0;

exit_rng_ht:

#ifndef WOLFSSL_SMALL_STACK_CACHE
    /* This is safe to call even if Hash_DRBG_Instantiate fails */
    {
        int uninst_ret = Hash_DRBG_Uninstantiate(drbg);
        if ((uninst_ret != 0) && (ret == 0))
            ret = uninst_ret;
    }
#endif

    return ret;
}

int wc_RNG_HealthTest_ex(int reseed, const byte* nonce, word32 nonceSz,
                                  const byte* seedA, word32 seedASz,
                                  const byte* seedB, word32 seedBSz,
                                  byte* output, word32 outputSz,
                                  void* heap, int devId)
{
    int ret = WC_NO_ERR_TRACE(WC_FAILURE);
    DRBG_internal* drbg;
#ifndef WOLFSSL_SMALL_STACK
    DRBG_internal  drbg_var;
#endif

    ret = DrbgInputCheck(nonce, nonceSz);
    if (ret == 0)
        ret = DrbgInputCheck(seedA, seedASz);
    if (ret == 0)
        ret = DrbgInputCheck(seedB, seedBSz);
    if (ret != 0)
        return ret;

#ifdef WOLFSSL_SMALL_STACK
    drbg = (DRBG_internal*)XMALLOC(sizeof(DRBG_internal), heap,
        DYNAMIC_TYPE_RNG);
    if (drbg == NULL) {
        return MEMORY_E;
    }
#else
    drbg = &drbg_var;
#endif

#ifdef WOLFSSL_SMALL_STACK_CACHE
    ret = Hash_DRBG_Instantiate(drbg, NULL /* reseedCtr */,
                    NULL /* seed */, 0, NULL /* nonce */, 0,
                    NULL /* perso */, 0, heap, devId);
    if (ret == 0)
#endif
    {
        ret = wc_RNG_HealthTest_ex_internal(
                drbg, reseed, nonce, nonceSz, seedA, seedASz,
                seedB, seedBSz, output, outputSz, heap, devId);
#ifdef WOLFSSL_SMALL_STACK_CACHE
    {
        int uninst_ret = Hash_DRBG_Uninstantiate(drbg);
        if ((uninst_ret != 0) && (ret == 0))
            ret = uninst_ret;
    }
#endif
    }
    WC_FREE_VAR_EX(drbg, heap, DYNAMIC_TYPE_RNG);

    if (ret > 0) {
        /* Translate protocol-domain codes at the public boundary; negative
         * codes (MEMORY_E, BAD_FUNC_ARG) pass verbatim. */
        ret = WC_FAILURE;
    }
    return ret;
}
#endif /* !NO_SHA256 - wc_RNG_HealthTest{,_ex,_ex_internal} */


const FLASH_QUALIFIER byte seedA_data[] = {
    0x63, 0x36, 0x33, 0x77, 0xe4, 0x1e, 0x86, 0x46, 0x8d, 0xeb, 0x0a, 0xb4,
    0xa8, 0xed, 0x68, 0x3f, 0x6a, 0x13, 0x4e, 0x47, 0xe0, 0x14, 0xc7, 0x00,
    0x45, 0x4e, 0x81, 0xe9, 0x53, 0x58, 0xa5, 0x69, 0x80, 0x8a, 0xa3, 0x8f,
    0x2a, 0x72, 0xa6, 0x23, 0x59, 0x91, 0x5a, 0x9f, 0x8a, 0x04, 0xca, 0x68
};

const FLASH_QUALIFIER byte reseedSeedA_data[] = {
    0xe6, 0x2b, 0x8a, 0x8e, 0xe8, 0xf1, 0x41, 0xb6, 0x98, 0x05, 0x66, 0xe3,
    0xbf, 0xe3, 0xc0, 0x49, 0x03, 0xda, 0xd4, 0xac, 0x2c, 0xdf, 0x9f, 0x22,
    0x80, 0x01, 0x0a, 0x67, 0x39, 0xbc, 0x83, 0xd3
};

const FLASH_QUALIFIER byte outputA_data[] = {
    0x04, 0xee, 0xc6, 0x3b, 0xb2, 0x31, 0xdf, 0x2c, 0x63, 0x0a, 0x1a, 0xfb,
    0xe7, 0x24, 0x94, 0x9d, 0x00, 0x5a, 0x58, 0x78, 0x51, 0xe1, 0xaa, 0x79,
    0x5e, 0x47, 0x73, 0x47, 0xc8, 0xb0, 0x56, 0x62, 0x1c, 0x18, 0xbd, 0xdc,
    0xdd, 0x8d, 0x99, 0xfc, 0x5f, 0xc2, 0xb9, 0x20, 0x53, 0xd8, 0xcf, 0xac,
    0xfb, 0x0b, 0xb8, 0x83, 0x12, 0x05, 0xfa, 0xd1, 0xdd, 0xd6, 0xc0, 0x71,
    0x31, 0x8a, 0x60, 0x18, 0xf0, 0x3b, 0x73, 0xf5, 0xed, 0xe4, 0xd4, 0xd0,
    0x71, 0xf9, 0xde, 0x03, 0xfd, 0x7a, 0xea, 0x10, 0x5d, 0x92, 0x99, 0xb8,
    0xaf, 0x99, 0xaa, 0x07, 0x5b, 0xdb, 0x4d, 0xb9, 0xaa, 0x28, 0xc1, 0x8d,
    0x17, 0x4b, 0x56, 0xee, 0x2a, 0x01, 0x4d, 0x09, 0x88, 0x96, 0xff, 0x22,
    0x82, 0xc9, 0x55, 0xa8, 0x19, 0x69, 0xe0, 0x69, 0xfa, 0x8c, 0xe0, 0x07,
    0xa1, 0x80, 0x18, 0x3a, 0x07, 0xdf, 0xae, 0x17
};

const FLASH_QUALIFIER byte seedB_data[] = {
    0xa6, 0x5a, 0xd0, 0xf3, 0x45, 0xdb, 0x4e, 0x0e, 0xff, 0xe8, 0x75, 0xc3,
    0xa2, 0xe7, 0x1f, 0x42, 0xc7, 0x12, 0x9d, 0x62, 0x0f, 0xf5, 0xc1, 0x19,
    0xa9, 0xef, 0x55, 0xf0, 0x51, 0x85, 0xe0, 0xfb, /* nonce next */
    0x85, 0x81, 0xf9, 0x31, 0x75, 0x17, 0x27, 0x6e, 0x06, 0xe9, 0x60, 0x7d,
    0xdb, 0xcb, 0xcc, 0x2e
};

const FLASH_QUALIFIER byte outputB_data[] = {
    0xd3, 0xe1, 0x60, 0xc3, 0x5b, 0x99, 0xf3, 0x40, 0xb2, 0x62, 0x82, 0x64,
    0xd1, 0x75, 0x10, 0x60, 0xe0, 0x04, 0x5d, 0xa3, 0x83, 0xff, 0x57, 0xa5,
    0x7d, 0x73, 0xa6, 0x73, 0xd2, 0xb8, 0xd8, 0x0d, 0xaa, 0xf6, 0xa6, 0xc3,
    0x5a, 0x91, 0xbb, 0x45, 0x79, 0xd7, 0x3f, 0xd0, 0xc8, 0xfe, 0xd1, 0x11,
    0xb0, 0x39, 0x13, 0x06, 0x82, 0x8a, 0xdf, 0xed, 0x52, 0x8f, 0x01, 0x81,
    0x21, 0xb3, 0xfe, 0xbd, 0xc3, 0x43, 0xe7, 0x97, 0xb8, 0x7d, 0xbb, 0x63,
    0xdb, 0x13, 0x33, 0xde, 0xd9, 0xd1, 0xec, 0xe1, 0x77, 0xcf, 0xa6, 0xb7,
    0x1f, 0xe8, 0xab, 0x1d, 0xa4, 0x66, 0x24, 0xed, 0x64, 0x15, 0xe5, 0x1c,
    0xcd, 0xe2, 0xc7, 0xca, 0x86, 0xe2, 0x83, 0x99, 0x0e, 0xea, 0xeb, 0x91,
    0x12, 0x04, 0x15, 0x52, 0x8b, 0x22, 0x95, 0x91, 0x02, 0x81, 0xb0, 0x2d,
    0xd4, 0x31, 0xf4, 0xc9, 0xf7, 0x04, 0x27, 0xdf
};


#ifndef CUSTOM_RAND_GENERATE_BLOCK
/* SHA-512 DRBG KAT vectors for local health test.
 * Source: NIST CAVP Hash_DRBG.rsp, [SHA-512], PredictionResistance=False,
 * EntropyInputLen=256, NonceLen=128, PersonalizationStringLen=0,
 * AdditionalInputLen=0, ReturnedBitsLen=2048. */
#ifdef WOLFSSL_DRBG_SHA512

/* Reseed test vectors (COUNT=0 from reseed section) */
static const byte sha512_seedA_data[] = {
    /* EntropyInput (32 bytes) || Nonce (16 bytes) */
    0x31, 0x44, 0xe1, 0x7a, 0x10, 0xc8, 0x56, 0x12,
    0x97, 0x64, 0xf5, 0x8f, 0xd8, 0xe4, 0x23, 0x10,
    0x20, 0x54, 0x69, 0x96, 0xc0, 0xbf, 0x6c, 0xff,
    0x8e, 0x91, 0xc2, 0x4e, 0xe0, 0x9b, 0xe3, 0x33,
    0xb1, 0x6f, 0xcb, 0x1c, 0xf0, 0xc0, 0x10, 0xf3,
    0x1f, 0xea, 0xb7, 0x33, 0x58, 0x8b, 0x8e, 0x04
};
static const byte sha512_reseedSeedA_data[] = {
    /* EntropyInputReseed (32 bytes) */
    0xa0, 0xb3, 0x58, 0x4c, 0x2c, 0x84, 0x12, 0xf6,
    0x18, 0x40, 0x68, 0x34, 0x40, 0x4d, 0x1e, 0xb0,
    0xce, 0x99, 0x9b, 0xa2, 0x89, 0x66, 0x05, 0x4d,
    0x7e, 0x49, 0x7e, 0x0d, 0xb6, 0x08, 0xb9, 0x67
};
static const byte sha512_outputA_data[] = {
    0xef, 0xa3, 0x5d, 0xd0, 0x36, 0x2a, 0xdb, 0x76,
    0x26, 0x45, 0x6b, 0x36, 0xfa, 0xc7, 0x4d, 0x3c,
    0x28, 0xd0, 0x1d, 0x92, 0x64, 0x20, 0x27, 0x5a,
    0x28, 0xbe, 0xa9, 0xc9, 0xdd, 0x75, 0x47, 0xc1,
    0x5e, 0x79, 0x31, 0x85, 0x2a, 0xc1, 0x27, 0x70,
    0x76, 0x56, 0x75, 0x35, 0x23, 0x9c, 0x1f, 0x42,
    0x9c, 0x7f, 0x75, 0xcf, 0x74, 0xc2, 0x26, 0x7d,
    0xeb, 0x6a, 0x3e, 0x59, 0x6c, 0xf3, 0x26, 0x15,
    0x6c, 0x79, 0x69, 0x41, 0x28, 0x3b, 0x8d, 0x58,
    0x3f, 0x17, 0x1c, 0x2f, 0x6e, 0x33, 0x23, 0xf7,
    0x55, 0x5e, 0x1b, 0x18, 0x1f, 0xfd, 0xa3, 0x05,
    0x07, 0x21, 0x0c, 0xb1, 0xf5, 0x89, 0xb2, 0x3c,
    0xd7, 0x18, 0x80, 0xfd, 0x44, 0x37, 0x0c, 0xac,
    0xf4, 0x33, 0x75, 0xb0, 0xdb, 0x7e, 0x33, 0x6f,
    0x12, 0xb3, 0x09, 0xbf, 0xd4, 0xf6, 0x10, 0xbb,
    0x8f, 0x20, 0xe1, 0xa1, 0x5e, 0x25, 0x3a, 0x4f,
    0xe5, 0x11, 0xa0, 0x27, 0x96, 0x8d, 0xf0, 0xb1,
    0x05, 0xa1, 0xd7, 0x3a, 0xff, 0x7c, 0x7a, 0x82,
    0x6d, 0x39, 0xf6, 0x40, 0xdf, 0xb8, 0xf5, 0x22,
    0x25, 0x9e, 0xd4, 0x02, 0x28, 0x2e, 0x2c, 0x2e,
    0x9d, 0x3a, 0x49, 0x8f, 0x51, 0x72, 0x5f, 0xe4,
    0x14, 0x1b, 0x06, 0xda, 0x55, 0x98, 0xa4, 0x2a,
    0xc1, 0xe0, 0x49, 0x4e, 0x99, 0x7d, 0x56, 0x6a,
    0x1a, 0x39, 0xb6, 0x76, 0xb9, 0x6a, 0x60, 0x03,
    0xa4, 0xc5, 0xdb, 0x84, 0xf2, 0x46, 0x58, 0x4e,
    0xe6, 0x5a, 0xf7, 0x0f, 0xf2, 0x16, 0x02, 0x78,
    0x16, 0x6d, 0xa1, 0x6d, 0x91, 0xc9, 0xb8, 0xf2,
    0xde, 0xb0, 0x27, 0x51, 0xa1, 0x08, 0x8a, 0xd6,
    0xbe, 0x4e, 0x80, 0xef, 0x96, 0x6e, 0xb7, 0x3e,
    0x66, 0xbc, 0x87, 0xca, 0xd8, 0x7c, 0x77, 0xc0,
    0xb3, 0x4a, 0x21, 0xba, 0x1d, 0xa0, 0xba, 0x6d,
    0x16, 0xca, 0x50, 0x46, 0xdc, 0x4a, 0xbd, 0xa0
};

/* No-reseed test vectors (COUNT=0 from no-reseed section) */
static const byte sha512_seedB_data[] = {
    /* EntropyInput (32 bytes) || Nonce (16 bytes) */
    0x6b, 0x50, 0xa7, 0xd8, 0xf8, 0xa5, 0x5d, 0x7a,
    0x3d, 0xf8, 0xbb, 0x40, 0xbc, 0xc3, 0xb7, 0x22,
    0xd8, 0x70, 0x8d, 0xe6, 0x7f, 0xda, 0x01, 0x0b,
    0x03, 0xc4, 0xc8, 0x4d, 0x72, 0x09, 0x6f, 0x8c,
    0x3e, 0xc6, 0x49, 0xcc, 0x62, 0x56, 0xd9, 0xfa,
    0x31, 0xdb, 0x7a, 0x29, 0x04, 0xaa, 0xf0, 0x25
};
static const byte sha512_outputB_data[] = {
    0x95, 0xb7, 0xf1, 0x7e, 0x98, 0x02, 0xd3, 0x57,
    0x73, 0x92, 0xc6, 0xa9, 0xc0, 0x80, 0x83, 0xb6,
    0x7d, 0xd1, 0x29, 0x22, 0x65, 0xb5, 0xf4, 0x2d,
    0x23, 0x7f, 0x1c, 0x55, 0xbb, 0x9b, 0x10, 0xbf,
    0xcf, 0xd8, 0x2c, 0x77, 0xa3, 0x78, 0xb8, 0x26,
    0x6a, 0x00, 0x99, 0x14, 0x3b, 0x3c, 0x2d, 0x64,
    0x61, 0x1e, 0xee, 0xb6, 0x9a, 0xcd, 0xc0, 0x55,
    0x95, 0x7c, 0x13, 0x9e, 0x8b, 0x19, 0x0c, 0x7a,
    0x06, 0x95, 0x5f, 0x2c, 0x79, 0x7c, 0x27, 0x78,
    0xde, 0x94, 0x03, 0x96, 0xa5, 0x01, 0xf4, 0x0e,
    0x91, 0x39, 0x6a, 0xcf, 0x8d, 0x7e, 0x45, 0xeb,
    0xdb, 0xb5, 0x3b, 0xbf, 0x8c, 0x97, 0x52, 0x30,
    0xd2, 0xf0, 0xff, 0x91, 0x06, 0xc7, 0x61, 0x19,
    0xae, 0x49, 0x8e, 0x7f, 0xbc, 0x03, 0xd9, 0x0f,
    0x8e, 0x4c, 0x51, 0x62, 0x7a, 0xed, 0x5c, 0x8d,
    0x42, 0x63, 0xd5, 0xd2, 0xb9, 0x78, 0x87, 0x3a,
    0x0d, 0xe5, 0x96, 0xee, 0x6d, 0xc7, 0xf7, 0xc2,
    0x9e, 0x37, 0xee, 0xe8, 0xb3, 0x4c, 0x90, 0xdd,
    0x1c, 0xf6, 0xa9, 0xdd, 0xb2, 0x2b, 0x4c, 0xbd,
    0x08, 0x6b, 0x14, 0xb3, 0x5d, 0xe9, 0x3d, 0xa2,
    0xd5, 0xcb, 0x18, 0x06, 0x69, 0x8c, 0xbd, 0x7b,
    0xbb, 0x67, 0xbf, 0xe3, 0xd3, 0x1f, 0xd2, 0xd1,
    0xdb, 0xd2, 0xa1, 0xe0, 0x58, 0xa3, 0xeb, 0x99,
    0xd7, 0xe5, 0x1f, 0x1a, 0x93, 0x8e, 0xed, 0x5e,
    0x1c, 0x1d, 0xe2, 0x3a, 0x6b, 0x43, 0x45, 0xd3,
    0x19, 0x14, 0x09, 0xf9, 0x2f, 0x39, 0xb3, 0x67,
    0x0d, 0x8d, 0xbf, 0xb6, 0x35, 0xd8, 0xe6, 0xa3,
    0x69, 0x32, 0xd8, 0x10, 0x33, 0xd1, 0x44, 0x8d,
    0x63, 0xb4, 0x03, 0xdd, 0xf8, 0x8e, 0x12, 0x1b,
    0x6e, 0x81, 0x9a, 0xc3, 0x81, 0x22, 0x6c, 0x13,
    0x21, 0xe4, 0xb0, 0x86, 0x44, 0xf6, 0x72, 0x7c,
    0x36, 0x8c, 0x5a, 0x9f, 0x7a, 0x4b, 0x3e, 0xe2
};
#endif /* WOLFSSL_DRBG_SHA512 */


#ifdef WOLFSSL_DRBG_CTR
/* CTR_DRBG KAT vectors for the local health test, for the key size WC_RNG
 * instances use.  Source: NIST CAVP CTR_DRBG.rsp (drbgvectors_pr_false and
 * drbgvectors_no_reseed), PersonalizationStringLen = 0,
 * AdditionalInputLen = 0, ReturnedBitsLen = 512. */
#if WC_DRBG_CTR_KEY_SZ == 16
/* [AES-128 use df], PredictionResistance = False, COUNT = 0 */
static const byte ctr_entropyA_data[] = {
    0x0f, 0x65, 0xda, 0x13, 0xdc, 0xa4, 0x07, 0x99,
    0x9d, 0x47, 0x73, 0xc2, 0xb4, 0xa1, 0x1d, 0x85
};
static const byte ctr_nonceA_data[] = {
    0x52, 0x09, 0xe5, 0xb4, 0xed, 0x82, 0xa2, 0x34
};
static const byte ctr_reseedA_data[] = {
    0x1d, 0xea, 0x0a, 0x12, 0xc5, 0x2b, 0xf6, 0x43,
    0x39, 0xdd, 0x29, 0x1c, 0x80, 0xd8, 0xca, 0x89
};
static const byte ctr_outputA_data[] = {
    0x28, 0x59, 0xcc, 0x46, 0x8a, 0x76, 0xb0, 0x86,
    0x61, 0xff, 0xd2, 0x3b, 0x28, 0x54, 0x7f, 0xfd,
    0x09, 0x97, 0xad, 0x52, 0x6a, 0x0f, 0x51, 0x26,
    0x1b, 0x99, 0xed, 0x3a, 0x37, 0xbd, 0x40, 0x7b,
    0xf4, 0x18, 0xdb, 0xe6, 0xc6, 0xc3, 0xe2, 0x6e,
    0xd0, 0xdd, 0xef, 0xcb, 0x74, 0x74, 0xd8, 0x99,
    0xbd, 0x99, 0xf3, 0x65, 0x54, 0x27, 0x51, 0x9f,
    0xc5, 0xb4, 0x05, 0x7b, 0xca, 0xf3, 0x06, 0xd4
};
/* no reseed: [AES-128 use df], COUNT = 0 */
static const byte ctr_entropyB_data[] = {
    0x89, 0x0e, 0xb0, 0x67, 0xac, 0xf7, 0x38, 0x2e,
    0xff, 0x80, 0xb0, 0xc7, 0x3b, 0xc8, 0x72, 0xc6
};
static const byte ctr_nonceB_data[] = {
    0xaa, 0xd4, 0x71, 0xef, 0x3e, 0xf1, 0xd2, 0x03
};
static const byte ctr_outputB_data[] = {
    0xa5, 0x51, 0x4e, 0xd7, 0x09, 0x5f, 0x64, 0xf3,
    0xd0, 0xd3, 0xa5, 0x76, 0x03, 0x94, 0xab, 0x42,
    0x06, 0x2f, 0x37, 0x3a, 0x25, 0x07, 0x2a, 0x6e,
    0xa6, 0xbc, 0xfd, 0x84, 0x89, 0xe9, 0x4a, 0xf6,
    0xcf, 0x18, 0x65, 0x9f, 0xea, 0x22, 0xed, 0x1c,
    0xa0, 0xa9, 0xe3, 0x3f, 0x71, 0x8b, 0x11, 0x5e,
    0xe5, 0x36, 0xb1, 0x28, 0x09, 0xc3, 0x1b, 0x72,
    0xb0, 0x8d, 0xdd, 0x8b, 0xe1, 0x91, 0x0f, 0xa3
};
#elif WC_DRBG_CTR_KEY_SZ == 32
/* [AES-256 use df], PredictionResistance = False, COUNT = 0 */
static const byte ctr_entropyA_data[] = {
    0x2d, 0x4c, 0x9f, 0x46, 0xb9, 0x81, 0xc6, 0xa0,
    0xb2, 0xb5, 0xd8, 0xc6, 0x93, 0x91, 0xe5, 0x69,
    0xff, 0x13, 0x85, 0x14, 0x37, 0xeb, 0xc0, 0xfc,
    0x00, 0xd6, 0x16, 0x34, 0x02, 0x52, 0xfe, 0xd5
};
static const byte ctr_nonceA_data[] = {
    0x0b, 0xf8, 0x14, 0xb4, 0x11, 0xf6, 0x5e, 0xc4,
    0x86, 0x6b, 0xe1, 0xab, 0xb5, 0x9d, 0x3c, 0x32
};
static const byte ctr_reseedA_data[] = {
    0x93, 0x50, 0x0f, 0xae, 0x4f, 0xa3, 0x2b, 0x86,
    0x03, 0x3b, 0x7a, 0x7b, 0xac, 0x9d, 0x37, 0xe7,
    0x10, 0xdc, 0xc6, 0x7c, 0xa2, 0x66, 0xbc, 0x86,
    0x07, 0xd6, 0x65, 0x93, 0x77, 0x66, 0xd2, 0x07
};
static const byte ctr_outputA_data[] = {
    0x32, 0x2d, 0xd2, 0x86, 0x70, 0xe7, 0x5c, 0x0e,
    0xa6, 0x38, 0xf3, 0xcb, 0x68, 0xd6, 0xa9, 0xd6,
    0xe5, 0x0d, 0xdf, 0xd0, 0x52, 0xb7, 0x72, 0xa7,
    0xb1, 0xd7, 0x82, 0x63, 0xa7, 0xb8, 0x97, 0x8b,
    0x67, 0x40, 0xc2, 0xb6, 0x5a, 0x95, 0x50, 0xc3,
    0xa7, 0x63, 0x25, 0x86, 0x6f, 0xa9, 0x7e, 0x16,
    0xd7, 0x40, 0x06, 0xbc, 0x96, 0xf2, 0x62, 0x49,
    0xb9, 0xf0, 0xa9, 0x0d, 0x07, 0x6f, 0x08, 0xe5
};
/* no reseed: [AES-256 use df], COUNT = 0 */
static const byte ctr_entropyB_data[] = {
    0x36, 0x40, 0x19, 0x40, 0xfa, 0x8b, 0x1f, 0xba,
    0x91, 0xa1, 0x66, 0x1f, 0x21, 0x1d, 0x78, 0xa0,
    0xb9, 0x38, 0x9a, 0x74, 0xe5, 0xbc, 0xcf, 0xec,
    0xe8, 0xd7, 0x66, 0xaf, 0x1a, 0x6d, 0x3b, 0x14
};
static const byte ctr_nonceB_data[] = {
    0x49, 0x6f, 0x25, 0xb0, 0xf1, 0x30, 0x1b, 0x4f,
    0x50, 0x1b, 0xe3, 0x03, 0x80, 0xa1, 0x37, 0xeb
};
static const byte ctr_outputB_data[] = {
    0x58, 0x62, 0xeb, 0x38, 0xbd, 0x55, 0x8d, 0xd9,
    0x78, 0xa6, 0x96, 0xe6, 0xdf, 0x16, 0x47, 0x82,
    0xdd, 0xd8, 0x87, 0xe7, 0xe9, 0xa6, 0xc9, 0xf3,
    0xf1, 0xfb, 0xaf, 0xb7, 0x89, 0x41, 0xb5, 0x35,
    0xa6, 0x49, 0x12, 0xdf, 0xd2, 0x24, 0xc6, 0xdc,
    0x74, 0x54, 0xe5, 0x25, 0x0b, 0x3d, 0x97, 0x16,
    0x5e, 0x16, 0x26, 0x0c, 0x2f, 0xaf, 0x1c, 0xc7,
    0x73, 0x5c, 0xb7, 0x5f, 0xb4, 0xf0, 0x7e, 0x1d
};
#endif

/* CTR_DRBG KAT run at instantiate and reseed.  With WOLFSSL_SMALL_STACK_CACHE
 * it reuses the scratch state set up by _InitRng() and allocates nothing. */
static int Ctr_DRBG_HealthTestLocal(WC_RNG* rng, int reseed, void* heap,
                                    int devId)
{
    int ret;
    int reuse;
    byte check[RNG_HEALTH_TEST_CHECK_SIZE_CTR];
#ifdef WOLFSSL_SMALL_STACK_CACHE
    DRBG_CTR_internal* drbg = rng->drbgctr_scratch;

    if (drbg == NULL)
        return BAD_STATE_E;
    reuse = 1;
#else
    CTR_DRBG_KAT_DECLARE(drbg);

    (void)rng;
    CTR_DRBG_KAT_ALLOC(drbg, heap, DYNAMIC_TYPE_TMP_BUFFER, return MEMORY_E);
    reuse = 0;
#endif

    if (reseed) {
        ret = Ctr_DRBG_HealthTest_run(drbg, reuse, WC_DRBG_CTR_KEY_SZ, 0,
                    ctr_nonceA_data, sizeof(ctr_nonceA_data), NULL, 0,
                    ctr_entropyA_data, sizeof(ctr_entropyA_data),
                    ctr_reseedA_data, sizeof(ctr_reseedA_data), NULL, 0,
                    NULL, 0, NULL, 0, NULL, 0,
                    check, RNG_HEALTH_TEST_CHECK_SIZE_CTR, heap, devId);
        if ((ret == 0) &&
            (ConstantCompare(check, ctr_outputA_data,
                             RNG_HEALTH_TEST_CHECK_SIZE_CTR) != 0))
        {
            ret = DRBG_CONT_FAILURE;
        }
    }
    else {
        ret = Ctr_DRBG_HealthTest_run(drbg, reuse, WC_DRBG_CTR_KEY_SZ, 0,
                    ctr_nonceB_data, sizeof(ctr_nonceB_data), NULL, 0,
                    ctr_entropyB_data, sizeof(ctr_entropyB_data),
                    NULL, 0, NULL, 0,
                    NULL, 0, NULL, 0, NULL, 0,
                    check, RNG_HEALTH_TEST_CHECK_SIZE_CTR, heap, devId);
        if ((ret == 0) &&
            (ConstantCompare(check, ctr_outputB_data,
                             RNG_HEALTH_TEST_CHECK_SIZE_CTR) != 0))
        {
            ret = DRBG_CONT_FAILURE;
        }
    }
#if defined(DEBUG_WOLFSSL)
    if (ret != 0)
        WOLFSSL_MSG_EX("CTR_DRBG health test failed: err = %d", ret);
#endif

    ForceZero(check, sizeof(check));
#ifndef WOLFSSL_SMALL_STACK_CACHE
    CTR_DRBG_KAT_FREE(drbg, heap, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return ret;
}
#endif /* WOLFSSL_DRBG_CTR */

static int wc_RNG_HealthTestLocal(WC_RNG* rng, int reseed, void* heap,
                                  int devId)
{
    int ret = 0;

#ifdef WOLFSSL_DRBG_CTR
    if (rng->drbgType == WC_DRBG_CTR)
        return Ctr_DRBG_HealthTestLocal(rng, reseed, heap, devId);
#endif

#ifdef WOLFSSL_DRBG_SHA512
    /* SHA-512 DRBG health test path */
    if (rng->drbgType == WC_DRBG_SHA512) {
    #ifdef WOLFSSL_SMALL_STACK_CACHE
        byte *check512 = rng->health_check_scratch_512;
        DRBG_SHA512_internal* drbg512 = rng->drbg512_scratch;
    #else
        WC_DECLARE_VAR(check512, byte, RNG_HEALTH_TEST_CHECK_SIZE_SHA512, 0);
        WC_DECLARE_VAR(drbg512, DRBG_SHA512_internal, 1, 0);

        WC_ALLOC_VAR_EX(check512, byte, RNG_HEALTH_TEST_CHECK_SIZE_SHA512,
            heap, DYNAMIC_TYPE_TMP_BUFFER, return MEMORY_E);
        WC_ALLOC_VAR_EX(drbg512, DRBG_SHA512_internal, 1, heap,
            DYNAMIC_TYPE_TMP_BUFFER, WC_DO_NOTHING);
        #ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
        if (drbg512 == NULL) {
            WC_FREE_VAR_EX(check512, heap, DYNAMIC_TYPE_TMP_BUFFER);
            return MEMORY_E;
        }
        #endif
    #endif

        if (reseed) {
            /* Reseed test with NIST CAVP SHA-512 vectors */
            ret = wc_RNG_HealthTest_SHA512_ex_internal(
                        drbg512, 1, NULL, 0, NULL, 0,
                        sha512_seedA_data, sizeof(sha512_seedA_data),
                        sha512_reseedSeedA_data,
                        sizeof(sha512_reseedSeedA_data),
                        NULL, 0, NULL, 0,
                        check512, RNG_HEALTH_TEST_CHECK_SIZE_SHA512,
                        heap, devId);
            if (ret == 0) {
                if (ConstantCompare(check512, sha512_outputA_data,
                                    RNG_HEALTH_TEST_CHECK_SIZE_SHA512) != 0)
                    ret = DRBG_CONT_FAILURE;
            }
        }
        else {
            /* No-reseed test with NIST CAVP SHA-512 vectors */
            ret = wc_RNG_HealthTest_SHA512_ex_internal(
                        drbg512, 0, NULL, 0, NULL, 0,
                        sha512_seedB_data, sizeof(sha512_seedB_data),
                        NULL, 0,
                        NULL, 0, NULL, 0,
                        check512, RNG_HEALTH_TEST_CHECK_SIZE_SHA512,
                        heap, devId);
            if (ret == 0) {
                if (ConstantCompare(check512, sha512_outputB_data,
                                    RNG_HEALTH_TEST_CHECK_SIZE_SHA512) != 0)
                    ret = DRBG_CONT_FAILURE;
            }
        }

    #ifndef WOLFSSL_SMALL_STACK_CACHE
        WC_FREE_VAR_EX(check512, heap, DYNAMIC_TYPE_TMP_BUFFER);
        WC_FREE_VAR_EX(drbg512, heap, DYNAMIC_TYPE_TMP_BUFFER);
    #endif
        return ret;
    }
#endif /* WOLFSSL_DRBG_SHA512 */

    /* SHA-256 DRBG health test path (original) */
#ifndef NO_SHA256
    {
#ifdef WOLFSSL_SMALL_STACK_CACHE
    byte *check = rng->health_check_scratch;
    DRBG_internal* drbg = (DRBG_internal *)rng->drbg_scratch;
#else
    WC_DECLARE_VAR(check, byte, RNG_HEALTH_TEST_CHECK_SIZE, 0);
    WC_DECLARE_VAR(drbg, DRBG_internal, 1, 0);

    (void)rng;

    WC_ALLOC_VAR_EX(check, byte, RNG_HEALTH_TEST_CHECK_SIZE, heap,
        DYNAMIC_TYPE_TMP_BUFFER, return MEMORY_E);
    WC_ALLOC_VAR_EX(drbg, DRBG_internal, 1, heap,
        DYNAMIC_TYPE_TMP_BUFFER, WC_DO_NOTHING);
    #ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    if (drbg == NULL) {
        WC_FREE_VAR_EX(check, heap, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
    #endif
#endif

    if (reseed) {
#ifdef WOLFSSL_USE_FLASHMEM
        byte* seedA = (byte*)XMALLOC(sizeof(seedA_data), heap,
                             DYNAMIC_TYPE_TMP_BUFFER);
        byte* reseedSeedA = (byte*)XMALLOC(sizeof(reseedSeedA_data), heap,
                             DYNAMIC_TYPE_TMP_BUFFER);
        byte* outputA = (byte*)XMALLOC(sizeof(outputA_data), heap,
                             DYNAMIC_TYPE_TMP_BUFFER);

        if (!seedA || !reseedSeedA || !outputA) {
            XFREE(seedA, heap, DYNAMIC_TYPE_TMP_BUFFER);
            XFREE(reseedSeedA, heap, DYNAMIC_TYPE_TMP_BUFFER);
            XFREE(outputA, heap, DYNAMIC_TYPE_TMP_BUFFER);
            ret = MEMORY_E;
        }
        else {
            XMEMCPY_P(seedA, seedA_data, sizeof(seedA_data));
            XMEMCPY_P(reseedSeedA, reseedSeedA_data, sizeof(reseedSeedA_data));
            XMEMCPY_P(outputA, outputA_data, sizeof(outputA_data));
#else
        const byte* seedA = seedA_data;
        const byte* reseedSeedA = reseedSeedA_data;
        const byte* outputA = outputA_data;
#endif
        ret = wc_RNG_HealthTest_ex_internal(drbg, 1, NULL, 0,
                                   seedA, sizeof(seedA_data),
                                   reseedSeedA, sizeof(reseedSeedA_data),
                                   check, RNG_HEALTH_TEST_CHECK_SIZE,
                                   heap, devId);
        if (ret == 0) {
            if (ConstantCompare(check, outputA,
                                RNG_HEALTH_TEST_CHECK_SIZE) != 0)
                ret = DRBG_CONT_FAILURE;
        }

#ifdef WOLFSSL_USE_FLASHMEM
            XFREE(seedA, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            XFREE(reseedSeedA, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            XFREE(outputA, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
#endif
    }
    else {
#ifdef WOLFSSL_USE_FLASHMEM
        byte* seedB = (byte*)XMALLOC(sizeof(seedB_data), heap,
                             DYNAMIC_TYPE_TMP_BUFFER);
        byte* outputB = (byte*)XMALLOC(sizeof(outputB_data), heap,
                               DYNAMIC_TYPE_TMP_BUFFER);

        if (!seedB || !outputB) {
            XFREE(seedB, heap, DYNAMIC_TYPE_TMP_BUFFER);
            XFREE(outputB, heap, DYNAMIC_TYPE_TMP_BUFFER);
            ret = MEMORY_E;
        }
        else {
            XMEMCPY_P(seedB, seedB_data, sizeof(seedB_data));
            XMEMCPY_P(outputB, outputB_data, sizeof(outputB_data));
#else
        const byte* seedB = seedB_data;
        const byte* outputB = outputB_data;
#endif
#if defined(DEBUG_WOLFSSL)
        WOLFSSL_MSG_EX("RNG_HEALTH_TEST_CHECK_SIZE = %d",
                        RNG_HEALTH_TEST_CHECK_SIZE);
        WOLFSSL_MSG_EX("sizeof(seedB_data)         = %d",
                        (int)sizeof(outputB_data));
#endif
        ret = wc_RNG_HealthTest_ex_internal(drbg, 0, NULL, 0,
                                   seedB, sizeof(seedB_data),
                                   NULL, 0,
                                   check, RNG_HEALTH_TEST_CHECK_SIZE,
                                   heap, devId);
        if (ret != 0) {
            #if defined(DEBUG_WOLFSSL)
            WOLFSSL_MSG_EX("RNG_HealthTest failed: err = %d", ret);
            #endif
        }
        else {
            ret = ConstantCompare(check, outputB,
                                RNG_HEALTH_TEST_CHECK_SIZE);
            if (ret != 0) {
                #if defined(DEBUG_WOLFSSL)
                WOLFSSL_MSG_EX("Random ConstantCompare failed: err = %d", ret);
                #endif
                ret = DRBG_CONT_FAILURE;
            }
        }

        /* The previous test cases use a large seed instead of a seed and nonce.
         * seedB is actually from a test case with a seed and nonce, and
         * just concatenates them. The pivot point between seed and nonce is
         * byte 32, feed them into the health test separately. */
        if (ret == 0) {
            ret = wc_RNG_HealthTest_ex_internal(drbg, 0,
                                       seedB + 32, sizeof(seedB_data) - 32,
                                       seedB, 32,
                                       NULL, 0,
                                       check, RNG_HEALTH_TEST_CHECK_SIZE,
                                       heap, devId);
            if (ret == 0) {
                if (ConstantCompare(check, outputB, sizeof(outputB_data)) != 0)
                    ret = DRBG_CONT_FAILURE;
            }
        }

#ifdef WOLFSSL_USE_FLASHMEM
            XFREE(seedB, heap, DYNAMIC_TYPE_TMP_BUFFER);
            XFREE(outputB, heap, DYNAMIC_TYPE_TMP_BUFFER);
        }
#endif
    }

#ifndef WOLFSSL_SMALL_STACK_CACHE
    WC_FREE_VAR_EX(check, heap, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(drbg, heap, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    } /* SHA-256 path */
#endif /* !NO_SHA256 */

    return ret;
}
#endif /* !CUSTOM_RAND_GENERATE_BLOCK */

/* ====================================================================== */
/* SHA-512 Health Test API                                                 */
/* ====================================================================== */
#ifdef WOLFSSL_DRBG_SHA512

static int wc_RNG_HealthTest_SHA512_ex_internal(DRBG_SHA512_internal* drbg,
                                  int reseed, const byte* nonce, word32 nonceSz,
                                  const byte* perso, word32 persoSz,
                                  const byte* seedA, word32 seedASz,
                                  const byte* seedB, word32 seedBSz,
                                  const byte* additionalA, word32 additionalASz,
                                  const byte* additionalB, word32 additionalBSz,
                                  byte* output, word32 outputSz,
                                  void* heap, int devId)
{
    int ret = WC_NO_ERR_TRACE(DRBG_FAILURE);
    wc_drbg_reseed_ctr_t reseedCtr;

    if (seedA == NULL || output == NULL) {
        return BAD_FUNC_ARG;
    }

    if (reseed != 0 && seedB == NULL) {
        return BAD_FUNC_ARG;
    }

    if (outputSz != RNG_HEALTH_TEST_CHECK_SIZE_SHA512) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_SMALL_STACK_CACHE
    (void)heap;
    (void)devId;

    if (Hash512_DRBG_Init(drbg, &reseedCtr, seedA, seedASz, nonce, nonceSz,
                          perso, persoSz) != 0) {
        goto exit_rng_ht512;
    }
#else
    if (Hash512_DRBG_Instantiate(drbg, &reseedCtr, seedA, seedASz, nonce, nonceSz,
                              perso, persoSz, heap, devId) != 0) {
        goto exit_rng_ht512;
    }
#endif

    if (reseed) {
        if (Hash512_DRBG_Reseed(drbg, &reseedCtr, seedB, seedBSz, NULL, 0) != 0)
        {
            goto exit_rng_ht512;
        }
    }

    /* First generate: output discarded per NIST DRBGVS procedure */
    if (Hash512_DRBG_Generate(drbg, &reseedCtr, output, outputSz,
                              additionalA, additionalASz) != 0) {
        goto exit_rng_ht512;
    }

    /* Second generate: this is the actual test output */
    if (Hash512_DRBG_Generate(drbg, &reseedCtr, output, outputSz,
                              additionalB, additionalBSz) != 0) {
        goto exit_rng_ht512;
    }

    ret = 0;

exit_rng_ht512:

#ifndef WOLFSSL_SMALL_STACK_CACHE
    {
        int uninst_ret = Hash512_DRBG_Uninstantiate(drbg);
        if ((uninst_ret != 0) && (ret == 0))
            ret = uninst_ret;
    }
#endif

    return ret;
}


/* Extended API with personalization string and additional input
 * for ACVP testing */
int wc_RNG_HealthTest_SHA512_ex(int reseed,
                                const byte* nonce, word32 nonceSz,
                                const byte* persoString, word32 persoStringSz,
                                const byte* seedA, word32 seedASz,
                                const byte* seedB, word32 seedBSz,
                                const byte* additionalA, word32 additionalASz,
                                const byte* additionalB, word32 additionalBSz,
                                byte* output, word32 outputSz,
                                void* heap, int devId)
{
    int ret = WC_NO_ERR_TRACE(WC_FAILURE);
    DRBG_SHA512_internal* drbg;
    wc_drbg_reseed_ctr_t reseedCtr;
#ifndef WOLFSSL_SMALL_STACK
    DRBG_SHA512_internal  drbg_var;
#endif

    if (seedA == NULL || output == NULL) {
        return BAD_FUNC_ARG;
    }

    ret = DrbgInputCheck(nonce, nonceSz);
    if (ret == 0)
        ret = DrbgInputCheck(persoString, persoStringSz);
    /* SP 800-90A Rev. 1 sec 9.1 step 3: cap the personalization string. */
    if ((ret == 0) && (persoStringSz > WC_DRBG_SHA512_MAX_PERSO_SZ))
        ret = BAD_FUNC_ARG;
    if (ret == 0)
        ret = DrbgInputCheck(seedA, seedASz);
    if (ret == 0)
        ret = DrbgInputCheck(seedB, seedBSz);
    if (ret == 0)
        ret = DrbgInputCheck(additionalA, additionalASz);
    if (ret == 0)
        ret = DrbgInputCheck(additionalB, additionalBSz);
    if (ret != 0)
        return ret;

    if (outputSz != RNG_HEALTH_TEST_CHECK_SIZE_SHA512) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_SMALL_STACK
    drbg = (DRBG_SHA512_internal*)XMALLOC(sizeof(DRBG_SHA512_internal), heap,
        DYNAMIC_TYPE_RNG);
    if (drbg == NULL) {
        return MEMORY_E;
    }
#else
    drbg = &drbg_var;
#endif

    /* SP 800-90A Sec 10.1.1.2: personalization string is concatenated
     * with entropy during instantiation via Hash_df. */
    ret = Hash512_DRBG_Instantiate(drbg, &reseedCtr, seedA, seedASz, nonce, nonceSz,
                                   persoString, persoStringSz, heap, devId);
    if (ret != 0) {
        goto exit_sha512_ex;
    }

    if (reseed) {
        if (seedB != NULL && seedBSz > 0) {
            ret = Hash512_DRBG_Reseed(drbg, &reseedCtr, seedB, seedBSz, NULL, 0);
            if (ret != 0) goto exit_sha512_ex;
        }
    }

    /* First generate (output discarded per NIST procedure) */
    ret = Hash512_DRBG_Generate(drbg, &reseedCtr, output, outputSz,
                                additionalA, additionalASz);
    if (ret != 0) goto exit_sha512_ex;

    /* Second generate (this is the actual output) */
    ret = Hash512_DRBG_Generate(drbg, &reseedCtr, output, outputSz,
                                additionalB, additionalBSz);

exit_sha512_ex:
    {
        int uninst_ret = Hash512_DRBG_Uninstantiate(drbg);
        if ((ret == 0) && (uninst_ret != 0))
            ret = uninst_ret;
    }

#ifdef WOLFSSL_SMALL_STACK
    XFREE(drbg, heap, DYNAMIC_TYPE_RNG);
#endif

    return (ret <= 0) ? ret : WC_FAILURE;
}


/* Simple API matching wc_RNG_HealthTest() pattern - entropy+nonce only */
int wc_RNG_HealthTest_SHA512(int reseed,
                             const byte* seedA, word32 seedASz,
                             const byte* seedB, word32 seedBSz,
                             byte* output, word32 outputSz)
{
    int ret = WC_NO_ERR_TRACE(WC_FAILURE);
    DRBG_SHA512_internal* drbg;
#ifndef WOLFSSL_SMALL_STACK
    DRBG_SHA512_internal  drbg_var;
#endif

    ret = DrbgInputCheck(seedA, seedASz);
    if (ret == 0)
        ret = DrbgInputCheck(seedB, seedBSz);
    if (ret != 0)
        return ret;

#ifdef WOLFSSL_SMALL_STACK
    drbg = (DRBG_SHA512_internal*)XMALLOC(sizeof(DRBG_SHA512_internal), NULL,
        DYNAMIC_TYPE_RNG);
    if (drbg == NULL) {
        return MEMORY_E;
    }
#else
    drbg = &drbg_var;
#endif

#ifdef WOLFSSL_SMALL_STACK_CACHE
    ret = Hash512_DRBG_Instantiate(drbg, NULL /* reseedCtr */,
                    NULL /* seed */, 0, NULL /* nonce */, 0,
                    NULL, 0, NULL, INVALID_DEVID);
    if (ret == 0)
#endif
    {
        ret = wc_RNG_HealthTest_SHA512_ex_internal(
                drbg, reseed, NULL, 0, NULL, 0,
                seedA, seedASz, seedB, seedBSz,
                NULL, 0, NULL, 0,
                output, outputSz, NULL, INVALID_DEVID);
#ifdef WOLFSSL_SMALL_STACK_CACHE
        {
            int uninst_ret = Hash512_DRBG_Uninstantiate(drbg);
            if ((ret == 0) && (uninst_ret != 0))
                ret = uninst_ret;
        }
#endif
    }
    WC_FREE_VAR_EX(drbg, NULL, DYNAMIC_TYPE_RNG);

    if (ret > 0) {
        /* Translate protocol-domain codes at the public boundary; negative
         * codes (MEMORY_E, BAD_FUNC_ARG) pass verbatim. */
        ret = WC_FAILURE;
    }
    return ret;
}

#endif /* WOLFSSL_DRBG_SHA512 */

#if !defined(NO_SHA256) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
/* Extended SHA-256 Hash_DRBG health test per SP 800-90A.
 * Supports flexible output sizes, prediction resistance, personalization
 * strings, and additional input.
 *
 * predResistance=0: Instantiate(entropyA, nonce, perso) ->
 *                   Reseed(entropyB, additionalReseed) ->
 *                   Gen1(additionalA, discard) -> Gen2(additionalB, keep)
 * predResistance=1: Instantiate(entropyA, nonce, perso) ->
 *                   Reseed(entropyB, additionalA)+Gen1(NULL, discard) ->
 *                   Reseed(entropyC, additionalB)+Gen2(NULL, keep)
 */
int wc_RNG_HealthTest_SHA256_ex(
    int predResistance,
    const byte* nonce, word32 nonceSz,
    const byte* persoString, word32 persoStringSz,
    const byte* entropyA, word32 entropyASz,
    const byte* entropyB, word32 entropyBSz,
    const byte* entropyC, word32 entropyCsz,
    const byte* additionalA, word32 additionalASz,
    const byte* additionalB, word32 additionalBSz,
    const byte* additionalReseed, word32 additionalReseedSz,
    byte* output, word32 outputSz,
    void* heap, int devId)
{
    int ret;
    DRBG_internal* drbg;
    wc_drbg_reseed_ctr_t reseedCtr;
#ifndef WOLFSSL_SMALL_STACK
    DRBG_internal  drbg_var;
#endif

    /* SP 800-90A Rev. 1 sec 10.1 Table 2: at most 2^19 bits per request. */
    if (entropyA == NULL || output == NULL || outputSz == 0 ||
        outputSz > RNG_MAX_BLOCK_LEN) {
        return BAD_FUNC_ARG;
    }

    ret = DrbgInputCheck(nonce, nonceSz);
    if (ret == 0)
        ret = DrbgInputCheck(persoString, persoStringSz);
    if (ret == 0)
        ret = DrbgInputCheck(entropyA, entropyASz);
    if (ret == 0)
        ret = DrbgInputCheck(entropyB, entropyBSz);
    if (ret == 0)
        ret = DrbgInputCheck(entropyC, entropyCsz);
    if (ret == 0)
        ret = DrbgInputCheck(additionalA, additionalASz);
    if (ret == 0)
        ret = DrbgInputCheck(additionalB, additionalBSz);
    if (ret == 0)
        ret = DrbgInputCheck(additionalReseed, additionalReseedSz);
    if (ret != 0)
        return ret;

#ifdef WOLFSSL_SMALL_STACK
    drbg = (DRBG_internal*)XMALLOC(sizeof(DRBG_internal), heap,
        DYNAMIC_TYPE_RNG);
    if (drbg == NULL) {
        return MEMORY_E;
    }
#else
    drbg = &drbg_var;
#endif

    /* Instantiate with entropy, nonce, personalization string */
    ret = Hash_DRBG_Instantiate(drbg, &reseedCtr, entropyA, entropyASz, nonce, nonceSz,
                                persoString, persoStringSz, heap, devId);
    if (ret != 0) goto exit_sha256_ex;

    if (predResistance) {
        /* Prediction resistance mode per SP 800-90A 9.3.1:
         * additional_input is passed to Reseed, Generate gets NULL */

        /* Reseed 1 with additionalA, then Generate 1 with NULL (discard) */
        if (entropyB != NULL && entropyBSz > 0) {
            ret = Hash256_DRBG_Reseed(drbg, &reseedCtr, entropyB, entropyBSz,
                                      additionalA, additionalASz);
            if (ret != 0) goto exit_sha256_ex;
        }
        ret = Hash_DRBG_Generate(drbg, &reseedCtr, output, outputSz, NULL, 0);
        if (ret != 0) goto exit_sha256_ex;

        /* Reseed 2 with additionalB, then Generate 2 with NULL (keep) */
        if (entropyC != NULL && entropyCsz > 0) {
            ret = Hash256_DRBG_Reseed(drbg, &reseedCtr, entropyC, entropyCsz,
                                      additionalB, additionalBSz);
            if (ret != 0) goto exit_sha256_ex;
        }
        ret = Hash_DRBG_Generate(drbg, &reseedCtr, output, outputSz, NULL, 0);
    }
    else {
        /* Standard mode: explicit reseed, then two generates */
        if (entropyB != NULL && entropyBSz > 0) {
            ret = Hash256_DRBG_Reseed(drbg, &reseedCtr, entropyB, entropyBSz,
                                      additionalReseed, additionalReseedSz);
            if (ret != 0) goto exit_sha256_ex;
        }

        /* Generate 1 (output discarded per NIST DRBGVS procedure) */
        ret = Hash_DRBG_Generate(drbg, &reseedCtr, output, outputSz,
                                 additionalA, additionalASz);
        if (ret != 0) goto exit_sha256_ex;

        /* Generate 2 (this is the actual test output) */
        ret = Hash_DRBG_Generate(drbg, &reseedCtr, output, outputSz,
                                 additionalB, additionalBSz);
    }

exit_sha256_ex:
    {
        int uninst_ret = Hash_DRBG_Uninstantiate(drbg);
        if ((uninst_ret != 0) && (ret == 0))
            ret = uninst_ret;
    }

#ifdef WOLFSSL_SMALL_STACK
    XFREE(drbg, heap, DYNAMIC_TYPE_RNG);
#endif

    return ret <= 0 ? ret : WC_FAILURE;
}
#endif /* !NO_SHA256 && !HAVE_SELFTEST && (!HAVE_FIPS || FIPS v7+) */


#ifdef WOLFSSL_DRBG_SHA512
/* Extended SHA-512 Hash_DRBG health test per SP 800-90A.
 * Supports flexible output sizes and prediction resistance mode.
 *
 * Per SP 800-90A Section 9.3.1, when prediction resistance is requested,
 * the additional_input is consumed by the Reseed step and the subsequent
 * Generate uses NULL additional_input.
 *
 * predResistance=0: Instantiate ->
 *                   Reseed(entropyB, additionalReseed) ->
 *                   Gen1(additionalA, discard) -> Gen2(additionalB, keep)
 * predResistance=1: Instantiate ->
 *                   Reseed(entropyB, additionalA)+Gen1(NULL, discard) ->
 *                   Reseed(entropyC, additionalB)+Gen2(NULL, keep)
 */
int wc_RNG_HealthTest_SHA512_ex2(
    int predResistance,
    const byte* nonce, word32 nonceSz,
    const byte* persoString, word32 persoStringSz,
    const byte* entropyA, word32 entropyASz,
    const byte* entropyB, word32 entropyBSz,
    const byte* entropyC, word32 entropyCsz,
    const byte* additionalA, word32 additionalASz,
    const byte* additionalB, word32 additionalBSz,
    const byte* additionalReseed, word32 additionalReseedSz,
    byte* output, word32 outputSz,
    void* heap, int devId)
{
    int ret;
    DRBG_SHA512_internal* drbg;
    wc_drbg_reseed_ctr_t reseedCtr;
#ifndef WOLFSSL_SMALL_STACK
    DRBG_SHA512_internal  drbg_var;
#endif

    /* SP 800-90A Rev. 1 sec 10.1 Table 2: at most 2^19 bits per request. */
    if (entropyA == NULL || output == NULL || outputSz == 0 ||
        outputSz > RNG_MAX_BLOCK_LEN) {
        return BAD_FUNC_ARG;
    }

    ret = DrbgInputCheck(nonce, nonceSz);
    if (ret == 0)
        ret = DrbgInputCheck(persoString, persoStringSz);
    if (ret == 0)
        ret = DrbgInputCheck(entropyA, entropyASz);
    if (ret == 0)
        ret = DrbgInputCheck(entropyB, entropyBSz);
    if (ret == 0)
        ret = DrbgInputCheck(entropyC, entropyCsz);
    if (ret == 0)
        ret = DrbgInputCheck(additionalA, additionalASz);
    if (ret == 0)
        ret = DrbgInputCheck(additionalB, additionalBSz);
    if (ret == 0)
        ret = DrbgInputCheck(additionalReseed, additionalReseedSz);
    if (ret != 0)
        return ret;

#ifdef WOLFSSL_SMALL_STACK
    drbg = (DRBG_SHA512_internal*)XMALLOC(sizeof(DRBG_SHA512_internal), heap,
        DYNAMIC_TYPE_RNG);
    if (drbg == NULL) {
        return MEMORY_E;
    }
#else
    drbg = &drbg_var;
#endif

    /* Instantiate with entropy, nonce, personalization string */
    ret = Hash512_DRBG_Instantiate(drbg, &reseedCtr, entropyA, entropyASz,
                                   nonce, nonceSz,
                                   persoString, persoStringSz,
                                   heap, devId);
    if (ret != 0) goto exit_sha512_ex2;

    if (predResistance) {
        /* Prediction resistance mode per SP 800-90A 9.3.1:
         * additional_input is passed to Reseed, Generate gets NULL */

        /* Reseed 1 with additionalA, then Generate 1 with NULL (discard) */
        if (entropyB != NULL && entropyBSz > 0) {
            ret = Hash512_DRBG_Reseed(drbg, &reseedCtr, entropyB, entropyBSz,
                                      additionalA, additionalASz);
            if (ret != 0) goto exit_sha512_ex2;
        }
        ret = Hash512_DRBG_Generate(drbg, &reseedCtr, output, outputSz, NULL, 0);
        if (ret != 0) goto exit_sha512_ex2;

        /* Reseed 2 with additionalB, then Generate 2 with NULL (keep) */
        if (entropyC != NULL && entropyCsz > 0) {
            ret = Hash512_DRBG_Reseed(drbg, &reseedCtr, entropyC, entropyCsz,
                                      additionalB, additionalBSz);
            if (ret != 0) goto exit_sha512_ex2;
        }
        ret = Hash512_DRBG_Generate(drbg, &reseedCtr, output, outputSz, NULL, 0);
    }
    else {
        /* Standard mode: explicit reseed, then two generates */
        if (entropyB != NULL && entropyBSz > 0) {
            ret = Hash512_DRBG_Reseed(drbg, &reseedCtr, entropyB, entropyBSz,
                                      additionalReseed, additionalReseedSz);
            if (ret != 0) goto exit_sha512_ex2;
        }

        /* Generate 1 (output discarded per NIST DRBGVS procedure) */
        ret = Hash512_DRBG_Generate(drbg, &reseedCtr, output, outputSz,
                                    additionalA, additionalASz);
        if (ret != 0) goto exit_sha512_ex2;

        /* Generate 2 (this is the actual test output) */
        ret = Hash512_DRBG_Generate(drbg, &reseedCtr, output, outputSz,
                                    additionalB, additionalBSz);
    }

exit_sha512_ex2:
    {
        int uninst_ret = Hash512_DRBG_Uninstantiate(drbg);
        if ((ret == 0) && (uninst_ret != 0))
            ret = uninst_ret;
    }

#ifdef WOLFSSL_SMALL_STACK
    XFREE(drbg, heap, DYNAMIC_TYPE_RNG);
#endif

    return (ret <= 0) ? ret : WC_FAILURE;
}

#endif /* WOLFSSL_DRBG_SHA512 */

#ifdef WOLFSSL_DRBG_CTR
/* Run the CAVP procedure (see wc_RNG_HealthTest_CTR_ex()), leaving the second
 * output in output, then uninstantiate.  With reuse, drbg is a set-up state
 * that is reset, not freed.
 * Returns 0, a DRBG_* code, or a negative error code. */
static WARN_UNUSED_RESULT int Ctr_DRBG_HealthTest_run(DRBG_CTR_internal* drbg,
    int reuse, word32 keySz, int predResistance,
    const byte* nonce, word32 nonceSz,
    const byte* perso, word32 persoSz,
    const byte* entropyA, word32 entropyASz,
    const byte* entropyB, word32 entropyBSz,
    const byte* entropyC, word32 entropyCSz,
    const byte* additionalA, word32 additionalASz,
    const byte* additionalB, word32 additionalBSz,
    const byte* additionalReseed, word32 additionalReseedSz,
    byte* output, word32 outputSz, void* heap, int devId)
{
    int ret;
    int uninst_ret;
    wc_drbg_reseed_ctr_t reseedCtr = 0;

    if (reuse) {
        ret = Ctr_DRBG_Reset(drbg, keySz);
        if (ret == 0) {
            ret = Ctr_DRBG_Seed(drbg, &reseedCtr, 1, entropyA, entropyASz,
                                nonce, nonceSz, perso, persoSz);
        }
    }
    else {
        ret = Ctr_DRBG_Instantiate(drbg, keySz, &reseedCtr, entropyA,
                                   entropyASz, nonce, nonceSz, perso, persoSz,
                                   heap, devId);
    }
    if ((ret == 0) && predResistance) {
        /* SP 800-90A 9.3.1: additional_input goes to the reseed and the
         * generate gets none. */
        if ((entropyB != NULL) && (entropyBSz > 0)) {
            ret = Ctr_DRBG_Reseed(drbg, &reseedCtr, entropyB, entropyBSz,
                                  additionalA, additionalASz);
        }
        if (ret == 0)
            ret = Ctr_DRBG_Generate(drbg, &reseedCtr, output, outputSz,
                                    NULL, 0);
        if ((ret == 0) && (entropyC != NULL) && (entropyCSz > 0)) {
            ret = Ctr_DRBG_Reseed(drbg, &reseedCtr, entropyC, entropyCSz,
                                  additionalB, additionalBSz);
        }
        if (ret == 0)
            ret = Ctr_DRBG_Generate(drbg, &reseedCtr, output, outputSz,
                                    NULL, 0);
    }
    else if (ret == 0) {
        if ((entropyB != NULL) && (entropyBSz > 0)) {
            ret = Ctr_DRBG_Reseed(drbg, &reseedCtr, entropyB, entropyBSz,
                                  additionalReseed, additionalReseedSz);
        }
        /* First generate: output discarded per NIST DRBGVS procedure */
        if (ret == 0)
            ret = Ctr_DRBG_Generate(drbg, &reseedCtr, output, outputSz,
                                    additionalA, additionalASz);
        /* Second generate: the test output */
        if (ret == 0)
            ret = Ctr_DRBG_Generate(drbg, &reseedCtr, output, outputSz,
                                    additionalB, additionalBSz);
    }

    /* Safe after a failed instantiate: that zeroes the state first. */
    if (reuse)
        uninst_ret = Ctr_DRBG_Reset(drbg, keySz);
    else
        uninst_ret = Ctr_DRBG_Uninstantiate(drbg);
    if ((ret == 0) && (uninst_ret != 0))
        ret = uninst_ret;
    return ret;
}
#endif /* WOLFSSL_DRBG_CTR */

#if defined(WOLFSSL_DRBG_CTR) && !defined(HAVE_SELFTEST)
/* AES CTR_DRBG health test per SP 800-90A.  keySz is 16 or 32.
 *
 * predResistance=0: Instantiate(entropyA, nonce, perso) ->
 *                   Reseed(entropyB, additionalReseed) ->
 *                   Gen1(additionalA, discard) -> Gen2(additionalB, keep)
 * predResistance=1: Instantiate(entropyA, nonce, perso) ->
 *                   Reseed(entropyB, additionalA)+Gen1(NULL, discard) ->
 *                   Reseed(entropyC, additionalB)+Gen2(NULL, keep)
 * A reseed is skipped when its entropy is empty.  Returns BAD_FUNC_ARG for a
 * NULL input with a length, or a nonempty input the procedure doesn't use. */
int wc_RNG_HealthTest_CTR_ex(word32 keySz, int predResistance,
    const byte* nonce, word32 nonceSz,
    const byte* persoString, word32 persoStringSz,
    const byte* entropyA, word32 entropyASz,
    const byte* entropyB, word32 entropyBSz,
    const byte* entropyC, word32 entropyCsz,
    const byte* additionalA, word32 additionalASz,
    const byte* additionalB, word32 additionalBSz,
    const byte* additionalReseed, word32 additionalReseedSz,
    byte* output, word32 outputSz,
    void* heap, int devId)
{
    int ret;
    CTR_DRBG_KAT_DECLARE(drbg);

    if ((entropyA == NULL) || (output == NULL) || (outputSz == 0) ||
        (outputSz > RNG_MAX_BLOCK_LEN))
    {
        return BAD_FUNC_ARG;
    }
    /* Reject a NULL input with a length. */
    if (((nonce == NULL) && (nonceSz != 0)) ||
        ((persoString == NULL) && (persoStringSz != 0)) ||
        ((entropyB == NULL) && (entropyBSz != 0)) ||
        ((entropyC == NULL) && (entropyCsz != 0)) ||
        ((additionalA == NULL) && (additionalASz != 0)) ||
        ((additionalB == NULL) && (additionalBSz != 0)) ||
        ((additionalReseed == NULL) && (additionalReseedSz != 0)))
    {
        return BAD_FUNC_ARG;
    }
    /* Reject an input the procedure would not use. */
    if (predResistance) {
        if ((additionalReseedSz != 0) ||
            ((entropyBSz == 0) && (additionalASz != 0)) ||
            ((entropyCsz == 0) && (additionalBSz != 0)))
        {
            return BAD_FUNC_ARG;
        }
    }
    else if ((entropyCsz != 0) ||
             ((entropyBSz == 0) && (additionalReseedSz != 0)))
    {
        return BAD_FUNC_ARG;
    }
    if (! Ctr_DRBG_KeySzValid(keySz))
        return BAD_FUNC_ARG;

    CTR_DRBG_KAT_ALLOC(drbg, heap, DYNAMIC_TYPE_RNG, return MEMORY_E);

    ret = Ctr_DRBG_HealthTest_run(drbg, 0, keySz, predResistance,
                nonce, nonceSz, persoString, persoStringSz,
                entropyA, entropyASz, entropyB, entropyBSz,
                entropyC, entropyCsz, additionalA, additionalASz,
                additionalB, additionalBSz,
                additionalReseed, additionalReseedSz,
                output, outputSz, heap, devId);

    CTR_DRBG_KAT_FREE(drbg, heap, DYNAMIC_TYPE_RNG);

    return (ret <= 0) ? ret : WC_FAILURE;
}
#endif /* WOLFSSL_DRBG_CTR && !HAVE_SELFTEST */

#endif /* HAVE_HASHDRBG */


#if defined(HAVE_INTEL_RDRAND) || defined(HAVE_INTEL_RDSEED) || \
    defined(HAVE_AMD_RDSEED)

#ifdef WOLFSSL_ASYNC_CRYPT
    /* need more retries if multiple cores */
    #define INTELRD_RETRY (32 * 8)
#else
    #define INTELRD_RETRY 32
#endif

#if defined(HAVE_INTEL_RDSEED) || defined(HAVE_AMD_RDSEED)

#ifndef USE_INTEL_INTRINSICS

    /* return 0 on success */
    static WC_INLINE int IntelRDseed64(word64* seed)
    {
        unsigned char ok;

        __asm__ volatile("rdseed %0; setc %1":"=r"(*seed), "=qm"(ok));
        return (ok) ? 0 : -1;
    }

#else /* USE_INTEL_INTRINSICS */
    /* The compiler Visual Studio uses does not allow inline assembly.
     * It does allow for Intel intrinsic functions. */

    /* return 0 on success */
# ifdef __GNUC__
    __attribute__((target("rdseed")))
# endif
    static WC_INLINE int IntelRDseed64(word64* seed)
    {
        int ok;

        ok = _rdseed64_step((unsigned long long*) seed);
        return (ok) ? 0 : -1;
    }

#endif /* USE_INTEL_INTRINSICS */

/* return 0 on success */
static WC_INLINE int IntelRDseed64_r(word64* rnd)
{
    int i;
    for (i = 0; i < INTELRD_RETRY; i++) {
        if (IntelRDseed64(rnd) == 0)
            return 0;
    }
    return NOT_READY_E;
}

/* return 0 on success */
static WC_MAYBE_UNUSED int wc_GenerateSeed_IntelRD(OS_Seed* os, byte* output,
    word32 sz)
{
    int ret = 0;
    word64 rndTmp;
    static int rdseed_sanity_status = 0;
    word64 rndTmpLocal = 0;

    (void)os;

    if (!IS_INTEL_RDSEED(intel_flags))
        return WC_HW_E;

    /* Note, access to rdseed_sanity_status is benignly racey on multithreaded
     * targets.
     */
    if (rdseed_sanity_status == 0) {
        word64 sanity_word1 = 0, sanity_word2 = 0;

        ret = IntelRDseed64_r(&sanity_word1);
        if (ret == 0)
            ret = IntelRDseed64_r(&sanity_word2);
        if ((ret == 0) && (sanity_word1 == sanity_word2)) {
            ret = IntelRDseed64_r(&sanity_word1);
            if ((ret == 0) && (sanity_word1 == sanity_word2)) {
#ifdef WC_VERBOSE_RNG
                WOLFSSL_DEBUG_PRINTF(
                    "WARNING: disabling RDSEED due to repeating word 0x%lx -- "
                    "check CPU microcode version.\n", sanity_word2);
#endif
                rdseed_sanity_status = -1;
                ret = WC_HW_E;
            }
        }
        /* Raw source output, used only for the self-check. */
        ForceZero(&sanity_word1, sizeof(sanity_word1));
        ForceZero(&sanity_word2, sizeof(sanity_word2));
        if (ret != 0)
            return ret;

        rdseed_sanity_status = 1;
    }
    else if (rdseed_sanity_status < 0) {
        return WC_HW_E;
    }

    for (; (sz / sizeof(word64)) > 0; sz -= sizeof(word64),
                                                output += sizeof(word64)) {
        ret = IntelRDseed64_r(&rndTmpLocal);
        if (ret != 0) {
            break;
        }
        writeUnalignedWord64(output, rndTmpLocal);
    }

    ForceZero(&rndTmpLocal, sizeof(rndTmpLocal));
    if (ret != 0) {
        return ret;
    }

    if (sz == 0)
        return 0;

    /* handle unaligned remainder */
    ret = IntelRDseed64_r(&rndTmp);
    if (ret != 0)
        return ret;

#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("wc_GenerateSeed rndTmp", &rndTmp, sizeof(rndTmp));
#endif
    XMEMCPY(output, &rndTmp, sz);
    ForceZero(&rndTmp, sizeof(rndTmp));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(&rndTmp, sizeof(rndTmp));
#endif

    return 0;
}

#endif /* HAVE_INTEL_RDSEED || HAVE_AMD_RDSEED */

#ifdef HAVE_INTEL_RDRAND

#ifndef USE_INTEL_INTRINSICS

/* return 0 on success */
static WC_INLINE int IntelRDrand64(word64 *rnd)
{
    unsigned char ok;

    __asm__ volatile("rdrand %0; setc %1":"=r"(*rnd), "=qm"(ok));

    return (ok) ? 0 : -1;
}

#else /* USE_INTEL_INTRINSICS */
    /* The compiler Visual Studio uses does not allow inline assembly.
     * It does allow for Intel intrinsic functions. */

/* return 0 on success */
# ifdef __GNUC__
__attribute__((target("rdrnd")))
# endif
static WC_INLINE int IntelRDrand64(word64 *rnd)
{
    int ok;

    ok = _rdrand64_step((unsigned long long*) rnd);

    return (ok) ? 0 : -1;
}

#endif /* USE_INTEL_INTRINSICS */

/* return 0 on success */
static WC_INLINE int IntelRDrand64_r(word64 *rnd)
{
    int i;
    for (i = 0; i < INTELRD_RETRY; i++) {
        if (IntelRDrand64(rnd) == 0)
            return 0;
    }
    return -1;
}

/* return 0 on success */
static int wc_GenerateRand_IntelRD(OS_Seed* os, byte* output, word32 sz)
{
    word64 rndTmp;
    int ret = 0;
    word64 rndTmpLocal = 0;

    (void)os;

    if (!IS_INTEL_RDRAND(intel_flags))
        return -1;

    for (; (sz / sizeof(word64)) > 0; sz -= sizeof(word64),
                                                output += sizeof(word64)) {
        ret = IntelRDrand64_r(&rndTmpLocal);
        if (ret != 0) {
            break;
        }
        writeUnalignedWord64(output, rndTmpLocal);
    }

    ForceZero(&rndTmpLocal, sizeof(rndTmpLocal));
    if (ret != 0) {
        return ret;
    }

    if (sz == 0)
        return 0;

    /* handle unaligned remainder */
    ret = IntelRDrand64_r(&rndTmp);
    if (ret != 0)
        return ret;

    XMEMCPY(output, &rndTmp, sz);
    ForceZero(&rndTmp, sizeof(rndTmp));

    return 0;
}

#endif /* HAVE_INTEL_RDRAND */
#endif /* HAVE_INTEL_RDRAND || HAVE_INTEL_RDSEED || HAVE_AMD_RDSEED */


/* Begin wc_GenerateSeed Implementations */
#if defined(CUSTOM_RAND_GENERATE_SEED)

    /* Implement your own random generation function
     * Return 0 to indicate success
     * int rand_gen_seed(byte* output, word32 sz);
     * #define CUSTOM_RAND_GENERATE_SEED  rand_gen_seed */

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        (void)os; /* Suppress unused arg warning */
        return CUSTOM_RAND_GENERATE_SEED(output, sz);
    }

#elif defined(CUSTOM_RAND_GENERATE_SEED_OS)

    /* Implement your own random generation function,
     *  which includes OS_Seed.
     * Return 0 to indicate success
     * int rand_gen_seed(OS_Seed* os, byte* output, word32 sz);
     * #define CUSTOM_RAND_GENERATE_SEED_OS  rand_gen_seed */

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        return CUSTOM_RAND_GENERATE_SEED_OS(os, output, sz);
    }

#elif defined(CUSTOM_RAND_GENERATE_BLOCK)
    /* The application supplies complete random blocks. No DRBG seed is used. */

#elif defined(CUSTOM_RAND_GENERATE)

   /* Implement your own random generation function
    * word32 rand_gen(void);
    * #define CUSTOM_RAND_GENERATE  rand_gen  */

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        word32 i = 0;

        (void)os;

        while (i < sz)
        {
            /* If not aligned or there is odd/remainder */
            if( (i + sizeof(CUSTOM_RAND_TYPE)) > sz ||
                ((wc_ptr_t)&output[i] % sizeof(CUSTOM_RAND_TYPE)) != 0
            ) {
                /* Single byte at a time */
                output[i++] = (byte)CUSTOM_RAND_GENERATE();
            }
            else {
                /* Use native 8, 16, 32 or 64 copy instruction */
                *((CUSTOM_RAND_TYPE*)&output[i]) = CUSTOM_RAND_GENERATE();
                i += sizeof(CUSTOM_RAND_TYPE);
            }
        }

        return 0;
    }

#elif defined(WOLFSSL_SGX)

int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
{
    int ret = !SGX_SUCCESS;
    int i, read_max = 10;

    for (i = 0; i < read_max && ret != SGX_SUCCESS; i++) {
        ret = sgx_read_rand(output, sz);
    }

    (void)os;
    return (ret == SGX_SUCCESS) ? 0 : 1;
}

#elif defined(USE_WINDOWS_API)

#ifdef WIN_REUSE_CRYPT_HANDLE
/* shared crypt handle for RNG use */
static ProviderHandle gHandle = 0;

int wc_WinCryptHandleInit(void)
{
    int ret = 0;
    if (gHandle == 0) {
        if(!CryptAcquireContext(&gHandle, 0, 0, PROV_RSA_FULL,
                                        CRYPT_VERIFYCONTEXT)) {
            DWORD dw = GetLastError();
            WOLFSSL_MSG("CryptAcquireContext failed!");
            WOLFSSL_ERROR((int)dw);
            ret = WINCRYPT_E;
        }
    }
    return ret;
}

void wc_WinCryptHandleCleanup(void)
{
    if (gHandle != 0) {
        CryptReleaseContext(gHandle, 0);
        gHandle = 0;
    }
}
#endif /* WIN_REUSE_CRYPT_HANDLE */

int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
{
#ifdef WOLF_CRYPTO_CB
    int ret;

    if (os != NULL
    #ifndef WOLF_CRYPTO_CB_FIND
        && os->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_RandomSeed(os, output, sz);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
#endif

    #if defined(HAVE_INTEL_RDSEED) || defined(HAVE_AMD_RDSEED)
        if (IS_INTEL_RDSEED(intel_flags)) {
             if (!wc_GenerateSeed_IntelRD(NULL, output, sz)) {
                 /* success, we're done */
                 return 0;
             }
        #ifdef FORCE_FAILURE_RDSEED
             /* don't fall back to CryptoAPI */
             return READ_RAN_E;
        #endif
        }
    #ifdef FORCE_FAILURE_RDSEED
        else {
            /* Don't fall back to system randomness */
            return MISSING_RNG_E;
        }
    #endif
    #endif /* HAVE_INTEL_RDSEED || HAVE_AMD_RDSEED */

#ifdef WIN_REUSE_CRYPT_HANDLE
    /* Check that handle was initialized.
     * Note: initialization should be done through:
     * wolfSSL_Init -> wolfCrypt_Init -> wc_WinCryptHandleInit
     */
    if (wc_WinCryptHandleInit() != 0) {
        return WINCRYPT_E;
    }
    if (!CryptGenRandom(gHandle, sz, output))
        return CRYPTGEN_E;
#else
    if (!CryptAcquireContext(&os->handle, 0, 0, PROV_RSA_FULL,
                            CRYPT_VERIFYCONTEXT)) {
        return WINCRYPT_E;
    }
    if (!CryptGenRandom(os->handle, sz, output)) {
        return CRYPTGEN_E;
    }
    CryptReleaseContext(os->handle, 0);
    os->handle = 0;
#endif

    return 0;
}


#elif defined(HAVE_RTP_SYS) || defined(EBSNET)

    #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
    #   error "HAVE_RTP_SYS/EBSNET clock-seeded PRNG is weak: provide a real entropy source; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
    #endif

#include "rtprand.h"   /* rtp_rand () */

#if (defined(HAVE_RTP_SYS) || (defined(RTPLATFORM) && (RTPLATFORM != 0)))
#include "rtptime.h"   /* rtp_get_system_msec() */

int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
{
    word32 i;

    rtp_srand(rtp_get_system_msec());
    for (i = 0; i < sz; i++ ) {
        output[i] = rtp_rand() % 256;
    }

    return 0;
}
#else
int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
{
    word32 i;
    KS_SEED(ks_get_ticks());

    for (i = 0; i < sz; i++ ) {
        output[i] = KS_RANDOM() % 256;
    }

    return 0;
}
#endif /* defined(HAVE_RTP_SYS) || (defined(RTPLATFORM) && (RTPLATFORM != 0)) */

#elif (defined(WOLFSSL_ATMEL) || defined(WOLFSSL_ATECC_RNG)) && \
      !defined(WOLFSSL_PIC32MZ_RNG)
    /* enable ATECC RNG unless using PIC32MZ one instead */
    #include <wolfssl/wolfcrypt/port/atmel/atmel.h>

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        int ret = 0;

        (void)os;
        if (output == NULL) {
            return BUFFER_E;
        }

        ret = atmel_get_random_number(sz, output);

        return ret;
    }

#elif defined(MICROCHIP_PIC32) || defined(MICROCHIP_MPLAB_HARMONY)

    #ifdef MICROCHIP_MPLAB_HARMONY
        #ifdef MICROCHIP_MPLAB_HARMONY_3
            #include "system/time/sys_time.h"
            #define PIC32_SEED_COUNT SYS_TIME_CounterGet
        #else
            #define PIC32_SEED_COUNT _CP0_GET_COUNT
        #endif
    #else
        #if !defined(WOLFSSL_MICROCHIP_PIC32MZ)
            #include <peripheral/timer.h>
        #endif
        extern word32 ReadCoreTimer(void);
        #define PIC32_SEED_COUNT ReadCoreTimer
    #endif

    #ifdef WOLFSSL_PIC32MZ_RNG
        #include "xc.h"
        int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
        {
            int i;
            byte rnd[8];
            word32 *rnd32 = (word32 *)rnd;
            word32 size = sz;
            byte* op = output;

#if ((__PIC32_FEATURE_SET0 == 'E') && (__PIC32_FEATURE_SET1 == 'C'))
    #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
        #error "PIC32MZ EC RNG is core-timer-seeded, not a TRNG: provide a real custom seed source; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
    #endif
            RNGNUMGEN1 = _CP0_GET_COUNT();
            RNGPOLY1 = _CP0_GET_COUNT();
            RNGPOLY2 = _CP0_GET_COUNT();
            RNGNUMGEN2 = _CP0_GET_COUNT();
#else
            /* All others can be seeded from the TRNG */
            RNGCONbits.TRNGMODE = 1;
            RNGCONbits.TRNGEN = 1;
            while (RNGCNT < 64);
            RNGCONbits.LOAD = 1;
            while (RNGCONbits.LOAD == 1);
            while (RNGCNT < 64);
            RNGPOLY2 = RNGSEED2;
            RNGPOLY1 = RNGSEED1;
#endif

            RNGCONbits.PLEN = 0x40;
            RNGCONbits.PRNGEN = 1;
            for (i=0; i<5; i++) { /* wait for RNGNUMGEN ready */
                volatile int x, y;
                x = RNGNUMGEN1;
                y = RNGNUMGEN2;
                (void)x;
                (void)y;
            }
            do {
                rnd32[0] = RNGNUMGEN1;
                rnd32[1] = RNGNUMGEN2;

                for(i=0; i<8; i++, op++) {
                    *op = rnd[i];
                    size --;
                    if(size==0)break;
                }
            } while(size);
            ForceZero(rnd, sizeof(rnd));
            return 0;
        }
    #else  /* WOLFSSL_PIC32MZ_RNG */
        #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
        #   error "MICROCHIP_PIC32 non-MZ core-timer seed is weak: provide a real entropy source; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
        #endif
        /* uses the core timer, in nanoseconds to seed srand */
        int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
        {
            int i;
            srand(PIC32_SEED_COUNT() * 25);

            for (i = 0; i < sz; i++ ) {
                output[i] = rand() % 256;
                if ( (i % 8) == 7)
                    srand(PIC32_SEED_COUNT() * 25);
            }
            return 0;
        }
    #endif /* WOLFSSL_PIC32MZ_RNG */

#elif defined(FREESCALE_K70_RNGA) || defined(FREESCALE_RNGA)
    /*
     * wc_Generates a RNG seed using the Random Number Generator Accelerator
     * on the Kinetis K70. Documentation located in Chapter 37 of
     * K70 Sub-Family Reference Manual (see Note 3 in the README for link).
     */
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        word32 i;

        /* turn on RNGA module */
        #if defined(SIM_SCGC3_RNGA_MASK)
            SIM_SCGC3 |= SIM_SCGC3_RNGA_MASK;
        #endif
        #if defined(SIM_SCGC6_RNGA_MASK)
            /* additionally needed for at least K64F */
            SIM_SCGC6 |= SIM_SCGC6_RNGA_MASK;
        #endif

        /* set SLP bit to 0 - "RNGA is not in sleep mode" */
        RNG_CR &= ~RNG_CR_SLP_MASK;

        /* set HA bit to 1 - "security violations masked" */
        RNG_CR |= RNG_CR_HA_MASK;

        /* set GO bit to 1 - "output register loaded with data" */
        RNG_CR |= RNG_CR_GO_MASK;

        for (i = 0; i < sz; i++) {

            /* wait for RNG FIFO to be full */
            while((RNG_SR & RNG_SR_OREG_LVL(0xF)) == 0) {}

            /* get value */
            output[i] = RNG_OR;
        }

        return 0;
    }

#elif defined(FREESCALE_K53_RNGB) || defined(FREESCALE_RNGB)
    /*
     * wc_Generates a RNG seed using the Random Number Generator (RNGB)
     * on the Kinetis K53. Documentation located in Chapter 33 of
     * K53 Sub-Family Reference Manual (see note in the README for link).
     */
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        int i;

        /* turn on RNGB module */
        SIM_SCGC3 |= SIM_SCGC3_RNGB_MASK;

        /* reset RNGB */
        RNG_CMD |= RNG_CMD_SR_MASK;

        /* FIFO generate interrupt, return all zeros on underflow,
         * set auto reseed */
        RNG_CR |= (RNG_CR_FUFMOD_MASK | RNG_CR_AR_MASK);

        /* gen seed, clear interrupts, clear errors */
        RNG_CMD |= (RNG_CMD_GS_MASK | RNG_CMD_CI_MASK | RNG_CMD_CE_MASK);

        /* wait for seeding to complete */
        while ((RNG_SR & RNG_SR_SDN_MASK) == 0) {}

        for (i = 0; i < sz; i++) {

            /* wait for a word to be available from FIFO */
            while((RNG_SR & RNG_SR_FIFO_LVL_MASK) == 0) {}

            /* get value */
            output[i] = RNG_OUT;
        }

        return 0;
    }

#elif defined(FREESCALE_KSDK_2_0_TRNG)
    #ifndef TRNG0
    #define TRNG0 TRNG
    #endif

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        status_t status;
        status = TRNG_GetRandomData(TRNG0, output, sz);
        (void)os;
        if (status == kStatus_Success)
        {
            return(0);
        }
        return RAN_BLOCK_E;
    }

#elif defined(FREESCALE_KSDK_2_0_RNGA)

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        status_t status;
        status = RNGA_GetRandomData(RNG, output, sz);
        (void)os;
        if (status == kStatus_Success)
        {
            return(0);
        }
        return RAN_BLOCK_E;
    }


#elif defined(FREESCALE_RNGA)

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        status_t status;
        status = RNGA_GetRandomData(RNG, output, sz);
        (void)os;
        if (status == kStatus_Success)
        {
            return(0);
        }
        return RAN_BLOCK_E;
    }
#elif !defined(WOLFSSL_CAAM) && \
    (defined(FREESCALE_MQX) || defined(FREESCALE_KSDK_MQX) || \
     defined(FREESCALE_KSDK_BM) || defined(FREESCALE_FREE_RTOS))
    /*
     * Fallback to USE_TEST_GENSEED if a FREESCALE platform did not match any
     * of the TRNG/RNGA/RNGB support
     */
    #define USE_TEST_GENSEED

#elif defined(WOLFSSL_SILABS_SE_TYPES) && !defined(WOLFSSL_SILABS_HOST_TEST)
    /* Both Silicon Labs ports seed from the SE TRNG. Gated on SE_TYPES, not
     * SE_ACCEL, so the crypto callback port seeds too: the SE is the only
     * entropy source on the part, so otherwise an RNG built with INVALID_DEVID
     * fails with RNG_FAILURE_E and the software fallback path is unusable.
     *
     * The host compile test is excluded - its shim declines every command, so
     * that build must fall through to the host's own entropy source. */
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        (void)os;
        return silabs_GenerateRand(output, sz);
    }

#elif defined(WOLFSSL_MPFS_ATHENA) && defined(HAVE_HASHDRBG) && \
    !defined(CUSTOM_RAND_GENERATE_BLOCK) && !defined(WC_MPFS_ATHENA_NO_RNG)
    /* The Athena NRBG, called directly: it seeds every RNG, whatever its
     * devId, and needs no crypto callback registered. */
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        (void)os;
        return wc_MpfsAthena_GenerateSeed(output, sz);
    }

#elif defined(STM32_RNG)
     /* Generate a RNG seed using the hardware random number generator
      * on the STM32F2/F4/F7/L4. */
    #include <wolfssl/wolfcrypt/port/st/stm32.h>
        /* Pulls in WC_STM32_RNG_CLK_ENABLE for WOLFSSL_STM32_BARE builds */
    #ifdef WC_STM32_RNG_DIAG
        /* The WC_STM32_RNG_DIAG paths below use printf(); pull in stdio.h so the
         * file compiles on strict C99+ toolchains when diagnostics are enabled. */
        #include <stdio.h>
    #endif

    /* Bounds on the RNG_SR polling in the direct-register and Standard
     * Peripheral Library arms below: STM32_BARE_RNG_BYTE_TIMEOUT polls per
     * output byte before the RNG is restarted, and at most
     * STM32_BARE_RNG_MAX_RETRIES restarts per byte before wc_GenerateSeed()
     * gives up with RNG_FAILURE_E. */
    #ifndef STM32_BARE_RNG_BYTE_TIMEOUT
        #define STM32_BARE_RNG_BYTE_TIMEOUT 0x40000
    #endif
    #ifndef STM32_BARE_RNG_MAX_RETRIES
        #define STM32_BARE_RNG_MAX_RETRIES 8
    #endif

    #ifdef WOLFSSL_STM32_CUBEMX
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        int ret;
        RNG_HandleTypeDef hrng;
        word32 i = 0;
        (void)os;

        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0) {
            return ret;
        }

        /* enable RNG clock source */
        __HAL_RCC_RNG_CLK_ENABLE();

        /* enable RNG peripheral */
        XMEMSET(&hrng, 0, sizeof(hrng));
        hrng.Instance = RNG;
        HAL_RNG_Init(&hrng);

        while (i < sz) {
            /* If not aligned or there is odd/remainder */
            if( (i + sizeof(word32)) > sz ||
                ((wc_ptr_t)&output[i] % sizeof(word32)) != 0
            ) {
                /* Single byte at a time */
                uint32_t tmpRng = 0;
                if (HAL_RNG_GenerateRandomNumber(&hrng, &tmpRng) != HAL_OK) {
                    wolfSSL_CryptHwMutexUnLock();
                    return RAN_BLOCK_E;
                }
                output[i++] = (byte)tmpRng;
            }
            else {
                /* Use native 32 instruction */
                if (HAL_RNG_GenerateRandomNumber(&hrng, (uint32_t*)&output[i]) != HAL_OK) {
                    wolfSSL_CryptHwMutexUnLock();
                    return RAN_BLOCK_E;
                }
                i += sizeof(word32);
            }
        }

        HAL_RNG_DeInit(&hrng);

        wolfSSL_CryptHwMutexUnLock();

        return 0;
    }
    #elif defined(WOLFSSL_STM32F427_RNG) || defined(WOLFSSL_STM32_RNG_NOLIB) \
        || defined(STM32_NUTTX_RNG)

    #ifdef STM32_NUTTX_RNG
        #include "hardware/stm32_rng.h"
        /* Set CONFIG_STM32U5_RNG in NuttX to enable the RCC */
        #define WC_RNG_CR *((volatile uint32_t*)(STM32_RNG_CR))
        #define WC_RNG_SR *((volatile uint32_t*)(STM32_RNG_SR))
        #define WC_RNG_DR *((volatile uint32_t*)(STM32_RNG_DR))
    #else
        /* Comes from "stm32xxxx_hal.h" */
        #define WC_RNG_CR RNG->CR
        #define WC_RNG_SR RNG->SR
        #define WC_RNG_DR RNG->DR
    #endif

    /* During an auto-reset (ARDIS=0) the IP sets CR.CONDRST itself for a
     * few cycles. A read-modify-write of CR that reads it then writes it
     * back and holds the RNG in reset, so mask it out of those writes. */
    #ifdef RNG_CR_CONDRST
        #define WC_RNG_CR_RMW (WC_RNG_CR & ~(uint32_t)RNG_CR_CONDRST)
    #else
        #define WC_RNG_CR_RMW WC_RNG_CR
    #endif


    /* Bounded poll for DRDY, plus recovery from SECS / CECS. The
     * unbounded `while (DRDY == 0)` loop in the original code spins
     * forever on chips where the RNG kernel clock is unstable
     * (e.g. WL55 with RNGSEL = MSI under sustained ECDSA-key-gen
     * load), because once the IP latches a Seed-error or Clock-
     * error condition it stops asserting DRDY. A clock error is first
     * ridden out within the poll budget (DRDY returns when the clock
     * recovers); a seed error, or no data by the end of the budget, runs
     * the STM32 RM recovery sequence: clear SEIS/CEIS, toggle RNGEN,
     * discard the stale words sitting in the RNG output, then retry. The
     * bounds are STM32_BARE_RNG_BYTE_TIMEOUT / STM32_BARE_RNG_MAX_RETRIES
     * (above). */

    /* Bring the direct-register RNG to a producing state: clock enable, the
     * new-gen (C5) NIST conditioning under CONDRST on the first call, and
     * RNGEN. Mutex-free -- the caller must already hold the crypto HW mutex.
     * Shared by wc_GenerateSeed (below) and the SAES self-init path
     * (Stm32SaesEnsureRng), so a cold DHUK/SAES operation no longer requires a
     * prior wc_InitRng. Returns 0, or RNG_FAILURE_E if the conditioning
     * soft-reset never clears. */
    WOLFSSL_LOCAL int wc_stm32_rng_ensure_ready(void)
    {
        word32 t = 0;
        (void)t;

    #ifndef STM32_NUTTX_RNG
        /* enable RNG peripheral clock */
        #ifdef WC_STM32_RNG_CLK_ENABLE
            WC_STM32_RNG_CLK_ENABLE();
        #else
            /* Default for F4/F7/L4/L5/U5/H5/H7 -- RNG on AHB2 */
            RCC->AHB2ENR |= RCC_AHB2ENR_RNGEN;
        #endif
    #endif

        /* On the new-gen STM32C5 RNG IP the CR register is locked at
         * reset (CONFIGLOCK clear, but the IP refuses to produce data
         * until a NIST-compliant CONFIG1/2/3 + NSCR + HTCR sequence
         * has been written under CONDRST). The HAL ships canonical
         * candidate values in the device header (RNG_CAND_NIST_*).
         * Detect the family by presence of that symbol -- on chips
         * without it (F4/F7/L4/U5/H7/H5/WL/etc.) skip. Do this only
         * on the first call (RNGEN clear) so subsequent calls don't
         * disturb a running peripheral. */
    #if defined(RNG_CAND_NIST_CR_VALUE) && defined(RNG_CR_CONDRST) && \
        !defined(WC_STM32_RNG_NO_NIST_INIT)
        if ((WC_RNG_CR & RNG_CR_RNGEN) == 0U) {
        #ifdef RNG_SR_BUSY
            /* HAL flow: drain BUSY before writing CR. */
            t = 0;
            while ((WC_RNG_SR & RNG_SR_BUSY) != 0U) {
                if (++t >= STM32_BARE_RNG_BYTE_TIMEOUT) {
                    break;
                }
            }
        #endif
            WC_RNG_CR = (uint32_t)RNG_CAND_NIST_CR_VALUE |
                        (uint32_t)RNG_CR_CONDRST;
        #ifdef RNG_CAND_NIST_NSCR_VALUE
            RNG->NSCR = (uint32_t)RNG_CAND_NIST_NSCR_VALUE;
        #endif
        #ifdef RNG_CAND_NIST_HTCR_VALUE
            RNG->HTCR[0] = (uint32_t)RNG_CAND_NIST_HTCR_VALUE;
        #endif
            /* Clear CONDRST and wait for the IP to mirror it back. The
             * STM32 HAL polls RNG_CR.CONDRST (not SR.BUSY) for completion
             * of the conditioning soft-reset; SR.BUSY drops earlier in
             * the seed-pull pipeline on at least the C5 IP and reading
             * it as "conditioning done" trips a SECS=1 a few microseconds
             * later when RNGEN goes high. Bounded so a misconfigured
             * kernel clock returns a clean error instead of hanging. */
            WC_RNG_CR &= ~(uint32_t)RNG_CR_CONDRST;
            t = 0;
            while ((WC_RNG_CR & RNG_CR_CONDRST) != 0U) {
                if (++t >= STM32_BARE_RNG_BYTE_TIMEOUT) {
#ifdef WC_STM32_RNG_DIAG
                    printf("[RNG] CONDRST stuck CR=%08lx SR=%08lx\n",
                           (unsigned long)WC_RNG_CR,
                           (unsigned long)WC_RNG_SR);
#endif
                    return RNG_FAILURE_E;
                }
            }
#ifdef WC_STM32_RNG_DIAG
            printf("[RNG] post-NIST CR=%08lx SR=%08lx t=%lu\n",
                   (unsigned long)WC_RNG_CR,
                   (unsigned long)WC_RNG_SR,
                   (unsigned long)t);
#endif
        }
    #endif

        /* enable RNG interrupt, set IE bit in RNG->CR register */
        WC_RNG_CR = WC_RNG_CR_RMW | RNG_CR_IE;

        /* enable RNG, set RNGEN bit in RNG->CR. Activates RNG,
         * RNG_LFSR, and error detector. WC_STM32_RNG_CED_DISABLE
         * additionally sets CR.CED=1 to suppress the clock-error
         * detection -- the Linux STM32 RNG driver does this and on
         * the C5 silicon the CED detector trips on a (perfectly fine)
         * 48 MHz kernel clock for reasons unclear in the RM. */
#ifdef WC_STM32_RNG_CED_DISABLE
        WC_RNG_CR = WC_RNG_CR_RMW | RNG_CR_RNGEN | RNG_CR_CED;
#else
        WC_RNG_CR = WC_RNG_CR_RMW | RNG_CR_RNGEN;
#endif

        return 0;
    }

    /* Generate a RNG seed using the hardware RNG on the STM32F427
     * directly, following steps outlined in STM32F4 Reference
     * Manual (Chapter 24) for STM32F4xx family. */
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        int ret;
        word32 i;
        word32 t;
        word32 guard;
        word32 retries;
        word32 sr;
        int clkErr;
        (void)os;

        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0) {
            return ret;
        }

        /* Clock enable + (C5) NIST conditioning + RNGEN, shared with the SAES
         * self-init path. Mutex-free helper; we hold the mutex. */
        ret = wc_stm32_rng_ensure_ready();
        if (ret != 0) {
            wolfSSL_CryptHwMutexUnLock();
            return ret;
        }

        /* (No early SECS/CECS bail here.) The HAL doesn't check error
         * status immediately after RNGEN -- the IP needs a few cycles
         * after enable for the first seed pull, and a transient SEIS/SECS
         * can latch and resolve itself through the auto-reset that the
         * retry loop below already handles. Bailing here returned
         * RNG_FAILURE_E (-199) on first-init on the STM32C5 silicon.
         * NOTE: this branch serves all direct-register STM32 RNG users
         * (WOLFSSL_STM32F427_RNG / WOLFSSL_STM32_RNG_NOLIB / STM32_NUTTX_RNG),
         * not only the BARE/C5 port, so this bounded-retry + recovery applies
         * to every NOLIB family. It is strictly more robust than the old early
         * fast-fail: it still returns RNG_FAILURE_E after the retry budget. */

        for (i = 0; i < sz; i++) {
            retries = 0;
            for (;;) {
                t = 0;
                /* Sample SR once before the loop so the post-loop
                 * happy-path / error checks have a defined value even
                 * if STM32_BARE_RNG_BYTE_TIMEOUT is configured to 0. */
                sr = WC_RNG_SR;
                clkErr = 0;
                /* Bounded DRDY poll -- breaks on DRDY or a seed error
                 * (SECS). A clock error (CECS) is ridden out here: data
                 * already generated stays valid and DRDY returns once the
                 * kernel clock recovers, so restarting the RNG at the first
                 * sign of one would only burn the retry budget on a
                 * transient glitch. */
                while (t < STM32_BARE_RNG_BYTE_TIMEOUT) {
                    sr = WC_RNG_SR;
                    if ((sr & (RNG_SR_DRDY | RNG_SR_SECS)) != 0U) {
                        break;
                    }
                    if ((sr & RNG_SR_CECS) != 0U) {
                        clkErr = 1;
                    }
                    t++;
                }

                /* Happy path: data ready and no seed error. */
                if ((sr & RNG_SR_DRDY) != 0U && (sr & RNG_SR_SECS) == 0U) {
                    output[i] = WC_RNG_DR;
                    if (clkErr || (sr & RNG_SR_CECS) != 0U) {
                        /* Acknowledge the clock error (clears CEIS; see
                         * the SR write note in the recovery below). */
                        WC_RNG_SR = 0;
                    }
                    break;
                }

                /* Seed error, or no data within the poll budget (which
                 * includes a clock error that outlasted it). Recover. */
                if (++retries > STM32_BARE_RNG_MAX_RETRIES) {
#ifdef WC_STM32_RNG_DIAG
                    printf("[RNG] retry max byte=%lu sr=%08lx CR=%08lx\n",
                           (unsigned long)i,
                           (unsigned long)sr,
                           (unsigned long)WC_RNG_CR);
#endif
                    wolfSSL_CryptHwMutexUnLock();
                    return RNG_FAILURE_E;
                }
#ifdef WC_STM32_RNG_DIAG
                printf("[RNG] retry byte=%lu retries=%lu sr=%08lx\n",
                       (unsigned long)i,
                       (unsigned long)retries,
                       (unsigned long)sr);
#endif

                /* Recovery sequence (per STM32 RM RNG chapter):
                 *   1. Clear SEIS / CEIS interrupt status by writing 0
                 *      to those bits. All other SR bits are read-only
                 *      status indicators (DRDY / BUSY / SECS / CECS);
                 *      writing 0 to them has no effect per the RM, so
                 *      a plain 0 write is safe and avoids the
                 *      read-modify-write hitting any reserved bits the
                 *      IP revision may add later.
                 *   2. Toggle RNGEN off then on to drop any stale
                 *      LFSR state that may be tainted by the error.
                 *   3. Discard four DR reads to flush the pipeline
                 *      (only meaningful when DRDY is set; otherwise
                 *      the reads are harmless and bounded). The 'guard'
                 *      counter bounds the loop independently of 't' so a
                 *      marginal kernel clock (DRDY stays 0, no error
                 *      latched) cannot spin forever -- it falls through
                 *      to the outer retry/backoff instead of hanging.
                 * On RNG IPs with CR.CONDRST (C5, U5, H5, ...) a seed error
                 * that is still current (SECS set) is not cleared by an
                 * RNGEN toggle: as in the ST HAL RNG_RecoverSeedError(),
                 * pulse CONDRST, wait for it to clear, clear SEIS and wait
                 * for SECS to drop. */
                WC_RNG_SR = 0;
            #ifdef RNG_CR_CONDRST
                if ((WC_RNG_SR & RNG_SR_SECS) != 0U) {
                    WC_RNG_CR |= RNG_CR_CONDRST;
                    WC_RNG_CR &= ~RNG_CR_CONDRST;
                    t = 0;
                    while ((WC_RNG_CR & RNG_CR_CONDRST) != 0U &&
                           t < STM32_BARE_RNG_BYTE_TIMEOUT) {
                        t++;
                    }
                    WC_RNG_SR = 0;
                    t = 0;
                    while ((WC_RNG_SR & RNG_SR_SECS) != 0U &&
                           t < STM32_BARE_RNG_BYTE_TIMEOUT) {
                        t++;
                    }
                }
                else
            #endif
                {
                    WC_RNG_CR = WC_RNG_CR_RMW & ~RNG_CR_RNGEN;
                    WC_RNG_CR = WC_RNG_CR_RMW | RNG_CR_RNGEN;
                }
                t = 0;
                guard = 0;
                while (t < 4U && guard < STM32_BARE_RNG_BYTE_TIMEOUT) {
                    guard++;
                    if ((WC_RNG_SR & RNG_SR_DRDY) != 0U) {
                        (void)WC_RNG_DR;
                        t++;
                    }
                    else if ((WC_RNG_SR & RNG_SR_SECS) != 0U) {
                        /* Seed error during recovery -- bail and let
                         * the outer retry handle it. A clock error is
                         * ridden out within 'guard', as above. */
                        break;
                    }
                }
            }
        }

        wolfSSL_CryptHwMutexUnLock();

        return 0;
    }

    #else

    /* Generate a RNG seed using the STM32 Standard Peripheral Library.
     *
     * Every wait is bounded, so a failing RNG returns RNG_FAILURE_E instead
     * of hanging with the crypto hardware mutex held. Errors are handled as
     * the F2/F4 reference manuals (RM0033 / RM0090, RNG "Error management")
     * describe:
     *  - Seed error (SECS): generation stops while SECS is set and any word
     *    in RNG_DR must not be used. Clear SEIS, then disable and re-enable
     *    the RNG to restart it.
     *  - Clock error (CECS): the RNG kernel clock is too slow. Data already
     *    generated stays valid and DRDY returns once the clock recovers, so
     *    a clock error is waited out within the poll budget; one that
     *    outlasts it fails straight away, as a restart cannot cure it.
     * A byte still not ready after STM32_BARE_RNG_BYTE_TIMEOUT polls, or a
     * seed error, restarts the RNG. The first word after the RNG is enabled
     * or restarted is discarded. After STM32_BARE_RNG_MAX_RETRIES restarts
     * for one byte the function gives up. */
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        int ret;
        word32 i;
        word32 t;
        word32 retries;
        int discard;
        (void)os;

        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0) {
            return ret;
        }

        /* enable RNG clock source */
        RCC_AHB2PeriphClockCmd(RCC_AHB2Periph_RNG, ENABLE);

        /* reset RNG */
        RNG_DeInit();

        /* enable RNG peripheral */
        RNG_Cmd(ENABLE);

        /* An error already showing here is handled by the loop below like
         * one raised later, so it is not checked separately. */
        for (i = 0; i < sz; i++) {
            retries = 0;
            /* the first word after RNG_Cmd(ENABLE) above is not used */
            discard = (i == 0);
            t = 0;
            for (;;) {
                if (RNG_GetFlagStatus(RNG_FLAG_SECS) == RESET) {
                    if (RNG_GetFlagStatus(RNG_FLAG_DRDY) != RESET) {
                        if (!discard) {
                            break;
                        }
                        /* first word after enabling or restarting the RNG */
                        (void)RNG_GetRandomNumber();
                        discard = 0;
                        t = 0;
                        continue;
                    }
                    /* No data yet (this is also where a clock error is
                     * ridden out). */
                    if (++t < STM32_BARE_RNG_BYTE_TIMEOUT) {
                        continue;
                    }
                    /* A clock error that outlasted the whole poll budget
                     * will not be cured by restarting the RNG. */
                    if (RNG_GetFlagStatus(RNG_FLAG_CECS) != RESET) {
                        retries = STM32_BARE_RNG_MAX_RETRIES;
                    }
                }

                /* Seed error, or no data within the poll budget: restart
                 * the RNG. */
                if (++retries > STM32_BARE_RNG_MAX_RETRIES) {
                    wolfSSL_CryptHwMutexUnLock();
                    return RNG_FAILURE_E;
                }
                /* one flag per call: StdPeriph asserts a single flag */
                RNG_ClearFlag(RNG_FLAG_SECS);
                RNG_ClearFlag(RNG_FLAG_CECS);
                RNG_Cmd(DISABLE);
                RNG_Cmd(ENABLE);
                discard = 1;
                t = 0;
            }

            /* get value */
            output[i] = RNG_GetRandomNumber();
        }

        wolfSSL_CryptHwMutexUnLock();

        return 0;
    }
    #endif /* WOLFSSL_STM32_CUBEMX */

#elif defined(WOLFSSL_TIRTOS)
    #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
    #   error "WOLFSSL_TIRTOS clock-seeded rand is weak: provide a real entropy source; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
    #endif
    #warning "potential for not enough entropy, currently being used for testing"
    #include <xdc/runtime/Timestamp.h>
    #include <stdlib.h>
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        int i;
        srand(xdc_runtime_Timestamp_get32());

        for (i = 0; i < sz; i++ ) {
            output[i] = rand() % 256;
            if ((i % 8) == 7) {
                srand(xdc_runtime_Timestamp_get32());
            }
        }

        return 0;
    }

#elif defined(WOLFSSL_OPTEE)

    /* Seeds the DRBG rather than replacing it; a build wanting the TEE RNG
     * directly can still set CUSTOM_RAND_GENERATE_BLOCK. */
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        (void)os;

        TEE_GenerateRandom(output, (size_t)sz);

        return 0;
    }

#elif defined(WOLFSSL_PB)

    #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
        #error "WOLFSSL_PB UTL_Rand is not a verified entropy source: provide CUSTOM_RAND_GENERATE_SEED or CUSTOM_RAND_GENERATE_BLOCK; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
    #endif

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        word32 i;
        for (i = 0; i < sz; i++)
            output[i] = UTL_Rand();

        (void)os;

        return 0;
    }

#elif defined(WOLFSSL_NUCLEUS)
    #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
    #   error "WOLFSSL_NUCLEUS clock-seeded rand is weak: provide a real entropy source; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
    #endif
#include "nucleus.h"
#include "kernel/plus_common.h"

#warning "potential for not enough entropy, currently being used for testing"
int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
{
    int i;
    srand(NU_Get_Time_Stamp());

    for (i = 0; i < sz; i++ ) {
        output[i] = rand() % 256;
        if ((i % 8) == 7) {
            srand(NU_Get_Time_Stamp());
        }
    }

    return 0;
}
#elif defined(WOLFSSL_DEOS) && !defined(CUSTOM_RAND_GENERATE)
    #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
    #   error "WOLFSSL_DEOS clock-seeded rand_r is weak: provide a real entropy source; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
    #endif
    #include "stdlib.h"

    #warning "potential for not enough entropy, currently being used for testing Deos"
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        int i;
        int seed = XTIME(0);
        (void)os;

        for (i = 0; i < sz; i++ ) {
            output[i] = rand_r(&seed) % 256;
            if ((i % 8) == 7) {
                seed = XTIME(0);
                rand_r(&seed);
            }
        }

        return 0;
    }
#elif defined(MICRIUM) && !defined(CUSTOM_RAND_GENERATE_BLOCK)
    #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
        #error "MICRIUM Math_Rand is not an entropy source: provide CUSTOM_RAND_GENERATE_SEED or CUSTOM_RAND_GENERATE_BLOCK; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
    #endif
    #if !defined(_MSC_VER) && !defined(__TASKING__)
        #warning "MICRIUM: seeding the DRBG from Math_Rand(), not an entropy source. Define CUSTOM_RAND_GENERATE_SEED to a hardware RNG."
    #else
        #pragma message("Warning: MICRIUM: seeding the DRBG from Math_Rand(), not an entropy source. Define CUSTOM_RAND_GENERATE_SEED to a hardware RNG.")
    #endif
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        word32 i = 0;
        word32 len;
        RAND_NBR rnd;

        (void)os;

        if (output == NULL)
            return BAD_FUNC_ARG;

        while (i < sz) {
            rnd = Math_Rand();
            len = sz - i;
            if (len > (word32)sizeof(rnd))
                len = (word32)sizeof(rnd);
            XMEMCPY(&output[i], &rnd, len);
            i += len;
        }

        return 0;
    }
#elif defined(WOLFSSL_VXWORKS)
    #ifdef WOLFSSL_VXWORKS_6_x
        #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
        #   error "WOLFSSL_VXWORKS 6.x tick-seeded rand_r is weak: provide a real entropy source; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
        #endif
        #include "stdlib.h"
        #warning "potential for not enough entropy, currently being used for testing"
        int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
        {
            int i;
            unsigned int seed = (unsigned int)XTIME(0);
            (void)os;

            for (i = 0; i < sz; i++ ) {
                output[i] = rand_r(&seed) % 256;
                if ((i % 8) == 7) {
                    seed = (unsigned int)XTIME(0);
                    rand_r(&seed);
                }
            }

            return 0;
        }
    #else
        #include <randomNumGen.h>
        #include <tickLib.h>

        int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz) {
            STATUS                status   = ERROR;
            RANDOM_NUM_GEN_STATUS r_status = RANDOM_NUM_GEN_ERROR;
            _Vx_ticks_t           seed = 0;

            #ifdef VXWORKS_SIM
                #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
                    #error "VXWORKS_SIM timestamp seed is weak: provide a real entropy source; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
                #endif
                /* cannot generate true entropy with VxWorks simulator */
                #warning "not enough entropy, simulator for testing only"
                int i = 0;

                for (i = 0; i < 1000; i++) {
                    randomAddTimeStamp();
                }
            #endif

            /*
              wolfSSL can request 52 Bytes of random bytes. We need to add
              buffer to the entropy pool to ensure we can get more than 32 Bytes.
              Because VxWorks has entropy limits (ENTROPY_MIN and ENTROPY_MAX)
              defined as 256 and 1024 bits, see randomSWNumGenLib.c.

              randStatus() can return the following status:
              RANDOM_NUM_GEN_NO_ENTROPY when entropy is 0
              RANDOM_NUM_GEN_ERROR, entropy is not initialized
              RANDOM_NUM_GEN_NOT_ENOUGH_ENTROPY if entropy < 32 Bytes
              RANDOM_NUM_GEN_ENOUGH_ENTROPY if entropy is between 32 and 128 Bytes
              RANDOM_NUM_GEN_MAX_ENTROPY if entropy is greater than 128 Bytes
            */

            do {
                seed = tickGet();
                status = randAdd(&seed, sizeof(_Vx_ticks_t), 2);
                if (status == OK)
                    r_status = randStatus();

            } while (r_status != RANDOM_NUM_GEN_MAX_ENTROPY &&
                     r_status != RANDOM_NUM_GEN_ERROR && status == OK);

            if (r_status == RANDOM_NUM_GEN_ERROR)
                return RNG_FAILURE_E;

            status = randBytes (output, sz);

            if (status == ERROR) {
                return RNG_FAILURE_E;
            }

            return 0;
        }
    #endif
#elif defined(WOLFSSL_NRF51) || defined(WOLFSSL_NRF5x)
    #include "app_error.h"
    #include "nrf_drv_rng.h"
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        int remaining = sz, pos = 0;
        word32 err_code;
        byte available;
        static byte initialized = 0;

        (void)os;

        /* Make sure RNG is running */
        if (!initialized) {
            err_code = nrf_drv_rng_init(NULL);
            if (err_code != NRF_SUCCESS && err_code != NRF_ERROR_INVALID_STATE
            #ifdef NRF_ERROR_MODULE_ALREADY_INITIALIZED
                && err_code != NRF_ERROR_MODULE_ALREADY_INITIALIZED
            #endif
            ) {
                return -1;
            }
            initialized = 1;
        }

        while (remaining > 0) {
            int length;
            available = 0;
            nrf_drv_rng_bytes_available(&available); /* void func */
            length = (remaining < available) ? remaining : available;
            if (length > 0) {
                err_code = nrf_drv_rng_rand(&output[pos], length);
                if (err_code != NRF_SUCCESS) {
                    break;
                }
                remaining -= length;
                pos += length;
            }
        }

        return (err_code == NRF_SUCCESS) ? 0 : -1;
    }

#elif defined(INTIME_RTOS)
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        uint32_t randval;
        word32 len;

        if (output == NULL) {
            return BUFFER_E;
        }

    #ifdef INTIMEVER
        /* If INTIMEVER exists then it is INTIME RTOS v6 or later */
        #define INTIME_RAND_FUNC arc4random
        len = 4;
    #else
        /* v5 and older */
        #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
        #   error "INTIME_RTOS v5 and older time-seeded rand is weak: provide a real entropy source; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
        #endif
        #define INTIME_RAND_FUNC rand
        srand(time(0));
        len = 2; /* don't use all 31 returned bits */
    #endif

        while (sz > 0) {
            if (sz < len)
                len = sz;
            randval = INTIME_RAND_FUNC();
            XMEMCPY(output, &randval, len);
            output += len;
            sz -= len;
        }
        (void)os;

        return 0;
    }

#elif defined(WOLFSSL_WICED)
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        int ret;
        (void)os;

        if (output == NULL || UINT16_MAX < sz) {
            return BUFFER_E;
        }

        if ((ret = wiced_crypto_get_random((void*) output, sz) )
                         != WICED_SUCCESS) {
            return ret;
        }

        return ret;
    }

#elif defined(WOLFSSL_NETBURNER)
    #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
        #error "NetBurner GetRandomByte is a pseudo-random seed: provide a real entropy source; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
    #endif
    #warning using NetBurner pseudo random GetRandomByte for seed
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        word32 i;
        (void)os;

        if (output == NULL) {
            return BUFFER_E;
        }

        for (i = 0; i < sz; i++) {
            output[i] = GetRandomByte();

            /* check if was a valid random number */
            if (!RandomValid())
                return RNG_FAILURE_E;
        }

        return 0;
    }
#elif defined(IDIRECT_DEV_RANDOM)

    extern int getRandom( int sz, unsigned char *output );

    int GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        int num_bytes_returned = 0;

        num_bytes_returned = getRandom( (int) sz, (unsigned char *) output );

        return 0;
    }

#elif defined(WOLFSSL_CAAM)

    #include <wolfssl/wolfcrypt/port/caam/wolfcaam.h>

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        unsigned int args[4] = {0};
        CAAM_BUFFER buf[1];
        int ret    = 0;
        int times  = 1000, i; /* 1000 is an arbitrary number chosen */
        word32 idx = 0;

        (void)os;

        if (output == NULL) {
            return BUFFER_E;
        }

        /* Check Waiting to make sure entropy is ready */
        for (i = 0; i < times; i++) {
            buf[0].BufferType = DataBuffer | LastBuffer;
            buf[0].TheAddress = (CAAM_ADDRESS)(output + idx);
            buf[0].Length     = ((sz - idx) < WC_CAAM_MAX_ENTROPY)?
                                sz - idx : WC_CAAM_MAX_ENTROPY;

            args[0] = buf[0].Length;
            ret = wc_caamAddAndWait(buf, 1, args, CAAM_ENTROPY);
            if (ret == 0) {
                idx += buf[0].Length;
                if (idx == sz)
                    break;
            }

            /* driver could be waiting for entropy */
            if (ret != WC_NO_ERR_TRACE(RAN_BLOCK_E) && ret != 0) {
                return ret;
            }
#ifndef WOLFSSL_IMXRT1170_CAAM
            usleep(100);
#endif
        }

        if (i == times && ret != 0) {
             return RNG_FAILURE_E;
        }
        else { /* Success case */
            ret = 0;
        }

        return ret;
    }

#elif defined(ARDUINO)

    #if !defined(ARDUINO_SAM_DUE) && \
        !defined(WOLFSSL_ACCEPT_WEAK_ENTROPY)
        #error "Arduino random() is not an entropy source: define CUSTOM_RAND_GENERATE_SEED for a hardware RNG; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
    #endif

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        int ret = 0;
        word32 rand;
        while (sz > 0) {
            word32 len = sizeof(rand);
            if (sz < len)
                len = sz;
        /* Get an Arduino framework random number */
        #if defined(ARDUINO_SAMD_NANO_33_IOT) || \
            defined(ARDUINO_ARCH_RP2040)
            /* Known, tested boards working with random() */
            rand = random();
        #elif defined(ARDUINO_SAM_DUE)
            /* See: https://github.com/avrxml/asf/tree/master/sam/utils/cmsis/sam3x/include */
            #if defined(__SAM3A4C__)
                #ifndef TRNG
                    #define TRNG 0x400BC000U
                #endif
            #elif defined(__SAM3A8C__)
                #ifndef TRNG
                    #define TRNG 0x400BC000U
                #endif
            #elif defined(__SAM3X4C__)
                #ifndef TRNG
                    #define TRNG 0x400BC000U
                #endif
            #elif defined(__SAM3X4E__)
                #ifndef TRNG
                    #define TRNG 0x400BC000U
                #endif
            #elif defined(__SAM3X8C__)
                #ifndef TRNG
                    #define TRNG 0x400BC000U
                #endif
            #elif defined(__SAM3X8E__)
                /* This is the Arduino Due */
                #ifndef TRNG
                    #define TRNG 0x400BC000U
                #endif
            #elif  defined(__SAM3A8H__)
                #ifndef TRNG
                    #define TRNG 0x400BC000U
                #endif
            #else
                #ifndef TRNG
                    #error "Unknown TRNG for this device"
                #endif
            #endif

            rand = trng_read_output_data(TRNG);
        #elif defined(__STM32__)
            /* TODO: confirm this is proper random number on Arduino STM32 */
            #warning "Not yet tested on STM32 targets"
            rand = random();
        #else
            /* TODO: Pull requests appreciated for new targets.
             * Do *all* other Arduino boards support random()?
             * Probably not 100%, but most will likely work: */
            rand = random();
        #endif

            XMEMCPY(output, &rand, len);
            output += len;
            sz -= len;
        }

        return ret;
    }

#elif defined(WOLFSSL_ESPIDF)

    /* Espressif */
    #if defined(WOLFSSL_ESP32) || defined(WOLFSSL_ESPWROOM32SE)

        /* Espressif ESP32 */
        #include <esp_system.h>
        #if defined(CONFIG_IDF_TARGET_ESP32S2) || \
            defined(CONFIG_IDF_TARGET_ESP32S3)
            #include <esp_random.h>
        #endif

        int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
        {
            word32 rand;
            while (sz > 0) {
                word32 len = sizeof(rand);
                if (sz < len)
                    len = sz;
                /* Get one random 32-bit word from hw RNG */
                rand = esp_random( );
                XMEMCPY(output, &rand, len);
                output += len;
                sz -= len;
            }

            return 0;
        }

    #elif defined(WOLFSSL_ESP8266)

        /* Espressif ESP8266 */
        #include <esp_system.h>

        int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
        {
    #if defined(DEBUG_WOLFSSL)
            WOLFSSL_ENTER("ESP8266 Random");
    #endif
            word32 rand;
            while (sz > 0) {
                word32 len = sizeof(rand);
                if (sz < len)
                    len = sz;
                /* Get one random 32-bit word from hw RNG */
                rand = esp_random( );
                XMEMCPY(output, &rand, len);
                output += len;
                sz -= len;
            }

            return 0;
        }
    #endif /* end WOLFSSL_ESPIDF */

#elif defined(WOLFSSL_LINUXKM)

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        (void)os;
        int ret = WC_NO_ERR_TRACE(RNG_FAILURE_E);

    #ifdef HAVE_ENTROPY_MEMUSE
        if (! WC_CAN_LONG_LOOP()) {
            /* The configured primary source cannot run in this context.
             * Defer -- BUSY_E is unconditionally retryable from a context
             * that can -- rather than fall through to a backup source: the
             * fall-through below is for a primary that ran and failed, not
             * for one that was never tried, and substituting RDSEED for an
             * untried wolfEntropy is a provenance change the caller did not
             * ask for (and, under FIPS, a non-validated source). */
            return BUSY_E;
        }
        ret = wc_Entropy_Get(MAX_ENTROPY_BITS, output, sz);
        if (ret == 0)
            return 0;
        #ifdef ENTROPY_MEMUSE_FORCE_FAILURE
        return ret;
        #endif
    #endif

    #if defined(HAVE_INTEL_RDSEED) || defined(HAVE_AMD_RDSEED)
        if (IS_INTEL_RDSEED(intel_flags)) {
            ret = wc_GenerateSeed_IntelRD(NULL, output, sz);
            if (ret == 0)
                return 0;
            #ifdef FORCE_FAILURE_RDSEED
            return ret;
            #endif
        }
    #ifdef FORCE_FAILURE_RDSEED
        else {
            /* Don't fall back to get_random_bytes() */
            return MISSING_RNG_E;
        }
    #endif
    #endif /* HAVE_INTEL_RDSEED || HAVE_AMD_RDSEED */

    #if defined(LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT) || \
        defined(HAVE_FIPS)
        #if !defined(HAVE_ENTROPY_MEMUSE) && \
            !defined(HAVE_INTEL_RDSEED) && \
            !defined(HAVE_AMD_RDSEED)
            #error HAVE_FIPS and LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT require an intrinsic entropy source.
        #else
            return ret;
        #endif
    #else
        (void)ret;

        get_random_bytes(output, sz);
        return 0;
    #endif
    }

#elif defined(WOLFSSL_BSDKM)
    #include <sys/random.h>
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        (void)os;
        int ret = WC_NO_ERR_TRACE(RNG_FAILURE_E);

    #ifdef HAVE_ENTROPY_MEMUSE
        ret = wc_Entropy_Get(MAX_ENTROPY_BITS, output, sz);
        if (ret == 0) {
            return 0;
        }
        #ifdef ENTROPY_MEMUSE_FORCE_FAILURE
        /* Don't fallback to /dev/urandom. */
        return ret;
        #endif
    #endif

    #if defined(HAVE_INTEL_RDSEED) || defined(HAVE_AMD_RDSEED)
        if (IS_INTEL_RDSEED(intel_flags)) {
            ret = wc_GenerateSeed_IntelRD(NULL, output, sz);
        #ifndef FORCE_FAILURE_RDSEED
            if (ret == 0)
        #endif
            {
                return ret;
            }
        }
    #ifdef FORCE_FAILURE_RDSEED
        else {
            /* Don't fall back to arc4random_buf() */
            return MISSING_RNG_E;
        }
    #endif
    #endif /* HAVE_INTEL_RDSEED || HAVE_AMD_RDSEED */

        (void)ret;

        arc4random_buf(output, sz);
        return 0;
    }
#elif defined(WOLFSSL_RENESAS_TSIP)

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        (void)os;
        return wc_tsip_GenerateRandBlock(output, sz);
    }


#elif defined(WOLFSSL_SCE) && !defined(WOLFSSL_SCE_NO_TRNG)
    #include "hal_data.h"

    #ifndef WOLFSSL_SCE_TRNG_HANDLE
        #define WOLFSSL_SCE_TRNG_HANDLE g_sce_trng
    #endif

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        word32 ret;
        word32 blocks;
        word32 len = sz;

        ret = WOLFSSL_SCE_TRNG_HANDLE.p_api->open(WOLFSSL_SCE_TRNG_HANDLE.p_ctrl,
                                                  WOLFSSL_SCE_TRNG_HANDLE.p_cfg);
        if (ret != SSP_SUCCESS && ret != SSP_ERR_CRYPTO_ALREADY_OPEN) {
            /* error opening TRNG driver */
            return -1;
        }

        blocks = sz / sizeof(word32);
        if (blocks > 0) {
            ret = WOLFSSL_SCE_TRNG_HANDLE.p_api->read(WOLFSSL_SCE_TRNG_HANDLE.p_ctrl,
                                                       (word32*)output, blocks);
            if (ret != SSP_SUCCESS) {
                return -1;
            }
        }

        len = len - (blocks * sizeof(word32));
        if (len > 0) {
            word32 tmp;

            if (len > sizeof(word32)) {
                return -1;
            }
            ret = WOLFSSL_SCE_TRNG_HANDLE.p_api->read(WOLFSSL_SCE_TRNG_HANDLE.p_ctrl,
                                                      (word32*)&tmp, 1);
            if (ret != SSP_SUCCESS) {
                return -1;
            }
            XMEMCPY(output + (blocks * sizeof(word32)), (byte*)&tmp, len);
        }

        ret = WOLFSSL_SCE_TRNG_HANDLE.p_api->close(WOLFSSL_SCE_TRNG_HANDLE.p_ctrl);
        if (ret != SSP_SUCCESS) {
            /* error opening TRNG driver */
            return -1;
        }
        return 0;
    }
#elif defined(__MICROBLAZE__)
    #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
        #error "MicroBlaze clock-seeded rand is weak: provide CUSTOM_RAND_GENERATE_SEED or CUSTOM_RAND_GENERATE_BLOCK; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
    #endif
    #warning weak source of entropy
    #define LPD_SCNTR_BASE_ADDRESS 0xFF250000

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        word32* cnt;
        word32 i;

        /* using current time with srand */
        cnt = (word32*)LPD_SCNTR_BASE_ADDRESS;
        srand(*cnt | *(cnt+1));

        for (i = 0; i < sz; i++)
            output[i] = rand();

        (void)os;
        return 0;
    }

#elif defined(WOLFSSL_ZEPHYR)

    #ifdef __has_include
        #if __has_include(<zephyr/version.h>)
            #include <zephyr/version.h>
        #else
            #include <version.h>
        #endif
    #else
        #include <version.h>
    #endif

    #include <sys/types.h>

    #if KERNEL_VERSION_NUMBER >= 0x30500
        #include <zephyr/random/random.h>
    #else
        #if KERNEL_VERSION_NUMBER >= 0x30100
            #include <zephyr/random/rand32.h>
        #else
            #include <random/rand32.h>
        #endif
    #endif

    #if KERNEL_VERSION_NUMBER >= 0x40300
        #include <time.h>
    #elif KERNEL_VERSION_NUMBER >= 0x30100
        #include <zephyr/posix/time.h>
    #else
        #include <posix/time.h>
    #endif

    #if KERNEL_VERSION_NUMBER >= 0x30100
        #include <zephyr/devicetree.h>
    #else
        #include <devicetree.h>
    #endif

    #if defined(CONFIG_ENTROPY_HAS_DRIVER) && DT_HAS_CHOSEN(zephyr_entropy)
        #if KERNEL_VERSION_NUMBER >= 0x30100
            #include <zephyr/device.h>
            #include <zephyr/drivers/entropy.h>
        #else
            #include <device.h>
            #include <drivers/entropy.h>
        #endif
    #endif

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
    /* Seed the DRBG straight from the hardware entropy driver when the platform
     * exposes one (a zephyr,entropy chosen node), so wolfCrypt gets
     * cryptographic-quality seed material instead of the general-purpose
     * sys_rand_get(). A dead source returns an error, which makes wc_InitRng()
     * fail (RNG_FAILURE_E) rather than yield weak output. Boards that set
     * CONFIG_ENTROPY_HAS_DRIVER without a chosen entropy node are a
     * misconfiguration and fail the build; boards with no entropy driver
     * need WOLFSSL_ACCEPT_WEAK_ENTROPY to use the sys_rand_get() fallback. */
    #if defined(CONFIG_ENTROPY_HAS_DRIVER) && DT_HAS_CHOSEN(zephyr_entropy)
        const struct device *dev = DEVICE_DT_GET(DT_CHOSEN(zephyr_entropy));
        word32 off = 0;
        word32 rem;
        uint16_t chunk;

        (void)os;
        if (!device_is_ready(dev)) {
            return RNG_FAILURE_E;
        }
        /* entropy_get_entropy() takes a uint16_t length; chunk the request so
         * any word32 seed size is honored without silent truncation. */
        while (off < sz) {
            rem = sz - off;
            chunk = (rem > 0xFFFFU) ? (uint16_t)0xFFFFU : (uint16_t)rem;
            if (entropy_get_entropy(dev, (uint8_t *)output + off, chunk) != 0) {
                return RNG_FAILURE_E;
            }
            off += chunk;
        }
        return 0;
    #else
        #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
            #error "Zephyr has no chosen entropy device: provide a real seed source; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY to permit sys_rand_get()"
        #endif
        (void)os;
        sys_rand_get(output, sz);
        return 0;
    #endif
    }

#elif defined(WOLFSSL_TELIT_M2MB)

    #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
    #   error "WOLFSSL_TELIT_M2MB RTC-seeded rand is weak: provide a real entropy source; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
    #endif
        #include "stdlib.h"
        static long get_timestamp(void) {
            long myTime = 0;
            INT32 fd = m2mb_rtc_open("/dev/rtc0", 0);
            if (fd >= 0) {
                M2MB_RTC_TIMEVAL_T timeval;
                m2mb_rtc_ioctl(fd, M2MB_RTC_IOCTL_GET_TIMEVAL, &timeval);
                myTime = timeval.msec;
                m2mb_rtc_close(fd);
            }
            return myTime;
        }
        int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
        {
            int i;
            srand(get_timestamp());
            for (i = 0; i < sz; i++ ) {
                output[i] = rand() % 256;
                if ((i % 8) == 7) {
                    srand(get_timestamp());
                }
            }
            return 0;
        }
#elif defined(WOLFSSL_SE050) && !defined(WOLFSSL_SE050_NO_TRNG)
     #include <wolfssl/wolfcrypt/port/nxp/se050_port.h>

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz){
        (void)os;

        if (output == NULL) {
            return BUFFER_E;
        }
        return se050_get_random_number(sz, output);
    }

#elif defined(WOLFSSL_ELS_PKC)
    #include <wolfssl/wolfcrypt/port/nxp/els_pkc_port.h>

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        (void)os;

        return wc_ElsPkc_GenerateSeed(output, sz);
    }

#elif defined(WOLFSSL_NXP_RNG_1)
    #include "fsl_rng.h"

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz) {
        (void)os;

        if (output == NULL) {
            return BUFFER_E;
        }

        if (RNG_GetRandomData(RNG, output, sz) != kStatus_Success)
            return RNG_FAILURE_E;

        return 0;
    }

#elif defined(WOLFSSL_NUVOTON_TRNG)
    /* Nuvoton NuMicro M2354 TRNG, reached through the port's hardware layer so
     * that a TrustZone build gets it through the same veneer as everything
     * else. See wolfcrypt/src/port/nuvoton/nuvoton_hw.c.
     *
     * This arm is needed even though the port is a crypto callback device: a
     * WC_RNG created with INVALID_DEVID never reaches the callback, and this
     * part has no /dev/random to fall back on. */
    #include "wolfcrypt/src/port/nuvoton/nuvoton_hw.h"

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        int ret;

        (void)os;

        if (output == NULL || sz == 0) {
            return BAD_FUNC_ARG;
        }

        /* This is the path a WC_RNG built with INVALID_DEVID takes, so the
         * crypto callback device may never have been registered and the CRPT
         * clocks and the TRNG may still be down. Bring them up for the call
         * and drop the reference afterwards; the init is reference counted, so
         * an application that did register keeps its own. */
        ret = wc_nuvoton_hw_init();
        if (ret != 0) {
            return ret;
        }

        ret = wc_nuvoton_hw_trng(output, sz);

        wc_nuvoton_hw_cleanup();

        return ret;
    }

#elif defined(WOLFSSL_VA416X0_TRNG)
    /* Vorago VA416x0 hardware TRNG (an Arm CryptoCell-style entropy block).
     * Used to seed the SP800-90A Hash-DRBG (keep HAVE_HASHDRBG enabled); the
     * TRNG yields only ~1.25 kb/s of entropy, so the DRBG expands it.
     *
     * Build: define WOLFSSL_VA416X0_TRNG, and have the VA416xx SDK header
     * "va416xx.h" on the include path (provides VOR_SYSCONFIG / VOR_TRNG and
     * the register field macros). There is no SDK HAL driver for the TRNG, so
     * it is accessed at the register level below. The tuning macros
     * WOLFSSL_VA416X0_TRNG_SAMPLE_CNT, WOLFSSL_VA416X0_TRNG_MAX_RETRY and
     * WOLFSSL_VA416X0_TRNG_TIMEOUT have overridable defaults defined below.
     *
     * Note: the TRNG PERIPHERAL_RESET bit is active low and must be released
     * or every TRNG register write is silently ignored. */
    #include "va416xx.h"

    /* Ring-oscillator sample count (must be non-zero). May need tuning on
     * hardware: too low results in repeated autocorrelation/CRNGT errors. */
    #ifndef WOLFSSL_VA416X0_TRNG_SAMPLE_CNT
        #define WOLFSSL_VA416X0_TRNG_SAMPLE_CNT 1000
    #endif
    #ifndef WOLFSSL_VA416X0_TRNG_MAX_RETRY
        #define WOLFSSL_VA416X0_TRNG_MAX_RETRY 10
    #endif
    /* Max poll iterations waiting for one 192-bit entropy block before
     * giving up (guards against a non-responsive TRNG). */
    #ifndef WOLFSSL_VA416X0_TRNG_TIMEOUT
        #define WOLFSSL_VA416X0_TRNG_TIMEOUT 1000000
    #endif
    #if WOLFSSL_VA416X0_TRNG_SAMPLE_CNT == 0
        #error "WOLFSSL_VA416X0_TRNG_SAMPLE_CNT must be non-zero"
    #endif
    #if WOLFSSL_VA416X0_TRNG_TIMEOUT == 0
        #error "WOLFSSL_VA416X0_TRNG_TIMEOUT must be non-zero"
    #endif

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        word32 i;
        word32 reg;
        word32 chunk;
        word32 timeout;
        word32 entropy[6]; /* 192-bit entropy holding register */
        int retry;
        int ret;

        (void)os;

        if (output == NULL) {
            return BUFFER_E;
        }

        /* serialize access to the shared TRNG hardware */
        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0) {
            return ret;
        }

        /* enable the TRNG peripheral clock and release it from reset (the
         * reset bit is active low: 0 = held in reset, 1 = released) */
        VOR_SYSCONFIG->PERIPHERAL_CLK_ENABLE |=
            SYSCONFIG_PERIPHERAL_CLK_ENABLE_TRNG_Msk;
        VOR_SYSCONFIG->PERIPHERAL_RESET |=
            SYSCONFIG_PERIPHERAL_RESET_TRNG_Msk;

        /* mask all interrupts (poll instead) and clear any stale status */
        VOR_TRNG->IMR = TRNG_IMR_EHR_VALID_INT_MASK_Msk |
                        TRNG_IMR_AUTOCORR_ERR_INT_MASK_Msk |
                        TRNG_IMR_CRNGT_ERR_INT_MASK_Msk |
                        TRNG_IMR_VN_ERR_INT_MASK_Msk;
        VOR_TRNG->ICR = TRNG_ICR_EHR_VALID_Msk | TRNG_ICR_AUTOCORR_ERR_Msk |
                        TRNG_ICR_CRNGT_ERR_Msk | TRNG_ICR_VN_ERR_Msk;

        /* CONFIG = 0 sets RND_SRC_SEL = 0, which selects the ring-oscillator
         * entropy source (per the VA416x0 reference manual) and clears the
         * rest of the register; set the sample rate and keep the health tests
         * enabled (no DEBUG_CONTROL bypass) */
        VOR_TRNG->CONFIG = 0;
        VOR_TRNG->SAMPLE_CNT1 = WOLFSSL_VA416X0_TRNG_SAMPLE_CNT;
        VOR_TRNG->DEBUG_CONTROL = 0;

        for (i = 0; i < sz; ) {
            retry = 0;
            timeout = WOLFSSL_VA416X0_TRNG_TIMEOUT;

            /* start entropy collection */
            VOR_TRNG->RND_SOURCE_ENABLE =
                TRNG_RND_SOURCE_ENABLE_RND_SRC_EN_Msk;

            for (;;) {
                reg = VOR_TRNG->ISR;
                if ((reg & (TRNG_ISR_AUTOCORR_ERR_Msk |
                            TRNG_ISR_CRNGT_ERR_Msk |
                            TRNG_ISR_VN_ERR_Msk)) != 0) {
                    /* health-test failure: stop, then clear the error flags
                     * and any latched EHR_VALID so a stale/invalid block is
                     * not consumed on the next iteration, then re-collect */
                    VOR_TRNG->RND_SOURCE_ENABLE = 0;
                    VOR_TRNG->ICR = TRNG_ICR_EHR_VALID_Msk |
                                    TRNG_ICR_AUTOCORR_ERR_Msk |
                                    TRNG_ICR_CRNGT_ERR_Msk |
                                    TRNG_ICR_VN_ERR_Msk;
                    if (++retry > WOLFSSL_VA416X0_TRNG_MAX_RETRY) {
                        ForceZero(entropy, sizeof(entropy));
                        wolfSSL_CryptHwMutexUnLock();
                        return RNG_FAILURE_E;
                    }
                    timeout = WOLFSSL_VA416X0_TRNG_TIMEOUT;
                    VOR_TRNG->RND_SOURCE_ENABLE =
                        TRNG_RND_SOURCE_ENABLE_RND_SRC_EN_Msk;
                    continue;
                }
                if ((VOR_TRNG->VALID & TRNG_VALID_EHR_VALID_Msk) != 0) {
                    break;
                }
                if (--timeout == 0) {
                    VOR_TRNG->RND_SOURCE_ENABLE = 0;
                    ForceZero(entropy, sizeof(entropy));
                    wolfSSL_CryptHwMutexUnLock();
                    return RNG_FAILURE_E;
                }
            }

            /* read 192 bits of entropy (6 x 32-bit words) */
            entropy[0] = VOR_TRNG->EHR_DATA0;
            entropy[1] = VOR_TRNG->EHR_DATA1;
            entropy[2] = VOR_TRNG->EHR_DATA2;
            entropy[3] = VOR_TRNG->EHR_DATA3;
            entropy[4] = VOR_TRNG->EHR_DATA4;
            entropy[5] = VOR_TRNG->EHR_DATA5;

            /* reading EHR_DATA clears EHR_VALID; stop the source and ack */
            VOR_TRNG->RND_SOURCE_ENABLE = 0;
            VOR_TRNG->ICR = TRNG_ICR_EHR_VALID_Msk;

            chunk = sz - i;
            if (chunk > sizeof(entropy)) {
                chunk = sizeof(entropy);
            }
            XMEMCPY(&output[i], (byte*)entropy, chunk);
            i += chunk;
        }

        ForceZero(entropy, sizeof(entropy)); /* scrub seed material from stack */
        wolfSSL_CryptHwMutexUnLock();
        return 0;
    }

#elif defined(WOLFSSL_C2000_ENTROPY)
    /* TI C2000 (C28x) oscillator-jitter entropy source.  The part has no
     * TRNG; the noise bit is the LSB of a Dual-Clock Comparator measurement,
     * oversampled past its measured min-entropy, health-tested per SP800-90B
     * 4.4 and SHA3-256 conditioned by the generic wc_NoiseSrc_* layer in
     * wolfcrypt/src/rng_noisesrc.c (outside the FIPS boundary) before feeding
     * the Hash-DRBG.
     *
     * Build: define WOLFSSL_C2000_ENTROPY (settings.h then turns on
     * WOLFSSL_NOISE_SRC and WOLFSSL_SHA3) and add wolfcrypt/src/rng_noisesrc.c
     * and wolfcrypt/src/port/ti/ti-c2000-entropy.c with the C2000Ware
     * driverlib headers on the include path.  Tuning macros, hardware
     * overrides and the characterization:
     * wolfssl/wolfcrypt/port/ti/ti-c2000-entropy.h and IDE/C2000/README.md.
     *
     * Blocking by design: ~26 ms per 32-octet chunk per source at the default
     * window, ~100 ms for a typical seed, ~420 ms for the one-time startup
     * test.  Fine at boot, not for a control loop. */
    #if !defined(HAVE_HASHDRBG)
        #error "WOLFSSL_C2000_ENTROPY expects HAVE_HASHDRBG to expand the seed"
    #endif

    #include <wolfssl/wolfcrypt/port/ti/ti-c2000-entropy.h>

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        (void)os;

        if (output == NULL) {
            return BUFFER_E;
        }

        return wc_c2000_GenerateSeed(output, sz);
    }

#elif defined(DOLPHIN_EMULATOR) || defined (WOLFSSL_NDS)

    #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
    #   error "DOLPHIN_EMULATOR/WOLFSSL_NDS time-seeded rand is weak: provide a real entropy source; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
    #endif
        int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
        {
            word32 i;
            (void)os;
            srand(time(NULL));
            for (i = 0; i < sz; i++)
                output[i] = (byte)rand();
            return 0;
        }
#elif defined(WOLFSSL_MAXQ108X) || defined(WOLFSSL_MAXQ1065)

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        (void)os;

        return maxq10xx_random(output, sz);
    }
#elif defined(MAX3266X_RNG)
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        int status;
        static int initDone = 0;
        (void)os;
        if (initDone == 0) {
            status = wolfSSL_HwRngMutexLock();
            if (status != 0) {
                return status;
            }
            if(MXC_TRNG_HealthTest() != 0) {
                #ifdef DEBUG_WOLFSSL
                WOLFSSL_MSG("TRNG HW Health Test Failed");
                #endif /* DEBUG_WOLFSSL */
                wolfSSL_HwRngMutexUnLock();
                return WC_HW_E;
            }
            wolfSSL_HwRngMutexUnLock();
            initDone = 1;
        }
        return wc_MXC_TRNG_Random(output, sz);
    }

#elif defined(CY_USING_HAL) && defined(COMPONENT_WOLFSSL)

    /* Infineon/Cypress HAL RNG implementation */
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        cyhal_trng_t obj;
        cy_rslt_t result;
        uint32_t val;
        word32 i = 0;

        (void)os;

        result = cyhal_trng_init(&obj);
        if (result != CY_RSLT_SUCCESS)
            return RNG_FAILURE_E;

        while (i < sz) {
            /* If not aligned or there is odd/remainder add single byte */
            if( (i + sizeof(word32)) > sz ||
                ((wc_ptr_t)&output[i] % sizeof(word32)) != 0
            ) {
                val = cyhal_trng_generate(&obj);
                output[i++] = (byte)val;
            }
            else {
                /* Use native 32 instruction */
                val = cyhal_trng_generate(&obj);
                *((uint32_t*)&output[i]) = val;
                i += sizeof(word32);
            }
        }
        cyhal_trng_free(&obj);
        return 0;
    }

#elif defined(PSOC6_CRYPTO_TRNG) && !defined(WOLFSSL_GENSEED_FORTEST)

    /* PSoC 6 TRNG, through the PDL without the Infineon HAL */
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        (void)os;
        return wc_Psoc6_GenerateSeed(output, sz);
    }

#elif defined(WOLFSSL_SAFERTOS) || defined(WOLFSSL_LEANPSK) || \
      defined(WOLFSSL_IAR_ARM)  || defined(WOLFSSL_MDK_ARM) || \
      defined(WOLFSSL_uITRON4)  || defined(WOLFSSL_uTKERNEL2) || \
      defined(WOLFSSL_LPC43xx)  || defined(NO_STM32_RNG) || \
      defined(MBED)             || defined(WOLFSSL_EMBOS) || \
      defined(WOLFSSL_GENSEED_FORTEST) || defined(WOLFSSL_CHIBIOS) || \
      defined(WOLFSSL_AZSPHERE)

    /* these platforms do not have a default random seed and
       you'll need to implement your own wc_GenerateSeed or define via
       CUSTOM_RAND_GENERATE_BLOCK */

    #define USE_TEST_GENSEED

#elif defined(NO_DEV_RANDOM)

    /* Allow bare-metal targets to use cryptoCb as seed provider */
    #if defined(WOLF_CRYPTO_CB)

    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        int ret = WC_NO_ERR_TRACE(WC_HW_E);

        #ifndef WOLF_CRYPTO_CB_FIND
        if (os->devId != INVALID_DEVID)
        #endif
        {
            ret = wc_CryptoCb_RandomSeed(os, output, sz);
            if (ret == WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
                ret = WC_HW_E;
            }
        }

        return ret;
    }

    #else /* defined(WOLF_CRYPTO_CB)*/

    #error "you need to write an os specific wc_GenerateSeed() here"

    /*
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        return 0;
    }
    */

   #endif  /* !defined(WOLF_CRYPTO_CB) */

#else

    /* may block */
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        int ret = 0;
    /* Same condition as the seed-device block below: with
     * ENTROPY_MEMUSE_FORCE_FAILURE the code that uses these is compiled out,
     * and declaring them anyway is an unused-variable error under -Werror. */
    #if defined(WC_RNG_SEED_DEVICE) && (!defined(HAVE_ENTROPY_MEMUSE) || \
        !defined(ENTROPY_MEMUSE_FORCE_FAILURE))
        byte*  devOut;
        word32 devSz;
        int    devFd;
        int    devLen;
    #endif

        /* Validate output before any entropy backend dereferences it: some
         * (e.g. glibc's vDSO getrandom()) fault on a NULL buffer rather than
         * returning an error. Mirrors wc_RNG_GenerateBlock's NULL check. */
        if (os == NULL || output == NULL) {
            return BAD_FUNC_ARG;
        }

    #ifdef WOLF_CRYPTO_CB
        #ifndef WOLF_CRYPTO_CB_FIND
        if (os->devId != INVALID_DEVID)
        #endif
        {
            ret = wc_CryptoCb_RandomSeed(os, output, sz);
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return ret;
            /* fall-through when unavailable */
            ret = 0; /* reset error code */
        }
    #endif

    #ifdef HAVE_ENTROPY_MEMUSE
        ret = wc_Entropy_Get(MAX_ENTROPY_BITS, output, sz);
        if (ret == 0) {
            /* success, we're done */
            return ret;
        }
    #ifdef ENTROPY_MEMUSE_FORCE_FAILURE
        /* Don't fall back to /dev/urandom. */
        return ret;
    #else
        /* Reset error and fall back to using /dev/urandom. */
        ret = 0;
    #endif
    #endif

    #if !defined(HAVE_ENTROPY_MEMUSE) || !defined(ENTROPY_MEMUSE_FORCE_FAILURE)

    #ifdef WC_RNG_SEED_DEVICE
        /* Nominated entropy source, usually a hardware RNG. Best effort: on
         * any failure fall through to the default sources below. Those refill
         * the whole request from the start, so bytes a partial read left in
         * output are overwritten rather than mixed in. */
        devOut = output;
        devSz  = sz;
        devFd  = wc_open_cloexec(WC_RNG_SEED_DEVICE, O_RDONLY);
        if (devFd != XBADFD) {
            while (devSz > 0) {
                errno = 0;
                devLen = (int)read(devFd, devOut, devSz);
                if (devLen < 0) {
                    if (errno == EINTR)
                        continue; /* interrupted, read again */
                    break;
                }
                if (devLen == 0)
                    break;        /* at EOF, will never fill the request */

                devSz  -= (word32)devLen;
                devOut += devLen;
            }
            close(devFd);
        }
        #if defined(DEBUG_WOLFSSL)
            if (devSz == 0)
                WOLFSSL_MSG("seeded from WC_RNG_SEED_DEVICE.");
            else
                WOLFSSL_MSG("WC_RNG_SEED_DEVICE unusable, using default.");
        #endif /* DEBUG_WOLFSSL */
        if (devSz == 0) {
            /* success, we're done */
            return 0;
        }
    #endif /* WC_RNG_SEED_DEVICE */

    #if defined(HAVE_INTEL_RDSEED) || defined(HAVE_AMD_RDSEED)
        if (IS_INTEL_RDSEED(intel_flags)) {
             ret = wc_GenerateSeed_IntelRD(NULL, output, sz);
             if (ret == 0) {
                 /* success, we're done */
                 return ret;
             }
        #ifdef FORCE_FAILURE_RDSEED
             /* Don't fall back to /dev/urandom. */
             return ret;
        #else
             /* Reset error and fall back to using /dev/urandom. */
             ret = 0;
        #endif
        }
    #ifdef FORCE_FAILURE_RDSEED
        else {
            /* Don't fall back to /dev/urandom */
            return MISSING_RNG_E;
        }
    #endif
    #endif /* HAVE_INTEL_RDSEED || HAVE_AMD_RDSEED */

    #if (!defined(HAVE_INTEL_RDSEED) && !defined(HAVE_AMD_RDSEED)) || \
        !defined(FORCE_FAILURE_RDSEED)

    #if defined(WOLFSSL_GETRANDOM) || defined(HAVE_GETRANDOM)
        {
            word32 grSz = sz;
            byte* grOutput = output;

            while (grSz) {
                ssize_t len;

                errno = 0;
                len = getrandom(grOutput, grSz, 0);
                if (len == -1) {
                    if (errno == EINTR) {
                        /* interrupted, call getrandom again */
                        continue;
                    }
                    else {
                        ret = READ_RAN_E;
                    }
                    break;
                }

                grSz     -= (word32)len;
                grOutput += len;
            }
            if (ret == 0)
                return ret;
        #ifdef FORCE_FAILURE_GETRANDOM
            /* don't fall back to /dev/urandom */
            return ret;
        #elif !defined(NO_FILESYSTEM)
            /* reset error and fall back to using /dev/urandom if filesystem
             * support is compiled in */
            ret = 0;
        #endif
        }
    #endif

#ifndef NO_FILESYSTEM
    #ifdef WOLFSSL_KEEP_RNG_SEED_FD_OPEN
        if (!os->seedFdOpen)
        {
            os->fd = XBADFD;
        #ifndef NO_DEV_URANDOM /* way to disable use of /dev/urandom */
            if (os->fd == XBADFD) {
                os->fd = wc_open_cloexec("/dev/urandom", O_RDONLY);
            #if defined(DEBUG_WOLFSSL)
                if (os->fd != XBADFD)
                    WOLFSSL_MSG("opened /dev/urandom.");
            #endif /* DEBUG_WOLFSSL */
            }
        #endif /* NO_DEV_URANDOM */
            if (os->fd == XBADFD) {
                /* may still have /dev/random */
                os->fd = wc_open_cloexec("/dev/random", O_RDONLY);
            #if defined(DEBUG_WOLFSSL)
                if (os->fd != XBADFD)
                    WOLFSSL_MSG("opened /dev/random.");
            #endif /* DEBUG_WOLFSSL */
                if (os->fd == XBADFD)
                    return OPEN_RAN_E;
                os->keepSeedFdOpen = 0;
                os->seedFdOpen = 1;
            }
            else {
                os->keepSeedFdOpen = 1;
                os->seedFdOpen = 1;
            }
        }
    #else /* WOLFSSL_KEEP_RNG_SEED_FD_OPEN */
        os->fd = XBADFD;
    #ifndef NO_DEV_URANDOM /* way to disable use of /dev/urandom */
        if (os->fd == XBADFD) {
            os->fd = wc_open_cloexec("/dev/urandom", O_RDONLY);
        #if defined(DEBUG_WOLFSSL)
            if (os->fd != XBADFD)
                WOLFSSL_MSG("opened /dev/urandom.");
        #endif /* DEBUG_WOLFSSL */
        }
    #endif /* !NO_DEV_URANDOM */
        if (os->fd == XBADFD) {
            /* may still have /dev/random */
            os->fd = wc_open_cloexec("/dev/random", O_RDONLY);
        #if defined(DEBUG_WOLFSSL)
            if (os->fd != XBADFD)
                WOLFSSL_MSG("opened /dev/random.");
        #endif /* DEBUG_WOLFSSL */
            if (os->fd == XBADFD)
                return OPEN_RAN_E;
        }
    #endif /* WOLFSSL_KEEP_RNG_SEED_FD_OPEN */
    #if defined(DEBUG_WOLFSSL)
        WOLFSSL_MSG("rnd read...");
    #endif /* DEBUG_WOLFSSL */
        while (sz) {
            int len = (int)read(os->fd, output, sz);
            /* EOF never fills the request, don't retry forever */
            if (len <= 0) {
                ret = READ_RAN_E;
                break;
            }

            sz     -= (word32)len;
            output += len;

            if (sz) {
    #if defined(BLOCKING) || defined(WC_RNG_BLOCKING)
                sleep(0);             /* context switch */
    #else
                ret = RAN_BLOCK_E;
                break;
    #endif /* BLOCKING || WC_RNG_BLOCKING */
            }
        }
    #ifdef WOLFSSL_KEEP_RNG_SEED_FD_OPEN
        if (!os->keepSeedFdOpen && os->seedFdOpen)
        {
            if (close(os->fd) != 0)
                WOLFSSL_MSG("seed fd close failed");
            os->fd = -1;
            os->seedFdOpen = 0;
        }
    #else
        if (close(os->fd) != 0)
            WOLFSSL_MSG("seed fd close failed");
    #endif /* WOLFSSL_KEEP_RNG_SEED_FD_OPEN */
#else /* NO_FILESYSTEM */
        (void)output;
        (void)sz;
        ret = NOT_COMPILED_IN;
#endif /* NO_FILESYSTEM */

        return ret;

    #endif /* (!HAVE_INTEL_RDSEED && !HAVE_AMD_RDSEED) || !FORCE_FAILURE_RDSEED */

    #endif /*!HAVE_ENTROPY_MEMUSE || !ENTROPY_MEMUSE_FORCE_FAILURE */

    }

#endif

#if defined(USE_TEST_GENSEED) && !defined(CUSTOM_RAND_GENERATE_BLOCK) && \
    !defined(CUSTOM_RAND_GENERATE) && \
    !defined(CUSTOM_RAND_GENERATE_SEED) && \
    !defined(CUSTOM_RAND_GENERATE_SEED_OS)
    #ifndef WOLFSSL_ACCEPT_WEAK_ENTROPY
    #   error "USE_TEST_GENSEED is deterministic: provide a real entropy source; test only: define WOLFSSL_ACCEPT_WEAK_ENTROPY"
    #endif
    #if !defined(_MSC_VER) && !defined(__TASKING__)
        #warning "write a real random seed!!!!, just for testing now"
    #else
        #pragma message("Warning: write a real random seed!!!!, just for testing now")
    #endif
    int wc_GenerateSeed(OS_Seed* os, byte* output, word32 sz)
    {
        word32 i;
        /* WC_OCTET, not (byte): the cast does not truncate where
         * CHAR_BIT != 8, so sz > 256 would emit values above 0xFF. */
        for (i = 0; i < sz; i++ )
            output[i] = WC_OCTET(i);

        (void)os;

        return 0;
    }
#endif
/* End wc_GenerateSeed */

#if defined(CUSTOM_RAND_GENERATE_BLOCK) && defined(WOLFSSL_KCAPI)
#include <fcntl.h>
int wc_hwrng_generate_block(byte *output, word32 sz)
{
    int fd;
    int ret = 0;
    fd = wc_open_cloexec("/dev/hwrng", O_RDONLY);
    if (fd == -1)
        return OPEN_RAN_E;
    while(sz)
    {
        int len = (int)read(fd, output, sz);
        if (len == -1)
        {
            ret = READ_RAN_E;
            break;
        }
        sz -= len;
        output += len;
    }
    close(fd);
    return ret;
}
#endif

#ifdef WC_RNG_DEBUG_STATS

/* Note on WC_RNG_DEBUG_STATS collection points:
 *
 * Placement doctrine: each counter is maintained at the single funnel that
 * owns the distinction it records --
 *
 *   - reseed counts in Hash_DRBG_Reseed() (every reseed flavor routes
 *     through it: interval backstop, Reseed_Now, RBGC, banked redemption);
 *   - request/byte counts in the DRBG arm of wc_RNG_GenerateBlock()
 *     (hardware-offload arms -- RDRAND, Silabs, async, cryptocb, custom --
 *     are deliberately uncounted: these are DRBG-facility statistics);
 *   - banked-seed redemption provenance in wc_RNG_DRBG_NextSeedNow_AddIn();
 *   - seed health failures at the two sites that observe them per-instance
 *     (PollAndReSeed(), NextSeedGenerate);
 *   - chain-provenance bytes (RBGC_bytes_produced: output generated while
 *     the instance's own RBGCStratum > 0) in the same generate funnel;
 *   - pool byte accounting in wc_RNG_Pool_Extract(), under the consumer's
 *     instance lock: bytes produced by reading from the pool, and bytes
 *     requested but not fulfilled (empty-pool and partial-serve shortfall),
 *     so requested == produced + missed on the capacity paths.  The
 *     failed-DRBG burn path deliberately counts nothing: it is a failure
 *     event (visible via rng->status), not a capacity signal.
 *
 * Counters are plain (non-atomic) adds/increments, and update under the owner's
 * exclusive access (the lock contract shared by all WC_RNG operations) except
 * where labeled racy: those are unreliable under concurrency, by design.  Every
 * site carries its own #ifdef WC_RNG_DEBUG_STATS gate so the facility is
 * removable outright with unifdef.
 */

WOLFSSL_API int wc_rng_debug_stats_snap(struct wc_rng_debug_stats_snapshot *s,
                                        const WC_RNG *rng)
{
    if ((s == NULL) || (rng == NULL))
        return BAD_FUNC_ARG;

    s->_stats_total_bytes_requested = rng->_stats_total_bytes_requested;
    s->_stats_total_bytes_produced  = rng->_stats_total_bytes_produced;
    s->_stats_total_requests        = rng->_stats_total_requests;
    s->_stats_reseeds               = rng->_stats_reseeds;
    s->_stats_stirs                 = rng->_stats_stirs;
    s->_stats_seed_failures         = rng->_stats_seed_failures;
    s->_stats_locks_taken           = rng->_stats_locks_taken;
    s->_stats_locks_released        = rng->_stats_locks_released;
    s->_stats_locks_refused         = rng->_stats_locks_refused;
#ifdef WC_RNG_HAVE_RBGC
    s->_stats_RBGC_bytes_produced   = rng->_stats_RBGC_bytes_produced;
    s->_stats_RBGC_reseeds          = rng->_stats_RBGC_reseeds;
#endif
#ifdef WC_RNG_HAVE_POOL
    s->_stats_pool_bytes_produced   = rng->_stats_pool_bytes_produced;
    s->_stats_pool_bytes_missed     = rng->_stats_pool_bytes_missed;
#endif
#ifdef WC_RNG_HAVE_NEXT_SEED
    s->_stats_nextseedsprimary_redeemed = rng->_stats_nextseedsprimary_redeemed;
    s->_stats_nextseedsRBGC_redeemed = rng->_stats_nextseedsRBGC_redeemed;
    s->_stats_nextstirs_redeemed    = rng->_stats_nextstirs_redeemed;
    s->_stats_nextseedsbanked       = rng->_stats_nextseedsbanked;
    s->_stats_nextstirs_banked      = rng->_stats_nextstirs_banked;
#endif

    return 0;
}

WOLFSSL_API int wc_rng_debug_stats_restore(
    const struct wc_rng_debug_stats_snapshot *s,
    WC_RNG *rng)
{
    if ((s == NULL) || (rng == NULL))
        return BAD_FUNC_ARG;

    rng->_stats_total_bytes_requested = s->_stats_total_bytes_requested;
    rng->_stats_total_bytes_produced  = s->_stats_total_bytes_produced;
    rng->_stats_total_requests        = s->_stats_total_requests;
    rng->_stats_reseeds               = s->_stats_reseeds;
    rng->_stats_stirs                 = s->_stats_stirs;
    rng->_stats_seed_failures         = s->_stats_seed_failures;
    rng->_stats_locks_taken           = s->_stats_locks_taken;
    rng->_stats_locks_released        = s->_stats_locks_released;
    rng->_stats_locks_refused         = s->_stats_locks_refused;
#ifdef WC_RNG_HAVE_RBGC
    rng->_stats_RBGC_bytes_produced   = s->_stats_RBGC_bytes_produced;
    rng->_stats_RBGC_reseeds          = s->_stats_RBGC_reseeds;
#endif
#ifdef WC_RNG_HAVE_POOL
    rng->_stats_pool_bytes_produced   = s->_stats_pool_bytes_produced;
    rng->_stats_pool_bytes_missed     = s->_stats_pool_bytes_missed;
#endif
#ifdef WC_RNG_HAVE_NEXT_SEED
    rng->_stats_nextseedsprimary_redeemed = s->_stats_nextseedsprimary_redeemed;
    rng->_stats_nextseedsRBGC_redeemed = s->_stats_nextseedsRBGC_redeemed;
    rng->_stats_nextstirs_redeemed    = s->_stats_nextstirs_redeemed;
    rng->_stats_nextseedsbanked       = s->_stats_nextseedsbanked;
    rng->_stats_nextstirs_banked      = s->_stats_nextstirs_banked;
#endif

    return 0;
}

WOLFSSL_API int wc_rng_debug_stats_sum(struct wc_rng_debug_stats_snapshot *s,
                                        const WC_RNG *rng)
{
    if ((s == NULL) || (rng == NULL))
        return BAD_FUNC_ARG;

    s->_stats_total_bytes_requested += rng->_stats_total_bytes_requested;
    s->_stats_total_bytes_produced  += rng->_stats_total_bytes_produced;
    s->_stats_total_requests        += rng->_stats_total_requests;
    s->_stats_reseeds               += rng->_stats_reseeds;
    s->_stats_stirs                 += rng->_stats_stirs;
    s->_stats_seed_failures         += rng->_stats_seed_failures;
    s->_stats_locks_taken           += rng->_stats_locks_taken;
    s->_stats_locks_released        += rng->_stats_locks_released;
    s->_stats_locks_refused         += rng->_stats_locks_refused;
#ifdef WC_RNG_HAVE_RBGC
    s->_stats_RBGC_bytes_produced   += rng->_stats_RBGC_bytes_produced;
    s->_stats_RBGC_reseeds          += rng->_stats_RBGC_reseeds;
#endif
#ifdef WC_RNG_HAVE_POOL
    s->_stats_pool_bytes_produced   += rng->_stats_pool_bytes_produced;
    s->_stats_pool_bytes_missed     += rng->_stats_pool_bytes_missed;
#endif
#ifdef WC_RNG_HAVE_NEXT_SEED
    s->_stats_nextseedsprimary_redeemed += rng->_stats_nextseedsprimary_redeemed;
    s->_stats_nextseedsRBGC_redeemed += rng->_stats_nextseedsRBGC_redeemed;
    s->_stats_nextstirs_redeemed    += rng->_stats_nextstirs_redeemed;
    s->_stats_nextseedsbanked       += rng->_stats_nextseedsbanked;
    s->_stats_nextstirs_banked      += rng->_stats_nextstirs_banked;
#endif

    return 0;
}

#endif /* WC_RNG_DEBUG_STATS */


#endif /* WC_NO_RNG */
