/* wc_port.h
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

/*!
    \file wolfssl/wolfcrypt/wc_port.h
*/

#ifndef WOLF_CRYPT_PORT_H
#define WOLF_CRYPT_PORT_H

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/visibility.h>

#ifdef __cplusplus
    extern "C" {
#endif

/* Detect if compiler supports C99. "NO_WOLF_C99" can be defined in
 * user_settings.h to disable checking for C99 support. */
#if !defined(WOLF_C99) && defined(__STDC_VERSION__) && \
    !defined(WOLFSSL_ARDUINO) && !defined(NO_WOLF_C99)
    #if __STDC_VERSION__ >= 199901L
        #define WOLF_C99
    #endif
#endif


/* GENERIC INCLUDE SECTION */
#if defined(FREESCALE_MQX) || defined(FREESCALE_KSDK_MQX)
    #include <mqx.h>
    #if (defined(MQX_USE_IO_OLD) && MQX_USE_IO_OLD) || \
        defined(FREESCALE_MQX_5_0)
        #include <fio.h>
    #else
        #include <nio.h>
    #endif
#endif

#if defined(WOLFSSL_MAX3266X) || defined(WOLFSSL_MAX3266X_OLD)
    #include <wolfssl/wolfcrypt/port/maxim/max3266x.h>
#endif

#ifdef WOLFSSL_LINUXKM
    #include "../../linuxkm/linuxkm_wc_port.h"
#elif defined(WOLFSSL_BSDKM)
    #include "../../bsdkm/bsdkm_wc_port.h"
#endif /* WOLFSSL_LINUXKM */

#ifndef WC_HAS_ATTRIBUTE
    #ifdef __has_attribute
        #define WC_HAS_ATTRIBUTE(x) __has_attribute(x)
    #else
        #define WC_HAS_ATTRIBUTE(x) 0
    #endif
#endif

#ifndef WARN_UNUSED_RESULT
    #if defined(WOLFSSL_LINUXKM) && defined(__must_check)
        #define WARN_UNUSED_RESULT __must_check
    #elif WC_HAS_ATTRIBUTE(warn_unused_result) || \
        (defined(__GNUC__) && (__GNUC__ >= 4)) || \
        (defined(__IAR_SYSTEMS_ICC__) && (__VER__ >= 9040001))
        #define WARN_UNUSED_RESULT __attribute__((warn_unused_result))
    #else
        #define WARN_UNUSED_RESULT
    #endif
#endif /* !WARN_UNUSED_RESULT */

#ifndef WC_MAYBE_UNUSED
    #if WC_HAS_ATTRIBUTE(unused) || \
            (defined(__GNUC__) && (__GNUC__ >= 3)) || defined(__clang__) || \
            defined(__IAR_SYSTEMS_ICC__)
        #define WC_MAYBE_UNUSED __attribute__((unused))
    #else
        #define WC_MAYBE_UNUSED
    #endif
#endif /* !WC_MAYBE_UNUSED */

#ifndef WC_DEPRECATED
    #ifdef WOLFSSL_ZEPHYR
        #define WC_DEPRECATED(msg) /* null expansion */
    #elif ((defined(__GNUC__) && \
            ((__GNUC__ >= 5) || \
            ((__GNUC__ == 4) && (__GNUC_MINOR__ >= 5))))) ||  \
          defined(__clang__)
        #define WC_DEPRECATED(msg) __attribute__((deprecated(msg)))
    #elif defined(__WATCOMC__)
          /* Watcom macro needs to expand to something, here just a comment: */
          #define WC_DEPRECATED(msg) /* null expansion */
    #elif (defined(_MSC_VER) && _MSC_VER >= 1400) || defined(__MINGW32__) || \
          defined(__CYGWIN__) || defined(_WIN32_WCE)
        #define WC_DEPRECATED(msg) __declspec(deprecated(msg))
    #elif WC_HAS_ATTRIBUTE(deprecated) || \
          (defined(__GNUC__) && (__GNUC__ >= 4)) || \
          defined(__IAR_SYSTEMS_ICC__)
        #define WC_DEPRECATED(msg) __attribute__((deprecated))
    #else
        #define WC_DEPRECATED(msg) /* null expansion */
    #endif
#endif /* !WC_DEPRECATED */

/* Use inlining if compiler allows -- omit the static attribute here, so that
 * WC_INLINE can be used on functions that are instantiated both inline in the
 * TU, and callable from outside the TU.
 */
#ifndef WC_INLINE
#ifndef NO_INLINE
    #ifdef _MSC_VER
        #define WC_INLINE __inline
    #elif defined(__GNUC__)
           #ifdef WOLFSSL_VXWORKS
               #define WC_INLINE __inline__
           #else
               #define WC_INLINE inline
           #endif
    #elif defined(__IAR_SYSTEMS_ICC__)
        #define WC_INLINE inline
    #elif defined(THREADX)
        #define WC_INLINE _Inline
    #elif defined(__ghc__)
        #ifndef __cplusplus
            #define WC_INLINE __inline
        #else
            #define WC_INLINE inline
        #endif
    #elif defined(__CCRX__)
        #define WC_INLINE inline
    #elif defined(__DCC__)
        #ifndef __cplusplus
            #define WC_INLINE __inline__
        #else
            #define WC_INLINE inline
        #endif
    #else
        #define WC_INLINE WC_MAYBE_UNUSED
    #endif
#else
    #define WC_INLINE WC_MAYBE_UNUSED
#endif
#endif

#if defined(WC_NO_TAIL_CALL)
    #undef WC_TAIL_CALL
    #undef WC_HAVE_TAIL_CALL
    #define WC_TAIL_CALL /* plain call: stack growth not bounded */
#elif defined(WC_TAIL_CALL)
    #define WC_HAVE_TAIL_CALL
#elif WC_HAS_ATTRIBUTE(musttail)
    /* clang >= 13, gcc >= 15: a statement attribute on the return --
     * usage is "WC_TAIL_CALL return f(x);" -- guaranteed tail call
     * at every optimization level, hard compile error if the target
     * or the call shape can't honor it.
     */
    #define WC_TAIL_CALL __attribute__((musttail))
    #define WC_HAVE_TAIL_CALL
#else
    #define WC_TAIL_CALL /* plain call: stack growth not bounded */
    #undef WC_HAVE_TAIL_CALL
#endif

/* Restrict-qualified pointer parameter: a promise to the compiler that, within
 * the callee, no object modified through this pointer is accessed through any
 * other pointer.  Lets the callee keep values loaded through other pointers in
 * registers across stores through this one, recovering the codegen of a local
 * array for caller-supplied scratch.  On compilers with no restrict support it
 * expands to nothing, which only forfeits the optimization. */
#ifndef WC_RESTRICT
    #ifdef __cplusplus
        /* C++ has no standard restrict; the major compilers accept
         * __restrict. */
        #if defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER)
            #define WC_RESTRICT __restrict
        #else
            #define WC_RESTRICT
        #endif
    #elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 199901L)
        #define WC_RESTRICT restrict
    #elif defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER)
        #define WC_RESTRICT __restrict
    #else
        #define WC_RESTRICT
    #endif
#endif

#if (defined(HAVE_FIPS) && FIPS_VERSION3_LT(7,0,0)) || defined(HAVE_SELFTEST)
    #define INLINE WC_INLINE
    #if defined(__GNUC__) || defined(__clang__)
        #define __FUNCTION__ __func__
    #endif
#endif

#ifndef WC_NO_INLINE
    #ifdef noinline
        #define WC_NO_INLINE noinline
    #elif defined(_MSC_VER)
        #define WC_NO_INLINE __declspec(noinline)
    #elif defined(__ICCARM__) || defined(__IAR_SYSTEMS_ICC__)
        #define WC_NO_INLINE _Pragma("inline = never")
    #elif WC_HAS_ATTRIBUTE(noinline) || \
          defined(__GNUC__) || defined(__KEIL__) || defined(__DCC__)
        #define WC_NO_INLINE __attribute__((noinline))
    #else
        #define WC_NO_INLINE
    #endif
#endif

#ifndef WC_OMIT_FRAME_POINTER
    #if defined(__GNUC__) && !defined(__clang__)
        #define WC_OMIT_FRAME_POINTER \
            __attribute__((optimize("-fomit-frame-pointer")))
    #else
        #define WC_OMIT_FRAME_POINTER
    #endif
#endif

/* Marks a function that is only ever reached from a branch inside an inline
 * assembly string. The compiler does not parse those strings, so it sees no
 * reference to the function: without this, -flto decides the definition is
 * unreachable, drops the body, and the branch is left with nothing to bind to
 * at link time. Costs nothing in a non-LTO build. */
#ifndef WC_USED
    #if WC_HAS_ATTRIBUTE(used) || \
        defined(__GNUC__) || defined(__clang__)
        #define WC_USED __attribute__((used))
    #else
        #define WC_USED
    #endif
#endif

#ifndef WC_KEEP_FOR_ASM
    #define WC_KEEP_FOR_ASM WC_USED
#endif

/* THREADING/MUTEX SECTION */
#if defined(SINGLE_THREADED) && defined(NO_FILESYSTEM)
    /* No system headers required for build. */
#elif defined(__WATCOMC__)
    #if defined(SINGLE_THREADED)
        #if defined(USE_WINDOWS_API)
            #define _WINSOCKAPI_ /* block inclusion of winsock.h header file */
            #include <windows.h>
            #undef _WINSOCKAPI_ /* undefine it for MINGW winsock2.h header */
            #ifndef WOLFSSL_USER_IO
                #include <winsock2.h>
                #include <ws2tcpip.h> /* required for InetPton */
            #endif
        #elif defined(__OS2__)
            #include <os2.h>
        #endif
    #else
        #if defined(USE_WINDOWS_API)
            #define _WINSOCKAPI_ /* block inclusion of winsock.h header file */
            #include <windows.h>
            #undef _WINSOCKAPI_ /* undefine it for MINGW winsock2.h header */
            #include <process.h>
            #ifndef WOLFSSL_USER_IO
                #include <winsock2.h>
                #include <ws2tcpip.h> /* required for InetPton */
            #endif
        #elif defined(__NT__)
            #define _WINSOCKAPI_ /* block inclusion of winsock.h header file */
            #include <windows.h>
            #undef _WINSOCKAPI_ /* undefine it for MINGW winsock2.h header file */
        #elif defined(__OS2__)
            #define INCL_DOSSEMAPHORES
            #define INCL_DOSPROCESS
            #include <os2.h>
            #include <process.h>
        #else
            #ifndef WOLFSSL_USER_MUTEX
                #define WOLFSSL_PTHREADS
            #endif
            #if defined(WOLFSSL_PTHREADS)
                #include <pthread.h>
            #endif
        #endif
    #endif
#elif defined(USE_WINDOWS_API)
    #if defined(WOLFSSL_PTHREADS)
        #include <pthread.h>
    #endif
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #if !defined(WOLFSSL_SGX) && !defined(WOLFSSL_NOT_WINDOWS_API)
        #define _WINSOCKAPI_ /* block inclusion of winsock.h header file. */
        #include <windows.h>
        #undef _WINSOCKAPI_ /* undefine it for MINGW winsock2.h header */
        #ifndef WOLFSSL_USER_IO
            #include <winsock2.h>
            #include <ws2tcpip.h> /* required for InetPton */
        #endif
    #endif /* WOLFSSL_SGX */
    #if !defined(SINGLE_THREADED) && !defined(_WIN32_WCE)
        #include <process.h>
    #endif
#elif defined(THREADX)
    #ifndef SINGLE_THREADED
        #ifdef NEED_THREADX_TYPES
            #include <types.h>
        #endif
        #include <tx_api.h>
    #endif
#elif defined(WOLFSSL_DEOS)
    #include "mutexapi.h"
#elif defined(MICRIUM)
    /* do nothing, just don't pick Unix */
#elif defined(FREERTOS) || defined(FREERTOS_TCP) || defined(WOLFSSL_SAFERTOS)
    /* do nothing */
#elif defined(RTTHREAD)
    /* do nothing */
#elif defined(EBSNET)
    /* do nothing */
#elif defined(FREESCALE_MQX) || defined(FREESCALE_KSDK_MQX)
    /* do nothing */
#elif defined(FREESCALE_FREE_RTOS)
    #include "fsl_os_abstraction.h"
#elif defined(WOLFSSL_VXWORKS)
    #include <semLib.h>
    #ifdef WOLFSSL_VXWORKS_6_x
        #ifndef SEM_ID_NULL
            #define SEM_ID_NULL ((SEM_ID)NULL)
        #endif
    #endif
#elif defined(WOLFSSL_uITRON4)
    #include "stddef.h"
    #include "kernel.h"
#elif  defined(WOLFSSL_uTKERNEL2)
    #include "tk/tkernel.h"
#elif defined(WOLFSSL_CMSIS_RTOS)
    #include "cmsis_os.h"
#elif defined(WOLFSSL_CMSIS_RTOSv2)
    #include "cmsis_os2.h"
#elif defined(WOLFSSL_MDK_ARM)
    #if defined(WOLFSSL_MDK5)
        #include "cmsis_os.h"
    #else
        #include <rtl.h>
    #endif
#elif defined(WOLFSSL_CMSIS_RTOS)
    #include "cmsis_os.h"
#elif defined(MBED)
    /* do nothing */
#elif defined(WOLFSSL_TIRTOS)
    #include <ti/sysbios/BIOS.h>
    #include <ti/sysbios/knl/Task.h>
    #include <ti/sysbios/knl/Semaphore.h>
#elif defined(INTIME_RTOS)
    #include <rt.h>
    #include <io.h>
#elif defined(WOLFSSL_NUCLEUS_1_2)
    /* NU_DEBUG needed struct access in nucleus_realloc */
    #define NU_DEBUG
    #include "plus/nucleus.h"
    #include "nucleus.h"
#elif defined(WOLFSSL_ZEPHYR)
    #ifdef __cplusplus
        }  /* extern "C" */
    #endif

    #ifdef __has_include
        #if __has_include(<zephyr/version.h>)
            #include <zephyr/version.h>
        #else
            #include <version.h>
        #endif
    #else
        #include <version.h>
    #endif
    /* Include sys/types.h early so host libc sets __timer_t_defined before any
     * later Zephyr posix_types.h (pulled in by an application POSIX layer, e.g.
     * CONFIG_POSIX_API) can define a conflicting timer_t. wolfCrypt itself does
     * not include posix_types.h on Zephyr; this include is purely defensive. */
    #include <sys/types.h>
    #ifndef SINGLE_THREADED
        /* wolfCrypt's threading primitives on Zephyr are backed by native
         * kernel objects: k_mutex for wolfSSL_Mutex, k_thread for thread
         * creation, and k_condvar for condition variables. These all come from
         * <zephyr/kernel.h> and do NOT require the POSIX compatibility layer,
         * so a multi-threaded wolfCrypt build does not need
         * CONFIG_POSIX_THREADS / CONFIG_PTHREAD_IPC and pulls in no pthread
         * headers of its own. */
        #if KERNEL_VERSION_NUMBER >= 0x30100
            #include <zephyr/kernel.h>
        #else
            #include <kernel.h>
        #endif
    #endif

    #ifdef __cplusplus
        extern "C" {
    #endif
#elif defined(WOLFSSL_TELIT_M2MB)

    /* Telit SDK uses C++ compile option (--cpp), which causes link issue
        to API's if wrapped in extern "C" */
    #ifdef __cplusplus
        }  /* extern "C" */
    #endif

    #include "m2mb_types.h"
    #include "m2mb_os_types.h"
    #include "m2mb_os_api.h"
    #include "m2mb_os.h"
    #include "m2mb_os_mtx.h"
    #ifndef NO_ASN_TIME
    #include "m2mb_rtc.h"
    #endif
    #ifndef NO_FILESYSTEM
    #include "m2mb_fs_posix.h"
    #endif

    #undef kB /* eliminate conflict in asn.h */

    #ifdef __cplusplus
        extern "C" {
    #endif
#elif defined(WOLFSSL_EMBOS)
    /* do nothing */
#else
    #ifndef SINGLE_THREADED
        #ifndef WOLFSSL_USER_MUTEX
            #if defined(WOLFSSL_LINUXKM)
                /* definitions are in linuxkm/linuxkm_wc_port.h */
            #elif defined(WOLFSSL_BSDKM)
                /* definitions are in bsdkm/bsdkm_wc_port.h */
            #else
                #define WOLFSSL_PTHREADS
                #include <pthread.h>
            #endif
        #endif
    #endif
    #if (defined(OPENSSL_EXTRA) || defined(GOAHEAD_WS)) && \
        !defined(NO_FILESYSTEM)
        #ifdef FUSION_RTOS
            #include <fclunistd.h>
        #else
            #include <unistd.h>      /* for close of BIO */
        #endif
    #endif
#endif

#ifdef WOLFSSL_API_PREFIX_MAP
    #define InitMutex   wc_InitMutex
    #define FreeMutex   wc_FreeMutex
    #define LockMutex   wc_LockMutex
    #define UnLockMutex wc_UnLockMutex
#elif defined(HAVE_FIPS)
    /* For FIPS keep the function names the same */
    #define wc_InitMutex   InitMutex
    #define wc_FreeMutex   FreeMutex
    #define wc_LockMutex   LockMutex
    #define wc_UnLockMutex UnLockMutex
#endif /* HAVE_FIPS */

#ifdef SINGLE_THREADED
    typedef int wolfSSL_Mutex;
#else /* MULTI_THREADED */
    /* FREERTOS comes first to enable use of FreeRTOS Windows simulator only */
    #if defined(FREERTOS)
        #if defined(ESP_IDF_VERSION_MAJOR) && (ESP_IDF_VERSION_MAJOR >= 4)
            typedef SemaphoreHandle_t wolfSSL_Mutex;
        #else
            typedef xSemaphoreHandle wolfSSL_Mutex;
        #endif
    #elif defined(FREERTOS_TCP)
        #include "FreeRTOS.h"
        #include "semphr.h"
        typedef SemaphoreHandle_t  wolfSSL_Mutex;
    #elif defined (RTTHREAD)
        #include "rtthread.h"
        typedef rt_mutex_t wolfSSL_Mutex;
    #elif defined(WOLFSSL_SAFERTOS)
        typedef struct wolfSSL_Mutex {
            signed char mutexBuffer[portQUEUE_OVERHEAD_BYTES];
            xSemaphoreHandle mutex;
        } wolfSSL_Mutex;
    #elif defined(USE_WINDOWS_API) && !defined(WOLFSSL_PTHREADS)
        typedef CRITICAL_SECTION wolfSSL_Mutex;
    #elif defined(MAXQ10XX_MUTEX)
        #include <sys/mman.h>
        #include <fcntl.h>
        #include <pthread.h>
        typedef pthread_mutex_t wolfSSL_Mutex;
        int maxq_CryptHwMutexTryLock(void);
    #elif defined(WOLFSSL_PTHREADS)
        #ifdef WOLFSSL_USE_RWLOCK
            typedef pthread_rwlock_t wolfSSL_RwLock;
        #endif
        typedef pthread_mutex_t wolfSSL_Mutex;
        #define WOLFSSL_MUTEX_INITIALIZER(lockname) PTHREAD_MUTEX_INITIALIZER
    #elif defined(THREADX)
        typedef TX_MUTEX wolfSSL_Mutex;
    #elif defined(WOLFSSL_DEOS)
        typedef mutex_handle_t wolfSSL_Mutex;
    #elif defined(MICRIUM)
        typedef OS_MUTEX wolfSSL_Mutex;
    #elif defined(EBSNET)
        #if (defined(RTPLATFORM) && (RTPLATFORM != 0))
            typedef RTP_MUTEX wolfSSL_Mutex;
        #else
            typedef KS_RTIPSEM wolfSSL_Mutex;
        #endif
    #elif defined(FREESCALE_MQX) || defined(FREESCALE_KSDK_MQX)
        typedef MUTEX_STRUCT wolfSSL_Mutex;
    #elif defined(FREESCALE_FREE_RTOS)
        typedef mutex_t wolfSSL_Mutex;
    #elif defined(WOLFSSL_VXWORKS)
        typedef SEM_ID wolfSSL_Mutex;
    #elif defined(WOLFSSL_uITRON4)
        typedef struct wolfSSL_Mutex {
            T_CSEM sem ;
            ID     id ;
        } wolfSSL_Mutex;
    #elif defined(WOLFSSL_uTKERNEL2)
        typedef struct wolfSSL_Mutex {
            T_CSEM sem ;
            ID     id ;
        } wolfSSL_Mutex;
    #elif defined(WOLFSSL_MDK_ARM)
        #if defined(WOLFSSL_CMSIS_RTOS)
            typedef osMutexId wolfSSL_Mutex;
        #else
            typedef OS_MUT wolfSSL_Mutex;
        #endif
    #elif defined(WOLFSSL_CMSIS_RTOS)
        typedef osMutexId wolfSSL_Mutex;
    #elif defined(WOLFSSL_CMSIS_RTOSv2)
        typedef osMutexId_t wolfSSL_Mutex;
    #elif defined(WOLFSSL_TIRTOS)
        typedef ti_sysbios_knl_Semaphore_Handle wolfSSL_Mutex;
    #elif defined(INTIME_RTOS)
        typedef RTHANDLE wolfSSL_Mutex;
    #elif defined(WOLFSSL_NUCLEUS_1_2)
        typedef NU_SEMAPHORE wolfSSL_Mutex;
    #elif defined(WOLFSSL_ZEPHYR)
        typedef struct k_mutex wolfSSL_Mutex;
    #elif defined(WOLFSSL_TELIT_M2MB)
        typedef M2MB_OS_MTX_HANDLE wolfSSL_Mutex;
    #elif defined(WOLFSSL_EMBOS)
        typedef OS_MUTEX wolfSSL_Mutex;
    #elif defined(WOLFSSL_USER_MUTEX)
        /* typedef User_Mutex wolfSSL_Mutex; */
    #elif defined(WOLFSSL_LINUXKM)
        /* definitions are in linuxkm/linuxkm_wc_port.h */
    #elif defined(WOLFSSL_BSDKM)
        /* definitions are in bsdkm/bsdkm_wc_port.h */
    #elif defined(__WATCOMC__)
        /* OS/2 */
        typedef ULONG wolfSSL_Mutex;
    #else
        #error Need a mutex type in multithreaded mode
    #endif /* USE_WINDOWS_API */

#endif /* SINGLE_THREADED */

#ifdef WOLFSSL_TEST_NO_MUTEX_INITIALIZER
    #undef WOLFSSL_MUTEX_INITIALIZER
#endif

#ifdef WOLFSSL_MUTEX_INITIALIZER
    #define WOLFSSL_MUTEX_INITIALIZER_CLAUSE(lockname) = WOLFSSL_MUTEX_INITIALIZER(lockname)
#else
    #define WOLFSSL_MUTEX_INITIALIZER_CLAUSE(lockname) /* null expansion */
#endif

#if !defined(WOLFSSL_USE_RWLOCK) || defined(SINGLE_THREADED) || \
    (defined(WC_MUTEX_OPS_INLINE) && !defined(WC_RWLOCK_OPS_INLINE))
    typedef wolfSSL_Mutex wolfSSL_RwLock;
#endif

#if defined(WC_ATOMIC_INT_ARG) != defined(WC_ATOMIC_UINT_ARG)
    #error WC_ATOMIC_INT_ARG and WC_ATOMIC_UINT_ARG overrides must be paired.
#endif
#ifndef WC_ATOMIC_INT_ARG
    #define WC_ATOMIC_INT_ARG int
#endif
#ifndef WC_ATOMIC_UINT_ARG
    #define WC_ATOMIC_UINT_ARG unsigned int
#endif

#ifndef WOLFSSL_NO_ATOMICS
    #if defined(WOLFSSL_USER_DEFINED_ATOMICS)
        /* user-supplied bindings for wolfSSL_Atomic_Int etc. */
        #if !defined(WOLFSSL_ATOMIC_INITIALIZER) || \
            !defined(WOLFSSL_ATOMIC_LOAD) || \
            !defined(WOLFSSL_ATOMIC_STORE)
            #error WOLFSSL_USER_DEFINED_ATOMICS is set but macro(s) are missing.
        #else
            #define WOLFSSL_ATOMIC_OPS
        #endif
    #elif defined(SINGLE_THREADED)
        typedef WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int;
        typedef WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint;
        #define WOLFSSL_ATOMIC_INITIALIZER(x) (x)
        #define WOLFSSL_ATOMIC_LOAD(x) (x)
        #define WOLFSSL_ATOMIC_STORE(x, val) (void)((x) = (val))
        #define WOLFSSL_ATOMIC_OPS
    #elif defined(WOLFSSL_BSDKM)
    /* Note: <stdatomic.h> can be safely included in both linux kernel and
     * userspace builds. In FreeBSD kernel however it does nothing and
     * should not be included. Use FreeBSD <machine/atomic.h> instead.
     * definitions are in bsdkm/bsdkm_wc_port.h */
    #elif defined(HAVE_C___ATOMIC) && defined(WOLFSSL_HAVE_ATOMIC_H) && \
        !defined(__cplusplus) && !defined(NO_STDATOMIC_H)
        /* Default C Implementation */
        #include <stdatomic.h>
        typedef atomic_int wolfSSL_Atomic_Int;
        typedef atomic_uint wolfSSL_Atomic_Uint;
        #define WOLFSSL_ATOMIC_INITIALIZER(x) (x)
        /* atomic_load() through a const-qualified object -- a getter taking a
         * const WC_RNG * and reading an atomic member -- is well-formed as of
         * C17 (DR 459: the parameter became const volatile A *).  C11
         * specified volatile A * only, and GCC's pre-C17 <stdatomic.h> can
         * reject the const pointer; clang's expands to __c11_atomic_load(),
         * which has always accepted it.  A read is the one atomic operation
         * that is legitimate on a const view of an object, so for GCC in a
         * pre-C17 dialect, call the builtin that GCC's own atomic_load()
         * wraps: __atomic_load_n() accepts a const pointer and an _Atomic
         * operand, with the same seq_cst semantics -- and it is guaranteed
         * present here, since this arm is conditioned on HAVE_C___ATOMIC.
         * No cast anywhere: the qualifier is honored, not discarded, so this
         * is clean under -Wcast-qual in every dialect. */
        #if (defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201710L)) || \
            defined(__clang__)
            #define WOLFSSL_ATOMIC_LOAD(x) atomic_load(&(x))
        #elif defined(__GNUC__)
            #define WOLFSSL_ATOMIC_LOAD(x) __atomic_load_n(&(x), \
                                                           __ATOMIC_SEQ_CST)
        #else
            #define WOLFSSL_ATOMIC_LOAD(x) atomic_load(&(x))
        #endif
        #define WOLFSSL_ATOMIC_STORE(x, val) atomic_store(&(x), val)
        #define WOLFSSL_ATOMIC_OPS
    #elif defined(__GNUC__) && defined(__ATOMIC_SEQ_CST)
        /* direct calls using gcc-style compiler built-ins, matching the
         * implicit semantics of atomic_load() and atomic_store() */
        typedef volatile int wolfSSL_Atomic_Int;
        typedef volatile unsigned int wolfSSL_Atomic_Uint;
        #define WOLFSSL_ATOMIC_INITIALIZER(x) (x)
        #define WOLFSSL_ATOMIC_LOAD(x) __atomic_load_n(&(x), \
                                                       __ATOMIC_SEQ_CST)
        #define WOLFSSL_ATOMIC_STORE(x, val) __atomic_store_n(&(x), \
                                                  val, __ATOMIC_SEQ_CST)
        #define WOLFSSL_ATOMIC_OPS
    #elif defined(_MSC_VER) && defined(USE_WINDOWS_API) && \
            !defined(WOLFSSL_NOT_WINDOWS_API)
        /* Use MSVC compiler intrinsics for atomic ops */
        #ifdef _WIN32_WCE
            #include <armintr.h>
        #else
            #include <intrin.h>
        #endif
        typedef volatile long wolfSSL_Atomic_Int;
        typedef volatile unsigned long wolfSSL_Atomic_Uint;
        #define WOLFSSL_ATOMIC_INITIALIZER(x) (x)
        /* Acquire-ordered load via idempotent RMW: OR-with-0 leaves the value
         * unchanged but provides atomicity + acquire ordering. On cl.exe this
         * is a locked RMW; LLVM (clang-cl) may lower it to a plain acquire
         * load.  The ternary construct is a C90-compatible trick to make the
         * type of the expression follow the type of the operand (only the false
         * arm of the expression is evaluated).
         */
        #define WOLFSSL_ATOMIC_LOAD(x) ( 0 ? (x) : \
            InterlockedOrAcquire((volatile long *)&(x), 0))
        #define WOLFSSL_ATOMIC_STORE(x, val) \
            (void)InterlockedExchange((volatile long *)&(x), (long)(val))
        #define WOLFSSL_ATOMIC_OPS
    #endif

    /* If we weren't able to implement atomics above, disable them here. */
    #ifndef WOLFSSL_ATOMIC_OPS
        #define WOLFSSL_NO_ATOMICS
    #endif
#endif /* !WOLFSSL_NO_ATOMICS */

#ifdef WOLFSSL_NO_ATOMICS
    /* Note, not volatile.  _NO_ATOMICS configs promise no concurrent mutation
     * (single-threaded, or externally serialized); volatile would imply
     * protection these types do not and cannot provide here. */
    typedef int wolfSSL_Atomic_Int;
    typedef unsigned int wolfSSL_Atomic_Uint;
    #define WOLFSSL_ATOMIC_INITIALIZER(x) (x)
    #define WOLFSSL_ATOMIC_LOAD(x) (x)
    #define WOLFSSL_ATOMIC_STORE(x, val) (x) = (val)
#endif /* WOLFSSL_NO_ATOMICS */

/* WOLFSSL_ATOMIC_COERCE_INT() needs to accept either a regular int or a
 * wolfSSL_Atomic_Int as its argument, and evaluate to a regular int.
 * Allows a user-supplied override definition with type introspection.
 */
#ifndef WOLFSSL_ATOMIC_COERCE_INT
    #define WOLFSSL_ATOMIC_COERCE_INT(x) ((WC_ATOMIC_INT_ARG)(x))
#endif
#ifndef WOLFSSL_ATOMIC_COERCE_UINT
    #define WOLFSSL_ATOMIC_COERCE_UINT(x) ((WC_ATOMIC_UINT_ARG)(x))
#endif

#ifdef WOLFSSL_USER_DEFINED_ATOMICS
    /* user-supplied bindings for wolfSSL_Atomic_Int_Init(),
     * wolfSSL_Atomic_Int_FetchAdd(), etc.
     */
#elif defined(WOLFSSL_ATOMIC_OPS) && !defined(SINGLE_THREADED)
    WOLFSSL_API void wolfSSL_Atomic_Int_Init(wolfSSL_Atomic_Int* c,
                                             WC_ATOMIC_INT_ARG i);
    WOLFSSL_API void wolfSSL_Atomic_Uint_Init(
        wolfSSL_Atomic_Uint* c, WC_ATOMIC_UINT_ARG i);
    /* FetchOp functions return the value of the counter immediately preceding
     * the effects of the operation.
     * OpFetch functions return the value of the counter immediately after
     * the effects of the operation.
     */
    WOLFSSL_API WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_FetchAdd(
        wolfSSL_Atomic_Int* c, WC_ATOMIC_INT_ARG i);
    WOLFSSL_API WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_FetchSub(
        wolfSSL_Atomic_Int* c, WC_ATOMIC_INT_ARG i);
    WOLFSSL_API WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_AddFetch(
        wolfSSL_Atomic_Int* c, WC_ATOMIC_INT_ARG i);
    WOLFSSL_API WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_SubFetch(
        wolfSSL_Atomic_Int* c, WC_ATOMIC_INT_ARG i);
    WOLFSSL_API WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_Exchange(
        wolfSSL_Atomic_Int* c, WC_ATOMIC_INT_ARG new_i);
    WOLFSSL_API int wolfSSL_Atomic_Int_CompareExchange(
        wolfSSL_Atomic_Int* c, WC_ATOMIC_INT_ARG *expected_i,
        WC_ATOMIC_INT_ARG new_i);
    WOLFSSL_API WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_FetchAdd(
        wolfSSL_Atomic_Uint* c, WC_ATOMIC_UINT_ARG i);
    WOLFSSL_API WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_FetchSub(
        wolfSSL_Atomic_Uint* c, WC_ATOMIC_UINT_ARG i);
    WOLFSSL_API WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_AddFetch(
        wolfSSL_Atomic_Uint* c, WC_ATOMIC_UINT_ARG i);
    WOLFSSL_API WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_SubFetch(
        wolfSSL_Atomic_Uint* c, WC_ATOMIC_UINT_ARG i);
    WOLFSSL_API int wolfSSL_Atomic_Uint_CompareExchange(
        wolfSSL_Atomic_Uint* c, WC_ATOMIC_UINT_ARG *expected_i,
        WC_ATOMIC_UINT_ARG new_i);
    WOLFSSL_API int wolfSSL_Atomic_Ptr_CompareExchange(
        void* volatile * c, void **expected_ptr, void *new_ptr);
#else
    /* Code using these fallback implementations in non-SINGLE_THREADED builds
     * needs to arrange its own explicit fallback to int for wolfSSL_Atomic_Int
     * and unsigned int for wolfSSL_Atomic_Uint, which is not defined if
     * !defined(WOLFSSL_ATOMIC_OPS) && !defined(SINGLE_THREADED).  This forces
     * local awareness of thread-unsafe semantics.
     */

    #define wolfSSL_Atomic_Int_Init(c, i) (*(c) = (i))
    #define wolfSSL_Atomic_Uint_Init(c, i) (*(c) = (i))
    static WC_INLINE WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_FetchAdd(
        WC_ATOMIC_INT_ARG *c,
        WC_ATOMIC_INT_ARG i)
    {
        WC_ATOMIC_INT_ARG ret = *c;
        *c += i;
        return ret;
    }
    static WC_INLINE WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_FetchSub(
        WC_ATOMIC_INT_ARG *c,
        WC_ATOMIC_INT_ARG i)
    {
        WC_ATOMIC_INT_ARG ret = *c;
        *c -= i;
        return ret;
    }
    static WC_INLINE WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_AddFetch(
        WC_ATOMIC_INT_ARG *c,
        WC_ATOMIC_INT_ARG i)
    {
        return (*c += i);
    }
    static WC_INLINE WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_SubFetch(
        WC_ATOMIC_INT_ARG *c,
        WC_ATOMIC_INT_ARG i)
    {
        return (*c -= i);
    }
    static WC_INLINE WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_Exchange(
        WC_ATOMIC_INT_ARG *c, WC_ATOMIC_INT_ARG new_i)
    {
        WC_ATOMIC_INT_ARG ret = *c;
        *c = new_i;
        return ret;
    }
    static WC_INLINE WC_ATOMIC_INT_ARG wolfSSL_Atomic_Int_CompareExchange(
        WC_ATOMIC_INT_ARG *c, WC_ATOMIC_INT_ARG *expected_i,
        WC_ATOMIC_INT_ARG new_i)
    {
        if (*c == *expected_i) {
            *c = new_i;
            return 1;
        }
        else {
            *expected_i = *c;
            return 0;
        }
    }
    static WC_INLINE int wolfSSL_Atomic_Ptr_CompareExchange(
        void * volatile *c, void **expected_ptr, void *new_ptr)
    {
        if (*(char * volatile *)c == *(char **)expected_ptr) {
            *(char * volatile *)c = (char *)new_ptr;
            return 1;
        }
        else {
            *(char * volatile *)expected_ptr = *(char * volatile *)c;
            return 0;
        }
    }
    static WC_INLINE WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_FetchAdd(
        WC_ATOMIC_UINT_ARG *c, WC_ATOMIC_UINT_ARG i)
    {
        WC_ATOMIC_UINT_ARG ret = *c;
        *c += i;
        return ret;
    }
    static WC_INLINE WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_FetchSub(
        WC_ATOMIC_UINT_ARG *c, WC_ATOMIC_UINT_ARG i)
    {
        WC_ATOMIC_UINT_ARG ret = *c;
        *c -= i;
        return ret;
    }
    static WC_INLINE WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_AddFetch(
        WC_ATOMIC_UINT_ARG *c, WC_ATOMIC_UINT_ARG i)
    {
        return (*c += i);
    }
    static WC_INLINE WC_ATOMIC_UINT_ARG wolfSSL_Atomic_Uint_SubFetch(
        WC_ATOMIC_UINT_ARG *c, WC_ATOMIC_UINT_ARG i)
    {
        return (*c -= i);
    }
    static WC_INLINE int wolfSSL_Atomic_Uint_CompareExchange(
        WC_ATOMIC_UINT_ARG *c, WC_ATOMIC_UINT_ARG *expected_i,
        WC_ATOMIC_UINT_ARG new_i)
    {
        if (*c == *expected_i) {
            *c = new_i;
            return 1;
        }
        else {
            *expected_i = *c;
            return 0;
        }
    }
#endif

#define wolfSSL_Atomic_Func_Ptr_CompareExchange(c, expected_ptr, new_ptr) \
        wolfSSL_Atomic_Ptr_CompareExchange(                               \
            (void * volatile *)(c),                                       \
            (void **)(expected_ptr),                                      \
            (void *)(wc_ptr_t)(new_ptr))

/*** Macro abstractions for compare-and-exchange retry loops, allowing ***/
/*** platform-specific instrumentation and failure paths.              ***/

/* WC_CAS_WITH_RETRY_EXTRA_DECLS allows declaration and initialization of
 * variables (e.g. a counter) just above the retry loop in
 * WC_CAS_WITH_RETRY_BEGIN().
 */
#ifndef WC_CAS_WITH_RETRY_EXTRA_DECLS
    #define WC_CAS_WITH_RETRY_EXTRA_DECLS \
        struct wc_cas_with_retry_dummy_struct
#endif

/* Note that freeform code after WC_CAS_WITH_RETRY_BEGIN() and before
 * WC_CAS_WITH_RETRY_LOOP_UNTIL() sits inside the loop -- continue
 * in that span omits the refresh of cur_var by the CAS (potentially inducing an
 * infinite loop), and break in that span without setting result_var leaves it
 * at WC_FAILURE.  return and goto both behave normally in the freeform span.
 */
#define WC_CAS_WITH_RETRY_BEGIN(targetvar_p, cur_var, result_var)              \
    do {                                                                       \
        int WC_CAS_WITH_RETRY_keep_looping = 1;                                \
        WC_CAS_WITH_RETRY_EXTRA_DECLS;                                         \
                                                                               \
        (result_var) = WC_NO_ERR_TRACE(WC_FAILURE);                            \
                                                                               \
        while (WC_CAS_WITH_RETRY_keep_looping)

#define WC_CAS_WITH_RETRY_BEGIN_INIT_CUR(targetvar_p, cur_var, result_var)     \
    do {                                                                       \
        int WC_CAS_WITH_RETRY_keep_looping = 1;                                \
        WC_CAS_WITH_RETRY_EXTRA_DECLS;                                         \
                                                                               \
        (cur_var) = WOLFSSL_ATOMIC_LOAD(*(targetvar_p));                       \
        (result_var) = WC_NO_ERR_TRACE(WC_FAILURE);                            \
                                                                               \
        while (WC_CAS_WITH_RETRY_keep_looping)

#ifndef WC_CAS_WITH_RETRY_ITER_CLAUSE
    #define WC_CAS_WITH_RETRY_ITER_CLAUSE(targetvar_p, cur_var,                \
                                         want_val, result_var) WC_DO_NOTHING
#endif

/* The "until_clause" should be portable logic of overriding salience, used in
 * situ by the direct (portable) user code.  The _ITER_CLAUSE is for
 * non-portable logic, such as CPU/scheduler relaxation/yield or deadlock
 * detection, and is free to set result_var and break as it sees fit.
 *
 * Freeform code can appear between WC_CAS_WITH_RETRY_LOOP_UNTIL() and
 * WC_CAS_WITH_RETRY_END(), and will be evaluated iff the CAS succeeds.
 */
#define WC_CAS_WITH_RETRY_LOOP_UNTIL(cmpxchg_method, targetvar_p, cur_var,     \
                                         want_val, result_var, until_clause)   \
            if (! cmpxchg_method(targetvar_p, &(cur_var), want_val)) {         \
                (result_var) = (until_clause);                                 \
                if ((result_var) != 0)                                         \
                    break;                                                     \
                {                                                              \
                    WC_CAS_WITH_RETRY_ITER_CLAUSE(targetvar_p, cur_var,        \
                                             want_val, result_var);            \
                }                                                              \
                continue;                                                      \
            }                                                                  \
            else {                                                             \
                (result_var) = 0;                                              \
                WC_CAS_WITH_RETRY_keep_looping = 0;                            \
            }                                                                  \
            WC_DO_NOTHING

#ifndef WC_CAS_WITH_RETRY_FOREVER_CLAUSE
    #define WC_CAS_WITH_RETRY_FOREVER_CLAUSE 0
#endif

#define WC_CAS_WITH_RETRY_LOOP_FOREVER(cmpxchg_method, targetvar_p,            \
                                       cur_var, want_val, result_var)          \
    WC_CAS_WITH_RETRY_LOOP_UNTIL(cmpxchg_method, targetvar_p, cur_var,         \
                                 want_val, result_var,                         \
                                 WC_CAS_WITH_RETRY_FOREVER_CLAUSE)

/* Note, WC_CAS_WITH_RETRY_END() has no side effects -- it's just the success
 * arm that ends the loop. */
#define WC_CAS_WITH_RETRY_END } while (0)

/* Reference counting. */
typedef struct wolfSSL_RefWithMutex {
#if !defined(SINGLE_THREADED)
    wolfSSL_Mutex mutex;
#endif
    int count;
} wolfSSL_RefWithMutex;
#define wolfSSL_RefWithMutexCur(ref) ((ref).count)
#if defined(WOLFSSL_ATOMIC_OPS) && !defined(SINGLE_THREADED)
typedef struct wolfSSL_Ref {
    wolfSSL_Atomic_Int count;
} wolfSSL_Ref;
#define wolfSSL_RefCur(ref) WOLFSSL_ATOMIC_LOAD((ref).count)
#else
typedef struct wolfSSL_RefWithMutex wolfSSL_Ref;
#define wolfSSL_RefCur(ref) wolfSSL_RefWithMutexCur(ref)
#endif

#if defined(SINGLE_THREADED) || defined(WOLFSSL_ATOMIC_OPS)

#define wolfSSL_RefInit(ref, err)            \
    do {                                     \
        wolfSSL_Atomic_Int_Init(&(ref)->count, 1); \
        *(err) = 0;                          \
    } while(0)
#define wolfSSL_RefFree(ref)                 \
    do {                                     \
        wolfSSL_Atomic_Int_Init(&(ref)->count, 0); \
    } while(0)
#define wolfSSL_RefInc(ref, err)             \
    do {                                     \
        (void)wolfSSL_Atomic_Int_FetchAdd(&(ref)->count, 1); \
        *(err) = 0;                          \
    } while(0)
#define wolfSSL_RefInc2(ref, new_count, err) \
    do {                                     \
        *(new_count) = wolfSSL_Atomic_Int_AddFetch(&(ref)->count, 1); \
        *(err) = 0;                          \
    } while(0)
#define wolfSSL_RefInc_IfAtLeast(ref, cur_at_least, new_count, err)   \
    do {                                            \
        WC_ATOMIC_INT_ARG _expected_count =         \
            WOLFSSL_ATOMIC_LOAD((ref)->count);      \
        while (_expected_count >= (cur_at_least)) { \
            *(new_count) = _expected_count + 1;     \
            if (wolfSSL_Atomic_Int_CompareExchange( \
                    &(ref)->count,                  \
                    &_expected_count,               \
                    *(new_count)))                  \
                break;                              \
        }                                           \
        if (_expected_count < (cur_at_least)) {     \
            *(new_count) = _expected_count;         \
            *(err) = BAD_STATE_E;                   \
        }                                           \
        else                                        \
            *(err) = 0;                             \
    } while(0)
#define wolfSSL_RefDec(ref, isZero, err)     \
    do {                                     \
        int __prev = wolfSSL_Atomic_Int_FetchSub(&(ref)->count, 1); \
        /* __prev holds the value of count before subtracting 1 */ \
        *(isZero) = (__prev == 1);     \
        *(err) = 0;                          \
    } while(0)
#define wolfSSL_RefDec2(ref, new_count, err) \
    do {                                     \
        *(new_count) = wolfSSL_Atomic_Int_SubFetch(&(ref)->count, 1);    \
        *(err) = 0;                          \
    } while(0)
#define wolfSSL_RefDec_IfEquals(ref, current_count, new_count, err)   \
    do {                                            \
        WC_ATOMIC_INT_ARG _expected_count =         \
            WOLFSSL_ATOMIC_LOAD((ref)->count);      \
        while (_expected_count == (current_count)) {\
            *(new_count) = _expected_count - 1;     \
            if (wolfSSL_Atomic_Int_CompareExchange( \
                    &(ref)->count,                  \
                    &_expected_count,               \
                    *(new_count)))                  \
                break;                              \
        }                                           \
        if (_expected_count != (current_count)) {   \
            *(new_count) = _expected_count;         \
            *(err) = BAD_STATE_E;                   \
        }                                           \
        else                                        \
            *(err) = 0;                             \
    } while(0)

#else

#define WOLFSSL_REFCNT_ERROR_RETURN

#define wolfSSL_RefInit wolfSSL_RefWithMutexInit
#define wolfSSL_RefFree wolfSSL_RefWithMutexFree
#define wolfSSL_RefInc wolfSSL_RefWithMutexInc
#define wolfSSL_RefInc2 wolfSSL_RefWithMutexInc2
#define wolfSSL_RefInc_IfAtLeast wolfSSL_RefWithMutexInc_IfAtLeast
#define wolfSSL_RefDec wolfSSL_RefWithMutexDec
#define wolfSSL_RefDec2 wolfSSL_RefWithMutexDec2
#define wolfSSL_RefDec_IfEquals wolfSSL_RefWithMutexDec_IfEquals

#endif

#if defined(SINGLE_THREADED)

#define wolfSSL_RefWithMutexInit wolfSSL_RefInit
#define wolfSSL_RefWithMutexFree wolfSSL_RefFree
#define wolfSSL_RefWithMutexInc wolfSSL_RefInc
#define wolfSSL_RefWithMutexInc2 wolfSSL_RefInc2
#define wolfSSL_RefWithMutexInc_IfAtLeast wolfSSL_RefInc_IfAtLeast
#define wolfSSL_RefWithMutexLock(ref) 0
#define wolfSSL_RefWithMutexUnlock(ref) 0
#define wolfSSL_RefWithMutexDec wolfSSL_RefDec
#define wolfSSL_RefWithMutexDec2 wolfSSL_RefDec2
#define wolfSSL_RefWithMutexDec_IfEquals wolfSSL_RefDec_IfEquals

#else

WOLFSSL_LOCAL void wolfSSL_RefWithMutexInit(wolfSSL_RefWithMutex* ref,
                                            int* err);
WOLFSSL_LOCAL void wolfSSL_RefWithMutexFree(wolfSSL_RefWithMutex* ref);
WOLFSSL_LOCAL void wolfSSL_RefWithMutexInc(wolfSSL_RefWithMutex* ref,
                                            int* err);
WOLFSSL_LOCAL void wolfSSL_RefWithMutexInc2(wolfSSL_RefWithMutex* ref,
                                            int *new_count,
                                            int* err);
WOLFSSL_LOCAL void wolfSSL_RefWithMutexInc_IfAtLeast(wolfSSL_RefWithMutex* ref,
                                            int cur_at_least,
                                            int *new_count,
                                            int* err);
WOLFSSL_LOCAL int wolfSSL_RefWithMutexLock(wolfSSL_RefWithMutex* ref);
WOLFSSL_LOCAL int wolfSSL_RefWithMutexUnlock(wolfSSL_RefWithMutex* ref);
WOLFSSL_LOCAL void wolfSSL_RefWithMutexDec(wolfSSL_RefWithMutex* ref,
                                            int* isZero, int* err);
WOLFSSL_LOCAL void wolfSSL_RefWithMutexDec2(wolfSSL_RefWithMutex* ref,
                                            int* new_count, int* err);
WOLFSSL_LOCAL void wolfSSL_RefWithMutexDec_IfEquals(wolfSSL_RefWithMutex* ref,
                                            int current_count,
                                            int* new_count, int* err);

#endif


/* Enable crypt HW mutex for Freescale MMCAU or LTC, PIC32MZ, STM32, MAX3266X,
 * RTL8735B, NXP CASPER, NXP HashCrypt, NXP CSEc or PSoC 6 */
#if defined(FREESCALE_MMCAU) || defined(FREESCALE_LTC) || \
    defined(WOLFSSL_MICROCHIP_PIC32MZ) || \
    defined(STM32_CRYPTO) || defined(STM32_HASH) || defined(STM32_RNG) || \
    defined(WOLFSSL_MAX3266X) || defined(WOLFSSL_MAX3266X_OLD) || \
    defined(WOLFSSL_RTL8735B_HUK) || defined(WOLFSSL_SEC_QORIQ) || \
    defined(WOLFSSL_NXP_CASPER) || defined(WOLFSSL_NXP_HASHCRYPT) || \
    defined(WOLFSSL_NXP_CSEC) || defined(WOLFSSL_NRF54L_CRACEN) || \
    (defined(WOLFSSL_PSOC6_CRYPTO) && !defined(SINGLE_THREADED))
    #ifndef WOLFSSL_CRYPT_HW_MUTEX
        #define WOLFSSL_CRYPT_HW_MUTEX  1
    #endif
#endif /* FREESCALE_MMCAU */

#ifndef WOLFSSL_CRYPT_HW_MUTEX
    #define WOLFSSL_CRYPT_HW_MUTEX  0
#endif

#if (defined(WOLFSSL_NXP_CASPER) || defined(WOLFSSL_NXP_HASHCRYPT) || \
     defined(WOLFSSL_NXP_CSEC)) && \
    !defined(SINGLE_THREADED) && (WOLFSSL_CRYPT_HW_MUTEX == 0)
    #error "NXP CASPER/HashCrypt/CSEc require WOLFSSL_CRYPT_HW_MUTEX unless SINGLE_THREADED"
#endif

#if WOLFSSL_CRYPT_HW_MUTEX
    /* wolfSSL_CryptHwMutexInit is called on first wolfSSL_CryptHwMutexLock,
       however it's recommended to call this directly on Hw init to avoid possible
       race condition where two calls to wolfSSL_CryptHwMutexLock are made at
       the same time. */
    WOLFSSL_LOCAL int wolfSSL_CryptHwMutexInit(void);
    WOLFSSL_LOCAL int wolfSSL_CryptHwMutexLock(void);
    WOLFSSL_LOCAL int wolfSSL_CryptHwMutexUnLock(void);
#else
    /* Define stubs, since HW mutex is disabled */
    #define wolfSSL_CryptHwMutexInit()      0 /* Success */
    #define wolfSSL_CryptHwMutexLock()      0 /* Success */
    #define wolfSSL_CryptHwMutexUnLock()    (void)0 /* Success */
#endif /* WOLFSSL_CRYPT_HW_MUTEX */

#if defined(WOLFSSL_ALGO_HW_MUTEX) && (defined(NO_RNG_MUTEX) && \
        defined(NO_AES_MUTEX) && defined(NO_HASH_MUTEX) && defined(NO_PK_MUTEX))
        #error WOLFSSL_ALGO_HW_MUTEX does not support having all mutexes off
#endif
/* To support HW that can do different Crypto in parallel */
#if WOLFSSL_CRYPT_HW_MUTEX && defined(WOLFSSL_ALGO_HW_MUTEX)
    typedef enum {
        #ifndef NO_RNG_MUTEX
        rng_mutex,
        #endif
        #ifndef NO_AES_MUTEX
        aes_mutex,
        #endif
        #ifndef NO_HASH_MUTEX
        hash_mutex,
        #endif
        #ifndef NO_PK_MUTEX
        pk_mutex,
        #endif
    } hw_mutex_algo;
#endif

/* If algo mutex is off, or WOLFSSL_ALGO_HW_MUTEX is not define, default */
/* to using the generic wolfSSL_CryptHwMutex */
#if (!defined(NO_RNG_MUTEX) && defined(WOLFSSL_ALGO_HW_MUTEX)) && \
    WOLFSSL_CRYPT_HW_MUTEX
    WOLFSSL_LOCAL int wolfSSL_HwRngMutexInit(void);
    WOLFSSL_LOCAL int wolfSSL_HwRngMutexLock(void);
    WOLFSSL_LOCAL int wolfSSL_HwRngMutexUnLock(void);
#else
    #define wolfSSL_HwRngMutexInit    wolfSSL_CryptHwMutexInit
    #define wolfSSL_HwRngMutexLock    wolfSSL_CryptHwMutexLock
    #define wolfSSL_HwRngMutexUnLock  wolfSSL_CryptHwMutexUnLock
#endif /* !defined(NO_RNG_MUTEX) && defined(WOLFSSL_ALGO_HW_MUTEX) */

#if (!defined(NO_AES_MUTEX) && defined(WOLFSSL_ALGO_HW_MUTEX)) && \
    WOLFSSL_CRYPT_HW_MUTEX
    WOLFSSL_LOCAL int wolfSSL_HwAesMutexInit(void);
    WOLFSSL_LOCAL int wolfSSL_HwAesMutexLock(void);
    WOLFSSL_LOCAL int wolfSSL_HwAesMutexUnLock(void);
#else
    #define wolfSSL_HwAesMutexInit    wolfSSL_CryptHwMutexInit
    #define wolfSSL_HwAesMutexLock    wolfSSL_CryptHwMutexLock
    #define wolfSSL_HwAesMutexUnLock  wolfSSL_CryptHwMutexUnLock
#endif /* !defined(NO_AES_MUTEX) && defined(WOLFSSL_ALGO_HW_MUTEX) */

#if (!defined(NO_HASH_MUTEX) && defined(WOLFSSL_ALGO_HW_MUTEX)) && \
    WOLFSSL_CRYPT_HW_MUTEX
    WOLFSSL_LOCAL int wolfSSL_HwHashMutexInit(void);
    WOLFSSL_LOCAL int wolfSSL_HwHashMutexLock(void);
    WOLFSSL_LOCAL int wolfSSL_HwHashMutexUnLock(void);
#else
    #define wolfSSL_HwHashMutexInit   wolfSSL_CryptHwMutexInit
    #define wolfSSL_HwHashMutexLock   wolfSSL_CryptHwMutexLock
    #define wolfSSL_HwHashMutexUnLock wolfSSL_CryptHwMutexUnLock
#endif /* !defined(NO_HASH_MUTEX) && defined(WOLFSSL_ALGO_HW_MUTEX) */

#if (!defined(NO_PK_MUTEX) && defined(WOLFSSL_ALGO_HW_MUTEX)) && \
    WOLFSSL_CRYPT_HW_MUTEX
    WOLFSSL_LOCAL int wolfSSL_HwPkMutexInit(void);
    WOLFSSL_LOCAL int wolfSSL_HwPkMutexLock(void);
    WOLFSSL_LOCAL int wolfSSL_HwPkMutexUnLock(void);
#else
    #define wolfSSL_HwPkMutexInit     wolfSSL_CryptHwMutexInit
    #define wolfSSL_HwPkMutexLock     wolfSSL_CryptHwMutexLock
    #define wolfSSL_HwPkMutexUnLock   wolfSSL_CryptHwMutexUnLock
#endif /* !defined(NO_PK_MUTEX) && defined(WOLFSSL_ALGO_HW_MUTEX) */

/* Mutex functions */
#ifndef WC_MUTEX_OPS_INLINE
    WOLFSSL_API int wc_InitMutex(wolfSSL_Mutex* m);
    WOLFSSL_API int wc_FreeMutex(wolfSSL_Mutex* m);
    WOLFSSL_API int wc_LockMutex(wolfSSL_Mutex* m);
    WOLFSSL_API int wc_UnLockMutex(wolfSSL_Mutex* m);

#endif /* !WC_MUTEX_OPS_INLINE */

/* A lock that survives fork().  It is held with a POSIX unnamed semaphore
 * because sem_post() is the only unlock a fork child may legally call
 * (signal-safety(7); fork(2) limits the child to async-signal-safe calls).
 * The object is opaque: callers hold only a pointer. */
typedef struct wc_ForkLock wc_ForkLock;
/* What the prepare handler did with a lock, so parent and child finish
 * exactly that. */
enum {
    WC_FORK_LOCK_UNTAKEN = 0,   /* prepare left it alone */
    WC_FORK_LOCK_TAKEN   = 1,   /* prepare took it, so give it back */
    WC_FORK_LOCK_OWNED   = 2    /* the forking thread was already holding it */
};
WOLFSSL_LOCAL int  wc_ForkLockInit(void);          /* from wolfCrypt_Init */
WOLFSSL_LOCAL int  wc_ForkLock_New(wc_ForkLock** lock, void* heap);
/* An outer lock's holder may make or use an RNG while it holds it. */
WOLFSSL_LOCAL int  wc_ForkLock_New_ex(wc_ForkLock** lock, void* heap,
                                      int outer);
WOLFSSL_LOCAL void wc_ForkLock_Free(wc_ForkLock** lock);
/* Exit() is for a caller whose Enter() returned 0, once.  Calling it after a
 * failed Enter() posts a lock this caller never took, so two threads could
 * then hold it at the same time. */
WOLFSSL_API   int  wc_ForkLock_Enter(wc_ForkLock* lock);
WOLFSSL_API   void wc_ForkLock_Exit(wc_ForkLock* lock);
/* For tests: force the lock to fail closed. */
WOLFSSL_API   void wc_ForkLock_SetBroken(wc_ForkLock* lock, int broken);
/* Failing closed, as in a child forked while another thread held it. */
WOLFSSL_LOCAL int  wc_ForkLock_Broken(wc_ForkLock* lock);
WOLFSSL_LOCAL void wc_PinImage(void* fn);          /* keeps fn's image mapped */
/* Cancellation off while a lock is held: a reseed reads a device, which is a
 * cancellation point.  Both are no-ops where the platform has no cancel. */
WOLFSSL_LOCAL int  wc_CancelDisable(void);         /* returns the old state */
WOLFSSL_LOCAL void wc_CancelRestore(int state);
WOLFSSL_API wolfSSL_Mutex* wc_InitAndAllocMutex(void);
#ifndef WOLFSSL_MUTEX_INITIALIZER
    /* wc_MutexOnceFlag states: not created, being created, created. */
    #define WC_MUTEX_UNINIT_ONCE 0U
    #define WC_MUTEX_BUSY_ONCE   1U
    #define WC_MUTEX_READY_ONCE  2U
    /* Election state for wc_local_InitMutexOnce(). Define objects with
     * WOLFSSL_ATOMIC_INITIALIZER(0) and only touch them through
     * WOLFSSL_ATOMIC_LOAD/STORE. */
    #if defined(WOLFSSL_ATOMIC_OPS) && !defined(SINGLE_THREADED)
        typedef wolfSSL_Atomic_Uint wc_MutexOnceFlag;
    #else
        typedef unsigned int wc_MutexOnceFlag;
    #endif
    WOLFSSL_LOCAL int wc_local_InitMutexOnce(wolfSSL_Mutex* m,
        wc_MutexOnceFlag* flag);
#endif
#ifndef WC_RWLOCK_OPS_INLINE
    /* RwLock functions. Fallback to Mutex when not implemented explicitly. */
    WOLFSSL_API int wc_InitRwLock(wolfSSL_RwLock* m);
    WOLFSSL_API int wc_FreeRwLock(wolfSSL_RwLock* m);
    WOLFSSL_API int wc_LockRwLock_Wr(wolfSSL_RwLock* m);
    WOLFSSL_API int wc_LockRwLock_Rd(wolfSSL_RwLock* m);
    WOLFSSL_API int wc_UnLockRwLock(wolfSSL_RwLock* m);
#endif
#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER)
/* dynamically set which mutex to use. unlock / lock is controlled by flag */
typedef void (mutex_cb)(int flag, int type, const char* file, int line);

WOLFSSL_API int wc_LockMutex_ex(int flag, int type, const char* file, int line);
WOLFSSL_API int wc_SetMutexCb(mutex_cb* cb);
WOLFSSL_API mutex_cb* wc_GetMutexCb(void);
#endif

/* Internal APIs for counting initialization depth, with deallocation races
 * fully mitigated.  Used by wolfCrypt_Init() and wolfCrypt_Cleanup().
 */
#ifdef WOLFSSL_ATOMIC_OPS
    typedef wolfSSL_Atomic_Uint wc_init_state_t;
    #define WC_INIT_STATE_INITIALIZER WOLFSSL_ATOMIC_INITIALIZER(0)
#else
    typedef WC_ATOMIC_UINT_ARG wc_init_state_t;
    #define WC_INIT_STATE_INITIALIZER 0
#endif
#define WC_DECLARE_INIT_STATE(x) wc_init_state_t x = WC_INIT_STATE_INITIALIZER
#define WC_INIT_STATE_UNINITED 0U
#define WC_INIT_STATE_INITING 1U
#define WC_INIT_STATE_INITED 2U
#define WC_INIT_STATE_CLEANING_UP 3U
#define WC_INIT_STATE_BAD_STATE 4U
#define WC_INIT_STATE_STATE_BITS 3
#define WC_INIT_STATE_COUNT_BITS ((sizeof(WC_ATOMIC_UINT_ARG) * 8) - WC_INIT_STATE_STATE_BITS)
union wc_init_state_bitfields {
    WC_ATOMIC_UINT_ARG u;
    struct {
        WC_ATOMIC_UINT_ARG state:WC_INIT_STATE_STATE_BITS;
        WC_ATOMIC_UINT_ARG count:WC_INIT_STATE_COUNT_BITS;
    } c;
};
/* Modules with no provisions for cleanup after a partially successful init need
 * to enter a degraded state, returning BAD_STATE_E to the caller, signaling
 * that restart is needed.  This macro should only be called while
 * _STATE_INITING (after wc_local_InitUp() returns _STATE_INITING and before
 * wc_local_InitUpDone()), to assure the store is uncontended.
 */
#define WC_INIT_STATE_RAISE_BAD_STATE(x) do {                     \
        union wc_init_state_bitfields _x;                         \
        _x.u = WOLFSSL_ATOMIC_LOAD(x);                            \
        _x.c.state = WC_INIT_STATE_BAD_STATE;                     \
        WOLFSSL_ATOMIC_STORE(x, _x.u);                            \
    } while (0)
/* wc_local_InitUp() opens the critical span of an init sequence. */
WOLFSSL_LOCAL int wc_local_InitUp(wc_init_state_t *s);
/* wc_local_InitUpDone() closes the critical span of an init sequence. */
WOLFSSL_LOCAL int wc_local_InitUpDone(wc_init_state_t *s);
/* wc_local_InitDown() opens the critical span of a cleanup sequence. */
WOLFSSL_LOCAL int wc_local_InitDown(wc_init_state_t *s);
/* wc_local_InitDownDone() closes the critical span of a cleanup sequence. */
WOLFSSL_LOCAL int wc_local_InitDownDone(wc_init_state_t *s);

/* main crypto initialization function */
WOLFSSL_ABI WOLFSSL_API int wolfCrypt_Init(void);
WOLFSSL_ABI WOLFSSL_API int wolfCrypt_Cleanup(void);

#ifdef WOLFSSL_TRACK_MEMORY_VERBOSE
    WOLFSSL_API long wolfCrypt_heap_peakAllocs_checkpoint(void);
    WOLFSSL_API long wolfCrypt_heap_peakBytes_checkpoint(void);
#endif


/* FILESYSTEM SECTION */
/* filesystem abstraction layer, used by ssl.c */
#ifndef NO_FILESYSTEM

#if defined(EBSNET)
    #include "vfapi.h"
    #include "vfile.h"

    int ebsnet_fseek(int a, long b, int c); /* Not prototyped in vfile.h per
                                             * EBSnet feedback */

    #define XFILE                    int
    #define XFOPEN(NAME, MODE)       vf_open((const char *)NAME, VO_RDONLY, 0)
    #define XFSEEK                   ebsnet_fseek
    #define XFTELL                   vf_tell
    #define XFREAD(BUF, SZ, AMT, FD) vf_read(FD, BUF, SZ*AMT)
    #define XFWRITE(BUF, SZ, AMT, FD) vf_write(FD, BUF, SZ*AMT)
    #define XFCLOSE                  vf_close
    #define XSEEK_SET                VSEEK_SET
    #define XSEEK_END                VSEEK_END
    #define XBADFILE                 -1
    #define XFGETS(b,s,f)            -2 /* Not ported yet */
    #define XSNPRINTF rtp_snprintf
    #define XFPRINTF fprintf

#elif defined(FREESCALE_MQX) || defined(FREESCALE_KSDK_MQX)
    #define XFILE                   MQX_FILE_PTR
    #define XFOPEN                  fopen
    #define XFSEEK                  fseek
    #define XFTELL                  ftell
    #define XFREAD                  fread
    #define XFWRITE                 fwrite
    #define XFCLOSE                 fclose
    #define XSEEK_SET               IO_SEEK_SET
    #define XSEEK_END               IO_SEEK_END
    #define XBADFILE                NULL
    #define XFGETS                  fgets
    #define XFPRINTF                fprintf

#elif defined(WOLFSSL_DEOS)
    #define NO_FILESYSTEM
    #warning "TODO - DDC-I Certifiable Fast File System for Deos is not integrated"
#elif defined(MICRIUM)
    #include <fs_api.h>
    #define XFILE      FS_FILE*
    #define XFOPEN     fs_fopen
    #define XFSEEK     fs_fseek
    #define XFTELL     fs_ftell
    #define XFREAD     fs_fread
    #define XFWRITE    fs_fwrite
    #define XFCLOSE    fs_fclose
    #define XSEEK_SET  FS_SEEK_SET
    #define XSEEK_END  FS_SEEK_END
    #define XBADFILE   NULL
    #define XFGETS(b,s,f) -2 /* Not ported yet */

#elif defined(WOLFSSL_NUCLEUS_1_2)
    #include "fal/inc/fal.h"
    #define XFILE      FILE*
    #define XFOPEN     fopen
    #define XFSEEK     fseek
    #define XFTELL     ftell
    #define XFREAD     fread
    #define XFWRITE    fwrite
    #define XFCLOSE    fclose
    #define XSEEK_SET  PSEEK_SET
    #define XSEEK_END  PSEEK_END
    #define XBADFILE   NULL

#elif defined(WOLFSSL_ZEPHYR)
    #ifdef __cplusplus
        }  /* extern "C" */
    #endif

    #include <zephyr/fs/fs.h>

    #ifdef __cplusplus
        extern "C" {
    #endif

    #define XFILE      struct fs_file_t*

    /* These are our wrappers for opening and closing files to
     * make the API more POSIX like. */
    XFILE z_fs_open(const char* filename, const char* mode);
    int z_fs_close(XFILE file);
    int z_fs_rewind(XFILE file);

    #define XFOPEN              z_fs_open
    #define XFCLOSE             z_fs_close
    #define XFFLUSH             fs_sync
    #define XFSEEK              fs_seek
    #define XFTELL              fs_tell
    #define XFREWIND            z_fs_rewind
    #define XFREAD(P,S,N,F)     fs_read(F, P, S*N)
    #define XFWRITE(P,S,N,F)    fs_write(F, P, S*N)
    #define XSEEK_SET           FS_SEEK_SET
    #define XSEEK_END           FS_SEEK_END
    #define XBADFILE            NULL
    #define XBADFD              (-1)
    #define XFGETS(b,s,f)       -2 /* Not ported yet */

    #define XSTAT               fs_stat
    #define XSTAT_TYPE          struct fs_dirent
    #define XS_ISREG(s)         (s == FS_DIR_ENTRY_FILE)
    #define SEPARATOR_CHAR      ':'

#elif defined(WOLFSSL_TELIT_M2MB)
    #define XFILE                    INT32
    #define XFOPEN(NAME, MODE)       m2mb_fs_open((NAME), 0, (MODE))
    #define XFSEEK(F, O, W)          m2mb_fs_lseek((F), (O), (W))
    #define XFTELL(F)                m2mb_fs_lseek((F), 0, M2MB_SEEK_END)
    #define XFREAD(BUF, SZ, AMT, F)  m2mb_fs_read((F), (BUF), (SZ)*(AMT))
    #define XFWRITE(BUF, SZ, AMT, F) m2mb_fs_write((F), (BUF), (SZ)*(AMT))
    #define XFCLOSE                  m2mb_fs_close
    #define XSEEK_SET                M2MB_SEEK_SET
    #define XSEEK_END                M2MB_SEEK_END
    #define XBADFILE                 -1
    #define XFGETS(b,s,f)            -2 /* Not ported yet */

#elif defined (WOLFSSL_XILINX)
    #include "xsdps.h"
    #include "ff.h"

    /* workaround to declare variable and provide type */
    #define XFILE                    FIL curFile; FIL*
    #define XFOPEN(NAME, MODE)       ({ FRESULT res; res = f_open(&curFile, (NAME), (FA_OPEN_ALWAYS | FA_WRITE | FA_READ)); (res == FR_OK) ? &curFile : NULL; })
    #define XFSEEK(F, O, W)          f_lseek((F), (O))
    #define XFTELL(F)                f_tell((F))
    #define XFREAD(BUF, SZ, AMT, F)  ({ FRESULT res; UINT br; res = f_read((F), (BUF), (SZ)*(AMT), &br); (void)br; res; })
    #define XFWRITE(BUF, SZ, AMT, F) ({ FRESULT res; UINT written; res = f_write((F), (BUF), (SZ)*(AMT), &written); (void)written; res; })
    #define XFCLOSE(F)               f_close((F))
    #define XSEEK_SET                0
    #define XSEEK_END                0
    #define XBADFILE                 NULL
    #define XFGETS(b,s,f)            f_gets((b), (s), (f))
#elif defined (_WIN32_WCE)
    /* stdio, WINCE case */
    #include <stdio.h>
    #define XFILE      FILE*
    #define XFOPEN     fopen
    #define XFDOPEN    fdopen
    #define XFSEEK     fseek
    #define XFTELL     ftell
    #define XFREAD     fread
    #define XFWRITE    fwrite
    #define XFCLOSE    fclose
    #define XSEEK_SET  SEEK_SET
    #define XSEEK_END  SEEK_END
    #define XBADFILE   NULL
    #define XFGETS     fgets
    #define XVSNPRINTF _vsnprintf

#elif defined(FUSION_RTOS)
    #include <fclstdio.h>
    #include <fclunistd.h>
    #include <fcldirent.h>
    #include <sys/fclstat.h>
    #include <fclstring.h>
    #include <fcl_os.h>
    #define XFILE     FCL_FILE*
    #define XFOPEN    FCL_FOPEN
    #define XFSEEK    FCL_FSEEK
    #define XFTELL    FCL_FTELL
    #define XFREAD    FCL_FREAD
    #define XFWRITE   FCL_FWRITE
    #define XFCLOSE   FCL_FCLOSE
    #define XSEEK_SET SEEK_SET
    #define XSEEK_END SEEK_END
    #define XBADFILE  NULL
    #define XFGETS    FCL_FGETS
    #define XFPUTS    FCL_FPUTS
    #define XFPRINTF  FCL_FPRINTF
    #define XVFPRINTF FCL_VFPRINTF
    #define XVSNPRINTF  FCL_VSNPRINTF
    #define XSNPRINTF  FCL_SNPRINTF
    #define XSPRINTF  FCL_SPRINTF
    #define DIR       FCL_DIR
    #define stat      FCL_STAT
    #define opendir   FCL_OPENDIR
    #define closedir  FCL_CLOSEDIR
    #define readdir   FCL_READDIR
    #define dirent    fclDirent
    #define strncasecmp FCL_STRNCASECMP

    /* FUSION SPECIFIC ERROR CODE */
    #define FUSION_IO_SEND_E FCL_EWOULDBLOCK

#elif defined(WOLFSSL_USER_FILESYSTEM)
    /* To be defined in user_settings.h */
#else
    /* stdio, default case */
    #include <stdio.h>
    #define XFILE      FILE*
    #if defined(WOLFSSL_MDK_ARM)
        extern FILE * wolfSSL_fopen(const char *name, const char *mode) ;
        #define XFOPEN     wolfSSL_fopen
    #else
        #define XFOPEN     fopen
    #endif
    #define XFDOPEN    fdopen
    #define XFSEEK     fseek
    #define XFTELL     ftell
    #define XFREAD     fread
    #define XFWRITE    fwrite
    #define XFCLOSE    fclose
    #define XSEEK_SET  SEEK_SET
    #define XSEEK_END  SEEK_END
    #define XBADFILE   NULL
    #define XBADFD     (-1)
    #define XFGETS     fgets
    #define XFPRINTF   fprintf
    #define XFFLUSH    fflush
    #define XFEOF(fp)  feof(fp)
    #define XFERROR(fp) ferror(fp)
    #define XCLEARERR(fp) clearerr(fp)

    #if !defined(NO_WOLFSSL_DIR)\
        && !defined(WOLFSSL_NUCLEUS) && !defined(WOLFSSL_NUCLEUS_1_2)
        #if defined(__WATCOMC__)
            #include <unistd.h>
            #include <sys/stat.h>
            #define XWRITE      write
            #define XREAD       read
            #define XCLOSE      close
            #define XSTAT       stat
            #define XS_ISREG(s) S_ISREG(s)
            #if defined(__UNIX__)
                #include <dirent.h>
                #define SEPARATOR_CHAR ':'
            #else
                #include <direct.h>
                #define SEPARATOR_CHAR ';'
            #endif
            #if defined(__NT__)
                #define XALTHOMEVARNAME "USERPROFILE"
            #endif
        #elif defined(USE_WINDOWS_API)
            #include <io.h>
            #include <sys/stat.h>
            #ifndef XSTAT
                #define XSTAT       _stat
            #endif
            #define XS_ISREG(s) (s & _S_IFREG)
            #define SEPARATOR_CHAR ';'
            #define XWRITE      _write
            #define XREAD       _read
            #define XALTHOMEVARNAME "USERPROFILE"

        #elif defined(ARDUINO)
            #ifndef XSTAT
                #define XSTAT       _stat
            #endif
            #define XS_ISREG(s) (s & _S_IFREG)
            #define SEPARATOR_CHAR ';'

        #elif defined(INTIME_RTOS)
            #include <sys/stat.h>
            #ifndef XSTAT
            #define XSTAT _stat64
            #endif
            #define XS_ISREG(s) S_ISREG(s)
            #define SEPARATOR_CHAR ';'
            #define XWRITE      write
            #define XREAD       read
            #define XCLOSE      close

        #elif defined(WOLFSSL_TELIT_M2MB)
            #ifndef XSTAT
            #define XSTAT       m2mb_fs_stat
            #endif
            #define XS_ISREG(s) (s & M2MB_S_IFREG)
            #define SEPARATOR_CHAR ':'

        #else
            #include <dirent.h>
            #include <unistd.h>
            #include <sys/stat.h>
            #define XWRITE      write
            #define XREAD       read
            #define XCLOSE      close
            #ifndef XSTAT
            #define XSTAT       stat
            #endif
            #define XS_ISREG(s) S_ISREG(s)
            #define SEPARATOR_CHAR ':'
        #endif

        #ifndef XSTAT_TYPE
            #define XSTAT_TYPE struct XSTAT
        #endif
    #endif /* !NO_WOLFSSL_DIR !WOLFSSL_NUCLEUS !WOLFSSL_NUCLEUS_1_2 */
#endif

    #ifndef MAX_FILENAME_SZ
        #define MAX_FILENAME_SZ (260 + 1) /* max file name length */
    #endif
    #ifndef MAX_PATH
        #define MAX_PATH (260 + 1)
    #endif
    #ifndef XFEOF
        #define XFEOF(fp)  0
    #endif
    #ifndef XFERROR
        #define XFERROR(fp) 0
    #endif
    #ifndef XCLEARERR
        #define XCLEARERR(fp) WC_DO_NOTHING
    #endif

    WOLFSSL_API int wc_FileLoad(const char* fname, unsigned char** buf,
        size_t* bufLen, void* heap);

#if !defined(NO_WOLFSSL_DIR) && !defined(WOLFSSL_NUCLEUS) && \
    !defined(WOLFSSL_NUCLEUS_1_2)
    typedef struct ReadDirCtx {
    #ifdef USE_WINDOWS_API
        WIN32_FIND_DATAA FindFileData;
        HANDLE hFind;
        XSTAT_TYPE s;
    #elif defined(WOLFSSL_ZEPHYR)
        struct fs_dirent entry;
        struct fs_dir_t  dir;
        struct fs_dirent s;
        struct fs_dir_t* dirp;

    #elif defined(WOLFSSL_TELIT_M2MB)
        M2MB_DIR_T* dir;
        struct M2MB_DIRENT* entry;
        struct M2MB_STAT s;
    #elif defined(INTIME_RTOS)
        struct stat64 s;
        struct _find64 FindFileData;
        #define IntimeFindFirst(name, data) (0 == _findfirst64(name, data))
        #define IntimeFindNext(data)  (0 == _findnext64(data))
        #define IntimeFindClose(data) (0 == _findclose64(data))
        #define IntimeFilename(ctx)   ctx->FindFileData.f_filename
    #elif defined(ARDUINO)
        /* TODO: board specific features */
    #else
        struct dirent* entry;
        DIR*   dir;
        XSTAT_TYPE s;
    #endif
        char name[MAX_FILENAME_SZ];
    } ReadDirCtx;

    #define WC_READDIR_NOFILE (-1)

    WOLFSSL_API int wc_ReadDirFirst(ReadDirCtx* ctx, const char* path, char** name);
    WOLFSSL_API int wc_ReadDirNext(ReadDirCtx* ctx, const char* path, char** name);
    WOLFSSL_API void wc_ReadDirClose(ReadDirCtx* ctx);
#endif /* !NO_WOLFSSL_DIR */
    #define WC_ISFILEEXIST_NOFILE (-1)

    WOLFSSL_API int wc_FileExists(const char* fname);

#endif /* !NO_FILESYSTEM */

/* Defaults, user may over-ride with user_settings.h or in a porting section
 * above
 */
#ifndef XVFPRINTF
    #define XVFPRINTF  vfprintf
#endif
#ifndef XVSNPRINTF
    #define XVSNPRINTF vsnprintf
#endif
#ifndef XVSPRINTF
    #define XVSPRINTF  vsprintf
#endif
#ifndef XFPUTS
    #define XFPUTS     fputs
#endif
#ifndef XSPRINTF
    #define XSPRINTF   sprintf
#endif

#ifdef USE_WINDOWS_API
    #ifndef SOCKET_T
        #ifdef __MINGW64__
            typedef size_t SOCKET_T;
        #else
            typedef unsigned int SOCKET_T;
        #endif
    #endif
    #ifndef SOCKET_INVALID
        #define SOCKET_INVALID INVALID_SOCKET
    #endif
#else
    #ifndef SOCKET_T
        typedef int SOCKET_T;
    #endif
    #ifndef SOCKET_INVALID
        #define SOCKET_INVALID (-1)
    #endif
#endif

/* MIN/MAX MACRO SECTION */
/* Windows API defines its own min() macro. */
#if defined(USE_WINDOWS_API)
    /* Windows min/max are not CT and reevaluate arguments -- mask them out for
     * the library, unless explicitly requested to keep.
     * WC_USE_WINDOWS_NATIVE_MINMAX also allows user-supplied min/max. */
    #if defined(BUILDING_WOLFSSL) && !defined(WC_USE_WINDOWS_NATIVE_MINMAX)
        #undef min
        #undef WOLFSSL_HAVE_MIN
        #undef max
        #undef WOLFSSL_HAVE_MAX
    #else
        #if defined(min) || defined(WOLFSSL_MYSQL_COMPATIBLE)
            #undef  WOLFSSL_HAVE_MIN
            #define WOLFSSL_HAVE_MIN
        #endif /* min */
        #if defined(max) || defined(WOLFSSL_MYSQL_COMPATIBLE)
            #undef  WOLFSSL_HAVE_MAX
            #define WOLFSSL_HAVE_MAX
        #endif /* max */
    #endif
#endif /* USE_WINDOWS_API */

#ifdef __QNXNTO__
    #define WOLFSSL_HAVE_MIN
    #define WOLFSSL_HAVE_MAX
#endif

/* TIME SECTION */
/* Time functions */
#ifndef NO_ASN_TIME
#if defined(USER_TIME)
    /* Use our gmtime and time_t/struct tm types.
       Only needs seconds since EPOCH using XTIME function.
       time_t XTIME(time_t * timer) {}
    */
    #define WOLFSSL_GMTIME
    #ifndef HAVE_TM_TYPE
        #define USE_WOLF_TM
    #endif
    #ifndef HAVE_TIME_T_TYPE
        #define USE_WOLF_TIME_T
    #endif

#elif defined(TIME_OVERRIDES)
    /* User-supplied override XTIME() and XGMTIME() functionality.
     *
     * Requires user-supplied macro definitions for XTIME() and XGMTIME(),
     * mapping to function with signatures time_t time_f(time_t * timer) and
     * struct tm* gmtime_f(const time_t* timer, struct tm* tmp) respectively.
     */
    #ifndef XTIME
            #error TIME_OVERRIDES requires a user-supplied XTIME definition.
    #endif
    #ifndef XGMTIME
            #error TIME_OVERRIDES requires a user-supplied XGMTIME definition.
    #endif
    #ifndef HAVE_TIME_T_TYPE
        #define USE_WOLF_TIME_T
    #endif
    #ifndef HAVE_TM_TYPE
        #define USE_WOLF_TM
    #endif
    #define NEED_TMP_TIME

#elif defined(WOLFSSL_XILINX)
    #ifndef XTIME
        #define XTIME(t1)       xilinx_time((t1))
    #endif
    #include <time.h>
    time_t xilinx_time(time_t * timer);

#elif defined(HAVE_RTP_SYS)
    #include "os.h"           /* dc_rtc_api needs    */
    #include "dc_rtc_api.h"   /* to get current time */

    /* uses partial <time.h> structures */
    #define XTIME(tl)       0
    #define XGMTIME(c, t)   rtpsys_gmtime((c))

#elif defined(WOLFSSL_DEOS) || defined(WOLFSSL_DEOS_RTEMS)
    #include <time.h>
        #ifndef XTIME
            extern time_t deos_time(time_t* timer);
            #define XTIME(t1) deos_time((t1))
        #endif
#elif defined(WOLFSSL_OPTEE)
    /* The TA is built -nostdinc, so this is libutils' time.h: time_t only,
     * no struct tm. */
    #include <time.h>
    /* The normal world owns this clock, so it is attacker influenced: fit
     * for freshness, not for certificate validity. Hence NO_ASN_TIME in the
     * WOLFSSL_OPTEE settings block. */
    #ifndef XTIME
        extern time_t optee_time(time_t* timer);
        #define XTIME(t1)   optee_time((t1))
    #endif
    #define WOLFSSL_GMTIME
    #define USE_WOLF_TM

#elif defined(MICRIUM)
    #include <clk.h>
    #include <time.h>
    #define XTIME(t1)       micrium_time((t1))
    #define WOLFSSL_GMTIME

#elif defined(MICROCHIP_TCPIP_V5) || defined(MICROCHIP_TCPIP)
    #include <time.h>
    extern time_t pic32_time(time_t* timer);
    #define XTIME(t1)       pic32_time((t1))
    #define XGMTIME(c, t)   gmtime((c))

#elif defined(FREESCALE_RTC)
    #include <time.h>
        #include "fsl_rtc.h"
        #ifndef XTIME
        #define XTIME(t1) fsl_time((t1))
    #endif
#elif defined(FREESCALE_SNVS_RTC)
    #include <time.h>
    #include "fsl_snvs_hp.h"
    time_t fsl_time(time_t* t);
    #ifndef XTIME
        #define XTIME(t1) fsl_time((t1))
    #endif
#elif defined(FREESCALE_MQX) || defined(FREESCALE_KSDK_MQX)
    #ifdef FREESCALE_MQX_4_0
        #include <time.h>
        extern time_t mqx_time(time_t* timer);
    #else
        #define HAVE_GMTIME_R
    #endif
    #define XTIME(t1)       mqx_time((t1))

#elif defined(FREESCALE_KSDK_BM) || defined(FREESCALE_FREE_RTOS) || defined(FREESCALE_KSDK_FREERTOS)
    #include <time.h>
    #ifndef XTIME
        /*extern time_t ksdk_time(time_t* timer);*/
        #define XTIME(t1)   ksdk_time((t1))
    #endif
    #define XGMTIME(c, t)   gmtime((c))

#elif defined(WOLFSSL_ATMEL) && defined(WOLFSSL_ATMEL_TIME)
    #define XTIME(t1)       atmel_get_curr_time_and_date((t1))
    #define WOLFSSL_GMTIME
    #define USE_WOLF_TM
    #define USE_WOLF_TIME_T

#elif defined(WOLFSSL_WICED)
    #include <time.h>
    time_t wiced_pseudo_unix_epoch_time(time_t * timer);
    #define XTIME(t1)       wiced_pseudo_unix_epoch_time((t1))
    #define HAVE_GMTIME_R

#elif defined(IDIRECT_DEV_TIME)
    /*Gets the timestamp from cloak software owned by VT iDirect
    in place of time() from <time.h> */
    #include <time.h>
    #define XTIME(t1)       idirect_time((t1))
    #define XGMTIME(c, t)   gmtime((c))

#elif defined(_WIN32_WCE)
    #define _WINSOCKAPI_ /* block inclusion of winsock.h header file */
    #include <windows.h>
    #undef _WINSOCKAPI_ /* undefine it for MINGW winsock2.h header file */
    #include <stdlib.h> /* For file system */

    time_t windows_time(time_t* timer);

    #define FindNextFileA(h, d) FindNextFile(h, (LPWIN32_FIND_DATAW) d)
    #define FindFirstFileA(fn, d) FindFirstFile((LPCWSTR) fn, \
                                                (LPWIN32_FIND_DATAW) d)
    #define XTIME(t1)       windows_time((t1))
    #define WOLFSSL_GMTIME

    /* if struct tm is not defined in WINCE SDK */
    #ifndef _TM_DEFINED
        struct tm {
            int tm_sec;     /* seconds */
            int tm_min;     /* minutes */
            int tm_hour;    /* hours */
            int tm_mday;    /* day of month (month specific) */
            int tm_mon;     /* month */
            int tm_year;    /* year */
            int tm_wday;    /* day of week (out of 1-7)*/
            int tm_yday;    /* day of year (out of 365) */
            int tm_isdst;   /* is it daylight savings */
            };
            #define _TM_DEFINED
    #endif

#elif defined(WOLFSSL_ZEPHYR)
    #ifdef __cplusplus
        }  /* extern "C" */
    #endif

    #if KERNEL_VERSION_NUMBER >= 0x40300
        #include <time.h>
    #elif KERNEL_VERSION_NUMBER >= 0x30100
        #include <zephyr/posix/time.h>
    #else
        #include <posix/time.h>
    #endif

    #if defined(CONFIG_RTC)
        #if defined(CONFIG_PICOLIBC) || defined(CONFIG_NEWLIB_LIBC)
            #include <zephyr/drivers/rtc.h>
        #else
            #warning "RTC support needs picolibc or newlib (nano)"
        #endif
    #endif

    #ifdef __cplusplus
        extern "C" {
    #endif

    time_t z_time(time_t *timer);

    #define XTIME(tl)       z_time((tl))
    #define XGMTIME(c, t)   gmtime((c))

#elif defined(WOLFSSL_TELIT_M2MB)
    typedef long time_t;
    extern time_t m2mb_xtime(time_t * timer);
    #define XTIME(tl)       m2mb_xtime((tl))
    #ifdef WOLFSSL_TLS13
        extern time_t m2mb_xtime_ms(time_t * timer);
        #define XTIME_MS(tl)    m2mb_xtime_ms((tl))
    #endif
    #ifndef NO_CRYPT_BENCHMARK
        extern double m2mb_xtime_bench(int reset);
        #define WOLFSSL_CURRTIME_REMAP m2mb_xtime_bench
    #endif
    #define XGMTIME(c, t)   gmtime((c))
    #define WOLFSSL_GMTIME
    #define USE_WOLF_TM

#elif defined(WOLFSSL_LINUXKM)

    /* definitions are in linuxkm/linuxkm_wc_port.h */

#elif defined(WOLFSSL_BSDKM)

    /* definitions are in bsdkm/bsdkm_wc_port.h */

#elif defined(HAL_RTC_MODULE_ENABLED)
    #include <time.h>
    WOLFSSL_LOCAL time_t stm32_hal_time(time_t* t1);
    #define XTIME(t1) stm32_hal_time(t1)
    #define WOLFSSL_GMTIME
#else
    /* default */
    /* uses complete <time.h> facility */
    #include <time.h>
    #if defined(HAVE_SYS_TIME_H)
        #include <sys/time.h>
    #endif

    /* PowerPC time_t is int */
    #if defined(__PPC__) || defined(__ppc__)
        #define TIME_T_NOT_64BIT
    #endif

    #define XMKTIME(tm) mktime(tm)
    #define XDIFFTIME(to, from) difftime(to, from)
#endif

#ifdef SIZEOF_TIME_T
    /* check if size of time_t from autoconf is less than 8 bytes (64bits) */
    #if SIZEOF_TIME_T < 8
        #undef  TIME_T_NOT_64BIT
        #define TIME_T_NOT_64BIT
    #endif
#endif
#ifdef TIME_T_NOT_LONG
    /* one old reference to TIME_T_NOT_LONG in GCC-ARM example README
     * this keeps support for the old macro name */
    #undef  TIME_T_NOT_64BIT
    #define TIME_T_NOT_64BIT
#endif

/* Map default time functions */
#if !defined(XTIME) && !defined(TIME_OVERRIDES) && !defined(USER_TIME)
    #ifdef TEST_BEFORE_DATE
    #define XTIME(tl)       946681200UL /* Jan 1, 2000 */
    #else
    #define XTIME(tl)       time((tl))
    #endif
#endif

#if defined(WOLFSSL_GMTIME) && !defined(HAVE_GMTIME_R)
    #define HAVE_GMTIME_R
#endif

#if !defined(XGMTIME) && !defined(TIME_OVERRIDES)
    /* Always use gmtime_r if available. */
    #if defined(HAVE_GMTIME_S)
        /* reentrant version */
        #define XGMTIME(c, t)   gmtime_s((c), (t))
        #define NEED_TMP_TIME
    #elif defined(HAVE_GMTIME_R)
        #define XGMTIME(c, t)   gmtime_r((c), (t))
        #define NEED_TMP_TIME
    #else
        #define XGMTIME(c, t)   gmtime((c))
    #endif
#endif
#if !defined(XVALIDATE_DATE) && !defined(HAVE_VALIDATE_DATE)
    #define USE_WOLF_VALIDDATE
    #define XVALIDATE_DATE(d, f, t, l) wc_ValidateDate((d), (f), (t), (l))
#endif

/* wolf struct tm and time_t */
#if defined(USE_WOLF_TM)
    struct tm {
        int  tm_sec;     /* seconds after the minute [0-60] */
        int  tm_min;     /* minutes after the hour [0-59] */
        int  tm_hour;    /* hours since midnight [0-23] */
        int  tm_mday;    /* day of the month [1-31] */
        int  tm_mon;     /* months since January [0-11] */
        int  tm_year;    /* years since 1900 */
        int  tm_wday;    /* days since Sunday [0-6] */
        int  tm_yday;    /* days since January 1 [0-365] */
        int  tm_isdst;   /* Daylight Savings Time flag */
        long tm_gmtoff;  /* offset from CUT in seconds */
        char *tm_zone;   /* timezone abbreviation */
    };
#endif /* USE_WOLF_TM */
#if defined(USE_WOLF_TIME_T)
    typedef long time_t;
#endif
#if defined(USE_WOLF_SUSECONDS_T)
    typedef long suseconds_t;
#endif
#if defined(USE_WOLF_TIMEVAL_T)
    struct timeval
    {
        time_t tv_sec;
        suseconds_t tv_usec;
    };
#endif

    /* forward declarations */
#if defined(USER_TIME)
    struct tm* gmtime(const time_t* timer);
    extern time_t XTIME(time_t * timer);

    #ifdef STACK_TRAP
        /* for stack trap tracking, don't call os gmtime on OS X/linux,
           uses a lot of stack spce */
        extern time_t time(time_t * timer);
        #define XTIME(tl)  time((tl))
    #endif /* STACK_TRAP */

#elif defined(TIME_OVERRIDES)
    extern time_t XTIME(time_t * timer);
    extern struct tm* XGMTIME(const time_t* timer, struct tm* tmp);
#elif defined(WOLFSSL_GMTIME)
    struct tm* gmtime(const time_t* timer);
    struct tm* gmtime_r(const time_t* timer, struct tm *ret);
#endif
#endif /* !NO_ASN_TIME */


#if (!defined(WOLFSSL_LEANPSK) && !defined(STRING_USER)) || \
    defined(USE_WOLF_STRNSTR)
    #ifndef NO_STDDEF_H
        #include <stddef.h> /* for size_t */
    #endif /* NO_STDDEF_H */
    WOLFSSL_TEST_VIS char* wolfSSL_strnstr(const char* s1, const char* s2, size_t n);
#endif

#ifndef FILE_BUFFER_SIZE
    /* default static file buffer size for input, will use dynamic buffer if
     * not big enough */
    #ifdef WOLFSSL_CERT_EXT
    #define FILE_BUFFER_SIZE (3*1024)
    #else
    #define FILE_BUFFER_SIZE (1*1024)
    #endif
#endif

#ifdef HAVE_CAVIUM_OCTEON_SYNC
    /* By default, the OCTEON's global variables are all thread local. This
     * tag allows them to be shared between threads. */
    #include "cvmx-platform.h"
    #define WC_THREADSHARED CVMX_SHARED
#else
    #define WC_THREADSHARED
#endif

#ifdef WOLFSSL_DSP
    #include "wolfssl_dsp.h"

    /* callbacks for setting handle */
    typedef int (*wolfSSL_DSP_Handle_cb)(remote_handle64 *handle, int finished,
                                         void *ctx);
    WOLFSSL_API int wolfSSL_GetHandleCbSet();
    WOLFSSL_API int wolfSSL_SetHandleCb(wolfSSL_DSP_Handle_cb in);
    WOLFSSL_LOCAL int wolfSSL_InitHandle();
    WOLFSSL_LOCAL void wolfSSL_CleanupHandle();
#endif

#ifdef WOLFSSL_SCE
    #ifndef WOLFSSL_SCE_GSCE_HANDLE
        #define WOLFSSL_SCE_GSCE_HANDLE g_sce
    #endif
#endif

/* Checked before WOLF_C99, which follows __STDC_VERSION__ and so is set on
 * IAR by default: IAR and Keil's AC5 armcc reject __asm__.  __asm works on
 * IAR, including under --strict where plain asm does not, and on AC5 and
 * AC6 alike. */
#if defined(__IAR_SYSTEMS_ICC__) || defined(__KEIL__)
    #define XASM_VOLATILE(a) __asm volatile(a)
#elif defined(WOLF_C99)
    /* use alternate keyword for compatibility with -std=c99 */
    #define XASM_VOLATILE(a) __asm__ volatile(a)
#else
    #define XASM_VOLATILE(a) __asm__ __volatile__(a)
#endif

#ifndef WOLFSSL_NO_FENCE
    #ifdef XFENCE
        /* use user-supplied XFENCE definition. */
    #elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L) && \
          !defined(__STDC_NO_ATOMICS__) && !defined(NO_STDATOMIC_H)
        #ifdef WOLFSSL_NO_STDATOMIC_FENCE
            #define XFENCE() WC_DO_NOTHING
        #else
            #include <stdatomic.h>
            #define XFENCE() atomic_thread_fence(memory_order_seq_cst)
        #endif
    #elif defined(__GNUC__) && (__GNUC__ == 4) && \
          defined(__GNUC_MINOR__) && (__GNUC_MINOR__ >= 1)
        #define XFENCE() __sync_synchronize()
    #elif (defined(__GNUC__) && (__GNUC__ >= 5)) || defined (__clang__)
        #define XFENCE() __atomic_thread_fence(__ATOMIC_SEQ_CST)
    #elif defined(WOLFSSL_NO_ASM)
        #define XFENCE() WC_DO_NOTHING
    #elif defined (__i386__) || defined(__x86_64__)
        #define XFENCE() XASM_VOLATILE("lfence")
    #elif defined (__arm__) && (__ARM_ARCH > 6)
        #define XFENCE() XASM_VOLATILE("isb")
    #elif defined(_MSC_VER) && defined(_M_ARM64)
        /* MSVC on ARM64 has no __asm__; use the ISB intrinsic barrier. */
        #include <intrin.h>
        #define XFENCE() __isb(_ARM64_BARRIER_SY)
    #elif defined(__aarch64__)
        /* Change ".inst 0xd50330ff" to "sb" when compilers support it. */
        #ifdef WOLFSSL_ARMASM_BARRIER_SB
            #define XFENCE() XASM_VOLATILE(".inst 0xd50330ff")
        #elif defined(WOLFSSL_ARMASM_BARRIER_DETECT)
            extern int aarch64_use_sb;
            #define XFENCE()                                \
                do {                                        \
                    if (aarch64_use_sb)                     \
                        XASM_VOLATILE(".inst 0xd50330ff");  \
                    else                                    \
                        XASM_VOLATILE("isb");               \
                } while (0)
        #else
            #define XFENCE() XASM_VOLATILE("isb")
        #endif
    #elif defined(__riscv)
        #define XFENCE() XASM_VOLATILE("fence")
    #elif defined(__PPC__) || defined(__POWERPC__)
        #define XFENCE() XASM_VOLATILE("isync; sync")
    #else
        #define XFENCE() WC_DO_NOTHING
    #endif
#else
    #define XFENCE() WC_DO_NOTHING
#endif

#ifdef WC_BARRIER
    /* use user-supplied WC_BARRIER() definition. */
#elif defined(__CC_ARM)
    /* __CC_ARM is defined by AC5-era armcc, which doesn't recognize gcc-style
     * __asm__ constructs.  armclang (AC6) does not define it, and does handle
     * the gcc-style extended __asm__ constructs. */
    #define WC_BARRIER() __memory_changed()
#elif defined(__GNUC__) && !defined(WOLFSSL_NO_ASM)
    #define WC_BARRIER() __asm__ __volatile__("" ::: "memory")
#elif defined(__GNUC__) && defined(__ATOMIC_SEQ_CST)
    /* No asm statement under WOLFSSL_NO_ASM: the builtin signal fence is the
     * same compiler-only barrier as above and emits no instruction. */
    #define WC_BARRIER() __atomic_signal_fence(__ATOMIC_SEQ_CST)
#else
    /* XFENCE() is a no-op on some targets.  The fallback construct uses C89
     * intrinsics as an additional (but weak) portable barrier.
     */
    #define WC_BARRIER() do { volatile byte _xfence = 0; (void)_xfence; XFENCE(); \
        } while(0)
#endif

/* Compiler barrier that also treats the memory at ptr as read, so a wipe of
 * that memory cannot be dropped as a dead store. The GNU form emits no CPU
 * fence; cross-thread ordering is the caller's job. Without GNU asm (other
 * compilers, or WOLFSSL_NO_ASM) ptr escapes to an out-of-line call in
 * wc_port.c, since a bare compiler barrier does not cover a local whose
 * address never escaped. */
#ifdef WC_BARRIER_DATA
    /* use user-supplied WC_BARRIER_DATA() definition. */
#elif defined(__CC_ARM)
    /* see above, re AC5-era armcc. */
    #define WC_BARRIER_DATA(ptr) do { (void)(ptr); __memory_changed(); } \
            while (0)
#elif defined(__GNUC__) && !defined(WOLFSSL_NO_ASM)
    #define WC_BARRIER_DATA(ptr) \
        __asm__ __volatile__("" : : "r"(ptr) : "memory")
#else
    #define WC_BARRIER_DATA_USES_SINK
    /* Internal to WC_BARRIER_DATA(). ptr is never dereferenced. */
    WOLFSSL_API void wc_BarrierDataSink(void* ptr);
    #define WC_BARRIER_DATA(ptr) do { wc_BarrierDataSink((ptr)); } while (0)
#endif


    /* AFTER user_settings.h is loaded,
    ** determine if POSIX multi-threaded: HAVE_PTHREAD  */
    #if defined(SINGLE_THREADED) || defined(__MINGW32__)
        /* Never HAVE_PTHREAD in single thread, or non-POSIX mode.
        ** Reminder: MING32 is win32 threads, not POSIX threads */
        #undef HAVE_PTHREAD
    #else
        /* _POSIX_THREADS is defined by unistd.h so this check needs to happen
         * after we include all the platform relevant libs. */
        #ifdef _POSIX_THREADS
            /* HAVE_PTHREAD == POSIX threads capable and enabled. */
            #undef HAVE_PTHREAD
            #define HAVE_PTHREAD 1
        #endif
    #endif

#if defined(WC_RNG_SEED_CB) && !defined(WC_GENERATE_SEED_DEFAULT)
    #define WC_GENERATE_SEED_DEFAULT wc_GenerateSeed
#endif

#if (defined(__unix__) || defined(__APPLE__)) && \
    !defined(WOLFSSL_KERNEL_MODE) && !defined(WOLFSSL_ZEPHYR) && \
    !defined(WOLFSSL_SGX)
    WOLFSSL_LOCAL void wc_set_cloexec(int fd);
    WOLFSSL_LOCAL int wc_open_cloexec(const char* path, int flags);
    WOLFSSL_LOCAL int wc_open_cloexec_mode(const char* path, int flags,
                                           int mode);
#if !defined(NO_FILESYSTEM)
    #ifdef XFDOPEN
        WOLFSSL_LOCAL XFILE wc_fopen_owner_only(const char* path);
    #else
        #define wc_fopen_owner_only(path) XFOPEN((path), "w+b")
    #endif
#endif
    WOLFSSL_LOCAL int wc_socket_cloexec(int domain, int type, int protocol);
    WOLFSSL_LOCAL int wc_accept_cloexec(int sockfd, void* addr, void* addrlen);
#else
    /* Platforms without POSIX close-on-exec semantics (Windows, OS/2 OW,
     * FreeBSD/Linux kernel module, Zephyr, etc.): pass through to plain
     * syscalls where the underlying headers are available in the caller. */
    #define wc_set_cloexec(fd) ((void)(fd))
    #define wc_open_cloexec(path, flags) open((path), (flags))
    #define wc_open_cloexec_mode(path, flags, mode) \
        open((path), (flags), (mode))
#if !defined(NO_FILESYSTEM)
    #define wc_fopen_owner_only(path) XFOPEN((path), "w+b")
#endif
#if defined(WOLFSSL_ZEPHYR) && KERNEL_VERSION_NUMBER >= 0x40100
    /* Zephyr offers these under their zsock_ names in every configuration;
     * the POSIX aliases need the compat mode from 4.4 on. */
    #define wc_socket_cloexec(domain, type, protocol) \
        zsock_socket((domain), (type), (protocol))
    #define wc_accept_cloexec(sockfd, addr, addrlen) \
        zsock_accept((sockfd), (addr), (addrlen))
#else
    #define wc_socket_cloexec(domain, type, protocol) \
        socket((domain), (type), (protocol))
    #define wc_accept_cloexec(sockfd, addr, addrlen) \
        accept((sockfd), (addr), (addrlen))
#endif
#endif

#ifndef WC_PIE_INDIRECT_SYM
    /* Ports without indirect-reference requirements take the address raw. */
    #define WC_PIE_INDIRECT_SYM(sym) (sym)
#endif

#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* WOLF_CRYPT_PORT_H */
