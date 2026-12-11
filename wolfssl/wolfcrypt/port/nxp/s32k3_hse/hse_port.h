/* hse_port.h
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

#ifndef _WC_HSE_PORT_H_
#define _WC_HSE_PORT_H_

/* =============================================================================
 *  HSE Port - Low-Level Hardware Abstraction for NXP HSE
 *
 *  Provides wolfSSL-prefixed wrappers and typedefs for NXP's HSE
 *  (Hardware Security Engine) Messaging Unit (MU) interface.
 * ===========================================================================*/

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC)
    #include <wolfssl/wolfcrypt/ecc.h>
#endif
#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)
    #include <wolfssl/wolfcrypt/rsa.h>
#endif
#if defined(WOLFSSL_SHE) && defined(WOLFSSL_S32K3_SHE)
    #include <wolfssl/wolfcrypt/wc_she.h>
    #include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_she_source_cb.h>
#endif

/* HSE HAL visibility: internal (WC_HSE_LOCAL) by default; define
 * WC_HSE_PUBLIC (or WOLFSSL_S32K3_HSE_PUBLIC) to export publicly. */
#ifndef WC_HSE_LOCAL
    #define WC_HSE_LOCAL WOLFSSL_LOCAL
#endif
#ifndef WC_HSE_API
    #ifdef WC_HSE_PUBLIC
        #define WC_HSE_API WOLFSSL_API
    #else
        #define WC_HSE_API WC_HSE_LOCAL
    #endif
#endif

/* =============================================================================
 *  S32 FAMILY LAYER
 * ===========================================================================*/
#ifdef WOLFSSL_S32

/* =============================================================================
 *  S32K3 SPECIFIC LAYER
 * ===========================================================================*/
#ifdef WOLFSSL_S32K3

/* Re-check SINGLE_THREADED after settings.h and enforce HW mutex in MT. */
#if defined(SINGLE_THREADED) && !defined(WC_HSE_SINGLE_THREADED)
    #define WC_HSE_SINGLE_THREADED
#endif
#if defined(WC_HSE_SINGLE_THREADED) && defined(WOLFSSL_S32K3_DEBUG_TICKETS)
    #undef WOLFSSL_S32K3_DEBUG_TICKETS
#endif
#if defined(WOLFSSL_CRYPT_HW_MUTEX) && !WOLFSSL_CRYPT_HW_MUTEX && \
    !defined(SINGLE_THREADED)
    #error "S32K3 HSE requires WOLFSSL_CRYPT_HW_MUTEX != 0 in MT builds"
#endif

/* -----------------------------------------------------------------------------
 *  NXP HSE & SoC Headers (External Dependencies)
 * ---------------------------------------------------------------------------*/
#ifdef WC_HSE_PORT_INCLUDE_HEADERS_HSE_INTERFACE
    #include WC_HSE_PORT_INCLUDE_HEADERS_HSE_INTERFACE
#else
    #include "hse_interface.h"
#endif

/* Optional MU helper header override (not required: standard S32K3 MU
 * register offsets and MMIO macros are provided below). */
#ifdef WC_HSE_PORT_INCLUDE_HEADERS_HSE_MU
    #include WC_HSE_PORT_INCLUDE_HEADERS_HSE_MU
#endif

#ifdef WC_HSE_PORT_INCLUDE_HEADERS_S32K_MU
    #include WC_HSE_PORT_INCLUDE_HEADERS_S32K_MU
#elif defined(CPU_S32K388)
    #include "S32K388_MU.h"
#else
    #include "S32K344_MU.h"
#endif

/* Skip flash header if caller defines both flash register macros. */
#if !defined(WC_HSE_NO_DFLASH_WAIT) && \
    (!defined(WC_HSE_FLASH_MCRS_ADDR) || !defined(WC_HSE_FLASH_MCRS_DONE))
    #ifdef WC_HSE_PORT_INCLUDE_HEADERS_S32K_FLASH
        #include WC_HSE_PORT_INCLUDE_HEADERS_S32K_FLASH
    #elif defined(CPU_S32K388)
        #include "S32K388_FLASH.h"
    #else
        #include "S32K344_FLASH.h"
    #endif
#endif

/* Optional vendor extension umbrella header (e.g. WC_HSE_DFLASH_SRV_EXTRA for
 * additional service IDs; explicit opt-in via WC_S32K3_HSE_EXT_HEADER). */
#ifdef WC_S32K3_HSE_EXT_HEADER
    #include WC_S32K3_HSE_EXT_HEADER
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* -----------------------------------------------------------------------------
 *  HSE Context Structure (wolfSSL Internal)
 * ---------------------------------------------------------------------------*/
/* Per-object HSE backend context attached to stateful wolfCrypt objects
 * (allocated/freed by wc_hse_context_init_ext / wc_hse_context_free_ext). */
struct wc_HSE_Context {
    uint32_t hseKeySlot;      /* Key slot index within hseKeyGroup */
    uint32_t hseKeyGroup;     /* Key group index within hseKeyCatalog */
    uint32_t hseKeyCatalog;   /* Key catalog (ROM, NVM, or RAM) */
    uint8_t *hseInternalContext; /* Exported HSE streaming state; zeroized and
                                  * freed by wc_hse_context_free_ext(). */
    uint32_t hseInternalContextSize; /* Byte length of hseInternalContext */
    int hseStreamWait;        /* Compatibility field only (ignored; streams
                               * always wait via FIFO, WC_HSE_MU_TIMEOUT) */
    uint8_t hseContextValid;  /* 0=none, 1=exported state, 2=CMAC/ECC/RSA fail */
};
typedef struct wc_HSE_Context wc_HSE_Context_t;

/* Key-lifecycle flags reserved for key-using HSE backends:
 *   WC_HSE_USE_STORED_KEY: key already resides in an HSE slot (do not erase)
 *   WC_HSE_WIPE_KEY_DATA:  erase ephemeral RAM key slot after use */
#define WC_HSE_USE_STORED_KEY 0
#define WC_HSE_WIPE_KEY_DATA  1

/* Reserved mutex hook macros for out-of-tree backends (no-op by default;
 * core MU synchronization uses wolfCrypt mutexes in hse_mu.c). */
#ifndef WC_S32K3_MUTEX_LOCK
    #define WC_S32K3_MUTEX_LOCK()    do { } while (0)
#endif
#ifndef WC_S32K3_MUTEX_UNLOCK
    #define WC_S32K3_MUTEX_UNLOCK()  do { } while (0)
#endif

#define WC_HSE_SHA_STREAM_COUNT     HSE_STREAM_COUNT
#define WC_HSE_SHA_STREAM_ID_MAX    (WC_HSE_SHA_STREAM_COUNT - 1)

/* -----------------------------------------------------------------------------
 *  Hardware Register Addresses & Offsets
 * ---------------------------------------------------------------------------*/
#ifndef IP_MU_0__MUB_BASE
    #error "IP_MU_0__MUB_BASE not defined; include S32K3xx_MU.h"
#endif

/* Kept for configurations that name them; descriptors are placed by
 * WC_HSE_NC_SECTION when WC_HSE_ENABLE_SHARED_MEM is set. */
#ifndef HSE_SHARED_MEM_ADDR
    #define HSE_SHARED_MEM_ADDR         (0x20440000UL)
#endif
#ifndef HSE_SHARED_MEM_CHUNK_SIZE
    #define HSE_SHARED_MEM_CHUNK_SIZE   (4096U)
#endif

/* INIT_OK poll retries (~1 min at 1 ms sleeping XYIELD(); override in ticks
 * when XYIELD() sleeps, or set to 0U for a single non-blocking check). */
#ifndef HSE_INIT_TIMEOUT
    #define HSE_INIT_TIMEOUT            (60000U)
#endif

#ifndef HSE_MU_TIMEOUT
    #define HSE_MU_TIMEOUT              (10000000U)  /* MU poll iterations */
#endif

/* Messaging Unit (MU) Base Addresses */
#define WC_MU_BASE_ADDR                 IP_MU_0__MUB_BASE

/* MU_1 MUB base address fallback for S32K3xx / MCX E31 (0x404EC000 per
 * public hal_nxp S32K344_MU.h and nxp-mcuxpresso/ele_hseb hse_mu.c). */
#ifndef IP_MU_1__MUB_BASE
    #define IP_MU_1__MUB_BASE           0x404EC000UL
#endif

/* Number of MU instances available for HSE (1 or 2; default: 2 per public
 * nxp-mcuxpresso/ele_hseb hse_b_config.h HSE_NUM_OF_MU_INSTANCES). */
#ifndef WC_HSE_NUM_MU_INSTANCES
    #define WC_HSE_NUM_MU_INSTANCES     2
#endif
#if (WC_HSE_NUM_MU_INSTANCES < 1) || (WC_HSE_NUM_MU_INSTANCES > 2)
    #error "WC_HSE_NUM_MU_INSTANCES must be 1 or 2"
#endif

/* Verify MAX_CRYPTO_DEVID_CALLBACKS holds umbrella + enabled child devIds. */
#if defined(WOLFSSL_S32K3_TRNG) && defined(WOLFSSL_S32K3_RNG_MULTI_DEVID) && \
    defined(WOLFSSL_S32K3_SHA)
    #if MAX_CRYPTO_DEVID_CALLBACKS < (1 + 4 * WC_HSE_NUM_MU_INSTANCES)
        #error "MAX_CRYPTO_DEVID_CALLBACKS too small for HSE RNG+SHA devIds"
    #endif
#elif defined(WOLFSSL_S32K3_TRNG) && defined(WOLFSSL_S32K3_RNG_MULTI_DEVID)
    #if MAX_CRYPTO_DEVID_CALLBACKS < (1 + 3 * WC_HSE_NUM_MU_INSTANCES)
        #error "MAX_CRYPTO_DEVID_CALLBACKS too small for HSE RNG devIds"
    #endif
#elif defined(WOLFSSL_S32K3_SHA)
    #if MAX_CRYPTO_DEVID_CALLBACKS < (1 + WC_HSE_NUM_MU_INSTANCES)
        #error "MAX_CRYPTO_DEVID_CALLBACKS too small for HSE SHA devIds"
    #endif
#else
    #if MAX_CRYPTO_DEVID_CALLBACKS < 1
        #error "MAX_CRYPTO_DEVID_CALLBACKS must be at least 1"
    #endif
#endif

/* Number of channels per MU instance (4 per hal_nxp S32K344_MU.h MU_TR_COUNT
 * and nxp-mcuxpresso/ele_hseb hse_b_config.h; valid range: 2..7 so cache-line
 * padding arrays in hse_mu.c keep a positive size). */
#ifndef WC_HSE_MU_NUM_CHANNELS
    #define WC_HSE_MU_NUM_CHANNELS      4
#endif
#if (WC_HSE_MU_NUM_CHANNELS < 2) || (WC_HSE_MU_NUM_CHANNELS > 7)
    #error "WC_HSE_MU_NUM_CHANNELS must be between 2 and 7"
#endif
#ifdef MU_TR_COUNT
    #if (WC_HSE_MU_NUM_CHANNELS > MU_TR_COUNT)
        #error "WC_HSE_MU_NUM_CHANNELS exceeds MU_TR_COUNT"
    #endif
#endif
#ifdef MU_RR_COUNT
    #if (WC_HSE_MU_NUM_CHANNELS > MU_RR_COUNT)
        #error "WC_HSE_MU_NUM_CHANNELS exceeds MU_RR_COUNT"
    #endif
#endif

/* Default MU instance for simple (non-_ex) HAL wrappers. */
#ifndef WC_HSE_MU_DEFAULT
    #define WC_HSE_MU_DEFAULT           0
#endif
#if (WC_HSE_MU_DEFAULT < 0) || (WC_HSE_MU_DEFAULT >= WC_HSE_NUM_MU_INSTANCES)
    #error "WC_HSE_MU_DEFAULT must be < WC_HSE_NUM_MU_INSTANCES"
#endif

/* Channel encoding for wc_MU_AcquireChannel (pass the acquired channel to
 * _ex HAL functions):
 *   WC_HSE_CHANNEL_ANY (-1)    = scan the auto-scan span
 *   0..WC_HSE_MU_NUM_CHANNELS-1 = pin to that specific channel
 * Channel 0 is reserved for administrative services (see public NXP
 * nxp-mcuxpresso/ele_hseb hse_host.c and nxp-auto-linux hse-core.h). */
#define WC_HSE_CHANNEL_ANY              ((int8_t)-1)

#ifndef WC_HSE_AUTO_SCAN_FIRST
    #define WC_HSE_AUTO_SCAN_FIRST      1
#endif
#ifndef WC_HSE_AUTO_SCAN_LAST
    #define WC_HSE_AUTO_SCAN_LAST       (WC_HSE_MU_NUM_CHANNELS - 1)
#endif
#if (WC_HSE_AUTO_SCAN_FIRST < 0) || \
    (WC_HSE_AUTO_SCAN_FIRST > WC_HSE_AUTO_SCAN_LAST) || \
    (WC_HSE_AUTO_SCAN_LAST >= WC_HSE_MU_NUM_CHANNELS)
    #error "WC_HSE_AUTO_SCAN_FIRST/LAST out of [0, WC_HSE_MU_NUM_CHANNELS)"
#endif

/* Cortex-M7 D-cache line size. */
#ifndef WC_HSE_CACHE_LINE_BYTES
    #define WC_HSE_CACHE_LINE_BYTES     32U
#endif

/* Toolchain shims - defaults are GCC syntax, override per toolchain. */
#ifndef WC_HSE_ALIGNED
    #define WC_HSE_ALIGNED(n)           __attribute__((aligned(n)))
#endif
#ifndef WC_HSE_NC_SECTION
    #define WC_HSE_NC_SECTION           ".non_cacheable_bss"
#endif
#ifndef WC_HSE_NC_ATTR
    #define WC_HSE_NC_ATTR \
        __attribute__((section(WC_HSE_NC_SECTION), \
                       aligned(WC_HSE_CACHE_LINE_BYTES)))
#endif
#ifndef WC_HSE_BARRIER_DSB
    #define WC_HSE_BARRIER_DSB()        __asm__ volatile("dsb" ::: "memory")
#endif
#ifndef WC_HSE_BARRIER_ISB
    #define WC_HSE_BARRIER_ISB()        __asm__ volatile("isb" ::: "memory")
#endif
#ifndef WC_HSE_MEMORY_BARRIER
    #define WC_HSE_MEMORY_BARRIER()     do { \
        WC_HSE_BARRIER_DSB();                \
        WC_HSE_BARRIER_ISB();                \
    } while (0)
#endif
#ifndef WC_HSE_IRQ_SAVE_DISABLE
    #define WC_HSE_IRQ_SAVE_DISABLE(prim_var) do {                     \
        __asm__ volatile ("mrs %0, primask" : "=r" (prim_var));        \
        __asm__ volatile ("cpsid i" ::: "memory");                     \
    } while (0)
#endif
#ifndef WC_HSE_IRQ_RESTORE
    #define WC_HSE_IRQ_RESTORE(prim_var)                               \
        __asm__ volatile ("msr primask, %0" :: "r" (prim_var) : "memory")
#endif

/* MUB.FSR layout: high half = HSE status, low half = per-channel busy. */
#ifndef WC_HSE_FSR_HSE_STATUS_MASK
    #define WC_HSE_FSR_HSE_STATUS_MASK  0xFFFF0000UL
#endif
#ifndef WC_HSE_FSR_HSE_STATUS_SHIFT
    #define WC_HSE_FSR_HSE_STATUS_SHIFT 16U
#endif
#ifndef WC_HSE_FSR_CHANNEL_MASK
    #define WC_HSE_FSR_CHANNEL_MASK     0x0000FFFFUL
#endif

/* Transient RNG-init/busy retry budget for wc_HSE_SendServiceRequest (see
 * hal_nxp hse_srv_random.h HSE_SRV_RSP_RNG_INIT_IN_PROGRESS). */
#ifndef WC_HSE_RNG_RETRY_MAX
    #define WC_HSE_RNG_RETRY_MAX        3
#endif
#if (WC_HSE_RNG_RETRY_MAX < 1)
    #error "WC_HSE_RNG_RETRY_MAX must be at least 1"
#endif
/* Poll budget waiting for HSE_STATUS_RNG_INIT_OK after
 * HSE_SRV_RSP_RNG_INIT_IN_PROGRESS (distinct from HSE_INIT_TIMEOUT, which
 * bounds the HSE_STATUS_INIT_OK wait in wc_HSE_TransportInit()). */
#ifndef WC_HSE_RNG_INIT_TIMEOUT
    #define WC_HSE_RNG_INIT_TIMEOUT     WC_HSE_MU_TIMEOUT
#endif

/* NVIC priority assigned to HSE MU RX interrupts in wc_HSE_TransportInit(). */
#ifndef WC_HSE_MU_IRQ_PRIO
    #define WC_HSE_MU_IRQ_PRIO          8U
#endif

/* Simultaneous in-flight streaming service requests per MU (defaults to
 * HSE_STREAM_COUNT from hse_b_config.h / hse_platform.h; 2 on HSE-B per
 * public nxp-mcuxpresso/ele_hseb hse_b_config.h). */
#ifndef WC_HSE_STREAMS_PER_MU
    #define WC_HSE_STREAMS_PER_MU       HSE_STREAM_COUNT
#endif

/* Helper function to get MU base address for a given instance.
 * Returns 0U when muInstance is out of range. */
static WC_INLINE uint32_t wc_MU_GetBaseAddr(uint8_t muInstance)
{
    if (muInstance >= WC_HSE_NUM_MU_INSTANCES) {
        return 0U;
    }
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
    if (muInstance == 0U) {
        return IP_MU_0__MUB_BASE;
    }
    return IP_MU_1__MUB_BASE;
#else
    return IP_MU_0__MUB_BASE;
#endif
}

/* Standard S32K3 MU register offsets (matching MU_Type in S32K3xx_MU.h). */
#ifndef MU_FSR_OFFSET
    #define MU_FSR_OFFSET               ((uint32_t)0x104U)
#endif
#ifndef MU_TSR_OFFSET
    #define MU_TSR_OFFSET               ((uint32_t)0x124U)
#endif
#ifndef MU_RSR_OFFSET
    #define MU_RSR_OFFSET               ((uint32_t)0x12CU)
#endif
#ifndef MU_TR_OFFSET
    #define MU_TR_OFFSET                ((uint32_t)0x200U)
#endif
#ifndef MU_RR_OFFSET
    #define MU_RR_OFFSET                ((uint32_t)0x280U)
#endif

#define WC_MU_FSR_OFFSET                MU_FSR_OFFSET
#define WC_MU_TSR_OFFSET                MU_TSR_OFFSET
#define WC_MU_RSR_OFFSET                MU_RSR_OFFSET
#define WC_MU_TR_OFFSET                 MU_TR_OFFSET
#define WC_MU_RR_OFFSET                 MU_RR_OFFSET

/* MU Interrupt-Enable Register Offsets */
#define WC_MU_GIER_OFFSET               0x110U  /* General Interrupt Enable */
#define WC_MU_TCR_OFFSET                0x120U  /* Transmit Control / IE */
#define WC_MU_RCR_OFFSET                0x128U  /* Receive Control / IE */

#define WC_MU_CHANNEL_MASK \
    ((uint32_t)((1UL << WC_HSE_MU_NUM_CHANNELS) - 1UL))

typedef enum {
    WC_MU_INT_ACK_REQUEST = 0, /* Transmit Control Register (TCR) */
    WC_MU_INT_RESPONSE    = 1, /* Receive Control Register (RCR) */
    WC_MU_INT_SYS_EVENT   = 2  /* General Interrupt Enable Register (GIER) */
} wc_MU_InterruptType_t;

/* HSE Status Bits (from hse_status_and_errors.h) */
#define WC_HSE_STATUS_INIT_OK           HSE_STATUS_INIT_OK
#define WC_HSE_STATUS_RNG_INIT_OK       HSE_STATUS_RNG_INIT_OK

#define WC_HSE_INIT_TIMEOUT             HSE_INIT_TIMEOUT
#define WC_HSE_MU_TIMEOUT               HSE_MU_TIMEOUT

/* IRQ-mode RX wait limit (default 20x WC_HSE_MU_TIMEOUT since SRAM polling
 * runs ~10x faster than APB MU reads). Override in ticks if XYIELD() sleeps. */
#ifndef WC_HSE_MU_IRQ_TIMEOUT
    #define WC_HSE_MU_IRQ_TIMEOUT \
        (((uint32_t)WC_HSE_MU_TIMEOUT <= (0xFFFFFFFFUL / 20UL)) ? \
         ((uint32_t)WC_HSE_MU_TIMEOUT * 20U) : 0xFFFFFFFFUL)
#endif

#ifdef WC_HSE_ENABLE_SHARED_MEM
    #define WC_HSE_SHARED_MEM_ADDR          HSE_SHARED_MEM_ADDR
    #define WC_HSE_SHARED_MEM_BASE          HSE_SHARED_MEM_ADDR
    #define WC_HSE_SHARED_MEM_CHUNK_SIZE    HSE_SHARED_MEM_CHUNK_SIZE
#endif

/* -----------------------------------------------------------------------------
 *  Algorithm Maximum Sizes
 * ---------------------------------------------------------------------------*/
#ifndef WC_HSE_RNG_MAX_SIZE
    #define WC_HSE_RNG_MAX_SIZE             512U
#endif

/* D-Cache ops: define WC_HSE_DISABLE_CACHE_MANAGEMENT only if D-cache is off
 * or all DMA memory is non-cacheable, or override both macros to skip RTD. */
#ifdef WC_HSE_DISABLE_CACHE_MANAGEMENT
    #ifndef WC_HSE_CACHE_CLEAN
        #define WC_HSE_CACHE_CLEAN(addr, len) \
            do { (void)(addr); (void)(len); } while (0)
    #endif
    #ifndef WC_HSE_CACHE_INVALIDATE
        #define WC_HSE_CACHE_INVALIDATE(addr, len) \
            do { (void)(addr); (void)(len); } while (0)
    #endif
#else
    #ifndef WC_HSE_CACHE_CLEAN
        #define WC_HSE_USE_RTD_CACHE_IP
        #define WC_HSE_CACHE_CLEAN(addr, len) \
            Cache_Ip_CleanByAddr(CACHE_IP_CORE, \
                CACHE_IP_DATA, FALSE, \
                (uint32)(uintptr_t)(addr), (uint32)(len))
    #endif
    #ifndef WC_HSE_CACHE_INVALIDATE
        #ifndef WC_HSE_USE_RTD_CACHE_IP
            #define WC_HSE_USE_RTD_CACHE_IP
        #endif
        #define WC_HSE_CACHE_INVALIDATE(addr, len) \
            Cache_Ip_InvalidateByAddr(CACHE_IP_CORE, \
                CACHE_IP_DATA, \
                (uint32)(uintptr_t)(addr), (uint32)(len))
    #endif
#endif

/* Register access macros */
#ifndef MU_REG_READ32
    #define MU_REG_READ32(addr)         (*(volatile uint32_t*)(addr))
#endif
#ifndef MU_REG_WRITE32
    #define MU_REG_WRITE32(addr, val)   ((*(volatile uint32_t*)(addr)) = (val))
#endif
#define WC_MU_REG_READ32(addr)          MU_REG_READ32(addr)
#define WC_MU_REG_WRITE32(addr, val)    MU_REG_WRITE32(addr, val)

/* -----------------------------------------------------------------------------
 *  HSE Service IDs (Mapped from NXP Defines)
 * ---------------------------------------------------------------------------*/
#ifndef HSE_SRV_VER_0
    #define HSE_SRV_VER_0                   0x00000000UL
#endif

#define WC_HSE_SRV_ID_GET_RANDOM_NUM           HSE_SRV_ID_GET_RANDOM_NUM
#define WC_HSE_SRV_ID_HASH                     HSE_SRV_ID_HASH
#define WC_HSE_SRV_ID_ERASE_KEY                HSE_SRV_ID_ERASE_KEY
#define WC_HSE_SRV_ID_GET_ATTR                 HSE_SRV_ID_GET_ATTR
#define WC_HSE_SRV_ID_SET_ATTR                 HSE_SRV_ID_SET_ATTR
#define WC_HSE_SRV_ID_FORMAT_KEY_CATALOGS      HSE_SRV_ID_FORMAT_KEY_CATALOGS
#define WC_HSE_SRV_ID_IMPORT_KEY               HSE_SRV_ID_IMPORT_KEY
#define WC_HSE_SRV_ID_SYM_CIPHER               HSE_SRV_ID_SYM_CIPHER
#define WC_HSE_SRV_ID_AEAD                     HSE_SRV_ID_AEAD
#define WC_HSE_SRV_ID_KEY_DERIVE               HSE_SRV_ID_KEY_DERIVE
#define WC_HSE_SRV_ID_KEY_DERIVE_COPY          HSE_SRV_ID_KEY_DERIVE_COPY
#define WC_HSE_SRV_ID_IMPORT_EXPORT_STREAM_CTX \
    HSE_SRV_ID_IMPORT_EXPORT_STREAM_CTX
#define WC_HSE_SRV_ID_EXPORT_KEY               HSE_SRV_ID_EXPORT_KEY
#define WC_HSE_SRV_ID_KEY_GENERATE             HSE_SRV_ID_KEY_GENERATE
#define WC_HSE_SRV_ID_GET_KEY_INFO             HSE_SRV_ID_GET_KEY_INFO
#define WC_HSE_SRV_ID_SIGN                     HSE_SRV_ID_SIGN
#define WC_HSE_SRV_ID_RSA_CIPHER               HSE_SRV_ID_RSA_CIPHER
#define WC_HSE_SRV_ID_DH_COMPUTE_SHARED_SECRET \
    HSE_SRV_ID_DH_COMPUTE_SHARED_SECRET
#define WC_HSE_SRV_ID_MAC                      HSE_SRV_ID_MAC

#ifdef HSE_SPT_FAST_CMAC
    #define WC_HSE_SRV_ID_FAST_CMAC            HSE_SRV_ID_FAST_CMAC
#endif
#ifdef HSE_SPT_EXTEND_KEY_CATALOG
    #define WC_HSE_SRV_ID_EXTEND_KEY_CATALOG   HSE_SRV_ID_EXTEND_KEY_CATALOG
#endif
#define WC_HSE_SRV_ID_SHE_LOAD_KEY             HSE_SRV_ID_SHE_LOAD_KEY
#define WC_HSE_SRV_ID_SHE_GET_ID               HSE_SRV_ID_SHE_GET_ID

/* Optional overrides:
 *   WC_HSE_RNG_RETRY_SRV_USES_RNG(srvId) - customize RNG-retry service IDs
 *   WC_HSE_DFLASH_SRV_EXTRA(srvId)       - add extra D-flash service IDs */

/* Before a request that uses data flash, wait until the flash is not busy.
 * Define WC_HSE_NO_DFLASH_WAIT to turn this off. */
#ifndef WC_HSE_NO_DFLASH_WAIT
    #ifndef WC_HSE_FLASH_MCRS_ADDR
        #define WC_HSE_FLASH_MCRS_ADDR   ((uint32_t)(uintptr_t)&IP_FLASH->MCRS)
    #endif
    #ifndef WC_HSE_FLASH_MCRS_DONE
        #define WC_HSE_FLASH_MCRS_DONE   FLASH_MCRS_DONE_MASK
    #endif
    #ifndef WC_HSE_DFLASH_TIMEOUT
        #define WC_HSE_DFLASH_TIMEOUT    WC_HSE_MU_TIMEOUT
    #endif
#endif

/* -----------------------------------------------------------------------------
 *  HSE Response Codes (Mapped from NXP Defines)
 * ---------------------------------------------------------------------------*/
#define WC_HSE_SRV_RSP_OK                  HSE_SRV_RSP_OK
#define WC_HSE_SRV_RSP_VERIFY_FAILED       HSE_SRV_RSP_VERIFY_FAILED
#define WC_HSE_SRV_RSP_INVALID_ADDR        HSE_SRV_RSP_INVALID_ADDR
#define WC_HSE_SRV_RSP_INVALID_PARAM       HSE_SRV_RSP_INVALID_PARAM
#define WC_HSE_SRV_RSP_NOT_SUPPORTED       HSE_SRV_RSP_NOT_SUPPORTED
#define WC_HSE_SRV_RSP_NOT_ALLOWED         HSE_SRV_RSP_NOT_ALLOWED
#define WC_HSE_SRV_RSP_NOT_ENOUGH_SPACE    HSE_SRV_RSP_NOT_ENOUGH_SPACE
#define WC_HSE_SRV_RSP_KEY_EMPTY           HSE_SRV_RSP_KEY_EMPTY
#define WC_HSE_SRV_RSP_GENERAL_ERROR       HSE_SRV_RSP_GENERAL_ERROR
#ifdef HSE_SRV_RSP_RNG_INIT_IN_PROGRESS
    #define WC_HSE_SRV_RSP_RNG_INIT_IN_PROGRESS HSE_SRV_RSP_RNG_INIT_IN_PROGRESS
#endif
/* Local host-side transport timeout code, distinct from all HSE responses. */
#define WC_HSE_SRV_RSP_TIMEOUT             ((uint32_t)0xFFFFFFFEUL)

/* -----------------------------------------------------------------------------
 *  Access Modes & Streaming Constants
 * ---------------------------------------------------------------------------*/
#define WC_HSE_ACCESS_MODE_ONE_PASS        HSE_ACCESS_MODE_ONE_PASS
#define WC_HSE_ACCESS_MODE_START           HSE_ACCESS_MODE_START
#define WC_HSE_ACCESS_MODE_UPDATE          HSE_ACCESS_MODE_UPDATE
#define WC_HSE_ACCESS_MODE_FINISH          HSE_ACCESS_MODE_FINISH

#define WC_HSE_HASH_ACCESS_ONE_PASS        WC_HSE_ACCESS_MODE_ONE_PASS
#define WC_HSE_HASH_ACCESS_START           WC_HSE_ACCESS_MODE_START
#define WC_HSE_HASH_ACCESS_UPDATE          WC_HSE_ACCESS_MODE_UPDATE
#define WC_HSE_HASH_ACCESS_FINISH          WC_HSE_ACCESS_MODE_FINISH

#define WC_HSE_CIPHER_ACCESS_ONE_PASS      WC_HSE_ACCESS_MODE_ONE_PASS

#define WC_HSE_AUTH_CIPHER_MODE_GCM        HSE_AUTH_CIPHER_MODE_GCM
#define WC_HSE_KEY_TYPE_AES                HSE_KEY_TYPE_AES
#define WC_HSE_CIPHER_DIR_ENCRYPT          HSE_CIPHER_DIR_ENCRYPT
#define WC_HSE_CIPHER_DIR_DECRYPT          HSE_CIPHER_DIR_DECRYPT
#define WC_HSE_CIPHER_ALGO_AES             HSE_CIPHER_ALGO_AES
#define WC_HSE_CIPHER_BLOCK_MODE_CBC       HSE_CIPHER_BLOCK_MODE_CBC
#define WC_HSE_CIPHER_BLOCK_MODE_ECB       HSE_CIPHER_BLOCK_MODE_ECB

/* Key-catalog configuration wrappers (used by hse_provision.c). */
#define WC_HSE_ALL_MU_MASK                 HSE_ALL_MU_MASK
#define WC_HSE_KEY_OWNER_ANY               HSE_KEY_OWNER_ANY
#define WC_HSE_KEY_OWNER_CUST              HSE_KEY_OWNER_CUST
#define WC_HSE_KEY_TYPE_SHE                HSE_KEY_TYPE_SHE
#define WC_HSE_KEY_TYPE_RSA_PAIR           HSE_KEY_TYPE_RSA_PAIR
#define WC_HSE_KEY_TYPE_RSA_PUB            HSE_KEY_TYPE_RSA_PUB
#define WC_HSE_KEY_TYPE_ECC_PAIR           HSE_KEY_TYPE_ECC_PAIR
#define WC_HSE_KEY_TYPE_ECC_PUB            HSE_KEY_TYPE_ECC_PUB
#define WC_HSE_SIGN_ECDSA                  HSE_SIGN_ECDSA
#define WC_HSE_SIGN_RSASSA_PKCS1_V15       HSE_SIGN_RSASSA_PKCS1_V15
#define WC_HSE_RSA_ALGO_NO_PADDING         HSE_RSA_ALGO_NO_PADDING
#define WC_HSE_EC_SEC_SECP256R1            HSE_EC_SEC_SECP256R1
#define WC_HSE_EC_SEC_SECP521R1            HSE_EC_SEC_SECP521R1
#define WC_HSE_KEY_GEN_ECC_KEY_PAIR        HSE_KEY_GEN_ECC_KEY_PAIR
#define WC_HSE_KEY_FORMAT_ECC_PUB_RAW      HSE_KEY_FORMAT_ECC_PUB_RAW
#define WC_HSE_KEY_GEN_RSA_KEY_PAIR        HSE_KEY_GEN_RSA_KEY_PAIR
#ifndef WC_HSE_RSA_MAX_EXP_BYTES
    #define WC_HSE_RSA_MAX_EXP_BYTES        16U
#endif
#ifndef WC_HSE_ECC_PRIVATE_KEY_MAX_SIZE
    #define WC_HSE_ECC_PRIVATE_KEY_MAX_SIZE 66U
#endif
#ifndef WC_HSE_ECC_PUBLIC_KEY_MAX_SIZE
    #define WC_HSE_ECC_PUBLIC_KEY_MAX_SIZE  132U
#endif
#define WC_HSE_KEY_TYPE_HMAC               HSE_KEY_TYPE_HMAC
#define WC_HSE_KEY_TYPE_SHARED_SECRET      HSE_KEY_TYPE_SHARED_SECRET
#define WC_HSE_KEY128_BITS                 HSE_KEY128_BITS
#define WC_HSE_KEY256_BITS                 HSE_KEY256_BITS
#define WC_HSE_KEY521_BITS                 HSE_KEY521_BITS
#define WC_HSE_KEY2048_BITS                HSE_KEY2048_BITS
#define WC_HSE_KEY4096_BITS                HSE_KEY4096_BITS

#define WC_MAX_STREAMING_CONTEXT_SIZE      MAX_STREAMING_CONTEXT_SIZE
#define WC_HSE_IMPORT_STREAMING_CONTEXT    HSE_IMPORT_STREAMING_CONTEXT
#define WC_HSE_EXPORT_STREAMING_CONTEXT    HSE_EXPORT_STREAMING_CONTEXT
#define WC_HSE_SGT_OPTION_NONE             HSE_SGT_OPTION_NONE
#define WC_HSE_SGT_OPTION_INPUT            HSE_SGT_OPTION_INPUT
#define WC_HSE_SGT_FINAL_CHUNK_BIT_MASK    HSE_SGT_FINAL_CHUNK_BIT_MASK

#define WC_HSE_MAC_ALGO_CMAC               HSE_MAC_ALGO_CMAC
#define WC_HSE_AUTH_DIR_GENERATE           HSE_AUTH_DIR_GENERATE
#define WC_HSE_AUTH_DIR_VERIFY             HSE_AUTH_DIR_VERIFY
#define WC_HSE_CMAC_TAG_SIZE               16U

/* Key catalog & 7-byte id[] layout for wolfCrypt key objects:
 *   [0] CATALOG [1] GROUP [2] SLOT [3] MU [4..5] FLAGS(LE) [6] CTRL policy
 *   (IMPORT=0x00, SKIP_IMPORT=0x01, SW_KEY=0x02). */
#define WC_HSE_KEY_CATALOG_ID_ROM          HSE_KEY_CATALOG_ID_ROM
#define WC_HSE_KEY_CATALOG_ID_NVM          HSE_KEY_CATALOG_ID_NVM
#define WC_HSE_KEY_CATALOG_ID_RAM          HSE_KEY_CATALOG_ID_RAM

#define WC_HSE_ID_CATALOG   0
#define WC_HSE_ID_GROUP     1
#define WC_HSE_ID_SLOT      2
#define WC_HSE_ID_MU        3
#define WC_HSE_ID_FLAGS_LO  4
#define WC_HSE_ID_FLAGS_HI  5
#define WC_HSE_ID_CTRL      6
#define WC_HSE_ID_MIN_LEN   7

#define WC_HSE_CTRL_SKIP_IMPORT  0x01
#define WC_HSE_CTRL_SW_KEY       0x02
#define WC_HSE_CTRL_IMPORT       0x00

#if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
/* Write/read little-endian 16-bit flags at id[4..5].
 * wc_HSE_IdSetFlags returns 0 on success or BAD_FUNC_ARG if id is NULL.
 * wc_HSE_IdGetFlags returns 0 if id is NULL. */
WC_HSE_API int wc_HSE_IdSetFlags(byte* id, word16 flags);
WC_HSE_API word16 wc_HSE_IdGetFlags(const byte* id);
#endif

#define WC_HSE_KF_USAGE_ENCRYPT        HSE_KF_USAGE_ENCRYPT
#define WC_HSE_KF_USAGE_DECRYPT        HSE_KF_USAGE_DECRYPT
#define WC_HSE_KF_USAGE_SIGN           HSE_KF_USAGE_SIGN
#define WC_HSE_KF_USAGE_VERIFY         HSE_KF_USAGE_VERIFY
#define WC_HSE_KF_ACCESS_EXPORTABLE    HSE_KF_ACCESS_EXPORTABLE
#define WC_HSE_KF_USAGE_EXCHANGE       HSE_KF_USAGE_EXCHANGE
#define WC_HSE_KF_USAGE_DERIVE         HSE_KF_USAGE_DERIVE
#define WC_HSE_KF_USAGE_MASK           HSE_KF_USAGE_MASK

#define WC_HSE_KEY_HANDLE_CAT_SHIFT    16U
#define WC_HSE_KEY_HANDLE_GRP_SHIFT    8U
#define WC_HSE_KEY_HANDLE_FIELD_MASK   0xFFU
#define WC_HSE_INVALID_KEY_HANDLE      HSE_INVALID_KEY_HANDLE
#define WC_HSE_KEY_HANDLE(catalog, group, slot) \
    ((((uint32_t)(catalog) & WC_HSE_KEY_HANDLE_FIELD_MASK) << \
      WC_HSE_KEY_HANDLE_CAT_SHIFT) | \
     (((uint32_t)(group) & WC_HSE_KEY_HANDLE_FIELD_MASK) << \
      WC_HSE_KEY_HANDLE_GRP_SHIFT) | \
     ((uint32_t)(slot) & WC_HSE_KEY_HANDLE_FIELD_MASK))
#define WC_HSE_MU_CONFIG_ATTR_ID       HSE_MU_CONFIG_ATTR_ID
#define WC_HSE_MU_ACTIVATED            HSE_MU_ACTIVATED

#ifdef WC_HSE_CATALOG_SHE
    #define WC_HSE_NVM_SHE_GROUPS   5
    #define WC_HSE_RAM_SHE_GROUPS   1
#else
    #define WC_HSE_NVM_SHE_GROUPS   0
    #define WC_HSE_RAM_SHE_GROUPS   0
#endif

/* Default RAM/NVM key catalog slot assignments (overridable). */
#ifndef WC_HSE_RAM_AES_256_KEY_CATALOG
    #define WC_HSE_RAM_AES_256_KEY_CATALOG      HSE_KEY_CATALOG_ID_RAM
#endif
#ifndef WC_HSE_RAM_AES_256_KEY_GROUP
    #define WC_HSE_RAM_AES_256_KEY_GROUP        (0 + WC_HSE_RAM_SHE_GROUPS)
#endif
#ifndef WC_HSE_RAM_AES_256_KEY_SLOT
    #define WC_HSE_RAM_AES_256_KEY_SLOT         0
#endif

#ifndef WC_HSE_RAM_ECC_PAIR_P256_CATALOG
    #define WC_HSE_RAM_ECC_PAIR_P256_CATALOG    HSE_KEY_CATALOG_ID_RAM
#endif
#ifndef WC_HSE_RAM_ECC_PAIR_P256_GROUP
    #define WC_HSE_RAM_ECC_PAIR_P256_GROUP      (1 + WC_HSE_RAM_SHE_GROUPS)
#endif
#ifndef WC_HSE_RAM_ECC_PAIR_P256_SLOT
    #define WC_HSE_RAM_ECC_PAIR_P256_SLOT       0
#endif

#ifndef WC_HSE_TEST_CATALOG_COMPACT
#ifndef WC_HSE_RAM_ECC_PUB_P256_CATALOG
    #define WC_HSE_RAM_ECC_PUB_P256_CATALOG     HSE_KEY_CATALOG_ID_RAM
#endif
#ifndef WC_HSE_RAM_ECC_PUB_P256_GROUP
    #define WC_HSE_RAM_ECC_PUB_P256_GROUP       (2 + WC_HSE_RAM_SHE_GROUPS)
#endif
#ifndef WC_HSE_RAM_ECC_PUB_P256_SLOT
    #define WC_HSE_RAM_ECC_PUB_P256_SLOT        0
#endif

#ifndef WC_HSE_RAM_ECC_PAIR_P521_CATALOG
    #define WC_HSE_RAM_ECC_PAIR_P521_CATALOG    HSE_KEY_CATALOG_ID_RAM
#endif
#ifndef WC_HSE_RAM_ECC_PAIR_P521_GROUP
    #define WC_HSE_RAM_ECC_PAIR_P521_GROUP      (3 + WC_HSE_RAM_SHE_GROUPS)
#endif
#ifndef WC_HSE_RAM_ECC_PAIR_P521_SLOT
    #define WC_HSE_RAM_ECC_PAIR_P521_SLOT       0
#endif

#ifndef WC_HSE_RAM_ECC_PUB_P521_CATALOG
    #define WC_HSE_RAM_ECC_PUB_P521_CATALOG     HSE_KEY_CATALOG_ID_RAM
#endif
#ifndef WC_HSE_RAM_ECC_PUB_P521_GROUP
    #define WC_HSE_RAM_ECC_PUB_P521_GROUP       (4 + WC_HSE_RAM_SHE_GROUPS)
#endif
#ifndef WC_HSE_RAM_ECC_PUB_P521_SLOT
    #define WC_HSE_RAM_ECC_PUB_P521_SLOT        0
#endif

#ifndef WC_HSE_RAM_RSA_PUB_2048_CATALOG
    #define WC_HSE_RAM_RSA_PUB_2048_CATALOG     HSE_KEY_CATALOG_ID_RAM
#endif
#ifndef WC_HSE_RAM_RSA_PUB_2048_GROUP
    #define WC_HSE_RAM_RSA_PUB_2048_GROUP       (5 + WC_HSE_RAM_SHE_GROUPS)
#endif
#ifndef WC_HSE_RAM_RSA_PUB_2048_SLOT
    #define WC_HSE_RAM_RSA_PUB_2048_SLOT        0
#endif

#ifndef WC_HSE_RAM_RSA_PUB_4096_CATALOG
    #define WC_HSE_RAM_RSA_PUB_4096_CATALOG     HSE_KEY_CATALOG_ID_RAM
#endif
#ifndef WC_HSE_RAM_RSA_PUB_4096_GROUP
    #define WC_HSE_RAM_RSA_PUB_4096_GROUP       (6 + WC_HSE_RAM_SHE_GROUPS)
#endif
#ifndef WC_HSE_RAM_RSA_PUB_4096_SLOT
    #define WC_HSE_RAM_RSA_PUB_4096_SLOT        0
#endif

#ifndef WC_HSE_RAM_SHARED_SECRET_P256_GROUP
    #define WC_HSE_RAM_SHARED_SECRET_P256_GROUP (7 + WC_HSE_RAM_SHE_GROUPS)
#endif
#ifndef WC_HSE_RAM_SHARED_SECRET_P521_GROUP
    #define WC_HSE_RAM_SHARED_SECRET_P521_GROUP (8 + WC_HSE_RAM_SHE_GROUPS)
#endif
#endif /* !WC_HSE_TEST_CATALOG_COMPACT */

/* Default RAM AES-128 key group (follows TEST_CATALOG_COMPACT; override via
 * WC_HSE_RAM_AES_128_KEY_GROUP when adding extra RAM catalog groups). */
#ifndef WC_HSE_RAM_AES_128_KEY_CATALOG
    #define WC_HSE_RAM_AES_128_KEY_CATALOG      HSE_KEY_CATALOG_ID_RAM
#endif
#ifndef WC_HSE_RAM_AES_128_KEY_GROUP
    #ifdef WC_HSE_RAM_CATALOG_EXTRA_ENTRIES
        #error "Define WC_HSE_RAM_AES_128_KEY_GROUP with EXTRA_ENTRIES"
    #elif defined(WC_HSE_TEST_CATALOG_COMPACT)
        #define WC_HSE_RAM_AES_128_KEY_GROUP    (2 + WC_HSE_RAM_SHE_GROUPS)
    #else
        #define WC_HSE_RAM_AES_128_KEY_GROUP    (9 + WC_HSE_RAM_SHE_GROUPS)
    #endif
#endif
#ifndef WC_HSE_RAM_AES_128_KEY_SLOT
    #define WC_HSE_RAM_AES_128_KEY_SLOT         0
#endif

/* NVM RSA keypair groups (2048-bit & 4096-bit). Keep legacy
 * WC_HSE_RAM_RSA_PAIR_* aliases for backward compatibility. */
#ifndef WC_HSE_NVM_RSA_PAIR_2048_CATALOG
    #define WC_HSE_NVM_RSA_PAIR_2048_CATALOG    HSE_KEY_CATALOG_ID_NVM
#endif
#ifndef WC_HSE_NVM_RSA_PAIR_2048_GROUP
    #define WC_HSE_NVM_RSA_PAIR_2048_GROUP      (0 + WC_HSE_NVM_SHE_GROUPS)
#endif
#ifndef WC_HSE_NVM_RSA_PAIR_2048_SLOT
    #define WC_HSE_NVM_RSA_PAIR_2048_SLOT       0
#endif
#ifndef WC_HSE_RAM_RSA_PAIR_2048_CATALOG
    #define WC_HSE_RAM_RSA_PAIR_2048_CATALOG    WC_HSE_NVM_RSA_PAIR_2048_CATALOG
#endif
#ifndef WC_HSE_RAM_RSA_PAIR_2048_SLOT
    #define WC_HSE_RAM_RSA_PAIR_2048_SLOT       WC_HSE_NVM_RSA_PAIR_2048_SLOT
#endif

#ifndef WC_HSE_TEST_CATALOG_COMPACT
#ifndef WC_HSE_NVM_RSA_PAIR_4096_CATALOG
    #define WC_HSE_NVM_RSA_PAIR_4096_CATALOG    HSE_KEY_CATALOG_ID_NVM
#endif
#ifndef WC_HSE_NVM_RSA_PAIR_4096_GROUP
    #define WC_HSE_NVM_RSA_PAIR_4096_GROUP      (1 + WC_HSE_NVM_SHE_GROUPS)
#endif
#ifndef WC_HSE_NVM_RSA_PAIR_4096_SLOT
    #define WC_HSE_NVM_RSA_PAIR_4096_SLOT       0
#endif
#ifndef WC_HSE_RAM_RSA_PAIR_4096_CATALOG
    #define WC_HSE_RAM_RSA_PAIR_4096_CATALOG    WC_HSE_NVM_RSA_PAIR_4096_CATALOG
#endif
#ifndef WC_HSE_RAM_RSA_PAIR_4096_SLOT
    #define WC_HSE_RAM_RSA_PAIR_4096_SLOT       WC_HSE_NVM_RSA_PAIR_4096_SLOT
#endif
#endif /* !WC_HSE_TEST_CATALOG_COMPACT */

/* Attribute IDs */
#define WC_HSE_SECURE_LIFECYCLE_ATTR_ID    HSE_SECURE_LIFECYCLE_ATTR_ID

/* -----------------------------------------------------------------------------
 *  HSE Type Aliases (NXP to wolfSSL wc_ prefix)
 * ---------------------------------------------------------------------------*/
typedef hseSrvDescriptor_t               wc_hseSrvDescriptor_t;
typedef hseSrvResponse_t                 wc_hseSrvResponse_t;
typedef hseSrvMetaData_t                 wc_hseSrvMetaData_t;
typedef hseKeyHandle_t                   wc_hseKeyHandle_t;
typedef hseKeyInfo_t                     wc_hseKeyInfo_t;
typedef hseKeyGroupCfgEntry_t            wc_hseKeyGroupCfgEntry_t;
typedef hseGetRandomNumSrv_t             wc_hseGetRandomNumSrv_t;
typedef hseSetAttrSrv_t                  wc_hseSetAttrSrv_t;
typedef hseGetAttrSrv_t                  wc_hseGetAttrSrv_t;
typedef hseAttrMUConfig_t                wc_hseAttrMUConfig_t;
typedef hseAttrMUInstanceConfig_t        wc_hseAttrMUInstanceConfig_t;
typedef hseAttrFwVersion_t               wc_hseAttrFwVersion_t;
typedef hseAttrSecureLifecycle_t         wc_hseAttrSecureLifecycle_t;
typedef hseMUConfig_t                    wc_hseMUConfig_t;
typedef hseAccessMode_t                  wc_hseAccessMode_t;
typedef hseSGTOption_t                   wc_hseSGTOption_t;
typedef hseStreamId_t                    wc_hseStreamId_t;
typedef hseSymCipherSrv_t                wc_hseSymCipherSrv_t;
#ifdef HSE_SPT_AEAD
typedef hseAeadSrv_t                     wc_hseAeadSrv_t;
#endif
#ifdef HSE_SPT_IMPORT_KEY
typedef hseImportKeySrv_t                wc_hseImportKeySrv_t;
#endif
typedef hseMacSrv_t                      wc_hseMacSrv_t;
#ifdef HSE_SPT_FAST_CMAC
typedef hseFastCMACSrv_t                 wc_hseFastCMACSrv_t;
#endif
#ifdef HSE_SPT_SGT_OPTION
typedef hseScatterList_t                 wc_hseScatterList_t;
#endif

/* =============================================================================
 *  CORE HSE & MU FUNCTIONS
 *  Hidden from external callers unless WC_HSE_PUBLIC is defined.
 * ===========================================================================*/
#if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
/* Allocate and initialize a wc_HSE_Context_t. Returns 0 on success,
 * BAD_FUNC_ARG if hseCtx is NULL, or MEMORY_E on allocation failure. */
WC_HSE_API int wc_hse_context_init_ext(wc_HSE_Context_t** hseCtx,
                                    uint32_t hseKeySlot,
                                    uint32_t hseKeyGroup,
                                    uint32_t hseKeyCatalog,
                                    void* heap);
/* Zeroize and free hseInternalContext (if set) and hseCtx. Safe on NULL;
 * returns 0. */
WC_HSE_API int wc_hse_context_free_ext(wc_HSE_Context_t* hseCtx, void* heap);
/* Compatibility setter for hseStreamWait (normalized to 0/1); stream
 * acquisition always waits via FIFO up to WC_HSE_MU_TIMEOUT regardless of
 * this field. Returns 0 on success or BAD_FUNC_ARG if hseCtx is NULL. */
WC_HSE_API int wc_hse_context_set_stream_wait(wc_HSE_Context_t* hseCtx,
                                           int waitForStream);

/* Acquire an MU channel (WC_HSE_CHANNEL_ANY or specific); auto-reclaims
 * completed quarantined slots. Blocks via FIFO ticket queue in MT (up to 64
 * queued waiters per MU, bounded by WC_HSE_MU_TIMEOUT; returns WC_HW_E when
 * saturated); in WC_HSE_SINGLE_THREADED holds wolfSSL_CryptHwMutex until
 * wc_MU_ReleaseChannel(). Returns 0, BAD_FUNC_ARG, BAD_MUTEX_E, or WC_HW_E. */
WC_HSE_API int wc_MU_AcquireChannel(uint8_t muInstance, int8_t requestedCh,
                                 int8_t* outChannel);
/* Release a channel previously acquired via wc_MU_AcquireChannel(). */
WC_HSE_API void wc_MU_ReleaseChannel(uint8_t muInstance, int8_t channel);

/* Send one HSE request on an owned channel (32B-aligned dedicated descriptor;
 * waits for D-flash, retries transient RNG-init/busy, rejects quarantined).
 * Returns 0 on WC_HSE_SRV_RSP_OK or -1 with status/TIMEOUT in *pResponse. */
WC_HSE_API int wc_HSE_SendServiceRequest(uint8_t muInstance,
                                      int8_t requestedCh,
                                      wc_hseSrvDescriptor_t *pDescriptor,
                                      uint32_t *pResponse);
/* Quarantine a timed-out channel before wc_MU_ReleaseChannel() so no new
 * request reuses it until the late HSE response drains (no-op if already
 * quarantined). */
WC_HSE_API void wc_HSE_AbandonChannel(uint8_t muInstance, int8_t channel);

/* Acquire/release HSE stream (0..WC_HSE_STREAMS_PER_MU-1); up to 64 waiters
 * in MT FIFO queue (returns 0, BAD_FUNC_ARG, WC_HW_E, or BAD_MUTEX_E). Acquire
 * stream before channel, release in reverse; always pair acquire/release. */
WC_HSE_API int wc_HSE_AcquireStream(uint8_t muInstance, int8_t* outStreamId);
WC_HSE_API void wc_HSE_ReleaseStream(uint8_t muInstance, int8_t streamId);

/* Non-blocking MU status queries. Return 1 if true, 0 if false or invalid
 * muInstance/channel. */
WC_HSE_API uint8_t wc_MU_ReadChannelBit(uint8_t muInstance, int8_t channel,
                                        uint32_t regOffset);
#define wc_MU_IsTransmitReady(mu, ch) \
    wc_MU_ReadChannelBit((mu), (ch), WC_MU_TSR_OFFSET)
#define wc_MU_IsReceiveReady(mu, ch) \
    wc_MU_ReadChannelBit((mu), (ch), WC_MU_RSR_OFFSET)
WC_HSE_API uint8_t wc_MU_IsChannelClean(uint8_t muInstance, int8_t channel);

/* Enable (enable != 0) or disable (enable == 0) MU interrupt bits (no-op on
 * invalid args; TCR/RCR clipped to WC_MU_CHANNEL_MASK on enable and applied
 * full-width on disable; full 32-bit mask for GIER). */
#define WC_MU_INT_DISABLE  0
#define WC_MU_INT_ENABLE   1
WC_HSE_API void wc_MU_SetInterruptMask(uint8_t muInstance,
                                       wc_MU_InterruptType_t type,
                                       uint32_t mask, int enable);
#define wc_MU_EnableInterrupts(mu, type, mask) \
    wc_MU_SetInterruptMask((mu), (type), (mask), WC_MU_INT_ENABLE)
#define wc_MU_DisableInterrupts(mu, type, mask) \
    wc_MU_SetInterruptMask((mu), (type), (mask), WC_MU_INT_DISABLE)

/* Low-level MU TX/RX on a caller-owned channel. Send returns 0 or -1;
 * Receive returns HSE status or WC_HSE_SRV_RSP_TIMEOUT on timeout. */
WC_HSE_API int wc_MU_SendRequest(uint8_t muInstance, int8_t channel,
                              wc_hseSrvDescriptor_t *pDescriptor);
WC_HSE_API uint32_t wc_MU_ReceiveResponse(uint8_t muInstance, int8_t channel);
/* Return upper 16-bit HSE status word from MU FSR, or 0 if MU is invalid. */
WC_HSE_API uint16_t wc_HSE_MU_GetHseStatus(uint8_t muInstance);
#endif /* BUILDING_WOLFSSL || WC_HSE_PUBLIC */

#ifndef WOLFSSL_S32K3_HSE_QUARANTINE_DECLARED
#define WOLFSSL_S32K3_HSE_QUARANTINE_DECLARED
/* Sweep all MU channels to reclaim completed timed-out requests; returns the
 * count of channels still quarantined (0 = all timed-out HSE DMA drained). */
WOLFSSL_API unsigned int wc_HSE_ReclaimAbandoned(void);
/* Check whether ptr (a heap hint or zero-copy caller buffer) is still
 * referenced by a quarantined timed-out slot. Call wc_HSE_ReclaimAbandoned()
 * first to drain completed slots. Returns 1 (quarantined), 0 (safe to free),
 * or BAD_FUNC_ARG if ptr == NULL. */
WOLFSSL_API int wc_HSE_IsPtrQuarantined(const void* ptr);
#endif /* WOLFSSL_S32K3_HSE_QUARANTINE_DECLARED */

#ifndef WC_HSE_DISABLE_IRQ
/* Vector-table MU RX ISRs (public linkage; installed by wc_HSE_TransportInit()
 * WC_HSE_MU_IRQ_PRIO). Drains/masks only channels enabled in MU RCR. */
WOLFSSL_API void wc_HSE_MU_IRQHandler(uint8_t muInstance);
WOLFSSL_API void wc_HSE_MU0_IRQHandler(void);
#if (WC_HSE_NUM_MU_INSTANCES >= 2)
WOLFSSL_API void wc_HSE_MU1_IRQHandler(void);
#endif
#endif /* !WC_HSE_DISABLE_IRQ */

#if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
#if defined(WOLFSSL_S32K3_DEBUG_TICKETS) && !defined(WC_HSE_SINGLE_THREADED)
/* Return current channel/stream FIFO ticket counter (next_ticket) for
 * muInstance, or 0 if muInstance is out of range. */
WC_HSE_API uint32_t wc_HSE_DebugChannelTickets(uint8_t muInstance);
WC_HSE_API uint32_t wc_HSE_DebugStreamTickets(uint8_t muInstance);
/* Reset all channel/stream claims on muInstance to 0 and seed both FIFO
 * ticket locks (next_ticket = now_serving = value) for wraparound testing.
 * Caller MUST ensure no MU channels or streams are in flight on muInstance. */
WC_HSE_API void wc_HSE_DebugSeedTickets(uint8_t muInstance, uint32_t value);

#define WC_HSE_DEBUG_FLIGHT_READ      0
#define WC_HSE_DEBUG_FLIGHT_INCREMENT 1
/* Read or increment per-MU channel-saturation counter (out must be non-NULL
 * for READ, may be NULL for INCREMENT). Returns 0 or BAD_FUNC_ARG. */
WC_HSE_API int wc_debug_channel_flight_hse(uint8_t muInstance, int cmd,
                                        uint32_t *out);
#endif

/* Query HSE lifecycle or FW version on WC_HSE_MU_DEFAULT (requires HSE init;
 * quarantines on timeout). Returns WC_HSE_SRV_RSP_OK,
 * WC_HSE_SRV_RSP_INVALID_PARAM, WC_HSE_SRV_RSP_TIMEOUT, or an HSE error. */
WC_HSE_API uint32_t wc_HSE_GetLifecycle(uint8_t* lifecycleState);
WC_HSE_API uint32_t wc_HSE_GetFwVersion(uint8_t* pMajor, uint8_t* pMinor,
                                     uint16_t* pPatch);
#ifndef WOLFSSL_S32K3_HSE_LIFECYCLE_DECLARED
#define WOLFSSL_S32K3_HSE_LIFECYCLE_DECLARED
/* Bring up / tear down HSE transport (check HSE_STATUS_INIT_OK, manage per-MU
 * mutexes and MU RX IRQ masking). Idempotent. Replaces legacy out-of-tree
 * wc_HSE_Init()/wc_HSE_DeInit(): wc_HSE_TransportInit() returns 0 on success
 * or a negative wolfCrypt error (WC_HW_E, BAD_MUTEX_E).
 * wc_HSE_IsInitialized() returns 1 if initialized, 0 otherwise. */
WC_HSE_API int wc_HSE_TransportInit(void);
WC_HSE_API void wc_HSE_TransportDeInit(void);
WC_HSE_API unsigned int wc_HSE_IsInitialized(void);
#endif /* !WOLFSSL_S32K3_HSE_LIFECYCLE_DECLARED */
#endif /* BUILDING_WOLFSSL || WC_HSE_PUBLIC */

/* =============================================================================
 *  RNG (Random Number Generator)
 * ===========================================================================*/
#define WC_HSE_RNG_CLASS_DRG3      HSE_RNG_CLASS_DRG3
#define WC_HSE_RNG_CLASS_DRG4      HSE_RNG_CLASS_DRG4
#define WC_HSE_RNG_CLASS_PTG3      HSE_RNG_CLASS_PTG3

/* Numeric mirrors matching HSE_RNG_CLASS_* (0/1/2) for #if comparisons and
 * direct wc_s32k3_trng_ex(..., WC_DEFAULT_RNG_CLASS, ...) callers. */
#define WC_HSE_RNG_CLASS_DRG3_NUM  0
#define WC_HSE_RNG_CLASS_DRG4_NUM  1
#define WC_HSE_RNG_CLASS_PTG3_NUM  2

/* Default RNG class for SEED / umbrella devId: PTG.3 (TRNG reseed every 16 B).
 * Override to WC_HSE_RNG_CLASS_DRG4_NUM or _DRG3_NUM, or use per-tuple devIds
 * WOLFSSL_S32K3_DEVID_RNG_* at runtime. */
#ifndef WC_DEFAULT_RNG_CLASS
    #define WC_DEFAULT_RNG_CLASS       WC_HSE_RNG_CLASS_PTG3_NUM
#endif
#ifndef WC_DEFAULT_RNG_MU
    #define WC_DEFAULT_RNG_MU          WC_HSE_MU_DEFAULT
#endif
#if (WC_DEFAULT_RNG_MU < 0) || (WC_DEFAULT_RNG_MU >= WC_HSE_NUM_MU_INSTANCES)
    #error "WC_DEFAULT_RNG_MU must be < WC_HSE_NUM_MU_INSTANCES"
#endif

/* Reject undefined-identifier typos (which otherwise evaluate to 0 == DRG3). */
#define WC_HSE_RNG_CAT2_(a, b)     a##b
#define WC_HSE_RNG_CAT2(a, b)      WC_HSE_RNG_CAT2_(a, b)
#define WC_HSE_RNG_IS_DRG3_0       1
#define WC_HSE_RNG_IS_DRG3_0U      1
#define WC_HSE_RNG_IS_DRG3_0u      1
#define WC_HSE_RNG_IS_DRG3_1       0
#define WC_HSE_RNG_IS_DRG3_1U      0
#define WC_HSE_RNG_IS_DRG3_1u      0
#define WC_HSE_RNG_IS_DRG3_2       0
#define WC_HSE_RNG_IS_DRG3_2U      0
#define WC_HSE_RNG_IS_DRG3_2u      0
#if WC_HSE_RNG_CAT2(WC_HSE_RNG_IS_DRG3_, WC_DEFAULT_RNG_CLASS)
    #define WC_HSE_DEFAULT_RNG_IS_DRG3 1
#else
    #define WC_HSE_DEFAULT_RNG_IS_DRG3 0
#endif
#undef WC_HSE_RNG_IS_DRG3_0
#undef WC_HSE_RNG_IS_DRG3_0U
#undef WC_HSE_RNG_IS_DRG3_0u
#undef WC_HSE_RNG_IS_DRG3_1
#undef WC_HSE_RNG_IS_DRG3_1U
#undef WC_HSE_RNG_IS_DRG3_1u
#undef WC_HSE_RNG_IS_DRG3_2
#undef WC_HSE_RNG_IS_DRG3_2U
#undef WC_HSE_RNG_IS_DRG3_2u
#undef WC_HSE_RNG_CAT2
#undef WC_HSE_RNG_CAT2_

#if WC_HSE_DEFAULT_RNG_IS_DRG3
    #define WC_HSE_DEFAULT_RNG_CLASS  WC_HSE_RNG_CLASS_DRG3
    #if (WC_DEFAULT_RNG_MU == 0)
        #define WC_DEFAULT_RNG_DEVID  WOLFSSL_S32K3_DEVID_RNG_DRG3_MU0
    #else
        #define WC_DEFAULT_RNG_DEVID  WOLFSSL_S32K3_DEVID_RNG_DRG3_MU1
    #endif
#elif (WC_DEFAULT_RNG_CLASS == WC_HSE_RNG_CLASS_DRG4_NUM)
    #define WC_HSE_DEFAULT_RNG_CLASS  WC_HSE_RNG_CLASS_DRG4
    #if (WC_DEFAULT_RNG_MU == 0)
        #define WC_DEFAULT_RNG_DEVID  WOLFSSL_S32K3_DEVID_RNG_DRG4_MU0
    #else
        #define WC_DEFAULT_RNG_DEVID  WOLFSSL_S32K3_DEVID_RNG_DRG4_MU1
    #endif
#elif (WC_DEFAULT_RNG_CLASS == WC_HSE_RNG_CLASS_PTG3_NUM)
    #define WC_HSE_DEFAULT_RNG_CLASS  WC_HSE_RNG_CLASS_PTG3
    #if (WC_DEFAULT_RNG_MU == 0)
        #define WC_DEFAULT_RNG_DEVID  WOLFSSL_S32K3_DEVID_RNG_PTG3_MU0
    #else
        #define WC_DEFAULT_RNG_DEVID  WOLFSSL_S32K3_DEVID_RNG_PTG3_MU1
    #endif
#else
    #error "Unsupported WC_DEFAULT_RNG_CLASS"
#endif
#undef WC_HSE_DEFAULT_RNG_IS_DRG3

/* Low-level HSE RNG HAL (max 512 B/call; _Fast=DRG3, _Secure=DRG4, _MostSecure
 * =PTG3; _alloc=heap bounce, _native=true zero-copy into DMA-checked buffer).
 * Returns WC_HSE_SRV_RSP_OK on success or a non-OK WC_HSE_SRV_RSP_* code.
 * *_ex takes an owned channel; non-_ex acquires on WC_HSE_MU_DEFAULT after
 * wc_HSE_TransportInit() / wc_S32K3_CryptoCb_RegisterDevice(). */
#if defined(WOLFSSL_S32K3_TRNG) && \
    (defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC))
WC_HSE_API uint32_t wc_HSE_GetRandomNumbers_ex(uint8_t muInstance,
                                            int8_t requestedCh,
                                            uint8_t *pOutput,
                                            uint32_t numBytes,
                                            uint8_t rngClass,
                                            void* heap);
WC_HSE_API uint32_t wc_HSE_GetRandomNumbers(uint8_t *pOutput,
                                         uint32_t numBytes,
                                         uint8_t rngClass);

#ifndef WC_HSE_NO_ALLOC
WC_HSE_API uint32_t wc_HSE_GetRandomNumbers_alloc_ex(uint8_t muInstance,
                                                  int8_t requestedCh,
                                                  uint8_t *pOutput,
                                                  uint32_t numBytes,
                                                  uint8_t rngClass,
                                                  void* heap);
WC_HSE_API uint32_t wc_HSE_GetRandomNumbers_alloc(uint8_t *pOutput,
                                               uint32_t numBytes,
                                               uint8_t rngClass);
#endif

#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_GetRandomNumbers_native_ex(uint8_t muInstance,
                                                   int8_t requestedCh,
                                                   uint8_t *pOutput,
                                                   uint32_t numBytes,
                                                   uint8_t rngClass,
                                                   void* heap);
WC_HSE_API uint32_t wc_HSE_GetRandomNumbers_native(uint8_t *pOutput,
                                                uint32_t numBytes,
                                                uint8_t rngClass);
#endif

WC_HSE_API uint32_t wc_HSE_GetRandom_Fast_ex(uint8_t muInstance,
                                          int8_t requestedCh,
                                          uint8_t *pOutput,
                                          uint32_t numBytes, void* heap);
WC_HSE_API uint32_t wc_HSE_GetRandom_Fast(uint8_t *pOutput, uint32_t numBytes);

#ifndef WC_HSE_NO_ALLOC
WC_HSE_API uint32_t wc_HSE_GetRandom_Fast_alloc_ex(uint8_t muInstance,
                                                int8_t requestedCh,
                                                uint8_t *pOutput,
                                                uint32_t numBytes,
                                                void* heap);
WC_HSE_API uint32_t wc_HSE_GetRandom_Fast_alloc(uint8_t *pOutput,
                                             uint32_t numBytes);
#endif
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_GetRandom_Fast_native_ex(uint8_t muInstance,
                                                 int8_t requestedCh,
                                                 uint8_t *pOutput,
                                                 uint32_t numBytes,
                                                 void* heap);
WC_HSE_API uint32_t wc_HSE_GetRandom_Fast_native(uint8_t *pOutput,
                                              uint32_t numBytes);
#endif

WC_HSE_API uint32_t wc_HSE_GetRandom_Secure_ex(uint8_t muInstance,
                                            int8_t requestedCh,
                                            uint8_t *pOutput,
                                            uint32_t numBytes, void* heap);
WC_HSE_API uint32_t wc_HSE_GetRandom_Secure(uint8_t *pOutput,
                                         uint32_t numBytes);

#ifndef WC_HSE_NO_ALLOC
WC_HSE_API uint32_t wc_HSE_GetRandom_Secure_alloc_ex(uint8_t muInstance,
                                                  int8_t requestedCh,
                                                  uint8_t *pOutput,
                                                  uint32_t numBytes,
                                                  void* heap);
WC_HSE_API uint32_t wc_HSE_GetRandom_Secure_alloc(uint8_t *pOutput,
                                               uint32_t numBytes);
#endif
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_GetRandom_Secure_native_ex(uint8_t muInstance,
                                                   int8_t requestedCh,
                                                   uint8_t *pOutput,
                                                   uint32_t numBytes,
                                                   void* heap);
WC_HSE_API uint32_t wc_HSE_GetRandom_Secure_native(uint8_t *pOutput,
                                                uint32_t numBytes);
#endif

WC_HSE_API uint32_t wc_HSE_GetRandom_MostSecure_ex(uint8_t muInstance,
                                                int8_t requestedCh,
                                                uint8_t *pOutput,
                                                uint32_t numBytes,
                                                void* heap);
WC_HSE_API uint32_t wc_HSE_GetRandom_MostSecure(uint8_t *pOutput,
                                             uint32_t numBytes);

#ifndef WC_HSE_NO_ALLOC
WC_HSE_API uint32_t wc_HSE_GetRandom_MostSecure_alloc_ex(uint8_t muInstance,
                                                      int8_t requestedCh,
                                                      uint8_t *pOutput,
                                                      uint32_t numBytes,
                                                      void* heap);
WC_HSE_API uint32_t wc_HSE_GetRandom_MostSecure_alloc(uint8_t *pOutput,
                                                   uint32_t numBytes);
#endif
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_GetRandom_MostSecure_native_ex(uint8_t muInstance,
                                                       int8_t requestedCh,
                                                       uint8_t *pOutput,
                                                       uint32_t numBytes,
                                                       void* heap);
WC_HSE_API uint32_t wc_HSE_GetRandom_MostSecure_native(uint8_t *pOutput,
                                                    uint32_t numBytes);
#endif
#endif /* WOLFSSL_S32K3_TRNG && (BUILDING_WOLFSSL || WC_HSE_PUBLIC) */

/* =============================================================================
 *  HASH (SHA) & Streaming Context Export/Import
 * ===========================================================================*/
#define WC_HSE_HASH_ALGO_NULL              HSE_HASH_ALGO_NULL
#define WC_HSE_HASH_ALGO_SHA_1             HSE_HASH_ALGO_SHA_1
#define WC_HSE_HASH_ALGO_SHA2_224          HSE_HASH_ALGO_SHA2_224
#define WC_HSE_HASH_ALGO_SHA2_256          HSE_HASH_ALGO_SHA2_256
#define WC_HSE_HASH_ALGO_SHA2_384          HSE_HASH_ALGO_SHA2_384
#define WC_HSE_HASH_ALGO_SHA2_512          HSE_HASH_ALGO_SHA2_512
#define WC_HSE_HASH_MAX_DIGEST_SIZE        64U

#ifndef WC_DEFAULT_SHA_MU
    #define WC_DEFAULT_SHA_MU              WC_HSE_MU_DEFAULT
#endif
#if (WC_DEFAULT_SHA_MU < 0) || (WC_DEFAULT_SHA_MU >= WC_HSE_NUM_MU_INSTANCES)
    #error "WC_DEFAULT_SHA_MU must be < WC_HSE_NUM_MU_INSTANCES"
#endif
#if (WC_DEFAULT_SHA_MU == 0)
    #define WC_DEFAULT_SHA_DEVID           WOLFSSL_S32K3_DEVID_SHA_MU0
#elif (WC_DEFAULT_SHA_MU == 1)
    #define WC_DEFAULT_SHA_DEVID           WOLFSSL_S32K3_DEVID_SHA_MU1
#else
    #error "Unsupported WC_DEFAULT_SHA_MU value"
#endif

#if defined(WOLFSSL_S32K3_SHA) && \
    (defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC))
/* Low-level HSE Hash HAL: *_ex takes caller-owned (mu, ch); non-_ex acquires a
 * channel on WC_HSE_MU_DEFAULT (requires prior wc_HSE_TransportInit); _alloc bounces;
 * _native is zero-copy. Returns HSE status or WC_HSE_SRV_RSP_TIMEOUT. */
/* Start a streaming hash; streamId MUST come from wc_HSE_AcquireStream(). */
WC_HSE_API uint32_t wc_HSE_Hash_Start_ex(uint8_t muInstance, int8_t requestedCh,
                                         uint8_t hashAlgo, uint8_t streamId,
                                         void* heap);
WC_HSE_API uint32_t wc_HSE_Hash_Start(uint8_t hashAlgo, uint8_t streamId);
WC_HSE_API uint32_t wc_HSE_Hash_Start_alloc_ex(uint8_t muInstance,
                                               int8_t requestedCh,
                                               uint8_t hashAlgo,
                                               uint8_t streamId, void* heap);
WC_HSE_API uint32_t wc_HSE_Hash_Start_alloc(uint8_t hashAlgo, uint8_t streamId);
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_Hash_Start_native_ex(uint8_t muInstance,
                                                int8_t requestedCh,
                                                uint8_t hashAlgo,
                                                uint8_t streamId, void* heap);
WC_HSE_API uint32_t wc_HSE_Hash_Start_native(uint8_t hashAlgo,
                                             uint8_t streamId);
#endif

/* Feed input bytes to an active stream (rejects pInput == NULL, inputLen == 0,
 * or streamId >= WC_HSE_STREAMS_PER_MU with WC_HSE_SRV_RSP_INVALID_PARAM). */
WC_HSE_API uint32_t wc_HSE_Hash_Update_ex(uint8_t muInstance,
                                          int8_t requestedCh, uint8_t streamId,
                                          const uint8_t *pInput,
                                          uint32_t inputLen, void* heap);
WC_HSE_API uint32_t wc_HSE_Hash_Update(uint8_t streamId, const uint8_t *pInput,
                                       uint32_t inputLen);
WC_HSE_API uint32_t wc_HSE_Hash_Update_alloc_ex(uint8_t muInstance,
                                                int8_t requestedCh,
                                                uint8_t streamId,
                                                const uint8_t *pInput,
                                                uint32_t inputLen, void* heap);
WC_HSE_API uint32_t wc_HSE_Hash_Update_alloc(uint8_t streamId,
                                             const uint8_t *pInput,
                                             uint32_t inputLen);
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_Hash_Update_native_ex(uint8_t muInstance,
                                                 int8_t requestedCh,
                                                 uint8_t streamId,
                                                 const uint8_t *pInput,
                                                 uint32_t inputLen, void* heap);
WC_HSE_API uint32_t wc_HSE_Hash_Update_native(uint8_t streamId,
                                              const uint8_t *pInput,
                                              uint32_t inputLen);
#endif

/* Finish/OnePass: pHashLen is in/out (non-NULL, >0; clamped to 64 B on bounced
 * paths). On _native, pInput/pHash are zero-copy (and pHashLen is also direct
 * under WC_HSE_DISABLE_CACHE_MANAGEMENT, or bounced onto an isolated cache line
 * when cache management is active); on _native timeout keep pInput/pHash (and
 * pHashLen when uncached) live until wc_HSE_IsPtrQuarantined(pHash) == 0 (or
 * ReclaimAbandoned() == 0). */
WC_HSE_API uint32_t wc_HSE_Hash_Finish_ex(uint8_t muInstance,
                                          int8_t requestedCh, uint8_t streamId,
                                          const uint8_t *pInput,
                                          uint32_t inputLen, uint8_t *pHash,
                                          uint32_t *pHashLen, void* heap);
WC_HSE_API uint32_t wc_HSE_Hash_Finish(uint8_t streamId, const uint8_t *pInput,
                                       uint32_t inputLen, uint8_t *pHash,
                                       uint32_t *pHashLen);
WC_HSE_API uint32_t wc_HSE_Hash_Finish_alloc_ex(uint8_t muInstance,
                                                int8_t requestedCh,
                                                uint8_t streamId,
                                                const uint8_t *pInput,
                                                uint32_t inputLen,
                                                uint8_t *pHash,
                                                uint32_t *pHashLen, void* heap);
WC_HSE_API uint32_t wc_HSE_Hash_Finish_alloc(uint8_t streamId,
                                             const uint8_t *pInput,
                                             uint32_t inputLen, uint8_t *pHash,
                                             uint32_t *pHashLen);
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_Hash_Finish_native_ex(uint8_t muInstance,
                                                 int8_t requestedCh,
                                                 uint8_t streamId,
                                                 const uint8_t *pInput,
                                                 uint32_t inputLen,
                                                 uint8_t *pHash,
                                                 uint32_t *pHashLen,
                                                 void* heap);
WC_HSE_API uint32_t wc_HSE_Hash_Finish_native(uint8_t streamId,
                                              const uint8_t *pInput,
                                              uint32_t inputLen, uint8_t *pHash,
                                              uint32_t *pHashLen);
#endif

WC_HSE_API uint32_t wc_HSE_Hash_OnePass_ex(uint8_t muInstance,
                                           int8_t requestedCh,
                                           const uint8_t *pInput,
                                           uint32_t inputLen, uint8_t *pHash,
                                           uint32_t *pHashLen, uint8_t hashAlgo,
                                           void* heap);
WC_HSE_API uint32_t wc_HSE_Hash_OnePass(const uint8_t *pInput,
                                        uint32_t inputLen, uint8_t *pHash,
                                        uint32_t *pHashLen, uint8_t hashAlgo);
WC_HSE_API uint32_t wc_HSE_Hash_OnePass_alloc_ex(uint8_t muInstance,
                                                 int8_t requestedCh,
                                                 const uint8_t *pInput,
                                                 uint32_t inputLen,
                                                 uint8_t *pHash,
                                                 uint32_t *pHashLen,
                                                 uint8_t hashAlgo, void* heap);
WC_HSE_API uint32_t wc_HSE_Hash_OnePass_alloc(const uint8_t *pInput,
                                              uint32_t inputLen, uint8_t *pHash,
                                              uint32_t *pHashLen,
                                              uint8_t hashAlgo);
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_Hash_OnePass_native_ex(uint8_t muInstance,
                                                  int8_t requestedCh,
                                                  const uint8_t *pInput,
                                                  uint32_t inputLen,
                                                  uint8_t *pHash,
                                                  uint32_t *pHashLen,
                                                  uint8_t hashAlgo, void* heap);
WC_HSE_API uint32_t wc_HSE_Hash_OnePass_native(const uint8_t *pInput,
                                               uint32_t inputLen,
                                               uint8_t *pHash,
                                               uint32_t *pHashLen,
                                               uint8_t hashAlgo);
#endif

#endif /* WOLFSSL_S32K3_SHA && (BUILDING_WOLFSSL || WC_HSE_PUBLIC) */

#if (defined(WOLFSSL_S32K3_SHA) || defined(WOLFSSL_S32K3_CMAC)) && \
    (defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC))
/* Export/import HSE streaming state (WC_MAX_STREAMING_CONTEXT_SIZE B); non-_ex
 * requires prior wc_HSE_TransportInit. _native rejects under WC_HSE_STRICT_CACHE_ALIGN
 * when size is not 32B-aligned; on timeout callers own ctx until reclaim. */
WC_HSE_API uint32_t wc_HSE_ExportStreamContext_ex(uint8_t muInstance,
                                                  int8_t requestedCh,
                                                  uint8_t streamId,
                                                  uint8_t *pStreamContext,
                                                  void* heap);
WC_HSE_API uint32_t wc_HSE_ExportStreamContext(uint8_t streamId,
                                               uint8_t *pStreamContext);
WC_HSE_API uint32_t wc_HSE_ExportStreamContext_alloc_ex(uint8_t muInstance,
                                                        int8_t requestedCh,
                                                        uint8_t streamId,
                                                        uint8_t *pStreamContext,
                                                        void* heap);
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_ExportStreamContext_native_ex(
    uint8_t muInstance, int8_t requestedCh, uint8_t streamId,
    uint8_t *pStreamContext, void* heap);
#endif

WC_HSE_API uint32_t wc_HSE_ImportStreamContext_ex(uint8_t muInstance,
                                                  int8_t requestedCh,
                                                  uint8_t streamId,
                                                  const uint8_t *pStreamContext,
                                                  void* heap);
WC_HSE_API uint32_t wc_HSE_ImportStreamContext(uint8_t streamId,
                                               const uint8_t *pStreamContext);
WC_HSE_API uint32_t wc_HSE_ImportStreamContext_alloc_ex(
    uint8_t muInstance, int8_t requestedCh, uint8_t streamId,
    const uint8_t *pStreamContext, void* heap);
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_ImportStreamContext_native_ex(
    uint8_t muInstance, int8_t requestedCh, uint8_t streamId,
    const uint8_t *pStreamContext, void* heap);
#endif
#endif /* (SHA || CMAC) && (BUILDING_WOLFSSL || WC_HSE_PUBLIC) */

/* =============================================================================
 *  Key Management & SYMMETRIC (AES-CBC / ECB / GCM / AEAD) HAL
 * ===========================================================================*/
#if (defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC) || \
     defined(WOLFSSL_S32K3_KEYSTORE) || defined(WOLFSSL_S32K3_KDF) || \
     defined(WOLFSSL_S32K3_ECC) || \
     (!defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA))) && \
    (defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC))
/* Erase a key slot or query its bit length. _ex takes a caller-owned
 * (muInstance, requestedCh) and heap hint; default wrappers acquire on
 * WC_HSE_MU_DEFAULT and return WC_HSE_SRV_RSP_* or (uint32_t)acqRet. */
WC_HSE_API uint32_t wc_HSE_EraseKey_ex(uint8_t muInstance, int8_t requestedCh,
                                       uint32_t keyHandle, void* heap);
WC_HSE_API uint32_t wc_HSE_EraseKey(uint32_t keyHandle);
WC_HSE_API uint32_t wc_HSE_GetKeyBitLen_ex(uint8_t muInstance,
                                           int8_t requestedCh,
                                           uint32_t keyHandle,
                                           uint16_t* pKeyBitLen, void* heap);
WC_HSE_API uint32_t wc_HSE_GetKeyBitLen(uint32_t keyHandle,
                                        uint16_t* pKeyBitLen);
#endif /* (AES || CMAC || KEYSTORE || KDF || ECC || RSA) && (BLD || PUB) */

#if (defined(WOLFSSL_S32K3_AES) || defined(WOLFSSL_S32K3_CMAC)) && \
    (defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC))
/* Import a 16/24/32B AES key (pre-erases target slot before import; non-timeout pre-erase
 * errors ignored). Returns OK, INVALID_PARAM, TIMEOUT, or HSE service response
 * (wrapper: GENERAL_ERROR/(uint32_t)acqRet); timed-out bufs stay HSE-owned. */
WC_HSE_API uint32_t wc_HSE_ImportAesKey_ex(wc_HSE_Context_t* hseCtx,
                                           uint8_t muInstance,
                                           int8_t requestedCh,
                                           const uint8_t *pKey,
                                           uint32_t keyLen, uint16_t keyFlags,
                                           void* heap);
WC_HSE_API uint32_t wc_HSE_ImportAesKey(wc_HSE_Context_t* hseCtx,
                                        const uint8_t *pKey, uint32_t keyLen,
                                        uint16_t keyFlags);
#ifndef WC_HSE_NO_ALLOC
WC_HSE_API uint32_t wc_HSE_ImportAesKey_alloc_ex(wc_HSE_Context_t* hseCtx,
                                                 uint8_t muInstance,
                                                 int8_t requestedCh,
                                                 const uint8_t *pKey,
                                                 uint32_t keyLen,
                                                 uint16_t keyFlags, void* heap);
WC_HSE_API uint32_t wc_HSE_ImportAesKey_alloc(wc_HSE_Context_t* hseCtx,
                                              const uint8_t *pKey,
                                              uint32_t keyLen,
                                              uint16_t keyFlags);
#endif
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_ImportAesKey_native_ex(wc_HSE_Context_t* hseCtx,
                                                  uint8_t muInstance,
                                                  int8_t requestedCh,
                                                  const uint8_t *pKey,
                                                  uint32_t keyLen,
                                                  uint16_t keyFlags,
                                                  void* heap);
WC_HSE_API uint32_t wc_HSE_ImportAesKey_native(wc_HSE_Context_t* hseCtx,
                                               const uint8_t *pKey,
                                               uint32_t keyLen,
                                               uint16_t keyFlags);
#endif
#endif /* (AES || CMAC) && (BUILDING_WOLFSSL || WC_HSE_PUBLIC) */

#if defined(WOLFSSL_S32K3_AES) && \
    (defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC))

/* AES-CBC/ECB HAL: inputLen > 0 multiple of 16; *pOutputLen is in capacity
 * (>= inputLen) and set to inputLen on OK. CBC reads pIV as input only
 * (caller passes preceding ciphertext block to chain). ECB cipherDir is
 * WC_HSE_CIPHER_DIR_ENCRYPT or WC_HSE_CIPHER_DIR_DECRYPT. Returns OK,
 * INVALID_PARAM, TIMEOUT, HSE srv rsp, or wrapper GENERAL_ERROR/acqRet. */
WC_HSE_API uint32_t wc_HSE_AES_CBC_Encrypt_ex(wc_HSE_Context_t* hseCtx,
                                              uint8_t muInstance,
                                              int8_t requestedCh,
                                              const uint8_t *pIV,
                                              const uint8_t *pInput,
                                              uint32_t inputLen,
                                              uint8_t *pOutput,
                                              uint32_t *pOutputLen, void* heap);
WC_HSE_API uint32_t wc_HSE_AES_CBC_Encrypt(wc_HSE_Context_t* hseCtx,
                                           const uint8_t *pIV,
                                           const uint8_t *pInput,
                                           uint32_t inputLen, uint8_t *pOutput,
                                           uint32_t *pOutputLen);
WC_HSE_API uint32_t wc_HSE_AES_CBC_Decrypt_ex(wc_HSE_Context_t* hseCtx,
                                              uint8_t muInstance,
                                              int8_t requestedCh,
                                              const uint8_t *pIV,
                                              const uint8_t *pInput,
                                              uint32_t inputLen,
                                              uint8_t *pOutput,
                                              uint32_t *pOutputLen, void* heap);
WC_HSE_API uint32_t wc_HSE_AES_CBC_Decrypt(wc_HSE_Context_t* hseCtx,
                                           const uint8_t *pIV,
                                           const uint8_t *pInput,
                                           uint32_t inputLen, uint8_t *pOutput,
                                           uint32_t *pOutputLen);
#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
WC_HSE_API uint32_t wc_HSE_AES_ECB_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      uint8_t cipherDir, const uint8_t *pInput,
                                      uint32_t inputLen, uint8_t *pOutput,
                                      uint32_t *pOutputLen, void* heap);
WC_HSE_API uint32_t wc_HSE_AES_ECB(wc_HSE_Context_t* hseCtx, uint8_t cipherDir,
                                   const uint8_t *pInput, uint32_t inputLen,
                                   uint8_t *pOutput, uint32_t *pOutputLen);
#endif
#ifdef HAVE_AESGCM
/* AES-GCM one-pass HAL: tagLen in {4,8,12..16} >= WOLFSSL_MIN_AUTH_TAG_SZ.
 * Returns OK, INVALID_PARAM, VERIFY_FAILED, TIMEOUT, HSE srv rsp, or wrapper
 * GENERAL_ERROR/acqRet. Decrypt err: _alloc unwritten; _native zeroes. */
WC_HSE_API uint32_t wc_HSE_AES_GCM_Encrypt_ex(wc_HSE_Context_t* hseCtx,
                                              uint8_t muInstance,
                                              int8_t requestedCh,
                                              const uint8_t *pIV,
                                              uint32_t ivLen,
                                              const uint8_t *pAAD,
                                              uint32_t aadLen,
                                              const uint8_t *pInput,
                                              uint32_t inputLen,
                                              uint8_t *pOutput, uint8_t *pTag,
                                              uint32_t tagLen, void* heap);
WC_HSE_API uint32_t wc_HSE_AES_GCM_Encrypt(wc_HSE_Context_t* hseCtx,
                                           const uint8_t *pIV, uint32_t ivLen,
                                           const uint8_t *pAAD, uint32_t aadLen,
                                           const uint8_t *pInput,
                                           uint32_t inputLen, uint8_t *pOutput,
                                           uint8_t *pTag, uint32_t tagLen);
WC_HSE_API uint32_t wc_HSE_AES_GCM_Decrypt_ex(wc_HSE_Context_t* hseCtx,
                                              uint8_t muInstance,
                                              int8_t requestedCh,
                                              const uint8_t *pIV,
                                              uint32_t ivLen,
                                              const uint8_t *pAAD,
                                              uint32_t aadLen,
                                              const uint8_t *pInput,
                                              uint32_t inputLen,
                                              uint8_t *pOutput,
                                              const uint8_t *pTag,
                                              uint32_t tagLen, void* heap);
WC_HSE_API uint32_t wc_HSE_AES_GCM_Decrypt(wc_HSE_Context_t* hseCtx,
                                           const uint8_t *pIV, uint32_t ivLen,
                                           const uint8_t *pAAD, uint32_t aadLen,
                                           const uint8_t *pInput,
                                           uint32_t inputLen, uint8_t *pOutput,
                                           const uint8_t *pTag,
                                           uint32_t tagLen);
/* Streaming AEAD (GCM) HAL: caller acquires a stream via wc_HSE_AcquireStream
 * on the same MU (non-_ex uses WC_HSE_MU_DEFAULT), holds it across Start/
 * Update/Finish, and releases via wc_HSE_ReleaseStream. On TIMEOUT, release
 * the channel, keep the stream claimed until wc_HSE_ReclaimAbandoned() returns
 * 0, then release the stream. Update takes 16B multiples; Finish requires
 * prior Start matching dir & tagLen in {4,8,12..16} >= MIN_AUTH_TAG_SZ.
 * Returns OK, INVALID_PARAM, VERIFY_FAILED, TIMEOUT, HSE srv rsp, or wrapper
 * error. */
WC_HSE_API uint32_t wc_HSE_AEAD_Start_ex(wc_HSE_Context_t* hseCtx,
                                         uint8_t muInstance, int8_t requestedCh,
                                         uint8_t streamId, uint8_t cipherDir,
                                         const uint8_t *pIV, uint32_t ivLen,
                                         const uint8_t *pAAD, uint32_t aadLen,
                                         void* heap);
WC_HSE_API uint32_t wc_HSE_AEAD_Start(wc_HSE_Context_t* hseCtx,
                                      uint8_t streamId, uint8_t cipherDir,
                                      const uint8_t *pIV, uint32_t ivLen,
                                      const uint8_t *pAAD, uint32_t aadLen);
WC_HSE_API uint32_t wc_HSE_AEAD_Update_ex(uint8_t muInstance,
                                          int8_t requestedCh, uint8_t streamId,
                                          const uint8_t *pInput,
                                          uint32_t inputLen, uint8_t *pOutput,
                                          void* heap);
WC_HSE_API uint32_t wc_HSE_AEAD_Update(uint8_t streamId, const uint8_t *pInput,
                                       uint32_t inputLen, uint8_t *pOutput);
WC_HSE_API uint32_t wc_HSE_AEAD_Finish_ex(uint8_t muInstance,
                                          int8_t requestedCh, uint8_t streamId,
                                          uint8_t cipherDir,
                                          const uint8_t *pInput,
                                          uint32_t inputLen, uint8_t *pOutput,
                                          uint8_t *pTag, uint32_t tagLen,
                                          void* heap);
WC_HSE_API uint32_t wc_HSE_AEAD_Finish(uint8_t streamId, uint8_t cipherDir,
                                       const uint8_t *pInput, uint32_t inputLen,
                                       uint8_t *pOutput, uint8_t *pTag,
                                       uint32_t tagLen);
#endif /* HAVE_AESGCM */
#ifndef WC_HSE_NO_ALLOC
/* Bounce-buffer (_alloc) AES/GCM/AEAD HAL: allocated via heap hint; on any
 * error pOutput is never written. Same WC_HSE_SRV_RSP_* codes as dispatch. */
WC_HSE_API uint32_t wc_HSE_AES_CBC_Encrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                                    uint8_t muInstance,
                                                    int8_t requestedCh,
                                                    const uint8_t *pIV,
                                                    const uint8_t *pInput,
                                                    uint32_t inputLen,
                                                    uint8_t *pOutput,
                                                    uint32_t *pOutputLen,
                                                    void* heap);
WC_HSE_API uint32_t wc_HSE_AES_CBC_Encrypt_alloc(wc_HSE_Context_t* hseCtx,
                                                 const uint8_t *pIV,
                                                 const uint8_t *pInput,
                                                 uint32_t inputLen,
                                                 uint8_t *pOutput,
                                                 uint32_t *pOutputLen);
WC_HSE_API uint32_t wc_HSE_AES_CBC_Decrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                                    uint8_t muInstance,
                                                    int8_t requestedCh,
                                                    const uint8_t *pIV,
                                                    const uint8_t *pInput,
                                                    uint32_t inputLen,
                                                    uint8_t *pOutput,
                                                    uint32_t *pOutputLen,
                                                    void* heap);
WC_HSE_API uint32_t wc_HSE_AES_CBC_Decrypt_alloc(wc_HSE_Context_t* hseCtx,
                                                 const uint8_t *pIV,
                                                 const uint8_t *pInput,
                                                 uint32_t inputLen,
                                                 uint8_t *pOutput,
                                                 uint32_t *pOutputLen);
#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
WC_HSE_API uint32_t wc_HSE_AES_ECB_alloc_ex(wc_HSE_Context_t* hseCtx,
                                            uint8_t muInstance,
                                            int8_t requestedCh,
                                            uint8_t cipherDir,
                                            const uint8_t *pInput,
                                            uint32_t inputLen, uint8_t *pOutput,
                                            uint32_t *pOutputLen, void* heap);
WC_HSE_API uint32_t wc_HSE_AES_ECB_alloc(wc_HSE_Context_t* hseCtx,
                                         uint8_t cipherDir,
                                         const uint8_t *pInput,
                                         uint32_t inputLen, uint8_t *pOutput,
                                         uint32_t *pOutputLen);
#endif
#ifdef HAVE_AESGCM
WC_HSE_API uint32_t wc_HSE_AES_GCM_Encrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                                    uint8_t muInstance,
                                                    int8_t requestedCh,
                                                    const uint8_t *pIV,
                                                    uint32_t ivLen,
                                                    const uint8_t *pAAD,
                                                    uint32_t aadLen,
                                                    const uint8_t *pInput,
                                                    uint32_t inputLen,
                                                    uint8_t *pOutput,
                                                    uint8_t *pTag,
                                                    uint32_t tagLen,
                                                    void* heap);
WC_HSE_API uint32_t wc_HSE_AES_GCM_Encrypt_alloc(wc_HSE_Context_t* hseCtx,
                                                 const uint8_t *pIV,
                                                 uint32_t ivLen,
                                                 const uint8_t *pAAD,
                                                 uint32_t aadLen,
                                                 const uint8_t *pInput,
                                                 uint32_t inputLen,
                                                 uint8_t *pOutput,
                                                 uint8_t *pTag,
                                                 uint32_t tagLen);
WC_HSE_API uint32_t wc_HSE_AES_GCM_Decrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                                    uint8_t muInstance,
                                                    int8_t requestedCh,
                                                    const uint8_t *pIV,
                                                    uint32_t ivLen,
                                                    const uint8_t *pAAD,
                                                    uint32_t aadLen,
                                                    const uint8_t *pInput,
                                                    uint32_t inputLen,
                                                    uint8_t *pOutput,
                                                    const uint8_t *pTag,
                                                    uint32_t tagLen,
                                                    void* heap);
WC_HSE_API uint32_t wc_HSE_AES_GCM_Decrypt_alloc(wc_HSE_Context_t* hseCtx,
                                                 const uint8_t *pIV,
                                                 uint32_t ivLen,
                                                 const uint8_t *pAAD,
                                                 uint32_t aadLen,
                                                 const uint8_t *pInput,
                                                 uint32_t inputLen,
                                                 uint8_t *pOutput,
                                                 const uint8_t *pTag,
                                                 uint32_t tagLen);
WC_HSE_API uint32_t wc_HSE_AEAD_Start_alloc_ex(wc_HSE_Context_t* hseCtx,
                                               uint8_t muInstance,
                                               int8_t requestedCh,
                                               uint8_t streamId,
                                               uint8_t cipherDir,
                                               const uint8_t *pIV,
                                               uint32_t ivLen,
                                               const uint8_t *pAAD,
                                               uint32_t aadLen, void* heap);
WC_HSE_API uint32_t wc_HSE_AEAD_Start_alloc(wc_HSE_Context_t* hseCtx,
                                            uint8_t streamId, uint8_t cipherDir,
                                            const uint8_t *pIV, uint32_t ivLen,
                                            const uint8_t *pAAD,
                                            uint32_t aadLen);
WC_HSE_API uint32_t wc_HSE_AEAD_Update_alloc_ex(uint8_t muInstance,
                                                int8_t requestedCh,
                                                uint8_t streamId,
                                                const uint8_t *pInput,
                                                uint32_t inputLen,
                                                uint8_t *pOutput, void* heap);
WC_HSE_API uint32_t wc_HSE_AEAD_Update_alloc(uint8_t streamId,
                                             const uint8_t *pInput,
                                             uint32_t inputLen,
                                             uint8_t *pOutput);
WC_HSE_API uint32_t wc_HSE_AEAD_Finish_alloc_ex(uint8_t muInstance,
                                                int8_t requestedCh,
                                                uint8_t streamId,
                                                uint8_t cipherDir,
                                                const uint8_t *pInput,
                                                uint32_t inputLen,
                                                uint8_t *pOutput,
                                                uint8_t *pTag, uint32_t tagLen,
                                                void* heap);
WC_HSE_API uint32_t wc_HSE_AEAD_Finish_alloc(uint8_t streamId,
                                             uint8_t cipherDir,
                                             const uint8_t *pInput,
                                             uint32_t inputLen,
                                             uint8_t *pOutput, uint8_t *pTag,
                                             uint32_t tagLen);
#endif /* HAVE_AESGCM */
#endif /* !WC_HSE_NO_ALLOC */
#ifdef WC_HSE_ZERO_COPY_ENABLED
/* Zero-copy (_native) AES/GCM/AEAD HAL: read-only inputs (pInput, pIV, pAAD,
 * decrypt pTag) must lie in [WC_HSE_DMA_REACHABLE_BASE, _END); writable pOutput
 * (and uncached encrypt pTag) must pass wc_HSE_CanDma() (32B cache-line aligned
 * under WC_HSE_STRICT_CACHE_ALIGN; cached encrypt pTag uses a bounce buffer).
 * Non-timeout errors wipe pOutput and generated pTag; timed-out caller buffers
 * stay HSE-owned and are tracked by wc_HSE_IsPtrQuarantined() until reclaim. */
WC_HSE_API uint32_t wc_HSE_AES_CBC_Encrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                                     uint8_t muInstance,
                                                     int8_t requestedCh,
                                                     const uint8_t *pIV,
                                                     const uint8_t *pInput,
                                                     uint32_t inputLen,
                                                     uint8_t *pOutput,
                                                     uint32_t *pOutputLen,
                                                     void* heap);
WC_HSE_API uint32_t wc_HSE_AES_CBC_Encrypt_native(wc_HSE_Context_t* hseCtx,
                                                  const uint8_t *pIV,
                                                  const uint8_t *pInput,
                                                  uint32_t inputLen,
                                                  uint8_t *pOutput,
                                                  uint32_t *pOutputLen);
WC_HSE_API uint32_t wc_HSE_AES_CBC_Decrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                                     uint8_t muInstance,
                                                     int8_t requestedCh,
                                                     const uint8_t *pIV,
                                                     const uint8_t *pInput,
                                                     uint32_t inputLen,
                                                     uint8_t *pOutput,
                                                     uint32_t *pOutputLen,
                                                     void* heap);
WC_HSE_API uint32_t wc_HSE_AES_CBC_Decrypt_native(wc_HSE_Context_t* hseCtx,
                                                  const uint8_t *pIV,
                                                  const uint8_t *pInput,
                                                  uint32_t inputLen,
                                                  uint8_t *pOutput,
                                                  uint32_t *pOutputLen);
#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
WC_HSE_API uint32_t wc_HSE_AES_ECB_native_ex(wc_HSE_Context_t* hseCtx,
                                             uint8_t muInstance,
                                             int8_t requestedCh,
                                             uint8_t cipherDir,
                                             const uint8_t *pInput,
                                             uint32_t inputLen,
                                             uint8_t *pOutput,
                                             uint32_t *pOutputLen, void* heap);
WC_HSE_API uint32_t wc_HSE_AES_ECB_native(wc_HSE_Context_t* hseCtx,
                                          uint8_t cipherDir,
                                          const uint8_t *pInput,
                                          uint32_t inputLen, uint8_t *pOutput,
                                          uint32_t *pOutputLen);
#endif
#ifdef HAVE_AESGCM
WC_HSE_API uint32_t wc_HSE_AES_GCM_Encrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                                     uint8_t muInstance,
                                                     int8_t requestedCh,
                                                     const uint8_t *pIV,
                                                     uint32_t ivLen,
                                                     const uint8_t *pAAD,
                                                     uint32_t aadLen,
                                                     const uint8_t *pInput,
                                                     uint32_t inputLen,
                                                     uint8_t *pOutput,
                                                     uint8_t *pTag,
                                                     uint32_t tagLen,
                                                     void* heap);
WC_HSE_API uint32_t wc_HSE_AES_GCM_Encrypt_native(wc_HSE_Context_t* hseCtx,
                                                  const uint8_t *pIV,
                                                  uint32_t ivLen,
                                                  const uint8_t *pAAD,
                                                  uint32_t aadLen,
                                                  const uint8_t *pInput,
                                                  uint32_t inputLen,
                                                  uint8_t *pOutput,
                                                  uint8_t *pTag,
                                                  uint32_t tagLen);
WC_HSE_API uint32_t wc_HSE_AES_GCM_Decrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                                     uint8_t muInstance,
                                                     int8_t requestedCh,
                                                     const uint8_t *pIV,
                                                     uint32_t ivLen,
                                                     const uint8_t *pAAD,
                                                     uint32_t aadLen,
                                                     const uint8_t *pInput,
                                                     uint32_t inputLen,
                                                     uint8_t *pOutput,
                                                     const uint8_t *pTag,
                                                     uint32_t tagLen,
                                                     void* heap);
WC_HSE_API uint32_t wc_HSE_AES_GCM_Decrypt_native(wc_HSE_Context_t* hseCtx,
                                                  const uint8_t *pIV,
                                                  uint32_t ivLen,
                                                  const uint8_t *pAAD,
                                                  uint32_t aadLen,
                                                  const uint8_t *pInput,
                                                  uint32_t inputLen,
                                                  uint8_t *pOutput,
                                                  const uint8_t *pTag,
                                                  uint32_t tagLen);
WC_HSE_API uint32_t wc_HSE_AEAD_Start_native_ex(wc_HSE_Context_t* hseCtx,
                                                uint8_t muInstance,
                                                int8_t requestedCh,
                                                uint8_t streamId,
                                                uint8_t cipherDir,
                                                const uint8_t *pIV,
                                                uint32_t ivLen,
                                                const uint8_t *pAAD,
                                                uint32_t aadLen, void* heap);
WC_HSE_API uint32_t wc_HSE_AEAD_Start_native(wc_HSE_Context_t* hseCtx,
                                             uint8_t streamId,
                                             uint8_t cipherDir,
                                             const uint8_t *pIV, uint32_t ivLen,
                                             const uint8_t *pAAD,
                                             uint32_t aadLen);
WC_HSE_API uint32_t wc_HSE_AEAD_Update_native_ex(uint8_t muInstance,
                                                 int8_t requestedCh,
                                                 uint8_t streamId,
                                                 const uint8_t *pInput,
                                                 uint32_t inputLen,
                                                 uint8_t *pOutput, void* heap);
WC_HSE_API uint32_t wc_HSE_AEAD_Update_native(uint8_t streamId,
                                              const uint8_t *pInput,
                                              uint32_t inputLen,
                                              uint8_t *pOutput);
WC_HSE_API uint32_t wc_HSE_AEAD_Finish_native_ex(uint8_t muInstance,
                                                 int8_t requestedCh,
                                                 uint8_t streamId,
                                                 uint8_t cipherDir,
                                                 const uint8_t *pInput,
                                                 uint32_t inputLen,
                                                 uint8_t *pOutput,
                                                 uint8_t *pTag, uint32_t tagLen,
                                                 void* heap);
WC_HSE_API uint32_t wc_HSE_AEAD_Finish_native(uint8_t streamId,
                                              uint8_t cipherDir,
                                              const uint8_t *pInput,
                                              uint32_t inputLen,
                                              uint8_t *pOutput, uint8_t *pTag,
                                              uint32_t tagLen);
#endif /* HAVE_AESGCM */
#endif /* WC_HSE_ZERO_COPY_ENABLED */
#endif /* WOLFSSL_S32K3_AES && (BUILDING_WOLFSSL || WC_HSE_PUBLIC) */

/* =============================================================================
 *  CMAC (Cipher-based Message Authentication Code) HAL
 * ===========================================================================*/
#if defined(WOLFSSL_S32K3_CMAC) && \
    (defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC))
/* CMAC HAL (generate-only; keyLen reserved/ignored, derived from HSE slot).
 * Start performs no buffer DMA, so _alloc/_native Start variants are API-
 * symmetry aliases for wc_HSE_Cmac_Start[_ex].
 * streamId MUST come from wc_HSE_AcquireStream() (< WC_HSE_STREAMS_PER_MU,
 * shared with SHA-256). Returns OK, INVALID_PARAM, TIMEOUT, HSE rsp, or
 * wrapper GENERAL_ERROR / (uint32_t)acqRet. */
WC_HSE_API uint32_t wc_HSE_Cmac_Start_ex(wc_HSE_Context_t* hseCtx,
                                         uint8_t muInstance, int8_t requestedCh,
                                         uint8_t streamId, uint32_t keyLen,
                                         void* heap);
WC_HSE_API uint32_t wc_HSE_Cmac_Start(wc_HSE_Context_t* hseCtx,
                                      uint8_t streamId, uint32_t keyLen);
/* Update: inputLen > 0 multiple of 16 (<= WC_HSE_CMAC_INPUT_MAX_SIZE).
 * Update_Ex absorbs pPrefix then pInput (sum > 0 mult of 16 <= MAX; NULL ok if
 * len==0). SGT stages pPrefix internally; on TIMEOUT keep pInput alive. */
WC_HSE_API uint32_t wc_HSE_Cmac_Update_ex(uint8_t muInstance,
                                          int8_t requestedCh, uint8_t streamId,
                                          const uint8_t *pInput,
                                          uint32_t inputLen, void* heap);
WC_HSE_API uint32_t wc_HSE_Cmac_Update(uint8_t streamId, const uint8_t *pInput,
                                       uint32_t inputLen);
WC_HSE_API uint32_t wc_HSE_Cmac_Update_Ex_ex(uint8_t muInstance,
                                             int8_t requestedCh,
                                             uint8_t streamId,
                                             const uint8_t *pPrefix,
                                             uint32_t prefixLen,
                                             const uint8_t *pInput,
                                             uint32_t inputLen, void* heap);
WC_HSE_API uint32_t wc_HSE_Cmac_Update_Ex(uint8_t streamId,
                                          const uint8_t *pPrefix,
                                          uint32_t prefixLen,
                                          const uint8_t *pInput,
                                          uint32_t inputLen);
/* Finish (inputLen>0) & OnePass (inputLen>=0; keyLen reserved): pTagLen in/out
 * (8..16; NULL=16 on _alloc/dispatch). On TIMEOUT, _alloc parks bounce bufs;
 * _native bounces tag/tagLen if cache mgmt is active (pInput is zero-copy),
 * or uses caller pTag/pTagLen uncached; keep ZC bufs alive until reclaim. */
WC_HSE_API uint32_t wc_HSE_Cmac_Finish_ex(uint8_t muInstance,
                                          int8_t requestedCh, uint8_t streamId,
                                          const uint8_t *pInput,
                                          uint32_t inputLen, uint8_t *pTag,
                                          uint32_t *pTagLen, void* heap);
WC_HSE_API uint32_t wc_HSE_Cmac_Finish(uint8_t streamId, const uint8_t *pInput,
                                       uint32_t inputLen, uint8_t *pTag,
                                       uint32_t *pTagLen);
WC_HSE_API uint32_t wc_HSE_Cmac_OnePass_ex(wc_HSE_Context_t* hseCtx,
                                           uint8_t muInstance,
                                           int8_t requestedCh,
                                           const uint8_t *pInput,
                                           uint32_t inputLen, uint8_t *pTag,
                                           uint32_t *pTagLen, uint32_t keyLen,
                                           void* heap);
WC_HSE_API uint32_t wc_HSE_Cmac_OnePass(wc_HSE_Context_t* hseCtx,
                                        const uint8_t *pInput,
                                        uint32_t inputLen, uint8_t *pTag,
                                        uint32_t *pTagLen, uint32_t keyLen);
#ifdef HSE_SPT_FAST_CMAC
/* Fast CMAC (keyLen reserved): inputLen <= WC_HSE_FAST_CMAC_MAX_SIZE, pTagLen
 * in/out ([WC_CMAC_TAG_MIN_SZ, 16]; NULL=16; <4 needs lowered HSE NVM attr).
 * Same return & timeout ownership rules as Finish. */
WC_HSE_API uint32_t wc_HSE_FastCmac_ex(wc_HSE_Context_t* hseCtx,
                                       uint8_t muInstance, int8_t requestedCh,
                                       const uint8_t *pInput, uint32_t inputLen,
                                       uint8_t *pTag, uint32_t *pTagLen,
                                       uint32_t keyLen, void* heap);
WC_HSE_API uint32_t wc_HSE_FastCmac(wc_HSE_Context_t* hseCtx,
                                    const uint8_t *pInput, uint32_t inputLen,
                                    uint8_t *pTag, uint32_t *pTagLen,
                                    uint32_t keyLen);
#endif /* HSE_SPT_FAST_CMAC */
/* Explicit bounce-buffer (_alloc) CMAC HAL variants (timeout-safe). */
WC_HSE_API uint32_t wc_HSE_Cmac_Start_alloc_ex(wc_HSE_Context_t* hseCtx,
                                               uint8_t muInstance,
                                               int8_t requestedCh,
                                               uint8_t streamId,
                                               uint32_t keyLen, void* heap);
WC_HSE_API uint32_t wc_HSE_Cmac_Start_alloc(wc_HSE_Context_t* hseCtx,
                                            uint8_t streamId, uint32_t keyLen);
WC_HSE_API uint32_t wc_HSE_Cmac_Update_alloc_ex(uint8_t muInstance,
                                                int8_t requestedCh,
                                                uint8_t streamId,
                                                const uint8_t *pInput,
                                                uint32_t inputLen, void* heap);
WC_HSE_API uint32_t wc_HSE_Cmac_Update_alloc(uint8_t streamId,
                                             const uint8_t *pInput,
                                             uint32_t inputLen);
WC_HSE_API uint32_t wc_HSE_Cmac_Finish_alloc_ex(uint8_t muInstance,
                                                int8_t requestedCh,
                                                uint8_t streamId,
                                                const uint8_t *pInput,
                                                uint32_t inputLen,
                                                uint8_t *pTag,
                                                uint32_t *pTagLen, void* heap);
WC_HSE_API uint32_t wc_HSE_Cmac_Finish_alloc(uint8_t streamId,
                                             const uint8_t *pInput,
                                             uint32_t inputLen, uint8_t *pTag,
                                             uint32_t *pTagLen);
WC_HSE_API uint32_t wc_HSE_Cmac_OnePass_alloc_ex(wc_HSE_Context_t* hseCtx,
                                                 uint8_t muInstance,
                                                 int8_t requestedCh,
                                                 const uint8_t *pInput,
                                                 uint32_t inputLen,
                                                 uint8_t *pTag,
                                                 uint32_t *pTagLen,
                                                 uint32_t keyLen, void* heap);
WC_HSE_API uint32_t wc_HSE_Cmac_OnePass_alloc(wc_HSE_Context_t* hseCtx,
                                              const uint8_t *pInput,
                                              uint32_t inputLen, uint8_t *pTag,
                                              uint32_t *pTagLen,
                                              uint32_t keyLen);
#ifdef HSE_SPT_FAST_CMAC
WC_HSE_API uint32_t wc_HSE_FastCmac_alloc_ex(wc_HSE_Context_t* hseCtx,
                                             uint8_t muInstance,
                                             int8_t requestedCh,
                                             const uint8_t *pInput,
                                             uint32_t inputLen, uint8_t *pTag,
                                             uint32_t *pTagLen, uint32_t keyLen,
                                             void* heap);
WC_HSE_API uint32_t wc_HSE_FastCmac_alloc(wc_HSE_Context_t* hseCtx,
                                          const uint8_t *pInput,
                                          uint32_t inputLen, uint8_t *pTag,
                                          uint32_t *pTagLen, uint32_t keyLen);
#endif /* HSE_SPT_FAST_CMAC */
#ifdef WC_HSE_ZERO_COPY_ENABLED
/* Explicit zero-copy (_native): DMA-reachable pInput (and pTag/pTagLen
 * under WC_HSE_DISABLE_CACHE_MANAGEMENT; cached builds bounce only tag/tagLen).
 * Finish/OnePass require non-NULL pTagLen (FastCmac accepts NULL). Keep ZC
 * caller bufs alive until wc_HSE_ReclaimAbandoned() == 0 on timeout. */
WC_HSE_API uint32_t wc_HSE_Cmac_Start_native_ex(wc_HSE_Context_t* hseCtx,
                                                uint8_t muInstance,
                                                int8_t requestedCh,
                                                uint8_t streamId,
                                                uint32_t keyLen, void* heap);
WC_HSE_API uint32_t wc_HSE_Cmac_Start_native(wc_HSE_Context_t* hseCtx,
                                             uint8_t streamId, uint32_t keyLen);
WC_HSE_API uint32_t wc_HSE_Cmac_Update_native_ex(uint8_t muInstance,
                                                 int8_t requestedCh,
                                                 uint8_t streamId,
                                                 const uint8_t *pInput,
                                                 uint32_t inputLen, void* heap);
WC_HSE_API uint32_t wc_HSE_Cmac_Update_native(uint8_t streamId,
                                              const uint8_t *pInput,
                                              uint32_t inputLen);
WC_HSE_API uint32_t wc_HSE_Cmac_Finish_native_ex(uint8_t muInstance,
                                                 int8_t requestedCh,
                                                 uint8_t streamId,
                                                 const uint8_t *pInput,
                                                 uint32_t inputLen,
                                                 uint8_t *pTag,
                                                 uint32_t *pTagLen, void* heap);
WC_HSE_API uint32_t wc_HSE_Cmac_Finish_native(uint8_t streamId,
                                              const uint8_t *pInput,
                                              uint32_t inputLen, uint8_t *pTag,
                                              uint32_t *pTagLen);
WC_HSE_API uint32_t wc_HSE_Cmac_OnePass_native_ex(wc_HSE_Context_t* hseCtx,
                                                  uint8_t muInstance,
                                                  int8_t requestedCh,
                                                  const uint8_t *pInput,
                                                  uint32_t inputLen,
                                                  uint8_t *pTag,
                                                  uint32_t *pTagLen,
                                                  uint32_t keyLen, void* heap);
WC_HSE_API uint32_t wc_HSE_Cmac_OnePass_native(wc_HSE_Context_t* hseCtx,
                                               const uint8_t *pInput,
                                               uint32_t inputLen, uint8_t *pTag,
                                               uint32_t *pTagLen,
                                               uint32_t keyLen);
#ifdef HSE_SPT_FAST_CMAC
WC_HSE_API uint32_t wc_HSE_FastCmac_native_ex(wc_HSE_Context_t* hseCtx,
                                              uint8_t muInstance,
                                              int8_t requestedCh,
                                              const uint8_t *pInput,
                                              uint32_t inputLen, uint8_t *pTag,
                                              uint32_t *pTagLen,
                                              uint32_t keyLen, void* heap);
WC_HSE_API uint32_t wc_HSE_FastCmac_native(wc_HSE_Context_t* hseCtx,
                                           const uint8_t *pInput,
                                           uint32_t inputLen, uint8_t *pTag,
                                           uint32_t *pTagLen, uint32_t keyLen);
#endif /* HSE_SPT_FAST_CMAC */
#endif /* WC_HSE_ZERO_COPY_ENABLED */
#endif /* WOLFSSL_S32K3_CMAC && (BUILDING_WOLFSSL || WC_HSE_PUBLIC) */

/* =============================================================================
 *  ASYMMETRIC - ECC / ECDSA / ECDH HAL
 * ===========================================================================*/
#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC) && \
    (defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC))
/* Import NIST P-256 or P-521 ECC public key or keypair into hseCtx's slot
 * without host-side on-curve validation (CryptoCB SetKey validates public keys
 * with wc_ecc_check_key()). LoadEccKeyPair derives key->pubkey in SW when
 * key->pubkey is zero and clears key->ku under WOLFSSL_ECC_BLIND_K. _ex takes
 * caller-owned (muInstance, requestedCh); wrappers acquire on
 * WC_HSE_MU_DEFAULT and return GENERAL_ERROR if uninitialized or
 * (uint32_t)acqRet on acquire failure.
 * Returns OK, INVALID_PARAM, NOT_SUPPORTED, TIMEOUT, or HSE srv response. */
WC_HSE_API uint32_t wc_HSE_LoadEccPublicKey_ex(wc_HSE_Context_t* hseCtx,
                                               uint8_t muInstance,
                                               int8_t requestedCh,
                                               ecc_key* key, uint16_t keyFlags,
                                               void* heap);
WC_HSE_API uint32_t wc_HSE_LoadEccPublicKey(wc_HSE_Context_t* hseCtx,
                                            ecc_key* key, uint16_t keyFlags);
WC_HSE_API uint32_t wc_HSE_LoadEccKeyPair_ex(wc_HSE_Context_t* hseCtx,
                                             uint8_t muInstance,
                                             int8_t requestedCh, ecc_key* key,
                                             uint16_t keyFlags, void* heap);
WC_HSE_API uint32_t wc_HSE_LoadEccKeyPair(wc_HSE_Context_t* hseCtx,
                                          ecc_key* key, uint16_t keyFlags);
/* One-pass ECDSA sign/verify on pre-hashed digest (hashLen in {20,28,32,48,64}
 * unconditionally; returns (uint32_t)CRYPTOCB_UNAVAILABLE for other lengths).
 * Key material and curve come from hseCtx's HSE slot via GET_KEY_INFO (both
 * bit length and eccCurveId must match NIST P-256 or P-521); key is required
 * non-NULL and, when key->dp != NULL, key->dp->size must match the slot's
 * coordinate byte size. sig is canonical DER unless NO_ASN (raw R||S).
 * EccSign treats *sigLen as buffer capacity on input and actual encoded length
 * on output, returning (uint32_t)BUFFER_E if too small (under NO_ASN *sigLen
 * is updated to required 2*keyByteSize; under DER *sigLen is left unchanged,
 * size with wc_ecc_sig_size_calc()). EccVerify always sets *result=0 on entry
 * (when non-NULL) and returns OK with *result=1 on valid signature or OK with
 * *result=0 on invalid signature (callers must check both rsp == OK and
 * *result == 1). Returns OK, INVALID_PARAM (NULL/size/GET_KEY_INFO/non-
 * canonical DER), NOT_SUPPORTED, (uint32_t)BUFFER_E,
 * (uint32_t)CRYPTOCB_UNAVAILABLE, TIMEOUT, or HSE srv rsp; wrappers acquire
 * on WC_HSE_MU_DEFAULT and return GENERAL_ERROR if uninitialized or
 * (uint32_t)acqRet on acquire failure. */
WC_HSE_API uint32_t wc_HSE_EccVerify_ex(wc_HSE_Context_t* hseCtx,
                                        uint8_t muInstance, int8_t requestedCh,
                                        ecc_key* key, const uint8_t *sig,
                                        uint32_t sigLen, const uint8_t *hash,
                                        uint32_t hashLen, int *result,
                                        void* heap);
WC_HSE_API uint32_t wc_HSE_EccVerify(wc_HSE_Context_t* hseCtx, ecc_key* key,
                                     const uint8_t *sig, uint32_t sigLen,
                                     const uint8_t *hash, uint32_t hashLen,
                                     int *result);
WC_HSE_API uint32_t wc_HSE_EccSign_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      ecc_key* key, const uint8_t *hash,
                                      uint32_t hashLen, uint8_t *sig,
                                      uint32_t *sigLen, void* heap);
WC_HSE_API uint32_t wc_HSE_EccSign(wc_HSE_Context_t* hseCtx, ecc_key* key,
                                   const uint8_t *hash, uint32_t hashLen,
                                   uint8_t *sig, uint32_t *sigLen);
#ifdef WC_RETURN_ECDH_HSE_KEY_HANDLE
/* Compute ECDH shared secret into an HSE RAM shared-secret slot. Caller
 * passes *pSharedSecretLen == sizeof(wc_hseKeyHandle_t) with target RAM
 * wc_hseKeyHandle_t in the first 4 bytes of pSharedSecret; secret stays in
 * HSE. Wrappers acquire on WC_HSE_MU_DEFAULT. Returns OK, INVALID_PARAM,
 * TIMEOUT, HSE srv rsp, or wrapper GENERAL_ERROR / (uint32_t)acqRet. */
WC_HSE_API uint32_t wc_HSE_EccSharedSecret_ex(wc_HSE_Context_t* hseCtxPriv,
                                              uint8_t muInstance,
                                              int8_t requestedCh,
                                              wc_HSE_Context_t* hseCtxPub,
                                              uint8_t *pSharedSecret,
                                              uint32_t *pSharedSecretLen,
                                              void* heap);
WC_HSE_API uint32_t wc_HSE_EccSharedSecret(wc_HSE_Context_t* hseCtxPriv,
                                           wc_HSE_Context_t* hseCtxPub,
                                           uint8_t *pSharedSecret,
                                           uint32_t *pSharedSecretLen);
#endif
/* Generate P-256/P-521 keypair in hseCtx's slot, or export its public key
 * into wolfCrypt ecc_key (sets key->dp, pubkey, and type = ECC_PUBLICKEY).
 * Wrappers acquire on WC_HSE_MU_DEFAULT. Returns OK, INVALID_PARAM,
 * NOT_SUPPORTED, TIMEOUT, HSE srv rsp, or wrapper GENERAL_ERROR /
 * (uint32_t)acqRet. */
WC_HSE_API uint32_t wc_HSE_GenerateEccKeyPair_ex(wc_HSE_Context_t* hseCtx,
                                                 uint8_t muInstance,
                                                 int8_t requestedCh,
                                                 int wolfCurveId,
                                                 uint16_t keyFlags, void* heap);
WC_HSE_API uint32_t wc_HSE_GenerateEccKeyPair(wc_HSE_Context_t* hseCtx,
                                              int wolfCurveId,
                                              uint16_t keyFlags);
WC_HSE_API uint32_t wc_HSE_ExportEccPublicKey_ex(wc_HSE_Context_t* hseCtx,
                                                 uint8_t muInstance,
                                                 int8_t requestedCh,
                                                 ecc_key* key, void* heap);
WC_HSE_API uint32_t wc_HSE_ExportEccPublicKey(wc_HSE_Context_t* hseCtx,
                                              ecc_key* key);
#ifdef WC_HSE_ZERO_COPY_ENABLED
/* Zero-copy native ECC HAL (P-256/P-521): caller buffers must be DMA-reachable
 * and remain HSE-owned after TIMEOUT until reclaimed; LoadEcc*_native does not
 * perform host-side on-curve checks. Under MT with D-cache active
 * (WC_HSE_STRICT_CACHE_ALIGN), BOTH address AND length of every caller buffer
 * must be 32-byte aligned, so P-521 coordinates (66/132B) and 20/28/48B
 * digests return INVALID_PARAM (use non-native bounce HAL or ST/no-cache).
 * ExportEccPublicKey_native treats *pPubKeyLen as capacity in and length out.
 * EccSign_native/EccVerify_native do not query the slot, so curveByteSize must
 * match the slot's coordinate size; Sign requires *pSigRLen & *pSigSLen >=
 * curveByteSize (updated on output; after TIMEOUT BOTH pSigR and pSigS remain
 * HSE-owned until wc_HSE_ReclaimAbandoned() drains the slot -- poll
 * wc_HSE_IsPtrQuarantined(pSigR) and wipe pSigS after reclaim); Verify accepts
 * 1..curveByteSize (buffers must be >= curveByteSize DMA-aligned), sets
 * *result=0 on entry (when non-NULL), and returns OK with *result=1 on match
 * or OK with *result=0 on invalid signature (callers must check both rsp == OK
 * and *result == 1). Wrappers acquire on WC_HSE_MU_DEFAULT.
 * Returns OK, INVALID_PARAM, NOT_SUPPORTED, (uint32_t)CRYPTOCB_UNAVAILABLE,
 * TIMEOUT, HSE srv rsp, or wrapper GENERAL_ERROR / (uint32_t)acqRet. */
WC_HSE_API uint32_t wc_HSE_ExportEccPublicKey_native_ex(
    wc_HSE_Context_t* hseCtx, uint8_t muInstance, int8_t requestedCh,
    uint8_t* pPubKey, uint32_t* pPubKeyLen, void* heap);
WC_HSE_API uint32_t wc_HSE_ExportEccPublicKey_native(wc_HSE_Context_t* hseCtx,
                                                     uint8_t* pPubKey,
                                                     uint32_t* pPubKeyLen);
WC_HSE_API uint32_t wc_HSE_LoadEccPublicKey_native_ex(
    wc_HSE_Context_t* hseCtx, uint8_t muInstance, int8_t requestedCh,
    const uint8_t* pPubKey, uint32_t pubKeyLen, uint16_t keyFlags,
    int wolfCurveId, void* heap);
WC_HSE_API uint32_t wc_HSE_LoadEccPublicKey_native(wc_HSE_Context_t* hseCtx,
                                                   const uint8_t* pPubKey,
                                                   uint32_t pubKeyLen,
                                                   uint16_t keyFlags,
                                                   int wolfCurveId);
WC_HSE_API uint32_t wc_HSE_LoadEccKeyPair_native_ex(
    wc_HSE_Context_t* hseCtx, uint8_t muInstance, int8_t requestedCh,
    const uint8_t* pPubKey, uint32_t pubKeyLen, const uint8_t* pPrivKey,
    uint32_t privKeyLen, uint16_t keyFlags, int wolfCurveId, void* heap);
WC_HSE_API uint32_t wc_HSE_LoadEccKeyPair_native(wc_HSE_Context_t* hseCtx,
                                                 const uint8_t* pPubKey,
                                                 uint32_t pubKeyLen,
                                                 const uint8_t* pPrivKey,
                                                 uint32_t privKeyLen,
                                                 uint16_t keyFlags,
                                                 int wolfCurveId);
WC_HSE_API uint32_t wc_HSE_EccSign_native_ex(wc_HSE_Context_t* hseCtx,
                                             uint8_t muInstance,
                                             int8_t requestedCh,
                                             uint32_t curveByteSize,
                                             const uint8_t *hash,
                                             uint32_t hashLen, uint8_t *pSigR,
                                             uint32_t *pSigRLen, uint8_t *pSigS,
                                             uint32_t *pSigSLen, void* heap);
WC_HSE_API uint32_t wc_HSE_EccSign_native(wc_HSE_Context_t* hseCtx,
                                          uint32_t curveByteSize,
                                          const uint8_t *hash, uint32_t hashLen,
                                          uint8_t *pSigR, uint32_t *pSigRLen,
                                          uint8_t *pSigS, uint32_t *pSigSLen);
WC_HSE_API uint32_t wc_HSE_EccVerify_native_ex(wc_HSE_Context_t* hseCtx,
                                               uint8_t muInstance,
                                               int8_t requestedCh,
                                               uint32_t curveByteSize,
                                               const uint8_t *hash,
                                               uint32_t hashLen,
                                               const uint8_t *pSigR,
                                               uint32_t *pSigRLen,
                                               const uint8_t *pSigS,
                                               uint32_t *pSigSLen, int *result,
                                               void* heap);
WC_HSE_API uint32_t wc_HSE_EccVerify_native(wc_HSE_Context_t* hseCtx,
                                            uint32_t curveByteSize,
                                            const uint8_t *hash,
                                            uint32_t hashLen,
                                            const uint8_t *pSigR,
                                            uint32_t *pSigRLen,
                                            const uint8_t *pSigS,
                                            uint32_t *pSigSLen, int *result);
#endif /* WC_HSE_ZERO_COPY_ENABLED */
#endif /* HAVE_ECC && WOLFSSL_S32K3_ECC && (BUILDING_WOLFSSL || WC_HSE_PUB) */

/* =============================================================================
 *  ASYMMETRIC - RSA HAL
 * ===========================================================================*/
#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA) && \
    (defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC))
/* Import RSA key pair (n/e/d; d <= n) or public key (n/e) into hseCtx's slot
 * (stages DMA buffers before pre-erasing existing slot; n <= RSA_MAX_SIZE/8,
 * e <= 16B). Generate an RSA key pair in HSE (RSA_MIN_SIZE <= keyBitLen <=
 * RSA_MAX_SIZE, odd e >= 3; pre-erases slot after staging; does not return n,
 * so callers needing n via HAL must pass EXPORTABLE and call
 * wc_HSE_ExportRsaPublicKey*; CryptoCB wc_MakeRsaKey captures n via pModulus
 * without requiring EXPORTABLE). Export writes n/e into wolfCrypt RsaKey
 * (requires EXPORTABLE flag; rejects non-RSA keyType with INVALID_PARAM;
 * always sets key->type = RSA_PUBLIC; private components never leave HSE;
 * returns GENERAL_ERROR if HSE reports n/e length 0 or > RSA_MAX_SIZE/8 or
 * > 16B, or INVALID_PARAM with key->n/key->e cleared if mp import fails).
 * Wrappers acquire on WC_HSE_MU_DEFAULT. Returns OK, INVALID_PARAM, TIMEOUT,
 * HSE srv rsp, or wrapper GENERAL_ERROR / (uint32_t)acqRet. */
#ifndef WOLFSSL_RSA_PUBLIC_ONLY
WC_HSE_API uint32_t wc_HSE_ImportRsaPrivateKey_ex(wc_HSE_Context_t* hseCtx,
                                                  uint8_t muInstance,
                                                  int8_t requestedCh,
                                                  RsaKey* key,
                                                  uint16_t keyFlags,
                                                  void* heap);
WC_HSE_API uint32_t wc_HSE_ImportRsaPrivateKey(wc_HSE_Context_t* hseCtx,
                                               RsaKey* key, uint16_t keyFlags);
#endif
WC_HSE_API uint32_t wc_HSE_ImportRsaPublicKey_ex(wc_HSE_Context_t* hseCtx,
                                                 uint8_t muInstance,
                                                 int8_t requestedCh,
                                                 RsaKey* key, uint16_t keyFlags,
                                                 void* heap);
WC_HSE_API uint32_t wc_HSE_ImportRsaPublicKey(wc_HSE_Context_t* hseCtx,
                                              RsaKey* key, uint16_t keyFlags);
WC_HSE_API uint32_t wc_HSE_GenerateRsaKeyPair_ex(wc_HSE_Context_t* hseCtx,
                                                 uint8_t muInstance,
                                                 int8_t requestedCh,
                                                 uint32_t keyBitLen, long e,
                                                 uint16_t keyFlags, void* heap);
WC_HSE_API uint32_t wc_HSE_GenerateRsaKeyPair(wc_HSE_Context_t* hseCtx,
                                              uint32_t keyBitLen, long e,
                                              uint16_t keyFlags);
WC_HSE_API uint32_t wc_HSE_ExportRsaPublicKey_ex(wc_HSE_Context_t* hseCtx,
                                                 uint8_t muInstance,
                                                 int8_t requestedCh,
                                                 RsaKey* key, void* heap);
WC_HSE_API uint32_t wc_HSE_ExportRsaPublicKey(wc_HSE_Context_t* hseCtx,
                                              RsaKey* key);

/* RSASSA-PKCS1-v1.5 pre-hashed sign (bInputIsHashed=1; requires SIGN flag).
 * hashAlgo must be WC_HSE_HASH_ALGO_SHA_1/SHA2_224/SHA2_256/SHA2_384/SHA2_512
 * matching hashLen (validated locally before sending to HSE; mismatches
 * return INVALID_PARAM). *pSignatureLen is capacity in and signature length
 * out. Under WC_HSE_ZERO_COPY_ENABLED dispatchers use _native when both
 * buffers pass wc_HSE_CanDma(); in MT+D-cache builds
 * (WC_HSE_STRICT_CACHE_ALIGN), every _native caller buffer must have
 * 32-byte-aligned address AND length (so 20/28/48-byte digests return
 * INVALID_PARAM on _native; dispatchers fall back to _alloc). Whenever
 * _native runs (directly or via wc_HSE_RsaSign* on DMA-reachable buffers),
 * caller buffers remain HSE-owned after TIMEOUT until
 * wc_HSE_ReclaimAbandoned() / channel reclaim runs (never free or reuse
 * them early). Wrappers acquire on WC_HSE_MU_DEFAULT. Returns OK,
 * HSE srv rsp, or wrapper GENERAL_ERROR / (uint32_t)acqRet. */
WC_HSE_API uint32_t wc_HSE_RsaSign_ex(wc_HSE_Context_t* hseCtx,
                                      uint8_t muInstance, int8_t requestedCh,
                                      const uint8_t *pHash, uint32_t hashLen,
                                      uint8_t hashAlgo, uint8_t *pSignature,
                                      uint32_t *pSignatureLen, void* heap);
WC_HSE_API uint32_t wc_HSE_RsaSign(wc_HSE_Context_t* hseCtx,
                                   const uint8_t *pHash, uint32_t hashLen,
                                   uint8_t hashAlgo, uint8_t *pSignature,
                                   uint32_t *pSignatureLen);
WC_HSE_API uint32_t wc_HSE_RsaSign_alloc_ex(wc_HSE_Context_t* hseCtx,
                                            uint8_t muInstance,
                                            int8_t requestedCh,
                                            const uint8_t *pHash,
                                            uint32_t hashLen, uint8_t hashAlgo,
                                            uint8_t *pSignature,
                                            uint32_t *pSignatureLen,
                                            void* heap);
WC_HSE_API uint32_t wc_HSE_RsaSign_alloc(wc_HSE_Context_t* hseCtx,
                                         const uint8_t *pHash, uint32_t hashLen,
                                         uint8_t hashAlgo, uint8_t *pSignature,
                                         uint32_t *pSignatureLen);
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_RsaSign_native_ex(wc_HSE_Context_t* hseCtx,
                                             uint8_t muInstance,
                                             int8_t requestedCh,
                                             const uint8_t *pHash,
                                             uint32_t hashLen, uint8_t hashAlgo,
                                             uint8_t *pSignature,
                                             uint32_t *pSignatureLen,
                                             void* heap);
WC_HSE_API uint32_t wc_HSE_RsaSign_native(wc_HSE_Context_t* hseCtx,
                                          const uint8_t *pHash,
                                          uint32_t hashLen, uint8_t hashAlgo,
                                          uint8_t *pSignature,
                                          uint32_t *pSignatureLen);
#endif

/* RSASSA-PKCS1-v1.5 pre-hashed verify (bInputIsHashed=1; requires VERIFY
 * flag). hashAlgo must be WC_HSE_HASH_ALGO_SHA_1/SHA2_224/SHA2_256/SHA2_384/
 * SHA2_512 matching hashLen (validated locally before sending to HSE). Sets
 * *pResult = 0 on entry (when non-NULL); returns OK with *pResult = 1 on valid
 * signature or OK with *pResult = 0 on invalid signature (callers must check
 * both rsp == OK and *pResult == 1). Same zero-copy / strict-32B _native /
 * TIMEOUT / WC_HSE_MU_DEFAULT wrapper rules as wc_HSE_RsaSign*. */
WC_HSE_API uint32_t wc_HSE_RsaVerify_ex(wc_HSE_Context_t* hseCtx,
                                        uint8_t muInstance, int8_t requestedCh,
                                        const uint8_t *pSignature,
                                        uint32_t signatureLen,
                                        const uint8_t *pHash, uint32_t hashLen,
                                        uint8_t hashAlgo, int *pResult,
                                        void* heap);
WC_HSE_API uint32_t wc_HSE_RsaVerify(wc_HSE_Context_t* hseCtx,
                                     const uint8_t *pSignature,
                                     uint32_t signatureLen,
                                     const uint8_t *pHash, uint32_t hashLen,
                                     uint8_t hashAlgo, int *pResult);
WC_HSE_API uint32_t wc_HSE_RsaVerify_alloc_ex(wc_HSE_Context_t* hseCtx,
                                              uint8_t muInstance,
                                              int8_t requestedCh,
                                              const uint8_t *pSignature,
                                              uint32_t signatureLen,
                                              const uint8_t *pHash,
                                              uint32_t hashLen,
                                              uint8_t hashAlgo, int *pResult,
                                              void* heap);
WC_HSE_API uint32_t wc_HSE_RsaVerify_alloc(wc_HSE_Context_t* hseCtx,
                                           const uint8_t *pSignature,
                                           uint32_t signatureLen,
                                           const uint8_t *pHash,
                                           uint32_t hashLen, uint8_t hashAlgo,
                                           int *pResult);
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_RsaVerify_native_ex(wc_HSE_Context_t* hseCtx,
                                               uint8_t muInstance,
                                               int8_t requestedCh,
                                               const uint8_t *pSignature,
                                               uint32_t signatureLen,
                                               const uint8_t *pHash,
                                               uint32_t hashLen,
                                               uint8_t hashAlgo, int *pResult,
                                               void* heap);
WC_HSE_API uint32_t wc_HSE_RsaVerify_native(wc_HSE_Context_t* hseCtx,
                                            const uint8_t *pSignature,
                                            uint32_t signatureLen,
                                            const uint8_t *pHash,
                                            uint32_t hashLen, uint8_t hashAlgo,
                                            int *pResult);
#endif

/* Raw RSA NO_PADDING modular exponentiation: RsaPublicDecrypt* runs HSE
 * RSA_CIPHER ENCRYPT (m^e mod n; requires ENCRYPT key flag and non-NULL
 * pResult, which is cleared to 0 on entry and set to 1 when raw exponentiation
 * produces accepted output -- does NOT verify padding or signatures; full
 * signature verification requires wc_HSE_RsaVerify* or wolfCrypt verify), and
 * RsaPrivateEncrypt* runs HSE RSA_CIPHER DECRYPT (c^d mod n; requires DECRYPT
 * key flag). *pOutLen is capacity in and byte length out. RsaPrivateEncrypt_ex
 * and CryptoCB RSA_PUBLIC_DECRYPT always use the quarantined _alloc bounce
 * buffer so a late HSE completion after TIMEOUT cannot write into freed caller
 * memory or wolfCrypt's key->data. Direct wc_HSE_RsaPublicDecrypt* dispatches
 * to _native when caller buffers pass wc_HSE_CanDma() under
 * WC_HSE_ZERO_COPY_ENABLED; on TIMEOUT those caller-owned DMA buffers stay
 * HSE-owned until reclaimed (never free or reuse early). Direct _native calls
 * invalidate, zero, and cache-clean full caller pOut capacity on any non-OK,
 * non-TIMEOUT completion or out-of-range HSE output length (leaving pOut
 * untouched on TIMEOUT), and follow the same strict-32B / TIMEOUT /
 * WC_HSE_MU_DEFAULT rules as wc_HSE_RsaSign*. */
WC_HSE_API uint32_t wc_HSE_RsaPublicDecrypt_ex(wc_HSE_Context_t* hseCtx,
                                               uint8_t muInstance,
                                               int8_t requestedCh,
                                               const uint8_t *pInput,
                                               uint32_t inputLen, uint8_t *pOut,
                                               uint32_t *pOutLen, int *pResult,
                                               void* heap);
WC_HSE_API uint32_t wc_HSE_RsaPublicDecrypt(wc_HSE_Context_t* hseCtx,
                                            const uint8_t *pInput,
                                            uint32_t inputLen, uint8_t *pOut,
                                            uint32_t *pOutLen, int *pResult);
WC_HSE_API uint32_t wc_HSE_RsaPublicDecrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                                     uint8_t muInstance,
                                                     int8_t requestedCh,
                                                     const uint8_t *pInput,
                                                     uint32_t inputLen,
                                                     uint8_t *pOut,
                                                     uint32_t *pOutLen,
                                                     int *pResult, void* heap);
WC_HSE_API uint32_t wc_HSE_RsaPublicDecrypt_alloc(wc_HSE_Context_t* hseCtx,
                                                  const uint8_t *pInput,
                                                  uint32_t inputLen,
                                                  uint8_t *pOut,
                                                  uint32_t *pOutLen,
                                                  int *pResult);
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_RsaPublicDecrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                                      uint8_t muInstance,
                                                      int8_t requestedCh,
                                                      const uint8_t *pInput,
                                                      uint32_t inputLen,
                                                      uint8_t *pOut,
                                                      uint32_t *pOutLen,
                                                      int *pResult, void* heap);
WC_HSE_API uint32_t wc_HSE_RsaPublicDecrypt_native(wc_HSE_Context_t* hseCtx,
                                                   const uint8_t *pInput,
                                                   uint32_t inputLen,
                                                   uint8_t *pOut,
                                                   uint32_t *pOutLen,
                                                   int *pResult);
#endif

WC_HSE_API uint32_t wc_HSE_RsaPrivateEncrypt_ex(wc_HSE_Context_t* hseCtx,
                                                uint8_t muInstance,
                                                int8_t requestedCh,
                                                const uint8_t *pInput,
                                                uint32_t inputLen,
                                                uint8_t *pOut,
                                                uint32_t *pOutLen, void* heap);
WC_HSE_API uint32_t wc_HSE_RsaPrivateEncrypt(wc_HSE_Context_t* hseCtx,
                                             const uint8_t *pInput,
                                             uint32_t inputLen, uint8_t *pOut,
                                             uint32_t *pOutLen);
WC_HSE_API uint32_t wc_HSE_RsaPrivateEncrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                                      uint8_t muInstance,
                                                      int8_t requestedCh,
                                                      const uint8_t *pInput,
                                                      uint32_t inputLen,
                                                      uint8_t *pOut,
                                                      uint32_t *pOutLen,
                                                      void* heap);
WC_HSE_API uint32_t wc_HSE_RsaPrivateEncrypt_alloc(wc_HSE_Context_t* hseCtx,
                                                   const uint8_t *pInput,
                                                   uint32_t inputLen,
                                                   uint8_t *pOut,
                                                   uint32_t *pOutLen);
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_RsaPrivateEncrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                                       uint8_t muInstance,
                                                       int8_t requestedCh,
                                                       const uint8_t *pInput,
                                                       uint32_t inputLen,
                                                       uint8_t *pOut,
                                                       uint32_t *pOutLen,
                                                       void* heap);
WC_HSE_API uint32_t wc_HSE_RsaPrivateEncrypt_native(wc_HSE_Context_t* hseCtx,
                                                    const uint8_t *pInput,
                                                    uint32_t inputLen,
                                                    uint8_t *pOut,
                                                    uint32_t *pOutLen);
#endif
#endif /* !NO_RSA && WOLFSSL_S32K3_RSA && (BUILDING_WOLFSSL || WC_HSE_PUB) */

/* =============================================================================
 *  SHE (Secure Hardware Extension) HAL
 * ===========================================================================*/
/* 6-bit NXP FID flag macros (WC_HSE_SHE_FLAG_*) and canonical key IDs
 * (WC_S32K3_SHE_*_ID) live in s32k3_she_source_cb.h (included above). */

#if defined(WOLFSSL_SHE) && defined(WOLFSSL_S32K3_SHE) && \
    (defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC))
/* Direct SHE HAL APIs (WC_HSE_PUBLIC):
 * - *_ex run on a caller-owned (muInstance, requestedCh) acquired via
 *   wc_MU_AcquireChannel(); heap is used for bounce/descriptor allocations
 *   and must stay valid until the channel is reclaimed after a timeout.
 * - Non-_ex wrappers acquire/release a channel on WC_HSE_MU_DEFAULT and
 *   require prior wc_HSE_TransportInit().
 * - SheGetId*: challenge[16], uid[15], sreg[1], mac[16].
 * - SheLoadKey*: sheGroupIndex (passed to HSE unchecked; valid 0..4),
 *   m1[16], m2[32], m3[16], m4[32], m5[16].
 * - _ex auto-dispatches to _native_ex when WC_HSE_ZERO_COPY_ENABLED and
 *   caller buffers pass wc_HSE_CanDma(), otherwise bounces through
 *   quarantined _alloc_ex.
 * - Cached _native* (!WC_HSE_DISABLE_CACHE_MANAGEMENT) keeps inputs
 *   zero-copy and bounces <=48 B outputs onto an isolated cache line;
 *   uncached uses caller outputs directly.
 * - Returns WC_HSE_SRV_RSP_OK on success, WC_HSE_SRV_RSP_INVALID_PARAM on
 *   NULL buffers, bounce/descriptor allocation failure, or non-DMA buffers
 *   (_native_ex), WC_HSE_SRV_RSP_TIMEOUT on timeout (bounce buffers are
 *   quarantined; retain all zero-copy caller buffers until quarantine clears
 *   by polling wc_HSE_IsPtrQuarantined() on the registered pointer --
 *   challenge/m1 in cached mode, uid/m4 in uncached mode -- or until
 *   wc_HSE_ReclaimAbandoned() returns 0), another
 *   WC_HSE_SRV_RSP_* HSE status, or WC_HSE_SRV_RSP_GENERAL_ERROR / cast
 *   acquire error from default-MU wrappers. */
WC_HSE_API uint32_t wc_HSE_SheGetId_ex(uint8_t muInstance, int8_t requestedCh,
                                       const byte* challenge, byte* uid,
                                       byte* sreg, byte* mac, void* heap);
WC_HSE_API uint32_t wc_HSE_SheGetId(const byte* challenge, byte* uid,
                                    byte* sreg, byte* mac);
#ifndef WC_HSE_NO_ALLOC
WC_HSE_API uint32_t wc_HSE_SheGetId_alloc_ex(uint8_t muInstance,
                                             int8_t requestedCh,
                                             const byte* challenge, byte* uid,
                                             byte* sreg, byte* mac,
                                             void* heap);
WC_HSE_API uint32_t wc_HSE_SheGetId_alloc(const byte* challenge, byte* uid,
                                          byte* sreg, byte* mac);
#endif
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_SheGetId_native_ex(uint8_t muInstance,
                                              int8_t requestedCh,
                                              const byte* challenge, byte* uid,
                                              byte* sreg, byte* mac,
                                              void* heap);
WC_HSE_API uint32_t wc_HSE_SheGetId_native(const byte* challenge, byte* uid,
                                           byte* sreg, byte* mac);
#endif

WC_HSE_API uint32_t wc_HSE_SheLoadKey_ex(uint8_t muInstance, int8_t requestedCh,
                                         uint8_t sheGroupIndex, const byte* m1,
                                         const byte* m2, const byte* m3,
                                         byte* m4, byte* m5, void* heap);
WC_HSE_API uint32_t wc_HSE_SheLoadKey(uint8_t sheGroupIndex, const byte* m1,
                                      const byte* m2, const byte* m3, byte* m4,
                                      byte* m5);
#ifndef WC_HSE_NO_ALLOC
WC_HSE_API uint32_t wc_HSE_SheLoadKey_alloc_ex(uint8_t muInstance,
                                               int8_t requestedCh,
                                               uint8_t sheGroupIndex,
                                               const byte* m1, const byte* m2,
                                               const byte* m3, byte* m4,
                                               byte* m5, void* heap);
#endif
#ifdef WC_HSE_ZERO_COPY_ENABLED
WC_HSE_API uint32_t wc_HSE_SheLoadKey_native_ex(uint8_t muInstance,
                                                int8_t requestedCh,
                                                uint8_t sheGroupIndex,
                                                const byte* m1, const byte* m2,
                                                const byte* m3, byte* m4,
                                                byte* m5, void* heap);
#endif
#endif /* WOLFSSL_SHE && WOLFSSL_S32K3_SHE */

/* =============================================================================
 *  Key Derivation (KDF) HAL
 * ===========================================================================*/
#ifdef WOLFSSL_S32K3_KDF
/* KDF algorithm / PRF / hash constants mapped from NXP HSE headers. */
#define WC_HSE_KDF_ALGO_EXTRACT_STEP        HSE_KDF_ALGO_EXTRACT_STEP
#define WC_HSE_KDF_ALGO_HKDF_EXPAND         HSE_KDF_ALGO_HKDF_EXPAND
#define WC_HSE_KDF_ALGO_SP800_56C_ONE_STEP  HSE_KDF_ALGO_SP800_56C_ONE_STEP
#define WC_HSE_KDF_PRF_HASH                 HSE_KDF_PRF_HASH
#define WC_HSE_KDF_PRF_HMAC                 HSE_KDF_PRF_HMAC
#define WC_HSE_KDF_SHA2_224                 HSE_KDF_SHA2_224
#define WC_HSE_KDF_SHA2_256                 HSE_KDF_SHA2_256
#define WC_HSE_KDF_SHA2_384                 HSE_KDF_SHA2_384
#define WC_HSE_KDF_SHA2_512                 HSE_KDF_SHA2_512

#define WC_HSE_KDF_MIN_KEY_MAT_LEN          16U
#define WC_HSE_KDF_MAX_INFO_LEN             256U
#ifndef WC_HSE_KDF_HMAC_MIN_LEN
    #define WC_HSE_KDF_HMAC_MIN_LEN         16U
#endif
#ifndef WC_HSE_KDF_HMAC_MAX_LEN
    #define WC_HSE_KDF_HMAC_MAX_LEN         128U
#endif
#if ((WC_HSE_KDF_HMAC_MIN_LEN) < 1) || \
    ((WC_HSE_KDF_HMAC_MIN_LEN) > (WC_HSE_KDF_HMAC_MAX_LEN)) || \
    ((WC_HSE_KDF_HMAC_MAX_LEN) > 8191U)
    #error "WC_HSE_KDF_HMAC_MIN_LEN/MAX_LEN must satisfy 1 <= MIN <= MAX <= 8191"
#endif

typedef hseKdfCommonParams_t wc_hseKdfCommonParams_t;

#if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
/* HSE Key Derivation HAL (direct key-handle APIs; WC_HSE_PUBLIC):
 * - *_ex functions run on a caller-owned (muInstance, requestedCh) acquired
 *   via wc_MU_AcquireChannel() and take an optional heap hint (must stay live
 *   until channel reclaim after TIMEOUT); non-_ex wrappers acquire and release
 *   a channel on WC_HSE_MU_DEFAULT and require prior wc_HSE_TransportInit().
 * - Handle catalogs (reserved top byte must be 0): Extract/Expand/OneStep
 *   srcKeyHandle accepts ROM, RAM, or NVM and targetKeyHandle requires RAM
 *   SHARED_SECRET; CopyKey srcKeyHandle requires RAM SHARED_SECRET and
 *   CopyKey / ImportHmacKey targetKeyHandle accepts RAM or NVM. Valid
 *   hashAlgo values: WC_HSE_KDF_SHA2_{224,256,384,512}.
 * - wc_HSE_KdfExtract[_ex]: HSE_KDF_ALGO_EXTRACT_STEP (HMAC PRF) from
 *   srcKeyHandle + optional salt into RAM SHARED_SECRET targetKeyHandle.
 * - wc_HSE_KdfHkdfExpand[_ex]: HSE_KDF_ALGO_HKDF_EXPAND (RFC 5869) from PRK
 *   srcKeyHandle + optional info (<= 256 B) with 16 <= keyMatLen <=
 *   min(UINT16_MAX, 255 * HashLen) into RAM SHARED_SECRET target.
 * - wc_HSE_KdfSp800_56cOneStep[_ex]: HSE_KDF_ALGO_SP800_56C_ONE_STEP (HASH
 *   PRF, ISO 15118-2 ConcatKDF) from srcKeyHandle + fixedInfo (<= 256 B) with
 *   keyMatLen >= 16 into RAM SHARED_SECRET targetKeyHandle.
 * - wc_HSE_KeyDeriveCopyKey[_ex]: HSE_SRV_ID_KEY_DERIVE_COPY extracting
 *   keyBitLen (>= 128, multiple of 8) bits at startOffset (multiple of 4)
 *   from a RAM SHARED_SECRET slot into RAM/NVM targetKeyHandle (keyType such
 *   as AES/HMAC/SHARED_SECRET and keyFlags are forwarded directly to HSE
 *   firmware for validation).
 * - wc_HSE_ImportHmacKey[_ex]: imports raw HMAC/derivation key (length within
 *   WC_HSE_KDF_HMAC_MIN_LEN..WC_HSE_KDF_HMAC_MAX_LEN, default 16..128 B) into
 *   a RAM/NVM HSE_KEY_TYPE_HMAC slot (keyFlags forwarded to HSE firmware for
 *   validation; erases existing slot first).
 * - Returns WC_HSE_SRV_RSP_OK, INVALID_PARAM (bad args/MU/ch/alloc), TIMEOUT
 *   (descriptor/bounce buffer quarantined until reclaim), HSE service rsp, or
 *   wrapper GENERAL_ERROR / (uint32_t)acqRet. */
WC_HSE_API uint32_t wc_HSE_KdfExtract_ex(uint8_t muInstance,
                                         int8_t requestedCh,
                                         wc_hseKeyHandle_t srcKeyHandle,
                                         wc_hseKeyHandle_t targetKeyHandle,
                                         uint8_t hashAlgo,
                                         const uint8_t* pSalt,
                                         uint32_t saltLen, void* heap);
WC_HSE_API uint32_t wc_HSE_KdfExtract(wc_hseKeyHandle_t srcKeyHandle,
                                      wc_hseKeyHandle_t targetKeyHandle,
                                      uint8_t hashAlgo,
                                      const uint8_t* pSalt, uint32_t saltLen);

WC_HSE_API uint32_t wc_HSE_KdfHkdfExpand_ex(uint8_t muInstance,
                                            int8_t requestedCh,
                                            wc_hseKeyHandle_t srcKeyHandle,
                                            wc_hseKeyHandle_t targetKeyHandle,
                                            uint8_t hashAlgo,
                                            const uint8_t* pInfo,
                                            uint32_t infoLen,
                                            uint16_t keyMatLen, void* heap);
WC_HSE_API uint32_t wc_HSE_KdfHkdfExpand(wc_hseKeyHandle_t srcKeyHandle,
                                         wc_hseKeyHandle_t targetKeyHandle,
                                         uint8_t hashAlgo,
                                         const uint8_t* pInfo,
                                         uint32_t infoLen,
                                         uint16_t keyMatLen);

WC_HSE_API uint32_t wc_HSE_KdfSp800_56cOneStep_ex(
    uint8_t muInstance, int8_t requestedCh, wc_hseKeyHandle_t srcKeyHandle,
    wc_hseKeyHandle_t targetKeyHandle, uint8_t hashAlgo,
    const uint8_t* pFixedInfo, uint32_t fixedInfoLen, uint16_t keyMatLen,
    void* heap);
WC_HSE_API uint32_t wc_HSE_KdfSp800_56cOneStep(
    wc_hseKeyHandle_t srcKeyHandle, wc_hseKeyHandle_t targetKeyHandle,
    uint8_t hashAlgo, const uint8_t* pFixedInfo, uint32_t fixedInfoLen,
    uint16_t keyMatLen);

WC_HSE_API uint32_t wc_HSE_KeyDeriveCopyKey_ex(
    uint8_t muInstance, int8_t requestedCh, wc_hseKeyHandle_t srcKeyHandle,
    uint16_t startOffset, wc_hseKeyHandle_t targetKeyHandle, uint8_t keyType,
    uint16_t keyBitLen, uint16_t keyFlags, void* heap);
WC_HSE_API uint32_t wc_HSE_KeyDeriveCopyKey(wc_hseKeyHandle_t srcKeyHandle,
                                            uint16_t startOffset,
                                            wc_hseKeyHandle_t targetKeyHandle,
                                            uint8_t keyType,
                                            uint16_t keyBitLen,
                                            uint16_t keyFlags);

WC_HSE_API uint32_t wc_HSE_ImportHmacKey_ex(uint8_t muInstance,
                                            int8_t requestedCh,
                                            wc_hseKeyHandle_t keyHandle,
                                            const uint8_t* pKey,
                                            uint32_t keyLen,
                                            uint16_t keyFlags, void* heap);
WC_HSE_API uint32_t wc_HSE_ImportHmacKey(wc_hseKeyHandle_t keyHandle,
                                         const uint8_t* pKey, uint32_t keyLen,
                                         uint16_t keyFlags);
#endif /* BUILDING_WOLFSSL || WC_HSE_PUBLIC */
#endif /* WOLFSSL_S32K3_KDF */

#if defined(WOLFSSL_S32K3_KEYSTORE) && defined(WOLF_CRYPTO_CB_KEYSTORE)
/* Optional scratch RAM HSE_KEY_TYPE_SHARED_SECRET handles passed via ctx to
 * wc_KeyStore_Derive() / wc_KeyStore_DeriveKdf() when deriving into a
 * non-shared-secret slot (e.g. AES/CMAC/HMAC) or running two-step HKDF
 * (Extract + Expand) in a single call. Each required scratch handle must be a
 * valid RAM SHARED_SECRET slot distinct from src, dst, and the other scratch
 * handle. Scratch slots are erased before returning on normal completion; if
 * derivation or cleanup fails or times out (WC_TIMEOUT_E to KeyStore callers;
 * an OKM erase timeout skips PRK erase), one or both scratch slots may retain
 * key material -- after any timeout wait for wc_HSE_ReclaimAbandoned() == 0
 * before erasing or reusing scratch slots. MT callers must pass distinct
 * per-call handles or serialize access. */
typedef struct {
    wc_hseKeyHandle_t prkScratchHandle; /* RAM SHARED_SECRET for HKDF PRK */
    wc_hseKeyHandle_t okmScratchHandle; /* RAM SHARED_SECRET before CopyKey */
} wc_HSE_KdfCtx_t;

#ifndef WC_HSE_KDF_SCRATCH_PRK_HANDLE
    #define WC_HSE_KDF_SCRATCH_PRK_HANDLE   WC_HSE_INVALID_KEY_HANDLE
#endif
#ifndef WC_HSE_KDF_SCRATCH_OKM_HANDLE
    #define WC_HSE_KDF_SCRATCH_OKM_HANDLE   WC_HSE_INVALID_KEY_HANDLE
#endif
#endif /* WOLFSSL_S32K3_KEYSTORE && WOLF_CRYPTO_CB_KEYSTORE */

#ifdef __cplusplus
}
#endif

#endif /* WOLFSSL_S32K3 */
#endif /* WOLFSSL_S32 */
#endif /* _WC_HSE_PORT_H_ */
