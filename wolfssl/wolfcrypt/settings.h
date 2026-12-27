/* settings.h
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
 *   Note, this file should not be edited to activate/deactivate features.
 *
 *   Instead, add/edit user_settings.h, and compile with -DWOLFSSL_USER_SETTINGS
 *
 *         or
 *
 *   ./configure CFLAGS="-DFEATURE_FLAG_TO_DEFINE -UFEATURE_FLAG_TO_CLEAR [...]"
 *
 *   To build using a custom configuration method, define WOLFSSL_CUSTOM_CONFIG
 *
 *   For more information see:
 *
 *   https://www.wolfssl.com/how-do-i-manage-the-build-configuration-of-wolfssl/
 */


/* Place OS specific preprocessor flags, defines, includes here, will be
   included into every file because types.h includes it */


#ifndef WOLF_CRYPT_SETTINGS_H
#define WOLF_CRYPT_SETTINGS_H

#ifdef __cplusplus
    extern "C" {
#endif

#if defined(TEST_LIBWOLFSSL_SOURCES_INCLUSION_SEQUENCE) && \
    defined(BUILDING_WOLFSSL) && !defined(LIBWOLFSSL_SOURCES_H) && \
    !defined(LIBWOLFSSL_SOURCES_ASM_H)
    #error settings.h included before libwolfssl_sources[_asm].h.
#endif

/* WOLFSSL_USE_OPTIONS_H directs wolfSSL to include options.h on behalf of
 * application code, rather than the application including it directly.  This is
 * not defined when compiling wolfSSL library objects, which are configured
 * through CFLAGS.
 */
#if (defined(EXTERNAL_OPTS_OPENVPN) || defined(WOLFSSL_USE_OPTIONS_H)) && \
    !defined(WOLFSSL_NO_OPTIONS_H)
    #include <wolfssl/options.h>
#endif

#define WC_BITS_TO_BYTES(x) (((x) + 7) >> 3)
#define WC_BITS_FULL_BYTES(x) (WC_BITS_TO_BYTES(x) << 3)

/* Uncomment next line if using IPHONE */
/* #define IPHONE */

/* Uncomment next line if using ThreadX */
/* #define THREADX */

/* Uncomment next line if using Micrium uC/OS-III */
/* #define MICRIUM */

/* Uncomment next line if using Deos RTOS*/
/* #define WOLFSSL_DEOS*/

/* Uncomment next line if using Mbed */
/* #define MBED */

/* Uncomment next line if using Microchip PIC32 ethernet starter kit */
/* #define MICROCHIP_PIC32 */

/* Uncomment next line if using Microchip TCP/IP stack, version 5 */
/* #define MICROCHIP_TCPIP_V5 */

/* Uncomment next line if using Microchip TCP/IP stack, version 6 or later */
/* #define MICROCHIP_TCPIP */

/* Uncomment next line if using above Microchip TCP/IP defines with BSD API */
/* #define MICROCHIP_TCPIP_BSD_API */

/* Uncomment next line if using PIC32MZ Crypto Engine */
/* #define WOLFSSL_MICROCHIP_PIC32MZ */

/* Uncomment next line if using FreeRTOS */
/* #define FREERTOS */

/* Uncomment next line if using FreeRTOS+ TCP */
/* #define FREERTOS_TCP */

/* Uncomment next line if using FreeRTOS Windows Simulator */
/* #define FREERTOS_WINSIM */

/* Uncomment next line if using RTIP */
/* #define EBSNET */

/* Uncomment next line if using lwip */
/* #define WOLFSSL_LWIP */


/* Uncomment next line if building for Freescale Classic MQX version 5.0 */
/* #define FREESCALE_MQX_5_0 */

/* Uncomment next line if building for Freescale Classic MQX version 4.0 */
/* #define FREESCALE_MQX_4_0 */

/* Uncomment next line if building for Freescale Classic MQX/RTCS/MFS */
/* #define FREESCALE_MQX */

/* Uncomment next line if building for Freescale KSDK MQX/RTCS/MFS */
/* #define FREESCALE_KSDK_MQX */

/* Uncomment next line if building for Freescale KSDK Bare Metal */
/* #define FREESCALE_KSDK_BM */

/* Uncomment next line if building for Freescale KSDK FreeRTOS, */
/* (old name FREESCALE_FREE_RTOS) */
/* #define FREESCALE_KSDK_FREERTOS */

/* Uncomment next line if using STM32F2 */
/* #define WOLFSSL_STM32F2 */

/* Uncomment next line if using STM32F4 */
/* #define WOLFSSL_STM32F4 */

/* Uncomment next line if using STM32FL */
/* #define WOLFSSL_STM32FL */

/* Uncomment next line if using STM32F7 */
/* #define WOLFSSL_STM32F7 */


/* Uncomment next line if building for IAR EWARM */
/* #define WOLFSSL_IAR_ARM */

/* Uncomment next line if building for Rowley CrossWorks ARM */
/* #define WOLFSSL_ROWLEY_ARM */

/* Uncomment next line if using TI-RTOS settings */
/* #define WOLFSSL_TIRTOS */

/* Uncomment next line if building for uITRON4  */
/* #define WOLFSSL_uITRON4 */

/* Uncomment next line if building for uT-Kernel */
/* #define WOLFSSL_uTKERNEL2 */

/* Uncomment next line if using Max Strength build */
/* #define WOLFSSL_MAX_STRENGTH */

/* Uncomment next line if building for VxWorks */
/* #define WOLFSSL_VXWORKS */

/* Uncomment next line if building for Nordic nRF5x platform */
/* #define WOLFSSL_NRF5x */

/* Uncomment next line to enable deprecated less secure static DH suites */
/* #define WOLFSSL_STATIC_DH */

/* Uncomment next line to enable deprecated less secure static RSA suites */
/* #define WOLFSSL_STATIC_RSA */

/* Uncomment next line if building for ARDUINO */
/* #define WOLFSSL_ARDUINO */

/* Uncomment next line to enable asynchronous crypto WC_PENDING_E */
/* #define WOLFSSL_ASYNC_CRYPT */

/* Uncomment next line if building for uTasker */
/* #define WOLFSSL_UTASKER */

/* Uncomment next line if building for embOS */
/* #define WOLFSSL_EMBOS */

/* Uncomment next line if building for RIOT-OS */
/* #define WOLFSSL_RIOT_OS */

/* Uncomment next line if building for using XILINX hardened crypto */
/* #define WOLFSSL_XILINX_CRYPT */

/* Uncomment next line if building for using XILINX */
/* #define WOLFSSL_XILINX */

/* Uncomment next line if building for WICED Studio. */
/* #define WOLFSSL_WICED  */

/* Uncomment next line if building for Nucleus 1.2 */
/* #define WOLFSSL_NUCLEUS_1_2 */

/* Uncomment next line if building for Nucleus Plus 2.3 */
/* #define NUCLEUS_PLUS_2_3 */

/* For Espressif chips see example user_settings.h
 *
 * https://github.com/wolfSSL/wolfssl/blob/master/IDE/Espressif/ESP-IDF/user_settings.h
 */

/* Uncomment next line if building for using ESP-IDF */
/* #define WOLFSSL_ESPIDF */

/* Uncomment next line if using Espressif ESP32-WROOM-32 */
/* #define WOLFSSL_ESP32 */

/* Uncomment next line if using Espressif ESP32-WROOM-32SE */
/* #define WOLFSSL_ESPWROOM32SE */

/* Uncomment next line if using RENESAS TSIP */
/* #define WOLFSSL_RENESAS_TSIP */

/* Uncomment next line if using RENESAS RX64N */
/* #define WOLFSSL_RENESAS_RX65N */

/* Uncomment next line if using RENESAS SCE Protected Mode */
/* #define WOLFSSL_RENESAS_SCEPROTECT */

/* Uncomment next line if using RENESAS RA6M4 */
/* #define WOLFSSL_RENESAS_RA6M4 */

/* Uncomment next line if using RENESAS RX64 hardware acceleration */
/* #define WOLFSSL_RENESAS_RX64_HASH */

/* Uncomment next line if using Solaris OS*/
/* #define WOLFSSL_SOLARIS */

/* Uncomment next line if building for Linux Kernel Module */
/* #define WOLFSSL_LINUXKM */

/* Uncomment next line if building for devkitPro */
/* #define DEVKITPRO */

/* Uncomment next line if building for Dolphin Emulator */
/* #define DOLPHIN_EMULATOR */

/* Uncomment next line if building for WOLFSSL_NDS */
/* #define WOLFSSL_NDS */

/* Uncomment next line if using MAXQ1065 */
/* #define WOLFSSL_MAXQ1065 */

/* Uncomment next line if using MAXQ108x */
/* #define WOLFSSL_MAXQ108X */

/* Uncomment next line if using Raspberry Pi RP2040 or RP2350 */
/* #define WOLFSSL_RPIPICO */

/* Check PLATFORMIO first, as it may define other known environments. */
#ifdef PLATFORMIO
    #ifdef ESP_PLATFORM
        /* Turn on the wolfSSL ESPIDF flag for the PlatformIO ESP-IDF detect */
        #undef  WOLFSSL_ESPIDF
        #define WOLFSSL_ESPIDF
    #endif /* ESP_PLATFORM */

    /* Ensure all PlatformIO boards have the wolfSSL user_setting.h enabled. */
    #ifndef WOLFSSL_USER_SETTINGS
        #define WOLFSSL_USER_SETTINGS
    #endif /* WOLFSSL_USER_SETTINGS */

    /* Similar to Arduino we have limited build control, so suppress warning */
    #undef  WOLFSSL_IGNORE_FILE_WARN
    #define WOLFSSL_IGNORE_FILE_WARN
#endif

#if defined(ARDUINO)
    /* Due to limited build control, we'll ignore file warnings. */
    /* See https://github.com/arduino/arduino-cli/issues/631     */
    #undef  WOLFSSL_IGNORE_FILE_WARN
    #define WOLFSSL_IGNORE_FILE_WARN

    /* we don't have the luxury of compiler options, so manually define */
    #if defined(__arm__)
        #undef  WOLFSSL_ARDUINO
        #define WOLFSSL_ARDUINO
    /* ESP32? */
    #endif

    #undef FREERTOS
    #ifndef WOLFSSL_USER_SETTINGS
        #define WOLFSSL_USER_SETTINGS
    #endif /* WOLFSSL_USER_SETTINGS */

    /* board-specific */
    #if defined(__AVR__)
        #define WOLFSSL_USER_IO
        #define WOLFSSL_NO_SOCK
        #define NO_WRITEV

        /* boards less than 32 bit int get tripped up on long OID values */
        #define WC_16BIT_CPU
        #define WOLFSSL_OLD_OID_SUM
    #elif defined(__SAM3X8E__)
        #define WOLFSSL_NO_STDATOMIC_FENCE
        #define WOLFSSL_NO_SOCK
        #define WOLFSSL_USER_IO
        #define NO_WRITEV
    #elif defined(__arm__)
        #define WOLFSSL_NO_SOCK
        #define NO_WRITEV
    #elif defined(ESP32)
        /* assume sockets available */
    #elif defined(ESP8266)
        #define WOLFSSL_NO_SOCK
        #define WOLFSSL_USER_IO
        #define NO_WRITEV
    #else
        #define WOLFSSL_NO_SOCK
    #endif
#endif

#if !defined(WOLFSSL_CUSTOM_CONFIG) && \
    ((defined(BUILDING_WOLFSSL) && defined(WOLFSSL_USE_OPTIONS_H)) || \
     (defined(BUILDING_WOLFSSL) && defined(WOLFSSL_OPTIONS_H) &&      \
     !defined(EXTERNAL_OPTS_OPENVPN)))
    #if !defined(_MSC_VER) && !defined(__TASKING__)
        #warning wolfssl/options.h included in compiled wolfssl library object.
    #else
        #pragma message("Warning: wolfssl/options.h included in compiled wolfssl library object.")
    #endif
#endif

#ifdef WOLFSSL_USER_SETTINGS
    #if defined(BUILDING_WOLFSSL_ASM) && defined(WOLFSSL_USER_SETTINGS_ASM)
        /*
         * user_settings_asm.h is a file generated by the script
         * user_settings_asm.sh.  The script takes in a user_settings.h and
         * produces user_settings_asm.h, which is a stripped down version of
         * user_settings.h containing only preprocessor directives. This makes
         * the header safe to include in assembly (.S) files.
         */
        #include "user_settings_asm.h"
    #else
        /*
         * Note: if user_settings.h contains any C code (e.g. a typedef or function
         * prototype), including it in assembly (.S) files will cause an
         * assembler failure. See user_settings_asm.h above.
         */
        #include "user_settings.h"
    #endif
#elif defined(USE_HAL_DRIVER) && !defined(HAVE_CONFIG_H)
    /* STM Configuration File (generated by CubeMX) */
    #include "wolfSSL.I-CUBE-wolfSSL_conf.h"
#elif defined(WOLFSSL_MX2_CONF_INCLUDE) && !defined(HAVE_CONFIG_H)
    /* STM Configuration File (generated by STM32CubeMX2). HAL2 projects have
     * no global define like HAL1's USE_HAL_DRIVER, so the wolfSSL pack's
     * configuration component declares WOLFSSL_MX2_CONF_INCLUDE through the
     * generated Pre_Include_Global.h, which the tool force-includes. */
    #include "mx_wolfSSL_conf.h"
#elif defined(NUCLEUS_PLUS_2_3)
    /* NOTE: cyassl_nucleus_defs.h is akin to user_settings.h */
    #include "nucleus.h"
    #include "os/networking/ssl/lite/cyassl_nucleus_defs.h"
#elif !defined(BUILDING_WOLFSSL) && !defined(WOLFSSL_OPTIONS_H) && \
      !defined(WOLFSSL_NO_OPTIONS_H) && !defined(WOLFSSL_CUSTOM_CONFIG)
    /* This warning indicates that wolfSSL features may not have been properly
     * configured before other wolfSSL headers were included. If you are using
     * an alternative configuration method -- e.g. custom header, or CFLAGS in
     * an application build -- then your application can avoid this warning by
     * defining WOLFSSL_NO_OPTIONS_H or WOLFSSL_CUSTOM_CONFIG as appropriate.
     */
    #if !defined(_MSC_VER) && !defined(__TASKING__)
        #warning "No configuration for wolfSSL detected, check header order"
    #else
        #pragma message("Warning: No configuration for wolfSSL detected, check header order")
    #endif
#endif

#ifdef HAVE_WNR
    #error "Whitewood netRandom support has been removed"
#endif

#if defined(WOLFSSL_CRYPTOCELL) || defined(WOLFSSL_CRYPTOCELL_AES) || \
    defined(WOLFSSL_nRF5x_SDK_15_2)
    #error "Direct ARM CryptoCell 310 support has been removed"
#endif

#ifdef WOLFSSL_APACHE_MYNEWT
    #error "Apache Mynewt support has been removed"
#endif

#ifdef WOLFSSL_FROSTED
    #error "Frosted OS support has been removed"
#endif

#if defined(HAVE_FIPS) && \
    (defined(WC_FIPS_LL_CRYPTO) || defined(WOLFSSL_FIPS_DEV_NO_POST)) && \
    !defined(FIPS_NO_WRAPPERS)
    #define FIPS_NO_WRAPPERS
#endif

#ifdef WOLFSSL_FIPS_DEV_NO_POST
    /* Inhibit inclusion of fips.h for no-POST fips-dev. */
    #define WOLF_CRYPT_FIPS_H
#endif

/* A configure-generated options.h is sometimes copied in as user_settings.h to
 * seed a Windows build, carrying the POSIX host's header probes with it. Drop
 * the ones naming a header the target lacks: MinGW ships <sys/time.h> (so only
 * MSVC drops it) but not <sys/un.h> (so all of Windows does).
 * WOLFSSL_KEEP_HOST_HEADER_PROBES skips this. */
#ifndef WOLFSSL_KEEP_HOST_HEADER_PROBES
    #ifdef _MSC_VER
        #undef HAVE_SYS_TIME_H
    #endif
    #ifdef _WIN32
        #undef HAVE_SYS_UN_H
    #endif
#endif

/* Microsoft's ARM64 compiler defines _M_ARM64 but not __aarch64__.  The wolfSSL
 * ARMv8 assembly (WOLFSSL_ARMASM) and all of its C callers are gated on
 * __aarch64__, so map _M_ARM64 across when building that assembly with MSVC and
 * armasm64.  Scoped to WOLFSSL_ARMASM so a plain MSVC ARM64 (pure C) build is
 * left untouched. */
#if defined(_M_ARM64) && defined(WOLFSSL_ARMASM) && !defined(__aarch64__)
    #define __aarch64__ 1
#endif

/* SQRDMLSH only assembles when the target CPU has RDM. */
#if defined(WOLFSSL_ARMASM) && defined(__aarch64__) && !defined(_MSC_VER) && \
    !defined(__ARM_FEATURE_QRDMX) && !defined(WOLFSSL_AARCH64_NO_SQRDMLSH)
    #define WOLFSSL_AARCH64_NO_SQRDMLSH
#endif

/* Versal Gen2 ASU port: enable the crypto callback and map WC_USE_DEVID before
 * the rest of settings.h and before the unmodified test and benchmark read it.
 * This header is macro only and pulls in no BSP dependencies. */
#if defined(WOLFSSL_VERSAL_GEN2_ASU)
    #include <wolfssl/wolfcrypt/port/xilinx/versal_gen2_asu/asu_settings.h>
#endif
/* NXP EdgeLock Secure Enclave: a crypto callback device whose TRNG is the
 * system hwrng (ele-trng on i.MX93/95), root-only by default. */
#ifdef WOLFSSL_NXP_ELE
    #ifndef WOLF_CRYPTO_CB
        #define WOLF_CRYPTO_CB
    #endif
    #ifndef WOLFSSL_NXP_ELE_DEVID
        #define WOLFSSL_NXP_ELE_DEVID 0x454C45 /* "ELE" */
    #endif
    #ifndef WOLFSSL_NXP_ELE_TRNG_DEVICE
        #define WOLFSSL_NXP_ELE_TRNG_DEVICE "/dev/hwrng"
    #endif
    #ifndef WOLFSSL_NXP_ELE_TRNG_CURRENT
        #define WOLFSSL_NXP_ELE_TRNG_CURRENT \
            "/sys/class/misc/hw_random/rng_current"
    #endif
    #ifndef WOLFSSL_NXP_ELE_TRNG_NAME
        #define WOLFSSL_NXP_ELE_TRNG_NAME "ele-trng"
    #endif
    #if !defined(WOLFSSL_NXP_ELE_TRNG) && !defined(WOLFSSL_NXP_ELE_NO_TRNG) \
        && !defined(WC_NO_RNG) && !defined(NO_FILESYSTEM)
        #define WOLFSSL_NXP_ELE_TRNG
    #endif
    /* Opt-in: WC_USE_DEVID is the default device for one-shot hashes,
     * curve25519 and wc_rng_new(). It only maps the id; registration stays
     * the application's job. */
    #if defined(WOLFSSL_NXP_ELE_USE_DEVID) && !defined(WC_USE_DEVID)
        #define WC_USE_DEVID WOLFSSL_NXP_ELE_DEVID
    #endif
#endif
/* NXP CSEc (SHE) engine on S32K14x / MCXE24x: a crypto callback device. */
#ifdef WOLFSSL_NXP_CSEC
    #ifndef WOLF_CRYPTO_CB
        #define WOLF_CRYPTO_CB
    #endif
    #ifndef WOLFSSL_NXP_CSEC_DEVID
        #define WOLFSSL_NXP_CSEC_DEVID 0x43534543 /* "CSEC" */
    #endif
#endif

/* NXP S32K3 HSE port: enable the crypto callback and map WC_USE_DEVID before
 * the rest of settings.h and before the unmodified test and benchmark read it.
 * This header is macro only and pulls in no BSP dependencies. */
#if defined(WOLFSSL_S32K3)
    #include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_settings.h>
#endif

/* SE Manager context members are embedded in the public Aes, ecc_key and
 * wc_Sha* structs. Both SiLabs ports need them, so gate those members on this
 * umbrella rather than on either port's own macro. */
#if defined(WOLFSSL_SILABS_SE_ACCEL) && !defined(WOLFSSL_SILABS_SE_TYPES)
    #define WOLFSSL_SILABS_SE_TYPES
#endif

/* Silicon Labs crypto callback port: enable the callback and map WC_USE_DEVID
 * before the rest of settings.h and before the test and benchmark read it.
 * Macro only, no SDK dependencies. */
#if defined(WOLFSSL_SILABS_CRYPTOCB)
    #include <wolfssl/wolfcrypt/port/silabs/silabs_settings.h>
#endif

/* Nuvoton NuMicro M2354 port: enable the crypto callback and map WC_USE_DEVID
 * before the rest of settings.h and before the unmodified test and benchmark
 * read it. This header is macro only and pulls in no BSP dependencies. */
#if defined(WOLFSSL_NUVOTON_M2354)
    #include <wolfssl/wolfcrypt/port/nuvoton/nuvoton_settings.h>
#endif

/* PolarFire SoC Athena F5200 port. WOLFSSL_MICROCHIP_MPFS selects the SoC
 * family and offloads nothing on its own; only the "S" grade parts carry the
 * engine, which WOLFSSL_MPFS_ATHENA names. */
#ifdef WOLFSSL_MPFS_ATHENA
    #ifndef WOLF_CRYPTO_CB
        #define WOLF_CRYPTO_CB
    #endif
    /* The CAL hash context lives on the hash object's devCtx, so the port
     * needs the copy and free events to own its lifetime. */
    #ifndef WOLF_CRYPTO_CB_COPY
        #define WOLF_CRYPTO_CB_COPY
    #endif
    #ifndef WOLF_CRYPTO_CB_FREE
        #define WOLF_CRYPTO_CB_FREE
    #endif
    /* Anything the port declines falls back to software, which the CB-only
     * builds remove. */
    #if defined(WOLF_CRYPTO_CB_ONLY_SHA512) || \
        defined(WOLF_CRYPTO_CB_ONLY_AES) || \
        (defined(WOLF_CRYPTO_CB_ONLY_SHA256) && \
         !defined(WC_MPFS_ATHENA_NO_SHA256)) || \
        (defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
         !defined(WC_MPFS_ATHENA_NO_ECC)) || \
        (defined(WOLF_CRYPTO_CB_ONLY_RSA) && !defined(WC_MPFS_ATHENA_NO_RSA))
        #error "WOLFSSL_MPFS_ATHENA needs software for each family it offloads"
    #endif
    /* Every CAL transaction is serialised with wolfSSL_CryptHwMutex*, which
     * compiles to nothing unless this is on. CAL has one resource handle and
     * the engine is one block, so without it two threads corrupt each other's
     * operation. WC_MPFS_ATHENA_NO_HW_MUTEX opts out, single threaded only. */
    #if !defined(WOLFSSL_CRYPT_HW_MUTEX) && \
        !defined(WC_MPFS_ATHENA_NO_HW_MUTEX) && !defined(SINGLE_THREADED)
        #define WOLFSSL_CRYPT_HW_MUTEX 1
    #endif
    #ifndef WC_MPFS_ATHENA_DEVID
        #define WC_MPFS_ATHENA_DEVID 0xA7
    #endif
    /* So the stock test and benchmark drive the port with no argument. */
    #ifndef WC_USE_DEVID
        #define WC_USE_DEVID WC_MPFS_ATHENA_DEVID
    #endif
#endif

/* Map WC_USE_DEVID for the test and benchmark, which cannot include
 * els_pkc_port.h. */
#ifdef WOLFSSL_ELS_PKC
    #ifndef WOLFSSL_ELS_PKC_DEVID
        #define WOLFSSL_ELS_PKC_DEVID 0x454C /* 'EL' - an id, not an address */
    #endif
    #if !defined(WC_USE_DEVID) && !defined(WC_NO_DEFAULT_DEVID)
        #define WC_USE_DEVID WOLFSSL_ELS_PKC_DEVID
    #endif
    /* The engine state in digest[] is unusable by the raw accessors. */
    #if !defined(NO_SHA256) || defined(WOLFSSL_SHA384) || \
        defined(WOLFSSL_SHA512)
        #undef  WOLFSSL_NO_HASH_RAW
        #define WOLFSSL_NO_HASH_RAW
    #endif
#endif

#if defined(WOLFSSL_NRF54L_CRACEN)
    #include <wolfssl/wolfcrypt/port/nordic/cracen_settings.h>
#endif

/* Forward propagation of the legacy parent gate to the canonical name
 * (HAVE_DILITHIUM -> WOLFSSL_HAVE_MLDSA). Always active: required so that
 * a user_settings.h or build flag using only the legacy spelling still
 * compiles the canonical implementation file (wc_mldsa.c) and the
 * conditional declarations in wc_mldsa.h. */
#ifdef HAVE_DILITHIUM
    #ifndef WOLFSSL_HAVE_MLDSA
        #define WOLFSSL_HAVE_MLDSA
    #endif
#endif

/* Forward propagation of the legacy ML-DSA sub-config gates that are
 * read by <wolfssl/certs_test.h> - the file is auto-generated by
 * gencertbuf.pl with zero #include directives, so a TU can pull it in
 * (transitively, via <wolfssl/ssl.h> etc.) without ever including
 * dilithium.h. The remaining ML-DSA sub-gates are read only from
 * wc_mldsa.h / wc_mldsa.c; wc_mldsa.c includes dilithium.h before
 * asn.h so the canonical names are set before wc_mldsa.h is first
 * parsed via either route. Their forward translations live there.
 * Suppressible by defining WOLFSSL_NO_DILITHIUM_LEGACY_GATES. */
#ifndef WOLFSSL_NO_DILITHIUM_LEGACY_GATES
    #ifdef WOLFSSL_DILITHIUM_NO_SIGN
        #ifndef WOLFSSL_MLDSA_NO_SIGN
            #define WOLFSSL_MLDSA_NO_SIGN
        #endif
    #endif
    #ifdef WOLFSSL_DILITHIUM_NO_VERIFY
        #ifndef WOLFSSL_MLDSA_NO_VERIFY
            #define WOLFSSL_MLDSA_NO_VERIFY
        #endif
    #endif
#endif /* !WOLFSSL_NO_DILITHIUM_LEGACY_GATES */

/* Reverse propagation (WOLFSSL_HAVE_MLDSA -> HAVE_DILITHIUM). Active by
 * default, suppressible via WOLFSSL_NO_DILITHIUM_LEGACY_GATES.
 * Required so that <wolfssl/internal.h> and
 * <wolfssl/wolfcrypt/cryptocb.h> (which gate their transitive include of
 * <wolfssl/wolfcrypt/dilithium.h> on HAVE_DILITHIUM), and unmigrated
 * consumer code that #ifdef-gates on HAVE_DILITHIUM, keep working when
 * the user enabled ML-DSA via the canonical name only. The reverse arm
 * of the sub-config gate translations lives in
 * <wolfssl/wolfcrypt/dilithium.h> alongside the legacy macro / inline
 * shims; that header is reachable through HAVE_DILITHIUM whenever the
 * canonical gate is set. */
#if defined(WOLFSSL_HAVE_MLDSA) && !defined(HAVE_DILITHIUM) && \
    !defined(WOLFSSL_NO_DILITHIUM_LEGACY_GATES)
    #define HAVE_DILITHIUM
#endif

/* Ensure WOLFSSL_DEBUG_CERTS is set when DEBUG_WOLFSSL is enabled, unless
 * expressly requested otherwise.
 */
#if defined(DEBUG_WOLFSSL) && !defined(WOLFSSL_NO_DEBUG_CERTS) && \
    !defined(WOLFSSL_DEBUG_CERTS)
    #define WOLFSSL_DEBUG_CERTS
#endif

/* Ensure WC_VERBOSE_RNG is set when DEBUG_WOLFSSL is enabled, unless expressly
 * requested otherwise.  Relies on a working WOLFSSL_DEBUG_PRINTF.
 */
#if defined(DEBUG_WOLFSSL) && defined(WOLFSSL_DEBUG_PRINTF) && \
    !defined(WC_NO_VERBOSE_RNG) && !defined(WC_VERBOSE_RNG)
    #define WC_VERBOSE_RNG
#endif

#include <wolfssl/wolfcrypt/visibility.h>

/*------------------------------------------------------------*/
#if (defined(WOLFSSL_FIPS_READY) || defined(WOLFSSL_FIPS_DEV)) && \
    !defined(HAVE_FIPS_VERSION)
    #define HAVE_FIPS_VERSION_MAJOR 8
    #define HAVE_FIPS_VERSION HAVE_FIPS_VERSION_MAJOR
    #define HAVE_FIPS_VERSION_MINOR 0
    #define HAVE_FIPS_VERSION_PATCH 0
#endif

#define WOLFSSL_MAKE_FIPS_VERSION3(major, minor, patch) \
                                (((major) * 65536) + ((minor) * 256) + (patch))
#define WOLFSSL_MAKE_FIPS_VERSION(major, minor) \
                                  WOLFSSL_MAKE_FIPS_VERSION3(major, minor, 0)

#if !defined(HAVE_FIPS)
    #define WOLFSSL_FIPS_VERSION_CODE WOLFSSL_MAKE_FIPS_VERSION3(0,0,0)
    #define WOLFSSL_FIPS_VERSION2_CODE WOLFSSL_FIPS_VERSION_CODE
#elif !defined(HAVE_FIPS_VERSION)
    #define WOLFSSL_FIPS_VERSION_CODE WOLFSSL_MAKE_FIPS_VERSION3(1,0,0)
    #define WOLFSSL_FIPS_VERSION2_CODE WOLFSSL_FIPS_VERSION_CODE
#elif !defined(HAVE_FIPS_VERSION_MINOR)
    #define WOLFSSL_FIPS_VERSION_CODE \
            WOLFSSL_MAKE_FIPS_VERSION3(HAVE_FIPS_VERSION,0,0)
    #define WOLFSSL_FIPS_VERSION2_CODE WOLFSSL_FIPS_VERSION_CODE
#elif !defined(HAVE_FIPS_VERSION_PATCH)
    #define WOLFSSL_FIPS_VERSION_CODE \
            WOLFSSL_MAKE_FIPS_VERSION3(HAVE_FIPS_VERSION, \
                                       HAVE_FIPS_VERSION_MINOR, 0)
    #define WOLFSSL_FIPS_VERSION2_CODE WOLFSSL_FIPS_VERSION_CODE
#else
    #define WOLFSSL_FIPS_VERSION_CODE \
            WOLFSSL_MAKE_FIPS_VERSION3(HAVE_FIPS_VERSION,\
                                       HAVE_FIPS_VERSION_MINOR, \
                                       HAVE_FIPS_VERSION_PATCH)
    #define WOLFSSL_FIPS_VERSION2_CODE \
            WOLFSSL_MAKE_FIPS_VERSION3(HAVE_FIPS_VERSION,\
                                       HAVE_FIPS_VERSION_MINOR, \
                                       0)
#endif

#define FIPS_VERSION_LT(major,minor) \
           (WOLFSSL_FIPS_VERSION2_CODE < WOLFSSL_MAKE_FIPS_VERSION(major,minor))
#define FIPS_VERSION_LE(major,minor) \
          (WOLFSSL_FIPS_VERSION2_CODE <= WOLFSSL_MAKE_FIPS_VERSION(major,minor))
#define FIPS_VERSION_EQ(major,minor) \
          (WOLFSSL_FIPS_VERSION2_CODE == WOLFSSL_MAKE_FIPS_VERSION(major,minor))
#define FIPS_VERSION_GE(major,minor) \
          (WOLFSSL_FIPS_VERSION2_CODE >= WOLFSSL_MAKE_FIPS_VERSION(major,minor))
#define FIPS_VERSION_GT(major,minor) \
           (WOLFSSL_FIPS_VERSION2_CODE > WOLFSSL_MAKE_FIPS_VERSION(major,minor))
#define FIPS_VERSION_NE(major,minor) \
          (WOLFSSL_FIPS_VERSION2_CODE != WOLFSSL_MAKE_FIPS_VERSION(major,minor))

#define FIPS_VERSION3_LT(major,minor,patch) \
    (WOLFSSL_FIPS_VERSION_CODE < WOLFSSL_MAKE_FIPS_VERSION3(major,minor,patch))
#define FIPS_VERSION3_LE(major,minor,patch) \
    (WOLFSSL_FIPS_VERSION_CODE <= WOLFSSL_MAKE_FIPS_VERSION3(major,minor,patch))
#define FIPS_VERSION3_EQ(major,minor,patch) \
    (WOLFSSL_FIPS_VERSION_CODE == WOLFSSL_MAKE_FIPS_VERSION3(major,minor,patch))
#define FIPS_VERSION3_GE(major,minor,patch) \
    (WOLFSSL_FIPS_VERSION_CODE >= WOLFSSL_MAKE_FIPS_VERSION3(major,minor,patch))
#define FIPS_VERSION3_GT(major,minor,patch) \
    (WOLFSSL_FIPS_VERSION_CODE > WOLFSSL_MAKE_FIPS_VERSION3(major,minor,patch))
#define FIPS_VERSION3_NE(major,minor,patch) \
    (WOLFSSL_FIPS_VERSION_CODE != WOLFSSL_MAKE_FIPS_VERSION3(major,minor,patch))

/* FIPS bundle builds (v5/v6/v7 and selftest) overlay the frozen module
 * files: their aes.h predates the aligned Aes allocator, so the
 * WC_ALLOC_AES/WC_FREE_AES/WC_ALLOC_XTS/WC_FREE_XTS macros from the
 * non-frozen aes.h are missing there, and likewise the frozen cmac.h has no
 * WC_ALLOC_CMAC/WC_FREE_CMAC. Provide the plain-allocator
 * fallback for those builds only.
 * The WC_ALIGNED_ALLOC marker is deliberately not defined:
 * it means the aligned allocator exists, which is false here, so cmac.h
 * takes its plain fallback. Macro bodies resolve Aes/XtsAes/XMALLOC/
 * DYNAMIC_TYPE_AES/Cmac/DYNAMIC_TYPE_CMAC at expansion time, so no forward declarations are
 * needed here. */
#if (defined(HAVE_FIPS) || defined(HAVE_SELFTEST)) && !FIPS_VERSION3_GE(8,0,0)
#define WC_ALLOC_AES(heap) \
    ((Aes*)XMALLOC(sizeof(Aes), (heap), DYNAMIC_TYPE_AES))
#define WC_FREE_AES(aes, heap) \
    do {XFREE((aes), (heap), DYNAMIC_TYPE_AES);} while (0)
#define WC_ALLOC_XTS(heap) \
    ((XtsAes*)XMALLOC(sizeof(XtsAes), (heap), DYNAMIC_TYPE_AES))
#define WC_FREE_XTS(aes, heap) \
    do {XFREE((aes), (heap), DYNAMIC_TYPE_AES);} while (0)
#define WC_ALLOC_CMAC(heap) \
    ((Cmac*)XMALLOC(sizeof(Cmac), (heap), DYNAMIC_TYPE_CMAC))
#define WC_FREE_CMAC(cmac, heap) \
    do {XFREE((cmac), (heap), DYNAMIC_TYPE_CMAC);} while (0)
#endif

/* dh.c is in-boundary before FIPS v7.0.0. */
#if defined(_WC_BUILDING_DH_C) && defined(HAVE_FIPS) && \
    FIPS_VERSION3_LT(7,0,0) && \
    !defined(FIPS_NO_WRAPPERS)
    #define FIPS_NO_WRAPPERS
#endif

/* SSP taint tracking: with WC_FIPS_HAVE_NATIVE_TAINT_TRACKING defined, the
 * fipsNotApproved member carries provenance/exposure bits (fips_test.h,
 * types.h, WC_FIPS_TAINT_*), and is maintained internal to the crypto
 * implementations.  The taint tracking matches the conditions for which the
 * FIPS layer returns WC_FIPS_NOT_APPROVED, and makes these semantics available
 * in fips=dev-no-post configurations (wrapperless).  FIPS v7.x line indicates
 * through its own wrapper-resident point checks instead. */
#if ((defined(HAVE_FIPS) && FIPS_VERSION3_GE(8,0,0) && \
      defined(WOLFSSL_FIPS_DEV_NO_POST)) || \
     defined(WC_FIPS_WANT_NATIVE_TAINT_TRACKING)) && \
     !defined(WC_FIPS_NO_NATIVE_TAINT_TRACKING)
    #define WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
#endif

/* FIPS <v7.1 excludes RNG extras. */
#if defined(HAVE_FIPS) && FIPS_VERSION3_LT(7,1,0) && \
    (defined(WC_RNG_EXTRAS) || \
     defined(WC_RNG_WANT_LOCK) ||  \
     defined(WC_RNG_WANT_RBGC) || \
     defined(WC_RNG_WANT_NEXT_SEED) || \
     defined(WC_RNG_WANT_POOL) || \
     defined(WC_RNG_WANT_FREE_HOOK) || \
     defined(WC_RNG_WANT_BANKREF_SUPPORT) || \
     defined(WC_RNG_WANT_DEBUG_STATS))
    #error FIPS v7.0 excludes RNG extras.
#endif

#if (defined(HAVE_FIPS) || defined(HAVE_SELFTEST)) &&   \
     !defined(WC_FIPS_186_5) && !defined(WC_FIPS_186_4)
    #if defined(HAVE_SELFTEST)
        #define WC_FIPS_186_4
    #elif FIPS_VERSION3_GE(7,0,0) && !defined(WOLFSSL_FIPS_READY)
        #define WC_FIPS_186_5
    #else
        #define WC_FIPS_186_4
    #endif
#endif
#if defined(WC_FIPS_186_4) && defined(WC_FIPS_186_5)
    #error Conflicting FIPS 186 settings.
#endif
#if (defined(WC_FIPS_186_4) || defined(WC_FIPS_186_5)) && \
        !defined(WC_FIPS_186_4_PLUS)
    #define WC_FIPS_186_4_PLUS
#endif
#if defined(WC_FIPS_186_5) && !defined(WC_FIPS_186_5_PLUS)
    #define WC_FIPS_186_5_PLUS
#endif

/*------------------------------------------------------------*/


/* make sure old RNG name is used with CTaoCrypt FIPS */
#ifdef HAVE_FIPS
    #if FIPS_VERSION_LT(2,0)
        #define WC_RNG RNG
    #else
        /* RNG needs to be defined to WC_RNG anytime another library on the
         * system or other set of headers included by wolfSSL already defines
         * RNG. Examples are:
         * wolfEngine, wolfProvider and potentially other use-cases */
        #if !defined(RNG) && !defined(NO_OLD_RNGNAME)
            #define RNG WC_RNG
        #endif
    #endif
    /* FIPS before v7 has no wc_RsaSetRNG() service, so no RSA blinding.
     * FIPS v8+ pairs with fips master, whose RSA KAT signs with a null
     * RNG: blinding stays off there until the module KAT provisions its
     * own blinding RNG (KatBlindRng, pending fips-side). */
    #if FIPS_VERSION3_LT(7,0,0) || FIPS_VERSION3_GE(8,0,0)
        #undef WC_RSA_BLINDING
    #endif
#endif

/* old FIPS has only AES_BLOCK_SIZE. */
#if !defined(NO_AES) && (defined(HAVE_SELFTEST) || \
     (defined(HAVE_FIPS) && FIPS_VERSION3_LT(6,0,0)))
    #define WC_AES_BLOCK_SIZE 16
#endif /* !NO_AES && (HAVE_SELFTEST || FIPS_VERSION3_LT(6,0,0)) */

#ifdef WOLFSSL_HARDEN_TLS
    #if WOLFSSL_HARDEN_TLS != 112 && WOLFSSL_HARDEN_TLS != 128
        #error "WOLFSSL_HARDEN_TLS must be defined either to 112 or 128 bits of security."
    #endif
#endif

/* Important build-time configuration messages may be saved.
 * Enable DEBUG_WOLFSSL and see wolfSSL_Init() for display. */
#define LIBWOLFSSL_CMAKE_OUTPUT ""

/* ---------------------------------------------------------------------------
 * Dual Algorithm Certificate Required Features.
 * ---------------------------------------------------------------------------
 */
#ifdef WOLFSSL_DUAL_ALG_CERTS
    #ifdef NO_RSA
        #error "Need RSA or else dual alg cert example will not work."
    #endif

    #ifndef HAVE_ECC
        #error "Need ECDSA or else dual alg cert example will not work."
    #endif

    #undef WOLFSSL_CERT_GEN
    #define WOLFSSL_CERT_GEN

    #undef WOLFSSL_CUSTOM_OID
    #define WOLFSSL_CUSTOM_OID

    #undef HAVE_OID_ENCODING
    #define HAVE_OID_ENCODING

    #undef WOLFSSL_CERT_EXT
    #define WOLFSSL_CERT_EXT

    #undef OPENSSL_EXTRA
    #define OPENSSL_EXTRA

    #undef HAVE_OID_DECODING
    #define HAVE_OID_DECODING
#endif /* WOLFSSL_DUAL_ALG_CERTS */

/* RFC 8737 id-pe-acmeIdentifier (TLS-ALPN-01) requires SHA-256. */
#if defined(WOLFSSL_ACME_OID) && defined(NO_SHA256)
    #undef WOLFSSL_ACME_OID
#endif


#if defined(_WIN32) && !defined(_M_X64) && \
    defined(HAVE_AESGCM) && defined(WOLFSSL_AESNI)

/* The _M_X64 macro is what's used in the headers for MSC to tell if it
 * has the 64-bit versions of the 128-bit integers available. If one is
 * building on 32-bit Windows with AES-NI, turn off the AES-GCMloop
 * unrolling. */

    #define AES_GCM_AESNI_NO_UNROLL
#endif

#ifdef IPHONE
    #define SIZEOF_LONG_LONG 8
#endif

#ifdef THREADX
    #define SIZEOF_LONG_LONG 8
#endif

#ifdef HAVE_NETX
    #ifdef NEED_THREADX_TYPES
        #include <types.h>
    #endif
    #include <nx_api.h>
#endif


#ifdef WOLFSSL_NDS
    #include <stddef.h>
    #define SIZEOF_LONG_LONG 8
    #define socklen_t int
    #define IPPROTO_UDP 17
    #define IPPROTO_TCP 6
    #define NO_WRITEV
#endif

#if defined(ARDUINO)
    #if defined(ESP32)
        #ifndef NO_ARDUINO_DEFAULT
            #define SIZEOF_LONG_LONG 8
            #ifdef FREERTOS
                #undef FREERTOS
            #endif

            #define WOLFSSL_LWIP
            #define NO_WRITEV
            #define NO_WOLFSSL_DIR
            #define WOLFSSL_NO_CURRDIR

            #define TFM_TIMING_RESISTANT
            #define ECC_TIMING_RESISTANT
            #define WC_RSA_BLINDING
            #define WC_NO_CACHE_RESISTANT
        #endif /* !NO_ARDUINO_DEFAULT */
    #elif defined(__arm__)
            #define NO_WRITEV
            #define NO_WOLFSSL_DIR
            #define WOLFSSL_NO_CURRDIR
    #elif defined(OTHERBOARD)
        /* TODO: define other Arduino boards here */
    #endif
#endif

#if defined(WOLFSSL_ESPIDF)
    #define SIZEOF_LONG_LONG 8

    #ifndef WOLFSSL_MAX_ERROR_SZ
        /* Espressif paths can be quite long. Ensure error prints full path. */
        #define WOLFSSL_MAX_ERROR_SZ 200
    #endif

    #ifndef ERROR_QUEUE_MAX
        /* ESP-IDF builds usually use the global error queue, where each
         * error holds two WOLFSSL_MAX_ERROR_SZ strings. Once full, new errors
         * are dropped until the app reads errors with ERR_get_error*() or
         * ERR_print_errors*(), or calls ERR_clear_error(). Checks of the
         * newest error, such as PEM end-of-input, then see an old one. */
        #define ERROR_QUEUE_MAX 16
    #endif

    /* Debug message do not need an additional LF for ESP_LOG */
    #define WOLFSSL_DEBUG_LINE_ENDING ""

    /* Parse any Kconfig / menuconfig items into wolfSSL macro equivalents.
     * Macros may or may not be defined. If defined, they may have a value of
     *
     *   0 - not enabled (also the equivalent of not defined)
     *   1 - enabled
     *
     * The naming convention is generally an exact match of wolfSSL macros
     * in the Kconfig file. At cmake time, the Kconfig is processed and an
     * sdkconfig.h file is created by the ESP-IDF. Any configured options are
     * named CONFIG_[Kconfig name] and thus CONFIG_[macro name]. Those that
     * are expected to be ESP-IDF specific and may be ambiguous can named
     * with an ESP prefix, for example CONFIG_[ESP_(Kconfig name)]
     *
     * Note there are some inconsistent macro names that may have been
     * used in the esp-wolfssl or other places in the ESP-IDF. They should
     * be always be included for backward compatibility.
     *
     * See also: Espressif api-reference kconfig docs.
     *
     * These settings should be checked and assigned wolfssl equivalents before
     * any others.
     *
     * Only the actual config settings should be defined here. Any others that
     * may be application specific should be conditionally defined in the
     * respective user_settings.h file.
     *
     * See the template example for reference:
     * https://github.com/wolfSSL/wolfssl/tree/master/IDE/Espressif/ESP-IDF/examples/template
     *
     * Reminder that by the time we are here, the user_settings.h has already
     * been processed. The following settings are additive; Enabled settings
     * from user_settings are not disabled here.
     */
    #if defined(CONFIG_ESP_WOLFSSL_TEST_LOOP) && \
                CONFIG_ESP_WOLFSSL_TEST_LOOP
        #define            WOLFSSL_TEST_LOOP 1
    #else
        #define            WOLFSSL_TEST_LOOP 0
    #endif
    #if (defined(CONFIG_DEBUG_WOLFSSL) &&             \
                 CONFIG_DEBUG_WOLFSSL) ||             \
        (defined(CONFIG_ESP_WOLFSSL_DEBUG_WOLFSSL) && \
                 CONFIG_ESP_WOLFSSL_DEBUG_WOLFSSL  )
        #define                     DEBUG_WOLFSSL
    #endif
    #if defined(CONFIG_ESP_WOLFSSL_ENABLE_WOLFSSH) && \
                CONFIG_ESP_WOLFSSL_ENABLE_WOLFSSH
        #define            WOLFSSL_ENABLE_WOLFSSH
    #endif
    #if (defined(CONFIG_TEST_ESPIDF_ALL_WOLFSSL) && \
                 CONFIG_TEST_ESPIDF_ALL_WOLFSSL   )
        #define         TEST_ESPIDF_ALL_WOLFSSL
    #endif
    #if (defined(CONFIG_WOLFSSL_ALT_CERT_CHAINS) && \
                 CONFIG_WOLFSSL_ALT_CERT_CHAINS   )
        #define         WOLFSSL_ALT_CERT_CHAINS
    #endif
    #if defined(CONFIG_WOLFSSL_ASN_ALLOW_0_SERIAL) && \
                CONFIG_WOLFSSL_ASN_ALLOW_0_SERIAL
        #define        WOLFSSL_ASN_ALLOW_0_SERIAL
    #endif
    #if defined(CONFIG_WOLFSSL_NO_ASN_STRICT) && \
                CONFIG_WOLFSSL_NO_ASN_STRICT
        #define        WOLFSSL_NO_ASN_STRICT
    #endif
    #if defined(CONFIG_WOLFSSL_DEBUG_CERT_BUNDLE) && \
                CONFIG_WOLFSSL_DEBUG_CERT_BUNDLE
        #define        WOLFSSL_DEBUG_CERT_BUNDLE
    #endif
    #if defined(CONFIG_USE_WOLFSSL_ESP_SDK_TIME) && \
                CONFIG_USE_WOLFSSL_ESP_SDK_TIME
        #define        USE_WOLFSSL_ESP_SDK_TIME
    #endif
    #if defined(CONFIG_USE_WOLFSSL_ESP_SDK_WIFI) && \
                CONFIG_USE_WOLFSSL_ESP_SDK_WIFI
        #define        USE_WOLFSSL_ESP_SDK_WIFI
    #endif
    #if defined(CONFIG_WOLFSSL_APPLE_HOMEKIT) && \
                CONFIG_WOLFSSL_APPLE_HOMEKIT
        #define        WOLFSSL_APPLE_HOMEKIT
    #endif
    #if defined(CONFIG_ESP_WOLFSSL_DEBUG_ESP_HW_MULTI_RSAMAX_BITS) && \
                CONFIG_ESP_WOLFSSL_DEBUG_ESP_HW_MULTI_RSAMAX_BITS
        #define            WOLFSSL_DEBUG_ESP_HW_MULTI_RSAMAX_BITS
    #endif
    #if defined(CONFIG_ESP_WOLFSSL_DEBUG_ESP_HW_MOD_RSAMAX_BITS) && \
                CONFIG_ESP_WOLFSSL_DEBUG_ESP_HW_MOD_RSAMAX_BITS
        #define            WOLFSSL_DEBUG_ESP_HW_MOD_RSAMAX_BITS
    #endif

    #if defined(CONFIG_TLS_STACK_WOLFSSL)
        /* When using ESP-TLS, some old algorithms such as SHA1 are no longer
         * enabled in wolfSSL, except for the OpenSSL compatibility. So enable
         * that here: */
        #define OPENSSL_EXTRA
    #endif

    /* Optional Apple HomeKit support. See below for related sanity checks. */
    #if defined(WOLFSSL_APPLE_HOMEKIT)
        /* SRP is known to need 8K; slow on some devices */
        #undef  FP_MAX_BITS
        #define FP_MAX_BITS (8192 * 2)
        #define WOLFCRYPT_HAVE_SRP
        #define HAVE_CHACHA
        #define HAVE_POLY1305
        #define WOLFSSL_BASE64_ENCODE
        #define HAVE_HKDF
        #define WOLFSSL_SHA512
     #endif

    /* Enable benchmark code via menuconfig, or when not otherwise disable: */
    #ifdef CONFIG_ESP_WOLFSSL_ENABLE_BENCHMARK
        #ifdef NO_CRYPT_BENCHMARK
            #pragma message("Benchmark conflict:")
            #pragma message("-- NO_CRYPT_BENCHMARK defined.")
            #pragma message("-- CONFIG_WOLFSSL_ENABLE_BENCHMARK also defined.")
            #pragma message("-- NO_CRYPT_BENCHMARK will be undefined.")
            #undef NO_CRYPT_BENCHMARK
        #endif
    #endif

    #if !defined(NO_CRYPT_BENCHMARK) || \
         defined(CONFIG_ESP_WOLFSSL_ENABLE_BENCHMARK)

        #define BENCH_EMBEDDED
        #define WOLFSSL_BENCHMARK_FIXED_UNITS_KB

        /* See wolfcrypt/benchmark/benchmark.c for debug and other settings: */

        /* Turn on benchmark timing debugging (CPU Cycles, RTOS ticks, etc) */
        #ifdef CONFIG_ESP_DEBUG_WOLFSSL_BENCHMARK_TIMING
            #define DEBUG_WOLFSSL_BENCHMARK_TIMING
        #endif

        /* Turn on timer debugging (used when CPU cycles not available) */
        #ifdef CONFIG_ESP_WOLFSSL_BENCHMARK_TIMER_DEBUG
            #define WOLFSSL_BENCHMARK_TIMER_DEBUG
        #endif
    #endif

    /* Typically only used in tests, but available to all apps is
     * the "enable all" feature: */
    #if defined(TEST_ESPIDF_ALL_WOLFSSL)
        #define WOLFSSL_MD2
        #define HAVE_BLAKE2B
        #define HAVE_BLAKE2S

        #define WC_RC2
        #define WOLFSSL_ALLOW_RC4

        #define HAVE_POLY1305

        #define WOLFSSL_AES_128
        #define WOLFSSL_AES_OFB
        #define WOLFSSL_AES_CFB
        #define WOLFSSL_AES_XTS

        /* #define WC_SRTP_KDF */
        /* TODO Causes failure with Espressif AES HW Enabled */
        /* #define HAVE_AES_ECB */
        /* #define HAVE_AESCCM  */
        /* TODO sanity check when missing HAVE_AES_ECB */
        #define WOLFSSL_WOLFSSH

        #define HAVE_AESGCM
        #define WOLFSSL_AES_COUNTER

        #define HAVE_FFDHE
        #define HAVE_FFDHE_2048
        #if defined(CONFIG_IDF_TARGET_ESP8266)
            /* TODO Full size SRP is disabled on the ESP8266 at this time.
             * Low memory issue? */
            #define WOLFCRYPT_HAVE_SRP
            /* MIN_FFDHE_FP_MAX_BITS = (MIN_FFDHE_BITS * 2); see settings.h */
            #define FP_MAX_BITS MIN_FFDHE_FP_MAX_BITS
        #elif defined(CONFIG_IDF_TARGET_ESP32)   || \
              defined(CONFIG_IDF_TARGET_ESP32S2) || \
              defined(CONFIG_IDF_TARGET_ESP32S3)
            #define WOLFCRYPT_HAVE_SRP
            #define FP_MAX_BITS (8192 * 2)
        #elif defined(CONFIG_IDF_TARGET_ESP32C3) || \
              defined(CONFIG_IDF_TARGET_ESP32H2)
            /* SRP Known to be working on this target::*/
            #define WOLFCRYPT_HAVE_SRP
            #define FP_MAX_BITS (8192 * 2)
        #else
            /* For everything else, give a try and see if SRP working: */
            #define WOLFCRYPT_HAVE_SRP
            #define FP_MAX_BITS (8192 * 2)
        #endif

        #define HAVE_DH

        /* TODO: there may be a problem with HAVE_CAMELLIA with HW AES disabled.
         * Do not define NO_WOLFSSL_ESP32_CRYPT_AES when enabled: */
        /* #define HAVE_CAMELLIA */

        /* DSA requires old SHA */
        #define HAVE_DSA

        /* Needs SHA512 ? */
        #define HAVE_HPKE

        /* Not for Espressif? */
        #if defined(CONFIG_IDF_TARGET_ESP32C2) || \
            defined(CONFIG_IDF_TARGET_ESP8684) || \
            defined(CONFIG_IDF_TARGET_ESP32H2) || \
            defined(CONFIG_IDF_TARGET_ESP8266)

            #if defined(CONFIG_IDF_TARGET_ESP8266)
                #undef HAVE_ECC
                #undef HAVE_ECC_CDH
                #undef HAVE_CURVE25519

                #ifdef HAVE_CHACHA
                    #error "HAVE_CHACHA not supported on ESP8266"
                #endif
                #ifdef HAVE_XCHACHA
                    #error "HAVE_XCHACHA not supported on ESP8266"
                #endif
            #else
                #define HAVE_XCHACHA
                #define HAVE_CHACHA
                /* TODO Not enabled at this time, needs further testing:
                 *   #define WC_SRTP_KDF
                 *   #define HAVE_COMP_KEY
                 *   #define WOLFSSL_HAVE_XMSS
                 */
            #endif
            /* TODO AES-EAX needs stesting on this platform */

            /* Optionally disable DH
             *   #undef HAVE_DH
             *   #undef HAVE_FFDHE
             */

            /* ECC_SHAMIR out of memory on ESP32-C2 during ECC  */
            #ifndef HAVE_ECC
                #define ECC_SHAMIR
            #endif
        #else
            #define WOLFSSL_AES_EAX

            #define ECC_SHAMIR
        #endif

        /* Only for WOLFSSL_IMX6_CAAM / WOLFSSL_QNX_CAAM ? */
        /* #define WOLFSSL_CAAM      */
        /* #define WOLFSSL_CAAM_BLOB */

        #define WOLFSSL_AES_SIV
        #define WOLFSSL_CMAC

        #define WOLFSSL_CERT_PIV

        /* HAVE_SCRYPT may turn on HAVE_PBKDF2 see settings.h */
        /* #define HAVE_SCRYPT */
        #define SCRYPT_TEST_ALL
        #define HAVE_X963_KDF
    #endif

    /* Optionally enable some wolfSSH settings via compiler def or Kconfig */
    #if defined(ESP_ENABLE_WOLFSSH)
        /* The default SSH Windows size is massive for an embedded target.
         * Limit it: */
        #define DEFAULT_WINDOW_SZ 2000

        /* These may be defined in cmake for other examples: */
        #undef  WOLFSSH_TERM
        #define WOLFSSH_TERM

        #if defined(CONFIG_ESP_WOLFSSL_DEBUG_WOLFSSH)
            /* wolfSSH debugging enabled via Kconfig / menuconfig */
            #undef  DEBUG_WOLFSSH
            #define DEBUG_WOLFSSH
        #endif

        #undef  WOLFSSL_KEY_GEN
        #define WOLFSSL_KEY_GEN

        #undef  WOLFSSL_PTHREADS
        #define WOLFSSL_PTHREADS

        #define WOLFSSH_TEST_SERVER
        #define WOLFSSH_TEST_THREADING

    #endif /* ESP_ENABLE_WOLFSSH */

    /* ML-KEM.  */
    #ifdef CONFIG_ESP_WOLFSSL_ENABLE_KYBER
        #define CONFIG_ESP_WOLFSSL_ENABLE_MLKEM
    #endif
    #ifdef CONFIG_ESP_WOLFSSL_ENABLE_MLKEM
        /* Kyber typically needs a minimum 10K stack */
        #define WOLFSSL_HAVE_MLKEM
        #define WOLFSSL_SHA3
        #if defined(CONFIG_IDF_TARGET_ESP8266)
            /* With limited RAM, we'll disable some of the Kyber sizes: */
            #define WOLFSSL_NO_ML_KEM_1024
            #define WOLFSSL_NO_ML_KEM_768
            #define NO_SESSION_CACHE
        #endif
    #endif

    #ifndef NO_ESPIDF_DEFAULT
        #define FREERTOS
        #define WOLFSSL_LWIP
        #define NO_WRITEV
        #define NO_WOLFSSL_DIR
        #define WOLFSSL_NO_CURRDIR

        #define TFM_TIMING_RESISTANT
        #define ECC_TIMING_RESISTANT

        /* WC_RSA_BLINDING takes up extra space! */
        #define WC_RSA_BLINDING

        /* Cache Resistant features are  on by default, but has performance
         * penalty on embedded systems. May not be needed here. Disabled: */
        #define WC_NO_CACHE_RESISTANT
    #endif /* !WOLFSSL_ESPIDF_NO_DEFAULT */

    #if defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA384) && \
       !defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512)
        #error "NO_WOLFSSL_ESP32_CRYPT_HASH_SHA384 cannot be defined without" \
               "NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512 (enable or disable both)"
    #endif
    #if defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512) && \
       !defined(NO_WOLFSSL_ESP32_CRYPT_HASH_SHA384)
        #error "NO_WOLFSSL_ESP32_CRYPT_HASH_SHA512 cannot be defined without" \
               "NO_WOLFSSL_ESP32_CRYPT_HASH_SHA384 (enable or disable both)"
    #endif
#if defined(WOLFSSL_ESPWROOM32)
    /* WOLFSSL_ESPWROOM32 is a legacy macro gate.
    ** Not be be confused with WOLFSSL_ESPWROOM32SE, naming a specific board */
    #undef WOLFSSL_ESP32
    #define WOLFSSL_ESP32
#endif

#if defined(NO_ESP32WROOM32_CRYPT)
    #undef NO_ESP32WROOM32_CRYPT
    #define NO_ESP32_CRYPT
    #error "Please use NO_ESP32_CRYPT not NO_ESP32WROOM32_CRYPT"
#endif

#if defined(NO_WOLFSSL_ESP32WROOM32_CRYPT_HASH)
    #undef NO_WOLFSSL_ESP32WROOM32_CRYPT_HASH
    #define NO_WOLFSSL_ESP32_CRYPT_HASH
    #error "Please use NO_WOLFSSL_ESP32_CRYPT_HASH not NO_ESP32WROOM32_CRYPT"
#endif

#if defined(NO_WOLFSSL_ESP32WROOM32_CRYPT_AES)
    #undef NO_WOLFSSL_ESP32WROOM32_CRYPT_AES
    #define NO_WOLFSSL_ESP32_CRYPT_AES
    #error "Please use NO_WOLFSSL_ESP32_CRYPT_AES" \
           " not " "NO_WOLFSSL_ESP32WROOM32_CRYPT_AES"
#endif

#if defined(NO_WOLFSSL_ESP32WROOM32_CRYPT_RSA_PRI)
    #undef NO_WOLFSSL_ESP32WROOM32_CRYPT_RSA_PRI
    #define NO_WOLFSSL_ESP32_CRYPT_RSA_PRI
    #error "Please use NO_WOLFSSL_ESP32_CRYPT_RSA_PRI" \
           " not " "NO_WOLFSSL_ESP32WROOM32_CRYPT_RSA_PRI"
#endif

#if defined(WOLFSSL_ESP32) || defined(WOLFSSL_ESPWROOM32SE)
    #ifndef NO_ESP32_CRYPT
        #define WOLFSSL_ESP32_CRYPT
        #if defined(ESP32_USE_RSA_PRIMITIVE) && \
            !defined(NO_WOLFSSL_ESP32_CRYPT_RSA_PRI)
            #define WOLFSSL_ESP32_CRYPT_RSA_PRI
            #define WOLFSSL_SMALL_STACK
        #endif
    #endif

    #if defined(WOLFSSL_SP_RISCV32)
        #if defined(CONFIG_IDF_TARGET_ESP32C2) || \
            defined(CONFIG_IDF_TARGET_ESP32C3) || \
            defined(CONFIG_IDF_TARGET_ESP32C5) || \
            defined(CONFIG_IDF_TARGET_ESP32C6)
            /* ok, only the known C2, C3, C5, C6 chips allowed */
        #else
            #error "WOLFSSL_SP_RISCV32 can only be used on RISC-V architecture"
        #endif
    #endif
    #if defined(WOLFSSL_SM2) || defined(WOLFSSL_SM3) || defined(WOLFSSL_SM4)
        /* SM settings */
        #undef  WOLFSSL_BASE16
        #define WOLFSSL_BASE16 /* required for WOLFSSL_SM2 */

        #undef  WOLFSSL_SM4_ECB
        #define WOLFSSL_SM4_ECB

        #undef  WOLFSSL_SM4_CBC
        #define WOLFSSL_SM4_CBC

        #undef  WOLFSSL_SM4_CTR
        #define WOLFSSL_SM4_CTR

        #undef  WOLFSSL_SM4_GCM
        #define WOLFSSL_SM4_GCM

        #undef  WOLFSSL_SM4_CCM
        #define WOLFSSL_SM4_CCM

        #undef  HAVE_POLY1305
        #define HAVE_POLY1305

        #undef  HAVE_CHACHA
        #define HAVE_CHACHA

        #undef  HAVE_AESGCM
        #define HAVE_AESGCM
    #endif /* SM */

#endif /* defined(WOLFSSL_ESP32) || defined(WOLFSSL_ESPWROOM32SE) */
    /* Final device-specific hardware settings. user_settings.h loaded above. */

    /* Counters for RSA wait timeout. CPU and frequency specific. */
    #define ESP_RSA_WAIT_TIMEOUT_CNT          0x000020
    #if defined(CONFIG_IDF_TARGET_ESP32) || defined(WOLFSSL_ESPWROOM32SE)
        #ifndef ESP_RSA_TIMEOUT_CNT
            #define ESP_RSA_TIMEOUT_CNT      0x349F00
        #endif
    #elif defined(CONFIG_IDF_TARGET_ESP32S2)
        #ifndef ESP_RSA_TIMEOUT_CNT
            #define ESP_RSA_TIMEOUT_CNT      0x349F00
        #endif
    #elif defined(CONFIG_IDF_TARGET_ESP32S3)
        #ifndef ESP_RSA_TIMEOUT_CNT
            /* Observed: 0xAE8C8F @ 80MHz */
            #define ESP_RSA_TIMEOUT_CNT      0xAF0000
        #endif
    #elif defined(CONFIG_IDF_TARGET_ESP32C2)
        /* See also CONFIG_IDF_TARGET_ESP8684 equivalent */
        #ifndef ESP_RSA_TIMEOUT_CNT
            #define ESP_RSA_TIMEOUT_CNT      0x349F00
        #endif
    #elif defined(CONFIG_IDF_TARGET_ESP32C3)
        #ifndef ESP_RSA_TIMEOUT_CNT
            /* Observed: 0x2624B2 @ 80MHz */
            #define ESP_RSA_TIMEOUT_CNT      0x280000
        #endif
    #elif defined(CONFIG_IDF_TARGET_ESP32C6)
        #ifndef ESP_RSA_TIMEOUT_CNT
            /* Observed: 144323 @ 80MHz */
            #define ESP_RSA_TIMEOUT_CNT      0x160000
        #endif
    #elif defined(CONFIG_IDF_TARGET_ESP32H2)
        #ifndef ESP_RSA_TIMEOUT_CNT
            #define ESP_RSA_TIMEOUT_CNT      0x349F00
        #endif
    #elif defined(CONFIG_IDF_TARGET_ESP8266)
        #ifndef ESP_RSA_TIMEOUT_CNT
            #define ESP_RSA_TIMEOUT_CNT      0x349F00
        #endif
    #elif defined(CONFIG_IDF_TARGET_ESP8684)
        /* See also CONFIG_IDF_TARGET_ESP8684 equivalent */
        #ifndef ESP_RSA_TIMEOUT_CNT
            #define ESP_RSA_TIMEOUT_CNT      0x349F00
        #endif
    #else
        #ifndef ESP_RSA_TIMEOUT_CNT
            #define ESP_RSA_TIMEOUT_CNT      0x349F00
        #endif
    #endif
#endif /* WOLFSSL_ESPIDF */

#if defined(WOLFSSL_RENESAS_TSIP)
    #define TSIP_TLS_HMAC_KEY_INDEX_WORDSIZE 64
    #define TSIP_TLS_MASTERSECRET_SIZE       80   /* 20 words */
    #define TSIP_TLS_ENCPUBKEY_SZ_BY_CERTVRFY 560 /* in byte  */

    #ifdef WOLF_CRYPTO_CB
        /* make sure RSA padding callbacks are enabled */
        #define WOLF_CRYPTO_CB_RSA_PAD
    #endif
#endif /* WOLFSSL_RENESAS_TSIP */

#if !defined(WOLFSSL_NO_HASH_RAW) && defined(WOLFSSL_RENESAS_RX64_HASH)
    /* RAW hash function APIs are not implemented with RX64 hardware acceleration */
    #define WOLFSSL_NO_HASH_RAW
#endif

#if defined(WOLFSSL_RENESAS_SCEPROTECT)
    #define FSPSM_TLS_MASTERSECRET_SIZE         80  /* 20 words */
    #define TSIP_TLS_HMAC_KEY_INDEX_WORDSIZE  64
    #define TSIP_TLS_ENCPUBKEY_SZ_BY_CERTVRFY 560   /* in bytes */
    #define FSPSM_TLS_CLIENTRANDOM_SZ           36  /* in bytes */
    #define FSPSM_TLS_SERVERRANDOM_SZ           36  /* in bytes */
    #define FSPSM_TLS_ENCRYPTED_ECCPUBKEY_SZ    96  /* in bytes */

    #define WOLFSSL_RENESAS_FSPSM_ECC
    #if defined(WOLFSSL_RENESAS_FSPSM_ECC)
        #define HAVE_PK_CALLBACKS
        /* #define DEBUG_PK_CB */
    #endif
#endif
#if defined(WOLFSSL_RENESAS_RA6M3G) || defined(WOLFSSL_RENESAS_RA6M3) ||\
              defined(WOLFSSL_RENESAS_RA6M4)
    /* settings in user_settings.h */
#endif

#if defined(WOLFSSL_RENESAS_RSIP) && !defined(NO_WOLFSSL_RENESAS_FSPSM_HASH)
    /* The Renesas FSPSM hash context has no software digest[] state field and
     * the device computes each SHA-512 variant (SHA-384, SHA-512/224,
     * SHA-512/256) natively. Disable the cryptocb fallback that reuses the
     * generic SHA-512 callback for the variants: it relies on a digest[] IV in
     * the context (absent here, so it would not compile) and assumes the
     * backend exposes its hash state, which a device that keeps state
     * internally does not. */
    #ifndef WOLF_CRYPTO_CB_NO_SHA512_FALLBACK
        #define WOLF_CRYPTO_CB_NO_SHA512_FALLBACK
    #endif
#endif

#if defined(WOLFSSL_LWIP_NATIVE) || \
    defined(HAVE_LWIP_NATIVE) /* using LwIP native TCP socket */
    #undef WOLFSSL_USER_IO
    #define WOLFSSL_USER_IO

    #if defined(HAVE_LWIP_NATIVE)
    #define WOLFSSL_LWIP
    #define NO_WRITEV
    #define SINGLE_THREADED
    #define NO_FILESYSTEM
    #endif
#endif

#if defined(WOLFSSL_CONTIKI) || defined(WOLFSSL_UIP)
    #error "Contiki support has been removed"
#endif

#if defined(WOLFSSL_IAR_ARM) || defined(WOLFSSL_ROWLEY_ARM)
    #define NO_MAIN_DRIVER
    #define SINGLE_THREADED
    #if !defined(USE_CERT_BUFFERS_2048) && !defined(USE_CERT_BUFFERS_4096)
        #define USE_CERT_BUFFERS_1024
    #endif
    #define BENCH_EMBEDDED
    #define NO_FILESYSTEM
    #define NO_WRITEV
    #define WOLFSSL_USER_IO
    #define BENCH_EMBEDDED
#endif

#ifdef MICROCHIP_PIC32
    /* #define WOLFSSL_MICROCHIP_PIC32MZ */
    #define SIZEOF_LONG_LONG 8
    #define SINGLE_THREADED
    #ifndef MICROCHIP_TCPIP_BSD_API
        #define WOLFSSL_USER_IO
    #endif
    #define NO_WRITEV
    #define NO_DEV_RANDOM
    #define NO_FILESYSTEM
    #define TFM_TIMING_RESISTANT
#endif

#ifdef WOLFSSL_MICROCHIP_PIC32MZ
    #define WOLFSSL_HAVE_MIN
    #define WOLFSSL_HAVE_MAX

    #ifndef NO_PIC32MZ_CRYPT
        #define WOLFSSL_PIC32MZ_CRYPT
    #endif
    #ifndef NO_PIC32MZ_RNG
        #define WOLFSSL_PIC32MZ_RNG
    #endif
    #ifndef NO_PIC32MZ_HASH
        #define WOLFSSL_PIC32MZ_HASH
    #endif
#endif

#ifdef MICROCHIP_TCPIP_V5
    /* include timer functions */
    #include "TCPIP Stack/TCPIP.h"
#endif

#ifdef MICROCHIP_TCPIP
    /* include timer, NTP functions */
    #ifdef MICROCHIP_MPLAB_HARMONY
        #include "tcpip/tcpip.h"
    #else
        #include "system/system_services.h"
        #include "tcpip/sntp.h"
    #endif
#endif

#if defined(WOLFSSL_ATECC508A) || \
    defined(WOLFSSL_MICROCHIP_TA100)
    /* backwards compatibility */
#ifndef WOLFSSL_ATECC_NO_ECDH_ENC
    #define WOLFSSL_ATECC_ECDH_ENC
#endif
    #ifdef WOLFSSL_ATECC508A_DEBUG
        #define WOLFSSL_ATECC_DEBUG
    #endif
#endif

#ifdef MBED
    #define WOLFSSL_USER_IO
    #define NO_FILESYSTEM
    #define NO_CERTS
    #if !defined(USE_CERT_BUFFERS_2048) && !defined(USE_CERT_BUFFERS_4096)
        #define USE_CERT_BUFFERS_1024
    #endif
    #define NO_WRITEV
    #define NO_DEV_RANDOM
    #define NO_SHA512
    #define NO_DH
    /* Allows use of DH with fixed points if uncommented and NO_DH is removed */
    /* WOLFSSL_DH_CONST */
    #define NO_DSA
    #define HAVE_ECC
    #define NO_SESSION_CACHE
    #define WOLFSSL_CMSIS_RTOS
#endif


#ifdef WOLFSSL_EROAD
    #error "WOLFSSL_EROAD support has been removed"
#endif

#if defined(WOLFSSL_PICOTCP) || defined(WOLFSSL_PICOTCP_DEMO)
    #error "picoTCP support has been removed"
#endif

#ifdef FREERTOS_WINSIM
    #define FREERTOS
    #define USE_WINDOWS_API
#endif


#ifdef WOLFSSL_VXWORKS
    /* VxWorks simulator incorrectly detects building for i386 */
    #ifdef VXWORKS_SIM
        #define TFM_NO_ASM
    #endif
    /* For VxWorks pthreads wrappers for mutexes uncomment the next line. */
    /* #define WOLFSSL_PTHREADS */
    #define WOLFSSL_HAVE_MIN
    #define WOLFSSL_HAVE_MAX
    #define NO_MAIN_DRIVER
    #define NO_DEV_RANDOM
    #define NO_WRITEV
    #define HAVE_STRINGS_H
#endif


#ifdef INTEL_GALILEO
    #error "INTEL_GALILEO support has been removed"
#endif

#ifdef WOLFSSL_ARDUINO
    /* Define WOLFSSL_USER_IO here to avoid check in internal.c */
    #define WOLFSSL_USER_IO

    #define NO_WRITEV
    #define NO_WOLFSSL_DIR
    #define SINGLE_THREADED
    #define NO_DEV_RANDOM
    #if defined(ESP32)
        /* boards with has time.h compatibility */
    #elif defined(__arm__)
        /* TODO is time really missing from Arduino Due? */
        /* This is a brute-force solution to make it work: */
        #define NO_ASN_TIME
    #else
        #define TIME_OVERRIDES
        #ifndef XTIME
            #error "Must define XTIME externally see porting guide"
            /* https://www.wolfssl.com/docs/porting-guide/ */
        #endif
        #ifndef XGMTIME
            #error "Must define XGMTIME externally see porting guide"
            /* https://www.wolfssl.com/docs/porting-guide/ */
        #endif
    #endif

    #define HAVE_ECC
    #define NO_DH
    #define NO_SESSION_CACHE
#endif


#ifdef WOLFSSL_UTASKER
    /* uTasker configuration - used for fnRandom() */
    #include "config.h"

    #define SINGLE_THREADED
    #define NO_WOLFSSL_DIR
    #define WOLFSSL_HAVE_MIN
    #define NO_WRITEV

    #define HAVE_ECC
    #define ALT_ECC_SIZE
    #define TFM_TIMING_RESISTANT
    #define ECC_TIMING_RESISTANT

    /* used in wolfCrypt test */
    #define NO_MAIN_DRIVER
    #define USE_CERT_BUFFERS_2048

    /* uTasker port uses RAW sockets, use I/O callbacks
     * See wolfSSL uTasker example for sample callbacks */
    #define WOLFSSL_USER_IO

    /* uTasker filesystem not ported  */
    #define NO_FILESYSTEM

    /* uTasker RNG is abstracted, calls HW RNG when available */
    #define CUSTOM_RAND_GENERATE    fnRandom
    #define CUSTOM_RAND_TYPE        unsigned short

    /* user needs to define XTIME to function that provides
     * seconds since Unix epoch */
    #ifndef XTIME
        #error XTIME must be defined in wolfSSL user_settings.h
        /* #define XTIME fnSecondsSinceEpoch */
    #endif

    /* use uTasker std library replacements where available */
    #define STRING_USER
    #define XMEMCPY(d,s,l)         uMemcpy((d),(s),(l))
    #define XMEMSET(b,c,l)         uMemset((b),(c),(l))
    #define XMEMCMP(s1,s2,n)       uMemcmp((s1),(s2),(n))
    #define XMEMMOVE(d,s,l)        memmove((d),(s),(l))

    #define XSTRLEN(s1)            uStrlen((s1))
    #define XSTRNCPY(s1,s2,n)      strncpy((s1),(s2),(n))
    #define XSTRSTR(s1,s2)         strstr((s1),(s2))
    #define XSTRNSTR(s1,s2,n)      wolfSSL_strnstr((s1),(s2),(n))
    #define XSTRNCMP(s1,s2,n)      strncmp((s1),(s2),(n))
    #define XSTRNCAT(s1,s2,n)      strncat((s1),(s2),(n))
    #define XSTRNCASECMP(s1,s2,n)  _strnicmp((s1),(s2),(n))
    #if defined(WOLFSSL_CERT_EXT) || defined(OPENSSL_EXTRA) || \
        defined(OPENSSL_ALL) || defined(HAVE_ALPN)
        #define XSTRTOK            strtok_r
    #endif
#endif

#ifdef WOLFSSL_EMBOS
    #define NO_FILESYSTEM           /* Not ported at this time */
    #define USE_CERT_BUFFERS_2048   /* use when NO_FILESYSTEM */
    #define NO_MAIN_DRIVER
    #define NO_RC4
#endif

#ifdef WOLFSSL_RIOT_OS
    #define TFM_NO_ASM
    #define NO_FILESYSTEM
    #define USE_CERT_BUFFERS_2048
    #if defined(WOLFSSL_GNRC) && !defined(WOLFSSL_DTLS)
        #define WOLFSSL_DTLS
    #endif
#endif

#ifdef WOLFSSL_CHIBIOS
    /* ChibiOS definitions. This file is distributed with chibiOS. */
    #include "wolfssl_chibios.h"
#endif

#ifdef WOLFSSL_PB
    /* PB is using older 1.2 version of Nucleus */
    #undef WOLFSSL_NUCLEUS
    #define WOLFSSL_NUCLEUS_1_2
#endif

#ifdef WOLFSSL_NUCLEUS_1_2
    #define NO_WRITEV
    #define NO_WOLFSSL_DIR

    #if !defined(NO_ASN_TIME) && !defined(USER_TIME)
        #error User must define XTIME, see manual
    #endif

    #if !defined(XMALLOC_OVERRIDE) && !defined(XMALLOC_USER)
        extern void* nucleus_malloc(unsigned long size, void* heap, int type);
        extern void* nucleus_realloc(void* ptr, unsigned long size, void* heap,
                                     int type);
        extern void  nucleus_free(void* ptr, void* heap, int type);

        #define XMALLOC(s, h, type)  nucleus_malloc((s), (h), (type))
        #define XREALLOC(p, n, h, t) nucleus_realloc((p), (n), (h), (t))
        #define XFREE(p, h, type)    nucleus_free((p), (h), (type))
    #endif
#endif

#ifdef WOLFSSL_NRF5x
        #define SIZEOF_LONG 4
        #define SIZEOF_LONG_LONG 8
        #define NO_DEV_RANDOM
        #define NO_FILESYSTEM
        #define NO_MAIN_DRIVER
        #define NO_WRITEV
        #define SINGLE_THREADED
        #define TFM_TIMING_RESISTANT
        #define WOLFSSL_NRF51
        #define WOLFSSL_USER_IO
        #define NO_SESSION_CACHE
#endif

#ifdef WOLFSSL_NRF51_AES
    #error "WOLFSSL_NRF51_AES support has been removed"
#endif

/* For platforms where the target OS is not Windows, but compilation is
 * done on Windows/Visual Studio, enable a way to disable USE_WINDOWS_API.
 * Examples: Micrium, TenAsus INtime, uTasker, FreeRTOS simulator */
#if defined(_WIN32) && !defined(MICRIUM) && !defined(FREERTOS) && \
    !defined(FREERTOS_TCP) && !defined(EBSNET) && \
    !defined(WOLFSSL_UTASKER) && !defined(INTIME_RTOS) && \
    !defined(WOLFSSL_NOT_WINDOWS_API)
    #define USE_WINDOWS_API
#endif

#if defined(WOLFSSL_uITRON4)

    #define XMALLOC_OVERRIDE

    #include <stddef.h>
    #define ITRON_POOL_SIZE 1024*20
    extern int uITRON4_minit(size_t poolsz) ;
    extern void *uITRON4_malloc(size_t sz) ;
    extern void *uITRON4_realloc(void *p, size_t sz) ;
    extern void uITRON4_free(void *p) ;

    #define XMALLOC(sz, heap, type)     ((void)(heap), (void)(type), uITRON4_malloc(sz))
    #define XREALLOC(p, sz, heap, type) ((void)(heap), (void)(type), uITRON4_realloc(p, sz))
    #define XFREE(p, heap, type)        ((void)(heap), (void)(type), uITRON4_free(p))
#endif

#if defined(WOLFSSL_uTKERNEL2)
  #ifndef NO_TKERNEL_MEM_POOL
    #define XMALLOC_OVERRIDE
    int   uTKernel_init_mpool(unsigned int sz); /* initializing malloc pool */
    void* uTKernel_malloc(unsigned int sz);
    void* uTKernel_realloc(void *p, unsigned int sz);
    void  uTKernel_free(void *p);
    #define XMALLOC(s, h, type)  ((void)(h), (void)(type), uTKernel_malloc((s)))
    #define XREALLOC(p, n, h, t) ((void)(h), (void)(t), uTKernel_realloc((p), (n)))
    #define XFREE(p, h, type)    ((void)(h), (void)(type), uTKernel_free((p)))
  #endif

  #ifndef NO_STDIO_FGETS_REMAP
    #include <stdio.h>
    #include "tm/tmonitor.h"

    /* static char* gets(char *buff); */
    static char* fgets(char *buff, int sz, XFILE fp) {
        char * s = buff;
        *s = '\0';
        while (1) {
            *s = tm_getchar(-1);
            tm_putchar(*s);
            if (*s == '\r') {
                tm_putchar('\n');
                *s = '\0';
                break;
            }
            s++;
        }
        return buff;
    }
  #endif /* !NO_STDIO_FGETS_REMAP */
#endif


#if defined(WOLFSSL_LEANPSK) && !defined(XMALLOC_USER) && \
        !defined(NO_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY)
    #include <stdlib.h>
    #define XMALLOC(s, h, type)  ((void)(h), (void)(type), malloc((s))) /* native heap */
    #define XFREE(p, h, type)    ((void)(h), (void)(type), free((p))) /* native heap */
    #define XREALLOC(p, n, h, t) ((void)(h), (void)(t), realloc((p), (n))) /* native heap */
#endif

#if defined(XMALLOC_USER) && defined(SSN_BUILDING_LIBYASSL)
    #undef  XMALLOC
    #define XMALLOC     yaXMALLOC
    #undef  XFREE
    #define XFREE       yaXFREE
    #undef  XREALLOC
    #define XREALLOC    yaXREALLOC
#endif


#ifdef FREERTOS

    #ifdef PLATFORMIO
        #include <freertos/FreeRTOS.h>
        #include <freertos/task.h>
    #else
        #include "FreeRTOS.h"
        #include <task.h>
    #endif

    #if !defined(XMALLOC_USER) && !defined(NO_WOLFSSL_MEMORY) && \
        !defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_TRACK_MEMORY)

        #if defined(WOLFSSL_ESPIDF)
            #include <wolfssl/wolfcrypt/port/Espressif/esp-sdk-lib.h>
        #endif

        /* XMALLOC */
        #if defined(WOLFSSL_ESPIDF)
            #if (defined(DEBUG_WOLFSSL) || defined(DEBUG_WOLFSSL_MALLOC))
                #define XMALLOC(s, h, type)  \
                              ((void)(h), (void)(type), wc_debug_pvPortMalloc( \
                               s, __FILE__, __LINE__, __func__))
            #else
                #define XMALLOC(s, h, type)  \
                        ((void)(h), (void)(type), wc_pvPortMalloc(s)) /* native heap */
            #endif
        #else
            #define XMALLOC(s, h, type)  \
                           ((void)(h), (void)(type), pvPortMalloc(s)) /* native heap */
        #endif

        /* XFREE */
        #if defined(WOLFSSL_ESPIDF)
            #if (defined(DEBUG_WOLFSSL) || defined(DEBUG_WOLFSSL_MALLOC))
                #define XFREE(p, h, type)   \
                        ((void)(h), (void)(type), wc_debug_pvPortFree( \
                                 p, __FILE__, __LINE__, __func__))
            #else
                #define XFREE(p, h, type)   \
                        ((void)(h), (void)(type), wc_pvPortFree(p))
            #endif
        #else
            #define XFREE(p, h, type)   \
                     ((void)(h), (void)(type), vPortFree(p)) /* native heap */
        #endif

        /* XREALLOC */
        #if defined(WOLFSSL_ESPIDF)
            #if (defined(DEBUG_WOLFSSL) || defined(DEBUG_WOLFSSL_MALLOC))
                #define XREALLOC(p, n, h, t) \
                        ((void)(h), (void)(t), wc_debug_pvPortRealloc( \
                        p, n, __FILE__, __LINE__, __func__))
            #else
                /* In the Espressif EDP-IDF, realloc(p, n) is equivalent to
                 *     heap_caps_realloc(p, s, MALLOC_CAP_8BIT)
                 * There's no pvPortRealloc available, use native heap:  */
                #define XREALLOC(p, n, h, t) \
                       ((void)(h), (void)(t), wc_pvPortRealloc(p, n))
            #endif
        #elif defined(USE_INTEGER_HEAP_MATH) || defined(OPENSSL_EXTRA) || \
              defined(OPENSSL_ALL)
            /* FreeRTOS pvPortRealloc() implementation can be found here:
             * https://github.com/wolfSSL/wolfssl-freertos/pull/3/files */
            #define XREALLOC(p, n, h, t) ((void)(h), (void)(t), pvPortRealloc(p, n))
        #else
            /* no XREALLOC available */
        #endif
    #endif

    #ifndef NO_WRITEV
        #define NO_WRITEV
    #endif
    #ifndef WOLFSSL_SHA512
        #ifndef NO_SHA512
            #define NO_SHA512
        #endif
    #endif
    #ifndef HAVE_DH
        #ifndef NO_DH
            #define NO_DH
        #endif
    #endif
    #ifndef HAVE_DSA
        #ifndef NO_DSA
            #define NO_DSA
        #endif
    #endif

    #ifndef SINGLE_THREADED
        #ifdef PLATFORMIO
            #include <freertos/semphr.h>
        #else
            #include "semphr.h"
        #endif
    #endif
#endif

#ifdef FREERTOS_TCP
    #if !defined(NO_WOLFSSL_MEMORY) && !defined(XMALLOC_USER) && \
        !defined(WOLFSSL_STATIC_MEMORY)
        #ifndef XMALLOC
            #define XMALLOC(s, h, type)  pvPortMalloc((s)) /* native heap */
        #endif
        #ifndef XFREE
            #define XFREE(p, h, type)    vPortFree((p)) /* native heap */
        #endif
    #endif

    #define NO_WOLFSSL_DIR
    #define NO_WRITEV
    #define TFM_TIMING_RESISTANT
    #define NO_MAIN_DRIVER
#endif

#ifdef WOLFSSL_TIRTOS
    #define SIZEOF_LONG_LONG 8
    #define NO_WRITEV
    #define NO_WOLFSSL_DIR

    /* Enable SP math by default, unless fast math
     * specified in user_settings.
     */
    #ifndef USE_FAST_MATH
        #define SP_WORD_SIZE 32
        #define WOLFSSL_HAVE_SP_ECC
        #ifndef NO_RSA
            #define WOLFSSL_HAVE_SP_RSA
        #endif
        #ifndef NO_DH
            #define WOLFSSL_HAVE_SP_DH
        #endif
        #if !defined(NO_RSA) || !defined(NO_DH)
            /* DH/RSA 2048, 3072 and 4096 */
            #if defined(SP_INT_MAX_BITS) && SP_INT_MAX_BITS >= 4096
                #define WOLFSSL_SP_4096
            #endif
        #endif
    #endif
    #define TFM_TIMING_RESISTANT
    #define ECC_TIMING_RESISTANT
    #define WC_RSA_BLINDING
    #define NO_DEV_RANDOM
    #define NO_FILESYSTEM
    #define NO_MAIN_DRIVER
    #ifndef NO_CRYPT_TEST
        #define USE_CERT_BUFFERS_2048
    #endif
    #ifndef DEBUG_WOLFSSL
        #define NO_ERROR_STRINGS
    #endif

    #define HAVE_ECC
    #define HAVE_ALPN
    #define USE_WOLF_STRTOK /* use with HAVE_ALPN */
    #define HAVE_TLS_EXTENSIONS
    #define HAVE_SUPPORTED_CURVES

    #define HAVE_AESGCM

    #ifdef __IAR_SYSTEMS_ICC__
        #pragma diag_suppress=Pa089
    #elif !defined(__GNUC__)
        /* Suppress the sslpro warning */
        #pragma diag_suppress=11
    #endif

    /* Uncomment this setting if your toolchain does not offer time.h header */
    /* #define USER_TIME */
    #include <ti/sysbios/hal/Seconds.h>
    #if defined(__ti__) && !defined(USER_TIME)
        /* TI internal time() offsets by 2208988800 (1990 -> 1970),
         * which overflows signed 32-bit */
        #define NO_TIME_SIGNEDNESS_CHECK
    #endif
#endif

#ifdef EBSNET
    #include "rtip.h"

    /* #define DEBUG_WOLFSSL */
    #define NO_WOLFSSL_DIR  /* tbd */

    #if (POLLOS)
        #define SINGLE_THREADED
    #endif

    #if (defined(RTPLATFORM) && (RTPLATFORM != 0))
        #if (!RTP_LITTLE_ENDIAN)
            #define BIG_ENDIAN_ORDER
        #endif
    #else
        #if (!KS_LITTLE_ENDIAN)
            #define BIG_ENDIAN_ORDER
        #endif
    #endif

    #if (WINMSP3)
        #undef SIZEOF_LONG
        #define SIZEOF_LONG_LONG 8
    #else
        #if !defined(SIZEOF_LONG) && !defined(SIZEOF_LONG_LONG)
            #error settings.h - please implement SIZEOF_LONG and SIZEOF_LONG_LONG
        #endif
    #endif

    #if (WINMSP3)
        #define strtok_r strtok_s
    #endif

    #define XMALLOC(s, h, type) ((void)(h), (void)(type), ((void *)rtp_malloc((s), SSL_PRO_MALLOC)))
    #define XFREE(p, h, type) ((void)(h), (void)(type), rtp_free(p))
    #define XREALLOC(p, n, h, t) ((void)(h), rtp_realloc((p), (n), (t)))

    #if (WINMSP3)
        #define XSTRNCASECMP(s1,s2,n)  _strnicmp((s1),(s2),(n))
    #else
        #ifndef XSTRNCASECMP
            #error settings.h - please implement XSTRNCASECMP - needed for HAVE_ECC
        #endif
    #endif

    #define WOLFSSL_HAVE_MAX
    #define WOLFSSL_HAVE_MIN

    #define TFM_TIMING_RESISTANT
    #define WC_RSA_BLINDING
    #define ECC_TIMING_RESISTANT

    #define HAVE_ECC

#endif /* EBSNET */

#ifdef WOLFSSL_GAME_BUILD
    #error "WOLFSSL_GAME_BUILD support has been removed"
#endif

#ifdef WOLFSSL_LSR
    #error "WOLFSSL_LSR support has been removed"
#endif

#ifdef WOLFSSL_SAFERTOS
    #ifndef SINGLE_THREADED
        #include "SafeRTOS/semphr.h"
    #endif
    #ifndef WOLFSSL_NO_MALLOC
        #include "SafeRTOS/heap.h"
    #endif
    #if !defined(XMALLOC_USER) && !defined(NO_WOLFSSL_MEMORY) && \
        !defined(WOLFSSL_STATIC_MEMORY)
        #define XMALLOC(s, h, type)  ((void)(h), (void)(type), pvPortMalloc((s))) /* native heap */
        #define XFREE(p, h, type)    ((void)(h), (void)(type), vPortFree((p))) /* native heap */

        /* FreeRTOS pvPortRealloc() implementation can be found here:
            https://github.com/wolfSSL/wolfssl-freertos/pull/3/files */
        #if !defined(USE_FAST_MATH) || defined(HAVE_ED25519) || \
            defined(HAVE_ED448)
            #define XREALLOC(p, n, h, t) ((void)(h), (void)(t), pvPortRealloc((p), (n)))
        #endif
    #endif
#endif

#ifdef WOLFSSL_LOW_MEMORY
    #undef  RSA_LOW_MEM
    #define RSA_LOW_MEM
    #undef  WOLFSSL_SMALL_STACK
    #define WOLFSSL_SMALL_STACK
    #undef  TFM_TIMING_RESISTANT
    #define TFM_TIMING_RESISTANT
#endif

/* tiny TLS 1.3 profile: TLS1.3-only footprint build expressed purely in
 * standard macros (translation layer). WOLFSSL_TINY_TLS13 = PSK+ECDHE floor
 * (no X.509); WOLFSSL_TINY_TLS13_CERT adds minimal X.509 verify (implies core). */
/* mTLS (X.509 client auth) needs the cert profile. */
#ifdef WOLFSSL_TINY_TLS13_MUTUAL_AUTH
    #undef  WOLFSSL_TINY_TLS13_CERT
    #define WOLFSSL_TINY_TLS13_CERT
#endif
#ifdef WOLFSSL_TINY_TLS13_CERT
    #undef  WOLFSSL_TINY_TLS13
    #define WOLFSSL_TINY_TLS13
#endif

#ifdef WOLFSSL_TINY_TLS13
    #undef  WOLFSSL_TLS13
    #define WOLFSSL_TLS13
    #undef  WOLFSSL_NO_TLS12
    #define WOLFSSL_NO_TLS12
    #undef  NO_OLD_TLS
    #define NO_OLD_TLS
    #undef  HAVE_TLS_EXTENSIONS
    #define HAVE_TLS_EXTENSIONS
    #undef  HAVE_SUPPORTED_CURVES
    #define HAVE_SUPPORTED_CURVES
    #undef  HAVE_HKDF
    #define HAVE_HKDF

    /* Default curve: X25519 for the PSK floor; P-256 for the cert profile
     * (P-256 serves both ECDHE and ECDSA cert verify). Override by selecting a
     * curve beforehand or with WOLFSSL_TINY_TLS13_NO_DEFAULT_CURVE. */
    #if !defined(HAVE_CURVE25519) && !defined(HAVE_ECC) && \
        !defined(WOLFSSL_TINY_TLS13_NO_DEFAULT_CURVE)
        #ifdef WOLFSSL_TINY_TLS13_CERT
            #undef  HAVE_ECC
            #define HAVE_ECC
            #undef  ECC_USER_CURVES
            #define ECC_USER_CURVES
        #else
            #undef  HAVE_CURVE25519
            #define HAVE_CURVE25519
            #undef  CURVE25519_SMALL
            #define CURVE25519_SMALL
        #endif
    #endif

    /* SP math drives the ECC asm; small C at the headline, asm via *_ASM.
     * Respect an SP variant already chosen by configure (avoids clashing with
     * WOLFSSL_SP_MATH_ALL); only provide one for the user_settings path. */
    #ifdef HAVE_ECC
        #if !defined(WOLFSSL_SP_MATH) && !defined(WOLFSSL_SP_MATH_ALL)
            #define WOLFSSL_SP_MATH
        #endif
        #undef  WOLFSSL_HAVE_SP_ECC
        #define WOLFSSL_HAVE_SP_ECC
        #undef  ECC_TIMING_RESISTANT
        #define ECC_TIMING_RESISTANT
        #ifndef WOLFSSL_TINY_TLS13_ASM
            #undef  WOLFSSL_SP_SMALL
            #define WOLFSSL_SP_SMALL
        #endif
    #endif

    /* AEAD + hash floor: AES-128-GCM + SHA-256. */
    #undef  HAVE_AESGCM
    #define HAVE_AESGCM
    #undef  WOLFSSL_AES_128
    #define WOLFSSL_AES_128
    /* Floor is AES-128 only, but let a user adder (WOLFSSL_AES_192 /
     * WOLFSSL_AES_256) opt back in; user_settings.h is processed before this. */
    #ifndef WOLFSSL_AES_192
        #undef  NO_AES_192
        #define NO_AES_192
    #endif
    #ifndef WOLFSSL_AES_256
        #undef  NO_AES_256
        #define NO_AES_256
    #endif
    #undef  GCM_SMALL
    #define GCM_SMALL
    /* Small AES tables at the size-first headline; fast AES with the asm toggle. */
    #ifndef WOLFSSL_TINY_TLS13_ASM
        #undef  WOLFSSL_AES_SMALL_TABLES
        #define WOLFSSL_AES_SMALL_TABLES
        #undef  WOLFSSL_AES_NO_UNROLL
        #define WOLFSSL_AES_NO_UNROLL
    #endif
    #undef  WOLFSSL_NOSHA512_224
    #define WOLFSSL_NOSHA512_224
    #undef  WOLFSSL_NOSHA512_256
    #define WOLFSSL_NOSHA512_256
    /* Floor is SHA-256. SHA-384/512 share the large SHA-512 core; keep them out
     * unless asked (the sha384 adder defines WOLFSSL_SHA384). This matches the
     * configure path so both build methods give the same SHA-256 floor. */
    #if !defined(WOLFSSL_SHA384) && !defined(WOLFSSL_SHA512)
        #undef  NO_SHA512
        #define NO_SHA512
    #endif

    /* Strip legacy / unused algorithms. */
    #undef  NO_DSA
    #define NO_DSA
    #undef  NO_DH
    #define NO_DH
    #undef  NO_DES3
    #define NO_DES3
    #undef  NO_RC4
    #define NO_RC4
    #undef  NO_MD4
    #define NO_MD4
    #undef  NO_MD5
    #define NO_MD5
    #undef  NO_SHA
    #define NO_SHA
    #undef  NO_PWDBASED
    #define NO_PWDBASED

    /* Footprint hygiene. NO_FILESYSTEM stays template-only so examples link. */
    #undef  NO_ERROR_STRINGS
    #define NO_ERROR_STRINGS
    #undef  WOLFSSL_SMALL_STACK
    #define WOLFSSL_SMALL_STACK
    #undef  NO_SESSION_CACHE
    #define NO_SESSION_CACHE
    #undef  NO_CLIENT_CACHE
    #define NO_CLIENT_CACHE
    #undef  NO_HANDSHAKE_DONE_CB
    #define NO_HANDSHAKE_DONE_CB
    #undef  NO_SIG_WRAPPER
    #define NO_SIG_WRAPPER
    #undef  SINGLE_THREADED
    #define SINGLE_THREADED

    /* Client by default; server is an opt-in adder. */
    #ifndef WOLFSSL_TINY_TLS13_SERVER
        #undef  NO_WOLFSSL_SERVER
        #define NO_WOLFSSL_SERVER
    #endif

    /* Optional static memory: serve TLS allocations from a caller-provided
     * static pool (deterministic RAM, no fragmentation). Requires
     * wolfSSL_CTX_load_static_memory() at runtime. For a true zero-heap build
     * (no system malloc at all), also define WOLFSSL_NO_MALLOC in your
     * user_settings; that is left opt-in because it removes the allocator the
     * standard test suite relies on. */
    #ifdef WOLFSSL_TINY_TLS13_STATIC_MEM
        #undef  WOLFSSL_STATIC_MEMORY
        #define WOLFSSL_STATIC_MEMORY
        /* Size a tiny WOLFMEM_* pool with the memory-bucket-optimizer; see the
         * measured starting point in user_settings_tinytls13.h. */
    #endif

    /* Profile A: no X.509 at all (the cert variant keeps ASN/certs). */
    #ifndef WOLFSSL_TINY_TLS13_CERT
        #undef  NO_RSA
        #define NO_RSA
        #undef  NO_CERTS
        #define NO_CERTS
        #undef  NO_ASN
        #define NO_ASN
    #endif
#endif /* WOLFSSL_TINY_TLS13 */

/* Profile B delta: minimal X.509 chain verify on top of the core. Curve/SP
 * (P-256) come from the cert-aware default above; this adds the ASN/verify
 * surface, trimmed to chain-verify essentials. NOTE: a reduced-security verify
 * (no name constraints, relaxed ASN); intended for a known/pinned CA, not
 * general public-internet PKI. ECDSA-only by default; RSA verify is an adder. */
#ifdef WOLFSSL_TINY_TLS13_CERT
    #undef  WOLFSSL_ASN_TEMPLATE
    #define WOLFSSL_ASN_TEMPLATE
    #undef  WOLFSSL_SMALL_CERT_VERIFY
    #define WOLFSSL_SMALL_CERT_VERIFY
    #undef  IGNORE_NAME_CONSTRAINTS
    #define IGNORE_NAME_CONSTRAINTS
    #undef  WOLFSSL_NO_ASN_STRICT
    #define WOLFSSL_NO_ASN_STRICT
    #undef  NO_CRL
    #define NO_CRL

    #ifdef WOLFSSL_TINY_TLS13_RSA_VERIFY
        #undef  WOLFSSL_RSA_VERIFY_ONLY
        #define WOLFSSL_RSA_VERIFY_ONLY
        #undef  WC_RSA_PSS
        #define WC_RSA_PSS
    #else
        #undef  NO_RSA
        #define NO_RSA
    #endif
#endif /* WOLFSSL_TINY_TLS13_CERT */

/* PQC adders need SHA-3/SHAKE, which the floor otherwise leaves out. Pull it in
 * automatically so ML-DSA / ML-KEM "just work" as adders on the tiny profile. */
#if defined(WOLFSSL_TINY_TLS13) && \
    (defined(WOLFSSL_HAVE_MLDSA) || defined(WOLFSSL_HAVE_MLKEM) || \
     defined(HAVE_DILITHIUM) || defined(WOLFSSL_HAVE_KYBER))
    #undef  WOLFSSL_SHA3
    #define WOLFSSL_SHA3
    #undef  WOLFSSL_SHAKE128
    #define WOLFSSL_SHAKE128
    #undef  WOLFSSL_SHAKE256
    #define WOLFSSL_SHAKE256
#endif

/* Ports layered on the generic noise source (rng_noisesrc.c) turn it on
 * implicitly, so a user_settings.h only has to name the port.  The noise
 * source conditions with SHA3-256, so it pulls SHA-3 in as well. */
#if defined(WOLFSSL_C2000_ENTROPY) && !defined(WOLFSSL_NOISE_SRC)
    #define WOLFSSL_NOISE_SRC
#endif
#if defined(WOLFSSL_NOISE_SRC) && !defined(WOLFSSL_SHA3)
    #define WOLFSSL_SHA3
#endif

/* tiny TLS 1.3 sanity checks: catch incompatible selections early. */
#ifdef WOLFSSL_TINY_TLS13
    #if !defined(WOLFSSL_TLS13) || !defined(WOLFSSL_NO_TLS12) || \
        !defined(NO_OLD_TLS)
        #error "tiny TLS 1.3 must be TLS 1.3 only (WOLFSSL_TLS13, WOLFSSL_NO_TLS12, NO_OLD_TLS)"
    #endif
    #if !defined(HAVE_CURVE25519) && !defined(HAVE_ECC)
        #error "tiny TLS 1.3 needs an ECDHE curve (HAVE_CURVE25519 or HAVE_ECC)"
    #endif
    #if !defined(HAVE_AESGCM) && !defined(HAVE_CHACHA)
        #error "tiny TLS 1.3 needs an AEAD (HAVE_AESGCM or ChaCha20-Poly1305)"
    #endif
    #if defined(NO_SHA256)
        #error "tiny TLS 1.3 needs SHA-256"
    #endif
    #if !defined(HAVE_HKDF)
        #error "tiny TLS 1.3 needs HKDF"
    #endif
    #ifndef WOLFSSL_TINY_TLS13_CERT
        #if defined(NO_PSK)
            #error "tiny-psk profile needs PSK (do not define NO_PSK; use the cert profile for X.509)"
        #endif
        #if !defined(NO_CERTS)
            #error "tiny-psk profile expects NO_CERTS (use WOLFSSL_TINY_TLS13_CERT for X.509)"
        #endif
    #else
        #if defined(NO_CERTS) || defined(NO_ASN)
            #error "tiny-cert profile must not disable certs/ASN"
        #endif
        #if !defined(HAVE_ECC) && defined(NO_RSA) && !defined(WOLFSSL_HAVE_MLDSA)
            #error "tiny-cert profile needs a verify alg (ECDSA, RSA verify, or ML-DSA)"
        #endif
    #endif
#endif /* WOLFSSL_TINY_TLS13 */

/* To support storing some of the large constant tables in flash memory rather than SRAM.
   Useful for processors that have limited SRAM, such as the AVR family of microtrollers. */
#ifdef WOLFSSL_USE_FLASHMEM
    /* This is supported on the avr-gcc compiler, for more information see:
         https://gcc.gnu.org/onlinedocs/gcc/Named-Address-Spaces.html */
    #define FLASH_QUALIFIER __flash

    /* Copy data out of flash memory and into SRAM */
    #define XMEMCPY_P(pdest, psrc, size) memcpy_P((pdest), (psrc), (size))
#else
#ifndef FLASH_QUALIFIER
    #define FLASH_QUALIFIER
#endif
#endif

/* Optional linker-section attribute for the AES tables (Te/Td/Td4/Tsbox), to
 * place them off the flash read path, e.g. in SRAM/CCM.  They stay const. */
#ifndef WOLFSSL_AES_TABLE_SECTION
    #define WOLFSSL_AES_TABLE_SECTION
#endif

#ifdef FREESCALE_MQX_5_0
    /* use normal Freescale MQX port, but with minor changes for 5.0 */
    #define FREESCALE_MQX
#endif

#ifdef FREESCALE_MQX_4_0
    /* use normal Freescale MQX port, but with minor changes for 4.0 */
    #define FREESCALE_MQX
#endif

#ifdef FREESCALE_MQX
    #define FREESCALE_COMMON
    #include "mqx.h"
    #ifndef NO_FILESYSTEM
        #include "mfs.h"
        #if (defined(MQX_USE_IO_OLD) && MQX_USE_IO_OLD) || \
            defined(FREESCALE_MQX_5_0)
            #include "fio.h"
            #define NO_STDIO_FILESYSTEM
        #else
            #include "nio.h"
        #endif
    #endif
    #ifndef SINGLE_THREADED
        #include "mutex.h"
    #endif

    #if !defined(XMALLOC_OVERRIDE) && !defined(XMALLOC_USER)
        #define XMALLOC_OVERRIDE
        #define XMALLOC(s, h, t)    ((void)(h), (void)(t), (void *)_mem_alloc_system((s)))
        #ifdef WOLFSSL_XFREE_NO_NULLNESS_CHECK
            #define XFREE(p, h, t)      {(void)(h); (void)(t); _mem_free(p);}
        #else
            #define XFREE(p, h, t)      {void* xp = (p); (void)(h); (void)(t); if ((xp)) _mem_free((xp));}
        #endif
        #define XREALLOC(p, n, h, t) ((void)(h), (void)(t), (void *)_mem_realloc((p), (n)))
    #endif
    #ifdef USE_FAST_MATH
        /* Undef first to avoid re-definition if user_settings.h defines */
        #undef TFM_TIMING_RESISTANT
        #define TFM_TIMING_RESISTANT
        #undef ECC_TIMING_RESISTANT
        #define ECC_TIMING_RESISTANT
        #undef WC_RSA_BLINDING
        #define WC_RSA_BLINDING
    #endif
#endif

#ifdef FREESCALE_KSDK_MQX
    #define FREESCALE_COMMON
    #include <mqx.h>
    #ifndef NO_FILESYSTEM
        #if (defined(MQX_USE_IO_OLD) && MQX_USE_IO_OLD) || \
            defined(FREESCALE_MQX_5_0)
            #include <fio.h>
        #else
            #include <stdio.h>
            #include <nio.h>
        #endif
    #endif
    #ifndef SINGLE_THREADED
        #include <mutex.h>
    #endif

    #define XMALLOC(s, h, t)    ((void)(h), (void)(t), (void *)_mem_alloc_system((s)))
    #ifdef WOLFSSL_XFREE_NO_NULLNESS_CHECK
        #define XFREE(p, h, t)      {(void)(h); (void)(t); _mem_free(p);}
    #else
        #define XFREE(p, h, t)      {void* xp = (p); (void)(h); (void)(t); if ((xp)) _mem_free((xp));}
    #endif
    #define XREALLOC(p, n, h, t) _mem_realloc((p), (n)) /* since MQX 4.1.2 */

    #define MQX_FILE_PTR FILE *
    #define IO_SEEK_SET  SEEK_SET
    #define IO_SEEK_END  SEEK_END
#endif /* FREESCALE_KSDK_MQX */

#if defined(FREESCALE_FREE_RTOS) || defined(FREESCALE_KSDK_FREERTOS)
    #define NO_FILESYSTEM
    #define WOLFSSL_CRYPT_HW_MUTEX 1

    #if !defined(XMALLOC_USER) && !defined(NO_WOLFSSL_MEMORY)
        #define XMALLOC(s, h, type)  ((void)(h), (void)(type), pvPortMalloc((s))) /* native heap */
        #define XFREE(p, h, type)    ((void)(h), (void)(type), vPortFree((p))) /* native heap */
    #endif

    /* #define USER_TICKS */
    /* Allows use of DH with fixed points if uncommented and NO_DH is removed */
    /* WOLFSSL_DH_CONST */
    #define WOLFSSL_LWIP
    #define FREERTOS_TCP

    #define FREESCALE_FREE_RTOS
    #define FREERTOS_SOCKET_ERROR ( -1 )
    #define FREERTOS_EWOULDBLOCK ( -2 )
    #define FREERTOS_EINVAL ( -4 )
    #define FREERTOS_EADDRNOTAVAIL ( -5 )
    #define FREERTOS_EADDRINUSE ( -6 )
    #define FREERTOS_ENOBUFS ( -7 )
    #define FREERTOS_ENOPROTOOPT ( -8 )
#endif /* FREESCALE_FREE_RTOS || FREESCALE_KSDK_FREERTOS */

#ifdef FREESCALE_KSDK_BM
    #define FREESCALE_COMMON
    #define WOLFSSL_USER_IO
    #define SINGLE_THREADED
    #define NO_FILESYSTEM
    #ifndef TIME_OVERRIDES
        #define USER_TICKS
    #endif
#endif /* FREESCALE_KSDK_BM */

#ifdef FREESCALE_COMMON
    #define SIZEOF_LONG_LONG 8

    /* disable features */
    #undef  NO_WRITEV
    #define NO_WRITEV
    #undef  NO_DEV_RANDOM
    #define NO_DEV_RANDOM
    #undef  NO_WOLFSSL_DIR
    #define NO_WOLFSSL_DIR
    #undef  NO_RC4
    #define NO_RC4

    /* enable features */
    #define USE_CERT_BUFFERS_2048
    #define BENCH_EMBEDDED

    #define TFM_TIMING_RESISTANT
    #define ECC_TIMING_RESISTANT

    #ifdef FREESCALE_KSDK_1_3
        #include "fsl_device_registers.h"
    #elif !defined(FREESCALE_MQX)
        /* Classic MQX does not have fsl_common.h */
        #include "fsl_common.h"
    #endif

    /* random seed */
    #define NO_OLD_RNGNAME
    #if   defined(FREESCALE_NO_RNG)
        /* nothing to define */
    #elif defined(FSL_FEATURE_SOC_TRNG_COUNT) && (FSL_FEATURE_SOC_TRNG_COUNT > 0)
        #define FREESCALE_KSDK_2_0_TRNG
    #elif defined(FSL_FEATURE_SOC_RNG_COUNT) && (FSL_FEATURE_SOC_RNG_COUNT > 0)
        #ifdef FREESCALE_KSDK_1_3
            #include "fsl_rnga_driver.h"
            #define FREESCALE_RNGA
            #define RNGA_INSTANCE 0
        #else
            #define FREESCALE_KSDK_2_0_RNGA
        #endif
    #elif !defined(FREESCALE_KSDK_BM) && !defined(FREESCALE_FREE_RTOS) && !defined(FREESCALE_KSDK_FREERTOS)
        #define FREESCALE_RNGA
        #define RNGA_INSTANCE 0
        /* defaulting to K70 RNGA, user should change if different */
        /* #define FREESCALE_K53_RNGB */
        #define FREESCALE_K70_RNGA
    #endif

    /* HW crypto */
    /* automatic enable based on Kinetis feature */
    /* if case manual selection is required, for example for benchmarking purposes,
     * just define FREESCALE_USE_MMCAU or FREESCALE_USE_LTC or none of these two macros (for software only)
     * both can be enabled simultaneously as LTC has priority over MMCAU in source code.
     */
    /* #define FSL_HW_CRYPTO_MANUAL_SELECTION */
    #ifndef FSL_HW_CRYPTO_MANUAL_SELECTION
        #if defined(FSL_FEATURE_SOC_MMCAU_COUNT) && FSL_FEATURE_SOC_MMCAU_COUNT
            #define FREESCALE_USE_MMCAU
        #endif

        #if defined(FSL_FEATURE_SOC_LTC_COUNT) && FSL_FEATURE_SOC_LTC_COUNT
            #define FREESCALE_USE_LTC
        #endif
    #else
        /* #define FREESCALE_USE_MMCAU */
        /* #define FREESCALE_USE_LTC */
    #endif
#endif /* FREESCALE_COMMON */

/* Classic pre-KSDK mmCAU library */
#ifdef FREESCALE_USE_MMCAU_CLASSIC
    #define FREESCALE_USE_MMCAU
    #define FREESCALE_MMCAU_CLASSIC
    #define FREESCALE_MMCAU_CLASSIC_SHA
#endif

/* KSDK mmCAU library */
#ifdef FREESCALE_USE_MMCAU
    /* AES and DES */
    #define FREESCALE_MMCAU
    /* MD5, SHA-1 and SHA-256 */
    #define FREESCALE_MMCAU_SHA
#endif /* FREESCALE_USE_MMCAU */

#ifdef FREESCALE_USE_LTC
    #if defined(FSL_FEATURE_SOC_LTC_COUNT) && FSL_FEATURE_SOC_LTC_COUNT
        #define FREESCALE_LTC
        #define LTC_BASE LTC0

        #if defined(FSL_FEATURE_LTC_HAS_DES) && FSL_FEATURE_LTC_HAS_DES
            #define FREESCALE_LTC_DES
        #endif

        #if defined(FSL_FEATURE_LTC_HAS_GCM) && FSL_FEATURE_LTC_HAS_GCM
            #define FREESCALE_LTC_AES_GCM
        #endif

        #if defined(FSL_FEATURE_LTC_HAS_SHA) && FSL_FEATURE_LTC_HAS_SHA
            #define FREESCALE_LTC_SHA
        #endif

        #if defined(FSL_FEATURE_LTC_HAS_PKHA) && FSL_FEATURE_LTC_HAS_PKHA
            #ifndef WOLFCRYPT_FIPS_RAND
            #define FREESCALE_LTC_ECC
            #endif
            #define FREESCALE_LTC_TFM

            /* the LTC PKHA hardware limit is 2048 bits (256 bytes) for integer arithmetic.
               the LTC_MAX_INT_BYTES defines the size of local variables that hold big integers. */
            /* size is multiplication of 2 big ints */
            #if !defined(NO_RSA) || !defined(NO_DH)
                #define LTC_MAX_INT_BYTES   (256*2)
            #else
                #define LTC_MAX_INT_BYTES   (48*2)
            #endif

            /* This FREESCALE_LTC_TFM_RSA_4096_ENABLE macro can be defined.
             * In such a case both software and hardware algorithm
             * for TFM is linked in. The decision for which algorithm is used is determined at runtime
             * from size of inputs. If inputs and result can fit into LTC (see LTC_MAX_INT_BYTES)
             * then we call hardware algorithm, otherwise we call software algorithm.
             *
             * Chinese reminder theorem is used to break RSA 4096 exponentiations (both public and private key)
             * into several computations with 2048-bit modulus and exponents.
             */
            /* #define FREESCALE_LTC_TFM_RSA_4096_ENABLE */

            /* ECC-384, ECC-256, ECC-224 and ECC-192 have been enabled with LTC PKHA acceleration */
            #ifdef HAVE_ECC
                #undef  ECC_TIMING_RESISTANT
                #define ECC_TIMING_RESISTANT

                /* the LTC PKHA hardware limit is 512 bits (64 bytes) for ECC.
                   the LTC_MAX_ECC_BITS defines the size of local variables that hold ECC parameters
                   and point coordinates */
                #ifndef LTC_MAX_ECC_BITS
                    #define LTC_MAX_ECC_BITS 384
                #endif

                /* Enable curves up to 384 bits */
                #if !defined(ECC_USER_CURVES) && !defined(HAVE_ALL_CURVES)
                    #define ECC_USER_CURVES
                    #define HAVE_ECC192
                    #define HAVE_ECC224
                    #undef  NO_ECC256
                    #define HAVE_ECC384
                #endif
            #endif
        #endif
    #endif
#endif /* FREESCALE_USE_LTC */

#ifdef WOLFSSL_NXP_LPC55S6X
    #undef  WOLFSSL_NXP_RNG_1
    #define WOLFSSL_NXP_RNG_1
    #define WOLFSSL_NXP_HASHCRYPT
    #define WOLFSSL_NXP_HASHCRYPT_AES
    #define WOLFSSL_NXP_HASHCRYPT_SHA
    #define WOLFSSL_NXP_CASPER
    #define WOLFSSL_NXP_CASPER_RSA_PUB_EXPTMOD
    #define NO_WOLFSSL_SHA256_INTERLEAVE
#endif

#ifdef WOLFSSL_TI_AM64X_R5
    #define NO_DEV_RANDOM
    #ifndef TI_MCU_PLUS_SDK
        #define TI_MCU_PLUS_SDK
    #endif
    #define WOLFSSL_SHA512_HASHTYPE
    #ifndef WOLF_CRYPTO_CB
        #define WOLF_CRYPTO_CB
    #endif
    #define WOLF_CRYPTO_CB_FREE
#endif

#ifdef FREESCALE_LTC_TFM_RSA_4096_ENABLE
    #undef  USE_CERT_BUFFERS_4096
    #define USE_CERT_BUFFERS_4096
    #undef  FP_MAX_BITS
    #define FP_MAX_BITS 8192
    #undef  SP_INT_BITS
    #define SP_INT_BITS 4096

    #undef  NO_DH
    #define NO_DH
    #undef  NO_DSA
    #define NO_DSA
#endif /* FREESCALE_LTC_TFM_RSA_4096_ENABLE */

/* if LTC has AES engine but doesn't have GCM, use software with LTC AES ECB mode */
#if defined(FREESCALE_USE_LTC) && !defined(FREESCALE_LTC_AES_GCM)
    #define GCM_TABLE
#endif

#if defined(WOLFSSL_MAXQ1065) || defined(WOLFSSL_MAXQ108X)

    #define MAXQ10XX_MODULE_INIT

    #define HAVE_PK_CALLBACKS
    #define WOLFSSL_STATIC_PSK
    /* Server side support to be added at a later date. */
    #define NO_WOLFSSL_SERVER

    /* Need WOLFSSL_PUBLIC_ASN to use ProcessPeerCert callback. */
    #define WOLFSSL_PUBLIC_ASN

    #ifdef HAVE_PTHREAD
        #define WOLFSSL_CRYPT_HW_MUTEX 1
        #define MAXQ10XX_MUTEX
    #endif

    #define WOLFSSL_MAXQ10XX_CRYPTO
    #define WOLFSSL_MAXQ10XX_TLS


    #if defined(WOLFSSL_MAXQ1065)
        #define MAXQ_DEVICE_ID 1065
    #elif defined(WOLFSSL_MAXQ108X)
        #define MAXQ_DEVICE_ID 1080
    #else
        #error "There is only support for MAXQ1065 or MAXQ1080"
    #endif

    #if defined(WOLFSSL_TICKET_NONCE_MALLOC)
        #error "WOLFSSL_TICKET_NONCE_MALLOC disables the HKDF expand callbacks."
    #endif

    #if defined(WOLFSSL_MAXQ108X) && defined(WOLF_CRYPTO_CB) && \
        defined(WOLFSSL_HMAC_COPY_HASH) && !defined(NO_SHA256)
        #error "WOLFSSL_HMAC_COPY_HASH holds a device hash for each HMAC key."
    #endif

#endif /* WOLFSSL_MAXQ1065 || WOLFSSL_MAXQ108X */

/* Combined STSAFE macro - enables when either A100 or A120 is defined */
#if defined(WOLFSSL_STSAFEA100) || defined(WOLFSSL_STSAFEA120)
    #undef  WOLFSSL_STSAFE
    #define WOLFSSL_STSAFE
#endif

#if defined(WOLFSSL_STM32F2)  || defined(WOLFSSL_STM32F4)   || \
    defined(WOLFSSL_STM32F7)  || defined(WOLFSSL_STM32F1)   || \
    defined(WOLFSSL_STM32F3)  || \
    defined(WOLFSSL_STM32L4)  || defined(WOLFSSL_STM32L5)   || \
    defined(WOLFSSL_STM32WB)  || defined(WOLFSSL_STM32H7)   || \
    defined(WOLFSSL_STM32G0)  || defined(WOLFSSL_STM32U5)   || \
    defined(WOLFSSL_STM32U3)  || defined(WOLFSSL_STM32U0)   || \
    defined(WOLFSSL_STM32H5)  || \
    defined(WOLFSSL_STM32WL)  || defined(WOLFSSL_STM32G4)   || \
    defined(WOLFSSL_STM32MP13) || defined(WOLFSSL_STM32H7S) || \
    defined(WOLFSSL_STM32WBA) || defined(WOLFSSL_STM32N6)   || \
    defined(WOLFSSL_STM32C5)  || defined(WOLFSSL_STM32V8)

    #define SIZEOF_LONG_LONG 8
    /* Pull <limits.h> before falling back, or the fallback suppresses the
     * tfm.h / integer.h include that is gated on CHAR_BIT and leaves
     * INT_MAX undeclared on a USE_FAST_MATH build. */
    #if !defined(CHAR_BIT) && !defined(NO_LIMITS_H)
      #include <limits.h>
    #endif
    #ifndef CHAR_BIT
      #define CHAR_BIT 8
    #endif
    #define NO_DEV_RANDOM
    #define NO_WOLFSSL_DIR
    /* A Zephyr entropy driver owns the RNG; seed from zephyr,entropy */
    #if !defined(NO_STM32_RNG) && \
        !(defined(WOLFSSL_ZEPHYR) && defined(CONFIG_ENTROPY_HAS_DRIVER))
        #undef  STM32_RNG
        #define STM32_RNG
        #ifdef WOLFSSL_STM32F427_RNG
            #include "stm32f427xx.h"
        #endif
    #endif
    #ifndef NO_STM32_CRYPTO
        #undef  STM32_CRYPTO
        #define STM32_CRYPTO

        #if defined(WOLFSSL_STM32L4) || defined(WOLFSSL_STM32L5) || \
            defined(WOLFSSL_STM32WB) || defined(WOLFSSL_STM32U5) || \
            defined(WOLFSSL_STM32U3) || defined(WOLFSSL_STM32WL) || \
            defined(WOLFSSL_STM32WBA) || defined(WOLFSSL_STM32C5) || \
            defined(WOLFSSL_STM32H5) || defined(WOLFSSL_STM32G4) || \
            defined(WOLFSSL_STM32G0) || defined(WOLFSSL_STM32U0)
            #ifndef NO_AES_192
                #define NO_AES_192 /* TinyAES IP does not support 192-bit */
                #define WC_STM32_AES_192_OFF_BY_HW
            #endif
        #endif
        /* STM32N6's default AES instance is the older "fat" CRYP, which DOES
         * support AES-192. Only the BARE port that routes AES through the SAES
         * (TinyAES, no 192-bit) lacks it -- so gate NO_AES_192 on that, leaving
         * 192-bit available for N6 CubeMX/CRYP builds. */
        #if defined(WOLFSSL_STM32N6) && defined(WOLFSSL_STM32_USE_SAES)
            #define NO_AES_192
        #endif
        /* STM32V8 has the same arrangement as N6: a "fat" CRYP (K0LR..K3RR,
         * CSGCMCCM0..7R, 2-bit KEYSIZE) that does support AES-192, alongside a
         * separate TinyAES-shaped SAES instance that does not. Only gate
         * NO_AES_192 on routing AES through the SAES. */
        #if defined(WOLFSSL_STM32V8) && defined(WOLFSSL_STM32_USE_SAES)
            #define NO_AES_192
        #endif
    #endif
    #ifndef NO_STM32_HASH
        #undef  STM32_HASH
        #define STM32_HASH
    #endif
    #ifndef NO_STM32_HMAC
        #undef  STM32_HMAC
        #define STM32_HMAC
    #endif
    #if !defined(__GNUC__) && !defined(__ICCARM__)
        #define KEIL_INTRINSICS
    #endif
    #define NO_OLD_RNGNAME

    #if defined(WOLFSSL_STM32_BARE) && defined(WOLFSSL_STM32_CUBEMX)
        #error "WOLFSSL_STM32_BARE and WOLFSSL_STM32_CUBEMX are mutually \
            exclusive"
    #endif
    /* WOLFSSL_STM32_PKA is now supported under WOLFSSL_STM32_BARE via the
     * direct-register PKA driver in wolfcrypt/src/port/st/stm32.c. */

    /* The device and driver headers are C only; assembler sources include
     * this file too. */
    #ifndef __ASSEMBLER__
    #ifdef WOLFSSL_STM32_BARE
        /* Direct register access; no HAL or StdPeriph driver. Pull in only the
         * CMSIS device header. Existing direct-register HASH path is reused;
         * RNG goes through the existing WOLFSSL_STM32_RNG_NOLIB path. */
        #ifndef WOLFSSL_STM32_RNG_NOLIB
            #define WOLFSSL_STM32_RNG_NOLIB
        #endif
        #if defined(WOLFSSL_STM32F1)
            #include "stm32f1xx.h"
        #elif defined(WOLFSSL_STM32F2)
            #include "stm32f2xx.h"
        #elif defined(WOLFSSL_STM32F3)
            #include "stm32f3xx.h"
        #elif defined(WOLFSSL_STM32F4)
            #include "stm32f4xx.h"
        #elif defined(WOLFSSL_STM32F7)
            #include "stm32f7xx.h"
        #elif defined(WOLFSSL_STM32L4)
            #include "stm32l4xx.h"
        #elif defined(WOLFSSL_STM32L5)
            #include "stm32l5xx.h"
        #elif defined(WOLFSSL_STM32H7S)
            #include "stm32h7rsxx.h"
        #elif defined(WOLFSSL_STM32H7)
            #include "stm32h7xx.h"
        #elif defined(WOLFSSL_STM32WB)
            #include "stm32wbxx.h"
        #elif defined(WOLFSSL_STM32WL)
            #include "stm32wlxx.h"
        #elif defined(WOLFSSL_STM32G0)
            #include "stm32g0xx.h"
        #elif defined(WOLFSSL_STM32G4)
            #include "stm32g4xx.h"
        #elif defined(WOLFSSL_STM32U5)
            #include "stm32u5xx.h"
        #elif defined(WOLFSSL_STM32U3)
            #include "stm32u3xx.h"
        #elif defined(WOLFSSL_STM32U0)
            #include "stm32u0xx.h"
        #elif defined(WOLFSSL_STM32H5)
            #include "stm32h5xx.h"
        #elif defined(WOLFSSL_STM32C5)
            #include "stm32c5xx.h"
        #elif defined(WOLFSSL_STM32N6)
            #include "stm32n6xx.h"
        #elif defined(WOLFSSL_STM32MP13)
            #include "stm32mp13xx.h"
        #elif defined(WOLFSSL_STM32WBA)
            #include "stm32wbaxx.h"
        #elif defined(WOLFSSL_STM32V8)
            #include "stm32v8xx.h"
        #else
            #error "WOLFSSL_STM32_BARE requires a STM32 family macro \
                (e.g. WOLFSSL_STM32F4, WOLFSSL_STM32H5, WOLFSSL_STM32U5, \
                WOLFSSL_STM32N6, WOLFSSL_STM32V8, ...). Define the matching \
                family flag in user_settings.h."
        #endif
    #elif defined(WOLFSSL_STM32_CUBEMX)
        #if defined(WOLFSSL_STM32F1)
            #include "stm32f1xx_hal.h"
        #elif defined(WOLFSSL_STM32F2)
            #include "stm32f2xx_hal.h"
        #elif defined(WOLFSSL_STM32L5)
            #include "stm32l5xx_hal.h"
        #elif defined(WOLFSSL_STM32L4)
            #include "stm32l4xx_hal.h"
        #elif defined(WOLFSSL_STM32F4)
            #include "stm32f4xx_hal.h"
        #elif defined(WOLFSSL_STM32F7)
            #include "stm32f7xx_hal.h"
        #elif defined(WOLFSSL_STM32F1)
            #include "stm32f1xx_hal.h"
        #elif defined(WOLFSSL_STM32H7S)
            #include "stm32h7rsxx_hal.h"
        #elif defined(WOLFSSL_STM32H7)
            #include "stm32h7xx_hal.h"
        #elif defined(WOLFSSL_STM32WB)
            #include "stm32wbxx_hal.h"
        #elif defined(WOLFSSL_STM32WL)
            #include "stm32wlxx_hal.h"
        #elif defined(WOLFSSL_STM32G0)
            #include "stm32g0xx_hal.h"
        #elif defined(WOLFSSL_STM32G4)
            #include "stm32g4xx_hal.h"
        #elif defined(WOLFSSL_STM32U5)
            #include "stm32u5xx_hal.h"
        #elif defined(WOLFSSL_STM32U3)
            #include "stm32u3xx_hal.h"
        #elif defined(WOLFSSL_STM32H5)
            #include "stm32h5xx_hal.h"
        #elif defined(WOLFSSL_STM32C5)
            #include "stm32c5xx_hal.h"
        #elif defined(WOLFSSL_STM32N6)
            #include "stm32n6xx_hal.h"
        #elif defined(WOLFSSL_STM32V8)
            #include "stm32v8xx_hal.h"
        #elif defined(WOLFSSL_STM32MP13)
            #include "stm32mp13xx_hal.h"
            #include "stm32mp13xx_hal_conf.h"
        #elif defined(WOLFSSL_STM32WBA)
            #include "stm32wbaxx_hal.h"
        #endif
        #if defined(WOLFSSL_CUBEMX_USE_LL) && defined(WOLFSSL_STM32L4)
            #include "stm32l4xx_ll_rng.h"
        #endif

        #ifndef STM32_HAL_TIMEOUT
            #define STM32_HAL_TIMEOUT   0xFF
        #endif
        /* bypass certificate date checking, due to lack of properly
         * configured RTC source */
        #if !defined(HAL_RTC_MODULE_ENABLED) && !defined(XTIME) && \
            !defined(USER_TIME)
            #define NO_ASN_TIME
        #endif

        #if defined(WOLFSSL_STM32_PKA) && !defined(WOLFSSL_SP_INT_NEGATIVE)
            /* enable the negative support for abs(a) |a| */
            #define WOLFSSL_SP_INT_NEGATIVE
        #endif
    #else
        #if defined(WOLFSSL_STM32F2)
            #include "stm32f2xx.h"
            #ifdef STM32_CRYPTO
                #include "stm32f2xx_cryp.h"
            #endif
            #ifdef STM32_HASH
                #include "stm32f2xx_hash.h"
            #endif
        #elif defined(WOLFSSL_STM32F4)
            #include "stm32f4xx.h"
            #ifdef STM32_CRYPTO
                #include "stm32f4xx_cryp.h"
            #endif
            #ifdef STM32_HASH
                #include "stm32f4xx_hash.h"
            #endif
        #elif defined(WOLFSSL_STM32L5)
            #include "stm32l5xx.h"
            #ifdef STM32_CRYPTO
                #include "stm32l5xx_cryp.h"
            #endif
            #ifdef STM32_HASH
                #include "stm32l5xx_hash.h"
            #endif
        #elif defined(WOLFSSL_STM32L4)
            #include "stm32l4xx.h"
            #ifdef STM32_CRYPTO
                #include "stm32l4xx_cryp.h"
            #endif
            #ifdef STM32_HASH
                #include "stm32l4xx_hash.h"
            #endif
        #elif defined(WOLFSSL_STM32F7)
            #include "stm32f7xx.h"
        #elif defined(WOLFSSL_STM32H7)
            #include "stm32h7xx.h"
        #elif defined(WOLFSSL_STM32F1)
            #include "stm32f1xx.h"
        #endif
    #endif /* WOLFSSL_STM32_CUBEMX */
    #endif /* !__ASSEMBLER__ */

    /* L4 sub-variants differ (AES on L48x/L4Ax, HASH on L4Ax only), so drop
     * what this device's CMSIS header says it lacks. */
    #if defined(WOLFSSL_STM32L4) && \
        (defined(WOLFSSL_STM32_BARE) || defined(WOLFSSL_STM32_CUBEMX))
        #if defined(STM32_CRYPTO) && !defined(RCC_AHB2ENR_AESEN)
            #undef STM32_CRYPTO
            #ifdef WC_STM32_AES_192_OFF_BY_HW
                #undef NO_AES_192
            #endif
        #endif
        #if defined(STM32_HASH) && !defined(RCC_AHB2ENR_HASHEN)
            #undef STM32_HASH
            #undef STM32_HMAC
        #endif
    #endif
    /* Same for C5/H5 (e.g. C531, H503/H563 have no AES; C5 parts without
     * HASH), U5 (U575 has no AES) and F72x/F73x (TinyAES, not the CRYP IP
     * the F7 port drives). */
    #if (defined(WOLFSSL_STM32C5) || defined(WOLFSSL_STM32H5)) && \
        (defined(WOLFSSL_STM32_BARE) || defined(WOLFSSL_STM32_CUBEMX))
        #if defined(STM32_CRYPTO) && !defined(RCC_AHB2ENR_AESEN)
            #undef STM32_CRYPTO
            #ifdef WC_STM32_AES_192_OFF_BY_HW
                #undef NO_AES_192
            #endif
        #endif
        #if defined(STM32_HASH) && !defined(RCC_AHB2ENR_HASHEN)
            #undef STM32_HASH
            #undef STM32_HMAC
        #endif
    #endif
    #if defined(WOLFSSL_STM32U5) && \
        (defined(WOLFSSL_STM32_BARE) || defined(WOLFSSL_STM32_CUBEMX))
        #if defined(STM32_CRYPTO) && !defined(RCC_AHB2ENR1_AESEN)
            #undef STM32_CRYPTO
            #ifdef WC_STM32_AES_192_OFF_BY_HW
                #undef NO_AES_192
            #endif
        #endif
        #if defined(STM32_HASH) && !defined(RCC_AHB2ENR1_HASHEN)
            #undef STM32_HASH
            #undef STM32_HMAC
        #endif
    #endif
    #if (defined(WOLFSSL_STM32C5) || defined(WOLFSSL_STM32H5) || \
         defined(WOLFSSL_STM32U5)) && defined(WOLFSSL_STM32_PKA) && \
        !defined(PKA) && \
        (defined(WOLFSSL_STM32_BARE) || defined(WOLFSSL_STM32_CUBEMX))
        #undef WOLFSSL_STM32_PKA
    #endif
    #if defined(WOLFSSL_STM32F7) && defined(STM32_CRYPTO) && \
        !defined(RCC_AHB2ENR_CRYPEN) && \
        (defined(WOLFSSL_STM32_BARE) || defined(WOLFSSL_STM32_CUBEMX))
        #undef STM32_CRYPTO
    #endif
    /* Any family: drop the IPs this device's CMSIS header has no instance
     * for (e.g. F407 has no CRYP or HASH, G071 has no RNG). */
    #if defined(WOLFSSL_STM32_BARE) || defined(WOLFSSL_STM32_CUBEMX)
        #if defined(STM32_CRYPTO) && !defined(CRYP) && !defined(CRYP1) && \
            !defined(AES) && !defined(AES1) && !defined(SAES)
            #undef STM32_CRYPTO
            #ifdef WC_STM32_AES_192_OFF_BY_HW
                #undef NO_AES_192
            #endif
        #endif
        #if defined(STM32_HASH) && !defined(HASH) && !defined(HASH1)
            #undef STM32_HASH
            #undef STM32_HMAC
        #endif
        #if defined(STM32_RNG) && !defined(RNG) && !defined(RNG1)
            #undef STM32_RNG
        #endif
    #endif
    /* The BARE TinyAES driver needs the SAES instance on N6 and H7S. */
    #if (defined(WOLFSSL_STM32N6) || defined(WOLFSSL_STM32H7S)) && \
        defined(WOLFSSL_STM32_BARE) && defined(STM32_CRYPTO) && \
        defined(SAES) && !defined(NO_AES) && \
        !defined(WOLFSSL_STM32_USE_SAES)
        #error "STM32N6/H7S BARE AES needs WOLFSSL_STM32_USE_SAES"
    #endif
#endif /* WOLFSSL_STM32* */
#ifdef WOLFSSL_DEOS
    #include <deos.h>
    #include <timeout.h>
    #include <socketapi.h>
    #include <lwip-socket.h>
    #include <mem.h>
    #include <string.h>
    #include <stdlib.h> /* for rand_r: pseudo-random number generator */
    #include <stdio.h>  /* for snprintf */

    /* use external memory XMALLOC, XFREE and XREALLOC functions */
    #define XMALLOC_USER

    /* disable fall-back case, malloc, realloc and free are unavailable */
    #define WOLFSSL_NO_MALLOC

    /* file system has not been ported since it is a separate product. */

    #define NO_FILESYSTEM

    #ifdef NO_FILESYSTEM
        #define NO_WOLFSSL_DIR
        #define NO_WRITEV
    #endif

    #define TFM_TIMING_RESISTANT
    #define ECC_TIMING_RESISTANT
    #define WC_RSA_BLINDING

    #define HAVE_ECC
    #define TFM_ECC192
    #define TFM_ECC224
    #define TFM_ECC256
    #define TFM_ECC384
    #define TFM_ECC521

    #define HAVE_TLS_EXTENSIONS
    #define HAVE_SUPPORTED_CURVES
    #define HAVE_EXTENDED_MASTER

    #if (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
        #define BIG_ENDIAN_ORDER
    #else
        #undef  BIG_ENDIAN_ORDER
        #define LITTLE_ENDIAN_ORDER
    #endif
#endif /* WOLFSSL_DEOS*/

#ifdef MICRIUM
    #include <stdlib.h>
    #include <os.h>
    #include <app_cfg.h>
    #if defined(RTOS_MODULE_NET_AVAIL) || (APP_CFG_TCPIP_EN == DEF_ENABLED)
        #include <net_cfg.h>
        #include <net_sock.h>
        #if (OS_VERSION < 50000)
            #include <net_err.h>
        #endif
    #endif
    #include <lib_mem.h>
    #include <lib_math.h>
    #include <lib_str.h>
    #include  <stdio.h>
    #include <string.h>

    #define TFM_TIMING_RESISTANT
    #define ECC_TIMING_RESISTANT
    #define WC_RSA_BLINDING
    #define HAVE_HASHDRBG

    #define HAVE_ECC
    #if !defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_NO_MALLOC)
        #define ALT_ECC_SIZE
    #endif
    #define TFM_ECC192
    #define TFM_ECC224
    #define TFM_ECC256
    #define TFM_ECC384
    #define TFM_ECC521

    #define NO_RC4
    #define HAVE_TLS_EXTENSIONS
    #define HAVE_SUPPORTED_CURVES
    #define HAVE_EXTENDED_MASTER

    #define NO_WOLFSSL_DIR
    #define NO_WRITEV

    #define STRING_USER
    #define XSTRCASECMP(s1,s2) strcasecmp((s1),(s2))
    #define XSTRCMP(s1,s2) strcmp((s1),(s2))
    #define XSTRLEN(pstr) ((CPU_SIZE_T)Str_Len((CPU_CHAR *)(pstr)))
    #define XSTRNCPY(pstr_dest, pstr_src, len_max) \
                    ((CPU_CHAR *)Str_Copy_N((CPU_CHAR *)(pstr_dest), \
                     (CPU_CHAR *)(pstr_src), (CPU_SIZE_T)(len_max)))
    #define XSTRNCMP(pstr_1, pstr_2, len_max) \
                    ((CPU_INT16S)Str_Cmp_N((CPU_CHAR *)(pstr_1), \
                     (CPU_CHAR *)(pstr_2), (CPU_SIZE_T)(len_max)))
    #define XSTRNCASECMP(pstr_1, pstr_2, len_max) \
                    ((CPU_INT16S)Str_CmpIgnoreCase_N((CPU_CHAR *)(pstr_1), \
                     (CPU_CHAR *)(pstr_2), (CPU_SIZE_T)(len_max)))
    #define XSTRSTR(pstr, pstr_srch) \
                    ((CPU_CHAR *)Str_Str((CPU_CHAR *)(pstr), \
                     (CPU_CHAR *)(pstr_srch)))
    #define XSTRNSTR(pstr, pstr_srch, len_max) \
                    ((CPU_CHAR *)Str_Str_N((CPU_CHAR *)(pstr), \
                     (CPU_CHAR *)(pstr_srch),(CPU_SIZE_T)(len_max)))
    #define XSTRNCAT(pstr_dest, pstr_cat, len_max) \
                    ((CPU_CHAR *)Str_Cat_N((CPU_CHAR *)(pstr_dest), \
                     (const CPU_CHAR *)(pstr_cat),(CPU_SIZE_T)(len_max)))
    #ifndef XATOI /* if custom XATOI is not already defined */
        #define XATOI(s) atoi((s))
    #endif
    #if defined(USE_WOLF_STRTOK)
        #define XSTRTOK(s1, d, ptr) wc_strtok((s1), (d), (ptr))
    #else
        #define XSTRTOK(s1, d, ptr) strtok_r((s1), (d), (ptr))
    #endif
    #define XMEMSET(pmem, data_val, size) \
                    ((void)Mem_Set((void *)(pmem), \
                    (CPU_INT08U) (data_val), \
                    (CPU_SIZE_T)(size)))
    #define XMEMCPY(pdest, psrc, size) ((void)Mem_Copy((void *)(pdest), \
                     (void *)(psrc), (CPU_SIZE_T)(size)))

    #if (OS_VERSION < 50000)
        #define XMEMCMP(pmem_1, pmem_2, size)                   \
                   (((CPU_BOOLEAN)Mem_Cmp((void *)(pmem_1),     \
                                          (void *)(pmem_2),     \
                     (CPU_SIZE_T)(size))) ? DEF_NO : DEF_YES)
    #else
      /* Work around for Micrium OS version 5.8 change in behavior
       * that returns DEF_NO for 0 size compare
       */
        #define XMEMCMP(pmem_1, pmem_2, size)                           \
            (( (size < 1 ) ||                                           \
               ((CPU_BOOLEAN)Mem_Cmp((void *)(pmem_1),                  \
                                     (void *)(pmem_2),                  \
                                     (CPU_SIZE_T)(size)) == DEF_YES))   \
             ? 0 : 1)
        #define XSNPRINTF snprintf
    #endif

    #define XMEMMOVE(pdest, psrc, size) ((void)Mem_Move((void *)(pdest), \
                     (void *)(psrc), (CPU_SIZE_T)(size)))

    #if (OS_CFG_MUTEX_EN == DEF_DISABLED)
        #define SINGLE_THREADED
    #endif

    #if (CPU_CFG_ENDIAN_TYPE == CPU_ENDIAN_TYPE_BIG)
        #define BIG_ENDIAN_ORDER
    #else
        #undef  BIG_ENDIAN_ORDER
        #define LITTLE_ENDIAN_ORDER
    #endif
#endif /* MICRIUM */

#if defined(sun) || defined(__sun)
# if defined(__SVR4) || defined(__svr4__)
    /* Solaris */
    #ifndef WOLFSSL_SOLARIS
        #define WOLFSSL_SOLARIS
    #endif
# else
    /* SunOS */
# endif
#endif

#ifdef WOLFSSL_SOLARIS
    /* Avoid naming clash with fp_zero from math.h > ieefp.h */
    #define WOLFSSL_DH_CONST
#endif

#ifdef WOLFSSL_MCF5441X
    #define BIG_ENDIAN_ORDER
    #ifndef SIZEOF_LONG
        #define SIZEOF_LONG 4
    #endif
    #ifndef SIZEOF_LONG_LONG
        #define SIZEOF_LONG_LONG 8
    #endif
#endif

#ifdef WOLFSSL_QL
    #error "WOLFSSL_QL support has been removed"
#endif


#if defined(WOLFSSL_XILINX)
    #if !defined(WOLFSSL_XILINX_CRYPT_VERSAL)
        #define NO_DEV_RANDOM
    #endif
    #undef  NO_WOLFSSL_DIR
    #define NO_WOLFSSL_DIR

    #undef  HAVE_AESGCM
    #define HAVE_AESGCM
#endif

/* Detect an M-profile core without UMAAL, which selects the UMAAL-free
 * variants in sp_cortexm.c and the thumb2-* assembly. That is the Cortex-M3,
 * and equally any ARMv8-M part built without the optional DSP extension - a
 * case __ARM_ARCH_7M__ alone does not catch. Toolchains define
 * __ARM_FEATURE_DSP exactly when the extension, and so UMAAL, is present. */
#if !defined(WOLFSSL_ARM_ARCH_7M) && !defined(__ARM_FEATURE_DSP) && \
    (defined(__ARM_ARCH_7M__) || \
     (defined(__ARM_ARCH_PROFILE) && (__ARM_ARCH_PROFILE == 'M')))
    #define WOLFSSL_ARM_ARCH_7M
#endif
#if defined(WOLFSSL_SP_ARM_CORTEX_M_ASM) && defined(WOLFSSL_ARM_ARCH_7M)
    #undef  WOLFSSL_SP_NO_UMAAL
    #define WOLFSSL_SP_NO_UMAAL
#endif

/* CTR_DRBG passes its secret Key and V through AES (key expansion included)
 * on every generate, so where the C table core is the AES, default to the
 * cache-line-touching lookups: otherwise a cache-timing observer could
 * recover the DRBG state and predict its output.  That includes 32-bit Arm
 * table asm (Thumb-2, or no crypto extensions), which aes.c routes to the C
 * core under touch-lines (WC_AES_TOUCH_LINES_C_CORE).  The other Arm asm
 * (AArch64, and 32-bit with crypto extensions) cannot honor touch-lines, and
 * the hardware and bitsliced backends use no tables.
 * WOLFSSL_AES_NO_TOUCH_LINES opts out.  Set here, ahead of the stride cap
 * below. */
#if defined(WOLFSSL_DRBG_CTR) && !defined(NO_AES) && \
    (!defined(WOLFSSL_ARMASM) || \
     (!defined(__aarch64__) && \
      (defined(WOLFSSL_ARMASM_THUMB2) || \
       defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)))) && \
    !defined(WC_AES_BITSLICED) && \
    !defined(WC_NO_CACHE_RESISTANT) && \
    !defined(WOLFSSL_AES_NO_TOUCH_LINES) && !defined(WOLFSSL_AES_TOUCH_LINES)
    #define WOLFSSL_AES_TOUCH_LINES
#endif

/* Cortex-M flash reads as little as 8 bytes; cap the touch-lines stride to
 * match.  aes.c sets the non-M default; the #ifndef lets the user override. */
#if defined(WOLFSSL_AES_TOUCH_LINES) && !defined(WC_CACHE_LINE_SZ) && \
    (defined(__ARM_ARCH_6M__) || defined(__ARM_ARCH_7M__) || \
     defined(__ARM_ARCH_7EM__) || \
     (defined(__ARM_ARCH_PROFILE) && (__ARM_ARCH_PROFILE == 'M')))
    #define WC_CACHE_LINE_SZ 8
#endif

#if defined(WOLFSSL_XILINX_CRYPT) || defined(WOLFSSL_AFALG_XILINX)
    #if defined(WOLFSSL_ARMASM)
        #error can not use both ARMv8 instructions and XILINX hardened crypto
    #endif
    #if defined(WOLFSSL_SHA3)
        /* only SHA3-384 is supported */
        #undef WOLFSSL_NOSHA3_224
        #undef WOLFSSL_NOSHA3_256
        #undef WOLFSSL_NOSHA3_512
        #define WOLFSSL_NOSHA3_224
        #define WOLFSSL_NOSHA3_256
        #define WOLFSSL_NOSHA3_512
        #ifndef WOLFSSL_NO_SHAKE128
            #define WOLFSSL_NO_SHAKE128
        #endif
        #ifndef WOLFSSL_NO_SHAKE256
            #define WOLFSSL_NO_SHAKE256
        #endif
    #endif
    #ifdef WOLFSSL_AFALG_XILINX_AES
        #undef  WOLFSSL_AES_DIRECT
        #define WOLFSSL_AES_DIRECT
    #endif
#endif /*(WOLFSSL_XILINX_CRYPT)*/

#ifdef WOLFSSL_KCAPI_AES
    #define WOLFSSL_AES_GCM_FIXED_IV_AAD
#endif
#ifdef WOLFSSL_KCAPI_ECC
    #undef  ECC_USER_CURVES
    #define ECC_USER_CURVES
    #undef  NO_ECC256
    #undef  HAVE_ECC384
    #define HAVE_ECC384
    #undef  HAVE_ECC521
    #define HAVE_ECC521
#endif

#ifdef WOLFSSL_ZEPHYR
/* Assembly sources reach settings.h through libwolfssl_sources_asm.h and need
 * only the feature macros. The Zephyr headers below, and the z_realloc
 * prototype, are C - without this guard the assembler is handed <stdlib.h>. */
#ifndef __ASSEMBLER__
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
#if KERNEL_VERSION_NUMBER >= 0x30100
    #include <zephyr/kernel.h>
    #include <zephyr/sys/printk.h>
    #include <zephyr/sys/util.h>
    #if defined(WOLFSSL_HAVE_MIN) || defined(WOLFSSL_HAVE_MAX)
        /* Zephyr 4.5 moved the lowercase min() and max() out of util.h */
        #ifdef __has_include
            #if __has_include(<zephyr/sys/minmax.h>)
                #include <zephyr/sys/minmax.h>
            #endif
        #endif
    #endif
#else
    #include <kernel.h>
    #include <sys/printk.h>
    #include <sys/util.h>
#endif
    #include <stdlib.h>

    #ifdef __cplusplus
        extern "C" {
    #endif

    #define WOLFSSL_DH_CONST
    #define NO_WRITEV
    #define NO_STDLIB_ISASCII

    #define USE_FLAT_BENCHMARK_H
    #define USE_FLAT_TEST_H
    #define EXIT_FAILURE 1
    /* A Zephyr application normally has no argv to hand the test or benchmark
     * entry points. One that does - it may build its own argument list to pick
     * an algorithm subset - can define WOLFSSL_ZEPHYR_MAIN_ARGS to keep the
     * option parsing compiled in. */
    #ifndef WOLFSSL_ZEPHYR_MAIN_ARGS
        #define MAIN_NO_ARGS
    #endif

    void *z_realloc(void *ptr, size_t size);
    #define realloc   z_realloc

    /* Zephyr < 4.1: ask <net/socket.h> for the POSIX socket names. Newer
     * Zephyr dropped this option; wolfSSL reaches the zsock_* API by name
     * through the XSOCKET_* macros in wolfio.h instead. */
    #if KERNEL_VERSION_NUMBER < 0x40100
    #if !defined(CONFIG_NET_SOCKETS_POSIX_NAMES) && !defined(CONFIG_POSIX_API)
    #define CONFIG_NET_SOCKETS_POSIX_NAMES
    #endif
    #endif
#endif /* !__ASSEMBLER__ */
#endif /* WOLFSSL_ZEPHYR */

#ifdef WOLFSSL_IMX6
    #ifndef SIZEOF_LONG_LONG
        #define SIZEOF_LONG_LONG 8
    #endif
#endif

/* Setting supported CAAM algorithms */
#ifdef WOLFSSL_IMX6Q_CAAM
    #undef  WOLFSSL_CAAM
    #define WOLFSSL_CAAM

    /* hardware does not support AES-GCM and ECC
     * has the low power AES module only (no high power with GCM) */
    #define WOLFSSL_LP_ONLY_CAAM_AES
    #define WOLFSSL_NO_CAAM_ECC
#endif

#ifdef WOLFSSL_SECO_CAAM
    #define WOLFSSL_CAAM

    #define WOLFSSL_HASH_KEEP
    #define WOLFSSL_NO_CAAM_BLOB
#endif

#ifdef WOLFSSL_IMXRT1170_CAAM
    #define WOLFSSL_CAAM
#endif

/* OS specific support so far */
#ifdef WOLFSSL_CAAM_LINUX
    #undef  WOLFSSL_CAAM
    #define WOLFSSL_CAAM
    /* The driver core carries no hash descriptors, so hashing stays in
     * software, the same as QNX. */
    #undef  WOLFSSL_NO_CAAM_HASH
    #define WOLFSSL_NO_CAAM_HASH
    /* No i.MX style secure memory block, so no blobs or black keys. This one
     * is load bearing rather than cosmetic: it is what separates the
     * incompatible caamGetPartition()/caamFreePart() declarations in
     * caam_driver.h from those in wolfcaam.h. Deriving it here, not only in
     * configure, is what lets a user_settings.h build that
     * defines WOLFSSL_CAAM_LINUX compile at all. */
    #undef  WOLFSSL_CAAM_NO_SM
    #define WOLFSSL_CAAM_NO_SM
    #undef  WOLFSSL_NO_CAAM_BLOB
    #define WOLFSSL_NO_CAAM_BLOB
    /* Public key is not dispatched by this port yet, so leave ECC in
     * software rather than half offloading it. */
    #undef  WOLFSSL_NO_CAAM_ECC
    #define WOLFSSL_NO_CAAM_ECC
    /* Only AES-CBC/CTR/ECB and the TRNG are dispatched, so do not advertise
     * the AEAD and CMAC modes to the crypto callback layer. Routing them here
     * only to answer CRYPTOCB_UNAVAILABLE is not free: wc_CAAM_AesCcmDecrypt()
     * zeroes the caller's output on any non-zero return, which destroys the
     * ciphertext of an in place decrypt before the software fallback reads
     * it. */
    #undef  WOLFSSL_LP_ONLY_CAAM_AES
    #define WOLFSSL_LP_ONLY_CAAM_AES
    #undef  WOLFSSL_NO_CAAM_AESCCM
    #define WOLFSSL_NO_CAAM_AESCCM
    #undef  WOLFSSL_NO_CAAM_CMAC
    #define WOLFSSL_NO_CAAM_CMAC
#endif

#ifdef WOLFSSL_QNX_CAAM
    /* shim layer for QNX hashing not yet implemented */
    #define WOLFSSL_NO_CAAM_HASH
#endif

/* NXP QorIQ SEC, the T-series PowerPC security engine. Shares the CAAM
 * descriptor architecture but is a separate, self-contained port. */
#ifdef WOLFSSL_SEC_QORIQ
    /* The engine is normally reached through the crypto callback layer.
     * A minimal build (bring-up harness, boot loader) can call the driver
     * API directly and skip that layer entirely. */
    #ifndef WOLFSSL_SEC_QORIQ_NO_CRYPTOCB
        #undef  WOLF_CRYPTO_CB
        #define WOLF_CRYPTO_CB
    #endif

    /* devId must be visible to every translation unit, not just the ones
     * that include the port header: wolfcrypt/test/test.c and the benchmark
     * select their device from WC_USE_DEVID and never include sec_qoriq.h.
     * Defining it only there left the port registered but never called. */
    #ifndef WOLFSSL_SEC_QORIQ_DEVID
        #define WOLFSSL_SEC_QORIQ_DEVID 0x53454351 /* "SECQ" */
    #endif
    #if !defined(WC_USE_DEVID) && !defined(WOLFSSL_SEC_QORIQ_NO_CRYPTOCB)
        #define WC_USE_DEVID WOLFSSL_SEC_QORIQ_DEVID
    #endif

    /* pick a backend if the build did not name one */
    #if !defined(WOLFSSL_SEC_QORIQ_BAREMETAL) && \
        !defined(WOLFSSL_SEC_QORIQ_LINUX) && \
        !defined(WOLFSSL_SEC_QORIQ_SIM)
        #define WOLFSSL_SEC_QORIQ_BAREMETAL
    #endif
    #if (defined(WOLFSSL_SEC_QORIQ_BAREMETAL) && \
            defined(WOLFSSL_SEC_QORIQ_LINUX)) || \
        (defined(WOLFSSL_SEC_QORIQ_BAREMETAL) && \
            defined(WOLFSSL_SEC_QORIQ_SIM)) || \
        (defined(WOLFSSL_SEC_QORIQ_LINUX) && defined(WOLFSSL_SEC_QORIQ_SIM))
        #error "Select only one WOLFSSL_SEC_QORIQ backend"
    #endif
#endif /* WOLFSSL_SEC_QORIQ */

#ifdef WOLFSSL_CAAM
    /* switch for all AES type algos */
    #undef  WOLFSSL_CAAM_CIPHER
    #define WOLFSSL_CAAM_CIPHER
    #ifdef WOLFSSL_CAAM_CIPHER
        #ifndef WOLFSSL_LP_ONLY_CAAM_AES
            /* GCM and XTS mode are only available in the high power module */
            #define WOLFSSL_CAAM_AESGCM
            #define WOLFSSL_CAAM_AESXTS
        #endif
        #ifndef WOLFSSL_NO_CAAM_AESCCM
            #define WOLFSSL_CAAM_AESCCM
        #endif
        #define WOLFSSL_CAAM_AESCTR
        #define WOLFSSL_CAAM_AESCBC
        #ifndef WOLFSSL_NO_CAAM_CMAC
            #define WOLFSSL_CAAM_CMAC
        #endif
    #endif /* WOLFSSL_CAAM_CIPHER */
    #if defined(HAVE_AESGCM) || defined(WOLFSSL_AES_XTS) || \
            defined(WOLFSSL_CMAC)
        /* large performance gain with HAVE_AES_ECB defined */
        #undef HAVE_AES_ECB
        #define HAVE_AES_ECB

        /* @TODO used for now until plugging in caam aes use with qnx */
        #undef WOLFSSL_AES_DIRECT
        #define WOLFSSL_AES_DIRECT
    #endif

    /* switch for all hashing algos */
    #ifndef WOLFSSL_NO_CAAM_HASH
        #define WOLFSSL_CAAM_HASH
    #endif
    #if defined(WOLFSSL_DEVCRYPTO_HMAC)
        /* HMAC is through the devcrypto calls */
        #define WOLFSSL_CAAM_HMAC
    #endif

    /* public key operations */
    #ifndef WOLFSSL_NO_CAAM_ECC
        #undef  WOLFSSL_CAAM_ECC
        #define WOLFSSL_CAAM_ECC
    #endif

    /* so far curve25519 support was only done with the SECO */
    #ifdef WOLFSSL_SECO_CAAM
        #define WOLFSSL_CAAM_CURVE25519
    #endif

    /* Blob support */
    #ifndef WOLFSSL_NO_CAAM_BLOB
        #define WOLFSSL_CAAM_BLOB
    #endif
#endif

#if defined(__xtensa__)
    /* Compilers for Xtensa have been seen to compile C code into
     * non-constant time assembly code. The small implementation is not known
     * to have these issues. */
    #undef CURVE25519_SMALL
    #define CURVE25519_SMALL
    #undef ED25519_SMALL
    #define ED25519_SMALL
    #undef CURVE448_SMALL
    #define CURVE448_SMALL
    #undef ED448_SMALL
    #define ED448_SMALL
    /* Only these algorithms are affected. */
    #if defined(HAVE_CURVE25519) || defined(HAVE_ED25519) || \
        defined(HAVE_CURVE448) || defined(HAVE_ED448)
        #warning "Contact wolfSSL support for a fast implementation that is " \
                 "constant time"
    #endif
#endif

#if defined(NO_WC_SSIZE_TYPE) || defined(ssize_t)
    /* ssize_t comes from system headers or user_settings.h */
#elif defined(WC_SSIZE_TYPE)
    typedef WC_SSIZE_TYPE ssize_t;
#elif defined(_MSC_VER)
    #include <BaseTsd.h>
    typedef SSIZE_T ssize_t;
#endif

/* If DCP is used without SINGLE_THREADED, enforce WOLFSSL_CRYPT_HW_MUTEX */
#if defined(WOLFSSL_IMXRT_DCP) && !defined(SINGLE_THREADED)
    #undef WOLFSSL_CRYPT_HW_MUTEX
    #define WOLFSSL_CRYPT_HW_MUTEX 1
#endif

#if !defined(XMALLOC_USER) && !defined(MICRIUM_MALLOC) && \
    !defined(WOLFSSL_LEANPSK) && !defined(NO_WOLFSSL_MEMORY) && \
    !defined(XMALLOC_OVERRIDE)
    #define USE_WOLFSSL_MEMORY
#endif

#ifdef WOLFSSL_EMBOS
    #include "RTOS.h"
    #if !defined(XMALLOC_USER) && !defined(NO_WOLFSSL_MEMORY) && \
        !defined(WOLFSSL_STATIC_MEMORY)
        /* Per the user manual of embOS https://www.segger.com/downloads/embos/UM01001
         * this API has changed with V5. */
        #if (OS_VERSION >= 50000U)
            #define XMALLOC(s, h, type)  ((void)(h), (void)(type), OS_HEAP_malloc((s)))
            #define XFREE(p, h, type)    ((void)(h), (void)(type), OS_HEAP_free((p)))
            #define XREALLOC(p, n, h, t) ((void)(h), (void)(t), OS_HEAP_realloc((p), (n)))
        #else
            #define XMALLOC(s, h, type)  ((void)(h), (void)(type), OS_malloc((s)))
            #define XFREE(p, h, type)    ((void)(h), (void)(type), OS_free((p)))
            #define XREALLOC(p, n, h, t) ((void)(h), (void)(t), OS_realloc((p), (n)))
        #endif
    #endif
#endif


/* stream ciphers except arc4 need 32bit alignment, intel ok without */
#ifndef XSTREAM_ALIGN
    #if defined(__x86_64__) || defined(__ia64__) || defined(__i386__)
        #define NO_XSTREAM_ALIGN
    #else
        #define XSTREAM_ALIGN
    #endif
#endif

/* write dup cannot be used with secure renegotiation because write dup
 * make write side write only and read side read only */
#if defined(HAVE_WRITE_DUP) && defined(HAVE_SECURE_RENEGOTIATION)
    #error "WRITE DUP and SECURE RENEGOTIATION cannot both be on"
#endif

#ifdef WOLFSSL_SGX
    #ifdef _MSC_VER
        #define NO_RC4
        #ifndef HAVE_FIPS
            #define WOLFCRYPT_ONLY
            #define NO_DES3
            #define NO_SHA
            #define NO_MD5
        #else
            #define TFM_TIMING_RESISTANT
            #define NO_WOLFSSL_DIR
            #define NO_WRITEV
            #define NO_MAIN_DRIVER
            #define WOLFSSL_LOG_PRINTF
            #define WOLFSSL_DH_CONST
        #endif
    #else
        #define HAVE_ECC
        #define NO_WRITEV
        #define NO_MAIN_DRIVER
        #define USER_TICKS
        #define WOLFSSL_LOG_PRINTF
        #define WOLFSSL_DH_CONST
    #endif /* _MSC_VER */
    #if !defined(HAVE_FIPS) && !defined(NO_RSA)
        #define WC_RSA_BLINDING
    #endif

    #define NO_FILESYSTEM
    #define ECC_TIMING_RESISTANT
    #define TFM_TIMING_RESISTANT
    #define SINGLE_THREADED
    #define NO_ASN_TIME /* can not use headers such as windows.h */
    #define HAVE_AESGCM
    #define USE_CERT_BUFFERS_2048
#endif /* WOLFSSL_SGX */

/* OP-TEE trusted application. Runs against libutee rather than a C library,
 * so there are no file descriptors, sockets, directories or wall clock, and
 * a TA is single threaded. The TA toolchain is a Linux cross compiler and
 * still predefines __unix__, so the environment has to be named explicitly. */
#ifdef WOLFSSL_OPTEE
    /* Included here so every translation unit sees the TEE API regardless of
     * allocator or time options, and so compiler.h's fallthrough macro is
     * visible before types.h chooses FALL_THROUGH. */
    #include <tee_internal_api.h>
    #define NO_FILESYSTEM
    #define NO_WOLFSSL_DIR
    #define NO_WRITEV
    #define NO_MAIN_DRIVER
    #define SINGLE_THREADED
    #ifndef WOLFSSL_NO_GETPID
        #define WOLFSSL_NO_GETPID
    #endif
    /* The only wall clock a trusted application can reach belongs to the
     * normal world, so certificate dates are off by default. A project that
     * accepts that clock defines WOLFSSL_OPTEE_ASN_TIME, which turns on XTIME
     * from TEE_GetREETime and the TEE_GetSystemTime timers. USER_TICKS is not
     * set either way, since those timers are supplied here; a project may
     * still define it to override them. */
    #ifndef WOLFSSL_OPTEE_ASN_TIME
        #define NO_ASN_TIME
    #endif
#endif /* WOLFSSL_OPTEE */

/* FreeScale MMCAU hardware crypto has 4 byte alignment.
   However, KSDK fsl_mmcau.h gives API with no alignment
   requirements (4 byte alignment is managed internally by fsl_mmcau.c) */
#ifdef FREESCALE_MMCAU
    #ifdef FREESCALE_MMCAU_CLASSIC
        #define WOLFSSL_MMCAU_ALIGNMENT 4
    #else
        #define WOLFSSL_MMCAU_ALIGNMENT 0
    #endif
#endif

/* if using hardware crypto and have alignment requirements, specify the
   requirement here.  The record header of SSL/TLS will prevent easy alignment.
   This hint tries to help as much as possible.  */
#ifndef WOLFSSL_GENERAL_ALIGNMENT
    #ifdef WOLFSSL_AESNI
        #define WOLFSSL_GENERAL_ALIGNMENT 16
    #elif defined(XSTREAM_ALIGN)
        #define WOLFSSL_GENERAL_ALIGNMENT  4
    #elif defined(FREESCALE_MMCAU) || defined(FREESCALE_MMCAU_CLASSIC)
        #define WOLFSSL_GENERAL_ALIGNMENT  WOLFSSL_MMCAU_ALIGNMENT
    #else
        #define WOLFSSL_GENERAL_ALIGNMENT  0
    #endif
#endif

#if defined(WOLFSSL_GENERAL_ALIGNMENT) && (WOLFSSL_GENERAL_ALIGNMENT > 0)
    #if defined(_MSC_VER)
        #define XGEN_ALIGN __declspec(align(WOLFSSL_GENERAL_ALIGNMENT))
    #elif defined(__GNUC__)
        #define XGEN_ALIGN __attribute__((aligned(WOLFSSL_GENERAL_ALIGNMENT)))
    #else
        #define XGEN_ALIGN
    #endif
#else
    #define XGEN_ALIGN
#endif

#if defined(__mips) || defined(__mips64) || \
    defined(WOLFSSL_SP_MIPS64) || defined(WOLFSSL_SP_MIPS) || \
    defined(__sparc) || defined(__arm__) || defined(__aarch64__)
    /* This setting currently only affects big endian targets, currently
     * only in sp_read_unsigned_bin().
     */
    #undef WOLFSSL_SP_INT_DIGIT_ALIGN
    #define WOLFSSL_SP_INT_DIGIT_ALIGN
#endif

#if defined(__APPLE__) || defined(WOLF_C89)
    #define WOLFSSL_SP_NO_DYN_STACK
#endif

#if defined(__WATCOMC__) && !defined(WOLF_NO_VARIADIC_MACROS)
    #define WOLF_NO_VARIADIC_MACROS
#endif

#ifdef __INTEL_COMPILER
    #pragma warning(disable:2259) /* explicit casts to smaller sizes, disable */
#endif

/* ---------------------------------------------------------------------------
 * Math Library Selection (in order of preference)
 * ---------------------------------------------------------------------------
 */
#if !defined(HAVE_FIPS_VERSION) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 5))
    #if defined(WOLFSSL_SP_MATH_ALL)
        /*  1) SP Math: wolfSSL proprietary math implementation (sp_int.c).
         *      Constant time: Always
         *      Enable:        WOLFSSL_SP_MATH_ALL
         */
        #undef USE_FAST_MATH
        #undef USE_INTEGER_HEAP_MATH
    #elif defined(WOLFSSL_SP_MATH)
        /*  2) SP Math with restricted key sizes: wolfSSL proprietary math
         *         implementation (sp_*.c).
         *      Constant time: Always
         *      Enable:        WOLFSSL_SP_MATH
         */
        #undef USE_FAST_MATH
        #undef USE_INTEGER_HEAP_MATH
    #elif defined(USE_FAST_MATH)
        /*  3) Tom's Fast Math: Stack based (tfm.c)
         *      Constant time: Only with TFM_TIMING_RESISTANT
         *      Enable:        USE_FAST_MATH
         */
        #undef USE_INTEGER_HEAP_MATH
    #elif defined(USE_INTEGER_HEAP_MATH)
        /*  4) Integer Heap Math:  Heap based (integer.c)
         *      Constant time: Not supported
         *      Enable:        USE_INTEGER_HEAP_MATH
         */
    #elif defined(NO_BIG_INT)
        /*  5) No big integer math libraries
         */
    #else
        /* default is SP Math. */
        #define WOLFSSL_SP_MATH_ALL
    #endif
#elif defined(WOLFCRYPT_FIPS_RAND)
    #ifndef NO_BIG_INT
        #define NO_BIG_INT
    #endif
#else
    /* FIPS 140-2 or older */
    /* Default to fast math (tfm.c), but allow heap math (integer.c) */
    #if !defined(USE_INTEGER_HEAP_MATH)
        #undef  USE_FAST_MATH
        #define USE_FAST_MATH
        #ifndef FP_MAX_BITS
            #define FP_MAX_BITS 8192
        #endif
    #endif
#endif

/* Verify that only one of the above multi-precision math libraries is enabled */
#if (defined(WOLFSSL_SP_MATH_ALL) && \
        (defined(USE_FAST_MATH) || defined(USE_INTEGER_HEAP_MATH))) || \
    (defined(USE_FAST_MATH) && defined(USE_INTEGER_HEAP_MATH))
    #error Cannot enable more than one multiple precision math library!
#endif
/*----------------------------------------------------------------------------*/

/* SP Math specific options */
/* Determine when mp_add_d is required. */
#if !defined(NO_PWDBASED) || defined(WOLFSSL_KEY_GEN) || !defined(NO_DH) || \
    !defined(NO_DSA) || defined(HAVE_ECC) || \
    !defined(NO_RSA) || defined(OPENSSL_EXTRA)
    #define WOLFSSL_SP_ADD_D
#endif

/* Determine when mp_sub_d is required. */
#if (!defined(NO_RSA) && !defined(WOLFSSL_RSA_VERIFY_ONLY)) || \
    !defined(NO_DH) || defined(HAVE_ECC) || !defined(NO_DSA)
    #define WOLFSSL_SP_SUB_D
#endif

/* Determine when mp_read_radix with a radix of 10 is required. */
#if (defined(WOLFSSL_SP_MATH_ALL) && !defined(NO_RSA) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY)) || defined(HAVE_ECC) || \
    !defined(NO_DSA) || defined(OPENSSL_EXTRA) || defined(WOLFSSL_PUBLIC_MP)
    #define WOLFSSL_SP_READ_RADIX_16
#endif

/* Determine when mp_read_radix with a radix of 10 is required. */
#if defined(WOLFSSL_SP_MATH_ALL) && !defined(NO_RSA) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY)
    #define WOLFSSL_SP_READ_RADIX_10
#endif

/* Determine when mp_invmod is required. */
#if defined(HAVE_ECC) || !defined(NO_DSA) || defined(OPENSSL_EXTRA) || \
    (!defined(NO_RSA) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
     !defined(WOLFSSL_RSA_PUBLIC_ONLY)) || defined(OPENSSL_EXTRA)
    #define WOLFSSL_SP_INVMOD
#endif

/* Determine when mp_invmod_mont_ct is required. */
#if defined(WOLFSSL_SP_MATH_ALL) && defined(HAVE_ECC)
    #define WOLFSSL_SP_INVMOD_MONT_CT
#endif

/* Determine when mp_prime_gen is required. */
#if (defined(WOLFSSL_SP_MATH_ALL) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY)) || !defined(NO_DH) || \
    (!defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)) || \
    (defined(HAVE_ECC) && defined(WOLFSSL_CUSTOM_CURVES) && \
     defined(HAVE_COMP_KEY))
    #define WOLFSSL_SP_PRIME_GEN
#endif

#if (defined(WOLFSSL_SP_MATH_ALL) && !defined(WOLFSSL_RSA_VERIFY_ONLY)) || \
    (defined(WOLFSSL_KEY_GEN) && !defined(NO_RSA)) || \
    defined(OPENSSL_EXTRA) || defined(WOLFCRYPT_HAVE_SAKKE) || \
    (defined(HAVE_ECC) && defined(HAVE_ECC_CDH))
    /* Determine when mp_mul_d is required */
    #define WOLFSSL_SP_MUL_D
#endif


/* user can specify what curves they want with ECC_USER_CURVES otherwise
 * all curves are on by default for now */
#ifndef ECC_USER_CURVES
    #ifdef WOLFSSL_SP_MATH
        /* for single precision math only make sure the enabled key sizes are
         * included in the ECC curve table */
        #if defined(WOLFSSL_SP_NO_256) && !defined(NO_ECC256)
            #define NO_ECC256
        #endif
        #if defined(WOLFSSL_SP_384) && !defined(HAVE_ECC384)
            #define HAVE_ECC384
        #endif
        #if defined(WOLFSSL_SP_521) && !defined(HAVE_ECC521)
            #define HAVE_ECC521
        #endif
    #elif !defined(HAVE_ALL_CURVES)
        #define HAVE_ALL_CURVES
    #endif
#endif

/* The minimum allowed ECC key size */
/* Note: 224-bits is equivalent to 2048-bit RSA */
#ifndef ECC_MIN_KEY_SZ
    #ifdef WOLFSSL_MIN_ECC_BITS
        #define ECC_MIN_KEY_SZ WOLFSSL_MIN_ECC_BITS
    #else
        #if defined(WOLFSSL_HARDEN_TLS) && \
            !defined(WOLFSSL_HARDEN_TLS_NO_PKEY_CHECK)
            /* Using guidance from section 5.6.1
             * https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf */
            #if WOLFSSL_HARDEN_TLS >= 128
                #define ECC_MIN_KEY_SZ 256
            #elif WOLFSSL_HARDEN_TLS >= 112
                #define ECC_MIN_KEY_SZ 224
            #endif
        #elif FIPS_VERSION_GE(2,0)
            /* FIPSv2 and ready (for now) includes 192-bit support */
            #define ECC_MIN_KEY_SZ 192
        #else
            #define ECC_MIN_KEY_SZ 224
        #endif
    #endif
#endif

#if defined(WOLFSSL_HARDEN_TLS) && ECC_MIN_KEY_SZ < 224 && \
    !defined(WOLFSSL_HARDEN_TLS_NO_PKEY_CHECK)
    /* Implementations MUST NOT negotiate cipher suites offering less than
     * 112 bits of security.
     * https://www.rfc-editor.org/rfc/rfc9325#section-4.1
     * Using guidance from section 5.6.1
     * https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf */
    #error "For 112 bits of security ECC needs at least 224 bit keys"
#endif

/* ECC Configs */
#ifdef HAVE_ECC
    /* By default enable Sign, Verify, DHE, Key Import and Key Export unless
     * explicitly disabled */
    #if !defined(NO_ECC_SIGN) && \
            (!defined(ECC_TIMING_RESISTANT) || \
            (defined(ECC_TIMING_RESISTANT) && !defined(WC_NO_RNG)))
        #undef HAVE_ECC_SIGN
        #define HAVE_ECC_SIGN
    #endif
    #ifndef NO_ECC_VERIFY
        #undef HAVE_ECC_VERIFY
        #define HAVE_ECC_VERIFY
    #endif
    #ifndef NO_ECC_CHECK_KEY
        #undef HAVE_ECC_CHECK_KEY
        #define HAVE_ECC_CHECK_KEY
    #endif
    #if !defined(NO_ECC_DHE) && !defined(WC_NO_RNG)
        #undef HAVE_ECC_DHE
        #define HAVE_ECC_DHE
    #endif
    #ifndef NO_ECC_KEY_IMPORT
        #undef HAVE_ECC_KEY_IMPORT
        #define HAVE_ECC_KEY_IMPORT
    #endif
    /* The ECC key export requires mp_int or SP */
    #if (!defined(NO_ECC_KEY_EXPORT) && defined(WOLFSSL_SP_MATH)) || \
        (!defined(NO_ECC_KEY_EXPORT) && !defined(NO_BIG_INT))
        #undef HAVE_ECC_KEY_EXPORT
        #define HAVE_ECC_KEY_EXPORT
    #endif
#endif /* HAVE_ECC */

/* The FIPS-validated ecc.c gates wc_ecc_point_is_on_curve behind
 * USE_ECC_B_PARAM. That guard was removed from the non-FIPS tree (the
 * function is now unconditionally compiled in). Force-define the flag
 * when building with any FIPS module so the certified file still
 * provides the symbol. */
 #if defined(HAVE_FIPS) && !defined(USE_ECC_B_PARAM)
 #define USE_ECC_B_PARAM
#endif

#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && defined(HAVE_ECC) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && !defined(WOLFSSL_SE050) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(WOLFSSL_STM32_PKA)
    #undef  USE_ECC_B_PARAM
    #define USE_ECC_B_PARAM
#endif


/* Curve25519 Configs */
#ifdef HAVE_CURVE25519
    /* By default enable shared secret, key export and import */
    #ifndef NO_CURVE25519_SHARED_SECRET
        #undef HAVE_CURVE25519_SHARED_SECRET
        #define HAVE_CURVE25519_SHARED_SECRET
    #endif
    #ifndef NO_CURVE25519_KEY_EXPORT
        #undef HAVE_CURVE25519_KEY_EXPORT
        #define HAVE_CURVE25519_KEY_EXPORT
    #endif
    #ifndef NO_CURVE25519_KEY_IMPORT
        #undef HAVE_CURVE25519_KEY_IMPORT
        #define HAVE_CURVE25519_KEY_IMPORT
    #endif
#endif /* HAVE_CURVE25519 */

/* Ed25519 Configs */
#ifdef HAVE_ED25519
    /* By default enable make key, sign, verify, key export and import */
    #ifndef NO_ED25519_MAKE_KEY
        #undef HAVE_ED25519_MAKE_KEY
        #define HAVE_ED25519_MAKE_KEY
    #endif
    #ifndef NO_ED25519_SIGN
        #ifndef HAVE_ED25519_MAKE_KEY
           #error "Need HAVE_ED25519_MAKE_KEY with HAVE_ED25519_SIGN"
        #endif
        #undef HAVE_ED25519_SIGN
        #define HAVE_ED25519_SIGN
    #endif
    #ifndef NO_ED25519_VERIFY
        #undef HAVE_ED25519_VERIFY
        #define HAVE_ED25519_VERIFY
        #ifdef WOLFSSL_ED25519_STREAMING_VERIFY
            #undef WOLFSSL_ED25519_PERSISTENT_SHA
            #define WOLFSSL_ED25519_PERSISTENT_SHA
        #endif
    #endif
    #ifndef NO_ED25519_KEY_EXPORT
        #undef HAVE_ED25519_KEY_EXPORT
        #define HAVE_ED25519_KEY_EXPORT
    #endif
    #ifndef NO_ED25519_KEY_IMPORT
        #undef HAVE_ED25519_KEY_IMPORT
        #define HAVE_ED25519_KEY_IMPORT
    #endif
#endif /* HAVE_ED25519 */

/* Curve448 Configs */
#ifdef HAVE_CURVE448
    /* By default enable shared secret, key export and import */
    #ifndef NO_CURVE448_SHARED_SECRET
        #undef HAVE_CURVE448_SHARED_SECRET
        #define HAVE_CURVE448_SHARED_SECRET
    #endif
    #ifndef NO_CURVE448_KEY_EXPORT
        #undef HAVE_CURVE448_KEY_EXPORT
        #define HAVE_CURVE448_KEY_EXPORT
    #endif
    #ifndef NO_CURVE448_KEY_IMPORT
        #undef HAVE_CURVE448_KEY_IMPORT
        #define HAVE_CURVE448_KEY_IMPORT
    #endif
#endif /* HAVE_CURVE448 */

/* Ed448 Configs */
#ifdef HAVE_ED448
    /* By default enable sign, verify, key export and import */
    #ifndef NO_ED448_SIGN
        #undef HAVE_ED448_SIGN
        #define HAVE_ED448_SIGN
    #endif
    #ifndef NO_ED448_VERIFY
        #undef HAVE_ED448_VERIFY
        #define HAVE_ED448_VERIFY
        #ifdef WOLFSSL_ED448_STREAMING_VERIFY
            #undef WOLFSSL_ED448_PERSISTENT_SHA
            #define WOLFSSL_ED448_PERSISTENT_SHA
        #endif
    #endif
    #ifndef NO_ED448_KEY_EXPORT
        #undef HAVE_ED448_KEY_EXPORT
        #define HAVE_ED448_KEY_EXPORT
    #endif
    #ifndef NO_ED448_KEY_IMPORT
        #undef HAVE_ED448_KEY_IMPORT
        #define HAVE_ED448_KEY_IMPORT
    #endif
#endif /* HAVE_ED448 */


/* Derived here rather than in wc_mlkem.h, which is included from inside the
 * guard that tests this. Names the ASN.1 backend inputs rather than
 * WOLFSSL_ASN_TEMPLATE, which has no default until several hundred lines down
 * and so is undefined in CMake builds. Keep in step with that block. */
#if defined(WOLFSSL_HAVE_MLKEM) && !defined(WOLFSSL_MLKEM_NO_ASN1) && \
    (defined(NO_ASN) || \
     (!defined(WOLFSSL_ASN_TEMPLATE) && defined(WOLFSSL_ASN_ORIGINAL)))
    #define WOLFSSL_MLKEM_NO_ASN1
#endif

/* wc_mldsa.c tests this before it includes any ML-DSA header. */
#if defined(NO_ASN) && !defined(WOLFSSL_MLDSA_NO_ASN1)
    #define WOLFSSL_MLDSA_NO_ASN1
#endif

/* RFC 5958 (Asymmetric Key Packages) */
#if !defined(WC_ENABLE_ASYM_KEY_EXPORT) && \
    ((defined(HAVE_ED25519)    && defined(HAVE_ED25519_KEY_EXPORT)) || \
     (defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_KEY_EXPORT)) || \
     (defined(HAVE_ED448)      && defined(HAVE_ED448_KEY_EXPORT)) || \
     (defined(HAVE_CURVE448)   && defined(HAVE_CURVE448_KEY_EXPORT)) || \
      defined(HAVE_FALCON) || defined(WOLFSSL_HAVE_MLDSA) || \
      defined(WOLFSSL_HAVE_FRODOKEM) || \
     (defined(WOLFSSL_HAVE_MLKEM) && !defined(WOLFSSL_MLKEM_NO_ASN1)) || \
      defined(WOLFSSL_HAVE_SLHDSA) || \
     (defined(WOLFSSL_HAVE_LMS)  && !defined(WOLFSSL_LMS_VERIFY_ONLY)) || \
     (defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY)))
    #define WC_ENABLE_ASYM_KEY_EXPORT
#endif

#if !defined(WC_ENABLE_ASYM_KEY_IMPORT) && \
    ((defined(HAVE_ED25519)    && defined(HAVE_ED25519_KEY_IMPORT)) || \
     (defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_KEY_IMPORT)) || \
     (defined(HAVE_ED448)      && defined(HAVE_ED448_KEY_IMPORT)) || \
     (defined(HAVE_CURVE448)   && defined(HAVE_CURVE448_KEY_IMPORT)) || \
      defined(HAVE_FALCON) || defined(WOLFSSL_HAVE_MLDSA) || \
      defined(WOLFSSL_HAVE_FRODOKEM) || \
     (defined(WOLFSSL_HAVE_MLKEM) && !defined(WOLFSSL_MLKEM_NO_ASN1)) || \
      defined(WOLFSSL_HAVE_SLHDSA) || \
     (defined(WOLFSSL_HAVE_LMS)  && !defined(WOLFSSL_LMS_VERIFY_ONLY)) || \
     (defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY)))
    #define WC_ENABLE_ASYM_KEY_IMPORT
#endif


/* FIPS does not support CFB1 or CFB8 */
#if !defined(WOLFSSL_NO_AES_CFB_1_8) && \
    (defined(HAVE_SELFTEST) || \
        (defined(HAVE_FIPS) && FIPS_VERSION3_LT(6,0,0)))
    #define WOLFSSL_NO_AES_CFB_1_8
#endif

/* AES Config */
#ifndef NO_AES
    /* By default enable all AES key sizes, decryption and CBC */
    #ifndef AES_MAX_KEY_SIZE
        #undef  AES_MAX_KEY_SIZE
        #define AES_MAX_KEY_SIZE    256
    #endif

    #ifndef NO_AES_128
        #undef  WOLFSSL_AES_128
        #define WOLFSSL_AES_128
    #endif
    #if !defined(NO_AES_192) && AES_MAX_KEY_SIZE >= 192
        #undef  WOLFSSL_AES_192
        #define WOLFSSL_AES_192
    #endif
    #if !defined(NO_AES_256) && AES_MAX_KEY_SIZE >= 256
        #undef  WOLFSSL_AES_256
        #define WOLFSSL_AES_256
    #endif
    #if !defined(WOLFSSL_AES_128) && !defined(WOLFSSL_AES_256) && \
        defined(HAVE_ECC_ENCRYPT)
        #warning HAVE_ECC_ENCRYPT uses AES 128/256 bit keys
     #endif

    #ifndef NO_AES_DECRYPT
        #undef  HAVE_AES_DECRYPT
        #define HAVE_AES_DECRYPT
    #endif
    #ifndef NO_AES_CBC
        #undef  HAVE_AES_CBC
        #define HAVE_AES_CBC
    #endif
    /* These modes make calls to the AES direct functions. configure pairs
     * CTR, OFB and XTS with WOLFSSL_AES_DIRECT itself and leaves CFB to this
     * block, so all four are handled here: a user_settings.h build enabling
     * one of them without it fails on an implicit wc_AesEncrypt(). */
    #if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB) || \
        defined(WOLFSSL_AES_OFB)     || defined(WOLFSSL_AES_XTS)
        #ifndef WOLFSSL_AES_DIRECT
        #define WOLFSSL_AES_DIRECT
        #endif
    #endif
    #ifdef WOLFSSL_AES_CTS
        #if defined(NO_AES_CBC) || !defined(HAVE_AES_CBC)
            #error "AES CTS requires AES CBC"
        #endif
    #endif
#endif /* !NO_AES */

/* cmac kdf */
#if defined(HAVE_CMAC_KDF)
    #if defined(NO_AES)
        #error HAVE_CMAC_KDF and NO_AES are incompatible
    #endif

    /* SP 800-56C cmac kdf two-step requires AES-128-cmac for expand step. */
    #if defined(NO_AES_128)
        #error HAVE_CMAC_KDF and NO_AES_128 are incompatible
    #endif

    #if !defined(WOLFSSL_CMAC)
        #define WOLFSSL_CMAC
    #endif
#endif /* HAVE_CMAC_KDF*/

/* Without a classic key exchange TLS 1.2 and older have no cipher suite. */
#if defined(WOLFSSL_TLS13) && !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && \
    defined(NO_DH) && !defined(HAVE_ECC) && !defined(HAVE_CURVE25519) && \
    !defined(HAVE_CURVE448) && defined(NO_PSK) && \
    !defined(WOLFSSL_STATIC_RSA) && !defined(WOLFSSL_STATIC_DH) && \
    !defined(WOLFSSL_SNIFFER) && !defined(WOLFSSL_MULTICAST) && \
    !defined(HAVE_CSHARP) && !defined(WOLFSSL_ALLOW_NO_SUITES) && \
    !defined(WOLFSSL_ALLOW_TLSV10) && !defined(WOLFSSL_ALLOW_SSLV3) && \
    (!defined(WOLFSSL_DTLS) || defined(WOLFSSL_DTLS13))
    #undef  WOLFSSL_NO_TLS12
    #define WOLFSSL_NO_TLS12
    #undef  NO_OLD_TLS
    #define NO_OLD_TLS
#endif

#if (defined(WOLFSSL_TLS13) && defined(WOLFSSL_NO_TLS12)) || \
    (!defined(HAVE_AES_CBC) && defined(NO_DES3) && defined(NO_RC4) && \
     !defined(HAVE_CAMELLIA) & !defined(HAVE_NULL_CIPHER))
    #define WOLFSSL_AEAD_ONLY
#endif

#if !defined(HAVE_PUBLIC_FFDHE) && !defined(NO_DH) && \
    !defined(WOLFSSL_NO_PUBLIC_FFDHE) && \
    (defined(HAVE_SELFTEST) || FIPS_VERSION_LE(2,0))
    /* This should only be enabled for FIPS v2 or older. It enables use of the
     * older wc_Dh_ffdhe####_Get() API's */
    #define HAVE_PUBLIC_FFDHE
#endif

#if !defined(NO_DH) && !defined(HAVE_FFDHE)
    #if defined(HAVE_FFDHE_2048) || defined(HAVE_FFDHE_3072) || \
            defined(HAVE_FFDHE_4096) || defined(HAVE_FFDHE_6144) || \
            defined(HAVE_FFDHE_8192)
        #define HAVE_FFDHE
    #endif
#endif
#if defined(HAVE_FFDHE_8192)
    #define MIN_FFDHE_BITS 8192
#elif defined(HAVE_FFDHE_6144)
    #define MIN_FFDHE_BITS 6144
#elif defined(HAVE_FFDHE_4096)
    #define MIN_FFDHE_BITS 4096
#elif defined(HAVE_FFDHE_3072)
    #define MIN_FFDHE_BITS 3072
#elif defined(HAVE_FFDHE_2048)
    #define MIN_FFDHE_BITS 2048
#else
    #define MIN_FFDHE_BITS 0
#endif
#define MIN_FFDHE_FP_MAX_BITS   (MIN_FFDHE_BITS * 2)
/* Only explicit sizes are checked here; tfm.h and sp_int.h check defaults. */
#if defined(HAVE_FFDHE) && defined(FP_MAX_BITS)
    #if MIN_FFDHE_FP_MAX_BITS > FP_MAX_BITS
        #error "FFDHE parameters are too large for FP_MAX_BIT as set"
    #endif
#endif
#if defined(HAVE_FFDHE) && defined(SP_INT_BITS)
    #if MIN_FFDHE_BITS > SP_INT_BITS
        #error "FFDHE parameters are too large for SP_INT_BIT as set"
    #endif
#endif

/*  For setting.h/user_settings.h */
#if defined(WOLFSSL_HAVE_SP_DH) && !defined(NO_DH) && \
    !defined(WOLFSSL_SP_4096) && (MIN_FFDHE_BITS >= 4096)
    #define WOLFSSL_SP_4096
#endif

/* Tiny is small wherever there is no tiny code: other sizes, 64-bit, asm */
#if defined(WOLFSSL_SP_TINY) && !defined(WOLFSSL_SP_SMALL)
    #define WOLFSSL_SP_SMALL
#endif

/* The x86_64 SP assembly 4096-bit multiply, and elsewhere the RSA private key
 * CRT and the non-small 4096-bit multiply, call the 2048-bit functions. */
#if defined(WOLFSSL_SP_4096) && defined(WOLFSSL_SP_NO_2048)
    #if defined(WOLFSSL_SP_X86_64_ASM)
        #undef WOLFSSL_SP_NO_2048
    #elif !defined(RSA_LOW_MEM) && (defined(WOLFSSL_SP_ARM64_ASM) || \
        defined(WOLFSSL_SP_ARM32_ASM) || defined(WOLFSSL_SP_ARM_THUMB_ASM) || \
        defined(WOLFSSL_SP_ARM_CORTEX_M_ASM) || defined(WOLFSSL_SP_RISCV64_ASM))
        #if !defined(WOLFSSL_SP_SMALL) || (defined(WOLFSSL_HAVE_SP_RSA) && \
            !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(SP_RSA_PRIVATE_EXP_D))
            #undef WOLFSSL_SP_NO_2048
        #endif
    #endif
#endif

/* if desktop type system and fastmath increase default max bits */
#if defined(WOLFSSL_X86_64_BUILD) || defined(WOLFSSL_AARCH64_BUILD) || \
    defined(OPENSSL_EXTRA)
    #if defined(USE_FAST_MATH) && !defined(FP_MAX_BITS)
        #if MIN_FFDHE_FP_MAX_BITS <= 8192
            #define FP_MAX_BITS     8192
        #else
            #define FP_MAX_BITS     MIN_FFDHE_FP_MAX_BITS
        #endif
    #endif
    #if defined(WOLFSSL_SP_MATH_ALL) && !defined(SP_INT_BITS)
        #ifdef WOLFSSL_MYSQL_COMPATIBLE
            #define SP_INT_BITS     8192
        #elif MIN_FFDHE_BITS <= 4096
            #define SP_INT_BITS     4096
        #else
            #define SP_INT_BITS     MIN_FFDHE_BITS
        #endif
    #endif
#endif

/* If using the max strength build, ensure OLD TLS is disabled. */
#ifdef WOLFSSL_MAX_STRENGTH
    #undef NO_OLD_TLS
    #define NO_OLD_TLS
#endif

/* The FIPS module's self-test entry points (wc_RNG_HealthTest*) are internal
 * to the module and hidden from applications. Non-FIPS builds and
 * HAVE_FORCE_FIPS_FAILURE builds export them; define
 * WOLFSSL_FIPS_EXPORT_LOCAL_APIS to export them from any other FIPS build
 * (e.g. for CAVP harnesses) without changing module behavior. */
#if !defined(HAVE_FIPS) || defined(HAVE_FORCE_FIPS_FAILURE)
    #undef  WOLFSSL_FIPS_EXPORT_LOCAL_APIS
    #define WOLFSSL_FIPS_EXPORT_LOCAL_APIS
#endif

/* FIPS v7 module functions that are not module services: hidden from
 * applications unless WOLFSSL_FIPS_EXPORT_LOCAL_APIS. */
#if defined(HAVE_FIPS) && FIPS_VERSION3_GE(7,0,0) && \
    !defined(WOLFSSL_FIPS_EXPORT_LOCAL_APIS)
    #define WC_FIPS_V7_HIDDEN_APIS
    #define WC_FIPS_V7_LOCAL          WOLFSSL_LOCAL
    #define WC_FIPS_V7_LOCAL_TEST_VIS WOLFSSL_LOCAL
#else
    #define WC_FIPS_V7_LOCAL          WOLFSSL_API
    #define WC_FIPS_V7_LOCAL_TEST_VIS WOLFSSL_TEST_VIS
#endif

/* FIPS v7: a hash state remembers its variant and refuses another one. */
#if defined(HAVE_FIPS) && FIPS_VERSION3_GE(7,0,0)
    #undef  WC_HASH_CHECK_VARIANT
    #define WC_HASH_CHECK_VARIANT
#endif

/* Default AES minimum auth tag sz, allow user to override */
#ifndef WOLFSSL_MIN_AUTH_TAG_SZ
    #define WOLFSSL_MIN_AUTH_TAG_SZ 12
#elif WOLFSSL_MIN_AUTH_TAG_SZ < 1
    #error WOLFSSL_MIN_AUTH_TAG_SZ must be at least 1
#endif

#if defined(HAVE_FIPS)
    #if FIPS_VERSION3_EQ(5, 2, 4) || (FIPS_VERSION3_LT(7, 0, 0) && \
            defined(WOLFSSL_LINUXKM))
        /* support RFC 4106 IPsec ESP 64 bit tags */
       #undef WOLFSSL_MIN_AUTH_TAG_SZ
       #define WOLFSSL_MIN_AUTH_TAG_SZ 8
    #else
        /* No short (<96 bit) tags per SP 800-38D 2026 revision in process. */
        #if WOLFSSL_MIN_AUTH_TAG_SZ < 12
            #undef WOLFSSL_MIN_AUTH_TAG_SZ
            #define WOLFSSL_MIN_AUTH_TAG_SZ 12
        #endif
    #endif
#elif defined(WOLFSSL_LINUXKM) && (defined(CONFIG_CRYPTO_MANAGER_EXTRA_TESTS) \
        || defined(CONFIG_CRYPTO_SELFTESTS_FULL))
    /* The Linux kernel native crypto fuzzer expects small AES-GCM tag
     * sizes to succeed. */
    #if WOLFSSL_MIN_AUTH_TAG_SZ > 4
        #undef WOLFSSL_MIN_AUTH_TAG_SZ
        #define WOLFSSL_MIN_AUTH_TAG_SZ 4
    #endif
#elif defined(WOLFSSL_LINUXKM)
    /* support RFC 4106 IPsec ESP */
    #if WOLFSSL_MIN_AUTH_TAG_SZ > 8
        #undef WOLFSSL_MIN_AUTH_TAG_SZ
        #define WOLFSSL_MIN_AUTH_TAG_SZ 8
    #endif
#endif

#if defined(HAVE_FIPS) && !defined(WC_FIPS_HAVE_NATIVE_TAINT_TRACKING) && \
    defined(HAVE_AESGCM) && defined(WC_FIPS_AESGCM_ONE_SHOT_EXT_IV_ALLOWED) && \
    !defined(WOLFSSL_EXPERIMENTAL_SETTINGS)
    /* Below v7.0 the module does not implement wc_AesGcmEncrypt() as a
     * supported service (wc_compat.h remaps it to equivalent supported
     * services), and the v7.x modules refuse the one-shot external-IV form
     * outright.  Under taint tracking the layer implements it under this
     * knob, with the key's taint mark and the short-IV admissions carrying
     * the indication (SP 800-38D sec 8, IG C.H): the external-IV posture is
     * then the same as wc_AesGcmSetExtIV() + wc_AesGcmEncrypt_ex().  So the
     * knob is permitted exactly where the taint machinery is present. */
    #error WC_FIPS_AESGCM_ONE_SHOT_EXT_IV_ALLOWED needs taint tracking.
#endif

/* sniffer requires:
 * static RSA cipher suites
 * session stats and peak stats
 */
#ifdef WOLFSSL_SNIFFER
    #ifndef WOLFSSL_STATIC_RSA
        #define WOLFSSL_STATIC_RSA
    #endif
    #ifndef WOLFSSL_STATIC_DH
        #define WOLFSSL_STATIC_DH
    #endif
    /* Allow option to be disabled. */
    #ifndef WOLFSSL_NO_SESSION_STATS
        #ifndef WOLFSSL_SESSION_STATS
            #define WOLFSSL_SESSION_STATS
        #endif
        #ifndef WOLFSSL_PEAK_SESSIONS
            #define WOLFSSL_PEAK_SESSIONS
        #endif
    #endif
#endif

/* Decode Public Key extras on by default, user can turn off with
 * WOLFSSL_NO_DECODE_EXTRA */
#ifndef WOLFSSL_NO_DECODE_EXTRA
    #ifndef RSA_DECODE_EXTRA
        #define RSA_DECODE_EXTRA
    #endif
    #ifndef ECC_DECODE_EXTRA
        #define ECC_DECODE_EXTRA
    #endif
#endif

/* C Sharp wrapper defines */
#ifdef HAVE_CSHARP
    #ifndef WOLFSSL_DTLS
        #define WOLFSSL_DTLS
    #endif
    #undef NO_PSK
    #undef NO_SHA256
    #undef NO_DH
#endif

#ifdef HAVE_ECC
    /* defined for all ECC non FIPS builds and for FIPS v7+ (including
     * fips-ready/fips-dev which track the latest in-development source),
     * unless the user explicitly opts in to allowing an all-zero digest with
     * WC_ALLOW_ECC_ZERO_HASH or is building with HAVE_SELFTEST */
    #if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && \
        !defined(HAVE_SELFTEST) && !defined(WC_ALLOW_ECC_ZERO_HASH)
        /* sign/verify of an all-zero digest in wolfCrypt rejected */
        #define WC_TEST_NO_ECC_SIGN_VERIFY_ZERO_DIGEST
    #endif
#endif /* HAVE_ECC */

/* Asynchronous Crypto */
#ifdef WOLFSSL_ASYNC_CRYPT
    #if !defined(HAVE_CAVIUM) && !defined(HAVE_INTEL_QA) && \
        !defined(WOLF_CRYPTO_CB) && !defined(HAVE_PK_CALLBACKS) && \
        !defined(WOLFSSL_ASYNC_CRYPT_SW)
        #error No async backend defined with WOLFSSL_ASYNC_CRYPT!
    #endif

    /* Make sure wolf events are enabled */
    #undef HAVE_WOLF_EVENT
    #define HAVE_WOLF_EVENT

    #ifdef WOLFSSL_ASYNC_CRYPT_SW
        #define WC_ASYNC_DEV_SIZE 168
    #else
        #define WC_ASYNC_DEV_SIZE 336
    #endif

    /* Enable ECC_CACHE_CURVE for ASYNC */
    #if !defined(ECC_CACHE_CURVE) && !defined(NO_ECC_CACHE_CURVE)
        /* Enabled by default for increased async performance,
         * but not required */
        #define ECC_CACHE_CURVE
    #endif

#endif /* WOLFSSL_ASYNC_CRYPT */
#ifndef WC_ASYNC_DEV_SIZE
    #define WC_ASYNC_DEV_SIZE 0
#endif
#ifdef HAVE_INTEL_QA /* Disable SHA512/224 and SHA512/256 support for QAT */
    #define WOLFSSL_NOSHA512_224
    #define WOLFSSL_NOSHA512_256
#endif
/* leantls checks */
#ifdef WOLFSSL_LEANTLS
    #ifndef HAVE_ECC
        #error leantls build needs ECC
    #endif
#endif /* WOLFSSL_LEANTLS*/

/* restriction with static memory */
#ifdef WOLFSSL_STATIC_MEMORY
    #if defined(HAVE_IO_POOL) || defined(XMALLOC_USER) || defined(NO_WOLFSSL_MEMORY)
         #error static memory cannot be used with HAVE_IO_POOL, XMALLOC_USER or NO_WOLFSSL_MEMORY
    #endif
    #if !defined(WOLFSSL_SP_MATH_ALL) && !defined(USE_FAST_MATH) && \
        !defined(WOLFSSL_SP_MATH) && !defined(NO_BIG_INT)
         #error The static memory option is only supported for fast math or SP Math
    #endif
#endif /* WOLFSSL_STATIC_MEMORY */

#ifdef HAVE_AES_KEYWRAP
    #ifndef WOLFSSL_AES_DIRECT
        #error AES key wrap requires AES direct please define WOLFSSL_AES_DIRECT
    #endif
#endif

#ifdef HAVE_PKCS7
    #if defined(NO_AES) && defined(NO_DES3)
        #error PKCS7 needs either AES or 3DES enabled, please enable one
    #endif
#endif

#ifndef NO_PKCS12
    #undef  HAVE_PKCS12
    #define HAVE_PKCS12
#endif

#if !defined(NO_PKCS8) || defined(HAVE_PKCS12)
    #undef  HAVE_PKCS8
    #define HAVE_PKCS8
#endif

#if !defined(NO_PBKDF1) || defined(WOLFSSL_ENCRYPTED_KEYS) || \
    defined(HAVE_PKCS8) || defined(HAVE_PKCS12)
    #undef  HAVE_PBKDF1
    #define HAVE_PBKDF1
#endif

#if !defined(NO_PBKDF2) || defined(HAVE_PKCS7) || defined(HAVE_SCRYPT)
    #undef  HAVE_PBKDF2
    #define HAVE_PBKDF2
#endif

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_OLD_TLS) && \
        (defined(NO_SHA) || defined(NO_MD5))
    #error old TLS requires MD5 and SHA
#endif

/* for backwards compatibility */
#if defined(TEST_IPV6) && !defined(WOLFSSL_IPV6)
    #define WOLFSSL_IPV6
#endif

/* ---------------------------------------------------------------------------
 * ASN Library Selection (default to ASN_TEMPLATE)
 * ---------------------------------------------------------------------------
 */
#if !defined(WOLFSSL_ASN_TEMPLATE) && !defined(WOLFSSL_ASN_ORIGINAL) && \
    !defined(NO_ASN)
    #define WOLFSSL_ASN_TEMPLATE
#endif

#if defined(WOLFSSL_DUAL_ALG_CERTS) && !defined(WOLFSSL_ASN_TEMPLATE)
    #error "Dual alg cert support requires the ASN.1 template feature."
#endif

#if defined(WOLFSSL_ACERT) && !defined(WOLFSSL_ASN_TEMPLATE)
    #error "Attribute Certificate support requires the ASN.1 template feature."
#endif

#if defined(WOLFSSL_TSP) && !defined(WOLFSSL_ASN_TEMPLATE)
    #error "Time-Stamp Protocol support requires the ASN.1 template feature."
#endif

#ifdef WOLFSSL_TSP
    /* Time-Stamp Protocol roles: requester (create requests, verify
     * responses), verifier (verify tokens/responses only) and responder
     * (read requests, create responses). When none is chosen, requester and
     * responder are enabled. */
    #if !defined(WOLFSSL_TSP_REQUESTER) && !defined(WOLFSSL_TSP_RESPONDER) && \
        !defined(WOLFSSL_TSP_VERIFIER)
        #define WOLFSSL_TSP_REQUESTER
        #define WOLFSSL_TSP_RESPONDER
    #endif
    /* A requester also verifies the responses it receives. */
    #if defined(WOLFSSL_TSP_REQUESTER) && !defined(WOLFSSL_TSP_VERIFIER)
        #define WOLFSSL_TSP_VERIFIER
    #endif

    /* Encoding the accuracy seconds of a TSTInfo needs 32-bit numbers. */
    #undef  WOLFSSL_ASN_TEMPLATE_NEED_SET_INT32
    #define WOLFSSL_ASN_TEMPLATE_NEED_SET_INT32
#endif

#if defined(OPENSSL_ALL) || defined(WOLFSSL_QT)
    #undef  WOLFSSL_ASN_ALL
    #define WOLFSSL_ASN_ALL
#endif

/* Enable all parsing features for ASN */
#ifdef WOLFSSL_ASN_ALL
    /* Alternate Names */
    #undef  WOLFSSL_ALT_NAMES
    #define WOLFSSL_ALT_NAMES

    /* Alternate Name: human readable form of IP address*/
    #undef  WOLFSSL_IP_ALT_NAME
    #define WOLFSSL_IP_ALT_NAME

    /* Alternate name: human readable form of registered ID */
    #undef  WOLFSSL_RID_ALT_NAME
    #define WOLFSSL_RID_ALT_NAME

    /* CA Issuer URI */
    #undef  WOLFSSL_ASN_CA_ISSUER
    #define WOLFSSL_ASN_CA_ISSUER

    /* FPKI (Federal PKI) extensions */
    #undef  WOLFSSL_FPKI
    #define WOLFSSL_FPKI

    /* Certificate policies */
    #undef  WOLFSSL_SEP
    #define WOLFSSL_SEP

    /* Support for full AuthorityKeyIdentifier extension.
     * Only supports copying full AKID from an existing certificate */
    #undef  WOLFSSL_AKID_NAME
    #define WOLFSSL_AKID_NAME

    /* Extended ASN.1 parsing support (typically used with cert gen) */
    #undef  WOLFSSL_CERT_EXT
    #define WOLFSSL_CERT_EXT

    /* Support for SubjectDirectoryAttributes extension */
    #undef  WOLFSSL_SUBJ_DIR_ATTR
    #define WOLFSSL_SUBJ_DIR_ATTR

    /* Support for SubjectInfoAccess extension */
    #undef  WOLFSSL_SUBJ_INFO_ACC
    #define WOLFSSL_SUBJ_INFO_ACC

    #undef  WOLFSSL_CERT_NAME_ALL
    #define WOLFSSL_CERT_NAME_ALL

    /* Store pointers to issuer name components (lengths and encodings) */
    #undef  WOLFSSL_HAVE_ISSUER_NAMES
    #define WOLFSSL_HAVE_ISSUER_NAMES

    /* Additional ASN.1 encoded name fields. See CTC_MAX_ATTRIB for max limit */
    #undef  WOLFSSL_MULTI_ATTRIB
    #define WOLFSSL_MULTI_ATTRIB

    /* Parsing of indefinite length encoded ASN.1
     * Optionally used by PKCS7/PKCS12 */
    #undef  ASN_BER_TO_DER
    #define ASN_BER_TO_DER

    /* Enable custom OID support for subject and request extensions */
    #undef  WOLFSSL_CUSTOM_OID
    #define WOLFSSL_CUSTOM_OID

    /* Support for full OID (not just sum) encoding */
    #undef  HAVE_OID_ENCODING
    #define HAVE_OID_ENCODING

    /* Support for full OID (not just sum) decoding */
    #undef  HAVE_OID_DECODING
    #define HAVE_OID_DECODING

    /* S/MIME - Secure Multipurpose Internet Mail Extension (used with PKCS7) */
    #undef  HAVE_SMIME
    #define HAVE_SMIME

    /* Enable compatibility layer function for getting time string */
    #undef  WOLFSSL_ASN_TIME_STRING
    #define WOLFSSL_ASN_TIME_STRING

    /* Support for parsing key usage */
    #undef  WOLFSSL_ASN_PARSE_KEYUSAGE
    #define WOLFSSL_ASN_PARSE_KEYUSAGE

    /* Support for parsing OCSP status */
    #undef  WOLFSSL_OCSP_PARSE_STATUS
    #define WOLFSSL_OCSP_PARSE_STATUS

    /* Extended Key Usage */
    #undef  WOLFSSL_EKU_OID
    #define WOLFSSL_EKU_OID

    /* Attribute Certificate support */
    #if defined(WOLFSSL_ASN_TEMPLATE) && !defined(WOLFSSL_ACERT)
        #define WOLFSSL_ACERT
    #endif
#endif

#if defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA) || \
    defined(WOLFSSL_MYSQL_COMPATIBLE) || defined(WOLFSSL_NGINX) || \
    defined(WOLFSSL_HAPROXY)
    #undef  WOLFSSL_ASN_TIME_STRING
    #define WOLFSSL_ASN_TIME_STRING
#endif

#if (defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT)) || \
    (defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA))
    #undef  WOLFSSL_ASN_PARSE_KEYUSAGE
    #define WOLFSSL_ASN_PARSE_KEYUSAGE
#endif

#if defined(HAVE_OCSP) && !defined(WOLFCRYPT_ONLY) && \
    (defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA) || \
     defined(WOLFSSL_NGINX) || defined(WOLFSSL_HAPROXY) || \
     defined(HAVE_LIGHTY) || defined(WOLFSSL_APACHE_HTTPD))
    /* OPENSSL_EXTRA: the compat getters must return the parsed
     * thisUpdate/nextUpdate for wolfSSL_OCSP_check_validity. */
    #undef  WOLFSSL_OCSP_PARSE_STATUS
    #define WOLFSSL_OCSP_PARSE_STATUS
#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL) || \
    defined(OPENSSL_EXTRA_X509_SMALL) || defined(WOLFSSL_CERT_GEN)
    #undef  WOLFSSL_MULTI_ATTRIB
    #define WOLFSSL_MULTI_ATTRIB
#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL) || \
    defined(OPENSSL_EXTRA_X509_SMALL)
    #undef  WOLFSSL_EKU_OID
    #define WOLFSSL_EKU_OID
#endif

/* Disable time checking if no timer */
#if defined(NO_ASN_TIME)
    #define NO_ASN_TIME_CHECK
#endif

/* ASN Unknown Extension Callback support */
#if defined(WOLFSSL_CUSTOM_OID) && defined(HAVE_OID_DECODING) && \
    defined(WOLFSSL_ASN_TEMPLATE)
    #undef  WC_ASN_UNKNOWN_EXT_CB
    #define WC_ASN_UNKNOWN_EXT_CB
#else
    /* if user supplied build option and not using ASN template, raise error */
    #if defined(WC_ASN_UNKNOWN_EXT_CB) && !defined(WOLFSSL_ASN_TEMPLATE)
        #error ASN unknown extension callback is only supported \
            with ASN template
    #endif
#endif

/* Linux Kernel Module */
#ifdef WOLFSSL_LINUXKM
    #ifndef WOLFSSL_KERNEL_MODE
        #define WOLFSSL_KERNEL_MODE
    #endif
    #if defined(WOLFSSL_LINUXKM_VERBOSE_DEBUG) && \
        !defined(WOLFSSL_KERNEL_VERBOSE_DEBUG)
        #define WOLFSSL_KERNEL_VERBOSE_DEBUG
    #endif
    #ifdef HAVE_CONFIG_H
        #include <config.h>
        #undef HAVE_CONFIG_H
    #endif
    #ifndef NO_DEV_RANDOM
        #define NO_DEV_RANDOM
    #endif
    #ifndef NO_WRITEV
        #define NO_WRITEV
    #endif
    #ifndef NO_FILESYSTEM
        #define NO_FILESYSTEM
    #endif
    #ifndef NO_STDIO_FILESYSTEM
        #define NO_STDIO_FILESYSTEM
    #endif
    #ifndef WOLFSSL_NO_SOCK
        #define WOLFSSL_NO_SOCK
    #endif
    #ifndef WOLFSSL_DH_CONST
        #define WOLFSSL_DH_CONST
    #endif
    #ifndef WOLFSSL_USER_IO
        #define WOLFSSL_USER_IO
    #endif
    #ifndef USE_WOLF_STRTOK
        #define USE_WOLF_STRTOK
    #endif
    #ifdef LINUXKM_LKCAPI_REGISTER
        #ifndef WC_TEST_EXPORT_SUBTESTS
            #define WC_TEST_EXPORT_SUBTESTS
        #endif
    #endif
    #undef HAVE_PTHREAD
    /* linuxkm uses linux/string.h, included by linuxkm_wc_port.h. */
    #undef HAVE_STRINGS_H
    #define NO_STRING_H
    /* linuxkm uses linux/limits.h, included by linuxkm_wc_port.h. */
    #undef HAVE_LIMITS_H
    #ifndef NO_LIMITS_H
        #define NO_LIMITS_H
    #endif
    #ifndef NO_STDLIB_H
        #define NO_STDLIB_H
    #endif
    #ifndef NO_STDINT_H
        #define NO_STDINT_H
    #endif
    #ifndef NO_CTYPE_H
        #define NO_CTYPE_H
    #endif
    #ifndef NO_STDATOMIC_H
        #define NO_STDATOMIC_H
    #endif
    /* Linux kernel includes linux/stddef.h.  The gcc stddef.h conflicts with it
     * (e.g. offsetof()) and needs to be inhibited.
     */
    #ifndef NO_STDDEF_H
        #define NO_STDDEF_H
    #endif
    #undef HAVE_ERRNO_H
    #undef HAVE_THREAD_LS
    #undef HAVE_ATEXIT
    #undef WOLFSSL_HAVE_MIN
    #undef WOLFSSL_HAVE_MAX
    #undef WOLFSSL_HAVE_ASSERT_H
    #ifndef WOLFSSL_NO_ASSERT_H
        #define WOLFSSL_NO_ASSERT_H
    #endif
    #ifndef WOLFSSL_NO_GETPID
        #define WOLFSSL_NO_GETPID
    #endif /* WOLFSSL_NO_GETPID */
    #ifndef SIZEOF_LONG
        #ifdef __SIZEOF_LONG__
            #define SIZEOF_LONG __SIZEOF_LONG__
        #else
            #define SIZEOF_LONG         8
        #endif
    #endif
    #ifndef SIZEOF_LONG_LONG
        #ifdef __SIZEOF_LONG_LONG__
            #define SIZEOF_LONG_LONG __SIZEOF_LONG_LONG__
        #else
            #define SIZEOF_LONG_LONG    8
        #endif
    #endif
    #define CHAR_BIT            8
    #ifndef WOLFSSL_SP_DIV_64
        #define WOLFSSL_SP_DIV_64
    #endif
    #ifndef WOLFSSL_SP_DIV_WORD_HALF
        #define WOLFSSL_SP_DIV_WORD_HALF
    #endif

    #ifdef WC_SYM_RELOC_TABLES
        #ifndef WC_NO_INTERNAL_FUNCTION_POINTERS
            #define WC_NO_INTERNAL_FUNCTION_POINTERS
        #endif
        #ifndef WC_NO_GLOBAL_OBJECT_POINTERS
            #define WC_NO_GLOBAL_OBJECT_POINTERS
        #endif
        #ifndef WOLFSSL_ECC_CURVE_STATIC
            #define WOLFSSL_ECC_CURVE_STATIC
        #endif
        #ifndef WOLFSSL_NAMES_STATIC
            #define WOLFSSL_NAMES_STATIC
        #endif
        #ifndef WOLFSSL_NO_PUBLIC_FFDHE
            #define WOLFSSL_NO_PUBLIC_FFDHE
        #endif
        #undef HAVE_PUBLIC_FFDHE
    #endif

    #if defined(HAVE_FIPS)
        #if FIPS_VERSION3_LT(6, 0, 0) && \
            (defined(USE_INTEL_SPEEDUP) || \
             defined(USE_INTEL_SPEEDUP_FOR_AES) || \
             defined(WOLFSSL_AESNI))
            #error Configured FIPS version does not support vector acceleration in kernel mode.
        #endif
        #if defined(WC_DEBUG_CIPHER_LIFECYCLE) && FIPS_VERSION3_LT(6, 0, 0)
            #error Configured FIPS version does not support WC_DEBUG_CIPHER_LIFECYCLE.
        #endif
    #endif

    #if defined(LINUXKM_LKCAPI_REGISTER) && !defined(WOLFSSL_ASN_INT_LEAD_0_ANY)
        /* kernel 5.10 crypto manager tests key(s) that fail unless leading
         * zero bytes are tolerated in GetASN_Integer().
         */
        #define WOLFSSL_ASN_INT_LEAD_0_ANY
    #endif
    #if defined(__aarch64__) && !defined(WOLFSSL_AARCH64_PRIVILEGE_MODE)
        #define WOLFSSL_AARCH64_PRIVILEGE_MODE
    #endif

    #ifndef WC_SIPHASH_NO_ASM
        /* siphash asm produces wrong results in kernel mode. */
        #define WC_SIPHASH_NO_ASM
    #endif

    /* The first vector set in /usr/src/linux/crypto/testmgr.h
     * ecdsa_nist_p192_tv_template[], ecdsa_nist_p256_tv_template[], and
     * ecdsa_nist_p384_tv_template[] use SHA-1 (even if CONFIG_CRYPTO_SHA1 is
     * disabled), and kernel module signatures frequently use SHA-1 until quite
     * recently.  Force the minimum downward in NO_SHA builds to assure the
     * required support is present.
     */
    #if defined(NO_SHA) && !defined(WC_MIN_DIGEST_SIZE_FOR_VERIFY) && \
        defined(HAVE_ECC) &&                                          \
        (defined(LINUXKM_LKCAPI_REGISTER_ALL) ||                      \
         defined(LINUXKM_LKCAPI_REGISTER_ECDSA) ||                    \
         (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) &&             \
          defined(CONFIG_CRYPTO_ECDSA)))
        #define WC_MIN_DIGEST_SIZE_FOR_VERIFY 20
    #endif
#endif /* WOLFSSL_LINUXKM */

/* FreeBSD Kernel Module */
#ifdef WOLFSSL_BSDKM
    #define WOLFSSL_KERNEL_MODE
    #define WC_TEST_EXPORT_SUBTESTS
    #ifdef WOLFSSL_BSDKM_VERBOSE_DEBUG
        #define WOLFSSL_KERNEL_VERBOSE_DEBUG
    #endif
    #ifdef HAVE_CONFIG_H
        #include <config.h>
        #undef HAVE_CONFIG_H
    #endif
    #ifndef NO_ASN_TIME
        #define NO_ASN_TIME
    #endif
    #ifndef NO_DEV_RANDOM
        #define NO_DEV_RANDOM
    #endif
    #ifndef NO_WRITEV
        #define NO_WRITEV
    #endif
    #ifndef NO_FILESYSTEM
        #define NO_FILESYSTEM
    #endif
    #ifndef NO_STDIO_FILESYSTEM
        #define NO_STDIO_FILESYSTEM
    #endif
    #ifndef WOLFSSL_NO_SOCK
        #define WOLFSSL_NO_SOCK
    #endif
    #ifndef WOLFSSL_DH_CONST
        #define WOLFSSL_DH_CONST
    #endif
    #ifndef WOLFSSL_USER_IO
        #define WOLFSSL_USER_IO
    #endif
    #ifndef USE_WOLF_STRTOK
        #define USE_WOLF_STRTOK
    #endif
    /* bsdkm uses kernel headers, included in bsdkm_wc_port.h. */
    #undef HAVE_PTHREAD
    #undef HAVE_STRINGS_H
    #undef HAVE_LIMITS_H
    #undef HAVE_ERRNO_H
    #undef HAVE_THREAD_LS
    #undef HAVE_ATEXIT
    #undef WOLFSSL_HAVE_ASSERT_H
    /* none of these userspace headers should be included */
    #define NO_STRING_H
    #define NO_LIMITS_H
    #define NO_STDDEF_H
    #define NO_STDLIB_H
    #define NO_STDINT_H
    #define NO_CTYPE_H
    #define NO_STDATOMIC_H
    #define WOLFSSL_NO_ASSERT_H
    #ifndef WOLFSSL_NO_GETPID
        #define WOLFSSL_NO_GETPID
    #endif /* WOLFSSL_NO_GETPID */
    #ifndef SIZEOF_LONG
        #define SIZEOF_LONG 8
    #endif
    #ifndef SIZEOF_LONG_LONG
        #define SIZEOF_LONG_LONG 8
    #endif
    #ifndef WOLFSSL_SP_DIV_64
        #define WOLFSSL_SP_DIV_64
    #endif
    #ifndef WOLFSSL_SP_DIV_WORD_HALF
        #define WOLFSSL_SP_DIV_WORD_HALF
    #endif

    /* FreeBSD kernel defines its own min, max functions in sys/libkern.h */
    #undef  WOLFSSL_HAVE_MIN
    #define WOLFSSL_HAVE_MIN

    #undef  WOLFSSL_HAVE_MAX
    #define WOLFSSL_HAVE_MAX
#endif /* WOLFSSL_BSDKM */

/* configure and CMake detect getpid(), a user_settings.h build has no such
 * step. Without it the RNG can't tell it is in a forked child. Set here so the
 * library and the application agree on the size of WC_RNG.  Azure Sphere is
 * left out: its toolchain compiles with strict POSIX feature macros
 * (-D_POSIX_C_SOURCE) and the SDK sysroot's unistd.h does not declare
 * getpid() under them. */
#if defined(WOLFSSL_USER_SETTINGS) && !defined(HAVE_GETPID) && \
    !defined(WOLFSSL_NO_GETPID) && \
    (defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__) || \
     defined(__NetBSD__) || defined(__OpenBSD__) || \
     defined(__DragonFly__) || defined(__sun) || defined(_AIX) || \
     defined(__QNX__) || defined(__CYGWIN__)) && \
    (!defined(__STDC_HOSTED__) || (__STDC_HOSTED__ != 0)) && \
    !defined(WOLFSSL_SGX) && !defined(WOLFSSL_ZEPHYR) && \
    !defined(WOLFSSL_AZSPHERE)
    #ifdef __has_include
        #if __has_include(<unistd.h>)
            #define HAVE_GETPID
        #endif
    #else
        #define HAVE_GETPID
    #endif
#endif

/* Common setup for kernel mode builds, also compatible with user library via
 * WOLFSSL_KERNEL_MODE_DEFAULTS.
 */
#if defined(WOLFSSL_KERNEL_MODE) || defined(WOLFSSL_KERNEL_MODE_DEFAULTS)
    #ifndef WOLFSSL_API_PREFIX_MAP
        #define WOLFSSL_API_PREFIX_MAP
    #endif
    #ifndef NO_OLD_WC_NAMES
        #define NO_OLD_WC_NAMES
    #endif
    #ifndef NO_OLD_SHA_NAMES
        #define NO_OLD_SHA_NAMES
    #endif
    #ifndef NO_OLD_MD5_NAME
        #define NO_OLD_MD5_NAME
    #endif
    #ifndef OPENSSL_COEXIST
        #define OPENSSL_COEXIST
    #endif
    #ifndef NO_OLD_SSL_NAMES
        #define NO_OLD_SSL_NAMES
    #endif

    #ifndef WOLFSSL_TEST_SUBROUTINE
        #ifdef WC_TEST_EXPORT_SUBTESTS
            #define WOLFSSL_TEST_SUBROUTINE
        #else
            #define WOLFSSL_TEST_SUBROUTINE static
        #endif
    #endif

    #if !defined(WOLFSSL_OLD_PRIME_CHECK) && \
        !defined(WOLFSSL_NEW_PRIME_CHECK) && !defined(HAVE_FIPS)
        #define WOLFSSL_OLD_PRIME_CHECK
    #endif

    #ifndef WC_RESEED_INTERVAL
        /* In kernel mode, use the maximum mandatory reseed threshold allowed by
         * NIST SP 800-90A Rev. 1, to avoid unnecessary delays in DRBG
         * generation.
         */
        #if defined(HAVE_FIPS) && \
            FIPS_VERSION_LT(6,0) && FIPS_VERSION3_NE(5,2,4)
            #define WC_RESEED_INTERVAL UINT_MAX
        #elif defined(WC_16BIT_CPU) || defined(WC_32BIT_CPU) || defined(NO_64BIT)
            #define WC_RESEED_INTERVAL UINT_MAX
        #elif defined(__x86_64__) || defined(__ia64__) || \
              defined(__aarch64__) || defined(__mips64)
            #define WC_RESEED_INTERVAL (W64LIT(1) << 48)
        #else
            #define WC_RESEED_INTERVAL UINT_MAX
        #endif
    #endif

    #if !defined(WC_NO_VERBOSE_RNG_BANK) && !defined(WC_VERBOSE_RNG_BANK)
        #define WC_VERBOSE_RNG_BANK
    #endif

    #if (defined(WC_VERBOSE_RNG) || defined(WOLFSSL_KERNEL_VERBOSE_DEBUG)) && \
        (defined(WC_RNG_EXTRAS) || defined(WC_RNG_WANT_LOCK)) && \
        !defined(WC_RNG_NO_LOCK) && \
        !defined(WC_RNG_NO_DEBUG_STATS) && !defined(WC_RNG_WANT_DEBUG_STATS)
        #define WC_RNG_WANT_DEBUG_STATS
    #endif

    #if WOLFSSL_GENERAL_ALIGNMENT < SIZEOF_LONG
        #undef WOLFSSL_GENERAL_ALIGNMENT
        #define WOLFSSL_GENERAL_ALIGNMENT SIZEOF_LONG
    #endif

    #ifndef WOLFSSL_SMALL_STACK_STATIC
        #define WOLFSSL_SMALL_STACK_STATIC
    #endif

    /* The size of the W buffer used by SHA-2 is negligible, but with
     * _SMALL_STACK it gets XMALLOC()d.  This knob lets it be selectively moved
     * back to the stack, avoiding overhead and awkwardness in
     * linuxkm/lkcapi_sha_glue.c.
     */
    #if !defined(WC_SHA2_NO_SMALL_STACK) && !defined(WC_SHA2_SMALL_STACK)
        #define WC_SHA2_NO_SMALL_STACK
    #endif
#endif /* WOLFSSL_KERNEL_MODE || WOLFSSL_KERNEL_MODE_DEFAULTS */

#if defined(WC_SYM_RELOC_TABLES) && defined(HAVE_FIPS) && \
    !defined(WC_PIE_RELOC_TABLES)
    /* backward compat */
    #define WC_PIE_RELOC_TABLES
#endif

/* Place any other flags or defines here */

#if defined(WOLFSSL_MYSQL_COMPATIBLE) && defined(_WIN32) \
                                      && defined(HAVE_GMTIME_R)
    #undef HAVE_GMTIME_R /* don't trust macro with windows */
#endif /* WOLFSSL_MYSQL_COMPATIBLE */

#if (defined(OPENSSL_ALL) || defined(WOLFSSL_NGINX) || \
    defined(WOLFSSL_HAPROXY) || defined(HAVE_LIGHTY)) && !defined(NO_TLS)
    #define OPENSSL_NO_ENGINE

    /* Session Tickets will be enabled when --enable-opensslall is used.
     * Time is required for ticket expiration checking */
    #if !defined(HAVE_SESSION_TICKET) && !defined(NO_ASN_TIME)
        #define HAVE_SESSION_TICKET
    #endif
    /* OCSP will be enabled in configure.ac when --enable-opensslall is used,
     * but do not force all users to have it enabled. */
    #ifndef HAVE_OCSP
        /*#define HAVE_OCSP*/
    #endif
    #ifndef KEEP_OUR_CERT
        #define KEEP_OUR_CERT
    #endif
    #ifndef HAVE_SNI
        #define HAVE_SNI
    #endif
    #ifndef WOLFSSL_RSA_KEY_CHECK
        #define WOLFSSL_RSA_KEY_CHECK
    #endif
#endif

/* Falcon uses either FP or vector registers in all asm implementations (no
 * option yet to build the C-no-FP implementation simultaneous with other
 * implementations(s)).
 */
#if defined(_WC_BUILDING_FALCON_C) && \
    defined(DEBUG_VECTOR_REGISTER_ACCESS_FUZZING) && \
    !defined(DEBUG_FORCE_VECTOR_REGISTER_ACCESS_FUZZING)
    #undef DEBUG_VECTOR_REGISTER_ACCESS_FUZZING
#endif

/* CPUID pins the lane in these files, so a refused save is an error and
 * never a switch to the C code kept for CPUs without the feature. */
#if (defined(_WC_BUILDING_SP_X86_64_C) || \
     defined(_WC_BUILDING_WC_MLKEM_POLY_C) || \
     defined(_WC_BUILDING_WC_MLDSA_C) || \
     defined(_WC_BUILDING_WC_SLHDSA_C) || \
     defined(_WC_BUILDING_WC_LMS_IMPL_C) || \
     defined(_WC_BUILDING_WC_XMSS_IMPL_C)) && \
    defined(DEBUG_VECTOR_REGISTER_ACCESS_FUZZING) && \
    !defined(DEBUG_FORCE_VECTOR_REGISTER_ACCESS_FUZZING)
    #undef DEBUG_VECTOR_REGISTER_ACCESS_FUZZING
#endif

/* Make sure setting OPENSSL_ALL also sets OPENSSL_EXTRA. */
#if defined(OPENSSL_ALL) && !defined(OPENSSL_EXTRA)
    #define OPENSSL_EXTRA
#endif


#if (defined(OPENSSL_EXTRA) || defined(WOLFSSL_QT)) && \
    !defined(WOLFSSL_ASN_CA_ISSUER)
    #define WOLFSSL_ASN_CA_ISSUER
#endif


/* ---------------------------------------------------------------------------
 * OpenSSL compat layer
 * ---------------------------------------------------------------------------
 */
#ifdef OPENSSL_EXTRA
    #undef  WOLFSSL_ALWAYS_VERIFY_CB
    #define WOLFSSL_ALWAYS_VERIFY_CB

    #undef WOLFSSL_VERIFY_CB_ALL_CERTS
    #define WOLFSSL_VERIFY_CB_ALL_CERTS

    #undef WOLFSSL_EXTRA_ALERTS
    #define WOLFSSL_EXTRA_ALERTS

    #undef HAVE_EXT_CACHE
    #define HAVE_EXT_CACHE

    #undef WOLFSSL_FORCE_CACHE_ON_TICKET
    #define WOLFSSL_FORCE_CACHE_ON_TICKET

    #undef WOLFSSL_AKID_NAME
    #define WOLFSSL_AKID_NAME

    #undef HAVE_CTS
    #define HAVE_CTS

    #undef WOLFSSL_SESSION_ID_CTX
    #define WOLFSSL_SESSION_ID_CTX

    #undef WOLFSSL_CERT_SETUP_CB
    #define WOLFSSL_CERT_SETUP_CB
#endif /* OPENSSL_EXTRA */

#ifdef OPENSSL_EXTRA_X509_SMALL
    #undef WOLFSSL_NO_OPENSSL_RAND_CB
    #define WOLFSSL_NO_OPENSSL_RAND_CB
#endif

#ifdef HAVE_SNI
    #define SSL_CTRL_SET_TLSEXT_HOSTNAME 55
#endif

/* both CURVE and ED small math should be enabled */
#ifdef CURVED25519_SMALL
    #define CURVE25519_SMALL
    #define ED25519_SMALL
#endif

/* both CURVE and ED small math should be enabled */
#ifdef CURVED448_SMALL
    #define CURVE448_SMALL
    #define ED448_SMALL
#endif


#ifndef WOLFSSL_ALERT_COUNT_MAX
    #define WOLFSSL_ALERT_COUNT_MAX 5
#endif
#if WOLFSSL_ALERT_COUNT_MAX > 255
    #error "WOLFSSL_ALERT_COUNT_MAX must be <= 255 (stored in a byte)"
#endif

#ifndef WOLFSSL_MAX_EMPTY_RECORDS
    #define WOLFSSL_MAX_EMPTY_RECORDS 32
#endif
#if WOLFSSL_MAX_EMPTY_RECORDS > 255
    #error "WOLFSSL_MAX_EMPTY_RECORDS must be <= 255 (stored in a byte)"
#endif

/* Plaintext TLS 1.3 ChangeCipherSpec records accepted per handshake. A
 * middlebox compatible peer sends one, so at least two must be allowed. */
#ifndef WOLFSSL_MAX_TLS13_CCS_RECORDS
    #define WOLFSSL_MAX_TLS13_CCS_RECORDS 8
#endif
#if WOLFSSL_MAX_TLS13_CCS_RECORDS < 2 || WOLFSSL_MAX_TLS13_CCS_RECORDS > 255
    #error "WOLFSSL_MAX_TLS13_CCS_RECORDS must be in 2..255 (stored in a byte)"
#endif

/* Enable blinding by default for C-only, non-small curve25519 implementation */
#if defined(HAVE_CURVE25519) && !defined(CURVE25519_SMALL) && \
    !defined(FREESCALE_LTC_ECC) && !defined(WOLFSSL_ARMASM) && \
    (!defined(USE_INTEL_SPEEDUP) || defined(NO_CURVED25519_X64)) && \
    !defined(WOLFSSL_CURVE25519_BLINDING) && !defined(NO_CURVE25519_BLINDING) \
    && !defined(WC_NO_RNG)
    #define WOLFSSL_CURVE25519_BLINDING
#endif

#if ((defined(HAVE_FIPS) && FIPS_VERSION3_GE(7,0,0)) || \
     defined(WOLFSSL_FIPS_READY) || defined(WOLFSSL_FIPS_DEV)) && \
    defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
    !defined(WOLFSSL_ARMASM_THUMB2)
    /* One AES and one SHA-256 per build, nothing picked at run time; the asm
     * files still keep the body a no-crypto or no-NEON build needs. */
    #ifndef WOLFSSL_ARMASM_NO_BASE_IMPL
        #define WOLFSSL_ARMASM_NO_BASE_IMPL
    #endif
    #if !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) && \
        !defined(WOLFSSL_ARMASM_NO_NEON_IMPL)
        #define WOLFSSL_ARMASM_NO_NEON_IMPL
    #endif
    /* The kernel module's DRBG runs SHA-512, and reseeds through wolfEntropy's
     * SHA-3, from hardirq, where NEON is never usable. */
    #ifdef WOLFSSL_LINUXKM
        #ifndef WOLFSSL_ARMASM_SHA512_NO_NEON
            #define WOLFSSL_ARMASM_SHA512_NO_NEON
        #endif
        #ifndef WOLFSSL_ARMASM_SHA3_NO_NEON
            #define WOLFSSL_ARMASM_SHA3_NO_NEON
        #endif
    #endif
#endif

/* WOLFSSL_ARMASM_NO_NEON drops every NEON body, SHA-512's and SHA-3's too. */
#ifdef WOLFSSL_ARMASM_NO_NEON
    #ifndef WOLFSSL_ARMASM_SHA512_NO_NEON
        #define WOLFSSL_ARMASM_SHA512_NO_NEON
    #endif
    #ifndef WOLFSSL_ARMASM_SHA3_NO_NEON
        #define WOLFSSL_ARMASM_SHA3_NO_NEON
    #endif
#endif

#if defined(__ghs__) && !defined(WOLFSSL_ARMASM_NO_ARCH_DIRECTIVE)
    #define WOLFSSL_ARMASM_NO_ARCH_DIRECTIVE
#endif

/* curve25519/ed25519 implementation selection.
 *
 * These are derived here rather than in fe_operations.h because the generated
 * assembly is guarded by the same macros as the C sources, and a .S file only
 * ever sees settings.h (through libwolfssl_sources_asm.h) - never a C header.
 * Deriving WOLFSSL_CURVE25519_USE_ED25519 in fe_operations.h left the
 * assembler with a different view of the configuration than the compiler, so
 * ge_operations.c could call ed25519 group math (e.g. fe_cmov_table) that the
 * assembly had guarded out.  Must stay after WOLFSSL_CURVE25519_BLINDING
 * above, which is an input to the selection. */
#if defined(HAVE_CURVE25519) || defined(HAVE_ED25519)

#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_X86_64_BUILD) && \
    !defined(NO_CURVED25519_X64)
    #define CURVED25519_X64
#elif defined(HAVE___UINT128_T) && !defined(NO_CURVED25519_128BIT)
    #define CURVED25519_128BIT
#endif

#if defined(CURVED25519_X64)
    #define CURVED25519_ASM_64BIT
    #define CURVED25519_ASM
#endif

/* The small (reduced-C) curve25519/ed25519 code and the Intel x64 assembly
 * both provide the same fe_, sc_ and curve25519 symbols, so selecting both
 * (for example a user_settings.h that keeps CURVE25519_SMALL/ED25519_SMALL
 * while USE_INTEL_SPEEDUP enables the x64 assembly) produces duplicate-symbol
 * link errors that are hard to diagnose. Detect the incompatible combination
 * at compile time with a clear message instead. To keep the small
 * implementation define NO_CURVED25519_X64; to use the assembly drop
 * CURVE25519_SMALL / ED25519_SMALL. */
#if defined(CURVED25519_X64) && \
    (defined(CURVE25519_SMALL) || defined(ED25519_SMALL))
    #error "CURVE25519_SMALL/ED25519_SMALL are incompatible with the Intel x64 curve25519/ed25519 assembly (CURVED25519_X64); define NO_CURVED25519_X64 to keep the small implementation, or remove the SMALL settings to use the assembly"
#endif

#if defined(WOLFSSL_ARMASM)
    #ifdef __aarch64__
        #define CURVED25519_ASM_64BIT
    #else
        #define CURVED25519_ASM_32BIT
    #endif
    #define CURVED25519_ASM
#endif

/* curve25519 always uses its own field math, but on some builds it borrows
 * ed25519's group math via WOLFSSL_CURVE25519_USE_ED25519 below. Under
 * WOLF_CRYPTO_CB_ONLY_ED25519 ed25519's group math is removed. */
#if (defined(CURVED25519_ASM_64BIT) || defined(HAVE_ED25519)) && \
        !defined(WOLFSSL_CURVE25519_BLINDING) && \
        !defined(WOLFSSL_CURVE25519_NOT_USE_ED25519) && \
        (!defined(WOLF_CRYPTO_CB_ONLY_ED25519) || \
         (defined(HAVE_CURVE25519) && \
          !defined(WOLF_CRYPTO_CB_ONLY_CURVE25519)))
    #undef  WOLFSSL_CURVE25519_USE_ED25519
    #define WOLFSSL_CURVE25519_USE_ED25519
#endif

#endif /* HAVE_CURVE25519 || HAVE_ED25519 */

/* warning for not using harden build options (default with ./configure) */
/* do not warn if big integer support is disabled */
#if !defined(WC_NO_HARDEN) && !defined(NO_BIG_INT)
    #if (defined(USE_FAST_MATH) && !defined(TFM_TIMING_RESISTANT)) || \
        (defined(HAVE_ECC) && !defined(ECC_TIMING_RESISTANT)) || \
        (!defined(NO_RSA) && !defined(WC_RSA_BLINDING) && !defined(HAVE_FIPS) && \
            !defined(WC_NO_RNG) && !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
            !defined(WOLFSSL_RSA_VERIFY_ONLY))

        #if !defined(_MSC_VER) && !defined(__TASKING__)
            #warning "For timing resistance / side-channel attack prevention consider using harden options"
        #else
            #pragma message("Warning: For timing resistance / side-channel attack prevention consider using harden options")
        #endif
    #endif
#endif

/* WC_NO_RNG silently removes RSA blinding, as blinding depends on the RNG.
 * Refuse to build until the conflict is resolved or the loss of hardening is
 * explicitly acknowledged via WC_BLINDING_NO_RNG_ACKNOWLEDGE_WEAKNESS. */
#if defined(WC_NO_RNG) && ((defined(WC_RSA_BLINDING) && !defined(NO_RSA) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_RSA_VERIFY_ONLY)) || \
    (defined(HAVE_CURVE25519) && defined(WOLFSSL_CURVE25519_BLINDING)) || \
    (defined(HAVE_ECC) && defined(WOLFSSL_ECC_BLIND_K))) && \
    !defined(WC_BLINDING_NO_RNG_ACKNOWLEDGE_WEAKNESS)
    #error "Blinding is enabled but the RNG is disabled.  Either remove \
WC_NO_RNG to enable the RNG, disable blinding by removing WC_RSA_BLINDING/\
WOLFSSL_CURVE25519_BLINDING/WOLFSSL_ECC_BLIND_K, or acknowledge the loss of \
blinding by defining WC_BLINDING_NO_RNG_ACKNOWLEDGE_WEAKNESS."
#endif

#ifdef OPENSSL_COEXIST
    /* make sure old names are disabled */
    #ifndef NO_OLD_SSL_NAMES
        #define NO_OLD_SSL_NAMES
    #endif
    #ifndef NO_OLD_WC_NAMES
        #define NO_OLD_WC_NAMES
    #endif
    #if defined(HAVE_SELFTEST) || \
        (defined(HAVE_FIPS) && FIPS_VERSION3_LT(5,0,0))
        /* old FIPS needs this remapping. */
        #define Sha3 wc_Sha3
    #endif
#endif

#if defined(NO_OLD_WC_NAMES) || defined(OPENSSL_EXTRA)
    /* added to have compatibility with SHA256() */
    #if !defined(NO_OLD_SHA_NAMES) && (!defined(HAVE_FIPS) || \
            FIPS_VERSION_GT(2,0))
        #define NO_OLD_SHA_NAMES
    #endif
    #if !defined(NO_OLD_MD5_NAME) && (!defined(HAVE_FIPS) || \
            FIPS_VERSION_GT(2,0))
        #define NO_OLD_MD5_NAME
    #endif
#endif

/* switch for compatibility layer functionality. Has subparts i.e. BIO/X509
 * When opensslextra is enabled all subparts should be turned on. */
#ifdef OPENSSL_EXTRA
    #undef  OPENSSL_EXTRA_X509_SMALL
    #define OPENSSL_EXTRA_X509_SMALL
#endif /* OPENSSL_EXTRA */

/* X.509 verify-only profile. Define WOLFSSL_X509_PEM (or a gen add-back) to keep
 * PEM parsing, else WOLFSSL_NO_PEM below also disables PEM-to-DER trust anchors. */
#ifdef WOLFSSL_X509_VERIFY_ONLY
    #if !defined(WOLFSSL_X509_PEM) && !defined(WOLFSSL_NO_PEM) && \
        !defined(WOLFSSL_X509_CERT_GEN) && !defined(WOLFSSL_X509_KEY_GEN)
        #define WOLFSSL_NO_PEM
    #endif
    #if !defined(WOLFSSL_X509_CERT_GEN)
        #undef WOLFSSL_CERT_GEN
    #endif
    #if !defined(WOLFSSL_X509_KEY_GEN)
        #undef WOLFSSL_KEY_GEN
    #endif
#endif

/* TINY gates live only in the template decoder; asn_orig.c would silently
 * ignore the profile. */
#if defined(WOLFSSL_X509_TINY) && !defined(WOLFSSL_ASN_TEMPLATE)
    #error "WOLFSSL_X509_TINY requires WOLFSSL_ASN_TEMPLATE"
#endif

/* TINY name-constraint enforcement needs the SAN forms it checks to be parsed;
 * force those SAN add-backs on so enforcement is never silently partial. */
#if defined(WOLFSSL_X509_TINY) && defined(WOLFSSL_X509_TINY_NAME_CONSTRAINTS)
    #ifndef WOLFSSL_X509_TINY_SAN_EMAIL
        #define WOLFSSL_X509_TINY_SAN_EMAIL
    #endif
    #ifndef WOLFSSL_X509_TINY_SAN_IP
        #define WOLFSSL_X509_TINY_SAN_IP
    #endif
    #ifndef WOLFSSL_X509_TINY_SAN_DIR
        #define WOLFSSL_X509_TINY_SAN_DIR
    #endif
    #ifndef WOLFSSL_X509_TINY_SAN_RID
        #define WOLFSSL_X509_TINY_SAN_RID
    #endif
#endif

/* Revocation consumers need the locator extensions parsed, else they fail open
 * (OCSP would assume CERT_GOOD) or silently lose CDP auto-fetch. */
#if defined(WOLFSSL_X509_TINY) && defined(HAVE_OCSP)
    #ifndef WOLFSSL_X509_TINY_AIA
        #define WOLFSSL_X509_TINY_AIA
    #endif
#endif
#if defined(WOLFSSL_X509_TINY) && defined(HAVE_CRL_IO)
    #ifndef WOLFSSL_X509_TINY_CRL_DP
        #define WOLFSSL_X509_TINY_CRL_DP
    #endif
#endif

/* support for converting DER to PEM */
#if (defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_NO_DER_TO_PEM)) || \
    defined(WOLFSSL_CERT_GEN) || defined(OPENSSL_EXTRA)
    #undef  WOLFSSL_DER_TO_PEM
    #define WOLFSSL_DER_TO_PEM
#endif

/* keep backwards compatibility enabling encrypted private key */
#ifndef WOLFSSL_ENCRYPTED_KEYS
    #if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL) || \
        defined(HAVE_WEBSERVER)
        #define WOLFSSL_ENCRYPTED_KEYS
    #endif
#endif

/* support for disabling PEM to DER */
#if !defined(WOLFSSL_NO_PEM) && !defined(NO_CODING)
    #undef  WOLFSSL_PEM_TO_DER
    #define WOLFSSL_PEM_TO_DER
#endif

/* Parts of the openssl compatibility layer require peer certs */
#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL) || \
     defined(WOLFSSL_NGINX) || defined(WOLFSSL_HAPROXY) || \
     defined(HAVE_LIGHTY)) && !defined(NO_CERTS) && !defined(NO_KEEP_PEER_CERT)
    #undef  KEEP_PEER_CERT
    #define KEEP_PEER_CERT
#endif

/* Allocate the kept peer certificate when it arrives instead of embedding a
 * WOLFSSL_X509 in every WOLFSSL. On by default when large objects already go
 * on the heap; define NO_WOLFSSL_DYNAMIC_PEER_CERT to keep it embedded. Off
 * without a heap, as the certificate could then never be kept. */
#if defined(KEEP_PEER_CERT) && defined(WOLFSSL_SMALL_STACK) && \
    !defined(WOLFSSL_NO_MALLOC) && !defined(NO_WOLFSSL_DYNAMIC_PEER_CERT)
    #undef  WOLFSSL_DYNAMIC_PEER_CERT
    #define WOLFSSL_DYNAMIC_PEER_CERT
#endif
#if defined(WOLFSSL_DYNAMIC_PEER_CERT) && \
    (!defined(KEEP_PEER_CERT) || defined(WOLFSSL_NO_MALLOC))
    #undef WOLFSSL_DYNAMIC_PEER_CERT
#endif

/* X509_STORE_get0_objects() can only enumerate a store's certificates when the
 * CA table keeps their DER. The get_crl callback of a store is also only asked
 * about a trusted CA above the peer's chain when it has the DER of that CA.
 * Costs one DER copy per loaded CA, so it stays optional; define
 * WOLFSSL_NO_SIGNER_DER_CERT to opt back out. */
#if defined(OPENSSL_ALL) && !defined(WOLFSSL_NO_SIGNER_DER_CERT)
    #undef  WOLFSSL_SIGNER_DER_CERT
    #define WOLFSSL_SIGNER_DER_CERT
#endif

/*
 * Keeps the "Finished" messages after a TLS handshake for use as the so-called
 * "tls-unique" channel binding. See comment in internal.h around clientFinished
 * and serverFinished for more information.
 */
#if defined(OPENSSL_ALL) || defined(WOLFSSL_HAPROXY) || defined(WOLFSSL_WPAS)
    #undef  WOLFSSL_HAVE_TLS_UNIQUE
    #define WOLFSSL_HAVE_TLS_UNIQUE
#endif

/* WPAS Small option requires OPENSSL_EXTRA_X509_SMALL */
#if defined(WOLFSSL_WPAS_SMALL) && !defined(OPENSSL_EXTRA_X509_SMALL)
    #define OPENSSL_EXTRA_X509_SMALL
#endif

/* Web Server needs to enable OPENSSL_EXTRA_X509_SMALL */
#if defined(HAVE_WEBSERVER) && !defined(OPENSSL_EXTRA_X509_SMALL)
    #define OPENSSL_EXTRA_X509_SMALL
#endif

/* The EX data CRYPTO API's used with compatibility */
#if !defined(HAVE_EX_DATA_CRYPTO) && \
    (defined(OPENSSL_ALL) || defined(WOLFSSL_WPAS_SMALL) || \
    defined(HAVE_STUNNEL) || defined(WOLFSSL_NGINX) || \
    defined(HAVE_LIGHTY) || defined(WOLFSSL_HAPROXY) || \
    defined(WOLFSSL_OPENSSH) || defined(HAVE_SBLIM_SFCB) || \
    defined(WOLFSSL_WOLFSENTRY_HOOKS))
    #define HAVE_EX_DATA_CRYPTO
#endif

#if defined(WOLFSSL_WOLFSENTRY_HOOKS) && !defined(HAVE_EX_DATA_CLEANUP_HOOKS)
    #define HAVE_EX_DATA_CLEANUP_HOOKS
#endif

/* Enable EX Data support if required */
#if (defined(HAVE_EX_DATA_CRYPTO) || defined(HAVE_EX_DATA_CLEANUP_HOOKS)) && \
    !defined(HAVE_EX_DATA)
    #define HAVE_EX_DATA
#endif


/* RAW hash function APIs are not implemented */
#if defined(WOLFSSL_AFALG_HASH)
    #undef  WOLFSSL_NO_HASH_RAW
    #define WOLFSSL_NO_HASH_RAW
#endif

/* The SE05x hash buffers the whole message and keeps no intermediate digest,
 * so the raw accessors (wc_Sha*FinalRaw(), wc_Sha*Transform()) cannot serve
 * it.  TLS, LMS and XMSS then use the full hash calls instead. */
#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_HASH)
    #undef  WOLFSSL_NO_HASH_RAW
    #define WOLFSSL_NO_HASH_RAW
#endif

#if defined(HAVE_XCHACHA) && !defined(HAVE_CHACHA)
    /* XChacha requires ChaCha */
    #undef HAVE_XCHACHA
#endif

#if !defined(NO_KDF) && !defined(NO_HMAC)
    #undef  WOLFSSL_HAVE_PRF
    #define WOLFSSL_HAVE_PRF
#endif

#if defined(NO_ASN) && defined(WOLFCRYPT_ONLY) && !defined(WOLFSSL_WOLFSSH)
    #undef  WOLFSSL_NO_INT_ENCODE
    #define WOLFSSL_NO_INT_ENCODE
#endif

#if defined(NO_ASN) && defined(WOLFCRYPT_ONLY)
    #undef  WOLFSSL_NO_INT_DECODE
    #define WOLFSSL_NO_INT_DECODE
#endif

#if defined(WOLFCRYPT_ONLY) && defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    defined(WC_NO_RSA_OAEP) && !defined(HAVE_ECC)
    #undef  WOLFSSL_NO_CT_OPS
    #define WOLFSSL_NO_CT_OPS
#endif

/* Minimal wolfCrypt-only builds leave out the exported wc_ConstantCompare().
 * The internal ConstantCompare() stays available to its callers. */
#if defined(WOLFCRYPT_ONLY) && defined(NO_AES) && !defined(HAVE_CURVE25519) && \
        !defined(HAVE_CURVE448) && defined(WC_NO_RNG) && defined(WC_NO_RSA_OAEP)
    #undef  WC_NO_CONST_CMP_API
    #define WC_NO_CONST_CMP_API
#endif

#if defined(WOLFCRYPT_ONLY) && defined(NO_AES) && !defined(WOLFSSL_SHA384) && \
    !defined(WOLFSSL_SHA512) && defined(WC_NO_RNG) && \
    !defined(WOLFSSL_SP_MATH) && !defined(WOLFSSL_SP_MATH_ALL) \
    && !defined(USE_FAST_MATH) && defined(NO_SHA256) && \
    !defined(WOLFSSL_USE_FORCE_ZERO)
    #undef  WOLFSSL_NO_FORCE_ZERO
    #define WOLFSSL_NO_FORCE_ZERO
#endif

/* Detect old cryptodev name */
#if defined(WOLF_CRYPTO_DEV) && !defined(WOLF_CRYPTO_CB)
    #define WOLF_CRYPTO_CB
#endif

#if defined(WOLFSSL_TLS13) && defined(WOLFSSL_NO_SIGALG)
    #error TLS 1.3 requires the Signature Algorithms extension to be enabled
#endif

#ifndef NO_WOLFSSL_BASE64_DECODE
    #define WOLFSSL_BASE64_DECODE
#endif

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL) || \
    defined(HAVE_WEBSERVER) || defined(HAVE_FIPS) || \
    defined(HAVE_ECC_CDH) || defined(HAVE_SELFTEST) || \
    defined(WOLFCRYPT_FIPS_CORE_DYNAMIC_HASH_VALUE) || \
    defined(WOLFSSL_ENCRYPTED_KEYS)
    #ifndef WOLFSSL_BASE16
        #define WOLFSSL_BASE16
    #endif
#endif

#if defined(FORTRESS) && !defined(HAVE_EX_DATA)
    #define HAVE_EX_DATA
#endif

#ifdef HAVE_EX_DATA
    #ifndef MAX_EX_DATA
    #define MAX_EX_DATA 5  /* allow for five items of ex_data */
    #endif
#endif


#ifdef NO_WOLFSSL_SMALL_STACK
    #undef WOLFSSL_SMALL_STACK
#endif

#if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_SMALL_STACK_STATIC) && \
    !defined(NO_WOLFSSL_SMALL_STACK_STATIC)
#define WOLFSSL_SMALL_STACK_STATIC
#endif

#ifdef WOLFSSL_SMALL_STACK_STATIC
    #undef WOLFSSL_SMALL_STACK_STATIC
    #define WOLFSSL_SMALL_STACK_STATIC static
#else
    #define WOLFSSL_SMALL_STACK_STATIC
#endif

/* The client session cache requires time for timeout */
#if defined(NO_ASN_TIME) && !defined(NO_SESSION_CACHE)
    #define NO_SESSION_CACHE
#endif

#if defined(NO_ASN_TIME) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    #define WOLFSSL_NO_DEF_TICKET_ENC_CB
#endif
#if defined(NO_ASN_TIME) && defined(HAVE_SESSION_TICKET)
    #undef HAVE_SESSION_TICKET
#endif

/* Accept TLS 1.3 ticket nonces longer than TLS13_TICKET_NONCE_STATIC_SZ */
#if defined(WOLFSSL_TLS13) && defined(HAVE_SESSION_TICKET) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_MAXQ1065) && \
    (!defined(WOLFSSL_NO_MALLOC) || defined(WOLFSSL_STATIC_MEMORY)) && \
    !defined(WOLFSSL_MAXQ108X) && !defined(WOLFSSL_TICKET_NONCE_MALLOC) && \
    !defined(WOLFSSL_NO_TICKET_NONCE_MALLOC)
    #define WOLFSSL_TICKET_NONCE_MALLOC
#endif

/* Use static ECC structs for Position Independent Code (PIC) */
#if defined(__IAR_SYSTEMS_ICC__) && defined(__ROPI__)
    #define WOLFSSL_ECC_CURVE_STATIC
    #define WOLFSSL_NAMES_STATIC
#endif

/* FIPS v1 does not support TLS v1.3 (requires RSA PSS and HKDF) */
#if FIPS_VERSION_EQ(1,0)
    #undef WC_RSA_PSS
    #undef WOLFSSL_TLS13
#endif

/* FIPS v2 does not support WOLFSSL_PSS_LONG_SALT */
#if FIPS_VERSION_EQ(2,0)
    #ifdef WOLFSSL_PSS_LONG_SALT
        #undef WOLFSSL_PSS_LONG_SALT
    #endif
#endif

/* For FIPSv2 make sure the ECDSA encoding allows extra bytes
 * but make sure users consider enabling it */
#if !defined(NO_STRICT_ECDSA_LEN) && FIPS_VERSION_GE(2,0)
    /* ECDSA length checks off by default for CAVP testing
     * consider enabling strict checks in production */
    #define NO_STRICT_ECDSA_LEN
#endif

/* Do not allow using small stack with no malloc */
#if defined(WOLFSSL_NO_MALLOC) && \
    (defined(WOLFSSL_SMALL_STACK) || defined(WOLFSSL_SMALL_STACK_CACHE)) && \
    !defined(WOLFSSL_STATIC_MEMORY)
    #error Small stack cannot be used with no malloc (WOLFSSL_NO_MALLOC) and \
           without staticmemory (WOLFSSL_STATIC_MEMORY)
#endif

/* Undefine WOLFSSL_SMALL_STACK_CACHE if WOLFSSL_SMALL_STACK is undefined --
 * they only work together.
 */
#if defined(WOLFSSL_SMALL_STACK_CACHE) && !defined(WOLFSSL_SMALL_STACK)
    #undef WOLFSSL_SMALL_STACK_CACHE
#endif

/* If malloc is disabled make sure it is also disabled in SP math */
#if defined(WOLFSSL_NO_MALLOC) && !defined(WOLFSSL_SP_NO_MALLOC) && \
    (defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL))
    #define WOLFSSL_SP_NO_MALLOC
#endif

/* Enable DH Extra for QT, openssl all, openssh and static ephemeral */
/* Allows export/import of DH key and params as DER */
#if !defined(NO_DH) && !defined(WOLFSSL_DH_EXTRA) && \
    (defined(WOLFSSL_QT) || defined(OPENSSL_ALL) || defined(WOLFSSL_OPENSSH) || \
     defined(WOLFSSL_STATIC_EPHEMERAL))
    #define WOLFSSL_DH_EXTRA
#endif

/* DH Extra is not supported on FIPS v1 or v2 (is missing DhKey .pub/.priv) */
#if defined(WOLFSSL_DH_EXTRA) && defined(HAVE_FIPS) && FIPS_VERSION_LE(2,0)
    #undef WOLFSSL_DH_EXTRA
#endif

/* FIPS 140-3 does not have this definition in wolfCrypt dh.h, but OpenSSL dh.h depends on it.
 * Define it here as well if needed, as we want to avoid modifying dh.h in FIPS. */
#ifndef DH_MAX_SIZE
    #ifdef USE_FAST_MATH
        /* FP implementation support numbers up to FP_MAX_BITS / 2 bits. */
        #define DH_MAX_SIZE    (FP_MAX_BITS / 2)
        #if defined(WOLFSSL_MYSQL_COMPATIBLE) && DH_MAX_SIZE < 8192
            #error "MySQL needs FP_MAX_BITS at least at 16384"
        #endif
    #elif defined(WOLFSSL_SP_MATH_ALL) || defined(WOLFSSL_SP_MATH)
        /* SP implementation supports numbers of SP_INT_BITS bits. */
        #define DH_MAX_SIZE    WC_BITS_FULL_BYTES(SP_INT_BITS)
        #if defined(WOLFSSL_MYSQL_COMPATIBLE) && DH_MAX_SIZE < 8192
            #error "MySQL needs SP_INT_BITS at least at 8192"
        #endif
    #else
        #ifdef WOLFSSL_MYSQL_COMPATIBLE
            /* Integer maths is dynamic but we only go up to 8192 bits. */
            #define DH_MAX_SIZE 8192
        #else
            /* Integer maths is dynamic but we only go up to 4096 bits. */
            #define DH_MAX_SIZE 4096
        #endif
    #endif
#endif

/* Minimum allowed DH prime size in bits. SP 800-56A Rev3 / SP 800-131A
 * disallow FFC below 2048 bits. Override to permit legacy sizes. */
#ifndef DH_MIN_SIZE
    #ifdef HAVE_FIPS
        #define DH_MIN_SIZE 2048
    #elif defined(WOLFSSL_MIN_DHKEY_BITS)
    /* For existing build settings that use WOLFSSL_MIN_DHKEY_BITS, map
     * DH_MIN_SIZE to the user's desired minimum */
        #define DH_MIN_SIZE WOLFSSL_MIN_DHKEY_BITS
    #else
        #define DH_MIN_SIZE 1024
    #endif
#endif

/* wc_Sha512.devId isn't available before FIPS 5.1 */
#if defined(HAVE_FIPS) && FIPS_VERSION_LT(5,1)
    #define NO_SHA2_CRYPTO_CB
#endif

/* Enable HAVE_ONE_TIME_AUTH by default for use with TLS cipher suites
 * when poly1305 is enabled
 */
#if defined(HAVE_POLY1305) && !defined(HAVE_ONE_TIME_AUTH)
    #define HAVE_ONE_TIME_AUTH
#endif

/* This is checked for in configure.ac, so might want to do it in here as well.
 */
#if defined(HAVE_SECURE_RENEGOTIATION) && defined(HAVE_RENEGOTIATION_INDICATION)
    #error HAVE_RENEGOTIATION_INDICATION cannot be defined together with \
           HAVE_SECURE_RENEGOTIATION
#endif

/* Check for insecure build combination:
 * secure renegotiation   [enabled]
 * extended master secret [disabled]
 * session resumption     [enabled]
 */
#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(HAVE_EXTENDED_MASTER) && \
    (defined(HAVE_SESSION_TICKET) || !defined(NO_SESSION_CACHE))
    /* secure renegotiation requires extended master secret with resumption */
    #if !defined(_MSC_VER) && !defined(__TASKING__)
        #warning Extended master secret must be enabled with secure renegotiation and session resumption
    #else
        #pragma message("Warning: Extended master secret must be enabled with secure renegotiation and session resumption")
    #endif

    /* Note: "--enable-renegotiation-indication" ("HAVE_RENEGOTIATION_INDICATION")
     * only sends the secure renegotiation extension, but is not actually supported.
     * This was added because some TLS peers required it even if not used, so we call
     * this "(FAKE Secure Renegotiation)"
     */
#endif

/* if secure renegotiation is enabled, make sure server info is enabled */
#if !defined(HAVE_RENEGOTIATION_INDICATION) &&                               \
  !defined(HAVE_SERVER_RENEGOTIATION_INFO) &&   \
  defined(HAVE_SECURE_RENEGOTIATION) &&         \
  !defined(NO_WOLFSSL_SERVER)
    #define HAVE_SERVER_RENEGOTIATION_INFO
#endif

/* Crypto callbacks should enable hash flag support */
#if defined(WOLF_CRYPTO_CB) && !defined(WOLFSSL_HASH_FLAGS)
    /* FIPS v1 and v2 do not support hash flags, so do not allow it with
     * crypto callbacks */
    #if !defined(HAVE_FIPS) || (defined(HAVE_FIPS) && \
            defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION >= 3)
        #define WOLFSSL_HASH_FLAGS
    #endif
#endif

/* Falcon is provided by the native wolfCrypt implementation in falcon.[ch] +
 * wc_falcon*.[ch]; it no longer requires liboqs. HAVE_FALCON is the build
 * gate. */

#if (defined(HAVE_FALCON) ||                                            \
     defined(WOLFSSL_DUAL_ALG_CERTS) ||                                 \
     defined(HAVE_ASCON) ||                                             \
     defined(WOLFSSL_HAVE_FRODOKEM) ||                                  \
     defined(WOLFSSL_EXTRA_PQC_HYBRIDS)) &&                             \
    !defined(WOLFSSL_EXPERIMENTAL_SETTINGS)
    #error Experimental settings without WOLFSSL_EXPERIMENTAL_SETTINGS
#endif

/* If no malloc then make sure the valid ML-DSA settings are used */
#if defined(WOLFSSL_HAVE_MLDSA) && defined(WOLFSSL_NO_MALLOC)
    #undef  WOLFSSL_MLDSA_VERIFY_NO_MALLOC
    #define WOLFSSL_MLDSA_VERIFY_NO_MALLOC
    /* The pinned buffers only exist under the small memory verify; without it
     * every verification fails with MEMORY_E. */
    #if !defined(WOLFSSL_MLDSA_NO_VERIFY) && \
        !defined(WOLFSSL_MLDSA_VERIFY_ALLOW_MALLOC)
        #undef  WOLFSSL_MLDSA_VERIFY_SMALL_MEM
        #define WOLFSSL_MLDSA_VERIFY_SMALL_MEM
    #endif
#endif

#if defined(WOLFSSL_HAVE_MLKEM) && \
    defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_DTLS_CH_FRAG)
#define WOLFSSL_DTLS_CH_FRAG
#warning "WOLFSSL_DTLS_CH_FRAG is enabled to support ML-KEM in DTLS 1.3"
#endif
#if !defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_CH_FRAG)
#error "WOLFSSL_DTLS_CH_FRAG only works with DTLS 1.3"
#endif

#if defined(WOLFSSL_HAVE_MLKEM) && \
    !defined(WOLFSSL_NO_ML_KEM) && !defined(WOLFSSL_PQC_HYBRIDS) && \
    defined(WOLFSSL_TLS_NO_MLKEM_STANDALONE) && !defined(WOLFCRYPT_ONLY)
#error "Neither PQ/T hybrid combinations nor ML-KEM as standalone TLS key " \
    "exchange are enabled"
#endif
/* FIPS v7 allows only the RFC 10024 hybrid groups. */
#if defined(HAVE_FIPS) && FIPS_VERSION3_GE(7,0,0) && \
    defined(WOLFSSL_EXTRA_PQC_HYBRIDS)
    #error "WOLFSSL_EXTRA_PQC_HYBRIDS is not available in FIPS v7 builds"
#endif
/* FIPS v7 refuses TLS 1.2 without the extended master secret: FIPS 140-3
 * IG D.Q, RFC 7627 sec 5.2. */
#if defined(HAVE_FIPS) && FIPS_VERSION3_GE(7,0,0) && \
    !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12)
    #ifndef HAVE_EXTENDED_MASTER
        #error "FIPS v7 TLS 1.2 needs HAVE_EXTENDED_MASTER"
    #endif
    #define WOLFSSL_EMS_ALWAYS_REQUIRED
#endif

/* SRTP requires DTLS */
#if defined(WOLFSSL_SRTP) && !defined(WOLFSSL_DTLS)
    #error The SRTP extension requires DTLS
#endif

/* FIPS v5 and older doesn't support WOLF_PRIVATE_KEY_ID with PK callbacks */
#if defined(HAVE_FIPS) && FIPS_VERSION_LT(5,3) && defined(HAVE_PK_CALLBACKS)
    #define NO_WOLF_PRIVATE_KEY_ID
#endif

/* Are we using an external private key store like:
 *     PKCS11 / HSM / crypto callback / PK callback */
#if !defined(WOLF_PRIVATE_KEY_ID) && !defined(NO_WOLF_PRIVATE_KEY_ID) && \
        (defined(HAVE_PKCS11) || defined(HAVE_PK_CALLBACKS) || \
         defined(WOLF_CRYPTO_CB) || defined(WOLFSSL_KCAPI))
         /* Enables support for using wolfSSL_CTX_use_PrivateKey_Id and
          *   wolfSSL_CTX_use_PrivateKey_Label */
        #define WOLF_PRIVATE_KEY_ID
#endif

/* The wolfSSL_get_session() cache reference is deprecated and opt-in only. */
#if !defined(WOLFSSL_SESSION_CACHE_REF) && !defined(NO_SESSION_CACHE_REF)
    #define NO_SESSION_CACHE_REF
#endif

/* (D)TLS v1.3 requires 64-bit number wrappers as does XMSS and LMS. */
#if defined(WOLFSSL_TLS13) || defined(WOLFSSL_DTLS_DROP_STATS) || \
    (defined(WOLFSSL_HAVE_XMSS) && (!defined(WOLFSSL_XMSS_MAX_HEIGHT) || \
    WOLFSSL_XMSS_MAX_HEIGHT > 32)) || (defined(WOLFSSL_HAVE_LMS) && \
    !defined(WOLFSSL_LMS_VERIFY_ONLY))
    #undef WOLFSSL_W64_WRAPPER
    #define WOLFSSL_W64_WRAPPER
#endif

/* wc_xmss, wc_lms and wc_slhdsa require these misc.c functions. */
#if defined(WOLFSSL_HAVE_XMSS) || defined(WOLFSSL_HAVE_LMS) || \
    defined(WOLFSSL_HAVE_SLHDSA)
    #undef  WOLFSSL_NO_INT_ENCODE
    #undef  WOLFSSL_NO_INT_DECODE
#endif
/* wc_AesGcmSetIV() seeds its invocation count with ato32(). */
#if defined(HAVE_AESGCM) && !defined(NO_AES) && !defined(WC_NO_RNG)
    #undef  WOLFSSL_NO_INT_DECODE
#endif

/* DTLS v1.3 requires AES ECB if using AES */
#if defined(WOLFSSL_DTLS13) && !defined(NO_AES) && \
    !defined(WOLFSSL_AES_DIRECT)
#define WOLFSSL_AES_DIRECT
#endif

#if defined(WOLFSSL_DTLS13) && (!defined(WOLFSSL_DTLS) || \
                                !defined(WOLFSSL_TLS13))
#error "DTLS v1.3 requires both WOLFSSL_TLS13 and WOLFSSL_DTLS"
#endif

#if defined(WOLFSSL_DTLS_ONLY) && !defined(WOLFSSL_DTLS)
#error "WOLFSSL_DTLS_ONLY requires WOLFSSL_DTLS"
#endif

#if defined(WOLFSSL_QUIC) && defined(WOLFSSL_CALLBACKS)
    #error WOLFSSL_QUIC is incompatible with WOLFSSL_CALLBACKS.
#endif

/* RSA Key Checking is disabled by default unless WOLFSSL_RSA_KEY_CHECK is
 *   defined or FIPS v2 3389, FIPS v5 or later.
 * Not allowed for:
 *   RSA public only, CAVP selftest, fast RSA, user RSA or QAT */
#if (defined(WOLFSSL_RSA_KEY_CHECK) || (defined(HAVE_FIPS) && FIPS_VERSION_GE(2,0))) && \
    !defined(WOLFSSL_NO_RSA_KEY_CHECK) && !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
    !defined(HAVE_INTEL_QA) && \
    !defined(HAVE_SELFTEST)

    #undef  WOLFSSL_RSA_KEY_CHECK
    #define WOLFSSL_RSA_KEY_CHECK
#endif

/* ED448 Requires Shake256 */
#if defined(HAVE_ED448) && defined(WOLFSSL_SHA3)
    #undef  WOLFSSL_SHAKE256
    #define WOLFSSL_SHAKE256
#endif

/* SHAKE - Not allowed in FIPS v5.2 or older, or selftest without PQC.
 * Exception: Allow SHAKE in selftest when MLKEM (Kyber) or Dilithium
 * is enabled.
 */
#if defined(WOLFSSL_SHA3) && \
    ((defined(HAVE_FIPS) && FIPS_VERSION_LE(5,2)) || \
     (defined(HAVE_SELFTEST) && \
      !defined(WOLFSSL_HAVE_MLKEM) && !defined(HAVE_DILITHIUM)))
    #undef  WOLFSSL_NO_SHAKE128
    #define WOLFSSL_NO_SHAKE128
    #undef  WOLFSSL_NO_SHAKE256
    #define WOLFSSL_NO_SHAKE256
#endif
/* SHAKE Disable */
#ifdef WOLFSSL_NO_SHAKE128
    #undef WOLFSSL_SHAKE128
#endif
#ifdef WOLFSSL_NO_SHAKE256
    #undef WOLFSSL_SHAKE256
#endif

/* Enable SHAKE 128/256 algorithms in a custom FIPS v5 build */
#if defined(V5_NONFIPS_SHAKE) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_LT(5,0,0) || FIPS_VERSION3_GE(6,0,0))
    #error "V5_NONFIPS_SHAKE requires a FIPS v5 cert (ex. #5548, v5.2.3)"
#endif


/* Encrypted Client Hello - requires HPKE */
#if defined(HAVE_ECH) && !defined(HAVE_HPKE)
    #define HAVE_HPKE
#endif

/* Provide way to forcefully disable use of XREALLOC */
#ifdef WOLFSSL_NO_REALLOC
    #undef XREALLOC
#endif

/* There's currently no 100% reliable "smaller than 32 bit" detection.
 * The user can specify: WC_16BIT_CPU
 * Lower 16 bits of new OID values may collide on some 16 bit platforms.
 *   e.g  Arduino Mega, fqbn=arduino:avr:mega  */
#if defined(WC_16BIT_CPU)
    /* Force the old, 16 bit OIDs to be used in wolfcrypt/oid_sum.h */
    #undef  WOLFSSL_OLD_OID_SUM
    #define WOLFSSL_OLD_OID_SUM
#endif

/* Support for Key to DER conversion */
#if !defined(NO_RSA) && \
    (defined(WOLFSSL_KEY_GEN) || defined(WOLFSSL_CERT_GEN) || \
     defined(WOLFSSL_KCAPI_RSA) || defined(OPENSSL_EXTRA) || \
     defined(WOLFSSL_SE050))
    /* FIPS v2 has the wc_RsaKeyToDer in rsa.h (in boundary),
     * so with FIPS or self test only allow with WOLFSSL_KEY_GEN */
    #if (!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) || \
        defined(WOLFSSL_KEY_GEN)

        #undef  WOLFSSL_KEY_TO_DER
        #define WOLFSSL_KEY_TO_DER
    #endif
#endif


/* ---------------------------------------------------------------------------
 * Deprecated Algorithm Handling
 *   Unless allowed via a build macro, disable support
 * ---------------------------------------------------------------------------*/

/* RC4: Per RFC7465 Feb 2015, the cipher suite has been deprecated due to a
 * number of exploits capable of decrypting portions of encrypted messages. */
#ifndef WOLFSSL_ALLOW_RC4
    #undef  NO_RC4
    #define NO_RC4
#endif

#if !defined(WOLFSSL_NO_ASYNC_IO) || defined(WOLFSSL_ASYNC_CRYPT) || \
     defined(WOLFSSL_NONBLOCK_OCSP) || defined(WOLFSSL_CHAIN_VERIFY_CB)
    /* Enable asynchronous support in TLS functions to support one or more of
     * the following:
     * - re-entry after a network blocking return
     * - re-entry after OCSP blocking return
     * - re-entry after a chain verify callback deferred its verdict
     * - asynchronous cryptography */
    #undef WOLFSSL_ASYNC_IO
    #define WOLFSSL_ASYNC_IO
#endif

#ifdef WOLFSSL_SYS_CA_CERTS
    #ifdef NO_FILESYSTEM
        /* Turning off WOLFSSL_SYS_CA_CERTS b/c NO_FILESYSTEM is defined */
        #undef WOLFSSL_SYS_CA_CERTS
    #endif

    #ifdef NO_CERTS
        /* Turning off WOLFSSL_SYS_CA_CERTS b/c NO_CERTS is defined */
        #undef WOLFSSL_SYS_CA_CERTS
    #endif
#endif /* WOLFSSL_SYS_CA_CERTS */

#ifdef NO_WOLFSSL_DEBUG_CERTS
    /* Simplify certificate debugging gate check with only WOLFSSL_DEBUG_CERTS.
     * NO_WOLFSSL_DEBUG_CERTS prioritized over WOLFSSL_DEBUG_CERTS; disable: */
    #undef WOLFSSL_DEBUG_CERTS
#endif

#if defined(SESSION_CACHE_DYNAMIC_MEM) && defined(PERSIST_SESSION_CACHE)
#error "Dynamic session cache currently does not support persistent session cache."
#endif

#ifdef WOLFSSL_HARDEN_TLS
    #if defined(HAVE_TRUNCATED_HMAC) && !defined(WOLFSSL_HARDEN_TLS_ALLOW_TRUNCATED_HMAC)
        #error "Truncated HMAC Extension not allowed"
        /* https://www.rfc-editor.org/rfc/rfc9325#section-4.6 */
    #endif
    #if !defined(NO_OLD_TLS) && !defined(WOLFSSL_HARDEN_TLS_ALLOW_OLD_TLS)
        #error "TLS < 1.2 protocol versions not allowed"
        /* https://www.rfc-editor.org/rfc/rfc9325#section-3.1.1 */
    #endif
    #if !defined(WOLFSSL_NO_TLS12) && !defined(HAVE_SECURE_RENEGOTIATION) && \
        !defined(HAVE_SERVER_RENEGOTIATION_INFO) && !defined(WOLFSSL_HARDEN_TLS_NO_SCR_CHECK)
        #error "TLS 1.2 requires at least HAVE_SERVER_RENEGOTIATION_INFO to send the secure renegotiation extension"
        /* https://www.rfc-editor.org/rfc/rfc9325#section-3.5 */
    #endif
    #if !defined(WOLFSSL_EXTRA_ALERTS) || !defined(WOLFSSL_CHECK_ALERT_ON_ERR)
        #error "RFC9325 requires some additional alerts to be sent"
    #endif
    /* Ciphersuite check done in internal.h */
#endif

/* Some final sanity checks. See esp32-crypt.h for Apple HomeKit config. */
#if defined(WOLFSSL_APPLE_HOMEKIT) || defined(CONFIG_WOLFSSL_APPLE_HOMEKIT)
    #ifndef WOLFCRYPT_HAVE_SRP
        #error "WOLFCRYPT_HAVE_SRP is required for Apple Homekit"
    #endif
    #ifndef HAVE_CHACHA
        #error "HAVE_CHACHA is required for Apple Homekit"
    #endif
    #ifdef  USE_FAST_MATH
        #ifdef FP_MAX_BITS
            #if FP_MAX_BITS < (8192 * 2)
                #error "HomeKit FP_MAX_BITS must at least (8192 * 2)"
            #endif
        #else
            #error "HomeKit FP_MAX_BITS must be assigned a value (8192 * 2)"
        #endif
    #endif
#endif

#if defined(CONFIG_WOLFSSL_NO_ASN_STRICT) && !defined(WOLFSSL_NO_ASN_STRICT)
    /* The settings.h and/or user_settings.h should have detected config
     * values from Kconfig and set the appropriate wolfSSL macro: */
    #error "CONFIG_WOLFSSL_NO_ASN_STRICT found without WOLFSSL_NO_ASN_STRICT"
#endif

#if defined(WOLFSSL_ESPIDF) && defined(ARDUINO)
    #error "Found both ESPIDF and ARDUINO. Pick one."
#endif

#if defined(CONFIG_MBEDTLS_CERTIFICATE_BUNDLE) && \
    defined(CONFIG_WOLFSSL_CERTIFICATE_BUNDLE) && \
            CONFIG_MBEDTLS_CERTIFICATE_BUNDLE  && \
            CONFIG_WOLFSSL_CERTIFICATE_BUNDLE
    #error "mbedTLS and wolfSSL Certificate Bundles both enabled. Pick one".
#endif

#if defined(HAVE_FIPS) && defined(HAVE_PKCS11)
    #error "PKCS11 not allowed with FIPS enabled (Crypto outside boundary)"
#endif

#if defined(WOLFSSL_CAAM_BLOB)
    #ifndef WOLFSSL_CAAM
        #error "WOLFSSL_CAAM_BLOB requires WOLFSSL_CAAM"
    #endif
#endif

#if defined(HAVE_ED25519)
    #ifndef WOLFSSL_SHA512
        #error "HAVE_ED25519 requires WOLFSSL_SHA512"
    #endif
#endif

#if defined(OPENSSL_ALL) && defined(OPENSSL_COEXIST)
    #error "OPENSSL_ALL can not be defined with OPENSSL_COEXIST"
#endif

/* OPENSSL_ALL requires WOLFSSL_IP_ALT_NAME for IP SAN verification. */
#if defined(OPENSSL_ALL) && !defined(WOLFSSL_IP_ALT_NAME)
    #error "OPENSSL_ALL requires WOLFSSL_IP_ALT_NAME"
#endif

#if !defined(NO_DSA) && defined(NO_SHA)
    #error "Please disable DSA if disabling SHA-1"
#endif

#if defined(WOLFSSL_SYS_CRYPTO_POLICY)
    #if !defined(WOLFSSL_CRYPTO_POLICY_FILE)
        #error "WOLFSSL_SYS_CRYPTO_POLICY requires a crypto policy file"
    #endif /* ! WOLFSSL_CRYPTO_POLICY_FILE */

    #if !defined(OPENSSL_EXTRA)
        #error "WOLFSSL_SYS_CRYPTO_POLICY requires OPENSSL_EXTRA"
    #endif /* ! OPENSSL_EXTRA */
#endif /* WOLFSSL_SYS_CRYPTO_POLICY */

/* if configure.ac turned on this feature, HAVE_ENTROPY_MEMUSE will be set,
 * also define HAVE_WOLFENTROPY */
#ifdef HAVE_ENTROPY_MEMUSE
    #ifndef HAVE_WOLFENTROPY
        #define HAVE_WOLFENTROPY
    #endif
#elif defined(HAVE_WOLFENTROPY)
    /* else if user_settings.h only defined HAVE_WOLFENTROPY
     * also define HAVE_ENTROPY_MEMUSE */
    #ifndef HAVE_ENTROPY_MEMUSE
        #define HAVE_ENTROPY_MEMUSE
    #endif
#endif /* HAVE_ENTROPY_MEMUSE */

/* ---------------------------------------------------------------------------*/
/* Configuration validation rules                                             */
/* These enforce build constraints across all platforms                        */
/* ---------------------------------------------------------------------------*/

/* Mutual Exclusivity Rules */
#if defined(WOLFSSL_SP_MATH) && defined(WOLFSSL_SP_MATH_ALL)
    #error "WOLFSSL_SP_MATH and WOLFSSL_SP_MATH_ALL are incompatible"
#endif
#if defined(WOLFCRYPT_ONLY) && defined(OPENSSL_ALL)
    #error "WOLFCRYPT_ONLY and OPENSSL_ALL are mutually incompatible"
#endif
#if defined(WOLFSSL_MAX_STRENGTH) && defined(WOLFSSL_LEANPSK)
    #error "Cannot use Max Strength and Lean PSK at the same time"
#endif
#if defined(WOLFSSL_HAVE_WOLFSCEP) && defined(WOLFSSL_LEANTLS)
    #error "Cannot use SCEP and Lean TLS at the same time"
#endif
#if defined(WOLFSSL_MAX_STRENGTH) && defined(WOLFSSL_ALLOW_SSLV3)
    #error "Cannot use Max Strength and SSLv3 at the same time"
#endif

/* Dependency Rules (Feature X requires Feature Y) */
#if defined(WOLFSSL_SHA224) && defined(NO_SHA256)
    #error "SHA-224 (WOLFSSL_SHA224) requires SHA-256"
#endif
#if defined(WOLFSSL_SM2) && !defined(HAVE_ECC)
    #error "SM2 (WOLFSSL_SM2) requires ECC (HAVE_ECC)"
#endif
#if defined(HAVE_ECC_BRAINPOOL) && !defined(WOLFSSL_CUSTOM_CURVES)
    #error "Brainpool curves (HAVE_ECC_BRAINPOOL) require WOLFSSL_CUSTOM_CURVES"
#endif
#if defined(FP_ECC) && !defined(HAVE_ECC)
    #error "FP_ECC requires ECC (HAVE_ECC)"
#endif
#if defined(HAVE_ECC_ENCRYPT) && !defined(HAVE_ECC)
    #error "ECC encrypt (HAVE_ECC_ENCRYPT) requires ECC (HAVE_ECC)"
#endif
#if defined(HAVE_ECC_ENCRYPT) && !defined(HAVE_HKDF)
    #error "ECC encrypt (HAVE_ECC_ENCRYPT) requires HKDF (HAVE_HKDF)"
#endif
#if defined(WOLFCRYPT_HAVE_ECCSI) && !defined(HAVE_ECC)
    #error "ECCSI (WOLFCRYPT_HAVE_ECCSI) requires ECC (HAVE_ECC)"
#endif
#if defined(WOLFCRYPT_HAVE_SAKKE) && !defined(HAVE_ECC)
    #error "SAKKE (WOLFCRYPT_HAVE_SAKKE) requires ECC (HAVE_ECC)"
#endif
#if !defined(WOLFCRYPT_ONLY) && defined(HAVE_ANON) && defined(NO_DH)
    #error "Anonymous ciphers (HAVE_ANON) require DH"
#endif
#if defined(FORTRESS) && defined(NO_AES)
    #error "Fortress (FORTRESS) requires AES"
#endif
#if defined(HAVE_AESGCM) && defined(NO_AES)
    #error "AES-GCM (HAVE_AESGCM) requires AES"
#endif
#if defined(HAVE_AESCCM) && defined(NO_AES)
    #error "AES-CCM (HAVE_AESCCM) requires AES"
#endif
#if defined(WOLFSSL_AES_COUNTER) && defined(NO_AES)
    #error "AES-CTR (WOLFSSL_AES_COUNTER) requires AES"
#endif
#if defined(HAVE_ED448) && !defined(WOLFSSL_SHA512)
    #error "ED448 (HAVE_ED448) requires SHA-512 (WOLFSSL_SHA512)"
#endif
#ifdef WC_SHA3_USER_BLOCK
    #ifdef HAVE_FIPS
        #error "WC_SHA3_USER_BLOCK is not supported with FIPS"
    #endif
    #if defined(__aarch64__) && defined(WOLFSSL_ARMASM)
        #error "WC_SHA3_USER_BLOCK is not supported with AArch64 assembly"
    #endif
    #ifdef WOLFSSL_PPC32_ASM
        #error "WC_SHA3_USER_BLOCK is not supported with PPC32 assembly"
    #endif
    #undef  WC_SHA3_NO_ASM
    #define WC_SHA3_NO_ASM
#endif
#if defined(WOLFSSL_SHAKE128) && !defined(WOLFSSL_SHA3)
    #error "SHAKE128 (WOLFSSL_SHAKE128) requires SHA-3 (WOLFSSL_SHA3)"
#endif
#if defined(WOLFSSL_SHAKE256) && !defined(WOLFSSL_SHA3)
    #error "SHAKE256 (WOLFSSL_SHAKE256) requires SHA-3 (WOLFSSL_SHA3)"
#endif
#if defined(HAVE_XCHACHA) && !defined(HAVE_CHACHA)
    #error "XChaCha (HAVE_XCHACHA) requires ChaCha (HAVE_CHACHA)"
#endif
#if !defined(WOLFCRYPT_ONLY) && defined(WOLFSSL_REQUIRE_FFDHE) && \
    defined(NO_DH)
    #error "FFDHE-only (WOLFSSL_REQUIRE_FFDHE) requires DH"
#endif
#if !defined(WOLFCRYPT_ONLY) && defined(WOLFSSL_REQUIRE_FFDHE) && \
    !defined(HAVE_SUPPORTED_CURVES)
    #error "FFDHE-only (WOLFSSL_REQUIRE_FFDHE) requires" \
           " Supported Curves (HAVE_SUPPORTED_CURVES)"
#endif
#if defined(HAVE_SCRYPT) && defined(NO_PWDBASED)
    #error "scrypt (HAVE_SCRYPT) requires pwdbased"
#endif
#if defined(HAVE_OCSP) && defined(NO_ASN)
    #error "OCSP (HAVE_OCSP) requires ASN"
#endif
#if defined(HAVE_SMIME) && defined(NO_ASN)
    #error "S/MIME (HAVE_SMIME) requires ASN"
#endif
#if defined(HAVE_OCSP) && defined(NO_RSA) && !defined(HAVE_ECC)
    #error "OCSP (HAVE_OCSP) requires RSA or ECC (HAVE_ECC)"
#endif
#if defined(HAVE_PKCS7) && defined(NO_RSA) && !defined(HAVE_ECC) && \
        (!defined(WOLFSSL_HAVE_MLDSA) || defined(WOLFSSL_MLDSA_NO_ASN1))
    /* The ML-DSA-only escape hatch requires ML-DSA ASN.1 support: pkcs7.c only
     * compiles its ML-DSA SignedData code when WC_PKCS7_HAVE_MLDSA is defined,
     * which needs !WOLFSSL_MLDSA_NO_ASN1. Without it, PKCS7 would build with no
     * usable signature algorithm. */
    #error "PKCS7 (HAVE_PKCS7) requires RSA, ECC (HAVE_ECC), or ML-DSA with ASN.1 (not WOLFSSL_MLDSA_NO_ASN1)"
#endif
#if defined(HAVE_PKCS7) && defined(NO_SHA) && defined(NO_SHA256)
    #error "PKCS7 (HAVE_PKCS7) requires SHA or SHA-256"
#endif
#if defined(WOLFSSL_HAVE_WOLFSCEP) && defined(NO_AES) && defined(NO_DES3)
    #error "SCEP (WOLFSSL_HAVE_WOLFSCEP) requires AES or 3DES"
#endif
#if !defined(WOLFCRYPT_ONLY) && defined(WOLFSSL_SNIFFER) && \
    defined(NO_RSA) && !defined(HAVE_ECC) && !defined(HAVE_CURVE25519)
    #error "Sniffer (WOLFSSL_SNIFFER) requires RSA," \
           " ECC (HAVE_ECC), or Curve25519 (HAVE_CURVE25519)"
#endif
#if !defined(NO_RSA) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    defined(NO_ASN) && !defined(WOLFCRYPT_ONLY)
    #error "RSA requires ASN (NO_ASN must not be defined)"
#endif
#if !defined(NO_DSA) && defined(NO_ASN)
    #error "DSA requires ASN (NO_ASN must not be defined)"
#endif
#if !defined(WOLFCRYPT_ONLY) && defined(NO_PSK) && defined(NO_ASN)
    #error "Enable PSK (NO_PSK must not be defined)" \
           " if disabling ASN (NO_ASN)"
#endif
#if defined(WOLFSSL_WOLFSSH) && defined(NO_HMAC)
    #error "WOLFSSH (WOLFSSL_WOLFSSH) requires HMAC"
#endif

/* API-capability markers consumed by the FIPS wrapper header.  fips.h
 * is parsed at its first inclusion (hmac.h, or kdf.h's own top),
 * before kdf.h declares these APIs, so a marker defined beside the
 * declaration comes too late for fips.h's wrapper declarations and
 * name remaps -- the markers live here, where every inclusion order
 * sees them first. */
/* A FIPS build takes kdf.[ch] from the boundary frozen for its version
 * (fips-check.sh pins them per tag) while settings.h is always current,
 * so each marker also needs the version floor of the first boundary
 * that carries its API: without it, a v5/v6 build would set the marker
 * against a frozen kdf.h that lacks the declaration. */
#if defined(WOLFSSL_WOLFSSH) && !defined(NO_KDF) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    /* Set when wc_SSH_KDF_ex() is available (kdf.h). */
    #define WOLFSSL_HAVE_SSH_KDF_EX
#endif
#if defined(WOLFSSL_HAVE_MLKEM) && !defined(NO_KDF) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    /* Set when wc_Tls13_HybridSharedSecret() is available (kdf.h). */
    #define WOLFSSL_HAVE_TLS13_HYBRID_SECRET
#endif

/* Conflicting Feature Rules */
#if defined(WOLFSSL_SP_MATH) && !defined(WOLFSSL_SP_MATH_ALL)
    #if defined(WOLFSSL_CUSTOM_CURVES)
        #error "Cannot use SP math (WOLFSSL_SP_MATH)" \
               " with custom curves (WOLFSSL_CUSTOM_CURVES)"
    #endif
    #if !defined(NO_DSA)
        #error "Cannot use single precision math (WOLFSSL_SP_MATH) and DSA"
    #endif
    #if defined(WOLFCRYPT_HAVE_SRP)
        #error "Cannot use SP math (WOLFSSL_SP_MATH)" \
               " with SRP (WOLFCRYPT_HAVE_SRP)"
    #endif
#endif
#if defined(USE_INTEGER_HEAP_MATH) && defined(WOLFSSL_STATIC_MEMORY)
    #error "Heap math (USE_INTEGER_HEAP_MATH) is incompatible" \
           " with static memory (WOLFSSL_STATIC_MEMORY)"
#endif
#if defined(WC_16BIT_CPU) && \
    (defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL)) && \
    !defined(WOLFSSL_SP_ALLOW_16BIT_CPU)
    /* SP math works on a 16-bit-int CPU with SP_WORD_SIZE >= 32 (validated on
     * TI C28x); opt past this guard with WOLFSSL_SP_ALLOW_16BIT_CPU. */
    #error "16-bit build (WC_16BIT_CPU) is not available with SP math"
#endif

/* Streaming Feature Rules */
#if defined(WOLFSSL_AESGCM_STREAM) && !defined(HAVE_AESGCM)
    #error "AES-GCM streaming (WOLFSSL_AESGCM_STREAM)" \
           " requires AES-GCM (HAVE_AESGCM)"
#endif
#if defined(WOLFSSL_AESGCM_STREAM) && defined(WOLF_CRYPTO_CB_ONLY_AES)
    #error "AES-GCM streaming (WOLFSSL_AESGCM_STREAM)" \
           " is not supported with WOLF_CRYPTO_CB_ONLY_AES"
#endif
#if defined(WOLFSSL_AESXTS_STREAM) && !defined(WOLFSSL_AES_XTS)
    #error "AES-XTS streaming (WOLFSSL_AESXTS_STREAM)" \
           " requires AES-XTS (WOLFSSL_AES_XTS)"
#endif
#if defined(WOLFSSL_ED25519_STREAMING_VERIFY) && !defined(HAVE_ED25519)
    #error "ED25519 streaming verify" \
           " (WOLFSSL_ED25519_STREAMING_VERIFY)" \
           " requires ED25519 (HAVE_ED25519)"
#endif
#if defined(WOLFSSL_ED448_STREAMING_VERIFY) && !defined(HAVE_ED448)
    #error "ED448 streaming verify" \
           " (WOLFSSL_ED448_STREAMING_VERIFY)" \
           " requires ED448 (HAVE_ED448)"
#endif

/* Accommodate legacy BLAKE gate. */
#ifdef HAVE_BLAKE2
    #ifndef HAVE_BLAKE2B
        #define HAVE_BLAKE2B
    #endif
    #undef HAVE_BLAKE2
#endif

/* Argon2 is specified in terms of BLAKE2b (RFC 9106), and argon2.h embeds a
 * Blake2b in its context, so a build that asks for Argon2 without BLAKE2b
 * would fail on an unknown type inside a public header - in the application's
 * build, not the library's. Imply it instead. Must follow the legacy gate
 * above so that HAVE_BLAKE2 has already been normalized. */
#ifdef HAVE_ARGON2
    #ifndef HAVE_BLAKE2B
        #define HAVE_BLAKE2B
    #endif
#endif

/* QUIC Rules */
#if !defined(WOLFCRYPT_ONLY) && defined(WOLFSSL_QUIC) && \
    !defined(WOLFSSL_TLS13)
    #error "QUIC (WOLFSSL_QUIC) requires TLS 1.3 (WOLFSSL_TLS13)"
#endif
#if !defined(WOLFCRYPT_ONLY) && defined(WOLFSSL_QUIC) && \
    !defined(HAVE_AESGCM)
    #error "QUIC (WOLFSSL_QUIC) requires AES-GCM (HAVE_AESGCM)"
#endif

/* Crypto Callback Rules */
#if defined(WOLFSSL_ALTERA_FCS) && !defined(WOLF_CRYPTO_CB_CMD)
    #define WOLF_CRYPTO_CB_CMD
#endif
#if defined(WOLFSSL_ALTERA_FCS) && !defined(WOLF_CRYPTO_CB_SETKEY)
    #define WOLF_CRYPTO_CB_SETKEY
#endif
#if defined(WOLFSSL_ALTERA_FCS) && !defined(WOLF_CRYPTO_CB_COPY)
    #define WOLF_CRYPTO_CB_COPY
#endif
#if defined(WOLFSSL_ALTERA_FCS) && !defined(WOLF_CRYPTO_CB_FREE)
    #define WOLF_CRYPTO_CB_FREE
#endif
#if defined(WC_TEST_NO_CRYPTOCB_SW_TEST) && !defined(WOLF_CRYPTO_CB)
    #error "Crypto callback SW test" \
           " (WC_TEST_NO_CRYPTOCB_SW_TEST)" \
           " requires WOLF_CRYPTO_CB"
#endif
#if defined(HAVE_PKCS11) && !defined(WOLF_CRYPTO_CB_FREE)
    #define WOLF_CRYPTO_CB_FREE
#endif
#if (defined(WOLF_CRYPTO_CB_COPY) || defined(WOLF_CRYPTO_CB_FREE)) && \
    !defined(WOLF_CRYPTO_CB)
    #error "Crypto callback utilities" \
           " (WOLF_CRYPTO_CB_COPY/WOLF_CRYPTO_CB_FREE)" \
           " require WOLF_CRYPTO_CB"
#endif
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_NO_SHA512_FALLBACK) && \
    !defined(NO_SHA2_CRYPTO_CB) && !defined(WOLFSSL_SHA512_HASHTYPE) && \
    !(defined(WOLFSSL_IMX6_CAAM) && !defined(WOLFSSL_QNX_CAAM)) && \
    !(defined(WOLFSSL_RENESAS_RSIP) && \
      !defined(NO_WOLFSSL_RENESAS_FSPSM_HASH)) && \
    !defined(PSOC6_HASH_SHA2) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0))
    #define WOLFSSL_SHA512_HASHTYPE
#endif
/*
 * WOLF_CRYPTO_CB_ONLY_* assumes no hardware crypto port is compiled in for
 * the selected algorithm. Crypto Callback is expected to be the only provider.
 */
#if defined(WOLF_CRYPTO_CB_ONLY_RSA) && !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB_ONLY_RSA requires WOLF_CRYPTO_CB"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB_ONLY_ECC requires WOLF_CRYPTO_CB"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_SHA256) && !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB_ONLY_SHA256 requires WOLF_CRYPTO_CB"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_SHA512) && !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB_ONLY_SHA512 requires WOLF_CRYPTO_CB"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_SHA512) && defined(HAVE_FIPS)
    #error "WOLF_CRYPTO_CB_ONLY_SHA512 is incompatible with FIPS builds"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_AES) && !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB_ONLY_AES requires WOLF_CRYPTO_CB"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_ED25519) && !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB_ONLY_ED25519 requires WOLF_CRYPTO_CB"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_ED25519) && !defined(HAVE_ED25519)
    #error "WOLF_CRYPTO_CB_ONLY_ED25519 requires HAVE_ED25519"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_ED25519) && defined(WOLFSSL_SE050)
    #error "WOLF_CRYPTO_CB_ONLY_ED25519 is incompatible with WOLFSSL_SE050"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_ED25519) && \
    defined(WOLFSSL_ED25519_STREAMING_VERIFY)
    #error "WOLF_CRYPTO_CB_ONLY_ED25519 with " \
           "WOLFSSL_ED25519_STREAMING_VERIFY is not supported"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_MLKEM) && !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB_ONLY_MLKEM requires WOLF_CRYPTO_CB"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_MLKEM) && !defined(WOLFSSL_HAVE_MLKEM)
    #error "WOLF_CRYPTO_CB_ONLY_MLKEM requires WOLFSSL_HAVE_MLKEM"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_MLKEM) && defined(HAVE_FIPS)
    /* Key generation runs a pairwise consistency test that the callback would
     * have to service; not validated. */
    #error "WOLF_CRYPTO_CB_ONLY_MLKEM is incompatible with FIPS builds"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_MLDSA) && !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB_ONLY_MLDSA requires WOLF_CRYPTO_CB"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_MLDSA) && !defined(WOLFSSL_HAVE_MLDSA)
    #error "WOLF_CRYPTO_CB_ONLY_MLDSA requires WOLFSSL_HAVE_MLDSA"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_MLDSA) && defined(HAVE_FIPS)
    /* Key generation runs a pairwise consistency test that the callback would
     * have to service; not validated. */
    #error "WOLF_CRYPTO_CB_ONLY_MLDSA is incompatible with FIPS builds"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_CURVE25519) && !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB_ONLY_CURVE25519 requires WOLF_CRYPTO_CB"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_CURVE25519) && !defined(HAVE_CURVE25519)
    #error "WOLF_CRYPTO_CB_ONLY_CURVE25519 requires HAVE_CURVE25519"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_CURVE25519) && defined(WOLFSSL_SE050)
    #error "WOLF_CRYPTO_CB_ONLY_CURVE25519 is incompatible with WOLFSSL_SE050"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_CURVE25519) && defined(FREESCALE_LTC_ECC)
    #error "WOLF_CRYPTO_CB_ONLY_CURVE25519 is incompatible with " \
           "FREESCALE_LTC_ECC"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_CURVE25519) && defined(WC_X25519_NONBLOCK)
    #error "WOLF_CRYPTO_CB_ONLY_CURVE25519 is incompatible with " \
           "WC_X25519_NONBLOCK"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_CURVE25519) && defined(WOLFSSL_ASYNC_CRYPT)
    #error "WOLF_CRYPTO_CB_ONLY_CURVE25519 is incompatible with " \
           "WOLFSSL_ASYNC_CRYPT"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_CURVE448) && !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB_ONLY_CURVE448 requires WOLF_CRYPTO_CB"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_CURVE448) && !defined(HAVE_CURVE448)
    #error "WOLF_CRYPTO_CB_ONLY_CURVE448 requires HAVE_CURVE448"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_CURVE448) && defined(WOLFSSL_ASYNC_CRYPT)
    #error "WOLF_CRYPTO_CB_ONLY_CURVE448 is incompatible with " \
           "WOLFSSL_ASYNC_CRYPT"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_SLHDSA) && !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB_ONLY_SLHDSA requires WOLF_CRYPTO_CB"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_SLHDSA) && !defined(WOLFSSL_HAVE_SLHDSA)
    #error "WOLF_CRYPTO_CB_ONLY_SLHDSA requires WOLFSSL_HAVE_SLHDSA"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_LMS) && !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB_ONLY_LMS requires WOLF_CRYPTO_CB"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_LMS) && !defined(WOLFSSL_HAVE_LMS)
    #error "WOLF_CRYPTO_CB_ONLY_LMS requires WOLFSSL_HAVE_LMS"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_LMS) && defined(HAVE_FIPS)
    #error "WOLF_CRYPTO_CB_ONLY_LMS is incompatible with FIPS builds"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_XMSS) && !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB_ONLY_XMSS requires WOLF_CRYPTO_CB"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_XMSS) && !defined(WOLFSSL_HAVE_XMSS)
    #error "WOLF_CRYPTO_CB_ONLY_XMSS requires WOLFSSL_HAVE_XMSS"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_XMSS) && defined(HAVE_FIPS)
    #error "WOLF_CRYPTO_CB_ONLY_XMSS is incompatible with FIPS builds"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_FRODOKEM) && !defined(WOLF_CRYPTO_CB)
    #error "WOLF_CRYPTO_CB_ONLY_FRODOKEM requires WOLF_CRYPTO_CB"
#endif
#if defined(WOLF_CRYPTO_CB_ONLY_FRODOKEM) && !defined(WOLFSSL_HAVE_FRODOKEM)
    #error "WOLF_CRYPTO_CB_ONLY_FRODOKEM requires WOLFSSL_HAVE_FRODOKEM"
#endif

/*
 * WOLFSSL_NO_RSA_SW omits the wolfCrypt software RSA implementation: the
 * modular exponentiation, the prime search used by key generation and the
 * software key consistency check.  Every RSA operation is then performed by a
 * hardware implementation that does the PKCS#1 padding itself and generates
 * keys on-chip. The NXP SE05x port qualifies (see
 * wolfcrypt/src/port/nxp/README_SE050.md). rsa.c additionally drops the
 * software padding generation when nothing else needs it. Operations with no
 * hardware provider (raw wc_RsaFunction()/wc_RsaDirect(), and RSA-PSS, which
 * the SE050 port cannot serve from a pre-computed digest) return
 * NOT_COMPILED_IN.
 */
#if defined(WOLFSSL_NO_RSA_SW) && !defined(NO_RSA)
    #if !defined(WOLFSSL_SE050) || defined(WOLFSSL_SE050_NO_RSA)
        #error "WOLFSSL_NO_RSA_SW requires an RSA hardware implementation " \
               "(WOLFSSL_SE050 without WOLFSSL_SE050_NO_RSA)"
    #endif
    #ifdef WOLFSSL_SE050
        #ifdef WOLFSSL_SE050_ONLY_KEY_ID
            /* Per-key runtime routing needs the software implementation for
             * keys that are not resident in the SE050. */
            #error "WOLFSSL_NO_RSA_SW is incompatible with " \
                   "WOLFSSL_SE050_ONLY_KEY_ID"
        #endif
        #ifdef WOLFSSL_SE050_NO_RSA_VERIFY
            #error "WOLFSSL_NO_RSA_SW is incompatible with " \
                   "WOLFSSL_SE050_NO_RSA_VERIFY"
        #endif
    #endif
    #ifdef WOLF_CRYPTO_CB_ONLY_RSA
        #error "WOLFSSL_NO_RSA_SW is incompatible with WOLF_CRYPTO_CB_ONLY_RSA"
    #endif
    #ifdef WC_RSA_NONBLOCK
        #error "WOLFSSL_NO_RSA_SW is incompatible with WC_RSA_NONBLOCK"
    #endif
    #if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_RSA)
        #error "WOLFSSL_NO_RSA_SW is incompatible with asynchronous RSA"
    #endif
    /* wc_CheckRsaKey() re-does the key arithmetic in software, which a
     * hardware-only build has no key material for. */
    #undef WOLFSSL_RSA_KEY_CHECK
#endif

/*
 * WOLFSSL_NO_ECC_SW is the ECC counterpart of WOLFSSL_NO_RSA_SW: it omits the
 * wolfCrypt software ECC implementation - the projective point arithmetic, the
 * scalar multiplication (including Shamir's trick), the software signer, the
 * software ECDH and the software derivation of a public key from a private
 * scalar.  Every keyed ECC operation is then performed by hardware.  ecc.c
 * already excludes all of that for the ATECC508A/608A, TA100,
 * SiLabs and KCAPI ports and for WOLF_CRYPTO_CB_ONLY_ECC; this macro extends
 * the same treatment to the NXP SE05x port, which offloads every keyed ECC
 * operation but otherwise still compiles the software curve math.
 *
 * What goes with it: wc_ecc_make_pub() (deriving Q = d*G needs the software
 * base-point multiply), the public APIs over that math (wc_ecc_mulmod(),
 * wc_ecc_mulmod_ex(), ...) and compressed-point import, exactly as on the
 * ports listed above.  The curve tables, the mp_int key storage and the
 * key/signature import and export paths all stay, and so does the validation
 * of an imported untrusted public key - rejecting the point at infinity and
 * checking the curve equation are plain modular arithmetic, not curve
 * arithmetic, so they are still done on the host.
 */
#if defined(WOLFSSL_NO_ECC_SW) && defined(HAVE_ECC)
    #if !defined(WOLFSSL_SE050)
        #error "WOLFSSL_NO_ECC_SW requires an ECC hardware implementation " \
               "(WOLFSSL_SE050)"
    #endif
    #ifdef WOLFSSL_SE050
        #ifdef WOLFSSL_SE050_ONLY_KEY_ID
            /* Per-key runtime routing needs the software implementation for
             * keys that are not resident in the SE050. */
            #error "WOLFSSL_NO_ECC_SW is incompatible with " \
                   "WOLFSSL_SE050_ONLY_KEY_ID"
        #endif
        #ifdef WOLFSSL_SE050_NO_ECDHE
            /* This also puts ECC key generation back on the software path. */
            #error "WOLFSSL_NO_ECC_SW is incompatible with " \
                   "WOLFSSL_SE050_NO_ECDHE"
        #endif
        #ifdef WOLFSSL_SE050_NO_ECDSA_VERIFY
            #error "WOLFSSL_NO_ECC_SW is incompatible with " \
                   "WOLFSSL_SE050_NO_ECDSA_VERIFY"
        #endif
    #endif
    #ifdef WOLF_CRYPTO_CB_ONLY_ECC
        #error "WOLFSSL_NO_ECC_SW is incompatible with WOLF_CRYPTO_CB_ONLY_ECC"
    #endif
    #if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_ECC)
        #error "WOLFSSL_NO_ECC_SW is incompatible with asynchronous ECC"
    #endif
    #ifdef WC_ECC_NONBLOCK
        /* Non-blocking ECC is the software SP state machine being driven a
         * slice at a time; there is nothing to yield from in hardware. */
        #error "WOLFSSL_NO_ECC_SW is incompatible with WC_ECC_NONBLOCK"
    #endif
    /* ECCSI (RFC 6507) and SAKKE (RFC 6508) are built directly on the software
     * point arithmetic and have no hardware path to fall back to. */
    #ifdef WOLFCRYPT_HAVE_ECCSI
        #error "WOLFSSL_NO_ECC_SW is incompatible with WOLFCRYPT_HAVE_ECCSI"
    #endif
    #ifdef WOLFCRYPT_HAVE_SAKKE
        #error "WOLFSSL_NO_ECC_SW is incompatible with WOLFCRYPT_HAVE_SAKKE"
    #endif
    /* Nothing is left to export. */
    #ifdef WOLFSSL_PUBLIC_ECC_ADD_DBL
        #error "WOLFSSL_NO_ECC_SW is incompatible with " \
               "WOLFSSL_PUBLIC_ECC_ADD_DBL"
    #endif
#endif

/* Early Data / Session Rules */
#if !defined(WOLFCRYPT_ONLY) && defined(WOLFSSL_EARLY_DATA) && \
    !defined(WOLFSSL_TLS13)
    #error "Early data requires TLS 1.3 (WOLFSSL_TLS13)"
#endif
#if !defined(WOLFCRYPT_ONLY) && defined(WOLFSSL_EARLY_DATA) && \
    !defined(HAVE_SESSION_TICKET) && defined(NO_PSK)
    #error "Early data requires session tickets (HAVE_SESSION_TICKET) or PSK"
#endif
#if !defined(WOLFCRYPT_ONLY) && defined(WOLFSSL_CERT_WITH_EXTERN_PSK) && \
    !defined(WOLFSSL_TLS13)
    #error "cert_with_extern_psk requires TLS 1.3 (WOLFSSL_TLS13)"
#endif
#if !defined(WOLFCRYPT_ONLY) && defined(WOLFSSL_CERT_WITH_EXTERN_PSK) && \
    defined(NO_PSK)
    #error "cert_with_extern_psk requires PSK support"
#endif

/* DES3 TLS Suite Rule - auto-disable DES3 TLS suites when DES3 is disabled */
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_DES3_TLS_SUITES) && \
    defined(NO_DES3)
    #define NO_DES3_TLS_SUITES
#endif

#if defined(NO_WOLFSSL_CLIENT) && defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS)
#error "If TLS is enabled please make sure either client or server is enabled."
#endif

/* The OCSP responder time-stamps every response it generates (producedAt,
 * thisUpdate and, for revoked certs, revocationDate), so it needs ASN time
 * support. */
#if defined(HAVE_OCSP_RESPONDER) && defined(NO_ASN_TIME)
    #undef HAVE_OCSP_RESPONDER
#endif

#ifdef HAVE_OCSP_RESPONDER
    #ifndef HAVE_OCSP
        #error "HAVE_OCSP_RESPONDER requires HAVE_OCSP"
    #endif
    #ifndef WOLFSSL_ASN_TEMPLATE
        #error "HAVE_OCSP_RESPONDER requires WOLFSSL_ASN_TEMPLATE"
    #endif
    #ifdef NO_CERTS
        #error "HAVE_OCSP_RESPONDER incompatible with NO_CERTS"
    #endif
    #ifndef WOLFSSL_CERT_GEN
        #error "HAVE_OCSP_RESPONDER requires WOLFSSL_CERT_GEN"
    #endif
    #ifdef NO_SHA
        #error "HAVE_OCSP_RESPONDER requires SHA-1 (NO_SHA is defined)"
    #endif
#endif

/* Capability based targets cannot rebuild a pointer out of integer arithmetic
 * on two addresses, which the cache resistant code paths do. */
#if defined(__CHERI_PURE_CAPABILITY__) || defined(__FILC__)
    #define WC_NO_PTR_INT_CAST
#endif

#if (defined(_WC_BUILDING_SHA256_C) || defined(_WC_BUILDING_SHA512_C)) && \
    defined(WC_SHA2_NO_SMALL_STACK)
    #undef WOLFSSL_SMALL_STACK
    #undef WOLFSSL_SMALL_STACK_CACHE
#endif

#if (defined(USE_INTEL_SPEEDUP) || defined(USE_INTEL_SPEEDUP_FOR_AES) || \
     defined(WOLFSSL_AESNI) || defined(WOLFSSL_ARMASM) || \
     defined(WOLFSSL_SP_ASM)) && !defined(WOLFSSL_NO_ASM)
    #define WC_HAVE_VECTOR_SPEEDUPS
#endif

#if defined(WC_C_DYNAMIC_FALLBACK) && !defined(WC_HAVE_VECTOR_SPEEDUPS)
    #error WC_C_DYNAMIC_FALLBACK requires WC_HAVE_VECTOR_SPEEDUPS
#endif

/* Keccak-256 uses the legacy 0x01 pad and is not one of the functions FIPS 202
 * specifies, so a certifiable build refuses it.  dev and dev-no-post are not
 * certifiable and keep it, as they keep the run-time C block switch. */
#if FIPS_VERSION3_GE(7,0,0) && !defined(WOLFSSL_FIPS_DEV)
    #define WOLFSSL_NO_KECCAK256
#endif

/* KMAC and cSHAKE (SP 800-185) are outside the FIPS v7 module boundary, so a
 * validated build drops them however they were requested; the dev and ready
 * prep builds keep them. */
#if FIPS_VERSION3_GE(7,0,0) && !defined(WOLFSSL_FIPS_DEV) && \
    !defined(WOLFSSL_FIPS_READY)
    #undef WOLFSSL_KMAC
    #undef WOLFSSL_CSHAKE
#endif

#if defined(WC_C_DYNAMIC_FALLBACK) && defined(HAVE_FIPS) && \
    FIPS_VERSION3_GE(7,0,0) && FIPS_VERSION3_LT(7,1,0) && \
    !defined(WOLFSSL_FIPS_DEV) && !defined(WOLFSSL_FIPS_DEV_NO_POST)
    #error WC_C_DYNAMIC_FALLBACK is not supported in FIPS v7.0.
#endif

/* SP 800-38A sec 5.2: CBC input must be a whole number of blocks. */
#if FIPS_VERSION3_GE(7,0,0) && !defined(WOLFSSL_AES_CBC_LENGTH_CHECKS)
    #define WOLFSSL_AES_CBC_LENGTH_CHECKS
#endif

/* SP 800-208 sec 8.1: a software module may only verify LMS and XMSS. */
#if FIPS_VERSION3_GE(7,0,0) && \
    ((defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY)) || \
     (defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY)))
    #error FIPS v7 needs WOLFSSL_LMS_VERIFY_ONLY and WOLFSSL_XMSS_VERIFY_ONLY
#endif

/* X25519 is approved only inside an ML-KEM hybrid the module joins, so its
 * standalone shared secret is refused (IG D.S Scenario 2). */
#if FIPS_VERSION3_GE(7,0,0) && defined(HAVE_CURVE25519)
    #define WC_X25519_HYBRID_ONLY
#endif

/* Kyber round 3 is not FIPS 203 ML-KEM: configure refuses it for v7 too. */
#if FIPS_VERSION3_GE(7,0,0) && defined(WOLFSSL_MLKEM_KYBER)
    #error FIPS v7 does not include Kyber (WOLFSSL_MLKEM_KYBER), use ML-KEM
#endif

/* The SP 800-56C one-step KDF is outside the FIPS v7 module boundary. */
#if FIPS_VERSION3_GE(7,0,0) && defined(WC_KDF_NIST_SP_800_56C)
    #error FIPS v7 does not include WC_KDF_NIST_SP_800_56C
#endif

/* setup for opt-in DH in FIPS v7+ */
#if FIPS_VERSION3_GE(7,0,0) && !defined(HAVE_DH) && !defined(NO_DH)
    #define NO_DH
#elif defined(NO_DH)
    #undef HAVE_DH
#elif !defined(HAVE_DH)
    #define HAVE_DH
#endif

#if FIPS_VERSION3_GE(7,1,0) && !defined(WC_FIPS_NO_PARALLEL_PRE_OP_CHECKS) && \
    defined(WOLFSSL_KERNEL_MODE_DEFAULTS) && \
    !defined(WC_FIPS_ALLOW_PARALLEL_PRE_OP_CHECKS)
    #define WC_FIPS_ALLOW_PARALLEL_PRE_OP_CHECKS
#elif defined(HAVE_FIPS) && FIPS_VERSION3_LT(7,1,0) && \
    defined(WC_FIPS_ALLOW_PARALLEL_PRE_OP_CHECKS)
    #error WC_FIPS_ALLOW_PARALLEL_PRE_OP_CHECKS is not supported in FIPS <v7.1.
#endif

#if FIPS_VERSION3_GE(7,1,0) && !defined(WC_FIPS_NO_PARALLEL_INTEGRITY_RECHECK) && \
    defined(WOLFSSL_KERNEL_MODE_DEFAULTS) && \
    !defined(WC_FIPS_ALLOW_PARALLEL_INTEGRITY_RECHECK)
    #define WC_FIPS_ALLOW_PARALLEL_INTEGRITY_RECHECK
#elif defined(HAVE_FIPS) && FIPS_VERSION3_LT(7,1,0) && \
    defined(WC_FIPS_ALLOW_PARALLEL_INTEGRITY_RECHECK)
    #error WC_FIPS_ALLOW_PARALLEL_INTEGRITY_RECHECK is not supported in FIPS <v7.1.
#endif

/* AES-GCM GHASH implementation. Decided here, not in aes.h, because the PPC,
 * RISC-V and Arm assembly include only settings.h and select their GHASH code
 * on these macros too.
 * The Arm assembly GHASH is built on the 4-bit table. */
#if defined(WOLFSSL_ARMASM) && !defined(GCM_SMALL) && !defined(GCM_TABLE) && \
    !defined(GCM_TABLE_4BIT)
    #define GCM_TABLE_4BIT
#endif

/* Cache-attack resistant C GHASH: no branches on, and no table indices
 * derived from, H or the running GHASH state. Opt out with
 * WC_NO_CACHE_RESISTANT (e.g. --disable-harden) or
 * AES_GCM_GMULT_NO_CACHE_RESIST. */
#if !defined(WC_NO_CACHE_RESISTANT) && \
    !defined(AES_GCM_GMULT_NO_CACHE_RESIST)
    #define WC_AES_GCM_GMULT_CACHE_RESIST
#endif

/* WC_GCM_MUL_VAR_TIME: the CPU's integer multiply may take data-dependent
 * time, so GCM_INT_MUL is not cache-attack resistant there:
 *  - Armv4/Armv5, e.g. ARM7TDMI and ARM9TDMI: MUL/UMULL terminate early on
 *    the top bits of an operand.
 *  - MIPS, e.g. MIPS32 4K and M4K: the multiplier finishes early on 16-bit
 *    operands.
 *  - 32-bit PowerPC, e.g. 750 and 7400: mullw finishes early on small
 *    operands.
 *  - RISC-V without Zkt: data-independent latency is not guaranteed.
 *  - 16-bit CPUs and CPUs without a 32-bit multiplier, e.g. AVR and MSP430:
 *    32x32 multiplies are a variable-time library loop (__mulsi3).
 * Compiler macros are matched, so this is a best effort. */
#if (defined(__ARM_ARCH) && __ARM_ARCH < 6) || \
    defined(__ARM_ARCH_4__) || defined(__ARM_ARCH_4T__) || \
    defined(__ARM_ARCH_5__) || defined(__ARM_ARCH_5T__) || \
    defined(__ARM_ARCH_5E__) || defined(__ARM_ARCH_5TE__) || \
    defined(__ARM_ARCH_5TEJ__) || \
    (defined(__TARGET_ARCH_ARM) && __TARGET_ARCH_ARM > 0 && \
     __TARGET_ARCH_ARM < 6) || \
    defined(__mips__) || defined(__mips) || \
    ((defined(__powerpc__) || defined(__ppc__) || defined(__PPC__) || \
      defined(_ARCH_PPC)) && !defined(__powerpc64__) && \
     !defined(__ppc64__) && !defined(__PPC64__) && !defined(_ARCH_PPC64)) || \
    (defined(__riscv) && !defined(__riscv_zkt)) || \
    defined(WC_16BIT_CPU) || defined(__AVR__) || defined(__MSP430__)
    #define WC_GCM_MUL_VAR_TIME
#endif

/* WC_GCM_IM_32_ONLY_CPU: M-profile Arm without the DSP extension (e.g.
 * Cortex-M0/M0+/M3/M23), whose UMULL is not constant time on all cores but
 * MUL is: GCM_INT_MUL uses only 32x32->32 multiplies there. GCC, Clang and
 * IAR give the ACLE macros, armcc the __TARGET_ARCH_* ones. */
#if defined(__ARM_ARCH_6M__) || defined(__ARM_ARCH_7M__) || \
    defined(__ARM_ARCH_8M_BASE__) || \
    (defined(__ARM_ARCH_PROFILE) && (__ARM_ARCH_PROFILE == 'M') && \
     !defined(__ARM_FEATURE_DSP)) || \
    defined(__TARGET_ARCH_6_M) || defined(__TARGET_ARCH_6S_M) || \
    defined(__TARGET_ARCH_7_M)
    #define WC_GCM_IM_32_ONLY_CPU
#endif

/* Default GHASH implementation when none is chosen: the table-free
 * GCM_INT_MUL when cache resistant, otherwise the faster 4-bit table. The
 * PPC and RISC-V assembly GHASH is built on the 4-bit table.
 * GCM_INT_MUL is only as constant time as the CPU multiply, so it is not the
 * default where WC_GCM_MUL_VAR_TIME is set: the masked GCM_SMALL, which uses
 * no multiplies or tables, is. Choosing GCM_INT_MUL explicitly asserts the
 * CPU's multiply is constant time.
 * configure and CMake record the choice in options.h, as the Gcm layout
 * depends on it and the CPU macros depend on compiler flags like -march. */
#if defined(HAVE_AESGCM) && !defined(GCM_SMALL) && !defined(GCM_TABLE) && \
    !defined(GCM_TABLE_4BIT) && !defined(GCM_WORD32) && \
    !defined(GCM_WORD64) && !defined(GCM_INT_MUL)
    #if !defined(WC_AES_GCM_GMULT_CACHE_RESIST) || \
        defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM) || \
        defined(WOLFSSL_RISCV_ASM)
        #define GCM_TABLE_4BIT
    #elif defined(WC_GCM_MUL_VAR_TIME)
        #define GCM_SMALL
    #else
        #define GCM_INT_MUL
    #endif
#endif

/* One generated GCM IV per key (SP 800-38D 8.2, 8.3) -- module policy, so
 * FIPS builds only: outside FIPS, regenerating an IV under one key is random
 * IV mode (SP 800-38D 8.2.2) and stays allowed. Only the v7.0.0+ modules
 * implement the lock: the frozen v5/v6 aes.[ch] predate it. Ports with
 * their own wc_AesGcmSetKey() never release the lock, so software GCM
 * only. */
#if defined(HAVE_AESGCM) && !defined(NO_AES) && !defined(WC_NO_RNG) && \
    !defined(WOLFSSL_AFALG) && !defined(WOLFSSL_KCAPI_AES) && \
    !defined(WOLFSSL_DEVCRYPTO_AES) && !defined(WOLFSSL_TI_CRYPT) && \
    defined(HAVE_FIPS) && FIPS_VERSION3_GE(7,0,0) && \
    !defined(HAVE_SELFTEST) && !defined(WC_AESGCM_IV_LOCK)
    #define WC_AESGCM_IV_LOCK
#endif

#ifdef __cplusplus
    }   /* extern "C" */
#endif

#endif
