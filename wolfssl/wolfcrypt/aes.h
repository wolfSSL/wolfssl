/* aes.h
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
    \file wolfssl/wolfcrypt/aes.h
*/
/*

DESCRIPTION
This library provides the interfaces to the Advanced Encryption Standard (AES)
for encrypting and decrypting data. AES is the standard known for a symmetric
block cipher mechanism that uses n-bit binary string parameter key with 128-bits,
192-bits, and 256-bits of key sizes.

*/
#ifndef WOLF_CRYPT_AES_H
#define WOLF_CRYPT_AES_H

#include <wolfssl/wolfcrypt/types.h>

/* One tag length per key is a shall in SP 800-38D 5.2.1.2, so a FIPS 140-3
 * v7 or later module is not allowed to build it out. */
#if defined(WOLFSSL_NO_AES_TAG_ASSOCIATION) && defined(HAVE_FIPS) && \
    FIPS_VERSION3_GE(7,0,0)
    #error "WOLFSSL_NO_AES_TAG_ASSOCIATION is not allowed in FIPS v7 or later"
#endif

/* WOLFSSL_ARM32_AES_HW_FLAGS - whether the Aes object carries the run-time
 * implementation-selection flags on 32-bit Arm.
 *
 * On 32-bit Arm both the base (table) AES and the Armv8 crypto-extension AES
 * are compiled into one object by default, and the implementation is chosen at
 * run time through aes->use_aes_hw_crypto - mirroring the AArch64 path.  The
 * base fallback can be dropped with WOLFSSL_ARMASM_NO_BASE_IMPL (crypto always
 * present), and WOLFSSL_ARMASM_NO_HW_CRYPTO keeps only the base, both of which
 * revert to direct calls with no run-time check.  Thumb-2 has base assembly
 * only - no crypto-extension AES - so it never dispatches either.
 *
 * aes.c performs the dispatch under WOLFSSL_ARM32_AES_DISPATCH, deliberately
 * the same test as here with HAVE_CPUID_ARM32 added: a build with no run-time
 * detection to dispatch on falls back to the compile-time choice.  The flags
 * are not conditional on it because HAVE_CPUID_ARM32 depends on __ARM_ARCH,
 * which comes from -march rather than from options.h, and the layout of a
 * public structure must not vary with a compiler flag the application is not
 * obliged to match.  A build with the flags but no run-time detection simply
 * never reads them. */
#if defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
    !defined(WOLFSSL_ARMASM_THUMB2) && \
    !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) && \
    !defined(WOLFSSL_ARMASM_NO_BASE_IMPL)
    #define WOLFSSL_ARM32_AES_HW_FLAGS
#endif

/* Arm T-table asm (Thumb-2 / NO_HW_CRYPTO, not AArch64) cannot honor
 * WOLFSSL_AES_TOUCH_LINES, so route AES through the C table core instead. */
#if !defined(NO_AES) && defined(WOLFSSL_AES_TOUCH_LINES) && \
    defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
    (defined(WOLFSSL_ARMASM_THUMB2) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO))
    #define WC_AES_TOUCH_LINES_C_CORE
#endif

/* RISC-V C core defaults touch-lines on; WC_AES_BLOCK_CT also needs
 * WC_CACHE_LINE_SZ, as the core's memory read width is unknown. */
#if !defined(NO_AES) && defined(__riscv) && !defined(WOLFSSL_RISCV_ASM) && \
    !defined(WC_NO_CACHE_RESISTANT) && !defined(WOLFSSL_AES_NO_TOUCH_LINES) && \
    !defined(WOLFSSL_AES_TOUCH_LINES) && !defined(WC_AES_BITSLICED)
    #define WOLFSSL_AES_TOUCH_LINES
#endif

/* Set when the AES rounds (WC_AES_BLOCK_CT) or GHASH (WC_AES_GHASH_CT) are
 * constant time in this build; doc/ALGORITHM_DEFINES.md lists the limits. */
#if defined(WC_AES_BLOCK_CT) || defined(WC_AES_GHASH_CT)
    #error "WC_AES_BLOCK_CT and WC_AES_GHASH_CT are derived; do not define them"
#endif

#ifndef NO_AES
/* AES or GCM run by a device, kernel or GPU whose timing wolfSSL cannot vouch
 * for. WC_ASYNC_ENABLE_AES is not defined yet here, so its inputs are used. */
#undef WC_AES_CT_UNKNOWN
#if (defined(WOLFSSL_ASYNC_CRYPT) && !defined(WC_ASYNC_NO_CRYPT) && \
     !defined(WC_ASYNC_NO_AES)) || defined(WOLF_CRYPTO_CB_ONLY_AES) || \
    defined(WOLF_CRYPTO_CB_FIND) || \
    defined(HAVE_COLDFIRE_SEC) || defined(FREESCALE_LTC) || \
    defined(FREESCALE_MMCAU) || defined(WOLFSSL_PIC32MZ_CRYPT) || \
    (defined(WOLFSSL_ESP32_CRYPT) && !defined(NO_WOLFSSL_ESP32_CRYPT_AES)) || \
    defined(STM32_CRYPTO) || \
    (defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_AES)) || \
    defined(WOLFSSL_QNX_CAAM) || defined(WOLFSSL_SECO_CAAM) || \
    defined(WOLFSSL_IMXRT_DCP) || defined(WOLFSSL_NXP_HASHCRYPT_AES) || \
    (defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_CRYPT)) || \
    (defined(WOLFSSL_MICROCHIP_TA100) && defined(WOLFSSL_MICROCHIP_AESGCM)) || \
    defined(WOLFSSL_MAXQ10XX_CRYPTO) || defined(WOLFSSL_MAX3266X) || \
    defined(WOLFSSL_MAX3266X_OLD) || defined(WOLFSSL_TI_AM64X_R5) || \
    defined(WOLFSSL_TI_CRYPT) || (defined(WOLFSSL_SCE) && \
    !defined(WOLFSSL_SCE_NO_AES)) || \
    defined(WOLFSSL_RENESAS_FSPSM_CRYPTONLY) || \
    defined(WOLFSSL_RENESAS_FSPSM_TLS) || \
    defined(WOLFSSL_RENESAS_SCEPROTECT) || defined(WOLFSSL_RENESAS_RSIP) || \
    defined(WOLFSSL_RENESAS_TSIP_TLS) || \
    defined(WOLFSSL_RENESAS_TSIP_CRYPTONLY) || defined(HAVE_INTEL_QA_SYNC) || \
    defined(HAVE_CAVIUM_OCTEON_SYNC) || \
    (defined(HAVE_ARIA) && defined(WOLF_CRYPTO_CB)) || \
    defined(WOLFSSL_SILABS_SE_ACCEL) || defined(WOLFSSL_PSOC6_CRYPTO) || \
    defined(WOLFSSL_XILINX_CRYPT) || defined(WOLFSSL_AFALG) || \
    defined(WOLFSSL_AFALG_XILINX_AES) || defined(WOLFSSL_DEVCRYPTO_AES) || \
    defined(WOLFSSL_DEVCRYPTO_CBC) || defined(WOLFSSL_KCAPI_AES) || \
    (defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_AES)) || \
    defined(HAVE_CUDA)
    #define WC_AES_CT_UNKNOWN
#endif

/* Touch-lines counts where the tables can be aligned to a stride set by the
 * user or no wider than the core's cache line and read width */
#undef WC_AES_TOUCH_LINES_STRIDE_OK
#if !defined(WC_NO_XALIGNED) && (defined(WC_CACHE_LINE_SZ) || \
    defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__) || \
    defined(_M_ARM64) || (defined(__arm__) && \
    defined(__ARM_ARCH_PROFILE) && __ARM_ARCH_PROFILE == 'A'))
    #define WC_AES_TOUCH_LINES_STRIDE_OK
#endif

#if defined(WC_AES_CT_UNKNOWN)
#elif defined(WOLFSSL_AESNI)
    /* Falls back to the software core on a CPU without AES-NI. */
    #if defined(WC_AES_BITSLICED) || (defined(WOLFSSL_AES_TOUCH_LINES) && \
        defined(WC_AES_TOUCH_LINES_STRIDE_OK))
        #define WC_AES_BLOCK_CT
    #endif
#elif defined(WOLFSSL_ARMASM) && !defined(WC_AES_TOUCH_LINES_C_CORE)
    #if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON) && \
        defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP)
        #define WC_AES_BLOCK_CT
    #elif !defined(__aarch64__) && !defined(WOLFSSL_ARMASM_THUMB2) && \
          !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) && \
          defined(WOLFSSL_ARMASM_NO_BASE_IMPL)
        #define WC_AES_BLOCK_CT
    #endif
#elif defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM)
#elif defined(WOLFSSL_RISCV_ASM)
    /* Vector crypto replaces scalar and needs Zvkt; scalar needs Zkt. */
    #if (defined(WOLFSSL_RISCV_VECTOR_CRYPTO_ASM) && defined(__riscv_zvkt)) || \
        (!defined(WOLFSSL_RISCV_VECTOR_CRYPTO_ASM) && \
         defined(WOLFSSL_RISCV_SCALAR_CRYPTO_ASM) && defined(__riscv_zkt))
        #define WC_AES_BLOCK_CT
    #endif
#elif defined(WC_AES_BITSLICED) || (defined(WOLFSSL_AES_TOUCH_LINES) && \
      defined(WC_AES_TOUCH_LINES_STRIDE_OK))
    #define WC_AES_BLOCK_CT
#endif

#endif /* !NO_AES */

#if !defined(NO_AES) || defined(WOLFSSL_SM4)

#ifdef GCM_INT_MUL
/* GCM_INT_MUL multiply variant (see aes.c): GCM_IM_64 (64x64 multiplies),
 * GCM_IM_32W (32x32->64 multiplies) or GCM_IM_32 (32x32->32 multiplies only).
 * It sizes Gcm and depends on CPU macros, so configure and CMake record it in
 * options.h; one given there, or by the user, is used as is.
 * Cortex-A55 and Cortex-A53 (WOLFSSL_CORTEX_A55/WOLFSSL_CORTEX_A53, set by
 * configure from -mcpu/-mtune) use GCM_IM_32W: their 64-bit multiplies take
 * longer when both operands have bits set in the top 32 bits, while 32-bit
 * and 32x32->64 (UMULL/UMADDL) multiplies are fixed latency (Cortex-A55
 * Software Optimization Guide, 3.4 and 4.5; the A53 is treated the same). */
#if (defined(GCM_IM_64) + defined(GCM_IM_32W) + defined(GCM_IM_32)) > 1
    #error "Define at most one of GCM_IM_64, GCM_IM_32W and GCM_IM_32"
#elif defined(GCM_IM_64) || defined(GCM_IM_32W) || defined(GCM_IM_32)
    #if !defined(GCM_IM_32) && !defined(WORD64_AVAILABLE)
        #error "GCM_IM_64 and GCM_IM_32W need a 64-bit type (WORD64_AVAILABLE)"
    #endif
    #if defined(GCM_INT_MUL_32_ONLY) && !defined(GCM_IM_32)
        #error "GCM_INT_MUL_32_ONLY needs GCM_IM_32"
    #endif
#elif defined(GCM_INT_MUL_32_ONLY)
    #define GCM_IM_32
#elif defined(WC_64BIT_CPU) && defined(WORD64_AVAILABLE) && \
      !defined(WOLFSSL_CORTEX_A55) && !defined(WOLFSSL_CORTEX_A53)
    #define GCM_IM_64
#elif defined(WORD64_AVAILABLE) && !defined(WC_16BIT_CPU) && \
      !defined(WC_GCM_IM_32_ONLY_CPU)
    #define GCM_IM_32W
#else
    #define GCM_IM_32
#endif

/* H prepared for the GCM_INT_MUL GHASH multiply by GenerateM0(): 64-bit
 * CPUs use words and bit-reversed words, 32-bit CPUs Karatsuba operands (and,
 * for GCM_IM_32, those of the bit-reversed words). Sized for the variant:
 * keeps sizeof(Aes) small for fixed-size wrappers like mcapi. */
typedef union GcmIntMulKey {
#if defined(GCM_IM_64)
    word64 w64[4];
#elif defined(GCM_IM_32W)
    word32 w32[9];
#else
    word32 w32[18];
#endif
} GcmIntMulKey;
#endif

/* After the GCM_IM_* choice, which the GCM_INT_MUL test reads. */
#ifdef HAVE_AESGCM
#if defined(WC_AES_CT_UNKNOWN)
#elif defined(WOLFSSL_RISCV_ASM)
    #if defined(WC_AES_BLOCK_CT)
        #define WC_AES_GHASH_CT
    #endif
#elif defined(WOLFSSL_ARMASM)
    /* PMULL or NEON on H; GCM_SMALL single blocks use the C GMULT. */
    #if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON)
        #define WC_AES_GHASH_CT
    #endif
#elif defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM)
#elif defined(GCM_INT_MUL)
    /* Only CPU families whose multiply timing is known. Any AArch64 or ARM64EC
     * build may run on a Cortex-A55 or A53. */
    #if (defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || \
         defined(_M_IX86) || defined(__aarch64__) || defined(_M_ARM64) || \
         defined(__arm__) || defined(__ARM_ARCH) || \
         defined(__powerpc64__) || defined(_ARCH_PPC64) || \
         defined(__riscv) || defined(__MICROBLAZE__) || defined(__arc__)) && \
        !defined(WC_GCM_MUL_VAR_TIME) && !(defined(GCM_IM_64) && \
        (!defined(WC_64BIT_CPU) || defined(__aarch64__) || \
         defined(_M_ARM64) || defined(_M_ARM64EC))) && \
        !(defined(WC_GCM_IM_32_ONLY_CPU) && !defined(GCM_IM_32))
        #define WC_AES_GHASH_CT
    #endif
#elif defined(GCM_SMALL) || (!defined(GCM_TABLE) && \
      !defined(GCM_TABLE_4BIT) && (defined(GCM_WORD32) || \
       !defined(WORD64_AVAILABLE) || !defined(AES_GCM_GMULT_NCT)))
    #define WC_AES_GHASH_CT
#endif
#endif /* HAVE_AESGCM */
#undef WC_AES_CT_UNKNOWN

typedef struct Gcm {
    ALIGN16 byte H[16];
#ifdef GCM_TABLE
    /* key-based fast multiplication table. */
    ALIGN16 byte M0[256][16];
#elif defined(GCM_TABLE_4BIT)
    #if defined(WC_16BIT_CPU)
        ALIGN16 byte M0[16][16];
    #else
        ALIGN16 byte M0[32][16];
    #endif
#elif defined(GCM_INT_MUL)
    /* The C GHASH reads only this, not H: x86 AES-NI streaming asm stores H
     * in its own format. */
    ALIGN16 GcmIntMulKey M0;
#endif /* GCM_TABLE */
} Gcm;

#if FIPS_VERSION3_GE(6,0,0)
    extern const unsigned int wolfCrypt_FIPS_aes_ro_sanity[2];
    WOLFSSL_LOCAL int wolfCrypt_FIPS_AES_sanity(void);
#endif

WOLFSSL_LOCAL void GenerateM0(Gcm* gcm);
WOLFSSL_LOCAL void WC_ARG_NOT_NULL(1) GHASH(Gcm* gcm, const byte* a,
                                            word32 aSz, const byte* c,
                                            word32 cSz, byte* s, word32 sSz);
#endif

#ifndef NO_AES

#if defined(HAVE_FIPS) && \
    defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2)
    #include <wolfssl/wolfcrypt/fips.h>
#endif /* HAVE_FIPS_VERSION >= 2 */

#ifndef WC_NO_RNG
    #include <wolfssl/wolfcrypt/random.h>
#endif
#ifdef STM32_CRYPTO
    #include <wolfssl/wolfcrypt/port/st/stm32.h>
#endif

#ifdef WOLFSSL_IMXRT_DCP
    #include "fsl_dcp.h"
#endif

#ifdef WOLFSSL_XILINX_CRYPT
#ifdef WOLFSSL_XILINX_CRYPT_VERSAL
#include <wolfssl/wolfcrypt/port/xilinx/xil-versal-glue.h>
#include <xsecure_aesclient.h>
#if !defined(WOLFSSL_XILINX_AES_KEY_SRC)
    #define WOLFSSL_XILINX_AES_KEY_SRC XSECURE_AES_USER_KEY_0
#endif
#else /* versal */
#include <xsecure_aes.h>
#if !defined(WOLFSSL_XILINX_AES_KEY_SRC)
    #define WOLFSSL_XILINX_AES_KEY_SRC XSECURE_CSU_AES_KEY_SRC_KUP
#endif
#endif /* !versal */
#endif /* WOLFSSL_XILINX_CRYPT */

#if defined(WOLFSSL_XILINX_CRYPT) || defined(WOLFSSL_AFALG_XILINX_AES)
#if !defined(WOLFSSL_XILINX_AES_KEY_SRC)
#define WOLFSSL_XILINX_AES_KEY_SRC 0
#endif /* !defined(WOLFSSL_XILINX_AES_KEY_SRC) */
#endif /* all Xilinx crypto */

#ifdef WOLFSSL_SE050
    #include <wolfssl/wolfcrypt/port/nxp/se050_port.h>
#endif

#if defined(WOLFSSL_AFALG) || defined(WOLFSSL_AFALG_XILINX_AES)
/* included for struct msghdr */
#include <wolfssl/wolfcrypt/port/af_alg/wc_afalg.h>
#endif

#if defined(WOLFSSL_KCAPI_AES)
#include <wolfssl/wolfcrypt/port/kcapi/wc_kcapi.h>
#endif

#if defined(WOLFSSL_DEVCRYPTO_AES) || defined(WOLFSSL_DEVCRYPTO_CBC)
#include <wolfssl/wolfcrypt/port/devcrypto/wc_devcrypto.h>
#endif

#ifdef WOLFSSL_SILABS_SE_TYPES
    #include <wolfssl/wolfcrypt/port/silabs/silabs_aes.h>
#endif


#if defined(HAVE_AESGCM) && !defined(WC_NO_RNG)
    #include <wolfssl/wolfcrypt/random.h>
#endif

#if defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_AES)
#include <psa/crypto.h>
#endif

#if (defined(WOLFSSL_RENESAS_TSIP_TLS) && \
    defined(WOLFSSL_RENESAS_TSIP_TLS_AES_CRYPT)) ||\
    defined(WOLFSSL_RENESAS_TSIP_CRYPTONLY)
    #include <wolfssl/wolfcrypt/port/Renesas/renesas_tsip_types.h>
#endif

#if defined(WOLFSSL_RENESAS_FSPSM)
    #include <wolfssl/wolfcrypt/port/Renesas/renesas_fspsm_internal.h>
#endif

#ifdef WOLFSSL_MAXQ10XX_CRYPTO
    #include <wolfssl/wolfcrypt/port/maxim/maxq10xx.h>
#endif

#if defined(WOLFSSL_PSOC6_CRYPTO)
    #include "cy_crypto_common.h"
#endif /* WOLFSSL_PSOC6_CRYPTO */

/* Backends that replace one or more AES mode entry points, either with a
 * hardware arm in aes.c or with a port file. Those entry points do not carry
 * the key-set guard, so the check is not applied on these builds. */
#if defined(STM32_CRYPTO) || \
    defined(HAVE_COLDFIRE_SEC) || \
    defined(FREESCALE_LTC) || \
    defined(FREESCALE_MMCAU) || \
    (defined(MAX3266X_AES) && !defined(MAX3266X_CB)) || \
    (defined(WOLFSSL_SCE) && !defined(WOLFSSL_SCE_NO_AES)) || \
    defined(WOLFSSL_SILABS_SE_ACCEL) || \
    defined(WOLFSSL_TI_CRYPT) || \
    (defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_AES) && \
     !defined(WOLFSSL_QNX_CAAM)) || \
    defined(WOLFSSL_KCAPI_AES) || \
    defined(WOLFSSL_DEVCRYPTO_AES) || defined(WOLFSSL_DEVCRYPTO_CBC) || \
    defined(WOLFSSL_NXP_HASHCRYPT_AES) || \
    (defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_AES)) || \
    defined(WOLFSSL_XILINX_CRYPT) || \
    defined(WOLF_CRYPTO_CB_ONLY_AES)
    #define WC_AES_KEY_SET_CHECK_UNSUPPORTED
#endif

/* Make the AES mode APIs return MISSING_KEY when called before a key is
 * installed, instead of running with the all-zero key schedule left by
 * wc_AesInit. Define WOLFSSL_AES_REQUIRE_KEY_SET to force the check on, or
 * WOLFSSL_NO_AES_KEY_SET_CHECK to force it off. */
#if !defined(WOLFSSL_AES_REQUIRE_KEY_SET) && \
    !defined(WOLFSSL_NO_AES_KEY_SET_CHECK) && \
    !defined(WC_AES_KEY_SET_CHECK_UNSUPPORTED)
    #define WOLFSSL_AES_REQUIRE_KEY_SET
#endif

#ifdef WOLFSSL_AES_REQUIRE_KEY_SET
    #define WC_AES_KEY_IS_SET(aes)  ((aes)->keyInstalled != 0)
#else
    #define WC_AES_KEY_IS_SET(aes)  1
#endif

/* Set when wc_AesEncryptDirect/DecryptDirect try the crypto callback first. */
#if defined(WOLFSSL_AES_DIRECT) && defined(WOLF_CRYPTO_CB) && \
    !defined(WOLF_CRYPTO_CB_ONLY_AES) && \
    !(defined(MAX3266X_CB) && defined(HAVE_AES_ECB)) && \
    !(defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_AES) && \
      !defined(WOLFSSL_QNX_CAAM)) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_DEVCRYPTO_AES) && !defined(WOLFSSL_TI_CRYPT) && \
    (!defined(HAVE_FIPS) || !defined(HAVE_FIPS_VERSION) || \
        (HAVE_FIPS_VERSION > 6)) && !defined(HAVE_SELFTEST)
    #define WC_AES_DIRECT_CRYPTO_CB
#endif

#ifdef __cplusplus
    extern "C" {
#endif

#ifndef WOLFSSL_AES_KEY_SIZE_ENUM
#define WOLFSSL_AES_KEY_SIZE_ENUM
/* these are required for FIPS and non-FIPS */
enum {
    AES_128_KEY_SIZE    = 16,  /* for 128 bit             */
    AES_192_KEY_SIZE    = 24,  /* for 192 bit             */
    AES_256_KEY_SIZE    = 32,  /* for 256 bit             */

    AES_IV_SIZE         = 16  /* always block size       */
};
#endif

/* avoid redefinition of structs */
#if !defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2))

#ifdef WOLFSSL_ASYNC_CRYPT
    #include <wolfssl/wolfcrypt/async.h>
#endif

/* Undefine the settings.h compat macro so it doesn't collide with the enum
 * member below (settings.h may pre-define WC_AES_BLOCK_SIZE for old FIPS). */
#ifdef WC_AES_BLOCK_SIZE
    #undef WC_AES_BLOCK_SIZE
#endif

enum {
    AES_ENC_TYPE   = WC_CIPHER_AES,   /* cipher unique type */
    AES_ENCRYPTION = 0,
    AES_DECRYPTION = 1,
#ifdef WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS
    AES_ENCRYPTION_AND_DECRYPTION = 2,
#endif

    WC_AES_BLOCK_SIZE      = 16,
#ifdef OPENSSL_COEXIST
    /* allow OPENSSL_COEXIST applications to detect absence of AES_BLOCK_SIZE
     * and presence of WC_AES_BLOCK_SIZE.
     *
     * if WC_NO_COMPAT_AES_BLOCK_SIZE is defined, WC_AES_BLOCK_SIZE is
     * available, otherwise AES_BLOCK_SIZE is available.
     */
    #define WC_NO_COMPAT_AES_BLOCK_SIZE
#else
    #define AES_BLOCK_SIZE WC_AES_BLOCK_SIZE
#endif

    KEYWRAP_BLOCK_SIZE  = 8,

    GCM_NONCE_MAX_SZ = 16, /* wolfCrypt's maximum nonce size allowed. */
    GCM_NONCE_MID_SZ = 12, /* The default nonce size for AES-GCM. */
    GCM_NONCE_MIN_SZ = 8,  /* wolfCrypt's minimum nonce size allowed. */
    CCM_NONCE_MIN_SZ = 7,
    CCM_NONCE_MAX_SZ = 13,
    CTR_SZ   = 4,
    AES_IV_FIXED_SZ = 4,
#ifdef WOLFSSL_AES_CFB
    AES_CFB_MODE = 1,
#endif
#ifdef WOLFSSL_AES_OFB
    AES_OFB_MODE = 2,
#endif
#ifdef WOLFSSL_AES_XTS
    AES_XTS_MODE = 3,
#endif

#ifdef WOLF_PRIVATE_KEY_ID
    AES_MAX_ID_LEN      = 32,
    AES_MAX_LABEL_LEN   = 32,
#endif

    WOLF_ENUM_DUMMY_LAST_ELEMENT(AES)
};

#ifdef WC_AES_BITSLICED
    #ifdef WC_AES_BS_WORD_SIZE
        #define BS_WORD_SIZE        WC_AES_BS_WORD_SIZE
    #elif defined(NO_64BIT)
        #define BS_WORD_SIZE        32
    #else
        #define BS_WORD_SIZE        64
    #endif

    /* Number of bits to a block. */
    #define AES_BLOCK_BITS      (WC_AES_BLOCK_SIZE * 8)
    /* Number of bytes of input that can be processed in one call. */
    #define BS_BLOCK_SIZE       (WC_AES_BLOCK_SIZE * BS_WORD_SIZE)
    /* Number of words in a block.  */
    #define BS_BLOCK_WORDS      (AES_BLOCK_BITS / BS_WORD_SIZE)

    #if BS_WORD_SIZE == 64
        typedef word64          bs_word;
        #define BS_WORD_SHIFT   6
        #define bs_bswap(x)     ByteReverseWord64(x)
    #elif BS_WORD_SIZE == 32
        typedef word32          bs_word;
        #define BS_WORD_SHIFT   5
        #define bs_bswap(x)     ByteReverseWord32(x)
    #elif BS_WORD_SIZE == 16
        typedef word16          bs_word;
        #define BS_WORD_SHIFT   4
        #define bs_bswap(x)     ByteReverseWord16(x)
    #elif BS_WORD_SIZE == 8
        typedef word8           bs_word;
        #define BS_WORD_SHIFT   3
        #define bs_bswap(x)     (x)
    #else
        #error "Word size not supported"
    #endif
#endif

struct Aes {
    ALIGN16 word32 key[60];
#ifdef WC_AES_BITSLICED
    /* Extra key schedule space required for bit-slicing technique. */
    ALIGN16 bs_word bs_key[15 * WC_AES_BLOCK_SIZE * BS_WORD_SIZE];
#endif
    word32  rounds;
#ifdef WC_C_DYNAMIC_FALLBACK
    word32 key_C_fallback[60];
#endif
    int     keylen;

    ALIGN16 word32 reg[WC_AES_BLOCK_SIZE / sizeof(word32)];      /* for CBC mode */
    ALIGN16 word32 tmp[WC_AES_BLOCK_SIZE / sizeof(word32)];      /* same         */

#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM)
    word32 invokeCtr[2];
    word32 nonceSz;
#endif
#ifdef HAVE_AESGCM
    Gcm gcm;
#ifdef WOLFSSL_SE050
    word32 keyId;
    byte   keyIdSet;
    byte   useSWCrypt; /* Use SW crypt instead of SE050, before SCP03 auth */
#endif
#ifdef WOLFSSL_MICROCHIP_TA100
    word16 key_id; /* use word16 instead of uint16_t for mplabx */
#endif
#ifdef HAVE_CAVIUM_OCTEON_SYNC
    word32 y0;
#endif
#endif /* HAVE_AESGCM */
#ifdef WOLFSSL_CAAM
    int blackKey; /* black key / hsm key id */
#endif
#ifdef WOLFSSL_AESNI
    byte use_aesni;
    #if defined(WOLFSSL_KERNEL_MODE) || defined(WC_WANT_FLAG_DONT_USE_VECTOR_OPS)
        /* Note, we can't support WC_FLAG_DONT_USE_VECTOR_OPS by default because
         * we need to support legacy applications that call wc_AesSetKey() on
         * uninited struct Aes.  For details see the software implementation of
         * wc_AesSetKeyLocal() (aes.c).
         */
        #define WC_FLAG_DONT_USE_VECTOR_OPS 2
    #endif
#endif /* WOLFSSL_AESNI */
/* Run-time implementation-selection flags.  Present when a hardware-crypto and
 * a fallback implementation are both compiled in and chosen at run time: always
 * on AArch64, and on 32-bit Arm when WOLFSSL_ARM32_AES_HW_FLAGS says so. */
#if (defined(WOLFSSL_ARMASM) && !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) && \
     defined(__aarch64__)) || defined(WOLFSSL_ARM32_AES_HW_FLAGS)
    byte use_aes_hw_crypto;
#ifdef HAVE_AESGCM
    byte use_pmull_hw_crypto;
#ifdef __aarch64__
    byte use_sha3_hw_crypto;
#endif
#endif
#endif /* (WOLFSSL_ARMASM && !WOLFSSL_ARMASM_NO_HW_CRYPTO && __aarch64__) ||
        * WOLFSSL_ARM32_AES_HW_FLAGS */
#if defined(WOLF_CRYPTO_CB)
    int    devId;
    void*  devCtx;  /* Opaque handle for CryptoCB device */
#endif
#ifdef WOLF_PRIVATE_KEY_ID
    byte id[AES_MAX_ID_LEN];
    int  idLen;
    char label[AES_MAX_LABEL_LEN];
    int  labelLen;
#endif
#ifdef WOLFSSL_ASYNC_CRYPT
    WC_ASYNC_DEV asyncDev;
#endif /* WOLFSSL_ASYNC_CRYPT */
#if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB) || \
    defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_XTS) || \
    defined(WOLFSSL_AES_CTS)
    word32  left;            /* unused bytes left from last call */
#endif
#ifdef WOLFSSL_XILINX_CRYPT
#ifdef WOLFSSL_XILINX_CRYPT_VERSAL
    wc_Xsecure          xSec;
    XSecure_AesKeySize  xKeySize;
    int                 aadStyle;
    byte                keyInit[WOLFSSL_XSECURE_AES_KEY_SIZE] ALIGN64;
#else
    XSecure_Aes xilAes;
    XCsuDma     dma;
    word32      keyInit[8];
#endif
    word32      kup;
#endif
#if defined(WOLFSSL_AFALG) || defined(WOLFSSL_AFALG_XILINX_AES)
    int alFd; /* server socket to bind to */
    int rdFd; /* socket to read from */
    struct msghdr msg;
    int dir;  /* flag for encrypt or decrypt */
#ifdef WOLFSSL_AFALG_XILINX_AES
    word32 msgBuf[CMSG_SPACE(4) + CMSG_SPACE(sizeof(struct af_alg_iv) +
                  GCM_NONCE_MID_SZ)];
#endif
#endif
#if defined(WOLFSSL_KCAPI_AES)
    struct kcapi_handle* handle;
    int                  init;
#endif
#if defined(WOLF_CRYPTO_CB) || (defined(WOLFSSL_DEVCRYPTO) && \
    (defined(WOLFSSL_DEVCRYPTO_AES) || defined(WOLFSSL_DEVCRYPTO_CBC))) || \
    (defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_AES)) || \
    defined(WOLFSSL_KCAPI_AES) || defined(WOLFSSL_NXP_HASHCRYPT_AES)
    word32 devKey[AES_MAX_KEY_SIZE/WOLFSSL_BIT_SIZE/sizeof(word32)]; /* raw key */
#ifdef HAVE_CAVIUM_OCTEON_SYNC
    int    keySet;
#endif
#endif
#if defined(WOLFSSL_DEVCRYPTO) && \
    (defined(WOLFSSL_DEVCRYPTO_AES) || defined(WOLFSSL_DEVCRYPTO_CBC))
    WC_CRYPTODEV ctx;
#endif
#if (defined(WOLFSSL_RENESAS_TSIP_TLS) && \
    defined(WOLFSSL_RENESAS_TSIP_TLS_AES_CRYPT)) ||\
    defined(WOLFSSL_RENESAS_TSIP_CRYPTONLY)
    TSIP_AES_CTX ctx;
#endif
#if defined(WOLFSSL_RENESAS_FSPSM)
    FSPSM_AES_CTX ctx;
#endif
#if defined(WOLFSSL_IMXRT_DCP)
    dcp_handle_t handle;
#endif
#if defined(WOLFSSL_SILABS_SE_TYPES)
    silabs_aes_t ctx;
#endif
#ifdef WOLFSSL_MAXQ10XX_CRYPTO
    maxq_aes_t maxq_ctx;
#endif
#if defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_AES)
    psa_key_id_t key_id;
    psa_cipher_operation_t psa_ctx;
    int ctx_initialized;
    int key_need_importing;
#endif
    void*  heap; /* memory hint to use */
#ifdef WOLFSSL_AESGCM_STREAM
#if !defined(WOLFSSL_SMALL_STACK) || defined(WOLFSSL_AESNI)
    ALIGN16 byte streamData[5 * WC_AES_BLOCK_SIZE];
#else
    byte*        streamData;
    word32       streamData_sz;
#endif
    word32       aSz;
    word32       cSz;
    byte         over;
    byte         aOver;
    byte         cOver;
    WC_BITFIELD  gcmKeySet:1;
    WC_BITFIELD  nonceSet:1;
    WC_BITFIELD  ctrSet:1;
#endif
#ifdef WC_DEBUG_CIPHER_LIFECYCLE
    void *CipherLifecycleTag; /* used for dummy allocation and initialization,
                               * trackable by sanitizers.
                               */
#endif
#ifdef WOLFSSL_AES_CTS
    byte ctsBlock[WC_AES_BLOCK_SIZE * 2];
#endif
#if defined(WOLFSSL_PSOC6_CRYPTO)
    cy_stc_crypto_aes_state_t aes_state;
#ifdef HAVE_AESGCM
    cy_stc_crypto_aes_gcm_state_t aes_gcm_state;
#endif
#endif /* WOLFSSL_PSOC6_CRYPTO */

    /* Set to 1 once a key has been installed (wc_AesSetKey/SetKeyDirect/
     * GcmSetKey). A key a crypto callback claims counts only if the callback
     * also wrote a software key schedule.
     * Checked by the mode APIs so they fail instead of running with the
     * all-zero key schedule left by wc_AesInit. Distinct from the Cavium-only
     * keySet field. Appended at the end of the struct so existing member
     * offsets are unchanged. Always maintained, so the layout does not depend
     * on WOLFSSL_AES_REQUIRE_KEY_SET.
     *
     * Deliberately NOT set by wc_AesInit_Id()/wc_AesInit_Label(): those name a
     * key held by the device and leave the software key schedule empty. The
     * guard sits after every offload dispatch, so such a context still reaches
     * its crypto callback; it only fails if it falls through to a software
     * path, which is exactly the case that would otherwise encrypt with an
     * all-zero key. */
    WC_BITFIELD keyInstalled:1;

#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || defined(WOLFSSL_CMAC)
    /* tag length associated with the key, at the end so offsets do not move.
     * Always present, so the opt-out cannot change the struct size. */
    word32 tagLen;
#endif
};

#ifndef WC_AES_TYPE_DEFINED
    typedef struct Aes Aes;
    #define WC_AES_TYPE_DEFINED
#endif

#ifdef WOLFSSL_AES_XTS
    #if FIPS_VERSION3_GE(6,0,0)
        /* SP 800-38E section 4: a data unit (one tweak) is at most 2^20 AES
         * blocks, 16,777,216 bytes.  Per data unit, not per key. */
        #define FIPS_AES_XTS_MAX_BYTES_PER_TWEAK 16777216
        #if defined(WOLFSSL_AESXTS_STREAM) && \
            defined(WC_AESXTS_STREAM_NO_REQUEST_ACCOUNTING)
            /* Without the accounting the streaming limit is never enforced. */
            #error "SP 800-38E per-data-unit limit would go unenforced."
        #endif
    #endif
    struct XtsAes {
        Aes aes;
    #ifdef WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS
        Aes aes_decrypt;
    #endif
        Aes tweak;
    };

    #ifdef WOLFSSL_AESXTS_STREAM
        struct XtsAesStreamData {
            byte tweak_block[WC_AES_BLOCK_SIZE];
            word32 bytes_crypted_with_this_tweak;
        };
    #endif

    #ifndef WC_AESXTS_TYPE_DEFINED
        typedef struct XtsAes XtsAes;
        typedef struct XtsAesStreamData XtsAesStreamData;
        #define WC_AESXTS_TYPE_DEFINED
    #endif

#endif


#if (!defined(WC_AESFREE_IS_MANDATORY)) &&                              \
    (defined(WC_DEBUG_CIPHER_LIFECYCLE) ||                              \
     (defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_AES)) ||  \
     defined(WOLFSSL_AFALG) || defined(WOLFSSL_AFALG_XILINX_AES) ||     \
     defined(WOLFSSL_KCAPI_AES) ||                                      \
     (defined(WOLFSSL_DEVCRYPTO) &&                                     \
      (defined(WOLFSSL_DEVCRYPTO_AES) ||                                \
       defined(WOLFSSL_DEVCRYPTO_CBC))) ||                              \
     defined(WOLFSSL_IMXRT_DCP) ||                                      \
     (defined(WOLFSSL_AESGCM_STREAM) && defined(WOLFSSL_SMALL_STACK) && \
      !defined(WOLFSSL_AESNI)) ||                                       \
     (defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_CRYPT)) ||        \
     (defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_AES)) ||     \
     defined(WOLFSSL_MAXQ10XX_CRYPTO) ||                                \
     ((defined(WOLFSSL_RENESAS_FSPSM_TLS) ||                            \
       defined(WOLFSSL_RENESAS_FSPSM_CRYPTONLY)) &&                     \
      !defined(NO_WOLFSSL_RENESAS_FSPSM_AES)))
#define WC_AESFREE_IS_MANDATORY
#endif

#ifdef HAVE_AESGCM
struct Gmac {
    Aes aes;
};

#ifndef WC_AESGCM_TYPE_DEFINED
    typedef struct Gmac Gmac;
    #define WC_AESGCM_TYPE_DEFINED
#endif

#endif /* HAVE_AESGCM */
#endif /* HAVE_FIPS */


/* Authenticate cipher function prototypes */
typedef int (*wc_AesAuthEncryptFunc)(Aes* aes, byte* out,
                                   const byte* in, word32 sz,
                                   const byte* iv, word32 ivSz,
                                   byte* authTag, word32 authTagSz,
                                   const byte* authIn, word32 authInSz);
typedef int (*wc_AesAuthDecryptFunc)(Aes* aes, byte* out,
                                   const byte* in, word32 sz,
                                   const byte* iv, word32 ivSz,
                                   const byte* authTag, word32 authTagSz,
                                   const byte* authIn, word32 authInSz);

#if (defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || \
     defined(WOLFSSL_CMAC)) && !defined(WOLFSSL_NO_AES_TAG_ASSOCIATION)
/* no tag length is associated with the key yet; only a new key returns
 * it to this state */
enum {
    WC_NO_TAG_ASSOCIATION = 0
};

WOLFSSL_API int  wc_AesSetTagLen(Aes* aes, word32 tagLen);
#endif

/* AES-CBC */
WOLFSSL_API int  wc_AesSetKey(Aes* aes, const byte* key, word32 len,
                              const byte* iv, int dir);
WOLFSSL_API int  wc_AesSetIV(Aes* aes, const byte* iv);

#ifdef HAVE_AES_CBC
WOLFSSL_API int  wc_AesCbcEncrypt(Aes* aes, byte* out,
                                  const byte* in, word32 sz);
WOLFSSL_API int  wc_AesCbcDecrypt(Aes* aes, byte* out,
                                  const byte* in, word32 sz);
#endif

#ifdef WOLFSSL_AES_CFB
WOLFSSL_API int wc_AesCfbEncrypt(Aes* aes, byte* out,
                                    const byte* in, word32 sz);
WOLFSSL_API int wc_AesCfb1Encrypt(Aes* aes, byte* out,
                                    const byte* in, word32 sz);
WOLFSSL_API int wc_AesCfb8Encrypt(Aes* aes, byte* out,
                                    const byte* in, word32 sz);
#ifdef HAVE_AES_DECRYPT
WOLFSSL_API int wc_AesCfbDecrypt(Aes* aes, byte* out,
                                    const byte* in, word32 sz);
WOLFSSL_API int wc_AesCfb1Decrypt(Aes* aes, byte* out,
                                    const byte* in, word32 sz);
WOLFSSL_API int wc_AesCfb8Decrypt(Aes* aes, byte* out,
                                    const byte* in, word32 sz);
#endif /* HAVE_AES_DECRYPT */
#endif /* WOLFSSL_AES_CFB */

#ifdef WOLFSSL_AES_OFB
WOLFSSL_API int wc_AesOfbEncrypt(Aes* aes, byte* out,
                                    const byte* in, word32 sz);
#ifdef HAVE_AES_DECRYPT
WOLFSSL_API int wc_AesOfbDecrypt(Aes* aes, byte* out,
                                    const byte* in, word32 sz);
#endif /* HAVE_AES_DECRYPT */
#endif /* WOLFSSL_AES_OFB */

#ifdef HAVE_AES_ECB
WOLFSSL_API int wc_AesEcbEncrypt(Aes* aes, byte* out,
                                  const byte* in, word32 sz);
WOLFSSL_API int wc_AesEcbDecrypt(Aes* aes, byte* out,
                                  const byte* in, word32 sz);
#endif

/* AES-CTR */
#ifdef WOLFSSL_AES_COUNTER
 WOLFSSL_API int wc_AesCtrEncrypt(Aes* aes, byte* out,
                                   const byte* in, word32 sz);
 WOLFSSL_API int wc_AesCtrSetKey(Aes* aes, const byte* key, word32 len,
                                        const byte* iv, int dir);

#endif
/* AES-DIRECT */
#if defined(WOLFSSL_AES_DIRECT)
#if defined(BUILDING_WOLFSSL)
 WOLFSSL_API WARN_UNUSED_RESULT int wc_AesEncryptDirect(Aes* aes, byte* out,
                                                        const byte* in);
 WOLFSSL_API WARN_UNUSED_RESULT int wc_AesDecryptDirect(Aes* aes, byte* out,
                                                        const byte* in);
 WOLFSSL_API WARN_UNUSED_RESULT int wc_AesSetKeyDirect(Aes* aes,
                                                       const byte* key,
                                                       word32 len,
                                const byte* iv, int dir);
#else
 WOLFSSL_API int wc_AesEncryptDirect(Aes* aes, byte* out, const byte* in);
 WOLFSSL_API int wc_AesDecryptDirect(Aes* aes, byte* out, const byte* in);
 WOLFSSL_API int wc_AesSetKeyDirect(Aes* aes, const byte* key, word32 len,
                                const byte* iv, int dir);
#endif
#endif

#ifdef HAVE_AESGCM
WOLFSSL_LOCAL int wc_local_AesGcmCheckTagSz(word32 authTagSz);
#ifdef WOLFSSL_XILINX_CRYPT
 WOLFSSL_API int  wc_AesGcmSetKey_ex(Aes* aes, const byte* key, word32 len,
         word32 kup);
#elif defined(WOLFSSL_AFALG_XILINX_AES)
 WOLFSSL_LOCAL int  wc_AesGcmSetKey_ex(Aes* aes, const byte* key, word32 len,
         word32 kup);
#endif
 WOLFSSL_API int  wc_AesGcmSetKey(Aes* aes, const byte* key, word32 len);
#if defined(HAVE_FIPS) && !defined(WC_FIPS_AESGCM_ONE_SHOT_EXT_IV_ALLOWED)
#ifndef _WC_BUILDING_AES_C
 WC_DEPRECATED("wc_AesGcmEncrypt() is not approved for FIPS usage.")
#endif
 WOLFSSL_LOCAL
#else
 WOLFSSL_API
#endif
 int wc_AesGcmEncrypt(Aes* aes, byte* out,
                      const byte* in, word32 sz,
                      const byte* iv, word32 ivSz,
                      byte* authTag, word32 authTagSz,
                      const byte* authIn, word32 authInSz);
 WOLFSSL_API WARN_UNUSED_RESULT int wc_AesGcmDecrypt(Aes* aes, byte* out,
                                   const byte* in, word32 sz,
                                   const byte* iv, word32 ivSz,
                                   const byte* authTag, word32 authTagSz,
                                   const byte* authIn, word32 authInSz);
#ifdef WOLFSSL_AESGCM_STREAM
WOLFSSL_API int wc_AesGcmInit(Aes* aes, const byte* key, word32 len,
        const byte* iv, word32 ivSz);

WOLFSSL_API int wc_AesGcmEncryptInit(Aes* aes, const byte* key, word32 len,
        const byte* iv, word32 ivSz);
WOLFSSL_API int wc_AesGcmEncryptInit_ex(Aes* aes, const byte* key, word32 len,
        byte* ivOut, word32 ivOutSz);
WOLFSSL_API int wc_AesGcmEncryptUpdate(Aes* aes, byte* out, const byte* in,
        word32 sz, const byte* authIn, word32 authInSz);
WOLFSSL_API int wc_AesGcmEncryptFinal(Aes* aes, byte* authTag,
        word32 authTagSz);

WOLFSSL_API int wc_AesGcmDecryptInit(Aes* aes, const byte* key, word32 len,
        const byte* iv, word32 ivSz);
WOLFSSL_API int wc_AesGcmDecryptUpdate(Aes* aes, byte* out, const byte* in,
        word32 sz, const byte* authIn, word32 authInSz);
WOLFSSL_API WARN_UNUSED_RESULT int wc_AesGcmDecryptFinal(Aes* aes,
        const byte* authTag, word32 authTagSz);
#endif

#ifndef WC_NO_RNG
 WOLFSSL_API int  wc_AesGcmSetExtIV(Aes* aes, const byte* iv, word32 ivSz);
 WOLFSSL_API int  wc_AesGcmSetIV(Aes* aes, word32 ivSz,
                                   const byte* ivFixed, word32 ivFixedSz,
                                   WC_RNG* rng);
 WOLFSSL_API int  wc_AesGcmEncrypt_ex(Aes* aes, byte* out,
                                   const byte* in, word32 sz,
                                   byte* ivOut, word32 ivOutSz,
                                   byte* authTag, word32 authTagSz,
                                   const byte* authIn, word32 authInSz);
#endif /* WC_NO_RNG */

 WOLFSSL_API int wc_GmacSetKey(Gmac* gmac, const byte* key, word32 len);
 WOLFSSL_API int wc_GmacUpdate(Gmac* gmac, const byte* iv, word32 ivSz,
                               const byte* authIn, word32 authInSz,
                               byte* authTag, word32 authTagSz);
#ifndef WC_NO_RNG
 WOLFSSL_API int wc_Gmac(const byte* key, word32 keySz, byte* iv, word32 ivSz,
                               const byte* authIn, word32 authInSz,
                               byte* authTag, word32 authTagSz, WC_RNG* rng);
 WOLFSSL_API int wc_GmacVerify(const byte* key, word32 keySz,
                               const byte* iv, word32 ivSz,
                               const byte* authIn, word32 authInSz,
                               const byte* authTag, word32 authTagSz);
#endif /* WC_NO_RNG */
#endif /* HAVE_AESGCM */
#ifdef HAVE_AESCCM
 WOLFSSL_LOCAL int wc_AesCcmCheckTagSize(int sz);
 WOLFSSL_API int  wc_AesCcmSetKey(Aes* aes, const byte* key, word32 keySz);
 WOLFSSL_API int  wc_AesCcmEncrypt(Aes* aes, byte* out,
                                   const byte* in, word32 inSz,
                                   const byte* nonce, word32 nonceSz,
                                   byte* authTag, word32 authTagSz,
                                   const byte* authIn, word32 authInSz);
 WOLFSSL_API WARN_UNUSED_RESULT int wc_AesCcmDecrypt(Aes* aes, byte* out,
                                   const byte* in, word32 inSz,
                                   const byte* nonce, word32 nonceSz,
                                   const byte* authTag, word32 authTagSz,
                                   const byte* authIn, word32 authInSz);
 WOLFSSL_API int  wc_AesCcmSetNonce(Aes* aes,
                                   const byte* nonce, word32 nonceSz);
 WOLFSSL_API int  wc_AesCcmEncrypt_ex(Aes* aes, byte* out,
                                   const byte* in, word32 sz,
                                   byte* ivOut, word32 ivOutSz,
                                   byte* authTag, word32 authTagSz,
                                   const byte* authIn, word32 authInSz);
#endif /* HAVE_AESCCM */

#ifdef HAVE_AES_KEYWRAP
 /* RFC 3394 AES key wrap.  On success return the produced (wrap) or recovered
  * (unwrap) byte count (>= 0); on failure a negative error (BAD_FUNC_ARG,
  * BAD_KEYWRAP_IV_E, ...).  in and out may alias (in-place is supported).  iv is
  * the optional 8-byte integrity check value; NULL uses the default A6..A6.
  * The _ex variants take a caller-provided Aes already keyed with the KEK
  * (AES_ENCRYPTION to wrap, AES_DECRYPTION to unwrap) and, when its devId is set,
  * route through a registered crypto callback. */
 WOLFSSL_API int  wc_AesKeyWrap(const byte* key, word32 keySz,
                                const byte* in, word32 inSz,
                                byte* out, word32 outSz,
                                const byte* iv);
 WOLFSSL_API int  wc_AesKeyWrap_ex(Aes *aes,
                                const byte* in, word32 inSz,
                                byte* out, word32 outSz,
                                const byte* iv);
 WOLFSSL_API int  wc_AesKeyUnWrap(const byte* key, word32 keySz,
                                const byte* in, word32 inSz,
                                byte* out, word32 outSz,
                                const byte* iv);
 WOLFSSL_API int  wc_AesKeyUnWrap_ex(Aes *aes,
                                const byte* in, word32 inSz,
                                byte* out, word32 outSz,
                                const byte* iv);
#ifdef WOLFSSL_AES_KEYWRAP_PADDING
 /* RFC 5649 AES key wrap with padding.  Wrap accepts any inSz >= 1 and produces
  * ceil(inSz/8)*8 + 8 bytes; unwrap recovers and returns the original inSz.  On
  * success return that byte count (>= 0); on failure a negative error.  in and
  * out may alias (in-place is supported).  iv is optional: NULL uses the RFC
  * 5649 AIV constant (A6 59 59 A6).  If non-NULL it overrides ONLY that 4-byte
  * high half - the low 4 bytes always carry the computed length indicator.  NOTE
  * this differs from the non-padded wc_AesKeyWrap* iv, which is a full 8 bytes. */
 WOLFSSL_API int  wc_AesKeyWrap_Pad(const byte* key, word32 keySz,
                                const byte* in, word32 inSz,
                                byte* out, word32 outSz,
                                const byte* iv);
 WOLFSSL_API int  wc_AesKeyWrap_Pad_ex(Aes* aes,
                                const byte* in, word32 inSz,
                                byte* out, word32 outSz,
                                const byte* iv);
 WOLFSSL_API int  wc_AesKeyUnWrap_Pad(const byte* key, word32 keySz,
                                const byte* in, word32 inSz,
                                byte* out, word32 outSz,
                                const byte* iv);
 WOLFSSL_API int  wc_AesKeyUnWrap_Pad_ex(Aes* aes,
                                const byte* in, word32 inSz,
                                byte* out, word32 outSz,
                                const byte* iv);
#endif /* WOLFSSL_AES_KEYWRAP_PADDING */
#endif /* HAVE_AES_KEYWRAP */

#ifdef WOLFSSL_AES_XTS

WOLFSSL_API int wc_AesXtsInit(XtsAes* aes, void* heap, int devId);

WOLFSSL_API int wc_AesXtsSetKeyNoInit(XtsAes* aes, const byte* key,
         word32 len, int dir);

WOLFSSL_API int wc_AesXtsSetKey(XtsAes* aes, const byte* key,
         word32 len, int dir, void* heap, int devId);

WOLFSSL_API int wc_AesXtsEncryptSector(XtsAes* aes, byte* out,
         const byte* in, word32 sz, word64 sector);

WOLFSSL_API int wc_AesXtsDecryptSector(XtsAes* aes, byte* out,
         const byte* in, word32 sz, word64 sector);

WOLFSSL_API int wc_AesXtsEncrypt(XtsAes* aes, byte* out,
         const byte* in, word32 sz, const byte* i, word32 iSz);

WOLFSSL_API int wc_AesXtsDecrypt(XtsAes* aes, byte* out,
        const byte* in, word32 sz, const byte* i, word32 iSz);

WOLFSSL_API int wc_AesXtsEncryptConsecutiveSectors(XtsAes* aes,
        byte* out, const byte* in, word32 sz, word64 sector,
        word32 sectorSz);

WOLFSSL_API int wc_AesXtsDecryptConsecutiveSectors(XtsAes* aes,
        byte* out, const byte* in, word32 sz, word64 sector,
        word32 sectorSz);

#ifdef WOLFSSL_AESXTS_STREAM

WOLFSSL_API int wc_AesXtsEncryptInit(XtsAes* aes, const byte* i, word32 iSz,
         struct XtsAesStreamData *stream);

WOLFSSL_API int wc_AesXtsDecryptInit(XtsAes* aes, const byte* i, word32 iSz,
         struct XtsAesStreamData *stream);

WOLFSSL_API int wc_AesXtsEncryptUpdate(XtsAes* aes, byte* out,
         const byte* in, word32 sz, struct XtsAesStreamData *stream);

WOLFSSL_API int wc_AesXtsDecryptUpdate(XtsAes* aes, byte* out,
         const byte* in, word32 sz, struct XtsAesStreamData *stream);

WOLFSSL_API int wc_AesXtsEncryptFinal(XtsAes* aes, byte* out,
         const byte* in, word32 sz, struct XtsAesStreamData *stream);

WOLFSSL_API int wc_AesXtsDecryptFinal(XtsAes* aes, byte* out,
         const byte* in, word32 sz, struct XtsAesStreamData *stream);

#endif /* WOLFSSL_AESXTS_STREAM */

WOLFSSL_API int wc_AesXtsFree(XtsAes* aes);
#endif

WOLFSSL_API int wc_AesGetKeySize(Aes* aes, word32* keySize);

WOLFSSL_API int  wc_AesInit(Aes* aes, void* heap, int devId);
#ifdef WOLF_PRIVATE_KEY_ID
WOLFSSL_API int  wc_AesInit_Id(Aes* aes, unsigned char* id, int len, void* heap,
        int devId);
WOLFSSL_API int  wc_AesInit_Label(Aes* aes, const char* label, void* heap,
        int devId);
#endif
WOLFSSL_API void wc_AesFree(Aes* aes);
#ifndef WC_NO_CONSTRUCTORS
#define WC_AES_NEW_API_AVAILABLE
WOLFSSL_API Aes* wc_AesNew(void* heap, int devId, int *result_code);
#ifdef WOLF_PRIVATE_KEY_ID
WOLFSSL_API Aes* wc_AesNew_Id(unsigned char* id, int len, void* heap,
        int devId, int *result_code);
WOLFSSL_API Aes* wc_AesNew_Label(const char* label, void* heap, int devId,
        int *result_code);
#endif
WOLFSSL_API int wc_AesDelete(Aes* aes, Aes** aes_p);
#endif

#ifdef WOLFSSL_AES_SIV
typedef struct AesSivAssoc {
    const byte* assoc;
    word32 assocSz;
} AesSivAssoc;

WOLFSSL_API
int wc_AesSivEncrypt(const byte* key, word32 keySz, const byte* assoc,
                     word32 assocSz, const byte* nonce, word32 nonceSz,
                     const byte* in, word32 inSz, byte* siv, byte* out);
WOLFSSL_API WARN_UNUSED_RESULT
int wc_AesSivDecrypt(const byte* key, word32 keySz, const byte* assoc,
                     word32 assocSz, const byte* nonce, word32 nonceSz,
                     const byte* in, word32 inSz, byte* siv, byte* out);

WOLFSSL_API
int wc_AesSivEncrypt_ex(const byte* key, word32 keySz, const AesSivAssoc* assoc,
                        word32 numAssoc, const byte* nonce, word32 nonceSz,
                        const byte* in, word32 inSz, byte* siv, byte* out);
WOLFSSL_API WARN_UNUSED_RESULT
int wc_AesSivDecrypt_ex(const byte* key, word32 keySz, const AesSivAssoc* assoc,
                        word32 numAssoc, const byte* nonce, word32 nonceSz,
                        const byte* in, word32 inSz, byte* siv, byte* out);
#endif

#ifdef WOLFSSL_AESGCM_SIV
/* AES-GCM-SIV (RFC 8452): nonce-misuse resistant AEAD.
 *   key   : key-generating-key, 16 (AES-128) or 32 (AES-256) bytes.
 *   nonce : 12 bytes.
 *   tag   : 16 bytes (the RFC 8452 authentication tag).
 * The encrypted output is the same length as the plaintext; the tag is
 * returned separately.
 *
 * The POLYVAL hash is constant-time wherever the CPU provides carry-less
 * multiply (x86 PCLMUL, Arm PMULL/VMULL) - the runtime default on such CPUs.
 * Software-only builds fall back to a key-dependent 4-bit table (a cache-timing
 * trade-off matching GCM_TABLE GHASH); GCM_SMALL avoids the table entirely. */
WOLFSSL_API WARN_UNUSED_RESULT
int wc_AesGcmSivEncrypt(const byte* key, word32 keySz, const byte* nonce,
                        word32 nonceSz, const byte* aad, word32 aadSz,
                        const byte* in, word32 inSz, byte* out,
                        byte* tag, word32 tagSz);
WOLFSSL_API WARN_UNUSED_RESULT
int wc_AesGcmSivDecrypt(const byte* key, word32 keySz, const byte* nonce,
                        word32 nonceSz, const byte* aad, word32 aadSz,
                        const byte* in, word32 inSz, byte* out,
                        const byte* tag, word32 tagSz);
#endif /* WOLFSSL_AESGCM_SIV */

#ifdef WOLFSSL_CMAC
/* forward declaration, in case aes.h is being included by cmac.h */
struct Cmac;
WOLFSSL_LOCAL int wc_local_CmacUpdateAes(struct Cmac *cmac, const byte* in,
                                   word32 inSz);
#endif

#ifdef WOLFSSL_AES_EAX

/* Note that struct AesEax is defined at the end of this file, to work around
 * circular dependency between AES and CMAC.
 */

struct AesEax;
typedef struct AesEax AesEax;

/* One-shot API */
WOLFSSL_API int  wc_AesEaxEncryptAuth(const byte* key, word32 keySz, byte* out,
                                      const byte* in, word32 inSz,
                                      const byte* nonce, word32 nonceSz,
                                      /* output computed auth tag */
                                      byte* authTag, word32 authTagSz,
                                      /* input data to authenticate (header) */
                                      const byte* authIn, word32 authInSz);

WOLFSSL_API WARN_UNUSED_RESULT int wc_AesEaxDecryptAuth(const byte* key,
                                      word32 keySz, byte* out,
                                      const byte* in, word32 inSz,
                                      const byte* nonce, word32 nonceSz,
                                      /* auth tag to verify against */
                                      const byte* authTag, word32 authTagSz,
                                      /* input data to authenticate (header) */
                                      const byte* authIn, word32 authInSz);

/* Incremental API */
WOLFSSL_API int  wc_AesEaxInit(AesEax* eax,
                               const byte* key, word32 keySz,
                               const byte* nonce, word32 nonceSz,
                               const byte* authIn, word32 authInSz);

WOLFSSL_API int  wc_AesEaxEncryptUpdate(AesEax* eax, byte* out,
                                        const byte* in, word32 inSz,
                                        const byte* authIn, word32 authInSz);

WOLFSSL_API int  wc_AesEaxDecryptUpdate(AesEax* eax, byte* out,
                                        const byte* in, word32 inSz,
                                        const byte* authIn, word32 authInSz);

WOLFSSL_API int  wc_AesEaxAuthDataUpdate(AesEax* eax,
                                       const byte* authIn, word32 authInSz);

WOLFSSL_API int wc_AesEaxEncryptFinal(AesEax* eax,
                                      byte* authTag, word32 authTagSz);

WOLFSSL_API WARN_UNUSED_RESULT int wc_AesEaxDecryptFinal(AesEax* eax,
                                      const byte* authIn, word32 authInSz);

WOLFSSL_API int wc_AesEaxFree(AesEax* eax);

#endif /* WOLFSSL_AES_EAX */

#ifdef WOLFSSL_AES_CTS
/* Ciphertext stealing encryption compatible with RFC2040 and RFC3962. */

/* One-shot API */
WOLFSSL_API int wc_AesCtsEncrypt(const byte* key, word32 keySz, byte* out,
                                 const byte* in, word32 inSz,
                                 const byte* iv);
WOLFSSL_API int wc_AesCtsDecrypt(const byte* key, word32 keySz, byte* out,
                                 const byte* in, word32 inSz,
                                 const byte* iv);

/* Incremental API */
WOLFSSL_API int wc_AesCtsEncryptUpdate(Aes* aes, byte* out, word32* outSz,
                                       const byte* in, word32 inSz);
WOLFSSL_API int wc_AesCtsDecryptUpdate(Aes* aes, byte* out, word32* outSz,
                                       const byte* in, word32 inSz);
WOLFSSL_API int wc_AesCtsEncryptFinal(Aes* aes, byte* out, word32* outSz);
WOLFSSL_API int wc_AesCtsDecryptFinal(Aes* aes, byte* out, word32* outSz);


#endif

#if defined(WOLFSSL_ARMASM)
/* Base (table) AES is available on AArch64, in a no-crypto build, and in a
 * 32-bit crypto build that keeps the base fallback for run-time selection
 * (i.e. unless WOLFSSL_ARMASM_NO_BASE_IMPL drops it). */
#if defined(__aarch64__) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || \
    !defined(WOLFSSL_ARMASM_NO_BASE_IMPL)
WOLFSSL_LOCAL void AES_set_encrypt_key(const unsigned char* key, word32 len,
    unsigned char* ks);
WOLFSSL_LOCAL void AES_invert_key(unsigned char* ks, word32 rounds);
WOLFSSL_LOCAL void AES_ECB_encrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr);
WOLFSSL_LOCAL void AES_ECB_decrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr);
WOLFSSL_LOCAL void AES_CBC_encrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr, unsigned char* iv);
WOLFSSL_LOCAL void AES_CBC_decrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr, unsigned char* iv);
WOLFSSL_LOCAL void AES_CTR_encrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr, unsigned char* ctr);
#if defined(GCM_TABLE) || defined(GCM_TABLE_4BIT)
/* in pre-C2x C, constness conflicts for dimensioned arrays can't be resolved.
 */
WOLFSSL_LOCAL void GCM_gmult_len(byte* x, const byte** m,
    const unsigned char* data, unsigned long len);
#endif
WOLFSSL_LOCAL void AES_GCM_encrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr, unsigned char* ctr);

#if defined(WOLFSSL_AES_XTS) && defined(__aarch64__)
WOLFSSL_LOCAL void AES_XTS_encrypt(const byte* in, byte* out, word32 sz,
    const byte* i, byte* key, byte* key2, byte* tmp, int nr);
WOLFSSL_LOCAL void AES_XTS_decrypt(const byte* in, byte* out, word32 sz,
    const byte* i, byte* key, byte* key2, byte* tmp, int nr);
#endif
#endif /* __aarch64__ || WOLFSSL_ARMASM_NO_HW_CRYPTO ||
        * !WOLFSSL_ARMASM_NO_BASE_IMPL */

#if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON)
WOLFSSL_LOCAL void AES_set_encrypt_key_NEON(const unsigned char* key,
    word32 len, unsigned char* ks);
WOLFSSL_LOCAL void AES_invert_key_NEON(unsigned char* ks, word32 rounds);
WOLFSSL_LOCAL void AES_ECB_encrypt_NEON(const unsigned char* in,
    unsigned char* out, unsigned long len, const unsigned char* ks, int nr);
WOLFSSL_LOCAL void AES_ECB_decrypt_NEON(const unsigned char* in,
    unsigned char* out, unsigned long len, const unsigned char* ks, int nr);
WOLFSSL_LOCAL void AES_CBC_encrypt_NEON(const unsigned char* in,
    unsigned char* out, unsigned long len, const unsigned char* ks, int nr,
    unsigned char* iv);
WOLFSSL_LOCAL void AES_CBC_decrypt_NEON(const unsigned char* in,
    unsigned char* out, unsigned long len, const unsigned char* ks, int nr,
    unsigned char* iv);
WOLFSSL_LOCAL void AES_CTR_encrypt_NEON(const unsigned char* in,
    unsigned char* out, unsigned long len, const unsigned char* ks, int nr,
    unsigned char* ctr);
/* The assembly defines this for every HAVE_AESGCM build, not just the
 * GCM_TABLE / GCM_TABLE_4BIT ones, as the NEON GHASH is used for every GCM
 * table layout - so the declaration is not guarded on the table macros.
 *
 * h is a flat byte pointer because in pre-C2x C, constness conflicts for
 * dimensioned arrays can't be resolved. */
WOLFSSL_LOCAL void GCM_gmult_len_NEON(byte* x, const byte* h,
    const unsigned char* data, unsigned long len);
WOLFSSL_LOCAL void AES_GCM_encrypt_NEON(const unsigned char* in,
    unsigned char* out, unsigned long len, const unsigned char* ks, int nr,
    unsigned char* ctr);
#endif

#ifdef WOLFSSL_AES_XTS
WOLFSSL_LOCAL void AES_XTS_encrypt_NEON(const byte* in, byte* out, word32 sz,
    const byte* i, byte* key, byte* key2, byte* tmp, int nr);
WOLFSSL_LOCAL void AES_XTS_decrypt_NEON(const byte* in, byte* out, word32 sz,
    const byte* i, byte* key, byte* key2, byte* tmp, int nr);
#endif /* WOLFSSL_AES_XTS */

#if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
WOLFSSL_LOCAL void AES_set_key_AARCH64(const byte* userKey, int keylen,
    byte* key, int dir);

WOLFSSL_LOCAL void AES_encrypt_AARCH64(const byte* inBlock, byte* outBlock,
    byte* key, int nr);
WOLFSSL_LOCAL void AES_decrypt_AARCH64(const byte* inBlock, byte* outBlock,
    byte* key, int nr);
WOLFSSL_LOCAL void AES_encrypt_blocks_AARCH64(const byte* in, byte* out,
    word32 sz, byte* key, int nr);
WOLFSSL_LOCAL void AES_decrypt_blocks_AARCH64(const byte* in, byte* out,
    word32 sz, byte* key, int nr);

WOLFSSL_LOCAL void AES_CBC_encrypt_AARCH64(const byte* in, byte* out, word32 sz,
    byte* reg, byte* key, int rounds);
WOLFSSL_LOCAL void AES_CBC_decrypt_AARCH64(const byte* in, byte* out, word32 sz,
    byte* reg, byte* key, int rounds);

WOLFSSL_LOCAL void AES_CTR_encrypt_AARCH64(const byte* in, byte* out, word32 sz,
    byte* reg, byte* key, byte* tmp, word32* left, word32 rounds);

WOLFSSL_LOCAL void AES_GCM_set_key_AARCH64(const byte* nonce, const byte* key,
    byte* gcm_h, int nr);
WOLFSSL_LOCAL void AES_GCM_encrypt_AARCH64(const byte* in, byte* out,
    word32 sz, const byte* nonce, word32 nonceSz, byte* tag, word32 tagSz,
    const byte* aad, word32 aadSz, byte* key, byte* gcm_h, byte* tmp, byte* reg,
    int nr);
WOLFSSL_LOCAL void AES_GCM_encrypt_AARCH64_EOR3(const byte* in, byte* out,
    word32 sz, const byte* nonce, word32 nonceSz, byte* tag, word32 tagSz,
    const byte* aad, word32 aadSz, byte* key, byte* gcm_h, byte* tmp, byte* reg,
    int nr);
WOLFSSL_LOCAL int AES_GCM_decrypt_AARCH64(const byte* in, byte* out,
    word32 sz, const byte* nonce, word32 nonceSz, const byte* tag, word32 tagSz,
    const byte* aad, word32 aadSz, byte* key, byte* gcm_h, byte* tmp, byte* reg,
    int nr);
WOLFSSL_LOCAL int AES_GCM_decrypt_AARCH64_EOR3(const byte* in, byte* out,
    word32 sz, const byte* nonce, word32 nonceSz, const byte* tag, word32 tagSz,
    const byte* aad, word32 aadSz, byte* key, byte* gcm_h, byte* tmp, byte* reg,
    int nr);

#ifdef WOLFSSL_AESGCM_STREAM
WOLFSSL_LOCAL void AES_GCM_init_AARCH64(byte* key, int nr, const byte* nonce,
    word32 nonceSz, byte* gcm_h, byte* counter, byte* initCtr);
WOLFSSL_LOCAL void AES_GCM_init_AARCH64_EOR3(byte* key, int nr,
    const byte* nonce, word32 nonceSz, byte* gcm_h, byte* counter,
    byte* initCtr);

WOLFSSL_LOCAL void AES_GCM_ghash_block_AARCH64(const byte* data, byte* tag,
    byte* gcm_h);
WOLFSSL_LOCAL void AES_GCM_ghash_block_AARCH64_EOR3(const byte* data, byte* tag,
    byte* gcm_h);

WOLFSSL_LOCAL void AES_GCM_aad_update_AARCH64(const byte* addt, word32 abytes,
    byte* tag, byte* h);
WOLFSSL_LOCAL void AES_GCM_aad_update_AARCH64_EOR3(const byte* addt,
    word32 abytes, byte* tag, byte* h);

WOLFSSL_LOCAL void AES_GCM_encrypt_block_AARCH64(const byte* key, int nr,
    byte* out, const byte* in, byte* counter);
WOLFSSL_LOCAL void AES_GCM_encrypt_block_AARCH64_EOR3(const byte* key, int nr,
    byte* out, const byte* in, byte* counter);

WOLFSSL_LOCAL void AES_GCM_encrypt_update_AARCH64(const byte* key, int nr,
    byte* out, const byte* in, word32 nbytes, byte* tag, byte* h,
    byte* counter);
WOLFSSL_LOCAL void AES_GCM_encrypt_update_AARCH64_EOR3(const byte* key, int nr,
    byte* out, const byte* in, word32 nbytes, byte* tag, byte* h,
    byte* counter);

WOLFSSL_LOCAL void AES_GCM_encrypt_final_AARCH64(byte* tag, byte* authTag,
    word32 tbytes, word32 nbytes, word32 abytes, byte* h, byte* initCtr);
WOLFSSL_LOCAL void AES_GCM_encrypt_final_AARCH64_EOR3(byte* tag, byte* authTag,
    word32 tbytes, word32 nbytes, word32 abytes, byte* h, byte* initCtr);

#if defined(HAVE_AES_DECRYPT) || defined(HAVE_AESGCM_DECRYPT)
WOLFSSL_LOCAL void AES_GCM_decrypt_update_AARCH64(const byte* key, int nr,
    byte* out, const byte* in, word32 nbytes, byte* tag, byte* h,
    byte* counter);
WOLFSSL_LOCAL void AES_GCM_decrypt_update_AARCH64_EOR3(const byte* key, int nr,
    byte* out, const byte* in, word32 nbytes, byte* tag, byte* h,
    byte* counter);

WOLFSSL_LOCAL void AES_GCM_decrypt_final_AARCH64(byte* tag, const byte* authTag,
    word32 tbytes, word32 nbytes, word32 abytes, byte* h, byte* initCtr,
    int* res);
WOLFSSL_LOCAL void AES_GCM_decrypt_final_AARCH64_EOR3(byte* tag,
    const byte* authTag, word32 tbytes, word32 nbytes, word32 abytes, byte* h,
    byte* initCtr, int* res);
#endif
#endif /* WOLFSSL_AESGCM_STREAM */

#ifdef WOLFSSL_AES_XTS
WOLFSSL_LOCAL void AES_XTS_encrypt_AARCH64(const byte* in, byte* out,
    word32 sz, const byte* i, byte* key, byte* key2, byte* tmp, int nr);
WOLFSSL_LOCAL void AES_XTS_decrypt_AARCH64(const byte* in, byte* out,
    word32 sz, const byte* i, byte* key, byte* key2, byte* tmp, int nr);
#ifdef WOLFSSL_AESXTS_STREAM
/* Streaming twins of the pair above: "tweak" is read and written back, "tmp"
 * is one block of caller scratch, and sz must be at least one block. */
WOLFSSL_LOCAL void AES_XTS_encrypt_update_AARCH64(const byte* in, byte* out,
    word32 sz, byte* key, byte* tweak, byte* tmp, int nr);
WOLFSSL_LOCAL void AES_XTS_decrypt_update_AARCH64(const byte* in, byte* out,
    word32 sz, byte* key, byte* tweak, byte* tmp, int nr);
#endif /* WOLFSSL_AESXTS_STREAM */
#endif /* WOLFSSL_AES_XTS */
#endif /* __aarch64__ && !WOLFSSL_ARMASM_NO_HW_CRYPTO */

#if !defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
WOLFSSL_LOCAL void AES_set_key_AARCH32(const byte* userKey, int keylen,
    byte* key, int dir);

WOLFSSL_LOCAL void AES_encrypt_AARCH32(const byte* inBlock, byte* outBlock,
    byte* key, int nr);
WOLFSSL_LOCAL void AES_decrypt_AARCH32(const byte* inBlock, byte* outBlock,
    byte* key, int nr);
WOLFSSL_LOCAL void AES_encrypt_blocks_AARCH32(const byte* in, byte* out,
    word32 sz, byte* key, int nr);
WOLFSSL_LOCAL void AES_decrypt_blocks_AARCH32(const byte* in, byte* out,
    word32 sz, byte* key, int nr);

WOLFSSL_LOCAL void AES_CBC_encrypt_AARCH32(const byte* in, byte* out, word32 sz,
    byte* reg, byte* key, int rounds);
WOLFSSL_LOCAL void AES_CBC_decrypt_AARCH32(const byte* in, byte* out, word32 sz,
    byte* reg, byte* key, int rounds);

WOLFSSL_LOCAL void AES_CTR_encrypt_AARCH32(const byte* in, byte* out, word32 sz,
    byte* reg, byte* key, byte* tmp, word32* left, word32 rounds);

WOLFSSL_LOCAL void AES_GCM_set_key_AARCH32(const byte* nonce, const byte* key,
    byte* gcm_h, int nr);
WOLFSSL_LOCAL void AES_GCM_encrypt_AARCH32(const byte* in, byte* out,
    word32 sz, const byte* nonce, word32 nonceSz, byte* tag, word32 tagSz,
    const byte* aad, word32 aadSz, byte* key, byte* gcm_h, byte* tmp, byte* reg,
    int nr);
WOLFSSL_LOCAL int AES_GCM_decrypt_AARCH32(const byte* in, byte* out,
    word32 sz, const byte* nonce, word32 nonceSz, const byte* tag, word32 tagSz,
    const byte* aad, word32 aadSz, byte* key, byte* gcm_h, byte* tmp, byte* reg,
    int nr);

#ifdef WOLFSSL_AES_XTS
WOLFSSL_LOCAL void AES_XTS_encrypt_AARCH32(const byte* in, byte* out,
    word32 sz, const byte* i, byte* key, byte* key2, byte* tmp, int nr);
WOLFSSL_LOCAL void AES_XTS_decrypt_AARCH32(const byte* in, byte* out,
    word32 sz, const byte* i, byte* key, byte* key2, byte* tmp, int nr);
#endif /* WOLFSSL_AES_XTS */
#endif /* !__aarch64__ && !WOLFSSL_ARMASM_NO_HW_CRYPTO */
#endif /* WOLFSSL_ARMASM */

#if defined(WOLFSSL_RISCV_ASM)
/* Block cipher and key schedule - all RISC-V paths (vector/scalar/base). */
WOLFSSL_LOCAL void AES_set_key_RISCV64(const byte* userKey, int keylen,
    byte* key, int dir);
WOLFSSL_LOCAL void AES_encrypt_RISCV64(const byte* in, byte* out, byte* key,
    int nr);
#ifdef HAVE_AES_DECRYPT
WOLFSSL_LOCAL void AES_decrypt_RISCV64(const byte* in, byte* out, byte* key,
    int nr);
#endif

#ifdef HAVE_AES_ECB
WOLFSSL_LOCAL void AES_encrypt_blocks_RISCV64(const byte* in, byte* out,
    word32 sz, byte* key, int nr);
WOLFSSL_LOCAL void AES_decrypt_blocks_RISCV64(const byte* in, byte* out,
    word32 sz, byte* key, int nr);
#endif
#ifdef HAVE_AES_CBC
WOLFSSL_LOCAL void AES_CBC_encrypt_RISCV64(const byte* in, byte* out, word32 sz,
    byte* reg, byte* key, int nr);
WOLFSSL_LOCAL void AES_CBC_decrypt_RISCV64(const byte* in, byte* out, word32 sz,
    byte* reg, byte* key, int nr);
#endif
#ifdef WOLFSSL_AES_COUNTER
WOLFSSL_LOCAL void AES_CTR_encrypt_RISCV64(const byte* in, byte* out, word32 sz,
    byte* reg, byte* key, byte* tmp, word32* left, int nr);
#endif
#ifdef WOLFSSL_AES_XTS
WOLFSSL_LOCAL void AES_XTS_encrypt_RISCV64(const byte* in, byte* out, word32 sz,
    const byte* i, byte* key, byte* key2, byte* tmp, int nr);
WOLFSSL_LOCAL void AES_XTS_decrypt_RISCV64(const byte* in, byte* out, word32 sz,
    const byte* i, byte* key, byte* key2, byte* tmp, int nr);
#endif

#ifdef HAVE_AESGCM
#if defined(WOLFSSL_RISCV_VECTOR_CRYPTO_ASM) || \
    defined(WOLFSSL_RISCV_SCALAR_CRYPTO_ASM)
WOLFSSL_LOCAL void AES_GCM_set_key_RISCV64(const byte* nonce, byte* key,
    byte* gcm_h, int nr);
#endif
WOLFSSL_LOCAL void AES_GCM_encrypt_RISCV64(const byte* in, byte* out, word32 sz,
    const byte* nonce, word32 nonceSz, byte* tag, word32 tagSz, const byte* aad,
    word32 aadSz, byte* key, byte* gcm_h, byte* tmp, byte* reg, int nr);
WOLFSSL_LOCAL int AES_GCM_decrypt_RISCV64(byte* in, byte* out, word32 sz,
    const byte* nonce, word32 nonceSz, const byte* tag, word32 tagSz,
    const byte* aad, word32 aadSz, byte* key, byte* gcm_h, byte* tmp, byte* reg,
    int nr);
#if defined(WOLFSSL_RISCV_SCALAR_CRYPTO_ASM)
WOLFSSL_LOCAL void GHASH_RISCV64(byte* x, byte* h, const byte* in,
    word32 blocks);
#endif
#if defined(WOLFSSL_AESGCM_STREAM)
WOLFSSL_LOCAL void AES_GCM_init_RISCV64(const byte* key, int nr,
    const byte* nonce, word32 nonceSz, byte* gcm_h, byte* counter,
    byte* initCtr);
WOLFSSL_LOCAL void AES_GCM_ghash_block_RISCV64(const byte* data, byte* tag,
    byte* gcm_h);
WOLFSSL_LOCAL void AES_GCM_aad_update_RISCV64(const byte* addt, word32 abytes,
    byte* tag, byte* h);
WOLFSSL_LOCAL void AES_GCM_encrypt_block_RISCV64(const byte* key, int nr,
    byte* out, const byte* in, byte* counter);
WOLFSSL_LOCAL void AES_GCM_encrypt_update_RISCV64(const byte* key, int nr,
    byte* out, const byte* in, word32 nbytes, byte* tag, byte* h,
    byte* counter);
WOLFSSL_LOCAL void AES_GCM_encrypt_final_RISCV64(byte* tag, byte* authTag,
    word32 tbytes, word32 nbytes, word32 abytes, byte* h, byte* initCtr);
#ifdef HAVE_AES_DECRYPT
WOLFSSL_LOCAL void AES_GCM_decrypt_update_RISCV64(const byte* key, int nr,
    byte* out, const byte* in, word32 nbytes, byte* tag, byte* h,
    byte* counter);
WOLFSSL_LOCAL void AES_GCM_decrypt_final_RISCV64(byte* tag, const byte* authTag,
    word32 tbytes, word32 nbytes, word32 abytes, byte* h, byte* initCtr,
    int* res);
#endif
#endif /* WOLFSSL_AESGCM_STREAM */
#endif /* HAVE_AESGCM */
#endif /* WOLFSSL_RISCV_ASM */

#if defined(WOLFSSL_PPC64_ASM)
WOLFSSL_LOCAL void AES_set_encrypt_key(const unsigned char* key, word32 len,
    unsigned char* ks);
WOLFSSL_LOCAL void AES_invert_key(unsigned char* ks, word32 rounds);
WOLFSSL_LOCAL void AES_ECB_encrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr);
WOLFSSL_LOCAL void AES_ECB_decrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr);
WOLFSSL_LOCAL void AES_CBC_encrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr, unsigned char* iv);
WOLFSSL_LOCAL void AES_CBC_decrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr, unsigned char* iv);
WOLFSSL_LOCAL void AES_CTR_encrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr, unsigned char* ctr);
#if defined(GCM_TABLE) || defined(GCM_TABLE_4BIT)
/* in pre-C2x C, constness conflicts for dimensioned arrays can't be resolved.
 */
WOLFSSL_LOCAL void GCM_gmult_len(byte* x, const byte** m,
    const unsigned char* data, unsigned long len);
#endif
WOLFSSL_LOCAL void AES_GCM_encrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr, unsigned char* ctr);

#if defined(BUILDING_WOLFSSL)
 WOLFSSL_API WARN_UNUSED_RESULT int wc_AesEncryptDirect(Aes* aes, byte* out,
                                                        const byte* in);
 WOLFSSL_API WARN_UNUSED_RESULT int wc_AesDecryptDirect(Aes* aes, byte* out,
                                                        const byte* in);
 WOLFSSL_API WARN_UNUSED_RESULT int wc_AesSetKeyDirect(Aes* aes,
                                                       const byte* key,
                                                       word32 len,
                                const byte* iv, int dir);
#else
 WOLFSSL_API int wc_AesEncryptDirect(Aes* aes, byte* out, const byte* in);
 WOLFSSL_API int wc_AesDecryptDirect(Aes* aes, byte* out, const byte* in);
 WOLFSSL_API int wc_AesSetKeyDirect(Aes* aes, const byte* key, word32 len,
                                const byte* iv, int dir);
#endif

#if defined(WOLFSSL_AES_XTS)
WOLFSSL_LOCAL void AES_XTS_encrypt(const byte* in, byte* out, word32 sz,
    const byte* i, byte* key, byte* key2, byte* tmp, int nr);
WOLFSSL_LOCAL void AES_XTS_decrypt(const byte* in, byte* out, word32 sz,
    const byte* i, byte* key, byte* key2, byte* tmp, int nr);
#endif

#if defined(WOLFSSL_PPC64_ASM_CRYPTO)
/* POWER8+ vector-crypto (vcipher family) variants, selected at run time when
 * the CPU reports VEC_CRYPTO support (see aes.c). */
WOLFSSL_LOCAL void AES_set_encrypt_key_crypto(const unsigned char* key,
    word32 len, unsigned char* ks);
WOLFSSL_LOCAL void AES_invert_key_crypto(unsigned char* ks, word32 rounds);
WOLFSSL_LOCAL void AES_ECB_encrypt_crypto(const unsigned char* in,
    unsigned char* out, unsigned long len, const unsigned char* ks, int nr);
WOLFSSL_LOCAL void AES_ECB_decrypt_crypto(const unsigned char* in,
    unsigned char* out, unsigned long len, const unsigned char* ks, int nr);
WOLFSSL_LOCAL void AES_CBC_encrypt_crypto(const unsigned char* in,
    unsigned char* out, unsigned long len, const unsigned char* ks, int nr,
    unsigned char* iv);
WOLFSSL_LOCAL void AES_CBC_decrypt_crypto(const unsigned char* in,
    unsigned char* out, unsigned long len, const unsigned char* ks, int nr,
    unsigned char* iv);
WOLFSSL_LOCAL void AES_CTR_encrypt_crypto(const unsigned char* in,
    unsigned char* out, unsigned long len, const unsigned char* ks, int nr,
    unsigned char* ctr);
WOLFSSL_LOCAL void AES_GCM_encrypt_crypto(const unsigned char* in,
    unsigned char* out, unsigned long len, const unsigned char* ks, int nr,
    unsigned char* ctr);
#if defined(WOLFSSL_AES_XTS)
WOLFSSL_LOCAL void AES_XTS_encrypt_crypto(const byte* in, byte* out, word32 sz,
    const byte* i, byte* key, byte* key2, byte* tmp, int nr);
WOLFSSL_LOCAL void AES_XTS_decrypt_crypto(const byte* in, byte* out, word32 sz,
    const byte* i, byte* key, byte* key2, byte* tmp, int nr);
#endif
#endif /* WOLFSSL_PPC64_ASM_CRYPTO */
#endif /* WOLFSSL_PPC64_ASM */

#if defined(WOLFSSL_PPC32_ASM)
WOLFSSL_LOCAL void AES_set_encrypt_key(const unsigned char* key, word32 len,
    unsigned char* ks);
WOLFSSL_LOCAL void AES_invert_key(unsigned char* ks, word32 rounds);
WOLFSSL_LOCAL void AES_ECB_encrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr);
WOLFSSL_LOCAL void AES_ECB_decrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr);
WOLFSSL_LOCAL void AES_CBC_encrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr, unsigned char* iv);
WOLFSSL_LOCAL void AES_CBC_decrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr, unsigned char* iv);
WOLFSSL_LOCAL void AES_CTR_encrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr, unsigned char* ctr);
#if defined(GCM_TABLE) || defined(GCM_TABLE_4BIT)
WOLFSSL_LOCAL void GCM_gmult_len(byte* x, const byte** m,
    const unsigned char* data, unsigned long len);
#endif
WOLFSSL_LOCAL void AES_GCM_encrypt(const unsigned char* in, unsigned char* out,
    unsigned long len, const unsigned char* ks, int nr, unsigned char* ctr);
#endif /* WOLFSSL_PPC32_ASM */

/* Aligned allocation for heap contexts whose members carry alignment
 * attributes (Aes, Cmac). Declared unconditionally: memory.h is included
 * mid-types.h, before WOLFSSL_USE_ALIGN exists in ARMASM/AESNI builds, so a
 * guarded declaration there is invisible exactly where it is needed. Must
 * stay inside the extern "C" block: a C++-linked declaration would mangle
 * the definition in aes.c. */
WOLFSSL_API
void* wc_alloc_aligned(void* heap, size_t size, size_t align, int type);
WOLFSSL_API
void wc_free_aligned(void* p, void* heap, int type);

#ifdef __cplusplus
    } /* extern "C" */
#endif

/* Heap allocation for Aes contexts: Aes members carry alignment
 * attributes, so route through the aligned allocator where available.
 * WC_ALIGNED_ALLOC marks that wc_alloc_aligned/wc_free_aligned are
 * declared here and defined in aes.c: non-frozen consumers (cmac.h)
 * must guard on it, not on defined(WC_ALLOC_AES), because settings.h
 * defines plain-allocator WC_ALLOC_AES fallbacks in FIPS bundle builds
 * where the aligned allocator is absent. The fallback is a macro, not
 * a function, so plain builds pay no indirection. */
#if defined(WOLFSSL_USE_ALIGN) && defined(WC_ALIGNOF) && \
    !defined(WOLFSSL_TI_CRYPT)
#define WC_ALIGNED_ALLOC
#define WC_ALLOC_AES(heap) ((Aes*)wc_alloc_aligned((heap), sizeof(Aes), \
                                                   WC_ALIGNOF(Aes), \
                                                   DYNAMIC_TYPE_AES))
#define WC_FREE_AES(aes, heap) wc_free_aligned((aes), (heap), DYNAMIC_TYPE_AES)
#define WC_ALLOC_XTS(heap) ((XtsAes*)wc_alloc_aligned((heap), sizeof(XtsAes), \
                                                      WC_ALIGNOF(XtsAes), \
                                                      DYNAMIC_TYPE_AES))
#define WC_FREE_XTS(aes, heap) wc_free_aligned((aes), (heap), DYNAMIC_TYPE_AES)
#else
#define WC_ALLOC_AES(heap) \
    ((Aes*)XMALLOC(sizeof(Aes), (heap), DYNAMIC_TYPE_AES))
#define WC_FREE_AES(aes, heap) \
    do {XFREE((aes), (heap), DYNAMIC_TYPE_AES);} while (0)
#define WC_ALLOC_XTS(heap) \
    ((XtsAes*)XMALLOC(sizeof(XtsAes), (heap), DYNAMIC_TYPE_AES))
#define WC_FREE_XTS(aes, heap) \
    do {XFREE((aes), (heap), DYNAMIC_TYPE_AES);} while (0)
#endif

#endif /* NO_AES */
#endif /* WOLF_CRYPT_AES_H */

/* Because of the circular dependency between AES and CMAC, we need to define
 * struct AesEax here, with careful gating.
 */
#if defined(WOLFSSL_AES_EAX) && !defined(WC_AES_INCLUDE_FOR_CMAC_H) && \
    !defined(WC_AESEAX_STRUCT_DEFINED)
#include <wolfssl/wolfcrypt/cmac.h>
struct AesEax {
    Aes  aes;
    Cmac nonceCmac;
    Cmac aadCmac;
    Cmac ciphertextCmac;
    byte nonceCmacFinal[WC_AES_BLOCK_SIZE];
    byte aadCmacFinal[WC_AES_BLOCK_SIZE];
    byte ciphertextCmacFinal[WC_AES_BLOCK_SIZE];
    byte prefixBuf[WC_AES_BLOCK_SIZE];
};
#define WC_AESEAX_STRUCT_DEFINED
#endif /* WOLFSSL_AES_EAX && !WC_AES_INCLUDE_FOR_CMAC_H && */
       /* !WC_AESEAX_STRUCT_DEFINED                        */
