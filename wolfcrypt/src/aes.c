/* aes.c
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
This library provides the interfaces to the Advanced Encryption Standard (AES)
for encrypting and decrypting data. AES is the standard known for a symmetric
block cipher mechanism that uses n-bit binary string parameter key with 128-bits,
192-bits, and 256-bits of key sizes.

*/

/*
 * AES Build Options:
 *
 * Core:
 * NO_AES:                  Disable AES support entirely          default: off
 * WOLFSSL_AES_128:         Enable AES-128 key size               default: on
 * WOLFSSL_AES_192:         Enable AES-192 key size               default: on
 * WOLFSSL_AES_256:         Enable AES-256 key size               default: on
 * AES_MAX_KEY_SIZE:        Maximum AES key size in bits           default: 256
 *
 * Cipher Modes:
 * HAVE_AES_CBC:            Enable AES-CBC mode                   default: on
 * HAVE_AES_ECB:            Enable AES-ECB mode                   default: off
 * HAVE_AES_DECRYPT:        Enable AES decryption                 default: on
 * WOLFSSL_AES_COUNTER:     Enable AES-CTR mode                   default: off
 * WOLFSSL_AES_CFB:         Enable AES-CFB mode                   default: off
 * WOLFSSL_NO_AES_CFB_1_8:  Disable AES-CFB-1 and AES-CFB-8      default: off
 * WOLFSSL_AES_OFB:         Enable AES-OFB mode                   default: off
 * WOLFSSL_AES_DIRECT:      Enable direct AES encrypt/decrypt API default: off
 * WOLFSSL_AES_XTS:         Enable AES-XTS mode                   default: off
 * WOLFSSL_AES_CTS:         Enable AES-CTS (ciphertext stealing)  default: off
 * WOLFSSL_AES_SIV:         Enable AES-SIV (synthetic IV) mode    default: off
 * WOLFSSL_AESGCM_SIV:      Enable AES-GCM-SIV (RFC 8452) mode    default: off
 * WC_POLYVAL_W64_TABLE, WC_POLYVAL_W64_INT_MUL, WC_POLYVAL_W64_BIT,
 * WC_POLYVAL_W32_TABLE, WC_POLYVAL_W32_INT_MUL, WC_POLYVAL_W32_MASKED,
 * WC_POLYVAL_W32_BIT:      AES-GCM-SIV software POLYVAL multiply default: see
 *                           (define at most one): word64 4-bit     aes.c
 *                           table, integer multiply or bit-serial;
 *                           word32 4-bit table, integer multiply,
 *                           masked table scan or bit-serial.
 *                           Default: follows an explicitly chosen
 *                           GHASH; else integer multiply on 64-bit
 *                           CPUs and ARMv7E-M/v8-M Mainline with
 *                           DSP (e.g. Cortex-M4/M33); else table,
 *                           or (cache resistant) the GHASH
 *                           GCM_INT_MUL multiply
 * WOLFSSL_AES_EAX:         Enable AES-EAX AEAD mode              default: off
 * WOLFSSL_CMAC:            Enable AES-CMAC (RFC 4493)            default: off
 * HAVE_AESCCM:             Enable AES-CCM mode                   default: off
 * HAVE_AES_KEYWRAP:        Enable AES key wrap (RFC 3394)        default: off
 * WOLFSSL_AES_KEYWRAP_PADDING: AES key wrap padding (RFC 5649) default: off
 * WOLFSSL_AES_CBC_LENGTH_CHECKS: Validate CBC input length       default: on
 *
 * AES-GCM:
 * HAVE_AESGCM:             Enable AES-GCM mode                   default: off
 * HAVE_AESGCM_DECRYPT:     Keep AES-GCM decryption when          default: off
 *                           NO_AES_DECRYPT removes the rest of AES
 *                           decryption (GCM decryption is otherwise
 *                           built whenever HAVE_AES_DECRYPT is set)
 * WOLFSSL_AESGCM_STREAM:   Enable streaming AES-GCM API          default: off
 * WC_AESNI_GCM:            x86 AES-GCM asm in use, set by aes.c  (internal)
 * WC_AES_GCM_DEC_AUTH_EARLY: Authenticate tag before decryption  default: off
 * GCM_SMALL:               Small GCM table, saves memory         default: see
 *                           Default when cache resistant and the   settings.h
 *                           CPU multiply may be variable time
 *                           (WC_GCM_MUL_VAR_TIME in settings.h).
 * GCM_TABLE:               8-bit (256 entry, 4 KB per key) GCM   default: off
 *                           table, fastest, --enable-aesgcm=table
 * GCM_TABLE_4BIT:          4-bit (16 entry) GCM table. Not        default: see
 *                           cache-attack resistant. Default when   settings.h
 *                           cache resistance is off, with
 *                           Arm/PPC/RISC-V asm and for FIPS
 *                           before v7.
 * GCM_WORD32:              Use 32-bit word GCM implementation    default: off
 * GCM_WORD64:              Use 64-bit word GCM implementation    default: off
 *                           (32-bit words without a 64-bit type),
 *                           --enable-aesgcm=word
 * GCM_INT_MUL:             Table-free GHASH using integer        default: see
 *                           multiplies; cache-attack resistant     settings.h
 *                           when the CPU multiply is constant
 *                           time. Default when no GHASH is chosen
 *                           and WC_AES_GCM_GMULT_CACHE_RESIST is
 *                           set, unless WC_GCM_MUL_VAR_TIME.
 *                           --enable-aesgcm=intmul
 * GCM_INT_MUL_32_ONLY:     GCM_INT_MUL: use only 32x32->32        default: off
 *                           multiplies (MUL), not 32x32->64         (on for
 *                           (UMULL) or 64x64, on any CPU. For      M-profile
 *                           cores where those are not constant    without DSP)
 *                           time.
 * GCM_IM_64, GCM_IM_32W, GCM_IM_32:
 *                          GCM_INT_MUL multiply variant; chosen   default: see
 *                           in aes.h and recorded in options.h        aes.h
 *                           by configure and CMake.
 * GCM_GMULT_LEN:           GCM GMULT length optimization         default: off
 *
 * AES-XTS Stream:
 * WOLFSSL_AESXTS_STREAM:   Enable streaming AES-XTS API          default: off
 * WC_AESXTS_STREAM_NO_REQUEST_ACCOUNTING:
 *                           Disable XTS stream request accounting default: off
 * WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS:
 *                           Support both encrypt and decrypt keys default: off
 *                           simultaneously in XTS context
 *
 * Performance / Side-Channel:
 * WOLFSSL_AESNI:           Enable Intel AES-NI instructions      default: off
 * WOLFSSL_AESNI_BY4:       AES-NI 4-block parallel processing    default: off
 * WOLFSSL_AESNI_BY6:       AES-NI 6-block parallel processing    default: off
 * USE_INTEL_SPEEDUP:       Intel AVX/AVX2 for AES acceleration   default: off
 * USE_INTEL_SPEEDUP_FOR_AES:
                            Same as USE_INTEL_SPEEDUP, but scoped
                              to AES.                             default: off
 * WOLFSSL_AES_SMALL_TABLES: Use smaller AES S-box tables         default: off
 * WOLFSSL_AES_NO_UNROLL:   Disable AES round loop unrolling      default: off
 * WOLFSSL_AES_TOUCH_LINES: Touch all cache lines for             default: off
 *                           resistance; routes 32-bit Arm table   (on for
 *                           asm (Thumb-2/NO_HW_CRYPTO) to the C   RISC-V, and
 *                           core.                                 CTR_DRBG)
 *                           With WOLFSSL_DRBG_CTR it is on for the C table
 *                           AES and that 32-bit Arm asm, not with
 *                           WC_AES_BITSLICED or WC_NO_CACHE_RESISTANT (see
 *                           settings.h); WOLFSSL_AES_NO_TOUCH_LINES clears
 *                           those defaults.
 * WC_CACHE_LINE_SZ:        TOUCH_LINES stride; <= memory read     default: 64
 *                           width (8 on Cortex-M, 32 others)        x86_64
 * WOLFSSL_AES_TABLE_SECTION: Linker section for AES tables,       default: none
 *                           to keep them off the flash read path
 * WC_AES_BITSLICED:        Use bitsliced AES implementation      default: off
 * AES_GCM_GMULT_NCT:       GCM GMULT non-constant-time          default: off
 * AES_GCM_GMULT_NO_CACHE_RESIST:
 *                          Turn off WC_AES_GCM_GMULT_CACHE_RESIST: default: off
 *                           the default GHASH is GCM_TABLE_4BIT.
 *                           Also implied by WC_NO_CACHE_RESISTANT.
 * NO_WOLFSSL_ALLOC_ALIGN:  Disable aligned memory allocation     default: off
 * WOLFSSL_AES_REQUIRE_KEY_SET:
 *                          Reject mode calls made before a key    default: on,
 *                            is installed. Off automatically on      see aes.h
 *                            backends that replace the mode
 *                            entry points.
 * WOLFSSL_NO_AES_KEY_SET_CHECK:
 *                          Force the above check off              default: off
 *
 * Hardware Acceleration (AES-specific):
 * WC_ASYNC_ENABLE_AES:     Enable async AES operations           default: off
 * WOLFSSL_DEVCRYPTO_AES:   /dev/crypto AES acceleration          default: off
 * WOLFSSL_DEVCRYPTO_CBC:   /dev/crypto AES-CBC acceleration      default: off
 * WOLFSSL_KCAPI_AES:       Linux kernel crypto API for AES       default: off
 * WOLFSSL_NO_KCAPI_AES_CBC: Disable KCAPI AES-CBC                default: off
 * WOLFSSL_PSA_NO_AES:      Disable PSA AES                       default: off
 * WOLFSSL_SCE_NO_AES:      Disable Renesas SCE AES               default: off
 * NO_IMX6_CAAM_AES:        Disable i.MX6 CAAM AES               default: off
 * WOLFSSL_AFALG_XILINX_AES: AF_ALG Xilinx AES acceleration      default: off
 * NO_WOLFSSL_ESP32_CRYPT_AES: Disable ESP32 AES acceleration     default: off
 * STM32_CRYPTO_AES_ONLY:   STM32 AES-only crypto mode            default: off
 *
 * Debug:
 * WC_DEBUG_CIPHER_LIFECYCLE: Debug cipher init/free lifecycle     default: off
 * WOLFSSL_HW_METRICS:      Track hardware acceleration usage     default: off
 */

#define WC_FIPS_LL_CRYPTO
#define _WC_BUILDING_AES_C

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if !defined(NO_AES)

/* Tip: Locate the software cipher modes by searching for "Software AES" */

#if FIPS_VERSION3_GE(2,0,0)
    #if defined(USE_WINDOWS_API) && defined(_MSC_VER)
        #pragma code_seg(".fipsA$b")
        #pragma const_seg(".fipsB$b")
    #endif
#endif

#include <wolfssl/wolfcrypt/aes.h>

#ifdef WOLFSSL_AESNI
#include <wmmintrin.h>
#include <emmintrin.h>
#include <smmintrin.h>
#endif /* WOLFSSL_AESNI */

#include <wolfssl/wolfcrypt/cpuid.h>

/* Aligned allocation for heap contexts whose members carry alignment
 * attributes (Aes, Cmac): on 32-bit Arm, malloc may only return an
 * 8-byte-aligned pointer, so over-allocate, align, and keep the original
 * pointer for XFREE. Lives here because aes.c is compiled exactly where
 * the WC_ALLOC_* macros can be active: WOLFSSL_CMAC implies AES, so every
 * consumer (cmac.c, kdf.c, ssl_crypto.c, test.c) has this object linked. */
#if defined(WOLFSSL_USE_ALIGN) && defined(WC_ALIGNOF) && \
    !defined(WOLFSSL_TI_CRYPT)
WOLFSSL_API
void* wc_alloc_aligned(void* heap, size_t size, size_t align, int type)
{
    byte* raw = (byte*)XMALLOC(size + align - 1 + sizeof(void*), heap, type);
    wc_ptr_t p;

    if (raw == NULL)
        return NULL;
    p = ((wc_ptr_t)(raw + sizeof(void*)) + align - 1) &
        ~((wc_ptr_t)align - 1);
    ((void**)p)[-1] = raw;
    return (void*)p;
}

WOLFSSL_API
void wc_free_aligned(void* p, void* heap, int type)
{
    (void)heap;
    (void)type;
    if (p != NULL)
        XFREE(((void**)p)[-1], heap, type);
}
#endif

/* aarch64 claim for the NEON GHASH and the XTS block routine.  Other builds
 * expand these to nothing. */
/* gcmKeySet and nonceSet gate streaming GCM; both go off with the key, or
 * streaming would run with a stale H or the old key's counter state. */
#ifdef WOLFSSL_AESGCM_STREAM
    #define WC_AES_GCM_UNKEY(aes) \
        do { (aes)->gcmKeySet = 0; (aes)->nonceSet = 0; } while (0)
#else
    #define WC_AES_GCM_UNKEY(aes) WC_DO_NOTHING
#endif

#if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB) || \
    defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_XTS) || \
    defined(WOLFSSL_AES_CTS)
    #define WC_AES_RESET_LEFT(aes) do { (aes)->left = 0; } while (0)
#else
    #define WC_AES_RESET_LEFT(aes) WC_DO_NOTHING
#endif

#if defined(HAVE_AESGCM) && (defined(GCM_TABLE) || defined(GCM_TABLE_4BIT) || \
    defined(GCM_INT_MUL))
    #define WC_AES_GCM_WIPE_H(aes) do { \
            ForceZero((aes)->gcm.H, sizeof((aes)->gcm.H)); \
            ForceZero(&(aes)->gcm.M0, sizeof((aes)->gcm.M0)); \
        } while (0)
#elif defined(HAVE_AESGCM)
    #define WC_AES_GCM_WIPE_H(aes) \
        ForceZero((aes)->gcm.H, sizeof((aes)->gcm.H))
#else
    #define WC_AES_GCM_WIPE_H(aes) WC_DO_NOTHING
#endif

#if defined(__aarch64__) && defined(WOLFSSL_ARMASM)
    #define WC_AES_ARM64_SVR_BEGIN() SAVE_VECTOR_REGISTERS(return _svr_ret;)
    #define WC_AES_ARM64_SVR_END()   RESTORE_VECTOR_REGISTERS()
#else
    #define WC_AES_ARM64_SVR_BEGIN() WC_DO_NOTHING
    #define WC_AES_ARM64_SVR_END()   WC_DO_NOTHING
#endif

/* The 32-bit x86 GCM asm has text relocations the integrity hash cannot cover,
 * so 32-bit builds run the C GCM over AES-NI blocks. */
#if defined(WOLFSSL_AESNI) && !defined(WOLFSSL_X86_BUILD)
    #define WC_AESNI_GCM
#endif
/* The C GCM streaming path reaches vector code on aarch64 and on 32-bit x86
 * with AES-NI, so it holds the registers itself there. */
#if defined(__aarch64__) && defined(WOLFSSL_ARMASM)
    #define WC_AES_GCM_C_SVR_BEGIN() WC_AES_ARM64_SVR_BEGIN()
    #define WC_AES_GCM_C_SVR_END()   WC_AES_ARM64_SVR_END()
#elif defined(WOLFSSL_AESNI) && !defined(WC_AESNI_GCM)
    #ifdef WC_C_DYNAMIC_FALLBACK
    /* A refused claim drops this object to the C block and leaves it there; the
     * C path keeps its own key copy. */
    #define WC_AES_GCM_C_SVR_BEGIN()                                       \
        do { if (aes->use_aesni) {                                         \
                 if (SAVE_VECTOR_REGISTERS2() != 0)                        \
                     aes->use_aesni = 0;                                   \
             } } while (0)
    #else
    #define WC_AES_GCM_C_SVR_BEGIN()                                       \
        do { if (aes->use_aesni) { SAVE_VECTOR_REGISTERS(return _svr_ret;); } \
        } while (0)
    #endif
    #define WC_AES_GCM_C_SVR_END()                                         \
        do { if (aes->use_aesni) { RESTORE_VECTOR_REGISTERS(); } } while (0)
#else
    #define WC_AES_GCM_C_SVR_BEGIN() WC_DO_NOTHING
    #define WC_AES_GCM_C_SVR_END()   WC_DO_NOTHING
#endif

#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif

#ifdef WOLFSSL_NXP_HASHCRYPT_AES
    #include <wolfssl/wolfcrypt/port/nxp/hashcrypt_port.h>
#endif

#ifdef WOLFSSL_SECO_CAAM
#include <wolfssl/wolfcrypt/port/caam/wolfcaam.h>
#endif

#ifdef WOLFSSL_IMXRT_DCP
    #include <wolfssl/wolfcrypt/port/nxp/dcp_port.h>
#endif
#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_CRYPT)
    #include <wolfssl/wolfcrypt/port/nxp/se050_port.h>
#endif
#ifdef WOLFSSL_MICROCHIP_TA100
    #include <wolfssl/wolfcrypt/port/atmel/atmel.h>
#endif
#ifdef WOLFSSL_CMAC
    #include <wolfssl/wolfcrypt/cmac.h>
#endif

#if defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_AES)
    #include <wolfssl/wolfcrypt/port/psa/psa.h>
#endif

#if defined(WOLFSSL_MAX3266X) || defined(WOLFSSL_MAX3266X_OLD)
    #include <wolfssl/wolfcrypt/port/maxim/max3266x.h>
#ifdef MAX3266X_CB
    /* Revert back to SW so HW CB works */
    /* HW only works for AES: ECB, CBC, and partial via ECB for other modes */
    #include <wolfssl/wolfcrypt/port/maxim/max3266x-cryptocb.h>
    /* Turn off MAX3266X_AES in the context of this file when using CB */
    #undef MAX3266X_AES
#endif
#endif

#if (defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || \
     defined(WOLFSSL_CMAC)) && !defined(WOLFSSL_NO_AES_TAG_ASSOCIATION)

/* One tag length per key, per SP 800-38D 5.2.1.2, SP 800-38C 5.3 and
 * SP 800-38B 5.4. Once set, only a new key changes it.
 */
int wc_AesSetTagLen(Aes* aes, word32 tagLen)
{
    if (aes == NULL || tagLen == WC_NO_TAG_ASSOCIATION ||
            tagLen > WC_AES_BLOCK_SIZE) {
        return BAD_FUNC_ARG;
    }
    /* an associated length can be repeated, never changed or cleared */
    if (aes->tagLen != WC_NO_TAG_ASSOCIATION && tagLen != aes->tagLen) {
        return BAD_FUNC_ARG;
    }

    aes->tagLen = tagLen;

    return 0;
}

#endif /* a tag carrying mode, and not opted out */

#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM)

/* Ports that bring their own entry points enforce their own tag rules, so
 * they never call this and it is allowed to go unused. */
#ifndef WOLFSSL_NO_AES_TAG_ASSOCIATION

/* associates the length with the key on first use, then requires a match
 */
static WC_MAYBE_UNUSED int AesAssociateTagSz(Aes* aes, word32 authTagSz)
{
    if (aes == NULL) {
        return BAD_FUNC_ARG;
    }

    /* first use of the key fixes the length, per SP 800-38D 5.2.1.2,
     * SP 800-38C 5.3 and SP 800-38B 5.4 */
    if (aes->tagLen == WC_NO_TAG_ASSOCIATION) {
        aes->tagLen = authTagSz;
        return 0;
    }

    if (authTagSz != aes->tagLen) {
        WOLFSSL_MSG("AES tag size is not the one associated with the key");
        return BAD_FUNC_ARG;
    }

    return 0;
}

#else

/* opted out, so a caller may use any length the mode itself allows */
static WC_MAYBE_UNUSED int AesAssociateTagSz(Aes* aes, word32 authTagSz)
{
    (void)aes;
    (void)authTagSz;
    return 0;
}

#endif /* !WOLFSSL_NO_AES_TAG_ASSOCIATION */

#endif /* HAVE_AESGCM || HAVE_AESCCM */

#ifdef HAVE_AESGCM
#if !defined(NO_INLINE) && defined(__GNUC__) && !defined(__cplusplus)
/* Inline for callers here in aes.c, but a callable local function for outside
 * callers.  Don't use WC_INLINE unconditionally, because we can't count on
 * correct behavior beyond gcc/clang, and we don't want the WC_MAYBE_UNUSED
 * attribute in NO_INLINE builds.
 */
WC_INLINE
#endif
int wc_local_AesGcmCheckTagSz(word32 authTagSz) {
#ifdef WC_AES_GCM_ALLOW_NONSTANDARD_TAG_LENGTH
    #ifdef HAVE_FIPS
        #error WC_AES_GCM_ALLOW_NONSTANDARD_TAG_LENGTH not allowed with FIPS 140.
    #endif
    wc_static_assert(WOLFSSL_MIN_AUTH_TAG_SZ >= 4);
    if ((authTagSz < WOLFSSL_MIN_AUTH_TAG_SZ) ||
        (authTagSz > WC_AES_BLOCK_SIZE))
    {
        WOLFSSL_MSG("AES-GCM unsupported authTagSz");
        return BAD_FUNC_ARG;
    }
    else
        return 0;
#else
    /* A switch is actually better for the optimizer than most hand-rolled
     * equivalents, because it hands the compiler the exact value set and lets
     * it pick the best lowering per WOLFSSL_MIN_AUTH_TAG_SZ configuration.
     */
    switch (authTagSz) {
#if WOLFSSL_MIN_AUTH_TAG_SZ <= 4
    case 4:
#endif
#if WOLFSSL_MIN_AUTH_TAG_SZ <= 8
    case 8:
#endif
#if WOLFSSL_MIN_AUTH_TAG_SZ <= 12
    case 12:
#endif
#if WOLFSSL_MIN_AUTH_TAG_SZ <= 13
    case 13:
#endif
#if WOLFSSL_MIN_AUTH_TAG_SZ <= 14
    case 14:
#endif
#if WOLFSSL_MIN_AUTH_TAG_SZ <= 15
    case 15:
#endif
#if WOLFSSL_MIN_AUTH_TAG_SZ <= 16
    case 16:
#endif
        return 0;
    default:
        WOLFSSL_MSG("AES-GCM unsupported authTagSz");
        return BAD_FUNC_ARG;
    }
#endif
}
#endif /* HAVE_AESGCM */

#if defined(WOLFSSL_TI_CRYPT)
    #include <wolfcrypt/src/port/ti/ti-aes.c>

    #define AesEncrypt_preFetchOpt(aes, inBlock, outBlock, do_preFetch) \
        wc_AesEncryptDirect(aes, outBlock, inBlock)
    #define AesDecrypt_preFetchOpt(aes, inBlock, outBlock, do_preFetch) \
        wc_AesDecryptDirect(aes, outBlock, inBlock)
#else


#if defined(WOLFSSL_PSOC6_CRYPTO)
    #include <wolfssl/wolfcrypt/port/cypress/psoc6_crypto.h>
#endif /* WOLFSSL_PSOC6_CRYPTO */

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#ifdef WOLFSSL_IMX6_CAAM_BLOB
    /* case of possibly not using hardware acceleration for AES but using key
       blobs */
    #include <wolfssl/wolfcrypt/port/caam/wolfcaam.h>
#endif

#ifdef DEBUG_AESNI
    #include <stdio.h>
#endif

#ifdef _MSC_VER
    /* 4127 warning constant while(1)  */
    #pragma warning(disable: 4127)
#endif

#if (!defined(WOLFSSL_ARMASM) && FIPS_VERSION3_GE(6,0,0)) || \
    FIPS_VERSION3_GE(7,0,0)
    const unsigned int wolfCrypt_FIPS_aes_ro_sanity[2] =
                                                     { 0x1a2b3c4d, 0x00000002 };
    int wolfCrypt_FIPS_AES_sanity(void)
    {
        return 0;
    }
#endif

/* Select the base or the crypto-extension AES at run time on 32-bit Arm.  Same
 * test as WOLFSSL_ARM32_AES_HW_FLAGS in aes.h - which documents it - plus the
 * run-time detection needed to make the choice. */
#if defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
    !defined(WOLFSSL_ARMASM_THUMB2) && \
    !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) && \
    !defined(WOLFSSL_ARMASM_NO_BASE_IMPL) && defined(HAVE_CPUID_ARM32)
    #define WOLFSSL_ARM32_AES_DISPATCH
#endif

/* Arm T-table asm (Thumb-2 / NO_HW_CRYPTO, not AArch64) cannot honor
 * WOLFSSL_AES_TOUCH_LINES, so route AES through the C table core instead. */
#if defined(WOLFSSL_AES_TOUCH_LINES) && defined(WOLFSSL_ARMASM) && \
    !defined(__aarch64__) && \
    (defined(WOLFSSL_ARMASM_THUMB2) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO))
    #define WC_AES_TOUCH_LINES_C_CORE
#endif

/* The Arm base T-table assembly cannot honor WOLFSSL_AES_TOUCH_LINES; fail
 * rather than silently build the unmitigated lookup (dispatch, AArch64). */
#if defined(WOLFSSL_AES_TOUCH_LINES) && defined(WOLFSSL_ARMASM) && \
    !defined(WC_AES_TOUCH_LINES_C_CORE) && \
    !defined(WOLFSSL_ARMASM_NO_BASE_IMPL) && \
    !defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP)
    #error "WOLFSSL_AES_TOUCH_LINES needs the C table core; build with " \
           "WOLFSSL_ARMASM_THUMB2 or WOLFSSL_ARMASM_NO_HW_CRYPTO, or " \
           "without WOLFSSL_ARMASM on this target."
#endif

#if defined(STM32_CRYPTO) && !defined(WOLFSSL_STM32_BARE) && \
    !defined(WOLFSSL_STM32_CUBEMX)
/* Push one AES block through CRYP. CRYP_DataIn/Out work in 32-bit words,
 * so stage the caller's byte buffers through an aligned local. */
static WC_INLINE void wc_Stm32_CrypAesBlock(const byte* in, byte* out)
{
    uint32_t tmp[WC_AES_BLOCK_SIZE / sizeof(uint32_t)];

    XMEMCPY(tmp, in, WC_AES_BLOCK_SIZE);

    CRYP_DataIn(tmp[0]);
    CRYP_DataIn(tmp[1]);
    CRYP_DataIn(tmp[2]);
    CRYP_DataIn(tmp[3]);

    /* wait until the complete message has been processed */
    while (CRYP_GetFlagStatus(CRYP_FLAG_BUSY) != RESET) {}

    tmp[0] = CRYP_DataOut();
    tmp[1] = CRYP_DataOut();
    tmp[2] = CRYP_DataOut();
    tmp[3] = CRYP_DataOut();

    XMEMCPY(out, tmp, WC_AES_BLOCK_SIZE);
}
#endif

/* Define AES implementation includes and functions */
#if defined(STM32_CRYPTO) && !defined(WOLF_CRYPTO_CB_ONLY_AES)
     /* STM32F2/F4/F7/L4/L5/H7/WB55 hardware AES support for ECB, CBC, CTR and GCM modes */

#if defined(WOLFSSL_AES_DIRECT) || defined(HAVE_AESGCM) || defined(HAVE_AESCCM)

    static WARN_UNUSED_RESULT int wc_AesEncrypt(
        Aes* aes, const byte* inBlock, byte* outBlock)
    {
    #ifdef WOLFSSL_STM32_BARE
        /* Bare-metal driver handles mutex, clock and key/IV internally.
         * DHUK is routed via the crypto-callback framework, not here. */
        return wc_Stm32_Aes_Ecb(aes, outBlock, inBlock, WC_AES_BLOCK_SIZE, 1);
    #else
        int ret = 0;
    #ifdef WOLFSSL_STM32_CUBEMX
        CRYP_HandleTypeDef hcryp;
    #else
        CRYP_InitTypeDef cryptInit;
        CRYP_KeyInitTypeDef keyInit;
    #endif

#ifdef WC_DEBUG_CIPHER_LIFECYCLE
        ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
        if (ret < 0)
            return ret;
#endif

    #if defined(WOLFSSL_STM32_CUBEMX)
        ret = wc_Stm32_Aes_Init(aes, &hcryp, 0);
        if (ret != 0)
            return ret;

        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0)
            return ret;
        wc_Stm32_Aes_ClockOn();

    #if defined(STM32_HAL_V2)
        hcryp.Init.Algorithm  = CRYP_AES_ECB;
    #elif defined(STM32_CRYPTO_AES_ONLY)
        hcryp.Init.OperatingMode = CRYP_ALGOMODE_ENCRYPT;
        hcryp.Init.ChainingMode  = CRYP_CHAINMODE_AES_ECB;
        hcryp.Init.KeyWriteFlag  = CRYP_KEY_WRITE_ENABLE;
    #endif
        if (HAL_CRYP_Init(&hcryp) != HAL_OK) {
            ret = BAD_FUNC_ARG;
        }

        if (ret == 0) {
        #if defined(STM32_HAL_V2)
            ret = HAL_CRYP_Encrypt(&hcryp, (uint32_t*)inBlock, WC_AES_BLOCK_SIZE,
                (uint32_t*)outBlock, STM32_HAL_TIMEOUT);
        #elif defined(STM32_CRYPTO_AES_ONLY)
            ret = HAL_CRYPEx_AES(&hcryp, (uint8_t*)inBlock, WC_AES_BLOCK_SIZE,
                outBlock, STM32_HAL_TIMEOUT);
        #else
            ret = HAL_CRYP_AESECB_Encrypt(&hcryp, (uint8_t*)inBlock, WC_AES_BLOCK_SIZE,
                outBlock, STM32_HAL_TIMEOUT);
        #endif
            if (ret != HAL_OK) {
                ret = WC_TIMEOUT_E;
            }
            HAL_CRYP_DeInit(&hcryp);
        }

    #else /* Standard Peripheral Library */
        ret = wc_Stm32_Aes_Init(aes, &cryptInit, &keyInit);
        if (ret != 0)
            return ret;

        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0)
            return ret;

        /* reset registers to their default values */
        CRYP_DeInit();

        /* setup key */
        CRYP_KeyInit(&keyInit);

        /* set direction and mode */
        cryptInit.CRYP_AlgoDir  = CRYP_AlgoDir_Encrypt;
        cryptInit.CRYP_AlgoMode = CRYP_AlgoMode_AES_ECB;
        CRYP_Init(&cryptInit);

        /* enable crypto processor */
        CRYP_Cmd(ENABLE);

        /* flush IN/OUT FIFOs */
        CRYP_FIFOFlush();

        wc_Stm32_CrypAesBlock(inBlock, outBlock);

        /* disable crypto processor */
        CRYP_Cmd(DISABLE);
    #endif /* WOLFSSL_STM32_CUBEMX */
        wc_Stm32_Aes_Cleanup();
        wolfSSL_CryptHwMutexUnLock();

        return ret;
    #endif /* !WOLFSSL_STM32_BARE */
    }
#endif /* WOLFSSL_AES_DIRECT || HAVE_AESGCM || HAVE_AESCCM */

#ifdef HAVE_AES_DECRYPT
    #if defined(WOLFSSL_AES_DIRECT)
    static WARN_UNUSED_RESULT int wc_AesDecrypt(
        Aes* aes, const byte* inBlock, byte* outBlock)
    {
    #ifdef WOLFSSL_STM32_BARE
        /* DHUK is routed via the crypto-callback framework, not here. */
        return wc_Stm32_Aes_Ecb(aes, outBlock, inBlock, WC_AES_BLOCK_SIZE, 0);
    #else
        int ret = 0;
    #ifdef WOLFSSL_STM32_CUBEMX
        CRYP_HandleTypeDef hcryp;
    #else
        CRYP_InitTypeDef cryptInit;
        CRYP_KeyInitTypeDef keyInit;
    #endif

#ifdef WC_DEBUG_CIPHER_LIFECYCLE
        ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
        if (ret < 0)
            return ret;
#endif

    #if defined(WOLFSSL_STM32_CUBEMX)
        ret = wc_Stm32_Aes_Init(aes, &hcryp, 0);
        if (ret != 0)
            return ret;

        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0)
            return ret;
        wc_Stm32_Aes_ClockOn();

    #if defined(STM32_HAL_V2)
        hcryp.Init.Algorithm  = CRYP_AES_ECB;
    #elif defined(STM32_CRYPTO_AES_ONLY)
        hcryp.Init.OperatingMode = CRYP_ALGOMODE_KEYDERIVATION_DECRYPT;
        hcryp.Init.ChainingMode  = CRYP_CHAINMODE_AES_ECB;
        hcryp.Init.KeyWriteFlag  = CRYP_KEY_WRITE_ENABLE;
    #endif
        HAL_CRYP_Init(&hcryp);

    #if defined(STM32_HAL_V2)
        ret = HAL_CRYP_Decrypt(&hcryp, (uint32_t*)inBlock, WC_AES_BLOCK_SIZE,
            (uint32_t*)outBlock, STM32_HAL_TIMEOUT);
    #elif defined(STM32_CRYPTO_AES_ONLY)
        ret = HAL_CRYPEx_AES(&hcryp, (uint8_t*)inBlock, WC_AES_BLOCK_SIZE,
            outBlock, STM32_HAL_TIMEOUT);
    #else
        ret = HAL_CRYP_AESECB_Decrypt(&hcryp, (uint8_t*)inBlock, WC_AES_BLOCK_SIZE,
            outBlock, STM32_HAL_TIMEOUT);
    #endif
        if (ret != HAL_OK) {
            ret = WC_TIMEOUT_E;
        }
        HAL_CRYP_DeInit(&hcryp);

    #else /* Standard Peripheral Library */
        ret = wc_Stm32_Aes_Init(aes, &cryptInit, &keyInit);
        if (ret != 0)
            return ret;

        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0)
            return ret;

        /* reset registers to their default values */
        CRYP_DeInit();

        /* set direction and key */
        CRYP_KeyInit(&keyInit);
        cryptInit.CRYP_AlgoDir  = CRYP_AlgoDir_Decrypt;
        cryptInit.CRYP_AlgoMode = CRYP_AlgoMode_AES_Key;
        CRYP_Init(&cryptInit);

        /* enable crypto processor */
        CRYP_Cmd(ENABLE);

        /* wait until decrypt key has been initialized */
        while (CRYP_GetFlagStatus(CRYP_FLAG_BUSY) != RESET) {}

        /* set direction and mode */
        cryptInit.CRYP_AlgoDir  = CRYP_AlgoDir_Decrypt;
        cryptInit.CRYP_AlgoMode = CRYP_AlgoMode_AES_ECB;
        CRYP_Init(&cryptInit);

        /* enable crypto processor */
        CRYP_Cmd(ENABLE);

        /* flush IN/OUT FIFOs */
        CRYP_FIFOFlush();

        wc_Stm32_CrypAesBlock(inBlock, outBlock);

        /* disable crypto processor */
        CRYP_Cmd(DISABLE);
    #endif /* WOLFSSL_STM32_CUBEMX */
        wc_Stm32_Aes_Cleanup();
        wolfSSL_CryptHwMutexUnLock();

        return ret;
    #endif /* !WOLFSSL_STM32_BARE */
    }
    #endif /* WOLFSSL_AES_DIRECT */
#endif /* HAVE_AES_DECRYPT */

#elif defined(HAVE_COLDFIRE_SEC)
    /* Freescale Coldfire SEC support for CBC mode.
     * NOTE: no support for AES-CTR/GCM/CCM/Direct */
    #include "sec.h"
    #include "mcf5475_sec.h"
    #include "mcf5475_siu.h"
#elif defined(FREESCALE_LTC)
    #include "fsl_ltc.h"
    #if defined(FREESCALE_LTC_AES_GCM)
        #undef NEED_AES_TABLES
        #undef GCM_TABLE
    #endif

        /* if LTC doesn't have GCM, use software with LTC AES ECB mode */
        static WARN_UNUSED_RESULT int wc_AesEncrypt(
            Aes* aes, const byte* inBlock, byte* outBlock)
        {
            word32 keySize = 0;
            byte* key = (byte*)aes->key;
            int ret = wc_AesGetKeySize(aes, &keySize);
            if (ret != 0)
                return ret;

#ifdef WC_DEBUG_CIPHER_LIFECYCLE
            ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
            if (ret < 0)
                return ret;
#endif

            ret = wolfSSL_CryptHwMutexLock();
            if (ret != 0)
                return ret;
            LTC_AES_EncryptEcb(LTC_BASE, inBlock, outBlock, WC_AES_BLOCK_SIZE,
                key, keySize);
            wolfSSL_CryptHwMutexUnLock();
            return 0;
        }
        #ifdef HAVE_AES_DECRYPT
        static WARN_UNUSED_RESULT int wc_AesDecrypt(
            Aes* aes, const byte* inBlock, byte* outBlock)
        {
            word32 keySize = 0;
            byte* key = (byte*)aes->key;
            int ret = wc_AesGetKeySize(aes, &keySize);
            if (ret != 0)
                return ret;

#ifdef WC_DEBUG_CIPHER_LIFECYCLE
            ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
            if (ret < 0)
                return ret;
#endif

            ret = wolfSSL_CryptHwMutexLock();
            if (ret != 0)
                return ret;
            LTC_AES_DecryptEcb(LTC_BASE, inBlock, outBlock, WC_AES_BLOCK_SIZE,
                key, keySize, kLTC_EncryptKey);
            wolfSSL_CryptHwMutexUnLock();
            return 0;
        }
        #endif

#elif defined(WOLFSSL_PIC32MZ_CRYPT)

    #include <wolfssl/wolfcrypt/port/pic32/pic32mz-crypt.h>

    #if defined(HAVE_AESGCM) || defined(WOLFSSL_AES_DIRECT)
    static WARN_UNUSED_RESULT int wc_AesEncrypt(
        Aes* aes, const byte* inBlock, byte* outBlock)
    {
#ifdef WC_DEBUG_CIPHER_LIFECYCLE
        {
            int ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
            if (ret < 0)
                return ret;
        }
#endif
        /* Thread mutex protection handled in Pic32Crypto */
        return wc_Pic32AesCrypt(aes->key, aes->keylen, NULL, 0,
            outBlock, inBlock, WC_AES_BLOCK_SIZE,
            PIC32_ENCRYPTION, PIC32_ALGO_AES, PIC32_CRYPTOALGO_RECB);
    }
    #endif

    #if defined(HAVE_AES_DECRYPT) && defined(WOLFSSL_AES_DIRECT)
    static WARN_UNUSED_RESULT int wc_AesDecrypt(
        Aes* aes, const byte* inBlock, byte* outBlock)
    {
#ifdef WC_DEBUG_CIPHER_LIFECYCLE
        {
            int ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
            if (ret < 0)
                return ret;
        }
#endif
        /* Thread mutex protection handled in Pic32Crypto */
        return wc_Pic32AesCrypt(aes->key, aes->keylen, NULL, 0,
            outBlock, inBlock, WC_AES_BLOCK_SIZE,
            PIC32_DECRYPTION, PIC32_ALGO_AES, PIC32_CRYPTOALGO_RECB);
    }
    #endif

#elif defined(WOLFSSL_ESP32_CRYPT) && \
     !defined(NO_WOLFSSL_ESP32_CRYPT_AES)
    #include <esp_log.h>
    #include <wolfssl/wolfcrypt/port/Espressif/esp32-crypt.h>
    #define TAG "aes"

    /* We'll use SW for fallback:
     *   unsupported key lengths. (e.g. ESP32-S3)
     *   chipsets not implemented.
     *   hardware busy. */
    #define NEED_AES_TABLES
    #define NEED_AES_HW_FALLBACK
    #define NEED_SOFTWARE_AES_SETKEY
    #undef  WOLFSSL_AES_DIRECT
    #define WOLFSSL_AES_DIRECT

    /* Encrypt: If we choose to never have a fallback to SW: */
    #if !defined(NEED_AES_HW_FALLBACK) && \
        (defined(HAVE_AESGCM) || defined(WOLFSSL_AES_DIRECT))
    /* calling this one when NO_AES_192 is defined */
    static WARN_UNUSED_RESULT int wc_AesEncrypt(
        Aes* aes, const byte* inBlock, byte* outBlock)
    {
        int ret;

    #ifdef WC_DEBUG_CIPHER_LIFECYCLE
        ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
        if (ret < 0)
            return ret;
    #endif

        /* Thread mutex protection handled in esp_aes_hw_InUse */
    #ifdef NEED_AES_HW_FALLBACK
        if (wc_esp32AesSupportedKeyLen(aes)) {
            ret = wc_esp32AesEncrypt(aes, inBlock, outBlock);
        }
    #else
        ret = wc_esp32AesEncrypt(aes, inBlock, outBlock);
    #endif
        return ret;
    }
    #endif

    /* Decrypt: If we choose to never have a fallback to SW: */
    #if !defined(NEED_AES_HW_FALLBACK) && \
        (defined(HAVE_AES_DECRYPT) && defined(WOLFSSL_AES_DIRECT))
    static WARN_UNUSED_RESULT int wc_AesDecrypt(
        Aes* aes, const byte* inBlock, byte* outBlock)
    {
        int ret = 0;
#ifdef WC_DEBUG_CIPHER_LIFECYCLE
        ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
        if (ret < 0)
            return ret;
#endif
        /* Thread mutex protection handled in esp_aes_hw_InUse */
    #ifdef NEED_AES_HW_FALLBACK
        if (wc_esp32AesSupportedKeyLen(aes)) {
            ret = wc_esp32AesDecrypt(aes, inBlock, outBlock);
        }
        else {
            ret = wc_AesDecrypt_SW(aes, inBlock, outBlock);
        }
    #else
        /* if we don't need fallback, always use HW */
        ret = wc_esp32AesDecrypt(aes, inBlock, outBlock);
    #endif
        return ret;
    }
    #endif

#elif defined(WOLFSSL_AESNI)

    #define NEED_AES_TABLES

    /* Each platform needs to query info type 1 from cpuid to see if aesni is
     * supported. Also, let's setup a macro for proper linkage w/o ABI conflicts
     */

    #ifndef AESNI_ALIGN
        #define AESNI_ALIGN 16
    #endif

    /* Note that all write access to these static variables must be idempotent,
     * as arranged by Check_CPU_support_AES(), else they will be susceptible to
     * data races.  Don't use wolfSSL_Atomic_Uint here, to avoid atomic access
     * overhead on subsequent calls.
     */
    static int checkedAESNI = 0;
    static int haveAESNI = 0;
    static cpuid_flags_t intel_flags = WC_CPUID_INITIALIZER;

    static WARN_UNUSED_RESULT int Check_CPU_support_AES(void)
    {
        cpuid_get_flags_ex(&intel_flags);

        return IS_INTEL_AESNI(intel_flags) != 0;
    }


    /* tell C compiler these are asm functions in case any mix up of ABI underscore
       prefix between clang/gcc/llvm etc */
    #ifdef HAVE_AES_CBC
        void AES_CBC_encrypt_AESNI(const unsigned char* in, unsigned char* out,
                             unsigned char* ivec, unsigned long length,
                             const unsigned char* KS, int nr)
                             XASM_LINK("AES_CBC_encrypt_AESNI");

        #ifdef HAVE_AES_DECRYPT
            #if defined(WOLFSSL_AESNI_BY4) || defined(WOLFSSL_X86_BUILD)
                void AES_CBC_decrypt_AESNI_by4(const unsigned char* in, unsigned char* out,
                                         unsigned char* ivec, unsigned long length,
                                         const unsigned char* KS, int nr)
                                         XASM_LINK("AES_CBC_decrypt_AESNI_by4");
            #elif defined(WOLFSSL_AESNI_BY6)
                void AES_CBC_decrypt_AESNI_by6(const unsigned char* in, unsigned char* out,
                                         unsigned char* ivec, unsigned long length,
                                         const unsigned char* KS, int nr)
                                         XASM_LINK("AES_CBC_decrypt_AESNI_by6");
            #else /* WOLFSSL_AESNI_BYx */
                void AES_CBC_decrypt_AESNI_by8(const unsigned char* in, unsigned char* out,
                                         unsigned char* ivec, unsigned long length,
                                         const unsigned char* KS, int nr)
                                         XASM_LINK("AES_CBC_decrypt_AESNI_by8");
            #endif /* WOLFSSL_AESNI_BYx */
        #endif /* HAVE_AES_DECRYPT */
    #endif /* HAVE_AES_CBC */

    void AES_ECB_encrypt_AESNI(const unsigned char* in, unsigned char* out,
                         unsigned long length, const unsigned char* KS, int nr)
                         XASM_LINK("AES_ECB_encrypt_AESNI");

    #ifdef HAVE_AES_DECRYPT
        void AES_ECB_decrypt_AESNI(const unsigned char* in, unsigned char* out,
                             unsigned long length, const unsigned char* KS, int nr)
                             XASM_LINK("AES_ECB_decrypt_AESNI");
    #endif

    void AES_128_Key_Expansion_AESNI(const unsigned char* userkey,
                               unsigned char* key_schedule)
                               XASM_LINK("AES_128_Key_Expansion_AESNI");

    void AES_192_Key_Expansion_AESNI(const unsigned char* userkey,
                               unsigned char* key_schedule)
                               XASM_LINK("AES_192_Key_Expansion_AESNI");

    void AES_256_Key_Expansion_AESNI(const unsigned char* userkey,
                               unsigned char* key_schedule)
                               XASM_LINK("AES_256_Key_Expansion_AESNI");

#ifdef WOLFSSL_X86_64_BUILD
    #if defined(USE_INTEL_SPEEDUP_FOR_AES) && !defined(USE_INTEL_SPEEDUP)
        #define USE_INTEL_SPEEDUP
    #endif

    /* Wide ECB / CBC / CTR variants for x86_64.  They share the AES-NI key
     * schedule declared above and are selected at runtime from intel_flags.
     * AES_CBC_decrypt_AESNI is the single max-width path (the by4/by6/by8
     * variants are only used by the 32-bit x86 build). */
    #if defined(USE_INTEL_SPEEDUP)
        #ifndef HAVE_INTEL_AVX1
            #define HAVE_INTEL_AVX1
        #endif
        #if !defined(NO_AVX2_SUPPORT) && !defined(HAVE_INTEL_AVX2)
            #define HAVE_INTEL_AVX2
        #endif
        #if !defined(NO_VAES_SUPPORT) && !defined(HAVE_INTEL_VAES)
            #define HAVE_INTEL_VAES
        #endif
        /* The AVX512 AES kernels are VAES code. */
        #if !defined(NO_VAES_SUPPORT) && !defined(NO_AVX512_SUPPORT) && \
            !defined(HAVE_INTEL_AVX512)
            #define HAVE_INTEL_AVX512
        #endif

        /* VAES is available and worth using for AES on this CPU.  CPUs marked
         * CPUID_SLOW_VAES (Intel Arrow Lake and Lunar Lake) run the VAES code
         * no faster than the AVX2 / AES-NI code, so they use that instead.
         * Also used for the GCM-SIV POLYVAL selection. */
        #define AES_USE_VAES(f) \
            (IS_INTEL_VAES(f) && !IS_CPU_SLOW_VAES(f))

        /* Below this threshold the narrower path (AVX1 / AES-NI) is faster on
         * Zen 4 than the wide VAES/AVX512 path.  Verify and tune
         * per-microarchecture.
         */
        #ifndef WC_VAES_MIN_BLOCKS
            #define WC_VAES_MIN_BLOCKS 8
        #elif WC_VAES_MIN_BLOCKS < 1
            #error Invalid WC_VAES_MIN_BLOCKS
        #endif
        /* ECB/CBC/CTR/XTS: the wide ladder handles 2+ blocks in parallel and
         * only caches round keys once it pays off (>= 32B), so the wide path
         * beats the single-block AES-NI fallback from 2 blocks up; a lone block
         * stays on AES-NI. (Measured +8..+58% at 2-6 blocks on Zen5.) */
        #ifndef WC_VAES_ECB_MIN_BLOCKS
            #define WC_VAES_ECB_MIN_BLOCKS 2
        #elif WC_VAES_ECB_MIN_BLOCKS < 1
            #error Invalid WC_VAES_ECB_MIN_BLOCKS
        #endif
        /* GCM one-shot: AVX2 faster than wide below this (layout/setup, not
         * amortization); pure GMAC (sz==0) routes to AVX2 by construction.
         */
        #ifndef WC_VAES_GCM_MIN_BLOCKS
            #define WC_VAES_GCM_MIN_BLOCKS WC_VAES_MIN_BLOCKS
        #elif WC_VAES_GCM_MIN_BLOCKS < 1
            #error Invalid WC_VAES_GCM_MIN_BLOCKS
        #endif
    #endif

    void AES_CTR_encrypt_AESNI(const unsigned char* in, unsigned char* out,
        unsigned long length, const unsigned char* KS, int nr,
        unsigned char* ctr) XASM_LINK("AES_CTR_encrypt_AESNI");
    #ifdef HAVE_AES_DECRYPT
    void AES_CBC_decrypt_AESNI(const unsigned char* in, unsigned char* out,
        unsigned char* ivec, unsigned long length, const unsigned char* KS,
        int nr) XASM_LINK("AES_CBC_decrypt_AESNI");
    #endif

    #define AES_DECL_VARIANT(suff)                                            \
        void AES_ECB_encrypt_##suff(const unsigned char* in,                  \
            unsigned char* out, unsigned long length,                         \
            const unsigned char* KS, int nr)                                  \
            XASM_LINK("AES_ECB_encrypt_" #suff);                              \
        void AES_CBC_encrypt_##suff(const unsigned char* in,                  \
            unsigned char* out, unsigned char* ivec, unsigned long length,    \
            const unsigned char* KS, int nr)                                  \
            XASM_LINK("AES_CBC_encrypt_" #suff);                              \
        void AES_CTR_encrypt_##suff(const unsigned char* in,                  \
            unsigned char* out, unsigned long length,                         \
            const unsigned char* KS, int nr, unsigned char* ctr)              \
            XASM_LINK("AES_CTR_encrypt_" #suff)
    #ifdef HAVE_AES_DECRYPT
        #define AES_DECL_VARIANT_DEC(suff)                                    \
            void AES_ECB_decrypt_##suff(const unsigned char* in,              \
                unsigned char* out, unsigned long length,                     \
                const unsigned char* KS, int nr)                              \
                XASM_LINK("AES_ECB_decrypt_" #suff);                          \
            void AES_CBC_decrypt_##suff(const unsigned char* in,              \
                unsigned char* out, unsigned char* ivec,                      \
                unsigned long length, const unsigned char* KS, int nr)        \
                XASM_LINK("AES_CBC_decrypt_" #suff)
    #else
        #define AES_DECL_VARIANT_DEC(suff) /* no decrypt */
    #endif

    #ifdef HAVE_INTEL_AVX1
        AES_DECL_VARIANT(avx1);
        AES_DECL_VARIANT_DEC(avx1);
    #endif
    #ifdef HAVE_INTEL_VAES
        AES_DECL_VARIANT(vaes);
        AES_DECL_VARIANT_DEC(vaes);
    #endif
    #ifdef HAVE_INTEL_AVX512
        AES_DECL_VARIANT(avx512);
        AES_DECL_VARIANT_DEC(avx512);
    #endif

    /* Pick the widest available implementation at runtime.  Callers must
     * already be inside a VECTOR_REGISTERS_PUSH / SAVE_VECTOR_REGISTERS
     * region (all bulk AES-NI call sites are). */
    #ifdef HAVE_AES_ECB
    static WC_INLINE void AesEcbEncryptBlocks(const unsigned char* in,
        unsigned char* out, word32 sz, const unsigned char* key, int nr)
    {
    #ifdef HAVE_INTEL_AVX512
        if ((sz >= WC_AES_BLOCK_SIZE * WC_VAES_ECB_MIN_BLOCKS) &&
            IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_ECB_encrypt_avx512(in, out, sz, key, nr);
        }
        else
    #endif
    #ifdef HAVE_INTEL_VAES
        if ((sz >= WC_AES_BLOCK_SIZE * WC_VAES_ECB_MIN_BLOCKS) &&
            IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_ECB_encrypt_vaes(in, out, sz, key, nr);
        }
        else
    #endif
    #ifdef HAVE_INTEL_AVX1
        if (IS_INTEL_AVX1(intel_flags)) {
            AES_ECB_encrypt_avx1(in, out, sz, key, nr);
        }
        else
    #endif
        {
            AES_ECB_encrypt_AESNI(in, out, sz, key, nr);
        }
    }
    #endif /* HAVE_AES_ECB */

    #if defined(HAVE_AES_ECB) && defined(HAVE_AES_DECRYPT)
    static WC_INLINE void AesEcbDecryptBlocks(const unsigned char* in,
        unsigned char* out, word32 sz, const unsigned char* key, int nr)
    {
    #ifdef HAVE_INTEL_AVX512
        if ((sz >= WC_AES_BLOCK_SIZE * WC_VAES_ECB_MIN_BLOCKS) &&
            IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_ECB_decrypt_avx512(in, out, sz, key, nr);
        }
        else
    #endif
    #ifdef HAVE_INTEL_VAES
        if ((sz >= WC_AES_BLOCK_SIZE * WC_VAES_ECB_MIN_BLOCKS) &&
            IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_ECB_decrypt_vaes(in, out, sz, key, nr);
        }
        else
    #endif
    #ifdef HAVE_INTEL_AVX1
        if (IS_INTEL_AVX1(intel_flags)) {
            AES_ECB_decrypt_avx1(in, out, sz, key, nr);
        }
        else
    #endif
        {
            AES_ECB_decrypt_AESNI(in, out, sz, key, nr);
        }
    }
    #endif /* HAVE_AES_ECB && HAVE_AES_DECRYPT */

    #ifdef HAVE_AES_CBC
    static WC_MAYBE_UNUSED WC_INLINE void AesCbcEncryptBlocks(const unsigned char* in,
        unsigned char* out, unsigned char* iv, word32 sz,
        const unsigned char* key, int nr)
    {
    #ifdef HAVE_INTEL_AVX512
        if ((sz >= WC_AES_BLOCK_SIZE * WC_VAES_ECB_MIN_BLOCKS) &&
            IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_CBC_encrypt_avx512(in, out, iv, sz, key, nr);
        }
        else
    #endif
    #ifdef HAVE_INTEL_VAES
        if ((sz >= WC_AES_BLOCK_SIZE * WC_VAES_ECB_MIN_BLOCKS) &&
            IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_CBC_encrypt_vaes(in, out, iv, sz, key, nr);
        }
        else
    #endif
    #ifdef HAVE_INTEL_AVX1
        if (IS_INTEL_AVX1(intel_flags)) {
            AES_CBC_encrypt_avx1(in, out, iv, sz, key, nr);
        }
        else
    #endif
        {
            AES_CBC_encrypt_AESNI(in, out, iv, sz, key, nr);
        }
    }
    #endif /* HAVE_AES_CBC */

    #ifdef HAVE_AES_DECRYPT
    static WC_MAYBE_UNUSED WC_INLINE void AesCbcDecryptBlocks(const unsigned char* in,
        unsigned char* out, unsigned char* iv, word32 sz,
        const unsigned char* key, int nr)
    {
    #ifdef HAVE_INTEL_AVX512
        if ((sz >= WC_AES_BLOCK_SIZE * WC_VAES_ECB_MIN_BLOCKS) &&
            IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_CBC_decrypt_avx512(in, out, iv, sz, key, nr);
        }
        else
    #endif
    #ifdef HAVE_INTEL_VAES
        if ((sz >= WC_AES_BLOCK_SIZE * WC_VAES_ECB_MIN_BLOCKS) &&
            IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_CBC_decrypt_vaes(in, out, iv, sz, key, nr);
        }
        else
    #endif
    #ifdef HAVE_INTEL_AVX1
        if (IS_INTEL_AVX1(intel_flags)) {
            AES_CBC_decrypt_avx1(in, out, iv, sz, key, nr);
        }
        else
    #endif
        {
            AES_CBC_decrypt_AESNI(in, out, iv, sz, key, nr);
        }
    }
    #endif /* HAVE_AES_DECRYPT */

    #ifdef WOLFSSL_AES_COUNTER
    static WC_INLINE void AesCtrEncryptBlocks(const unsigned char* in,
        unsigned char* out, word32 sz, const unsigned char* key, int nr,
        unsigned char* ctr)
    {
    #ifdef HAVE_INTEL_AVX512
        if ((sz >= WC_AES_BLOCK_SIZE * WC_VAES_ECB_MIN_BLOCKS) &&
            IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_CTR_encrypt_avx512(in, out, sz, key, nr, ctr);
        }
        else
    #endif
    #ifdef HAVE_INTEL_VAES
        if ((sz >= WC_AES_BLOCK_SIZE * WC_VAES_ECB_MIN_BLOCKS) &&
            IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_CTR_encrypt_vaes(in, out, sz, key, nr, ctr);
        }
        else
    #endif
    #ifdef HAVE_INTEL_AVX1
        if (IS_INTEL_AVX1(intel_flags)) {
            AES_CTR_encrypt_avx1(in, out, sz, key, nr, ctr);
        }
        else
    #endif
        {
            AES_CTR_encrypt_AESNI(in, out, sz, key, nr, ctr);
        }
    }
    #endif /* WOLFSSL_AES_COUNTER */
#endif /* WOLFSSL_X86_64_BUILD */


    static WARN_UNUSED_RESULT int AES_set_encrypt_key_AESNI(
        const unsigned char *userKey, const int bits, Aes* aes)
    {
        int ret;

        ASSERT_SAVED_VECTOR_REGISTERS();

        if (!userKey || !aes)
            return BAD_FUNC_ARG;

        switch (bits) {
            case 128:
               AES_128_Key_Expansion_AESNI (userKey,(byte*)aes->key); aes->rounds = 10;
               return 0;
            case 192:
               AES_192_Key_Expansion_AESNI (userKey,(byte*)aes->key); aes->rounds = 12;
               return 0;
            case 256:
               AES_256_Key_Expansion_AESNI (userKey,(byte*)aes->key); aes->rounds = 14;
               return 0;
            default:
                ret = BAD_FUNC_ARG;
        }

        return ret;
    }

    #ifdef HAVE_AES_DECRYPT
        static WARN_UNUSED_RESULT int AES_set_decrypt_key_AESNI(
            const unsigned char* userKey, const int bits, Aes* aes)
        {
            word32 nr;
            WC_DECLARE_VAR(temp_key, Aes, 1, 0);
            __m128i *Key_Schedule;
            __m128i *Temp_Key_Schedule;

            ASSERT_SAVED_VECTOR_REGISTERS();

            if (!userKey || !aes)
                return BAD_FUNC_ARG;

#ifdef WOLFSSL_SMALL_STACK
            if ((temp_key = WC_ALLOC_AES(aes->heap)) == NULL)
                return MEMORY_E;
#endif

            if (AES_set_encrypt_key_AESNI(userKey,bits,temp_key)
                == WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
                ForceZero(temp_key, sizeof(Aes));
#ifdef WOLFSSL_SMALL_STACK
                WC_FREE_AES(temp_key, aes->heap);
#endif
                return BAD_FUNC_ARG;
            }

            Key_Schedule = (__m128i*)aes->key;
            Temp_Key_Schedule = (__m128i*)temp_key->key;

            nr = temp_key->rounds;
            aes->rounds = nr;

            Key_Schedule[nr] = Temp_Key_Schedule[0];
            Key_Schedule[nr-1] = _mm_aesimc_si128(Temp_Key_Schedule[1]);
            Key_Schedule[nr-2] = _mm_aesimc_si128(Temp_Key_Schedule[2]);
            Key_Schedule[nr-3] = _mm_aesimc_si128(Temp_Key_Schedule[3]);
            Key_Schedule[nr-4] = _mm_aesimc_si128(Temp_Key_Schedule[4]);
            Key_Schedule[nr-5] = _mm_aesimc_si128(Temp_Key_Schedule[5]);
            Key_Schedule[nr-6] = _mm_aesimc_si128(Temp_Key_Schedule[6]);
            Key_Schedule[nr-7] = _mm_aesimc_si128(Temp_Key_Schedule[7]);
            Key_Schedule[nr-8] = _mm_aesimc_si128(Temp_Key_Schedule[8]);
            Key_Schedule[nr-9] = _mm_aesimc_si128(Temp_Key_Schedule[9]);

            if (nr>10) {
                Key_Schedule[nr-10] = _mm_aesimc_si128(Temp_Key_Schedule[10]);
                Key_Schedule[nr-11] = _mm_aesimc_si128(Temp_Key_Schedule[11]);
            }

            if (nr>12) {
                Key_Schedule[nr-12] = _mm_aesimc_si128(Temp_Key_Schedule[12]);
                Key_Schedule[nr-13] = _mm_aesimc_si128(Temp_Key_Schedule[13]);
            }

            Key_Schedule[0] = Temp_Key_Schedule[nr];

            /* temp_key holds the expanded key schedule
             * (ISO/IEC 19790:2012 7.9.7). */
            ForceZero(temp_key, sizeof(Aes));
#ifdef WOLFSSL_SMALL_STACK
            WC_FREE_AES(temp_key, aes->heap);
#endif

            return 0;
        }
    #endif /* HAVE_AES_DECRYPT */

#elif defined(WOLFSSL_ARMASM) && !defined(WC_AES_TOUCH_LINES_C_CORE)
/* aes->key holds the Arm key schedule only when this backend is selected. */
#define WC_AES_USE_ARMASM

/* WOLFSSL_ARM32_AES_DISPATCH - run-time selection between the base and the
 * crypto-extension AES on 32-bit Arm - is defined at the top of this file.  See
 * WOLFSSL_ARM32_AES_HW_FLAGS in aes.h for how the two relate. */

#if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
static cpuid_flags_t cpuid_flags = WC_CPUID_INITIALIZER;

static void Check_CPU_support_HwCrypto(Aes* aes)
{
    if (cpuid_flags == WC_CPUID_INITIALIZER)
        cpuid_get_flags_ex(&cpuid_flags);
    aes->use_aes_hw_crypto = IS_AARCH64_AES(cpuid_flags);
#ifdef HAVE_AESGCM
    aes->use_pmull_hw_crypto = IS_AARCH64_PMULL(cpuid_flags);
    aes->use_sha3_hw_crypto = IS_AARCH64_SHA3(cpuid_flags);
#endif
}
#elif defined(WOLFSSL_ARM32_AES_DISPATCH)
static cpuid_flags_t cpuid_flags = WC_CPUID_INITIALIZER;

/* Record on the Aes object whether this CPU implements the Armv8 AES and PMULL
 * crypto-extension instructions, so the per-operation code can select the
 * crypto or the base assembly at run time.  Called from key setup.
 *
 * @param [in, out] aes  AES object whose use_aes_hw_crypto /
 *                       use_pmull_hw_crypto flags are set. */
static void Check_CPU_support_HwCrypto(Aes* aes)
{
    if (cpuid_flags == WC_CPUID_INITIALIZER)
        cpuid_get_flags_ex(&cpuid_flags);
#ifdef HAVE_AESGCM
    aes->use_pmull_hw_crypto = IS_ARM32_PMULL(cpuid_flags);
    /* The crypto and base AES key schedules are incompatible.  When PMULL is
     * absent, AES-GCM (and AES-GCM-SIV) fall back to the base (software) path,
     * which drives its AES through the base AES_ECB_encrypt and so needs the
     * base key schedule.  Only take the crypto AES path when PMULL is present
     * too, so the whole cipher stays consistent.  (A CPU implementing AES but
     * not PMULL is rare - the crypto extension provides them together.) */
    aes->use_aes_hw_crypto = IS_ARM32_AES(cpuid_flags) &&
                             aes->use_pmull_hw_crypto;
#else
    aes->use_aes_hw_crypto = IS_ARM32_AES(cpuid_flags);
#endif
}
#endif /* (__aarch64__ && !WOLFSSL_ARMASM_NO_HW_CRYPTO) ||
        * WOLFSSL_ARM32_AES_DISPATCH */

/* A kernel build must hold the vector registers around the 32-bit Arm asm. */
#if !defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
    /* Every 32-bit Arm asm call returns a status, so a failed vector-register
     * save is reported instead of the work being skipped silently. */
    #define WC_AES32_SVR_BEGIN()                                        \
        do {                                                            \
            int _svr = SAVE_VECTOR_REGISTERS2();                        \
            if (_svr != 0) return _svr;                                 \
        } while (0)
    #define WC_AES32_SVR_END()  RESTORE_VECTOR_REGISTERS()
    static WC_INLINE int wc_svr_AES_set_key_AARCH32(const byte* userKey,
        int keylen, byte* key, int dir) {
        WC_AES32_SVR_BEGIN();
        AES_set_key_AARCH32(userKey, keylen, key, dir);
        WC_AES32_SVR_END();
        return 0;
    }
    static WC_INLINE int wc_svr_AES_encrypt_AARCH32(const byte* inBlock,
        byte* outBlock, byte* key, int nr) {
        WC_AES32_SVR_BEGIN();
        AES_encrypt_AARCH32(inBlock, outBlock, key, nr);
        WC_AES32_SVR_END();
        return 0;
    }
    static WC_INLINE int wc_svr_AES_decrypt_AARCH32(const byte* inBlock,
        byte* outBlock, byte* key, int nr) {
        WC_AES32_SVR_BEGIN();
        AES_decrypt_AARCH32(inBlock, outBlock, key, nr);
        WC_AES32_SVR_END();
        return 0;
    }
    static WC_INLINE int wc_svr_AES_encrypt_blocks_AARCH32(const byte* in,
        byte* out, word32 sz, byte* key, int nr) {
        WC_AES32_SVR_BEGIN();
        AES_encrypt_blocks_AARCH32(in, out, sz, key, nr);
        WC_AES32_SVR_END();
        return 0;
    }
    static WC_INLINE int wc_svr_AES_decrypt_blocks_AARCH32(const byte* in,
        byte* out, word32 sz, byte* key, int nr) {
        WC_AES32_SVR_BEGIN();
        AES_decrypt_blocks_AARCH32(in, out, sz, key, nr);
        WC_AES32_SVR_END();
        return 0;
    }
    static WC_INLINE int wc_svr_AES_CBC_encrypt_AARCH32(const byte* in,
        byte* out, word32 sz, byte* reg, byte* key, int rounds) {
        WC_AES32_SVR_BEGIN();
        AES_CBC_encrypt_AARCH32(in, out, sz, reg, key, rounds);
        WC_AES32_SVR_END();
        return 0;
    }
    static WC_INLINE int wc_svr_AES_CBC_decrypt_AARCH32(const byte* in,
        byte* out, word32 sz, byte* reg, byte* key, int rounds) {
        WC_AES32_SVR_BEGIN();
        AES_CBC_decrypt_AARCH32(in, out, sz, reg, key, rounds);
        WC_AES32_SVR_END();
        return 0;
    }
    static WC_INLINE int wc_svr_AES_CTR_encrypt_AARCH32(const byte* in,
        byte* out, word32 sz, byte* reg, byte* key, byte* tmp, word32* left,
        word32 rounds) {
        WC_AES32_SVR_BEGIN();
        AES_CTR_encrypt_AARCH32(in, out, sz, reg, key, tmp, left, rounds);
        WC_AES32_SVR_END();
        return 0;
    }
    static WC_INLINE int wc_svr_AES_GCM_set_key_AARCH32(const byte* nonce,
        const byte* key, byte* gcm_h, int nr) {
        WC_AES32_SVR_BEGIN();
        AES_GCM_set_key_AARCH32(nonce, key, gcm_h, nr);
        WC_AES32_SVR_END();
        return 0;
    }
    static WC_INLINE int wc_svr_AES_GCM_encrypt_AARCH32(const byte* in,
        byte* out, word32 sz, const byte* nonce, word32 nonceSz, byte* tag,
        word32 tagSz, const byte* aad, word32 aadSz, byte* key, byte* gcm_h,
        byte* tmp, byte* reg, int nr) {
        WC_AES32_SVR_BEGIN();
        AES_GCM_encrypt_AARCH32(in, out, sz, nonce, nonceSz, tag, tagSz, aad,
            aadSz, key, gcm_h, tmp, reg, nr);
        WC_AES32_SVR_END();
        return 0;
    }
    static WC_INLINE int wc_svr_AES_GCM_decrypt_AARCH32(const byte* in,
        byte* out, word32 sz, const byte* nonce, word32 nonceSz, const byte* tag,
        word32 tagSz, const byte* aad, word32 aadSz, byte* key, byte* gcm_h,
        byte* tmp, byte* reg, int nr) {
        int _ret;
        WC_AES32_SVR_BEGIN();
        _ret = AES_GCM_decrypt_AARCH32(in, out, sz, nonce, nonceSz, tag, tagSz,
            aad, aadSz, key, gcm_h, tmp, reg, nr);
        WC_AES32_SVR_END();
        return _ret;
    }
    #define AES_set_key_AARCH32        wc_svr_AES_set_key_AARCH32
    #define AES_encrypt_AARCH32        wc_svr_AES_encrypt_AARCH32
    #define AES_decrypt_AARCH32        wc_svr_AES_decrypt_AARCH32
    #define AES_encrypt_blocks_AARCH32 wc_svr_AES_encrypt_blocks_AARCH32
    #define AES_decrypt_blocks_AARCH32 wc_svr_AES_decrypt_blocks_AARCH32
    #define AES_CBC_encrypt_AARCH32    wc_svr_AES_CBC_encrypt_AARCH32
    #define AES_CBC_decrypt_AARCH32    wc_svr_AES_CBC_decrypt_AARCH32
    #define AES_CTR_encrypt_AARCH32    wc_svr_AES_CTR_encrypt_AARCH32
    #define AES_GCM_set_key_AARCH32    wc_svr_AES_GCM_set_key_AARCH32
    #define AES_GCM_encrypt_AARCH32    wc_svr_AES_GCM_encrypt_AARCH32
    #define AES_GCM_decrypt_AARCH32    wc_svr_AES_GCM_decrypt_AARCH32
    #ifdef WOLFSSL_AES_XTS
    static WC_INLINE int wc_svr_AES_XTS_encrypt_AARCH32(const byte* in,
        byte* out, word32 sz, const byte* i, byte* key, byte* key2, byte* tmp,
        int nr) {
        WC_AES32_SVR_BEGIN();
        AES_XTS_encrypt_AARCH32(in, out, sz, i, key, key2, tmp, nr);
        WC_AES32_SVR_END();
        return 0;
    }
    static WC_INLINE int wc_svr_AES_XTS_decrypt_AARCH32(const byte* in,
        byte* out, word32 sz, const byte* i, byte* key, byte* key2, byte* tmp,
        int nr) {
        WC_AES32_SVR_BEGIN();
        AES_XTS_decrypt_AARCH32(in, out, sz, i, key, key2, tmp, nr);
        WC_AES32_SVR_END();
        return 0;
    }
    #define AES_XTS_encrypt_AARCH32    wc_svr_AES_XTS_encrypt_AARCH32
    #define AES_XTS_decrypt_AARCH32    wc_svr_AES_XTS_decrypt_AARCH32
    #endif /* WOLFSSL_AES_XTS */
#endif /* !__aarch64__ && !WOLFSSL_ARMASM_NO_HW_CRYPTO */

#if defined(WOLFSSL_AES_DIRECT) || defined(HAVE_AESCCM) || \
    defined(WOLFSSL_AESGCM_STREAM) || defined(WOLFSSL_AESGCM_SIV)
static WARN_UNUSED_RESULT int wc_AesEncrypt(Aes* aes, const byte* inBlock,
    byte* outBlock)
{
#ifndef WOLFSSL_ARMASM_NO_HW_CRYPTO
#if !defined(__aarch64__)
#ifdef WOLFSSL_ARM32_AES_DISPATCH
    if (aes->use_aes_hw_crypto) {
        int _svr_ret = AES_encrypt_AARCH32(inBlock, outBlock, (byte*)aes->key,
            (int)aes->rounds);
        if (_svr_ret != 0) {
            return _svr_ret;
        }
    }
    else
#else
    {
        int _svr_ret = AES_encrypt_AARCH32(inBlock, outBlock, (byte*)aes->key,
            (int)aes->rounds);
        if (_svr_ret != 0) {
            return _svr_ret;
        }
    }
#endif /* WOLFSSL_ARM32_AES_DISPATCH */
#else
    if (aes->use_aes_hw_crypto) {
        AES_encrypt_AARCH64(inBlock, outBlock, (byte*)aes->key,
           (int)aes->rounds);
    }
    else
#endif /* !__aarch64__ */
#endif /* !WOLFSSL_ARMASM_NO_HW_CRYPTO */
#if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON) && \
    defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP)
    {
        AES_ECB_encrypt_NEON(inBlock, outBlock, WC_AES_BLOCK_SIZE,
            (const unsigned char*)aes->key, aes->rounds);
    }
#elif defined(__aarch64__) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || \
      defined(WOLFSSL_ARM32_AES_DISPATCH)
    {
        AES_ECB_encrypt(inBlock, outBlock, WC_AES_BLOCK_SIZE, (byte*)aes->key,
            (int)aes->rounds);
    }
#endif

    return 0;
}
#endif

#if defined(HAVE_AES_DECRYPT) && defined(WOLFSSL_AES_DIRECT)
static WARN_UNUSED_RESULT int wc_AesDecrypt(Aes* aes, const byte* inBlock,
    byte* outBlock)
{
#ifndef WOLFSSL_ARMASM_NO_HW_CRYPTO
#if !defined(__aarch64__)
#ifdef WOLFSSL_ARM32_AES_DISPATCH
    if (aes->use_aes_hw_crypto) {
        int _svr_ret = AES_decrypt_AARCH32(inBlock, outBlock, (byte*)aes->key,
            (int)aes->rounds);
        if (_svr_ret != 0) {
            return _svr_ret;
        }
    }
    else
#else
    {
        int _svr_ret = AES_decrypt_AARCH32(inBlock, outBlock, (byte*)aes->key,
            (int)aes->rounds);
        if (_svr_ret != 0) {
            return _svr_ret;
        }
    }
#endif /* WOLFSSL_ARM32_AES_DISPATCH */
#else
    if (aes->use_aes_hw_crypto) {
        AES_decrypt_AARCH64(inBlock, outBlock, (byte*)aes->key,
            (int)aes->rounds);
    }
    else
#endif /* !__aarch64__ */
#endif /* !WOLFSSL_ARMASM_NO_HW_CRYPTO */
#if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON) && \
    defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP)
    {
        AES_ECB_decrypt_NEON(inBlock, outBlock, WC_AES_BLOCK_SIZE,
            (byte*)aes->key, (int)aes->rounds);
    }
#elif defined(__aarch64__) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || \
      defined(WOLFSSL_ARM32_AES_DISPATCH)
    {
        AES_ECB_decrypt(inBlock, outBlock, WC_AES_BLOCK_SIZE, (byte*)aes->key,
            (int)aes->rounds);
    }
#endif
    return 0;
}
#endif /* HAVE_AES_DECRYPT && WOLFSSL_AES_DIRECT */

#elif (defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))

#if defined(WOLFSSL_PPC64_ASM) && defined(WOLFSSL_PPC64_ASM_CRYPTO)
/* POWER8+ has vector AES (vcipher/vncipher...) instructions.  When built in,
 * select the "_crypto" implementations at run time if the CPU supports them.
 *
 * A run-time flag with direct calls is used rather than a function pointer: an
 * indirect call would require an ELFv1 function descriptor, whereas direct
 * calls work under both the ELFv1 and ELFv2 ABIs.  The dispatch is expressed as
 * self-referential macros - the base name inside each macro is not re-expanded
 * (C99 6.10.3.4), so it names the real base function.  In a PPC build the ARM
 * branches that also call these names are #if'd out, so only the live PPC call
 * sites are redirected. */

/* Resolved dispatch decision (0 = base, 1 = vector-crypto).  The write here is
 * idempotent so a benign concurrent double-write is harmless.  Avoid atomic for
 * this, as for intel_flags above, to avoid unnecessary expensive reads. */
static int aes_ppc64_use_crypto = 0;

/* True when the CPU supports the vector-crypto instructions. */
#define AES_PPC64_USE_CRYPTO()   (aes_ppc64_use_crypto != 0)

/* Check and set the decision together (as Check_CPU_support_AES/HwCrypto do);
 * called from the key-setup path before any AES_*_crypto use. */
static void Aes_SetCrypto(void)
{
    static cpuid_flags_t cpu_flags = WC_CPUID_INITIALIZER;
    if (cpu_flags == WC_CPUID_INITIALIZER)
        cpuid_get_flags_ex(&cpu_flags);
    aes_ppc64_use_crypto = (IS_PPC64_VEC_CRYPTO(cpu_flags) != 0);
}

#define AES_set_encrypt_key(key, len, ks)                                     \
    (AES_PPC64_USE_CRYPTO() ?                                               \
        AES_set_encrypt_key_crypto((key), (len), (ks)) :                      \
        AES_set_encrypt_key((key), (len), (ks)))
#define AES_invert_key(ks, rounds)                                            \
    (AES_PPC64_USE_CRYPTO() ?                                               \
        AES_invert_key_crypto((ks), (rounds)) :                              \
        AES_invert_key((ks), (rounds)))
#define AES_ECB_encrypt(in, out, len, ks, nr)                                 \
    (AES_PPC64_USE_CRYPTO() ?                                               \
        AES_ECB_encrypt_crypto((in), (out), (len), (ks), (nr)) :              \
        AES_ECB_encrypt((in), (out), (len), (ks), (nr)))
#define AES_ECB_decrypt(in, out, len, ks, nr)                                 \
    (AES_PPC64_USE_CRYPTO() ?                                               \
        AES_ECB_decrypt_crypto((in), (out), (len), (ks), (nr)) :              \
        AES_ECB_decrypt((in), (out), (len), (ks), (nr)))
#define AES_CBC_encrypt(in, out, len, ks, nr, iv)                             \
    (AES_PPC64_USE_CRYPTO() ?                                               \
        AES_CBC_encrypt_crypto((in), (out), (len), (ks), (nr), (iv)) :        \
        AES_CBC_encrypt((in), (out), (len), (ks), (nr), (iv)))
#define AES_CBC_decrypt(in, out, len, ks, nr, iv)                             \
    (AES_PPC64_USE_CRYPTO() ?                                               \
        AES_CBC_decrypt_crypto((in), (out), (len), (ks), (nr), (iv)) :        \
        AES_CBC_decrypt((in), (out), (len), (ks), (nr), (iv)))
#define AES_CTR_encrypt(in, out, len, ks, nr, ctr)                            \
    (AES_PPC64_USE_CRYPTO() ?                                               \
        AES_CTR_encrypt_crypto((in), (out), (len), (ks), (nr), (ctr)) :       \
        AES_CTR_encrypt((in), (out), (len), (ks), (nr), (ctr)))
#define AES_GCM_encrypt(in, out, len, ks, nr, ctr)                            \
    (AES_PPC64_USE_CRYPTO() ?                                               \
        AES_GCM_encrypt_crypto((in), (out), (len), (ks), (nr), (ctr)) :       \
        AES_GCM_encrypt((in), (out), (len), (ks), (nr), (ctr)))
#if defined(WOLFSSL_AES_XTS)
#define AES_XTS_encrypt(in, out, sz, i, key, key2, tmp, nr)                   \
    (AES_PPC64_USE_CRYPTO() ?                                               \
        AES_XTS_encrypt_crypto((in), (out), (sz), (i), (key), (key2), (tmp),  \
            (nr)) :                                                           \
        AES_XTS_encrypt((in), (out), (sz), (i), (key), (key2), (tmp), (nr)))
#define AES_XTS_decrypt(in, out, sz, i, key, key2, tmp, nr)                   \
    (AES_PPC64_USE_CRYPTO() ?                                               \
        AES_XTS_decrypt_crypto((in), (out), (sz), (i), (key), (key2), (tmp),  \
            (nr)) :                                                           \
        AES_XTS_decrypt((in), (out), (sz), (i), (key), (key2), (tmp), (nr)))
#endif /* WOLFSSL_AES_XTS */
#else
#define Aes_SetCrypto()                 WC_DO_NOTHING
#endif /* WOLFSSL_PPC64_ASM && WOLFSSL_PPC64_ASM_CRYPTO */

#if defined(WOLFSSL_AES_DIRECT) || defined(HAVE_AESCCM) || \
    defined(WOLFSSL_AESGCM_STREAM) || defined(HAVE_AESGCM)
static WARN_UNUSED_RESULT int wc_AesEncrypt(Aes* aes, const byte* inBlock,
    byte* outBlock)
{
    AES_ECB_encrypt(inBlock, outBlock, WC_AES_BLOCK_SIZE, (byte*)aes->key,
        (int)aes->rounds);

    return 0;
}
#endif

#if defined(HAVE_AES_DECRYPT) && defined(WOLFSSL_AES_DIRECT)
static WARN_UNUSED_RESULT int wc_AesDecrypt(Aes* aes, const byte* inBlock,
    byte* outBlock)
{
    AES_ECB_decrypt(inBlock, outBlock, WC_AES_BLOCK_SIZE, (byte*)aes->key,
        (int)aes->rounds);
    return 0;
}
#endif /* HAVE_AES_DECRYPT && WOLFSSL_AES_DIRECT */

#elif defined(FREESCALE_MMCAU)
    /* Freescale mmCAU hardware AES support for Direct, CBC, CCM, GCM modes
     * through the CAU/mmCAU library. Documentation located in
     * ColdFire/ColdFire+ CAU and Kinetis mmCAU Software Library User
     * Guide (See note in README). */
    #ifdef FREESCALE_MMCAU_CLASSIC
        /* MMCAU 1.4 library used with non-KSDK / classic MQX builds */
        #include "cau_api.h"
    #else
        #include "fsl_mmcau.h"
    #endif

    static WARN_UNUSED_RESULT int wc_AesEncrypt(
        Aes* aes, const byte* inBlock, byte* outBlock)
    {
#ifdef WC_DEBUG_CIPHER_LIFECYCLE
        {
            int ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
            if (ret < 0)
                return ret;
        }
#endif

    #ifdef FREESCALE_MMCAU_CLASSIC
        if ((wc_ptr_t)outBlock % WOLFSSL_MMCAU_ALIGNMENT) {
            WOLFSSL_MSG("Bad cau_aes_encrypt alignment");
            return BAD_ALIGN_E;
        }
    #endif

        {
            int ret = wolfSSL_CryptHwMutexLock();
            if (ret != 0)
                return ret;
        }
    #ifdef FREESCALE_MMCAU_CLASSIC
        cau_aes_encrypt(inBlock, (byte*)aes->key, aes->rounds, outBlock);
    #else
        MMCAU_AES_EncryptEcb(inBlock, (byte*)aes->key, aes->rounds, outBlock);
    #endif
        wolfSSL_CryptHwMutexUnLock();
        return 0;
    }
    #ifdef HAVE_AES_DECRYPT
    static WARN_UNUSED_RESULT int wc_AesDecrypt(
        Aes* aes, const byte* inBlock, byte* outBlock)
    {
#ifdef WC_DEBUG_CIPHER_LIFECYCLE
        {
            int ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
            if (ret < 0)
                return ret;
        }
#endif
    #ifdef FREESCALE_MMCAU_CLASSIC
        if ((wc_ptr_t)outBlock % WOLFSSL_MMCAU_ALIGNMENT) {
            WOLFSSL_MSG("Bad cau_aes_decrypt alignment");
            return BAD_ALIGN_E;
        }
    #endif

        {
            int ret = wolfSSL_CryptHwMutexLock();
            if (ret != 0)
                return ret;
        }
    #ifdef FREESCALE_MMCAU_CLASSIC
        cau_aes_decrypt(inBlock, (byte*)aes->key, aes->rounds, outBlock);
    #else
        MMCAU_AES_DecryptEcb(inBlock, (byte*)aes->key, aes->rounds, outBlock);
    #endif
        wolfSSL_CryptHwMutexUnLock();
        return 0;
    }
    #endif /* HAVE_AES_DECRYPT */

#elif (defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_AES) \
        && !defined(WOLFSSL_QNX_CAAM)) || \
      ((defined(WOLFSSL_AFALG) || defined(WOLFSSL_DEVCRYPTO_AES)) && \
        defined(HAVE_AESCCM))
        static WARN_UNUSED_RESULT int wc_AesEncrypt(
            Aes* aes, const byte* inBlock, byte* outBlock)
        {
#ifdef WC_DEBUG_CIPHER_LIFECYCLE
            {
                int ret =
                    wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
                if (ret < 0)
                    return ret;
            }
#endif
            return wc_AesEncryptDirect(aes, outBlock, inBlock);
        }

#elif defined(WOLFSSL_AFALG)
    /* implemented in wolfcrypt/src/port/af_alg/afalg_aes.c */

#elif defined(WOLFSSL_DEVCRYPTO_AES)
    /* implemented in wolfcrypt/src/port/devcrypto/devcrypto_aes.c */

#elif defined(WOLFSSL_SCE) && !defined(WOLFSSL_SCE_NO_AES)
    #include "hal_data.h"

    #ifndef WOLFSSL_SCE_AES256_HANDLE
        #define WOLFSSL_SCE_AES256_HANDLE g_sce_aes_256
    #endif

    #ifndef WOLFSSL_SCE_AES192_HANDLE
        #define WOLFSSL_SCE_AES192_HANDLE g_sce_aes_192
    #endif

    #ifndef WOLFSSL_SCE_AES128_HANDLE
        #define WOLFSSL_SCE_AES128_HANDLE g_sce_aes_128
    #endif

    static WARN_UNUSED_RESULT int AES_ECB_encrypt(
        Aes* aes, const byte* inBlock, byte* outBlock, int sz)
    {
        word32 ret = SSP_SUCCESS;
        /* The SCE driver needs 32-bit words: stage the caller's byte
         * buffers through aligned locals, leaving the input untouched. */
        word32 in32[WC_AES_BLOCK_SIZE / sizeof(word32)];
        word32 out32[WC_AES_BLOCK_SIZE / sizeof(word32)];
        int bigEndian = (WOLFSSL_SCE_GSCE_HANDLE.p_cfg->endian_flag ==
                CRYPTO_WORD_ENDIAN_BIG);
        int i;

        if ((sz % WC_AES_BLOCK_SIZE) != 0) {
            return BAD_FUNC_ARG;
        }

        for (i = 0; i < sz; i += WC_AES_BLOCK_SIZE) {
            XMEMCPY(in32, inBlock + i, WC_AES_BLOCK_SIZE);
            if (bigEndian) {
                ByteReverseWords(in32, in32, WC_AES_BLOCK_SIZE);
            }

            switch (aes->keylen) {
        #ifdef WOLFSSL_AES_128
                case AES_128_KEY_SIZE:
                    ret = WOLFSSL_SCE_AES128_HANDLE.p_api->encrypt(
                            WOLFSSL_SCE_AES128_HANDLE.p_ctrl, aes->key, NULL,
                            (WC_AES_BLOCK_SIZE / sizeof(word32)), in32, out32);
                    break;
        #endif
        #ifdef WOLFSSL_AES_192
                case AES_192_KEY_SIZE:
                    ret = WOLFSSL_SCE_AES192_HANDLE.p_api->encrypt(
                            WOLFSSL_SCE_AES192_HANDLE.p_ctrl, aes->key, NULL,
                            (WC_AES_BLOCK_SIZE / sizeof(word32)), in32, out32);
                    break;
        #endif
        #ifdef WOLFSSL_AES_256
                case AES_256_KEY_SIZE:
                    ret = WOLFSSL_SCE_AES256_HANDLE.p_api->encrypt(
                            WOLFSSL_SCE_AES256_HANDLE.p_ctrl, aes->key, NULL,
                            (WC_AES_BLOCK_SIZE / sizeof(word32)), in32, out32);
                    break;
        #endif
                default:
                    WOLFSSL_MSG("Unknown key size");
                    return BAD_FUNC_ARG;
            }

            if (ret != SSP_SUCCESS) {
                return WC_HW_E;
            }

            if (bigEndian) {
                ByteReverseWords(out32, out32, WC_AES_BLOCK_SIZE);
            }
            XMEMCPY(outBlock + i, out32, WC_AES_BLOCK_SIZE);
        }

        return 0;
    }

    #if defined(HAVE_AES_DECRYPT)
    static WARN_UNUSED_RESULT int AES_ECB_decrypt(
        Aes* aes, const byte* inBlock, byte* outBlock, int sz)
    {
        word32 ret = SSP_SUCCESS;
        /* The SCE driver needs 32-bit words: stage the caller's byte
         * buffers through aligned locals, leaving the input untouched. */
        word32 in32[WC_AES_BLOCK_SIZE / sizeof(word32)];
        word32 out32[WC_AES_BLOCK_SIZE / sizeof(word32)];
        int bigEndian = (WOLFSSL_SCE_GSCE_HANDLE.p_cfg->endian_flag ==
                CRYPTO_WORD_ENDIAN_BIG);
        int i;

        if ((sz % WC_AES_BLOCK_SIZE) != 0) {
            return BAD_FUNC_ARG;
        }

        for (i = 0; i < sz; i += WC_AES_BLOCK_SIZE) {
            XMEMCPY(in32, inBlock + i, WC_AES_BLOCK_SIZE);
            if (bigEndian) {
                ByteReverseWords(in32, in32, WC_AES_BLOCK_SIZE);
            }

            switch (aes->keylen) {
        #ifdef WOLFSSL_AES_128
                case AES_128_KEY_SIZE:
                    ret = WOLFSSL_SCE_AES128_HANDLE.p_api->decrypt(
                            WOLFSSL_SCE_AES128_HANDLE.p_ctrl, aes->key,
                            aes->reg,
                            (WC_AES_BLOCK_SIZE / sizeof(word32)), in32, out32);
                    break;
        #endif
        #ifdef WOLFSSL_AES_192
                case AES_192_KEY_SIZE:
                    ret = WOLFSSL_SCE_AES192_HANDLE.p_api->decrypt(
                            WOLFSSL_SCE_AES192_HANDLE.p_ctrl, aes->key,
                            aes->reg,
                            (WC_AES_BLOCK_SIZE / sizeof(word32)), in32, out32);
                    break;
        #endif
        #ifdef WOLFSSL_AES_256
                case AES_256_KEY_SIZE:
                    ret = WOLFSSL_SCE_AES256_HANDLE.p_api->decrypt(
                            WOLFSSL_SCE_AES256_HANDLE.p_ctrl, aes->key,
                            aes->reg,
                            (WC_AES_BLOCK_SIZE / sizeof(word32)), in32, out32);
                    break;
        #endif
                default:
                    WOLFSSL_MSG("Unknown key size");
                    return BAD_FUNC_ARG;
            }

            if (ret != SSP_SUCCESS) {
                return WC_HW_E;
            }

            if (bigEndian) {
                ByteReverseWords(out32, out32, WC_AES_BLOCK_SIZE);
            }
            XMEMCPY(outBlock + i, out32, WC_AES_BLOCK_SIZE);
        }

        return 0;
    }
    #endif /* HAVE_AES_DECRYPT */

    #if defined(HAVE_AESGCM) || defined(WOLFSSL_AES_DIRECT)
    static WARN_UNUSED_RESULT int wc_AesEncrypt(
        Aes* aes, const byte* inBlock, byte* outBlock)
    {
#ifdef WC_DEBUG_CIPHER_LIFECYCLE
        {
            int ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
            if (ret < 0)
                return ret;
        }
#endif
        return AES_ECB_encrypt(aes, inBlock, outBlock, WC_AES_BLOCK_SIZE);
    }
    #endif

    #if defined(HAVE_AES_DECRYPT) && defined(WOLFSSL_AES_DIRECT)
    static WARN_UNUSED_RESULT int wc_AesDecrypt(
        Aes* aes, const byte* inBlock, byte* outBlock)
    {
#ifdef WC_DEBUG_CIPHER_LIFECYCLE
        {
            int ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
            if (ret < 0)
                return ret;
        }
#endif
        return AES_ECB_decrypt(aes, inBlock, outBlock, WC_AES_BLOCK_SIZE);
    }
    #endif

#elif defined(WOLFSSL_KCAPI_AES)
    /* Only CBC and GCM are in wolfcrypt/src/port/kcapi/kcapi_aes.c */
    #if defined(WOLFSSL_AES_COUNTER) || defined(HAVE_AESCCM) || \
        defined(WOLFSSL_CMAC) || defined(WOLFSSL_AES_OFB) || \
        defined(WOLFSSL_AES_CFB) || defined(HAVE_AES_ECB) || \
        defined(WOLFSSL_AES_DIRECT) || defined(WOLFSSL_AES_XTS) || \
        (defined(HAVE_AES_CBC) && defined(WOLFSSL_NO_KCAPI_AES_CBC))

        #define NEED_AES_TABLES
    #endif
#elif defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_AES)
/* implemented in wolfcrypt/src/port/psa/psa_aes.c */

#elif defined(WOLFSSL_RISCV_ASM)
/* Block cipher implemented by the generated RISC-V assembly
 * (riscv-64-aes-asm.S / _c.c). The key schedule is wired in wc_AesSetKeyLocal.
 * Vector-crypto overrides the bulk modes (ECB/CBC/CTR/GCM/XTS) with asm; scalar
 * and base run the common-C modes over these single-block primitives, so the
 * block routine is needed whenever a common-C mode (or Direct/CCM/GCM-stream)
 * is built. */
#if defined(WOLFSSL_AES_DIRECT) || defined(HAVE_AESCCM) || \
    defined(WOLFSSL_AESGCM_STREAM) || defined(HAVE_AESGCM) || \
    defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_COUNTER) || \
    defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_XTS) || \
    defined(WOLFSSL_CMAC) || defined(WOLFSSL_AES_OFB) || \
    defined(WOLFSSL_AES_CFB)
static WARN_UNUSED_RESULT int wc_AesEncrypt(Aes* aes, const byte* inBlock,
    byte* outBlock)
{
    AES_encrypt_RISCV64(inBlock, outBlock, (byte*)aes->key, (int)aes->rounds);
    return 0;
}
#endif

#if defined(HAVE_AES_DECRYPT) && (defined(WOLFSSL_AES_DIRECT) || \
    defined(HAVE_AES_CBC) || defined(HAVE_AES_ECB) || \
    defined(WOLFSSL_AES_XTS) || defined(HAVE_AESCCM))
static WARN_UNUSED_RESULT int wc_AesDecrypt(Aes* aes, const byte* inBlock,
    byte* outBlock)
{
    AES_decrypt_RISCV64(inBlock, outBlock, (byte*)aes->key, (int)aes->rounds);
    return 0;
}
#endif

#elif defined(WOLFSSL_SILABS_SE_ACCEL)
/* implemented in wolfcrypt/src/port/silabs/silabs_aes.c */

#elif defined(WOLFSSL_PSOC6_CRYPTO)

    #if (defined(HAVE_AESGCM) || defined(WOLFSSL_AES_DIRECT))
        static WARN_UNUSED_RESULT int wc_AesEncrypt(
            Aes* aes, const byte* inBlock, byte* outBlock)
        {
            return wc_Psoc6_Aes_Encrypt(aes, inBlock, outBlock);
        }
    #endif

    #if defined(HAVE_AES_DECRYPT) && defined(WOLFSSL_AES_DIRECT)
        static WARN_UNUSED_RESULT int wc_AesDecrypt(
            Aes* aes, const byte* inBlock, byte* outBlock)
        {
            return wc_Psoc6_Aes_Decrypt(aes, inBlock, outBlock);
        }

    #endif
#elif defined(WOLF_CRYPTO_CB_ONLY_AES)
    /* No software implementation AES T-tables, S-box, Rcon and the C key
     * schedule are stripped. */
#else

    /* using wolfCrypt software implementation */
    #define NEED_AES_TABLES
#endif



#if defined(WC_AES_BITSLICED) && !defined(HAVE_AES_ECB)
    #error "When WC_AES_BITSLICED is defined, HAVE_AES_ECB is needed."
#endif

#ifdef NEED_AES_TABLES

#ifndef WC_AES_BITSLICED
/* RISC-V defaults touch-lines on; set it here, before the alignment below.
 * WOLFSSL_AES_NO_TOUCH_LINES clears only this default and leaves the rest of
 * the hardening in place. */
#if defined(__riscv) && !defined(WC_NO_CACHE_RESISTANT) && \
    !defined(WOLFSSL_AES_NO_TOUCH_LINES) && !defined(WOLFSSL_AES_TOUCH_LINES)
    #define WOLFSSL_AES_TOUCH_LINES
#endif
/* Define the stride before the tables so they can be aligned to it: the masked
 * scan only hides the index when each table base is line-aligned. */
#ifndef WC_CACHE_LINE_SZ
    #if defined(__x86_64__) || defined(_M_X64) || \
       (defined(__ILP32__) && (__ILP32__ >= 1))
        #define WC_CACHE_LINE_SZ 64
    #else
        /* default cache line size */
        #define WC_CACHE_LINE_SZ 32
    #endif
#endif
#ifdef WOLFSSL_AES_TOUCH_LINES
    #define WC_AES_TABLE_ALIGN XALIGNED(WC_CACHE_LINE_SZ)
#else
    #define WC_AES_TABLE_ALIGN
#endif
#if defined(__aarch64__) || !defined(WOLFSSL_ARMASM) || defined(WC_AES_TOUCH_LINES_C_CORE)
#if !defined(WOLFSSL_ESP32_CRYPT) || \
    (defined(NO_ESP32_CRYPT) || defined(NO_WOLFSSL_ESP32_CRYPT_AES) || \
     defined(NEED_AES_HW_FALLBACK))
#ifndef WOLFSSL_PPC64_ASM
static const FLASH_QUALIFIER word32 rcon[] = {
    0x01000000, 0x02000000, 0x04000000, 0x08000000,
    0x10000000, 0x20000000, 0x40000000, 0x80000000,
    0x1B000000, 0x36000000,
    /* for 128-bit blocks, Rijndael never uses more than 10 rcon values */
};
#endif
#endif /* ESP32 */
#endif /* __aarch64__ || !WOLFSSL_ARMASM */

#if defined(WC_AES_TOUCH_LINES_C_CORE) || !defined(WOLFSSL_ARMASM) || defined(WOLFSSL_AES_DIRECT) || \
      defined(HAVE_AESCCM)
#ifndef WOLFSSL_AES_SMALL_TABLES
static WOLFSSL_AES_TABLE_SECTION WC_AES_TABLE_ALIGN const FLASH_QUALIFIER word32 Te[4][256] = {
{
    0xc66363a5U, 0xf87c7c84U, 0xee777799U, 0xf67b7b8dU,
    0xfff2f20dU, 0xd66b6bbdU, 0xde6f6fb1U, 0x91c5c554U,
    0x60303050U, 0x02010103U, 0xce6767a9U, 0x562b2b7dU,
    0xe7fefe19U, 0xb5d7d762U, 0x4dababe6U, 0xec76769aU,
    0x8fcaca45U, 0x1f82829dU, 0x89c9c940U, 0xfa7d7d87U,
    0xeffafa15U, 0xb25959ebU, 0x8e4747c9U, 0xfbf0f00bU,
    0x41adadecU, 0xb3d4d467U, 0x5fa2a2fdU, 0x45afafeaU,
    0x239c9cbfU, 0x53a4a4f7U, 0xe4727296U, 0x9bc0c05bU,
    0x75b7b7c2U, 0xe1fdfd1cU, 0x3d9393aeU, 0x4c26266aU,
    0x6c36365aU, 0x7e3f3f41U, 0xf5f7f702U, 0x83cccc4fU,
    0x6834345cU, 0x51a5a5f4U, 0xd1e5e534U, 0xf9f1f108U,
    0xe2717193U, 0xabd8d873U, 0x62313153U, 0x2a15153fU,
    0x0804040cU, 0x95c7c752U, 0x46232365U, 0x9dc3c35eU,
    0x30181828U, 0x379696a1U, 0x0a05050fU, 0x2f9a9ab5U,
    0x0e070709U, 0x24121236U, 0x1b80809bU, 0xdfe2e23dU,
    0xcdebeb26U, 0x4e272769U, 0x7fb2b2cdU, 0xea75759fU,
    0x1209091bU, 0x1d83839eU, 0x582c2c74U, 0x341a1a2eU,
    0x361b1b2dU, 0xdc6e6eb2U, 0xb45a5aeeU, 0x5ba0a0fbU,
    0xa45252f6U, 0x763b3b4dU, 0xb7d6d661U, 0x7db3b3ceU,
    0x5229297bU, 0xdde3e33eU, 0x5e2f2f71U, 0x13848497U,
    0xa65353f5U, 0xb9d1d168U, 0x00000000U, 0xc1eded2cU,
    0x40202060U, 0xe3fcfc1fU, 0x79b1b1c8U, 0xb65b5bedU,
    0xd46a6abeU, 0x8dcbcb46U, 0x67bebed9U, 0x7239394bU,
    0x944a4adeU, 0x984c4cd4U, 0xb05858e8U, 0x85cfcf4aU,
    0xbbd0d06bU, 0xc5efef2aU, 0x4faaaae5U, 0xedfbfb16U,
    0x864343c5U, 0x9a4d4dd7U, 0x66333355U, 0x11858594U,
    0x8a4545cfU, 0xe9f9f910U, 0x04020206U, 0xfe7f7f81U,
    0xa05050f0U, 0x783c3c44U, 0x259f9fbaU, 0x4ba8a8e3U,
    0xa25151f3U, 0x5da3a3feU, 0x804040c0U, 0x058f8f8aU,
    0x3f9292adU, 0x219d9dbcU, 0x70383848U, 0xf1f5f504U,
    0x63bcbcdfU, 0x77b6b6c1U, 0xafdada75U, 0x42212163U,
    0x20101030U, 0xe5ffff1aU, 0xfdf3f30eU, 0xbfd2d26dU,
    0x81cdcd4cU, 0x180c0c14U, 0x26131335U, 0xc3ecec2fU,
    0xbe5f5fe1U, 0x359797a2U, 0x884444ccU, 0x2e171739U,
    0x93c4c457U, 0x55a7a7f2U, 0xfc7e7e82U, 0x7a3d3d47U,
    0xc86464acU, 0xba5d5de7U, 0x3219192bU, 0xe6737395U,
    0xc06060a0U, 0x19818198U, 0x9e4f4fd1U, 0xa3dcdc7fU,
    0x44222266U, 0x542a2a7eU, 0x3b9090abU, 0x0b888883U,
    0x8c4646caU, 0xc7eeee29U, 0x6bb8b8d3U, 0x2814143cU,
    0xa7dede79U, 0xbc5e5ee2U, 0x160b0b1dU, 0xaddbdb76U,
    0xdbe0e03bU, 0x64323256U, 0x743a3a4eU, 0x140a0a1eU,
    0x924949dbU, 0x0c06060aU, 0x4824246cU, 0xb85c5ce4U,
    0x9fc2c25dU, 0xbdd3d36eU, 0x43acacefU, 0xc46262a6U,
    0x399191a8U, 0x319595a4U, 0xd3e4e437U, 0xf279798bU,
    0xd5e7e732U, 0x8bc8c843U, 0x6e373759U, 0xda6d6db7U,
    0x018d8d8cU, 0xb1d5d564U, 0x9c4e4ed2U, 0x49a9a9e0U,
    0xd86c6cb4U, 0xac5656faU, 0xf3f4f407U, 0xcfeaea25U,
    0xca6565afU, 0xf47a7a8eU, 0x47aeaee9U, 0x10080818U,
    0x6fbabad5U, 0xf0787888U, 0x4a25256fU, 0x5c2e2e72U,
    0x381c1c24U, 0x57a6a6f1U, 0x73b4b4c7U, 0x97c6c651U,
    0xcbe8e823U, 0xa1dddd7cU, 0xe874749cU, 0x3e1f1f21U,
    0x964b4bddU, 0x61bdbddcU, 0x0d8b8b86U, 0x0f8a8a85U,
    0xe0707090U, 0x7c3e3e42U, 0x71b5b5c4U, 0xcc6666aaU,
    0x904848d8U, 0x06030305U, 0xf7f6f601U, 0x1c0e0e12U,
    0xc26161a3U, 0x6a35355fU, 0xae5757f9U, 0x69b9b9d0U,
    0x17868691U, 0x99c1c158U, 0x3a1d1d27U, 0x279e9eb9U,
    0xd9e1e138U, 0xebf8f813U, 0x2b9898b3U, 0x22111133U,
    0xd26969bbU, 0xa9d9d970U, 0x078e8e89U, 0x339494a7U,
    0x2d9b9bb6U, 0x3c1e1e22U, 0x15878792U, 0xc9e9e920U,
    0x87cece49U, 0xaa5555ffU, 0x50282878U, 0xa5dfdf7aU,
    0x038c8c8fU, 0x59a1a1f8U, 0x09898980U, 0x1a0d0d17U,
    0x65bfbfdaU, 0xd7e6e631U, 0x844242c6U, 0xd06868b8U,
    0x824141c3U, 0x299999b0U, 0x5a2d2d77U, 0x1e0f0f11U,
    0x7bb0b0cbU, 0xa85454fcU, 0x6dbbbbd6U, 0x2c16163aU,
},
{
    0xa5c66363U, 0x84f87c7cU, 0x99ee7777U, 0x8df67b7bU,
    0x0dfff2f2U, 0xbdd66b6bU, 0xb1de6f6fU, 0x5491c5c5U,
    0x50603030U, 0x03020101U, 0xa9ce6767U, 0x7d562b2bU,
    0x19e7fefeU, 0x62b5d7d7U, 0xe64dababU, 0x9aec7676U,
    0x458fcacaU, 0x9d1f8282U, 0x4089c9c9U, 0x87fa7d7dU,
    0x15effafaU, 0xebb25959U, 0xc98e4747U, 0x0bfbf0f0U,
    0xec41adadU, 0x67b3d4d4U, 0xfd5fa2a2U, 0xea45afafU,
    0xbf239c9cU, 0xf753a4a4U, 0x96e47272U, 0x5b9bc0c0U,
    0xc275b7b7U, 0x1ce1fdfdU, 0xae3d9393U, 0x6a4c2626U,
    0x5a6c3636U, 0x417e3f3fU, 0x02f5f7f7U, 0x4f83ccccU,
    0x5c683434U, 0xf451a5a5U, 0x34d1e5e5U, 0x08f9f1f1U,
    0x93e27171U, 0x73abd8d8U, 0x53623131U, 0x3f2a1515U,
    0x0c080404U, 0x5295c7c7U, 0x65462323U, 0x5e9dc3c3U,
    0x28301818U, 0xa1379696U, 0x0f0a0505U, 0xb52f9a9aU,
    0x090e0707U, 0x36241212U, 0x9b1b8080U, 0x3ddfe2e2U,
    0x26cdebebU, 0x694e2727U, 0xcd7fb2b2U, 0x9fea7575U,
    0x1b120909U, 0x9e1d8383U, 0x74582c2cU, 0x2e341a1aU,
    0x2d361b1bU, 0xb2dc6e6eU, 0xeeb45a5aU, 0xfb5ba0a0U,
    0xf6a45252U, 0x4d763b3bU, 0x61b7d6d6U, 0xce7db3b3U,
    0x7b522929U, 0x3edde3e3U, 0x715e2f2fU, 0x97138484U,
    0xf5a65353U, 0x68b9d1d1U, 0x00000000U, 0x2cc1ededU,
    0x60402020U, 0x1fe3fcfcU, 0xc879b1b1U, 0xedb65b5bU,
    0xbed46a6aU, 0x468dcbcbU, 0xd967bebeU, 0x4b723939U,
    0xde944a4aU, 0xd4984c4cU, 0xe8b05858U, 0x4a85cfcfU,
    0x6bbbd0d0U, 0x2ac5efefU, 0xe54faaaaU, 0x16edfbfbU,
    0xc5864343U, 0xd79a4d4dU, 0x55663333U, 0x94118585U,
    0xcf8a4545U, 0x10e9f9f9U, 0x06040202U, 0x81fe7f7fU,
    0xf0a05050U, 0x44783c3cU, 0xba259f9fU, 0xe34ba8a8U,
    0xf3a25151U, 0xfe5da3a3U, 0xc0804040U, 0x8a058f8fU,
    0xad3f9292U, 0xbc219d9dU, 0x48703838U, 0x04f1f5f5U,
    0xdf63bcbcU, 0xc177b6b6U, 0x75afdadaU, 0x63422121U,
    0x30201010U, 0x1ae5ffffU, 0x0efdf3f3U, 0x6dbfd2d2U,
    0x4c81cdcdU, 0x14180c0cU, 0x35261313U, 0x2fc3ececU,
    0xe1be5f5fU, 0xa2359797U, 0xcc884444U, 0x392e1717U,
    0x5793c4c4U, 0xf255a7a7U, 0x82fc7e7eU, 0x477a3d3dU,
    0xacc86464U, 0xe7ba5d5dU, 0x2b321919U, 0x95e67373U,
    0xa0c06060U, 0x98198181U, 0xd19e4f4fU, 0x7fa3dcdcU,
    0x66442222U, 0x7e542a2aU, 0xab3b9090U, 0x830b8888U,
    0xca8c4646U, 0x29c7eeeeU, 0xd36bb8b8U, 0x3c281414U,
    0x79a7dedeU, 0xe2bc5e5eU, 0x1d160b0bU, 0x76addbdbU,
    0x3bdbe0e0U, 0x56643232U, 0x4e743a3aU, 0x1e140a0aU,
    0xdb924949U, 0x0a0c0606U, 0x6c482424U, 0xe4b85c5cU,
    0x5d9fc2c2U, 0x6ebdd3d3U, 0xef43acacU, 0xa6c46262U,
    0xa8399191U, 0xa4319595U, 0x37d3e4e4U, 0x8bf27979U,
    0x32d5e7e7U, 0x438bc8c8U, 0x596e3737U, 0xb7da6d6dU,
    0x8c018d8dU, 0x64b1d5d5U, 0xd29c4e4eU, 0xe049a9a9U,
    0xb4d86c6cU, 0xfaac5656U, 0x07f3f4f4U, 0x25cfeaeaU,
    0xafca6565U, 0x8ef47a7aU, 0xe947aeaeU, 0x18100808U,
    0xd56fbabaU, 0x88f07878U, 0x6f4a2525U, 0x725c2e2eU,
    0x24381c1cU, 0xf157a6a6U, 0xc773b4b4U, 0x5197c6c6U,
    0x23cbe8e8U, 0x7ca1ddddU, 0x9ce87474U, 0x213e1f1fU,
    0xdd964b4bU, 0xdc61bdbdU, 0x860d8b8bU, 0x850f8a8aU,
    0x90e07070U, 0x427c3e3eU, 0xc471b5b5U, 0xaacc6666U,
    0xd8904848U, 0x05060303U, 0x01f7f6f6U, 0x121c0e0eU,
    0xa3c26161U, 0x5f6a3535U, 0xf9ae5757U, 0xd069b9b9U,
    0x91178686U, 0x5899c1c1U, 0x273a1d1dU, 0xb9279e9eU,
    0x38d9e1e1U, 0x13ebf8f8U, 0xb32b9898U, 0x33221111U,
    0xbbd26969U, 0x70a9d9d9U, 0x89078e8eU, 0xa7339494U,
    0xb62d9b9bU, 0x223c1e1eU, 0x92158787U, 0x20c9e9e9U,
    0x4987ceceU, 0xffaa5555U, 0x78502828U, 0x7aa5dfdfU,
    0x8f038c8cU, 0xf859a1a1U, 0x80098989U, 0x171a0d0dU,
    0xda65bfbfU, 0x31d7e6e6U, 0xc6844242U, 0xb8d06868U,
    0xc3824141U, 0xb0299999U, 0x775a2d2dU, 0x111e0f0fU,
    0xcb7bb0b0U, 0xfca85454U, 0xd66dbbbbU, 0x3a2c1616U,
},
{
    0x63a5c663U, 0x7c84f87cU, 0x7799ee77U, 0x7b8df67bU,
    0xf20dfff2U, 0x6bbdd66bU, 0x6fb1de6fU, 0xc55491c5U,
    0x30506030U, 0x01030201U, 0x67a9ce67U, 0x2b7d562bU,
    0xfe19e7feU, 0xd762b5d7U, 0xabe64dabU, 0x769aec76U,
    0xca458fcaU, 0x829d1f82U, 0xc94089c9U, 0x7d87fa7dU,
    0xfa15effaU, 0x59ebb259U, 0x47c98e47U, 0xf00bfbf0U,
    0xadec41adU, 0xd467b3d4U, 0xa2fd5fa2U, 0xafea45afU,
    0x9cbf239cU, 0xa4f753a4U, 0x7296e472U, 0xc05b9bc0U,
    0xb7c275b7U, 0xfd1ce1fdU, 0x93ae3d93U, 0x266a4c26U,
    0x365a6c36U, 0x3f417e3fU, 0xf702f5f7U, 0xcc4f83ccU,
    0x345c6834U, 0xa5f451a5U, 0xe534d1e5U, 0xf108f9f1U,
    0x7193e271U, 0xd873abd8U, 0x31536231U, 0x153f2a15U,
    0x040c0804U, 0xc75295c7U, 0x23654623U, 0xc35e9dc3U,
    0x18283018U, 0x96a13796U, 0x050f0a05U, 0x9ab52f9aU,
    0x07090e07U, 0x12362412U, 0x809b1b80U, 0xe23ddfe2U,
    0xeb26cdebU, 0x27694e27U, 0xb2cd7fb2U, 0x759fea75U,
    0x091b1209U, 0x839e1d83U, 0x2c74582cU, 0x1a2e341aU,
    0x1b2d361bU, 0x6eb2dc6eU, 0x5aeeb45aU, 0xa0fb5ba0U,
    0x52f6a452U, 0x3b4d763bU, 0xd661b7d6U, 0xb3ce7db3U,
    0x297b5229U, 0xe33edde3U, 0x2f715e2fU, 0x84971384U,
    0x53f5a653U, 0xd168b9d1U, 0x00000000U, 0xed2cc1edU,
    0x20604020U, 0xfc1fe3fcU, 0xb1c879b1U, 0x5bedb65bU,
    0x6abed46aU, 0xcb468dcbU, 0xbed967beU, 0x394b7239U,
    0x4ade944aU, 0x4cd4984cU, 0x58e8b058U, 0xcf4a85cfU,
    0xd06bbbd0U, 0xef2ac5efU, 0xaae54faaU, 0xfb16edfbU,
    0x43c58643U, 0x4dd79a4dU, 0x33556633U, 0x85941185U,
    0x45cf8a45U, 0xf910e9f9U, 0x02060402U, 0x7f81fe7fU,
    0x50f0a050U, 0x3c44783cU, 0x9fba259fU, 0xa8e34ba8U,
    0x51f3a251U, 0xa3fe5da3U, 0x40c08040U, 0x8f8a058fU,
    0x92ad3f92U, 0x9dbc219dU, 0x38487038U, 0xf504f1f5U,
    0xbcdf63bcU, 0xb6c177b6U, 0xda75afdaU, 0x21634221U,
    0x10302010U, 0xff1ae5ffU, 0xf30efdf3U, 0xd26dbfd2U,
    0xcd4c81cdU, 0x0c14180cU, 0x13352613U, 0xec2fc3ecU,
    0x5fe1be5fU, 0x97a23597U, 0x44cc8844U, 0x17392e17U,
    0xc45793c4U, 0xa7f255a7U, 0x7e82fc7eU, 0x3d477a3dU,
    0x64acc864U, 0x5de7ba5dU, 0x192b3219U, 0x7395e673U,
    0x60a0c060U, 0x81981981U, 0x4fd19e4fU, 0xdc7fa3dcU,
    0x22664422U, 0x2a7e542aU, 0x90ab3b90U, 0x88830b88U,
    0x46ca8c46U, 0xee29c7eeU, 0xb8d36bb8U, 0x143c2814U,
    0xde79a7deU, 0x5ee2bc5eU, 0x0b1d160bU, 0xdb76addbU,
    0xe03bdbe0U, 0x32566432U, 0x3a4e743aU, 0x0a1e140aU,
    0x49db9249U, 0x060a0c06U, 0x246c4824U, 0x5ce4b85cU,
    0xc25d9fc2U, 0xd36ebdd3U, 0xacef43acU, 0x62a6c462U,
    0x91a83991U, 0x95a43195U, 0xe437d3e4U, 0x798bf279U,
    0xe732d5e7U, 0xc8438bc8U, 0x37596e37U, 0x6db7da6dU,
    0x8d8c018dU, 0xd564b1d5U, 0x4ed29c4eU, 0xa9e049a9U,
    0x6cb4d86cU, 0x56faac56U, 0xf407f3f4U, 0xea25cfeaU,
    0x65afca65U, 0x7a8ef47aU, 0xaee947aeU, 0x08181008U,
    0xbad56fbaU, 0x7888f078U, 0x256f4a25U, 0x2e725c2eU,
    0x1c24381cU, 0xa6f157a6U, 0xb4c773b4U, 0xc65197c6U,
    0xe823cbe8U, 0xdd7ca1ddU, 0x749ce874U, 0x1f213e1fU,
    0x4bdd964bU, 0xbddc61bdU, 0x8b860d8bU, 0x8a850f8aU,
    0x7090e070U, 0x3e427c3eU, 0xb5c471b5U, 0x66aacc66U,
    0x48d89048U, 0x03050603U, 0xf601f7f6U, 0x0e121c0eU,
    0x61a3c261U, 0x355f6a35U, 0x57f9ae57U, 0xb9d069b9U,
    0x86911786U, 0xc15899c1U, 0x1d273a1dU, 0x9eb9279eU,
    0xe138d9e1U, 0xf813ebf8U, 0x98b32b98U, 0x11332211U,
    0x69bbd269U, 0xd970a9d9U, 0x8e89078eU, 0x94a73394U,
    0x9bb62d9bU, 0x1e223c1eU, 0x87921587U, 0xe920c9e9U,
    0xce4987ceU, 0x55ffaa55U, 0x28785028U, 0xdf7aa5dfU,
    0x8c8f038cU, 0xa1f859a1U, 0x89800989U, 0x0d171a0dU,
    0xbfda65bfU, 0xe631d7e6U, 0x42c68442U, 0x68b8d068U,
    0x41c38241U, 0x99b02999U, 0x2d775a2dU, 0x0f111e0fU,
    0xb0cb7bb0U, 0x54fca854U, 0xbbd66dbbU, 0x163a2c16U,
},
{
    0x6363a5c6U, 0x7c7c84f8U, 0x777799eeU, 0x7b7b8df6U,
    0xf2f20dffU, 0x6b6bbdd6U, 0x6f6fb1deU, 0xc5c55491U,
    0x30305060U, 0x01010302U, 0x6767a9ceU, 0x2b2b7d56U,
    0xfefe19e7U, 0xd7d762b5U, 0xababe64dU, 0x76769aecU,
    0xcaca458fU, 0x82829d1fU, 0xc9c94089U, 0x7d7d87faU,
    0xfafa15efU, 0x5959ebb2U, 0x4747c98eU, 0xf0f00bfbU,
    0xadadec41U, 0xd4d467b3U, 0xa2a2fd5fU, 0xafafea45U,
    0x9c9cbf23U, 0xa4a4f753U, 0x727296e4U, 0xc0c05b9bU,
    0xb7b7c275U, 0xfdfd1ce1U, 0x9393ae3dU, 0x26266a4cU,
    0x36365a6cU, 0x3f3f417eU, 0xf7f702f5U, 0xcccc4f83U,
    0x34345c68U, 0xa5a5f451U, 0xe5e534d1U, 0xf1f108f9U,
    0x717193e2U, 0xd8d873abU, 0x31315362U, 0x15153f2aU,
    0x04040c08U, 0xc7c75295U, 0x23236546U, 0xc3c35e9dU,
    0x18182830U, 0x9696a137U, 0x05050f0aU, 0x9a9ab52fU,
    0x0707090eU, 0x12123624U, 0x80809b1bU, 0xe2e23ddfU,
    0xebeb26cdU, 0x2727694eU, 0xb2b2cd7fU, 0x75759feaU,
    0x09091b12U, 0x83839e1dU, 0x2c2c7458U, 0x1a1a2e34U,
    0x1b1b2d36U, 0x6e6eb2dcU, 0x5a5aeeb4U, 0xa0a0fb5bU,
    0x5252f6a4U, 0x3b3b4d76U, 0xd6d661b7U, 0xb3b3ce7dU,
    0x29297b52U, 0xe3e33eddU, 0x2f2f715eU, 0x84849713U,
    0x5353f5a6U, 0xd1d168b9U, 0x00000000U, 0xeded2cc1U,
    0x20206040U, 0xfcfc1fe3U, 0xb1b1c879U, 0x5b5bedb6U,
    0x6a6abed4U, 0xcbcb468dU, 0xbebed967U, 0x39394b72U,
    0x4a4ade94U, 0x4c4cd498U, 0x5858e8b0U, 0xcfcf4a85U,
    0xd0d06bbbU, 0xefef2ac5U, 0xaaaae54fU, 0xfbfb16edU,
    0x4343c586U, 0x4d4dd79aU, 0x33335566U, 0x85859411U,
    0x4545cf8aU, 0xf9f910e9U, 0x02020604U, 0x7f7f81feU,
    0x5050f0a0U, 0x3c3c4478U, 0x9f9fba25U, 0xa8a8e34bU,
    0x5151f3a2U, 0xa3a3fe5dU, 0x4040c080U, 0x8f8f8a05U,
    0x9292ad3fU, 0x9d9dbc21U, 0x38384870U, 0xf5f504f1U,
    0xbcbcdf63U, 0xb6b6c177U, 0xdada75afU, 0x21216342U,
    0x10103020U, 0xffff1ae5U, 0xf3f30efdU, 0xd2d26dbfU,
    0xcdcd4c81U, 0x0c0c1418U, 0x13133526U, 0xecec2fc3U,
    0x5f5fe1beU, 0x9797a235U, 0x4444cc88U, 0x1717392eU,
    0xc4c45793U, 0xa7a7f255U, 0x7e7e82fcU, 0x3d3d477aU,
    0x6464acc8U, 0x5d5de7baU, 0x19192b32U, 0x737395e6U,
    0x6060a0c0U, 0x81819819U, 0x4f4fd19eU, 0xdcdc7fa3U,
    0x22226644U, 0x2a2a7e54U, 0x9090ab3bU, 0x8888830bU,
    0x4646ca8cU, 0xeeee29c7U, 0xb8b8d36bU, 0x14143c28U,
    0xdede79a7U, 0x5e5ee2bcU, 0x0b0b1d16U, 0xdbdb76adU,
    0xe0e03bdbU, 0x32325664U, 0x3a3a4e74U, 0x0a0a1e14U,
    0x4949db92U, 0x06060a0cU, 0x24246c48U, 0x5c5ce4b8U,
    0xc2c25d9fU, 0xd3d36ebdU, 0xacacef43U, 0x6262a6c4U,
    0x9191a839U, 0x9595a431U, 0xe4e437d3U, 0x79798bf2U,
    0xe7e732d5U, 0xc8c8438bU, 0x3737596eU, 0x6d6db7daU,
    0x8d8d8c01U, 0xd5d564b1U, 0x4e4ed29cU, 0xa9a9e049U,
    0x6c6cb4d8U, 0x5656faacU, 0xf4f407f3U, 0xeaea25cfU,
    0x6565afcaU, 0x7a7a8ef4U, 0xaeaee947U, 0x08081810U,
    0xbabad56fU, 0x787888f0U, 0x25256f4aU, 0x2e2e725cU,
    0x1c1c2438U, 0xa6a6f157U, 0xb4b4c773U, 0xc6c65197U,
    0xe8e823cbU, 0xdddd7ca1U, 0x74749ce8U, 0x1f1f213eU,
    0x4b4bdd96U, 0xbdbddc61U, 0x8b8b860dU, 0x8a8a850fU,
    0x707090e0U, 0x3e3e427cU, 0xb5b5c471U, 0x6666aaccU,
    0x4848d890U, 0x03030506U, 0xf6f601f7U, 0x0e0e121cU,
    0x6161a3c2U, 0x35355f6aU, 0x5757f9aeU, 0xb9b9d069U,
    0x86869117U, 0xc1c15899U, 0x1d1d273aU, 0x9e9eb927U,
    0xe1e138d9U, 0xf8f813ebU, 0x9898b32bU, 0x11113322U,
    0x6969bbd2U, 0xd9d970a9U, 0x8e8e8907U, 0x9494a733U,
    0x9b9bb62dU, 0x1e1e223cU, 0x87879215U, 0xe9e920c9U,
    0xcece4987U, 0x5555ffaaU, 0x28287850U, 0xdfdf7aa5U,
    0x8c8c8f03U, 0xa1a1f859U, 0x89898009U, 0x0d0d171aU,
    0xbfbfda65U, 0xe6e631d7U, 0x4242c684U, 0x6868b8d0U,
    0x4141c382U, 0x9999b029U, 0x2d2d775aU, 0x0f0f111eU,
    0xb0b0cb7bU, 0x5454fca8U, 0xbbbbd66dU, 0x16163a2cU,
}
};

#ifdef HAVE_AES_DECRYPT
#if defined(__aarch64__) || !defined(WOLFSSL_ARMASM) || defined(WC_AES_TOUCH_LINES_C_CORE)
static WOLFSSL_AES_TABLE_SECTION WC_AES_TABLE_ALIGN const FLASH_QUALIFIER word32 Td[4][256] = {
{
    0x51f4a750U, 0x7e416553U, 0x1a17a4c3U, 0x3a275e96U,
    0x3bab6bcbU, 0x1f9d45f1U, 0xacfa58abU, 0x4be30393U,
    0x2030fa55U, 0xad766df6U, 0x88cc7691U, 0xf5024c25U,
    0x4fe5d7fcU, 0xc52acbd7U, 0x26354480U, 0xb562a38fU,
    0xdeb15a49U, 0x25ba1b67U, 0x45ea0e98U, 0x5dfec0e1U,
    0xc32f7502U, 0x814cf012U, 0x8d4697a3U, 0x6bd3f9c6U,
    0x038f5fe7U, 0x15929c95U, 0xbf6d7aebU, 0x955259daU,
    0xd4be832dU, 0x587421d3U, 0x49e06929U, 0x8ec9c844U,
    0x75c2896aU, 0xf48e7978U, 0x99583e6bU, 0x27b971ddU,
    0xbee14fb6U, 0xf088ad17U, 0xc920ac66U, 0x7dce3ab4U,
    0x63df4a18U, 0xe51a3182U, 0x97513360U, 0x62537f45U,
    0xb16477e0U, 0xbb6bae84U, 0xfe81a01cU, 0xf9082b94U,
    0x70486858U, 0x8f45fd19U, 0x94de6c87U, 0x527bf8b7U,
    0xab73d323U, 0x724b02e2U, 0xe31f8f57U, 0x6655ab2aU,
    0xb2eb2807U, 0x2fb5c203U, 0x86c57b9aU, 0xd33708a5U,
    0x302887f2U, 0x23bfa5b2U, 0x02036abaU, 0xed16825cU,
    0x8acf1c2bU, 0xa779b492U, 0xf307f2f0U, 0x4e69e2a1U,
    0x65daf4cdU, 0x0605bed5U, 0xd134621fU, 0xc4a6fe8aU,
    0x342e539dU, 0xa2f355a0U, 0x058ae132U, 0xa4f6eb75U,
    0x0b83ec39U, 0x4060efaaU, 0x5e719f06U, 0xbd6e1051U,
    0x3e218af9U, 0x96dd063dU, 0xdd3e05aeU, 0x4de6bd46U,
    0x91548db5U, 0x71c45d05U, 0x0406d46fU, 0x605015ffU,
    0x1998fb24U, 0xd6bde997U, 0x894043ccU, 0x67d99e77U,
    0xb0e842bdU, 0x07898b88U, 0xe7195b38U, 0x79c8eedbU,
    0xa17c0a47U, 0x7c420fe9U, 0xf8841ec9U, 0x00000000U,
    0x09808683U, 0x322bed48U, 0x1e1170acU, 0x6c5a724eU,
    0xfd0efffbU, 0x0f853856U, 0x3daed51eU, 0x362d3927U,
    0x0a0fd964U, 0x685ca621U, 0x9b5b54d1U, 0x24362e3aU,
    0x0c0a67b1U, 0x9357e70fU, 0xb4ee96d2U, 0x1b9b919eU,
    0x80c0c54fU, 0x61dc20a2U, 0x5a774b69U, 0x1c121a16U,
    0xe293ba0aU, 0xc0a02ae5U, 0x3c22e043U, 0x121b171dU,
    0x0e090d0bU, 0xf28bc7adU, 0x2db6a8b9U, 0x141ea9c8U,
    0x57f11985U, 0xaf75074cU, 0xee99ddbbU, 0xa37f60fdU,
    0xf701269fU, 0x5c72f5bcU, 0x44663bc5U, 0x5bfb7e34U,
    0x8b432976U, 0xcb23c6dcU, 0xb6edfc68U, 0xb8e4f163U,
    0xd731dccaU, 0x42638510U, 0x13972240U, 0x84c61120U,
    0x854a247dU, 0xd2bb3df8U, 0xaef93211U, 0xc729a16dU,
    0x1d9e2f4bU, 0xdcb230f3U, 0x0d8652ecU, 0x77c1e3d0U,
    0x2bb3166cU, 0xa970b999U, 0x119448faU, 0x47e96422U,
    0xa8fc8cc4U, 0xa0f03f1aU, 0x567d2cd8U, 0x223390efU,
    0x87494ec7U, 0xd938d1c1U, 0x8ccaa2feU, 0x98d40b36U,
    0xa6f581cfU, 0xa57ade28U, 0xdab78e26U, 0x3fadbfa4U,
    0x2c3a9de4U, 0x5078920dU, 0x6a5fcc9bU, 0x547e4662U,
    0xf68d13c2U, 0x90d8b8e8U, 0x2e39f75eU, 0x82c3aff5U,
    0x9f5d80beU, 0x69d0937cU, 0x6fd52da9U, 0xcf2512b3U,
    0xc8ac993bU, 0x10187da7U, 0xe89c636eU, 0xdb3bbb7bU,
    0xcd267809U, 0x6e5918f4U, 0xec9ab701U, 0x834f9aa8U,
    0xe6956e65U, 0xaaffe67eU, 0x21bccf08U, 0xef15e8e6U,
    0xbae79bd9U, 0x4a6f36ceU, 0xea9f09d4U, 0x29b07cd6U,
    0x31a4b2afU, 0x2a3f2331U, 0xc6a59430U, 0x35a266c0U,
    0x744ebc37U, 0xfc82caa6U, 0xe090d0b0U, 0x33a7d815U,
    0xf104984aU, 0x41ecdaf7U, 0x7fcd500eU, 0x1791f62fU,
    0x764dd68dU, 0x43efb04dU, 0xccaa4d54U, 0xe49604dfU,
    0x9ed1b5e3U, 0x4c6a881bU, 0xc12c1fb8U, 0x4665517fU,
    0x9d5eea04U, 0x018c355dU, 0xfa877473U, 0xfb0b412eU,
    0xb3671d5aU, 0x92dbd252U, 0xe9105633U, 0x6dd64713U,
    0x9ad7618cU, 0x37a10c7aU, 0x59f8148eU, 0xeb133c89U,
    0xcea927eeU, 0xb761c935U, 0xe11ce5edU, 0x7a47b13cU,
    0x9cd2df59U, 0x55f2733fU, 0x1814ce79U, 0x73c737bfU,
    0x53f7cdeaU, 0x5ffdaa5bU, 0xdf3d6f14U, 0x7844db86U,
    0xcaaff381U, 0xb968c43eU, 0x3824342cU, 0xc2a3405fU,
    0x161dc372U, 0xbce2250cU, 0x283c498bU, 0xff0d9541U,
    0x39a80171U, 0x080cb3deU, 0xd8b4e49cU, 0x6456c190U,
    0x7bcb8461U, 0xd532b670U, 0x486c5c74U, 0xd0b85742U,
},
{
    0x5051f4a7U, 0x537e4165U, 0xc31a17a4U, 0x963a275eU,
    0xcb3bab6bU, 0xf11f9d45U, 0xabacfa58U, 0x934be303U,
    0x552030faU, 0xf6ad766dU, 0x9188cc76U, 0x25f5024cU,
    0xfc4fe5d7U, 0xd7c52acbU, 0x80263544U, 0x8fb562a3U,
    0x49deb15aU, 0x6725ba1bU, 0x9845ea0eU, 0xe15dfec0U,
    0x02c32f75U, 0x12814cf0U, 0xa38d4697U, 0xc66bd3f9U,
    0xe7038f5fU, 0x9515929cU, 0xebbf6d7aU, 0xda955259U,
    0x2dd4be83U, 0xd3587421U, 0x2949e069U, 0x448ec9c8U,
    0x6a75c289U, 0x78f48e79U, 0x6b99583eU, 0xdd27b971U,
    0xb6bee14fU, 0x17f088adU, 0x66c920acU, 0xb47dce3aU,
    0x1863df4aU, 0x82e51a31U, 0x60975133U, 0x4562537fU,
    0xe0b16477U, 0x84bb6baeU, 0x1cfe81a0U, 0x94f9082bU,
    0x58704868U, 0x198f45fdU, 0x8794de6cU, 0xb7527bf8U,
    0x23ab73d3U, 0xe2724b02U, 0x57e31f8fU, 0x2a6655abU,
    0x07b2eb28U, 0x032fb5c2U, 0x9a86c57bU, 0xa5d33708U,
    0xf2302887U, 0xb223bfa5U, 0xba02036aU, 0x5ced1682U,
    0x2b8acf1cU, 0x92a779b4U, 0xf0f307f2U, 0xa14e69e2U,
    0xcd65daf4U, 0xd50605beU, 0x1fd13462U, 0x8ac4a6feU,
    0x9d342e53U, 0xa0a2f355U, 0x32058ae1U, 0x75a4f6ebU,
    0x390b83ecU, 0xaa4060efU, 0x065e719fU, 0x51bd6e10U,
    0xf93e218aU, 0x3d96dd06U, 0xaedd3e05U, 0x464de6bdU,
    0xb591548dU, 0x0571c45dU, 0x6f0406d4U, 0xff605015U,
    0x241998fbU, 0x97d6bde9U, 0xcc894043U, 0x7767d99eU,
    0xbdb0e842U, 0x8807898bU, 0x38e7195bU, 0xdb79c8eeU,
    0x47a17c0aU, 0xe97c420fU, 0xc9f8841eU, 0x00000000U,
    0x83098086U, 0x48322bedU, 0xac1e1170U, 0x4e6c5a72U,
    0xfbfd0effU, 0x560f8538U, 0x1e3daed5U, 0x27362d39U,
    0x640a0fd9U, 0x21685ca6U, 0xd19b5b54U, 0x3a24362eU,
    0xb10c0a67U, 0x0f9357e7U, 0xd2b4ee96U, 0x9e1b9b91U,
    0x4f80c0c5U, 0xa261dc20U, 0x695a774bU, 0x161c121aU,
    0x0ae293baU, 0xe5c0a02aU, 0x433c22e0U, 0x1d121b17U,
    0x0b0e090dU, 0xadf28bc7U, 0xb92db6a8U, 0xc8141ea9U,
    0x8557f119U, 0x4caf7507U, 0xbbee99ddU, 0xfda37f60U,
    0x9ff70126U, 0xbc5c72f5U, 0xc544663bU, 0x345bfb7eU,
    0x768b4329U, 0xdccb23c6U, 0x68b6edfcU, 0x63b8e4f1U,
    0xcad731dcU, 0x10426385U, 0x40139722U, 0x2084c611U,
    0x7d854a24U, 0xf8d2bb3dU, 0x11aef932U, 0x6dc729a1U,
    0x4b1d9e2fU, 0xf3dcb230U, 0xec0d8652U, 0xd077c1e3U,
    0x6c2bb316U, 0x99a970b9U, 0xfa119448U, 0x2247e964U,
    0xc4a8fc8cU, 0x1aa0f03fU, 0xd8567d2cU, 0xef223390U,
    0xc787494eU, 0xc1d938d1U, 0xfe8ccaa2U, 0x3698d40bU,
    0xcfa6f581U, 0x28a57adeU, 0x26dab78eU, 0xa43fadbfU,
    0xe42c3a9dU, 0x0d507892U, 0x9b6a5fccU, 0x62547e46U,
    0xc2f68d13U, 0xe890d8b8U, 0x5e2e39f7U, 0xf582c3afU,
    0xbe9f5d80U, 0x7c69d093U, 0xa96fd52dU, 0xb3cf2512U,
    0x3bc8ac99U, 0xa710187dU, 0x6ee89c63U, 0x7bdb3bbbU,
    0x09cd2678U, 0xf46e5918U, 0x01ec9ab7U, 0xa8834f9aU,
    0x65e6956eU, 0x7eaaffe6U, 0x0821bccfU, 0xe6ef15e8U,
    0xd9bae79bU, 0xce4a6f36U, 0xd4ea9f09U, 0xd629b07cU,
    0xaf31a4b2U, 0x312a3f23U, 0x30c6a594U, 0xc035a266U,
    0x37744ebcU, 0xa6fc82caU, 0xb0e090d0U, 0x1533a7d8U,
    0x4af10498U, 0xf741ecdaU, 0x0e7fcd50U, 0x2f1791f6U,
    0x8d764dd6U, 0x4d43efb0U, 0x54ccaa4dU, 0xdfe49604U,
    0xe39ed1b5U, 0x1b4c6a88U, 0xb8c12c1fU, 0x7f466551U,
    0x049d5eeaU, 0x5d018c35U, 0x73fa8774U, 0x2efb0b41U,
    0x5ab3671dU, 0x5292dbd2U, 0x33e91056U, 0x136dd647U,
    0x8c9ad761U, 0x7a37a10cU, 0x8e59f814U, 0x89eb133cU,
    0xeecea927U, 0x35b761c9U, 0xede11ce5U, 0x3c7a47b1U,
    0x599cd2dfU, 0x3f55f273U, 0x791814ceU, 0xbf73c737U,
    0xea53f7cdU, 0x5b5ffdaaU, 0x14df3d6fU, 0x867844dbU,
    0x81caaff3U, 0x3eb968c4U, 0x2c382434U, 0x5fc2a340U,
    0x72161dc3U, 0x0cbce225U, 0x8b283c49U, 0x41ff0d95U,
    0x7139a801U, 0xde080cb3U, 0x9cd8b4e4U, 0x906456c1U,
    0x617bcb84U, 0x70d532b6U, 0x74486c5cU, 0x42d0b857U,
},
{
    0xa75051f4U, 0x65537e41U, 0xa4c31a17U, 0x5e963a27U,
    0x6bcb3babU, 0x45f11f9dU, 0x58abacfaU, 0x03934be3U,
    0xfa552030U, 0x6df6ad76U, 0x769188ccU, 0x4c25f502U,
    0xd7fc4fe5U, 0xcbd7c52aU, 0x44802635U, 0xa38fb562U,
    0x5a49deb1U, 0x1b6725baU, 0x0e9845eaU, 0xc0e15dfeU,
    0x7502c32fU, 0xf012814cU, 0x97a38d46U, 0xf9c66bd3U,
    0x5fe7038fU, 0x9c951592U, 0x7aebbf6dU, 0x59da9552U,
    0x832dd4beU, 0x21d35874U, 0x692949e0U, 0xc8448ec9U,
    0x896a75c2U, 0x7978f48eU, 0x3e6b9958U, 0x71dd27b9U,
    0x4fb6bee1U, 0xad17f088U, 0xac66c920U, 0x3ab47dceU,
    0x4a1863dfU, 0x3182e51aU, 0x33609751U, 0x7f456253U,
    0x77e0b164U, 0xae84bb6bU, 0xa01cfe81U, 0x2b94f908U,
    0x68587048U, 0xfd198f45U, 0x6c8794deU, 0xf8b7527bU,
    0xd323ab73U, 0x02e2724bU, 0x8f57e31fU, 0xab2a6655U,
    0x2807b2ebU, 0xc2032fb5U, 0x7b9a86c5U, 0x08a5d337U,
    0x87f23028U, 0xa5b223bfU, 0x6aba0203U, 0x825ced16U,
    0x1c2b8acfU, 0xb492a779U, 0xf2f0f307U, 0xe2a14e69U,
    0xf4cd65daU, 0xbed50605U, 0x621fd134U, 0xfe8ac4a6U,
    0x539d342eU, 0x55a0a2f3U, 0xe132058aU, 0xeb75a4f6U,
    0xec390b83U, 0xefaa4060U, 0x9f065e71U, 0x1051bd6eU,

    0x8af93e21U, 0x063d96ddU, 0x05aedd3eU, 0xbd464de6U,
    0x8db59154U, 0x5d0571c4U, 0xd46f0406U, 0x15ff6050U,
    0xfb241998U, 0xe997d6bdU, 0x43cc8940U, 0x9e7767d9U,
    0x42bdb0e8U, 0x8b880789U, 0x5b38e719U, 0xeedb79c8U,
    0x0a47a17cU, 0x0fe97c42U, 0x1ec9f884U, 0x00000000U,
    0x86830980U, 0xed48322bU, 0x70ac1e11U, 0x724e6c5aU,
    0xfffbfd0eU, 0x38560f85U, 0xd51e3daeU, 0x3927362dU,
    0xd9640a0fU, 0xa621685cU, 0x54d19b5bU, 0x2e3a2436U,
    0x67b10c0aU, 0xe70f9357U, 0x96d2b4eeU, 0x919e1b9bU,
    0xc54f80c0U, 0x20a261dcU, 0x4b695a77U, 0x1a161c12U,
    0xba0ae293U, 0x2ae5c0a0U, 0xe0433c22U, 0x171d121bU,
    0x0d0b0e09U, 0xc7adf28bU, 0xa8b92db6U, 0xa9c8141eU,
    0x198557f1U, 0x074caf75U, 0xddbbee99U, 0x60fda37fU,
    0x269ff701U, 0xf5bc5c72U, 0x3bc54466U, 0x7e345bfbU,
    0x29768b43U, 0xc6dccb23U, 0xfc68b6edU, 0xf163b8e4U,
    0xdccad731U, 0x85104263U, 0x22401397U, 0x112084c6U,
    0x247d854aU, 0x3df8d2bbU, 0x3211aef9U, 0xa16dc729U,
    0x2f4b1d9eU, 0x30f3dcb2U, 0x52ec0d86U, 0xe3d077c1U,
    0x166c2bb3U, 0xb999a970U, 0x48fa1194U, 0x642247e9U,
    0x8cc4a8fcU, 0x3f1aa0f0U, 0x2cd8567dU, 0x90ef2233U,
    0x4ec78749U, 0xd1c1d938U, 0xa2fe8ccaU, 0x0b3698d4U,
    0x81cfa6f5U, 0xde28a57aU, 0x8e26dab7U, 0xbfa43fadU,
    0x9de42c3aU, 0x920d5078U, 0xcc9b6a5fU, 0x4662547eU,
    0x13c2f68dU, 0xb8e890d8U, 0xf75e2e39U, 0xaff582c3U,
    0x80be9f5dU, 0x937c69d0U, 0x2da96fd5U, 0x12b3cf25U,
    0x993bc8acU, 0x7da71018U, 0x636ee89cU, 0xbb7bdb3bU,
    0x7809cd26U, 0x18f46e59U, 0xb701ec9aU, 0x9aa8834fU,
    0x6e65e695U, 0xe67eaaffU, 0xcf0821bcU, 0xe8e6ef15U,
    0x9bd9bae7U, 0x36ce4a6fU, 0x09d4ea9fU, 0x7cd629b0U,
    0xb2af31a4U, 0x23312a3fU, 0x9430c6a5U, 0x66c035a2U,
    0xbc37744eU, 0xcaa6fc82U, 0xd0b0e090U, 0xd81533a7U,
    0x984af104U, 0xdaf741ecU, 0x500e7fcdU, 0xf62f1791U,
    0xd68d764dU, 0xb04d43efU, 0x4d54ccaaU, 0x04dfe496U,
    0xb5e39ed1U, 0x881b4c6aU, 0x1fb8c12cU, 0x517f4665U,
    0xea049d5eU, 0x355d018cU, 0x7473fa87U, 0x412efb0bU,
    0x1d5ab367U, 0xd25292dbU, 0x5633e910U, 0x47136dd6U,
    0x618c9ad7U, 0x0c7a37a1U, 0x148e59f8U, 0x3c89eb13U,
    0x27eecea9U, 0xc935b761U, 0xe5ede11cU, 0xb13c7a47U,
    0xdf599cd2U, 0x733f55f2U, 0xce791814U, 0x37bf73c7U,
    0xcdea53f7U, 0xaa5b5ffdU, 0x6f14df3dU, 0xdb867844U,
    0xf381caafU, 0xc43eb968U, 0x342c3824U, 0x405fc2a3U,
    0xc372161dU, 0x250cbce2U, 0x498b283cU, 0x9541ff0dU,
    0x017139a8U, 0xb3de080cU, 0xe49cd8b4U, 0xc1906456U,
    0x84617bcbU, 0xb670d532U, 0x5c74486cU, 0x5742d0b8U,
},
{
    0xf4a75051U, 0x4165537eU, 0x17a4c31aU, 0x275e963aU,
    0xab6bcb3bU, 0x9d45f11fU, 0xfa58abacU, 0xe303934bU,
    0x30fa5520U, 0x766df6adU, 0xcc769188U, 0x024c25f5U,
    0xe5d7fc4fU, 0x2acbd7c5U, 0x35448026U, 0x62a38fb5U,
    0xb15a49deU, 0xba1b6725U, 0xea0e9845U, 0xfec0e15dU,
    0x2f7502c3U, 0x4cf01281U, 0x4697a38dU, 0xd3f9c66bU,
    0x8f5fe703U, 0x929c9515U, 0x6d7aebbfU, 0x5259da95U,
    0xbe832dd4U, 0x7421d358U, 0xe0692949U, 0xc9c8448eU,
    0xc2896a75U, 0x8e7978f4U, 0x583e6b99U, 0xb971dd27U,
    0xe14fb6beU, 0x88ad17f0U, 0x20ac66c9U, 0xce3ab47dU,
    0xdf4a1863U, 0x1a3182e5U, 0x51336097U, 0x537f4562U,
    0x6477e0b1U, 0x6bae84bbU, 0x81a01cfeU, 0x082b94f9U,
    0x48685870U, 0x45fd198fU, 0xde6c8794U, 0x7bf8b752U,
    0x73d323abU, 0x4b02e272U, 0x1f8f57e3U, 0x55ab2a66U,
    0xeb2807b2U, 0xb5c2032fU, 0xc57b9a86U, 0x3708a5d3U,
    0x2887f230U, 0xbfa5b223U, 0x036aba02U, 0x16825cedU,
    0xcf1c2b8aU, 0x79b492a7U, 0x07f2f0f3U, 0x69e2a14eU,
    0xdaf4cd65U, 0x05bed506U, 0x34621fd1U, 0xa6fe8ac4U,
    0x2e539d34U, 0xf355a0a2U, 0x8ae13205U, 0xf6eb75a4U,
    0x83ec390bU, 0x60efaa40U, 0x719f065eU, 0x6e1051bdU,
    0x218af93eU, 0xdd063d96U, 0x3e05aeddU, 0xe6bd464dU,
    0x548db591U, 0xc45d0571U, 0x06d46f04U, 0x5015ff60U,
    0x98fb2419U, 0xbde997d6U, 0x4043cc89U, 0xd99e7767U,
    0xe842bdb0U, 0x898b8807U, 0x195b38e7U, 0xc8eedb79U,
    0x7c0a47a1U, 0x420fe97cU, 0x841ec9f8U, 0x00000000U,
    0x80868309U, 0x2bed4832U, 0x1170ac1eU, 0x5a724e6cU,
    0x0efffbfdU, 0x8538560fU, 0xaed51e3dU, 0x2d392736U,
    0x0fd9640aU, 0x5ca62168U, 0x5b54d19bU, 0x362e3a24U,
    0x0a67b10cU, 0x57e70f93U, 0xee96d2b4U, 0x9b919e1bU,
    0xc0c54f80U, 0xdc20a261U, 0x774b695aU, 0x121a161cU,
    0x93ba0ae2U, 0xa02ae5c0U, 0x22e0433cU, 0x1b171d12U,
    0x090d0b0eU, 0x8bc7adf2U, 0xb6a8b92dU, 0x1ea9c814U,
    0xf1198557U, 0x75074cafU, 0x99ddbbeeU, 0x7f60fda3U,
    0x01269ff7U, 0x72f5bc5cU, 0x663bc544U, 0xfb7e345bU,
    0x4329768bU, 0x23c6dccbU, 0xedfc68b6U, 0xe4f163b8U,
    0x31dccad7U, 0x63851042U, 0x97224013U, 0xc6112084U,
    0x4a247d85U, 0xbb3df8d2U, 0xf93211aeU, 0x29a16dc7U,
    0x9e2f4b1dU, 0xb230f3dcU, 0x8652ec0dU, 0xc1e3d077U,
    0xb3166c2bU, 0x70b999a9U, 0x9448fa11U, 0xe9642247U,
    0xfc8cc4a8U, 0xf03f1aa0U, 0x7d2cd856U, 0x3390ef22U,
    0x494ec787U, 0x38d1c1d9U, 0xcaa2fe8cU, 0xd40b3698U,
    0xf581cfa6U, 0x7ade28a5U, 0xb78e26daU, 0xadbfa43fU,
    0x3a9de42cU, 0x78920d50U, 0x5fcc9b6aU, 0x7e466254U,
    0x8d13c2f6U, 0xd8b8e890U, 0x39f75e2eU, 0xc3aff582U,
    0x5d80be9fU, 0xd0937c69U, 0xd52da96fU, 0x2512b3cfU,
    0xac993bc8U, 0x187da710U, 0x9c636ee8U, 0x3bbb7bdbU,
    0x267809cdU, 0x5918f46eU, 0x9ab701ecU, 0x4f9aa883U,
    0x956e65e6U, 0xffe67eaaU, 0xbccf0821U, 0x15e8e6efU,
    0xe79bd9baU, 0x6f36ce4aU, 0x9f09d4eaU, 0xb07cd629U,
    0xa4b2af31U, 0x3f23312aU, 0xa59430c6U, 0xa266c035U,
    0x4ebc3774U, 0x82caa6fcU, 0x90d0b0e0U, 0xa7d81533U,
    0x04984af1U, 0xecdaf741U, 0xcd500e7fU, 0x91f62f17U,
    0x4dd68d76U, 0xefb04d43U, 0xaa4d54ccU, 0x9604dfe4U,
    0xd1b5e39eU, 0x6a881b4cU, 0x2c1fb8c1U, 0x65517f46U,
    0x5eea049dU, 0x8c355d01U, 0x877473faU, 0x0b412efbU,
    0x671d5ab3U, 0xdbd25292U, 0x105633e9U, 0xd647136dU,
    0xd7618c9aU, 0xa10c7a37U, 0xf8148e59U, 0x133c89ebU,
    0xa927eeceU, 0x61c935b7U, 0x1ce5ede1U, 0x47b13c7aU,
    0xd2df599cU, 0xf2733f55U, 0x14ce7918U, 0xc737bf73U,
    0xf7cdea53U, 0xfdaa5b5fU, 0x3d6f14dfU, 0x44db8678U,
    0xaff381caU, 0x68c43eb9U, 0x24342c38U, 0xa3405fc2U,
    0x1dc37216U, 0xe2250cbcU, 0x3c498b28U, 0x0d9541ffU,
    0xa8017139U, 0x0cb3de08U, 0xb4e49cd8U, 0x56c19064U,
    0xcb84617bU, 0x32b670d5U, 0x6c5c7448U, 0xb85742d0U,
}
};
#endif /* __aarch64__ || !WOLFSSL_ARMASM */
#endif /* HAVE_AES_DECRYPT */
#endif /* WOLFSSL_AES_SMALL_TABLES */

#ifdef HAVE_AES_DECRYPT
#if (defined(HAVE_AES_CBC) && !defined(WOLFSSL_DEVCRYPTO_CBC)) || \
     defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
#if defined(__aarch64__) || !defined(WOLFSSL_ARMASM) || defined(WC_AES_TOUCH_LINES_C_CORE)
static WOLFSSL_AES_TABLE_SECTION WC_AES_TABLE_ALIGN const FLASH_QUALIFIER byte Td4[256] =
{
    0x52U, 0x09U, 0x6aU, 0xd5U, 0x30U, 0x36U, 0xa5U, 0x38U,
    0xbfU, 0x40U, 0xa3U, 0x9eU, 0x81U, 0xf3U, 0xd7U, 0xfbU,
    0x7cU, 0xe3U, 0x39U, 0x82U, 0x9bU, 0x2fU, 0xffU, 0x87U,
    0x34U, 0x8eU, 0x43U, 0x44U, 0xc4U, 0xdeU, 0xe9U, 0xcbU,
    0x54U, 0x7bU, 0x94U, 0x32U, 0xa6U, 0xc2U, 0x23U, 0x3dU,
    0xeeU, 0x4cU, 0x95U, 0x0bU, 0x42U, 0xfaU, 0xc3U, 0x4eU,
    0x08U, 0x2eU, 0xa1U, 0x66U, 0x28U, 0xd9U, 0x24U, 0xb2U,
    0x76U, 0x5bU, 0xa2U, 0x49U, 0x6dU, 0x8bU, 0xd1U, 0x25U,
    0x72U, 0xf8U, 0xf6U, 0x64U, 0x86U, 0x68U, 0x98U, 0x16U,
    0xd4U, 0xa4U, 0x5cU, 0xccU, 0x5dU, 0x65U, 0xb6U, 0x92U,
    0x6cU, 0x70U, 0x48U, 0x50U, 0xfdU, 0xedU, 0xb9U, 0xdaU,
    0x5eU, 0x15U, 0x46U, 0x57U, 0xa7U, 0x8dU, 0x9dU, 0x84U,
    0x90U, 0xd8U, 0xabU, 0x00U, 0x8cU, 0xbcU, 0xd3U, 0x0aU,
    0xf7U, 0xe4U, 0x58U, 0x05U, 0xb8U, 0xb3U, 0x45U, 0x06U,
    0xd0U, 0x2cU, 0x1eU, 0x8fU, 0xcaU, 0x3fU, 0x0fU, 0x02U,
    0xc1U, 0xafU, 0xbdU, 0x03U, 0x01U, 0x13U, 0x8aU, 0x6bU,
    0x3aU, 0x91U, 0x11U, 0x41U, 0x4fU, 0x67U, 0xdcU, 0xeaU,
    0x97U, 0xf2U, 0xcfU, 0xceU, 0xf0U, 0xb4U, 0xe6U, 0x73U,
    0x96U, 0xacU, 0x74U, 0x22U, 0xe7U, 0xadU, 0x35U, 0x85U,
    0xe2U, 0xf9U, 0x37U, 0xe8U, 0x1cU, 0x75U, 0xdfU, 0x6eU,
    0x47U, 0xf1U, 0x1aU, 0x71U, 0x1dU, 0x29U, 0xc5U, 0x89U,
    0x6fU, 0xb7U, 0x62U, 0x0eU, 0xaaU, 0x18U, 0xbeU, 0x1bU,
    0xfcU, 0x56U, 0x3eU, 0x4bU, 0xc6U, 0xd2U, 0x79U, 0x20U,
    0x9aU, 0xdbU, 0xc0U, 0xfeU, 0x78U, 0xcdU, 0x5aU, 0xf4U,
    0x1fU, 0xddU, 0xa8U, 0x33U, 0x88U, 0x07U, 0xc7U, 0x31U,
    0xb1U, 0x12U, 0x10U, 0x59U, 0x27U, 0x80U, 0xecU, 0x5fU,
    0x60U, 0x51U, 0x7fU, 0xa9U, 0x19U, 0xb5U, 0x4aU, 0x0dU,
    0x2dU, 0xe5U, 0x7aU, 0x9fU, 0x93U, 0xc9U, 0x9cU, 0xefU,
    0xa0U, 0xe0U, 0x3bU, 0x4dU, 0xaeU, 0x2aU, 0xf5U, 0xb0U,
    0xc8U, 0xebU, 0xbbU, 0x3cU, 0x83U, 0x53U, 0x99U, 0x61U,
    0x17U, 0x2bU, 0x04U, 0x7eU, 0xbaU, 0x77U, 0xd6U, 0x26U,
    0xe1U, 0x69U, 0x14U, 0x63U, 0x55U, 0x21U, 0x0cU, 0x7dU,
};
#endif
#endif /* HAVE_AES_CBC || WOLFSSL_AES_DIRECT */
#endif /* HAVE_AES_DECRYPT */

/* Extract octet y of word x.  Mask with 0xFF explicitly: a (byte) cast only
 * truncates to 8 bits where a byte is 8 bits; on a wider-byte target (C28x,
 * CHAR_BIT==16) it would leave a >8-bit Te/Td table index. */
#define GETBYTE(x, y) (word32)(((x) >> (8 * (y))) & 0xFFU)

#ifdef WOLFSSL_AES_SMALL_TABLES
static WOLFSSL_AES_TABLE_SECTION WC_AES_TABLE_ALIGN const byte Tsbox[256] = {
    0x63U, 0x7cU, 0x77U, 0x7bU, 0xf2U, 0x6bU, 0x6fU, 0xc5U,
    0x30U, 0x01U, 0x67U, 0x2bU, 0xfeU, 0xd7U, 0xabU, 0x76U,
    0xcaU, 0x82U, 0xc9U, 0x7dU, 0xfaU, 0x59U, 0x47U, 0xf0U,
    0xadU, 0xd4U, 0xa2U, 0xafU, 0x9cU, 0xa4U, 0x72U, 0xc0U,
    0xb7U, 0xfdU, 0x93U, 0x26U, 0x36U, 0x3fU, 0xf7U, 0xccU,
    0x34U, 0xa5U, 0xe5U, 0xf1U, 0x71U, 0xd8U, 0x31U, 0x15U,
    0x04U, 0xc7U, 0x23U, 0xc3U, 0x18U, 0x96U, 0x05U, 0x9aU,
    0x07U, 0x12U, 0x80U, 0xe2U, 0xebU, 0x27U, 0xb2U, 0x75U,
    0x09U, 0x83U, 0x2cU, 0x1aU, 0x1bU, 0x6eU, 0x5aU, 0xa0U,
    0x52U, 0x3bU, 0xd6U, 0xb3U, 0x29U, 0xe3U, 0x2fU, 0x84U,
    0x53U, 0xd1U, 0x00U, 0xedU, 0x20U, 0xfcU, 0xb1U, 0x5bU,
    0x6aU, 0xcbU, 0xbeU, 0x39U, 0x4aU, 0x4cU, 0x58U, 0xcfU,
    0xd0U, 0xefU, 0xaaU, 0xfbU, 0x43U, 0x4dU, 0x33U, 0x85U,
    0x45U, 0xf9U, 0x02U, 0x7fU, 0x50U, 0x3cU, 0x9fU, 0xa8U,
    0x51U, 0xa3U, 0x40U, 0x8fU, 0x92U, 0x9dU, 0x38U, 0xf5U,
    0xbcU, 0xb6U, 0xdaU, 0x21U, 0x10U, 0xffU, 0xf3U, 0xd2U,
    0xcdU, 0x0cU, 0x13U, 0xecU, 0x5fU, 0x97U, 0x44U, 0x17U,
    0xc4U, 0xa7U, 0x7eU, 0x3dU, 0x64U, 0x5dU, 0x19U, 0x73U,
    0x60U, 0x81U, 0x4fU, 0xdcU, 0x22U, 0x2aU, 0x90U, 0x88U,
    0x46U, 0xeeU, 0xb8U, 0x14U, 0xdeU, 0x5eU, 0x0bU, 0xdbU,
    0xe0U, 0x32U, 0x3aU, 0x0aU, 0x49U, 0x06U, 0x24U, 0x5cU,
    0xc2U, 0xd3U, 0xacU, 0x62U, 0x91U, 0x95U, 0xe4U, 0x79U,
    0xe7U, 0xc8U, 0x37U, 0x6dU, 0x8dU, 0xd5U, 0x4eU, 0xa9U,
    0x6cU, 0x56U, 0xf4U, 0xeaU, 0x65U, 0x7aU, 0xaeU, 0x08U,
    0xbaU, 0x78U, 0x25U, 0x2eU, 0x1cU, 0xa6U, 0xb4U, 0xc6U,
    0xe8U, 0xddU, 0x74U, 0x1fU, 0x4bU, 0xbdU, 0x8bU, 0x8aU,
    0x70U, 0x3eU, 0xb5U, 0x66U, 0x48U, 0x03U, 0xf6U, 0x0eU,
    0x61U, 0x35U, 0x57U, 0xb9U, 0x86U, 0xc1U, 0x1dU, 0x9eU,
    0xe1U, 0xf8U, 0x98U, 0x11U, 0x69U, 0xd9U, 0x8eU, 0x94U,
    0x9bU, 0x1eU, 0x87U, 0xe9U, 0xceU, 0x55U, 0x28U, 0xdfU,
    0x8cU, 0xa1U, 0x89U, 0x0dU, 0xbfU, 0xe6U, 0x42U, 0x68U,
    0x41U, 0x99U, 0x2dU, 0x0fU, 0xb0U, 0x54U, 0xbbU, 0x16U
};

#define AES_XTIME(x)    ((byte)((byte)((x) << 1) ^ ((0 - ((x) >> 7)) & 0x1b)))

static WARN_UNUSED_RESULT word32 col_mul(
    word32 t, int i2, int i3, int ia, int ib)
{
    byte t3 = GETBYTE(t, i3);
    byte tm = AES_XTIME(GETBYTE(t, i2) ^ t3);

    return GETBYTE(t, ia) ^ GETBYTE(t, ib) ^ t3 ^ tm;
}

#if defined(HAVE_AES_DECRYPT) && \
    (defined(HAVE_AES_CBC) || defined(HAVE_AES_ECB) || \
     defined(WOLFSSL_AES_DIRECT))
static WARN_UNUSED_RESULT word32 inv_col_mul(
    word32 t, int i9, int ib, int id, int ie)
{
    byte t9 = GETBYTE(t, i9);
    byte tb = GETBYTE(t, ib);
    byte td = GETBYTE(t, id);
    byte te = GETBYTE(t, ie);
    byte t0 = t9 ^ tb ^ td;
    return t0 ^ AES_XTIME(AES_XTIME(AES_XTIME(t0 ^ te) ^ td ^ te) ^ tb ^ te);
}
#endif /* HAVE_AES_DECRYPT && (HAVE_AES_CBC || HAVE_AES_ECB || WOLFSSL_AES_DIRECT) */
#endif /* WOLFSSL_AES_SMALL_TABLES */
#endif
#endif

#if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT) || \
                                    defined(HAVE_AESCCM) || defined(HAVE_AESGCM)
#if defined(WC_AES_TOUCH_LINES_C_CORE) || !defined(WOLFSSL_ARMASM) || defined(WOLFSSL_AES_DIRECT) || \
      defined(HAVE_AESCCM)


#ifndef WC_AES_BITSLICED

/* WC_CACHE_LINE_SZ is defined above, before the tables, so they can be aligned
 * to it. */

#ifndef WC_NO_CACHE_RESISTANT

/* WOLFSSL_AES_TOUCH_LINES is auto-enabled for __riscv above (and for
 * CTR_DRBG in settings.h), before the table alignment is decided. */

#ifndef WOLFSSL_AES_SMALL_TABLES
/* load 4 Te Tables into cache by cache line stride */
static WARN_UNUSED_RESULT WC_INLINE word32 PreFetchTe(void)
{
#ifndef WOLFSSL_AES_TOUCH_LINES
    volatile word32 x = 0;
    int i;
    int j;

    for (i = 0; i < 4; i++) {
        /* 256 elements, each one is 4 bytes */
        for (j = 0; j < 256; j += WC_CACHE_LINE_SZ / 4) {
            x &= Te[i][j];
        }
    }

    return x;
#else
    return 0;
#endif
}
#else
/* load sbox into cache by cache line stride */
static WARN_UNUSED_RESULT WC_INLINE word32 PreFetchSBox(void)
{
#ifndef WOLFSSL_AES_TOUCH_LINES
    volatile word32 x = 0;
    int i;

    for (i = 0; i < 256; i += WC_CACHE_LINE_SZ/4) {
        x &= Tsbox[i];
    }

    return x;
#else
    return 0;
#endif
}
#endif
#endif

#ifdef WOLFSSL_AES_TOUCH_LINES
#if WC_CACHE_LINE_SZ == 128
    #define WC_CACHE_LINE_BITS      5
    #define WC_CACHE_LINE_MASK_HI   0xe0
    #define WC_CACHE_LINE_MASK_LO   0x1f
    #define WC_CACHE_LINE_ADD       0x20
#elif WC_CACHE_LINE_SZ == 64
    #define WC_CACHE_LINE_BITS      4
    #define WC_CACHE_LINE_MASK_HI   0xf0
    #define WC_CACHE_LINE_MASK_LO   0x0f
    #define WC_CACHE_LINE_ADD       0x10
#elif WC_CACHE_LINE_SZ == 32
    #define WC_CACHE_LINE_BITS      3
    #define WC_CACHE_LINE_MASK_HI   0xf8
    #define WC_CACHE_LINE_MASK_LO   0x07
    #define WC_CACHE_LINE_ADD       0x08
#elif WC_CACHE_LINE_SZ == 16
    #define WC_CACHE_LINE_BITS      2
    #define WC_CACHE_LINE_MASK_HI   0xfc
    #define WC_CACHE_LINE_MASK_LO   0x03
    #define WC_CACHE_LINE_ADD       0x04
#elif WC_CACHE_LINE_SZ == 8
    #define WC_CACHE_LINE_BITS      1
    #define WC_CACHE_LINE_MASK_HI   0xfe
    #define WC_CACHE_LINE_MASK_LO   0x01
    #define WC_CACHE_LINE_ADD       0x02
#elif WC_CACHE_LINE_SZ == 4
    #define WC_CACHE_LINE_BITS      0
    #define WC_CACHE_LINE_MASK_HI   0xff
    #define WC_CACHE_LINE_MASK_LO   0x00
    #define WC_CACHE_LINE_ADD       0x01
#else
    #error Cache line size not supported
#endif

#ifndef WOLFSSL_AES_SMALL_TABLES
static word32 GetTable(const word32* t, byte o)
{
#if WC_CACHE_LINE_SZ == 64
    word32 e;
    byte hi = o & 0xf0;
    byte lo = o & 0x0f;

    e  = t[lo + 0x00] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x10] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x20] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x30] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x40] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x50] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x60] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x70] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x80] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x90] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0xa0] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0xb0] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0xc0] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0xd0] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0xe0] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0xf0] & ((word32)0 - (((word32)hi - 0x01) >> 31));

    return e;
#else
    word32 e = 0;
    int i;
    byte hi = o & WC_CACHE_LINE_MASK_HI;
    byte lo = o & WC_CACHE_LINE_MASK_LO;

    for (i = 0; i < 256; i += (1 << WC_CACHE_LINE_BITS)) {
        e |= t[lo + i] & ((word32)0 - (((word32)hi - 0x01) >> 31));
        hi -= WC_CACHE_LINE_ADD;
    }

    return e;
#endif
}
#endif

#ifdef WOLFSSL_AES_SMALL_TABLES
static byte GetTable8(const byte* t, byte o)
{
#if WC_CACHE_LINE_SZ == 64
    byte e;
    byte hi = o & 0xf0;
    byte lo = o & 0x0f;

    e  = t[lo + 0x00] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x10] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x20] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x30] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x40] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x50] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x60] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x70] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x80] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0x90] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0xa0] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0xb0] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0xc0] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0xd0] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0xe0] & ((word32)0 - (((word32)hi - 0x01) >> 31)); hi -= 0x10;
    e |= t[lo + 0xf0] & ((word32)0 - (((word32)hi - 0x01) >> 31));

    return e;
#else
    byte e = 0;
    int i;
    byte hi = o & WC_CACHE_LINE_MASK_HI;
    byte lo = o & WC_CACHE_LINE_MASK_LO;

    for (i = 0; i < 256; i += (1 << WC_CACHE_LINE_BITS)) {
        e |= t[lo + i] & ((word32)0 - (((word32)hi - 0x01) >> 31));
        hi -= WC_CACHE_LINE_ADD;
    }

    return e;
#endif
}
#endif

#ifndef WOLFSSL_AES_SMALL_TABLES
static void GetTable_Multi(const word32* t, word32* t0, byte o0,
    word32* t1, byte o1, word32* t2, byte o2, word32* t3, byte o3)
{
    word32 e0 = 0;
    word32 e1 = 0;
    word32 e2 = 0;
    word32 e3 = 0;
    byte hi0 = o0 & WC_CACHE_LINE_MASK_HI;
    byte lo0 = o0 & WC_CACHE_LINE_MASK_LO;
    byte hi1 = o1 & WC_CACHE_LINE_MASK_HI;
    byte lo1 = o1 & WC_CACHE_LINE_MASK_LO;
    byte hi2 = o2 & WC_CACHE_LINE_MASK_HI;
    byte lo2 = o2 & WC_CACHE_LINE_MASK_LO;
    byte hi3 = o3 & WC_CACHE_LINE_MASK_HI;
    byte lo3 = o3 & WC_CACHE_LINE_MASK_LO;
    int i;

    for (i = 0; i < 256; i += (1 << WC_CACHE_LINE_BITS)) {
        e0 |= t[lo0 + i] & ((word32)0 - (((word32)hi0 - 0x01) >> 31));
        hi0 -= WC_CACHE_LINE_ADD;
        e1 |= t[lo1 + i] & ((word32)0 - (((word32)hi1 - 0x01) >> 31));
        hi1 -= WC_CACHE_LINE_ADD;
        e2 |= t[lo2 + i] & ((word32)0 - (((word32)hi2 - 0x01) >> 31));
        hi2 -= WC_CACHE_LINE_ADD;
        e3 |= t[lo3 + i] & ((word32)0 - (((word32)hi3 - 0x01) >> 31));
        hi3 -= WC_CACHE_LINE_ADD;
    }
    *t0 = e0;
    *t1 = e1;
    *t2 = e2;
    *t3 = e3;
}
static void XorTable_Multi(const word32* t, word32* t0, byte o0,
    word32* t1, byte o1, word32* t2, byte o2, word32* t3, byte o3)
{
    word32 e0 = 0;
    word32 e1 = 0;
    word32 e2 = 0;
    word32 e3 = 0;
    byte hi0 = o0 & WC_CACHE_LINE_MASK_HI;
    byte lo0 = o0 & WC_CACHE_LINE_MASK_LO;
    byte hi1 = o1 & WC_CACHE_LINE_MASK_HI;
    byte lo1 = o1 & WC_CACHE_LINE_MASK_LO;
    byte hi2 = o2 & WC_CACHE_LINE_MASK_HI;
    byte lo2 = o2 & WC_CACHE_LINE_MASK_LO;
    byte hi3 = o3 & WC_CACHE_LINE_MASK_HI;
    byte lo3 = o3 & WC_CACHE_LINE_MASK_LO;
    int i;

    for (i = 0; i < 256; i += (1 << WC_CACHE_LINE_BITS)) {
        e0 |= t[lo0 + i] & ((word32)0 - (((word32)hi0 - 0x01) >> 31));
        hi0 -= WC_CACHE_LINE_ADD;
        e1 |= t[lo1 + i] & ((word32)0 - (((word32)hi1 - 0x01) >> 31));
        hi1 -= WC_CACHE_LINE_ADD;
        e2 |= t[lo2 + i] & ((word32)0 - (((word32)hi2 - 0x01) >> 31));
        hi2 -= WC_CACHE_LINE_ADD;
        e3 |= t[lo3 + i] & ((word32)0 - (((word32)hi3 - 0x01) >> 31));
        hi3 -= WC_CACHE_LINE_ADD;
    }
    *t0 ^= e0;
    *t1 ^= e1;
    *t2 ^= e2;
    *t3 ^= e3;
}
static word32 GetTable8_4(const byte* t, byte o0, byte o1, byte o2, byte o3)
{
    word32 e = 0;
    int i;
    byte hi0 = o0 & WC_CACHE_LINE_MASK_HI;
    byte lo0 = o0 & WC_CACHE_LINE_MASK_LO;
    byte hi1 = o1 & WC_CACHE_LINE_MASK_HI;
    byte lo1 = o1 & WC_CACHE_LINE_MASK_LO;
    byte hi2 = o2 & WC_CACHE_LINE_MASK_HI;
    byte lo2 = o2 & WC_CACHE_LINE_MASK_LO;
    byte hi3 = o3 & WC_CACHE_LINE_MASK_HI;
    byte lo3 = o3 & WC_CACHE_LINE_MASK_LO;

    for (i = 0; i < 256; i += (1 << WC_CACHE_LINE_BITS)) {
        e |= (word32)(t[lo0 + i] & ((word32)0 - (((word32)hi0 - 0x01) >> 31)))
             << 24;
        hi0 -= WC_CACHE_LINE_ADD;
        e |= (word32)(t[lo1 + i] & ((word32)0 - (((word32)hi1 - 0x01) >> 31)))
             << 16;
        hi1 -= WC_CACHE_LINE_ADD;
        e |= (word32)(t[lo2 + i] & ((word32)0 - (((word32)hi2 - 0x01) >> 31)))
             <<  8;
        hi2 -= WC_CACHE_LINE_ADD;
        e |= (word32)(t[lo3 + i] & ((word32)0 - (((word32)hi3 - 0x01) >> 31)))
             <<  0;
        hi3 -= WC_CACHE_LINE_ADD;
    }

    return e;
}
#endif
#else

#define GetTable(t, o)  t[o]
#define GetTable8(t, o) t[o]
#define GetTable_Multi(t, t0, o0, t1, o1, t2, o2, t3, o3)  \
    *(t0) = (t)[o0]; *(t1) = (t)[o1]; *(t2) = (t)[o2]; *(t3) = (t)[o3]
#define XorTable_Multi(t, t0, o0, t1, o1, t2, o2, t3, o3)  \
    *(t0) ^= (t)[o0]; *(t1) ^= (t)[o1]; *(t2) ^= (t)[o2]; *(t3) ^= (t)[o3]
#define GetTable8_4(t, o0, o1, o2, o3) \
    (((word32)(t)[o0] << 24) | ((word32)(t)[o1] << 16) |   \
     ((word32)(t)[o2] <<  8) | ((word32)(t)[o3] <<  0))
#endif

#ifndef HAVE_CUDA
/* Encrypt a block using AES.
 *
 * @param [in]  aes       AES object.
 * @param [in]  inBlock   Block to encrypt.
 * @param [out] outBlock  Encrypted block.
 * @param [in]  r         Rounds divided by 2.
 */
#define WC_AES_HAVE_PREFETCH_ARG
static int always_prefetch = 0;
WC_MAYBE_UNUSED static int never_prefetch = 1;
WC_ARGS_NOT_NULL((1, 2, 3, 5))
static void AesEncrypt_C(Aes* aes, const byte* inBlock, byte* outBlock,
        word32 r, int *prefetch_ptr)
{
    word32 s0 = 0, s1 = 0, s2 = 0, s3 = 0;
    word32 t0 = 0, t1 = 0, t2 = 0, t3 = 0;
    const word32* rk;
#ifdef WOLFSSL_WIDE_BYTE
    word32 stw[4]; /* octet-wise block I/O scratch (CHAR_BIT != 8) */
#endif

#ifdef WC_C_DYNAMIC_FALLBACK
    rk = aes->key_C_fallback;
#else
    rk = aes->key;
#endif

    /*
     * map byte array block to cipher state
     * and add initial round key:
     */
#ifdef WOLFSSL_WIDE_BYTE
    /* A C byte is wider than an octet here: the block is one octet per cell, so
     * assemble the 4 big-endian state words octet-wise (no aliasing/reverse). */
    WordsFromBytesBE32(stw, inBlock, 4);
    s0 = stw[0]; s1 = stw[1]; s2 = stw[2]; s3 = stw[3];
#else
    XMEMCPY(&s0, inBlock,                  sizeof(s0));
    XMEMCPY(&s1, inBlock +     sizeof(s0), sizeof(s1));
    XMEMCPY(&s2, inBlock + 2 * sizeof(s0), sizeof(s2));
    XMEMCPY(&s3, inBlock + 3 * sizeof(s0), sizeof(s3));

#ifdef LITTLE_ENDIAN_ORDER
    s0 = ByteReverseWord32(s0);
    s1 = ByteReverseWord32(s1);
    s2 = ByteReverseWord32(s2);
    s3 = ByteReverseWord32(s3);
#endif
#endif /* WOLFSSL_WIDE_BYTE */

    /* AddRoundKey */
    s0 ^= rk[0];
    s1 ^= rk[1];
    s2 ^= rk[2];
    s3 ^= rk[3];

#ifndef WOLFSSL_AES_SMALL_TABLES

#ifndef WC_NO_CACHE_RESISTANT
    if (*prefetch_ptr == 0) {
        s0 |= PreFetchTe();
        if (prefetch_ptr != &always_prefetch)
            *prefetch_ptr = 1;
    }
#else
    (void)prefetch_ptr;
#endif

#ifndef WOLFSSL_AES_TOUCH_LINES
#define ENC_ROUND_T_S(o)                                                       \
    t0 = GetTable(Te[0], GETBYTE(s0, 3)) ^ GetTable(Te[1], GETBYTE(s1, 2)) ^   \
         GetTable(Te[2], GETBYTE(s2, 1)) ^ GetTable(Te[3], GETBYTE(s3, 0)) ^   \
         rk[(o)+4];                                                            \
    t1 = GetTable(Te[0], GETBYTE(s1, 3)) ^ GetTable(Te[1], GETBYTE(s2, 2)) ^   \
         GetTable(Te[2], GETBYTE(s3, 1)) ^ GetTable(Te[3], GETBYTE(s0, 0)) ^   \
         rk[(o)+5];                                                            \
    t2 = GetTable(Te[0], GETBYTE(s2, 3)) ^ GetTable(Te[1], GETBYTE(s3, 2)) ^   \
         GetTable(Te[2], GETBYTE(s0, 1)) ^ GetTable(Te[3], GETBYTE(s1, 0)) ^   \
         rk[(o)+6];                                                            \
    t3 = GetTable(Te[0], GETBYTE(s3, 3)) ^ GetTable(Te[1], GETBYTE(s0, 2)) ^   \
         GetTable(Te[2], GETBYTE(s1, 1)) ^ GetTable(Te[3], GETBYTE(s2, 0)) ^   \
         rk[(o)+7]
#define ENC_ROUND_S_T(o)                                                       \
    s0 = GetTable(Te[0], GETBYTE(t0, 3)) ^ GetTable(Te[1], GETBYTE(t1, 2)) ^   \
         GetTable(Te[2], GETBYTE(t2, 1)) ^ GetTable(Te[3], GETBYTE(t3, 0)) ^   \
         rk[(o)+0];                                                            \
    s1 = GetTable(Te[0], GETBYTE(t1, 3)) ^ GetTable(Te[1], GETBYTE(t2, 2)) ^   \
         GetTable(Te[2], GETBYTE(t3, 1)) ^ GetTable(Te[3], GETBYTE(t0, 0)) ^   \
         rk[(o)+1];                                                            \
    s2 = GetTable(Te[0], GETBYTE(t2, 3)) ^ GetTable(Te[1], GETBYTE(t3, 2)) ^   \
         GetTable(Te[2], GETBYTE(t0, 1)) ^ GetTable(Te[3], GETBYTE(t1, 0)) ^   \
         rk[(o)+2];                                                            \
    s3 = GetTable(Te[0], GETBYTE(t3, 3)) ^ GetTable(Te[1], GETBYTE(t0, 2)) ^   \
         GetTable(Te[2], GETBYTE(t1, 1)) ^ GetTable(Te[3], GETBYTE(t2, 0)) ^   \
         rk[(o)+3]
#else
#define ENC_ROUND_T_S(o)                                                       \
    GetTable_Multi(Te[0], &t0, GETBYTE(s0, 3), &t1, GETBYTE(s1, 3),            \
                          &t2, GETBYTE(s2, 3), &t3, GETBYTE(s3, 3));           \
    XorTable_Multi(Te[1], &t0, GETBYTE(s1, 2), &t1, GETBYTE(s2, 2),            \
                          &t2, GETBYTE(s3, 2), &t3, GETBYTE(s0, 2));           \
    XorTable_Multi(Te[2], &t0, GETBYTE(s2, 1), &t1, GETBYTE(s3, 1),            \
                          &t2, GETBYTE(s0, 1), &t3, GETBYTE(s1, 1));           \
    XorTable_Multi(Te[3], &t0, GETBYTE(s3, 0), &t1, GETBYTE(s0, 0),            \
                          &t2, GETBYTE(s1, 0), &t3, GETBYTE(s2, 0));           \
    t0 ^= rk[(o)+4]; t1 ^= rk[(o)+5]; t2 ^= rk[(o)+6]; t3 ^= rk[(o)+7];

#define ENC_ROUND_S_T(o)                                                       \
    GetTable_Multi(Te[0], &s0, GETBYTE(t0, 3), &s1, GETBYTE(t1, 3),            \
                          &s2, GETBYTE(t2, 3), &s3, GETBYTE(t3, 3));           \
    XorTable_Multi(Te[1], &s0, GETBYTE(t1, 2), &s1, GETBYTE(t2, 2),            \
                          &s2, GETBYTE(t3, 2), &s3, GETBYTE(t0, 2));           \
    XorTable_Multi(Te[2], &s0, GETBYTE(t2, 1), &s1, GETBYTE(t3, 1),            \
                          &s2, GETBYTE(t0, 1), &s3, GETBYTE(t1, 1));           \
    XorTable_Multi(Te[3], &s0, GETBYTE(t3, 0), &s1, GETBYTE(t0, 0),            \
                          &s2, GETBYTE(t1, 0), &s3, GETBYTE(t2, 0));           \
    s0 ^= rk[(o)+0]; s1 ^= rk[(o)+1]; s2 ^= rk[(o)+2]; s3 ^= rk[(o)+3];
#endif

#ifndef WOLFSSL_AES_NO_UNROLL
/* Unroll the loop. */
                       ENC_ROUND_T_S( 0);
    ENC_ROUND_S_T( 8); ENC_ROUND_T_S( 8);
    ENC_ROUND_S_T(16); ENC_ROUND_T_S(16);
    ENC_ROUND_S_T(24); ENC_ROUND_T_S(24);
    ENC_ROUND_S_T(32); ENC_ROUND_T_S(32);
    if (r > 5) {
        ENC_ROUND_S_T(40); ENC_ROUND_T_S(40);
        if (r > 6) {
            ENC_ROUND_S_T(48); ENC_ROUND_T_S(48);
        }
    }
    rk += r * 8;
#else
    /*
     * Nr - 1 full rounds:
     */

    for (;;) {
        ENC_ROUND_T_S(0);

        rk += 8;
        if (--r == 0) {
            break;
        }

        ENC_ROUND_S_T(0);
    }
#endif

    /*
     * apply last round and
     * map cipher state to byte array block:
     */

#ifndef WOLFSSL_AES_TOUCH_LINES
    s0 =
        (GetTable(Te[2], GETBYTE(t0, 3)) & 0xff000000) ^
        (GetTable(Te[3], GETBYTE(t1, 2)) & 0x00ff0000) ^
        (GetTable(Te[0], GETBYTE(t2, 1)) & 0x0000ff00) ^
        (GetTable(Te[1], GETBYTE(t3, 0)) & 0x000000ff) ^
        rk[0];
    s1 =
        (GetTable(Te[2], GETBYTE(t1, 3)) & 0xff000000) ^
        (GetTable(Te[3], GETBYTE(t2, 2)) & 0x00ff0000) ^
        (GetTable(Te[0], GETBYTE(t3, 1)) & 0x0000ff00) ^
        (GetTable(Te[1], GETBYTE(t0, 0)) & 0x000000ff) ^
        rk[1];
    s2 =
        (GetTable(Te[2], GETBYTE(t2, 3)) & 0xff000000) ^
        (GetTable(Te[3], GETBYTE(t3, 2)) & 0x00ff0000) ^
        (GetTable(Te[0], GETBYTE(t0, 1)) & 0x0000ff00) ^
        (GetTable(Te[1], GETBYTE(t1, 0)) & 0x000000ff) ^
        rk[2];
    s3 =
        (GetTable(Te[2], GETBYTE(t3, 3)) & 0xff000000) ^
        (GetTable(Te[3], GETBYTE(t0, 2)) & 0x00ff0000) ^
        (GetTable(Te[0], GETBYTE(t1, 1)) & 0x0000ff00) ^
        (GetTable(Te[1], GETBYTE(t2, 0)) & 0x000000ff) ^
        rk[3];
#else
{
    word32 u0;
    word32 u1;
    word32 u2;
    word32 u3;

    s0 = rk[0]; s1 = rk[1]; s2 = rk[2]; s3 = rk[3];
    GetTable_Multi(Te[2], &u0, GETBYTE(t0, 3), &u1, GETBYTE(t1, 3),
                          &u2, GETBYTE(t2, 3), &u3, GETBYTE(t3, 3));
    s0 ^= u0 & 0xff000000; s1 ^= u1 & 0xff000000;
    s2 ^= u2 & 0xff000000; s3 ^= u3 & 0xff000000;
    GetTable_Multi(Te[3], &u0, GETBYTE(t1, 2), &u1, GETBYTE(t2, 2),
                          &u2, GETBYTE(t3, 2), &u3, GETBYTE(t0, 2));
    s0 ^= u0 & 0x00ff0000; s1 ^= u1 & 0x00ff0000;
    s2 ^= u2 & 0x00ff0000; s3 ^= u3 & 0x00ff0000;
    GetTable_Multi(Te[0], &u0, GETBYTE(t2, 1), &u1, GETBYTE(t3, 1),
                          &u2, GETBYTE(t0, 1), &u3, GETBYTE(t1, 1));
    s0 ^= u0 & 0x0000ff00; s1 ^= u1 & 0x0000ff00;
    s2 ^= u2 & 0x0000ff00; s3 ^= u3 & 0x0000ff00;
    GetTable_Multi(Te[1], &u0, GETBYTE(t3, 0), &u1, GETBYTE(t0, 0),
                          &u2, GETBYTE(t1, 0), &u3, GETBYTE(t2, 0));
    s0 ^= u0 & 0x000000ff; s1 ^= u1 & 0x000000ff;
    s2 ^= u2 & 0x000000ff; s3 ^= u3 & 0x000000ff;
}
#endif

#else /* WOLFSSL_AES_SMALL_TABLES */

#ifndef WC_NO_CACHE_RESISTANT
    if (*prefetch_ptr == 0) {
        s0 |= PreFetchSBox();
        if (prefetch_ptr != &always_prefetch)
            *prefetch_ptr = 1;
    }
#else
    (void)prefetch_ptr;
#endif

    r *= 2;
    /* Two rounds at a time */
    for (rk += 4; r > 1; r--, rk += 4) {
        t0 =
            ((word32)GetTable8(Tsbox, GETBYTE(s0, 3)) << 24) ^
            ((word32)GetTable8(Tsbox, GETBYTE(s1, 2)) << 16) ^
            ((word32)GetTable8(Tsbox, GETBYTE(s2, 1)) <<  8) ^
            ((word32)GetTable8(Tsbox, GETBYTE(s3, 0)));
        t1 =
            ((word32)GetTable8(Tsbox, GETBYTE(s1, 3)) << 24) ^
            ((word32)GetTable8(Tsbox, GETBYTE(s2, 2)) << 16) ^
            ((word32)GetTable8(Tsbox, GETBYTE(s3, 1)) <<  8) ^
            ((word32)GetTable8(Tsbox, GETBYTE(s0, 0)));
        t2 =
            ((word32)GetTable8(Tsbox, GETBYTE(s2, 3)) << 24) ^
            ((word32)GetTable8(Tsbox, GETBYTE(s3, 2)) << 16) ^
            ((word32)GetTable8(Tsbox, GETBYTE(s0, 1)) <<  8) ^
            ((word32)GetTable8(Tsbox, GETBYTE(s1, 0)));
        t3 =
            ((word32)GetTable8(Tsbox, GETBYTE(s3, 3)) << 24) ^
            ((word32)GetTable8(Tsbox, GETBYTE(s0, 2)) << 16) ^
            ((word32)GetTable8(Tsbox, GETBYTE(s1, 1)) <<  8) ^
            ((word32)GetTable8(Tsbox, GETBYTE(s2, 0)));

        s0 =
            (col_mul(t0, 3, 2, 0, 1) << 24) ^
            (col_mul(t0, 2, 1, 0, 3) << 16) ^
            (col_mul(t0, 1, 0, 2, 3) <<  8) ^
            (col_mul(t0, 0, 3, 2, 1)      ) ^
            rk[0];
        s1 =
            (col_mul(t1, 3, 2, 0, 1) << 24) ^
            (col_mul(t1, 2, 1, 0, 3) << 16) ^
            (col_mul(t1, 1, 0, 2, 3) <<  8) ^
            (col_mul(t1, 0, 3, 2, 1)      ) ^
            rk[1];
        s2 =
            (col_mul(t2, 3, 2, 0, 1) << 24) ^
            (col_mul(t2, 2, 1, 0, 3) << 16) ^
            (col_mul(t2, 1, 0, 2, 3) <<  8) ^
            (col_mul(t2, 0, 3, 2, 1)      ) ^
            rk[2];
        s3 =
            (col_mul(t3, 3, 2, 0, 1) << 24) ^
            (col_mul(t3, 2, 1, 0, 3) << 16) ^
            (col_mul(t3, 1, 0, 2, 3) <<  8) ^
            (col_mul(t3, 0, 3, 2, 1)      ) ^
            rk[3];
    }

    t0 =
        ((word32)GetTable8(Tsbox, GETBYTE(s0, 3)) << 24) ^
        ((word32)GetTable8(Tsbox, GETBYTE(s1, 2)) << 16) ^
        ((word32)GetTable8(Tsbox, GETBYTE(s2, 1)) <<  8) ^
        ((word32)GetTable8(Tsbox, GETBYTE(s3, 0)));
    t1 =
        ((word32)GetTable8(Tsbox, GETBYTE(s1, 3)) << 24) ^
        ((word32)GetTable8(Tsbox, GETBYTE(s2, 2)) << 16) ^
        ((word32)GetTable8(Tsbox, GETBYTE(s3, 1)) <<  8) ^
        ((word32)GetTable8(Tsbox, GETBYTE(s0, 0)));
    t2 =
        ((word32)GetTable8(Tsbox, GETBYTE(s2, 3)) << 24) ^
        ((word32)GetTable8(Tsbox, GETBYTE(s3, 2)) << 16) ^
        ((word32)GetTable8(Tsbox, GETBYTE(s0, 1)) <<  8) ^
        ((word32)GetTable8(Tsbox, GETBYTE(s1, 0)));
    t3 =
        ((word32)GetTable8(Tsbox, GETBYTE(s3, 3)) << 24) ^
        ((word32)GetTable8(Tsbox, GETBYTE(s0, 2)) << 16) ^
        ((word32)GetTable8(Tsbox, GETBYTE(s1, 1)) <<  8) ^
        ((word32)GetTable8(Tsbox, GETBYTE(s2, 0)));
    s0 = t0 ^ rk[0];
    s1 = t1 ^ rk[1];
    s2 = t2 ^ rk[2];
    s3 = t3 ^ rk[3];

#endif /* WOLFSSL_AES_SMALL_TABLES */

    /* write out */
#ifdef WOLFSSL_WIDE_BYTE
    stw[0] = s0; stw[1] = s1; stw[2] = s2; stw[3] = s3;
    BytesFromWordsBE32(outBlock, stw, WC_AES_BLOCK_SIZE);
#else
#ifdef LITTLE_ENDIAN_ORDER
    s0 = ByteReverseWord32(s0);
    s1 = ByteReverseWord32(s1);
    s2 = ByteReverseWord32(s2);
    s3 = ByteReverseWord32(s3);
#endif

    XMEMCPY(outBlock,                  &s0, sizeof(s0));
    XMEMCPY(outBlock +     sizeof(s0), &s1, sizeof(s1));
    XMEMCPY(outBlock + 2 * sizeof(s0), &s2, sizeof(s2));
    XMEMCPY(outBlock + 3 * sizeof(s0), &s3, sizeof(s3));
#endif /* WOLFSSL_WIDE_BYTE */
}

#if defined(HAVE_AES_ECB) && !(defined(WOLFSSL_IMX6_CAAM) && \
    !defined(NO_IMX6_CAAM_AES) && !defined(WOLFSSL_QNX_CAAM)) && \
    !defined(MAX3266X_AES)
#if !defined(WOLFSSL_ARMASM) || defined(__aarch64__) || defined(WC_AES_TOUCH_LINES_C_CORE)
/* Encrypt a number of blocks using AES.
 *
 * @param [in]  aes  AES object.
 * @param [in]  in   Block to encrypt.
 * @param [out] out  Encrypted block.
 * @param [in]  sz   Number of blocks to encrypt.
 */
static void AesEncryptBlocks_C(Aes* aes, const byte* in, byte* out, word32 sz)
{
    word32 i;
    int did_prefetches = 0;

    for (i = 0; i < sz; i += WC_AES_BLOCK_SIZE) {
        AesEncrypt_C(aes, in, out, aes->rounds >> 1, &did_prefetches);
        in += WC_AES_BLOCK_SIZE;
        out += WC_AES_BLOCK_SIZE;
    }
}
#endif
#endif
#else
extern void AesEncrypt_C(Aes* aes, const byte* inBlock, byte* outBlock,
        word32 r);
extern void AesEncryptBlocks_C(Aes* aes, const byte* in, byte* out, word32 sz);
#endif /* HAVE_CUDA */

#else

/* Bit-sliced implementation based on work by "circuit minimization team" (CMT):
 *   http://cs-www.cs.yale.edu/homes/peralta/CircuitStuff/CMT.html
 */
/* http://cs-www.cs.yale.edu/homes/peralta/CircuitStuff/SLP_AES_113.txt */
static void bs_sub_bytes(bs_word u[8])
{
    bs_word y1, y2, y3, y4, y5, y6, y7, y8, y9;
    bs_word y10, y11, y12, y13, y14, y15, y16, y17, y18, y19;
    bs_word y20, y21;
    bs_word t0, t1, t2, t3, t4, t5, t6, t7, t8, t9;
    bs_word t10, t11, t12, t13, t14, t15, t16, t17, t18, t19;
    bs_word t20, t21, t22, t23, t24, t25, t26, t27, t28, t29;
    bs_word t30, t31, t32, t33, t34, t35, t36, t37, t38, t39;
    bs_word t40, t41, t42, t43, t44, t45;
    bs_word z0, z1, z2, z3, z4, z5, z6, z7, z8, z9;
    bs_word z10, z11, z12, z13, z14, z15, z16, z17;
    bs_word tc1, tc2, tc3, tc4, tc5, tc6, tc7, tc8, tc9;
    bs_word tc10, tc11, tc12, tc13, tc14, tc16, tc17, tc18;
    bs_word tc20, tc21, tc26;
    bs_word U0, U1, U2, U3, U4, U5, U6, U7;
    bs_word S0, S1, S2, S3, S4, S5, S6, S7;

    U0 = u[7];
    U1 = u[6];
    U2 = u[5];
    U3 = u[4];
    U4 = u[3];
    U5 = u[2];
    U6 = u[1];
    U7 = u[0];

    y14 = U3 ^ U5;
    y13 = U0 ^ U6;
    y9 = U0 ^ U3;
    y8 = U0 ^ U5;
    t0 = U1 ^ U2;
    y1 = t0 ^ U7;
    y4 = y1 ^ U3;
    y12 = y13 ^ y14;
    y2 = y1 ^ U0;
    y5 = y1 ^ U6;
    y3 = y5 ^ y8;
    t1 = U4 ^ y12;
    y15 = t1 ^ U5;
    y20 = t1 ^ U1;
    y6 = y15 ^ U7;
    y10 = y15 ^ t0;
    y11 = y20 ^ y9;
    y7 = U7 ^ y11;
    y17 = y10 ^ y11;
    y19 = y10 ^ y8;
    y16 = t0 ^ y11;
    y21 = y13 ^ y16;
    y18 = U0 ^ y16;
    t2 = y12 & y15;
    t3 = y3 & y6;
    t4 = t3 ^ t2;
    t5 = y4 & U7;
    t6 = t5 ^ t2;
    t7 = y13 & y16;
    t8 = y5 & y1;
    t9 = t8 ^ t7;
    t10 = y2 & y7;
    t11 = t10 ^ t7;
    t12 = y9 & y11;
    t13 = y14 & y17;
    t14 = t13 ^ t12;
    t15 = y8 & y10;
    t16 = t15 ^ t12;
    t17 = t4 ^ y20;
    t18 = t6 ^ t16;
    t19 = t9 ^ t14;
    t20 = t11 ^ t16;
    t21 = t17 ^ t14;
    t22 = t18 ^ y19;
    t23 = t19 ^ y21;
    t24 = t20 ^ y18;
    t25 = t21 ^ t22;
    t26 = t21 & t23;
    t27 = t24 ^ t26;
    t28 = t25 & t27;
    t29 = t28 ^ t22;
    t30 = t23 ^ t24;
    t31 = t22 ^ t26;
    t32 = t31 & t30;
    t33 = t32 ^ t24;
    t34 = t23 ^ t33;
    t35 = t27 ^ t33;
    t36 = t24 & t35;
    t37 = t36 ^ t34;
    t38 = t27 ^ t36;
    t39 = t29 & t38;
    t40 = t25 ^ t39;
    t41 = t40 ^ t37;
    t42 = t29 ^ t33;
    t43 = t29 ^ t40;
    t44 = t33 ^ t37;
    t45 = t42 ^ t41;
    z0 = t44 & y15;
    z1 = t37 & y6;
    z2 = t33 & U7;
    z3 = t43 & y16;
    z4 = t40 & y1;
    z5 = t29 & y7;
    z6 = t42 & y11;
    z7 = t45 & y17;
    z8 = t41 & y10;
    z9 = t44 & y12;
    z10 = t37 & y3;
    z11 = t33 & y4;
    z12 = t43 & y13;
    z13 = t40 & y5;
    z14 = t29 & y2;
    z15 = t42 & y9;
    z16 = t45 & y14;
    z17 = t41 & y8;
    tc1 = z15 ^ z16;
    tc2 = z10 ^ tc1;
    tc3 = z9 ^ tc2;
    tc4 = z0 ^ z2;
    tc5 = z1 ^ z0;
    tc6 = z3 ^ z4;
    tc7 = z12 ^ tc4;
    tc8 = z7 ^ tc6;
    tc9 = z8 ^ tc7;
    tc10 = tc8 ^ tc9;
    tc11 = tc6 ^ tc5;
    tc12 = z3 ^ z5;
    tc13 = z13 ^ tc1;
    tc14 = tc4 ^ tc12;
    S3 = tc3 ^ tc11;
    tc16 = z6 ^ tc8;
    tc17 = z14 ^ tc10;
    tc18 = tc13 ^ tc14;
    S7 = ~(z12 ^ tc18);
    tc20 = z15 ^ tc16;
    tc21 = tc2 ^ z11;
    S0 = tc3 ^ tc16;
    S6 = ~(tc10 ^ tc18);
    S4 = tc14 ^ S3;
    S1 = ~(S3 ^ tc16);
    tc26 = tc17 ^ tc20;
    S2 = ~(tc26 ^ z17);
    S5 = tc21 ^ tc17;

    u[0] = S7;
    u[1] = S6;
    u[2] = S5;
    u[3] = S4;
    u[4] = S3;
    u[5] = S2;
    u[6] = S1;
    u[7] = S0;
}

#define BS_MASK_BIT_SET(w, j, bmask) \
    (((bs_word)0 - (((w) >> (j)) & (bs_word)1)) & (bmask))

#define BS_TRANS_8(t, o, w, bmask, s)                   \
    t[o + s + 0] |= BS_MASK_BIT_SET(w, s + 0, bmask);   \
    t[o + s + 1] |= BS_MASK_BIT_SET(w, s + 1, bmask);   \
    t[o + s + 2] |= BS_MASK_BIT_SET(w, s + 2, bmask);   \
    t[o + s + 3] |= BS_MASK_BIT_SET(w, s + 3, bmask);   \
    t[o + s + 4] |= BS_MASK_BIT_SET(w, s + 4, bmask);   \
    t[o + s + 5] |= BS_MASK_BIT_SET(w, s + 5, bmask);   \
    t[o + s + 6] |= BS_MASK_BIT_SET(w, s + 6, bmask);   \
    t[o + s + 7] |= BS_MASK_BIT_SET(w, s + 7, bmask)

static void bs_transpose(bs_word* t, bs_word* blocks)
{
    bs_word bmask = 1;
    int i;

    XMEMSET(t, 0, sizeof(bs_word) * AES_BLOCK_BITS);

    for (i = 0; i < BS_WORD_SIZE; i++) {
        int j;
        int o = 0;
        for (j = 0; j < BS_BLOCK_WORDS; j++) {
        #ifdef LITTLE_ENDIAN_ORDER
            bs_word w = blocks[i * BS_BLOCK_WORDS + j];
        #else
            bs_word w = bs_bswap(blocks[i * BS_BLOCK_WORDS + j]);
        #endif
    #ifdef WOLFSSL_AES_NO_UNROLL
            int k;
            for (k = 0; k < BS_WORD_SIZE; k++) {
                t[o + k] |= BS_MASK_BIT_SET(w, k, bmask);
            }
    #else
            BS_TRANS_8(t, o, w, bmask,  0);
        #if BS_WORD_SIZE >= 16
            BS_TRANS_8(t, o, w, bmask,  8);
        #endif
        #if BS_WORD_SIZE >= 32
            BS_TRANS_8(t, o, w, bmask, 16);
            BS_TRANS_8(t, o, w, bmask, 24);
        #endif
        #if BS_WORD_SIZE >= 64
            BS_TRANS_8(t, o, w, bmask, 32);
            BS_TRANS_8(t, o, w, bmask, 40);
            BS_TRANS_8(t, o, w, bmask, 48);
            BS_TRANS_8(t, o, w, bmask, 56);
        #endif
    #endif
            o += BS_WORD_SIZE;
        }
        bmask <<= 1;
    }
}

#define BS_INV_TRANS_8(t, o, w, bmask, s)                                   \
    t[o + (s + 0) * BS_BLOCK_WORDS] |= BS_MASK_BIT_SET(w, s + 0, bmask);    \
    t[o + (s + 1) * BS_BLOCK_WORDS] |= BS_MASK_BIT_SET(w, s + 1, bmask);    \
    t[o + (s + 2) * BS_BLOCK_WORDS] |= BS_MASK_BIT_SET(w, s + 2, bmask);    \
    t[o + (s + 3) * BS_BLOCK_WORDS] |= BS_MASK_BIT_SET(w, s + 3, bmask);    \
    t[o + (s + 4) * BS_BLOCK_WORDS] |= BS_MASK_BIT_SET(w, s + 4, bmask);    \
    t[o + (s + 5) * BS_BLOCK_WORDS] |= BS_MASK_BIT_SET(w, s + 5, bmask);    \
    t[o + (s + 6) * BS_BLOCK_WORDS] |= BS_MASK_BIT_SET(w, s + 6, bmask);    \
    t[o + (s + 7) * BS_BLOCK_WORDS] |= BS_MASK_BIT_SET(w, s + 7, bmask)

static void bs_inv_transpose(bs_word* t, bs_word* blocks)
{
    int o;

    XMEMSET(t, 0, sizeof(bs_word) * AES_BLOCK_BITS);

    for (o = 0; o < BS_BLOCK_WORDS; o++) {
        int i;
        for (i = 0; i < BS_WORD_SIZE; i++) {
        #ifdef LITTLE_ENDIAN_ORDER
            bs_word bmask = (bs_word)1 << i;
        #else
            bs_word bmask = bs_bswap((bs_word)1 << i);
        #endif
            bs_word w = blocks[(o << BS_WORD_SHIFT) + i];
    #ifdef WOLFSSL_AES_NO_UNROLL
            int j;
            for (j = 0; j < BS_WORD_SIZE; j++) {
                t[j * BS_BLOCK_WORDS + o] |= BS_MASK_BIT_SET(w, j, bmask);
            }
    #else
            BS_INV_TRANS_8(t, o, w, bmask, 0);
        #if BS_WORD_SIZE >= 16
            BS_INV_TRANS_8(t, o, w, bmask, 8);
        #endif
        #if BS_WORD_SIZE >= 32
            BS_INV_TRANS_8(t, o, w, bmask, 16);
            BS_INV_TRANS_8(t, o, w, bmask, 24);
        #endif
        #if BS_WORD_SIZE >= 64
            BS_INV_TRANS_8(t, o, w, bmask, 32);
            BS_INV_TRANS_8(t, o, w, bmask, 40);
            BS_INV_TRANS_8(t, o, w, bmask, 48);
            BS_INV_TRANS_8(t, o, w, bmask, 56);
        #endif
    #endif
        }
    }
}

#define BS_ROW_OFF_0    0
#define BS_ROW_OFF_1    32
#define BS_ROW_OFF_2    64
#define BS_ROW_OFF_3    96

#define BS_ROW_ADD      (AES_BLOCK_BITS / 16 + AES_BLOCK_BITS / 4)
#define BS_IDX_MASK     0x7f

#define BS_ASSIGN_8(d, od, s, os)   \
    d[(od) + 0] = s[(os) + 0];      \
    d[(od) + 1] = s[(os) + 1];      \
    d[(od) + 2] = s[(os) + 2];      \
    d[(od) + 3] = s[(os) + 3];      \
    d[(od) + 4] = s[(os) + 4];      \
    d[(od) + 5] = s[(os) + 5];      \
    d[(od) + 6] = s[(os) + 6];      \
    d[(od) + 7] = s[(os) + 7]

static void bs_shift_rows(bs_word* t, bs_word* b)
{
    int i;

    for (i = 0; i < 128; i += 32) {
        BS_ASSIGN_8(t, i +  0, b, (  0 + i) & BS_IDX_MASK);
        BS_ASSIGN_8(t, i +  8, b, ( 40 + i) & BS_IDX_MASK);
        BS_ASSIGN_8(t, i + 16, b, ( 80 + i) & BS_IDX_MASK);
        BS_ASSIGN_8(t, i + 24, b, (120 + i) & BS_IDX_MASK);
    }
}

#define BS_SHIFT_OFF_0  0
#define BS_SHIFT_OFF_1  8
#define BS_SHIFT_OFF_2  16
#define BS_SHIFT_OFF_3  24

/* Shift rows and mix columns.
 * See: See https://eprint.iacr.org/2009/129.pdf - Appendix A
 */

#define BS_SHIFT_MIX_8(t, o, br0, br1, br2, br3, of)                \
        of      = br0[7] ^ br1[7];                                  \
        t[o+0] =                   br1[0] ^ br2[0] ^ br3[0] ^ of;   \
        t[o+1] = br0[0] ^ br1[0] ^ br1[1] ^ br2[1] ^ br3[1] ^ of;   \
        t[o+2] = br0[1] ^ br1[1] ^ br1[2] ^ br2[2] ^ br3[2];        \
        t[o+3] = br0[2] ^ br1[2] ^ br1[3] ^ br2[3] ^ br3[3] ^ of;   \
        t[o+4] = br0[3] ^ br1[3] ^ br1[4] ^ br2[4] ^ br3[4] ^ of;   \
        t[o+5] = br0[4] ^ br1[4] ^ br1[5] ^ br2[5] ^ br3[5];        \
        t[o+6] = br0[5] ^ br1[5] ^ br1[6] ^ br2[6] ^ br3[6];        \
        t[o+7] = br0[6] ^ br1[6] ^ br1[7] ^ br2[7] ^ br3[7]

static void bs_shift_mix(bs_word* t, bs_word* b)
{
    int i;
    word8 or0 = BS_ROW_OFF_0 + BS_SHIFT_OFF_0;
    word8 or1 = BS_ROW_OFF_1 + BS_SHIFT_OFF_1;
    word8 or2 = BS_ROW_OFF_2 + BS_SHIFT_OFF_2;
    word8 or3 = BS_ROW_OFF_3 + BS_SHIFT_OFF_3;

    for (i = 0; i < AES_BLOCK_BITS; i += AES_BLOCK_BITS / 4) {
        bs_word* br0 = b + or0;
        bs_word* br1 = b + or1;
        bs_word* br2 = b + or2;
        bs_word* br3 = b + or3;
        bs_word of;

        BS_SHIFT_MIX_8(t, i +  0, br0, br1, br2, br3, of);
        BS_SHIFT_MIX_8(t, i +  8, br1, br2, br3, br0, of);
        BS_SHIFT_MIX_8(t, i + 16, br2, br3, br0, br1, of);
        BS_SHIFT_MIX_8(t, i + 24, br3, br0, br1, br2, of);

        or0 = (or0 + AES_BLOCK_BITS / 4) & BS_IDX_MASK;
        or1 = (or1 + AES_BLOCK_BITS / 4) & BS_IDX_MASK;
        or2 = (or2 + AES_BLOCK_BITS / 4) & BS_IDX_MASK;
        or3 = (or3 + AES_BLOCK_BITS / 4) & BS_IDX_MASK;
    }
}

static void bs_add_round_key(bs_word* out, bs_word* b, bs_word* rk)
{
    xorbufout((byte*)out, (byte*)b, (byte*)rk, BS_BLOCK_SIZE);
}

static void bs_sub_bytes_blocks(bs_word* b)
{
    int i;

    for (i = 0; i < AES_BLOCK_BITS; i += 8) {
        bs_sub_bytes(b + i);
    }
}

static const FLASH_QUALIFIER byte bs_rcon[] = {
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
    /* for 128-bit blocks, Rijndael never uses more than 10 rcon values */
};

static void bs_ke_sub_bytes(unsigned char* out, unsigned char *in) {
    bs_word block[AES_BLOCK_BITS];
    bs_word trans[AES_BLOCK_BITS];

    XMEMSET(block, 0, sizeof(block));
    XMEMCPY(block, in, 4);

    bs_transpose(trans, block);
    bs_sub_bytes_blocks(trans);
    bs_inv_transpose(block, trans);

    XMEMCPY(out, block, 4);
}

static void bs_ke_transform(unsigned char* out, unsigned char *in, word8 i) {
    /* Rotate left 8 bits. The key schedule is a byte array, so use the
     * unaligned accessors. */
#ifdef LITTLE_ENDIAN_ORDER
    writeUnalignedWord32(out, rotrFixed(readUnalignedWord32(in), 8));
#else
    writeUnalignedWord32(out, rotlFixed(readUnalignedWord32(in), 8));
#endif
    bs_ke_sub_bytes(out, out);
    /* On just the first byte, add 2^i to the byte */
    out[0] ^= bs_rcon[i];
}

/* r = a ^ b, on schedule words in byte arrays of unknown alignment. */
static void bs_ke_xor(unsigned char* r, const unsigned char* a,
    const unsigned char* b)
{
    writeUnalignedWord32(r, readUnalignedWord32(a) ^ readUnalignedWord32(b));
}

static void bs_expand_key(unsigned char *in, word32 sz) {
    unsigned char t[4];
    word32 o;
    word8 i = 0;

    if (sz == 176) {
        /* Total of 11 rounds - AES-128. */
        for (o = 16; o < sz; o += 16) {
            bs_ke_transform(t, in + o - 4, i);
            i++;
            bs_ke_xor(in + o +  0, in + o - 16, t);
            bs_ke_xor(in + o +  4, in + o - 12, in + o +  0);
            bs_ke_xor(in + o +  8, in + o -  8, in + o +  4);
            bs_ke_xor(in + o + 12, in + o -  4, in + o +  8);
        }
    }
    else if (sz == 208) {
        /* Total of 13 rounds - AES-192. */
        for (o = 24; o < sz; o += 24) {
            bs_ke_transform(t, in + o - 4, i);
            i++;
            bs_ke_xor(in + o +  0, in + o - 24, t);
            bs_ke_xor(in + o +  4, in + o - 20, in + o +  0);
            bs_ke_xor(in + o +  8, in + o - 16, in + o +  4);
            bs_ke_xor(in + o + 12, in + o - 12, in + o +  8);
            bs_ke_xor(in + o + 16, in + o -  8, in + o + 12);
            bs_ke_xor(in + o + 20, in + o -  4, in + o + 16);
        }
    }
    else if (sz == 240) {
        /* Total of 15 rounds - AES-256. */
        for (o = 32; o < sz; o += 16) {
            if ((o & 0x1f) == 0) {
                bs_ke_transform(t, in + o - 4, i);
                i++;
            }
            else {
                bs_ke_sub_bytes(t, in + o - 4);
            }
            bs_ke_xor(in + o +  0, in + o - 32, t);
            bs_ke_xor(in + o +  4, in + o - 28, in + o +  0);
            bs_ke_xor(in + o +  8, in + o - 24, in + o +  4);
            bs_ke_xor(in + o + 12, in + o - 20, in + o +  8);
        }
    }

#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("bs_expand_key t", t, sizeof(t));
#endif
    ForceZero(t, sizeof(t));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(t, sizeof(t));
#endif
}

static void bs_set_key(bs_word* rk, const byte* key, word32 keyLen,
    word32 rounds)
{
    int i;
    byte bs_key[15 * WC_AES_BLOCK_SIZE];
    int ksSz = (rounds + 1) * WC_AES_BLOCK_SIZE;
    bs_word block[AES_BLOCK_BITS];

    /* Fist round. */
    XMEMCPY(bs_key, key, keyLen);
    bs_expand_key(bs_key, ksSz);

    for (i = 0; i < ksSz; i += WC_AES_BLOCK_SIZE) {
        int k;

        XMEMCPY(block, bs_key + i, WC_AES_BLOCK_SIZE);
        for (k = BS_BLOCK_WORDS; k < AES_BLOCK_BITS; k += BS_BLOCK_WORDS) {
            int l;
            for (l = 0; l < BS_BLOCK_WORDS; l++) {
                block[k + l] = block[l];
            }
        }
        bs_transpose(rk, block);
        rk += AES_BLOCK_BITS;
    }

#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("bs_set_key bs_key", bs_key, sizeof(bs_key));
    wc_MemZero_Add("bs_set_key block", block, sizeof(block));
#endif
    /* Both hold the key schedule, which starts with the key itself. */
    ForceZero(bs_key, sizeof(bs_key));
    ForceZero(block, sizeof(block));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(bs_key, sizeof(bs_key));
    wc_MemZero_Check(block, sizeof(block));
#endif
}

static void bs_encrypt(bs_word* state, bs_word* rk, word32 r)
{
    word32 i;
    bs_word trans[AES_BLOCK_BITS];

    bs_transpose(trans, state);

    bs_add_round_key(trans, trans, rk);
    for (i = 1; i < r; i++) {
        bs_sub_bytes_blocks(trans);
        bs_shift_mix(state, trans);
        rk += AES_BLOCK_BITS;
        bs_add_round_key(trans, state, rk);
    }
    bs_sub_bytes_blocks(trans);
    bs_shift_rows(state, trans);
    rk += AES_BLOCK_BITS;
    bs_add_round_key(trans, state, rk);
    bs_inv_transpose(state, trans);
}

#ifndef HAVE_CUDA
/* Encrypt a block using AES.
 *
 * @param [in]  aes       AES object.
 * @param [in]  inBlock   Block to encrypt.
 * @param [out] outBlock  Encrypted block.
 * @param [in]  r         Rounds divided by 2.
 */
static void AesEncrypt_C(Aes* aes, const byte* inBlock, byte* outBlock,
        word32 r)
{
    bs_word state[AES_BLOCK_BITS];

    (void)r;

    XMEMCPY(state, inBlock, WC_AES_BLOCK_SIZE);
    XMEMSET(((byte*)state) + WC_AES_BLOCK_SIZE, 0, sizeof(state) - WC_AES_BLOCK_SIZE);

    bs_encrypt(state, aes->bs_key, aes->rounds);

    XMEMCPY(outBlock, state, WC_AES_BLOCK_SIZE);
}

#if defined(HAVE_AES_ECB) && !(defined(WOLFSSL_IMX6_CAAM) && \
    !defined(NO_IMX6_CAAM_AES) && !defined(WOLFSSL_QNX_CAAM))
/* Encrypt a number of blocks using AES.
 *
 * @param [in]  aes  AES object.
 * @param [in]  in   Block to encrypt.
 * @param [out] out  Encrypted block.
 * @param [in]  sz   Number of blocks to encrypt.
 */
static void AesEncryptBlocks_C(Aes* aes, const byte* in, byte* out, word32 sz)
{
    bs_word state[AES_BLOCK_BITS];

    while (sz >= BS_BLOCK_SIZE) {
        XMEMCPY(state, in, BS_BLOCK_SIZE);
        bs_encrypt(state, aes->bs_key, aes->rounds);
        XMEMCPY(out, state, BS_BLOCK_SIZE);
        sz  -= BS_BLOCK_SIZE;
        in  += BS_BLOCK_SIZE;
        out += BS_BLOCK_SIZE;
    }
    if (sz > 0) {
        XMEMCPY(state, in, sz);
        XMEMSET(((byte*)state) + sz, 0, sizeof(state) - sz);
        bs_encrypt(state, aes->bs_key, aes->rounds);
        XMEMCPY(out, state, sz);
    }
}
#endif
#else
extern void AesEncrypt_C(Aes* aes, const byte* inBlock, byte* outBlock,
        word32 r);
extern void AesEncryptBlocks_C(Aes* aes, const byte* in, byte* out, word32 sz);
#endif /* HAVE_CUDA */

#endif /* !WC_AES_BITSLICED */

#ifdef WC_AES_HAVE_PREFETCH_ARG
#define wc_AesEncrypt(aes, inBlock, outBlock) \
    AesEncrypt_preFetchOpt(aes, inBlock, outBlock, &always_prefetch)
WC_ALL_ARGS_NOT_NULL static WARN_UNUSED_RESULT int AesEncrypt_preFetchOpt(
    Aes* aes, const byte* inBlock, byte* outBlock, int *prefetch_ptr)
#else
#define AesEncrypt_preFetchOpt(aes, inBlock, outBlock, prefetch_ptr) \
    wc_AesEncrypt(aes, inBlock, outBlock)
WC_ALL_ARGS_NOT_NULL static WARN_UNUSED_RESULT int wc_AesEncrypt(
    Aes* aes, const byte* inBlock, byte* outBlock)
#endif
{
#if defined(MAX3266X_AES)
    word32 keySize;
#endif
    word32 r;

#ifdef WC_DEBUG_CIPHER_LIFECYCLE
    {
        int ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
        if (ret < 0)
            return ret;
    }
#endif

    r = aes->rounds >> 1;

    if (r > 7 || r == 0) {
        WOLFSSL_ERROR_VERBOSE(KEYUSAGE_E);
        return KEYUSAGE_E;
    }

#ifdef WOLFSSL_AESNI
    if (aes->use_aesni) {
        ASSERT_SAVED_VECTOR_REGISTERS();

        #ifdef DEBUG_AESNI
            printf("about to aes encrypt\n");
            printf("in  = %p\n", inBlock);
            printf("out = %p\n", outBlock);
            printf("aes->key = %p\n", aes->key);
            printf("aes->rounds = %d\n", aes->rounds);
            printf("sz = %d\n", WC_AES_BLOCK_SIZE);
        #endif

        /* check alignment, decrypt doesn't need alignment */
        if ((wc_ptr_t)inBlock % AESNI_ALIGN) {
        #ifndef NO_WOLFSSL_ALLOC_ALIGN
            byte* tmp = (byte*)XMALLOC(WC_AES_BLOCK_SIZE + AESNI_ALIGN, aes->heap,
                                                      DYNAMIC_TYPE_TMP_BUFFER);
            byte* tmp_align;
            if (tmp == NULL)
                return MEMORY_E;

            tmp_align = tmp + (AESNI_ALIGN - ((wc_ptr_t)tmp % AESNI_ALIGN));

            XMEMCPY(tmp_align, inBlock, WC_AES_BLOCK_SIZE);
            AES_ECB_encrypt_AESNI(tmp_align, tmp_align, WC_AES_BLOCK_SIZE,
                    (byte*)aes->key, (int)aes->rounds);
            XMEMCPY(outBlock, tmp_align, WC_AES_BLOCK_SIZE);
            ForceZero(tmp, WC_AES_BLOCK_SIZE + AESNI_ALIGN);
            XFREE(tmp, aes->heap, DYNAMIC_TYPE_TMP_BUFFER);
            return 0;
        #else
            WOLFSSL_MSG("AES-ECB encrypt with bad alignment");
            WOLFSSL_ERROR_VERBOSE(BAD_ALIGN_E);
            return BAD_ALIGN_E;
        #endif
        }

        AES_ECB_encrypt_AESNI(inBlock, outBlock, WC_AES_BLOCK_SIZE, (byte*)aes->key,
                        (int)aes->rounds);

        return 0;
    }
    else {
        #ifdef DEBUG_AESNI
            printf("Skipping AES-NI\n");
        #endif
    }
#elif defined(WOLFSSL_ARMASM) && !defined(WC_AES_TOUCH_LINES_C_CORE)
#ifndef WOLFSSL_ARMASM_NO_HW_CRYPTO
#if !defined(__aarch64__)
#ifdef WOLFSSL_ARM32_AES_DISPATCH
    if (aes->use_aes_hw_crypto) {
        int _svr_ret = AES_encrypt_AARCH32(inBlock, outBlock, (byte*)aes->key,
            (int)aes->rounds);
        if (_svr_ret != 0) {
            return _svr_ret;
        }
    }
    else
#else
    {
        int _svr_ret = AES_encrypt_AARCH32(inBlock, outBlock, (byte*)aes->key,
            (int)aes->rounds);
        if (_svr_ret != 0) {
            return _svr_ret;
        }
    }
#endif /* WOLFSSL_ARM32_AES_DISPATCH */
#else
    if (aes->use_aes_hw_crypto) {
        AES_encrypt_AARCH64(inBlock, outBlock, (byte*)aes->key,
            (int)aes->rounds);
    }
    else
#endif /* !__aarch64__ */
#endif /* !WOLFSSL_ARMASM_NO_HW_CRYPTO */
#if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON) && \
    defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP)
    {
        AES_ECB_encrypt_NEON(inBlock, outBlock, WC_AES_BLOCK_SIZE,
            (const unsigned char*)aes->key, aes->rounds);
    }
#elif defined(__aarch64__) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || \
      defined(WOLFSSL_ARM32_AES_DISPATCH)
    {
        AES_ECB_encrypt(inBlock, outBlock, WC_AES_BLOCK_SIZE,
            (const unsigned char*)aes->key, aes->rounds);
    }
#endif
    return 0;
#endif /* WOLFSSL_AESNI */
#if defined(WOLFSSL_SCE) && !defined(WOLFSSL_SCE_NO_AES)
    AES_ECB_encrypt(aes, inBlock, outBlock, WC_AES_BLOCK_SIZE);
    return 0;
#endif

#if defined(WOLFSSL_IMXRT_DCP)
    if (aes->keylen == 16) {
        return DCPAesEcbEncrypt(aes, outBlock, inBlock, WC_AES_BLOCK_SIZE);
    }
#endif

#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_CRYPT)
    if (aes->useSWCrypt == 0) {
        return se050_aes_crypt(aes, inBlock, outBlock, WC_AES_BLOCK_SIZE,
                               AES_ENCRYPTION, kAlgorithm_SSS_AES_ECB);
    }
#endif

#if defined(WOLFSSL_ESPIDF) && defined(NEED_AES_HW_FALLBACK)
    ESP_LOGV(TAG, "wc_AesEncrypt fallback check");
    if (wc_esp32AesSupportedKeyLen(aes)) {
        return wc_esp32AesEncrypt(aes, inBlock, outBlock);
    }
    else {
        /* For example, the ESP32-S3 does not support HW for len = 24,
         * so fall back to SW */
    #ifdef DEBUG_WOLFSSL
        ESP_LOGW(TAG, "wc_AesEncrypt HW Falling back, unsupported keylen = %d",
                      aes->keylen);
    #endif
    }
#endif

#if defined(MAX3266X_AES)
    if (wc_AesGetKeySize(aes, &keySize) == 0) {
        return wc_MXC_TPU_AesEncrypt(inBlock, (byte*)aes->reg, (byte*)aes->key,
                                    MXC_TPU_MODE_ECB, WC_AES_BLOCK_SIZE,
                                    outBlock, (unsigned int)keySize);
    }
#endif
#if (defined(WOLFSSL_TI_AM64X_R5) || defined(MAX3266X_CB)) && defined(HAVE_AES_ECB)
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        int ret_cb = wc_CryptoCb_AesEcbEncrypt(aes, outBlock, inBlock,
                                            WC_AES_BLOCK_SIZE);
        if (ret_cb != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret_cb;
        /* fall-through when unavailable */
    }
#endif

#ifdef WC_AES_HAVE_PREFETCH_ARG
    AesEncrypt_C(aes, inBlock, outBlock, r, prefetch_ptr);
#else
    AesEncrypt_C(aes, inBlock, outBlock, r);
#endif

    return 0;
} /* wc_AesEncrypt */
#endif
#endif /* HAVE_AES_CBC || WOLFSSL_AES_DIRECT || HAVE_AESGCM */

#if defined(HAVE_AES_DECRYPT)
#if ((defined(HAVE_AES_CBC) && !defined(WOLFSSL_DEVCRYPTO_CBC)) || \
     defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)) && \
    (defined(__aarch64__) || !defined(WOLFSSL_ARMASM) || defined(WC_AES_TOUCH_LINES_C_CORE))

#ifndef WC_AES_BITSLICED
#ifndef WC_NO_CACHE_RESISTANT
#ifndef WOLFSSL_AES_SMALL_TABLES
/* load 4 Td Tables into cache by cache line stride */
static WARN_UNUSED_RESULT WC_INLINE word32 PreFetchTd(void)
{
    volatile word32 x = 0;
    int i;
    int j;

    for (i = 0; i < 4; i++) {
        /* 256 elements, each one is 4 bytes */
        for (j = 0; j < 256; j += WC_CACHE_LINE_SZ / 4) {
            x &= Td[i][j];
        }
    }

    return x;
}
#endif /* !WOLFSSL_AES_SMALL_TABLES */

/* load Td Table4 into cache by cache line stride */
static WARN_UNUSED_RESULT WC_INLINE word32 PreFetchTd4(void)
{
#ifndef WOLFSSL_AES_TOUCH_LINES
    volatile word32 x = 0;
    int i;

    for (i = 0; i < 256; i += WC_CACHE_LINE_SZ) {
        x &= (word32)Td4[i];
    }

    return x;
#else
    return 0;
#endif
}
#endif /* !WC_NO_CACHE_RESISTANT */

/* Decrypt a block using AES.
 *
 * @param [in]  aes       AES object.
 * @param [in]  inBlock   Block to encrypt.
 * @param [out] outBlock  Encrypted block.
 * @param [in]  r         Rounds divided by 2.
 */
#ifndef WC_AES_HAVE_PREFETCH_ARG
    #define WC_AES_HAVE_PREFETCH_ARG
    static int always_prefetch = 0;
    WC_MAYBE_UNUSED static int never_prefetch = 1;
#endif
WC_ARGS_NOT_NULL((1, 2, 3, 5))
static void AesDecrypt_C(Aes* aes, const byte* inBlock, byte* outBlock,
    word32 r, int *prefetch_ptr)
{
    word32 s0 = 0, s1 = 0, s2 = 0, s3 = 0;
    word32 t0 = 0, t1 = 0, t2 = 0, t3 = 0;
    const word32* rk;
#ifdef WOLFSSL_WIDE_BYTE
    word32 stw[4]; /* octet-wise block I/O scratch (CHAR_BIT != 8) */
#endif

#ifdef WC_C_DYNAMIC_FALLBACK
    rk = aes->key_C_fallback;
#else
    rk = aes->key;
#endif

    /*
     * map byte array block to cipher state
     * and add initial round key:
     */
#ifdef WOLFSSL_WIDE_BYTE
    /* A C byte is wider than an octet here: the block is one octet per cell, so
     * assemble the 4 big-endian state words octet-wise (no aliasing/reverse). */
    WordsFromBytesBE32(stw, inBlock, 4);
    s0 = stw[0]; s1 = stw[1]; s2 = stw[2]; s3 = stw[3];
#else
    XMEMCPY(&s0, inBlock,                  sizeof(s0));
    XMEMCPY(&s1, inBlock + sizeof(s0),     sizeof(s1));
    XMEMCPY(&s2, inBlock + 2 * sizeof(s0), sizeof(s2));
    XMEMCPY(&s3, inBlock + 3 * sizeof(s0), sizeof(s3));

#ifdef LITTLE_ENDIAN_ORDER
    s0 = ByteReverseWord32(s0);
    s1 = ByteReverseWord32(s1);
    s2 = ByteReverseWord32(s2);
    s3 = ByteReverseWord32(s3);
#endif
#endif /* WOLFSSL_WIDE_BYTE */

    s0 ^= rk[0];
    s1 ^= rk[1];
    s2 ^= rk[2];
    s3 ^= rk[3];

#ifndef WOLFSSL_AES_SMALL_TABLES

#ifndef WC_NO_CACHE_RESISTANT
    if (*prefetch_ptr == 0) {
        s0 |= PreFetchTd();
        /* don't set the prefetched flag here -- PreFetchTd4() is called
         * below.
         */
    }
#else
    (void)prefetch_ptr;
#endif

#ifndef WOLFSSL_AES_TOUCH_LINES
/* Unroll the loop. */
#define DEC_ROUND_T_S(o)                                            \
    t0 = GetTable(Td[0], GETBYTE(s0, 3)) ^ GetTable(Td[1], GETBYTE(s3, 2)) ^            \
         GetTable(Td[2], GETBYTE(s2, 1)) ^ GetTable(Td[3], GETBYTE(s1, 0)) ^ rk[(o)+4]; \
    t1 = GetTable(Td[0], GETBYTE(s1, 3)) ^ GetTable(Td[1], GETBYTE(s0, 2)) ^            \
         GetTable(Td[2], GETBYTE(s3, 1)) ^ GetTable(Td[3], GETBYTE(s2, 0)) ^ rk[(o)+5]; \
    t2 = GetTable(Td[0], GETBYTE(s2, 3)) ^ GetTable(Td[1], GETBYTE(s1, 2)) ^            \
         GetTable(Td[2], GETBYTE(s0, 1)) ^ GetTable(Td[3], GETBYTE(s3, 0)) ^ rk[(o)+6]; \
    t3 = GetTable(Td[0], GETBYTE(s3, 3)) ^ GetTable(Td[1], GETBYTE(s2, 2)) ^            \
         GetTable(Td[2], GETBYTE(s1, 1)) ^ GetTable(Td[3], GETBYTE(s0, 0)) ^ rk[(o)+7]
#define DEC_ROUND_S_T(o)                                            \
    s0 = GetTable(Td[0], GETBYTE(t0, 3)) ^ GetTable(Td[1], GETBYTE(t3, 2)) ^            \
         GetTable(Td[2], GETBYTE(t2, 1)) ^ GetTable(Td[3], GETBYTE(t1, 0)) ^ rk[(o)+0]; \
    s1 = GetTable(Td[0], GETBYTE(t1, 3)) ^ GetTable(Td[1], GETBYTE(t0, 2)) ^            \
         GetTable(Td[2], GETBYTE(t3, 1)) ^ GetTable(Td[3], GETBYTE(t2, 0)) ^ rk[(o)+1]; \
    s2 = GetTable(Td[0], GETBYTE(t2, 3)) ^ GetTable(Td[1], GETBYTE(t1, 2)) ^            \
         GetTable(Td[2], GETBYTE(t0, 1)) ^ GetTable(Td[3], GETBYTE(t3, 0)) ^ rk[(o)+2]; \
    s3 = GetTable(Td[0], GETBYTE(t3, 3)) ^ GetTable(Td[1], GETBYTE(t2, 2)) ^            \
         GetTable(Td[2], GETBYTE(t1, 1)) ^ GetTable(Td[3], GETBYTE(t0, 0)) ^ rk[(o)+3]
#else
#define DEC_ROUND_T_S(o)                                                       \
    GetTable_Multi(Td[0], &t0, GETBYTE(s0, 3), &t1, GETBYTE(s1, 3),            \
                          &t2, GETBYTE(s2, 3), &t3, GETBYTE(s3, 3));           \
    XorTable_Multi(Td[1], &t0, GETBYTE(s3, 2), &t1, GETBYTE(s0, 2),            \
                          &t2, GETBYTE(s1, 2), &t3, GETBYTE(s2, 2));           \
    XorTable_Multi(Td[2], &t0, GETBYTE(s2, 1), &t1, GETBYTE(s3, 1),            \
                          &t2, GETBYTE(s0, 1), &t3, GETBYTE(s1, 1));           \
    XorTable_Multi(Td[3], &t0, GETBYTE(s1, 0), &t1, GETBYTE(s2, 0),            \
                          &t2, GETBYTE(s3, 0), &t3, GETBYTE(s0, 0));           \
    t0 ^= rk[(o)+4]; t1 ^= rk[(o)+5]; t2 ^= rk[(o)+6]; t3 ^= rk[(o)+7];

#define DEC_ROUND_S_T(o)                                                       \
    GetTable_Multi(Td[0], &s0, GETBYTE(t0, 3), &s1, GETBYTE(t1, 3),            \
                          &s2, GETBYTE(t2, 3), &s3, GETBYTE(t3, 3));           \
    XorTable_Multi(Td[1], &s0, GETBYTE(t3, 2), &s1, GETBYTE(t0, 2),            \
                          &s2, GETBYTE(t1, 2), &s3, GETBYTE(t2, 2));           \
    XorTable_Multi(Td[2], &s0, GETBYTE(t2, 1), &s1, GETBYTE(t3, 1),            \
                          &s2, GETBYTE(t0, 1), &s3, GETBYTE(t1, 1));           \
    XorTable_Multi(Td[3], &s0, GETBYTE(t1, 0), &s1, GETBYTE(t2, 0),            \
                          &s2, GETBYTE(t3, 0), &s3, GETBYTE(t0, 0));           \
    s0 ^= rk[(o)+0]; s1 ^= rk[(o)+1]; s2 ^= rk[(o)+2]; s3 ^= rk[(o)+3];
#endif

#ifndef WOLFSSL_AES_NO_UNROLL
                       DEC_ROUND_T_S( 0);
    DEC_ROUND_S_T( 8); DEC_ROUND_T_S( 8);
    DEC_ROUND_S_T(16); DEC_ROUND_T_S(16);
    DEC_ROUND_S_T(24); DEC_ROUND_T_S(24);
    DEC_ROUND_S_T(32); DEC_ROUND_T_S(32);
    if (r > 5) {
        DEC_ROUND_S_T(40); DEC_ROUND_T_S(40);
        if (r > 6) {
            DEC_ROUND_S_T(48); DEC_ROUND_T_S(48);
        }
    }
    rk += r * 8;
#else

    /*
     * Nr - 1 full rounds:
     */

    for (;;) {
        DEC_ROUND_T_S(0);

        rk += 8;
        if (--r == 0) {
            break;
        }

        DEC_ROUND_S_T(0);
    }
#endif
    /*
     * apply last round and
     * map cipher state to byte array block:
     */

#ifndef WC_NO_CACHE_RESISTANT
    if (*prefetch_ptr == 0) {
        t0 |= PreFetchTd4();
        if (prefetch_ptr != &always_prefetch)
            *prefetch_ptr = 1;
    }
#else
    (void)prefetch_ptr;
#endif

    s0 = GetTable8_4(Td4, GETBYTE(t0, 3), GETBYTE(t3, 2),
                          GETBYTE(t2, 1), GETBYTE(t1, 0)) ^ rk[0];
    s1 = GetTable8_4(Td4, GETBYTE(t1, 3), GETBYTE(t0, 2),
                          GETBYTE(t3, 1), GETBYTE(t2, 0)) ^ rk[1];
    s2 = GetTable8_4(Td4, GETBYTE(t2, 3), GETBYTE(t1, 2),
                          GETBYTE(t0, 1), GETBYTE(t3, 0)) ^ rk[2];
    s3 = GetTable8_4(Td4, GETBYTE(t3, 3), GETBYTE(t2, 2),
                          GETBYTE(t1, 1), GETBYTE(t0, 0)) ^ rk[3];

#else /* WOLFSSL_AES_SMALL_TABLES */

#ifndef WC_NO_CACHE_RESISTANT
    if (*prefetch_ptr == 0) {
        s0 |= PreFetchTd4();
        if (prefetch_ptr != &always_prefetch)
            *prefetch_ptr = 1;
    }
#else
    (void)prefetch_ptr;
#endif

    r *= 2;
    for (rk += 4; r > 1; r--, rk += 4) {
        t0 =
            ((word32)GetTable8(Td4, GETBYTE(s0, 3)) << 24) ^
            ((word32)GetTable8(Td4, GETBYTE(s3, 2)) << 16) ^
            ((word32)GetTable8(Td4, GETBYTE(s2, 1)) <<  8) ^
            ((word32)GetTable8(Td4, GETBYTE(s1, 0))) ^
            rk[0];
        t1 =
            ((word32)GetTable8(Td4, GETBYTE(s1, 3)) << 24) ^
            ((word32)GetTable8(Td4, GETBYTE(s0, 2)) << 16) ^
            ((word32)GetTable8(Td4, GETBYTE(s3, 1)) <<  8) ^
            ((word32)GetTable8(Td4, GETBYTE(s2, 0))) ^
            rk[1];
        t2 =
            ((word32)GetTable8(Td4, GETBYTE(s2, 3)) << 24) ^
            ((word32)GetTable8(Td4, GETBYTE(s1, 2)) << 16) ^
            ((word32)GetTable8(Td4, GETBYTE(s0, 1)) <<  8) ^
            ((word32)GetTable8(Td4, GETBYTE(s3, 0))) ^
            rk[2];
        t3 =
            ((word32)GetTable8(Td4, GETBYTE(s3, 3)) << 24) ^
            ((word32)GetTable8(Td4, GETBYTE(s2, 2)) << 16) ^
            ((word32)GetTable8(Td4, GETBYTE(s1, 1)) <<  8) ^
            ((word32)GetTable8(Td4, GETBYTE(s0, 0))) ^
            rk[3];

        s0 =
            (inv_col_mul(t0, 0, 2, 1, 3) << 24) ^
            (inv_col_mul(t0, 3, 1, 0, 2) << 16) ^
            (inv_col_mul(t0, 2, 0, 3, 1) <<  8) ^
            (inv_col_mul(t0, 1, 3, 2, 0)      );
        s1 =
            (inv_col_mul(t1, 0, 2, 1, 3) << 24) ^
            (inv_col_mul(t1, 3, 1, 0, 2) << 16) ^
            (inv_col_mul(t1, 2, 0, 3, 1) <<  8) ^
            (inv_col_mul(t1, 1, 3, 2, 0)      );
        s2 =
            (inv_col_mul(t2, 0, 2, 1, 3) << 24) ^
            (inv_col_mul(t2, 3, 1, 0, 2) << 16) ^
            (inv_col_mul(t2, 2, 0, 3, 1) <<  8) ^
            (inv_col_mul(t2, 1, 3, 2, 0)      );
        s3 =
            (inv_col_mul(t3, 0, 2, 1, 3) << 24) ^
            (inv_col_mul(t3, 3, 1, 0, 2) << 16) ^
            (inv_col_mul(t3, 2, 0, 3, 1) <<  8) ^
            (inv_col_mul(t3, 1, 3, 2, 0)      );
    }

    t0 =
        ((word32)GetTable8(Td4, GETBYTE(s0, 3)) << 24) ^
        ((word32)GetTable8(Td4, GETBYTE(s3, 2)) << 16) ^
        ((word32)GetTable8(Td4, GETBYTE(s2, 1)) <<  8) ^
        ((word32)GetTable8(Td4, GETBYTE(s1, 0)));
    t1 =
        ((word32)GetTable8(Td4, GETBYTE(s1, 3)) << 24) ^
        ((word32)GetTable8(Td4, GETBYTE(s0, 2)) << 16) ^
        ((word32)GetTable8(Td4, GETBYTE(s3, 1)) <<  8) ^
        ((word32)GetTable8(Td4, GETBYTE(s2, 0)));
    t2 =
        ((word32)GetTable8(Td4, GETBYTE(s2, 3)) << 24) ^
        ((word32)GetTable8(Td4, GETBYTE(s1, 2)) << 16) ^
        ((word32)GetTable8(Td4, GETBYTE(s0, 1)) <<  8) ^
        ((word32)GetTable8(Td4, GETBYTE(s3, 0)));
    t3 =
        ((word32)GetTable8(Td4, GETBYTE(s3, 3)) << 24) ^
        ((word32)GetTable8(Td4, GETBYTE(s2, 2)) << 16) ^
        ((word32)GetTable8(Td4, GETBYTE(s1, 1)) <<  8) ^
        ((word32)GetTable8(Td4, GETBYTE(s0, 0)));
    s0 = t0 ^ rk[0];
    s1 = t1 ^ rk[1];
    s2 = t2 ^ rk[2];
    s3 = t3 ^ rk[3];

#endif /* WOLFSSL_AES_SMALL_TABLES */

    /* write out */
#ifdef WOLFSSL_WIDE_BYTE
    stw[0] = s0; stw[1] = s1; stw[2] = s2; stw[3] = s3;
    BytesFromWordsBE32(outBlock, stw, WC_AES_BLOCK_SIZE);
#else
#ifdef LITTLE_ENDIAN_ORDER
    s0 = ByteReverseWord32(s0);
    s1 = ByteReverseWord32(s1);
    s2 = ByteReverseWord32(s2);
    s3 = ByteReverseWord32(s3);
#endif

    XMEMCPY(outBlock,                  &s0, sizeof(s0));
    XMEMCPY(outBlock + sizeof(s0),     &s1, sizeof(s1));
    XMEMCPY(outBlock + 2 * sizeof(s0), &s2, sizeof(s2));
    XMEMCPY(outBlock + 3 * sizeof(s0), &s3, sizeof(s3));
#endif /* WOLFSSL_WIDE_BYTE */

}

#if defined(HAVE_AES_ECB) && !(defined(WOLFSSL_IMX6_CAAM) && \
    !defined(NO_IMX6_CAAM_AES) && !defined(WOLFSSL_QNX_CAAM)) && \
    !defined(MAX3266X_AES)
#if defined(__aarch64__) || !defined(WOLFSSL_ARMASM) || defined(WC_AES_TOUCH_LINES_C_CORE)
/* Decrypt a number of blocks using AES.
 *
 * @param [in]  aes  AES object.
 * @param [in]  in   Block to encrypt.
 * @param [out] out  Encrypted block.
 * @param [in]  sz   Number of blocks to encrypt.
 */
static void AesDecryptBlocks_C(Aes* aes, const byte* in, byte* out, word32 sz)
{
    word32 i;
    int did_prefetches = 0;

    for (i = 0; i < sz; i += WC_AES_BLOCK_SIZE) {
        AesDecrypt_C(aes, in, out, aes->rounds >> 1, &did_prefetches);
        in += WC_AES_BLOCK_SIZE;
        out += WC_AES_BLOCK_SIZE;
    }
}
#endif
#endif

#else /* WC_AES_BITSLICED */

/* http://cs-www.cs.yale.edu/homes/peralta/CircuitStuff/Sinv.txt */
static void bs_inv_sub_bytes(bs_word u[8])
{
    bs_word U0, U1, U2, U3, U4, U5, U6, U7;
    bs_word Y0, Y1, Y2, Y3, Y4, Y5, Y6, Y7;
    bs_word RTL0, RTL1, RTL2;
    bs_word sa0, sa1;
    bs_word sb0, sb1;
    bs_word ab0, ab1, ab2, ab3;
    bs_word ab20, ab21, ab22, ab23;
    bs_word al, ah, aa, bl, bh, bb;
    bs_word abcd1, abcd2, abcd3, abcd4, abcd5, abcd6;
    bs_word ph11, ph12, ph13, ph01, ph02, ph03;
    bs_word pl01, pl02, pl03, pl11, pl12, pl13;
    bs_word r1, r2, r3, r4, r5, r6, r7, r8, r9;
    bs_word rr1, rr2;
    bs_word r10, r11;
    bs_word cp1, cp2, cp3, cp4;
    bs_word vr1, vr2, vr3;
    bs_word pr1, pr2, pr3;
    bs_word wr1, wr2, wr3;
    bs_word qr1, qr2, qr3;
    bs_word tinv1, tinv2, tinv3, tinv4, tinv5, tinv6, tinv7, tinv8, tinv9;
    bs_word tinv10, tinv11, tinv12, tinv13;
    bs_word t01, t02;
    bs_word d0, d1, d2, d3;
    bs_word dl, dd, dh;
    bs_word sd0, sd1;
    bs_word p0, p1, p2, p3, p4, p6, p7;
    bs_word X11, X13, X14, X16, X18, X19;
    bs_word S0, S1, S2, S3, S4, S5, S6, S7;

    U0 = u[7];
    U1 = u[6];
    U2 = u[5];
    U3 = u[4];
    U4 = u[3];
    U5 = u[2];
    U6 = u[1];
    U7 = u[0];

    Y0 = U0 ^ U3;
    Y2 = ~(U1 ^ U3);
    Y4 = U0 ^ Y2;
    RTL0 = U6 ^ U7;
    Y1 = Y2 ^ RTL0;
    Y7 = ~(U2 ^ Y1);
    RTL1 = U3 ^ U4;
    Y6 = ~(U7 ^ RTL1);
    Y3 = Y1 ^ RTL1;
    RTL2 = ~(U0 ^ U2);
    Y5 = U5 ^ RTL2;
    sa1 = Y0 ^ Y2;
    sa0 = Y1 ^ Y3;
    sb1 = Y4 ^ Y6;
    sb0 = Y5 ^ Y7;
    ah = Y0 ^ Y1;
    al = Y2 ^ Y3;
    aa = sa0 ^ sa1;
    bh = Y4 ^ Y5;
    bl = Y6 ^ Y7;
    bb = sb0 ^ sb1;
    ab20 = sa0 ^ sb0;
    ab22 = al ^ bl;
    ab23 = Y3 ^ Y7;
    ab21 = sa1 ^ sb1;
    abcd1 = ah & bh;
    rr1 = Y0 & Y4;
    ph11 = ab20 ^ abcd1;
    t01 = Y1 & Y5;
    ph01 = t01 ^ abcd1;
    abcd2 = al & bl;
    r1 = Y2 & Y6;
    pl11 = ab22 ^ abcd2;
    r2 = Y3 & Y7;
    pl01 = r2 ^ abcd2;
    r3 = sa0 & sb0;
    vr1 = aa & bb;
    pr1 = vr1 ^ r3;
    wr1 = sa1 & sb1;
    qr1 = wr1 ^ r3;
    ab0 = ph11 ^ rr1;
    ab1 = ph01 ^ ab21;
    ab2 = pl11 ^ r1;
    ab3 = pl01 ^ qr1;
    cp1 = ab0 ^ pr1;
    cp2 = ab1 ^ qr1;
    cp3 = ab2 ^ pr1;
    cp4 = ab3 ^ ab23;
    tinv1 = cp3 ^ cp4;
    tinv2 = cp3 & cp1;
    tinv3 = cp2 ^ tinv2;
    tinv4 = cp1 ^ cp2;
    tinv5 = cp4 ^ tinv2;
    tinv6 = tinv5 & tinv4;
    tinv7 = tinv3 & tinv1;
    d2 = cp4 ^ tinv7;
    d0 = cp2 ^ tinv6;
    tinv8 = cp1 & cp4;
    tinv9 = tinv4 & tinv8;
    tinv10 = tinv4 ^ tinv2;
    d1 = tinv9 ^ tinv10;
    tinv11 = cp2 & cp3;
    tinv12 = tinv1 & tinv11;
    tinv13 = tinv1 ^ tinv2;
    d3 = tinv12 ^ tinv13;
    sd1 = d1 ^ d3;
    sd0 = d0 ^ d2;
    dl = d0 ^ d1;
    dh = d2 ^ d3;
    dd = sd0 ^ sd1;
    abcd3 = dh & bh;
    rr2 = d3 & Y4;
    t02 = d2 & Y5;
    abcd4 = dl & bl;
    r4 = d1 & Y6;
    r5 = d0 & Y7;
    r6 = sd0 & sb0;
    vr2 = dd & bb;
    wr2 = sd1 & sb1;
    abcd5 = dh & ah;
    r7 = d3 & Y0;
    r8 = d2 & Y1;
    abcd6 = dl & al;
    r9 = d1 & Y2;
    r10 = d0 & Y3;
    r11 = sd0 & sa0;
    vr3 = dd & aa;
    wr3 = sd1 & sa1;
    ph12 = rr2 ^ abcd3;
    ph02 = t02 ^ abcd3;
    pl12 = r4 ^ abcd4;
    pl02 = r5 ^ abcd4;
    pr2 = vr2 ^ r6;
    qr2 = wr2 ^ r6;
    p0 = ph12 ^ pr2;
    p1 = ph02 ^ qr2;
    p2 = pl12 ^ pr2;
    p3 = pl02 ^ qr2;
    ph13 = r7 ^ abcd5;
    ph03 = r8 ^ abcd5;
    pl13 = r9 ^ abcd6;
    pl03 = r10 ^ abcd6;
    pr3 = vr3 ^ r11;
    qr3 = wr3 ^ r11;
    p4 = ph13 ^ pr3;
    S7 = ph03 ^ qr3;
    p6 = pl13 ^ pr3;
    p7 = pl03 ^ qr3;
    S3 = p1 ^ p6;
    S6 = p2 ^ p6;
    S0 = p3 ^ p6;
    X11 = p0 ^ p2;
    S5 = S0 ^ X11;
    X13 = p4 ^ p7;
    X14 = X11 ^ X13;
    S1 = S3 ^ X14;
    X16 = p1 ^ S7;
    S2 = X14 ^ X16;
    X18 = p0 ^ p4;
    X19 = S5 ^ X16;
    S4 = X18 ^ X19;

    u[0] = S7;
    u[1] = S6;
    u[2] = S5;
    u[3] = S4;
    u[4] = S3;
    u[5] = S2;
    u[6] = S1;
    u[7] = S0;
}

static void bs_inv_shift_rows(bs_word* b)
{
    bs_word t[AES_BLOCK_BITS];
    int i;

    for (i = 0; i < 128; i += 32) {
        BS_ASSIGN_8(t, i +  0, b, (  0 + i) & BS_IDX_MASK);
        BS_ASSIGN_8(t, i +  8, b, (104 + i) & BS_IDX_MASK);
        BS_ASSIGN_8(t, i + 16, b, ( 80 + i) & BS_IDX_MASK);
        BS_ASSIGN_8(t, i + 24, b, ( 56 + i) & BS_IDX_MASK);
    }

    XMEMCPY(b, t, sizeof(t));
}

#define O0  0
#define O1  8
#define O2  16
#define O3  24

#define BS_INV_MIX_SHIFT_8(br, b, O0, O1, O2, O3, of0, of1, of2)            \
    of0 = b[O0+7] ^ b[O0+6] ^ b[O0+5] ^ b[O1 + 7] ^ b[O1+5] ^               \
          b[O2+6] ^ b[O2+5] ^ b[O3+5];                                      \
    of1 =           b[O0+7] ^ b[O0+6] ^             b[O1+6] ^               \
          b[O2+7] ^ b[O2+6] ^ b[O3+6];                                      \
    of2 =                     b[O0+7] ^             b[O1+7] ^               \
                    b[O2+7] ^ b[O3+7];                                      \
                                                                            \
    br[0] =                                                   b[O1+0] ^     \
            b[O2+0]                     ^ b[O3+0]           ^ of0;          \
    br[1] = b[O0+0]                               ^ b[O1+0] ^ b[O1+1] ^     \
            b[O2+1]                     ^ b[O3+1]           ^ of0 ^ of1;    \
    br[2] = b[O0+1] ^ b[O0+0]                     ^ b[O1+1] ^ b[O1+2] ^     \
            b[O2+2] ^ b[O2+0]           ^ b[O3+2]           ^ of1 ^ of2;    \
    br[3] = b[O0+2] ^ b[O0+1] ^ b[O0+0] ^ b[O1+0] ^ b[O1+2] ^ b[O1+3] ^     \
            b[O2+3] ^ b[O2+1] ^ b[O2+0] ^ b[O3+3] ^ b[O3+0] ^ of0 ^ of2;    \
    br[4] = b[O0+3] ^ b[O0+2] ^ b[O0+1] ^ b[O1+1] ^ b[O1+3] ^ b[O1+4] ^     \
            b[O2+4] ^ b[O2+2] ^ b[O2+1] ^ b[O3+4] ^ b[O3+1] ^ of0 ^ of1;    \
    br[5] = b[O0+4] ^ b[O0+3] ^ b[O0+2] ^ b[O1+2] ^ b[O1+4] ^ b[O1+5] ^     \
            b[O2+5] ^ b[O2+3] ^ b[O2+2] ^ b[O3+5] ^ b[O3+2] ^ of1 ^ of2;    \
    br[6] = b[O0+5] ^ b[O0+4] ^ b[O0+3] ^ b[O1+3] ^ b[O1+5] ^ b[O1+6] ^     \
            b[O2+6] ^ b[O2+4] ^ b[O2+3] ^ b[O3+6] ^ b[O3+3] ^ of2;          \
    br[7] = b[O0+6] ^ b[O0+5] ^ b[O0+4] ^ b[O1+4] ^ b[O1+6] ^ b[O1+7] ^     \
            b[O2+7] ^ b[O2+5] ^ b[O2+4] ^ b[O3+7] ^ b[O3+4]

/* Inverse mix columns and shift rows. */
static void bs_inv_mix_shift(bs_word* t, bs_word* b)
{
    bs_word* bp = b;
    word8 or0 = BS_ROW_OFF_0 + BS_SHIFT_OFF_0;
    word8 or1 = BS_ROW_OFF_1 + BS_SHIFT_OFF_1;
    word8 or2 = BS_ROW_OFF_2 + BS_SHIFT_OFF_2;
    word8 or3 = BS_ROW_OFF_3 + BS_SHIFT_OFF_3;
    int i;

    for (i = 0; i < AES_BLOCK_BITS / 4; i += AES_BLOCK_BITS / 16) {
        bs_word* br;
        bs_word of0;
        bs_word of1;
        bs_word of2;

        br = t + or0;
        BS_INV_MIX_SHIFT_8(br, bp, O0, O1, O2, O3, of0, of1, of2);
        br = t + or1;
        BS_INV_MIX_SHIFT_8(br, bp, O1, O2, O3, O0, of0, of1, of2);
        br = t + or2;
        BS_INV_MIX_SHIFT_8(br, bp, O2, O3, O0, O1, of0, of1, of2);
        br = t + or3;
        BS_INV_MIX_SHIFT_8(br, bp, O3, O0, O1, O2, of0, of1, of2);

        or0 = (or0 + AES_BLOCK_BITS / 4) & BS_IDX_MASK;
        or1 = (or1 + AES_BLOCK_BITS / 4) & BS_IDX_MASK;
        or2 = (or2 + AES_BLOCK_BITS / 4) & BS_IDX_MASK;
        or3 = (or3 + AES_BLOCK_BITS / 4) & BS_IDX_MASK;

        bp += AES_BLOCK_BITS / 4;
    }
}

static void bs_inv_sub_bytes_blocks(bs_word* b)
{
    int i;

    for (i = 0; i < AES_BLOCK_BITS; i += 8) {
        bs_inv_sub_bytes(b + i);
    }
}

static void bs_decrypt(bs_word* state, bs_word* rk, word32 r)
{
    int i;
    bs_word trans[AES_BLOCK_BITS];

    bs_transpose(trans, state);

    rk += r * AES_BLOCK_BITS;
    bs_add_round_key(trans, trans, rk);
    bs_inv_shift_rows(trans);
    bs_inv_sub_bytes_blocks(trans);
    rk -= AES_BLOCK_BITS;
    bs_add_round_key(trans, trans, rk);
    for (i = (int)r - 2; i >= 0; i--) {
        bs_inv_mix_shift(state, trans);
        bs_inv_sub_bytes_blocks(state);
        rk -= AES_BLOCK_BITS;
        bs_add_round_key(trans, state, rk);
    }

    bs_inv_transpose(state, trans);
}

#ifdef WOLFSSL_AES_DIRECT
/* Decrypt a block using AES.
 *
 * @param [in]  aes       AES object.
 * @param [in]  inBlock   Block to encrypt.
 * @param [out] outBlock  Encrypted block.
 * @param [in]  r         Rounds divided by 2.
 */
static void AesDecrypt_C(Aes* aes, const byte* inBlock, byte* outBlock,
    word32 r)
{
    bs_word state[AES_BLOCK_BITS];

    (void)r;

    XMEMCPY(state, inBlock, WC_AES_BLOCK_SIZE);
    XMEMSET(((byte*)state) + WC_AES_BLOCK_SIZE, 0, sizeof(state) - WC_AES_BLOCK_SIZE);

    bs_decrypt(state, aes->bs_key, aes->rounds);

    XMEMCPY(outBlock, state, WC_AES_BLOCK_SIZE);
}
#endif

#if defined(HAVE_AES_ECB) && !(defined(WOLFSSL_IMX6_CAAM) && \
    !defined(NO_IMX6_CAAM_AES) && !defined(WOLFSSL_QNX_CAAM))
/* Decrypt a number of blocks using AES.
 *
 * @param [in]  aes  AES object.
 * @param [in]  in   Block to encrypt.
 * @param [out] out  Encrypted block.
 * @param [in]  sz   Number of blocks to encrypt.
 */
static void AesDecryptBlocks_C(Aes* aes, const byte* in, byte* out, word32 sz)
{
    bs_word state[AES_BLOCK_BITS];

    while (sz >= BS_BLOCK_SIZE) {
        XMEMCPY(state, in, BS_BLOCK_SIZE);
        bs_decrypt(state, aes->bs_key, aes->rounds);
        XMEMCPY(out, state, BS_BLOCK_SIZE);
        sz  -= BS_BLOCK_SIZE;
        in  += BS_BLOCK_SIZE;
        out += BS_BLOCK_SIZE;
    }
    if (sz > 0) {
        XMEMCPY(state, in, sz);
        XMEMSET(((byte*)state) + sz, 0, sizeof(state) - sz);
        bs_decrypt(state, aes->bs_key, aes->rounds);
        XMEMCPY(out, state, sz);
    }
}
#endif

#endif /* !WC_AES_BITSLICED */
#endif

#if (defined(HAVE_AES_CBC) && !defined(WOLFSSL_DEVCRYPTO_CBC)) || \
    defined(WOLFSSL_AES_DIRECT)
#if defined(__aarch64__) || !defined(WOLFSSL_ARMASM) || defined(WC_AES_TOUCH_LINES_C_CORE)
#if !defined(WC_AES_BITSLICED) || defined(WOLFSSL_AES_DIRECT)
/* Software AES - ECB Decrypt */

#ifdef WC_AES_HAVE_PREFETCH_ARG
#define wc_AesDecrypt(aes, inBlock, outBlock) \
    AesDecrypt_preFetchOpt(aes, inBlock, outBlock, &always_prefetch)
WC_ALL_ARGS_NOT_NULL static WARN_UNUSED_RESULT int AesDecrypt_preFetchOpt(
    Aes* aes, const byte* inBlock, byte* outBlock, int *prefetch_ptr)
#else
#define AesDecrypt_preFetchOpt(aes, inBlock, outBlock, prefetch_ptr) \
    wc_AesDecrypt(aes, inBlock, outBlock)
WC_ALL_ARGS_NOT_NULL static WARN_UNUSED_RESULT int wc_AesDecrypt(
    Aes* aes, const byte* inBlock, byte* outBlock)
#endif
{
#if defined(MAX3266X_AES)
    word32 keySize;
#endif
    word32 r;

#ifdef WC_DEBUG_CIPHER_LIFECYCLE
    {
        int ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
        if (ret < 0)
            return ret;
    }
#endif

    r = aes->rounds >> 1;

    if (r > 7 || r == 0) {
        WOLFSSL_ERROR_VERBOSE(KEYUSAGE_E);
        return KEYUSAGE_E;
    }

#ifdef WOLFSSL_AESNI
    if (aes->use_aesni) {
        ASSERT_SAVED_VECTOR_REGISTERS();

        #ifdef DEBUG_AESNI
            printf("about to aes decrypt\n");
            printf("in  = %p\n", inBlock);
            printf("out = %p\n", outBlock);
            printf("aes->key = %p\n", aes->key);
            printf("aes->rounds = %d\n", aes->rounds);
            printf("sz = %d\n", WC_AES_BLOCK_SIZE);
        #endif

        /* if input and output same will overwrite input iv */
        if ((const byte*)aes->tmp != inBlock)
            XMEMCPY(aes->tmp, inBlock, WC_AES_BLOCK_SIZE);
        AES_ECB_decrypt_AESNI(inBlock, outBlock, WC_AES_BLOCK_SIZE, (byte*)aes->key,
                        (int)aes->rounds);
        return 0;
    }
    else {
        #ifdef DEBUG_AESNI
            printf("Skipping AES-NI\n");
        #endif
    }
#elif defined(WOLFSSL_ARMASM) && !defined(WC_AES_TOUCH_LINES_C_CORE)
#ifndef WOLFSSL_ARMASM_NO_HW_CRYPTO
#if !defined(__aarch64__)
#ifdef WOLFSSL_ARM32_AES_DISPATCH
    if (aes->use_aes_hw_crypto) {
        int _svr_ret = AES_decrypt_AARCH32(inBlock, outBlock, (byte*)aes->key,
            (int)aes->rounds);
        if (_svr_ret != 0) {
            return _svr_ret;
        }
    }
    else
#else
    {
        int _svr_ret = AES_decrypt_AARCH32(inBlock, outBlock, (byte*)aes->key,
            (int)aes->rounds);
        if (_svr_ret != 0) {
            return _svr_ret;
        }
    }
#endif /* WOLFSSL_ARM32_AES_DISPATCH */
#else
    if (aes->use_aes_hw_crypto) {
        AES_decrypt_AARCH64(inBlock, outBlock, (byte*)aes->key,
            (int)aes->rounds);
    }
    else
#endif /* !__aarch64__ */
#endif /* !WOLFSSL_ARMASM_NO_HW_CRYPTO */
#if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON) && \
    defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP)
    {
        AES_ECB_decrypt_NEON(inBlock, outBlock, WC_AES_BLOCK_SIZE,
            (const unsigned char*)aes->key, aes->rounds);
    }
#elif defined(__aarch64__) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || \
      defined(WOLFSSL_ARM32_AES_DISPATCH)
    {
        AES_ECB_decrypt(inBlock, outBlock, WC_AES_BLOCK_SIZE,
            (const unsigned char*)aes->key, aes->rounds);
    }
#endif
    return 0;
#endif /* WOLFSSL_AESNI */
#if defined(WOLFSSL_SCE) && !defined(WOLFSSL_SCE_NO_AES)
    return AES_ECB_decrypt(aes, inBlock, outBlock, WC_AES_BLOCK_SIZE);
#endif
#if defined(WOLFSSL_IMXRT_DCP)
    if (aes->keylen == 16) {
        return DCPAesEcbDecrypt(aes, outBlock, inBlock, WC_AES_BLOCK_SIZE);
    }
#endif
#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_CRYPT)
    if (aes->useSWCrypt == 0) {
        return se050_aes_crypt(aes, inBlock, outBlock, WC_AES_BLOCK_SIZE,
                               AES_DECRYPTION, kAlgorithm_SSS_AES_ECB);
    }
#endif
#if defined(WOLFSSL_ESPIDF) && defined(NEED_AES_HW_FALLBACK)
    if (wc_esp32AesSupportedKeyLen(aes)) {
        return wc_esp32AesDecrypt(aes, inBlock, outBlock);
    }
    else {
        /* For example, the ESP32-S3 does not support HW for len = 24,
         * so fall back to SW */
    #ifdef DEBUG_WOLFSSL
        ESP_LOGW(TAG, "wc_AesDecrypt HW Falling back, "
                        "unsupported keylen = %d", aes->keylen);
    #endif
    } /* else !wc_esp32AesSupportedKeyLen for ESP32 */
#endif

#if defined(MAX3266X_AES)
    if (wc_AesGetKeySize(aes, &keySize) == 0) {
        return wc_MXC_TPU_AesDecrypt(inBlock, (byte*)aes->reg, (byte*)aes->key,
                                    MXC_TPU_MODE_ECB, WC_AES_BLOCK_SIZE,
                                    outBlock, (unsigned int)keySize);
    }
#endif

#if (defined(WOLFSSL_TI_AM64X_R5) || defined(MAX3266X_CB)) && defined(HAVE_AES_ECB)
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        int ret_cb = wc_CryptoCb_AesEcbDecrypt(aes, outBlock, inBlock,
                                            WC_AES_BLOCK_SIZE);
        if (ret_cb != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret_cb;
        /* fall-through when unavailable */
    }
#endif

#ifdef WC_AES_HAVE_PREFETCH_ARG
    AesDecrypt_C(aes, inBlock, outBlock, r, prefetch_ptr);
#else
    AesDecrypt_C(aes, inBlock, outBlock, r);
#endif

    return 0;
} /* wc_AesDecrypt[_SW]() */
#endif /* !WC_AES_BITSLICED || WOLFSSL_AES_DIRECT */
#endif
#endif /* HAVE_AES_CBC || WOLFSSL_AES_DIRECT */
#endif /* HAVE_AES_DECRYPT */

#endif /* NEED_AES_TABLES */

#ifdef WOLF_CRYPTO_CB_ONLY_AES
/* Under WOLF_CRYPTO_CB_ONLY_AES the per-block primitive is a thin shim over
 * the cryptocb ECB callback. When the callback returns CRYPTOCB_UNAVAILABLE
 * there is no software fallback, so the operation fails with NO_VALID_DEVID. */
static WARN_UNUSED_RESULT int wc_AesEncrypt(Aes* aes, const byte* inBlock,
    byte* outBlock)
{
    int ret;

    if (aes == NULL || inBlock == NULL || outBlock == NULL)
        return BAD_FUNC_ARG;
#ifdef WC_DEBUG_CIPHER_LIFECYCLE
    ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
    if (ret < 0)
        return ret;
#endif

    ret = wc_CryptoCb_AesEcbEncrypt(aes, outBlock, inBlock, WC_AES_BLOCK_SIZE);
    if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
        return ret;
    return NO_VALID_DEVID;
}

#ifdef HAVE_AES_DECRYPT
static WARN_UNUSED_RESULT int wc_AesDecrypt(Aes* aes, const byte* inBlock,
    byte* outBlock)
{
    int ret;

    if (aes == NULL || inBlock == NULL || outBlock == NULL)
        return BAD_FUNC_ARG;
#ifdef WC_DEBUG_CIPHER_LIFECYCLE
    ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
    if (ret < 0)
        return ret;
#endif

    ret = wc_CryptoCb_AesEcbDecrypt(aes, outBlock, inBlock, WC_AES_BLOCK_SIZE);
    if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
        return ret;
    return NO_VALID_DEVID;
}
#endif /* HAVE_AES_DECRYPT */
#endif /* WOLF_CRYPTO_CB_ONLY_AES */

#ifndef WC_AES_HAVE_PREFETCH_ARG
    #ifndef AesEncrypt_preFetchOpt
        #define AesEncrypt_preFetchOpt(aes, inBlock, outBlock, do_preFetch) \
            wc_AesEncrypt(aes, inBlock, outBlock)
    #endif
    #ifndef AesDecrypt_preFetchOpt
        #define AesDecrypt_preFetchOpt(aes, inBlock, outBlock, do_preFetch) \
            wc_AesDecrypt(aes, inBlock, outBlock)
    #endif
#endif

/* wc_AesSetKey */
#if defined(STM32_CRYPTO)

    int wc_AesSetKey(Aes* aes, const byte* userKey, word32 keylen,
            const byte* iv, int dir)
    {
        word32 *rk;

        (void)dir;

        if (aes == NULL || userKey == NULL || (keylen != 16 &&
        #ifdef WOLFSSL_AES_192
            keylen != 24 &&
        #endif
            keylen != 32)) {
            return BAD_FUNC_ARG;
        }

#ifdef WC_DEBUG_CIPHER_LIFECYCLE
        {
            int ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
            if (ret < 0)
                return ret;
        }
#endif

        rk = aes->key;
        aes->keylen = keylen;
        aes->keyInstalled = 1;
        aes->rounds = keylen/4 + 6;
        XMEMCPY(rk, userKey, keylen);
    #ifdef WOLF_CRYPTO_CB
        /* Keep a raw (non-reversed) copy for crypto-callback offload, e.g. the
         * DHUK device reads the seed from devKey. Mirrors the generic
         * wc_AesSetKey cryptocb path. */
        if (keylen <= sizeof(aes->devKey)) {
            XMEMCPY(aes->devKey, userKey, keylen);
        }
    #endif
    #if !defined(WOLFSSL_STM32_CUBEMX) || defined(STM32_HAL_V2)
        ByteReverseWords(rk, rk, keylen);
    #endif
    #if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB) || \
        defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_XTS) || \
        defined(WOLFSSL_AES_CTS)
        aes->left = 0;
    #endif
        return wc_AesSetIV(aes, iv);
    }
    #if defined(WOLFSSL_AES_DIRECT)
        int wc_AesSetKeyDirect(Aes* aes, const byte* userKey, word32 keylen,
                            const byte* iv, int dir)
        {
            return wc_AesSetKey(aes, userKey, keylen, iv, dir);
        }
    #endif

#elif defined(HAVE_COLDFIRE_SEC)
    #if defined (HAVE_THREADX)
        #include "memory_pools.h"
        extern TX_BYTE_POOL mp_ncached;  /* Non Cached memory pool */
    #endif

    #define AES_BUFFER_SIZE (WC_AES_BLOCK_SIZE * 64)
    static unsigned char *AESBuffIn = NULL;
    static unsigned char *AESBuffOut = NULL;
    static byte *secReg;
    static byte *secKey;
    static volatile SECdescriptorType *secDesc;

    static wolfSSL_Mutex Mutex_AesSEC;

    #define SEC_DESC_AES_CBC_ENCRYPT 0x60300010
    #define SEC_DESC_AES_CBC_DECRYPT 0x60200010

    extern volatile unsigned char __MBAR[];

    int wc_AesSetKey(Aes* aes, const byte* userKey, word32 keylen,
        const byte* iv, int dir)
    {
        if (AESBuffIn == NULL) {
        #if defined (HAVE_THREADX)
            int s1, s2, s3, s4, s5;
            void *pDesc = NULL, *pIn = NULL, *pOut = NULL, *pKey = NULL,
                 *pReg = NULL;
            s5 = tx_byte_allocate(&mp_ncached, &pDesc,
                                  sizeof(SECdescriptorType), TX_NO_WAIT);
            s1 = tx_byte_allocate(&mp_ncached, &pIn,
                                  AES_BUFFER_SIZE, TX_NO_WAIT);
            s2 = tx_byte_allocate(&mp_ncached, &pOut,
                                  AES_BUFFER_SIZE, TX_NO_WAIT);
            s3 = tx_byte_allocate(&mp_ncached, &pKey,
                                  WC_AES_BLOCK_SIZE*2, TX_NO_WAIT);
            s4 = tx_byte_allocate(&mp_ncached, &pReg,
                                  WC_AES_BLOCK_SIZE, TX_NO_WAIT);

            if (s1 || s2 || s3 || s4 || s5) {
                if (s5 == TX_SUCCESS)
                    tx_byte_release(pDesc);
                if (s1 == TX_SUCCESS)
                    tx_byte_release(pIn);
                if (s2 == TX_SUCCESS)
                    tx_byte_release(pOut);
                if (s3 == TX_SUCCESS)
                    tx_byte_release(pKey);
                if (s4 == TX_SUCCESS)
                    tx_byte_release(pReg);
                return MEMORY_E;
            }
            secDesc = (volatile SECdescriptorType*)pDesc;
            AESBuffOut = (unsigned char*)pOut;
            secKey = (byte*)pKey;
            secReg = (byte*)pReg;
            AESBuffIn = (unsigned char*)pIn;
        #else
            #warning "Allocate non-Cache buffers"
        #endif

            wc_InitMutex(&Mutex_AesSEC);
        }

        if (!((keylen == 16) || (keylen == 24) || (keylen == 32)))
            return BAD_FUNC_ARG;

        if (aes == NULL || userKey == NULL)
            return BAD_FUNC_ARG;

#ifdef WC_DEBUG_CIPHER_LIFECYCLE
        {
            int ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
            if (ret < 0)
                return ret;
        }
#endif

        aes->keylen = keylen;
        aes->keyInstalled = 1;
        aes->rounds = keylen/4 + 6;
        XMEMCPY(aes->key, userKey, keylen);

        if (iv)
            XMEMCPY(aes->reg, iv, WC_AES_BLOCK_SIZE);

    #if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB) || \
        defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_XTS) || \
        defined(WOLFSSL_AES_CTS)
        aes->left = 0;
    #endif

        return 0;
    }
#elif defined(FREESCALE_LTC)
    int wc_AesSetKeyLocal(Aes* aes, const byte* userKey, word32 keylen,
        const byte* iv, int dir, int checkKeyLen)
    {
        if (aes == NULL)
            return BAD_FUNC_ARG;

#ifdef WC_DEBUG_CIPHER_LIFECYCLE
        {
            int ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
            if (ret < 0)
                return ret;
        }
#endif

        if (checkKeyLen) {
            if (!((keylen == 16) || (keylen == 24) || (keylen == 32)))
                return BAD_FUNC_ARG;
        }
        (void)dir;

        aes->rounds = keylen/4 + 6;
        XMEMCPY(aes->key, userKey, keylen);
        aes->keyInstalled = 1;

    #if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB) || \
        defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_XTS) || \
        defined(WOLFSSL_AES_CTS)
        aes->left = 0;
    #endif

        return wc_AesSetIV(aes, iv);
    }

    int wc_AesSetKey(Aes* aes, const byte* userKey, word32 keylen,
        const byte* iv, int dir)
    {
        if (aes == NULL || userKey == NULL) {
            return BAD_FUNC_ARG;
        }
        if (keylen > sizeof(aes->key)) {
            return BAD_FUNC_ARG;
        }

        return wc_AesSetKeyLocal(aes, userKey, keylen, iv, dir, 1);
    }

    int wc_AesSetKeyDirect(Aes* aes, const byte* userKey, word32 keylen,
                        const byte* iv, int dir)
    {
        return wc_AesSetKey(aes, userKey, keylen, iv, dir);
    }
#elif defined(WOLFSSL_ESP32_CRYPT) && !defined(NO_WOLFSSL_ESP32_CRYPT_AES)
    /* This is the only definition for HW only.
     * but needs to be renamed when fallback needed.
     * See call in wc_AesSetKey() */
    int wc_AesSetKey_for_ESP32(Aes* aes, const byte* userKey, word32 keylen,
        const byte* iv, int dir)
    {
        (void)dir;
        (void)iv;
        ESP_LOGV(TAG, "wc_AesSetKey_for_ESP32");
        if (aes == NULL || userKey == NULL ||
            (keylen != 16 && keylen != 24 && keylen != 32)) {
            return BAD_FUNC_ARG;
        }

#ifdef WC_DEBUG_CIPHER_LIFECYCLE
        {
            int ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
            if (ret < 0)
                return ret;
        }
#endif

    #if !defined(WOLFSSL_AES_128)
        if (keylen == 16) {
            return BAD_FUNC_ARG;
        }
    #endif

    #if !defined(WOLFSSL_AES_192)
        if (keylen == 24) {
            return BAD_FUNC_ARG;
        }
    #endif

    #if !defined(WOLFSSL_AES_256)
        if (keylen == 32) {
            return BAD_FUNC_ARG;
        }
    #endif

        aes->keylen = keylen;
        aes->keyInstalled = 1;
        aes->rounds = keylen/4 + 6;

        XMEMCPY(aes->key, userKey, keylen);
        #if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB) || \
            defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_XTS) || \
            defined(WOLFSSL_AES_CTS)
            aes->left = 0;
        #endif
        return wc_AesSetIV(aes, iv);
    } /* wc_AesSetKey */

    /* end #elif ESP32 */
#elif defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_AES) \
    && !defined(WOLFSSL_QNX_CAAM)
      /* implemented in wolfcrypt/src/port/caam/caam_aes.c */

#elif defined(WOLFSSL_AFALG)
    /* implemented in wolfcrypt/src/port/af_alg/afalg_aes.c */

#elif defined(WOLFSSL_DEVCRYPTO_AES)
    /* implemented in wolfcrypt/src/port/devcrypto/devcrypto_aes.c */

#elif defined(WOLFSSL_SILABS_SE_ACCEL)
    /* implemented in wolfcrypt/src/port/silabs/silabs_aes.c */

#elif defined(WOLFSSL_RENESAS_FSPSM_CRYPTONLY) && \
     !defined(NO_WOLFSSL_RENESAS_FSPSM_AES)
    /* implemented in wolfcrypt/src/port/renesas/renesas_fspsm_aes.c */

#elif !defined(__aarch64__) && defined(WOLFSSL_ARMASM) && !defined(WC_AES_TOUCH_LINES_C_CORE)
    static int AesSetKey(Aes* aes, const byte* userKey, word32 keylen,
            const byte* iv, int dir)
    {
        /* Reject invalid AES key lengths early (FIPS 197: 128/192/256 only). */
        if (userKey == NULL || (keylen != 16 && keylen != 24 && keylen != 32)) {
            return BAD_FUNC_ARG;
        }
    #if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB) || \
        defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_XTS) || \
        defined(WOLFSSL_AES_CTS)
        aes->left = 0;
    #endif

        aes->keylen = (int)keylen;
        aes->rounds = (keylen/4) + 6;
        aes->keyInstalled = 1;

#ifndef WOLFSSL_ARMASM_NO_HW_CRYPTO
#ifdef WOLFSSL_ARM32_AES_DISPATCH
        Check_CPU_support_HwCrypto(aes);
        if (aes->use_aes_hw_crypto) {
            int _svr_ret = AES_set_key_AARCH32(userKey, keylen,
                (byte*)aes->key, dir);
            if (_svr_ret != 0) {
                aes->keyInstalled = 0;
                return _svr_ret;
            }
        }
        else
#else
        {
            int _svr_ret = AES_set_key_AARCH32(userKey, keylen,
                (byte*)aes->key, dir);
            if (_svr_ret != 0) {
                aes->keyInstalled = 0;
                return _svr_ret;
            }
        }
#endif /* WOLFSSL_ARM32_AES_DISPATCH */
#endif /* !WOLFSSL_ARMASM_NO_HW_CRYPTO */
#if defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || defined(WOLFSSL_ARM32_AES_DISPATCH)
        {
            AES_set_encrypt_key(userKey, keylen * 8, (byte*)aes->key);

        #ifdef HAVE_AES_DECRYPT
            if (dir == AES_DECRYPTION) {
                AES_invert_key((byte*)aes->key, aes->rounds);
            }
        #else
            (void)dir;
        #endif
        }
#endif
        return wc_AesSetIV(aes, iv);
    }

    int wc_AesSetKey(Aes* aes, const byte* userKey, word32 keylen,
            const byte* iv, int dir)
    {
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SETKEY)
        int cbRet;
#endif
        if (aes == NULL) {
            return BAD_FUNC_ARG;
        }

        switch (keylen) {
    #if defined(AES_MAX_KEY_SIZE) && AES_MAX_KEY_SIZE >= 128 &&     \
        defined(WOLFSSL_AES_128)
        case 16:
    #endif
    #if defined(AES_MAX_KEY_SIZE) && AES_MAX_KEY_SIZE >= 192 &&     \
        defined(WOLFSSL_AES_192)
        case 24:
    #endif
    #if defined(AES_MAX_KEY_SIZE) && AES_MAX_KEY_SIZE >= 256 &&     \
        defined(WOLFSSL_AES_256)
        case 32:
    #endif
            break;
        default:
            return BAD_FUNC_ARG;
        }

    #ifdef WOLF_CRYPTO_CB
        #ifndef WOLF_CRYPTO_CB_FIND
        if (aes->devId != INVALID_DEVID)
        #endif
        {
        #ifdef WOLF_CRYPTO_CB_AES_SETKEY
            int ret;
        #endif

        #if defined(WOLF_CRYPTO_CB_AES_SETKEY) || defined(WOLF_CRYPTO_CB_SETKEY)
            aes->keyInstalled = 0;
            aes->rounds = 0;
            aes->keylen = 0;
            WC_AES_GCM_UNKEY(aes);
            WC_AES_GCM_WIPE_H(aes);
            ForceZero(aes->key, sizeof(aes->key));
            ForceZero(aes->devKey, sizeof(aes->devKey));
            ForceZero(aes->tmp, sizeof(aes->tmp));
            WC_AES_RESET_LEFT(aes);
        #endif
        #ifdef WOLF_CRYPTO_CB_AES_SETKEY
            ret = wc_CryptoCb_AesSetKey(aes, userKey, keylen);
            if (ret == 0) {
                /* Callback succeeded - SE owns the key */
                aes->keylen = (int)keylen;
                aes->keyInstalled = (aes->rounds != 0) ? 1 : 0;
                if (iv != NULL)
                    XMEMCPY(aes->reg, iv, WC_AES_BLOCK_SIZE);
                else
                    XMEMSET(aes->reg, 0, WC_AES_BLOCK_SIZE);
                return 0;
            }
            else if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
                aes->devCtx = NULL;
                return ret;
            }
            /* CRYPTOCB_UNAVAILABLE: continue to software setup */
        #endif
        #ifdef WOLF_CRYPTO_CB_SETKEY
            cbRet = wc_CryptoCb_SetKey(aes->devId,
                WC_SETKEY_AES, aes, (void*)userKey, keylen,
                (void*)iv,
                (iv != NULL) ? WC_AES_BLOCK_SIZE : 0, dir);
            if (cbRet != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
                if (cbRet == 0) {
                    /* Callback succeeded - the device owns the key. */
                    aes->keylen = (int)keylen;
                    aes->keyInstalled = (aes->rounds != 0) ? 1 : 0;
                    if (iv != NULL)
                        XMEMCPY(aes->reg, iv, WC_AES_BLOCK_SIZE);
                    else
                        XMEMSET(aes->reg, 0, WC_AES_BLOCK_SIZE);
                }
                return cbRet;
            }
            /* CRYPTOCB_UNAVAILABLE: fall through to software setup */
        #endif /* WOLF_CRYPTO_CB_SETKEY */
        }
    #endif

        /* A device may take a NULL key, software needs one. */
        if (userKey == NULL) {
            return BAD_FUNC_ARG;
        }

    #ifdef WOLF_CRYPTO_CB
        #ifndef WOLF_CRYPTO_CB_FIND
        if (aes->devId != INVALID_DEVID)
        #endif
        {
            /* Standard CryptoCB path - copy key to devKey for encrypt/decrypt offload */
            if (keylen > sizeof(aes->devKey)) {
                return BAD_FUNC_ARG;
            }
            XMEMCPY(aes->devKey, userKey, keylen);
        }
    #endif

        return AesSetKey(aes, userKey, keylen, iv, dir);
    }

    #if defined(WOLFSSL_AES_DIRECT) || defined(WOLFSSL_AES_COUNTER)
        /* AES-CTR and AES-DIRECT need to use this for key setup */
    int wc_AesSetKeyDirect(Aes* aes, const byte* userKey, word32 keylen,
                           const byte* iv, int dir)
    {
        return wc_AesSetKey(aes, userKey, keylen, iv, dir);
    }
    #endif /* WOLFSSL_AES_DIRECT || WOLFSSL_AES_COUNTER */
#elif (defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
    static int AesSetKey(Aes* aes, const byte* userKey, word32 keylen,
            const byte* iv, int dir)
    {
    #if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB) || \
        defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_XTS) || \
        defined(WOLFSSL_AES_CTS)
        aes->left = 0;
    #endif

        aes->keylen = (int)keylen;
        aes->rounds = (keylen/4) + 6;
        aes->keyInstalled = 1;

        /* Determine base vs vector-crypto before the (dispatched) key setup so
         * the schedule matches the mode functions that later consume it. */
        Aes_SetCrypto();
        AES_set_encrypt_key(userKey, keylen * 8, (byte*)aes->key);

    #ifdef HAVE_AES_DECRYPT
        if (dir == AES_DECRYPTION) {
            AES_invert_key((byte*)aes->key, aes->rounds);
        }
    #else
        (void)dir;
    #endif
        return wc_AesSetIV(aes, iv);
    }

    int wc_AesSetKey(Aes* aes, const byte* userKey, word32 keylen,
            const byte* iv, int dir)
    {
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SETKEY)
        int cbRet;
#endif
        if (aes == NULL) {
            return BAD_FUNC_ARG;
        }

        switch (keylen) {
    #if defined(AES_MAX_KEY_SIZE) && AES_MAX_KEY_SIZE >= 128 &&     \
        defined(WOLFSSL_AES_128)
        case 16:
    #endif
    #if defined(AES_MAX_KEY_SIZE) && AES_MAX_KEY_SIZE >= 192 &&     \
        defined(WOLFSSL_AES_192)
        case 24:
    #endif
    #if defined(AES_MAX_KEY_SIZE) && AES_MAX_KEY_SIZE >= 256 &&     \
        defined(WOLFSSL_AES_256)
        case 32:
    #endif
            break;
        default:
            return BAD_FUNC_ARG;
        }

    #ifdef WOLF_CRYPTO_CB
        #ifndef WOLF_CRYPTO_CB_FIND
        if (aes->devId != INVALID_DEVID)
        #endif
        {
        #ifdef WOLF_CRYPTO_CB_AES_SETKEY
            int ret;
        #endif

        #if defined(WOLF_CRYPTO_CB_AES_SETKEY) || defined(WOLF_CRYPTO_CB_SETKEY)
            aes->keyInstalled = 0;
            aes->rounds = 0;
            aes->keylen = 0;
            WC_AES_GCM_UNKEY(aes);
            WC_AES_GCM_WIPE_H(aes);
            ForceZero(aes->key, sizeof(aes->key));
            ForceZero(aes->devKey, sizeof(aes->devKey));
            ForceZero(aes->tmp, sizeof(aes->tmp));
            WC_AES_RESET_LEFT(aes);
        #endif
        #ifdef WOLF_CRYPTO_CB_AES_SETKEY
            ret = wc_CryptoCb_AesSetKey(aes, userKey, keylen);
            if (ret == 0) {
                /* Callback succeeded - SE owns the key */
                aes->keylen = (int)keylen;
                aes->keyInstalled = (aes->rounds != 0) ? 1 : 0;
                if (iv != NULL)
                    XMEMCPY(aes->reg, iv, WC_AES_BLOCK_SIZE);
                else
                    XMEMSET(aes->reg, 0, WC_AES_BLOCK_SIZE);
                return 0;
            }
            else if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
                aes->devCtx = NULL;
                return ret;
            }
            /* CRYPTOCB_UNAVAILABLE: continue to software setup */
        #endif
        #ifdef WOLF_CRYPTO_CB_SETKEY
            cbRet = wc_CryptoCb_SetKey(aes->devId,
                WC_SETKEY_AES, aes, (void*)userKey, keylen,
                (void*)iv,
                (iv != NULL) ? WC_AES_BLOCK_SIZE : 0, dir);
            if (cbRet != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
                if (cbRet == 0) {
                    /* Callback succeeded - the device owns the key. */
                    aes->keylen = (int)keylen;
                    aes->keyInstalled = (aes->rounds != 0) ? 1 : 0;
                    if (iv != NULL)
                        XMEMCPY(aes->reg, iv, WC_AES_BLOCK_SIZE);
                    else
                        XMEMSET(aes->reg, 0, WC_AES_BLOCK_SIZE);
                }
                return cbRet;
            }
            /* CRYPTOCB_UNAVAILABLE: fall through to software setup */
        #endif /* WOLF_CRYPTO_CB_SETKEY */
        }
    #endif

        /* A device may take a NULL key, software needs one. */
        if (userKey == NULL) {
            return BAD_FUNC_ARG;
        }

    #ifdef WOLF_CRYPTO_CB
        #ifndef WOLF_CRYPTO_CB_FIND
        if (aes->devId != INVALID_DEVID)
        #endif
        {
            /* Standard CryptoCB path - copy key to devKey for encrypt/decrypt offload */
            if (keylen > sizeof(aes->devKey)) {
                return BAD_FUNC_ARG;
            }
            XMEMCPY(aes->devKey, userKey, keylen);
        }
    #endif

        return AesSetKey(aes, userKey, keylen, iv, dir);
    }

    #if defined(WOLFSSL_AES_DIRECT) || defined(WOLFSSL_AES_COUNTER)
        /* AES-CTR and AES-DIRECT need to use this for key setup */
    int wc_AesSetKeyDirect(Aes* aes, const byte* userKey, word32 keylen,
                           const byte* iv, int dir)
    {
        return wc_AesSetKey(aes, userKey, keylen, iv, dir);
    }
    #endif /* WOLFSSL_AES_DIRECT || WOLFSSL_AES_COUNTER */
#elif defined(FREESCALE_MMCAU)
    int wc_AesSetKeyLocal(Aes* aes, const byte* userKey, word32 keylen,
        const byte* iv, int dir, int checkKeyLen)
    {
        int ret;
        byte* rk;
        byte* tmpKey = (byte*)userKey;
        int tmpKeyDynamic = 0;
        word32 alignOffset = 0;

        (void)dir;

        if (aes == NULL || userKey == NULL)
            return BAD_FUNC_ARG;

#ifdef WC_DEBUG_CIPHER_LIFECYCLE
        {
            int ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
            if (ret < 0)
                return ret;
        }
#endif

        if (checkKeyLen) {
            if (!((keylen == 16) || (keylen == 24) || (keylen == 32)))
                return BAD_FUNC_ARG;
        }

        rk = (byte*)aes->key;
        if (rk == NULL)
            return BAD_FUNC_ARG;

    #if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB) || \
        defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_XTS) || \
        defined(WOLFSSL_AES_CTS)
        aes->left = 0;
    #endif

        aes->rounds = keylen/4 + 6;

    #ifdef FREESCALE_MMCAU_CLASSIC
        if ((wc_ptr_t)userKey % WOLFSSL_MMCAU_ALIGNMENT) {
        #ifndef NO_WOLFSSL_ALLOC_ALIGN
            byte* tmp = (byte*)XMALLOC(keylen + WOLFSSL_MMCAU_ALIGNMENT,
                                       aes->heap, DYNAMIC_TYPE_TMP_BUFFER);
            if (tmp == NULL) {
                return MEMORY_E;
            }
            alignOffset = WOLFSSL_MMCAU_ALIGNMENT -
                          ((wc_ptr_t)tmp % WOLFSSL_MMCAU_ALIGNMENT);
            tmpKey = tmp + alignOffset;
            XMEMCPY(tmpKey, userKey, keylen);
            tmpKeyDynamic = 1;
        #else
            WOLFSSL_MSG("Bad cau_aes_set_key alignment");
            return BAD_ALIGN_E;
        #endif
        }
    #endif

        ret = wolfSSL_CryptHwMutexLock();
        if(ret == 0) {
        #ifdef FREESCALE_MMCAU_CLASSIC
            cau_aes_set_key(tmpKey, keylen*8, rk);
        #else
            MMCAU_AES_SetKey(tmpKey, keylen, rk);
        #endif
            wolfSSL_CryptHwMutexUnLock();

            aes->keyInstalled = 1;

            ret = wc_AesSetIV(aes, iv);
        }

        if (tmpKeyDynamic == 1) {
            XFREE(tmpKey - alignOffset, aes->heap, DYNAMIC_TYPE_TMP_BUFFER);
        }

        return ret;
    }

    int wc_AesSetKey(Aes* aes, const byte* userKey, word32 keylen,
        const byte* iv, int dir)
    {
        return wc_AesSetKeyLocal(aes, userKey, keylen, iv, dir, 1);
    }

    int wc_AesSetKeyDirect(Aes* aes, const byte* userKey, word32 keylen,
                        const byte* iv, int dir)
    {
        return wc_AesSetKey(aes, userKey, keylen, iv, dir);
    }

#elif defined(WOLFSSL_PSOC6_CRYPTO)

    int wc_AesSetKey(Aes* aes, const byte* userKey, word32 keylen,
        const byte* iv, int dir)
    {
        int ret;

        if (aes == NULL)
            return BAD_FUNC_ARG;

        ret = wc_Psoc6_Aes_SetKey(aes, userKey, keylen, iv, dir);
        if (ret == 0)
            aes->keyInstalled = 1;
        return ret;
    }

    #if defined(WOLFSSL_AES_DIRECT)
        int wc_AesSetKeyDirect(Aes* aes, const byte* userKey, word32 keylen,
                            const byte* iv, int dir)
        {
            return wc_AesSetKey(aes, userKey, keylen, iv, dir);
        }
    #endif /* WOLFSSL_AES_DIRECT */
#else
    #define NEED_SOFTWARE_AES_SETKEY
#endif

/* Either we fell though with no HW support at all,
 * or perhaps there's HW support for *some* keylengths
 * and we need both HW and SW. */
#ifdef NEED_SOFTWARE_AES_SETKEY

#ifdef NEED_AES_TABLES

#ifndef WC_AES_BITSLICED
#if !defined(WOLFSSL_ARMASM) || defined(WC_AES_TOUCH_LINES_C_CORE)
/* Set the AES key and expand.
 *
 * @param [in]  aes    AES object.
 * @param [in]  key    Block to encrypt.
 * @param [in]  keySz  Number of bytes in key.
 * @param [in]  dir    Direction of crypt: AES_ENCRYPTION or AES_DECRYPTION.
 */
static void AesSetKey_C(Aes* aes, const byte* key, word32 keySz, int dir)
{
#ifdef WC_C_DYNAMIC_FALLBACK
    word32* rk = aes->key_C_fallback;
#else
    word32* rk = aes->key;
#endif
    word32 temp;
    unsigned int i = 0;

#ifdef WOLFSSL_WIDE_BYTE
    /* A C byte is wider than an octet: assemble the big-endian key schedule
     * words octet-wise rather than aliasing the key byte buffer as word32. */
    WordsFromBytesBE32(rk, key, keySz / 4);
#else
    XMEMCPY(rk, key, keySz);
#endif
#if defined(LITTLE_ENDIAN_ORDER) && !defined(WOLFSSL_WIDE_BYTE) && \
    !defined(WOLFSSL_PIC32MZ_CRYPT) && \
    (!defined(WOLFSSL_ESP32_CRYPT) || defined(NO_WOLFSSL_ESP32_CRYPT_AES)) && \
    !defined(MAX3266X_AES)
    /* Always reverse words when using only SW */
    {
        ByteReverseWords(rk, rk, keySz);
    }
#else
    /* Sometimes reverse words when using supported HW */
    #if defined(WOLFSSL_ESPIDF)
        /* Some platforms may need SW fallback (e.g. AES192) */
        #if defined(NEED_AES_HW_FALLBACK)
        {
            ESP_LOGV(TAG, "wc_AesEncrypt fallback check");
            if (wc_esp32AesSupportedKeyLen(aes)) {
                /* don't reverse for HW supported key lengths */
            }
            else {
                ByteReverseWords(rk, rk, keySz);
            }
        }
        #else
            /* If we don't need SW fallback, don't need to reverse words. */
        #endif /* NEED_AES_HW_FALLBACK */
    #endif /* WOLFSSL_ESPIDF */
#endif /* LITTLE_ENDIAN_ORDER, etc */

    switch (keySz) {
#if defined(AES_MAX_KEY_SIZE) && AES_MAX_KEY_SIZE >= 128 && \
        defined(WOLFSSL_AES_128)
    case 16:
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        temp = (word32)-1;
        wc_MemZero_Add("wc_AesSetKeyLocal temp", &temp, sizeof(temp));
    #endif
        while (1)
        {
            temp  = rk[3];
            rk[4] = rk[0] ^
        #ifndef WOLFSSL_AES_SMALL_TABLES
                (GetTable(Te[2], GETBYTE(temp, 2)) & 0xff000000) ^
                (GetTable(Te[3], GETBYTE(temp, 1)) & 0x00ff0000) ^
                (GetTable(Te[0], GETBYTE(temp, 0)) & 0x0000ff00) ^
                (GetTable(Te[1], GETBYTE(temp, 3)) & 0x000000ff) ^
        #else
                ((word32)GetTable8(Tsbox, GETBYTE(temp, 2)) << 24) ^
                ((word32)GetTable8(Tsbox, GETBYTE(temp, 1)) << 16) ^
                ((word32)GetTable8(Tsbox, GETBYTE(temp, 0)) <<  8) ^
                ((word32)GetTable8(Tsbox, GETBYTE(temp, 3))) ^
        #endif
                rcon[i];
            rk[5] = rk[1] ^ rk[4];
            rk[6] = rk[2] ^ rk[5];
            rk[7] = rk[3] ^ rk[6];
            if (++i == 10)
                break;
            rk += 4;
        }
        break;
#endif /* 128 */

#if defined(AES_MAX_KEY_SIZE) && AES_MAX_KEY_SIZE >= 192 && \
        defined(WOLFSSL_AES_192)
    case 24:
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        temp = (word32)-1;
        wc_MemZero_Add("wc_AesSetKeyLocal temp", &temp, sizeof(temp));
    #endif
        /* for (;;) here triggers a bug in VC60 SP4 w/ Pro Pack */
        while (1)
        {
            temp = rk[ 5];
            rk[ 6] = rk[ 0] ^
        #ifndef WOLFSSL_AES_SMALL_TABLES
                (GetTable(Te[2], GETBYTE(temp, 2)) & 0xff000000) ^
                (GetTable(Te[3], GETBYTE(temp, 1)) & 0x00ff0000) ^
                (GetTable(Te[0], GETBYTE(temp, 0)) & 0x0000ff00) ^
                (GetTable(Te[1], GETBYTE(temp, 3)) & 0x000000ff) ^
        #else
                ((word32)GetTable8(Tsbox, GETBYTE(temp, 2)) << 24) ^
                ((word32)GetTable8(Tsbox, GETBYTE(temp, 1)) << 16) ^
                ((word32)GetTable8(Tsbox, GETBYTE(temp, 0)) <<  8) ^
                ((word32)GetTable8(Tsbox, GETBYTE(temp, 3))) ^
        #endif
                rcon[i];
            rk[ 7] = rk[ 1] ^ rk[ 6];
            rk[ 8] = rk[ 2] ^ rk[ 7];
            rk[ 9] = rk[ 3] ^ rk[ 8];
            if (++i == 8)
                break;
            rk[10] = rk[ 4] ^ rk[ 9];
            rk[11] = rk[ 5] ^ rk[10];
            rk += 6;
        }
        break;
#endif /* 192 */

#if defined(AES_MAX_KEY_SIZE) && AES_MAX_KEY_SIZE >= 256 && \
        defined(WOLFSSL_AES_256)
    case 32:
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        temp = (word32)-1;
        wc_MemZero_Add("wc_AesSetKeyLocal temp", &temp, sizeof(temp));
    #endif
        while (1)
        {
            temp = rk[ 7];
            rk[ 8] = rk[ 0] ^
        #ifndef WOLFSSL_AES_SMALL_TABLES
                (GetTable(Te[2], GETBYTE(temp, 2)) & 0xff000000) ^
                (GetTable(Te[3], GETBYTE(temp, 1)) & 0x00ff0000) ^
                (GetTable(Te[0], GETBYTE(temp, 0)) & 0x0000ff00) ^
                (GetTable(Te[1], GETBYTE(temp, 3)) & 0x000000ff) ^
        #else
                ((word32)GetTable8(Tsbox, GETBYTE(temp, 2)) << 24) ^
                ((word32)GetTable8(Tsbox, GETBYTE(temp, 1)) << 16) ^
                ((word32)GetTable8(Tsbox, GETBYTE(temp, 0)) <<  8) ^
                ((word32)GetTable8(Tsbox, GETBYTE(temp, 3))) ^
        #endif
                rcon[i];
            rk[ 9] = rk[ 1] ^ rk[ 8];
            rk[10] = rk[ 2] ^ rk[ 9];
            rk[11] = rk[ 3] ^ rk[10];
            if (++i == 7)
                break;
            temp = rk[11];
            rk[12] = rk[ 4] ^
        #ifndef WOLFSSL_AES_SMALL_TABLES
                (GetTable(Te[2], GETBYTE(temp, 3)) & 0xff000000) ^
                (GetTable(Te[3], GETBYTE(temp, 2)) & 0x00ff0000) ^
                (GetTable(Te[0], GETBYTE(temp, 1)) & 0x0000ff00) ^
                (GetTable(Te[1], GETBYTE(temp, 0)) & 0x000000ff);
        #else
                ((word32)GetTable8(Tsbox, GETBYTE(temp, 3)) << 24) ^
                ((word32)GetTable8(Tsbox, GETBYTE(temp, 2)) << 16) ^
                ((word32)GetTable8(Tsbox, GETBYTE(temp, 1)) <<  8) ^
                ((word32)GetTable8(Tsbox, GETBYTE(temp, 0)));
        #endif
            rk[13] = rk[ 5] ^ rk[12];
            rk[14] = rk[ 6] ^ rk[13];
            rk[15] = rk[ 7] ^ rk[14];

            rk += 8;
        }
        break;
#endif /* 256 */
    } /* switch */
    ForceZero(&temp, sizeof(temp));

#if defined(HAVE_AES_DECRYPT) && !defined(MAX3266X_AES)
    if (dir == AES_DECRYPTION) {
        unsigned int j;

#ifdef WC_C_DYNAMIC_FALLBACK
        rk = aes->key_C_fallback;
#else
        rk = aes->key;
#endif

        /* invert the order of the round keys: */
        for (i = 0, j = 4* aes->rounds; i < j; i += 4, j -= 4) {
            temp = rk[i    ]; rk[i    ] = rk[j    ]; rk[j    ] = temp;
            temp = rk[i + 1]; rk[i + 1] = rk[j + 1]; rk[j + 1] = temp;
            temp = rk[i + 2]; rk[i + 2] = rk[j + 2]; rk[j + 2] = temp;
            temp = rk[i + 3]; rk[i + 3] = rk[j + 3]; rk[j + 3] = temp;
        }
        ForceZero(&temp, sizeof(temp));
    #if !defined(WOLFSSL_AES_SMALL_TABLES)
        /* apply the inverse MixColumn transform to all round keys but the
           first and the last: */
        for (i = 1; i < aes->rounds; i++) {
            rk += 4;
            rk[0] =
                GetTable(Td[0], GetTable(Te[1], GETBYTE(rk[0], 3)) & 0xff) ^
                GetTable(Td[1], GetTable(Te[1], GETBYTE(rk[0], 2)) & 0xff) ^
                GetTable(Td[2], GetTable(Te[1], GETBYTE(rk[0], 1)) & 0xff) ^
                GetTable(Td[3], GetTable(Te[1], GETBYTE(rk[0], 0)) & 0xff);
            rk[1] =
                GetTable(Td[0], GetTable(Te[1], GETBYTE(rk[1], 3)) & 0xff) ^
                GetTable(Td[1], GetTable(Te[1], GETBYTE(rk[1], 2)) & 0xff) ^
                GetTable(Td[2], GetTable(Te[1], GETBYTE(rk[1], 1)) & 0xff) ^
                GetTable(Td[3], GetTable(Te[1], GETBYTE(rk[1], 0)) & 0xff);
            rk[2] =
                GetTable(Td[0], GetTable(Te[1], GETBYTE(rk[2], 3)) & 0xff) ^
                GetTable(Td[1], GetTable(Te[1], GETBYTE(rk[2], 2)) & 0xff) ^
                GetTable(Td[2], GetTable(Te[1], GETBYTE(rk[2], 1)) & 0xff) ^
                GetTable(Td[3], GetTable(Te[1], GETBYTE(rk[2], 0)) & 0xff);
            rk[3] =
                GetTable(Td[0], GetTable(Te[1], GETBYTE(rk[3], 3)) & 0xff) ^
                GetTable(Td[1], GetTable(Te[1], GETBYTE(rk[3], 2)) & 0xff) ^
                GetTable(Td[2], GetTable(Te[1], GETBYTE(rk[3], 1)) & 0xff) ^
                GetTable(Td[3], GetTable(Te[1], GETBYTE(rk[3], 0)) & 0xff);
        }
    #endif
    }
#else
    (void)dir;
#endif /* HAVE_AES_DECRYPT */

#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(&temp, sizeof(temp));
#else
    (void)temp;
#endif
}
#endif
#else /* WC_AES_BITSLICED */
/* Set the AES key and expand.
 *
 * @param [in]  aes    AES object.
 * @param [in]  key    Block to encrypt.
 * @param [in]  keySz  Number of bytes in key.
 * @param [in]  dir    Direction of crypt: AES_ENCRYPTION or AES_DECRYPTION.
 */
static void AesSetKey_C(Aes* aes, const byte* key, word32 keySz, int dir)
{
    /* No need to invert when decrypting. */
    (void)dir;

    bs_set_key(aes->bs_key, key, keySz, aes->rounds);
}
#endif /* WC_AES_BITSLICED */

#endif /* NEED_AES_TABLES */

    static WARN_UNUSED_RESULT int AesSetKeyLocal_body(
        Aes* aes, const byte* userKey, word32 keylen, const byte* iv, int dir,
        int checkKeyLen, int* devOwned);

    /* AES - SetKey (block schedule via generated asm on RISC-V)
     *
     * keyInstalled is derived from the return value here rather than set
     * inside the body. The body has failure returns after the point where the
     * key material is accepted (AES-NI SAVE_VECTOR_REGISTERS2/BAD_ALIGN_E, the
     * hardware key installs), and marking the context keyed on those paths
     * would let it pass WC_AES_KEY_IS_SET with an all-zero key schedule. */
    static WARN_UNUSED_RESULT int wc_AesSetKeyLocal(
        Aes* aes, const byte* userKey, word32 keylen, const byte* iv, int dir,
        int checkKeyLen)
    {
        int ret;
        int devOwned = 0;

        if (aes == NULL)
            return BAD_FUNC_ARG;

        aes->keyInstalled = 0;
        ret = AesSetKeyLocal_body(aes, userKey, keylen, iv, dir, checkKeyLen,
            &devOwned);
        if (ret == 0) {
            aes->keyInstalled = 1;
        }
        else {
            /* Erase the software key schedule after a failed setup. */
            ForceZero(aes->key, sizeof(aes->key));
        }
    #ifndef WOLF_CRYPTO_CB_ONLY_AES
        /* A claimed key runs in software only if the callback built a
         * schedule for it. */
        if (devOwned && (aes->rounds == 0)) {
            aes->keyInstalled = 0;
        }
    #endif

/* A new key drops the old one's tag length. Built out entirely unless a mode
 * that carries one is on, so plain AES pays nothing. */
#if (defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || \
     defined(WOLFSSL_CMAC)) && !defined(WOLFSSL_NO_AES_TAG_ASSOCIATION)
        if (ret == 0) {
            aes->tagLen = WC_NO_TAG_ASSOCIATION;
        }
#endif

        return ret;
    }

    static WARN_UNUSED_RESULT int AesSetKeyLocal_body(
        Aes* aes, const byte* userKey, word32 keylen, const byte* iv, int dir,
        int checkKeyLen, int* devOwned)
    {
        int ret;
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SETKEY)
        int cbRet;
#endif
    #ifdef WOLFSSL_IMX6_CAAM_BLOB
        byte   local[32];
        word32 localSz = 32;
    #endif

        (void)devOwned;
        if (aes == NULL)
            return BAD_FUNC_ARG;
#ifdef WC_DEBUG_CIPHER_LIFECYCLE
        ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
        if (ret < 0)
            return ret;
#endif

        switch (keylen) {
    #if defined(AES_MAX_KEY_SIZE) && AES_MAX_KEY_SIZE >= 128 &&     \
        defined(WOLFSSL_AES_128)
        case 16:
    #endif
    #if defined(AES_MAX_KEY_SIZE) && AES_MAX_KEY_SIZE >= 192 &&     \
        defined(WOLFSSL_AES_192)
        case 24:
    #endif
    #if defined(AES_MAX_KEY_SIZE) && AES_MAX_KEY_SIZE >= 256 &&     \
        defined(WOLFSSL_AES_256)
        case 32:
    #endif
            break;
        default:
            return BAD_FUNC_ARG;
        }

    #ifdef WOLF_CRYPTO_CB
        #ifndef WOLF_CRYPTO_CB_FIND
        if (aes->devId != INVALID_DEVID)
        #endif
        {
        #if defined(WOLF_CRYPTO_CB_AES_SETKEY) || defined(WOLF_CRYPTO_CB_SETKEY)
            /* Drop the old key's schedule before a device can claim the new
             * key. */
            aes->rounds = 0;
            aes->keylen = 0;
            WC_AES_GCM_UNKEY(aes);
            WC_AES_GCM_WIPE_H(aes);
            ForceZero(aes->key, sizeof(aes->key));
            ForceZero(aes->devKey, sizeof(aes->devKey));
            ForceZero(aes->tmp, sizeof(aes->tmp));
            WC_AES_RESET_LEFT(aes);
        #ifdef WC_C_DYNAMIC_FALLBACK
            ForceZero(aes->key_C_fallback, sizeof(aes->key_C_fallback));
        #endif
        #ifdef WC_AES_BITSLICED
            ForceZero(aes->bs_key, sizeof(aes->bs_key));
        #endif
        #endif
        #ifdef WOLF_CRYPTO_CB_AES_SETKEY
            ret = wc_CryptoCb_AesSetKey(aes, userKey, keylen);
            if (ret == 0) {
                /* Callback succeeded - SE owns the key */
                aes->keylen = (int)keylen;
                *devOwned = 1;
                if (iv != NULL)
                    XMEMCPY(aes->reg, iv, WC_AES_BLOCK_SIZE);
                else
                    XMEMSET(aes->reg, 0, WC_AES_BLOCK_SIZE);
                return 0;
            }
            else if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
                aes->devCtx = NULL;
                return ret;
            }
            /* CRYPTOCB_UNAVAILABLE: continue to software setup */
        #endif
        #ifdef WOLF_CRYPTO_CB_SETKEY
            cbRet = wc_CryptoCb_SetKey(aes->devId,
                WC_SETKEY_AES, aes, (void*)userKey, keylen,
                (void*)iv,
                (iv != NULL) ? WC_AES_BLOCK_SIZE : 0, dir);
            if (cbRet != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
                if (cbRet == 0) {
                    /* Callback succeeded - the device owns the key. */
                    aes->keylen = (int)keylen;
                    *devOwned = 1;
                    if (iv != NULL)
                        XMEMCPY(aes->reg, iv, WC_AES_BLOCK_SIZE);
                    else
                        XMEMSET(aes->reg, 0, WC_AES_BLOCK_SIZE);
                }
                return cbRet;
            }
            /* CRYPTOCB_UNAVAILABLE: fall through to software setup */
        #endif /* WOLF_CRYPTO_CB_SETKEY */
            /* A device may generate its own key from a NULL request above;
             * software has nothing to copy. */
            if (userKey == NULL) {
                return BAD_FUNC_ARG;
            }
            /* Standard CryptoCB path - copy key to devKey */
            if (keylen > sizeof(aes->devKey)) {
                return BAD_FUNC_ARG;
            }
            XMEMCPY(aes->devKey, userKey, keylen);
        }
    #endif
        if (userKey == NULL) {
            return BAD_FUNC_ARG;
        }

    #ifdef WOLFSSL_MAXQ10XX_CRYPTO
        if (wc_MAXQ10XX_AesSetKey(aes, userKey, keylen) != 0) {
            return WC_HW_E;
        }
    #endif

    #ifdef WOLFSSL_IMX6_CAAM_BLOB
        if (keylen == (16 + WC_CAAM_BLOB_SZ) ||
            keylen == (24 + WC_CAAM_BLOB_SZ) ||
            keylen == (32 + WC_CAAM_BLOB_SZ)) {
            if (wc_caamOpenBlob((byte*)userKey, keylen, local, &localSz) != 0) {
                return BAD_FUNC_ARG;
            }

            /* set local values */
            userKey = local;
            keylen = localSz;
        }
    #endif

    #ifdef WOLFSSL_SECO_CAAM
        /* if set to use hardware than import the key */
        if (aes->devId == WOLFSSL_SECO_DEVID) {
            int keyGroup = 1; /* group one was chosen arbitrarily */
            unsigned int keyIdOut;
            byte importiv[GCM_NONCE_MID_SZ];
            int importivSz = GCM_NONCE_MID_SZ;
            int keyType = 0;
            WC_RNG rng;

            if (wc_InitRng(&rng) != 0) {
                WOLFSSL_MSG("RNG init for IV failed");
                return WC_HW_E;
            }

            if (wc_RNG_GenerateBlock(&rng, importiv, importivSz) != 0) {
                WOLFSSL_MSG("Generate IV failed");
                wc_FreeRng(&rng);
                return WC_HW_E;
            }
            wc_FreeRng(&rng);

            if (iv)
                XMEMCPY(aes->reg, iv, WC_AES_BLOCK_SIZE);
            else
                XMEMSET(aes->reg, 0, WC_AES_BLOCK_SIZE);

            switch (keylen) {
                case AES_128_KEY_SIZE: keyType = CAAM_KEYTYPE_AES128; break;
                case AES_192_KEY_SIZE: keyType = CAAM_KEYTYPE_AES192; break;
                case AES_256_KEY_SIZE: keyType = CAAM_KEYTYPE_AES256; break;
            }

            keyIdOut = wc_SECO_WrapKey(0, (byte*)userKey, keylen, importiv,
                importivSz, keyType, CAAM_KEY_TRANSIENT, keyGroup);
            if (keyIdOut == 0) {
                return WC_HW_E;
            }
            aes->blackKey = keyIdOut;
            return 0;
        }
    #endif

    #if defined(WOLF_CRYPTO_CB) || (defined(WOLFSSL_DEVCRYPTO) && \
        (defined(WOLFSSL_DEVCRYPTO_AES) || defined(WOLFSSL_DEVCRYPTO_CBC))) || \
        (defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_AES)) || \
        defined(WOLFSSL_NXP_HASHCRYPT_AES)
        /* HashCrypt always loads the key from devKey, regardless of devId */
        #if defined(WOLF_CRYPTO_CB) && !defined(WOLF_CRYPTO_CB_FIND) && \
            !defined(WOLFSSL_NXP_HASHCRYPT_AES)
        if (aes->devId != INVALID_DEVID)
        #endif
        {
            if (keylen > sizeof(aes->devKey)) {
                return BAD_FUNC_ARG;
            }
            XMEMCPY(aes->devKey, userKey, keylen);
        }
    #endif

    #ifdef WOLF_CRYPTO_CB_ONLY_AES
        /* No software AES schedule under CB_ONLY: aes->key[] (round keys) are
         * unused because the static wc_AesEncrypt/wc_AesDecrypt are cryptocb-
         * ECB shims. aes->rounds is still populated because wc_AesGetKeySize()
         * reads it as the source of truth for the configured key size. */
        aes->keylen = (int)keylen;
        aes->rounds = (keylen / 4) + 6;
        #if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB) || \
            defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_XTS) || \
            defined(WOLFSSL_AES_CTS)
        aes->left = 0;
        #endif
        (void)dir;
        return wc_AesSetIV(aes, iv);
    #endif

    #if defined(AES_MAX_KEY_SIZE) && AES_MAX_KEY_SIZE < 256
        if (checkKeyLen) {
            /* Check key length only when AES_MAX_KEY_SIZE doesn't allow
             * all key sizes. Otherwise this condition is never true. */
            if (keylen > (AES_MAX_KEY_SIZE / 8)) {
                return BAD_FUNC_ARG;
            }
        }
    #else
        (void) checkKeyLen;
    #endif

    #if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB) || \
        defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_XTS) || \
        defined(WOLFSSL_AES_CTS)
        aes->left = 0;
    #endif

        aes->keylen = (int)keylen;
        aes->rounds = (keylen/4) + 6;
        ret = wc_AesSetIV(aes, iv);
        if (ret != 0)
            return ret;

#ifdef WC_C_DYNAMIC_FALLBACK
#ifdef NEED_AES_TABLES
        AesSetKey_C(aes, userKey, keylen, dir);
#endif /* NEED_AES_TABLES */
#endif /* WC_C_DYNAMIC_FALLBACK */

    #ifdef WOLFSSL_AESNI

       /* The dynamics for determining whether AES-NI will be used are tricky.
        *
        * First, we check for CPU support and cache the result -- if AES-NI is
        * missing, we always shortcut to the AesSetKey_C() path.
        *
        * Second, if the CPU supports AES-NI, we confirm on a per-call basis
        * that it's safe to use in the caller context, using
        * SAVE_VECTOR_REGISTERS2().  This is an always-true no-op in user-space
        * builds, but has substantive logic behind it in kernel module builds.
        *
        * The outcome when SAVE_VECTOR_REGISTERS2() fails depends on
        * WC_C_DYNAMIC_FALLBACK -- if that's defined, we return immediately with
        * success but with AES-NI disabled (the earlier AesSetKey_C() allows
        * future encrypt/decrypt calls to succeed), otherwise we fail.
        *
        * Upon successful return, aes->use_aesni will have a zero value if
        * AES-NI is disabled, and a nonzero value if it's enabled.
        *
        * An additional, optional semantic is available via
        * WC_FLAG_DONT_USE_VECTOR_OPS, and is used in some kernel module builds
        * to let the caller inhibit AES-NI.  When this macro is defined,
        * wc_AesInit() before wc_AesSetKey() is imperative, to avoid a read of
        * uninitialized data in aes->use_aesni.  That's why support for
        * WC_FLAG_DONT_USE_VECTOR_OPS must remain optional -- wc_AesInit() was
        * only added in release 3.11.0, so legacy applications inevitably call
        * wc_AesSetKey() on uninitialized Aes contexts.  This must continue to
        * function correctly with default build settings.
        */

        if (checkedAESNI == 0) {
            haveAESNI = Check_CPU_support_AES();
            checkedAESNI = 1;
        }
        if (haveAESNI
#if defined(WC_FLAG_DONT_USE_VECTOR_OPS) && !defined(WC_C_DYNAMIC_FALLBACK)
            && (aes->use_aesni != WC_FLAG_DONT_USE_VECTOR_OPS)
#endif
            )
        {
#if defined(WC_FLAG_DONT_USE_VECTOR_OPS)
            if (aes->use_aesni == WC_FLAG_DONT_USE_VECTOR_OPS) {
                aes->use_aesni = 0;
                return 0;
            }
#endif
            aes->use_aesni = 0;
            #ifdef WOLFSSL_KERNEL_MODE
            /* runtime alignment check */
            if ((wc_ptr_t)&aes->key & (wc_ptr_t)0xf) {
                ret = BAD_ALIGN_E;
            }
            else
            #endif /* WOLFSSL_KERNEL_MODE */
            {
                ret = SAVE_VECTOR_REGISTERS2();
            }
            if (ret == 0) {
                if (dir == AES_ENCRYPTION)
                    ret = AES_set_encrypt_key_AESNI(userKey, (int)keylen * 8, aes);
#ifdef HAVE_AES_DECRYPT
                else
                    ret = AES_set_decrypt_key_AESNI(userKey, (int)keylen * 8, aes);
#endif

                RESTORE_VECTOR_REGISTERS();

                if (ret == 0)
                    aes->use_aesni = 1;
                else {
#ifdef WC_C_DYNAMIC_FALLBACK
                    ret = 0;
#endif
                }
                return ret;
            } else {
#ifdef WC_C_DYNAMIC_FALLBACK
                return 0;
#else
                return ret;
#endif
            }
        }
        else {
            aes->use_aesni = 0;
#ifdef WC_C_DYNAMIC_FALLBACK
            /* If WC_C_DYNAMIC_FALLBACK, we already called AesSetKey_C()
             * above.
             */
            return 0;
#endif
        }
    #endif /* WOLFSSL_AESNI */

#ifndef WC_C_DYNAMIC_FALLBACK

#if defined(WOLFSSL_RISCV_ASM)
        /* Generated RISC-V assembly key schedule (all paths). aes->rounds /
         * aes->keylen were set above. */
        AES_set_key_RISCV64(userKey, (int)keylen, (byte*)aes->key, dir);
        return 0;
#elif defined(WOLFSSL_ARMASM) && !defined(WC_AES_TOUCH_LINES_C_CORE)
#if !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
    #ifndef __aarch64__
      #ifdef WOLFSSL_ARM32_AES_DISPATCH
        Check_CPU_support_HwCrypto(aes);
        if (aes->use_aes_hw_crypto) {
            int _svr_ret = AES_set_key_AARCH32(userKey, keylen,
                (byte*)aes->key, dir);
            if (_svr_ret != 0) {
    #ifdef WOLFSSL_IMX6_CAAM_BLOB
                /* local[] holds the raw key; wipe it on this early return. */
                ForceZero(local, sizeof(local));
    #endif
                return _svr_ret;
            }
        }
        else
      #else
        {
            int _svr_ret = AES_set_key_AARCH32(userKey, keylen,
                (byte*)aes->key, dir);
            if (_svr_ret != 0) {
    #ifdef WOLFSSL_IMX6_CAAM_BLOB
                /* local[] holds the raw key; wipe it on this early return. */
                ForceZero(local, sizeof(local));
    #endif
                return _svr_ret;
            }
        }
      #endif /* WOLFSSL_ARM32_AES_DISPATCH */
    #else
        Check_CPU_support_HwCrypto(aes);
        if (aes->use_aes_hw_crypto) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
            AES_set_key_AARCH64(userKey, keylen, (byte*)aes->key, dir);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif /* __aarch64__ */
#endif /* !WOLFSSL_ARMASM_NO_HW_CRYPTO */
    #if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON) && \
        defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP)
        {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
            AES_set_encrypt_key_NEON(userKey, keylen * 8, (byte*)aes->key);
        #ifdef HAVE_AES_DECRYPT
            if (dir == AES_DECRYPTION) {
                AES_invert_key_NEON((byte*)aes->key, aes->rounds);
            }
        #else
            (void)dir;
        #endif
            RESTORE_VECTOR_REGISTERS();
        }
    #elif defined(__aarch64__) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || \
          defined(WOLFSSL_ARM32_AES_DISPATCH)
        {
            AES_set_encrypt_key(userKey, keylen * 8, (byte*)aes->key);
        #ifdef HAVE_AES_DECRYPT
            if (dir == AES_DECRYPTION) {
                AES_invert_key((byte*)aes->key, aes->rounds);
            }
        #else
            (void)dir;
        #endif
        }
    #endif
    #ifdef WOLFSSL_IMX6_CAAM_BLOB
        ForceZero(local, sizeof(local));
    #endif
        return 0;
#else

    #ifdef WOLFSSL_KCAPI_AES
        XMEMCPY(aes->devKey, userKey, keylen);
        if (aes->init != 0) {
            kcapi_cipher_destroy(aes->handle);
            aes->handle = NULL;
            aes->init = 0;
        }
        (void)dir;
    #endif

        if (keylen > sizeof(aes->key)) {
            return BAD_FUNC_ARG;
        }
#if defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_AES)
        return wc_psa_aes_set_key(aes, userKey, keylen, (uint8_t*)iv,
                                  ((psa_algorithm_t)0), dir);
#endif

#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_CRYPT)
        /* wolfSSL HostCrypto in SE05x SDK can request to use SW crypto
         * instead of SE05x crypto by setting useSWCrypt */
        if (aes->useSWCrypt == 0) {
            ret = se050_aes_set_key(aes, userKey, keylen, iv, dir);
            if (ret == 0) {
                ret = wc_AesSetIV(aes, iv);
            }
            return ret;
        }
#endif
#if defined(WOLFSSL_MICROCHIP_TA100) && defined(WOLFSSL_MICROCHIP_AESGCM)
        if (keylen == TA_KEY_TYPE_AES128_SIZE) {
            ret = wc_Microchip_aes_set_key(aes, userKey, keylen, iv, dir);
            if (ret != 0) {
                return ret;
            }
            ret = wc_AesSetIV(aes, iv);
            if (ret != 0) {
                return ret;
            }
        }
#endif
        XMEMCPY(aes->key, userKey, keylen);

#ifndef WC_AES_BITSLICED
    #if defined(LITTLE_ENDIAN_ORDER) && !defined(WOLFSSL_PIC32MZ_CRYPT) && \
        (!defined(WOLFSSL_ESP32_CRYPT) || defined(NO_WOLFSSL_ESP32_CRYPT_AES)) \
        && !defined(MAX3266X_AES)

        /* software */
        ByteReverseWords(aes->key, aes->key, keylen);

    #elif defined(WOLFSSL_ESP32_CRYPT) && !defined(NO_WOLFSSL_ESP32_CRYPT_AES)
        if (wc_esp32AesSupportedKeyLen(aes)) {
            /* supported lengths don't get reversed */
            ESP_LOGV(TAG, "wc_AesSetKeyLocal (no ByteReverseWords)");
        }
        else {
            word32* rk = aes->key;

            /* For example, the ESP32-S3 does not support HW for len = 24,
             * so fall back to SW */
        #ifdef DEBUG_WOLFSSL
            ESP_LOGW(TAG, "wc_AesSetKeyLocal ByteReverseWords");
        #endif
            XMEMCPY(rk, userKey, keylen);
            /* When not ESP32 HW, we need to reverse endianness */
            ByteReverseWords(rk, rk, keylen);
        }
    #endif

    #ifdef WOLFSSL_IMXRT_DCP
        {
            /* Implemented in wolfcrypt/src/port/nxp/dcp_port.c */
            word32 temp = 0;
            if (keylen == 16)
                temp = DCPAesSetKey(aes, userKey, keylen, iv, dir);
            if (temp != 0)
                return WC_HW_E;
        }
    #endif
#endif /* !WC_AES_BITSLICED */

#ifdef NEED_AES_TABLES
        AesSetKey_C(aes, userKey, keylen, dir);
#endif /* NEED_AES_TABLES */

#if defined(WOLFSSL_SCE) && !defined(WOLFSSL_SCE_NO_AES)
        XMEMCPY((byte*)aes->key, userKey, keylen);
        if (WOLFSSL_SCE_GSCE_HANDLE.p_cfg->endian_flag == CRYPTO_WORD_ENDIAN_BIG) {
            ByteReverseWords(aes->key, aes->key, 32);
        }
#endif

    #if defined(WOLFSSL_DEVCRYPTO) && \
        (defined(WOLFSSL_DEVCRYPTO_AES) || defined(WOLFSSL_DEVCRYPTO_CBC))
        /* Release any session already held. The session was created with the
         * previous key, so re-keying must tear it down rather than just mark
         * the context uninitialized, which would orphan the descriptor and
         * leave the stale key in use. */
        wc_DevCryptoFree(&aes->ctx);
        aes->ctx.inited = 0;
        aes->ctx.cfd = -1; /* not set when no session was open */
    #endif
    #ifdef WOLFSSL_IMX6_CAAM_BLOB
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("wc_AesSetKeyLocal local", local, sizeof(local));
    #endif
        ForceZero(local, sizeof(local));
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(local, sizeof(local));
    #endif
    #endif
        return ret;
#endif

#endif /* !WC_C_DYNAMIC_FALLBACK */

    } /* wc_AesSetKeyLocal */

    int wc_AesSetKey(Aes* aes, const byte* userKey, word32 keylen,
            const byte* iv, int dir)
    {
        if (aes == NULL) {
            return BAD_FUNC_ARG;
        }
        if (keylen > sizeof(aes->key)) {
            return BAD_FUNC_ARG;
        }

    #ifdef WOLFSSL_SILABS_SE_TYPES
        /* A plaintext key supersedes any resident key bound by
         * wc_SilabsSe_AesUse*Key(); without clearing the binding the SE would
         * keep using the key it still holds. */
        aes->ctx.keySet = 0;
    #endif

    /* sometimes hardware may not support all keylengths (e.g. ESP32-S3) */
    #if defined(WOLFSSL_ESPIDF) && defined(NEED_AES_HW_FALLBACK)
        ESP_LOGV(TAG, "wc_AesSetKey fallback check %d", keylen);
        if (wc_esp32AesSupportedKeyLenValue(keylen)) {
            ESP_LOGV(TAG, "wc_AesSetKey calling wc_AesSetKey_for_ESP32");
            return wc_AesSetKey_for_ESP32(aes, userKey, keylen, iv, dir);
        }
        else {
        #if  defined(WOLFSSL_HW_METRICS)
            /* It is interesting to know how many times we could not complete
             * AES in hardware due to unsupported lengths. */
            wc_esp32AesUnupportedLengthCountAdd();
        #endif
        #ifdef DEBUG_WOLFSSL
            ESP_LOGW(TAG, "wc_AesSetKey HW Fallback, unsupported keylen = %d",
                           keylen);
        #endif
        }
    #endif /* WOLFSSL_ESPIDF && NEED_AES_HW_FALLBACK */

        return wc_AesSetKeyLocal(aes, userKey, keylen, iv, dir, 1);

    } /* wc_AesSetKey() */

    #if defined(WOLFSSL_AES_DIRECT) || defined(WOLFSSL_AES_COUNTER)
        /* AES-CTR and AES-DIRECT need to use this for key setup */
        /* Accepts the same key sizes as wc_AesSetKey */
    int wc_AesSetKeyDirect(Aes* aes, const byte* userKey, word32 keylen,
                           const byte* iv, int dir)
    {
        if (aes == NULL) {
            return BAD_FUNC_ARG;
        }
        if (keylen > sizeof(aes->key)) {
            return BAD_FUNC_ARG;
        }

        return wc_AesSetKeyLocal(aes, userKey, keylen, iv, dir, 0);
    }
    #endif /* WOLFSSL_AES_DIRECT || WOLFSSL_AES_COUNTER */
#endif /* wc_AesSetKey block */


/* wc_AesSetIV is shared between software and hardware */
int wc_AesSetIV(Aes* aes, const byte* iv)
{
    if (aes == NULL)
        return BAD_FUNC_ARG;

#ifdef WC_DEBUG_CIPHER_LIFECYCLE
    {
        int ret = wc_debug_CipherLifecycleCheck(aes->CipherLifecycleTag, 0);
        if (ret < 0)
            return ret;
    }
#endif

    if (iv)
        XMEMCPY(aes->reg, iv, WC_AES_BLOCK_SIZE);
    else
        XMEMSET(aes->reg,  0, WC_AES_BLOCK_SIZE);

#if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB) || \
    defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_XTS) || \
    defined(WOLFSSL_AES_CTS)
    /* Clear any unused bytes from last cipher op. */
    aes->left = 0;
#endif

#ifdef WOLFSSL_KCAPI_AES
    /* The kernel keeps the chaining state and takes the IV at stream setup
     * time only, so tear the stream down for the new IV to take effect. It is
     * set up again, from aes->reg, on the next cipher operation. */
    if (aes->init != 0) {
        kcapi_cipher_destroy(aes->handle);
        aes->handle = NULL;
        aes->init = 0;
    }
#endif

#if defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_AES)
    {
        /* PSA takes the IV at operation setup time only, so an operation
         * already in progress must be aborted for the new IV to take effect. */
        int ret = wc_psa_aes_reset_ctx(aes);
        if (ret != 0)
            return ret;
    }
#endif

    return 0;
}

#ifdef WOLFSSL_AESNI

#ifdef WC_C_DYNAMIC_FALLBACK

#define VECTOR_REGISTERS_PUSH {                                      \
        int orig_use_aesni = aes->use_aesni;                         \
        if (aes->use_aesni && (SAVE_VECTOR_REGISTERS2() != 0)) {     \
            aes->use_aesni = 0;                                      \
        }                                                            \
        WC_DO_NOTHING

#define VECTOR_REGISTERS_PUSH2(fail_clause) {                        \
        int orig_use_aesni = aes->use_aesni;                         \
        if (aes->use_aesni && (SAVE_VECTOR_REGISTERS2() != 0)) {     \
            aes->use_aesni = 0;                                      \
        }                                                            \
        WC_DO_NOTHING


#define VECTOR_REGISTERS_POP                                         \
        if (aes->use_aesni)                                          \
            RESTORE_VECTOR_REGISTERS();                              \
        else                                                         \
            aes->use_aesni = orig_use_aesni;                         \
    }                                                                \
    WC_DO_NOTHING

#elif defined(SAVE_VECTOR_REGISTERS2_DOES_NOTHING)

#define VECTOR_REGISTERS_PUSH { \
        WC_DO_NOTHING

#define VECTOR_REGISTERS_PUSH2(fail_clause) { \
        WC_DO_NOTHING

#define VECTOR_REGISTERS_POP                                         \
    }                                                                \
    WC_DO_NOTHING

#else

#define VECTOR_REGISTERS_PUSH {                                          \
        if (aes->use_aesni && ((ret = SAVE_VECTOR_REGISTERS2()) != 0)) { \
            return ret;                                                  \
        }                                                                \
        WC_DO_NOTHING

#define VECTOR_REGISTERS_PUSH2(fail_clause) {                            \
        if (aes->use_aesni && ((ret = SAVE_VECTOR_REGISTERS2()) != 0)) { \
            { fail_clause }                                              \
            return ret;                                                  \
        }                                                                \
        WC_DO_NOTHING

#define VECTOR_REGISTERS_POP \
        if (aes->use_aesni) {                                            \
            RESTORE_VECTOR_REGISTERS();                                  \
        }                                                                \
    }                                                                    \
    WC_DO_NOTHING

#endif

#elif defined(__aarch64__) && defined(WOLFSSL_ARMASM) && \
      defined(SAVE_VECTOR_REGISTERS2_DOES_NOTHING)

#define VECTOR_REGISTERS_PUSH { \
        WC_DO_NOTHING

#define VECTOR_REGISTERS_PUSH2(fail_clause) { \
        WC_DO_NOTHING

#define VECTOR_REGISTERS_POP                                         \
    }                                                                \
    WC_DO_NOTHING

#elif defined(__aarch64__) && defined(WOLFSSL_ARMASM)

/* aarch64: one mode-level claim for CCM, CFB, OFB, CMAC and key wrap.  A
 * refusal ends the call. */
#define VECTOR_REGISTERS_PUSH {                                              \
        if ((ret = SAVE_VECTOR_REGISTERS2()) != 0) {                         \
            return ret;                                                      \
        }                                                                    \
        WC_DO_NOTHING

#define VECTOR_REGISTERS_PUSH2(fail_clause) {                                \
        if ((ret = SAVE_VECTOR_REGISTERS2()) != 0) {                         \
            { fail_clause }                                                  \
            return ret;                                                      \
        }                                                                    \
        WC_DO_NOTHING

#define VECTOR_REGISTERS_POP                                                 \
        RESTORE_VECTOR_REGISTERS();                                          \
    }                                                                        \
    WC_DO_NOTHING

#else /* !WOLFSSL_AESNI && !(__aarch64__ && WOLFSSL_ARMASM) */

#define VECTOR_REGISTERS_PUSH WC_DO_NOTHING
#define VECTOR_REGISTERS_PUSH2(fail_clause) WC_DO_NOTHING
#define VECTOR_REGISTERS_POP WC_DO_NOTHING

#endif /* !WOLFSSL_AESNI */


/* AES-DIRECT */
#if defined(WOLFSSL_AES_DIRECT)
    #if defined(HAVE_COLDFIRE_SEC)
        #error "Coldfire SEC doesn't yet support AES direct"

    #elif defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_AES) && \
        !defined(WOLFSSL_QNX_CAAM)
        /* implemented in wolfcrypt/src/port/caam/caam_aes.c */

    #elif defined(WOLFSSL_AFALG)
        /* implemented in wolfcrypt/src/port/af_alg/afalg_aes.c */

    #elif defined(WOLFSSL_DEVCRYPTO_AES)
        /* implemented in wolfcrypt/src/port/devcrypt/devcrypto_aes.c */

    #else

        /* Allow direct access to one block encrypt */
        /* Note, the in and out args are swapped compared to wc_AesEncrypt(). */
        int wc_AesEncryptDirect(Aes* aes, byte* out, const byte* in)
        {
            int ret;

            if (aes == NULL || out == NULL || in == NULL)
                return BAD_FUNC_ARG;
        #ifdef WC_AES_DIRECT_CRYPTO_CB
            /* Let a device run it first, as a one-block ECB request. */
            #ifndef WOLF_CRYPTO_CB_FIND
            if (aes->devId != INVALID_DEVID)
            #endif
            {
                ret = wc_CryptoCb_AesEcbEncrypt(aes, out, in,
                                                WC_AES_BLOCK_SIZE);
                if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                    return ret;
                /* fall-through when unavailable */
            }
        #endif
            if (!WC_AES_KEY_IS_SET(aes)) {
                WOLFSSL_MSG("AES key not set");
                return MISSING_KEY;
            }
            VECTOR_REGISTERS_PUSH;
            ret = wc_AesEncrypt(aes, in, out);
            VECTOR_REGISTERS_POP;
            return ret;
        }

        /* vector reg save/restore is explicit in all below calls to
         * wc_Aes{En,De}cryptDirect(), so bypass the public version with a
         * macro.
         */
        #define wc_AesEncryptDirect(aes, out, in) wc_AesEncrypt(aes, in, out)

        #ifdef HAVE_AES_DECRYPT
        /* Allow direct access to one block decrypt */
        /* Note, the in and out args are swapped compared to wc_AesDecrypt(). */
        int wc_AesDecryptDirect(Aes* aes, byte* out, const byte* in)
        {
            int ret;

            if (aes == NULL || out == NULL || in == NULL)
                return BAD_FUNC_ARG;
        #ifdef WC_AES_DIRECT_CRYPTO_CB
            /* Let a device run it first, as a one-block ECB request. */
            #ifndef WOLF_CRYPTO_CB_FIND
            if (aes->devId != INVALID_DEVID)
            #endif
            {
                ret = wc_CryptoCb_AesEcbDecrypt(aes, out, in,
                                                WC_AES_BLOCK_SIZE);
                if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                    return ret;
                /* fall-through when unavailable */
            }
        #endif
            if (!WC_AES_KEY_IS_SET(aes)) {
                WOLFSSL_MSG("AES key not set");
                return MISSING_KEY;
            }
            VECTOR_REGISTERS_PUSH;
            ret = wc_AesDecrypt(aes, in, out);
            VECTOR_REGISTERS_POP;
            return ret;
        }

        #define wc_AesDecryptDirect(aes, out, in) wc_AesDecrypt(aes, in, out)

        #endif /* HAVE_AES_DECRYPT */
    #endif /* AES direct block */
#endif /* WOLFSSL_AES_DIRECT */


/* AES-CBC */
#ifdef HAVE_AES_CBC
#if defined(STM32_CRYPTO)

#ifdef WOLFSSL_STM32_BARE
    int wc_AesCbcEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
    #ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
        if (sz % WC_AES_BLOCK_SIZE) {
            return BAD_LENGTH_E;
        }
    #endif
        if (sz == 0) {
            return 0;
        }
    #ifdef WOLF_CRYPTO_CB
        #ifndef WOLF_CRYPTO_CB_FIND
        if (aes->devId != INVALID_DEVID)
        #endif
        {
            int crypto_cb_ret = wc_CryptoCb_AesCbcEncrypt(aes, out, in, sz);
            if (crypto_cb_ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return crypto_cb_ret;
            /* fall-through when unavailable (normal-keyed Aes) */
        }
    #endif
        /* DHUK / any crypto-callback device is routed above. wc_Stm32_Aes_Cbc
         * processes whole blocks and ignores any sub-block remainder, matching
         * the SW / CUBEMX CBC backends; define WOLFSSL_AES_CBC_LENGTH_CHECKS
         * (above) to reject a non-block-multiple length with BAD_LENGTH_E. */
        return wc_Stm32_Aes_Cbc(aes, out, in, sz, 1);
    }
    #ifdef HAVE_AES_DECRYPT
    int wc_AesCbcDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
    #ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
        if (sz % WC_AES_BLOCK_SIZE) {
            return BAD_LENGTH_E;
        }
    #endif
        if (sz == 0) {
            return 0;
        }
    #ifdef WOLF_CRYPTO_CB
        #ifndef WOLF_CRYPTO_CB_FIND
        if (aes->devId != INVALID_DEVID)
        #endif
        {
            int crypto_cb_ret = wc_CryptoCb_AesCbcDecrypt(aes, out, in, sz);
            if (crypto_cb_ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return crypto_cb_ret;
            /* fall-through when unavailable (normal-keyed Aes) */
        }
    #endif
        /* DHUK / any crypto-callback device is routed above. */
        return wc_Stm32_Aes_Cbc(aes, out, in, sz, 0);
    }
    #endif /* HAVE_AES_DECRYPT */
#elif defined(WOLFSSL_STM32_CUBEMX)
    int wc_AesCbcEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
        int ret = 0;
        CRYP_HandleTypeDef hcryp;
        word32 blocks;
    #if defined(STM32_HAL_V2)
        word32 iv[WC_AES_BLOCK_SIZE / sizeof(word32)];
    #endif

        if (aes == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }
#ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
        if (sz % WC_AES_BLOCK_SIZE) {
            return BAD_LENGTH_E;
        }
#endif
        /* As in software, only whole blocks are encrypted and a trailing
         * partial block is ignored. */
        blocks = sz / WC_AES_BLOCK_SIZE;
        if (blocks == 0)
            return 0;

    #ifdef WOLF_CRYPTO_CB
        #ifndef WOLF_CRYPTO_CB_FIND
        if (aes->devId != INVALID_DEVID)
        #endif
        {
            int crypto_cb_ret = wc_CryptoCb_AesCbcEncrypt(aes, out, in, sz);
            if (crypto_cb_ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return crypto_cb_ret;
            /* fall-through when unavailable (normal-keyed Aes) */
        }
    #endif

        ret = wc_Stm32_Aes_Init(aes, &hcryp, 0);
        if (ret != 0)
            return ret;

        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0) {
            return ret;
        }
        wc_Stm32_Aes_ClockOn();

    #if defined(STM32_HAL_V2)
        hcryp.Init.Algorithm  = CRYP_AES_CBC;
        /* byte reverse into a copy, so aes->reg keeps the IV on failure */
        ByteReverseWords(iv, aes->reg, WC_AES_BLOCK_SIZE);
        hcryp.Init.pInitVect = (STM_CRYPT_TYPE*)iv;
    #else
        #if defined(STM32_CRYPTO_AES_ONLY)
        hcryp.Init.OperatingMode = CRYP_ALGOMODE_ENCRYPT;
        hcryp.Init.ChainingMode  = CRYP_CHAINMODE_AES_CBC;
        hcryp.Init.KeyWriteFlag  = CRYP_KEY_WRITE_ENABLE;
        #endif
        hcryp.Init.pInitVect = (STM_CRYPT_TYPE*)aes->reg;
    #endif
        ret = HAL_CRYP_Init(&hcryp);

        if (ret == HAL_OK) {
            word32 rem = blocks * WC_AES_BLOCK_SIZE;
            word32 off = 0;
            while (rem > 0 && ret == HAL_OK) {
                word32 chunk = (rem > STM32_HAL_CRYP_MAX_AES_SZ) ?
                    STM32_HAL_CRYP_MAX_AES_SZ : rem;
            #if defined(STM32_HAL_V2)
                ret = HAL_CRYP_Encrypt(&hcryp, (uint32_t*)(in + off),
                    (uint16_t)chunk, (uint32_t*)(out + off), STM32_HAL_TIMEOUT);
            #elif defined(STM32_CRYPTO_AES_ONLY)
                ret = HAL_CRYPEx_AES(&hcryp, (uint8_t*)(in + off),
                    (uint16_t)chunk, out + off, STM32_HAL_TIMEOUT);
            #else
                ret = HAL_CRYP_AESCBC_Encrypt(&hcryp, (uint8_t*)(in + off),
                    (uint16_t)chunk, out + off, STM32_HAL_TIMEOUT);
            #endif
                off += chunk;
                rem -= chunk;
                if (ret == HAL_OK && rem > 0) {
                #if defined(STM32_HAL_V2)
                    XMEMCPY(iv, out + off - WC_AES_BLOCK_SIZE,
                        WC_AES_BLOCK_SIZE);
                    ByteReverseWords(iv, iv, WC_AES_BLOCK_SIZE);
                #else
                    XMEMCPY(aes->reg, out + off - WC_AES_BLOCK_SIZE,
                        WC_AES_BLOCK_SIZE);
                #endif
                    HAL_CRYP_DeInit(&hcryp);
                    ret = HAL_CRYP_Init(&hcryp);
                }
            }
        }
        if (ret == HAL_OK) {
            /* store iv for next call: the last whole ciphertext block */
            XMEMCPY(aes->reg, out + (blocks - 1) * WC_AES_BLOCK_SIZE,
                WC_AES_BLOCK_SIZE);
        }
        else {
            ret = WC_TIMEOUT_E;
        }

        HAL_CRYP_DeInit(&hcryp);

        wc_Stm32_Aes_Cleanup();
        wolfSSL_CryptHwMutexUnLock();

        return ret;
    }
    #ifdef HAVE_AES_DECRYPT
    int wc_AesCbcDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
        int ret = 0;
        CRYP_HandleTypeDef hcryp;
        word32 blocks;
    #if defined(STM32_HAL_V2)
        word32 iv[WC_AES_BLOCK_SIZE / sizeof(word32)];
    #endif

        if (aes == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }
        if (sz == 0) {
            return 0;
        }
        /* As in software, a partial block is rejected */
        if (sz % WC_AES_BLOCK_SIZE) {
#ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
            return BAD_LENGTH_E;
#else
            return BAD_FUNC_ARG;
#endif
        }
        blocks = sz / WC_AES_BLOCK_SIZE;

    #ifdef WOLF_CRYPTO_CB
        #ifndef WOLF_CRYPTO_CB_FIND
        if (aes->devId != INVALID_DEVID)
        #endif
        {
            int crypto_cb_ret = wc_CryptoCb_AesCbcDecrypt(aes, out, in, sz);
            if (crypto_cb_ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return crypto_cb_ret;
            /* fall-through when unavailable (normal-keyed Aes) */
        }
    #endif

        ret = wc_Stm32_Aes_Init(aes, &hcryp, 0);
        if (ret != 0)
            return ret;

        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0) {
            return ret;
        }
        wc_Stm32_Aes_ClockOn();

        /* if input and output same will overwrite input iv */
        XMEMCPY(aes->tmp, in + sz - WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);

    #if defined(STM32_HAL_V2)
        hcryp.Init.Algorithm  = CRYP_AES_CBC;
        /* byte reverse into a copy, so aes->reg keeps the IV on failure */
        ByteReverseWords(iv, aes->reg, WC_AES_BLOCK_SIZE);
        hcryp.Init.pInitVect = (STM_CRYPT_TYPE*)iv;
    #else
        #if defined(STM32_CRYPTO_AES_ONLY)
        hcryp.Init.OperatingMode = CRYP_ALGOMODE_KEYDERIVATION_DECRYPT;
        hcryp.Init.ChainingMode  = CRYP_CHAINMODE_AES_CBC;
        hcryp.Init.KeyWriteFlag  = CRYP_KEY_WRITE_ENABLE;
        #endif
        hcryp.Init.pInitVect = (STM_CRYPT_TYPE*)aes->reg;
    #endif
        ret = HAL_CRYP_Init(&hcryp);

        if (ret == HAL_OK) {
            word32 rem = blocks * WC_AES_BLOCK_SIZE;
            word32 off = 0;
            word32 nextIv[WC_AES_BLOCK_SIZE / sizeof(word32)];
            XMEMSET(nextIv, 0, sizeof(nextIv));
            while (rem > 0 && ret == HAL_OK) {
                word32 chunk = (rem > STM32_HAL_CRYP_MAX_AES_SZ) ?
                    STM32_HAL_CRYP_MAX_AES_SZ : rem;
                if (rem > chunk) {
                    /* save last ciphertext block before in-place overwrite */
                    XMEMCPY(nextIv, in + off + chunk - WC_AES_BLOCK_SIZE,
                        WC_AES_BLOCK_SIZE);
                }
            #if defined(STM32_HAL_V2)
                ret = HAL_CRYP_Decrypt(&hcryp, (uint32_t*)(in + off),
                    (uint16_t)chunk, (uint32_t*)(out + off), STM32_HAL_TIMEOUT);
            #elif defined(STM32_CRYPTO_AES_ONLY)
                ret = HAL_CRYPEx_AES(&hcryp, (uint8_t*)(in + off),
                    (uint16_t)chunk, out + off, STM32_HAL_TIMEOUT);
            #else
                ret = HAL_CRYP_AESCBC_Decrypt(&hcryp, (uint8_t*)(in + off),
                    (uint16_t)chunk, out + off, STM32_HAL_TIMEOUT);
            #endif
                off += chunk;
                rem -= chunk;
                if (ret == HAL_OK && rem > 0) {
                #if defined(STM32_HAL_V2)
                    ByteReverseWords(iv, nextIv, WC_AES_BLOCK_SIZE);
                #else
                    XMEMCPY(aes->reg, nextIv, WC_AES_BLOCK_SIZE);
                #endif
                    HAL_CRYP_DeInit(&hcryp);
                    ret = HAL_CRYP_Init(&hcryp);
                }
            }
        }
        if (ret == HAL_OK) {
            /* store iv for next call */
            XMEMCPY(aes->reg, aes->tmp, WC_AES_BLOCK_SIZE);
        }
        else {
            ret = WC_TIMEOUT_E;
        }

        HAL_CRYP_DeInit(&hcryp);
        wc_Stm32_Aes_Cleanup();
        wolfSSL_CryptHwMutexUnLock();

        return ret;
    }
    #endif /* HAVE_AES_DECRYPT */

#else /* Standard Peripheral Library */
    int wc_AesCbcEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
        int ret;
        CRYP_InitTypeDef cryptInit;
        CRYP_KeyInitTypeDef keyInit;
        CRYP_IVInitTypeDef ivInit;
        word32 blocks;

        if (aes == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }
#ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
        if (sz % WC_AES_BLOCK_SIZE) {
            return BAD_LENGTH_E;
        }
#endif
        /* As in software, only whole blocks are encrypted and a trailing
         * partial block is ignored. */
        blocks = sz / WC_AES_BLOCK_SIZE;
        if (blocks == 0)
            return 0;

        ret = wc_Stm32_Aes_Init(aes, &cryptInit, &keyInit);
        if (ret != 0)
            return ret;

        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0) {
            return ret;
        }

        /* reset registers to their default values */
        CRYP_DeInit();

        /* set key */
        CRYP_KeyInit(&keyInit);

        /* set iv, leaving aes->reg untouched */
        CRYP_IVStructInit(&ivInit);
        ivInit.CRYP_IV0Left  = ByteReverseWord32(aes->reg[0]);
        ivInit.CRYP_IV0Right = ByteReverseWord32(aes->reg[1]);
        ivInit.CRYP_IV1Left  = ByteReverseWord32(aes->reg[2]);
        ivInit.CRYP_IV1Right = ByteReverseWord32(aes->reg[3]);
        CRYP_IVInit(&ivInit);

        /* set direction and mode */
        cryptInit.CRYP_AlgoDir  = CRYP_AlgoDir_Encrypt;
        cryptInit.CRYP_AlgoMode = CRYP_AlgoMode_AES_CBC;
        CRYP_Init(&cryptInit);

        /* enable crypto processor */
        CRYP_Cmd(ENABLE);

        while (blocks--) {
            /* flush IN/OUT FIFOs */
            CRYP_FIFOFlush();

            wc_Stm32_CrypAesBlock(in, out);

            in  += WC_AES_BLOCK_SIZE;
            out += WC_AES_BLOCK_SIZE;
        }

        /* store iv for next call: the last whole ciphertext block */
        XMEMCPY(aes->reg, out - WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);

        /* disable crypto processor */
        CRYP_Cmd(DISABLE);
        wc_Stm32_Aes_Cleanup();
        wolfSSL_CryptHwMutexUnLock();

        return ret;
    }

    #ifdef HAVE_AES_DECRYPT
    int wc_AesCbcDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
        int ret;
        CRYP_InitTypeDef cryptInit;
        CRYP_KeyInitTypeDef keyInit;
        CRYP_IVInitTypeDef ivInit;
        word32 blocks;

        if (aes == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }
        if (sz == 0) {
            return 0;
        }
        /* As in software, a partial block is rejected */
        if (sz % WC_AES_BLOCK_SIZE) {
#ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
            return BAD_LENGTH_E;
#else
            return BAD_FUNC_ARG;
#endif
        }
        blocks = sz / WC_AES_BLOCK_SIZE;

        ret = wc_Stm32_Aes_Init(aes, &cryptInit, &keyInit);
        if (ret != 0)
            return ret;

        ret = wolfSSL_CryptHwMutexLock();
        if (ret != 0) {
            return ret;
        }

        /* if input and output same will overwrite input iv */
        XMEMCPY(aes->tmp, in + sz - WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);

        /* reset registers to their default values */
        CRYP_DeInit();

        /* set direction and key */
        CRYP_KeyInit(&keyInit);
        cryptInit.CRYP_AlgoDir  = CRYP_AlgoDir_Decrypt;
        cryptInit.CRYP_AlgoMode = CRYP_AlgoMode_AES_Key;
        CRYP_Init(&cryptInit);

        /* enable crypto processor */
        CRYP_Cmd(ENABLE);

        /* wait until key has been prepared */
        while (CRYP_GetFlagStatus(CRYP_FLAG_BUSY) != RESET) {}

        /* set direction and mode */
        cryptInit.CRYP_AlgoDir  = CRYP_AlgoDir_Decrypt;
        cryptInit.CRYP_AlgoMode = CRYP_AlgoMode_AES_CBC;
        CRYP_Init(&cryptInit);

        /* set iv, leaving aes->reg untouched */
        CRYP_IVStructInit(&ivInit);
        ivInit.CRYP_IV0Left  = ByteReverseWord32(aes->reg[0]);
        ivInit.CRYP_IV0Right = ByteReverseWord32(aes->reg[1]);
        ivInit.CRYP_IV1Left  = ByteReverseWord32(aes->reg[2]);
        ivInit.CRYP_IV1Right = ByteReverseWord32(aes->reg[3]);
        CRYP_IVInit(&ivInit);

        /* enable crypto processor */
        CRYP_Cmd(ENABLE);

        while (blocks--) {
            /* flush IN/OUT FIFOs */
            CRYP_FIFOFlush();

            wc_Stm32_CrypAesBlock(in, out);

            in  += WC_AES_BLOCK_SIZE;
            out += WC_AES_BLOCK_SIZE;
        }

        /* store iv for next call */
        XMEMCPY(aes->reg, aes->tmp, WC_AES_BLOCK_SIZE);

        /* disable crypto processor */
        CRYP_Cmd(DISABLE);
        wc_Stm32_Aes_Cleanup();
        wolfSSL_CryptHwMutexUnLock();

        return ret;
    }
    #endif /* HAVE_AES_DECRYPT */
#endif /* WOLFSSL_STM32_CUBEMX */

#elif defined(HAVE_COLDFIRE_SEC)
    static WARN_UNUSED_RESULT int wc_AesCbcCrypt(
        Aes* aes, byte* po, const byte* pi, word32 sz, word32 descHeader)
    {
        #ifdef DEBUG_WOLFSSL
            int i; int stat1, stat2; int ret;
        #endif

        int size;
        volatile int v;

        if ((aes == NULL) || (pi == NULL) || (po == NULL))
            return BAD_FUNC_ARG;    /*wrong pointer*/

#ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
        if (sz % WC_AES_BLOCK_SIZE) {
            return BAD_LENGTH_E;
        }
#else
        /* As in software, a partial block is rejected on decrypt and ignored
         * on encrypt. */
        if ((descHeader == SEC_DESC_AES_CBC_DECRYPT) &&
                (sz % WC_AES_BLOCK_SIZE)) {
            return BAD_FUNC_ARG;
        }
        sz -= sz % WC_AES_BLOCK_SIZE;
#endif
        if (sz == 0)
            return 0;

        if (wc_LockMutex(&Mutex_AesSEC) != 0)
            return BAD_MUTEX_E;

        /* Set descriptor for SEC */
        secDesc->length1 = 0x0;
        secDesc->pointer1 = NULL;

        secDesc->length2 = WC_AES_BLOCK_SIZE;
        secDesc->pointer2 = (byte *)secReg; /* Initial Vector */

        switch(aes->rounds) {
            case 10: secDesc->length3 = 16; break;
            case 12: secDesc->length3 = 24; break;
            case 14: secDesc->length3 = 32; break;
        }
        XMEMCPY(secKey, aes->key, secDesc->length3);

        secDesc->pointer3 = (byte *)secKey;
        secDesc->pointer4 = AESBuffIn;
        secDesc->pointer5 = AESBuffOut;
        secDesc->length6 = 0x0;
        secDesc->pointer6 = NULL;
        secDesc->length7 = 0x0;
        secDesc->pointer7 = NULL;
        secDesc->nextDescriptorPtr = NULL;

        while (sz) {
            secDesc->header = descHeader;
            XMEMCPY(secReg, aes->reg, WC_AES_BLOCK_SIZE);
            if (sz < AES_BUFFER_SIZE) {
                size = sz;
                sz = 0;
            } else {
                size = AES_BUFFER_SIZE;
                sz -= AES_BUFFER_SIZE;
            }

            secDesc->length4 = size;
            secDesc->length5 = size;

            XMEMCPY(AESBuffIn, pi, size);
            if(descHeader == SEC_DESC_AES_CBC_DECRYPT) {
                XMEMCPY((void*)aes->tmp, (void*)&(pi[size-WC_AES_BLOCK_SIZE]),
                        WC_AES_BLOCK_SIZE);
            }

            /* Point SEC to the location of the descriptor */
            MCF_SEC_FR0 = (uint32)secDesc;
            /* Initialize SEC and wait for encryption to complete */
            MCF_SEC_CCCR0 = 0x0000001a;
            /* poll SISR to determine when channel is complete */
            v=0;

            while ((secDesc->header>> 24) != 0xff) v++;

            #ifdef DEBUG_WOLFSSL
                ret = MCF_SEC_SISRH;
                stat1 = MCF_SEC_AESSR;
                stat2 = MCF_SEC_AESISR;
                if (ret & 0xe0000000) {
                    db_printf("Aes_Cbc(i=%d):ISRH=%08x, AESSR=%08x, "
                              "AESISR=%08x\n", i, ret, stat1, stat2);
                }
            #endif

            XMEMCPY(po, AESBuffOut, size);

            if (descHeader == SEC_DESC_AES_CBC_ENCRYPT) {
                XMEMCPY((void*)aes->reg, (void*)&(po[size-WC_AES_BLOCK_SIZE]),
                        WC_AES_BLOCK_SIZE);
            } else {
                XMEMCPY((void*)aes->reg, (void*)aes->tmp, WC_AES_BLOCK_SIZE);
            }

            pi += size;
            po += size;
        }

        ForceZero(secKey, secDesc->length3);
        wc_UnLockMutex(&Mutex_AesSEC);
        return 0;
    }

    int wc_AesCbcEncrypt(Aes* aes, byte* po, const byte* pi, word32 sz)
    {
        return (wc_AesCbcCrypt(aes, po, pi, sz, SEC_DESC_AES_CBC_ENCRYPT));
    }

    #ifdef HAVE_AES_DECRYPT
    int wc_AesCbcDecrypt(Aes* aes, byte* po, const byte* pi, word32 sz)
    {
        return (wc_AesCbcCrypt(aes, po, pi, sz, SEC_DESC_AES_CBC_DECRYPT));
    }
    #endif /* HAVE_AES_DECRYPT */

#elif defined(FREESCALE_LTC)
    int wc_AesCbcEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
        word32 keySize;
        status_t status;
        byte *iv, *enc_key;
        word32 blocks;

        if (aes == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }
#ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
        if (sz % WC_AES_BLOCK_SIZE) {
            return BAD_LENGTH_E;
        }
#endif
        /* As in software, only whole blocks are encrypted and a trailing
         * partial block is ignored. */
        blocks = sz / WC_AES_BLOCK_SIZE;
        if (blocks == 0)
            return 0;

        iv      = (byte*)aes->reg;
        enc_key = (byte*)aes->key;

        status = wc_AesGetKeySize(aes, &keySize);
        if (status != 0) {
            return status;
        }

        status = wolfSSL_CryptHwMutexLock();
        if (status != 0)
            return status;
        status = LTC_AES_EncryptCbc(LTC_BASE, in, out, blocks * WC_AES_BLOCK_SIZE,
            iv, enc_key, keySize);
        wolfSSL_CryptHwMutexUnLock();

        /* store iv for next call */
        if (status == kStatus_Success) {
            XMEMCPY(iv, out + (blocks - 1) * WC_AES_BLOCK_SIZE,
                WC_AES_BLOCK_SIZE);
        }

        return (status == kStatus_Success) ? 0 : -1;
    }

    #ifdef HAVE_AES_DECRYPT
    int wc_AesCbcDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
        word32 keySize;
        status_t status;
        byte* iv, *dec_key;
        byte temp_block[WC_AES_BLOCK_SIZE];

        if (aes == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }
        if (sz == 0) {
            return 0;
        }
        /* As in software, a partial block is rejected */
        if (sz % WC_AES_BLOCK_SIZE) {
#ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
            return BAD_LENGTH_E;
#else
            return BAD_FUNC_ARG;
#endif
        }

        iv      = (byte*)aes->reg;
        dec_key = (byte*)aes->key;

        status = wc_AesGetKeySize(aes, &keySize);
        if (status != 0) {
            return status;
        }

        /* get IV for next call */
        XMEMCPY(temp_block, in + sz - WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);

        status = wolfSSL_CryptHwMutexLock();
        if (status != 0)
            return status;
        status = LTC_AES_DecryptCbc(LTC_BASE, in, out, sz,
            iv, dec_key, keySize, kLTC_EncryptKey);
        wolfSSL_CryptHwMutexUnLock();

        /* store IV for next call */
        if (status == kStatus_Success) {
            XMEMCPY(iv, temp_block, WC_AES_BLOCK_SIZE);
        }

        return (status == kStatus_Success) ? 0 : -1;
    }
    #endif /* HAVE_AES_DECRYPT */

#elif defined(FREESCALE_MMCAU) && !defined(WOLFSSL_ARMASM)
    int wc_AesCbcEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
        int offset = 0;
        byte *iv;
        byte temp_block[WC_AES_BLOCK_SIZE];
        word32 blocks = (sz / WC_AES_BLOCK_SIZE);
        int ret;

        if (aes == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }
#ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
        if (sz % WC_AES_BLOCK_SIZE) {
            return BAD_LENGTH_E;
        }
#endif
        if (blocks == 0)
            return 0;

        iv = (byte*)aes->reg;

        while (blocks--) {
            XMEMCPY(temp_block, in + offset, WC_AES_BLOCK_SIZE);

            /* XOR block with IV for CBC */
            xorbuf(temp_block, iv, WC_AES_BLOCK_SIZE);

            ret = wc_AesEncrypt(aes, temp_block, out + offset);
            if (ret != 0)
                return ret;

            offset += WC_AES_BLOCK_SIZE;

            /* store IV for next block */
            XMEMCPY(iv, out + offset - WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);
        }

        return 0;
    }
    #ifdef HAVE_AES_DECRYPT
    int wc_AesCbcDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
        int ret;
        int offset = 0;
        byte* iv;
        byte temp_block[WC_AES_BLOCK_SIZE];
        word32 blocks = (sz / WC_AES_BLOCK_SIZE);

        if (aes == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }
        if (sz == 0) {
            return 0;
        }
        /* As in software, a partial block is rejected */
        if (sz % WC_AES_BLOCK_SIZE) {
#ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
            return BAD_LENGTH_E;
#else
            return BAD_FUNC_ARG;
#endif
        }

        iv = (byte*)aes->reg;

        while (blocks--) {
            XMEMCPY(temp_block, in + offset, WC_AES_BLOCK_SIZE);

            ret = wc_AesDecrypt(aes, in + offset, out + offset);
            if (ret != 0)
                return ret;

            /* XOR block with IV for CBC */
            xorbuf(out + offset, iv, WC_AES_BLOCK_SIZE);

            /* store IV for next block */
            XMEMCPY(iv, temp_block, WC_AES_BLOCK_SIZE);

            offset += WC_AES_BLOCK_SIZE;
        }
        return 0;
    }
    #endif /* HAVE_AES_DECRYPT */

#elif defined(MAX3266X_AES)
    int wc_AesCbcEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
        word32 keySize;
        int status;
        byte *iv;

        if ((in == NULL) || (out == NULL) || (aes == NULL)) {
            return BAD_FUNC_ARG;
        }
        if (!WC_AES_KEY_IS_SET(aes)) {
            return MISSING_KEY;
        }

        /* Always enforce a length check */
        if (sz % WC_AES_BLOCK_SIZE) {
        #ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
            return BAD_LENGTH_E;
        #else
            return BAD_FUNC_ARG;
        #endif
        }
        if (sz == 0) {
            return 0;
        }

        iv = (byte*)aes->reg;
        status = wc_AesGetKeySize(aes, &keySize);
        if (status != 0) {
            return status;
        }

        status = wc_MXC_TPU_AesEncrypt(in, iv, (byte*)aes->key,
                                        MXC_TPU_MODE_CBC, sz, out,
                                        (unsigned int)keySize);
        /* store iv for next call */
        if (status == 0) {
            XMEMCPY(iv, out + sz - WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);
        }
        return (status == 0) ? 0 : -1;
    }

    #ifdef HAVE_AES_DECRYPT
    int wc_AesCbcDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
        word32 keySize;
        int status;
        byte *iv;
        byte temp_block[WC_AES_BLOCK_SIZE];

        if ((in == NULL) || (out == NULL) || (aes == NULL)) {
            return BAD_FUNC_ARG;
        }
        if (!WC_AES_KEY_IS_SET(aes)) {
            return MISSING_KEY;
        }

        /* Always enforce a length check */
        if (sz % WC_AES_BLOCK_SIZE) {
        #ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
            return BAD_LENGTH_E;
        #else
            return BAD_FUNC_ARG;
        #endif
        }
        if (sz == 0) {
            return 0;
        }

        iv = (byte*)aes->reg;
        status = wc_AesGetKeySize(aes, &keySize);
        if (status != 0) {
            return status;
        }

        /* get IV for next call */
        XMEMCPY(temp_block, in + sz - WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);
        status = wc_MXC_TPU_AesDecrypt(in, iv, (byte*)aes->key,
                                        MXC_TPU_MODE_CBC, sz, out,
                                        keySize);

        /* store iv for next call */
        if (status == 0) {
            XMEMCPY(iv, temp_block, WC_AES_BLOCK_SIZE);
        }
        return (status == 0) ? 0 : -1;
    }
    #endif /* HAVE_AES_DECRYPT */



#elif defined(WOLFSSL_PIC32MZ_CRYPT)

    int wc_AesCbcEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
        int ret;

        if (aes == NULL)
            return BAD_FUNC_ARG;

        if (!WC_AES_KEY_IS_SET(aes)) {
            WOLFSSL_MSG("AES key not set");
            return MISSING_KEY;
        }

        if (sz == 0)
            return 0;

        /* hardware fails on input that is not a multiple of AES block size */
        if (sz % WC_AES_BLOCK_SIZE != 0) {
#ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
            return BAD_LENGTH_E;
#else
            return BAD_FUNC_ARG;
#endif
        }

        ret = wc_Pic32AesCrypt(
            aes->key, aes->keylen, aes->reg, WC_AES_BLOCK_SIZE,
            out, in, sz, PIC32_ENCRYPTION,
            PIC32_ALGO_AES, PIC32_CRYPTOALGO_RCBC);

        /* store iv for next call */
        if (ret == 0) {
            XMEMCPY(aes->reg, out + sz - WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);
        }

        return ret;
    }
    #ifdef HAVE_AES_DECRYPT
    int wc_AesCbcDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
        int ret;
        byte scratch[WC_AES_BLOCK_SIZE];

        if (aes == NULL)
            return BAD_FUNC_ARG;

        if (!WC_AES_KEY_IS_SET(aes)) {
            WOLFSSL_MSG("AES key not set");
            return MISSING_KEY;
        }

        if (sz == 0)
            return 0;

        /* hardware fails on input that is not a multiple of AES block size */
        if (sz % WC_AES_BLOCK_SIZE != 0) {
#ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
            return BAD_LENGTH_E;
#else
            return BAD_FUNC_ARG;
#endif
        }
        XMEMCPY(scratch, in + sz - WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);

        ret = wc_Pic32AesCrypt(
            aes->key, aes->keylen, aes->reg, WC_AES_BLOCK_SIZE,
            out, in, sz, PIC32_DECRYPTION,
            PIC32_ALGO_AES, PIC32_CRYPTOALGO_RCBC);

        /* store iv for next call */
        if (ret == 0) {
            XMEMCPY((byte*)aes->reg, scratch, WC_AES_BLOCK_SIZE);
        }

        return ret;
    }
    #endif /* HAVE_AES_DECRYPT */
#elif defined(WOLFSSL_ESP32_CRYPT) && \
    !defined(NO_WOLFSSL_ESP32_CRYPT_AES)

    /* We'll use SW for fall back:
     *   unsupported key lengths
     *   hardware busy */
    #define NEED_SW_AESCBC
    #define NEED_AESCBC_HW_FALLBACK

#elif defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_AES) && \
        !defined(WOLFSSL_QNX_CAAM)
      /* implemented in wolfcrypt/src/port/caam/caam_aes.c */

#elif defined(WOLFSSL_AFALG)
    /* implemented in wolfcrypt/src/port/af_alg/afalg_aes.c */

#elif defined(WOLFSSL_KCAPI_AES) && !defined(WOLFSSL_NO_KCAPI_AES_CBC)
    /* implemented in wolfcrypt/src/port/kcapi/kcapi_aes.c */

#elif defined(WOLFSSL_DEVCRYPTO_CBC)
    /* implemented in wolfcrypt/src/port/devcrypt/devcrypto_aes.c */

#elif defined(WOLFSSL_NXP_HASHCRYPT_AES)
    /* implemented in wolfcrypt/src/port/nxp/hashcrypt_port.c */

#elif defined(WOLFSSL_SILABS_SE_ACCEL)
    /* implemented in wolfcrypt/src/port/silabs/silabs_aes.c */

#elif defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_AES)
    /* implemented in wolfcrypt/src/port/psa/psa_aes.c */

#elif defined(WOLFSSL_PSOC6_CRYPTO)

    int wc_AesCbcEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
        if (aes == NULL)
            return BAD_FUNC_ARG;
        if (!WC_AES_KEY_IS_SET(aes)) {
            WOLFSSL_MSG("AES key not set");
            return MISSING_KEY;
        }
        return wc_Psoc6_Aes_CbcEncrypt(aes, out, in, sz);
    }

    #if defined(HAVE_AES_DECRYPT)
    int wc_AesCbcDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
        if (aes == NULL)
            return BAD_FUNC_ARG;
        if (!WC_AES_KEY_IS_SET(aes)) {
            WOLFSSL_MSG("AES key not set");
            return MISSING_KEY;
        }
        return wc_Psoc6_Aes_CbcDecrypt(aes, out, in, sz);
    }
    #endif /* HAVE_AES_DECRYPT */

#else
    /* Reminder: Some HW implementations may also define this as needed.
     * (e.g. for unsupported key length fallback)  */
    #define NEED_SW_AESCBC
#endif

#ifdef NEED_SW_AESCBC
    /* Software AES - CBC Encrypt */

int wc_AesCbcEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
#if (!defined(WOLFSSL_ARMASM) || defined(WC_AES_TOUCH_LINES_C_CORE)) && !(defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
        word32 blocks;
        int ret;
#endif

        if (aes == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }

        if (sz == 0) {
            /* Keep above the DCP/crypto-cb dispatches: they must not see
             * sz == 0. A missing key is only reported when there is work. */
            return 0;
        }

#if (!defined(WOLFSSL_ARMASM) || defined(WC_AES_TOUCH_LINES_C_CORE)) && !(defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
        blocks = sz / WC_AES_BLOCK_SIZE;
#endif
#ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
        if (sz % WC_AES_BLOCK_SIZE) {
            WOLFSSL_ERROR_VERBOSE(BAD_LENGTH_E);
            return BAD_LENGTH_E;
        }
#endif

    #ifdef WOLFSSL_IMXRT_DCP
        /* Implemented in wolfcrypt/src/port/nxp/dcp_port.c */
        if (aes->keylen == 16)
            return DCPAesCbcEncrypt(aes, out, in, sz);
    #endif

    #ifdef WOLF_CRYPTO_CB
        #ifndef WOLF_CRYPTO_CB_FIND
        if (aes->devId != INVALID_DEVID)
        #endif
        {
            int crypto_cb_ret = wc_CryptoCb_AesCbcEncrypt(aes, out, in, sz);
            if (crypto_cb_ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return crypto_cb_ret;
            /* fall-through when unavailable */
        }
    #endif

        /* Single key guard after all offload dispatches. */
        if (!WC_AES_KEY_IS_SET(aes)) {
            WOLFSSL_MSG("AES key not set");
            return MISSING_KEY;
        }

#if defined(WOLFSSL_RISCV_ASM)
        AES_CBC_encrypt_RISCV64(in, out, sz, (byte*)aes->reg, (byte*)aes->key,
            (int)aes->rounds);
        (void)blocks;
        (void)ret;
        return 0;
#endif

    #if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_AES)
        /* if async and byte count above threshold */
        if (aes->asyncDev.marker == WOLFSSL_ASYNC_MARKER_AES &&
                                                sz >= WC_ASYNC_THRESH_AES_CBC) {
        #if defined(HAVE_CAVIUM)
            return NitroxAesCbcEncrypt(aes, out, in, sz);
        #elif defined(HAVE_INTEL_QA)
            return IntelQaSymAesCbcEncrypt(&aes->asyncDev, out, in, sz,
                (const byte*)aes->devKey, aes->keylen,
                (byte*)aes->reg, WC_AES_BLOCK_SIZE);
        #elif defined(WOLFSSL_ASYNC_CRYPT_SW)
            if (wc_AsyncSwInit(&aes->asyncDev, ASYNC_SW_AES_CBC_ENCRYPT)) {
                WC_ASYNC_SW* sw = &aes->asyncDev.sw;
                sw->aes.aes = aes;
                sw->aes.out = out;
                sw->aes.in = in;
                sw->aes.sz = sz;
                return WC_PENDING_E;
            }
        #endif
        }
    #endif /* WOLFSSL_ASYNC_CRYPT */

#if defined(WOLFSSL_ARMASM) && !defined(WC_AES_TOUCH_LINES_C_CORE)
#ifndef WOLFSSL_ARMASM_NO_HW_CRYPTO
    #if !defined(__aarch64__)
      #ifdef WOLFSSL_ARM32_AES_DISPATCH
        if (aes->use_aes_hw_crypto) {
            int _svr_ret = AES_CBC_encrypt_AARCH32(in, out, sz,
                (byte*)aes->reg, (byte*)aes->key, (int)aes->rounds);
            if (_svr_ret != 0) {
                return _svr_ret;
            }
        }
        else
      #else
        {
            int _svr_ret = AES_CBC_encrypt_AARCH32(in, out, sz,
                (byte*)aes->reg, (byte*)aes->key, (int)aes->rounds);
            if (_svr_ret != 0) {
                return _svr_ret;
            }
        }
      #endif /* WOLFSSL_ARM32_AES_DISPATCH */
    #else
        if (aes->use_aes_hw_crypto) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
            AES_CBC_encrypt_AARCH64(in, out, sz, (byte*)aes->reg,
                (byte*)aes->key, (int)aes->rounds);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif /* __aarch64__ */
#endif /* !WOLFSSL_ARMASM_NO_HW_CRYPTO */
    #if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON) && \
        defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP)
        {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
            AES_CBC_encrypt_NEON(in, out, sz, (const unsigned char*)aes->key,
                aes->rounds, (unsigned char*)aes->reg);
            RESTORE_VECTOR_REGISTERS();
        }
    #elif defined(__aarch64__) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || \
          defined(WOLFSSL_ARM32_AES_DISPATCH)
        {
            AES_CBC_encrypt(in, out, sz, (const unsigned char*)aes->key,
                aes->rounds, (unsigned char*)aes->reg);
        }
    #endif
        return 0;
#elif (defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
        AES_CBC_encrypt(in, out, sz, (const unsigned char*)aes->key,
            aes->rounds, (unsigned char*)aes->reg);
        return 0;
#else
    #if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_CRYPT)
        /* Implemented in wolfcrypt/src/port/nxp/se050_port.c */
        if (aes->useSWCrypt == 0) {
            return se050_aes_crypt(aes, in, out, sz, AES_ENCRYPTION,
                                   kAlgorithm_SSS_AES_CBC);
        }
        else
    #elif defined(WOLFSSL_ESPIDF) && defined(NEED_AESCBC_HW_FALLBACK)
        if (wc_esp32AesSupportedKeyLen(aes)) {
            ESP_LOGV(TAG, "wc_AesCbcEncrypt calling wc_esp32AesCbcEncrypt");
            return wc_esp32AesCbcEncrypt(aes, out, in, sz);
        }
        else {
            /* For example, the ESP32-S3 does not support HW for len = 24,
             * so fall back to SW */
        #ifdef DEBUG_WOLFSSL
            ESP_LOGW(TAG, "wc_AesCbcEncrypt HW Falling back, "
                          "unsupported keylen = %d", aes->keylen);
        #endif
        }
    #elif defined(WOLFSSL_AESNI)
        VECTOR_REGISTERS_PUSH;
        if (aes->use_aesni) {
            #ifdef DEBUG_AESNI
                printf("about to aes cbc encrypt\n");
                printf("in  = %p\n", in);
                printf("out = %p\n", out);
                printf("aes->key = %p\n", aes->key);
                printf("aes->reg = %p\n", aes->reg);
                printf("aes->rounds = %d\n", aes->rounds);
                printf("sz = %d\n", sz);
            #endif

            /* Only whole blocks are encrypted, as in the software path
             * below. The assembly rounds a partial block up and would read
             * and write past the end of in and out. */
            sz = blocks * WC_AES_BLOCK_SIZE;

            if (sz == 0) {
                ret = 0;
            }
            /* check alignment, decrypt doesn't need alignment */
            else if ((wc_ptr_t)in % AESNI_ALIGN) {
            #ifndef NO_WOLFSSL_ALLOC_ALIGN
                byte* tmp = (byte*)XMALLOC(sz + WC_AES_BLOCK_SIZE + AESNI_ALIGN,
                                            aes->heap, DYNAMIC_TYPE_TMP_BUFFER);
                byte* tmp_align;
                if (tmp == NULL)
                    ret = MEMORY_E;
                else {
                    tmp_align = tmp + (AESNI_ALIGN - ((wc_ptr_t)tmp % AESNI_ALIGN));
                    XMEMCPY(tmp_align, in, sz);
                #ifdef WOLFSSL_X86_64_BUILD
                    AesCbcEncryptBlocks(tmp_align, tmp_align, (byte*)aes->reg, sz,
                                        (byte*)aes->key, (int)aes->rounds);
                #else
                    AES_CBC_encrypt_AESNI(tmp_align, tmp_align, (byte*)aes->reg, sz,
                                          (byte*)aes->key, (int)aes->rounds);
                #endif
                    /* store iv for next call */
                    XMEMCPY(aes->reg, tmp_align + sz - WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);

                    XMEMCPY(out, tmp_align, sz);
                    XFREE(tmp, aes->heap, DYNAMIC_TYPE_TMP_BUFFER);
                    ret = 0;
                }
            #else
                WOLFSSL_MSG("AES-CBC encrypt with bad alignment");
                WOLFSSL_ERROR_VERBOSE(BAD_ALIGN_E);
                ret = BAD_ALIGN_E;
            #endif
            } else {
            #ifdef WOLFSSL_X86_64_BUILD
                AesCbcEncryptBlocks(in, out, (byte*)aes->reg, sz, (byte*)aes->key,
                                    (int)aes->rounds);
            #else
                AES_CBC_encrypt_AESNI(in, out, (byte*)aes->reg, sz, (byte*)aes->key,
                                      (int)aes->rounds);
            #endif
                /* store iv for next call */
                XMEMCPY(aes->reg, out + sz - WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);

                ret = 0;
            }
        }
        else
    #endif
        {
#ifdef WC_AES_HAVE_PREFETCH_ARG
            int did_prefetches = 0;
#endif
            ret = 0;
            while (blocks--) {
                xorbuf((byte*)aes->reg, in, WC_AES_BLOCK_SIZE);
                ret = AesEncrypt_preFetchOpt(aes, (byte*)aes->reg,
                                                (byte*)aes->reg,
                                                &did_prefetches);
                if (ret != 0)
                    break;
                XMEMCPY(out, aes->reg, WC_AES_BLOCK_SIZE);

                out += WC_AES_BLOCK_SIZE;
                in  += WC_AES_BLOCK_SIZE;
            }
        }

    #ifdef WOLFSSL_AESNI
        VECTOR_REGISTERS_POP;
    #endif

        return ret;
#endif
    } /* wc_AesCbcEncrypt */

#ifdef HAVE_AES_DECRYPT
    /* Software AES - CBC Decrypt */
    int wc_AesCbcDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
    {
#if (!defined(WOLFSSL_ARMASM) || defined(WC_AES_TOUCH_LINES_C_CORE)) && !(defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
        word32 blocks;
        int ret;
#endif

        if (aes == NULL || out == NULL || in == NULL) {
            return BAD_FUNC_ARG;
        }

        if (sz == 0) {
            /* Keep above the DCP/crypto-cb dispatches: they must not see
             * sz == 0. A missing key is only reported when there is work. */
            return 0;
        }

    #if defined(WOLFSSL_ESPIDF) && defined(NEED_AESCBC_HW_FALLBACK)
        if (wc_esp32AesSupportedKeyLen(aes)) {
            ESP_LOGV(TAG, "wc_AesCbcDecrypt calling wc_esp32AesCbcDecrypt");
            return wc_esp32AesCbcDecrypt(aes, out, in, sz);
        }
        else {
            /* For example, the ESP32-S3 does not support HW for len = 24,
             * so fall back to SW */
        #ifdef DEBUG_WOLFSSL
            ESP_LOGW(TAG, "wc_AesCbcDecrypt HW Falling back, "
                          "unsupported keylen = %d", aes->keylen);
        #endif
        }
    #endif

#if (!defined(WOLFSSL_ARMASM) || defined(WC_AES_TOUCH_LINES_C_CORE)) && !(defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
        blocks = sz / WC_AES_BLOCK_SIZE;
#endif
        if (sz % WC_AES_BLOCK_SIZE) {
#ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
            return BAD_LENGTH_E;
#else
            return BAD_FUNC_ARG;
#endif
        }

    #ifdef WOLFSSL_IMXRT_DCP
        /* Implemented in wolfcrypt/src/port/nxp/dcp_port.c */
        if (aes->keylen == 16)
            return DCPAesCbcDecrypt(aes, out, in, sz);
    #endif

    #ifdef WOLF_CRYPTO_CB
        #ifndef WOLF_CRYPTO_CB_FIND
        if (aes->devId != INVALID_DEVID)
        #endif
        {
            int crypto_cb_ret = wc_CryptoCb_AesCbcDecrypt(aes, out, in, sz);
            if (crypto_cb_ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return crypto_cb_ret;
            /* fall-through when unavailable */
        }
    #endif

        /* Single key guard after all offload dispatches. */
        if (!WC_AES_KEY_IS_SET(aes)) {
            WOLFSSL_MSG("AES key not set");
            return MISSING_KEY;
        }

#if defined(WOLFSSL_RISCV_ASM)
        AES_CBC_decrypt_RISCV64(in, out, sz, (byte*)aes->reg, (byte*)aes->key,
            (int)aes->rounds);
        (void)blocks;
        (void)ret;
        return 0;
#endif

    #if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_AES)
        /* if async and byte count above threshold */
        if (aes->asyncDev.marker == WOLFSSL_ASYNC_MARKER_AES &&
                                                sz >= WC_ASYNC_THRESH_AES_CBC) {
        #if defined(HAVE_CAVIUM)
            return NitroxAesCbcDecrypt(aes, out, in, sz);
        #elif defined(HAVE_INTEL_QA)
            return IntelQaSymAesCbcDecrypt(&aes->asyncDev, out, in, sz,
                (const byte*)aes->devKey, aes->keylen,
                (byte*)aes->reg, WC_AES_BLOCK_SIZE);
        #elif defined(WOLFSSL_ASYNC_CRYPT_SW)
            if (wc_AsyncSwInit(&aes->asyncDev, ASYNC_SW_AES_CBC_DECRYPT)) {
                WC_ASYNC_SW* sw = &aes->asyncDev.sw;
                sw->aes.aes = aes;
                sw->aes.out = out;
                sw->aes.in = in;
                sw->aes.sz = sz;
                return WC_PENDING_E;
            }
        #endif
        }
    #endif

    #if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_CRYPT)
        /* Implemented in wolfcrypt/src/port/nxp/se050_port.c */
        if (aes->useSWCrypt == 0) {
            return se050_aes_crypt(aes, in, out, sz, AES_DECRYPTION,
                                   kAlgorithm_SSS_AES_CBC);
        }
    #endif

#if defined(WOLFSSL_ARMASM) && !defined(WC_AES_TOUCH_LINES_C_CORE)
#ifndef WOLFSSL_ARMASM_NO_HW_CRYPTO
    #if !defined(__aarch64__)
      #ifdef WOLFSSL_ARM32_AES_DISPATCH
        if (aes->use_aes_hw_crypto) {
            int _svr_ret = AES_CBC_decrypt_AARCH32(in, out, sz,
                (byte*)aes->reg, (byte*)aes->key, (int)aes->rounds);
            if (_svr_ret != 0) {
                return _svr_ret;
            }
        }
        else
      #else
        {
            int _svr_ret = AES_CBC_decrypt_AARCH32(in, out, sz,
                (byte*)aes->reg, (byte*)aes->key, (int)aes->rounds);
            if (_svr_ret != 0) {
                return _svr_ret;
            }
        }
      #endif /* WOLFSSL_ARM32_AES_DISPATCH */
    #else
        if (aes->use_aes_hw_crypto) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
            AES_CBC_decrypt_AARCH64(in, out, sz, (byte*)aes->reg,
                (byte*)aes->key, (int)aes->rounds);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif /* !__aarch64__ */
#endif /* !WOLFSSL_ARMASM_NO_HW_CRYPTO */
    #if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON)
    #ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
        if (sz >= 64)
    #endif
        {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
            AES_CBC_decrypt_NEON(in, out, sz, (const unsigned char*)aes->key,
                aes->rounds, (unsigned char*)aes->reg);
            RESTORE_VECTOR_REGISTERS();
        }
    #ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
        else
    #endif
    #endif /* __aarch64__ && !WOLFSSL_ARMASM_NO_NEON */
    #if defined(__aarch64__) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || \
        defined(WOLFSSL_ARM32_AES_DISPATCH)
    /* WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP drops the base (table) AES in favour
     * of the constant-time NEON one - but only the AArch64 assembly has a NEON
     * AES to replace it with, and only it leaves the base variants out.  The
     * AArch32 assembly always provides them, so the call must be kept there. */
    #if !defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP) || !defined(__aarch64__)
        {
            AES_CBC_decrypt(in, out, sz, (const unsigned char*)aes->key,
                aes->rounds, (unsigned char*)aes->reg);
        }
    #endif
    #endif /* __aarch64__ || WOLFSSL_ARMASM_NO_HW_CRYPTO ||
            * WOLFSSL_ARM32_AES_DISPATCH */
        return 0;
#elif (defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
        AES_CBC_decrypt(in, out, sz, (const unsigned char*)aes->key,
            aes->rounds, (unsigned char*)aes->reg);
        return 0;
#else
        VECTOR_REGISTERS_PUSH;

    #ifdef WOLFSSL_AESNI
        if (aes->use_aesni) {
            #ifdef DEBUG_AESNI
                printf("about to aes cbc decrypt\n");
                printf("in  = %p\n", in);
                printf("out = %p\n", out);
                printf("aes->key = %p\n", aes->key);
                printf("aes->reg = %p\n", aes->reg);
                printf("aes->rounds = %d\n", aes->rounds);
                printf("sz = %d\n", sz);
            #endif

            /* if input and output same will overwrite input iv */
            XMEMCPY(aes->tmp, in + sz - WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);
            #if defined(WOLFSSL_X86_64_BUILD)
            AesCbcDecryptBlocks(in, out, (byte*)aes->reg, sz, (byte*)aes->key,
                            (int)aes->rounds);
            #elif defined(WOLFSSL_AESNI_BY4) || defined(WOLFSSL_X86_BUILD)
            AES_CBC_decrypt_AESNI_by4(in, out, (byte*)aes->reg, sz, (byte*)aes->key,
                            aes->rounds);
            #elif defined(WOLFSSL_AESNI_BY6)
            AES_CBC_decrypt_AESNI_by6(in, out, (byte*)aes->reg, sz, (byte*)aes->key,
                            aes->rounds);
            #else /* WOLFSSL_AESNI_BYx */
            AES_CBC_decrypt_AESNI_by8(in, out, (byte*)aes->reg, sz, (byte*)aes->key,
                            (int)aes->rounds);
            #endif /* WOLFSSL_AESNI_BYx */
            /* store iv for next call */
            XMEMCPY(aes->reg, aes->tmp, WC_AES_BLOCK_SIZE);
            ret = 0;
        }
        else
    #endif
        {
            ret = 0;
#ifdef WC_AES_BITSLICED
            if (in != out) {
                unsigned char dec[WC_AES_BLOCK_SIZE * BS_WORD_SIZE];

                while (blocks > BS_WORD_SIZE) {
                    AesDecryptBlocks_C(aes, in, dec, WC_AES_BLOCK_SIZE * BS_WORD_SIZE);
                    xorbufout(out, dec, aes->reg, WC_AES_BLOCK_SIZE);
                    xorbufout(out + WC_AES_BLOCK_SIZE, dec + WC_AES_BLOCK_SIZE, in,
                              WC_AES_BLOCK_SIZE * (BS_WORD_SIZE - 1));
                    XMEMCPY(aes->reg, in + (WC_AES_BLOCK_SIZE * (BS_WORD_SIZE - 1)),
                            WC_AES_BLOCK_SIZE);
                    in += WC_AES_BLOCK_SIZE * BS_WORD_SIZE;
                    out += WC_AES_BLOCK_SIZE * BS_WORD_SIZE;
                    blocks -= BS_WORD_SIZE;
                }
                if (blocks > 0) {
                    AesDecryptBlocks_C(aes, in, dec, blocks * WC_AES_BLOCK_SIZE);
                    xorbufout(out, dec, aes->reg, WC_AES_BLOCK_SIZE);
                    xorbufout(out + WC_AES_BLOCK_SIZE, dec + WC_AES_BLOCK_SIZE, in,
                              WC_AES_BLOCK_SIZE * (blocks - 1));
                    XMEMCPY(aes->reg, in + (WC_AES_BLOCK_SIZE * (blocks - 1)),
                            WC_AES_BLOCK_SIZE);
                    blocks = 0;
                }
            }
            else {
                unsigned char dec[WC_AES_BLOCK_SIZE * BS_WORD_SIZE];
                int i;

                while (blocks > BS_WORD_SIZE) {
                    AesDecryptBlocks_C(aes, in, dec, WC_AES_BLOCK_SIZE * BS_WORD_SIZE);
                    XMEMCPY(aes->tmp, in + (BS_WORD_SIZE - 1) * WC_AES_BLOCK_SIZE,
                            WC_AES_BLOCK_SIZE);
                    for (i = BS_WORD_SIZE-1; i >= 1; i--) {
                        xorbufout(out + i * WC_AES_BLOCK_SIZE,
                                  dec + i * WC_AES_BLOCK_SIZE, in + (i - 1) * WC_AES_BLOCK_SIZE,
                                  WC_AES_BLOCK_SIZE);
                    }
                    xorbufout(out, dec, aes->reg, WC_AES_BLOCK_SIZE);
                    XMEMCPY(aes->reg, aes->tmp, WC_AES_BLOCK_SIZE);

                    in += WC_AES_BLOCK_SIZE * BS_WORD_SIZE;
                    out += WC_AES_BLOCK_SIZE * BS_WORD_SIZE;
                    blocks -= BS_WORD_SIZE;
                }
                if (blocks > 0) {
                    AesDecryptBlocks_C(aes, in, dec, blocks * WC_AES_BLOCK_SIZE);
                    XMEMCPY(aes->tmp, in + (blocks - 1) * WC_AES_BLOCK_SIZE,
                            WC_AES_BLOCK_SIZE);
                    for (i = blocks-1; i >= 1; i--) {
                        xorbufout(out + i * WC_AES_BLOCK_SIZE,
                                  dec + i * WC_AES_BLOCK_SIZE, in + (i - 1) * WC_AES_BLOCK_SIZE,
                                  WC_AES_BLOCK_SIZE);
                    }
                    xorbufout(out, dec, aes->reg, WC_AES_BLOCK_SIZE);
                    XMEMCPY(aes->reg, aes->tmp, WC_AES_BLOCK_SIZE);

                    blocks = 0;
                }
            }
#else
#ifdef WC_AES_HAVE_PREFETCH_ARG
            {
            int did_prefetches = 0;
#endif
            while (blocks--) {
                XMEMCPY(aes->tmp, in, WC_AES_BLOCK_SIZE);
                ret = AesDecrypt_preFetchOpt(aes, in, out, &did_prefetches);
                /* break, not return: a return here would skip
                 * VECTOR_REGISTERS_POP and leave the vector registers held. */
                if (ret != 0)
                    break;
                xorbuf(out, (byte*)aes->reg, WC_AES_BLOCK_SIZE);
                /* store iv for next call */
                XMEMCPY(aes->reg, aes->tmp, WC_AES_BLOCK_SIZE);

                out += WC_AES_BLOCK_SIZE;
                in  += WC_AES_BLOCK_SIZE;
            }
#ifdef WC_AES_HAVE_PREFETCH_ARG
            }
#endif
#endif
        }

        VECTOR_REGISTERS_POP;

        return ret;
#endif
    }
#endif /* HAVE_AES_DECRYPT */

#endif /* AES-CBC block */
#endif /* HAVE_AES_CBC */

/* AES-CTR */
#if defined(WOLFSSL_AES_COUNTER)

    #ifdef STM32_CRYPTO
        #define NEED_AES_CTR_SOFT
        #define XTRANSFORM_AESCTRBLOCK wc_AesCtrEncryptBlock

        int wc_AesCtrEncryptBlock(Aes* aes, byte* out, const byte* in)
        {
        #ifdef WOLFSSL_STM32_BARE
            /* CTR per-block transform: produce out = in XOR AES_ECB(counter).
             * ECB-encrypt the counter aes->reg into a keystream block, then XOR
             * with the plaintext 'in'. The caller (XTRANSFORM_AESCTRBLOCK loop)
             * does not XOR and increments aes->reg after this returns. */
            byte ks[WC_AES_BLOCK_SIZE];
            int  ret = wc_Stm32_Aes_Ecb(aes, ks, (const byte*)aes->reg,
                                        WC_AES_BLOCK_SIZE, 1);
        #ifdef WOLFSSL_CHECK_MEM_ZERO
            wc_MemZero_Add("wc_AesCtrEncryptBlock ks", ks, sizeof(ks));
        #endif
            if (ret == 0) {
                xorbufout(out, in, ks, WC_AES_BLOCK_SIZE);
            }
            else {
                /* The CTR loop breaks on this non-zero return; zero the block
                 * so a failed HW ECB does not leave stale/prior plaintext in
                 * the output. */
                ForceZero(out, WC_AES_BLOCK_SIZE);
            }
            ForceZero(ks, sizeof(ks));
        #ifdef WOLFSSL_CHECK_MEM_ZERO
            wc_MemZero_Check(ks, sizeof(ks));
        #endif
            return ret;
        #else
            int ret = 0;
        #ifdef WOLFSSL_STM32_CUBEMX
            CRYP_HandleTypeDef hcryp;
            #ifdef STM32_HAL_V2
            word32 iv[WC_AES_BLOCK_SIZE/sizeof(word32)];
            #endif
        #else
            word32 *iv;
            CRYP_InitTypeDef cryptInit;
            CRYP_KeyInitTypeDef keyInit;
            CRYP_IVInitTypeDef ivInit;
        #endif

        #ifdef WOLFSSL_STM32_CUBEMX
            ret = wc_Stm32_Aes_Init(aes, &hcryp, 0);
            if (ret != 0) {
                return ret;
            }

            ret = wolfSSL_CryptHwMutexLock();
            if (ret != 0) {
                return ret;
            }
            wc_Stm32_Aes_ClockOn();

        #if defined(STM32_HAL_V2)
            hcryp.Init.Algorithm  = CRYP_AES_CTR;
            ByteReverseWords(iv, aes->reg, WC_AES_BLOCK_SIZE);
            hcryp.Init.pInitVect = (STM_CRYPT_TYPE*)iv;
        #elif defined(STM32_CRYPTO_AES_ONLY)
            hcryp.Init.OperatingMode = CRYP_ALGOMODE_ENCRYPT;
            hcryp.Init.ChainingMode  = CRYP_CHAINMODE_AES_CTR;
            hcryp.Init.KeyWriteFlag  = CRYP_KEY_WRITE_ENABLE;
            hcryp.Init.pInitVect = (STM_CRYPT_TYPE*)aes->reg;
        #else
            hcryp.Init.pInitVect = (STM_CRYPT_TYPE*)aes->reg;
        #endif
            HAL_CRYP_Init(&hcryp);

        #if defined(STM32_HAL_V2)
            ret = HAL_CRYP_Encrypt(&hcryp, (uint32_t*)in, WC_AES_BLOCK_SIZE,
                (uint32_t*)out, STM32_HAL_TIMEOUT);
        #elif defined(STM32_CRYPTO_AES_ONLY)
            ret = HAL_CRYPEx_AES(&hcryp, (byte*)in, WC_AES_BLOCK_SIZE,
                out, STM32_HAL_TIMEOUT);
        #else
            ret = HAL_CRYP_AESCTR_Encrypt(&hcryp, (byte*)in, WC_AES_BLOCK_SIZE,
                out, STM32_HAL_TIMEOUT);
        #endif
            if (ret != HAL_OK) {
                ret = WC_TIMEOUT_E;
            }
            HAL_CRYP_DeInit(&hcryp);

        #else /* Standard Peripheral Library */
            ret = wc_Stm32_Aes_Init(aes, &cryptInit, &keyInit);
            if (ret != 0) {
                return ret;
            }

            ret = wolfSSL_CryptHwMutexLock();
            if (ret != 0) {
                return ret;
            }

            /* reset registers to their default values */
            CRYP_DeInit();

            /* set key */
            CRYP_KeyInit(&keyInit);

            /* set iv */
            iv = aes->reg;
            CRYP_IVStructInit(&ivInit);
            ivInit.CRYP_IV0Left  = ByteReverseWord32(iv[0]);
            ivInit.CRYP_IV0Right = ByteReverseWord32(iv[1]);
            ivInit.CRYP_IV1Left  = ByteReverseWord32(iv[2]);
            ivInit.CRYP_IV1Right = ByteReverseWord32(iv[3]);
            CRYP_IVInit(&ivInit);

            /* set direction and mode */
            cryptInit.CRYP_AlgoDir  = CRYP_AlgoDir_Encrypt;
            cryptInit.CRYP_AlgoMode = CRYP_AlgoMode_AES_CTR;
            CRYP_Init(&cryptInit);

            /* enable crypto processor */
            CRYP_Cmd(ENABLE);

            /* flush IN/OUT FIFOs */
            CRYP_FIFOFlush();

            wc_Stm32_CrypAesBlock(in, out);

            /* disable crypto processor */
            CRYP_Cmd(DISABLE);
        #endif /* WOLFSSL_STM32_CUBEMX */

            wc_Stm32_Aes_Cleanup();
            wolfSSL_CryptHwMutexUnLock();
            return ret;
        #endif /* !WOLFSSL_STM32_BARE */
        }


    #elif defined(WOLFSSL_PIC32MZ_CRYPT)

        #define NEED_AES_CTR_SOFT
        #define XTRANSFORM_AESCTRBLOCK wc_AesCtrEncryptBlock

        int wc_AesCtrEncryptBlock(Aes* aes, byte* out, const byte* in)
        {
            word32 tmpIv[WC_AES_BLOCK_SIZE / sizeof(word32)];
            XMEMCPY(tmpIv, aes->reg, WC_AES_BLOCK_SIZE);
            return wc_Pic32AesCrypt(
                aes->key, aes->keylen, tmpIv, WC_AES_BLOCK_SIZE,
                out, in, WC_AES_BLOCK_SIZE,
                PIC32_ENCRYPTION, PIC32_ALGO_AES, PIC32_CRYPTOALGO_RCTR);
        }

    #elif defined(HAVE_COLDFIRE_SEC)
        #error "Coldfire SEC doesn't currently support AES-CTR mode"

    #elif defined(FREESCALE_LTC)
        int wc_AesCtrEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
        {
            int ret = 0;
            word32 keySize;
            byte *iv, *enc_key;
            byte* tmp;

            if (aes == NULL || out == NULL || in == NULL) {
                return BAD_FUNC_ARG;
            }

            /* consume any unused bytes left in aes->tmp */
            tmp = (byte*)aes->tmp + WC_AES_BLOCK_SIZE - aes->left;
            while (aes->left && sz) {
                *(out++) = *(in++) ^ *(tmp++);
                aes->left--;
                sz--;
            }

            if (sz) {
                iv      = (byte*)aes->reg;
                enc_key = (byte*)aes->key;

                ret = wc_AesGetKeySize(aes, &keySize);
                if (ret != 0)
                    return ret;

                ret = wolfSSL_CryptHwMutexLock();
                if (ret != 0)
                    return ret;
                LTC_AES_CryptCtr(LTC_BASE, in, out, sz,
                    iv, enc_key, keySize, (byte*)aes->tmp,
                    (uint32_t*)&aes->left);
                wolfSSL_CryptHwMutexUnLock();
            }

            return ret;
        }

    #elif defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_AES) && \
        !defined(WOLFSSL_QNX_CAAM)
        /* implemented in wolfcrypt/src/port/caam/caam_aes.c */

    #elif defined(WOLFSSL_AFALG)
        /* implemented in wolfcrypt/src/port/af_alg/afalg_aes.c */

    #elif defined(WOLFSSL_DEVCRYPTO_AES)
        /* implemented in wolfcrypt/src/port/devcrypt/devcrypto_aes.c */

    #elif defined(WOLFSSL_ESP32_CRYPT) && \
        !defined(NO_WOLFSSL_ESP32_CRYPT_AES)
        /* esp32 doesn't support CRT mode by hw.     */
        /* use aes ecnryption plus sw implementation */
        #define NEED_AES_CTR_SOFT

    #elif defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_AES)
        /* implemented in wolfcrypt/src/port/psa/psa_aes.c */

    #elif defined(WOLFSSL_NXP_HASHCRYPT_AES)
        /* implemented in wolfcrypt/src/port/nxp/hashcrypt_port.c */

    #else

        /* Use software based AES counter */
        #define NEED_AES_CTR_SOFT
    #endif

    #ifdef NEED_AES_CTR_SOFT
        #ifndef WC_AES_USE_ARMASM
        /* Increment AES counter: the whole 128-bit block, big-endian, mod
         * 2^128. */
        static WC_INLINE void IncrementAesCounter(byte* inOutCtr)
        {
            /* in network byte order so start at end and work back */
            int i;
        #ifdef WOLFSSL_DRBG_CTR
            /* Branch-free, visiting every byte, so the time taken does not
             * depend on the counter: CTR_DRBG makes AES-CTR its output
             * function, and the counter its secret V.  (About 3ns a block
             * more than the early exit below; these builds already run the
             * C table AES with touch-lines, which costs far more.) */
            word32 carry = 1;
            for (i = WC_AES_BLOCK_SIZE - 1; i >= 0; i--) {
                /* WC_OCTET, not a bare ++: where CHAR_BIT != 8 a byte cell
                 * holds 0x100 and never wraps, so the carry is lost. */
                carry += (word32)WC_OCTET(inOutCtr[i]);
                inOutCtr[i] = WC_OCTET(carry);
                carry >>= 8;
            }
        #else
            for (i = WC_AES_BLOCK_SIZE - 1; i >= 0; i--) {
                /* WC_OCTET, not a bare ++: where CHAR_BIT != 8 a byte cell
                 * holds 0x100 and never wraps, so the carry is lost. */
                inOutCtr[i] = WC_OCTET(inOutCtr[i] + 1);
                if (inOutCtr[i] != 0)  /* we're done unless we overflow */
                    return;
            }
        #endif
        }
        #endif

        /* Software AES - CTR Encrypt */
        int wc_AesCtrEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
        {
    #if !(!defined(__aarch64__) && defined(WC_AES_USE_ARMASM) && \
          !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO))
            byte scratch[WC_AES_BLOCK_SIZE];
    #endif
    #if !defined(WC_AES_USE_ARMASM) && !(defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
            int ret = 0;
    #endif
            word32 processed;
#ifdef WC_AES_HAVE_PREFETCH_ARG
            int did_prefetches = 0;
#endif

    #if !(!defined(__aarch64__) && defined(WC_AES_USE_ARMASM) && \
          !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO))
            XMEMSET(scratch, 0, sizeof(scratch));
    #endif

            if (aes == NULL || out == NULL || in == NULL) {
                return BAD_FUNC_ARG;
            }

            if (sz == 0) {
                /* Keep above the crypto-cb dispatch: it must not see sz == 0.
                 * A missing key is only reported when there is work. */
                return 0;
            }

        #ifdef WOLF_CRYPTO_CB
            #ifndef WOLF_CRYPTO_CB_FIND
            if (aes->devId != INVALID_DEVID)
            #endif
            {
                int crypto_cb_ret = wc_CryptoCb_AesCtrEncrypt(aes, out, in, sz);
                if (crypto_cb_ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                    return crypto_cb_ret;
                /* fall-through when unavailable */
            }
        #endif

            /* Software/HW key schedule required from here on. */
            if (!WC_AES_KEY_IS_SET(aes)) {
                WOLFSSL_MSG("AES key not set");
                return MISSING_KEY;
            }

    #if defined(WC_AES_USE_ARMASM) && !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) && \
        defined(__aarch64__)
            /* Claimed before the drain below: failing after it would return an
             * error with aes->left already decremented and output written. */
            if (aes->use_aes_hw_crypto) {
                SAVE_VECTOR_REGISTERS(return _svr_ret;);
            }
    #endif
    #if defined(WC_AES_USE_ARMASM) && !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) && \
        !defined(__aarch64__)
            /* Same reason: the 32-bit Arm wrapper claims after the drain. */
        #ifdef WOLFSSL_ARM32_AES_DISPATCH
            if (aes->use_aes_hw_crypto)
        #endif
            {
                SAVE_VECTOR_REGISTERS(return _svr_ret;);
            }
    #endif

            /* consume any unused bytes left in aes->tmp */
            processed = min(aes->left, sz);
            xorbufout(out, in, (byte*)aes->tmp + WC_AES_BLOCK_SIZE - aes->left,
                      processed);
            out += processed;
            in += processed;
            aes->left -= processed;
            sz -= processed;

    #if defined(WOLFSSL_RISCV_ASM)
            if (sz > 0) {
                AES_CTR_encrypt_RISCV64(in, out, sz, (byte*)aes->reg,
                    (byte*)aes->key, (byte*)aes->tmp, &aes->left,
                    (int)aes->rounds);
            }
            (void)scratch;
            (void)ret;
            return 0;
    #endif

    #if defined(WC_AES_USE_ARMASM)
        #ifndef WOLFSSL_ARMASM_NO_HW_CRYPTO
            #ifndef __aarch64__
              #ifdef WOLFSSL_ARM32_AES_DISPATCH
            if (aes->use_aes_hw_crypto) {
                int _svr_ret = AES_CTR_encrypt_AARCH32(in, out, sz,
                    (byte*)aes->reg, (byte*)aes->key, (byte*)aes->tmp,
                    &aes->left, aes->rounds);
                RESTORE_VECTOR_REGISTERS();
                if (_svr_ret != 0) {
                    return _svr_ret;
                }
                return 0;
            }
            else
              #else
            {
                int _svr_ret = AES_CTR_encrypt_AARCH32(in, out, sz,
                    (byte*)aes->reg, (byte*)aes->key, (byte*)aes->tmp,
                    &aes->left, aes->rounds);
                RESTORE_VECTOR_REGISTERS();
                if (_svr_ret != 0) {
                    return _svr_ret;
                }
            }
              #endif /* WOLFSSL_ARM32_AES_DISPATCH */
            #else
            if (aes->use_aes_hw_crypto) {
                AES_CTR_encrypt_AARCH64(in, out, sz, (byte*)aes->reg,
                    (byte*)aes->key, (byte*)aes->tmp, &aes->left, aes->rounds);
                RESTORE_VECTOR_REGISTERS();
                return 0;
            }
            else
            #endif /* !__aarch64__ */
        #endif /* !WOLFSSL_ARMASM_NO_HW_CRYPTO */
        #if defined(__aarch64__) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || \
            defined(WOLFSSL_ARM32_AES_DISPATCH)
            {
                word32 numBlocks;
                byte* tmp = (byte*)aes->tmp + WC_AES_BLOCK_SIZE - aes->left;
                /* consume any unused bytes left in aes->tmp */
                while ((aes->left != 0) && (sz != 0)) {
                   *(out++) = *(in++) ^ *(tmp++);
                   aes->left--;
                   sz--;
                }

                /* do as many block size ops as possible */
                numBlocks = sz / WC_AES_BLOCK_SIZE;
                if (numBlocks > 0) {
                #if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON)
                #ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
                    if (sz >= 32)
                #endif
                    {
                        SAVE_VECTOR_REGISTERS(return _svr_ret;);
                        AES_CTR_encrypt_NEON(in, out,
                            numBlocks * WC_AES_BLOCK_SIZE, (byte*)aes->key,
                            aes->rounds, (byte*)aes->reg);
                        RESTORE_VECTOR_REGISTERS();
                    }
                #ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
                    else
                #endif
                #endif
                /* Base AES is only left out on AArch64 - see wc_AesCbcDecrypt.
                 */
                #if !defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP) || \
                    !defined(__aarch64__)
                    {
                        AES_CTR_encrypt(in, out, numBlocks * WC_AES_BLOCK_SIZE,
                            (byte*)aes->key, aes->rounds, (byte*)aes->reg);
                    }
                #endif

                    sz  -= numBlocks * WC_AES_BLOCK_SIZE;
                    out += numBlocks * WC_AES_BLOCK_SIZE;
                    in  += numBlocks * WC_AES_BLOCK_SIZE;
                }

                /* handle non block size remaining */
                if (sz) {
                    byte zeros[WC_AES_BLOCK_SIZE] = { 0, 0, 0, 0, 0, 0, 0, 0,
                                                      0, 0, 0, 0, 0, 0, 0, 0 };

                #if defined(__aarch64__) && \
                    !defined(WOLFSSL_ARMASM_NO_NEON) && \
                    defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP)
                    {
                        SAVE_VECTOR_REGISTERS(return _svr_ret;);
                        AES_CTR_encrypt_NEON(zeros, (byte*)aes->tmp,
                            WC_AES_BLOCK_SIZE, (byte*)aes->key, aes->rounds,
                            (byte*)aes->reg);
                        RESTORE_VECTOR_REGISTERS();
                    }
                #else
                    {
                        AES_CTR_encrypt(zeros, (byte*)aes->tmp,
                            WC_AES_BLOCK_SIZE, (byte*)aes->key, aes->rounds,
                            (byte*)aes->reg);
                    }
                #endif

                    aes->left = WC_AES_BLOCK_SIZE;
                    tmp = (byte*)aes->tmp;

                    while (sz--) {
                        *(out++) = *(in++) ^ *(tmp++);
                        aes->left--;
                    }
                }
            }
        #endif /* __aarch64__ || WOLFSSL_ARMASM_NO_HW_CRYPTO */
            return 0;
    #elif (defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
            {
                word32 numBlocks;
                byte* tmp = (byte*)aes->tmp + WC_AES_BLOCK_SIZE - aes->left;
                /* consume any unused bytes left in aes->tmp */
                while ((aes->left != 0) && (sz != 0)) {
                   *(out++) = *(in++) ^ *(tmp++);
                   aes->left--;
                   sz--;
                }

                /* do as many block size ops as possible */
                numBlocks = sz / WC_AES_BLOCK_SIZE;
                if (numBlocks > 0) {
                    AES_CTR_encrypt(in, out, numBlocks * WC_AES_BLOCK_SIZE,
                        (byte*)aes->key, aes->rounds, (byte*)aes->reg);

                    sz  -= numBlocks * WC_AES_BLOCK_SIZE;
                    out += numBlocks * WC_AES_BLOCK_SIZE;
                    in  += numBlocks * WC_AES_BLOCK_SIZE;
                }

                /* handle non block size remaining */
                if (sz) {
                    byte zeros[WC_AES_BLOCK_SIZE] = { 0, 0, 0, 0, 0, 0, 0, 0,
                                                      0, 0, 0, 0, 0, 0, 0, 0 };

                    AES_CTR_encrypt(zeros, (byte*)aes->tmp,
                        WC_AES_BLOCK_SIZE, (byte*)aes->key, aes->rounds,
                        (byte*)aes->reg);

                    aes->left = WC_AES_BLOCK_SIZE;
                    tmp = (byte*)aes->tmp;

                    while (sz--) {
                        *(out++) = *(in++) ^ *(tmp++);
                        aes->left--;
                    }
                }
            }
            return 0;
    #else
            VECTOR_REGISTERS_PUSH;

        #if defined(WOLFSSL_AESNI) && defined(WOLFSSL_X86_64_BUILD)
            if (aes->use_aesni && sz >= WC_AES_BLOCK_SIZE) {
                word32 ctrBlocks = sz / WC_AES_BLOCK_SIZE;
                word32 ctrBytes  = ctrBlocks * WC_AES_BLOCK_SIZE;
                AesCtrEncryptBlocks(in, out, ctrBytes, (byte*)aes->key,
                                    (int)aes->rounds, (byte*)aes->reg);
                in  += ctrBytes;
                out += ctrBytes;
                sz  -= ctrBytes;
                aes->left = 0;
            }
        #endif

        #if defined(HAVE_AES_ECB) && !defined(WOLFSSL_PIC32MZ_CRYPT) && \
            !defined(XTRANSFORM_AESCTRBLOCK)
            if (in != out && sz >= WC_AES_BLOCK_SIZE) {
                word32 blocks = sz / WC_AES_BLOCK_SIZE;
                byte* counter = (byte*)aes->reg;
                byte* c = out;
                while (blocks--) {
                    XMEMCPY(c, counter, WC_AES_BLOCK_SIZE);
                    c += WC_AES_BLOCK_SIZE;
                    IncrementAesCounter(counter);
                }

                /* reset number of blocks and then do encryption */
                blocks = sz / WC_AES_BLOCK_SIZE;
                ret = wc_AesEcbEncrypt(aes, out, out,
                                       WC_AES_BLOCK_SIZE * blocks);
                if (ret == 0) {
                    xorbuf(out, in, WC_AES_BLOCK_SIZE * blocks);
                    in += WC_AES_BLOCK_SIZE * blocks;
                    out += WC_AES_BLOCK_SIZE * blocks;
                    sz -= blocks * WC_AES_BLOCK_SIZE;
                }
                else {
                    ForceZero(out, WC_AES_BLOCK_SIZE * blocks);
                }
            }
            else
        #endif
            {
            #ifdef WOLFSSL_CHECK_MEM_ZERO
                wc_MemZero_Add("wc_AesCtrEncrypt scratch", scratch,
                    WC_AES_BLOCK_SIZE);
            #endif
                /* do as many block size ops as possible */
                while (sz >= WC_AES_BLOCK_SIZE) {
                #ifdef XTRANSFORM_AESCTRBLOCK
                    ret = XTRANSFORM_AESCTRBLOCK(aes, out, in);
                    if (ret != 0)
                        break;
                #else
                    ret = AesEncrypt_preFetchOpt(aes, (byte*)aes->reg,
                                                    scratch,
                                                    &did_prefetches);
                    if (ret != 0)
                        break;
                    xorbuf(scratch, in, WC_AES_BLOCK_SIZE);
                    XMEMCPY(out, scratch, WC_AES_BLOCK_SIZE);
                #endif
                    IncrementAesCounter((byte*)aes->reg);

                    out += WC_AES_BLOCK_SIZE;
                    in  += WC_AES_BLOCK_SIZE;
                    sz  -= WC_AES_BLOCK_SIZE;
                    aes->left = 0;
                }
                ForceZero(scratch, WC_AES_BLOCK_SIZE);
            }

            /* handle non block size remaining and store unused byte count in left */
            if ((ret == 0) && sz) {
                ret = AesEncrypt_preFetchOpt(aes, (byte*)aes->reg,
                                                (byte*)aes->tmp,
                                                &did_prefetches);
                if (ret == 0) {
                    IncrementAesCounter((byte*)aes->reg);
                    aes->left = WC_AES_BLOCK_SIZE - sz;
                    xorbufout(out, in, aes->tmp, sz);
                }
            }

            if (ret < 0)
                ForceZero(scratch, WC_AES_BLOCK_SIZE);

        #ifdef WOLFSSL_CHECK_MEM_ZERO
            wc_MemZero_Check(scratch, WC_AES_BLOCK_SIZE);
        #endif

            VECTOR_REGISTERS_POP;

            return ret;
    #endif
        }

        int wc_AesCtrSetKey(Aes* aes, const byte* key, word32 len,
                                        const byte* iv, int dir)
        {
            if (aes == NULL) {
                return BAD_FUNC_ARG;
            }
            if (len > sizeof(aes->key)) {
                return BAD_FUNC_ARG;
            }

            return wc_AesSetKey(aes, key, len, iv, dir);
        }

    #endif /* NEED_AES_CTR_SOFT */

#endif /* WOLFSSL_AES_COUNTER */

#ifndef WC_AES_HAVE_PREFETCH_ARG
    #ifndef AesEncrypt_preFetchOpt
        #define AesEncrypt_preFetchOpt(aes, inBlock, outBlock, do_preFetch) \
            wc_AesEncrypt(aes, inBlock, outBlock)
    #endif
    #ifndef AesDecrypt_preFetchOpt
        #define AesDecrypt_preFetchOpt(aes, inBlock, outBlock, do_preFetch) \
            wc_AesDecrypt(aes, inBlock, outBlock)
    #endif
#endif

/*
 * The IV for AES GCM and CCM, stored in struct Aes's member reg, is comprised
 * of two parts in order:
 *   1. The fixed field which may be 0 or 4 bytes long. In TLS, this is set
 *      to the implicit IV.
 *   2. The explicit IV is generated by wolfCrypt. It needs to be managed
 *      by wolfCrypt to ensure the IV is unique for each call to encrypt.
 * The IV may be a 96-bit random value, or the 32-bit fixed value and a
 * 64-bit set of 0 or random data. The final 32-bits of reg is used as a
 * block counter during the encryption.
 */

#if (defined(HAVE_AESGCM) && !defined(WC_NO_RNG)) || defined(HAVE_AESCCM)
static WC_INLINE void IncCtr(byte* ctr, word32 ctrSz)
{
    while (ctrSz > 0) {
        ctrSz--;
        /* See IncrementAesCounter() on why this masks to an octet. */
        ctr[ctrSz] = WC_OCTET(ctr[ctrSz] + 1);
        if (ctr[ctrSz] != 0)
            break;
    }
}
#endif /* HAVE_AESGCM || HAVE_AESCCM */

#ifdef HAVE_AESGCM
/* Count one use of the internal IV. Once the limit is reached every call
 * fails until a new IV is set. (SP 800-38D 8.3) */
static WARN_UNUSED_RESULT WC_INLINE int GcmCountInvocation(Aes* aes)
{
    if (aes->invokeCtr[0] == 0xFFFFFFFF && aes->invokeCtr[1] == 0xFFFFFFFF)
        return AES_GCM_OVERFLOW_E;
    aes->invokeCtr[0]++;
    if (aes->invokeCtr[0] == 0)
        aes->invokeCtr[1]++;
    return 0;
}
#endif /* HAVE_AESGCM */


#ifdef HAVE_AESGCM

typedef union GcmScratch {
    byte b[2 * WC_AES_BLOCK_SIZE];
    word32 w32[2 * WC_AES_BLOCK_SIZE / sizeof(word32)];
#ifdef WORD64_AVAILABLE
    word64 w64[2 * WC_AES_BLOCK_SIZE / sizeof(word64)];
#endif
} GcmScratch;

#ifdef WOLFSSL_AESGCM_STREAM
    /* Access initialization counter data. */
    #define AES_INITCTR(aes)        ((aes)->streamData + 0 * WC_AES_BLOCK_SIZE)
    /* Access counter data. */
    #define AES_COUNTER(aes)        ((aes)->streamData + 1 * WC_AES_BLOCK_SIZE)
    /* Access tag data. */
    #define AES_TAG(aes)            ((aes)->streamData + 2 * WC_AES_BLOCK_SIZE)
    /* Access last GHASH block. */
    #define AES_LASTGBLOCK(aes)     ((aes)->streamData + 3 * WC_AES_BLOCK_SIZE)
    /* Access last encrypted block. */
    #define AES_LASTBLOCK(aes)      ((aes)->streamData + 4 * WC_AES_BLOCK_SIZE)
    #define AES_STREAM_DATA_SZ      (5 * WC_AES_BLOCK_SIZE)

    #define GHASH_ONE_BLOCK     GHASH_ONE_BLOCK_SW
#endif

#if defined(HAVE_COLDFIRE_SEC)
    #error "Coldfire SEC doesn't currently support AES-GCM mode"

#endif

#if defined(WOLFSSL_AFALG)
    /* implemented in wolfcrypt/src/port/afalg/afalg_aes.c */

#elif defined(WOLFSSL_KCAPI_AES)
    /* implemented in wolfcrypt/src/port/kcapi/kcapi_aes.c */

#elif defined(WOLFSSL_DEVCRYPTO_AES)
    /* implemented in wolfcrypt/src/port/devcrypt/devcrypto_aes.c */

#else /* software + AESNI implementation */

#if !defined(FREESCALE_LTC_AES_GCM)
#if (!(defined(__aarch64__) && defined(WC_AES_USE_ARMASM))) || \
    defined(WOLFSSL_AESGCM_STREAM)
static WC_INLINE void IncrementGcmCounter(byte* inOutCtr)
{
    int i;

    /* in network byte order so start at end and work back */
    for (i = WC_AES_BLOCK_SIZE - 1; i >= WC_AES_BLOCK_SIZE - CTR_SZ; i--) {
        /* See IncrementAesCounter() on why this masks to an octet. */
        inOutCtr[i] = WC_OCTET(inOutCtr[i] + 1);
        if (inOutCtr[i] != 0)  /* we're done unless we overflow */
            return;
    }
}
#endif
#endif /* !FREESCALE_LTC_AES_GCM */

/* Alignment for the GHASH tag held on the stack.
 *
 * The tag is a byte array to the C code, but the assembly implementations
 * transfer it a machine word at a time - the AArch32 and Thumb-2
 * GCM_gmult_len write it back with stm, which faults on an unaligned address
 * whatever SCTLR.A says - so it has to be aligned to the word size of the
 * platform rather than left at the natural alignment of a byte array. */
#ifdef WC_64BIT_CPU
    #define ALIGN_GCM_TAG   ALIGN8
#else
    #define ALIGN_GCM_TAG   ALIGN4
#endif

/* WC_AES_GCM_GMULT_CACHE_RESIST and the default GHASH implementation are
 * decided in settings.h, as the Gcm layout and the assembly depend on them. */

#if defined(GCM_INT_MUL) && (defined(GCM_SMALL) || defined(GCM_TABLE) || \
    defined(GCM_TABLE_4BIT) || defined(GCM_WORD32) || defined(GCM_WORD64))
    #error "GCM_INT_MUL can't be combined with another GHASH implementation:" \
           " GCM_SMALL, GCM_TABLE, GCM_TABLE_4BIT, GCM_WORD32 or GCM_WORD64" \
           " (WOLFSSL_ARMASM selects GCM_TABLE_4BIT)"
#endif

/* The GCM_INT_MUL multiply width chosen in aes.h also limits POLYVAL's
 * multiplies on the secret key: GCM_IM_32 (or GCM_INT_MUL_32_ONLY) allows
 * 32x32->32 multiplies only, GCM_IM_32W no 64x64 multiplies. */
#if defined(GCM_INT_MUL_32_ONLY) || defined(GCM_IM_32)
    #define WC_POLYVAL_MUL_32_ONLY
#endif
#if defined(WC_POLYVAL_MUL_32_ONLY) || defined(GCM_IM_32W)
    #define WC_POLYVAL_NO_MUL_64
#endif

/* ARMv7E-M (e.g. Cortex-M4/M7; the compiler can't tell them apart) and
 * ARMv8-M/v8.1-M Mainline with DSP (e.g. Cortex-M33/M35P/M55/M85): UMULL is
 * single cycle and constant time, and the POLYVAL integer multiply is as fast
 * as the 4-bit table (estimated on Cortex-M4/M33/M55; Cortex-M7 within 1%).
 * Not without DSP (WC_GCM_IM_32_ONLY_CPU), or when wide multiplies are not to
 * be used (WC_POLYVAL_MUL_32_ONLY): 32x32->32 multiplies only there, slower
 * than the table. */
#if (defined(__ARM_ARCH_7EM__) || defined(__TARGET_ARCH_7E_M) || \
     defined(__ARM_ARCH_8M_MAIN__) || defined(__ARM_ARCH_8_1M_MAIN__)) && \
    !defined(WC_GCM_IM_32_ONLY_CPU) && !defined(WC_POLYVAL_MUL_32_ONLY)
    #define WC_POLYVAL_W32_INT_MUL_CPU
#endif

/* 64-bit CPUs whose 64x64 multiply is constant time (as for GCM_IM_64; not
 * with WC_POLYVAL_NO_MUL_64): the POLYVAL integer multiply is the fastest
 * software multiply there. */
#if defined(WORD64_AVAILABLE) && defined(WC_64BIT_CPU) && \
    !defined(WC_GCM_MUL_VAR_TIME) && !defined(WC_POLYVAL_NO_MUL_64) && \
    !defined(WOLFSSL_CORTEX_A55) && !defined(WOLFSSL_CORTEX_A53)
    #define WC_POLYVAL_W64_INT_MUL_CPU
#endif

#if defined(WC_POLYVAL_W64_TABLE) || defined(WC_POLYVAL_W64_INT_MUL) || \
    defined(WC_POLYVAL_W64_BIT) || defined(WC_POLYVAL_W32_TABLE) || \
    defined(WC_POLYVAL_W32_INT_MUL) || defined(WC_POLYVAL_W32_MASKED) || \
    defined(WC_POLYVAL_W32_BIT)
    #define WC_POLYVAL_CHOSEN
#endif

/* AES-GCM-SIV software POLYVAL multiply. Not chosen here for GCM_SMALL, or
 * when the compiled GCM_INT_MUL GHASH was chosen explicitly or no POLYVAL
 * integer multiply suits the CPU: those POLYVALs reuse the GHASH multiply.
 * Define one of these to choose; otherwise:
 *  - a GHASH chosen explicitly (configure --enable-aesgcm=..., CMake
 *    WOLFSSL_AESGCM=..., or a GCM_* define - not WC_GCM_GHASH_DEFAULT) picks
 *    the POLYVAL of the same kind: GCM_TABLE/GCM_TABLE_4BIT the 4-bit table
 *    (word64 when a 64-bit type is available), GCM_WORD64 and GCM_WORD32
 *    bit-serial;
 *  - else 64-bit CPUs whose 64-bit multiply is constant time
 *    (WC_POLYVAL_W64_INT_MUL_CPU) use the integer multiply, the fastest
 *    there;
 *  - else ARMv7E-M and ARMv8-M Mainline with DSP (WC_POLYVAL_W32_INT_MUL_CPU)
 *    use the 32-bit integer multiply, cache-attack resistant at the speed
 *    of the table;
 *  - else (other 32-bit CPUs) the 4-bit table, unless the GHASH is to be
 *    cache-attack resistant (WC_AES_GCM_GMULT_CACHE_RESIST): then the
 *    GCM_INT_MUL GHASH multiply when that is compiled (the default), else
 *    the integer multiply, or bit-serial where the CPU multiply may be
 *    variable time (WC_GCM_MUL_VAR_TIME).
 * word64 (needs a 64-bit type):
 *  - WC_POLYVAL_W64_TABLE:   Shoup 4-bit table (256 bytes per key). Table
 *                            index derived from the running sum: not
 *                            cache-attack resistant.
 *  - WC_POLYVAL_W64_INT_MUL: carry-less multiply from 64x64 integer
 *                            multiplies, shared with the GCM_INT_MUL GHASH
 *                            (GcmIntMul64). Constant time if the multiply is.
 *  - WC_POLYVAL_W64_BIT:     bit-serial masked shift-and-add. Constant time,
 *                            no multiplies or table.
 * word32:
 *  - WC_POLYVAL_W32_TABLE:   Shoup 4-bit table. Not cache-attack resistant.
 *  - WC_POLYVAL_W32_INT_MUL: carry-less multiply from 32-bit integer
 *                            multiplies, shared with the GCM_INT_MUL GHASH
 *                            (GcmIntMul32x4). Constant time if the multiply
 *                            is.
 *  - WC_POLYVAL_W32_MASKED:  the 4-bit table, every entry read and the one
 *                            needed kept by mask; reduction computed.
 *                            Constant time, no multiplies.
 *  - WC_POLYVAL_W32_BIT:     bit-serial masked shift-and-add. Constant time,
 *                            no multiplies or table. */
#if defined(WOLFSSL_AESGCM_SIV) && !defined(GCM_SMALL) && \
    (!defined(GCM_INT_MUL) || defined(FREESCALE_LTC_AES_GCM) || \
     defined(WC_POLYVAL_CHOSEN) || \
     (defined(WC_GCM_GHASH_DEFAULT) && \
      (defined(WC_POLYVAL_W64_INT_MUL_CPU) || \
       defined(WC_POLYVAL_W32_INT_MUL_CPU))))
    #if (defined(WC_POLYVAL_W64_TABLE) + defined(WC_POLYVAL_W64_INT_MUL) + \
         defined(WC_POLYVAL_W64_BIT) + defined(WC_POLYVAL_W32_TABLE) + \
         defined(WC_POLYVAL_W32_INT_MUL) + defined(WC_POLYVAL_W32_MASKED) + \
         defined(WC_POLYVAL_W32_BIT)) > 1
        #error "Define at most one WC_POLYVAL_W64_* or WC_POLYVAL_W32_*"
    #elif (defined(WC_POLYVAL_W64_TABLE) || \
           defined(WC_POLYVAL_W64_INT_MUL) || \
           defined(WC_POLYVAL_W64_BIT)) && !defined(WORD64_AVAILABLE)
        #error "WC_POLYVAL_W64_* needs a 64-bit type (WORD64_AVAILABLE)"
    #elif !defined(WC_POLYVAL_W64_TABLE) && \
          !defined(WC_POLYVAL_W64_INT_MUL) && \
          !defined(WC_POLYVAL_W64_BIT) && !defined(WC_POLYVAL_W32_TABLE) && \
          !defined(WC_POLYVAL_W32_INT_MUL) && \
          !defined(WC_POLYVAL_W32_MASKED) && !defined(WC_POLYVAL_W32_BIT)
        /* GCM_WORD32/GCM_WORD64 first: WOLFSSL_ARMASM adds GCM_TABLE_4BIT
         * (for its asm GHASH) to an explicit word choice. */
        #if !defined(WC_GCM_GHASH_DEFAULT) && defined(GCM_WORD64) && \
            defined(WORD64_AVAILABLE) && !defined(GCM_WORD32)
            #define WC_POLYVAL_W64_BIT
        #elif !defined(WC_GCM_GHASH_DEFAULT) && \
              (defined(GCM_WORD32) || defined(GCM_WORD64))
            #define WC_POLYVAL_W32_BIT
        #elif !defined(WC_GCM_GHASH_DEFAULT) && \
              (defined(GCM_TABLE) || defined(GCM_TABLE_4BIT))
            #ifdef WORD64_AVAILABLE
                #define WC_POLYVAL_W64_TABLE
            #else
                #define WC_POLYVAL_W32_TABLE
            #endif
        #elif defined(WC_POLYVAL_W64_INT_MUL_CPU)
            #define WC_POLYVAL_W64_INT_MUL
        #elif defined(WC_POLYVAL_W32_INT_MUL_CPU) && \
              !defined(WC_GCM_MUL_VAR_TIME)
            #define WC_POLYVAL_W32_INT_MUL
        #elif !defined(WC_AES_GCM_GMULT_CACHE_RESIST)
            #define WC_POLYVAL_W32_TABLE
        #elif defined(WC_GCM_MUL_VAR_TIME)
            #define WC_POLYVAL_W32_BIT
        #else
            #define WC_POLYVAL_W32_INT_MUL
        #endif
    #endif
    #if defined(WC_POLYVAL_W64_TABLE) || defined(WC_POLYVAL_W64_INT_MUL) || \
        defined(WC_POLYVAL_W64_BIT)
        #define WC_POLYVAL_W64
    #else
        #define WC_POLYVAL_W32
    #endif
#endif

/* Shared 64-bit carry-less multiply: the GCM_INT_MUL GHASH on 64-bit CPUs
 * (GCM_IM_64) and the word64 AES-GCM-SIV POLYVAL (WC_POLYVAL_W64_INT_MUL).
 *
 * A carry-less multiply is done with ordinary multiplies on the operands split
 * into four interleaved bit-sets (every fourth bit): no result bit gets enough
 * terms for a carry to reach the next bit of the same set. No tables, and no
 * branches or memory addresses that depend on the operands, so it is
 * cache-attack resistant provided the CPU's 64-bit multiply is constant time.
 */
#if (defined(GCM_INT_MUL) && defined(GCM_IM_64) && \
     !defined(FREESCALE_LTC_AES_GCM)) || \
    (defined(WC_POLYVAL_W64) && defined(WC_POLYVAL_W64_INT_MUL))
#define GCM_IM_B0   W64LIT(0x1111111111111111)
#define GCM_IM_B1   W64LIT(0x2222222222222222)
#define GCM_IM_B2   W64LIT(0x4444444444444444)
#define GCM_IM_B3   W64LIT(0x8888888888888888)

/* Low 64 bits of the carry-less product of x and y (at most 16 terms per
 * bit). */
static WC_INLINE word64 GcmIntMulLo(word64 x, word64 y)
{
    word64 x0 = x & GCM_IM_B0;
    word64 x1 = x & GCM_IM_B1;
    word64 x2 = x & GCM_IM_B2;
    word64 x3 = x & GCM_IM_B3;
    word64 y0 = y & GCM_IM_B0;
    word64 y1 = y & GCM_IM_B1;
    word64 y2 = y & GCM_IM_B2;
    word64 y3 = y & GCM_IM_B3;
    word64 z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
    word64 z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
    word64 z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
    word64 z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);

    return (z0 & GCM_IM_B0) | (z1 & GCM_IM_B1) | (z2 & GCM_IM_B2) |
           (z3 & GCM_IM_B3);
}

/* Reverse the order of the bits in a 64-bit word. */
static WC_INLINE word64 GcmBitRev(word64 x)
{
    x = ((x & W64LIT(0x5555555555555555)) << 1) |
        ((x >> 1) & W64LIT(0x5555555555555555));
    x = ((x & W64LIT(0x3333333333333333)) << 2) |
        ((x >> 2) & W64LIT(0x3333333333333333));
    x = ((x & W64LIT(0x0f0f0f0f0f0f0f0f)) << 4) |
        ((x >> 4) & W64LIT(0x0f0f0f0f0f0f0f0f));
    return ByteReverseWord64(x);
}

/* (x[0]:x[1]) = (a1:a0) * H in GF(2^128), GCM's reflected bit order (the
 * most-significant bit of a1 is the x^0 coefficient).
 *
 * @param [out] x   Product: x[0] the high word, x[1] the low word.
 * @param [in]  a1  High word of the multiplicand.
 * @param [in]  a0  Low word of the multiplicand.
 * @param [in]  w   H as { H.hi, H.lo, rev(H.hi), rev(H.lo) }, where rev() is
 *                  GcmBitRev().
 */
static WC_INLINE void GcmIntMul64(word64* x, word64 a1, word64 a0,
    const word64* w)
{
    word64 a2 = a0 ^ a1;
    word64 b1 = w[0];
    word64 b0 = w[1];
    word64 b2 = b0 ^ b1;
    word64 b1r = w[2];
    word64 b0r = w[3];
    word64 b2r = b0r ^ b1r;
    word64 z0, z1, z2, z0h, z1h, z2h;
    word64 v0, v1, v2, v3;

    /* Karatsuba: low and high 64 bits of a0*b0, a1*b1, (a0^a1)*(b0^b1). */
    z0  = GcmIntMulLo(a0, b0);
    z1  = GcmIntMulLo(a1, b1);
    z2  = GcmIntMulLo(a2, b2);
    z0h = GcmBitRev(GcmIntMulLo(GcmBitRev(a0), b0r)) >> 1;
    z1h = GcmBitRev(GcmIntMulLo(GcmBitRev(a1), b1r)) >> 1;
    z2h = GcmBitRev(GcmIntMulLo(GcmBitRev(a2), b2r)) >> 1;
    z2  ^= z0 ^ z1;
    z2h ^= z0h ^ z1h;

    /* 256-bit product v3:v2:v1:v0. */
    v0 = z0;
    v1 = z0h ^ z2;
    v2 = z1 ^ z2h;
    v3 = z1h;

    /* Reflected bit order: shift the 255-bit product left by one. */
    v3 = (v3 << 1) | (v2 >> 63);
    v2 = (v2 << 1) | (v1 >> 63);
    v1 = (v1 << 1) | (v0 >> 63);
    v0 <<= 1;

    /* Reduce: fold v0 then v1 using x^128 = x^7 + x^2 + x + 1. */
    v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
    v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
    v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
    v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);

    x[0] = v3;
    x[1] = v2;
}
#undef GCM_IM_B0
#undef GCM_IM_B1
#undef GCM_IM_B2
#undef GCM_IM_B3
#endif /* (GCM_INT_MUL && GCM_IM_64) || WC_POLYVAL_W64_INT_MUL */

/* Shared 32-bit carry-less multiply: the GCM_INT_MUL GHASH on 32-bit CPUs
 * (GCM_IM_32W, GCM_IM_32) and the word32 AES-GCM-SIV POLYVAL
 * (WC_POLYVAL_W32_INT_MUL). Two levels of Karatsuba give nine 32x32 products.
 *  - WC_GCM_IM32_WIDE: 32x32->64 multiplies (e.g. UMULL), as GCM_IM_32W.
 *  - otherwise: 32x32->32 multiplies only, the high halves from bit-reversed
 *    operands, as GCM_IM_32.
 * Cache-attack resistant provided the CPU's multiply is constant time. */
#if defined(GCM_INT_MUL) && !defined(GCM_IM_64) && \
    !defined(FREESCALE_LTC_AES_GCM)
    #define WC_GCM_IM32
    #ifdef GCM_IM_32W
        #define WC_GCM_IM32_WIDE
    #endif
#elif defined(WC_POLYVAL_W32) && defined(WC_POLYVAL_W32_INT_MUL)
    #define WC_GCM_IM32
    /* Same choice as aes.h makes between GCM_IM_32W and GCM_IM_32. */
    #if defined(WORD64_AVAILABLE) && !defined(WC_16BIT_CPU) && \
        !defined(WC_GCM_IM_32_ONLY_CPU) && !defined(WC_POLYVAL_MUL_32_ONLY)
        #define WC_GCM_IM32_WIDE
    #endif
#endif

#ifdef WC_GCM_IM32
#define GCM_IM_B0   0x11111111U
#define GCM_IM_B1   0x22222222U
#define GCM_IM_B2   0x44444444U
#define GCM_IM_B3   0x88888888U

#ifdef WC_GCM_IM32_WIDE
/* Full 64-bit carry-less product of x and y (at most 8 terms per bit).
 * Requires a constant-time 32x32->64 multiply. */
static WC_INLINE word64 GcmIntMul32(word32 x, word32 y)
{
    word32 x0 = x & GCM_IM_B0;
    word32 x1 = x & GCM_IM_B1;
    word32 x2 = x & GCM_IM_B2;
    word32 x3 = x & GCM_IM_B3;
    word32 y0 = y & GCM_IM_B0;
    word32 y1 = y & GCM_IM_B1;
    word32 y2 = y & GCM_IM_B2;
    word32 y3 = y & GCM_IM_B3;
    word64 z0 = ((word64)x0 * y0) ^ ((word64)x1 * y3) ^
                ((word64)x2 * y2) ^ ((word64)x3 * y1);
    word64 z1 = ((word64)x0 * y1) ^ ((word64)x1 * y0) ^
                ((word64)x2 * y3) ^ ((word64)x3 * y2);
    word64 z2 = ((word64)x0 * y2) ^ ((word64)x1 * y1) ^
                ((word64)x2 * y0) ^ ((word64)x3 * y3);
    word64 z3 = ((word64)x0 * y3) ^ ((word64)x1 * y2) ^
                ((word64)x2 * y1) ^ ((word64)x3 * y0);

    return (z0 & W64LIT(0x1111111111111111)) |
           (z1 & W64LIT(0x2222222222222222)) |
           (z2 & W64LIT(0x4444444444444444)) |
           (z3 & W64LIT(0x8888888888888888));
}
#else
/* Low 32 bits of the carry-less product of x and y (at most 8 terms per bit).
 * Uses only 32x32->32 multiplies. */
static WC_INLINE word32 GcmIntMulLo32(word32 x, word32 y)
{
    word32 x0 = x & GCM_IM_B0;
    word32 x1 = x & GCM_IM_B1;
    word32 x2 = x & GCM_IM_B2;
    word32 x3 = x & GCM_IM_B3;
    word32 y0 = y & GCM_IM_B0;
    word32 y1 = y & GCM_IM_B1;
    word32 y2 = y & GCM_IM_B2;
    word32 y3 = y & GCM_IM_B3;
    word32 z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
    word32 z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
    word32 z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
    word32 z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);

    return (word32)((z0 & GCM_IM_B0) | (z1 & GCM_IM_B1) | (z2 & GCM_IM_B2) |
                    (z3 & GCM_IM_B3));
}

/* Reverse the order of the bits in a 32-bit word. */
static WC_INLINE word32 GcmBitRev32(word32 x)
{
    x = ((x & 0x55555555U) << 1) | ((x >> 1) & 0x55555555U);
    x = ((x & 0x33333333U) << 2) | ((x >> 2) & 0x33333333U);
    x = ((x & 0x0f0f0f0fU) << 4) | ((x >> 4) & 0x0f0f0f0fU);
    return ByteReverseWord32(x);
}
#endif /* WC_GCM_IM32_WIDE */

/* Nine Karatsuba operands from four words, least significant word first:
 *   0..3: w0 w1 w2 w3, 4: w0^w1, 5: w2^w3, 6: w0^w2, 7: w1^w3, 8: 6^7 */
#define GCM_IM_KARATSUBA_OPS(o, w)                                  \
    do {                                                            \
        (o)[0] = (w)[0]; (o)[1] = (w)[1];                           \
        (o)[2] = (w)[2]; (o)[3] = (w)[3];                           \
        (o)[4] = (w)[0] ^ (w)[1];                                   \
        (o)[5] = (w)[2] ^ (w)[3];                                   \
        (o)[6] = (w)[0] ^ (w)[2];                                   \
        (o)[7] = (w)[1] ^ (w)[3];                                   \
        (o)[8] = (o)[6] ^ (o)[7];                                   \
    } while (0)

/* Combine products l, h and middle m (each two words in c) into a 128-bit
 * product o of a 64x64 multiply. */
#define GCM_IM_K64(o, c, l, h, m)                                   \
    do {                                                            \
        word32 m0_ = (c)[2*(m)]   ^ (c)[2*(l)]   ^ (c)[2*(h)];      \
        word32 m1_ = (c)[2*(m)+1] ^ (c)[2*(l)+1] ^ (c)[2*(h)+1];    \
        (o)[0] = (c)[2*(l)];                                        \
        (o)[1] = (c)[2*(l)+1] ^ m0_;                                \
        (o)[2] = (c)[2*(h)]   ^ m1_;                                \
        (o)[3] = (c)[2*(h)+1];                                      \
    } while (0)

/* Words of H prepared by GcmIm32PrepKey(). */
#ifdef WC_GCM_IM32_WIDE
    #define GCM_IM32_KEY_WORDS  9
#else
    #define GCM_IM32_KEY_WORDS  18
#endif

/* GcmIntMul32x4() scratch. Its contents (partial products of the data with H)
 * reveal H, so the caller clears it once its hash operation is done. */
typedef struct GcmIm32Scratch {
    word32 w[4];
    word32 a[9];
    word32 c[18];
    word32 p0[4];
    word32 p1[4];
    word32 p2[4];
    word32 v[8];
#ifndef WC_GCM_IM32_WIDE
    word32 ar[9];
#endif
} GcmIm32Scratch;

/* Prepare H for GcmIntMul32x4(): b[0..8] = Karatsuba operands of H and, for
 * 32x32->32 multiplies, b[9..17] = those of the bit-reversed H words.
 *
 * @param [out]     b  GCM_IM32_KEY_WORDS words of prepared H.
 * @param [in, out] w  H as four words, least significant first. Overwritten.
 */
static WC_INLINE void GcmIm32PrepKey(word32* b, word32* w)
{
    GCM_IM_KARATSUBA_OPS(b, w);
#ifndef WC_GCM_IM32_WIDE
    {
        int i;
        for (i = 0; i < 4; i++) {
            w[i] = GcmBitRev32(w[i]);
        }
    }
    GCM_IM_KARATSUBA_OPS(b + 9, w);
#endif
}

/* x = s->w * H in GF(2^128), GCM's reflected bit order.
 *
 * @param [out]     x  Product as four words, most significant first.
 * @param [in]      b  H as prepared by GcmIm32PrepKey().
 * @param [in, out] s  Scratch; s->w is the multiplicand as four words, least
 *                     significant first.
 */
static WC_INLINE void GcmIntMul32x4(word32* x, const word32* b,
    GcmIm32Scratch* WC_RESTRICT s)
{
    word32* w = s->w;
    word32* a = s->a;
    word32* c = s->c;
    word32* p0 = s->p0;
    word32* p1 = s->p1;
    word32* p2 = s->p2;
    word32* v = s->v;
    int i;
#ifndef WC_GCM_IM32_WIDE
    const word32* br = b + 9;
    word32* ar = s->ar;
#endif

    GCM_IM_KARATSUBA_OPS(a, w);
#ifndef WC_GCM_IM32_WIDE
    for (i = 0; i < 4; i++) {
        w[i] = GcmBitRev32(a[i]);
    }
    GCM_IM_KARATSUBA_OPS(ar, w);
#endif

    /* c[2i] = low, c[2i+1] = high word of the 64-bit product of pair i. */
    for (i = 0; i < 9; i++) {
    #ifdef WC_GCM_IM32_WIDE
        word64 p = GcmIntMul32(a[i], b[i]);
        c[2 * i]     = (word32)p;
        c[2 * i + 1] = (word32)(p >> 32);
    #else
        c[2 * i]     = GcmIntMulLo32(a[i], b[i]);
        c[2 * i + 1] = GcmBitRev32(GcmIntMulLo32(ar[i], br[i])) >> 1;
    #endif
    }

    /* 64x64 products: (w1:w0)(..), (w3:w2)(..), middle (w1^w3:w0^w2)(..). */
    GCM_IM_K64(p0, c, 0, 1, 4);
    GCM_IM_K64(p1, c, 2, 3, 5);
    GCM_IM_K64(p2, c, 6, 7, 8);
    /* 128x128 Karatsuba: middle term at word 2. */
    for (i = 0; i < 4; i++) {
        p2[i] ^= p0[i] ^ p1[i];
    }
    v[0] = p0[0];
    v[1] = p0[1];
    v[2] = p0[2] ^ p2[0];
    v[3] = p0[3] ^ p2[1];
    v[4] = p1[0] ^ p2[2];
    v[5] = p1[1] ^ p2[3];
    v[6] = p1[2];
    v[7] = p1[3];

    /* Reflected bit order: shift the 255-bit product left by one. */
    for (i = 7; i > 0; i--) {
        v[i] = (v[i] << 1) | (v[i - 1] >> 31);
    }
    v[0] <<= 1;

    /* Reduce: fold words 0..3 (highest degrees) using
     * x^128 = x^7 + x^2 + x + 1. */
    for (i = 0; i < 4; i++) {
        word32 t = v[i];
        v[i + 4] ^= t ^ (t >> 1) ^ (t >> 2) ^ (t >> 7);
        v[i + 3] ^= (t << 31) ^ (t << 30) ^ (t << 25);
    }

    for (i = 0; i < 4; i++) {
        x[i] = v[7 - i];
    }
}
#undef GCM_IM_KARATSUBA_OPS
#undef GCM_IM_K64
#endif /* WC_GCM_IM32 */

#if defined(GCM_SMALL) || defined(GCM_TABLE) || defined(GCM_TABLE_4BIT) || \
    defined(GCM_INT_MUL)

static WC_INLINE void FlattenSzInBits(byte* buf, word32 sz)
{
    /* Multiply the sz by 8.  CHAR_BIT * sizeof, not 8 * sizeof: sizeof counts
     * cells, so the latter is a 16-bit width where CHAR_BIT == 16. */
    word32 szHi = (sz >> (CHAR_BIT * sizeof(sz) - 3));
    sz <<= 3;

    /* WC_OCTET, not (byte): the cast keeps the full cell where CHAR_BIT != 8,
     * so a 60-octet ciphertext (480 bits) would store 0x1E0 in buf[7]. */
    buf[0] = WC_OCTET(szHi >> 24);
    buf[1] = WC_OCTET(szHi >> 16);
    buf[2] = WC_OCTET(szHi >>  8);
    buf[3] = WC_OCTET(szHi);
    buf[4] = WC_OCTET(sz >> 24);
    buf[5] = WC_OCTET(sz >> 16);
    buf[6] = WC_OCTET(sz >>  8);
    buf[7] = WC_OCTET(sz);
}

#endif /* GCM_SMALL || GCM_TABLE || GCM_TABLE_4BIT || GCM_INT_MUL */

#if defined(GCM_SMALL) || defined(GCM_TABLE) || defined(GCM_TABLE_4BIT)

static WC_INLINE void RIGHTSHIFTX(byte* x)
{
    int i;
    int carryIn = 0;
    volatile byte borrow = (byte)((0x00U - (x[15] & 0x01U)) & 0xE1U);

    for (i = 0; i < WC_AES_BLOCK_SIZE; i++) {
        int carryOut = (x[i] & 0x01) << 7;
        x[i] = (byte) ((x[i] >> 1) | carryIn);
        carryIn = carryOut;
    }
    x[0] ^= borrow;
}

#endif /* defined(GCM_SMALL) || defined(GCM_TABLE) || defined(GCM_TABLE_4BIT) */


#ifdef GCM_TABLE

void GenerateM0(Gcm* gcm)
{
    int i, j;
    byte (*m)[WC_AES_BLOCK_SIZE] = gcm->M0;

    XMEMCPY(m[128], gcm->H, WC_AES_BLOCK_SIZE);

    for (i = 64; i > 0; i /= 2) {
        XMEMCPY(m[i], m[i*2], WC_AES_BLOCK_SIZE);
        RIGHTSHIFTX(m[i]);
    }

    for (i = 2; i < 256; i *= 2) {
        for (j = 1; j < i; j++) {
            XMEMCPY(m[i+j], m[i], WC_AES_BLOCK_SIZE);
            xorbuf(m[i+j], m[j], WC_AES_BLOCK_SIZE);
        }
    }

#if defined(WOLFSSL_PPC64_ASM)
    for (i = 1; i < 256; i++) {
        word64* m64 = (word64*)gcm->M0[i];
        m64[0] = ByteReverseWord64(m64[0]);
        m64[1] = ByteReverseWord64(m64[1]);
    }
#endif
    XMEMSET(m[0], 0, WC_AES_BLOCK_SIZE);
}

#elif defined(GCM_TABLE_4BIT)

#if !defined(WC_16BIT_CPU)
static WC_INLINE void Shift4_M0(byte *r8, byte *z8)
{
    int i;
    for (i = 15; i > 0; i--)
        r8[i] = (byte)(z8[i-1] << 4) | (byte)(z8[i] >> 4);
    r8[0] = (byte)(z8[0] >> 4);
}
#endif

void GenerateM0(Gcm* gcm)
{
#if !defined(WC_16BIT_CPU)
    int i;
#endif
    byte (*m)[WC_AES_BLOCK_SIZE] = gcm->M0;

    /* 0 times -> 0x0 */
    XMEMSET(m[0x0], 0, WC_AES_BLOCK_SIZE);
    /* 1 times -> 0x8 */
    XMEMCPY(m[0x8], gcm->H, WC_AES_BLOCK_SIZE);
    /* 2 times -> 0x4 */
    XMEMCPY(m[0x4], m[0x8], WC_AES_BLOCK_SIZE);
    RIGHTSHIFTX(m[0x4]);
    /* 4 times -> 0x2 */
    XMEMCPY(m[0x2], m[0x4], WC_AES_BLOCK_SIZE);
    RIGHTSHIFTX(m[0x2]);
    /* 8 times -> 0x1 */
    XMEMCPY(m[0x1], m[0x2], WC_AES_BLOCK_SIZE);
    RIGHTSHIFTX(m[0x1]);

    /* 0x3 */
    XMEMCPY(m[0x3], m[0x2], WC_AES_BLOCK_SIZE);
    xorbuf (m[0x3], m[0x1], WC_AES_BLOCK_SIZE);

    /* 0x5 -> 0x7 */
    XMEMCPY(m[0x5], m[0x4], WC_AES_BLOCK_SIZE);
    xorbuf (m[0x5], m[0x1], WC_AES_BLOCK_SIZE);
    XMEMCPY(m[0x6], m[0x4], WC_AES_BLOCK_SIZE);
    xorbuf (m[0x6], m[0x2], WC_AES_BLOCK_SIZE);
    XMEMCPY(m[0x7], m[0x4], WC_AES_BLOCK_SIZE);
    xorbuf (m[0x7], m[0x3], WC_AES_BLOCK_SIZE);

    /* 0x9 -> 0xf */
    XMEMCPY(m[0x9], m[0x8], WC_AES_BLOCK_SIZE);
    xorbuf (m[0x9], m[0x1], WC_AES_BLOCK_SIZE);
    XMEMCPY(m[0xa], m[0x8], WC_AES_BLOCK_SIZE);
    xorbuf (m[0xa], m[0x2], WC_AES_BLOCK_SIZE);
    XMEMCPY(m[0xb], m[0x8], WC_AES_BLOCK_SIZE);
    xorbuf (m[0xb], m[0x3], WC_AES_BLOCK_SIZE);
    XMEMCPY(m[0xc], m[0x8], WC_AES_BLOCK_SIZE);
    xorbuf (m[0xc], m[0x4], WC_AES_BLOCK_SIZE);
    XMEMCPY(m[0xd], m[0x8], WC_AES_BLOCK_SIZE);
    xorbuf (m[0xd], m[0x5], WC_AES_BLOCK_SIZE);
    XMEMCPY(m[0xe], m[0x8], WC_AES_BLOCK_SIZE);
    xorbuf (m[0xe], m[0x6], WC_AES_BLOCK_SIZE);
    XMEMCPY(m[0xf], m[0x8], WC_AES_BLOCK_SIZE);
    xorbuf (m[0xf], m[0x7], WC_AES_BLOCK_SIZE);

#if !defined(WC_16BIT_CPU)
    for (i = 0; i < 16; i++) {
        Shift4_M0(m[16+i], m[i]);
    }
#endif

/* The 32-bit base assembly GHASH (GCM_gmult_len) consumes the M0 table with
 * byte-reversed words, so apply that whenever it is compiled in: a no-crypto
 * build, or a crypto build that keeps the base fallback for run-time selection
 * (WOLFSSL_ARM32_AES_DISPATCH).  On AArch64 only the no-crypto build uses the
 * M0-table GHASH (the crypto/NEON path hashes H directly). */
#if defined(WOLFSSL_ARMASM) && (defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || \
    defined(WOLFSSL_ARM32_AES_DISPATCH))
    for (i = 0; i < 32; i++) {
    #if !defined(__aarch64__)
        word32* m32 = (word32*)gcm->M0[i];
        m32[0] = ByteReverseWord32(m32[0]);
        m32[1] = ByteReverseWord32(m32[1]);
        m32[2] = ByteReverseWord32(m32[2]);
        m32[3] = ByteReverseWord32(m32[3]);
    #else
        word64* m64 = (word64*)gcm->M0[i];
        m64[0] = ByteReverseWord64(m64[0]);
        m64[1] = ByteReverseWord64(m64[1]);
    #endif
    }
#endif
}

#endif /* GCM_TABLE */

#if defined(WOLFSSL_AESNI) && defined(USE_INTEL_SPEEDUP)
    #define HAVE_INTEL_AVX1
    #ifndef NO_AVX2_SUPPORT
        #define HAVE_INTEL_AVX2
    #endif
    #ifdef WOLFSSL_X86_64_BUILD
        #ifndef NO_VAES_SUPPORT
            #define HAVE_INTEL_VAES
            #ifndef NO_AVX512_SUPPORT
                #define HAVE_INTEL_AVX512
            #endif
        #endif
    #endif
#endif

#if defined(WC_AESNI_GCM) && defined(GCM_TABLE_4BIT) && \
    defined(WC_C_DYNAMIC_FALLBACK)
void GCM_generate_m0_aesni(const unsigned char *h, unsigned char *m)
                           XASM_LINK("GCM_generate_m0_aesni");
#ifdef HAVE_INTEL_AVX1
void GCM_generate_m0_avx1(const unsigned char *h, unsigned char *m)
                          XASM_LINK("GCM_generate_m0_avx1");
#endif
#ifdef HAVE_INTEL_AVX2
void GCM_generate_m0_avx2(const unsigned char *h, unsigned char *m)
                          XASM_LINK("GCM_generate_m0_avx2");
#endif
#endif /* WOLFSSL_AESNI && GCM_TABLE_4BIT && WC_C_DYNAMIC_FALLBACK */

#if defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
    !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) && defined(HAVE_AESGCM)
/* Reflect the bits of each byte of a hash subkey, in place.
 *
 * AES_GCM_set_key_AARCH32 produces H in reflected form - what the PMULL bulk
 * assembly wants - but the portable GHASH used for AES-GCM streaming needs
 * plain H.  So the stored aes->gcm.H is un-reflected once at key set, and each
 * bulk assembly call reflects its own copy.  The operation is its own inverse,
 * so the same function serves both directions.
 *
 * @param [in, out] h  Hash subkey to reflect.
 */
static WC_INLINE void GcmReflectH(byte* h)
{
    int i;
    int j;
    for (i = 0; i < WC_AES_BLOCK_SIZE; i++) {
        byte b = h[i];
        byte r = 0;
        for (j = 0; j < 8; j++) {
            r = (byte)((r << 1) | (b & 1));
            b >>= 1;
        }
        h[i] = r;
    }
}
#endif

/* Software AES - GCM SetKey */
int wc_AesGcmSetKey(Aes* aes, const byte* key, word32 len)
{
    int  ret;
    byte iv[WC_AES_BLOCK_SIZE];
    byte nonce[WC_AES_BLOCK_SIZE];
    const byte* setKeyIv = iv;

    #ifdef WOLFSSL_IMX6_CAAM_BLOB
        byte   local[32];
        word32 localSz = 32;

        if (len == (16 + WC_CAAM_BLOB_SZ) ||
          len == (24 + WC_CAAM_BLOB_SZ) ||
          len == (32 + WC_CAAM_BLOB_SZ)) {
            if (wc_caamOpenBlob((byte*)key, len, local, &localSz) != 0) {
                 return BAD_FUNC_ARG;
            }

            /* set local values */
            key = local;
            len = localSz;
        }
    #endif

    if (!((len == 16) || (len == 24) || (len == 32)))
        return BAD_FUNC_ARG;

    if (aes == NULL || key == NULL) {
#ifdef WOLFSSL_IMX6_CAAM_BLOB
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("wc_AesGcmSetKey local", local, sizeof(local));
#endif
        ForceZero(local, sizeof(local));
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(local, sizeof(local));
#endif
#endif
        return BAD_FUNC_ARG;
    }
    XMEMSET(iv, 0, WC_AES_BLOCK_SIZE);
    WC_AES_GCM_UNKEY(aes);
    /* Keep a nonce cached by wc_AesGcmSetIV() or wc_AesGcmSetExtIV(). */
    if (aes->nonceSz != 0) {
        XMEMCPY(nonce, aes->reg, sizeof(nonce));
        setKeyIv = nonce;
    }
    ret = wc_AesSetKey(aes, key, len, setKeyIv, AES_ENCRYPTION);
#ifndef WOLFSSL_NO_AES_TAG_ASSOCIATION
    /* new key, so the tag length of the old one no longer applies */
    if (ret == 0) {
        aes->tagLen = WC_NO_TAG_ASSOCIATION;
    }
#endif
#ifdef WOLF_CRYPTO_CB_ONLY_AES
    /* do key scheduling so that ECB-only devices can still do GCM */
    if (ret == 0) {
        ret = wc_CryptoCb_AesEcbEncrypt(aes, aes->gcm.H, iv, WC_AES_BLOCK_SIZE);
#if defined(GCM_TABLE) || defined(GCM_TABLE_4BIT) || defined(GCM_INT_MUL)
        if (ret == 0)
            GenerateM0(&aes->gcm);
#endif
    }
    return ret;
#endif
#if defined(WOLF_CRYPTO_CB) && \
    (defined(WOLF_CRYPTO_CB_SETKEY) || defined(WOLF_CRYPTO_CB_AES_SETKEY))
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        /* A claimed or failed key has no schedule to derive H from. */
        if ((ret != 0) || (aes->rounds == 0)) {
            WC_AES_GCM_WIPE_H(aes);
        #ifdef WOLFSSL_IMX6_CAAM_BLOB
            ForceZero(local, sizeof(local));
        #endif
            return ret;
        }
    }
#endif
#ifdef WOLFSSL_AESGCM_STREAM
    aes->gcmKeySet = (ret == 0) ? 1 : 0;
#endif
    #if defined(WOLFSSL_SECO_CAAM)
        if (aes->devId == WOLFSSL_SECO_DEVID) {
            return ret;
        }
    #endif /* WOLFSSL_SECO_CAAM */

    #if defined(WOLFSSL_RENESAS_FSPSM_CRYPTONLY) && \
        !defined(NO_WOLFSSL_RENESAS_FSPSM_AES)
        return ret;
    #endif /* WOLFSSL_RENESAS_RSIP && WOLFSSL_RENESAS_FSPSM_CRYPTONLY*/

#if defined(WC_AES_USE_ARMASM)
    if (ret == 0) {
#ifndef WOLFSSL_ARMASM_NO_HW_CRYPTO
    #if !defined(__aarch64__)
      #ifdef WOLFSSL_ARM32_AES_DISPATCH
        if (aes->use_aes_hw_crypto && aes->use_pmull_hw_crypto) {
            int _svr_ret = AES_GCM_set_key_AARCH32(iv, (byte*)aes->key,
                aes->gcm.H, aes->rounds);
            if (_svr_ret != 0) {
    #ifdef WOLFSSL_IMX6_CAAM_BLOB
                /* local[] holds the raw key; wipe it on this early return. */
                ForceZero(local, sizeof(local));
    #endif
                WC_AES_GCM_UNKEY(aes);
                return _svr_ret;
            }
            /* Undo the assembly's reflection so the stored H is plain H for the
             * streaming GHASH and GenerateM0; bulk calls reflect their own. */
            GcmReflectH(aes->gcm.H);
        #if defined(GCM_TABLE) || defined(GCM_TABLE_4BIT) || \
            defined(GCM_INT_MUL)
            GenerateM0(&aes->gcm);
        #endif
        }
        else
      #else
        {
            int _svr_ret = AES_GCM_set_key_AARCH32(iv, (byte*)aes->key,
                aes->gcm.H, aes->rounds);
            if (_svr_ret != 0) {
    #ifdef WOLFSSL_IMX6_CAAM_BLOB
                /* local[] holds the raw key; wipe it on this early return. */
                ForceZero(local, sizeof(local));
    #endif
                WC_AES_GCM_UNKEY(aes);
                return _svr_ret;
            }
            /* Undo the assembly's reflection so the stored H is plain H for the
             * streaming GHASH and GenerateM0; bulk calls reflect their own. */
            GcmReflectH(aes->gcm.H);
        #if defined(GCM_TABLE) || defined(GCM_TABLE_4BIT) || \
            defined(GCM_INT_MUL)
            GenerateM0(&aes->gcm);
        #endif
        }
      #endif /* WOLFSSL_ARM32_AES_DISPATCH */
    #else
        if (aes->use_aes_hw_crypto && aes->use_pmull_hw_crypto) {
            SAVE_VECTOR_REGISTERS(WC_AES_GCM_UNKEY(aes);
                                  return _svr_ret;);
            AES_GCM_set_key_AARCH64(iv, (byte*)aes->key, aes->gcm.H,
                aes->rounds);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif /* !__aarch64__ */
#endif /* !WOLFSSL_ARMASM_NO_HW_CRYPTO */
#if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON) && \
    defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP)
        {
            SAVE_VECTOR_REGISTERS(WC_AES_GCM_UNKEY(aes);
                                  return _svr_ret;);
            AES_ECB_encrypt_NEON(iv, aes->gcm.H, WC_AES_BLOCK_SIZE,
                (const unsigned char*)aes->key, aes->rounds);
            RESTORE_VECTOR_REGISTERS();
        }
#elif defined(__aarch64__) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || \
      defined(WOLFSSL_ARM32_AES_DISPATCH)
        {
            AES_ECB_encrypt(iv, aes->gcm.H, WC_AES_BLOCK_SIZE,
                (const unsigned char*)aes->key, aes->rounds);
        #if defined(GCM_TABLE) || defined(GCM_TABLE_4BIT) || \
            defined(GCM_INT_MUL)
            GenerateM0(&aes->gcm);
        #endif /* GCM_TABLE */
        }
#endif
    }
#else
#if !defined(FREESCALE_LTC_AES_GCM) && !defined(WOLFSSL_PSOC6_CRYPTO)


    if (ret == 0) {
        VECTOR_REGISTERS_PUSH2(WC_AES_GCM_UNKEY(aes););

#if defined(WOLFSSL_RISCV_SCALAR_CRYPTO_ASM) && \
    !defined(WOLFSSL_RISCV_VECTOR_CRYPTO_ASM)
        /* Compute H reflected for the carryless-multiply GHASH; the scalar
         * GHASH uses no M0 table.  (Vector crypto supersedes scalar and needs H
         * unreflected, so it falls through to the generic E(0) path below.) */
        AES_GCM_set_key_RISCV64(iv, (byte*)aes->key, aes->gcm.H,
            (int)aes->rounds);
#else
        /* Generate H = AES_Encrypt(key, 0^128) */
        ret = wc_AesEncrypt(aes, iv, aes->gcm.H);

        if (ret == 0) {
#if defined(GCM_TABLE) || defined(GCM_TABLE_4BIT) || defined(GCM_INT_MUL)
    #if defined(WC_AESNI_GCM) && defined(GCM_TABLE_4BIT)
            if (aes->use_aesni) {
        #if defined(WC_C_DYNAMIC_FALLBACK)
            #ifdef HAVE_INTEL_AVX2
                if (IS_INTEL_AVX2(intel_flags)) {
                    GCM_generate_m0_avx2(aes->gcm.H,
                        (byte*)aes->gcm.M0);
                }
                else
            #endif
            #if defined(HAVE_INTEL_AVX1)
                if (IS_INTEL_AVX1(intel_flags)) {
                    GCM_generate_m0_avx1(aes->gcm.H,
                        (byte*)aes->gcm.M0);
                }
                else
            #endif
                {
                    GCM_generate_m0_aesni(aes->gcm.H,
                        (byte*)aes->gcm.M0);
                }
        #endif /* WC_C_DYNAMIC_FALLBACK */
            }
            else
    #endif /* WC_AESNI_GCM && GCM_TABLE_4BIT */
            {
                GenerateM0(&aes->gcm);
            }
#endif /* GCM_TABLE || GCM_TABLE_4BIT */
        }
#endif /* WOLFSSL_RISCV_SCALAR_CRYPTO_ASM */

        VECTOR_REGISTERS_POP;
    }
#endif /* !FREESCALE_LTC_AES_GCM && !WOLFSSL_PSOC6_CRYPTO */
#endif
#ifdef WOLFSSL_AESGCM_STREAM
    if (ret != 0) {
        WC_AES_GCM_UNKEY(aes);
    }
#endif

#if defined(WOLFSSL_XILINX_CRYPT) || defined(WOLFSSL_AFALG_XILINX_AES)
    wc_AesGcmSetKey_ex(aes, key, len, WOLFSSL_XILINX_AES_KEY_SRC);
#endif

#ifdef WOLF_CRYPTO_CB
    if (aes->devId != INVALID_DEVID) {
        XMEMCPY(aes->devKey, key, len);
    }
#endif

#ifdef WOLFSSL_IMX6_CAAM_BLOB
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("wc_AesGcmSetKey local", local, sizeof(local));
#endif
    ForceZero(local, sizeof(local));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(local, sizeof(local));
#endif
#endif
    if (ret != 0) {
        /* A failed H derivation must not leave the previous key's GHASH
         * state usable with the newly installed AES key. */
        WC_AES_GCM_UNKEY(aes);
        aes->keyInstalled = 0;
        ForceZero(&aes->gcm, sizeof(aes->gcm));
    }
    return ret;
}



#ifdef WC_AESNI_GCM

void AES_GCM_encrypt_aesni(const unsigned char *in, unsigned char *out,
                     const unsigned char* addt, const unsigned char* ivec,
                     unsigned char *tag, word32 nbytes,
                     word32 abytes, word32 ibytes,
                     word32 tbytes, const unsigned char* key, int nr)
                     XASM_LINK("AES_GCM_encrypt_aesni");
#ifdef HAVE_INTEL_AVX1
void AES_GCM_encrypt_avx1(const unsigned char *in, unsigned char *out,
                          const unsigned char* addt, const unsigned char* ivec,
                          unsigned char *tag, word32 nbytes,
                          word32 abytes, word32 ibytes,
                          word32 tbytes, const unsigned char* key,
                          int nr)
                          XASM_LINK("AES_GCM_encrypt_avx1");
#ifdef HAVE_INTEL_AVX2
void AES_GCM_encrypt_avx2(const unsigned char *in, unsigned char *out,
                          const unsigned char* addt, const unsigned char* ivec,
                          unsigned char *tag, word32 nbytes,
                          word32 abytes, word32 ibytes,
                          word32 tbytes, const unsigned char* key,
                          int nr)
                          XASM_LINK("AES_GCM_encrypt_avx2");
#ifdef HAVE_INTEL_AVX512
void AES_GCM_encrypt_avx512(const unsigned char *in, unsigned char *out,
                          const unsigned char* addt, const unsigned char* ivec,
                          unsigned char *tag, word32 nbytes,
                          word32 abytes, word32 ibytes,
                          word32 tbytes, const unsigned char* key,
                          int nr)
                          XASM_LINK("AES_GCM_encrypt_avx512");
#endif
#ifdef HAVE_INTEL_VAES
void AES_GCM_encrypt_vaes(const unsigned char *in, unsigned char *out,
                          const unsigned char* addt, const unsigned char* ivec,
                          unsigned char *tag, word32 nbytes,
                          word32 abytes, word32 ibytes,
                          word32 tbytes, const unsigned char* key,
                          int nr)
                          XASM_LINK("AES_GCM_encrypt_vaes");
#endif
#endif /* HAVE_INTEL_AVX2 */
#endif /* HAVE_INTEL_AVX1 */

#ifdef HAVE_AES_DECRYPT
void AES_GCM_decrypt_aesni(const unsigned char *in, unsigned char *out,
                     const unsigned char* addt, const unsigned char* ivec,
                     const unsigned char *tag, word32 nbytes, word32 abytes,
                     word32 ibytes, word32 tbytes, const unsigned char* key,
                     int nr, int* res)
                     XASM_LINK("AES_GCM_decrypt_aesni");
#ifdef HAVE_INTEL_AVX1
void AES_GCM_decrypt_avx1(const unsigned char *in, unsigned char *out,
                          const unsigned char* addt, const unsigned char* ivec,
                          const unsigned char *tag, word32 nbytes,
                          word32 abytes, word32 ibytes, word32 tbytes,
                          const unsigned char* key, int nr, int* res)
                          XASM_LINK("AES_GCM_decrypt_avx1");
#ifdef HAVE_INTEL_AVX2
void AES_GCM_decrypt_avx2(const unsigned char *in, unsigned char *out,
                          const unsigned char* addt, const unsigned char* ivec,
                          const unsigned char *tag, word32 nbytes,
                          word32 abytes, word32 ibytes, word32 tbytes,
                          const unsigned char* key, int nr, int* res)
                          XASM_LINK("AES_GCM_decrypt_avx2");
#ifdef HAVE_INTEL_AVX512
void AES_GCM_decrypt_avx512(const unsigned char *in, unsigned char *out,
                          const unsigned char* addt, const unsigned char* ivec,
                          const unsigned char *tag, word32 nbytes,
                          word32 abytes, word32 ibytes, word32 tbytes,
                          const unsigned char* key, int nr, int* res)
                          XASM_LINK("AES_GCM_decrypt_avx512");
#endif
#ifdef HAVE_INTEL_VAES
void AES_GCM_decrypt_vaes(const unsigned char *in, unsigned char *out,
                          const unsigned char* addt, const unsigned char* ivec,
                          const unsigned char *tag, word32 nbytes,
                          word32 abytes, word32 ibytes, word32 tbytes,
                          const unsigned char* key, int nr, int* res)
                          XASM_LINK("AES_GCM_decrypt_vaes");
#endif
#endif /* HAVE_INTEL_AVX2 */
#endif /* HAVE_INTEL_AVX1 */
#endif /* HAVE_AES_DECRYPT */

#endif /* WC_AESNI_GCM */

#if defined(WOLFSSL_RISCV_SCALAR_CRYPTO_ASM) && defined(HAVE_AESGCM) && \
    !defined(WOLFSSL_RISCV_VECTOR_CRYPTO_ASM)
/* GHASH using the RISC-V scalar carryless-multiply (Zbc) helper.  Vector crypto
 * supersedes it (fused vghsh/vgmul), so this scalar path yields when both are on.
 *
 * H is stored reflected by AES_GCM_set_key_RISCV64, which is the form
 * GHASH_RISCV64 expects.  GHASH_RISCV64(x, h, in, blocks) computes, for each
 * 16-byte block, x = (x ^ block) * H in GF(2^128) (reflecting x in/out so the
 * caller sees the standard domain).  A single padded/length block is therefore
 * just GHASH_RISCV64(x, h, block, 1) - no software GMULT or M0 table is needed.
 *
 * @param [in]  gcm  GCM object.
 * @param [in]  a    Additional Authentication Data (AAD).
 * @param [in]  aSz  Length of AAD in bytes.
 * @param [in]  c    Cipher text.
 * @param [in]  cSz  Length of cipher text in bytes.
 * @param [out] s    Hash result.
 * @param [in]  sSz  Number of bytes to output.
 */
void GHASH(Gcm* gcm, const byte* a, word32 aSz, const byte* c,
    word32 cSz, byte* s, word32 sSz)
{
    ALIGN8 byte x[WC_AES_BLOCK_SIZE];
    ALIGN8 byte scratch[WC_AES_BLOCK_SIZE];
    word32 blocks, partial;
    byte* h = gcm->H;

    XMEMSET(x, 0, WC_AES_BLOCK_SIZE);

    /* Hash in A, the Additional Authentication Data */
    if (aSz != 0 && a != NULL) {
        blocks = aSz / WC_AES_BLOCK_SIZE;
        partial = aSz % WC_AES_BLOCK_SIZE;
        if (blocks > 0) {
            GHASH_RISCV64(x, h, a, blocks);
            a += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(scratch, a, partial);
            GHASH_RISCV64(x, h, scratch, 1);
        }
    }

    /* Hash in C, the Ciphertext */
    if (cSz != 0 && c != NULL) {
        blocks = cSz / WC_AES_BLOCK_SIZE;
        partial = cSz % WC_AES_BLOCK_SIZE;
        if (blocks > 0) {
            GHASH_RISCV64(x, h, c, blocks);
            c += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(scratch, c, partial);
            GHASH_RISCV64(x, h, scratch, 1);
        }
    }

    /* Hash in the lengths of A and C in bits */
    FlattenSzInBits(&scratch[0], aSz);
    FlattenSzInBits(&scratch[8], cSz);
    GHASH_RISCV64(x, h, scratch, 1);

    /* Copy the result into s. */
    XMEMCPY(s, x, sSz);
    ForceZero(x, sizeof(x));
}

#ifdef WOLFSSL_AESGCM_STREAM
/* No extra initialization for the carryless-multiply implementation.
 *
 * @param [in] aes  AES GCM object.
 */
#define GHASH_INIT_EXTRA(aes) WC_DO_NOTHING

/* GHASH one block of data into the streaming tag.
 *
 * x = (tag ^ block) * H using the carryless-multiply helper (reflected H).
 *
 * @param [in, out] aes    AES GCM object.
 * @param [in]      block  Block of AAD or cipher text.
 */
#define GHASH_ONE_BLOCK_SW(aes, block)                          \
    GHASH_RISCV64(AES_TAG(aes), (aes)->gcm.H, block, 1)
#endif /* WOLFSSL_AESGCM_STREAM */

#define HAVE_GHASH
#elif defined(GCM_SMALL)
#define GCM_C_GMULT
/* C multiplication scratch is owned by the surrounding GHASH operation.
 * Reuse it for every block and erase once when that operation returns. Keeping
 * it off Gcm also preserves concurrent read-only use of a keyed Gcm object. */
static void GMULT(byte* X, byte* Y, GcmScratch* WC_RESTRICT ws)
{
    byte* Z = ws->b;
    byte* V = ws->b + WC_AES_BLOCK_SIZE;
    int i, j;

    XMEMSET(Z, 0, WC_AES_BLOCK_SIZE);
    XMEMCPY(V, X, WC_AES_BLOCK_SIZE);
    for (i = 0; i < WC_AES_BLOCK_SIZE; i++)
    {
        byte y = Y[i];
        for (j = 0; j < 8; j++)
        {
            byte mask;
            int  k;

            mask = (byte)(0U - ((y >> 7) & 0x01U));
            for (k = 0; k < WC_AES_BLOCK_SIZE; k++) {
                Z[k] ^= (byte)(V[k] & mask);
            }

            RIGHTSHIFTX(V);
            y = (byte)(y << 1);
        }
    }
    XMEMCPY(X, Z, WC_AES_BLOCK_SIZE);
}


void GHASH(Gcm* gcm, const byte* a, word32 aSz, const byte* c,
    word32 cSz, byte* s, word32 sSz)
{
#ifdef GCM_C_GMULT
    GcmScratch gmultScratch;
#endif
    ALIGN_GCM_TAG byte x[WC_AES_BLOCK_SIZE];
    byte scratch[WC_AES_BLOCK_SIZE];
    word32 blocks, partial;
    byte* h;

    h = gcm->H;
    XMEMSET(x, 0, WC_AES_BLOCK_SIZE);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("GHASH x", x, sizeof(x));
#endif

    /* Hash in A, the Additional Authentication Data */
    if (aSz != 0 && a != NULL) {
        blocks = aSz / WC_AES_BLOCK_SIZE;
        partial = aSz % WC_AES_BLOCK_SIZE;
        while (blocks--) {
            xorbuf(x, a, WC_AES_BLOCK_SIZE);
            GMULT(x, h, &gmultScratch);
            a += WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(scratch, a, partial);
            xorbuf(x, scratch, WC_AES_BLOCK_SIZE);
            GMULT(x, h, &gmultScratch);
        }
    }

    /* Hash in C, the Ciphertext */
    if (cSz != 0 && c != NULL) {
        blocks = cSz / WC_AES_BLOCK_SIZE;
        partial = cSz % WC_AES_BLOCK_SIZE;
        while (blocks--) {
            xorbuf(x, c, WC_AES_BLOCK_SIZE);
            GMULT(x, h, &gmultScratch);
            c += WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(scratch, c, partial);
            xorbuf(x, scratch, WC_AES_BLOCK_SIZE);
            GMULT(x, h, &gmultScratch);
        }
    }

    /* Hash in the lengths of A and C in bits */
    FlattenSzInBits(&scratch[0], aSz);
    FlattenSzInBits(&scratch[8], cSz);
    xorbuf(x, scratch, WC_AES_BLOCK_SIZE);
    GMULT(x, h, &gmultScratch);

    /* Copy the result into s. */
    XMEMCPY(s, x, sSz);
    ForceZero(x, sizeof(x));
#ifdef GCM_C_GMULT
    ForceZero(&gmultScratch, sizeof(gmultScratch));
#endif
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(x, sizeof(x));
#endif
}

#ifdef WOLFSSL_AESGCM_STREAM
/* No extra initialization for small implementation.
 *
 * @param [in] aes  AES GCM object.
 */
#define GHASH_INIT_EXTRA(aes) WC_DO_NOTHING

/* GHASH one block of data..
 *
 * XOR block into tag and GMULT with H.
 *
 * @param [in, out] aes    AES GCM object.
 * @param [in]      block  Block of AAD or cipher text.
 */
#define GHASH_ONE_BLOCK_SW(aes, block)                    \
    do {                                                  \
        xorbuf(AES_TAG(aes), block, WC_AES_BLOCK_SIZE);   \
        GMULT(AES_TAG(aes), (aes)->gcm.H, &gmultScratch); \
    }                                                     \
    while (0)
#endif /* WOLFSSL_AESGCM_STREAM */

#if defined(WOLFSSL_ARMASM) && (!defined(__aarch64__) || \
    defined(WOLFSSL_ARMASM_NO_NEON))
/* Unused when the batch GHASH is done in assembly (32-bit ARMv8 crypto), which
 * only pulls in the streaming software GMULT. */
static WC_MAYBE_UNUSED void GCM_gmult_len_armasm_C(
    byte* x, const byte* h, const unsigned char* a, unsigned long len)
{
    byte Z[AES_BLOCK_SIZE];
    byte V[AES_BLOCK_SIZE];
    int i;
    int j;

    while (len >= AES_BLOCK_SIZE) {
        xorbuf(x, a, AES_BLOCK_SIZE);
        XMEMSET(Z, 0, AES_BLOCK_SIZE);
        XMEMCPY(V, x, AES_BLOCK_SIZE);
        for (i = 0; i < AES_BLOCK_SIZE; i++) {
            byte y = h[i];
            for (j = 0; j < 8; j++) {
                /* y is H: select V with a mask rather than branching on it. */
                byte mask = (byte)(0U - (byte)((y >> 7) & 1U));
                int k;
                for (k = 0; k < AES_BLOCK_SIZE; k++) {
                    Z[k] ^= (byte)(V[k] & mask);
                }
                RIGHTSHIFTX(V);
                y = (byte)(y << 1);
            }
        }
        XMEMCPY(x, Z, AES_BLOCK_SIZE);
        len -= AES_BLOCK_SIZE;
        a += AES_BLOCK_SIZE;
    }
    ForceZero(Z, sizeof(Z));
    ForceZero(V, sizeof(V));
}

#define GCM_GMULT_LEN(gcm, x, a, len) \
    GCM_gmult_len_armasm_C(x, (gcm)->H, a, len)
#elif defined(WOLFSSL_ARMASM)
#define GCM_GMULT_LEN(gcm, x, a, len) \
    GCM_gmult_len_NEON(x, (const byte*)((gcm)->H), a, len)
#elif (defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
static void GCM_gmult_len_armasm_C(
    byte* x, const byte* h, const unsigned char* a, unsigned long len)
{
    byte Z[AES_BLOCK_SIZE];
    byte V[AES_BLOCK_SIZE];
    int i;
    int j;

    while (len >= AES_BLOCK_SIZE) {
        xorbuf(x, a, AES_BLOCK_SIZE);
        XMEMSET(Z, 0, AES_BLOCK_SIZE);
        XMEMCPY(V, x, AES_BLOCK_SIZE);
        for (i = 0; i < AES_BLOCK_SIZE; i++) {
            byte y = h[i];
            for (j = 0; j < 8; j++) {
                /* y is H: select V with a mask rather than branching on it. */
                byte mask = (byte)(0U - (byte)((y >> 7) & 1U));
                int k;
                for (k = 0; k < AES_BLOCK_SIZE; k++) {
                    Z[k] ^= (byte)(V[k] & mask);
                }
                RIGHTSHIFTX(V);
                y = (byte)(y << 1);
            }
        }
        XMEMCPY(x, Z, AES_BLOCK_SIZE);
        len -= AES_BLOCK_SIZE;
        a += AES_BLOCK_SIZE;
    }
    ForceZero(Z, sizeof(Z));
    ForceZero(V, sizeof(V));
}

#define GCM_GMULT_LEN(gcm, x, a, len) \
    GCM_gmult_len_armasm_C(x, (gcm)->H, a, len)
#endif

#elif defined(GCM_TABLE)

/* ARM assembly.  A 32-bit run-time dispatch build is deliberately not here: the
 * generated AArch32 GHASH is for the 4-bit table, not this 256-entry one.  It
 * gets a C GCM_GMULT_LEN() built on GMULT() below. */
#if defined(WOLFSSL_ARMASM) && (defined(__aarch64__) || \
    defined(WOLFSSL_ARMASM_NO_HW_CRYPTO))
#if !defined(WOLFSSL_ARMASM_NO_NEON) && defined(__aarch64__)
#define GCM_GMULT_LEN(gcm, x, a, len) \
    GCM_gmult_len_NEON(x, (const byte*)((gcm)->H), a, len)
#else
#define GCM_GMULT_LEN(gcm, x, a, len) \
    GCM_gmult_len(x, (const byte**)((gcm)->M0), a, len)
#endif
#elif defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM)
#define GCM_GMULT_LEN(gcm, x, a, len) \
    GCM_gmult_len(x, (const byte**)((gcm)->M0), a, len)
#else
#define GCM_C_GMULT
ALIGN16 static const byte R[256][2] = {
    {0x00, 0x00}, {0x01, 0xc2}, {0x03, 0x84}, {0x02, 0x46},
    {0x07, 0x08}, {0x06, 0xca}, {0x04, 0x8c}, {0x05, 0x4e},
    {0x0e, 0x10}, {0x0f, 0xd2}, {0x0d, 0x94}, {0x0c, 0x56},
    {0x09, 0x18}, {0x08, 0xda}, {0x0a, 0x9c}, {0x0b, 0x5e},
    {0x1c, 0x20}, {0x1d, 0xe2}, {0x1f, 0xa4}, {0x1e, 0x66},
    {0x1b, 0x28}, {0x1a, 0xea}, {0x18, 0xac}, {0x19, 0x6e},
    {0x12, 0x30}, {0x13, 0xf2}, {0x11, 0xb4}, {0x10, 0x76},
    {0x15, 0x38}, {0x14, 0xfa}, {0x16, 0xbc}, {0x17, 0x7e},
    {0x38, 0x40}, {0x39, 0x82}, {0x3b, 0xc4}, {0x3a, 0x06},
    {0x3f, 0x48}, {0x3e, 0x8a}, {0x3c, 0xcc}, {0x3d, 0x0e},
    {0x36, 0x50}, {0x37, 0x92}, {0x35, 0xd4}, {0x34, 0x16},
    {0x31, 0x58}, {0x30, 0x9a}, {0x32, 0xdc}, {0x33, 0x1e},
    {0x24, 0x60}, {0x25, 0xa2}, {0x27, 0xe4}, {0x26, 0x26},
    {0x23, 0x68}, {0x22, 0xaa}, {0x20, 0xec}, {0x21, 0x2e},
    {0x2a, 0x70}, {0x2b, 0xb2}, {0x29, 0xf4}, {0x28, 0x36},
    {0x2d, 0x78}, {0x2c, 0xba}, {0x2e, 0xfc}, {0x2f, 0x3e},
    {0x70, 0x80}, {0x71, 0x42}, {0x73, 0x04}, {0x72, 0xc6},
    {0x77, 0x88}, {0x76, 0x4a}, {0x74, 0x0c}, {0x75, 0xce},
    {0x7e, 0x90}, {0x7f, 0x52}, {0x7d, 0x14}, {0x7c, 0xd6},
    {0x79, 0x98}, {0x78, 0x5a}, {0x7a, 0x1c}, {0x7b, 0xde},
    {0x6c, 0xa0}, {0x6d, 0x62}, {0x6f, 0x24}, {0x6e, 0xe6},
    {0x6b, 0xa8}, {0x6a, 0x6a}, {0x68, 0x2c}, {0x69, 0xee},
    {0x62, 0xb0}, {0x63, 0x72}, {0x61, 0x34}, {0x60, 0xf6},
    {0x65, 0xb8}, {0x64, 0x7a}, {0x66, 0x3c}, {0x67, 0xfe},
    {0x48, 0xc0}, {0x49, 0x02}, {0x4b, 0x44}, {0x4a, 0x86},
    {0x4f, 0xc8}, {0x4e, 0x0a}, {0x4c, 0x4c}, {0x4d, 0x8e},
    {0x46, 0xd0}, {0x47, 0x12}, {0x45, 0x54}, {0x44, 0x96},
    {0x41, 0xd8}, {0x40, 0x1a}, {0x42, 0x5c}, {0x43, 0x9e},
    {0x54, 0xe0}, {0x55, 0x22}, {0x57, 0x64}, {0x56, 0xa6},
    {0x53, 0xe8}, {0x52, 0x2a}, {0x50, 0x6c}, {0x51, 0xae},
    {0x5a, 0xf0}, {0x5b, 0x32}, {0x59, 0x74}, {0x58, 0xb6},
    {0x5d, 0xf8}, {0x5c, 0x3a}, {0x5e, 0x7c}, {0x5f, 0xbe},
    {0xe1, 0x00}, {0xe0, 0xc2}, {0xe2, 0x84}, {0xe3, 0x46},
    {0xe6, 0x08}, {0xe7, 0xca}, {0xe5, 0x8c}, {0xe4, 0x4e},
    {0xef, 0x10}, {0xee, 0xd2}, {0xec, 0x94}, {0xed, 0x56},
    {0xe8, 0x18}, {0xe9, 0xda}, {0xeb, 0x9c}, {0xea, 0x5e},
    {0xfd, 0x20}, {0xfc, 0xe2}, {0xfe, 0xa4}, {0xff, 0x66},
    {0xfa, 0x28}, {0xfb, 0xea}, {0xf9, 0xac}, {0xf8, 0x6e},
    {0xf3, 0x30}, {0xf2, 0xf2}, {0xf0, 0xb4}, {0xf1, 0x76},
    {0xf4, 0x38}, {0xf5, 0xfa}, {0xf7, 0xbc}, {0xf6, 0x7e},
    {0xd9, 0x40}, {0xd8, 0x82}, {0xda, 0xc4}, {0xdb, 0x06},
    {0xde, 0x48}, {0xdf, 0x8a}, {0xdd, 0xcc}, {0xdc, 0x0e},
    {0xd7, 0x50}, {0xd6, 0x92}, {0xd4, 0xd4}, {0xd5, 0x16},
    {0xd0, 0x58}, {0xd1, 0x9a}, {0xd3, 0xdc}, {0xd2, 0x1e},
    {0xc5, 0x60}, {0xc4, 0xa2}, {0xc6, 0xe4}, {0xc7, 0x26},
    {0xc2, 0x68}, {0xc3, 0xaa}, {0xc1, 0xec}, {0xc0, 0x2e},
    {0xcb, 0x70}, {0xca, 0xb2}, {0xc8, 0xf4}, {0xc9, 0x36},
    {0xcc, 0x78}, {0xcd, 0xba}, {0xcf, 0xfc}, {0xce, 0x3e},
    {0x91, 0x80}, {0x90, 0x42}, {0x92, 0x04}, {0x93, 0xc6},
    {0x96, 0x88}, {0x97, 0x4a}, {0x95, 0x0c}, {0x94, 0xce},
    {0x9f, 0x90}, {0x9e, 0x52}, {0x9c, 0x14}, {0x9d, 0xd6},
    {0x98, 0x98}, {0x99, 0x5a}, {0x9b, 0x1c}, {0x9a, 0xde},
    {0x8d, 0xa0}, {0x8c, 0x62}, {0x8e, 0x24}, {0x8f, 0xe6},
    {0x8a, 0xa8}, {0x8b, 0x6a}, {0x89, 0x2c}, {0x88, 0xee},
    {0x83, 0xb0}, {0x82, 0x72}, {0x80, 0x34}, {0x81, 0xf6},
    {0x84, 0xb8}, {0x85, 0x7a}, {0x87, 0x3c}, {0x86, 0xfe},
    {0xa9, 0xc0}, {0xa8, 0x02}, {0xaa, 0x44}, {0xab, 0x86},
    {0xae, 0xc8}, {0xaf, 0x0a}, {0xad, 0x4c}, {0xac, 0x8e},
    {0xa7, 0xd0}, {0xa6, 0x12}, {0xa4, 0x54}, {0xa5, 0x96},
    {0xa0, 0xd8}, {0xa1, 0x1a}, {0xa3, 0x5c}, {0xa2, 0x9e},
    {0xb5, 0xe0}, {0xb4, 0x22}, {0xb6, 0x64}, {0xb7, 0xa6},
    {0xb2, 0xe8}, {0xb3, 0x2a}, {0xb1, 0x6c}, {0xb0, 0xae},
    {0xbb, 0xf0}, {0xba, 0x32}, {0xb8, 0x74}, {0xb9, 0xb6},
    {0xbc, 0xf8}, {0xbd, 0x3a}, {0xbf, 0x7c}, {0xbe, 0xbe} };


/* C multiplication scratch is owned by the surrounding GHASH operation.
 * Reuse it for every block and erase once when that operation returns. Keeping
 * it off Gcm also preserves concurrent read-only use of a keyed Gcm object. */
static void GMULT(byte *x, byte m[256][WC_AES_BLOCK_SIZE],
    GcmScratch* WC_RESTRICT ws)
{
#if !defined(WORD64_AVAILABLE) || defined(BIG_ENDIAN_ORDER)
    int i, j;
    byte* Z = ws->b;
    byte a;

    XMEMSET(Z, 0, WC_AES_BLOCK_SIZE);

    for (i = 15; i > 0; i--) {
        xorbuf(Z, m[x[i]], WC_AES_BLOCK_SIZE);
        a = Z[15];

        for (j = 15; j > 0; j--) {
            Z[j] = Z[j-1];
        }

        Z[0]  = R[a][0];
        Z[1] ^= R[a][1];
    }
    xorbuf(Z, m[x[0]], WC_AES_BLOCK_SIZE);

    XMEMCPY(x, Z, WC_AES_BLOCK_SIZE);
#elif defined(WC_32BIT_CPU)
#ifndef WOLFSSL_USE_ALIGN
    byte* Z = ws->b;
    byte a;
    word32* pZ;
    word32* pm;
    word32* px = (word32*)(x);
    int i;

    pZ = (word32*)(Z + 15 + 1);
    pm = (word32*)(m[x[15]]);
    pZ[0] = pm[0];
    pZ[1] = pm[1];
    pZ[2] = pm[2];
    pZ[3] = pm[3];
    a = Z[16 + 15];
    Z[15]  = R[a][0];
    Z[16] ^= R[a][1];
    for (i = 14; i > 0; i--) {
        pZ = (word32*)(Z + i + 1);
        pm = (word32*)(m[x[i]]);
        pZ[0] ^= pm[0];
        pZ[1] ^= pm[1];
        pZ[2] ^= pm[2];
        pZ[3] ^= pm[3];
        a = Z[16 + i];
        Z[i]    = R[a][0];
        Z[i+1] ^= R[a][1];
    }
    pZ = (word32*)(Z + 1);
    pm = (word32*)(m[x[0]]);
    px[0] = pZ[0] ^ pm[0]; px[1] = pZ[1] ^ pm[1];
    px[2] = pZ[2] ^ pm[2]; px[3] = pZ[3] ^ pm[3];
#else
    byte* Z = ws->b;
    byte a;
    int i;

    XMEMCPY(Z + 16, m[x[15]], WC_AES_BLOCK_SIZE);
    a = Z[16 + 15];
    Z[15]  = R[a][0];
    Z[16] ^= R[a][1];
    for (i = 14; i > 0; i--) {
        xorbuf(Z + i + 1, m[x[i]], WC_AES_BLOCK_SIZE);
        a = Z[16 + i];
        Z[i]    = R[a][0];
        Z[i+1] ^= R[a][1];
    }
    xorbuf(Z + 1, m[x[0]], WC_AES_BLOCK_SIZE);
    XMEMCPY(x, Z + 1, WC_AES_BLOCK_SIZE);
#endif
#else
/* The 64-bit word path reads Z at odd offsets, so it needs unaligned loads
 * just as the 32-bit one does. */
#ifndef WOLFSSL_USE_ALIGN
    byte* Z = ws->b;
    byte a;
    word64* pZ;
    word64* pm;
    word64* px = (word64*)(x);
    int i;

    pZ = (word64*)(Z + 15 + 1);
    pm = (word64*)(m[x[15]]);
    pZ[0] = pm[0];
    pZ[1] = pm[1];
    a = Z[16 + 15];
    Z[15]  = R[a][0];
    Z[16] ^= R[a][1];
    for (i = 14; i > 0; i--) {
        pZ = (word64*)(Z + i + 1);
        pm = (word64*)(m[x[i]]);
        pZ[0] ^= pm[0];
        pZ[1] ^= pm[1];
        a = Z[16 + i];
        Z[i]    = R[a][0];
        Z[i+1] ^= R[a][1];
    }
    pZ = (word64*)(Z + 1);
    pm = (word64*)(m[x[0]]);
    px[0] = pZ[0] ^ pm[0]; px[1] = pZ[1] ^ pm[1];
#else
    byte* Z = ws->b;
    byte a;
    int i;

    XMEMCPY(Z + 16, m[x[15]], WC_AES_BLOCK_SIZE);
    a = Z[16 + 15];
    Z[15]  = R[a][0];
    Z[16] ^= R[a][1];
    for (i = 14; i > 0; i--) {
        xorbuf(Z + i + 1, m[x[i]], WC_AES_BLOCK_SIZE);
        a = Z[16 + i];
        Z[i]    = R[a][0];
        Z[i+1] ^= R[a][1];
    }
    xorbuf(Z + 1, m[x[0]], WC_AES_BLOCK_SIZE);
    XMEMCPY(x, Z + 1, WC_AES_BLOCK_SIZE);
#endif
#endif
}
#endif

#if defined(WOLFSSL_ARM32_AES_DISPATCH) && !defined(GCM_GMULT_LEN)
/* A 32-bit Arm run-time dispatch build reaches AES_GCM_encrypt_ASM() and
 * AES_GCM_decrypt_ASM() on a CPU without the crypto extension, and they call
 * GCM_GMULT_LEN() unconditionally.  The generated AArch32 GHASH assembly only
 * handles the 4-bit table, so hash the blocks with the 256-entry GMULT(). */
static void GCM_gmult_len_table_C(byte* x, byte m[256][WC_AES_BLOCK_SIZE],
    const unsigned char* a, unsigned long len)
{
#ifdef GCM_C_GMULT
    GcmScratch gmultScratch;
#endif
    while (len >= WC_AES_BLOCK_SIZE) {
        xorbuf(x, a, WC_AES_BLOCK_SIZE);
        GMULT(x, m, &gmultScratch);
        len -= WC_AES_BLOCK_SIZE;
        a += WC_AES_BLOCK_SIZE;
    }
#ifdef GCM_C_GMULT
    ForceZero(&gmultScratch, sizeof(gmultScratch));
#endif
}

#define GCM_GMULT_LEN(gcm, x, a, len) \
    GCM_gmult_len_table_C(x, (gcm)->M0, a, len)
#endif

void GHASH(Gcm* gcm, const byte* a, word32 aSz, const byte* c,
    word32 cSz, byte* s, word32 sSz)
{
#if defined(GCM_C_GMULT) && !defined(GCM_GMULT_LEN)
    GcmScratch gmultScratch;
#endif
    ALIGN_GCM_TAG byte x[WC_AES_BLOCK_SIZE];
    byte scratch[WC_AES_BLOCK_SIZE];
    word32 blocks, partial;

    XMEMSET(x, 0, WC_AES_BLOCK_SIZE);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("GHASH x", x, sizeof(x));
#endif

    /* Hash in A, the Additional Authentication Data */
    if (aSz != 0 && a != NULL) {
        blocks = aSz / WC_AES_BLOCK_SIZE;
        partial = aSz % WC_AES_BLOCK_SIZE;
    #ifdef GCM_GMULT_LEN
        if (blocks > 0) {
            GCM_GMULT_LEN(gcm, x, a, blocks * WC_AES_BLOCK_SIZE);
            a += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(scratch, a, partial);
            GCM_GMULT_LEN(gcm, x, scratch, WC_AES_BLOCK_SIZE);
        }
    #else
        while (blocks--) {
            xorbuf(x, a, WC_AES_BLOCK_SIZE);
            GMULT(x, gcm->M0, &gmultScratch);
            a += WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(scratch, a, partial);
            xorbuf(x, scratch, WC_AES_BLOCK_SIZE);
            GMULT(x, gcm->M0, &gmultScratch);
        }
    #endif
    }

    /* Hash in C, the Ciphertext */
    if (cSz != 0 && c != NULL) {
        blocks = cSz / WC_AES_BLOCK_SIZE;
        partial = cSz % WC_AES_BLOCK_SIZE;
    #ifdef GCM_GMULT_LEN
        if (blocks > 0) {
            GCM_GMULT_LEN(gcm, x, c, blocks * WC_AES_BLOCK_SIZE);
            c += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(scratch, c, partial);
            GCM_GMULT_LEN(gcm, x, scratch, WC_AES_BLOCK_SIZE);
        }
    #else
        while (blocks--) {
            xorbuf(x, c, WC_AES_BLOCK_SIZE);
            GMULT(x, gcm->M0, &gmultScratch);
            c += WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(scratch, c, partial);
            xorbuf(x, scratch, WC_AES_BLOCK_SIZE);
            GMULT(x, gcm->M0, &gmultScratch);
        }
    #endif
    }

    /* Hash in the lengths of A and C in bits */
    FlattenSzInBits(&scratch[0], aSz);
    FlattenSzInBits(&scratch[8], cSz);
#ifdef GCM_GMULT_LEN
    GCM_GMULT_LEN(gcm, x, scratch, WC_AES_BLOCK_SIZE);
#else
    xorbuf(x, scratch, WC_AES_BLOCK_SIZE);
    GMULT(x, gcm->M0, &gmultScratch);
#endif

    /* Copy the result into s. */
    XMEMCPY(s, x, sSz);
    ForceZero(x, sizeof(x));
#if defined(GCM_C_GMULT) && !defined(GCM_GMULT_LEN)
    ForceZero(&gmultScratch, sizeof(gmultScratch));
#endif
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(x, sizeof(x));
#endif
}

#ifdef WOLFSSL_AESGCM_STREAM
/* No extra initialization for table implementation.
 *
 * @param [in] aes  AES GCM object.
 */
#define GHASH_INIT_EXTRA(aes) WC_DO_NOTHING

#if defined(GCM_GMULT_LEN) && !defined(WOLFSSL_ARM32_AES_DISPATCH)
/* GHASH one block of data.
 *
 * Defer to the length-based implementation with a length of one block - it
 * does the XOR into the tag as well as the multiply.
 *
 * @param [in, out] aes    AES GCM object.
 * @param [in]      block  Block of AAD or cipher text.
 */
#define GHASH_ONE_BLOCK_SW(aes, block)                                  \
   GCM_GMULT_LEN(&(aes)->gcm, AES_TAG(aes), block, WC_AES_BLOCK_SIZE)
#else
/* GHASH one block of data..
 *
 * XOR block into tag and GMULT with H using pre-computed table.
 *
 * @param [in, out] aes    AES GCM object.
 * @param [in]      block  Block of AAD or cipher text.
 */
#define GHASH_ONE_BLOCK_SW(aes, block)                   \
    do {                                                 \
        xorbuf(AES_TAG(aes), block, WC_AES_BLOCK_SIZE);  \
        GMULT(AES_TAG(aes), aes->gcm.M0, &gmultScratch); \
    }                                                    \
    while (0)
#endif
#endif /* WOLFSSL_AESGCM_STREAM */
/* end GCM_TABLE */
#elif defined(GCM_TABLE_4BIT)
/* ARM assembly */
#if defined(WOLFSSL_ARMASM) && (defined(__aarch64__) || \
    defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || \
    defined(WOLFSSL_ARM32_AES_DISPATCH))
#if !defined(WOLFSSL_ARMASM_NO_NEON) && defined(__aarch64__)
#define GCM_GMULT_LEN(gcm, x, a, len) \
    GCM_gmult_len_NEON(x, (const byte*)((gcm)->H), a, len)
#else
#define GCM_GMULT_LEN(gcm, x, a, len) \
    GCM_gmult_len(x, (const byte**)((gcm)->M0), a, len)
#endif

/* PPC64 assembly */
#elif (defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
#define GCM_GMULT_LEN(gcm, x, a, len)                                    \
    GCM_gmult_len(x, (const byte**)((gcm)->M0), a, len)

#else
/* remainder = x^7 + x^2 + x^1 + 1 => 0xe1
 *  R shifts right a reverse bit pair of bytes such that:
 *     R(b0, b1) => b1 = (b1 >> 1) | (b0 << 7); b0 >>= 1
 *  0 => 0, 0, 0, 0 => R(R(R(00,00) ^ 00,00) ^ 00,00) ^ 00,00 = 00,00
 *  8 => 0, 0, 0, 1 => R(R(R(00,00) ^ 00,00) ^ 00,00) ^ e1,00 = e1,00
 *  4 => 0, 0, 1, 0 => R(R(R(00,00) ^ 00,00) ^ e1,00) ^ 00,00 = 70,80
 *  2 => 0, 1, 0, 0 => R(R(R(00,00) ^ e1,00) ^ 00,00) ^ 00,00 = 38,40
 *  1 => 1, 0, 0, 0 => R(R(R(e1,00) ^ 00,00) ^ 00,00) ^ 00,00 = 1c,20
 *  To calculate te rest, XOR result for each bit.
 *   e.g. 6 = 4 ^ 2 => 48,c0
 *
 * Second half is same values rotated by 4-bits.
 */
#if defined(WC_16BIT_CPU)
static const byte R[16][2] = {
    {0x00, 0x00}, {0x1c, 0x20}, {0x38, 0x40}, {0x24, 0x60},
    {0x70, 0x80}, {0x6c, 0xa0}, {0x48, 0xc0}, {0x54, 0xe0},
    {0xe1, 0x00}, {0xfd, 0x20}, {0xd9, 0x40}, {0xc5, 0x60},
    {0x91, 0x80}, {0x8d, 0xa0}, {0xa9, 0xc0}, {0xb5, 0xe0},
};
#elif defined(BIG_ENDIAN_ORDER)
static const word16 R[32] = {
          0x0000,       0x1c20,       0x3840,       0x2460,
          0x7080,       0x6ca0,       0x48c0,       0x54e0,
          0xe100,       0xfd20,       0xd940,       0xc560,
          0x9180,       0x8da0,       0xa9c0,       0xb5e0,

          0x0000,       0x01c2,       0x0384,       0x0246,
          0x0708,       0x06ca,       0x048c,       0x054e,
          0x0e10,       0x0fd2,       0x0d94,       0x0c56,
          0x0918,       0x08da,       0x0a9c,       0x0b5e,
};
#else
static const word16 R[32] = {
          0x0000,       0x201c,       0x4038,       0x6024,
          0x8070,       0xa06c,       0xc048,       0xe054,
          0x00e1,       0x20fd,       0x40d9,       0x60c5,
          0x8091,       0xa08d,       0xc0a9,       0xe0b5,

          0x0000,       0xc201,       0x8403,       0x4602,
          0x0807,       0xca06,       0x8c04,       0x4e05,
          0x100e,       0xd20f,       0x940d,       0x560c,
          0x1809,       0xda08,       0x9c0a,       0x5e0b,
};
#endif

/* Multiply in GF(2^128) defined by polynomial:
 *   x^128 + x^7 + x^2 + x^1 + 1.
 *
 * H: hash key = encrypt(key, 0)
 * x = x * H in field
 *
 * x: cumulative result
 * m: 4-bit table
 *    [0..15] * H
 */
#if defined(WC_16BIT_CPU)
static void GMULT(byte *x, byte m[16][WC_AES_BLOCK_SIZE])
{
    int i, j, n;
    byte Z[WC_AES_BLOCK_SIZE];
    byte a;

    XMEMSET(Z, 0, sizeof(Z));

    for (i = 15; i >= 0; i--) {
        for (n = 0; n < 2; n++) {
            if (n == 0)
                xorbuf(Z, m[x[i] & 0xf], WC_AES_BLOCK_SIZE);
            else {
                xorbuf(Z, m[x[i] >> 4], WC_AES_BLOCK_SIZE);
                if (i == 0)
                    break;
            }
            a = Z[15] & 0xf;

            for (j = 15; j > 0; j--)
                Z[j] = (Z[j-1] << 4) | (Z[j] >> 4);
            Z[0] >>= 4;

            Z[0] ^= R[a][0];
            Z[1] ^= R[a][1];
        }
    }

    XMEMCPY(x, Z, WC_AES_BLOCK_SIZE);
}
#elif defined(WC_32BIT_CPU) && defined(BIG_ENDIAN_ORDER)
static WC_INLINE void GMULT(byte *x, byte m[32][WC_AES_BLOCK_SIZE])
{
    int i;
    word32 z8[4] = {0, 0, 0, 0};
    byte a;
    word32* x8 = (word32*)x;
    word32* m8;
    byte xi;

    for (i = 15; i > 0; i--) {
        xi = x[i];

        /* XOR in (msn * H) */
        m8 = (word32*)m[xi & 0xf];
        z8[0] ^= m8[0]; z8[1] ^= m8[1]; z8[2] ^= m8[2]; z8[3] ^= m8[3];

        /* Cache top byte for remainder calculations - lost in rotate. */
        a = (byte)(z8[3] & 0xff);

        /* Rotate Z by 8-bits */
        z8[3] = (z8[2] << 24) | (z8[3] >> 8);
        z8[2] = (z8[1] << 24) | (z8[2] >> 8);
        z8[1] = (z8[0] << 24) | (z8[1] >> 8);
        z8[0] >>= 8;

        /* XOR in (msn * remainder) [pre-rotated by 4 bits] */
        z8[0] ^= ((word32)R[16 + (a & 0xf)]) << 16;

        xi >>= 4;
        /* XOR in next significant nibble (XORed with H) * remainder */
        m8 = (word32*)m[xi];
        a ^= (byte)(m8[3] >> 12) & 0xf;
        a ^= (byte)((m8[3] << 4) & 0xf0);
        z8[0] ^= ((word32)R[a >> 4]) << 16;

        /* XOR in (next significant nibble * H) [pre-rotated by 4 bits] */
        m8 = (word32*)m[16 + xi];
        z8[0] ^= m8[0]; z8[1] ^= m8[1];
        z8[2] ^= m8[2]; z8[3] ^= m8[3];
    }

    xi = x[0];

    /* XOR in most significant nibble * H */
    m8 = (word32*)m[xi & 0xf];
    z8[0] ^= m8[0]; z8[1] ^= m8[1]; z8[2] ^= m8[2]; z8[3] ^= m8[3];

    /* Cache top byte for remainder calculations - lost in rotate. */
    a = (byte)(z8[3] & 0x0f);

    z8[3] = (z8[2] << 28) | (z8[3] >> 4);
    z8[2] = (z8[1] << 28) | (z8[2] >> 4);
    z8[1] = (z8[0] << 28) | (z8[1] >> 4);
    z8[0] >>= 4;

    /* XOR in most significant nibble * remainder */
    z8[0] ^= ((word32)R[a]) << 16;
    /* XOR in next significant nibble * H */
    m8 = (word32*)m[xi >> 4];
    z8[0] ^= m8[0]; z8[1] ^= m8[1]; z8[2] ^= m8[2]; z8[3] ^= m8[3];

    /* Write back result. */
    x8[0] = z8[0]; x8[1] = z8[1]; x8[2] = z8[2]; x8[3] = z8[3];
}
#elif defined(WC_32BIT_CPU)
static WC_INLINE void GMULT(byte *x, byte m[32][WC_AES_BLOCK_SIZE])
{
    int i;
    word32 z8[4] = {0, 0, 0, 0};
    byte a;
    word32* x8 = (word32*)x;
    word32* m8;
    byte xi;
    word32 n7, n6, n5, n4, n3, n2, n1, n0;

    for (i = 15; i > 0; i--) {
        xi = x[i];

        /* XOR in (msn * H) */
        m8 = (word32*)m[xi & 0xf];
        z8[0] ^= m8[0]; z8[1] ^= m8[1]; z8[2] ^= m8[2]; z8[3] ^= m8[3];

        /* Cache top byte for remainder calculations - lost in rotate. */
        a = (byte)(z8[3] >> 24);

        /* Rotate Z by 8-bits */
        z8[3] = (z8[2] >> 24) | (z8[3] << 8);
        z8[2] = (z8[1] >> 24) | (z8[2] << 8);
        z8[1] = (z8[0] >> 24) | (z8[1] << 8);
        z8[0] <<= 8;

        /* XOR in (msn * remainder) [pre-rotated by 4 bits] */
        z8[0] ^= (word32)R[16 + (a & 0xf)];

        xi >>= 4;
        /* XOR in next significant nibble (XORed with H) * remainder */
        m8 = (word32*)m[xi];
        a ^= (byte)(m8[3] >> 20);
        z8[0] ^= (word32)R[a >> 4];

        /* XOR in (next significant nibble * H) [pre-rotated by 4 bits] */
        m8 = (word32*)m[16 + xi];
        z8[0] ^= m8[0]; z8[1] ^= m8[1];
        z8[2] ^= m8[2]; z8[3] ^= m8[3];
    }

    xi = x[0];

    /* XOR in most significant nibble * H */
    m8 = (word32*)m[xi & 0xf];
    z8[0] ^= m8[0]; z8[1] ^= m8[1]; z8[2] ^= m8[2]; z8[3] ^= m8[3];

    /* Cache top byte for remainder calculations - lost in rotate. */
    a = (z8[3] >> 24) & 0xf;

    /* Rotate z by 4-bits */
    n7 = z8[3] & 0xf0f0f0f0ULL;
    n6 = z8[3] & 0x0f0f0f0fULL;
    n5 = z8[2] & 0xf0f0f0f0ULL;
    n4 = z8[2] & 0x0f0f0f0fULL;
    n3 = z8[1] & 0xf0f0f0f0ULL;
    n2 = z8[1] & 0x0f0f0f0fULL;
    n1 = z8[0] & 0xf0f0f0f0ULL;
    n0 = z8[0] & 0x0f0f0f0fULL;
    z8[3] = (n7 >> 4) | (n6 << 12) | (n4 >> 20);
    z8[2] = (n5 >> 4) | (n4 << 12) | (n2 >> 20);
    z8[1] = (n3 >> 4) | (n2 << 12) | (n0 >> 20);
    z8[0] = (n1 >> 4) | (n0 << 12);

    /* XOR in most significant nibble * remainder */
    z8[0] ^= (word32)R[a];
    /* XOR in next significant nibble * H */
    m8 = (word32*)m[xi >> 4];
    z8[0] ^= m8[0]; z8[1] ^= m8[1]; z8[2] ^= m8[2]; z8[3] ^= m8[3];

    /* Write back result. */
    x8[0] = z8[0]; x8[1] = z8[1]; x8[2] = z8[2]; x8[3] = z8[3];
}
#elif defined(WC_64BIT_CPU) && defined(BIG_ENDIAN_ORDER)
static WC_INLINE void GMULT(byte *x, byte m[32][WC_AES_BLOCK_SIZE])
{
    int i;
    word64 z8[2] = {0, 0};
    byte a;
    word64* x8 = (word64*)x;
    word64* m8;
    byte xi;

    for (i = 15; i > 0; i--) {
        xi = x[i];

        /* XOR in (msn * H) */
        m8 = (word64*)m[xi & 0xf];
        z8[0] ^= m8[0];
        z8[1] ^= m8[1];

        /* Cache top byte for remainder calculations - lost in rotate. */
        a = (byte)(z8[1] & 0xff);

        /* Rotate Z by 8-bits */
        z8[1] = (z8[0] << 56) | (z8[1] >> 8);
        z8[0] >>= 8;

        /* XOR in (next significant nibble * H) [pre-rotated by 4 bits] */
        m8 = (word64*)m[16 + (xi >> 4)];
        z8[0] ^= m8[0];
        z8[1] ^= m8[1];

        /* XOR in (msn * remainder) [pre-rotated by 4 bits] */
        z8[0] ^= ((word64)R[16 + (a & 0xf)]) << 48;
        /* XOR in next significant nibble (XORed with H) * remainder */
        m8 = (word64*)m[xi >> 4];
        a ^= (byte)(m8[1] >> 12) & 0xf;
        a ^= (byte)((m8[1] << 4) & 0xf0);
        z8[0] ^= ((word64)R[a >> 4]) << 48;
    }

    xi = x[0];

    /* XOR in most significant nibble * H */
    m8 = (word64*)m[xi & 0xf];
    z8[0] ^= m8[0];
    z8[1] ^= m8[1];

    /* Cache top byte for remainder calculations - lost in rotate. */
    a = (byte)(z8[1] & 0x0f);

    /* Rotate z by 4-bits */
    z8[1] = (z8[0] << 60) | (z8[1] >> 4);
    z8[0] >>= 4;

    /* XOR in next significant nibble * H */
    m8 = (word64*)m[xi >> 4];
    z8[0] ^= m8[0];
    z8[1] ^= m8[1];
    /* XOR in most significant nibble * remainder */
    z8[0] ^= ((word64)R[a]) << 48;

    /* Write back result. */
    x8[0] = z8[0];
    x8[1] = z8[1];
}
#else
static WC_INLINE void GMULT(byte *x, byte m[32][WC_AES_BLOCK_SIZE])
{
    int i;
    word64 z8[2] = {0, 0};
    byte a;
    word64* x8 = (word64*)x;
    word64* m8;
    word64 n0, n1, n2, n3;
    byte xi;

    for (i = 15; i > 0; i--) {
        xi = x[i];

        /* XOR in (msn * H) */
        m8 = (word64*)m[xi & 0xf];
        z8[0] ^= m8[0];
        z8[1] ^= m8[1];

        /* Cache top byte for remainder calculations - lost in rotate. */
        a = (byte)(z8[1] >> 56);

        /* Rotate Z by 8-bits */
        z8[1] = (z8[0] >> 56) | (z8[1] << 8);
        z8[0] <<= 8;

        /* XOR in (next significant nibble * H) [pre-rotated by 4 bits] */
        m8 = (word64*)m[16 + (xi >> 4)];
        z8[0] ^= m8[0];
        z8[1] ^= m8[1];

        /* XOR in (msn * remainder) [pre-rotated by 4 bits] */
        z8[0] ^= (word64)R[16 + (a & 0xf)];
        /* XOR in next significant nibble (XORed with H) * remainder */
        m8 = (word64*)m[xi >> 4];
        a ^= (byte)(m8[1] >> 52);
        z8[0] ^= (word64)R[a >> 4];
    }

    xi = x[0];

    /* XOR in most significant nibble * H */
    m8 = (word64*)m[xi & 0xf];
    z8[0] ^= m8[0];
    z8[1] ^= m8[1];

    /* Cache top byte for remainder calculations - lost in rotate. */
    a = (z8[1] >> 56) & 0xf;

    /* Rotate z by 4-bits */
    n3 = z8[1] & W64LIT(0xf0f0f0f0f0f0f0f0);
    n2 = z8[1] & W64LIT(0x0f0f0f0f0f0f0f0f);
    n1 = z8[0] & W64LIT(0xf0f0f0f0f0f0f0f0);
    n0 = z8[0] & W64LIT(0x0f0f0f0f0f0f0f0f);
    z8[1] = (n3 >> 4) | (n2 << 12) | (n0 >> 52);
    z8[0] = (n1 >> 4) | (n0 << 12);

    /* XOR in next significant nibble * H */
    m8 = (word64*)m[xi >> 4];
    z8[0] ^= m8[0];
    z8[1] ^= m8[1];
    /* XOR in most significant nibble * remainder */
    z8[0] ^= (word64)R[a];

    /* Write back result. */
    x8[0] = z8[0];
    x8[1] = z8[1];
}
#endif
#endif

void GHASH(Gcm* gcm, const byte* a, word32 aSz, const byte* c,
    word32 cSz, byte* s, word32 sSz)
{
    ALIGN_GCM_TAG byte x[WC_AES_BLOCK_SIZE];
    byte scratch[WC_AES_BLOCK_SIZE];
    word32 blocks, partial;

    XMEMSET(x, 0, WC_AES_BLOCK_SIZE);

    /* Hash in A, the Additional Authentication Data */
    if (aSz != 0 && a != NULL) {
        blocks = aSz / WC_AES_BLOCK_SIZE;
        partial = aSz % WC_AES_BLOCK_SIZE;
    #ifdef GCM_GMULT_LEN
        if (blocks > 0) {
            GCM_GMULT_LEN(gcm, x, a, blocks * WC_AES_BLOCK_SIZE);
            a += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(scratch, a, partial);
            GCM_GMULT_LEN(gcm, x, scratch, WC_AES_BLOCK_SIZE);
        }
    #else
        while (blocks--) {
            xorbuf(x, a, WC_AES_BLOCK_SIZE);
            GMULT(x, gcm->M0);
            a += WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(scratch, a, partial);
            xorbuf(x, scratch, WC_AES_BLOCK_SIZE);
            GMULT(x, gcm->M0);
        }
    #endif
    }

    /* Hash in C, the Ciphertext */
    if (cSz != 0 && c != NULL) {
        blocks = cSz / WC_AES_BLOCK_SIZE;
        partial = cSz % WC_AES_BLOCK_SIZE;
    #ifdef GCM_GMULT_LEN
        if (blocks > 0) {
            GCM_GMULT_LEN(gcm, x, c, blocks * WC_AES_BLOCK_SIZE);
            c += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(scratch, c, partial);
            GCM_GMULT_LEN(gcm, x, scratch, WC_AES_BLOCK_SIZE);
        }
    #else
        while (blocks--) {
            xorbuf(x, c, WC_AES_BLOCK_SIZE);
            GMULT(x, gcm->M0);
            c += WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(scratch, c, partial);
            xorbuf(x, scratch, WC_AES_BLOCK_SIZE);
            GMULT(x, gcm->M0);
        }
    #endif
    }

    /* Hash in the lengths of A and C in bits */
    FlattenSzInBits(&scratch[0], aSz);
    FlattenSzInBits(&scratch[8], cSz);
#ifdef GCM_GMULT_LEN
    GCM_GMULT_LEN(gcm, x, scratch, WC_AES_BLOCK_SIZE);
#else
    xorbuf(x, scratch, WC_AES_BLOCK_SIZE);
    GMULT(x, gcm->M0);
#endif

    /* Copy the result into s. */
    XMEMCPY(s, x, sSz);
    ForceZero(x, sizeof(x));
}

#ifdef WOLFSSL_AESGCM_STREAM
/* No extra initialization for 4-bit table implementation.
 *
 * @param [in] aes  AES GCM object.
 */
#define GHASH_INIT_EXTRA(aes) WC_DO_NOTHING

#ifdef GCM_GMULT_LEN
/* GHASH one block of data.
 *
 * Defer to the length-based implementation with a length of one block - it
 * does the XOR into the tag as well as the multiply.
 *
 * @param [in, out] aes    AES GCM object.
 * @param [in]      block  Block of AAD or cipher text.
 */
#define GHASH_ONE_BLOCK_SW(aes, block)                                  \
   GCM_GMULT_LEN(&(aes)->gcm, AES_TAG(aes), block, WC_AES_BLOCK_SIZE)
#else
/* GHASH one block of data.
 *
 * XOR block into tag and GMULT with H using pre-computed table.
 *
 * @param [in, out] aes    AES GCM object.
 * @param [in]      block  Block of AAD or cipher text.
 */
#define GHASH_ONE_BLOCK_SW(aes, block)                  \
    do {                                                \
        xorbuf(AES_TAG(aes), block, WC_AES_BLOCK_SIZE); \
        GMULT(AES_TAG(aes), (aes)->gcm.M0);             \
    }                                                   \
    while (0)
#endif
#endif /* WOLFSSL_AESGCM_STREAM */
#elif defined(GCM_INT_MUL)
/* Table-free GHASH multiply using integer multiplies.
 *
 * There are no tables and no branches or memory addresses that depend on H or
 * the GHASH state, so it is cache-attack resistant provided the CPU's integer
 * multiply runs in constant time.
 *
 * A carry-less multiply is done with ordinary multiplies on the operands split
 * into four interleaved bit-sets (every fourth bit): no result bit gets enough
 * terms for a carry to reach the next bit of the same set. Values are kept in
 * GCM's reflected bit order: the 255-bit product is shifted left by one and
 * reduced modulo x^128 + x^7 + x^2 + x + 1.
 *
 * Three variants, all with the same results:
 *  - 64-bit CPUs: 64x64->64 multiplies; 128x128 product by Karatsuba from
 *    three 64x64 products, the high halves from bit-reversed operands.
 *  - 32-bit CPUs, and Cortex-A55/A53 whose 64-bit multiply latency depends on
 *    the operands: 32x32->64 multiplies (e.g. UMULL); two levels of Karatsuba
 *    give nine 32x32 products, each computed in full.
 *  - GCM_INT_MUL_32_ONLY (any CPU; default on M-profile Arm without DSP,
 *    e.g. Cortex-M0/M3, whose UMULL is not constant time on all cores, and
 *    without a 64-bit type): 32x32->32 multiplies only; high halves from
 *    bit-reversed operands.
 * Not cache-attack resistant where even 32x32->32 MUL timing depends on the
 * operands (e.g. ARM7TDMI, MIPS32 4K, PowerPC 750, RISC-V without Zkt, AVR):
 * settings.h does not make it the default there (WC_GCM_MUL_VAR_TIME).
 */
/* The variant (GCM_IM_64, GCM_IM_32W or GCM_IM_32) is chosen in aes.h, as it
 * sizes GcmIntMulKey, and recorded in options.h by configure and CMake. */

#if !defined(FREESCALE_LTC_AES_GCM)
/* The GCM_INT_MUL multiply is compiled: AES-GCM-SIV POLYVAL uses it too. */
#define WC_GCM_INT_MUL_C

/* GMULT() scratch. Its contents (e.g. the 32-bit variants' partial products
 * of the data with H) reveal H, so it is owned by the surrounding GHASH
 * operation, reused for every block and cleared once when that operation
 * returns, as GcmScratch is for the other C GHASHes. The 64-bit variant keeps
 * its temporaries in scalars and does not use it. */
#ifdef GCM_IM_64
typedef struct GcmImScratch {
    byte unused;
} GcmImScratch;
#else
typedef GcmIm32Scratch GcmImScratch;
#endif

#ifdef GCM_IM_64
typedef word64 GcmImWord;
/* Octets in a word. */
#define GCM_IM_OCTETS   8
#else
typedef word32 GcmImWord;
#define GCM_IM_OCTETS   4
#endif
/* Number of words in a block. Counted in octets, not sizeof(): on
 * WOLFSSL_WIDE_BYTE targets a byte cell holds one octet but is wider than 8
 * bits, so sizeof(word32) is less than 4. */
#define GCM_IM_WORDS    (WC_AES_BLOCK_SIZE / GCM_IM_OCTETS)

/* Load GCM_IM_OCTETS octets as a big-endian word. */
static WC_INLINE GcmImWord GcmImLoad(const byte* p)
{
    GcmImWord v = 0;
#ifdef WOLFSSL_WIDE_BYTE
    /* One octet per byte cell: assemble the word from the octets. */
    int i;
    for (i = 0; i < GCM_IM_OCTETS; i++) {
        v = (GcmImWord)((v << 8) | WC_OCTET(p[i]));
    }
#else
    XMEMCPY(&v, p, sizeof(v));
    #ifdef LITTLE_ENDIAN_ORDER
        #ifdef GCM_IM_64
    v = ByteReverseWord64(v);
        #else
    v = ByteReverseWord32(v);
        #endif
    #endif
#endif
    return v;
}

/* Store a word as GCM_IM_OCTETS big-endian octets. */
static WC_INLINE void GcmImStore(byte* p, GcmImWord v)
{
#ifdef WOLFSSL_WIDE_BYTE
    /* One octet per byte cell. */
    int i;
    for (i = GCM_IM_OCTETS - 1; i >= 0; i--) {
        p[i] = WC_OCTET(v);
        v >>= 8;
    }
#else
    #ifdef LITTLE_ENDIAN_ORDER
        #ifdef GCM_IM_64
    v = ByteReverseWord64(v);
        #else
    v = ByteReverseWord32(v);
        #endif
    #endif
    XMEMCPY(p, &v, sizeof(v));
#endif
}

#if defined(WOLFSSL_AESGCM_STREAM) || defined(WOLFSSL_AESGCM_SIV) || \
    defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM)
/* Load a block into GHASH state words; x[0] is the first word of the block.
 * Only needed to resume from a stored state: streaming tag, AES-GCM-SIV
 * POLYVAL sum and the PPC assembly's GHASH state. */
static WC_INLINE void GcmImLoadBlock(GcmImWord* x, const byte* p)
{
    int i;
    for (i = 0; i < GCM_IM_WORDS; i++) {
        x[i] = GcmImLoad(p + i * GCM_IM_OCTETS);
    }
}
#endif

/* Store GHASH state words as a block. */
static WC_INLINE void GcmImStoreBlock(byte* p, const GcmImWord* x)
{
    int i;
    for (i = 0; i < GCM_IM_WORDS; i++) {
        GcmImStore(p + i * GCM_IM_OCTETS, x[i]);
    }
}

#ifdef GCM_IM_64
/* GcmIntMulLo(), GcmBitRev() and GcmIntMul64() are defined above, shared
 * with the AES-GCM-SIV POLYVAL multiply. */

/* Prepare H for GMULT: ws->w64 = { H.hi, H.lo, rev(H.hi), rev(H.lo) }.
 * Called by GenerateM0() to fill gcm->M0, and for the GCM-SIV POLYVAL key. */
static WC_INLINE void GcmIntMulSetKey(GcmIntMulKey* WC_RESTRICT ws,
    const byte* h)
{
    ws->w64[0] = GcmImLoad(h);
    ws->w64[1] = GcmImLoad(h + 8);
    ws->w64[2] = GcmBitRev(ws->w64[0]);
    ws->w64[3] = GcmBitRev(ws->w64[1]);
}

/* x = (x ^ d) * H in GF(2^128).
 *
 * @param [in, out] x   GHASH state as two big-endian words.
 * @param [in]      d   Block of data to XOR in first.
 * @param [in]      ws  H as prepared by GcmIntMulSetKey().
 * @param [in]      s   Scratch: unused, the temporaries are scalars.
 */
static void GMULT(GcmImWord* x, const byte* d,
    const GcmIntMulKey* WC_RESTRICT ws, GcmImScratch* WC_RESTRICT s)
{
    (void)s;
    GcmIntMul64(x, x[0] ^ GcmImLoad(d), x[1] ^ GcmImLoad(d + 8), ws->w64);
}

#else /* GCM_IM_32W || GCM_IM_32 */
/* GcmIm32PrepKey() and GcmIntMul32x4() are defined above, shared with the
 * AES-GCM-SIV POLYVAL multiply. */

/* Prepare H for GMULT: ws->w32[0..8] = Karatsuba operands of H (words least
 * significant first) and, for GCM_IM_32, ws->w32[9..17] = those of the
 * bit-reversed H words. GMULT() then needs no copy of H on its stack.
 * Called by GenerateM0() to fill gcm->M0. */
static WC_INLINE void GcmIntMulSetKey(GcmIntMulKey* WC_RESTRICT ws,
    const byte* h)
{
    word32 w[4];
    int i;

    for (i = 0; i < 4; i++) {
        w[i] = GcmImLoad(h + 4 * (3 - i));
    }
    GcmIm32PrepKey(ws->w32, w);
    ForceZero(w, sizeof(w));
}

/* x = (x ^ d) * H in GF(2^128).
 *
 * @param [in, out] x   GHASH state as four big-endian words.
 * @param [in]      d   Block of data to XOR in first.
 * @param [in]      ws  H as prepared by GcmIntMulSetKey().
 * @param [in]      s   Scratch for the products, which reveal H: the caller
 *                      clears it once when its GHASH operation is done.
 */
static void GMULT(GcmImWord* x, const byte* d,
    const GcmIntMulKey* WC_RESTRICT ws, GcmImScratch* WC_RESTRICT s)
{
    int i;

    /* Words least significant first: x[3] is the last word of the block. */
    for (i = 0; i < 4; i++) {
        s->w[i] = x[3 - i] ^ GcmImLoad(d + 4 * (3 - i));
    }
    GcmIntMul32x4(x, ws->w32, s);
}
#endif /* GCM_IM_64 */

/* XOR a (zero padded) block of data into x and multiply by H.
 * GMULT does the XOR on the words it loads: doing it here lets the compiler
 * vectorise it into wide accesses of x that cannot be store-forwarded from
 * GMULT's word stores, stalling every block. */
static WC_INLINE void GcmIntMulBlock(GcmImWord* x, const byte* d, word32 sz,
    const GcmIntMulKey* WC_RESTRICT ws, GcmImScratch* WC_RESTRICT s)
{
    byte block[WC_AES_BLOCK_SIZE];

    if (sz != WC_AES_BLOCK_SIZE) {
        XMEMSET(block, 0, WC_AES_BLOCK_SIZE);
        XMEMCPY(block, d, sz);
        d = block;
    }
    GMULT(x, d, ws, s);
}

/* Prepare the GHASH key in gcm->M0 from H.
 *
 * The C GHASH reads only gcm->M0: on x86 the AES-NI streaming asm overwrites
 * gcm->H with H in its own format, and the C code runs on the same object when
 * the vector registers are unavailable (WC_C_DYNAMIC_FALLBACK).
 *
 * @param [in, out] gcm  GCM object with H set.
 */
void GenerateM0(Gcm* gcm)
{
    GcmIntMulSetKey(&gcm->M0, gcm->H);
}

/* GHASH of A and C with the key k (H prepared by GcmIntMulSetKey()).
 *
 * @param [in] k  Prepared H.
 */
static void GcmIntMulGhash(const GcmIntMulKey* k, const byte* a, word32 aSz,
    const byte* c, word32 cSz, byte* s, word32 sSz)
{
    GcmImWord x[GCM_IM_WORDS];
    /* Lengths in bytes, before the loops below consume aSz and cSz. */
    word32 aLen = aSz;
    word32 cLen = cSz;
    byte out[WC_AES_BLOCK_SIZE];
    GcmImScratch scr;

    XMEMSET(x, 0, sizeof(x));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("GHASH x", x, sizeof(x));
    XMEMSET(&scr, 0, sizeof(scr));
    wc_MemZero_Add("GHASH scr", &scr, sizeof(scr));
#endif

    /* Hash in A, the Additional Authentication Data */
    if (aSz != 0 && a != NULL) {
        while (aSz >= WC_AES_BLOCK_SIZE) {
            GcmIntMulBlock(x, a, WC_AES_BLOCK_SIZE, k, &scr);
            a += WC_AES_BLOCK_SIZE;
            aSz -= WC_AES_BLOCK_SIZE;
        }
        if (aSz != 0) {
            GcmIntMulBlock(x, a, aSz, k, &scr);
        }
    }

    /* Hash in C, the Ciphertext */
    if (cSz != 0 && c != NULL) {
        while (cSz >= WC_AES_BLOCK_SIZE) {
            GcmIntMulBlock(x, c, WC_AES_BLOCK_SIZE, k, &scr);
            c += WC_AES_BLOCK_SIZE;
            cSz -= WC_AES_BLOCK_SIZE;
        }
        if (cSz != 0) {
            GcmIntMulBlock(x, c, cSz, k, &scr);
        }
    }

    /* Hash in the lengths in bits of A and C */
    FlattenSzInBits(&out[0], aLen);
    FlattenSzInBits(&out[8], cLen);
    GcmIntMulBlock(x, out, WC_AES_BLOCK_SIZE, k, &scr);

    GcmImStoreBlock(out, x);
    XMEMCPY(s, out, sSz);
    ForceZero(out, sizeof(out));
    ForceZero(x, sizeof(x));
    ForceZero(&scr, sizeof(scr));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(x, sizeof(x));
    wc_MemZero_Check(&scr, sizeof(scr));
#endif
}

/* GHASH for callers outside this file, which set gcm->H and may not call
 * GenerateM0() (e.g. SM4-GCM in wolfSM): the key is prepared from gcm->H.
 */
void GHASH(Gcm* gcm, const byte* a, word32 aSz, const byte* c,
    word32 cSz, byte* s, word32 sSz)
{
    GcmIntMulKey k;

    GcmIntMulSetKey(&k, gcm->H);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("GHASH k", &k, sizeof(k));
#endif
    GcmIntMulGhash(&k, a, aSz, c, cSz, s, sSz);
    ForceZero(&k, sizeof(k));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(&k, sizeof(k));
#endif
}

/* AES-GCM in this file uses the key that GenerateM0() put in gcm->M0, as
 * gcm->H may be in the AES-NI asm's format (see GenerateM0()). */
#define GHASH(gcm, a, aSz, c, cSz, s, sSz) \
    GcmIntMulGhash(&(gcm)->M0, a, aSz, c, cSz, s, sSz)

#if defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM)
/* GHASH whole blocks into x for the PPC assembly AES-GCM.
 *
 * @param [in, out] x    GHASH state as a block.
 * @param [in]      k    Prepared H.
 * @param [in]      a    Data: whole blocks.
 * @param [in]      len  Length of data in bytes.
 */
static void GcmIntMulGmultLen(byte* x, const GcmIntMulKey* k, const byte* a,
    unsigned long len)
{
    GcmImWord w[GCM_IM_WORDS];
    GcmImScratch scr;

    GcmImLoadBlock(w, x);
    while (len >= WC_AES_BLOCK_SIZE) {
        GMULT(w, a, k, &scr);
        a += WC_AES_BLOCK_SIZE;
        len -= WC_AES_BLOCK_SIZE;
    }
    GcmImStoreBlock(x, w);
    ForceZero(w, sizeof(w));
    ForceZero(&scr, sizeof(scr));
}
#define GCM_GMULT_LEN(gcm, x, a, len) \
    GcmIntMulGmultLen(x, &(gcm)->M0, a, len)
#endif /* WOLFSSL_PPC64_ASM || WOLFSSL_PPC32_ASM */
#endif /* !FREESCALE_LTC_AES_GCM */

#ifdef WOLFSSL_AESGCM_STREAM
/* No extra initialization: the key in gcm.M0 is used as stored.
 *
 * @param [in] aes  AES GCM object.
 */
#define GHASH_INIT_EXTRA(aes) WC_DO_NOTHING

/* GHASH one block of data.
 *
 * XOR block into tag and GMULT with H (as prepared in gcm.M0). Uses the
 * GMULT() scratch imScratch of GHASH_UPDATE()/GHASH_FINAL(), which clear it.
 *
 * @param [in, out] aes    AES GCM object.
 * @param [in]      block  Block of AAD or cipher text.
 */
#define GHASH_ONE_BLOCK_SW(aes, block)                                 \
    do {                                                               \
        GcmImWord x_[GCM_IM_WORDS];                                    \
        GcmImLoadBlock(x_, AES_TAG(aes));                              \
        GcmIntMulBlock(x_, block, WC_AES_BLOCK_SIZE, &(aes)->gcm.M0,   \
            &imScratch);                                               \
        GcmImStoreBlock(AES_TAG(aes), x_);                             \
    }                                                                  \
    while (0)

#endif /* WOLFSSL_AESGCM_STREAM */
/* end GCM_INT_MUL */
#elif defined(WORD64_AVAILABLE) && !defined(GCM_WORD32)
/* GCM_WORD64 */

#if !defined(FREESCALE_LTC_AES_GCM)
#define GCM_C_GMULT
/* C multiplication scratch is owned by the surrounding GHASH operation.
 * Reuse it for every block and erase once when that operation returns. Keeping
 * it off Gcm also preserves concurrent read-only use of a keyed Gcm object. */
static void GMULT(word64* X, word64* Y, GcmScratch* WC_RESTRICT ws)
{
    word64* Z = ws->w64;
    word64* V = ws->w64 + 2;
    int i, j;
    word64 v1;
    XMEMSET(Z, 0, WC_AES_BLOCK_SIZE);
    V[0] = X[0];  V[1] = X[1];

    for (i = 0; i < 2; i++)
    {
        word64 y = Y[i];
        for (j = 0; j < 64; j++)
        {
#ifndef AES_GCM_GMULT_NCT
            word64 mask = 0 - (y >> 63);
            Z[0] ^= V[0] & mask;
            Z[1] ^= V[1] & mask;
#else
            if (y & 0x8000000000000000ULL) {
                Z[0] ^= V[0];
                Z[1] ^= V[1];
            }
#endif

            v1 = (0 - (V[1] & 1)) & 0xE100000000000000ULL;
            V[1] >>= 1;
            V[1] |= V[0] << 63;
            V[0] >>= 1;
            V[0] ^= v1;
            y <<= 1;
        }
    }
    X[0] = Z[0];
    X[1] = Z[1];
}


void GHASH(Gcm* gcm, const byte* a, word32 aSz, const byte* c,
    word32 cSz, byte* s, word32 sSz)
{
#ifdef GCM_C_GMULT
    GcmScratch gmultScratch;
#endif
    word64 x[2] = {0,0};
    word32 blocks, partial;
    word64 bigH[2];

#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("GHASH x", x, sizeof(x));
    wc_MemZero_Add("GHASH bigH", bigH, sizeof(bigH));
#endif
    XMEMCPY(bigH, gcm->H, WC_AES_BLOCK_SIZE);
    #ifdef LITTLE_ENDIAN_ORDER
        ByteReverseWords64(bigH, bigH, WC_AES_BLOCK_SIZE);
    #endif

    /* Hash in A, the Additional Authentication Data */
    if (aSz != 0 && a != NULL) {
        word64 bigA[2];
        blocks = aSz / WC_AES_BLOCK_SIZE;
        partial = aSz % WC_AES_BLOCK_SIZE;
        while (blocks--) {
            XMEMCPY(bigA, a, WC_AES_BLOCK_SIZE);
            #ifdef LITTLE_ENDIAN_ORDER
                ByteReverseWords64(bigA, bigA, WC_AES_BLOCK_SIZE);
            #endif
            x[0] ^= bigA[0];
            x[1] ^= bigA[1];
            GMULT(x, bigH, &gmultScratch);
            a += WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(bigA, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(bigA, a, partial);
            #ifdef LITTLE_ENDIAN_ORDER
                ByteReverseWords64(bigA, bigA, WC_AES_BLOCK_SIZE);
            #endif
            x[0] ^= bigA[0];
            x[1] ^= bigA[1];
            GMULT(x, bigH, &gmultScratch);
        }
    }

    /* Hash in C, the Ciphertext */
    if (cSz != 0 && c != NULL) {
        word64 bigC[2];
        blocks = cSz / WC_AES_BLOCK_SIZE;
        partial = cSz % WC_AES_BLOCK_SIZE;
        while (blocks--) {
            XMEMCPY(bigC, c, WC_AES_BLOCK_SIZE);
            #ifdef LITTLE_ENDIAN_ORDER
                ByteReverseWords64(bigC, bigC, WC_AES_BLOCK_SIZE);
            #endif
            x[0] ^= bigC[0];
            x[1] ^= bigC[1];
            GMULT(x, bigH, &gmultScratch);
            c += WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(bigC, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(bigC, c, partial);
            #ifdef LITTLE_ENDIAN_ORDER
                ByteReverseWords64(bigC, bigC, WC_AES_BLOCK_SIZE);
            #endif
            x[0] ^= bigC[0];
            x[1] ^= bigC[1];
            GMULT(x, bigH, &gmultScratch);
        }
    }

    /* Hash in the lengths in bits of A and C */
    {
        word64 len[2];
        len[0] = aSz; len[1] = cSz;
        /* Lengths are in bytes. Convert to bits. */
        len[0] *= 8;
        len[1] *= 8;

        x[0] ^= len[0];
        x[1] ^= len[1];
        GMULT(x, bigH, &gmultScratch);
    }
    #ifdef LITTLE_ENDIAN_ORDER
        ByteReverseWords64(x, x, WC_AES_BLOCK_SIZE);
    #endif
    XMEMCPY(s, x, sSz);
    ForceZero(x, sizeof(x));
    /* bigH is a copy of the hash subkey H. */
    ForceZero(bigH, sizeof(bigH));
#ifdef GCM_C_GMULT
    ForceZero(&gmultScratch, sizeof(gmultScratch));
#endif
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(x, sizeof(x));
    wc_MemZero_Check(bigH, sizeof(bigH));
#endif
}
#endif /* !FREESCALE_LTC_AES_GCM */

#ifdef WOLFSSL_AESGCM_STREAM

#ifdef LITTLE_ENDIAN_ORDER

/* No extra initialization: H stays as set with the key, and each block
 * multiplies by a byte-reversed copy.
 *
 * @param [in] aes  AES GCM object.
 */
#define GHASH_INIT_EXTRA(aes) WC_DO_NOTHING

/* GHASH one block of data..
 *
 * XOR block into tag and GMULT with H.
 *
 * @param [in, out] aes    AES GCM object.
 * @param [in]      block  Block of AAD or cipher text.
 */
#define GHASH_ONE_BLOCK_SW(aes, block)                           \
    do {                                                         \
        word64* x = (word64*)AES_TAG(aes);                       \
        word64 h[2];                                             \
        word64 block64[2];                                       \
        ByteReverseWords64(h, (word64*)aes->gcm.H,               \
            WC_AES_BLOCK_SIZE);                                  \
        XMEMCPY(block64, block, WC_AES_BLOCK_SIZE);              \
        ByteReverseWords64(block64, block64, WC_AES_BLOCK_SIZE); \
        x[0] ^= block64[0];                                      \
        x[1] ^= block64[1];                                      \
        GMULT(x, h, &gmultScratch);                              \
        ForceZero(h, sizeof(h));                                 \
    }                                                            \
    while (0)

/* GHASH in AAD and cipher text lengths in bits.
 *
 * Convert tag back to little-endian.
 *
 * @param [in, out] aes  AES GCM object.
 */
#define GHASH_LEN_BLOCK(aes)                            \
    do {                                                \
        word64* x = (word64*)AES_TAG(aes);              \
        word64 h[2];                                    \
        word64 len[2];                                  \
        ByteReverseWords64(h, (word64*)aes->gcm.H,      \
            WC_AES_BLOCK_SIZE);                         \
        len[0] = aes->aSz; len[1] = aes->cSz;           \
        /* Lengths are in bytes. Convert to bits. */    \
        len[0] *= 8;                                    \
        len[1] *= 8;                                    \
                                                        \
        x[0] ^= len[0];                                 \
        x[1] ^= len[1];                                 \
        GMULT(x, h, &gmultScratch);                     \
        ForceZero(h, sizeof(h));                        \
        ByteReverseWords64(x, x, WC_AES_BLOCK_SIZE);    \
    }                                                   \
    while (0)

#else

/* No extra initialization for small implementation.
 *
 * @param [in] aes  AES GCM object.
 */
#define GHASH_INIT_EXTRA(aes) WC_DO_NOTHING

/* GHASH one block of data..
 *
 * XOR block into tag and GMULT with H.
 *
 * @param [in, out] aes    AES GCM object.
 * @param [in]      block  Block of AAD or cipher text.
 */
#define GHASH_ONE_BLOCK_SW(aes, block)              \
    do {                                            \
        word64* x = (word64*)AES_TAG(aes);          \
        word64* h = (word64*)aes->gcm.H;            \
        word64 block64[2];                          \
        XMEMCPY(block64, block, WC_AES_BLOCK_SIZE); \
        x[0] ^= block64[0];                         \
        x[1] ^= block64[1];                         \
        GMULT(x, h, &gmultScratch);                 \
    }                                               \
    while (0)

/* GHASH in AAD and cipher text lengths in bits.
 *
 * Convert tag back to little-endian.
 *
 * @param [in, out] aes  AES GCM object.
 */
#define GHASH_LEN_BLOCK(aes)                            \
    do {                                                \
        word64* x = (word64*)AES_TAG(aes);              \
        word64* h = (word64*)aes->gcm.H;                \
        word64 len[2];                                  \
        len[0] = aes->aSz; len[1] = aes->cSz;           \
        /* Lengths are in bytes. Convert to bits. */    \
        len[0] *= 8;                                    \
        len[1] *= 8;                                    \
                                                        \
        x[0] ^= len[0];                                 \
        x[1] ^= len[1];                                 \
        GMULT(x, h, &gmultScratch);                     \
    }                                                   \
    while (0)

#endif /* !LITTLE_ENDIAN_ORDER */

#endif /* WOLFSSL_AESGCM_STREAM */
/* end defined(WORD64_AVAILABLE) && !defined(GCM_WORD32) */
#else /* GCM_WORD32 */

#define GCM_C_GMULT
/* C multiplication scratch is owned by the surrounding GHASH operation.
 * Reuse it for every block and erase once when that operation returns. Keeping
 * it off Gcm also preserves concurrent read-only use of a keyed Gcm object. */
static void GMULT(word32* X, word32* Y, GcmScratch* WC_RESTRICT ws)
{
    word32* Z = ws->w32;
    word32* V = ws->w32 + 4;
    int i, j;

    XMEMSET(Z, 0, WC_AES_BLOCK_SIZE);
    V[0] = X[0];  V[1] = X[1]; V[2] =  X[2]; V[3] =  X[3];

    for (i = 0; i < 4; i++)
    {
        word32 y = Y[i];
        for (j = 0; j < 32; j++)
        {
            word32 mask  = (word32)0U - (y >> 31);
            word32 carry = (word32)0U - (V[3] & 0x00000001);

            Z[0] ^= V[0] & mask;
            Z[1] ^= V[1] & mask;
            Z[2] ^= V[2] & mask;
            Z[3] ^= V[3] & mask;

            V[3] = (V[3] >> 1) | (V[2] << 31);
            V[2] = (V[2] >> 1) | (V[1] << 31);
            V[1] = (V[1] >> 1) | (V[0] << 31);
            V[0] = (V[0] >> 1) ^ (0xE1000000 & carry);
            y <<= 1;
        }
    }
    X[0] = Z[0];
    X[1] = Z[1];
    X[2] = Z[2];
    X[3] = Z[3];
}


void GHASH(Gcm* gcm, const byte* a, word32 aSz, const byte* c,
    word32 cSz, byte* s, word32 sSz)
{
#ifdef GCM_C_GMULT
    GcmScratch gmultScratch;
#endif
    word32 x[4] = {0,0,0,0};
    word32 blocks, partial;
    word32 bigH[4];

#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("GHASH x", x, sizeof(x));
    wc_MemZero_Add("GHASH bigH", bigH, sizeof(bigH));
#endif
    XMEMCPY(bigH, gcm->H, WC_AES_BLOCK_SIZE);
    #ifdef LITTLE_ENDIAN_ORDER
        ByteReverseWords(bigH, bigH, WC_AES_BLOCK_SIZE);
    #endif

    /* Hash in A, the Additional Authentication Data */
    if (aSz != 0 && a != NULL) {
        word32 bigA[4];
        blocks = aSz / WC_AES_BLOCK_SIZE;
        partial = aSz % WC_AES_BLOCK_SIZE;
        while (blocks--) {
            XMEMCPY(bigA, a, WC_AES_BLOCK_SIZE);
            #ifdef LITTLE_ENDIAN_ORDER
                ByteReverseWords(bigA, bigA, WC_AES_BLOCK_SIZE);
            #endif
            x[0] ^= bigA[0];
            x[1] ^= bigA[1];
            x[2] ^= bigA[2];
            x[3] ^= bigA[3];
            GMULT(x, bigH, &gmultScratch);
            a += WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(bigA, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(bigA, a, partial);
            #ifdef LITTLE_ENDIAN_ORDER
                ByteReverseWords(bigA, bigA, WC_AES_BLOCK_SIZE);
            #endif
            x[0] ^= bigA[0];
            x[1] ^= bigA[1];
            x[2] ^= bigA[2];
            x[3] ^= bigA[3];
            GMULT(x, bigH, &gmultScratch);
        }
    }

    /* Hash in C, the Ciphertext */
    if (cSz != 0 && c != NULL) {
        word32 bigC[4];
        blocks = cSz / WC_AES_BLOCK_SIZE;
        partial = cSz % WC_AES_BLOCK_SIZE;
        while (blocks--) {
            XMEMCPY(bigC, c, WC_AES_BLOCK_SIZE);
            #ifdef LITTLE_ENDIAN_ORDER
                ByteReverseWords(bigC, bigC, WC_AES_BLOCK_SIZE);
            #endif
            x[0] ^= bigC[0];
            x[1] ^= bigC[1];
            x[2] ^= bigC[2];
            x[3] ^= bigC[3];
            GMULT(x, bigH, &gmultScratch);
            c += WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(bigC, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(bigC, c, partial);
            #ifdef LITTLE_ENDIAN_ORDER
                ByteReverseWords(bigC, bigC, WC_AES_BLOCK_SIZE);
            #endif
            x[0] ^= bigC[0];
            x[1] ^= bigC[1];
            x[2] ^= bigC[2];
            x[3] ^= bigC[3];
            GMULT(x, bigH, &gmultScratch);
        }
    }

    /* Hash in the lengths in bits of A and C */
    {
        word32 len[4];

        /* Lengths are in bytes. Convert to bits. */
        len[0] = (aSz >> (CHAR_BIT*sizeof(aSz) - 3));
        len[1] = aSz << 3;
        len[2] = (cSz >> (CHAR_BIT*sizeof(cSz) - 3));
        len[3] = cSz << 3;

        x[0] ^= len[0];
        x[1] ^= len[1];
        x[2] ^= len[2];
        x[3] ^= len[3];
        GMULT(x, bigH, &gmultScratch);
    }
    #ifdef LITTLE_ENDIAN_ORDER
        ByteReverseWords(x, x, WC_AES_BLOCK_SIZE);
    #endif
    XMEMCPY(s, x, sSz);
    ForceZero(x, sizeof(x));
    /* bigH is a copy of the hash subkey H. */
    ForceZero(bigH, sizeof(bigH));
#ifdef GCM_C_GMULT
    ForceZero(&gmultScratch, sizeof(gmultScratch));
#endif
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(x, sizeof(x));
    wc_MemZero_Check(bigH, sizeof(bigH));
#endif
}

#ifdef WOLFSSL_AESGCM_STREAM
#ifdef LITTLE_ENDIAN_ORDER
/* No extra initialization: H stays as set with the key, and each block
 * multiplies by a byte-reversed copy.
 *
 * @param [in] aes  AES GCM object.
 */
#define GHASH_INIT_EXTRA(aes) WC_DO_NOTHING

/* GHASH one block of data..
 *
 * XOR block, in big-endian form, into tag and GMULT with H.
 *
 * @param [in, out] aes    AES GCM object.
 * @param [in]      block  Block of AAD or cipher text.
 */
#define GHASH_ONE_BLOCK_SW(aes, block)                       \
    do {                                                     \
        word32* x = (word32*)AES_TAG(aes);                   \
        word32 h[4];                                         \
        word32 bigEnd[4];                                    \
        ByteReverseWords(h, (word32*)aes->gcm.H,             \
            WC_AES_BLOCK_SIZE);                              \
        XMEMCPY(bigEnd, block, WC_AES_BLOCK_SIZE);           \
        ByteReverseWords(bigEnd, bigEnd, WC_AES_BLOCK_SIZE); \
        x[0] ^= bigEnd[0];                                   \
        x[1] ^= bigEnd[1];                                   \
        x[2] ^= bigEnd[2];                                   \
        x[3] ^= bigEnd[3];                                   \
        GMULT(x, h, &gmultScratch);                          \
        ForceZero(h, sizeof(h));                             \
    }                                                        \
    while (0)

/* GHASH in AAD and cipher text lengths in bits.
 *
 * Convert tag back to little-endian.
 *
 * @param [in, out] aes  AES GCM object.
 */
#define GHASH_LEN_BLOCK(aes)                                \
    do {                                                    \
        word32 len[4];                                      \
        word32* x = (word32*)AES_TAG(aes);                  \
        word32 h[4];                                        \
        ByteReverseWords(h, (word32*)aes->gcm.H,            \
            WC_AES_BLOCK_SIZE);                             \
        len[0] = (aes->aSz >> (CHAR_BIT*sizeof(aes->aSz) - 3));    \
        len[1] = aes->aSz << 3;                             \
        len[2] = (aes->cSz >> (CHAR_BIT*sizeof(aes->cSz) - 3));    \
        len[3] = aes->cSz << 3;                             \
        x[0] ^= len[0];                                     \
        x[1] ^= len[1];                                     \
        x[2] ^= len[2];                                     \
        x[3] ^= len[3];                                     \
        GMULT(x, h, &gmultScratch);                         \
        ForceZero(h, sizeof(h));                            \
        ByteReverseWords(x, x, WC_AES_BLOCK_SIZE);          \
    }                                                       \
    while (0)
#else
/* No extra initialization for 32-bit word implementation.
 *
 * @param [in] aes  AES GCM object.
 */
#define GHASH_INIT_EXTRA(aes) WC_DO_NOTHING

/* GHASH one block of data..
 *
 * XOR block into tag and GMULT with H.
 *
 * @param [in, out] aes    AES GCM object.
 * @param [in]      block  Block of AAD or cipher text.
 */
#define GHASH_ONE_BLOCK_SW(aes, block)              \
    do {                                            \
        word32* x = (word32*)AES_TAG(aes);          \
        word32* h = (word32*)aes->gcm.H;            \
        word32 block32[4];                          \
        XMEMCPY(block32, block, WC_AES_BLOCK_SIZE); \
        x[0] ^= block32[0];                         \
        x[1] ^= block32[1];                         \
        x[2] ^= block32[2];                         \
        x[3] ^= block32[3];                         \
        GMULT(x, h, &gmultScratch);                 \
    }                                               \
    while (0)

/* GHASH in AAD and cipher text lengths in bits.
 *
 * @param [in, out] aes  AES GCM object.
 */
#define GHASH_LEN_BLOCK(aes)                                \
    do {                                                    \
        word32 len[4];                                      \
        word32* x = (word32*)AES_TAG(aes);                  \
        word32* h = (word32*)aes->gcm.H;                    \
        len[0] = (aes->aSz >> (CHAR_BIT*sizeof(aes->aSz) - 3));    \
        len[1] = aes->aSz << 3;                             \
        len[2] = (aes->cSz >> (CHAR_BIT*sizeof(aes->cSz) - 3));    \
        len[3] = aes->cSz << 3;                             \
        x[0] ^= len[0];                                     \
        x[1] ^= len[1];                                     \
        x[2] ^= len[2];                                     \
        x[3] ^= len[3];                                     \
        GMULT(x, h, &gmultScratch);                         \
    }                                                       \
    while (0)
#endif /* LITTLE_ENDIAN_ORDER */
#endif /* WOLFSSL_AESGCM_STREAM */
#endif /* end GCM_WORD32 */

#if !defined(WOLFSSL_XILINX_CRYPT) && !defined(WOLFSSL_AFALG_XILINX_AES)
#ifdef WOLFSSL_AESGCM_STREAM
#ifndef GHASH_LEN_BLOCK
/* Hash in the lengths of the AAD and cipher text in bits.
 *
 * Default implementation.
 *
 * @param [in, out] aes  AES GCM object.
 */
#define GHASH_LEN_BLOCK(aes)                      \
    do {                                          \
        byte scratch[WC_AES_BLOCK_SIZE];          \
        FlattenSzInBits(&scratch[0], (aes)->aSz); \
        FlattenSzInBits(&scratch[8], (aes)->cSz); \
        GHASH_ONE_BLOCK(aes, scratch);            \
    }                                             \
    while (0)
#endif

/* Initialize a GHASH for streaming operations.
 *
 * @param [in, out] aes  AES GCM object.
 */
static void GHASH_INIT(Aes* aes) {
    /* Set tag to all zeros as initial value. */
    XMEMSET(AES_TAG(aes), 0, WC_AES_BLOCK_SIZE);
    /* Reset counts of AAD and cipher text. */
    aes->aOver = 0;
    aes->cOver = 0;
#if defined(__aarch64__) && defined(WOLFSSL_ARMASM) && \
    !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
    if (aes->use_aes_hw_crypto && aes->use_pmull_hw_crypto) {
        ; /* Don't do extra initialization. */
    }
    else
#endif
    {
        /* Extra initialization based on implementation. */
        GHASH_INIT_EXTRA(aes);
    }
}

/* Update the GHASH with AAD and/or cipher text.
 *
 * @param [in,out] aes   AES GCM object.
 * @param [in]     a     Additional authentication data buffer.
 * @param [in]     aSz   Size of data in AAD buffer.
 * @param [in]     c     Cipher text buffer.
 * @param [in]     cSz   Size of data in cipher text buffer.
 */
static void GHASH_UPDATE(Aes* aes, const byte* a, word32 aSz, const byte* c,
    word32 cSz)
{
#ifdef GCM_C_GMULT
    GcmScratch gmultScratch;
#endif
#ifdef WC_GCM_INT_MUL_C
    GcmImScratch imScratch;
#endif
    word32 blocks;
    word32 partial;

    /* Hash in A, the Additional Authentication Data */
    if (aSz != 0 && a != NULL) {
        /* Update count of AAD we have hashed. */
        aes->aSz += aSz;
        /* Check if we have unprocessed data. */
        if (aes->aOver > 0) {
            /* Calculate amount we can use - fill up the block. */
            byte sz = (byte)(WC_AES_BLOCK_SIZE - aes->aOver);
            if (sz > aSz) {
                sz = (byte)aSz;
            }
            /* Copy extra into last GHASH block array and update count. */
            XMEMCPY(AES_LASTGBLOCK(aes) + aes->aOver, a, sz);
            aes->aOver = (byte)(aes->aOver + sz);
            if (aes->aOver == WC_AES_BLOCK_SIZE) {
                /* We have filled up the block and can process. */
                GHASH_ONE_BLOCK(aes, AES_LASTGBLOCK(aes));
                /* Reset count. */
                aes->aOver = 0;
            }
            /* Used up some data. */
            aSz -= sz;
            a += sz;
        }

        /* Calculate number of blocks of AAD and the leftover. */
        blocks = aSz / WC_AES_BLOCK_SIZE;
        partial = aSz % WC_AES_BLOCK_SIZE;
        /* GHASH full blocks now. */
        while (blocks--) {
            GHASH_ONE_BLOCK(aes, a);
            a += WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            /* Cache the partial block. */
            XMEMCPY(AES_LASTGBLOCK(aes), a, partial);
            aes->aOver = (byte)partial;
        }
    }
    if (aes->aOver > 0 && cSz > 0 && c != NULL) {
        /* No more AAD coming and we have a partial block. */
        /* Fill the rest of the block with zeros. */
        byte sz = (byte)(WC_AES_BLOCK_SIZE - aes->aOver);
        XMEMSET(AES_LASTGBLOCK(aes) + aes->aOver, 0, sz);
        /* GHASH last AAD block. */
        GHASH_ONE_BLOCK(aes, AES_LASTGBLOCK(aes));
        /* Clear partial count for next time through. */
        aes->aOver = 0;
    }

    /* Hash in C, the Ciphertext */
    if (cSz != 0 && c != NULL) {
        /* Update count of cipher text we have hashed. */
        aes->cSz += cSz;
        if (aes->cOver > 0) {
            /* Calculate amount we can use - fill up the block. */
            byte sz = (byte)(WC_AES_BLOCK_SIZE - aes->cOver);
            if (sz > cSz) {
                sz = (byte)cSz;
            }
            XMEMCPY(AES_LASTGBLOCK(aes) + aes->cOver, c, sz);
            /* Update count of unused encrypted counter. */
            aes->cOver = (byte)(aes->cOver + sz);
            if (aes->cOver == WC_AES_BLOCK_SIZE) {
                /* We have filled up the block and can process. */
                GHASH_ONE_BLOCK(aes, AES_LASTGBLOCK(aes));
                /* Reset count. */
                aes->cOver = 0;
            }
            /* Used up some data. */
            cSz -= sz;
            c += sz;
        }

        /* Calculate number of blocks of cipher text and the leftover. */
        blocks = cSz / WC_AES_BLOCK_SIZE;
        partial = cSz % WC_AES_BLOCK_SIZE;
        /* GHASH full blocks now. */
        while (blocks--) {
            GHASH_ONE_BLOCK(aes, c);
            c += WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            /* Cache the partial block. */
            XMEMCPY(AES_LASTGBLOCK(aes), c, partial);
            aes->cOver = (byte)partial;
        }
    }
#ifdef GCM_C_GMULT
    ForceZero(&gmultScratch, sizeof(gmultScratch));
#endif
#ifdef WC_GCM_INT_MUL_C
    ForceZero(&imScratch, sizeof(imScratch));
#endif
}

/* Finalize the GHASH calculation.
 *
 * Complete hashing cipher text and hash the AAD and cipher text lengths.
 *
 * @param [in, out] aes  AES GCM object.
 * @param [out]     s    Authentication tag.
 * @param [in]      sSz  Size of authentication tag required.
 */
static void GHASH_FINAL(Aes* aes, byte* s, word32 sSz)
{
#ifdef GCM_C_GMULT
    GcmScratch gmultScratch;
#endif
#ifdef WC_GCM_INT_MUL_C
    GcmImScratch imScratch;
#endif
    /* AAD block incomplete when > 0 */
    byte over = aes->aOver;

    if (aes->cOver > 0) {
        /* Cipher text block incomplete. */
        over = aes->cOver;
    }
    if (over > 0) {
        /* Zeroize the unused part of the block. */
        XMEMSET(AES_LASTGBLOCK(aes) + over, 0,
            (size_t)WC_AES_BLOCK_SIZE - over);
        /* Hash the last block of cipher text. */
        GHASH_ONE_BLOCK(aes, AES_LASTGBLOCK(aes));
    }
    /* Hash in the lengths of AAD and cipher text in bits */
    GHASH_LEN_BLOCK(aes);
    /* Copy the result into s. */
    XMEMCPY(s, AES_TAG(aes), sSz);
#ifdef GCM_C_GMULT
    ForceZero(&gmultScratch, sizeof(gmultScratch));
#endif
#ifdef WC_GCM_INT_MUL_C
    ForceZero(&imScratch, sizeof(imScratch));
#endif
}
#endif /* WOLFSSL_AESGCM_STREAM */


#ifdef FREESCALE_LTC_AES_GCM
int wc_AesGcmEncrypt(Aes* aes, byte* out, const byte* in, word32 sz,
                   const byte* iv, word32 ivSz,
                   byte* authTag, word32 authTagSz,
                   const byte* authIn, word32 authInSz)
{
    status_t status;
    word32 keySize;

    /* argument checks */
    if (aes == NULL || ivSz == 0) {
        return BAD_FUNC_ARG;
    }

    status = wc_local_AesGcmCheckTagSz(authTagSz);
    if (status != 0)
        return status;

    status = wc_AesGetKeySize(aes, &keySize);
    if (status)
        return status;

    if (AesAssociateTagSz(aes, authTagSz) != 0) {
        return BAD_FUNC_ARG;
    }

    status = wolfSSL_CryptHwMutexLock();
    if (status != 0)
        return status;

    status = LTC_AES_EncryptTagGcm(LTC_BASE, in, out, sz, iv, ivSz,
        authIn, authInSz, (byte*)aes->key, keySize, authTag, authTagSz);
    wolfSSL_CryptHwMutexUnLock();

    return (status == kStatus_Success) ? 0 : AES_GCM_AUTH_E;
}

#else

#ifdef STM32_CRYPTO_AES_GCM

/* The Cube HAL always transfers the GCM auth header to the peripheral one
 * 32-bit word at a time, including the trailing partial word (ST advisory
 * SA0076), and casts the header pointer to uint32_t*, so the buffer it is
 * handed must be both zero padded up to a word and word aligned -- even
 * where STM_CRYPT_HEADER_WIDTH is 1 and the header size is in bytes.
 * The Standard Peripheral Library transfers it a whole block at a time, so
 * there STM_CRYPT_HEADER_PAD_WIDTH pads it up to a block.
 * authPadSz is the length reported to the HAL and is deliberately not
 * changed here, so the GHASH length block, and with it the hardware tag,
 * is unaffected.
 * tmpBuf is a caller supplied word aligned scratch buffer, used when it is
 * large enough, otherwise the padded copy is allocated and *wasAlloc is set
 * so the caller frees it. When no padding or realignment is needed
 * *authInPadded aliases authIn and no copy is made.
 * Returns 0 on success, MEMORY_E or BAD_FUNC_ARG on failure. */
static WARN_UNUSED_RESULT int wc_AesGcmAuthPad_STM32(Aes* aes,
    const byte* authIn, word32 authInSz, word32 authPadSz,
    word32* tmpBuf, word32 tmpBufSz, byte** authInPadded, int* wasAlloc)
{
    word32 padWidth = (word32)STM_CRYPT_HEADER_PAD_WIDTH;
    word32 authBufSz;

    *wasAlloc = 0;

    /* the HAL reads the larger of the two, and some HAL work arounds leave
     * authPadSz smaller than authInSz, so cover both */
    authBufSz = authPadSz;
    if (authBufSz < authInSz) {
        authBufSz = authInSz;
    }
    if (authBufSz > (WOLFSSL_MAX_32BIT - padWidth)) {
        return BAD_FUNC_ARG; /* the round up below would wrap */
    }
    if ((authBufSz % padWidth) != 0) {
        authBufSz += padWidth - (authBufSz % padWidth);
    }
    if ((authBufSz == authInSz) &&
            (((wc_ptr_t)authIn % sizeof(word32)) == 0)) {
        /* whole number of words and word aligned, the HAL can read it */
        *authInPadded = (byte*)authIn;
        return 0;
    }

    if (authBufSz <= tmpBufSz) {
        *authInPadded = (byte*)tmpBuf;
    }
    else {
        *authInPadded = (byte*)XMALLOC(authBufSz, aes->heap,
            DYNAMIC_TYPE_TMP_BUFFER);
        if (*authInPadded == NULL) {
            return MEMORY_E;
        }
        *wasAlloc = 1;
    }
    XMEMSET(*authInPadded, 0, authBufSz);
    if (authIn != NULL) {
        XMEMCPY(*authInPadded, authIn, authInSz);
    }
    return 0;
}

#ifndef WOLFSSL_STM32_CUBEMX
/* The Standard Peripheral Library CRYP_AES_GCM moves the payload through the
 * CRYP FIFO a whole block at a time, so for a trailing partial block it would
 * read and write a full block, past the end of in and out. Only the whole
 * blocks of in and out are passed to it. A partial block is run on its own,
 * through a zero padded copy, with the counter moved on past the whole
 * blocks. The tag of that second run is discarded: a partial block always
 * takes the software GHASH path (CRYP_HEADERWIDTHUNIT_BYTE is a Cube HAL
 * define), so the caller does not use the hardware tag then either. */
static int wc_Stm32_AesGcmStdPeriph(uint8_t mode, const word32* ctr,
    word32* key, word32 keySize, const byte* in, word32 sz,
    const byte* authIn, word32 authInSz, byte* out, byte* tag)
{
    int status = SUCCESS;
    word32 blocks = sz / WC_AES_BLOCK_SIZE;
    word32 partial = sz % WC_AES_BLOCK_SIZE;
    word32 ctrPartial[WC_AES_BLOCK_SIZE / sizeof(word32)];
    word32 block[WC_AES_BLOCK_SIZE / sizeof(word32)];
    word32 blockTag[WC_AES_BLOCK_SIZE / sizeof(word32)];
    word32 i;

    if (blocks > 0 || partial == 0) {
        status = CRYP_AES_GCM(mode, (uint8_t*)ctr,
                             (uint8_t*)key,    keySize * 8,
                             (uint8_t*)in,     blocks * WC_AES_BLOCK_SIZE,
                             (uint8_t*)authIn, authInSz,
                             (uint8_t*)out,    (uint8_t*)tag);
    }
    if (status == SUCCESS && partial != 0) {
        XMEMCPY(ctrPartial, ctr, sizeof(ctrPartial));
        for (i = 0; i < blocks; i++) {
            IncrementGcmCounter((byte*)ctrPartial);
        }
        XMEMSET(block, 0, sizeof(block));
        XMEMCPY(block, in + (blocks * WC_AES_BLOCK_SIZE), partial);
        status = CRYP_AES_GCM(mode, (uint8_t*)ctrPartial,
                             (uint8_t*)key,   keySize * 8,
                             (uint8_t*)block, WC_AES_BLOCK_SIZE,
                             NULL,            0,
                             (uint8_t*)block, (uint8_t*)blockTag);
        XMEMCPY(out + (blocks * WC_AES_BLOCK_SIZE), block, partial);
        ForceZero(block, sizeof(block));
    }

    return status;
}
#endif /* !WOLFSSL_STM32_CUBEMX */

/* this function supports inline encrypt */
/* Not static: the CubeMX crypto-callback device (port/st/stm32.c) calls this to
 * service AES-GCM in-callback on the HAL engine. */
WOLFSSL_LOCAL WARN_UNUSED_RESULT int wc_AesGcmEncrypt_STM32(
                                  Aes* aes, byte* out, const byte* in, word32 sz,
                                  const byte* iv, word32 ivSz,
                                  byte* authTag, word32 authTagSz,
                                  const byte* authIn, word32 authInSz)
{
    int ret;
#ifdef WOLFSSL_STM32_CUBEMX
    CRYP_HandleTypeDef hcryp;
#else
    word32 keyCopy[AES_256_KEY_SIZE/sizeof(word32)];
#endif
    word32 keySize;
#ifdef WOLFSSL_STM32_CUBEMX
    int status = HAL_OK;
    word32 blocks = sz / WC_AES_BLOCK_SIZE;
    word32 partialBlock[WC_AES_BLOCK_SIZE/sizeof(word32)];
#else
    int status = SUCCESS;
#endif
    word32 partial = sz % WC_AES_BLOCK_SIZE;
    word32 tag[WC_AES_BLOCK_SIZE/sizeof(word32)];
    word32 ctrInit[WC_AES_BLOCK_SIZE/sizeof(word32)];
    word32 ctr[WC_AES_BLOCK_SIZE/sizeof(word32)];
    word32 authhdr[WC_AES_BLOCK_SIZE/sizeof(word32)];
    byte* authInPadded = NULL;
    word32 authPadSz;
    int wasAlloc = 0, useSwGhash = 0;

    ret = wc_AesGetKeySize(aes, &keySize);
    if (ret != 0)
        return ret;

#if defined(WOLFSSL_STM32_CUBEMX) && defined(STM32_HAL_V2) && \
    !defined(CRYP_KEYIVCONFIG_ONCE)
    /* Without CRYP_KEYIVCONFIG_ONCE, HAL_CRYP_Encrypt cannot be chunked and
     * takes a uint16_t Size parameter. */
    if (sz > 0xFFFFU)
        return BAD_LENGTH_E;
#endif

#ifdef WOLFSSL_STM32_CUBEMX
    ret = wc_Stm32_Aes_Init(aes, &hcryp, 0);
    if (ret != 0)
        return ret;
#endif

    XMEMSET(ctr, 0, WC_AES_BLOCK_SIZE);
    if (ivSz == GCM_NONCE_MID_SZ) {
        byte* pCtr = (byte*)ctr;
        XMEMCPY(ctr, iv, ivSz);
        pCtr[WC_AES_BLOCK_SIZE - 1] = 1;
    }
    else {
        GHASH(&aes->gcm, NULL, 0, iv, ivSz, (byte*)ctr, WC_AES_BLOCK_SIZE);
    }
    XMEMCPY(ctrInit, ctr, sizeof(ctr)); /* save off initial counter for GMAC */

    /* Authentication buffer */
#if STM_CRYPT_HEADER_WIDTH == 1
    authPadSz = 0; /* CubeHAL supports byte mode */
#else
    authPadSz = authInSz % STM_CRYPT_HEADER_WIDTH;
#endif
#ifdef WOLFSSL_STM32MP13
    /* STM32MP13 HAL at least v1.2 and lower has a bug with which it needs a
     * minimum of 16 bytes for the auth */
    if ((authInSz > 0) && (authInSz < 16)) {
        authPadSz = 16 - authInSz;
    }
#endif
    if (authPadSz != 0) {
        if (authPadSz < authInSz + STM_CRYPT_HEADER_WIDTH) {
            authPadSz = authInSz + STM_CRYPT_HEADER_WIDTH - authPadSz;
        }
    }
    else {
        authPadSz = authInSz;
    }
    /* Zero pad and word align the buffer the HAL reads the auth header
     * from (SA0076). authPadSz, the length reported to the HAL, is
     * unchanged, so the hardware tag is unaffected. */
    ret = wc_AesGcmAuthPad_STM32(aes, authIn, authInSz, authPadSz,
        authhdr, (word32)sizeof(authhdr), &authInPadded, &wasAlloc);
    if (ret != 0) {
        return ret;
    }

    /* for cases where hardware cannot be used for authTag calculate it */
    /* if IV is not 12 calculate GHASH using software */
    if (ivSz != GCM_NONCE_MID_SZ
    #if !defined(CRYP_HEADERWIDTHUNIT_BYTE)
        /* or hardware that does not support partial block */
        || sz == 0 || partial != 0
    #endif
    #if STM_CRYPT_HEADER_WIDTH == 4
        /* or authIn is not a multiple of 4  */
        || authPadSz != authInSz
    #endif
    ) {
        useSwGhash = 1;
    }

    /* Hardware requires counter + 1 */
    IncrementGcmCounter((byte*)ctr);

    ret = wolfSSL_CryptHwMutexLock();
    if (ret != 0) {
        if (wasAlloc) {
            XFREE(authInPadded, aes->heap, DYNAMIC_TYPE_TMP_BUFFER);
        }
        return ret;
    }
    wc_Stm32_Aes_ClockOn();

#ifdef WOLFSSL_STM32_CUBEMX
    hcryp.Init.pInitVect = (STM_CRYPT_TYPE*)ctr;
    hcryp.Init.Header = (STM_CRYPT_TYPE*)authInPadded;

#if defined(STM32_HAL_V2)
    hcryp.Init.Algorithm = CRYP_AES_GCM;
    hcryp.Init.HeaderSize = authPadSz / STM_CRYPT_HEADER_WIDTH;
    #ifdef CRYP_KEYIVCONFIG_ONCE
    /* allows repeated calls to HAL_CRYP_Encrypt */
    hcryp.Init.KeyIVConfigSkip = CRYP_KEYIVCONFIG_ONCE;
    #endif
    ByteReverseWords(ctr, ctr, WC_AES_BLOCK_SIZE);
    hcryp.Init.pInitVect = (STM_CRYPT_TYPE*)ctr;
    HAL_CRYP_Init(&hcryp);

    #ifndef CRYP_KEYIVCONFIG_ONCE
    /* GCM payload phase - can handle partial blocks (sz <= 0xFFFF checked) */
    status = HAL_CRYP_Encrypt(&hcryp, (uint32_t*)in,
        (uint16_t)((blocks * WC_AES_BLOCK_SIZE) + partial),
        (uint32_t*)out, STM32_HAL_TIMEOUT);
    #else
    /* GCM payload phase - blocks (chunked for uint16_t HAL Size) */
    if (blocks) {
        word32 rem = blocks * WC_AES_BLOCK_SIZE;
        word32 off = 0;
        while (rem > 0 && status == HAL_OK) {
            word32 chunk = (rem > STM32_HAL_CRYP_MAX_AES_SZ) ?
                STM32_HAL_CRYP_MAX_AES_SZ : rem;
            status = HAL_CRYP_Encrypt(&hcryp, (uint32_t*)(in + off),
                (uint16_t)chunk, (uint32_t*)(out + off), STM32_HAL_TIMEOUT);
            off += chunk;
            rem -= chunk;
        }
    }
    /* GCM payload phase - partial remainder */
    if (status == HAL_OK && (partial != 0 || blocks == 0)) {
        XMEMSET(partialBlock, 0, sizeof(partialBlock));
        XMEMCPY(partialBlock, in + (blocks * WC_AES_BLOCK_SIZE), partial);
        status = HAL_CRYP_Encrypt(&hcryp, (uint32_t*)partialBlock, partial,
            (uint32_t*)partialBlock, STM32_HAL_TIMEOUT);
        XMEMCPY(out + (blocks * WC_AES_BLOCK_SIZE), partialBlock, partial);
    }
    #endif
    if (status == HAL_OK && !useSwGhash) {
        /* Compute the authTag */
        status = HAL_CRYPEx_AESGCM_GenerateAuthTAG(&hcryp, (uint32_t*)tag,
            STM32_HAL_TIMEOUT);
    }
#elif defined(STM32_CRYPTO_AES_ONLY)
    /* Set the CRYP parameters */
    hcryp.Init.HeaderSize = authPadSz;
    if (authPadSz == 0)
        hcryp.Init.Header = NULL; /* cannot pass pointer when authIn == 0 */
    hcryp.Init.ChainingMode  = CRYP_CHAINMODE_AES_GCM_GMAC;
    hcryp.Init.OperatingMode = CRYP_ALGOMODE_ENCRYPT;
    hcryp.Init.GCMCMACPhase  = CRYP_INIT_PHASE;
    HAL_CRYP_Init(&hcryp);

    /* GCM init phase */
    status = HAL_CRYPEx_AES_Auth(&hcryp, NULL, 0, NULL, STM32_HAL_TIMEOUT);
    if (status == HAL_OK) {
        /* GCM header phase */
        hcryp.Init.GCMCMACPhase = CRYP_HEADER_PHASE;
        status = HAL_CRYPEx_AES_Auth(&hcryp, NULL, 0, NULL, STM32_HAL_TIMEOUT);
    }
    if (status == HAL_OK) {
        /* GCM payload phase - blocks */
        hcryp.Init.GCMCMACPhase = CRYP_PAYLOAD_PHASE;
        if (blocks) {
            status = HAL_CRYPEx_AES_Auth(&hcryp, (byte*)in,
                (blocks * WC_AES_BLOCK_SIZE), out, STM32_HAL_TIMEOUT);
        }
    }
    if (status == HAL_OK && (partial != 0 || (sz > 0 && blocks == 0))) {
        /* GCM payload phase - partial remainder */
        XMEMSET(partialBlock, 0, sizeof(partialBlock));
        XMEMCPY(partialBlock, in + (blocks * WC_AES_BLOCK_SIZE), partial);
        status = HAL_CRYPEx_AES_Auth(&hcryp, (uint8_t*)partialBlock, partial,
                (uint8_t*)partialBlock, STM32_HAL_TIMEOUT);
        XMEMCPY(out + (blocks * WC_AES_BLOCK_SIZE), partialBlock, partial);
    }
    if (status == HAL_OK && !useSwGhash) {
        /* GCM final phase */
        hcryp.Init.GCMCMACPhase  = CRYP_FINAL_PHASE;
        status = HAL_CRYPEx_AES_Auth(&hcryp, NULL, sz, (uint8_t*)tag, STM32_HAL_TIMEOUT);
    }
#else
    hcryp.Init.HeaderSize = authPadSz;
    HAL_CRYP_Init(&hcryp);
    if (blocks) {
        /* GCM payload phase - blocks (chunked for uint16_t HAL Size) */
        word32 rem = blocks * WC_AES_BLOCK_SIZE;
        word32 off = 0;
        while (rem > 0 && status == HAL_OK) {
            word32 chunk = (rem > STM32_HAL_CRYP_MAX_AES_SZ) ?
                STM32_HAL_CRYP_MAX_AES_SZ : rem;
            status = HAL_CRYPEx_AESGCM_Encrypt(&hcryp, (byte*)(in + off),
                (uint16_t)chunk, out + off, STM32_HAL_TIMEOUT);
            off += chunk;
            rem -= chunk;
        }
    }
    if (status == HAL_OK && (partial != 0 || blocks == 0)) {
        /* GCM payload phase - partial remainder */
        XMEMSET(partialBlock, 0, sizeof(partialBlock));
        XMEMCPY(partialBlock, in + (blocks * WC_AES_BLOCK_SIZE), partial);
        status = HAL_CRYPEx_AESGCM_Encrypt(&hcryp, (uint8_t*)partialBlock, partial,
            (uint8_t*)partialBlock, STM32_HAL_TIMEOUT);
        XMEMCPY(out + (blocks * WC_AES_BLOCK_SIZE), partialBlock, partial);
    }
    if (status == HAL_OK && !useSwGhash) {
        /* Compute the authTag */
        status = HAL_CRYPEx_AESGCM_Finish(&hcryp, sz, (uint8_t*)tag, STM32_HAL_TIMEOUT);
    }
#endif

    if (status != HAL_OK)
        ret = AES_GCM_AUTH_E;
    HAL_CRYP_DeInit(&hcryp);

#else /* Standard Peripheral Library */
    ByteReverseWords(keyCopy, (word32*)aes->key, keySize);
    status = wc_Stm32_AesGcmStdPeriph(MODE_ENCRYPT, ctr, keyCopy, keySize,
        in, sz, authInPadded, authInSz, out, (byte*)tag);
    if (status != SUCCESS)
        ret = AES_GCM_AUTH_E;
#endif /* WOLFSSL_STM32_CUBEMX */
    wc_Stm32_Aes_Cleanup();
    wolfSSL_CryptHwMutexUnLock();

    if (ret == 0) {
        /* return authTag */
        if (authTag) {
            if (useSwGhash) {
                GHASH(&aes->gcm, authIn, authInSz, out, sz, authTag, authTagSz);
                ret = wc_AesEncrypt(aes, (byte*)ctrInit, (byte*)tag);
                if (ret == 0) {
                    xorbuf(authTag, tag, authTagSz);
                }
            }
            else {
                /* use hardware calculated tag */
                XMEMCPY(authTag, tag, authTagSz);
            }
        }
    }

    /* Free memory */
    if (wasAlloc) {
        XFREE(authInPadded, aes->heap, DYNAMIC_TYPE_TMP_BUFFER);
    }

    return ret;
}

#endif /* STM32_CRYPTO_AES_GCM */

#if !defined(WC_AES_USE_ARMASM) && !(defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
#ifdef WOLFSSL_AESNI
/* For performance reasons, this code needs to be not inlined. */
WARN_UNUSED_RESULT int AES_GCM_encrypt_C(
                      Aes* aes, byte* out, const byte* in, word32 sz,
                      const byte* iv, word32 ivSz,
                      byte* authTag, word32 authTagSz,
                      const byte* authIn, word32 authInSz);
#else
static
#endif
WARN_UNUSED_RESULT int AES_GCM_encrypt_C(
                      Aes* aes, byte* out, const byte* in, word32 sz,
                      const byte* iv, word32 ivSz,
                      byte* authTag, word32 authTagSz,
                      const byte* authIn, word32 authInSz)
{
    int ret = 0;
    word32 blocks = sz / WC_AES_BLOCK_SIZE;
    word32 partial = sz % WC_AES_BLOCK_SIZE;
    const byte* p = in;
    byte* c = out;
    ALIGN16 byte counter[WC_AES_BLOCK_SIZE];
    ALIGN16 byte initialCounter[WC_AES_BLOCK_SIZE];
    ALIGN16 byte scratch[WC_AES_BLOCK_SIZE];
#ifdef WC_AES_HAVE_PREFETCH_ARG
    int did_prefetches = 0;
#endif

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* Zero first: the registration call takes const void*, and a pointer to
     * an uninitialized object trips -Wmaybe-uninitialized under -Werror. */
    XMEMSET(counter, 0, sizeof(counter));
    XMEMSET(initialCounter, 0, sizeof(initialCounter));
    XMEMSET(scratch, 0, sizeof(scratch));
    wc_MemZero_Add("AES_GCM_encrypt_C counter", counter, sizeof(counter));
    wc_MemZero_Add("AES_GCM_encrypt_C initialCounter", initialCounter,
        sizeof(initialCounter));
    wc_MemZero_Add("AES_GCM_encrypt_C scratch", scratch, sizeof(scratch));
#endif

    if (ivSz == GCM_NONCE_MID_SZ) {
        /* Counter is IV with bottom 4 bytes set to: 0x00,0x00,0x00,0x01. */
        XMEMCPY(counter, iv, ivSz);
        XMEMSET(counter + GCM_NONCE_MID_SZ, 0,
                                         WC_AES_BLOCK_SIZE - GCM_NONCE_MID_SZ - 1);
        counter[WC_AES_BLOCK_SIZE - 1] = 1;
    }
    else {
        /* Counter is GHASH of IV. */
        GHASH(&aes->gcm, NULL, 0, iv, ivSz, counter, WC_AES_BLOCK_SIZE);
    }
    XMEMCPY(initialCounter, counter, WC_AES_BLOCK_SIZE);

#ifdef WOLFSSL_PIC32MZ_CRYPT
    if (blocks) {
        /* use initial IV for HW, but don't use it below */
        XMEMCPY(aes->reg, counter, WC_AES_BLOCK_SIZE);

        ret = wc_Pic32AesCrypt(
            aes->key, aes->keylen, aes->reg, WC_AES_BLOCK_SIZE,
            out, in, (blocks * WC_AES_BLOCK_SIZE),
            PIC32_ENCRYPTION, PIC32_ALGO_AES, PIC32_CRYPTOALGO_AES_GCM);
        if (ret != 0)
            goto done;
    }
    /* process remainder using partial handling */
#endif

#if defined(HAVE_AES_ECB) && !defined(WOLFSSL_PIC32MZ_CRYPT)
    /* some hardware acceleration can gain performance from doing AES encryption
     * of the whole buffer at once */
    if (c != p && blocks > 0) { /* can not handle inline encryption */
        while (blocks--) {
            IncrementGcmCounter(counter);
            XMEMCPY(c, counter, WC_AES_BLOCK_SIZE);
            c += WC_AES_BLOCK_SIZE;
        }

        /* reset number of blocks and then do encryption */
        blocks = sz / WC_AES_BLOCK_SIZE;
        ret = wc_AesEcbEncrypt(aes, out, out, WC_AES_BLOCK_SIZE * blocks);
        if (ret != 0) {
            ForceZero(out, WC_AES_BLOCK_SIZE * blocks);
            goto done;
        }
        xorbuf(out, p, WC_AES_BLOCK_SIZE * blocks);
        p += WC_AES_BLOCK_SIZE * blocks;
    }
    else
#endif /* HAVE_AES_ECB && !WOLFSSL_PIC32MZ_CRYPT */
    {
        while (blocks--) {
            IncrementGcmCounter(counter);
        #if !defined(WOLFSSL_PIC32MZ_CRYPT)
            ret = AesEncrypt_preFetchOpt(aes, counter, scratch,
                                            &did_prefetches);
            if (ret != 0)
                goto done;
            xorbufout(c, scratch, p, WC_AES_BLOCK_SIZE);
        #endif
            p += WC_AES_BLOCK_SIZE;
            c += WC_AES_BLOCK_SIZE;
        }
    }

    if (partial != 0) {
        IncrementGcmCounter(counter);
        ret = AesEncrypt_preFetchOpt(aes, counter, scratch, &did_prefetches);
        if (ret != 0)
            goto done;
        xorbufout(c, scratch, p, partial);
    }
    if (authTag) {
        GHASH(&aes->gcm, authIn, authInSz, out, sz, authTag, authTagSz);
        ret = AesEncrypt_preFetchOpt(aes, initialCounter, scratch,
                                        &did_prefetches);
        if (ret != 0) {
            /* authTag still contains the secret, unmasked GHASH result. */
            ForceZero(authTag, authTagSz);
            goto done;
        }
        xorbuf(authTag, scratch, authTagSz);
    }

done:
    /* Last keystream block or the tag mask E(J0). */
    ForceZero(scratch, WC_AES_BLOCK_SIZE);
    /* Non-96-bit IVs produce a secret GHASH-derived counter. */
    ForceZero(counter, sizeof(counter));
    ForceZero(initialCounter, sizeof(initialCounter));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(counter, sizeof(counter));
    wc_MemZero_Check(initialCounter, sizeof(initialCounter));
    wc_MemZero_Check(scratch, sizeof(scratch));
#endif
    return ret;
}
#elif (defined(__aarch64__) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)) || \
      defined(WOLFSSL_ARM32_AES_DISPATCH) || \
      (defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
static int AES_GCM_encrypt_ASM(Aes* aes, byte* out, const byte* in,
    word32 sz, const byte* iv, word32 ivSz, byte* authTag, word32 authTagSz,
    const byte* authIn, word32 authInSz)
{
    word32 blocks;
    word32 partial;
    byte counter[WC_AES_BLOCK_SIZE];
    byte initialCounter[WC_AES_BLOCK_SIZE];
    ALIGN_GCM_TAG byte x[WC_AES_BLOCK_SIZE];
    byte scratch[WC_AES_BLOCK_SIZE];

#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("AES_GCM_encrypt_ASM counter", counter, sizeof(counter));
    wc_MemZero_Add("AES_GCM_encrypt_ASM initialCounter", initialCounter,
        sizeof(initialCounter));
    wc_MemZero_Add("AES_GCM_encrypt_ASM x", x, sizeof(x));
    wc_MemZero_Add("AES_GCM_encrypt_ASM scratch", scratch, sizeof(scratch));
#endif
    XMEMSET(initialCounter, 0, WC_AES_BLOCK_SIZE);
    if (ivSz == GCM_NONCE_MID_SZ) {
        XMEMCPY(initialCounter, iv, ivSz);
        initialCounter[WC_AES_BLOCK_SIZE - 1] = 1;
    }
    else {
        GHASH(&aes->gcm, NULL, 0, iv, ivSz, initialCounter, WC_AES_BLOCK_SIZE);
    }
    XMEMCPY(counter, initialCounter, WC_AES_BLOCK_SIZE);

    /* Hash in the Additional Authentication Data */
    XMEMSET(x, 0, WC_AES_BLOCK_SIZE);
    if (authInSz != 0 && authIn != NULL) {
        blocks = authInSz / WC_AES_BLOCK_SIZE;
        partial = authInSz % WC_AES_BLOCK_SIZE;
        if (blocks > 0) {
            GCM_GMULT_LEN(&aes->gcm, x, authIn, blocks * WC_AES_BLOCK_SIZE);
            authIn += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(scratch, authIn, partial);
            GCM_GMULT_LEN(&aes->gcm, x, scratch, WC_AES_BLOCK_SIZE);
        }
    }

    /* do as many blocks as possible */
    blocks = sz / WC_AES_BLOCK_SIZE;
    partial = sz % WC_AES_BLOCK_SIZE;
    if (blocks > 0) {
    #if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON)
    #ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
        if (sz >= 32)
    #endif
        {
            AES_GCM_encrypt_NEON(in, out, blocks * WC_AES_BLOCK_SIZE,
                (const unsigned char*)aes->key, aes->rounds, counter);
        }
    #ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
        else
    #endif
    #endif
    /* Base AES is only left out on AArch64 - see wc_AesCbcDecrypt. */
    #if !defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP) || !defined(__aarch64__)
        {
            AES_GCM_encrypt(in, out, blocks * WC_AES_BLOCK_SIZE,
                (const unsigned char*)aes->key, aes->rounds, counter);
        }
    #endif
        GCM_GMULT_LEN(&aes->gcm, x, out, blocks * WC_AES_BLOCK_SIZE);
        in += blocks * WC_AES_BLOCK_SIZE;
        out += blocks * WC_AES_BLOCK_SIZE;
    }
    /* take care of partial block sizes leftover */
    if (partial != 0) {
    #if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON) && \
        defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP)
        {
            AES_GCM_encrypt_NEON(in, scratch, WC_AES_BLOCK_SIZE,
                (const unsigned char*)aes->key, aes->rounds, counter);
        }
    #else
        {
            AES_GCM_encrypt(in, scratch, WC_AES_BLOCK_SIZE,
                (const unsigned char*)aes->key, aes->rounds, counter);
        }
    #endif
        XMEMCPY(out, scratch, partial);

        XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
        XMEMCPY(scratch, out, partial);
        GCM_GMULT_LEN(&aes->gcm, x, scratch, WC_AES_BLOCK_SIZE);
    }

    /* Hash in the lengths of A and C in bits */
    XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
    FlattenSzInBits(&scratch[0], authInSz);
    FlattenSzInBits(&scratch[8], sz);
    GCM_GMULT_LEN(&aes->gcm, x, scratch, WC_AES_BLOCK_SIZE);
    if (authTagSz > WC_AES_BLOCK_SIZE) {
        XMEMCPY(authTag, x, WC_AES_BLOCK_SIZE);
    }
    else {
        /* authTagSz can be smaller than WC_AES_BLOCK_SIZE */
        XMEMCPY(authTag, x, authTagSz);
    }

    /* Auth tag calculation. */
#if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON) && \
    defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP)
    {
        AES_ECB_encrypt_NEON(initialCounter, scratch, WC_AES_BLOCK_SIZE,
            (const unsigned char*)aes->key, aes->rounds);
    }
#else
    {
        AES_ECB_encrypt(initialCounter, scratch, WC_AES_BLOCK_SIZE,
            (const unsigned char*)aes->key, aes->rounds);
    }
#endif
    xorbuf(authTag, scratch, authTagSz);
    /* Unmasked GHASH and the tag mask E(J0). */
    ForceZero(x, WC_AES_BLOCK_SIZE);
    ForceZero(scratch, WC_AES_BLOCK_SIZE);

    /* Non-96-bit IVs produce a secret GHASH-derived counter. */
    ForceZero(counter, sizeof(counter));
    ForceZero(initialCounter, sizeof(initialCounter));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(counter, sizeof(counter));
    wc_MemZero_Check(initialCounter, sizeof(initialCounter));
    wc_MemZero_Check(x, sizeof(x));
    wc_MemZero_Check(scratch, sizeof(scratch));
#endif
    return 0;
}
#endif

#if defined(WOLFSSL_RISCV_ASM)
/* Pointer passed as "H" to the RISC-V GCM asm.  Scalar/vector crypto use the
 * raw hash subkey gcm.H.  Base (software GHASH) uses the precomputed M0 table
 * for GCM_TABLE/GCM_TABLE_4BIT, but gcm.H for the table-free GCM_WORD32/
 * GCM_SMALL builds (which have no M0 member). */
#if defined(WOLFSSL_RISCV_VECTOR_CRYPTO_ASM) || \
    defined(WOLFSSL_RISCV_SCALAR_CRYPTO_ASM)
    #define AES_GCM_H_PTR(aes) ((aes)->gcm.H)
#elif defined(GCM_TABLE) || defined(GCM_TABLE_4BIT)
    #define AES_GCM_H_PTR(aes) ((byte*)(aes)->gcm.M0)
#else
    #define AES_GCM_H_PTR(aes) ((byte*)(aes)->gcm.H)
#endif
#endif /* WOLFSSL_RISCV_ASM */

/* Software AES - GCM Encrypt */
int wc_AesGcmEncrypt(Aes* aes, byte* out, const byte* in, word32 sz,
                   const byte* iv, word32 ivSz,
                   byte* authTag, word32 authTagSz,
                   const byte* authIn, word32 authInSz)
{
    int ret;

    /* argument checks */
    /* If sz is non-zero, both in and out must be set; if sz is 0, in and
     * out are don't cares (GMAC case), matching wc_AesGcmDecrypt. */
    if (aes == NULL || iv == NULL || ivSz == 0 ||
        (sz != 0 && (in == NULL || out == NULL)) ||
        authTag == NULL ||
        ((authInSz > 0) && (authIn == NULL)))
    {
        return BAD_FUNC_ARG;
    }

    ret = wc_local_AesGcmCheckTagSz(authTagSz);
    if (ret != 0)
        return ret;

#if defined(HAVE_FIPS) && defined(WC_FIPS_AESGCM_NO_SHORT_NONCES)
    if (ivSz < GCM_NONCE_MID_SZ)
        return FIPS_BAD_VALUE_E;
#endif

    if (AesAssociateTagSz(aes, authTagSz) != 0) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        int crypto_cb_ret =
            wc_CryptoCb_AesGcmEncrypt(aes, out, in, sz, iv, ivSz, authTag,
                                      authTagSz, authIn, authInSz);
        if (crypto_cb_ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return crypto_cb_ret;
        /* fall-through when unavailable */
    }
#endif

    /* Software/HW key schedule (and hash subkey H) required from here on. */
    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_AES)
    /* if async and byte count above threshold */
    /* only 12-byte IV is supported in HW */
    if (aes->asyncDev.marker == WOLFSSL_ASYNC_MARKER_AES &&
                    sz >= WC_ASYNC_THRESH_AES_GCM && ivSz == GCM_NONCE_MID_SZ) {
    #if defined(HAVE_CAVIUM)
        #ifdef HAVE_CAVIUM_V
        if (authInSz == 20) { /* Nitrox V GCM is only working with 20 byte AAD */
            return NitroxAesGcmEncrypt(aes, out, in, sz,
                (const byte*)aes->devKey, aes->keylen, iv, ivSz,
                authTag, authTagSz, authIn, authInSz);
        }
        #endif
    #elif defined(HAVE_INTEL_QA)
        return IntelQaSymAesGcmEncrypt(&aes->asyncDev, out, in, sz,
            (const byte*)aes->devKey, aes->keylen, iv, ivSz,
            authTag, authTagSz, authIn, authInSz);
    #elif defined(WOLFSSL_ASYNC_CRYPT_SW)
        if (wc_AsyncSwInit(&aes->asyncDev, ASYNC_SW_AES_GCM_ENCRYPT)) {
            WC_ASYNC_SW* sw = &aes->asyncDev.sw;
            sw->aes.aes = aes;
            sw->aes.out = out;
            sw->aes.in = in;
            sw->aes.sz = sz;
            sw->aes.iv = iv;
            sw->aes.ivSz = ivSz;
            sw->aes.authTag = authTag;
            sw->aes.authTagSz = authTagSz;
            sw->aes.authIn = authIn;
            sw->aes.authInSz = authInSz;
            return WC_PENDING_E;
        }
    #endif
    }
#endif /* WOLFSSL_ASYNC_CRYPT */

#ifdef WOLFSSL_SILABS_SE_ACCEL
    return wc_AesGcmEncrypt_silabs(
        aes, out, in, sz,
        iv, ivSz,
        authTag, authTagSz,
        authIn, authInSz);
#endif

#if defined(WOLFSSL_MICROCHIP_TA100) && defined(WOLFSSL_MICROCHIP_AESGCM)
#ifndef TA_AES_GCM_MAX_DATA_SIZE
    #define TA_AES_GCM_MAX_DATA_SIZE 996u
#endif
    if (aes != NULL &&
        aes->keylen == TA_KEY_TYPE_AES128_SIZE &&
        ivSz == TA_AES_GCM_IV_LENGTH &&
        authTagSz == TA_AES_GCM_TAG_LENGTH &&
        sz <= TA_AES_GCM_MAX_DATA_SIZE &&
        authInSz <= (word32)(TA_AES_GCM_MAX_DATA_SIZE - sz)) {
        return wc_Microchip_AesGcmEncrypt(
            aes, out, in, sz,
            iv, ivSz,
            authTag, authTagSz,
            authIn, authInSz);
    }
#endif

/* Not under WOLF_CRYPTO_CB_ONLY_AES: that mode leaves aes->key empty (the key
 * lives in aes->devKey), so the HW GCM must be reached through the STM32
 * crypto-callback device, which stages the key first. */
#if defined(WOLFSSL_STM32_BARE) && defined(STM32_CRYPTO) && \
    !defined(WOLF_CRYPTO_CB_ONLY_AES)
    ret = wc_Stm32_Aes_Gcm(aes, out, in, sz, iv, ivSz,
                           authTag, authTagSz,
                           authIn, authInSz, 1 /* enc */);
    if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
        return ret;
    /* fall through to SW GCM (still uses HW AES via wc_AesEncrypt) */
#endif /* WOLFSSL_STM32_BARE && STM32_CRYPTO && !WOLF_CRYPTO_CB_ONLY_AES */


#ifdef STM32_CRYPTO_AES_GCM
    return wc_AesGcmEncrypt_STM32(
        aes, out, in, sz, iv, ivSz,
        authTag, authTagSz, authIn, authInSz);
#endif /* STM32_CRYPTO_AES_GCM */

#if defined(WOLFSSL_PSOC6_CRYPTO)
    return wc_Psoc6_Aes_GcmEncrypt(aes, out, in, sz, iv, ivSz, authTag,
                                   authTagSz, authIn, authInSz);
#endif /* WOLFSSL_PSOC6_CRYPTO */

#if defined(WOLFSSL_RISCV_VECTOR_CRYPTO_ASM) || \
    defined(WOLFSSL_RISCV_SCALAR_CRYPTO_ASM)
    AES_GCM_encrypt_RISCV64(in, out, sz, iv, ivSz, authTag, authTagSz, authIn,
        authInSz, (byte*)aes->key, aes->gcm.H, (byte*)aes->tmp, (byte*)aes->reg,
        (int)aes->rounds);
    return 0;
#elif defined(WOLFSSL_RISCV_ASM)
    AES_GCM_encrypt_RISCV64(in, out, sz, iv, ivSz, authTag, authTagSz, authIn,
        authInSz, (byte*)aes->key, AES_GCM_H_PTR(aes), (byte*)aes->tmp,
        (byte*)aes->reg, (int)aes->rounds);
    return 0;
#endif

    VECTOR_REGISTERS_PUSH;

#if defined(WC_AES_USE_ARMASM)
#ifndef WOLFSSL_ARMASM_NO_HW_CRYPTO
#if !defined(__aarch64__)
  #ifdef WOLFSSL_ARM32_AES_DISPATCH
    if (aes->use_aes_hw_crypto && aes->use_pmull_hw_crypto) {
        /* Reflect a copy of H into the form the PMULL assembly wants - the
         * stored H must stay un-reflected for the portable GHASH. */
        byte h[WC_AES_BLOCK_SIZE];
        int _svr_ret;

        XMEMCPY(h, aes->gcm.H, WC_AES_BLOCK_SIZE);
        GcmReflectH(h);
        _svr_ret = AES_GCM_encrypt_AARCH32(in, out, sz, iv, ivSz, authTag,
            authTagSz, authIn, authInSz, (byte*)aes->key, h, (byte*)aes->tmp,
            (byte*)aes->reg, aes->rounds);
        ForceZero(h, sizeof(h));
        /* Carry the status to VECTOR_REGISTERS_POP; do not return here. */
        ret = _svr_ret;
    }
    else
  #else
    {
        /* Reflect a copy of H into the form the PMULL assembly wants - the
         * stored H must stay un-reflected for the portable GHASH. */
        byte h[WC_AES_BLOCK_SIZE];
        int _svr_ret;

        XMEMCPY(h, aes->gcm.H, WC_AES_BLOCK_SIZE);
        GcmReflectH(h);
        _svr_ret = AES_GCM_encrypt_AARCH32(in, out, sz, iv, ivSz, authTag,
            authTagSz, authIn, authInSz, (byte*)aes->key, h, (byte*)aes->tmp,
            (byte*)aes->reg, aes->rounds);
        ForceZero(h, sizeof(h));
        ret = _svr_ret;
    }
  #endif /* WOLFSSL_ARM32_AES_DISPATCH */
#else
    if (aes->use_aes_hw_crypto && aes->use_pmull_hw_crypto) {
    #ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
        if (aes->use_sha3_hw_crypto) {
            AES_GCM_encrypt_AARCH64_EOR3(in, out, sz, iv, ivSz, authTag,
                authTagSz, authIn, authInSz, (byte*)aes->key, aes->gcm.H,
                (byte*)aes->tmp, (byte*)aes->reg, aes->rounds);
        }
        else
    #endif
        {
            AES_GCM_encrypt_AARCH64(in, out, sz, iv, ivSz, authTag, authTagSz,
                authIn, authInSz, (byte*)aes->key, aes->gcm.H, (byte*)aes->tmp,
                (byte*)aes->reg, aes->rounds);
        }
        ret = 0;
    }
    else
#endif /* !__aarch64__ */
#endif /* !WOLFSSL_ARMASM_NO_HW_CRYPTO */
#if defined(__aarch64__) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || \
    defined(WOLFSSL_ARM32_AES_DISPATCH)
    {
        ret = AES_GCM_encrypt_ASM(aes, out, in, sz, iv, ivSz, authTag,
            authTagSz, authIn, authInSz);
    }
#endif /* __aarch64__ || WOLFSSL_ARMASM_NO_HW_CRYPTO ||
        * WOLFSSL_ARM32_AES_DISPATCH */
#elif (defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
    ret = AES_GCM_encrypt_ASM(aes, out, in, sz, iv, ivSz, authTag, authTagSz,
        authIn, authInSz);
#else
#ifdef WC_AESNI_GCM
    if (aes->use_aesni) {
#ifdef HAVE_INTEL_AVX512
        if ((sz >= WC_AES_BLOCK_SIZE * WC_VAES_GCM_MIN_BLOCKS) &&
            IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_GCM_encrypt_avx512(in, out, authIn, iv, authTag, sz, authInSz, ivSz,
                                 authTagSz, (const byte*)aes->key, (int)aes->rounds);
            ret = 0;
        }
        else
#endif
#ifdef HAVE_INTEL_VAES
        if ((sz >= WC_AES_BLOCK_SIZE * WC_VAES_GCM_MIN_BLOCKS) &&
            IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_GCM_encrypt_vaes(in, out, authIn, iv, authTag, sz, authInSz, ivSz,
                                 authTagSz, (const byte*)aes->key, (int)aes->rounds);
            ret = 0;
        }
        else
#endif
#ifdef HAVE_INTEL_AVX2
        if (IS_INTEL_AVX2(intel_flags)) {
            AES_GCM_encrypt_avx2(in, out, authIn, iv, authTag, sz, authInSz, ivSz,
                                 authTagSz, (const byte*)aes->key, (int)aes->rounds);
            ret = 0;
        }
        else
#endif
#if defined(HAVE_INTEL_AVX1)
        if (IS_INTEL_AVX1(intel_flags)) {
            AES_GCM_encrypt_avx1(in, out, authIn, iv, authTag, sz, authInSz, ivSz,
                                 authTagSz, (const byte*)aes->key, (int)aes->rounds);
            ret = 0;
        } else
#endif
        {
            AES_GCM_encrypt_aesni(in, out, authIn, iv, authTag, sz, authInSz, ivSz,
                            authTagSz, (const byte*)aes->key, (int)aes->rounds);
            ret = 0;
        }
    }
    else
#endif /* WC_AESNI_GCM */
    {
        ret = AES_GCM_encrypt_C(aes, out, in, sz, iv, ivSz, authTag, authTagSz,
                                authIn, authInSz);
    }
#endif

    VECTOR_REGISTERS_POP;

    return ret;
}
#endif


/* AES GCM Decrypt */
#if defined(HAVE_AES_DECRYPT) || defined(HAVE_AESGCM_DECRYPT)
#ifdef FREESCALE_LTC_AES_GCM
int  wc_AesGcmDecrypt(Aes* aes, byte* out, const byte* in, word32 sz,
                   const byte* iv, word32 ivSz,
                   const byte* authTag, word32 authTagSz,
                   const byte* authIn, word32 authInSz)
{
    int ret;
    word32 keySize;
    status_t status;

    /* argument checks */
    /* If the sz is non-zero, both in and out must be set. If sz is 0,
     * in and out are don't cares, as this is is the GMAC case. */
    if (aes == NULL || iv == NULL || (sz != 0 && (in == NULL || out == NULL)) ||
        authTag == NULL || ivSz == 0 ||
        ((authInSz > 0) && (authIn == NULL)))
    {
        return BAD_FUNC_ARG;
    }

    ret = wc_local_AesGcmCheckTagSz(authTagSz);
    if (ret != 0)
        return ret;

    ret = wc_AesGetKeySize(aes, &keySize);
    if (ret != 0) {
        return ret;
    }

    if (AesAssociateTagSz(aes, authTagSz) != 0) {
        return BAD_FUNC_ARG;
    }

    status = wolfSSL_CryptHwMutexLock();
    if (status != 0)
        return status;

    status = LTC_AES_DecryptTagGcm(LTC_BASE, in, out, sz, iv, ivSz,
        authIn, authInSz, (byte*)aes->key, keySize, authTag, authTagSz);
    wolfSSL_CryptHwMutexUnLock();

    return (status == kStatus_Success) ? 0 : AES_GCM_AUTH_E;
}

#else

#ifdef STM32_CRYPTO_AES_GCM
/* this function supports inline decrypt */
/* Not static: called by the CubeMX crypto-callback device (see encrypt). */
WOLFSSL_LOCAL WARN_UNUSED_RESULT int wc_AesGcmDecrypt_STM32(
                                  Aes* aes, byte* out,
                                  const byte* in, word32 sz,
                                  const byte* iv, word32 ivSz,
                                  const byte* authTag, word32 authTagSz,
                                  const byte* authIn, word32 authInSz)
{
    int ret;
#ifdef WOLFSSL_STM32_CUBEMX
    int status = HAL_OK;
    CRYP_HandleTypeDef hcryp;
    word32 blocks = sz / WC_AES_BLOCK_SIZE;
#else
    int status = SUCCESS;
    word32 keyCopy[AES_256_KEY_SIZE/sizeof(word32)];
#endif
    word32 keySize;
    word32 partial = sz % WC_AES_BLOCK_SIZE;
    word32 tag[WC_AES_BLOCK_SIZE/sizeof(word32)];
    word32 tagExpected[WC_AES_BLOCK_SIZE/sizeof(word32)];
    word32 partialBlock[WC_AES_BLOCK_SIZE/sizeof(word32)];
    word32 ctr[WC_AES_BLOCK_SIZE/sizeof(word32)];
    word32 ctrInit[WC_AES_BLOCK_SIZE/sizeof(word32)];
    word32 authhdr[WC_AES_BLOCK_SIZE/sizeof(word32)];
    byte* authInPadded = NULL;
    word32 authPadSz;
    int wasAlloc = 0, tagComputed = 0;

    ret = wc_AesGetKeySize(aes, &keySize);
    if (ret != 0)
        return ret;

#if defined(WOLFSSL_STM32_CUBEMX) && defined(STM32_HAL_V2) && \
    !defined(CRYP_KEYIVCONFIG_ONCE)
    /* Without CRYP_KEYIVCONFIG_ONCE, HAL_CRYP_Decrypt cannot be chunked and
     * takes a uint16_t Size parameter. */
    if (sz > 0xFFFFU)
        return BAD_LENGTH_E;
#endif

#ifdef WOLFSSL_STM32_CUBEMX
    ret = wc_Stm32_Aes_Init(aes, &hcryp, 0);
    if (ret != 0)
        return ret;
#endif

    XMEMSET(ctr, 0, WC_AES_BLOCK_SIZE);
    if (ivSz == GCM_NONCE_MID_SZ) {
        byte* pCtr = (byte*)ctr;
        XMEMCPY(ctr, iv, ivSz);
        pCtr[WC_AES_BLOCK_SIZE - 1] = 1;
    }
    else {
        GHASH(&aes->gcm, NULL, 0, iv, ivSz, (byte*)ctr, WC_AES_BLOCK_SIZE);
    }

    /* Make copy of expected authTag, which could get corrupted in some
     * Cube HAL versions without proper partial block support.
     * For TLS blocks the authTag is after the output buffer, so save it */
    XMEMCPY(tagExpected, authTag, authTagSz);

    /* Authentication buffer */
#if STM_CRYPT_HEADER_WIDTH == 1
    authPadSz = 0; /* CubeHAL supports byte mode */
#else
    authPadSz = authInSz % STM_CRYPT_HEADER_WIDTH;
#endif
#ifdef WOLFSSL_STM32MP13
    /* STM32MP13 HAL at least v1.2 and lower has a bug with which it needs a
     * minimum of 16 bytes for the auth */
    if ((authInSz > 0) && (authInSz < 16)) {
        authPadSz = 16 - authInSz;
    }
#else
    if (authPadSz != 0) {
        authPadSz = authInSz + STM_CRYPT_HEADER_WIDTH - authPadSz;
    }
    else {
        authPadSz = authInSz;
    }
#endif

    /* for cases where hardware cannot be used for authTag calculate it */
    /* if IV is not 12 calculate GHASH using software */
    if (ivSz != GCM_NONCE_MID_SZ
    #if !defined(CRYP_HEADERWIDTHUNIT_BYTE)
        /* or hardware that does not support partial block */
        || sz == 0 || partial != 0
    #endif
    #if STM_CRYPT_HEADER_WIDTH == 4
        /* or authIn is not a multiple of 4  */
        || authPadSz != authInSz
    #endif
    ) {
        GHASH(&aes->gcm, authIn, authInSz, in, sz, (byte*)tag, sizeof(tag));
        XMEMCPY(ctrInit, ctr, sizeof(ctr));
        tagComputed = 1;
    }

    /* Zero pad and word align the buffer the HAL reads the auth header
     * from (SA0076). authPadSz, the length reported to the HAL, is
     * unchanged, so the hardware tag is unaffected.
     * This must NOT be gated on !tagComputed. tagComputed only selects
     * who produces the tag; hcryp.Init.Header and HeaderSize are still
     * handed to the HAL below and are still read during the header phase
     * of the payload call, which the HAL runs whether or not we later ask
     * it for the tag. The over read happens on the software tag path too. */
    ret = wc_AesGcmAuthPad_STM32(aes, authIn, authInSz, authPadSz,
        authhdr, (word32)sizeof(authhdr), &authInPadded, &wasAlloc);
    if (ret != 0) {
        return ret;
    }

    /* Hardware requires counter + 1 */
    IncrementGcmCounter((byte*)ctr);

    ret = wolfSSL_CryptHwMutexLock();
    if (ret != 0) {
        if (wasAlloc) {
            XFREE(authInPadded, aes->heap, DYNAMIC_TYPE_TMP_BUFFER);
        }
        return ret;
    }
    wc_Stm32_Aes_ClockOn();

#ifdef WOLFSSL_STM32_CUBEMX
    hcryp.Init.pInitVect = (STM_CRYPT_TYPE*)ctr;
    hcryp.Init.Header = (STM_CRYPT_TYPE*)authInPadded;

#if defined(STM32_HAL_V2)
    hcryp.Init.Algorithm = CRYP_AES_GCM;
    hcryp.Init.HeaderSize = authPadSz / STM_CRYPT_HEADER_WIDTH;
    #ifdef CRYP_KEYIVCONFIG_ONCE
    /* allows repeated calls to HAL_CRYP_Decrypt */
    hcryp.Init.KeyIVConfigSkip = CRYP_KEYIVCONFIG_ONCE;
    #endif
    ByteReverseWords(ctr, ctr, WC_AES_BLOCK_SIZE);
    hcryp.Init.pInitVect = (STM_CRYPT_TYPE*)ctr;
    HAL_CRYP_Init(&hcryp);

    #ifndef CRYP_KEYIVCONFIG_ONCE
    /* GCM payload phase - can handle partial blocks (sz <= 0xFFFF checked) */
    status = HAL_CRYP_Decrypt(&hcryp, (uint32_t*)in,
        (uint16_t)((blocks * WC_AES_BLOCK_SIZE) + partial),
        (uint32_t*)out, STM32_HAL_TIMEOUT);
    #else
    /* GCM payload phase - blocks (chunked for uint16_t HAL Size) */
    if (blocks) {
        word32 rem = blocks * WC_AES_BLOCK_SIZE;
        word32 off = 0;
        while (rem > 0 && status == HAL_OK) {
            word32 chunk = (rem > STM32_HAL_CRYP_MAX_AES_SZ) ?
                STM32_HAL_CRYP_MAX_AES_SZ : rem;
            status = HAL_CRYP_Decrypt(&hcryp, (uint32_t*)(in + off),
                (uint16_t)chunk, (uint32_t*)(out + off), STM32_HAL_TIMEOUT);
            off += chunk;
            rem -= chunk;
        }
    }
    /* GCM payload phase - partial remainder */
    if (status == HAL_OK && (partial != 0 || blocks == 0)) {
        XMEMSET(partialBlock, 0, sizeof(partialBlock));
        XMEMCPY(partialBlock, in + (blocks * WC_AES_BLOCK_SIZE), partial);
        status = HAL_CRYP_Decrypt(&hcryp, (uint32_t*)partialBlock, partial,
            (uint32_t*)partialBlock, STM32_HAL_TIMEOUT);
        XMEMCPY(out + (blocks * WC_AES_BLOCK_SIZE), partialBlock, partial);
    }
    #endif
    if (status == HAL_OK && !tagComputed) {
        /* Compute the authTag */
        status = HAL_CRYPEx_AESGCM_GenerateAuthTAG(&hcryp, (uint32_t*)tag,
            STM32_HAL_TIMEOUT);
    }
#elif defined(STM32_CRYPTO_AES_ONLY)
    /* Set the CRYP parameters */
    hcryp.Init.HeaderSize = authPadSz;
    if (authPadSz == 0)
        hcryp.Init.Header = NULL; /* cannot pass pointer when authIn == 0 */
    hcryp.Init.ChainingMode  = CRYP_CHAINMODE_AES_GCM_GMAC;
    hcryp.Init.OperatingMode = CRYP_ALGOMODE_DECRYPT;
    hcryp.Init.GCMCMACPhase  = CRYP_INIT_PHASE;
    HAL_CRYP_Init(&hcryp);

    /* GCM init phase */
    status = HAL_CRYPEx_AES_Auth(&hcryp, NULL, 0, NULL, STM32_HAL_TIMEOUT);
    if (status == HAL_OK) {
        /* GCM header phase */
        hcryp.Init.GCMCMACPhase = CRYP_HEADER_PHASE;
        status = HAL_CRYPEx_AES_Auth(&hcryp, NULL, 0, NULL, STM32_HAL_TIMEOUT);
    }
    if (status == HAL_OK) {
        /* GCM payload phase - blocks */
        hcryp.Init.GCMCMACPhase = CRYP_PAYLOAD_PHASE;
        if (blocks) {
            status = HAL_CRYPEx_AES_Auth(&hcryp, (byte*)in,
                (blocks * WC_AES_BLOCK_SIZE), out, STM32_HAL_TIMEOUT);
        }
    }
    if (status == HAL_OK && (partial != 0 || (sz > 0 && blocks == 0))) {
        /* GCM payload phase - partial remainder */
        XMEMSET(partialBlock, 0, sizeof(partialBlock));
        XMEMCPY(partialBlock, in + (blocks * WC_AES_BLOCK_SIZE), partial);
        status = HAL_CRYPEx_AES_Auth(&hcryp, (byte*)partialBlock, partial,
            (byte*)partialBlock, STM32_HAL_TIMEOUT);
        XMEMCPY(out + (blocks * WC_AES_BLOCK_SIZE), partialBlock, partial);
    }
    if (status == HAL_OK && tagComputed == 0) {
        /* GCM final phase */
        hcryp.Init.GCMCMACPhase = CRYP_FINAL_PHASE;
        status = HAL_CRYPEx_AES_Auth(&hcryp, NULL, sz, (byte*)tag, STM32_HAL_TIMEOUT);
    }
#else
    hcryp.Init.HeaderSize = authPadSz;
    HAL_CRYP_Init(&hcryp);
    if (blocks) {
        /* GCM payload phase - blocks (chunked for uint16_t HAL Size) */
        word32 rem = blocks * WC_AES_BLOCK_SIZE;
        word32 off = 0;
        while (rem > 0 && status == HAL_OK) {
            word32 chunk = (rem > STM32_HAL_CRYP_MAX_AES_SZ) ?
                STM32_HAL_CRYP_MAX_AES_SZ : rem;
            status = HAL_CRYPEx_AESGCM_Decrypt(&hcryp, (byte*)(in + off),
                (uint16_t)chunk, out + off, STM32_HAL_TIMEOUT);
            off += chunk;
            rem -= chunk;
        }
    }
    if (status == HAL_OK && (partial != 0 || blocks == 0)) {
        /* GCM payload phase - partial remainder */
        XMEMSET(partialBlock, 0, sizeof(partialBlock));
        XMEMCPY(partialBlock, in + (blocks * WC_AES_BLOCK_SIZE), partial);
        status = HAL_CRYPEx_AESGCM_Decrypt(&hcryp, (byte*)partialBlock, partial,
            (byte*)partialBlock, STM32_HAL_TIMEOUT);
        XMEMCPY(out + (blocks * WC_AES_BLOCK_SIZE), partialBlock, partial);
    }
    if (status == HAL_OK && tagComputed == 0) {
        /* Compute the authTag */
        status = HAL_CRYPEx_AESGCM_Finish(&hcryp, sz, (byte*)tag, STM32_HAL_TIMEOUT);
    }
#endif

    if (status != HAL_OK)
        ret = AES_GCM_AUTH_E;

    HAL_CRYP_DeInit(&hcryp);

#else /* Standard Peripheral Library */
    ByteReverseWords(keyCopy, (word32*)aes->key, aes->keylen);

    /* The auth size has to be the actual size, even though it is not block
     * aligned, because this length (in bits) is used in the final GHASH. */
    XMEMSET(partialBlock, 0, sizeof(partialBlock)); /* use this to get tag */
    status = wc_Stm32_AesGcmStdPeriph(MODE_DECRYPT, ctr, keyCopy, keySize,
        in, sz, authInPadded, authInSz, out, (byte*)partialBlock);
    if (status != SUCCESS)
        ret = AES_GCM_AUTH_E;
    if (tagComputed == 0)
        XMEMCPY(tag, partialBlock, authTagSz);
#endif /* WOLFSSL_STM32_CUBEMX */
    wc_Stm32_Aes_Cleanup();
    wolfSSL_CryptHwMutexUnLock();

    if (ret == 0 && tagComputed) {
        /* E(K, J0) only after the HAL GCM run: the single-block AES call
         * takes the crypt HW mutex itself */
        ret = wc_AesEncrypt(aes, (byte*)ctrInit, (byte*)partialBlock);
        if (ret == 0) {
            xorbuf(tag, partialBlock, sizeof(tag));
        }
    }

    /* Check authentication tag */
    if (ret == 0 &&
            ConstantCompare((const byte*)tagExpected, (byte*)tag, authTagSz) != 0) {
        ret = AES_GCM_AUTH_E;
    }
    if (ret != 0) {
        /* do not hand back unauthenticated plaintext */
        ForceZero(out, sz);
    }

    /* Free memory */
    if (wasAlloc) {
        XFREE(authInPadded, aes->heap, DYNAMIC_TYPE_TMP_BUFFER);
    }

    return ret;
}

#endif /* STM32_CRYPTO_AES_GCM */

#if defined(WOLFSSL_RISCV_ASM)
/* RISC-V assembly does the whole GCM decrypt. */
#elif !defined(WC_AES_USE_ARMASM) && !(defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
#ifdef WOLFSSL_AESNI
/* For performance reasons, this code needs to be not inlined. */
int WARN_UNUSED_RESULT AES_GCM_decrypt_C(
                      Aes* aes, byte* out, const byte* in, word32 sz,
                      const byte* iv, word32 ivSz,
                      const byte* authTag, word32 authTagSz,
                      const byte* authIn, word32 authInSz);
#else
static
#endif
int WARN_UNUSED_RESULT AES_GCM_decrypt_C(
                      Aes* aes, byte* out, const byte* in, word32 sz,
                      const byte* iv, word32 ivSz,
                      const byte* authTag, word32 authTagSz,
                      const byte* authIn, word32 authInSz)
{
    int ret;
    word32 blocks = sz / WC_AES_BLOCK_SIZE;
    word32 partial = sz % WC_AES_BLOCK_SIZE;
    const byte* c = in;
    byte* p = out;
    ALIGN16 byte counter[WC_AES_BLOCK_SIZE];
    ALIGN16 byte scratch[WC_AES_BLOCK_SIZE];
    ALIGN16 byte Tprime[WC_AES_BLOCK_SIZE];
    ALIGN16 byte EKY0[WC_AES_BLOCK_SIZE];
    volatile sword32 res;
#ifdef WC_AES_HAVE_PREFETCH_ARG
    int did_prefetches = 0;
#endif
#ifndef WC_AES_GCM_DEC_AUTH_EARLY
    byte mask;
    word32 i;
#endif

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* Zero first: the registration call takes const void*, and a pointer to
     * an uninitialized object trips -Wmaybe-uninitialized under -Werror. */
    XMEMSET(counter, 0, sizeof(counter));
    XMEMSET(scratch, 0, sizeof(scratch));
    XMEMSET(Tprime, 0, sizeof(Tprime));
    XMEMSET(EKY0, 0, sizeof(EKY0));
    wc_MemZero_Add("AES_GCM_decrypt_C counter", counter, sizeof(counter));
    wc_MemZero_Add("AES_GCM_decrypt_C scratch", scratch, sizeof(scratch));
    wc_MemZero_Add("AES_GCM_decrypt_C Tprime", Tprime, sizeof(Tprime));
    wc_MemZero_Add("AES_GCM_decrypt_C EKY0", EKY0, sizeof(EKY0));
#endif

    if (ivSz == GCM_NONCE_MID_SZ) {
        /* Counter is IV with bottom 4 bytes set to: 0x00,0x00,0x00,0x01. */
        XMEMCPY(counter, iv, ivSz);
        XMEMSET(counter + GCM_NONCE_MID_SZ, 0,
                                         WC_AES_BLOCK_SIZE - GCM_NONCE_MID_SZ - 1);
        counter[WC_AES_BLOCK_SIZE - 1] = 1;
    }
    else {
        /* Counter is GHASH of IV. */
        GHASH(&aes->gcm, NULL, 0, iv, ivSz, counter, WC_AES_BLOCK_SIZE);
    }

    /* Calc the authTag again using received auth data and the cipher text */
    GHASH(&aes->gcm, authIn, authInSz, in, sz, Tprime, sizeof(Tprime));
    ret = AesEncrypt_preFetchOpt(aes, counter, EKY0, &did_prefetches);
    if (ret != 0)
        goto error;
    xorbuf(Tprime, EKY0, sizeof(Tprime));
#ifdef WC_AES_GCM_DEC_AUTH_EARLY
    /* ConstantCompare returns the cumulative bitwise or of the bitwise xor of
     * the pairwise bytes in the strings.
     */
    res = ConstantCompare(authTag, Tprime, authTagSz);
    /* convert positive retval from ConstantCompare() to all-1s word, in
     * constant time.
     */
    res = 0 - (sword32)(((word32)(0 - res)) >> 31U);
    ret = res & AES_GCM_AUTH_E;
    if (ret != 0)
        goto done;
#endif

#if defined(WOLFSSL_PIC32MZ_CRYPT)
    if (blocks) {
        /* use initial IV for HW, but don't use it below */
        XMEMCPY(aes->reg, counter, WC_AES_BLOCK_SIZE);

        ret = wc_Pic32AesCrypt(
            aes->key, aes->keylen, aes->reg, WC_AES_BLOCK_SIZE,
            out, in, (blocks * WC_AES_BLOCK_SIZE),
            PIC32_DECRYPTION, PIC32_ALGO_AES, PIC32_CRYPTOALGO_AES_GCM);
        if (ret != 0)
            goto error;
    }
    /* process remainder using partial handling */
#endif

#if defined(HAVE_AES_ECB) && !defined(WOLFSSL_PIC32MZ_CRYPT)
    /* some hardware acceleration can gain performance from doing AES encryption
     * of the whole buffer at once */
    if (c != p && blocks > 0) { /* can not handle inline decryption */
        while (blocks--) {
            IncrementGcmCounter(counter);
            XMEMCPY(p, counter, WC_AES_BLOCK_SIZE);
            p += WC_AES_BLOCK_SIZE;
        }

        /* reset number of blocks and then do encryption */
        blocks = sz / WC_AES_BLOCK_SIZE;

        ret = wc_AesEcbEncrypt(aes, out, out, WC_AES_BLOCK_SIZE * blocks);
        if (ret != 0) {
            goto error;
        }
        xorbuf(out, c, WC_AES_BLOCK_SIZE * blocks);
        c += WC_AES_BLOCK_SIZE * blocks;
    }
    else
#endif /* HAVE_AES_ECB && !PIC32MZ */
    {
        while (blocks--) {
            IncrementGcmCounter(counter);
        #if !defined(WOLFSSL_PIC32MZ_CRYPT)
            ret = AesEncrypt_preFetchOpt(aes, counter, scratch,
                                            &did_prefetches);
            if (ret != 0)
                goto error;
            xorbufout(p, scratch, c, WC_AES_BLOCK_SIZE);
        #endif
            p += WC_AES_BLOCK_SIZE;
            c += WC_AES_BLOCK_SIZE;
        }
    }

    if (partial != 0) {
        IncrementGcmCounter(counter);
        ret = AesEncrypt_preFetchOpt(aes, counter, scratch, &did_prefetches);
        if (ret != 0)
            goto error;
        xorbuf(scratch, c, partial);
        XMEMCPY(p, scratch, partial);
    }

#ifndef WC_AES_GCM_DEC_AUTH_EARLY
    /* ConstantCompare returns the cumulative bitwise or of the bitwise xor of
     * the pairwise bytes in the strings.
     */
    res = ConstantCompare(authTag, Tprime, (int)authTagSz);
    /* convert positive retval from ConstantCompare() to all-1s word, in
     * constant time.
     */
    res = 0 - (sword32)(((word32)(0 - res)) >> 31U);
    /* now use res as a mask for constant time return of ret, unless tag
     * mismatch, whereupon AES_GCM_AUTH_E is returned.
     */
    ret = (ret & ~res);
    ret |= (res & WC_NO_ERR_TRACE(AES_GCM_AUTH_E));
    /* Mask the output on auth failure instead of branching, to keep the tag
     * compare constant time. res is all-ones on mismatch, zero on match. A
     * single vectorizable pass is cheaper than folding the mask into the
     * decrypt loop. Not needed for WC_AES_GCM_DEC_AUTH_EARLY: there the tag is
     * checked before decryption, so out is never written on a mismatch. */
    mask = (byte)res;
    for (i = 0; i < sz; i++) {
        out[i] &= (byte)~mask;
    }
#endif
    goto done;
error:
    /* No unauthenticated plaintext or generated counter/keystream may escape
     * after a primitive failure, including an in-place operation. */
    if (out != NULL)
        ForceZero(out, sz);
done:
    /* Tag mask E(J0), the last keystream block and the expected tag. */
    ForceZero(EKY0, WC_AES_BLOCK_SIZE);
    ForceZero(scratch, WC_AES_BLOCK_SIZE);
    ForceZero(Tprime, WC_AES_BLOCK_SIZE);
    /* Non-96-bit IVs produce a secret GHASH-derived counter. */
    ForceZero(counter, sizeof(counter));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(counter, sizeof(counter));
    wc_MemZero_Check(scratch, sizeof(scratch));
    wc_MemZero_Check(Tprime, sizeof(Tprime));
    wc_MemZero_Check(EKY0, sizeof(EKY0));
#endif
    return ret;
}
#elif (defined(__aarch64__) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)) || \
      defined(WOLFSSL_ARM32_AES_DISPATCH) || \
      (defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
static int AES_GCM_decrypt_ASM(Aes* aes, byte* out, const byte* in,
    word32 sz, const byte* iv, word32 ivSz, const byte* authTag,
    word32 authTagSz, const byte* authIn, word32 authInSz)
{
    int ret = 0;
    word32 blocks;
    word32 partial;
    byte counter[WC_AES_BLOCK_SIZE];
    byte initialCounter[WC_AES_BLOCK_SIZE];
    byte scratch[WC_AES_BLOCK_SIZE];
    ALIGN_GCM_TAG byte x[WC_AES_BLOCK_SIZE];

#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("AES_GCM_decrypt_ASM counter", counter, sizeof(counter));
    wc_MemZero_Add("AES_GCM_decrypt_ASM initialCounter", initialCounter,
        sizeof(initialCounter));
    wc_MemZero_Add("AES_GCM_decrypt_ASM scratch", scratch, sizeof(scratch));
    wc_MemZero_Add("AES_GCM_decrypt_ASM x", x, sizeof(x));
#endif
    XMEMSET(initialCounter, 0, WC_AES_BLOCK_SIZE);
    if (ivSz == GCM_NONCE_MID_SZ) {
        XMEMCPY(initialCounter, iv, ivSz);
        initialCounter[WC_AES_BLOCK_SIZE - 1] = 1;
    }
    else {
        GHASH(&aes->gcm, NULL, 0, iv, ivSz, initialCounter, WC_AES_BLOCK_SIZE);
    }
    XMEMCPY(counter, initialCounter, WC_AES_BLOCK_SIZE);

    XMEMSET(x, 0, WC_AES_BLOCK_SIZE);
    /* Hash in the Additional Authentication Data */
    if (authInSz != 0 && authIn != NULL) {
        blocks = authInSz / WC_AES_BLOCK_SIZE;
        partial = authInSz % WC_AES_BLOCK_SIZE;
        if (blocks > 0) {
            GCM_GMULT_LEN(&aes->gcm, x, authIn, blocks * WC_AES_BLOCK_SIZE);
            authIn += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
            XMEMCPY(scratch, authIn, partial);
            GCM_GMULT_LEN(&aes->gcm, x, scratch, WC_AES_BLOCK_SIZE);
        }
    }

    blocks = sz / WC_AES_BLOCK_SIZE;
    partial = sz % WC_AES_BLOCK_SIZE;
    /* do as many blocks as possible */
    if (blocks > 0) {
        GCM_GMULT_LEN(&aes->gcm, x, in, blocks * WC_AES_BLOCK_SIZE);

    #if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON)
    #ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
        if (sz >= 32)
    #endif
        {
            AES_GCM_encrypt_NEON(in, out, blocks * WC_AES_BLOCK_SIZE,
                (const unsigned char*)aes->key, aes->rounds, counter);
        }
    #ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
        else
    #endif
    #endif
    /* Base AES is only left out on AArch64 - see wc_AesCbcDecrypt. */
    #if !defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP) || !defined(__aarch64__)
        {
            AES_GCM_encrypt(in, out, blocks * WC_AES_BLOCK_SIZE,
                (const unsigned char*)aes->key, aes->rounds, counter);
        }
    #endif
        in += blocks * WC_AES_BLOCK_SIZE;
        out += blocks * WC_AES_BLOCK_SIZE;
    }
    if (partial != 0) {
        XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
        XMEMCPY(scratch, in, partial);
        GCM_GMULT_LEN(&aes->gcm, x, scratch, WC_AES_BLOCK_SIZE);

    #if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON) && \
        defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP)
        {
            AES_GCM_encrypt_NEON(in, scratch, WC_AES_BLOCK_SIZE,
                (const unsigned char*)aes->key, aes->rounds, counter);
        }
    #else
        {
            AES_GCM_encrypt(in, scratch, WC_AES_BLOCK_SIZE,
                (const unsigned char*)aes->key, aes->rounds, counter);
        }
    #endif
        XMEMCPY(out, scratch, partial);
    }

    XMEMSET(scratch, 0, WC_AES_BLOCK_SIZE);
    FlattenSzInBits(&scratch[0], authInSz);
    FlattenSzInBits(&scratch[8], sz);
    GCM_GMULT_LEN(&aes->gcm, x, scratch, WC_AES_BLOCK_SIZE);
#if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON) && \
    defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP)
    {
        AES_ECB_encrypt_NEON(initialCounter, scratch, WC_AES_BLOCK_SIZE,
            (const unsigned char*)aes->key, aes->rounds);
    }
#else
    {
        AES_ECB_encrypt(initialCounter, scratch, WC_AES_BLOCK_SIZE,
            (const unsigned char*)aes->key, aes->rounds);
    }
#endif
    xorbuf(x, scratch, authTagSz);
    if (authTag != NULL) {
        if (ConstantCompare(authTag, x, authTagSz) != 0) {
            ret = AES_GCM_AUTH_E;
        }
    }
    ForceZero(x, WC_AES_BLOCK_SIZE);
    ForceZero(scratch, WC_AES_BLOCK_SIZE);

    /* Non-96-bit IVs produce a secret GHASH-derived counter. */
    ForceZero(counter, sizeof(counter));
    ForceZero(initialCounter, sizeof(initialCounter));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(counter, sizeof(counter));
    wc_MemZero_Check(initialCounter, sizeof(initialCounter));
    wc_MemZero_Check(scratch, sizeof(scratch));
    wc_MemZero_Check(x, sizeof(x));
#endif
    return ret;
}
#endif

/* Software AES - GCM Decrypt */
int wc_AesGcmDecrypt(Aes* aes, byte* out, const byte* in, word32 sz,
                     const byte* iv, word32 ivSz,
                     const byte* authTag, word32 authTagSz,
                     const byte* authIn, word32 authInSz)
{
    int ret;
#ifdef WC_AESNI_GCM
    int res = WC_NO_ERR_TRACE(AES_GCM_AUTH_E);
#endif

    /* argument checks */
    /* If the sz is non-zero, both in and out must be set. If sz is 0,
     * in and out are don't cares, as this is is the GMAC case. */
    if (aes == NULL || iv == NULL || (sz != 0 && (in == NULL || out == NULL)) ||
        authTag == NULL || ivSz == 0)
    {
        return BAD_FUNC_ARG;
    }

    ret = wc_local_AesGcmCheckTagSz(authTagSz);
    if (ret != 0)
        return ret;
    if (AesAssociateTagSz(aes, authTagSz) != 0) {
        return BAD_FUNC_ARG;
    }

    /* No FIPS check on ivSz in decrypt mode -- SP 800-38D IV
     * construction requirements bind encryption only; decryption must
     * accept externally generated IVs of any supported length.
     */

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        int crypto_cb_ret =
            wc_CryptoCb_AesGcmDecrypt(aes, out, in, sz, iv, ivSz,
                                      authTag, authTagSz, authIn, authInSz);
        if (crypto_cb_ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return crypto_cb_ret;
        /* fall-through when unavailable */
    }
#endif

    /* Software/HW key schedule (and hash subkey H) required from here on. */
    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_AES)
    /* if async and byte count above threshold */
    /* only 12-byte IV is supported in HW */
    if (aes->asyncDev.marker == WOLFSSL_ASYNC_MARKER_AES &&
                    sz >= WC_ASYNC_THRESH_AES_GCM && ivSz == GCM_NONCE_MID_SZ) {
    #if defined(HAVE_CAVIUM)
        #ifdef HAVE_CAVIUM_V
        if (authInSz == 20) { /* Nitrox V GCM is only working with 20 byte AAD */
            return NitroxAesGcmDecrypt(aes, out, in, sz,
                (const byte*)aes->devKey, aes->keylen, iv, ivSz,
                authTag, authTagSz, authIn, authInSz);
        }
        #endif
    #elif defined(HAVE_INTEL_QA)
        return IntelQaSymAesGcmDecrypt(&aes->asyncDev, out, in, sz,
            (const byte*)aes->devKey, aes->keylen, iv, ivSz,
            authTag, authTagSz, authIn, authInSz);
    #elif defined(WOLFSSL_ASYNC_CRYPT_SW)
        if (wc_AsyncSwInit(&aes->asyncDev, ASYNC_SW_AES_GCM_DECRYPT)) {
            WC_ASYNC_SW* sw = &aes->asyncDev.sw;
            sw->aes.aes = aes;
            sw->aes.out = out;
            sw->aes.in = in;
            sw->aes.sz = sz;
            sw->aes.iv = iv;
            sw->aes.ivSz = ivSz;
            sw->aes.authTag = (byte*)authTag;
            sw->aes.authTagSz = authTagSz;
            sw->aes.authIn = authIn;
            sw->aes.authInSz = authInSz;
            return WC_PENDING_E;
        }
    #endif
    }
#endif /* WOLFSSL_ASYNC_CRYPT */

#ifdef WOLFSSL_SILABS_SE_ACCEL
    return wc_AesGcmDecrypt_silabs(
        aes, out, in, sz, iv, ivSz,
        authTag, authTagSz, authIn, authInSz);

#endif
#if defined(WOLFSSL_MICROCHIP_TA100) && defined(WOLFSSL_MICROCHIP_AESGCM)
#ifndef TA_AES_GCM_MAX_DATA_SIZE
    #define TA_AES_GCM_MAX_DATA_SIZE 996u
#endif
    if (aes != NULL &&
        aes->keylen == TA_KEY_TYPE_AES128_SIZE &&
        ivSz == TA_AES_GCM_IV_LENGTH &&
        authTagSz == TA_AES_GCM_TAG_LENGTH &&
        sz <= TA_AES_GCM_MAX_DATA_SIZE &&
        authInSz <= (word32)(TA_AES_GCM_MAX_DATA_SIZE - sz)) {
        return wc_Microchip_AesGcmDecrypt(
            aes, out, in, sz, iv, ivSz,
            authTag, authTagSz, authIn, authInSz);
    }
#endif

#if defined(WOLFSSL_STM32_BARE) && defined(STM32_CRYPTO) && \
    !defined(WOLF_CRYPTO_CB_ONLY_AES)
    /* BARE: HW GCM decrypt-verify on both AES IPs -- the TinyAES GCM engine
     * (H5/U5/L5/U3/WBA/...) and the CRYP IP (F2/F4/F7/H7/MP13), the latter
     * validated on NUCLEO-F439ZI against the SP 800-38D vectors;
     * otherwise wc_Stm32_Aes_Gcm returns CRYPTOCB_UNAVAILABLE and the well-tested
     * SW path runs (its AES blocks still on HW via wc_AesEncrypt). The received
     * tag is verified inside wc_Stm32_Aes_Gcm (const cast: it compares, never
     * writes, on the decrypt path). Excluded under WOLF_CRYPTO_CB_ONLY_AES for
     * the same reason as the encrypt path above -- the key is only in
     * aes->devKey there, so HW GCM must go through the crypto-cb device. */
    ret = wc_Stm32_Aes_Gcm(aes, out, in, sz, iv, ivSz,
                           (byte*)authTag, authTagSz,
                           authIn, authInSz, 0 /* dec */);
    if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
        return ret;
    /* fall through to SW GCM decrypt */
#endif /* WOLFSSL_STM32_BARE && STM32_CRYPTO && !WOLF_CRYPTO_CB_ONLY_AES */

#ifdef STM32_CRYPTO_AES_GCM
    /* The STM standard peripheral library API's doesn't support partial blocks */
    return wc_AesGcmDecrypt_STM32(
        aes, out, in, sz, iv, ivSz,
        authTag, authTagSz, authIn, authInSz);
#endif /* STM32_CRYPTO_AES_GCM */

#if defined(WOLFSSL_PSOC6_CRYPTO)
    return wc_Psoc6_Aes_GcmDecrypt(aes, out, in, sz, iv, ivSz, authTag,
                                   authTagSz, authIn, authInSz);
#endif /* WOLFSSL_PSOC6_CRYPTO */

#if defined(WOLFSSL_RISCV_VECTOR_CRYPTO_ASM) || \
    defined(WOLFSSL_RISCV_SCALAR_CRYPTO_ASM)
    ret = AES_GCM_decrypt_RISCV64((byte*)in, out, sz, iv, ivSz, authTag,
        authTagSz, authIn, authInSz, (byte*)aes->key, aes->gcm.H,
        (byte*)aes->tmp, (byte*)aes->reg, (int)aes->rounds);
#elif defined(WOLFSSL_RISCV_ASM)
    ret = AES_GCM_decrypt_RISCV64((byte*)in, out, sz, iv, ivSz, authTag,
        authTagSz, authIn, authInSz, (byte*)aes->key, AES_GCM_H_PTR(aes),
        (byte*)aes->tmp, (byte*)aes->reg, (int)aes->rounds);
#else
    VECTOR_REGISTERS_PUSH;

#if defined(WC_AES_USE_ARMASM)
#ifndef WOLFSSL_ARMASM_NO_HW_CRYPTO
#ifndef __aarch64__
  #ifdef WOLFSSL_ARM32_AES_DISPATCH
    if (aes->use_aes_hw_crypto && aes->use_pmull_hw_crypto)
  #endif
    {
    #ifdef OPENSSL_EXTRA
        word32 reg[WC_AES_BLOCK_SIZE / sizeof(word32)];
    #endif
        /* Reflect a copy of H into the form the PMULL assembly wants - the
         * stored H must stay un-reflected for the portable GHASH. */
        byte h[WC_AES_BLOCK_SIZE];

    #ifdef OPENSSL_EXTRA
        XMEMCPY(reg, aes->reg, sizeof(reg));
    #endif
        XMEMCPY(h, aes->gcm.H, WC_AES_BLOCK_SIZE);
        GcmReflectH(h);
        ret = AES_GCM_decrypt_AARCH32(in, out, sz, iv, ivSz, authTag, authTagSz,
            authIn, authInSz, (byte*)aes->key, h, (byte*)aes->tmp,
            (byte*)aes->reg, aes->rounds);
        ForceZero(h, sizeof(h));
    #ifdef OPENSSL_EXTRA
        XMEMCPY(aes->reg, reg, sizeof(reg));
    #endif
    }
  #ifdef WOLFSSL_ARM32_AES_DISPATCH
    else
  #endif
#else
    if (aes->use_aes_hw_crypto && aes->use_pmull_hw_crypto) {
    #ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
        if (aes->use_sha3_hw_crypto) {
            ret = AES_GCM_decrypt_AARCH64_EOR3(in, out, sz, iv, ivSz, authTag,
                authTagSz, authIn, authInSz, (byte*)aes->key, aes->gcm.H,
                (byte*)aes->tmp, (byte*)aes->reg, aes->rounds);
        }
        else
    #endif
        {
            ret = AES_GCM_decrypt_AARCH64(in, out, sz, iv, ivSz, authTag,
                authTagSz, authIn, authInSz, (byte*)aes->key, aes->gcm.H,
                (byte*)aes->tmp, (byte*)aes->reg, aes->rounds);
        }
    }
    else
#endif /* !__aarch64__ */
#endif /* !WOLFSSL_ARMASM_NO_HW_CRYPTO */
#if defined(__aarch64__) || defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || \
    defined(WOLFSSL_ARM32_AES_DISPATCH)
    {
        ret = AES_GCM_decrypt_ASM(aes, out, in, sz, iv, ivSz, authTag,
            authTagSz, authIn, authInSz);
    }
#endif /* __aarch64__ || WOLFSSL_ARMASM_NO_HW_CRYPTO ||
        * WOLFSSL_ARM32_AES_DISPATCH */
#elif (defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
    {
        ret = AES_GCM_decrypt_ASM(aes, out, in, sz, iv, ivSz, authTag,
            authTagSz, authIn, authInSz);
    }
#else
#ifdef WC_AESNI_GCM
    if (aes->use_aesni) {
#ifdef HAVE_INTEL_AVX512
        if ((sz >= WC_AES_BLOCK_SIZE * WC_VAES_GCM_MIN_BLOCKS) &&
            IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_GCM_decrypt_avx512(in, out, authIn, iv, authTag, sz, authInSz, ivSz,
                                 authTagSz, (byte*)aes->key, (int)aes->rounds, &res);
            if (res == 0)
                ret = AES_GCM_AUTH_E;
            else
                ret = 0;
        }
        else
#endif
#ifdef HAVE_INTEL_VAES
        if ((sz >= WC_AES_BLOCK_SIZE * WC_VAES_GCM_MIN_BLOCKS) &&
            IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_GCM_decrypt_vaes(in, out, authIn, iv, authTag, sz, authInSz, ivSz,
                                 authTagSz, (byte*)aes->key, (int)aes->rounds, &res);
            if (res == 0)
                ret = AES_GCM_AUTH_E;
            else
                ret = 0;
        }
        else
#endif
#ifdef HAVE_INTEL_AVX2
        if (IS_INTEL_AVX2(intel_flags)) {
            AES_GCM_decrypt_avx2(in, out, authIn, iv, authTag, sz, authInSz, ivSz,
                                 authTagSz, (byte*)aes->key, (int)aes->rounds, &res);
            if (res == 0)
                ret = AES_GCM_AUTH_E;
            else
                ret = 0;
        }
        else
#endif
#if defined(HAVE_INTEL_AVX1)
        if (IS_INTEL_AVX1(intel_flags)) {
            AES_GCM_decrypt_avx1(in, out, authIn, iv, authTag, sz, authInSz, ivSz,
                                 authTagSz, (byte*)aes->key, (int)aes->rounds, &res);
            if (res == 0)
                ret = AES_GCM_AUTH_E;
            else
                ret = 0;
        }
        else
#endif
        {
            AES_GCM_decrypt_aesni(in, out, authIn, iv, authTag, sz, authInSz, ivSz,
                            authTagSz, (byte*)aes->key, (int)aes->rounds, &res);
            if (res == 0)
                ret = AES_GCM_AUTH_E;
            else
                ret = 0;
        }
    }
    else
#endif /* WC_AESNI_GCM */
    {
        ret = AES_GCM_decrypt_C(aes, out, in, sz, iv, ivSz, authTag, authTagSz,
                                                             authIn, authInSz);
    }
#endif

    VECTOR_REGISTERS_POP;
#endif /* RISC-V asm */

    /* Wipe the output on a failed tag so unauthenticated plaintext is not
     * handed back.  The hardware backends above return before this point. */
#if !(defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2) && \
      defined(ACVP_VECTOR_TESTING))
    if (ret == WC_NO_ERR_TRACE(AES_GCM_AUTH_E) && sz > 0) {
        ForceZero(out, sz);
    }
#endif

    return ret;
}
#endif
#endif /* HAVE_AES_DECRYPT || HAVE_AESGCM_DECRYPT */

#ifdef WOLFSSL_AESGCM_STREAM

/* Initialize the AES GCM cipher with an IV. C implementation.
 *
 * @param [in, out] aes   AES object.
 * @param [in]      iv    IV/nonce buffer.
 * @param [in]      ivSz  Length of IV/nonce data.
 */
static WARN_UNUSED_RESULT int AesGcmInit_C(Aes* aes, const byte* iv, word32 ivSz)
{
    ALIGN32 byte counter[WC_AES_BLOCK_SIZE];
    int ret;

#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("AesGcmInit_C counter", counter, sizeof(counter));
#endif

    if (ivSz == GCM_NONCE_MID_SZ) {
        /* Counter is IV with bottom 4 bytes set to: 0x00,0x00,0x00,0x01. */
        XMEMCPY(counter, iv, ivSz);
        XMEMSET(counter + GCM_NONCE_MID_SZ, 0,
                                         WC_AES_BLOCK_SIZE - GCM_NONCE_MID_SZ - 1);
        counter[WC_AES_BLOCK_SIZE - 1] = 1;
    }
    else {
        /* Counter is GHASH of IV. */
        GHASH(&aes->gcm, NULL, 0, iv, ivSz, counter, WC_AES_BLOCK_SIZE);
    }

    /* Copy in the counter for use with cipher. */
    XMEMCPY(AES_COUNTER(aes), counter, WC_AES_BLOCK_SIZE);
    /* Encrypt initial counter into a buffer for GCM. */
    ret = wc_AesEncrypt(aes, counter, AES_INITCTR(aes));
    ForceZero(counter, sizeof(counter));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(counter, sizeof(counter));
#endif
    if (ret != 0)
        return ret;
    /* Reset state fields. */
    aes->over = 0;
    aes->aSz = 0;
    aes->cSz = 0;
    /* Initialization for GHASH. */
    GHASH_INIT(aes);

    return 0;
}

/* Update the AES GCM cipher with data. C implementation.
 *
 * Only enciphers data.
 *
 * @param [in, out] aes  AES object.
 * @param [in]      out  Cipher text or plaintext buffer.
 * @param [in]      in   Plaintext or cipher text buffer.
 * @param [in]      sz   Length of data.
 */
static WARN_UNUSED_RESULT int AesGcmCryptUpdate_C(
    Aes* aes, byte* out, const byte* in, word32 sz)
{
    word32 blocks;
    word32 partial;
    int ret;
#ifdef WC_AES_HAVE_PREFETCH_ARG
    int did_prefetches = 0;
#endif

    /* Check if previous encrypted block was not used up. */
    if (aes->over > 0) {
        byte pSz = (byte)(WC_AES_BLOCK_SIZE - aes->over);
        if (pSz > sz) pSz = (byte)sz;

        /* Use some/all of last encrypted block. */
        xorbufout(out, AES_LASTBLOCK(aes) + aes->over, in, pSz);
        aes->over = (aes->over + pSz) & (WC_AES_BLOCK_SIZE - 1);

        /* Some data used. */
        sz  -= pSz;
        in  += pSz;
        out += pSz;
    }

    /* Calculate the number of blocks needing to be encrypted and any leftover.
     */
    blocks  = sz / WC_AES_BLOCK_SIZE;
    partial = sz & (WC_AES_BLOCK_SIZE - 1);

#if defined(HAVE_AES_ECB)
    /* Some hardware acceleration can gain performance from doing AES encryption
     * of the whole buffer at once.
     * Overwrites the cipher text before using plaintext - no inline encryption.
     */
    if ((out != in) && blocks > 0) {
        word32 b;
        /* Place incrementing counter blocks into cipher text. */
        for (b = 0; b < blocks; b++) {
            IncrementGcmCounter(AES_COUNTER(aes));
            XMEMCPY(out + b * WC_AES_BLOCK_SIZE, AES_COUNTER(aes), WC_AES_BLOCK_SIZE);
        }

        /* Encrypt counter blocks. */
        ret = wc_AesEcbEncrypt(aes, out, out, WC_AES_BLOCK_SIZE * blocks);
        if (ret != 0) {
            ForceZero(out, WC_AES_BLOCK_SIZE * blocks);
            goto error;
        }
        /* XOR in plaintext. */
        xorbuf(out, in, WC_AES_BLOCK_SIZE * blocks);
        /* Skip over processed data. */
        in += WC_AES_BLOCK_SIZE * blocks;
        out += WC_AES_BLOCK_SIZE * blocks;
    }
    else
#endif /* HAVE_AES_ECB */
    {
        ALIGN32 byte scratch[WC_AES_BLOCK_SIZE];
        /* Encrypt block by block. */
        while (blocks--) {
            IncrementGcmCounter(AES_COUNTER(aes));
            /* Encrypt counter into a buffer. */
            ret = AesEncrypt_preFetchOpt(aes, AES_COUNTER(aes), scratch,
                                            &did_prefetches);
            if (ret != 0) {
                ForceZero(scratch, sizeof(scratch));
                goto error;
            }
            /* XOR plain text into encrypted counter into cipher text buffer. */
            xorbufout(out, scratch, in, WC_AES_BLOCK_SIZE);
            /* Data complete. */
            in  += WC_AES_BLOCK_SIZE;
            out += WC_AES_BLOCK_SIZE;
        }
        ForceZero(scratch, sizeof(scratch));
    }

    if (partial != 0) {
        /* Generate an extra block and use up as much as needed. */
        IncrementGcmCounter(AES_COUNTER(aes));
        /* Encrypt counter into cache. */
        ret = AesEncrypt_preFetchOpt(aes, AES_COUNTER(aes), AES_LASTBLOCK(aes),
                                        &did_prefetches);
        if (ret != 0)
            goto error;
        /* XOR plain text into encrypted counter into cipher text buffer. */
        xorbufout(out, AES_LASTBLOCK(aes), in, partial);
        /* Keep amount of encrypted block used. */
        aes->over = (byte)partial;
    }

    return 0;

error:
    /* The counter may already have advanced and earlier output may have been
     * produced. This stream cannot be resumed after a primitive failure. */
    ForceZero(aes->streamData, AES_STREAM_DATA_SZ);
    aes->nonceSet = 0;
    aes->over = 0;
    aes->aOver = 0;
    aes->cOver = 0;
    return ret;
}

/* Calculates authentication tag for AES GCM. C implementation.
 *
 * @param [in, out] aes        AES object.
 * @param [out]     authTag    Buffer to store authentication tag in.
 * @param [in]      authTagSz  Length of tag to create.
 */
static WARN_UNUSED_RESULT int AesGcmFinal_C(
    Aes* aes, byte* authTag, word32 authTagSz)
{
    /* Calculate authentication tag. */
    GHASH_FINAL(aes, authTag, authTagSz);
    /* XOR in as much of encrypted counter as is required. */
    xorbuf(authTag, AES_INITCTR(aes), authTagSz);

    return 0;
}

#ifdef WC_AESNI_GCM

#ifdef __cplusplus
    extern "C" {
#endif

/* Assembly code implementations in: aes_gcm_asm.S */
#ifdef HAVE_INTEL_AVX2
extern void AES_GCM_init_avx2(const unsigned char* key, int nr,
    const unsigned char* ivec, unsigned int ibytes, unsigned char* h,
    unsigned char* counter, unsigned char* initCtr);
#ifdef HAVE_INTEL_AVX512
extern void AES_GCM_init_avx512(const unsigned char* key, int nr,
    const unsigned char* ivec, unsigned int ibytes, unsigned char* h,
    unsigned char* counter, unsigned char* initCtr);
#endif
#ifdef HAVE_INTEL_VAES
extern void AES_GCM_init_vaes(const unsigned char* key, int nr,
    const unsigned char* ivec, unsigned int ibytes, unsigned char* h,
    unsigned char* counter, unsigned char* initCtr);
#endif
extern void AES_GCM_aad_update_avx2(const unsigned char* addt,
    unsigned int abytes, unsigned char* tag, unsigned char* h);
#ifdef HAVE_INTEL_AVX512
extern void AES_GCM_aad_update_avx512(const unsigned char* addt,
    unsigned int abytes, unsigned char* tag, unsigned char* h);
#endif
#ifdef HAVE_INTEL_VAES
extern void AES_GCM_aad_update_vaes(const unsigned char* addt,
    unsigned int abytes, unsigned char* tag, unsigned char* h);
#endif
extern void AES_GCM_encrypt_block_avx2(const unsigned char* key, int nr,
    unsigned char* out, const unsigned char* in, unsigned char* counter);
#ifdef HAVE_INTEL_AVX512
extern void AES_GCM_encrypt_block_avx512(const unsigned char* key, int nr,
    unsigned char* out, const unsigned char* in, unsigned char* counter);
#endif
#ifdef HAVE_INTEL_VAES
extern void AES_GCM_encrypt_block_vaes(const unsigned char* key, int nr,
    unsigned char* out, const unsigned char* in, unsigned char* counter);
#endif
extern void AES_GCM_ghash_block_avx2(const unsigned char* data,
    unsigned char* tag, unsigned char* h);
#ifdef HAVE_INTEL_AVX512
extern void AES_GCM_ghash_block_avx512(const unsigned char* data,
    unsigned char* tag, unsigned char* h);
#endif
#ifdef HAVE_INTEL_VAES
extern void AES_GCM_ghash_block_vaes(const unsigned char* data,
    unsigned char* tag, unsigned char* h);
#endif

extern void AES_GCM_encrypt_update_avx2(const unsigned char* key, int nr,
    unsigned char* out, const unsigned char* in, unsigned int nbytes,
    unsigned char* tag, unsigned char* h, unsigned char* counter);
#ifdef HAVE_INTEL_AVX512
extern void AES_GCM_encrypt_update_avx512(const unsigned char* key, int nr,
    unsigned char* out, const unsigned char* in, unsigned int nbytes,
    unsigned char* tag, unsigned char* h, unsigned char* counter);
#endif
#ifdef HAVE_INTEL_VAES
extern void AES_GCM_encrypt_update_vaes(const unsigned char* key, int nr,
    unsigned char* out, const unsigned char* in, unsigned int nbytes,
    unsigned char* tag, unsigned char* h, unsigned char* counter);
#endif
extern void AES_GCM_encrypt_final_avx2(unsigned char* tag,
    unsigned char* authTag, unsigned int tbytes, unsigned int nbytes,
    unsigned int abytes, unsigned char* h, unsigned char* initCtr);
#ifdef HAVE_INTEL_AVX512
extern void AES_GCM_encrypt_final_avx512(unsigned char* tag,
    unsigned char* authTag, unsigned int tbytes, unsigned int nbytes,
    unsigned int abytes, unsigned char* h, unsigned char* initCtr);
#endif
#ifdef HAVE_INTEL_VAES
extern void AES_GCM_encrypt_final_vaes(unsigned char* tag,
    unsigned char* authTag, unsigned int tbytes, unsigned int nbytes,
    unsigned int abytes, unsigned char* h, unsigned char* initCtr);
#endif
#endif
#ifdef HAVE_INTEL_AVX1
extern void AES_GCM_init_avx1(const unsigned char* key, int nr,
    const unsigned char* ivec, unsigned int ibytes, unsigned char* h,
    unsigned char* counter, unsigned char* initCtr);
extern void AES_GCM_aad_update_avx1(const unsigned char* addt,
    unsigned int abytes, unsigned char* tag, unsigned char* h);
extern void AES_GCM_encrypt_block_avx1(const unsigned char* key, int nr,
    unsigned char* out, const unsigned char* in, unsigned char* counter);
extern void AES_GCM_ghash_block_avx1(const unsigned char* data,
    unsigned char* tag, unsigned char* h);

extern void AES_GCM_encrypt_update_avx1(const unsigned char* key, int nr,
    unsigned char* out, const unsigned char* in, unsigned int nbytes,
    unsigned char* tag, unsigned char* h, unsigned char* counter);
extern void AES_GCM_encrypt_final_avx1(unsigned char* tag,
    unsigned char* authTag, unsigned int tbytes, unsigned int nbytes,
    unsigned int abytes, unsigned char* h, unsigned char* initCtr);
#endif
extern void AES_GCM_init_aesni(const unsigned char* key, int nr,
    const unsigned char* ivec, unsigned int ibytes, unsigned char* h,
    unsigned char* counter, unsigned char* initCtr);
extern void AES_GCM_aad_update_aesni(const unsigned char* addt,
    unsigned int abytes, unsigned char* tag, unsigned char* h);
extern void AES_GCM_encrypt_block_aesni(const unsigned char* key, int nr,
    unsigned char* out, const unsigned char* in, unsigned char* counter);
extern void AES_GCM_ghash_block_aesni(const unsigned char* data,
    unsigned char* tag, unsigned char* h);

extern void AES_GCM_encrypt_update_aesni(const unsigned char* key, int nr,
    unsigned char* out, const unsigned char* in, unsigned int nbytes,
    unsigned char* tag, unsigned char* h, unsigned char* counter);
extern void AES_GCM_encrypt_final_aesni(unsigned char* tag,
    unsigned char* authTag, unsigned int tbytes, unsigned int nbytes,
    unsigned int abytes, unsigned char* h, unsigned char* initCtr);

#ifdef __cplusplus
    } /* extern "C" */
#endif

/* Initialize the AES GCM cipher with an IV.  x86 assembly back end.
 *
 * @param [in, out] aes   AES object.
 * @param [in]      iv    IV/nonce buffer.
 * @param [in]      ivSz  Length of IV/nonce data.
 */
static WARN_UNUSED_RESULT int AesGcmInit_asm(
    Aes* aes, const byte* iv, word32 ivSz)
{
    ASSERT_SAVED_VECTOR_REGISTERS();

    /* Reset state fields. */
    aes->over = 0;
    aes->aSz = 0;
    aes->cSz = 0;
    /* Set tag to all zeros as initial value. */
    XMEMSET(AES_TAG(aes), 0, WC_AES_BLOCK_SIZE);
    /* Reset counts of AAD and cipher text. */
    aes->aOver = 0;
    aes->cOver = 0;

#ifdef HAVE_INTEL_AVX512
    if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
        AES_GCM_init_avx512((byte*)aes->key, (int)aes->rounds, iv, ivSz,
            aes->gcm.H, AES_COUNTER(aes), AES_INITCTR(aes));
    }
    else
#endif
#ifdef HAVE_INTEL_VAES
    if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
        AES_GCM_init_vaes((byte*)aes->key, (int)aes->rounds, iv, ivSz,
            aes->gcm.H, AES_COUNTER(aes), AES_INITCTR(aes));
    }
    else
#endif
#ifdef HAVE_INTEL_AVX2
    if (IS_INTEL_AVX2(intel_flags)) {
        AES_GCM_init_avx2((byte*)aes->key, (int)aes->rounds, iv, ivSz,
            aes->gcm.H, AES_COUNTER(aes), AES_INITCTR(aes));
    }
    else
#endif
#ifdef HAVE_INTEL_AVX1
    if (IS_INTEL_AVX1(intel_flags)) {
        AES_GCM_init_avx1((byte*)aes->key, (int)aes->rounds, iv, ivSz,
            aes->gcm.H, AES_COUNTER(aes), AES_INITCTR(aes));
    }
    else
#endif
    {
        AES_GCM_init_aesni((byte*)aes->key, (int)aes->rounds, iv, ivSz,
            aes->gcm.H, AES_COUNTER(aes), AES_INITCTR(aes));
    }

    return 0;
}

/* Update the AES GCM for encryption with authentication data.
 *
 * Runs on the x86 AES-GCM assembly, whichever width the CPU supports.
 *
 * @param [in, out] aes   AES object.
 * @param [in]      a     Buffer holding authentication data.
 * @param [in]      aSz   Length of authentication data in bytes.
 * @param [in]      endA  Whether no more authentication data is expected.
 */
static WARN_UNUSED_RESULT int AesGcmAadUpdate_asm(
    Aes* aes, const byte* a, word32 aSz, int endA)
{
    word32 blocks;
    int partial;

    ASSERT_SAVED_VECTOR_REGISTERS();

    if (aSz != 0 && a != NULL) {
        /* Total count of AAD updated. */
        aes->aSz += aSz;
        /* Check if we have unprocessed data. */
        if (aes->aOver > 0) {
            /* Calculate amount we can use - fill up the block. */
            byte sz = (byte)(WC_AES_BLOCK_SIZE - aes->aOver);
            if (sz > aSz) {
                sz = (byte)aSz;
            }
            /* Copy extra into last GHASH block array and update count. */
            XMEMCPY(AES_LASTGBLOCK(aes) + aes->aOver, a, sz);
            aes->aOver = (byte)(aes->aOver + sz);
            if (aes->aOver == WC_AES_BLOCK_SIZE) {
                /* We have filled up the block and can process. */
#ifdef HAVE_INTEL_AVX512
                if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
                    AES_GCM_ghash_block_avx512(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                             aes->gcm.H);
                }
                else
#endif
#ifdef HAVE_INTEL_VAES
                if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
                    AES_GCM_ghash_block_vaes(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                             aes->gcm.H);
                }
                else
#endif
            #ifdef HAVE_INTEL_AVX2
                if (IS_INTEL_AVX2(intel_flags)) {
                    AES_GCM_ghash_block_avx2(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                             aes->gcm.H);
                }
                else
            #endif
            #ifdef HAVE_INTEL_AVX1
                if (IS_INTEL_AVX1(intel_flags)) {
                    AES_GCM_ghash_block_avx1(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                             aes->gcm.H);
                }
                else
            #endif
                {
                    AES_GCM_ghash_block_aesni(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                              aes->gcm.H);
                }
                /* Reset count. */
                aes->aOver = 0;
            }
            /* Used up some data. */
            aSz -= sz;
            a += sz;
        }

        /* Calculate number of blocks of AAD and the leftover. */
        blocks = aSz / WC_AES_BLOCK_SIZE;
        partial = aSz % WC_AES_BLOCK_SIZE;
        if (blocks > 0) {
            /* GHASH full blocks now. */
#ifdef HAVE_INTEL_AVX512
            if ((blocks >= WC_VAES_GCM_MIN_BLOCKS) &&
                IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_GCM_aad_update_avx512(a, blocks * WC_AES_BLOCK_SIZE,
                                        AES_TAG(aes), aes->gcm.H);
            }
            else
#endif
#ifdef HAVE_INTEL_VAES
            if ((blocks >= WC_VAES_GCM_MIN_BLOCKS) &&
                IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_GCM_aad_update_vaes(a, blocks * WC_AES_BLOCK_SIZE,
                                        AES_TAG(aes), aes->gcm.H);
            }
            else
#endif
        #ifdef HAVE_INTEL_AVX2
            if (IS_INTEL_AVX2(intel_flags)) {
                AES_GCM_aad_update_avx2(a, blocks * WC_AES_BLOCK_SIZE,
                                        AES_TAG(aes), aes->gcm.H);
            }
            else
        #endif
        #ifdef HAVE_INTEL_AVX1
            if (IS_INTEL_AVX1(intel_flags)) {
                AES_GCM_aad_update_avx1(a, blocks * WC_AES_BLOCK_SIZE,
                                        AES_TAG(aes), aes->gcm.H);
            }
            else
        #endif
            {
                AES_GCM_aad_update_aesni(a, blocks * WC_AES_BLOCK_SIZE,
                                         AES_TAG(aes), aes->gcm.H);
            }
            /* Skip over to end of AAD blocks. */
            a += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            /* Cache the partial block. */
            XMEMCPY(AES_LASTGBLOCK(aes), a, (size_t)partial);
            aes->aOver = (byte)partial;
        }
    }
    if (endA && (aes->aOver > 0)) {
        /* No more AAD coming and we have a partial block. */
        /* Fill the rest of the block with zeros. */
        XMEMSET(AES_LASTGBLOCK(aes) + aes->aOver, 0,
                (size_t)WC_AES_BLOCK_SIZE - aes->aOver);
        /* GHASH last AAD block. */
#ifdef HAVE_INTEL_AVX512
        if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_GCM_ghash_block_avx512(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                     aes->gcm.H);
        }
        else
#endif
#ifdef HAVE_INTEL_VAES
        if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_GCM_ghash_block_vaes(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                     aes->gcm.H);
        }
        else
#endif
    #ifdef HAVE_INTEL_AVX2
        if (IS_INTEL_AVX2(intel_flags)) {
            AES_GCM_ghash_block_avx2(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                     aes->gcm.H);
        }
        else
    #endif
    #ifdef HAVE_INTEL_AVX1
        if (IS_INTEL_AVX1(intel_flags)) {
            AES_GCM_ghash_block_avx1(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                     aes->gcm.H);
        }
        else
    #endif
        {
            AES_GCM_ghash_block_aesni(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                      aes->gcm.H);
        }
        /* Clear partial count for next time through. */
        aes->aOver = 0;
    }

    return 0;
}

/* Update the AES GCM for encryption with data and/or authentication data.
 *
 * Runs on the x86 AES-GCM assembly, whichever width the CPU supports.
 *
 * @param [in, out] aes  AES object.
 * @param [out]     c    Buffer to hold cipher text.
 * @param [in]      p    Buffer holding plaintext.
 * @param [in]      cSz  Length of cipher text/plaintext in bytes.
 * @param [in]      a    Buffer holding authentication data.
 * @param [in]      aSz  Length of authentication data in bytes.
 */
static WARN_UNUSED_RESULT int AesGcmEncryptUpdate_asm(
    Aes* aes, byte* c, const byte* p, word32 cSz, const byte* a, word32 aSz)
{
    word32 blocks;
    int partial;
    int ret;

    ASSERT_SAVED_VECTOR_REGISTERS();

    /* Hash in A, the Authentication Data */
    ret = AesGcmAadUpdate_asm(aes, a, aSz, (cSz > 0) && (c != NULL));
    if (ret != 0)
        return ret;

    /* Encrypt plaintext and Hash in C, the Cipher text */
    if (cSz != 0 && c != NULL) {
        /* Update count of cipher text we have hashed. */
        aes->cSz += cSz;
        if (aes->cOver > 0) {
            /* Calculate amount we can use - fill up the block. */
            byte sz = (byte)(WC_AES_BLOCK_SIZE - aes->cOver);
            if (sz > cSz) {
                sz = (byte)cSz;
            }
            /* Encrypt some of the plaintext. */
            xorbuf(AES_LASTGBLOCK(aes) + aes->cOver, p, sz);
            XMEMCPY(c, AES_LASTGBLOCK(aes) + aes->cOver, sz);
            /* Update count of unused encrypted counter. */
            aes->cOver = (byte)(aes->cOver + sz);
            if (aes->cOver == WC_AES_BLOCK_SIZE) {
                /* We have filled up the block and can process. */
#ifdef HAVE_INTEL_AVX512
                if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
                    AES_GCM_ghash_block_avx512(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                             aes->gcm.H);
                }
                else
#endif
#ifdef HAVE_INTEL_VAES
                if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
                    AES_GCM_ghash_block_vaes(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                             aes->gcm.H);
                }
                else
#endif
            #ifdef HAVE_INTEL_AVX2
                if (IS_INTEL_AVX2(intel_flags)) {
                    AES_GCM_ghash_block_avx2(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                             aes->gcm.H);
                }
                else
            #endif
            #ifdef HAVE_INTEL_AVX1
                if (IS_INTEL_AVX1(intel_flags)) {
                    AES_GCM_ghash_block_avx1(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                             aes->gcm.H);
                }
                else
            #endif
                {
                    AES_GCM_ghash_block_aesni(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                              aes->gcm.H);
                }
                /* Reset count. */
                aes->cOver = 0;
            }
            /* Used up some data. */
            cSz -= sz;
            p += sz;
            c += sz;
        }

        /* Calculate number of blocks of plaintext and the leftover. */
        blocks = cSz / WC_AES_BLOCK_SIZE;
        partial = cSz % WC_AES_BLOCK_SIZE;
        if (blocks > 0) {
            /* Encrypt and GHASH full blocks now. */
#ifdef HAVE_INTEL_AVX512
            if ((blocks >= WC_VAES_GCM_MIN_BLOCKS) &&
                IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_GCM_encrypt_update_avx512((byte*)aes->key, (int)aes->rounds,
                    c, p, blocks * WC_AES_BLOCK_SIZE, AES_TAG(aes), aes->gcm.H,
                    AES_COUNTER(aes));
            }
            else
#endif
#ifdef HAVE_INTEL_VAES
            if ((blocks >= WC_VAES_GCM_MIN_BLOCKS) &&
                IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_GCM_encrypt_update_vaes((byte*)aes->key, (int)aes->rounds,
                    c, p, blocks * WC_AES_BLOCK_SIZE, AES_TAG(aes), aes->gcm.H,
                    AES_COUNTER(aes));
            }
            else
#endif
        #ifdef HAVE_INTEL_AVX2
            if (IS_INTEL_AVX2(intel_flags)) {
                AES_GCM_encrypt_update_avx2((byte*)aes->key, (int)aes->rounds,
                    c, p, blocks * WC_AES_BLOCK_SIZE, AES_TAG(aes), aes->gcm.H,
                    AES_COUNTER(aes));
            }
            else
        #endif
        #ifdef HAVE_INTEL_AVX1
            if (IS_INTEL_AVX1(intel_flags)) {
                AES_GCM_encrypt_update_avx1((byte*)aes->key, (int)aes->rounds,
                    c, p, blocks * WC_AES_BLOCK_SIZE, AES_TAG(aes), aes->gcm.H,
                    AES_COUNTER(aes));
            }
            else
        #endif
            {
                AES_GCM_encrypt_update_aesni((byte*)aes->key, (int)aes->rounds,
                    c, p, blocks * WC_AES_BLOCK_SIZE, AES_TAG(aes), aes->gcm.H,
                    AES_COUNTER(aes));
            }
            /* Skip over to end of blocks. */
            p += blocks * WC_AES_BLOCK_SIZE;
            c += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            /* Encrypt the counter - XOR in zeros as proxy for plaintext. */
            XMEMSET(AES_LASTGBLOCK(aes), 0, WC_AES_BLOCK_SIZE);
#ifdef HAVE_INTEL_AVX512
            if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_GCM_encrypt_block_avx512((byte*)aes->key, (int)aes->rounds,
                    AES_LASTGBLOCK(aes), AES_LASTGBLOCK(aes), AES_COUNTER(aes));
            }
            else
#endif
#ifdef HAVE_INTEL_VAES
            if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_GCM_encrypt_block_vaes((byte*)aes->key, (int)aes->rounds,
                    AES_LASTGBLOCK(aes), AES_LASTGBLOCK(aes), AES_COUNTER(aes));
            }
            else
#endif
        #ifdef HAVE_INTEL_AVX2
            if (IS_INTEL_AVX2(intel_flags)) {
                AES_GCM_encrypt_block_avx2((byte*)aes->key, (int)aes->rounds,
                    AES_LASTGBLOCK(aes), AES_LASTGBLOCK(aes), AES_COUNTER(aes));
            }
            else
        #endif
        #ifdef HAVE_INTEL_AVX1
            if (IS_INTEL_AVX1(intel_flags)) {
                AES_GCM_encrypt_block_avx1((byte*)aes->key, (int)aes->rounds,
                    AES_LASTGBLOCK(aes), AES_LASTGBLOCK(aes), AES_COUNTER(aes));
            }
            else
        #endif
            {
                AES_GCM_encrypt_block_aesni((byte*)aes->key, (int)aes->rounds,
                    AES_LASTGBLOCK(aes), AES_LASTGBLOCK(aes), AES_COUNTER(aes));
            }
            /* XOR the remaining plaintext to calculate cipher text.
             * Keep cipher text for GHASH of last partial block.
             */
            xorbuf(AES_LASTGBLOCK(aes), p, (word32)partial);
            XMEMCPY(c, AES_LASTGBLOCK(aes), (size_t)partial);
            /* Update count of the block used. */
            aes->cOver = (byte)partial;
        }
    }
    return 0;
}

/* Finalize the AES GCM for encryption and calculate the authentication tag.
 *
 * Runs on the x86 AES-GCM assembly, whichever width the CPU supports.
 *
 * @param [in, out] aes        AES object.
 * @param [in]      authTag    Buffer to hold authentication tag.
 * @param [in]      authTagSz  Length of authentication tag in bytes.
 * @return  0 on success.
 */
static WARN_UNUSED_RESULT int AesGcmEncryptFinal_asm(
    Aes* aes, byte* authTag, word32 authTagSz)
{
    /* AAD block incomplete when > 0 */
    byte over = aes->aOver;

    ASSERT_SAVED_VECTOR_REGISTERS();

    if (aes->cOver > 0) {
        /* Cipher text block incomplete. */
        over = aes->cOver;
    }
    if (over > 0) {
        /* Fill the rest of the block with zeros. */
        XMEMSET(AES_LASTGBLOCK(aes) + over, 0, (size_t)WC_AES_BLOCK_SIZE - over);
        /* GHASH last cipher block. */
#ifdef HAVE_INTEL_AVX512
        if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_GCM_ghash_block_avx512(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                     aes->gcm.H);
        }
        else
#endif
#ifdef HAVE_INTEL_VAES
        if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_GCM_ghash_block_vaes(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                     aes->gcm.H);
        }
        else
#endif
    #ifdef HAVE_INTEL_AVX2
        if (IS_INTEL_AVX2(intel_flags)) {
            AES_GCM_ghash_block_avx2(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                     aes->gcm.H);
        }
        else
    #endif
    #ifdef HAVE_INTEL_AVX1
        if (IS_INTEL_AVX1(intel_flags)) {
            AES_GCM_ghash_block_avx1(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                     aes->gcm.H);
        }
        else
    #endif
        {
            AES_GCM_ghash_block_aesni(AES_LASTGBLOCK(aes), AES_TAG(aes),
                                      aes->gcm.H);
        }
    }
    /* Calculate the authentication tag. */
#ifdef HAVE_INTEL_AVX512
    if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
        AES_GCM_encrypt_final_avx512(AES_TAG(aes), authTag, authTagSz, aes->cSz,
            aes->aSz, aes->gcm.H, AES_INITCTR(aes));
    }
    else
#endif
#ifdef HAVE_INTEL_VAES
    if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
        AES_GCM_encrypt_final_vaes(AES_TAG(aes), authTag, authTagSz, aes->cSz,
            aes->aSz, aes->gcm.H, AES_INITCTR(aes));
    }
    else
#endif
#ifdef HAVE_INTEL_AVX2
    if (IS_INTEL_AVX2(intel_flags)) {
        AES_GCM_encrypt_final_avx2(AES_TAG(aes), authTag, authTagSz, aes->cSz,
            aes->aSz, aes->gcm.H, AES_INITCTR(aes));
    }
    else
#endif
#ifdef HAVE_INTEL_AVX1
    if (IS_INTEL_AVX1(intel_flags)) {
        AES_GCM_encrypt_final_avx1(AES_TAG(aes), authTag, authTagSz, aes->cSz,
            aes->aSz, aes->gcm.H, AES_INITCTR(aes));
    }
    else
#endif
    {
        AES_GCM_encrypt_final_aesni(AES_TAG(aes), authTag, authTagSz, aes->cSz,
            aes->aSz, aes->gcm.H, AES_INITCTR(aes));
    }

    return 0;
}

#if defined(HAVE_AES_DECRYPT) || defined(HAVE_AESGCM_DECRYPT)

#ifdef __cplusplus
    extern "C" {
#endif

/* Assembly code implementations in: aes_gcm_asm.S and aes_gcm_x86_asm.S */
#ifdef HAVE_INTEL_AVX2
extern void AES_GCM_decrypt_update_avx2(const unsigned char* key, int nr,
    unsigned char* out, const unsigned char* in, unsigned int nbytes,
    unsigned char* tag, unsigned char* h, unsigned char* counter);
#ifdef HAVE_INTEL_AVX512
extern void AES_GCM_decrypt_update_avx512(const unsigned char* key, int nr,
    unsigned char* out, const unsigned char* in, unsigned int nbytes,
    unsigned char* tag, unsigned char* h, unsigned char* counter);
#endif
#ifdef HAVE_INTEL_VAES
extern void AES_GCM_decrypt_update_vaes(const unsigned char* key, int nr,
    unsigned char* out, const unsigned char* in, unsigned int nbytes,
    unsigned char* tag, unsigned char* h, unsigned char* counter);
#endif
extern void AES_GCM_decrypt_final_avx2(unsigned char* tag,
    const unsigned char* authTag, unsigned int tbytes, unsigned int nbytes,
    unsigned int abytes, unsigned char* h, unsigned char* initCtr, int* res);
#ifdef HAVE_INTEL_AVX512
extern void AES_GCM_decrypt_final_avx512(unsigned char* tag,
    const unsigned char* authTag, unsigned int tbytes, unsigned int nbytes,
    unsigned int abytes, unsigned char* h, unsigned char* initCtr, int* res);
#endif
#ifdef HAVE_INTEL_VAES
extern void AES_GCM_decrypt_final_vaes(unsigned char* tag,
    const unsigned char* authTag, unsigned int tbytes, unsigned int nbytes,
    unsigned int abytes, unsigned char* h, unsigned char* initCtr, int* res);
#endif
#endif
#ifdef HAVE_INTEL_AVX1
extern void AES_GCM_decrypt_update_avx1(const unsigned char* key, int nr,
    unsigned char* out, const unsigned char* in, unsigned int nbytes,
    unsigned char* tag, unsigned char* h, unsigned char* counter);
extern void AES_GCM_decrypt_final_avx1(unsigned char* tag,
    const unsigned char* authTag, unsigned int tbytes, unsigned int nbytes,
    unsigned int abytes, unsigned char* h, unsigned char* initCtr, int* res);
#endif
extern void AES_GCM_decrypt_update_aesni(const unsigned char* key, int nr,
    unsigned char* out, const unsigned char* in, unsigned int nbytes,
    unsigned char* tag, unsigned char* h, unsigned char* counter);
extern void AES_GCM_decrypt_final_aesni(unsigned char* tag,
    const unsigned char* authTag, unsigned int tbytes, unsigned int nbytes,
    unsigned int abytes, unsigned char* h, unsigned char* initCtr, int* res);

#ifdef __cplusplus
    } /* extern "C" */
#endif

/* Update the AES GCM for decryption with data and/or authentication data.
 *
 * @param [in, out] aes  AES object.
 * @param [out]     p    Buffer to hold plaintext.
 * @param [in]      c    Buffer holding cipher text.
 * @param [in]      cSz  Length of cipher text/plaintext in bytes.
 * @param [in]      a    Buffer holding authentication data.
 * @param [in]      aSz  Length of authentication data in bytes.
 */
static WARN_UNUSED_RESULT int AesGcmDecryptUpdate_asm(
    Aes* aes, byte* p, const byte* c, word32 cSz, const byte* a, word32 aSz)
{
    word32 blocks;
    int partial;
    int ret;

    ASSERT_SAVED_VECTOR_REGISTERS();

    /* Hash in A, the Authentication Data */
    ret = AesGcmAadUpdate_asm(aes, a, aSz, cSz > 0);
    if (ret != 0)
        return ret;

    /* Hash in C, the Cipher text, and decrypt. */
    if (cSz != 0 && p != NULL) {
        /* Update count of cipher text we have hashed. */
        aes->cSz += cSz;
        if (aes->cOver > 0) {
            /* Calculate amount we can use - fill up the block. */
            byte sz = (byte)(WC_AES_BLOCK_SIZE - aes->cOver);
            if (sz > cSz) {
                sz = (byte)cSz;
            }
            /* Keep a copy of the cipher text for GHASH. */
            XMEMCPY(AES_LASTBLOCK(aes) + aes->cOver, c, sz);
            /* Decrypt some of the cipher text. */
            xorbuf(AES_LASTGBLOCK(aes) + aes->cOver, c, sz);
            XMEMCPY(p, AES_LASTGBLOCK(aes) + aes->cOver, sz);
            /* Update count of unused encrypted counter. */
            aes->cOver = (byte)(aes->cOver + sz);
            if (aes->cOver == WC_AES_BLOCK_SIZE) {
                /* We have filled up the block and can process. */
#ifdef HAVE_INTEL_AVX512
                if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
                    AES_GCM_ghash_block_avx512(AES_LASTBLOCK(aes), AES_TAG(aes),
                                             aes->gcm.H);
                }
                else
#endif
#ifdef HAVE_INTEL_VAES
                if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
                    AES_GCM_ghash_block_vaes(AES_LASTBLOCK(aes), AES_TAG(aes),
                                             aes->gcm.H);
                }
                else
#endif
            #ifdef HAVE_INTEL_AVX2
                if (IS_INTEL_AVX2(intel_flags)) {
                    AES_GCM_ghash_block_avx2(AES_LASTBLOCK(aes), AES_TAG(aes),
                                             aes->gcm.H);
                }
                else
            #endif
            #ifdef HAVE_INTEL_AVX1
                if (IS_INTEL_AVX1(intel_flags)) {
                    AES_GCM_ghash_block_avx1(AES_LASTBLOCK(aes), AES_TAG(aes),
                                             aes->gcm.H);
                }
                else
            #endif
                {
                    AES_GCM_ghash_block_aesni(AES_LASTBLOCK(aes), AES_TAG(aes),
                                              aes->gcm.H);
                }
                /* Reset count. */
                aes->cOver = 0;
            }
            /* Used up some data. */
            cSz -= sz;
            c += sz;
            p += sz;
        }

        /* Calculate number of blocks of plaintext and the leftover. */
        blocks = cSz / WC_AES_BLOCK_SIZE;
        partial = cSz % WC_AES_BLOCK_SIZE;
        if (blocks > 0) {
            /* Decrypt and GHASH full blocks now. */
#ifdef HAVE_INTEL_AVX512
            if ((blocks >= WC_VAES_GCM_MIN_BLOCKS) &&
                IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_GCM_decrypt_update_avx512((byte*)aes->key, (int)aes->rounds,
                    p, c, blocks * WC_AES_BLOCK_SIZE, AES_TAG(aes), aes->gcm.H,
                    AES_COUNTER(aes));
            }
            else
#endif
#ifdef HAVE_INTEL_VAES
            if ((blocks >= WC_VAES_GCM_MIN_BLOCKS) &&
                IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_GCM_decrypt_update_vaes((byte*)aes->key, (int)aes->rounds,
                    p, c, blocks * WC_AES_BLOCK_SIZE, AES_TAG(aes), aes->gcm.H,
                    AES_COUNTER(aes));
            }
            else
#endif
        #ifdef HAVE_INTEL_AVX2
            if (IS_INTEL_AVX2(intel_flags)) {
                AES_GCM_decrypt_update_avx2((byte*)aes->key, (int)aes->rounds,
                    p, c, blocks * WC_AES_BLOCK_SIZE, AES_TAG(aes), aes->gcm.H,
                    AES_COUNTER(aes));
            }
            else
        #endif
        #ifdef HAVE_INTEL_AVX1
            if (IS_INTEL_AVX1(intel_flags)) {
                AES_GCM_decrypt_update_avx1((byte*)aes->key, (int)aes->rounds,
                    p, c, blocks * WC_AES_BLOCK_SIZE, AES_TAG(aes), aes->gcm.H,
                    AES_COUNTER(aes));
            }
            else
        #endif
            {
                AES_GCM_decrypt_update_aesni((byte*)aes->key, (int)aes->rounds,
                    p, c, blocks * WC_AES_BLOCK_SIZE, AES_TAG(aes), aes->gcm.H,
                    AES_COUNTER(aes));
            }
            /* Skip over to end of blocks. */
            c += blocks * WC_AES_BLOCK_SIZE;
            p += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            /* Encrypt the counter - XOR in zeros as proxy for cipher text. */
            XMEMSET(AES_LASTGBLOCK(aes), 0, WC_AES_BLOCK_SIZE);
#ifdef HAVE_INTEL_AVX512
            if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_GCM_encrypt_block_avx512((byte*)aes->key, (int)aes->rounds,
                    AES_LASTGBLOCK(aes), AES_LASTGBLOCK(aes), AES_COUNTER(aes));
            }
            else
#endif
#ifdef HAVE_INTEL_VAES
            if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_GCM_encrypt_block_vaes((byte*)aes->key, (int)aes->rounds,
                    AES_LASTGBLOCK(aes), AES_LASTGBLOCK(aes), AES_COUNTER(aes));
            }
            else
#endif
        #ifdef HAVE_INTEL_AVX2
            if (IS_INTEL_AVX2(intel_flags)) {
                AES_GCM_encrypt_block_avx2((byte*)aes->key, (int)aes->rounds,
                    AES_LASTGBLOCK(aes), AES_LASTGBLOCK(aes), AES_COUNTER(aes));
            }
            else
        #endif
        #ifdef HAVE_INTEL_AVX1
            if (IS_INTEL_AVX1(intel_flags)) {
                AES_GCM_encrypt_block_avx1((byte*)aes->key, (int)aes->rounds,
                    AES_LASTGBLOCK(aes), AES_LASTGBLOCK(aes), AES_COUNTER(aes));
            }
            else
        #endif
            {
                AES_GCM_encrypt_block_aesni((byte*)aes->key, (int)aes->rounds,
                    AES_LASTGBLOCK(aes), AES_LASTGBLOCK(aes), AES_COUNTER(aes));
            }
            /* Keep cipher text for GHASH of last partial block. */
            XMEMCPY(AES_LASTBLOCK(aes), c, (size_t)partial);
            /* XOR the remaining cipher text to calculate plaintext. */
            xorbuf(AES_LASTGBLOCK(aes), c, (word32)partial);
            XMEMCPY(p, AES_LASTGBLOCK(aes), (size_t)partial);
            /* Update count of the block used. */
            aes->cOver = (byte)partial;
        }
    }

    return 0;
}

/* Finalize the AES GCM for decryption and check the authentication tag.
 *
 * Calls AVX2, AVX1 or straight AES-NI optimized assembly code.
 *
 * @param [in, out] aes        AES object.
 * @param [in]      authTag    Buffer holding authentication tag.
 * @param [in]      authTagSz  Length of authentication tag in bytes.
 * @return  0 on success.
 * @return  AES_GCM_AUTH_E when authentication tag doesn't match calculated
 *          value.
 */
static WARN_UNUSED_RESULT int AesGcmDecryptFinal_asm(
    Aes* aes, const byte* authTag, word32 authTagSz)
{
    int ret = 0;
    int res;
    /* AAD block incomplete when > 0 */
    byte over = aes->aOver;
    byte *lastBlock = AES_LASTGBLOCK(aes);

    ASSERT_SAVED_VECTOR_REGISTERS();

    if (aes->cOver > 0) {
        /* Cipher text block incomplete. */
        over = aes->cOver;
        lastBlock = AES_LASTBLOCK(aes);
    }
    if (over > 0) {
        /* Zeroize the unused part of the block. */
        XMEMSET(lastBlock + over, 0, (size_t)WC_AES_BLOCK_SIZE - over);
        /* Hash the last block of cipher text. */
#ifdef HAVE_INTEL_AVX512
        if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_GCM_ghash_block_avx512(lastBlock, AES_TAG(aes), aes->gcm.H);
        }
        else
#endif
#ifdef HAVE_INTEL_VAES
        if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_GCM_ghash_block_vaes(lastBlock, AES_TAG(aes), aes->gcm.H);
        }
        else
#endif
    #ifdef HAVE_INTEL_AVX2
        if (IS_INTEL_AVX2(intel_flags)) {
            AES_GCM_ghash_block_avx2(lastBlock, AES_TAG(aes), aes->gcm.H);
        }
        else
    #endif
    #ifdef HAVE_INTEL_AVX1
        if (IS_INTEL_AVX1(intel_flags)) {
            AES_GCM_ghash_block_avx1(lastBlock, AES_TAG(aes), aes->gcm.H);
        }
        else
    #endif
        {
            AES_GCM_ghash_block_aesni(lastBlock, AES_TAG(aes), aes->gcm.H);
        }
    }
    /* Calculate and compare the authentication tag. */
#ifdef HAVE_INTEL_AVX512
    if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
        AES_GCM_decrypt_final_avx512(AES_TAG(aes), authTag, authTagSz, aes->cSz,
            aes->aSz, aes->gcm.H, AES_INITCTR(aes), &res);
    }
    else
#endif
#ifdef HAVE_INTEL_VAES
    if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
        AES_GCM_decrypt_final_vaes(AES_TAG(aes), authTag, authTagSz, aes->cSz,
            aes->aSz, aes->gcm.H, AES_INITCTR(aes), &res);
    }
    else
#endif
#ifdef HAVE_INTEL_AVX2
    if (IS_INTEL_AVX2(intel_flags)) {
        AES_GCM_decrypt_final_avx2(AES_TAG(aes), authTag, authTagSz, aes->cSz,
            aes->aSz, aes->gcm.H, AES_INITCTR(aes), &res);
    }
    else
#endif
#ifdef HAVE_INTEL_AVX1
    if (IS_INTEL_AVX1(intel_flags)) {
        AES_GCM_decrypt_final_avx1(AES_TAG(aes), authTag, authTagSz, aes->cSz,
            aes->aSz, aes->gcm.H, AES_INITCTR(aes), &res);
    }
    else
#endif
    {
        AES_GCM_decrypt_final_aesni(AES_TAG(aes), authTag, authTagSz, aes->cSz,
            aes->aSz, aes->gcm.H, AES_INITCTR(aes), &res);
    }

    /* Return error code when calculated doesn't match input. */
    if (res == 0) {
        ret = AES_GCM_AUTH_E;
    }
    return ret;
}
#endif /* HAVE_AES_DECRYPT || HAVE_AESGCM_DECRYPT */
#endif /* WC_AESNI_GCM */

#if defined(__aarch64__) && defined(WOLFSSL_ARMASM) && \
    !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
/* Initialize the AES GCM cipher with an IV. Aarch64 HW Crypto implementations.
 *
 * @param [in, out] aes   AES object.
 * @param [in]      iv    IV/nonce buffer.
 * @param [in]      ivSz  Length of IV/nonce data.
 */
static WARN_UNUSED_RESULT int AesGcmInit_AARCH64(Aes* aes, const byte* iv,
    word32 ivSz)
{
    /* Reset state fields. */
    aes->over = 0;
    aes->aSz = 0;
    aes->cSz = 0;
    /* Set tag to all zeros as initial value. */
    XMEMSET(AES_TAG(aes), 0, WC_AES_BLOCK_SIZE);
    /* Reset counts of AAD and cipher text. */
    aes->aOver = 0;
    aes->cOver = 0;

#ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
    if (aes->use_sha3_hw_crypto) {
        AES_GCM_init_AARCH64_EOR3((byte*)aes->key, (int)aes->rounds, iv, ivSz,
            aes->gcm.H, AES_COUNTER(aes), AES_INITCTR(aes));
    }
    else
#endif
    {
        AES_GCM_init_AARCH64((byte*)aes->key, (int)aes->rounds, iv, ivSz,
            aes->gcm.H, AES_COUNTER(aes), AES_INITCTR(aes));
    }

    return 0;
}

/* Update the AES GCM for encryption with authentication data.
 *
 * Implementation uses AARCH64 optimized assembly code.
 *
 * @param [in, out] aes   AES object.
 * @param [in]      a     Buffer holding authentication data.
 * @param [in]      aSz   Length of authentication data in bytes.
 * @param [in]      endA  Whether no more authentication data is expected.
 */
static WARN_UNUSED_RESULT int AesGcmAadUpdate_AARCH64(
    Aes* aes, const byte* a, word32 aSz, int endA)
{
    word32 blocks;
    int partial;

    if (aSz != 0 && a != NULL) {
        /* Total count of AAD updated. */
        aes->aSz += aSz;
        /* Check if we have unprocessed data. */
        if (aes->aOver > 0) {
            /* Calculate amount we can use - fill up the block. */
            byte sz = (byte)(WC_AES_BLOCK_SIZE - aes->aOver);
            if (sz > aSz) {
                sz = (byte)aSz;
            }
            /* Copy extra into last GHASH block array and update count. */
            XMEMCPY(AES_LASTGBLOCK(aes) + aes->aOver, a, sz);
            aes->aOver = (byte)(aes->aOver + sz);
            if (aes->aOver == WC_AES_BLOCK_SIZE) {
                /* We have filled up the block and can process. */
            #ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
                if (aes->use_sha3_hw_crypto) {
                    AES_GCM_ghash_block_AARCH64_EOR3(AES_LASTGBLOCK(aes),
                        AES_TAG(aes), aes->gcm.H);
                }
                else
            #endif
                {
                    AES_GCM_ghash_block_AARCH64(AES_LASTGBLOCK(aes),
                        AES_TAG(aes), aes->gcm.H);
                }
                /* Reset count. */
                aes->aOver = 0;
            }
            /* Used up some data. */
            aSz -= sz;
            a += sz;
        }

        /* Calculate number of blocks of AAD and the leftover. */
        blocks = aSz / WC_AES_BLOCK_SIZE;
        partial = aSz % WC_AES_BLOCK_SIZE;
        if (blocks > 0) {
            /* GHASH full blocks now. */
        #ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
            if (aes->use_sha3_hw_crypto) {
                AES_GCM_aad_update_AARCH64_EOR3(a, blocks * WC_AES_BLOCK_SIZE,
                    AES_TAG(aes), aes->gcm.H);
            }
            else
        #endif
            {
                AES_GCM_aad_update_AARCH64(a, blocks * WC_AES_BLOCK_SIZE,
                    AES_TAG(aes), aes->gcm.H);
            }
            /* Skip over to end of AAD blocks. */
            a += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            /* Cache the partial block. */
            XMEMCPY(AES_LASTGBLOCK(aes), a, (size_t)partial);
            aes->aOver = (byte)partial;
        }
    }
    if (endA && (aes->aOver > 0)) {
        /* No more AAD coming and we have a partial block. */
        /* Fill the rest of the block with zeros. */
        XMEMSET(AES_LASTGBLOCK(aes) + aes->aOver, 0,
                (size_t)WC_AES_BLOCK_SIZE - aes->aOver);
        /* GHASH last AAD block. */
    #ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
        if (aes->use_sha3_hw_crypto) {
            AES_GCM_ghash_block_AARCH64_EOR3(AES_LASTGBLOCK(aes),
                AES_TAG(aes), aes->gcm.H);
        }
        else
    #endif
        {
            AES_GCM_ghash_block_AARCH64(AES_LASTGBLOCK(aes),
                AES_TAG(aes), aes->gcm.H);
        }
        /* Clear partial count for next time through. */
        aes->aOver = 0;
    }

    return 0;
}

/* Update the AES GCM for encryption with data and/or authentication data.
 *
 * Implementation uses AARCH64 optimized assembly code.
 *
 * @param [in, out] aes  AES object.
 * @param [out]     c    Buffer to hold cipher text.
 * @param [in]      p    Buffer holding plaintext.
 * @param [in]      cSz  Length of cipher text/plaintext in bytes.
 * @param [in]      a    Buffer holding authentication data.
 * @param [in]      aSz  Length of authentication data in bytes.
 */
static WARN_UNUSED_RESULT int AesGcmEncryptUpdate_AARCH64(
    Aes* aes, byte* c, const byte* p, word32 cSz, const byte* a, word32 aSz)
{
    word32 blocks;
    int partial;
    int ret;

    /* Hash in A, the Authentication Data */
    ret = AesGcmAadUpdate_AARCH64(aes, a, aSz, (cSz > 0) && (c != NULL));
    if (ret != 0)
        return ret;

    /* Encrypt plaintext and Hash in C, the Cipher text */
    if (cSz != 0 && c != NULL) {
        /* Update count of cipher text we have hashed. */
        aes->cSz += cSz;
        if (aes->cOver > 0) {
            /* Calculate amount we can use - fill up the block. */
            byte sz = (byte)(WC_AES_BLOCK_SIZE - aes->cOver);
            if (sz > cSz) {
                sz = (byte)cSz;
            }
            /* Encrypt some of the plaintext. */
            xorbuf(AES_LASTGBLOCK(aes) + aes->cOver, p, sz);
            XMEMCPY(c, AES_LASTGBLOCK(aes) + aes->cOver, sz);
            /* Update count of unused encrypted counter. */
            aes->cOver = (byte)(aes->cOver + sz);
            if (aes->cOver == WC_AES_BLOCK_SIZE) {
                /* We have filled up the block and can process. */
            #ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
                if (aes->use_sha3_hw_crypto) {
                    AES_GCM_ghash_block_AARCH64_EOR3(AES_LASTGBLOCK(aes),
                        AES_TAG(aes), aes->gcm.H);
                }
                else
            #endif
                {
                    AES_GCM_ghash_block_AARCH64(AES_LASTGBLOCK(aes),
                        AES_TAG(aes), aes->gcm.H);
                }
                /* Reset count. */
                aes->cOver = 0;
            }
            /* Used up some data. */
            cSz -= sz;
            p += sz;
            c += sz;
        }

        /* Calculate number of blocks of plaintext and the leftover. */
        blocks = cSz / WC_AES_BLOCK_SIZE;
        partial = cSz % WC_AES_BLOCK_SIZE;
        if (blocks > 0) {
            /* Encrypt and GHASH full blocks now. */
        #ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
            if (aes->use_sha3_hw_crypto) {
                AES_GCM_encrypt_update_AARCH64_EOR3((byte*)aes->key,
                    (int)aes->rounds, c, p, blocks * WC_AES_BLOCK_SIZE,
                    AES_TAG(aes), aes->gcm.H, AES_COUNTER(aes));
            }
            else
        #endif
            {
                AES_GCM_encrypt_update_AARCH64((byte*)aes->key,
                    (int)aes->rounds, c, p, blocks * WC_AES_BLOCK_SIZE,
                    AES_TAG(aes), aes->gcm.H, AES_COUNTER(aes));
            }
            /* Skip over to end of blocks. */
            p += blocks * WC_AES_BLOCK_SIZE;
            c += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            /* Encrypt the counter - XOR in zeros as proxy for plaintext. */
            XMEMSET(AES_LASTGBLOCK(aes), 0, WC_AES_BLOCK_SIZE);
        #ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
            if (aes->use_sha3_hw_crypto) {
                AES_GCM_encrypt_block_AARCH64_EOR3((byte*)aes->key,
                    (int)aes->rounds, AES_LASTGBLOCK(aes), AES_LASTGBLOCK(aes),
                    AES_COUNTER(aes));
            }
            else
        #endif
            {
                AES_GCM_encrypt_block_AARCH64((byte*)aes->key, (int)aes->rounds,
                    AES_LASTGBLOCK(aes), AES_LASTGBLOCK(aes), AES_COUNTER(aes));
            }
            /* XOR the remaining plaintext to calculate cipher text.
             * Keep cipher text for GHASH of last partial block.
             */
            xorbuf(AES_LASTGBLOCK(aes), p, (word32)partial);
            XMEMCPY(c, AES_LASTGBLOCK(aes), (size_t)partial);
            /* Update count of the block used. */
            aes->cOver = (byte)partial;
        }
    }
    return 0;
}

/* Finalize the AES GCM for encryption and calculate the authentication tag.
 *
 * Calls ARCH64 optimized assembly code.
 *
 * @param [in, out] aes        AES object.
 * @param [in]      authTag    Buffer to hold authentication tag.
 * @param [in]      authTagSz  Length of authentication tag in bytes.
 * @return  0 on success.
 */
static WARN_UNUSED_RESULT int AesGcmEncryptFinal_AARCH64(Aes* aes,
    byte* authTag, word32 authTagSz)
{
    /* AAD block incomplete when > 0 */
    byte over = aes->aOver;

    ASSERT_SAVED_VECTOR_REGISTERS();

    if (aes->cOver > 0) {
        /* Cipher text block incomplete. */
        over = aes->cOver;
    }
    if (over > 0) {
        /* Fill the rest of the block with zeros. */
        XMEMSET(AES_LASTGBLOCK(aes) + over, 0,
            (size_t)WC_AES_BLOCK_SIZE - over);
        /* GHASH last cipher block. */
    #ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
        if (aes->use_sha3_hw_crypto) {
            AES_GCM_ghash_block_AARCH64_EOR3(AES_LASTGBLOCK(aes), AES_TAG(aes),
                aes->gcm.H);
        }
        else
    #endif
        {
            AES_GCM_ghash_block_AARCH64(AES_LASTGBLOCK(aes), AES_TAG(aes),
                aes->gcm.H);
        }
    }
    /* Calculate the authentication tag. */
#ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
    if (aes->use_sha3_hw_crypto) {
        AES_GCM_encrypt_final_AARCH64_EOR3(AES_TAG(aes), authTag, authTagSz,
            aes->cSz, aes->aSz, aes->gcm.H, AES_INITCTR(aes));
    }
    else
#endif
    {
        AES_GCM_encrypt_final_AARCH64(AES_TAG(aes), authTag, authTagSz,
            aes->cSz, aes->aSz, aes->gcm.H, AES_INITCTR(aes));
    }

    return 0;
}

#if defined(HAVE_AES_DECRYPT) || defined(HAVE_AESGCM_DECRYPT)
/* Update the AES GCM for decryption with data and/or authentication data.
 *
 * @param [in, out] aes  AES object.
 * @param [out]     p    Buffer to hold plaintext.
 * @param [in]      c    Buffer holding cipher text.
 * @param [in]      cSz  Length of cipher text/plaintext in bytes.
 * @param [in]      a    Buffer holding authentication data.
 * @param [in]      aSz  Length of authentication data in bytes.
 */
static WARN_UNUSED_RESULT int AesGcmDecryptUpdate_AARCH64(Aes* aes, byte* p,
    const byte* c, word32 cSz, const byte* a, word32 aSz)
{
    word32 blocks;
    int partial;
    int ret;

    /* Hash in A, the Authentication Data */
    ret = AesGcmAadUpdate_AARCH64(aes, a, aSz, cSz > 0);
    if (ret != 0)
        return ret;

    /* Hash in C, the Cipher text, and decrypt. */
    if (cSz != 0 && p != NULL) {
        /* Update count of cipher text we have hashed. */
        aes->cSz += cSz;
        if (aes->cOver > 0) {
            /* Calculate amount we can use - fill up the block. */
            byte sz = (byte)(WC_AES_BLOCK_SIZE - aes->cOver);
            if (sz > cSz) {
                sz = (byte)cSz;
            }
            /* Keep a copy of the cipher text for GHASH. */
            XMEMCPY(AES_LASTBLOCK(aes) + aes->cOver, c, sz);
            /* Decrypt some of the cipher text. */
            xorbuf(AES_LASTGBLOCK(aes) + aes->cOver, c, sz);
            XMEMCPY(p, AES_LASTGBLOCK(aes) + aes->cOver, sz);
            /* Update count of unused encrypted counter. */
            aes->cOver = (byte)(aes->cOver + sz);
            if (aes->cOver == WC_AES_BLOCK_SIZE) {
                /* We have filled up the block and can process. */
            #ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
                if (aes->use_sha3_hw_crypto) {
                    AES_GCM_ghash_block_AARCH64_EOR3(AES_LASTBLOCK(aes),
                        AES_TAG(aes), aes->gcm.H);
                }
                else
            #endif
                {
                    AES_GCM_ghash_block_AARCH64(AES_LASTBLOCK(aes),
                        AES_TAG(aes), aes->gcm.H);
                }
                /* Reset count. */
                aes->cOver = 0;
            }
            /* Used up some data. */
            cSz -= sz;
            c += sz;
            p += sz;
        }

        /* Calculate number of blocks of plaintext and the leftover. */
        blocks = cSz / WC_AES_BLOCK_SIZE;
        partial = cSz % WC_AES_BLOCK_SIZE;
        if (blocks > 0) {
            /* Decrypt and GHASH full blocks now. */
        #ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
            if (aes->use_sha3_hw_crypto) {
                AES_GCM_decrypt_update_AARCH64_EOR3((byte*)aes->key,
                    (int)aes->rounds, p, c, blocks * WC_AES_BLOCK_SIZE,
                    AES_TAG(aes), aes->gcm.H, AES_COUNTER(aes));
            }
            else
        #endif
            {
                AES_GCM_decrypt_update_AARCH64((byte*)aes->key,
                    (int)aes->rounds, p, c, blocks * WC_AES_BLOCK_SIZE,
                    AES_TAG(aes), aes->gcm.H, AES_COUNTER(aes));
            }
            /* Skip over to end of blocks. */
            c += blocks * WC_AES_BLOCK_SIZE;
            p += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            /* Encrypt the counter - XOR in zeros as proxy for cipher text. */
            XMEMSET(AES_LASTGBLOCK(aes), 0, WC_AES_BLOCK_SIZE);
        #ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
            if (aes->use_sha3_hw_crypto) {
                AES_GCM_encrypt_block_AARCH64_EOR3((byte*)aes->key,
                    (int)aes->rounds, AES_LASTGBLOCK(aes), AES_LASTGBLOCK(aes),
                    AES_COUNTER(aes));
            }
            else
        #endif
            {
                AES_GCM_encrypt_block_AARCH64((byte*)aes->key, (int)aes->rounds,
                    AES_LASTGBLOCK(aes), AES_LASTGBLOCK(aes), AES_COUNTER(aes));
            }
            /* Keep cipher text for GHASH of last partial block. */
            XMEMCPY(AES_LASTBLOCK(aes), c, (size_t)partial);
            /* XOR the remaining cipher text to calculate plaintext. */
            xorbuf(AES_LASTGBLOCK(aes), c, (word32)partial);
            XMEMCPY(p, AES_LASTGBLOCK(aes), (size_t)partial);
            /* Update count of the block used. */
            aes->cOver = (byte)partial;
        }
    }

    return 0;
}

/* Finalize the AES GCM for decryption and check the authentication tag.
 *
 * Runs on the AArch64 crypto-extension assembly.
 *
 * @param [in, out] aes        AES object.
 * @param [in]      authTag    Buffer holding authentication tag.
 * @param [in]      authTagSz  Length of authentication tag in bytes.
 * @return  0 on success.
 * @return  AES_GCM_AUTH_E when authentication tag doesn't match calculated
 *          value.
 */
static WARN_UNUSED_RESULT int AesGcmDecryptFinal_AARCH64(
    Aes* aes, const byte* authTag, word32 authTagSz)
{
    int ret = 0;
    int res;
    /* AAD block incomplete when > 0 */
    byte over = aes->aOver;
    byte *lastBlock = AES_LASTGBLOCK(aes);

    ASSERT_SAVED_VECTOR_REGISTERS();

    if (aes->cOver > 0) {
        /* Cipher text block incomplete. */
        over = aes->cOver;
        lastBlock = AES_LASTBLOCK(aes);
    }
    if (over > 0) {
        /* Zeroize the unused part of the block. */
        XMEMSET(lastBlock + over, 0, (size_t)WC_AES_BLOCK_SIZE - over);
        /* Hash the last block of cipher text. */
    #ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
        if (aes->use_sha3_hw_crypto) {
            AES_GCM_ghash_block_AARCH64_EOR3(lastBlock, AES_TAG(aes),
                aes->gcm.H);
        }
        else
    #endif
        {
            AES_GCM_ghash_block_AARCH64(lastBlock, AES_TAG(aes), aes->gcm.H);
        }
    }
    /* Calculate and compare the authentication tag. */
#ifdef WOLFSSL_ARMASM_CRYPTO_SHA3
    if (aes->use_sha3_hw_crypto) {
        AES_GCM_decrypt_final_AARCH64_EOR3(AES_TAG(aes), authTag, authTagSz,
            aes->cSz, aes->aSz, aes->gcm.H, AES_INITCTR(aes), &res);
    }
    else
#endif
    {
        AES_GCM_decrypt_final_AARCH64(AES_TAG(aes), authTag, authTagSz,
            aes->cSz, aes->aSz, aes->gcm.H, AES_INITCTR(aes), &res);
    }

    /* Return error code when calculated doesn't match input. */
    if (res == 0) {
        ret = AES_GCM_AUTH_E;
    }
    return ret;
}
#endif
#endif

/* AES_GCM_H_PTR is defined earlier (before wc_AesGcmEncrypt). */
#if defined(WOLFSSL_RISCV_ASM) && defined(WOLFSSL_AESGCM_STREAM)

static WARN_UNUSED_RESULT int AesGcmInit_RISCV64(Aes* aes, const byte* iv,
    word32 ivSz)
{
    /* Reset state fields. */
    aes->over = 0;
    aes->aSz = 0;
    aes->cSz = 0;
    /* Set tag to all zeros as initial value. */
    XMEMSET(AES_TAG(aes), 0, WC_AES_BLOCK_SIZE);
    /* Reset counts of AAD and cipher text. */
    aes->aOver = 0;
    aes->cOver = 0;

    {
        AES_GCM_init_RISCV64((byte*)aes->key, (int)aes->rounds, iv, ivSz,
            AES_GCM_H_PTR(aes), AES_COUNTER(aes), AES_INITCTR(aes));
    }

    return 0;
}

/* Update the AES GCM for encryption with authentication data.
 *
 * Implementation uses RISC-V optimized assembly code.
 *
 * @param [in, out] aes   AES object.
 * @param [in]      a     Buffer holding authentication data.
 * @param [in]      aSz   Length of authentication data in bytes.
 * @param [in]      endA  Whether no more authentication data is expected.
 */
static WARN_UNUSED_RESULT int AesGcmAadUpdate_RISCV64(
    Aes* aes, const byte* a, word32 aSz, int endA)
{
    word32 blocks;
    int partial;

    if (aSz != 0 && a != NULL) {
        /* Total count of AAD updated. */
        aes->aSz += aSz;
        /* Check if we have unprocessed data. */
        if (aes->aOver > 0) {
            /* Calculate amount we can use - fill up the block. */
            byte sz = (byte)(WC_AES_BLOCK_SIZE - aes->aOver);
            if (sz > aSz) {
                sz = (byte)aSz;
            }
            /* Copy extra into last GHASH block array and update count. */
            XMEMCPY(AES_LASTGBLOCK(aes) + aes->aOver, a, sz);
            aes->aOver = (byte)(aes->aOver + sz);
            if (aes->aOver == WC_AES_BLOCK_SIZE) {
                /* We have filled up the block and can process. */
                {
                    AES_GCM_ghash_block_RISCV64(AES_LASTGBLOCK(aes),
                        AES_TAG(aes), AES_GCM_H_PTR(aes));
                }
                /* Reset count. */
                aes->aOver = 0;
            }
            /* Used up some data. */
            aSz -= sz;
            a += sz;
        }

        /* Calculate number of blocks of AAD and the leftover. */
        blocks = aSz / WC_AES_BLOCK_SIZE;
        partial = aSz % WC_AES_BLOCK_SIZE;
        if (blocks > 0) {
            /* GHASH full blocks now. */
            {
                AES_GCM_aad_update_RISCV64(a, blocks * WC_AES_BLOCK_SIZE,
                    AES_TAG(aes), AES_GCM_H_PTR(aes));
            }
            /* Skip over to end of AAD blocks. */
            a += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            /* Cache the partial block. */
            XMEMCPY(AES_LASTGBLOCK(aes), a, (size_t)partial);
            aes->aOver = (byte)partial;
        }
    }
    if (endA && (aes->aOver > 0)) {
        /* No more AAD coming and we have a partial block. */
        /* Fill the rest of the block with zeros. */
        XMEMSET(AES_LASTGBLOCK(aes) + aes->aOver, 0,
                (size_t)WC_AES_BLOCK_SIZE - aes->aOver);
        /* GHASH last AAD block. */
        {
            AES_GCM_ghash_block_RISCV64(AES_LASTGBLOCK(aes),
                AES_TAG(aes), AES_GCM_H_PTR(aes));
        }
        /* Clear partial count for next time through. */
        aes->aOver = 0;
    }

    return 0;
}

/* Update the AES GCM for encryption with data and/or authentication data.
 *
 * Implementation uses RISC-V optimized assembly code.
 *
 * @param [in, out] aes  AES object.
 * @param [out]     c    Buffer to hold cipher text.
 * @param [in]      p    Buffer holding plaintext.
 * @param [in]      cSz  Length of cipher text/plaintext in bytes.
 * @param [in]      a    Buffer holding authentication data.
 * @param [in]      aSz  Length of authentication data in bytes.
 */
static WARN_UNUSED_RESULT int AesGcmEncryptUpdate_RISCV64(
    Aes* aes, byte* c, const byte* p, word32 cSz, const byte* a, word32 aSz)
{
    word32 blocks;
    int partial;
    int ret;

    /* Hash in A, the Authentication Data */
    ret = AesGcmAadUpdate_RISCV64(aes, a, aSz, (cSz > 0) && (c != NULL));
    if (ret != 0)
        return ret;

    /* Encrypt plaintext and Hash in C, the Cipher text */
    if (cSz != 0 && c != NULL) {
        /* Update count of cipher text we have hashed. */
        aes->cSz += cSz;
        if (aes->cOver > 0) {
            /* Calculate amount we can use - fill up the block. */
            byte sz = (byte)(WC_AES_BLOCK_SIZE - aes->cOver);
            if (sz > cSz) {
                sz = (byte)cSz;
            }
            /* Encrypt some of the plaintext. */
            xorbuf(AES_LASTGBLOCK(aes) + aes->cOver, p, sz);
            XMEMCPY(c, AES_LASTGBLOCK(aes) + aes->cOver, sz);
            /* Update count of unused encrypted counter. */
            aes->cOver = (byte)(aes->cOver + sz);
            if (aes->cOver == WC_AES_BLOCK_SIZE) {
                /* We have filled up the block and can process. */
                {
                    AES_GCM_ghash_block_RISCV64(AES_LASTGBLOCK(aes),
                        AES_TAG(aes), AES_GCM_H_PTR(aes));
                }
                /* Reset count. */
                aes->cOver = 0;
            }
            /* Used up some data. */
            cSz -= sz;
            p += sz;
            c += sz;
        }

        /* Calculate number of blocks of plaintext and the leftover. */
        blocks = cSz / WC_AES_BLOCK_SIZE;
        partial = cSz % WC_AES_BLOCK_SIZE;
        if (blocks > 0) {
            /* Encrypt and GHASH full blocks now. */
            {
                AES_GCM_encrypt_update_RISCV64((byte*)aes->key,
                    (int)aes->rounds, c, p, blocks * WC_AES_BLOCK_SIZE,
                    AES_TAG(aes), AES_GCM_H_PTR(aes), AES_COUNTER(aes));
            }
            /* Skip over to end of blocks. */
            p += blocks * WC_AES_BLOCK_SIZE;
            c += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            /* Encrypt the counter - XOR in zeros as proxy for plaintext. */
            XMEMSET(AES_LASTGBLOCK(aes), 0, WC_AES_BLOCK_SIZE);
            {
                AES_GCM_encrypt_block_RISCV64((byte*)aes->key, (int)aes->rounds,
                    AES_LASTGBLOCK(aes), AES_LASTGBLOCK(aes), AES_COUNTER(aes));
            }
            /* XOR the remaining plaintext to calculate cipher text.
             * Keep cipher text for GHASH of last partial block.
             */
            xorbuf(AES_LASTGBLOCK(aes), p, (word32)partial);
            XMEMCPY(c, AES_LASTGBLOCK(aes), (size_t)partial);
            /* Update count of the block used. */
            aes->cOver = (byte)partial;
        }
    }
    return 0;
}

/* Finalize the AES GCM for encryption and calculate the authentication tag.
 *
 * Calls ARCH64 optimized assembly code.
 *
 * @param [in, out] aes        AES object.
 * @param [in]      authTag    Buffer to hold authentication tag.
 * @param [in]      authTagSz  Length of authentication tag in bytes.
 * @return  0 on success.
 */
static WARN_UNUSED_RESULT int AesGcmEncryptFinal_RISCV64(Aes* aes,
    byte* authTag, word32 authTagSz)
{
    /* AAD block incomplete when > 0 */
    byte over = aes->aOver;


    if (aes->cOver > 0) {
        /* Cipher text block incomplete. */
        over = aes->cOver;
    }
    if (over > 0) {
        /* Fill the rest of the block with zeros. */
        XMEMSET(AES_LASTGBLOCK(aes) + over, 0,
            (size_t)WC_AES_BLOCK_SIZE - over);
        /* GHASH last cipher block. */
        {
            AES_GCM_ghash_block_RISCV64(AES_LASTGBLOCK(aes), AES_TAG(aes),
                AES_GCM_H_PTR(aes));
        }
    }
    /* Calculate the authentication tag. */
    {
        AES_GCM_encrypt_final_RISCV64(AES_TAG(aes), authTag, authTagSz,
            aes->cSz, aes->aSz, AES_GCM_H_PTR(aes), AES_INITCTR(aes));
    }

    return 0;
}

#if defined(HAVE_AES_DECRYPT) || defined(HAVE_AESGCM_DECRYPT)
/* Update the AES GCM for decryption with data and/or authentication data.
 *
 * @param [in, out] aes  AES object.
 * @param [out]     p    Buffer to hold plaintext.
 * @param [in]      c    Buffer holding cipher text.
 * @param [in]      cSz  Length of cipher text/plaintext in bytes.
 * @param [in]      a    Buffer holding authentication data.
 * @param [in]      aSz  Length of authentication data in bytes.
 */
static WARN_UNUSED_RESULT int AesGcmDecryptUpdate_RISCV64(Aes* aes, byte* p,
    const byte* c, word32 cSz, const byte* a, word32 aSz)
{
    word32 blocks;
    int partial;
    int ret;

    /* Hash in A, the Authentication Data */
    ret = AesGcmAadUpdate_RISCV64(aes, a, aSz, cSz > 0);
    if (ret != 0)
        return ret;

    /* Hash in C, the Cipher text, and decrypt. */
    if (cSz != 0 && p != NULL) {
        /* Update count of cipher text we have hashed. */
        aes->cSz += cSz;
        if (aes->cOver > 0) {
            /* Calculate amount we can use - fill up the block. */
            byte sz = (byte)(WC_AES_BLOCK_SIZE - aes->cOver);
            if (sz > cSz) {
                sz = (byte)cSz;
            }
            /* Keep a copy of the cipher text for GHASH. */
            XMEMCPY(AES_LASTBLOCK(aes) + aes->cOver, c, sz);
            /* Decrypt some of the cipher text. */
            xorbuf(AES_LASTGBLOCK(aes) + aes->cOver, c, sz);
            XMEMCPY(p, AES_LASTGBLOCK(aes) + aes->cOver, sz);
            /* Update count of unused encrypted counter. */
            aes->cOver = (byte)(aes->cOver + sz);
            if (aes->cOver == WC_AES_BLOCK_SIZE) {
                /* We have filled up the block and can process. */
                {
                    AES_GCM_ghash_block_RISCV64(AES_LASTBLOCK(aes),
                        AES_TAG(aes), AES_GCM_H_PTR(aes));
                }
                /* Reset count. */
                aes->cOver = 0;
            }
            /* Used up some data. */
            cSz -= sz;
            c += sz;
            p += sz;
        }

        /* Calculate number of blocks of plaintext and the leftover. */
        blocks = cSz / WC_AES_BLOCK_SIZE;
        partial = cSz % WC_AES_BLOCK_SIZE;
        if (blocks > 0) {
            /* Decrypt and GHASH full blocks now. */
            {
                AES_GCM_decrypt_update_RISCV64((byte*)aes->key,
                    (int)aes->rounds, p, c, blocks * WC_AES_BLOCK_SIZE,
                    AES_TAG(aes), AES_GCM_H_PTR(aes), AES_COUNTER(aes));
            }
            /* Skip over to end of blocks. */
            c += blocks * WC_AES_BLOCK_SIZE;
            p += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial != 0) {
            /* Encrypt the counter - XOR in zeros as proxy for cipher text. */
            XMEMSET(AES_LASTGBLOCK(aes), 0, WC_AES_BLOCK_SIZE);
            {
                AES_GCM_encrypt_block_RISCV64((byte*)aes->key, (int)aes->rounds,
                    AES_LASTGBLOCK(aes), AES_LASTGBLOCK(aes), AES_COUNTER(aes));
            }
            /* Keep cipher text for GHASH of last partial block. */
            XMEMCPY(AES_LASTBLOCK(aes), c, (size_t)partial);
            /* XOR the remaining cipher text to calculate plaintext. */
            xorbuf(AES_LASTGBLOCK(aes), c, (word32)partial);
            XMEMCPY(p, AES_LASTGBLOCK(aes), (size_t)partial);
            /* Update count of the block used. */
            aes->cOver = (byte)partial;
        }
    }

    return 0;
}

/* Finalize the AES GCM for decryption and check the authentication tag.
 *
 * Implementation uses RISC-V optimized assembly code.
 *
 * @param [in, out] aes        AES object.
 * @param [in]      authTag    Buffer holding authentication tag.
 * @param [in]      authTagSz  Length of authentication tag in bytes.
 * @return  0 on success.
 * @return  AES_GCM_AUTH_E when authentication tag doesn't match calculated
 *          value.
 */
static WARN_UNUSED_RESULT int AesGcmDecryptFinal_RISCV64(
    Aes* aes, const byte* authTag, word32 authTagSz)
{
    int ret = 0;
    int res;
    /* AAD block incomplete when > 0 */
    byte over = aes->aOver;
    byte *lastBlock = AES_LASTGBLOCK(aes);


    if (aes->cOver > 0) {
        /* Cipher text block incomplete. */
        over = aes->cOver;
        lastBlock = AES_LASTBLOCK(aes);
    }
    if (over > 0) {
        /* Zeroize the unused part of the block. */
        XMEMSET(lastBlock + over, 0, (size_t)WC_AES_BLOCK_SIZE - over);
        /* Hash the last block of cipher text. */
        {
            AES_GCM_ghash_block_RISCV64(lastBlock, AES_TAG(aes), AES_GCM_H_PTR(aes));
        }
    }
    /* Calculate and compare the authentication tag. */
    {
        AES_GCM_decrypt_final_RISCV64(AES_TAG(aes), authTag, authTagSz,
            aes->cSz, aes->aSz, AES_GCM_H_PTR(aes), AES_INITCTR(aes), &res);
    }

    /* Return error code when calculated doesn't match input. */
    if (res == 0) {
        ret = AES_GCM_AUTH_E;
    }
    return ret;
}
#endif
#endif /* WOLFSSL_RISCV_ASM && WOLFSSL_AESGCM_STREAM */

/* Initialize an AES GCM cipher for encryption or decryption.
 *
 * Must call wc_AesInit() before calling this function.
 * Call wc_AesGcmSetIV() before calling this function to generate part of IV.
 * Call wc_AesGcmSetExtIV() before calling this function to cache IV.
 *
 * @param [in, out] aes   AES object.
 * @param [in]      key   Buffer holding key.
 * @param [in]      len   Length of key in bytes.
 * @param [in]      iv    Buffer holding IV/nonce.
 * @param [in]      ivSz  Length of IV/nonce in bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when aes is NULL, or a length is non-zero but buffer
 *          is NULL, or the IV is NULL and no previous IV has been set.
 * @return  MISSING_KEY when an IV longer than a block is given and no software
 *          GCM key is set, such as a key a crypto callback device owns.
 * @return  MEMORY_E when dynamic memory allocation fails. (WOLFSSL_SMALL_STACK)
 */
int wc_AesGcmInit(Aes* aes, const byte* key, word32 len, const byte* iv,
    word32 ivSz)
{
    int ret = 0;

    /* Check validity of parameters. */
    if ((aes == NULL) || ((len > 0) && (key == NULL)) ||
            ((ivSz == 0) && (iv != NULL)) ||
            ((ivSz > 0) && (iv == NULL))) {
        ret = BAD_FUNC_ARG;
    }

#if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_AESNI)
    if ((ret == 0) && (aes->streamData == NULL)) {
        /* Allocate buffers for streaming. */
        aes->streamData_sz = 5 * WC_AES_BLOCK_SIZE;
        aes->streamData = (byte*)XMALLOC(aes->streamData_sz, aes->heap,
                                                              DYNAMIC_TYPE_AES);
        if (aes->streamData == NULL) {
            ret = MEMORY_E;
        }
    }
#endif

    /* Set the key if passed in. */
    if ((ret == 0) && (key != NULL)) {
        ret = wc_AesGcmSetKey(aes, key, len);
    }
    /* A long IV is hashed with H, so it cannot be cached for a later key. */
    if ((ret == 0) && (iv != NULL) && (ivSz > WC_AES_BLOCK_SIZE) &&
            (!aes->gcmKeySet)) {
        ret = MISSING_KEY;
    }

#if defined(WOLFSSL_ARM32_AES_DISPATCH) && defined(WOLFSSL_AESGCM_STREAM)
    /* Streaming AES-GCM drives the counter through the base AES_ECB_encrypt,
     * which needs the base key schedule, and there is no AES_GCM_init AArch32
     * assembly - so an object entering the streaming API has to move to the
     * base implementation.  Doing it here rather than in wc_AesGcmSetKey()
     * leaves one-shot AES-GCM on the crypto extension in builds that merely
     * compile the streaming API in.
     *
     * Only the key schedule needs rebuilding: wc_AesGcmSetKey() stores gcm.H
     * un-reflected whichever path computed it, and the tables derived from it
     * with it, so the hashing state carries over as-is.  Round key 0 of either
     * schedule is the cipher key itself, so the base schedule is rebuilt in
     * place without keeping a copy of the key. */
    if ((ret == 0) && aes->use_aes_hw_crypto) {
        byte rawKey[AES_MAX_KEY_SIZE / 8];

        XMEMCPY(rawKey, aes->key, aes->keylen);
        aes->use_aes_hw_crypto = 0;
        aes->use_pmull_hw_crypto = 0;
        AES_set_encrypt_key(rawKey, (word32)aes->keylen * 8, (byte*)aes->key);
        ForceZero(rawKey, sizeof(rawKey));
    }
#endif

    if (ret == 0) {
        if (iv != NULL) {
            if (ivSz <= WC_AES_BLOCK_SIZE) {
                /* Set the IV passed in if it is smaller than a block. */
                XMEMMOVE((byte*)aes->reg, iv, ivSz);
                aes->nonceSz = ivSz;
            }
            else {
                /* FIPS short-nonce detection depends on aes->nonceSz == 0
                 * signifying that supplied ivSz > WC_AES_BLOCK_SIZE.
                 */
                aes->nonceSz = 0;
            }
        }
        else {
            /* No IV passed in, check for cached IV. */
            if (aes->nonceSz != 0) {
                /* Use the cached copy. */
                iv = (byte*)aes->reg;
                ivSz = aes->nonceSz;
            }
        }

        if ((iv != NULL) && (!aes->gcmKeySet)) {
            /* The IV stays cached until a GCM key is set. */
            aes->nonceSet = 0;
        }
        else if (iv != NULL) {
            /* Initialize with the IV. */

        #ifdef WC_AESNI_GCM
            if (aes->use_aesni) {
                ret = SAVE_VECTOR_REGISTERS2();
                if (ret == 0) {
                    ret = AesGcmInit_asm(aes, iv, ivSz);
                    RESTORE_VECTOR_REGISTERS();
                }
                else {
#ifdef WC_C_DYNAMIC_FALLBACK
                    aes->use_aesni = 0;
                    ret = AesGcmInit_C(aes, iv, ivSz);
#else
                    return ret;
#endif
                }
            }
            else
        #elif defined(__aarch64__) && defined(WOLFSSL_ARMASM) && \
              !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
            if (aes->use_aes_hw_crypto && aes->use_pmull_hw_crypto) {
                SAVE_VECTOR_REGISTERS(return _svr_ret;);
                ret = AesGcmInit_AARCH64(aes, iv, ivSz);
                RESTORE_VECTOR_REGISTERS();
            }
            else
        #elif defined(WOLFSSL_RISCV_ASM)
            ret = AesGcmInit_RISCV64(aes, iv, ivSz);
            if (0)
        #endif /* WC_AESNI_GCM */
            {
                WC_AES_GCM_C_SVR_BEGIN();
                ret = AesGcmInit_C(aes, iv, ivSz);
                WC_AES_GCM_C_SVR_END();
            }

            if (ret == 0)
                aes->nonceSet = 1;
        }
    }

    return ret;
}

/* Initialize an AES GCM cipher for encryption.
 *
 * Must call wc_AesInit() before calling this function.
 *
 * @param [in, out] aes   AES object.
 * @param [in]      key   Buffer holding key.
 * @param [in]      len   Length of key in bytes.
 * @param [in]      iv    Buffer holding IV/nonce.
 * @param [in]      ivSz  Length of IV/nonce in bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when aes is NULL, or a length is non-zero but buffer
 *          is NULL, or the IV is NULL and no previous IV has been set.
 * @return  MISSING_KEY when an IV longer than a block is given and no software
 *          GCM key is set, such as a key a crypto callback device owns.
 */
int wc_AesGcmEncryptInit(Aes* aes, const byte* key, word32 len, const byte* iv,
    word32 ivSz)
{
#if defined(HAVE_FIPS) && defined(WC_FIPS_AESGCM_NO_SHORT_NONCES)
    /* Note iv is an optional arg to wc_AesGcmEncryptInit(), so we tolerate zero ivSz
     * here.
     */
    if ((ivSz > 0) && (ivSz < GCM_NONCE_MID_SZ))
        return FIPS_BAD_VALUE_E;
#endif

    return wc_AesGcmInit(aes, key, len, iv, ivSz);
}

/* Initialize an AES GCM cipher for encryption. Get IV.
 *
 * Must call wc_AesGcmSetIV() to generate part of IV before calling this
 * function.
 * Must call wc_AesInit() before calling this function.
 *
 * See wc_AesGcmEncrypt_ex() for non-streaming version of getting IV out.
 *
 * @param [in, out] aes   AES object.
 * @param [in]      key   Buffer holding key.
 * @param [in]      len   Length of key in bytes.
 * @param [in]      iv    Buffer holding IV/nonce.
 * @param [in]      ivSz  Length of IV/nonce in bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when aes is NULL, key length is non-zero but key
 *          is NULL, or the IV is NULL or ivOutSz is not the same as cached
 *          nonce size.
 */
int wc_AesGcmEncryptInit_ex(Aes* aes, const byte* key, word32 len, byte* ivOut,
    word32 ivOutSz)
{
    int ret;

    /* Check validity of parameters. */
    if ((aes == NULL) || (ivOut == NULL) || (ivOutSz != aes->nonceSz)) {
        ret = BAD_FUNC_ARG;
    }
#if defined(HAVE_FIPS) && defined(WC_FIPS_AESGCM_NO_SHORT_NONCES)
    else if (ivOutSz < GCM_NONCE_MID_SZ) {
        ret = FIPS_BAD_VALUE_E;
    }
#endif
    else {
        /* Copy out the IV including generated part for decryption. */
        XMEMCPY(ivOut, aes->reg, ivOutSz);
        /* Initialize AES GCM cipher with key and cached Iv. */
        ret = wc_AesGcmInit(aes, key, len, NULL, 0);
    }

    return ret;
}

/* Update the AES GCM for encryption with data and/or authentication data. */
int wc_AesGcmEncryptUpdate(Aes* aes, byte* out, const byte* in, word32 sz,
    const byte* authIn, word32 authInSz)
{
    int ret = 0;

    /* Check validity of parameters. */
    if ((aes == NULL) || ((authInSz > 0) && (authIn == NULL)) || ((sz > 0) &&
            ((out == NULL) || (in == NULL)))) {
        ret = BAD_FUNC_ARG;
    }

    /* Check key has been set. */
    if ((ret == 0) && (!aes->gcmKeySet)) {
        ret = MISSING_KEY;
    }
    /* Check IV has been set. */
    if ((ret == 0) && (!aes->nonceSet)) {
        ret = MISSING_IV;
    }

#if defined(HAVE_FIPS) && defined(WC_FIPS_AESGCM_NO_SHORT_NONCES)
    if ((ret == 0) && (aes->nonceSz != 0) && (aes->nonceSz < GCM_NONCE_MID_SZ))
        ret = FIPS_BAD_VALUE_E;
#endif

    /* Prevent overflow of aes->cSz and ->aSz.  Per NIST SP 800-38D section
     * 5.2.1.1, the maximum allowed ciphertext limit is 2^32 - 2 blocks, but we
     * currently pass around the cumulative sizes in bytes as word32s, so we
     * can't currently support the maximum allowed.
     */
    if ((ret == 0) &&
        ((aes->cSz > WOLFSSL_MAX_32BIT - sz) ||
         (aes->aSz > WOLFSSL_MAX_32BIT - authInSz)))
    {
        ret = AES_GCM_OVERFLOW_E;
    }

    /* All AAD must come before message data. (SP 800-38D 7.1, 7.2) */
    if ((ret == 0) && (authInSz > 0) && (aes->cSz != 0)) {
        ret = BAD_STATE_E;
    }

    /* Count the stream at its first AAD or data; an empty stream counts in
     * Final. */
    if ((ret == 0) && aes->ctrSet && ((sz > 0) || (authInSz > 0)) &&
            (aes->aSz == 0) && (aes->cSz == 0)) {
        ret = GcmCountInvocation(aes);
    }

    if (ret == 0) {
        /* Encrypt with AAD and/or plaintext. */

    #ifdef WC_AESNI_GCM
        if (aes->use_aesni) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
            ret = AesGcmEncryptUpdate_asm(aes, out, in, sz, authIn, authInSz);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #elif defined(__aarch64__) && defined(WOLFSSL_ARMASM) && \
          !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
        if (aes->use_aes_hw_crypto && aes->use_pmull_hw_crypto) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
            ret = AesGcmEncryptUpdate_AARCH64(aes, out, in, sz, authIn,
                authInSz);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #elif defined(WOLFSSL_RISCV_ASM)
        ret = AesGcmEncryptUpdate_RISCV64(aes, out, in, sz, authIn, authInSz);
        if (0)
    #endif
        {
            WC_AES_GCM_C_SVR_BEGIN();
            /* Encrypt the plaintext. */
            ret = AesGcmCryptUpdate_C(aes, out, in, sz);
            if (ret == 0) {
                /* Update the authentication tag with any authentication data and the
                 * new cipher text. */
                GHASH_UPDATE(aes, authIn, authInSz, out, sz);
            }
            WC_AES_GCM_C_SVR_END();
        }
    }

    return ret;
}

/* Finalize the AES GCM for encryption and return the authentication tag.
 *
 * Must set key and IV before calling this function.
 * Must call wc_AesGcmInit() before calling this function.
 *
 * @param [in, out] aes        AES object.
 * @param [out]     authTag    Buffer to hold authentication tag.
 * @param [in]      authTagSz  Length of authentication tag in bytes.
 * @return  0 on success.
 */
int wc_AesGcmEncryptFinal(Aes* aes, byte* authTag, word32 authTagSz)
{
    int ret = 0;
    int wipe = 0;

    /* Check validity of parameters. */
    if ((aes == NULL) || (authTag == NULL)) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0)
        ret = wc_local_AesGcmCheckTagSz(authTagSz);

    /* Check key has been set. */
    if ((ret == 0) && (!aes->gcmKeySet)) {
        ret = MISSING_KEY;
    }
    /* Check IV has been set. */
    if ((ret == 0) && (!aes->nonceSet)) {
        ret = MISSING_IV;
    }

#if defined(HAVE_FIPS) && defined(WC_FIPS_AESGCM_NO_SHORT_NONCES)
    if ((ret == 0) && (aes->nonceSz != 0) && (aes->nonceSz < GCM_NONCE_MID_SZ))
        ret = FIPS_BAD_VALUE_E;
#endif

    if (ret == 0) {
        ret = AesAssociateTagSz(aes, authTagSz);
    }
    /* A stream with no AAD or data has not been counted yet. */
    if ((ret == 0) && aes->ctrSet && (aes->aSz == 0) && (aes->cSz == 0)) {
        ret = GcmCountInvocation(aes);
    }

    if (ret == 0) {
        wipe = 1;
        /* Calculate authentication tag. */
    #ifdef WC_AESNI_GCM
        if (aes->use_aesni) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
            ret = AesGcmEncryptFinal_asm(aes, authTag, authTagSz);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #elif defined(__aarch64__) && defined(WOLFSSL_ARMASM) && \
          !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
        if (aes->use_aes_hw_crypto && aes->use_pmull_hw_crypto) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
            ret = AesGcmEncryptFinal_AARCH64(aes, authTag, authTagSz);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #elif defined(WOLFSSL_RISCV_ASM)
        ret = AesGcmEncryptFinal_RISCV64(aes, authTag, authTagSz);
        if (0)
    #endif
        {
            WC_AES_GCM_C_SVR_BEGIN();
            ret = AesGcmFinal_C(aes, authTag, authTagSz);
            WC_AES_GCM_C_SVR_END();
        }
    }

    if ((ret == 0) && aes->ctrSet) {
        IncCtr((byte*)aes->reg, aes->nonceSz);
    }
    if (wipe) {
        /* The stream is finished: drop E(J0), counter, tag and keystream. */
        ForceZero(aes->streamData, AES_STREAM_DATA_SZ);
        aes->nonceSet = 0;
    }

    return ret;
}

#if defined(HAVE_AES_DECRYPT) || defined(HAVE_AESGCM_DECRYPT)
/* Initialize an AES GCM cipher for decryption.
 *
 * Must call wc_AesInit() before calling this function.
 *
 * Call wc_AesGcmSetExtIV() before calling this function to use FIPS external IV
 * instead.
 *
 * @param [in, out] aes   AES object.
 * @param [in]      key   Buffer holding key.
 * @param [in]      len   Length of key in bytes.
 * @param [in]      iv    Buffer holding IV/nonce.
 * @param [in]      ivSz  Length of IV/nonce in bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when aes is NULL, or a length is non-zero but buffer
 *          is NULL, or the IV is NULL and no previous IV has been set.
 * @return  MISSING_KEY when an IV longer than a block is given and no software
 *          GCM key is set, such as a key a crypto callback device owns.
 */
int wc_AesGcmDecryptInit(Aes* aes, const byte* key, word32 len, const byte* iv,
    word32 ivSz)
{
    /*
     * There is no FIPS check on ivSz in decrypt mode -- SP
     * 800-38D IV construction requirements bind encryption only; decryption
     * must accept externally generated IVs of any supported length.
     */
    return wc_AesGcmInit(aes, key, len, iv, ivSz);
}

/* Update the AES GCM for decryption with data and/or authentication data. */
int wc_AesGcmDecryptUpdate(Aes* aes, byte* out, const byte* in, word32 sz,
    const byte* authIn, word32 authInSz)
{
    int ret = 0;

    /* Check validity of parameters. */
    if ((aes == NULL) || ((authInSz > 0) && (authIn == NULL)) || ((sz > 0) &&
            ((out == NULL) || (in == NULL)))) {
        ret = BAD_FUNC_ARG;
    }

    /* Check key has been set. */
    if ((ret == 0) && (!aes->gcmKeySet)) {
        ret = MISSING_KEY;
    }
    /* Check IV has been set. */
    if ((ret == 0) && (!aes->nonceSet)) {
        ret = MISSING_IV;
    }

    /* Prevent overflow of aes->cSz and ->aSz.  Per NIST SP 800-38D section
     * 5.2.1.1, the maximum allowed ciphertext limit is 2^32 - 2 blocks, but we
     * currently pass around the cumulative sizes in bytes as word32s, so we
     * can't currently support the maximum allowed.
     */
    if ((ret == 0) &&
        ((aes->cSz > WOLFSSL_MAX_32BIT - sz) ||
         (aes->aSz > WOLFSSL_MAX_32BIT - authInSz)))
    {
        ret = AES_GCM_OVERFLOW_E;
    }

    /* All AAD must come before message data. (SP 800-38D 7.1, 7.2) */
    if ((ret == 0) && (authInSz > 0) && (aes->cSz != 0)) {
        ret = BAD_STATE_E;
    }

    if (ret == 0) {
        /* Decrypt with AAD and/or cipher text. */
    #ifdef WC_AESNI_GCM
        if (aes->use_aesni) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
            ret = AesGcmDecryptUpdate_asm(aes, out, in, sz, authIn, authInSz);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #elif defined(__aarch64__) && defined(WOLFSSL_ARMASM) && \
          !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
        if (aes->use_aes_hw_crypto && aes->use_pmull_hw_crypto) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
            ret = AesGcmDecryptUpdate_AARCH64(aes, out, in, sz, authIn,
                authInSz);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #elif defined(WOLFSSL_RISCV_ASM)
        ret = AesGcmDecryptUpdate_RISCV64(aes, out, in, sz, authIn, authInSz);
        if (0)
    #endif
        {
            WC_AES_GCM_C_SVR_BEGIN();
            /* Update the authentication tag with any authentication data and
             * cipher text. */
            GHASH_UPDATE(aes, authIn, authInSz, in, sz);
            /* Decrypt the cipher text. */
            ret = AesGcmCryptUpdate_C(aes, out, in, sz);
            WC_AES_GCM_C_SVR_END();
        }
    }

    return ret;
}

/* Finalize the AES GCM for decryption and check the authentication tag.
 *
 * Must set key and IV before calling this function.
 * Must call wc_AesGcmInit() before calling this function.
 *
 * @param [in, out] aes        AES object.
 * @param [in]      authTag    Buffer holding authentication tag.
 * @param [in]      authTagSz  Length of authentication tag in bytes.
 * @return  0 on success.
 */
int wc_AesGcmDecryptFinal(Aes* aes, const byte* authTag, word32 authTagSz)
{
    int ret = 0;
    int wipe = 0;

    /* Check validity of parameters. */
    if ((aes == NULL) || (authTag == NULL)) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0)
        ret = wc_local_AesGcmCheckTagSz(authTagSz);

    /* Check key has been set. */
    if ((ret == 0) && (!aes->gcmKeySet)) {
        ret = MISSING_KEY;
    }
    /* Check IV has been set. */
    if ((ret == 0) && (!aes->nonceSet)) {
        ret = MISSING_IV;
    }

    if (ret == 0) {
        ret = AesAssociateTagSz(aes, authTagSz);
    }

    if (ret == 0) {
        wipe = 1;
        /* Calculate authentication tag and compare with one passed in.. */
    #ifdef WC_AESNI_GCM
        if (aes->use_aesni) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
            ret = AesGcmDecryptFinal_asm(aes, authTag, authTagSz);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #elif defined(__aarch64__) && defined(WOLFSSL_ARMASM) && \
          !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
        if (aes->use_aes_hw_crypto && aes->use_pmull_hw_crypto) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
            ret = AesGcmDecryptFinal_AARCH64(aes, authTag, authTagSz);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #elif defined(WOLFSSL_RISCV_ASM)
        ret = AesGcmDecryptFinal_RISCV64(aes, authTag, authTagSz);
        if (0)
    #endif
        {
            ALIGN32 byte calcTag[WC_AES_BLOCK_SIZE];
            WC_AES_GCM_C_SVR_BEGIN();
        #ifdef WOLFSSL_CHECK_MEM_ZERO
            /* Zero first: the registration call takes const void*, and a
             * pointer to an uninitialized object trips -Wmaybe-uninitialized
             * under -Werror. */
            XMEMSET(calcTag, 0, sizeof(calcTag));
            wc_MemZero_Add("wc_AesGcmDecryptFinal calcTag", calcTag,
                sizeof(calcTag));
        #endif
            /* Calculate authentication tag. */
            ret = AesGcmFinal_C(aes, calcTag, WC_AES_BLOCK_SIZE);
            WC_AES_GCM_C_SVR_END();
            if (ret == 0) {
                /* Check calculated tag matches the one passed in. */
                if (ConstantCompare(authTag, calcTag, (int)authTagSz) != 0) {
                    ret = AES_GCM_AUTH_E;
                }
            }
            /* On a mismatch this is a valid tag for the input. */
            ForceZero(calcTag, sizeof(calcTag));
        #ifdef WOLFSSL_CHECK_MEM_ZERO
            wc_MemZero_Check(calcTag, sizeof(calcTag));
        #endif
        }
    }

    if (wipe) {
        /* The stream is finished: drop E(J0), counter, tag and keystream. */
        ForceZero(aes->streamData, AES_STREAM_DATA_SZ);
        aes->nonceSet = 0;
    }

    /* Final cannot see earlier Update output; on AES_GCM_AUTH_E the caller
     * must discard it (Security Policy operational rules). */
    return ret;
}
#endif /* HAVE_AES_DECRYPT || HAVE_AESGCM_DECRYPT */
#endif /* WOLFSSL_AESGCM_STREAM */
#endif /* WOLFSSL_XILINX_CRYPT */
#endif /* end of block for AESGCM implementation selection */


/* Common to all, abstract functions that build off of lower level AESGCM
 * functions */
#ifndef WC_NO_RNG

static WARN_UNUSED_RESULT WC_INLINE int CheckAesGcmIvSize(int ivSz) {
    return (ivSz == GCM_NONCE_MIN_SZ ||
            ivSz == GCM_NONCE_MID_SZ ||
            ivSz == GCM_NONCE_MAX_SZ);
}


int wc_AesGcmSetExtIV(Aes* aes, const byte* iv, word32 ivSz)
{
    int ret = 0;

    if (aes == NULL || iv == NULL || !CheckAesGcmIvSize((int)ivSz)) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        XMEMCPY((byte*)aes->reg, iv, ivSz);

        /* If the IV is 96, allow for a 2^64 invocation counter.
         * For any other size for the nonce, limit the invocation
         * counter to 32-bits. (SP 800-38D 8.3) */
        aes->invokeCtr[0] = 0;
        aes->invokeCtr[1] = (ivSz == GCM_NONCE_MID_SZ) ? 0 : 0xFFFFFFFF;
    #ifdef WOLFSSL_AESGCM_STREAM
        aes->ctrSet = 1;
    #endif
        aes->nonceSz = ivSz;
    }

    return ret;
}


int wc_AesGcmSetIV(Aes* aes, word32 ivSz,
                   const byte* ivFixed, word32 ivFixedSz,
                   WC_RNG* rng)
{
    int ret = 0;

    if (aes == NULL || rng == NULL || !CheckAesGcmIvSize((int)ivSz) ||
        (ivFixed == NULL && ivFixedSz != 0) ||
        (ivFixed != NULL && ivFixedSz != AES_IV_FIXED_SZ)) {

        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        byte* iv = (byte*)aes->reg;

        if (ivFixedSz)
            XMEMCPY(iv, ivFixed, ivFixedSz);

        ret = wc_RNG_GenerateBlock(rng, iv + ivFixedSz, ivSz - ivFixedSz);
    }

    if (ret == 0) {
        /* Only a 96-bit IV with a fixed field may reach 2^64 invocations.
         * RBG-based IVs and other sizes stop at 2^32. (SP 800-38D 8.3) */
        aes->invokeCtr[0] = 0;
        aes->invokeCtr[1] = (ivSz == GCM_NONCE_MID_SZ && ivFixedSz != 0) ?
                            0 : 0xFFFFFFFF;
        if (ivFixedSz != 0) {
            /* Count from the random invocation field so the limit is hit
             * before a carry can change the fixed field. (SP 800-38D 8.2.1) */
            const byte* field = (const byte*)aes->reg + ivFixedSz;
            word32 i;

            if (ivSz == GCM_NONCE_MID_SZ) {
                for (i = 0; i < 4; i++) {
                    aes->invokeCtr[1] = (aes->invokeCtr[1] << 8) | field[i];
                    aes->invokeCtr[0] = (aes->invokeCtr[0] << 8) | field[i + 4];
                }
            }
            else {
                /* Within 2^32 calls a carry reaches the fixed field only when
                 * every field byte before the last 4 is 0xFF. */
                word32 last = ivSz - ivFixedSz - 4;

                i = 0;
                while (i < last && field[i] == 0xFF)
                    i++;
                if (i == last) {
                    for (i = last; i < last + 4; i++)
                        aes->invokeCtr[0] = (aes->invokeCtr[0] << 8) | field[i];
                }
            }
        }
    #ifdef WOLFSSL_AESGCM_STREAM
        aes->ctrSet = 1;
    #endif
        aes->nonceSz = ivSz;
    }

    return ret;
}


int wc_AesGcmEncrypt_ex(Aes* aes, byte* out, const byte* in, word32 sz,
                        byte* ivOut, word32 ivOutSz,
                        byte* authTag, word32 authTagSz,
                        const byte* authIn, word32 authInSz)
{
    int ret = 0;

    if (aes == NULL || (sz != 0 && (in == NULL || out == NULL)) ||
        ivOut == NULL || ivOutSz != aes->nonceSz ||
        (authIn == NULL && authInSz != 0)) {

        ret = BAD_FUNC_ARG;
    }

#if defined(HAVE_FIPS) && defined(WC_FIPS_AESGCM_NO_SHORT_NONCES)
    if ((ret == 0) && (ivOutSz < GCM_NONCE_MID_SZ))
        ret = FIPS_BAD_VALUE_E;
#endif

    if (ret == 0) {
        ret = GcmCountInvocation(aes);
    }

    if (ret == 0) {
        /* Pass the encrypt its nonce out of ivOut rather than aes->reg. Some
         * backends use aes->reg as scratch space, and an asynchronous backend
         * keeps the pointer until the operation completes, so aes->reg is not
         * a stable place to hold the nonce being consumed. */
        XMEMCPY(ivOut, aes->reg, ivOutSz);
        ret = wc_AesGcmEncrypt(aes, out, in, sz,
                               ivOut, ivOutSz,
                               authTag, authTagSz,
                               authIn, authInSz);
        /* Put the nonce back unconditionally - a backend may have left scratch
         * data in aes->reg - so a failed encrypt leaves the counter on the
         * nonce it did not consume rather than on backend leftovers. */
        XMEMCPY(aes->reg, ivOut, ivOutSz);
        /* A nonce handed to an asynchronous backend has been consumed even
         * though the operation has not finished yet - the counter must still
         * advance or the next record would reuse this nonce. */
        if (ret == 0 || ret == WC_NO_ERR_TRACE(WC_PENDING_E))
            IncCtr((byte*)aes->reg, ivOutSz);
    }

    return ret;
}

int wc_Gmac(const byte* key, word32 keySz, byte* iv, word32 ivSz,
            const byte* authIn, word32 authInSz,
            byte* authTag, word32 authTagSz, WC_RNG* rng)
{
    WC_DECLARE_VAR(aes, Aes, 1, 0);
    int ret;

    if (key == NULL || iv == NULL || (authIn == NULL && authInSz != 0) ||
        authTag == NULL || authTagSz == 0 || rng == NULL) {

        return BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_SMALL_STACK
    aes = wc_AesNew(NULL, INVALID_DEVID, &ret);
#else
    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
#endif
    if (ret != 0)
        return ret;

    ret = wc_AesGcmSetKey(aes, key, keySz);
    if (ret == 0)
        ret = wc_AesGcmSetIV(aes, ivSz, NULL, 0, rng);
    if (ret == 0)
        ret = wc_AesGcmEncrypt_ex(aes, NULL, NULL, 0, iv, ivSz,
                                  authTag, authTagSz, authIn, authInSz);

#ifdef WOLFSSL_SMALL_STACK
    wc_AesDelete(aes, NULL);
#else
    wc_AesFree(aes);
#endif

    return ret;
}

int wc_GmacVerify(const byte* key, word32 keySz,
                  const byte* iv, word32 ivSz,
                  const byte* authIn, word32 authInSz,
                  const byte* authTag, word32 authTagSz)
{
    int ret;
#ifdef HAVE_AES_DECRYPT
    WC_DECLARE_VAR(aes, Aes, 1, 0);

    if (key == NULL || iv == NULL || (authIn == NULL && authInSz != 0) ||
        authTag == NULL || authTagSz == 0 || authTagSz > WC_AES_BLOCK_SIZE) {

        return BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_SMALL_STACK
    aes = wc_AesNew(NULL, INVALID_DEVID, &ret);
#else
    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
#endif
    if (ret == 0) {
        ret = wc_AesGcmSetKey(aes, key, keySz);
        if (ret == 0)
            ret = wc_AesGcmDecrypt(aes, NULL, NULL, 0, iv, ivSz,
                                  authTag, authTagSz, authIn, authInSz);

    }
#ifdef WOLFSSL_SMALL_STACK
    wc_AesDelete(aes, NULL);
#else
    wc_AesFree(aes);
#endif
#else
    (void)key;
    (void)keySz;
    (void)iv;
    (void)ivSz;
    (void)authIn;
    (void)authInSz;
    (void)authTag;
    (void)authTagSz;
    ret = NOT_COMPILED_IN;
#endif
    return ret;
}

#endif /* WC_NO_RNG */


int wc_GmacSetKey(Gmac* gmac, const byte* key, word32 len)
{
    if (gmac == NULL || key == NULL) {
        return BAD_FUNC_ARG;
    }
    return wc_AesGcmSetKey(&gmac->aes, key, len);
}


/* Note, wc_GmacUpdate() is not a streaming API, it's a one-shot calculation of
 * the authTag.
 */
int wc_GmacUpdate(Gmac* gmac, const byte* iv, word32 ivSz,
                              const byte* authIn, word32 authInSz,
                              byte* authTag, word32 authTagSz)
{
    if (gmac == NULL) {
        return BAD_FUNC_ARG;
    }

    return wc_AesGcmEncrypt(&gmac->aes, NULL, NULL, 0, iv, ivSz,
                                         authTag, authTagSz, authIn, authInSz);
}

#endif /* HAVE_AESGCM */

#ifdef HAVE_AESCCM

int wc_AesCcmSetKey(Aes* aes, const byte* key, word32 keySz)
{
    int ret;
    byte nonce[WC_AES_BLOCK_SIZE];

    if (!((keySz == 16) || (keySz == 24) || (keySz == 32)))
        return BAD_FUNC_ARG;

    /* Keep a nonce cached by wc_AesCcmSetNonce(). */
    if ((aes != NULL) && (aes->nonceSz != 0)) {
        XMEMCPY(nonce, aes->reg, sizeof(nonce));
        ret = wc_AesSetKey(aes, key, keySz, nonce, AES_ENCRYPTION);
    }
    else {
        ret = wc_AesSetKey(aes, key, keySz, NULL, AES_ENCRYPTION);
    }
#ifndef WOLFSSL_NO_AES_TAG_ASSOCIATION
    /* new key, so the tag length of the old one no longer applies */
    if (ret == 0) {
        aes->tagLen = WC_NO_TAG_ASSOCIATION;
    }
#endif

    return ret;
}


/* Checks if the tag size is an accepted value based on RFC 3610 section 2
 * returns 0 if tag size is ok
 */
int wc_AesCcmCheckTagSize(int sz)
{
    /* values here are from RFC 3610 section 2 */
    if (sz != 4 && sz != 6 && sz != 8 && sz != 10 && sz != 12 && sz != 14
            && sz != 16) {
        WOLFSSL_MSG("Bad auth tag size AES-CCM");
        return BAD_FUNC_ARG;
    }
    return 0;
}

#if defined(HAVE_COLDFIRE_SEC)
    #error "Coldfire SEC doesn't currently support AES-CCM mode"

#elif defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_AES) && \
        !defined(WOLFSSL_QNX_CAAM)
    /* implemented in wolfcrypt/src/port/caam_aes.c */

#elif defined(WOLFSSL_SILABS_SE_ACCEL)
    /* implemented in wolfcrypt/src/port/silabs/silabs_aes.c */
int wc_AesCcmEncrypt(Aes* aes, byte* out, const byte* in, word32 inSz,
                   const byte* nonce, word32 nonceSz,
                   byte* authTag, word32 authTagSz,
                   const byte* authIn, word32 authInSz)
{
    if (wc_AesCcmCheckTagSize((int)authTagSz) != 0) {
        return BAD_FUNC_ARG;
    }

    return wc_AesCcmEncrypt_silabs(
        aes, out, in, inSz,
        nonce, nonceSz,
        authTag, authTagSz,
        authIn, authInSz);
}

#ifdef HAVE_AES_DECRYPT
int  wc_AesCcmDecrypt(Aes* aes, byte* out, const byte* in, word32 inSz,
                   const byte* nonce, word32 nonceSz,
                   const byte* authTag, word32 authTagSz,
                   const byte* authIn, word32 authInSz)
{
    if (wc_AesCcmCheckTagSize((int)authTagSz) != 0) {
        return BAD_FUNC_ARG;
    }

    return wc_AesCcmDecrypt_silabs(
        aes, out, in, inSz,
        nonce, nonceSz,
        authTag, authTagSz,
        authIn, authInSz);
}
#endif
#elif defined(FREESCALE_LTC)

/* return 0 on success */
int wc_AesCcmEncrypt(Aes* aes, byte* out, const byte* in, word32 inSz,
                   const byte* nonce, word32 nonceSz,
                   byte* authTag, word32 authTagSz,
                   const byte* authIn, word32 authInSz)
{
    byte *key;
    word32 keySize;
    status_t status;

    /* sanity check on arguments */
    /* note, LTC_AES_EncryptTagCcm() doesn't allow null src or dst
     * ptrs even if inSz is zero (ltc_aes_ccm_check_input_args()), so
     * don't allow it here either.
     */
    if (aes == NULL || out == NULL || in == NULL || nonce == NULL
            || authTag == NULL || nonceSz < 7 || nonceSz > 13) {
        return BAD_FUNC_ARG;
    }

    if (wc_AesCcmCheckTagSize(authTagSz) != 0) {
        return BAD_FUNC_ARG;
    }

    key = (byte*)aes->key;

    status = wc_AesGetKeySize(aes, &keySize);
    if (status != 0) {
        return status;
    }

    {
        word32 lenSz = (word32)WC_AES_BLOCK_SIZE - 1U - nonceSz;
        /* With a large nonce, B[] runs out of room to represent inSz, and beyond
         * that, the counter itself can wrap.
         */
        if ((lenSz < sizeof(inSz)) &&
            (inSz >= ((word32)1 << (lenSz * 8))))
        {
            return AES_CCM_OVERFLOW_E;
        }
    }

    if (AesAssociateTagSz(aes, authTagSz) != 0) {
        return BAD_FUNC_ARG;
    }

    status = wolfSSL_CryptHwMutexLock();
    if (status != 0)
        return status;

    status = LTC_AES_EncryptTagCcm(LTC_BASE, in, out, inSz,
        nonce, nonceSz, authIn, authInSz, key, keySize, authTag, authTagSz);
    wolfSSL_CryptHwMutexUnLock();

    return (kStatus_Success == status) ? 0 : BAD_FUNC_ARG;
}

#ifdef HAVE_AES_DECRYPT
int  wc_AesCcmDecrypt(Aes* aes, byte* out, const byte* in, word32 inSz,
                   const byte* nonce, word32 nonceSz,
                   const byte* authTag, word32 authTagSz,
                   const byte* authIn, word32 authInSz)
{
    byte *key;
    word32 keySize;
    status_t status;

    /* sanity check on arguments */
    if (aes == NULL || out == NULL || in == NULL || nonce == NULL
            || authTag == NULL || nonceSz < 7 || nonceSz > 13) {
        return BAD_FUNC_ARG;
    }

    if (wc_AesCcmCheckTagSize((int)authTagSz) != 0) {
        return BAD_FUNC_ARG;
    }

    key = (byte*)aes->key;

    status = wc_AesGetKeySize(aes, &keySize);
    if (status != 0) {
        return status;
    }

    {
        word32 lenSz = (word32)WC_AES_BLOCK_SIZE - 1U - nonceSz;
        /* With a large nonce, B[] runs out of room to represent inSz, and beyond
         * that, the counter itself can wrap.
         */
        if ((lenSz < sizeof(inSz)) &&
            (inSz >= ((word32)1 << (lenSz * 8))))
        {
            return AES_CCM_OVERFLOW_E;
        }
    }

    if (AesAssociateTagSz(aes, authTagSz) != 0) {
        return BAD_FUNC_ARG;
    }

    status = wolfSSL_CryptHwMutexLock();
    if (status != 0)
        return status;
    status = LTC_AES_DecryptTagCcm(LTC_BASE, in, out, inSz,
        nonce, nonceSz, authIn, authInSz, key, keySize, authTag, authTagSz);
    wolfSSL_CryptHwMutexUnLock();

    if (status != kStatus_Success) {
        /* SP 800-38C section 6.2: do not reveal the payload on a failed tag. */
        ForceZero(out, inSz);
        return AES_CCM_AUTH_E;
    }
    return 0;
}
#endif /* HAVE_AES_DECRYPT */

#else

/* Software CCM */
static WARN_UNUSED_RESULT int roll_x(
    Aes* aes, const byte* in, word32 inSz, byte* out)
{
    int ret;

    /* process the bulk of the data */
    while (inSz >= WC_AES_BLOCK_SIZE) {
        xorbuf(out, in, WC_AES_BLOCK_SIZE);
        in += WC_AES_BLOCK_SIZE;
        inSz -= WC_AES_BLOCK_SIZE;

        /* wc_AesCcmEncrypt(), wc_AesCcmDecrypt(), and roll_auth() only call
         * roll_x() after the AES cache lines are already hot -- no need to
         * absorb additional prefetch overhead here.
         */
        ret = AesEncrypt_preFetchOpt(aes, out, out, &never_prefetch);
        if (ret != 0)
            return ret;
    }

    /* process remainder of the data */
    if (inSz > 0) {
        xorbuf(out, in, inSz);
        /* wc_AesCcmEncrypt(), wc_AesCcmDecrypt(), and roll_auth() only call
         * roll_x() after the AES cache lines are already hot -- no need to
         * absorb additional prefetch overhead here.
         */
        ret = AesEncrypt_preFetchOpt(aes, out, out, &never_prefetch);
        if (ret != 0)
            return ret;
    }

    return 0;
}

static WARN_UNUSED_RESULT int roll_auth(
    Aes* aes, const byte* in, word32 inSz, byte* out)
{
    word32 authLenSz;
    word32 remainder;
    int ret;

    /* encode the length in.  WC_OCTET, not (byte): the cast keeps the whole
     * cell where CHAR_BIT != 8, so any length above 0xFF would XOR stray bits
     * into the CBC-MAC input block. */
    if (inSz <= 0xFEFF) {
        authLenSz = 2;
        out[0] ^= WC_OCTET(inSz >> 8);
        out[1] ^= WC_OCTET(inSz);
    }
    else {
        authLenSz = 6;
        out[0] ^= 0xFF;
        out[1] ^= 0xFE;
        out[2] ^= WC_OCTET(inSz >> 24);
        out[3] ^= WC_OCTET(inSz >> 16);
        out[4] ^= WC_OCTET(inSz >>  8);
        out[5] ^= WC_OCTET(inSz);
    }
    /* Note, the protocol handles auth data up to 2^64, but we are
     * using 32-bit sizes right now, so the bigger data isn't handled
     * else {}
     */

    /* start fill out the rest of the first block */
    remainder = WC_AES_BLOCK_SIZE - authLenSz;
    if (inSz >= remainder) {
        /* plenty of bulk data to fill the remainder of this block */
        xorbuf(out + authLenSz, in, remainder);
        inSz -= remainder;
        in += remainder;
    }
    else {
        /* not enough bulk data, copy what is available, and pad zero */
        xorbuf(out + authLenSz, in, inSz);
        inSz = 0;
    }
    /* wc_AesCcmEncrypt() and wc_AesCcmDecrypt() only call roll_auth() after the
     * AES cache lines are already hot -- no need to absorb additional prefetch
     * overhead here.
     */
    ret = AesEncrypt_preFetchOpt(aes, out, out, &never_prefetch);

    if ((ret == 0) && (inSz > 0)) {
        ret = roll_x(aes, in, inSz, out);
    }

    return ret;
}


static WC_INLINE void AesCcmCtrInc(byte* B, word32 lenSz)
{
    word32 i;

    for (i = 0; i < lenSz; i++) {
        /* See IncrementAesCounter(): a bare ++byte leaves 0x100 in the cell
         * and never carries. */
        B[WC_AES_BLOCK_SIZE - 1 - i] =
            WC_OCTET(B[WC_AES_BLOCK_SIZE - 1 - i] + 1);
        if (B[WC_AES_BLOCK_SIZE - 1 - i] != 0) return;
    }
}

#ifdef WOLFSSL_AESNI
static WC_INLINE void AesCcmCtrIncSet4(byte* B, word32 lenSz)
{
    word32 i;

    /* B+1 = B */
    XMEMCPY(B + WC_AES_BLOCK_SIZE * 1, B, WC_AES_BLOCK_SIZE);
    /* B+2,B+3 = B,B+1 */
    XMEMCPY(B + WC_AES_BLOCK_SIZE * 2, B, WC_AES_BLOCK_SIZE * 2);

    for (i = 0; i < lenSz; i++) {
        if (++B[WC_AES_BLOCK_SIZE * 2 - 1 - i] != 0) break;
    }
    B[WC_AES_BLOCK_SIZE * 3 - 1] = (byte)(B[WC_AES_BLOCK_SIZE * 3 - 1] + 2U);
    if (B[WC_AES_BLOCK_SIZE * 3 - 1] < 2U) {
        for (i = 1; i < lenSz; i++) {
            if (++B[WC_AES_BLOCK_SIZE * 3 - 1 - i] != 0) break;
        }
    }
    B[WC_AES_BLOCK_SIZE * 4 - 1] = (byte)(B[WC_AES_BLOCK_SIZE * 4 - 1] + 3U);
    if (B[WC_AES_BLOCK_SIZE * 4 - 1] < 3U) {
        for (i = 1; i < lenSz; i++) {
            if (++B[WC_AES_BLOCK_SIZE * 4 - 1 - i] != 0) break;
        }
    }
}

static WC_INLINE void AesCcmCtrInc4(byte* B, word32 lenSz)
{
    word32 i;

    B[WC_AES_BLOCK_SIZE - 1] = (byte)(B[WC_AES_BLOCK_SIZE - 1] + 4U);
    if (B[WC_AES_BLOCK_SIZE - 1] < 4U) {
        for (i = 1; i < lenSz; i++) {
            if (++B[WC_AES_BLOCK_SIZE - 1 - i] != 0) break;
        }
    }
}
#endif

/* Software AES - CCM Encrypt */
/* return 0 on success */
int wc_AesCcmEncrypt(Aes* aes, byte* out, const byte* in, word32 inSz,
                   const byte* nonce, word32 nonceSz,
                   byte* authTag, word32 authTagSz,
                   const byte* authIn, word32 authInSz)
{
    /* A and B in one struct, so one wipe clears both. */
    struct {
#ifdef WOLFSSL_AESNI
        ALIGN128 byte a[WC_AES_BLOCK_SIZE * 4];
        ALIGN128 byte b[WC_AES_BLOCK_SIZE * 4];
#else
        byte a[WC_AES_BLOCK_SIZE];
        byte b[WC_AES_BLOCK_SIZE];
#endif
    } ab;
    byte* A = ab.a;
    byte* B = ab.b;
    byte lenSz;
    word32 i;
    byte mask = 0xFF;
    const word32 wordSz = (word32)sizeof(word32);
    int ret;

    /* sanity check on arguments */
    if (aes == NULL || (inSz != 0 && (in == NULL || out == NULL)) ||
        nonce == NULL || authTag == NULL || nonceSz < 7 || nonceSz > 13 ||
            authTagSz > WC_AES_BLOCK_SIZE)
        return BAD_FUNC_ARG;

    /* Sanity check on authIn to prevent segfault in xorbuf() where
     * variable 'in' is dereferenced as the mask 'm' in misc.c */
    if (authIn == NULL && authInSz > 0)
        return BAD_FUNC_ARG;

    /* sanity check on tag size */
    if (wc_AesCcmCheckTagSize((int)authTagSz) != 0) {
        return BAD_FUNC_ARG;
    }

    lenSz = (byte)(WC_AES_BLOCK_SIZE - 1U - nonceSz);

    /* With a large nonce, B[] runs out of room to represent inSz, and beyond
     * that, the counter itself can wrap.
     */
    if ((lenSz < sizeof(inSz)) &&
        (inSz >= ((word32)1 << (lenSz * 8))))
    {
        return AES_CCM_OVERFLOW_E;
    }

    if (AesAssociateTagSz(aes, authTagSz) != 0) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        int crypto_cb_ret =
            wc_CryptoCb_AesCcmEncrypt(aes, out, in, inSz, nonce, nonceSz,
                                      authTag, authTagSz, authIn, authInSz);
        if (crypto_cb_ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return crypto_cb_ret;
        /* fall-through when unavailable */
    }
#endif

    /* Software/HW key schedule required from here on. */
    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }

    XMEMSET(A, 0, sizeof(ab.a));
    XMEMCPY(B+1, nonce, nonceSz);

    B[0] = (byte)((authInSz > 0 ? 64 : 0)
                  + (8 * (((byte)authTagSz - 2) / 2))
                  + (lenSz - 1));
    for (i = 0; i < lenSz; i++) {
        if (mask && i >= wordSz)
            mask = 0x00;
        B[WC_AES_BLOCK_SIZE - 1 - i] = (byte)((inSz >> ((8 * i) & mask)) & mask);
    }

#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("wc_AesCcmEncrypt B", B, sizeof(ab.b));
#endif

    VECTOR_REGISTERS_PUSH;
    /* note this wc_AesEncrypt() will perform cache prefetches if needed, so
     * that the later encrypt ops don't need to.
     */
    ret = wc_AesEncrypt(aes, B, A);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    if (ret == 0)
        wc_MemZero_Add("wc_AesCcmEncrypt A", A, sizeof(ab.a));
#endif

    if ((ret == 0) && (authInSz > 0))
        ret = roll_auth(aes, authIn, authInSz, A);

    if ((ret == 0) && (inSz > 0))
        ret = roll_x(aes, in, inSz, A);

    if (ret == 0) {
        XMEMCPY(authTag, A, authTagSz);

        B[0] = (byte)(lenSz - 1U);
        for (i = 0; i < lenSz; i++)
            B[WC_AES_BLOCK_SIZE - 1 - i] = 0;
        ret = AesEncrypt_preFetchOpt(aes, B, A, &never_prefetch);
    }

    if (ret == 0) {
        xorbuf(authTag, A, authTagSz);
        B[15] = 1;
    }
#ifdef WOLFSSL_AESNI
    if ((ret == 0) && aes->use_aesni) {
        while (inSz >= WC_AES_BLOCK_SIZE * 4) {
            AesCcmCtrIncSet4(B, lenSz);

            AES_ECB_encrypt_AESNI(B, A, WC_AES_BLOCK_SIZE * 4, (byte*)aes->key,
                            (int)aes->rounds);

            xorbuf(A, in, WC_AES_BLOCK_SIZE * 4);
            XMEMCPY(out, A, WC_AES_BLOCK_SIZE * 4);

            inSz -= WC_AES_BLOCK_SIZE * 4;
            in += WC_AES_BLOCK_SIZE * 4;
            out += WC_AES_BLOCK_SIZE * 4;

            AesCcmCtrInc4(B, lenSz);
        }
    }
#endif
    if (ret == 0) {
        while (inSz >= WC_AES_BLOCK_SIZE) {
            ret = AesEncrypt_preFetchOpt(aes, B, A, &never_prefetch);
            if (ret != 0)
                break;
            xorbuf(A, in, WC_AES_BLOCK_SIZE);
            XMEMCPY(out, A, WC_AES_BLOCK_SIZE);

            AesCcmCtrInc(B, lenSz);
            inSz -= WC_AES_BLOCK_SIZE;
            in += WC_AES_BLOCK_SIZE;
            out += WC_AES_BLOCK_SIZE;
        }
    }
    if ((ret == 0) && (inSz > 0)) {
        ret = AesEncrypt_preFetchOpt(aes, B, A, &never_prefetch);
    }
    if ((ret == 0) && (inSz > 0)) {
        xorbuf(A, in, inSz);
        XMEMCPY(out, A, inSz);
    }

    ForceZero(&ab, sizeof(ab));

#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(A, sizeof(ab.a));
    wc_MemZero_Check(B, sizeof(ab.b));
#endif

    VECTOR_REGISTERS_POP;

    return ret;
}

#ifdef HAVE_AES_DECRYPT
/* Software AES - CCM Decrypt */
int  wc_AesCcmDecrypt(Aes* aes, byte* out, const byte* in, word32 inSz,
                   const byte* nonce, word32 nonceSz,
                   const byte* authTag, word32 authTagSz,
                   const byte* authIn, word32 authInSz)
{
    /* A and B in one struct, so one wipe clears both. */
    struct {
#ifdef WOLFSSL_AESNI
        ALIGN128 byte a[WC_AES_BLOCK_SIZE * 4];
        ALIGN128 byte b[WC_AES_BLOCK_SIZE * 4];
#else
        byte a[WC_AES_BLOCK_SIZE];
        byte b[WC_AES_BLOCK_SIZE];
#endif
    } ab;
    byte* A = ab.a;
    byte* B = ab.b;
    byte* o;
    byte lenSz;
    word32 i, oSz;
    byte mask = 0xFF;
    const word32 wordSz = (word32)sizeof(word32);
    int ret = 0;
#ifdef WC_AES_HAVE_PREFETCH_ARG
    int did_prefetches = 0;
#endif

    /* sanity check on arguments */
    if (aes == NULL || (inSz != 0 && (in == NULL || out == NULL)) ||
        nonce == NULL || authTag == NULL || nonceSz < 7 || nonceSz > 13 ||
        authTagSz > WC_AES_BLOCK_SIZE)
        return BAD_FUNC_ARG;

    /* Sanity check on authIn to prevent segfault in xorbuf() where
     * variable 'in' is dereferenced as the mask 'm' in misc.c */
    if (authIn == NULL && authInSz > 0)
        return BAD_FUNC_ARG;

    /* sanity check on tag size */
    if (wc_AesCcmCheckTagSize((int)authTagSz) != 0) {
        return BAD_FUNC_ARG;
    }

    lenSz = (byte)(WC_AES_BLOCK_SIZE - 1U - nonceSz);

    /* With a large nonce, B[] runs out of room to represent inSz, and beyond
     * that, the counter itself can wrap.
     */
    if ((lenSz < sizeof(inSz)) &&
        (inSz >= ((word32)1 << (lenSz * 8))))
    {
        return AES_CCM_OVERFLOW_E;
    }

    if (AesAssociateTagSz(aes, authTagSz) != 0) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        int crypto_cb_ret =
            wc_CryptoCb_AesCcmDecrypt(aes, out, in, inSz, nonce, nonceSz,
            authTag, authTagSz, authIn, authInSz);
        if (crypto_cb_ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return crypto_cb_ret;
        /* fall-through when unavailable */
    }
#endif

    /* Software/HW key schedule required from here on. */
    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }

    o = out;
    oSz = inSz;
    XMEMSET(A, 0, sizeof ab.a);
    XMEMCPY(B+1, nonce, nonceSz);

    B[0] = (byte)(lenSz - 1U);
    for (i = 0; i < lenSz; i++)
        B[WC_AES_BLOCK_SIZE - 1 - i] = 0;
    B[15] = 1;

#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("wc_AesCcmEncrypt A", A, sizeof(ab.a));
    wc_MemZero_Add("wc_AesCcmEncrypt B", B, sizeof(ab.b));
#endif

    VECTOR_REGISTERS_PUSH;

#ifdef WOLFSSL_AESNI
    if (aes->use_aesni) {
        while (oSz >= WC_AES_BLOCK_SIZE * 4) {
            AesCcmCtrIncSet4(B, lenSz);

            AES_ECB_encrypt_AESNI(B, A, WC_AES_BLOCK_SIZE * 4, (byte*)aes->key,
                            (int)aes->rounds);

            xorbuf(A, in, WC_AES_BLOCK_SIZE * 4);
            XMEMCPY(o, A, WC_AES_BLOCK_SIZE * 4);

            oSz -= WC_AES_BLOCK_SIZE * 4;
            in += WC_AES_BLOCK_SIZE * 4;
            o += WC_AES_BLOCK_SIZE * 4;

            AesCcmCtrInc4(B, lenSz);
        }
    }
#endif

    while (oSz >= WC_AES_BLOCK_SIZE) {
        ret = AesEncrypt_preFetchOpt(aes, B, A, &did_prefetches);
        if (ret != 0)
            break;
        xorbuf(A, in, WC_AES_BLOCK_SIZE);
        XMEMCPY(o, A, WC_AES_BLOCK_SIZE);
        AesCcmCtrInc(B, lenSz);
        oSz -= WC_AES_BLOCK_SIZE;
        in += WC_AES_BLOCK_SIZE;
        o += WC_AES_BLOCK_SIZE;
    }

    /* oSz, not inSz, is the count of bytes left after the block loop above --
     * inSz is kept pristine here for the CBC-MAC phase below. */
    if ((ret == 0) && (oSz > 0))
        ret = AesEncrypt_preFetchOpt(aes, B, A, &did_prefetches);

    if ((ret == 0) && (oSz > 0)) {
        xorbuf(A, in, oSz);
        XMEMCPY(o, A, oSz);
    }

    if (ret == 0) {
        o = out;
        oSz = inSz;

        B[0] = (byte)((authInSz > 0 ? 64 : 0)
                      + (8 * (((byte)authTagSz - 2) / 2))
                      + (lenSz - 1));
        for (i = 0; i < lenSz; i++) {
            if (mask && i >= wordSz)
                mask = 0x00;
            B[WC_AES_BLOCK_SIZE - 1 - i] = (byte)((inSz >> ((8 * i) & mask)) & mask);
        }

        ret = AesEncrypt_preFetchOpt(aes, B, A, &did_prefetches);
    }

    if (ret == 0) {
        if (authInSz > 0)
            ret = roll_auth(aes, authIn, authInSz, A);
    }
    if ((ret == 0) && (inSz > 0))
        ret = roll_x(aes, o, oSz, A);

    if (ret == 0) {
        B[0] = (byte)(lenSz - 1U);
        for (i = 0; i < lenSz; i++)
            B[WC_AES_BLOCK_SIZE - 1 - i] = 0;
        ret = AesEncrypt_preFetchOpt(aes, B, B, &did_prefetches);
    }

    if (ret == 0)
        xorbuf(A, B, authTagSz);

    if (ret == 0) {
        if (ConstantCompare(A, authTag, (int)authTagSz) != 0) {
            /* SP 800-38C section 6.2: do not reveal the payload on a failed
             * tag. */
            #if defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2) &&   \
                        defined(ACVP_VECTOR_TESTING)
            WOLFSSL_MSG("Preserve output for vector responses");
            #else
            if (inSz > 0)
                ForceZero(out, inSz);
            #endif
            ret = AES_CCM_AUTH_E;
        }
    }

    ForceZero(&ab, sizeof(ab));
    o = NULL;

#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(A, sizeof(ab.a));
    wc_MemZero_Check(B, sizeof(ab.b));
#endif

    VECTOR_REGISTERS_POP;

    return ret;
}

#endif /* HAVE_AES_DECRYPT */
#endif /* software CCM */

/* abstract functions that call lower level AESCCM functions */
#ifndef WC_NO_RNG

int wc_AesCcmSetNonce(Aes* aes, const byte* nonce, word32 nonceSz)
{
    int ret = 0;

    if (aes == NULL || nonce == NULL ||
        nonceSz < CCM_NONCE_MIN_SZ || nonceSz > CCM_NONCE_MAX_SZ) {

        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        XMEMCPY(aes->reg, nonce, nonceSz);
        aes->nonceSz = nonceSz;

        /* Invocation counter should be 2^61 */
        aes->invokeCtr[0] = 0;
        aes->invokeCtr[1] = 0xE0000000;
    }

    return ret;
}


int wc_AesCcmEncrypt_ex(Aes* aes, byte* out, const byte* in, word32 sz,
                        byte* ivOut, word32 ivOutSz,
                        byte* authTag, word32 authTagSz,
                        const byte* authIn, word32 authInSz)
{
    int ret = 0;

    if (aes == NULL || out == NULL ||
        (in == NULL && sz != 0) ||
        ivOut == NULL ||
        (authIn == NULL && authInSz != 0) ||
        (ivOutSz != aes->nonceSz)) {

        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        aes->invokeCtr[0]++;
        if (aes->invokeCtr[0] == 0) {
            aes->invokeCtr[1]++;
            if (aes->invokeCtr[1] == 0)
                ret = AES_CCM_OVERFLOW_E;
        }
    }

    if (ret == 0) {
        /* Keep the nonce being consumed in ivOut rather than aes->reg - see
         * wc_AesGcmEncrypt_ex() for why aes->reg is not a stable holder. */
        XMEMCPY(ivOut, aes->reg, aes->nonceSz);
        ret = wc_AesCcmEncrypt(aes, out, in, sz,
                               ivOut, aes->nonceSz,
                               authTag, authTagSz,
                               authIn, authInSz);
        /* Put the nonce back unconditionally - see wc_AesGcmEncrypt_ex(). */
        XMEMCPY(aes->reg, ivOut, aes->nonceSz);
        /* Advance past a nonce handed to a backend that defers the work - it
         * has been consumed even though the operation has not finished. */
        if (ret == 0 || ret == WC_NO_ERR_TRACE(WC_PENDING_E))
            IncCtr((byte*)aes->reg, aes->nonceSz);
    }

    return ret;
}

#endif /* WC_NO_RNG */

#endif /* HAVE_AESCCM */

#ifndef WC_NO_CONSTRUCTORS

#define AES_NEW_INIT_PLAIN  0
#ifdef WOLF_PRIVATE_KEY_ID
#define AES_NEW_INIT_ID     1
#define AES_NEW_INIT_LABEL  2
#endif

static Aes* _AesNew_common(void* heap, int devId, int *result_code,
                            int aesInitType, unsigned char* id,
                            int idLen, const char* label)
{
    int ret;
    Aes* aes = WC_ALLOC_AES(heap);
    if (aes == NULL) {
        ret = MEMORY_E;
    }
    else {
        switch (aesInitType) {
#ifdef WOLF_PRIVATE_KEY_ID
        case AES_NEW_INIT_ID:
            if (id == NULL || idLen == 0 || label != NULL) {
                ret = BAD_FUNC_ARG;
            }
            else {
                ret = wc_AesInit_Id(aes, id, idLen, heap, devId);
            }
            break;
        case AES_NEW_INIT_LABEL:
            if (label == NULL || id != NULL || idLen != 0) {
                ret = BAD_FUNC_ARG;
            }
            else {
                ret = wc_AesInit_Label(aes, label, heap, devId);
            }
            break;
#endif
        default:
            if (id != NULL || idLen != 0 || label != NULL) {
                ret = BAD_FUNC_ARG;
            }
            else {
                ret = wc_AesInit(aes, heap, devId);
            }
            break;
        }
        if (ret != 0) {
            WC_FREE_AES(aes, heap);
            aes = NULL;
        }
    }
    (void)aesInitType;
    (void)id;
    (void)idLen;
    (void)label;

    if (result_code != NULL) {
        *result_code = ret;
    }

    return aes;
}

Aes* wc_AesNew(void* heap, int devId, int *result_code)
{
    return _AesNew_common(heap, devId, result_code,
                          AES_NEW_INIT_PLAIN, NULL, 0, NULL);
}

#ifdef WOLF_PRIVATE_KEY_ID
Aes* wc_AesNew_Id(unsigned char* id, int len, void* heap, int devId,
                   int *result_code)
{
    return _AesNew_common(heap, devId, result_code,
                          AES_NEW_INIT_ID, id, len, NULL);
}

Aes* wc_AesNew_Label(const char* label, void* heap, int devId,
                      int *result_code)
{
    return _AesNew_common(heap, devId, result_code,
                          AES_NEW_INIT_LABEL, NULL, 0, label);
}
#endif /* WOLF_PRIVATE_KEY_ID */

int wc_AesDelete(Aes *aes, Aes** aes_p)
{
    void* heap;
    if (aes == NULL)
        return BAD_FUNC_ARG;
    heap = aes->heap;
    wc_AesFree(aes);
    WC_FREE_AES(aes, heap);
    if (aes_p != NULL)
        *aes_p = NULL;
    return 0;
}
#endif /* !WC_NO_CONSTRUCTORS */

/* Initialize Aes */
int wc_AesInit(Aes* aes, void* heap, int devId)
{
    int ret = 0;

    if (aes == NULL)
        return BAD_FUNC_ARG;
#ifdef WC_CTX_IS_ALIGNED
    if (!WC_CTX_IS_ALIGNED(aes, Aes))
        return BAD_ALIGN_E;
#endif

    XMEMSET(aes, 0, sizeof(*aes));

    aes->heap = heap;

#if defined(WOLF_CRYPTO_CB)
    aes->devId = devId;
    aes->devCtx = NULL;
#else
    (void)devId;
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_AES)
    ret = wolfAsync_DevCtxInit(&aes->asyncDev, WOLFSSL_ASYNC_MARKER_AES,
                                                        aes->heap, devId);
#elif defined(WOLFSSL_ASYNC_CRYPT) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_ASYNC_POLL)
    /* A crypto callback can still pend an op without an async context. */
    aes->asyncDev.cryptocbDevId = INVALID_DEVID;
#endif /* WOLFSSL_ASYNC_CRYPT */

#if defined(WOLFSSL_AFALG) || defined(WOLFSSL_AFALG_XILINX_AES)
    aes->alFd = WC_SOCK_NOTSET;
    aes->rdFd = WC_SOCK_NOTSET;
#endif
#if defined(WOLFSSL_DEVCRYPTO) && \
   (defined(WOLFSSL_DEVCRYPTO_AES) || defined(WOLFSSL_DEVCRYPTO_CBC))
    aes->ctx.cfd    = -1;
    aes->ctx.inited = 0;
#endif
#if defined(WOLFSSL_IMXRT_DCP)
    DCPAesInit(aes);
#endif

#if defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_AES)
    ret = wc_psa_aes_init(aes);
#endif

#ifdef WC_DEBUG_CIPHER_LIFECYCLE
    if (ret == 0)
        ret = wc_debug_CipherLifecycleInit(&aes->CipherLifecycleTag, aes->heap);
#endif

    return ret;
}

#ifdef WOLF_PRIVATE_KEY_ID
int  wc_AesInit_Id(Aes* aes, unsigned char* id, int len, void* heap, int devId)
{
    int ret = 0;

    if (aes == NULL || (id == NULL && len > 0))
        ret = BAD_FUNC_ARG;
    if (ret == 0 && (len < 0 || len > AES_MAX_ID_LEN))
        ret = BUFFER_E;

    if (ret == 0)
        ret = wc_AesInit(aes, heap, devId);
    if (ret == 0 && id != NULL && len != 0) {
        XMEMCPY(aes->id, id, (size_t)len);
        aes->idLen = len;
        aes->labelLen = 0;
        /* keyInstalled stays 0: the key lives on the device, not in the
         * software schedule. See the field comment in aes.h. */
    }

    return ret;
}

int wc_AesInit_Label(Aes* aes, const char* label, void* heap, int devId)
{
    int ret = 0;
    size_t labelLen = 0;

    if (aes == NULL || label == NULL)
        ret = BAD_FUNC_ARG;
    if (ret == 0) {
        labelLen = XSTRLEN(label);
        if (labelLen == 0 || labelLen > AES_MAX_LABEL_LEN)
            ret = BUFFER_E;
    }

    if (ret == 0)
        ret = wc_AesInit(aes, heap, devId);
    if (ret == 0) {
        XMEMCPY(aes->label, label, labelLen);
        aes->labelLen = (int)labelLen;
        aes->idLen = 0;
        /* keyInstalled stays 0: see wc_AesInit_Id() above. */
    }

    return ret;
}
#endif

/* Free Aes resources */
void wc_AesFree(Aes* aes)
{
    if (aes == NULL) {
        return;
    }
#ifdef WC_CTX_IS_ALIGNED
    if (!WC_CTX_IS_ALIGNED(aes, Aes)) {
        ForceZero(aes, sizeof(Aes));
        return;
    }
#endif

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_FREE)
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        int ret = wc_CryptoCb_Free(aes->devId, WC_ALGO_TYPE_CIPHER,
                                   WC_CIPHER_AES, 0, aes);
    #ifdef WOLF_CRYPTO_CB_AES_SETKEY
        aes->devCtx = NULL;  /* Clear device context handle */
    #endif
        /* If callback wants standard free, it can set devId to INVALID_DEVID.
         * Otherwise assume the callback handled cleanup, except for the key
         * and schedule held here. */
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
            ForceZero(aes, sizeof(Aes));
        #ifdef WOLFSSL_CHECK_MEM_ZERO
            wc_MemZero_Check(aes, sizeof(Aes));
        #endif
            return;
        }
        /* fall-through when unavailable */
    }
#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_FREE */

#ifdef WC_DEBUG_CIPHER_LIFECYCLE
    {
        int ret = wc_debug_CipherLifecycleFree(&aes->CipherLifecycleTag, aes->heap, 1);
        if (ret != 0)
            WOLFSSL_DEBUG_PRINTF("ERROR: wc_AesFree(): wc_debug_CipherLifecycleFree() returned %d.\n", ret);
    }
#endif

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_AES)
    wolfAsync_DevCtxFree(&aes->asyncDev, WOLFSSL_ASYNC_MARKER_AES);
#endif /* WOLFSSL_ASYNC_CRYPT */
#if defined(WOLFSSL_AFALG) || defined(WOLFSSL_AFALG_XILINX_AES)
    if (aes->rdFd > 0) { /* negative is error case */
        close(aes->rdFd);
        aes->rdFd = WC_SOCK_NOTSET;
    }
    if (aes->alFd > 0) {
        close(aes->alFd);
        aes->alFd = WC_SOCK_NOTSET;
    }
#endif /* WOLFSSL_AFALG */
#ifdef WOLFSSL_KCAPI_AES
    ForceZero((byte*)aes->devKey, AES_MAX_KEY_SIZE/WOLFSSL_BIT_SIZE);
    if (aes->init == 1) {
        kcapi_cipher_destroy(aes->handle);
    }
    aes->init = 0;
    aes->handle = NULL;
#endif
#if defined(WOLFSSL_DEVCRYPTO) && \
    (defined(WOLFSSL_DEVCRYPTO_AES) || defined(WOLFSSL_DEVCRYPTO_CBC))
    wc_DevCryptoFree(&aes->ctx);
#endif
#if defined(WOLF_CRYPTO_CB) || (defined(WOLFSSL_DEVCRYPTO) && \
    (defined(WOLFSSL_DEVCRYPTO_AES) || defined(WOLFSSL_DEVCRYPTO_CBC))) || \
    (defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_AES))
    ForceZero((byte*)aes->devKey, AES_MAX_KEY_SIZE/WOLFSSL_BIT_SIZE);
#endif
#if defined(WOLFSSL_IMXRT_DCP)
    DCPAesFree(aes);
#endif
#if defined(WOLFSSL_AESGCM_STREAM) && defined(WOLFSSL_SMALL_STACK) && \
    !defined(WOLFSSL_AESNI)
    if (aes->streamData != NULL) {
        ForceZero(aes->streamData, aes->streamData_sz);
        XFREE(aes->streamData, aes->heap, DYNAMIC_TYPE_AES);
        aes->streamData = NULL;
    }
#endif

#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_CRYPT)
    if (aes->useSWCrypt == 0) {
        se050_aes_free(aes);
    }
#endif
#if defined(WOLFSSL_MICROCHIP_TA100) && defined(WOLFSSL_MICROCHIP_AESGCM)
    wc_Microchip_aes_free(aes);
#endif
#if defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_AES)
    wc_psa_aes_free(aes);
#endif

#ifdef WOLFSSL_MAXQ10XX_CRYPTO
    wc_MAXQ10XX_AesFree(aes);
#endif

#if ((defined(WOLFSSL_RENESAS_FSPSM_TLS) || \
    defined(WOLFSSL_RENESAS_FSPSM_CRYPTONLY)) && \
    !defined(NO_WOLFSSL_RENESAS_FSPSM_AES))
    wc_fspsm_Aesfree(aes);
#endif

    ForceZero(aes, sizeof(Aes));

#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(aes, sizeof(Aes));
#endif
}

int wc_AesGetKeySize(Aes* aes, word32* keySize)
{
    int ret = 0;

    if (aes == NULL || keySize == NULL) {
        return BAD_FUNC_ARG;
    }

#if defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_AES)
    return wc_psa_aes_get_key_size(aes, keySize);
#endif
#ifdef WOLF_CRYPTO_CB
    /* A key a crypto callback device owns has a length but no rounds. */
    if ((aes->rounds == 0) && (aes->keylen != 0)) {
        *keySize = (word32)aes->keylen;
        return 0;
    }
#endif
    switch (aes->rounds) {
#ifdef WOLFSSL_AES_128
    case 10:
        *keySize = 16;
        break;
#endif
#ifdef WOLFSSL_AES_192
    case 12:
        *keySize = 24;
        break;
#endif
#ifdef WOLFSSL_AES_256
    case 14:
        *keySize = 32;
        break;
#endif
    default:
        *keySize = 0;
        ret = BAD_FUNC_ARG;
    }

    return ret;
}

#endif /* !WOLFSSL_TI_CRYPT */

/* the earlier do-nothing default definitions for VECTOR_REGISTERS_{PUSH,POP}
 * are missed when WOLFSSL_TI_CRYPT or WOLFSSL_ARMASM.
 */
#ifndef VECTOR_REGISTERS_PUSH
    #define VECTOR_REGISTERS_PUSH { WC_DO_NOTHING
#endif
#ifndef VECTOR_REGISTERS_POP
    #define VECTOR_REGISTERS_POP } WC_DO_NOTHING
#endif

#ifdef HAVE_AES_ECB
#if defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_AES) && \
        !defined(WOLFSSL_QNX_CAAM)
    /* implemented in wolfcrypt/src/port/caam/caam_aes.c */

#elif defined(WOLFSSL_AFALG)
    /* implemented in wolfcrypt/src/port/af_alg/afalg_aes.c */
    #define _AesEcbEncrypt(aes, out, in, sz) wc_AesEcbEncrypt(aes, out, in, sz)
    #ifdef HAVE_AES_DECRYPT
        #define _AesEcbDecrypt(aes, out, in, sz) \
                                            wc_AesEcbDecrypt(aes, out, in, sz)
    #endif

#elif defined(WOLFSSL_DEVCRYPTO_AES)
    /* implemented in wolfcrypt/src/port/devcrypt/devcrypto_aes.c */

#elif defined(WOLFSSL_NXP_HASHCRYPT_AES)
    /* implemented in wolfcrypt/src/port/nxp/hashcrypt_port.c */

#elif defined(WOLFSSL_SILABS_SE_ACCEL)
    /* implemented in wolfcrypt/src/port/silabs/silabs_aes.c */

#elif defined(MAX3266X_AES)

int wc_AesEcbEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    int status;
    word32 keySize;

    if ((in == NULL) || (out == NULL) || (aes == NULL))
        return BAD_FUNC_ARG;
    if (!WC_AES_KEY_IS_SET(aes))
        return MISSING_KEY;

    status = wc_AesGetKeySize(aes, &keySize);
    if (status != 0) {
        return status;
    }

    status = wc_MXC_TPU_AesEncrypt(in, (byte*)aes->reg, (byte*)aes->key,
                                        MXC_TPU_MODE_ECB, sz, out, keySize);

    return status;
}

#ifdef HAVE_AES_DECRYPT
int wc_AesEcbDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    int status;
    word32 keySize;

    if ((in == NULL) || (out == NULL) || (aes == NULL))
        return BAD_FUNC_ARG;
    if (!WC_AES_KEY_IS_SET(aes))
        return MISSING_KEY;

    status = wc_AesGetKeySize(aes, &keySize);
    if (status != 0) {
        return status;
    }

    status = wc_MXC_TPU_AesDecrypt(in, (byte*)aes->reg, (byte*)aes->key,
                                        MXC_TPU_MODE_ECB, sz, out, keySize);

    return status;
}
#endif /* HAVE_AES_DECRYPT */

#elif defined(WOLFSSL_SCE) && !defined(WOLFSSL_SCE_NO_AES)

/* Software AES - ECB */
int wc_AesEcbEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    if ((in == NULL) || (out == NULL) || (aes == NULL))
        return BAD_FUNC_ARG;

    return AES_ECB_encrypt(aes, in, out, sz);
}


int wc_AesEcbDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    if ((in == NULL) || (out == NULL) || (aes == NULL))
        return BAD_FUNC_ARG;

    return AES_ECB_decrypt(aes, in, out, sz);
}

#elif defined(WOLFSSL_PSOC6_CRYPTO)

int wc_AesEcbEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    if ((in == NULL) || (out == NULL) || (aes == NULL))
        return BAD_FUNC_ARG;
    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }

    return wc_Psoc6_Aes_EcbEncrypt(aes, out, in, sz);
}

#define _AesEcbEncrypt(aes, out, in, sz) wc_AesEcbEncrypt(aes, out, in, sz)

#ifdef HAVE_AES_DECRYPT
int wc_AesEcbDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    if ((in == NULL) || (out == NULL) || (aes == NULL))
        return BAD_FUNC_ARG;
    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }

    return wc_Psoc6_Aes_EcbDecrypt(aes, out, in, sz);
}

#define _AesEcbDecrypt(aes, out, in, sz) wc_AesEcbDecrypt(aes, out, in, sz)
#endif /* HAVE_AES_DECRYPT */

#else

/* Software AES - ECB */
static WARN_UNUSED_RESULT int _AesEcbEncrypt(
    Aes* aes, byte* out, const byte* in, word32 sz)
{
    int ret = 0;

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_AesEcbEncrypt(aes, out, in, sz);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        ret = 0;
        /* fall-through when unavailable */
    }
#endif
#ifdef WOLF_CRYPTO_CB_ONLY_AES
    /* No software fallback: the per-block loop below would only re-invoke
     * cryptocb ECB and propagate UNAVAILABLE; short-circuit instead. */
    return NO_VALID_DEVID;
#endif
#ifdef WOLFSSL_IMXRT_DCP
    if (aes->keylen == 16)
        return DCPAesEcbEncrypt(aes, out, in, sz);
#endif

    /* Software key schedule required from here on. */
    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }

#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_CRYPT)
    /* The key is only on the SE050, so there is no software schedule. */
    if (aes->useSWCrypt == 0) {
        return se050_aes_crypt(aes, in, out, sz, AES_ENCRYPTION,
                               kAlgorithm_SSS_AES_ECB);
    }
#endif

    VECTOR_REGISTERS_PUSH;

#if defined(WOLFSSL_RISCV_ASM)
    AES_encrypt_blocks_RISCV64(in, out, sz, (byte*)aes->key, (int)aes->rounds);
#elif !defined(__aarch64__) && defined(WC_AES_USE_ARMASM)
#ifdef WOLFSSL_ARM32_AES_DISPATCH
    if (aes->use_aes_hw_crypto) {
        ret = AES_encrypt_blocks_AARCH32(in, out, sz, (byte*)aes->key,
            (int)aes->rounds);
    }
    else {
        AES_ECB_encrypt(in, out, sz, (const unsigned char*)aes->key,
            aes->rounds);
    }
#elif !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
    {
        ret = AES_encrypt_blocks_AARCH32(in, out, sz, (byte*)aes->key,
            (int)aes->rounds);
    }
#else
    AES_ECB_encrypt(in, out, sz, (const unsigned char*)aes->key, aes->rounds);
#endif
#elif defined(__aarch64__) && defined(WC_AES_USE_ARMASM)
#if !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
    if (aes->use_aes_hw_crypto) {
        AES_encrypt_blocks_AARCH64(in, out, sz, (byte*)aes->key,
            (int)aes->rounds);
    }
    else
#endif
#if !defined(WOLFSSL_ARMASM_NO_NEON)
#ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
    if (sz >= 32)
#endif
    {
        AES_ECB_encrypt_NEON(in, out, sz, (const unsigned char*)aes->key,
            aes->rounds);
    }
#ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
    else
#endif
#endif
#ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
    {
        AES_ECB_encrypt(in, out, sz, (const unsigned char*)aes->key,
            aes->rounds);
    }
#endif
#elif (defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
    AES_ECB_encrypt(in, out, sz, (const unsigned char*)aes->key, aes->rounds);
    ret = 0;
#else
#ifdef WOLFSSL_AESNI
    if (aes->use_aesni) {
    #ifdef WOLFSSL_X86_64_BUILD
        AesEcbEncryptBlocks(in, out, sz, (byte*)aes->key, (int)aes->rounds);
    #else
        AES_ECB_encrypt_AESNI(in, out, sz, (byte*)aes->key, (int)aes->rounds);
    #endif
    }
    else
#endif
    {
#if defined(NEED_AES_TABLES)
        AesEncryptBlocks_C(aes, in, out, sz);
#else
        word32 i;
#ifdef WC_AES_HAVE_PREFETCH_ARG
        int did_prefetches = 0;
#endif

        for (i = 0; i < sz; i += WC_AES_BLOCK_SIZE) {
            ret = AesEncrypt_preFetchOpt(aes, in, out, &did_prefetches);
            if (ret != 0)
                break;
            in += WC_AES_BLOCK_SIZE;
            out += WC_AES_BLOCK_SIZE;
        }
#endif
    }
#endif

    VECTOR_REGISTERS_POP;

    return ret;
}

#ifdef HAVE_AES_DECRYPT
static WARN_UNUSED_RESULT int _AesEcbDecrypt(
    Aes* aes, byte* out, const byte* in, word32 sz)
{
    int ret = 0;

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_AesEcbDecrypt(aes, out, in, sz);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        ret = 0;
        /* fall-through when unavailable */
    }
#endif
#ifdef WOLF_CRYPTO_CB_ONLY_AES
    return NO_VALID_DEVID;
#endif
#ifdef WOLFSSL_IMXRT_DCP
    if (aes->keylen == 16)
        return DCPAesEcbDecrypt(aes, out, in, sz);
#endif

    /* Software key schedule required from here on. */
    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }

#if defined(WOLFSSL_SE050) && defined(WOLFSSL_SE050_CRYPT)
    /* The key is only on the SE050, so there is no software schedule. */
    if (aes->useSWCrypt == 0) {
        return se050_aes_crypt(aes, in, out, sz, AES_DECRYPTION,
                               kAlgorithm_SSS_AES_ECB);
    }
#endif

    VECTOR_REGISTERS_PUSH;

#if defined(WOLFSSL_RISCV_ASM)
    AES_decrypt_blocks_RISCV64(in, out, sz, (byte*)aes->key, (int)aes->rounds);
#elif !defined(__aarch64__) && defined(WC_AES_USE_ARMASM)
#ifdef WOLFSSL_ARM32_AES_DISPATCH
    if (aes->use_aes_hw_crypto) {
        ret = AES_decrypt_blocks_AARCH32(in, out, sz, (byte*)aes->key,
            (int)aes->rounds);
    }
    else {
        AES_ECB_decrypt(in, out, sz, (const unsigned char*)aes->key,
            aes->rounds);
    }
#elif !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
    {
        ret = AES_decrypt_blocks_AARCH32(in, out, sz, (byte*)aes->key,
            (int)aes->rounds);
    }
#else
    AES_ECB_decrypt(in, out, sz, (const unsigned char*)aes->key, aes->rounds);
#endif
#elif defined(__aarch64__) && defined(WC_AES_USE_ARMASM)
#if !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
    if (aes->use_aes_hw_crypto) {
        AES_decrypt_blocks_AARCH64(in, out, sz, (byte*)aes->key,
            (int)aes->rounds);
    }
    else
#endif
#if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON)
#ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
    if (sz >= 64)
#endif
    {
        AES_ECB_decrypt_NEON(in, out, sz, (const unsigned char*)aes->key,
            aes->rounds);
    }
#ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
    else
#endif
#endif
#ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
    {
        AES_ECB_decrypt(in, out, sz, (const unsigned char*)aes->key,
            aes->rounds);
    }
#endif
#elif (defined(WOLFSSL_PPC64_ASM) || defined(WOLFSSL_PPC32_ASM))
    AES_ECB_decrypt(in, out, sz, (const unsigned char*)aes->key, aes->rounds);
    ret = 0;
#else
#ifdef WOLFSSL_AESNI
    if (aes->use_aesni) {
    #ifdef WOLFSSL_X86_64_BUILD
        AesEcbDecryptBlocks(in, out, sz, (byte*)aes->key, (int)aes->rounds);
    #else
        AES_ECB_decrypt_AESNI(in, out, sz, (byte*)aes->key, (int)aes->rounds);
    #endif
    }
    else
#endif
    {
#if defined(NEED_AES_TABLES)
        AesDecryptBlocks_C(aes, in, out, sz);
#else
        word32 i;

        for (i = 0; i < sz; i += WC_AES_BLOCK_SIZE) {
            ret = wc_AesDecryptDirect(aes, out, in);
            if (ret != 0)
                break;
            in += WC_AES_BLOCK_SIZE;
            out += WC_AES_BLOCK_SIZE;
        }
#endif
    }
#endif

    VECTOR_REGISTERS_POP;

    return ret;
}
#endif

int wc_AesEcbEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    if ((in == NULL) || (out == NULL) || (aes == NULL))
      return BAD_FUNC_ARG;
    if ((sz % WC_AES_BLOCK_SIZE) != 0) {
        return BAD_LENGTH_E;
    }

    return _AesEcbEncrypt(aes, out, in, sz);
}

#ifdef HAVE_AES_DECRYPT
int wc_AesEcbDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    if ((in == NULL) || (out == NULL) || (aes == NULL))
      return BAD_FUNC_ARG;
    if ((sz % WC_AES_BLOCK_SIZE) != 0) {
        return BAD_LENGTH_E;
    }

    return _AesEcbDecrypt(aes, out, in, sz);
}
#endif /* HAVE_AES_DECRYPT */
#endif
#endif /* HAVE_AES_ECB */

#if defined(WOLFSSL_AES_CFB)

#if defined(WOLFSSL_NXP_HASHCRYPT_AES)
    /* implemented in wolfcrypt/src/port/nxp/hashcrypt_port.c */

#elif defined(WOLFSSL_PSOC6_CRYPTO)

int wc_AesCfbEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    if (aes == NULL)
        return BAD_FUNC_ARG;
    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }
    return wc_Psoc6_Aes_CfbEncrypt(aes, out, in, sz);
}

#ifdef HAVE_AES_DECRYPT
int wc_AesCfbDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    if (aes == NULL)
        return BAD_FUNC_ARG;
    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }
    return wc_Psoc6_Aes_CfbDecrypt(aes, out, in, sz);
}
#endif /* HAVE_AES_DECRYPT */

#else
/* Feedback AES mode
 *
 * aes structure holding key to use for encryption
 * out buffer to hold result of encryption (must be at least as large as input
 *     buffer)
 * in  buffer to encrypt
 * sz  size of input buffer
 * mode flag to specify AES mode
 *
 * returns 0 on success and negative error values on failure
 */
/* Software AES - CFB Encrypt */
static WARN_UNUSED_RESULT int AesCfbEncrypt_C(Aes* aes, byte* out,
    const byte* in, word32 sz)
{
    int ret = 0;
    word32 processed;
#ifdef WC_AES_HAVE_PREFETCH_ARG
    int did_prefetches = 0;
#endif

    if ((aes == NULL) || (out == NULL) || (in == NULL)) {
        return BAD_FUNC_ARG;
    }
    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }
    if (sz == 0) {
        return 0;
    }

    if (aes->left > 0) {
        /* consume any unused bytes left in aes->tmp */
        processed = min(aes->left, sz);
        xorbufout(out, in, (byte*)aes->tmp + WC_AES_BLOCK_SIZE - aes->left,
            processed);
        XMEMCPY((byte*)aes->reg + WC_AES_BLOCK_SIZE - aes->left, out,
            processed);
        aes->left -= processed;
        out += processed;
        in += processed;
        sz -= processed;
    }

    VECTOR_REGISTERS_PUSH;

    while (sz >= WC_AES_BLOCK_SIZE) {
        ret = AesEncrypt_preFetchOpt(aes, (byte*)aes->reg, (byte*)aes->reg,
                                        &did_prefetches);
        if (ret != 0) {
            break;
        }
        xorbuf((byte*)aes->reg, in, WC_AES_BLOCK_SIZE);
        XMEMCPY(out, aes->reg, WC_AES_BLOCK_SIZE);
        out += WC_AES_BLOCK_SIZE;
        in  += WC_AES_BLOCK_SIZE;
        sz  -= WC_AES_BLOCK_SIZE;
    }

    /* encrypt left over data */
    if ((ret == 0) && sz) {
        ret = AesEncrypt_preFetchOpt(aes, (byte*)aes->reg, (byte*)aes->tmp,
                                     &did_prefetches);
        if (ret == 0) {
            xorbufout(out, in, aes->tmp, sz);
            XMEMCPY(aes->reg, out, sz);
            aes->left = WC_AES_BLOCK_SIZE - sz;
        }
    }

    VECTOR_REGISTERS_POP;

    return ret;
}


#if defined(HAVE_AES_DECRYPT)
/* CFB 128
 *
 * aes structure holding key to use for decryption
 * out buffer to hold result of decryption (must be at least as large as input
 *     buffer)
 * in  buffer to decrypt
 * sz  size of input buffer
 *
 * returns 0 on success and negative error values on failure
 */
/* Software AES - CFB Decrypt */
static WARN_UNUSED_RESULT int AesCfbDecrypt_C(Aes* aes, byte* out,
    const byte* in, word32 sz, byte mode)
{
    int ret = 0;
    word32 processed;
#ifdef WC_AES_HAVE_PREFETCH_ARG
    int did_prefetches = 0;
#endif
#ifndef WC_AES_CFB_DEC_BUF_BLOCKS
    #define WC_AES_CFB_DEC_BUF_BLOCKS 32
#elif WC_AES_CFB_DEC_BUF_BLOCKS < 2
    #error Invalid WC_AES_CFB_DEC_BUF_BLOCKS
#endif
#ifdef WOLFSSL_SMALL_STACK
    byte *tmp = NULL;
#endif

    (void)mode;

    if ((aes == NULL) || (out == NULL) || (in == NULL)) {
        return BAD_FUNC_ARG;
    }
    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }
    if (sz == 0) {
        return 0;
    }

    if (aes->left > 0) {
        /* consume any unused bytes left in aes->tmp */
        processed = min(aes->left, sz);
        /* copy input over to aes->reg */
        XMEMCPY((byte*)aes->reg + WC_AES_BLOCK_SIZE - aes->left, in, processed);
        xorbufout(out, in, (byte*)aes->tmp + WC_AES_BLOCK_SIZE - aes->left,
            processed);
        aes->left -= processed;
        out += processed;
        in += processed;
        sz -= processed;
    }

#if defined(WOLFSSL_SMALL_STACK) && defined(HAVE_AES_ECB) &&    \
    !defined(WOLFSSL_PIC32MZ_CRYPT) &&                          \
    (defined(USE_INTEL_SPEEDUP) || defined(WOLFSSL_ARMASM))
    /* Only suffer the heap overhead if sz is enough to warrant it.
     *
     * Allocate the working buffer before suspending interrupts, so that we can
     * allocate with regular GFP_KERNEL.
     */
    if (sz >= WC_AES_CFB_DEC_BUF_BLOCKS * WC_AES_BLOCK_SIZE)
        tmp = (byte *)XMALLOC(WC_AES_CFB_DEC_BUF_BLOCKS * WC_AES_BLOCK_SIZE, NULL, DYNAMIC_TYPE_AES);

    VECTOR_REGISTERS_PUSH2(XFREE(tmp, NULL, DYNAMIC_TYPE_AES););
#else
    VECTOR_REGISTERS_PUSH;
#endif

    #if defined(HAVE_AES_ECB) && \
        !defined(WOLFSSL_PIC32MZ_CRYPT) && \
        (defined(USE_INTEL_SPEEDUP) || defined(WOLFSSL_ARMASM))
#ifdef WOLFSSL_SMALL_STACK
    if (tmp != NULL)
#endif
    {
#ifndef WOLFSSL_SMALL_STACK
        ALIGN16 byte tmp[WC_AES_CFB_DEC_BUF_BLOCKS * WC_AES_BLOCK_SIZE];
#endif
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("AesCfbDecrypt_C tmp", tmp,
            WC_AES_CFB_DEC_BUF_BLOCKS * WC_AES_BLOCK_SIZE);
#endif
        if (sz >= 2 * WC_AES_BLOCK_SIZE) {
            /* CFB-decrypt keystream block i is E(C_{i-1}): block 0 uses the
             * feedback register, block i>=1 uses the previous cipher block.  So
             * ECB the ciphertext straight out of 'in' (no shift-copy) to get
             * E(C_0..C_{n-1}), XOR block i with the (i-1)th ECB output, and
             * carry E(C_{n-1}) as the next chunk's block-0 keystream - E(reg)
             * is computed only once here. */
            ALIGN16 byte ks[WC_AES_BLOCK_SIZE];
        #ifdef WOLFSSL_CHECK_MEM_ZERO
            wc_MemZero_Add("AesCfbDecrypt_C ks", ks, sizeof(ks));
        #endif
            ret = AesEncrypt_preFetchOpt(aes, (byte*)aes->reg, ks,
                                         &did_prefetches);
            while ((ret == 0) && (sz >= 2 * WC_AES_BLOCK_SIZE)) {
                word32 blocks = sz / WC_AES_BLOCK_SIZE;
                word32 nbytes;
                if (blocks > WC_AES_CFB_DEC_BUF_BLOCKS)
                    blocks = WC_AES_CFB_DEC_BUF_BLOCKS;
                nbytes = blocks * WC_AES_BLOCK_SIZE;
                /* tmp[i] = E(C_i) from the input, already inside
                 * VECTOR_REGISTERS_PUSH. */
            #if defined(WOLFSSL_AESNI) && defined(WOLFSSL_X86_64_BUILD)
                if (aes->use_aesni) {
                    AesEcbEncryptBlocks(in, tmp, nbytes, (byte*)aes->key,
                                        (int)aes->rounds);
                }
                else
            #endif
                {
                    ret = wc_AesEcbEncrypt(aes, tmp, in, nbytes);
                    if (ret != 0)
                        break;
                }
                /* Feedback for the tail = last cipher block; save it before the
                 * XOR can overwrite 'in' (in == out case). */
                XMEMCPY((byte*)aes->reg, in + nbytes - WC_AES_BLOCK_SIZE,
                        WC_AES_BLOCK_SIZE);
                /* P_0 = C_0 ^ E(feedback); P_i = C_i ^ E(C_{i-1}) =
                 *       C_i ^ tmp[i-1]. */
                xorbufout(out, in, ks, WC_AES_BLOCK_SIZE);
                xorbufout(out + WC_AES_BLOCK_SIZE, in + WC_AES_BLOCK_SIZE, tmp,
                          nbytes - WC_AES_BLOCK_SIZE);
                /* Carry E(last cipher block) as the next chunk's block-0 KS. */
                XMEMCPY(ks, tmp + nbytes - WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);
                out += nbytes;
                in  += nbytes;
                sz  -= nbytes;
            }
            ForceZero(ks, WC_AES_BLOCK_SIZE);
        #ifdef WOLFSSL_CHECK_MEM_ZERO
            wc_MemZero_Check(ks, sizeof(ks));
        #endif
        }
#ifndef WOLFSSL_SMALL_STACK
        ForceZero(tmp, sizeof(tmp));
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(tmp, sizeof(tmp));
    #endif
#endif
    }
    #endif
    while (sz >= WC_AES_BLOCK_SIZE) {
        ret = AesEncrypt_preFetchOpt(aes, (byte*)aes->reg, (byte*)aes->tmp,
                                        &did_prefetches);
        if (ret != 0) {
            break;
        }
        XMEMCPY((byte*)aes->reg, in, WC_AES_BLOCK_SIZE);
        xorbufout(out, in, (byte*)aes->tmp, WC_AES_BLOCK_SIZE);
        out += WC_AES_BLOCK_SIZE;
        in  += WC_AES_BLOCK_SIZE;
        sz  -= WC_AES_BLOCK_SIZE;
    }

    /* decrypt left over data */
    if ((ret == 0) && sz) {
        ret = AesEncrypt_preFetchOpt(aes, (byte*)aes->reg, (byte*)aes->tmp,
                                        &did_prefetches);
        if (ret == 0) {
            XMEMCPY(aes->reg, in, sz);
            xorbufout(out, in, aes->tmp, sz);
            aes->left = WC_AES_BLOCK_SIZE - sz;
        }
    }

    VECTOR_REGISTERS_POP;

#ifdef WOLFSSL_SMALL_STACK
    /* Free tmp after restoring interrupts, so that GFP_KERNEL is usable. */
    if (tmp != NULL) {
        ForceZero(tmp, WC_AES_CFB_DEC_BUF_BLOCKS * WC_AES_BLOCK_SIZE);
    }
    XFREE(tmp, NULL, DYNAMIC_TYPE_AES);
#endif

    return ret;
}
#endif /* HAVE_AES_DECRYPT */

/* CFB 128
 *
 * aes structure holding key to use for encryption
 * out buffer to hold result of encryption (must be at least as large as input
 *     buffer)
 * in  buffer to encrypt
 * sz  size of input buffer
 *
 * returns 0 on success and negative error values on failure
 */
/* Software AES - CFB Encrypt */
int wc_AesCfbEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
#ifdef WOLF_CRYPTO_CB
    if (aes == NULL)
        return BAD_FUNC_ARG;
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        int crypto_cb_ret = wc_CryptoCb_AesCfbEncrypt(aes, out, in, sz);
        if (crypto_cb_ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return crypto_cb_ret;
        /* fall-through when unavailable */
    }
#endif
    return AesCfbEncrypt_C(aes, out, in, sz);
}


#ifdef HAVE_AES_DECRYPT
/* CFB 128
 *
 * aes structure holding key to use for decryption
 * out buffer to hold result of decryption (must be at least as large as input
 *     buffer)
 * in  buffer to decrypt
 * sz  size of input buffer
 *
 * returns 0 on success and negative error values on failure
 */
/* Software AES - CFB Decrypt */
int wc_AesCfbDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
#ifdef WOLF_CRYPTO_CB
    if (aes == NULL)
        return BAD_FUNC_ARG;
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        int crypto_cb_ret = wc_CryptoCb_AesCfbDecrypt(aes, out, in, sz);
        if (crypto_cb_ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return crypto_cb_ret;
        /* fall-through when unavailable */
    }
#endif
    return AesCfbDecrypt_C(aes, out, in, sz, AES_CFB_MODE);
}
#endif /* HAVE_AES_DECRYPT */
#endif /* WOLFSSL_PSOC6_CRYPTO */

#ifndef WOLFSSL_NO_AES_CFB_1_8
/* shift the whole WC_AES_BLOCK_SIZE array left by 8 or 1 bits */
static void shiftLeftArray(byte* ary, byte shift)
{
    int i;

    if (shift == WOLFSSL_BIT_SIZE) {
        /* shifting over by 8 bits */
        for (i = 0; i < WC_AES_BLOCK_SIZE - 1; i++) {
            ary[i] = ary[i+1];
        }
        ary[i] = 0;
    }
    else {
        /* shifting over by 7 or less bits.  WC_OCTET on the stores: a (byte)
         * cast does not drop bits shifted past bit 7 where CHAR_BIT != 8, so
         * cells would exceed 0xFF and corrupt the feedback register. */
        for (i = 0; i < WC_AES_BLOCK_SIZE - 1; i++) {
            byte carry = (byte)(ary[i+1] & (0XFF << (WOLFSSL_BIT_SIZE - shift)));
            carry = (byte)(carry >> (WOLFSSL_BIT_SIZE - shift));
            ary[i] = WC_OCTET((ary[i] << shift) + carry);
        }
        ary[i] = WC_OCTET(ary[i] << shift);
    }
}


/* returns 0 on success and negative values on failure */
static WARN_UNUSED_RESULT int wc_AesFeedbackCFB8(
    Aes* aes, byte* out, const byte* in, word32 sz, byte dir)
{
    byte *pt;
    int ret = 0;
#ifdef WC_AES_HAVE_PREFETCH_ARG
    int did_prefetches = 0;
#endif

    if (aes == NULL || out == NULL || in == NULL) {
        return BAD_FUNC_ARG;
    }

    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }
    if (sz == 0) {
        return 0;
    }

    VECTOR_REGISTERS_PUSH;

    while (sz > 0) {
        ret = AesEncrypt_preFetchOpt(aes, (byte*)aes->reg, (byte*)aes->tmp,
                                        &did_prefetches);
        if (ret != 0)
            break;
        if (dir == AES_DECRYPTION) {
            pt = (byte*)aes->reg;

            /* LSB + CAT */
            shiftLeftArray(pt, WOLFSSL_BIT_SIZE);
            pt[WC_AES_BLOCK_SIZE - 1] = in[0];
        }

        /* MSB + XOR */
    #ifdef BIG_ENDIAN_ORDER
        ByteReverseWords(aes->tmp, aes->tmp, WC_AES_BLOCK_SIZE);
    #endif
        out[0] = (byte)(aes->tmp[0] ^ in[0]);
        if (dir == AES_ENCRYPTION) {
            pt = (byte*)aes->reg;

            /* LSB + CAT */
            shiftLeftArray(pt, WOLFSSL_BIT_SIZE);
            pt[WC_AES_BLOCK_SIZE - 1] = out[0];
        }

        out += 1;
        in  += 1;
        sz  -= 1;
    }

    VECTOR_REGISTERS_POP;

    return ret;
}


/* returns 0 on success and negative values on failure */
static WARN_UNUSED_RESULT int wc_AesFeedbackCFB1(
    Aes* aes, byte* out, const byte* in, word32 sz, byte dir)
{
    byte tmp;
    byte cur = 0; /* hold current work in order to handle inline in=out */
    byte* pt;
    int bit = 7;
    int ret = 0;
#ifdef WC_AES_HAVE_PREFETCH_ARG
    int did_prefetches = 0;
#endif

    if (aes == NULL || out == NULL || in == NULL) {
        return BAD_FUNC_ARG;
    }

    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }
    if (sz == 0) {
        return 0;
    }

    VECTOR_REGISTERS_PUSH;

    while (sz > 0) {
        ret = AesEncrypt_preFetchOpt(aes, (byte*)aes->reg, (byte*)aes->tmp,
                                        &did_prefetches);
        if (ret != 0)
            break;
        if (dir == AES_DECRYPTION) {
            pt = (byte*)aes->reg;

            /* LSB + CAT */
            tmp = (byte)((0X01U << bit) & in[0]);
            tmp = (byte)(tmp >> bit);
            tmp &= 0x01;
            shiftLeftArray((byte*)aes->reg, 1);
            pt[WC_AES_BLOCK_SIZE - 1] |= tmp;
        }

        /* MSB  + XOR */
        tmp = (byte)((0X01U << bit) & in[0]);
        pt = (byte*)aes->tmp;
        tmp = (byte)((pt[0] >> 7) ^ (tmp >> bit));
        tmp &= 0x01;
        cur = (byte)(cur | (tmp << bit));


        if (dir == AES_ENCRYPTION) {
            pt = (byte*)aes->reg;

            /* LSB + CAT */
            shiftLeftArray((byte*)aes->reg, 1);
            pt[WC_AES_BLOCK_SIZE - 1] |= tmp;
        }

        bit--;
        if (bit < 0) {
            out[0] = cur;
            out += 1;
            in  += 1;
            sz  -= 1;
            bit = 7U;
            cur = 0;
        }
        else {
            sz -= 1;
        }
    }

    if (ret == 0) {
        if (bit < 7) {
            out[0] = cur;
        }
    }

    VECTOR_REGISTERS_POP;

    return ret;
}


/* CFB 1
 *
 * aes structure holding key to use for encryption
 * out buffer to hold result of encryption (must be at least as large as input
 *     buffer)
 * in  buffer to encrypt (packed to left, i.e. 101 is 0x90)
 * sz  number of bits to process, e.g. 1 processes one bit and 8 one byte;
 *     in and out must hold at least (sz + 7) / 8 bytes
 *
 * returns 0 on success and negative values on failure
 */
int wc_AesCfb1Encrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    return wc_AesFeedbackCFB1(aes, out, in, sz, AES_ENCRYPTION);
}


/* CFB 8
 *
 * aes structure holding key to use for encryption
 * out buffer to hold result of encryption (must be at least as large as input
 *     buffer)
 * in  buffer to encrypt
 * sz  size of input buffer
 *
 * returns 0 on success and negative values on failure
 */
int wc_AesCfb8Encrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    return wc_AesFeedbackCFB8(aes, out, in, sz, AES_ENCRYPTION);
}
#ifdef HAVE_AES_DECRYPT

/* CFB 1
 *
 * aes structure holding key to use for encryption
 * out buffer to hold result of encryption (must be at least as large as input
 *     buffer)
 * in  buffer to decrypt (packed to left, i.e. 101 is 0x90)
 * sz  number of bits to process, e.g. 1 processes one bit and 8 one byte;
 *     in and out must hold at least (sz + 7) / 8 bytes
 *
 * returns 0 on success and negative values on failure
 */
int wc_AesCfb1Decrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    return wc_AesFeedbackCFB1(aes, out, in, sz, AES_DECRYPTION);
}


/* CFB 8
 *
 * aes structure holding key to use for encryption
 * out buffer to hold result of encryption (must be at least as large as input
 *     buffer)
 * in  buffer to encrypt
 * sz  size of input buffer
 *
 * returns 0 on success and negative values on failure
 */
int wc_AesCfb8Decrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    return wc_AesFeedbackCFB8(aes, out, in, sz, AES_DECRYPTION);
}
#endif /* HAVE_AES_DECRYPT */
#endif /* !WOLFSSL_NO_AES_CFB_1_8 */
#endif /* WOLFSSL_AES_CFB */

#ifdef WOLFSSL_AES_OFB
#ifdef WOLFSSL_NXP_HASHCRYPT_AES
    /* implemented in wolfcrypt/src/port/nxp/hashcrypt_port.c */

#else /* software */
/* OFB AES mode
 *
 * aes structure holding key to use for encryption
 * out buffer to hold result of encryption (must be at least as large as input
 *     buffer)
 * in  buffer to encrypt
 * sz  size of input buffer
 *
 * returns 0 on success and negative error values on failure
 */
/* Software AES - OFB Encrypt/Decrypt */
static WARN_UNUSED_RESULT int AesOfbCrypt_C(Aes* aes, byte* out, const byte* in,
    word32 sz)
{
    int ret = 0;
    word32 processed;
#ifdef WC_AES_HAVE_PREFETCH_ARG
    int did_prefetches = 0;
#endif

    if ((aes == NULL) || (out == NULL) || (in == NULL)) {
        return BAD_FUNC_ARG;
    }
    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }
    if (sz == 0) {
        return 0;
    }

    if (aes->left > 0) {
        /* consume any unused bytes left in aes->tmp */
        processed = min(aes->left, sz);
        xorbufout(out, in, (byte*)aes->tmp + WC_AES_BLOCK_SIZE - aes->left,
            processed);
        aes->left -= processed;
        out += processed;
        in += processed;
        sz -= processed;
    }

    VECTOR_REGISTERS_PUSH;

    while (sz >= WC_AES_BLOCK_SIZE) {
        ret = AesEncrypt_preFetchOpt(aes, (byte*)aes->reg, (byte*)aes->reg,
                                        &did_prefetches);
        if (ret != 0) {
            break;
        }
        xorbufout(out, in, (byte*)aes->reg, WC_AES_BLOCK_SIZE);
        out += WC_AES_BLOCK_SIZE;
        in  += WC_AES_BLOCK_SIZE;
        sz  -= WC_AES_BLOCK_SIZE;
    }

    /* encrypt left over data */
    if ((ret == 0) && sz) {
        ret = AesEncrypt_preFetchOpt(aes, (byte*)aes->reg, (byte*)aes->tmp,
                                        &did_prefetches);
        if (ret == 0) {
            XMEMCPY(aes->reg, aes->tmp, WC_AES_BLOCK_SIZE);
            xorbufout(out, in, aes->tmp, sz);
            aes->left = WC_AES_BLOCK_SIZE - sz;
        }
    }

    VECTOR_REGISTERS_POP;

    return ret;
}

/* OFB
 *
 * aes structure holding key to use for encryption
 * out buffer to hold result of encryption (must be at least as large as input
 *     buffer)
 * in  buffer to encrypt
 * sz  size of input buffer
 *
 * returns 0 on success and negative error values on failure
 */
/* Software AES - OFB Encrypt */
int wc_AesOfbEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
#ifdef WOLF_CRYPTO_CB
    if (aes == NULL)
        return BAD_FUNC_ARG;
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        int crypto_cb_ret = wc_CryptoCb_AesOfbEncrypt(aes, out, in, sz);
        if (crypto_cb_ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return crypto_cb_ret;
        /* fall-through when unavailable */
    }
#endif
    return AesOfbCrypt_C(aes, out, in, sz);
}


#ifdef HAVE_AES_DECRYPT
/* OFB
 *
 * aes structure holding key to use for decryption
 * out buffer to hold result of decryption (must be at least as large as input
 *     buffer)
 * in  buffer to decrypt
 * sz  size of input buffer
 *
 * returns 0 on success and negative error values on failure
 */
/* Software AES - OFB Decrypt */
int wc_AesOfbDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
#ifdef WOLF_CRYPTO_CB
    if (aes == NULL)
        return BAD_FUNC_ARG;
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        int crypto_cb_ret = wc_CryptoCb_AesOfbDecrypt(aes, out, in, sz);
        if (crypto_cb_ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return crypto_cb_ret;
        /* fall-through when unavailable */
    }
#endif
    return AesOfbCrypt_C(aes, out, in, sz);
}
#endif /* HAVE_AES_DECRYPT */
#endif /* software */
#endif /* WOLFSSL_AES_OFB */


#ifdef HAVE_AES_KEYWRAP

/* Initialize key wrap counter with value */
static WC_INLINE void InitKeyWrapCounter(byte* inOutCtr, word32 value)
{
    word32 i;
    word32 bytes;

    bytes = sizeof(word32);
    for (i = 0; i < sizeof(word32); i++) {
        inOutCtr[i+sizeof(word32)] = (byte)(value >> ((bytes - 1) * 8));
        bytes--;
    }
}

/* Increment key wrap counter */
static WC_INLINE void IncrementKeyWrapCounter(byte* inOutCtr)
{
    int i;

    /* in network byte order so start at end and work back */
    for (i = KEYWRAP_BLOCK_SIZE - 1; i >= 0; i--) {
        /* See IncrementAesCounter() on why this masks to an octet. */
        inOutCtr[i] = WC_OCTET(inOutCtr[i] + 1);
        if (inOutCtr[i] != 0)  /* we're done unless we overflow */
            return;
    }
}

/* Decrement key wrap counter */
static WC_INLINE void DecrementKeyWrapCounter(byte* inOutCtr)
{
    int i;

    for (i = KEYWRAP_BLOCK_SIZE - 1; i >= 0; i--) {
        /* Where CHAR_BIT != 8 a bare --byte underflows 0x00 to 0xFFFF, not
         * 0xFF, so the borrow is lost. */
        inOutCtr[i] = WC_OCTET(inOutCtr[i] - 1);
        if (inOutCtr[i] != 0xFF)  /* we're done unless we underflow */
            return;
    }
}

/* Core RFC 3394 wrapping loop: plaintext at out+8, initial A in aiv; writes
 * C[0]=A and wrapped R[i] in place.  Caller owns output-buffer sizing. */
static int AesKeyWrapRaw(Aes* aes, word32 inSz, byte* out, const byte* aiv)
{
    word32 i;
    byte* r;
    int j;
    int ret = 0;

    byte t[KEYWRAP_BLOCK_SIZE];
    byte tmp[WC_AES_BLOCK_SIZE];

    /* at least two 64-bit blocks, on a 64-bit boundary */
    if (aes == NULL || out == NULL || aiv == NULL ||
        inSz < 2 * KEYWRAP_BLOCK_SIZE || (inSz % KEYWRAP_BLOCK_SIZE) != 0) {
        return BAD_FUNC_ARG;
    }

#ifndef HAVE_AES_ECB
    /* The block loop below uses the wc_AesEncryptDirect macro, which bypasses
     * the public function's guard. With HAVE_AES_ECB the loop calls
     * wc_AesEcbEncrypt instead, whose own guard sits after the crypto
     * callback dispatch, so a device-held key still reaches the device. */
    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }
#endif

    r = out + KEYWRAP_BLOCK_SIZE;
    XMEMSET(t, 0, sizeof(t));

    /* A = initial value */
    XMEMCPY(tmp, aiv, KEYWRAP_BLOCK_SIZE);

#ifndef HAVE_AES_ECB
    /* Direct block access must save vector registers across the loop; with
     * HAVE_AES_ECB wc_AesEcbEncrypt saves them and can route to an ECB cb. */
    VECTOR_REGISTERS_PUSH;
#endif
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("AesKeyWrapRaw tmp", tmp, sizeof(tmp));
#endif

    for (j = 0; j <= 5; j++) {
        for (i = 1; i <= inSz / KEYWRAP_BLOCK_SIZE; i++) {
            /* load R[i] */
            XMEMCPY(tmp + KEYWRAP_BLOCK_SIZE, r, KEYWRAP_BLOCK_SIZE);

#ifdef HAVE_AES_ECB
            ret = wc_AesEcbEncrypt(aes, tmp, tmp, WC_AES_BLOCK_SIZE);
#else
            ret = wc_AesEncryptDirect(aes, tmp, tmp);
#endif
            if (ret != 0)
                break;

            /* calculate new A */
            IncrementKeyWrapCounter(t);
            xorbuf(tmp, t, KEYWRAP_BLOCK_SIZE);

            /* save R[i] */
            XMEMCPY(r, tmp + KEYWRAP_BLOCK_SIZE, KEYWRAP_BLOCK_SIZE);
            r += KEYWRAP_BLOCK_SIZE;
        }
        if (ret != 0)
            break;
        r = out + KEYWRAP_BLOCK_SIZE;
    }

#ifndef HAVE_AES_ECB
    VECTOR_REGISTERS_POP;
#endif

    if (ret == 0) {
        /* C[0] = A */
        XMEMCPY(out, tmp, KEYWRAP_BLOCK_SIZE);
    }
    /* tmp holds A || P[i] on an encrypt failure (ISO/IEC 19790:2012 7.9.7). */
    ForceZero(tmp, sizeof(tmp));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(tmp, sizeof(tmp));
#endif

    return ret;
}

int wc_AesKeyWrap_ex(Aes *aes, const byte* in, word32 inSz, byte* out,
        word32 outSz, const byte* iv)
{
    int ret;
    byte aiv[KEYWRAP_BLOCK_SIZE];

    /* >= two 64-bit blocks on a 64-bit boundary, output fits outSz; inSz
     * capped at INT_MAX-8 so the returned inSz+8 stays a non-negative int. */
    if (aes == NULL || in == NULL || out == NULL ||
        inSz < 2 * KEYWRAP_BLOCK_SIZE || (inSz % KEYWRAP_BLOCK_SIZE) != 0 ||
        inSz > 0x7FFFFFFFU - KEYWRAP_BLOCK_SIZE ||
        outSz < inSz + KEYWRAP_BLOCK_SIZE)
        return BAD_FUNC_ARG;

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_AesKeyWrap(aes, in, inSz, out, outSz, iv, 0);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
            return ret;
        }
        /* fall through to software when unavailable */
    }
#endif

    /* user IV is optional */
    if (iv == NULL) {
        XMEMSET(aiv, 0xA6, KEYWRAP_BLOCK_SIZE);
    }
    else {
        XMEMCPY(aiv, iv, KEYWRAP_BLOCK_SIZE);
    }

    /* stage plaintext at out+8; XMEMMOVE so in-place wrap (in == out) is safe */
    XMEMMOVE(out + KEYWRAP_BLOCK_SIZE, in, inSz);

    ret = AesKeyWrapRaw(aes, inSz, out, aiv);
    if (ret != 0) {
        /* wipe the plaintext staged at out+8 (and any partial cipher state
         * left there) so it is not leaked to the caller on failure */
        ForceZero(out + KEYWRAP_BLOCK_SIZE, inSz);
        return ret;
    }

    return (int)(inSz + KEYWRAP_BLOCK_SIZE);
}

/* perform AES key wrap (RFC3394), return out sz on success, negative on err */
int wc_AesKeyWrap(const byte* key, word32 keySz, const byte* in, word32 inSz,
                  byte* out, word32 outSz, const byte* iv)
{
    WC_DECLARE_VAR(aes, Aes, 1, 0);
    int ret;

    if (key == NULL)
        return BAD_FUNC_ARG;

#ifdef WOLFSSL_SMALL_STACK
    if ((aes = WC_ALLOC_AES(NULL)) == NULL)
        return MEMORY_E;
#endif

    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (ret != 0)
        goto out;

    ret = wc_AesSetKey(aes, key, keySz, NULL, AES_ENCRYPTION);
    if (ret != 0) {
        wc_AesFree(aes);
        goto out;
    }

    ret = wc_AesKeyWrap_ex(aes, in, inSz, out, outSz, iv);

    wc_AesFree(aes);

  out:
#ifdef WOLFSSL_SMALL_STACK
    WC_FREE_AES(aes, NULL);
#endif

    return ret;
}

/* Core RFC 3394 unwrapping loop: decrypts (n+1) blocks in `in` to n blocks in
 * out and recovered A in aOut.  No integrity check; caller verifies A. */
static int AesKeyUnWrapRaw(Aes* aes, const byte* in, word32 inSz, byte* out,
        byte* aOut)
{
    byte* r;
    word32 i, n;
    int j;
    int ret = 0;

    byte t[KEYWRAP_BLOCK_SIZE];
    byte tmp[WC_AES_BLOCK_SIZE];

    /* (n+1) blocks in, n >= 2 recovered blocks out, on a 64-bit boundary */
    if (aes == NULL || in == NULL || out == NULL || aOut == NULL ||
        inSz < 3 * KEYWRAP_BLOCK_SIZE || (inSz % KEYWRAP_BLOCK_SIZE) != 0) {
        return BAD_FUNC_ARG;
    }

#ifndef HAVE_AES_ECB
    /* The block loop below uses the wc_AesDecryptDirect macro, which bypasses
     * the public function's guard. With HAVE_AES_ECB the loop calls
     * wc_AesEcbDecrypt instead, whose own guard sits after the crypto
     * callback dispatch, so a device-held key still reaches the device. */
    if (!WC_AES_KEY_IS_SET(aes)) {
        WOLFSSL_MSG("AES key not set");
        return MISSING_KEY;
    }
#endif

    /* A = C[0], R[i] = C[i]; XMEMMOVE so in-place unwrap (in == out) is safe */
    XMEMCPY(tmp, in, KEYWRAP_BLOCK_SIZE);
    XMEMMOVE(out, in + KEYWRAP_BLOCK_SIZE, inSz - KEYWRAP_BLOCK_SIZE);
    XMEMSET(t, 0, sizeof(t));

#ifndef HAVE_AES_ECB
    /* Like AesKeyWrapRaw: HAVE_AES_ECB routes each block through wc_AesEcbDecrypt
     * (saves registers + ECB cb); otherwise save vector registers here. */
    VECTOR_REGISTERS_PUSH;
#endif
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("AesKeyUnWrapRaw tmp", tmp, sizeof(tmp));
#endif

    /* initialize counter to 6n */
    n = (inSz - 1) / KEYWRAP_BLOCK_SIZE;
    InitKeyWrapCounter(t, 6 * n);

    for (j = 5; j >= 0; j--) {
        for (i = n; i >= 1; i--) {

            /* calculate A */
            xorbuf(tmp, t, KEYWRAP_BLOCK_SIZE);
            DecrementKeyWrapCounter(t);

            /* load R[i], starting at end of R */
            r = out + ((i - 1) * KEYWRAP_BLOCK_SIZE);
            XMEMCPY(tmp + KEYWRAP_BLOCK_SIZE, r, KEYWRAP_BLOCK_SIZE);
#ifdef HAVE_AES_ECB
            ret = wc_AesEcbDecrypt(aes, tmp, tmp, WC_AES_BLOCK_SIZE);
#else
            ret = wc_AesDecryptDirect(aes, tmp, tmp);
#endif
            if (ret != 0)
                break;

            /* save R[i] */
            XMEMCPY(r, tmp + KEYWRAP_BLOCK_SIZE, KEYWRAP_BLOCK_SIZE);
        }
        if (ret != 0)
            break;
    }

#ifndef HAVE_AES_ECB
    VECTOR_REGISTERS_POP;
#endif

    if (ret == 0) {
        /* return recovered A */
        XMEMCPY(aOut, tmp, KEYWRAP_BLOCK_SIZE);
    }
    else {
        /* Partially recovered plaintext (ISO/IEC 19790:2012 7.9.7). */
        ForceZero(out, inSz - KEYWRAP_BLOCK_SIZE);
    }
    /* tmp ends holding the first 8 bytes of the recovered key
     * (ISO/IEC 19790:2012 7.9.7). */
    ForceZero(tmp, sizeof(tmp));
    ForceZero(t, sizeof(t));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(tmp, sizeof(tmp));
#endif

    return ret;
}

int wc_AesKeyUnWrap_ex(Aes *aes, const byte* in, word32 inSz, byte* out,
        word32 outSz, const byte* iv)
{
    int ret;
    byte a[KEYWRAP_BLOCK_SIZE];

    const byte* expIv;
    const byte defaultIV[] = {
        0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6
    };

    /* (n+1) >= 3 blocks on a 64-bit boundary, n blocks fit outSz; inSz capped
     * at INT_MAX so the returned inSz-8 stays a non-negative int. */
    if (aes == NULL || in == NULL || out == NULL ||
        inSz < 3 * KEYWRAP_BLOCK_SIZE || (inSz % KEYWRAP_BLOCK_SIZE) != 0 ||
        inSz > 0x7FFFFFFFU || outSz < inSz - KEYWRAP_BLOCK_SIZE)
        return BAD_FUNC_ARG;

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_AesKeyUnWrap(aes, in, inSz, out, outSz, iv, 0);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
            return ret;
        }
        /* fall through to software when unavailable */
    }
#endif

    /* user IV optional */
    if (iv != NULL) {
        expIv = iv;
    }
    else {
        expIv = defaultIV;
    }

    ret = AesKeyUnWrapRaw(aes, in, inSz, out, a);
    if (ret != 0) {
        /* out and a may hold decrypted blocks; wipe them (ISO/IEC 19790 7.9). */
        ForceZero(out, inSz - KEYWRAP_BLOCK_SIZE);
        ForceZero(a, sizeof(a));
        return ret;
    }

    /* verify IV */
    if (ConstantCompare(a, expIv, KEYWRAP_BLOCK_SIZE) != 0) {
        /* Wipe the unauthenticated key material in out and a
         * (ISO/IEC 19790 7.9). */
        ForceZero(out, inSz - KEYWRAP_BLOCK_SIZE);
        ForceZero(a, sizeof(a));
        return BAD_KEYWRAP_IV_E;
    }

    /* Wipe the last decrypted block on the success path too. */
    ForceZero(a, sizeof(a));

    return (int)(inSz - KEYWRAP_BLOCK_SIZE);
}

int wc_AesKeyUnWrap(const byte* key, word32 keySz, const byte* in, word32 inSz,
                    byte* out, word32 outSz, const byte* iv)
{
    WC_DECLARE_VAR(aes, Aes, 1, 0);
    int ret;

    (void)iv;

    if (key == NULL)
        return BAD_FUNC_ARG;

#ifdef WOLFSSL_SMALL_STACK
    if ((aes = WC_ALLOC_AES(NULL)) == NULL)
        return MEMORY_E;
#endif


    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (ret != 0)
        goto out;

    ret = wc_AesSetKey(aes, key, keySz, NULL, AES_DECRYPTION);
    if (ret != 0) {
        wc_AesFree(aes);
        goto out;
    }

    ret = wc_AesKeyUnWrap_ex(aes, in, inSz, out, outSz, iv);

    wc_AesFree(aes);

  out:
#ifdef WOLFSSL_SMALL_STACK
    WC_FREE_AES(aes, NULL);
#endif

    return ret;
}

#ifdef WOLFSSL_AES_KEYWRAP_PADDING

/* RFC 5649 AIV high-half constant; the low half carries the 32-bit MLI. */
static const byte kwpAivConst[] = { 0xA6, 0x59, 0x59, 0xA6 };

/* Build the RFC 5649 AIV: 4-byte constant (iv override or default) | 4-byte
 * big-endian MLI m. */
static void BuildKwpAiv(byte* aiv, const byte* iv, word32 m)
{
    if (iv == NULL) {
        XMEMCPY(aiv, kwpAivConst, sizeof(kwpAivConst));
    }
    else {
        XMEMCPY(aiv, iv, sizeof(kwpAivConst));
    }

    aiv[4] = (byte)(m >> 24);
    aiv[5] = (byte)(m >> 16);
    aiv[6] = (byte)(m >>  8);
    aiv[7] = (byte)(m);
}

int wc_AesKeyWrap_Pad_ex(Aes* aes, const byte* in, word32 inSz, byte* out,
        word32 outSz, const byte* iv)
{
    int ret;
    word32 n;
    word32 padSz;
    byte aiv[KEYWRAP_BLOCK_SIZE];

    /* inSz capped at INT_MAX-(2*8-1) so rounding up to whole blocks plus the
     * AIV block can't overflow padSz+8; too-small output -> BAD_FUNC_ARG. */
    if (aes == NULL || in == NULL || inSz == 0 || out == NULL ||
        inSz > 0x7FFFFFFFU - (2 * KEYWRAP_BLOCK_SIZE - 1))
        return BAD_FUNC_ARG;

    /* n = ceil(m/8) padded blocks; output is (n+1) blocks */
    n = (inSz + KEYWRAP_BLOCK_SIZE - 1) / KEYWRAP_BLOCK_SIZE;
    padSz = n * KEYWRAP_BLOCK_SIZE;
    if (outSz < padSz + KEYWRAP_BLOCK_SIZE)
        return BAD_FUNC_ARG;

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_AesKeyWrap(aes, in, inSz, out, outSz, iv, 1);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
            return ret;
        }
        /* fall through to software when unavailable */
    }
#endif

    /* AIV = const | MLI(inSz) */
    BuildKwpAiv(aiv, iv, inSz);

    /* stage plaintext at out+8 (XMEMMOVE for in-place), zeroing the pad octets */
    XMEMMOVE(out + KEYWRAP_BLOCK_SIZE, in, inSz);
    if (padSz > inSz) {
        XMEMSET(out + KEYWRAP_BLOCK_SIZE + inSz, 0, padSz - inSz);
    }

    if (n == 1) {
        /* single block: C[0]|C[1] = ENC(K, AIV | P[1]) */
        byte tmp[WC_AES_BLOCK_SIZE];
        XMEMCPY(tmp, aiv, KEYWRAP_BLOCK_SIZE);
        XMEMCPY(tmp + KEYWRAP_BLOCK_SIZE, out + KEYWRAP_BLOCK_SIZE,
                KEYWRAP_BLOCK_SIZE);
#ifdef HAVE_AES_ECB
        /* Route through wc_AesEcbEncrypt so an ECB crypto callback can service
         * the block; it saves its own registers. */
        ret = wc_AesEcbEncrypt(aes, out, tmp, WC_AES_BLOCK_SIZE);
#else
        VECTOR_REGISTERS_PUSH;
        ret = wc_AesEncryptDirect(aes, out, tmp);
        VECTOR_REGISTERS_POP;
#endif
        /* tmp held AIV | plaintext key material */
        ForceZero(tmp, sizeof(tmp));
    }
    else {
        /* run the RFC 3394 loop with the AIV as the initial value */
        ret = AesKeyWrapRaw(aes, padSz, out, aiv);
    }
    if (ret != 0) {
        /* wipe the plaintext staged at out+8 (and any partial cipher state)
         * so it is not leaked to the caller on failure */
        ForceZero(out + KEYWRAP_BLOCK_SIZE, padSz);
        return ret;
    }

    return (int)(padSz + KEYWRAP_BLOCK_SIZE);
}

int wc_AesKeyWrap_Pad(const byte* key, word32 keySz, const byte* in,
        word32 inSz, byte* out, word32 outSz, const byte* iv)
{
    WC_DECLARE_VAR(aes, Aes, 1, NULL);
    int ret;

    if (key == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_SMALL_STACK
    if ((aes = WC_ALLOC_AES(NULL)) == NULL)
        return MEMORY_E;
#endif

    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (ret != 0) {
        goto out;
    }

    ret = wc_AesSetKey(aes, key, keySz, NULL, AES_ENCRYPTION);
    if (ret != 0) {
        wc_AesFree(aes);
        goto out;
    }

    ret = wc_AesKeyWrap_Pad_ex(aes, in, inSz, out, outSz, iv);

    wc_AesFree(aes);

  out:
#ifdef WOLFSSL_SMALL_STACK
    WC_FREE_AES(aes, NULL);
#endif

    return ret;
}

int wc_AesKeyUnWrap_Pad_ex(Aes* aes, const byte* in, word32 inSz, byte* out,
        word32 outSz, const byte* iv)
{
    int ret;
    word32 n;
    word32 mli;
    byte a[KEYWRAP_BLOCK_SIZE];
    byte expConst[sizeof(kwpAivConst)];

    /* (n+1) >= 2 blocks on a 64-bit boundary; inSz capped at INT_MAX so the
     * returned MLI stays a non-negative int; too-small output -> BAD_FUNC_ARG. */
    if (aes == NULL || in == NULL || out == NULL ||
        inSz < 2 * KEYWRAP_BLOCK_SIZE || (inSz % KEYWRAP_BLOCK_SIZE) != 0 ||
        inSz > 0x7FFFFFFFU || outSz < inSz - KEYWRAP_BLOCK_SIZE)
        return BAD_FUNC_ARG;

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_AesKeyUnWrap(aes, in, inSz, out, outSz, iv, 1);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
            return ret;
        }
        /* fall through to software when unavailable */
    }
#endif

    /* number of padded 64-bit plaintext blocks */
    n = (inSz / KEYWRAP_BLOCK_SIZE) - 1;

    if (n == 1) {
        /* single block: AIV|P[1] = DEC(K, C[0]|C[1]) */
        byte tmp[WC_AES_BLOCK_SIZE];
#ifdef HAVE_AES_ECB
        /* Route through wc_AesEcbDecrypt so an ECB crypto callback can service
         * the block; it saves its own registers. */
        ret = wc_AesEcbDecrypt(aes, tmp, in, WC_AES_BLOCK_SIZE);
#else
        VECTOR_REGISTERS_PUSH;
        ret = wc_AesDecryptDirect(aes, tmp, in);
        VECTOR_REGISTERS_POP;
#endif
        if (ret == 0) {
            XMEMCPY(a, tmp, KEYWRAP_BLOCK_SIZE);
            XMEMCPY(out, tmp + KEYWRAP_BLOCK_SIZE, KEYWRAP_BLOCK_SIZE);
        }
        /* tmp held AIV | plaintext key material */
        ForceZero(tmp, sizeof(tmp));
    }
    else {
        /* recover A and padded plaintext via the RFC 3394 loop (no check) */
        ret = AesKeyUnWrapRaw(aes, in, inSz, out, a);
    }
    if (ret != 0) {
        /* out and a may hold decrypted blocks; wipe them (ISO/IEC 19790 7.9). */
        ForceZero(out, inSz - KEYWRAP_BLOCK_SIZE);
        ForceZero(a, sizeof(a));
        return ret;
    }

    /* expected high-half constant (iv override or default) */
    if (iv == NULL) {
        XMEMCPY(expConst, kwpAivConst, sizeof(kwpAivConst));
    }
    else {
        XMEMCPY(expConst, iv, sizeof(kwpAivConst));
    }

    /* MLI = LSB(32,A) in network order */
    mli = ((word32)a[4] << 24) | ((word32)a[5] << 16) |
          ((word32)a[6] <<  8) |  (word32)a[7];

    /* Validate the three RFC 5649 checks in constant time: fold failures into
     * one mask and branch once, so timing does not reveal which check failed. */
    {
        word32 dataSz  = inSz - KEYWRAP_BLOCK_SIZE;   /* 8*n plaintext octets */
        word32 lastBlk = dataSz - KEYWRAP_BLOCK_SIZE; /* offset 8*(n-1)       */
        word32 fail;
        word32 j;
#ifndef WORD64_AVAILABLE
        byte   lowMask = (byte)~(byte)(0u - ((mli >> 31) & 1u));
        int    mliInt  = (int)(mli & 0x7FFFFFFFu);
#endif

        /* check 1: MSB(32,A) == constant */
        fail = (word32)ctMaskNotEq(ConstantCompare(a, expConst,
                                           (int)sizeof(kwpAivConst)), 0);

#ifdef WORD64_AVAILABLE
        /* check 2: 8*(n-1) < MLI <= 8*n */
        fail |= ~(ctMaskWord32GTE(mli, lastBlk + 1)    /* MLI >= 8*(n-1)+1 */
                & ctMaskWord32GTE(dataSz, mli));       /* 8*n >= MLI       */

        /* check 3: octets in [MLI, 8*n) are zero.  A valid MLI is in the final
         * block, so scan it at fixed offsets, requiring zero where off >= MLI. */
        for (j = 0; j < KEYWRAP_BLOCK_SIZE; j++) {
            word32 off = lastBlk + j;
            fail |= ctMaskWord32GTE(off, mli)          /* off >= MLI */
                    & (word32)ctMaskNotEq((int)out[off], 0);
        }
#else
        /* No word64: compare in int range.  MLI with its high bit set (>= 2^31
         * > 8*n) is forced to fail so the int compares see valid values. */

        /* check 2: 8*(n-1) < MLI <= 8*n */
        fail |= (word32)(byte)~(byte)(ctMaskGT(mliInt, (int)lastBlk)
                                    & ctMaskLTE(mliInt, (int)dataSz)
                                    & lowMask);

        /* check 3: octets in [MLI, 8*n) are zero (see note above). */
        for (j = 0; j < KEYWRAP_BLOCK_SIZE; j++) {
            int  off   = (int)(lastBlk + j);
            byte isPad = (byte)(ctMaskGTE(off, mliInt) & lowMask);
            fail |= (word32)(byte)(isPad &
                                   ctMaskNotEq((int)out[lastBlk + j], 0));
        }
#endif

        if (fail != 0) {
            goto badIv;
        }
    }

    /* Wipe the AIV scratch on the success path too (ISO/IEC 19790 7.9). */
    ForceZero(a, sizeof(a));
    ForceZero(expConst, sizeof(expConst));

    return (int)mli;

badIv:
    /* integrity check failed: wipe the recovered plaintext in out so it is
     * not leaked to the caller, and the AIV scratch with it */
    ForceZero(out, inSz - KEYWRAP_BLOCK_SIZE);
    ForceZero(a, sizeof(a));
    ForceZero(expConst, sizeof(expConst));
    return BAD_KEYWRAP_IV_E;
}

int wc_AesKeyUnWrap_Pad(const byte* key, word32 keySz, const byte* in,
        word32 inSz, byte* out, word32 outSz, const byte* iv)
{
    WC_DECLARE_VAR(aes, Aes, 1, NULL);
    int ret;

    if (key == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_SMALL_STACK
    if ((aes = WC_ALLOC_AES(NULL)) == NULL)
        return MEMORY_E;
#endif

    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (ret != 0) {
        goto out;
    }

    ret = wc_AesSetKey(aes, key, keySz, NULL, AES_DECRYPTION);
    if (ret != 0) {
        wc_AesFree(aes);
        goto out;
    }

    ret = wc_AesKeyUnWrap_Pad_ex(aes, in, inSz, out, outSz, iv);

    wc_AesFree(aes);

  out:
#ifdef WOLFSSL_SMALL_STACK
    WC_FREE_AES(aes, NULL);
#endif

    return ret;
}

#endif /* WOLFSSL_AES_KEYWRAP_PADDING */

#endif /* HAVE_AES_KEYWRAP */

#ifdef WOLFSSL_AES_XTS

/* Galois Field to use */
#define GF_XTS 0x87

/* Set up keys for encryption and/or decryption.
 *
 * aes   buffer holding aes subkeys
 * heap  heap hint to use for memory. Can be NULL
 * devId id to use with async crypto. Can be 0
 *
 * return 0 on success
 */
int wc_AesXtsInit(XtsAes* aes, void* heap, int devId)
{
    int    ret = 0;

    if (aes == NULL) {
        return BAD_FUNC_ARG;
    }

    if ((ret = wc_AesInit(&aes->tweak, heap, devId)) != 0) {
        return ret;
    }
    if ((ret = wc_AesInit(&aes->aes, heap, devId)) != 0) {
        wc_AesFree(&aes->tweak);
        return ret;
    }
#ifdef WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS
    if ((ret = wc_AesInit(&aes->aes_decrypt, heap, devId)) != 0) {
        wc_AesFree(&aes->tweak);
        wc_AesFree(&aes->aes);
        return ret;
    }
#endif

    return 0;
}

/* Set up keys for encryption and/or decryption.
 *
 * aes   buffer holding aes subkeys
 * key   AES key for encrypt/decrypt and tweak process (concatenated)
 * len   length of key buffer in bytes. Should be twice that of key size. i.e.
 *       32 for a 16 byte key.
 * dir   direction: AES_ENCRYPTION, AES_DECRYPTION, or
 *       AES_ENCRYPTION_AND_DECRYPTION
 *
 * return 0 on success
 */
int wc_AesXtsSetKeyNoInit(XtsAes* aes, const byte* key, word32 len, int dir)
{
    word32 keySz;
    int    ret = 0;

    if (aes == NULL || key == NULL) {
        return BAD_FUNC_ARG;
    }

    if ((dir != AES_ENCRYPTION) && (dir != AES_DECRYPTION)
#ifdef WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS
        && (dir != AES_ENCRYPTION_AND_DECRYPTION)
#endif
        )
    {
        return BAD_FUNC_ARG;
    }

    if ((len != (AES_128_KEY_SIZE*2)) &&
#ifndef HAVE_FIPS
        /* XTS-384 not allowed by FIPS and can not be treated like
         * RSA-4096 bit keys back in the day, can not vendor affirm
         * the use of 2 concatenated 192-bit keys (XTS-384) */
        (len != (AES_192_KEY_SIZE*2)) &&
#endif
        (len != (AES_256_KEY_SIZE*2)))
    {
        WOLFSSL_MSG("Unsupported key size");
        return WC_KEY_SIZE_E;
    }

    keySz = len/2;

#if defined(HAVE_FIPS) || !defined(WC_AES_XTS_ALLOW_DUPLICATE_KEYS)
    if (XMEMCMP(key, key + keySz, keySz) == 0) {
        WOLFSSL_MSG("AES-XTS main and tweak keys must differ");
        return BAD_FUNC_ARG;
    }
#endif

    if (dir == AES_ENCRYPTION
#ifdef WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS
        || dir == AES_ENCRYPTION_AND_DECRYPTION
#endif
        )
    {
        ret = wc_AesSetKey(&aes->aes, key, keySz, NULL, AES_ENCRYPTION);
    }

#ifdef WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS
    if ((ret == 0) && ((dir == AES_DECRYPTION)
                       || (dir == AES_ENCRYPTION_AND_DECRYPTION)))
        ret = wc_AesSetKey(&aes->aes_decrypt, key, keySz, NULL, AES_DECRYPTION);
#else
    if (dir == AES_DECRYPTION)
        ret = wc_AesSetKey(&aes->aes, key, keySz, NULL, AES_DECRYPTION);
#endif

    if (ret == 0)
        ret = wc_AesSetKey(&aes->tweak, key + keySz, keySz, NULL,
                AES_ENCRYPTION);

#ifdef WOLFSSL_AESNI
    if (ret == 0) {
        /* With WC_C_DYNAMIC_FALLBACK, the main and tweak keys could have
         * conflicting _aesni status, but the AES-XTS asm implementations need
         * them to all be AESNI.  If any aren't, disable AESNI on all.
         */
    #ifdef WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS
        if ((((dir == AES_ENCRYPTION) ||
              (dir == AES_ENCRYPTION_AND_DECRYPTION))
             && (aes->aes.use_aesni != aes->tweak.use_aesni))
            ||
            (((dir == AES_DECRYPTION) ||
              (dir == AES_ENCRYPTION_AND_DECRYPTION))
             && (aes->aes_decrypt.use_aesni != aes->tweak.use_aesni)))
        {
        #ifdef WC_C_DYNAMIC_FALLBACK
            aes->aes.use_aesni = 0;
            aes->aes_decrypt.use_aesni = 0;
            aes->tweak.use_aesni = 0;
        #else
            ret = SYSLIB_FAILED_E;
        #endif
        }
    #else /* !WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS */
        if (aes->aes.use_aesni != aes->tweak.use_aesni) {
        #ifdef WC_C_DYNAMIC_FALLBACK
            aes->aes.use_aesni = 0;
            aes->tweak.use_aesni = 0;
        #else
            ret = SYSLIB_FAILED_E;
        #endif
        }
    #endif /* !WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS */
    }
#endif /* WOLFSSL_AESNI */

    return ret;
}

/* Combined call to wc_AesXtsInit() and wc_AesXtsSetKeyNoInit().
 *
 * Note: is up to user to call wc_AesXtsFree when done.
 *
 * return 0 on success
 */
int wc_AesXtsSetKey(XtsAes* aes, const byte* key, word32 len, int dir,
        void* heap, int devId)
{
    int    ret = 0;

    if (aes == NULL || key == NULL) {
        return BAD_FUNC_ARG;
    }

    ret = wc_AesXtsInit(aes, heap, devId);
    if (ret != 0)
        return ret;

    ret = wc_AesXtsSetKeyNoInit(aes, key, len, dir);

    /* A failed wipe outranks the SetKey error. */
    if (ret != 0) {
        int freeRet = wc_AesXtsFree(aes);
        if (freeRet != 0)
            ret = freeRet;
    }

    return ret;
}


/* This is used to free up resources used by Aes structs
 *
 * aes AES keys to free
 *
 * return 0 on success
 */
int wc_AesXtsFree(XtsAes* aes)
{
    if (aes != NULL) {
        wc_AesFree(&aes->aes);
#ifdef WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS
        wc_AesFree(&aes->aes_decrypt);
#endif
        wc_AesFree(&aes->tweak);
    }

    return 0;
}


/* Same process as wc_AesXtsEncrypt but uses a word64 type as the tweak value
 * instead of a byte array. This just converts the word64 to a byte array and
 * calls wc_AesXtsEncrypt.
 *
 * aes    AES keys to use for block encrypt/decrypt
 * out    output buffer to hold cipher text
 * in     input plain text buffer to encrypt
 * sz     size of both out and in buffers
 * sector value to use for tweak
 *
 * returns 0 on success
 */
int wc_AesXtsEncryptSector(XtsAes* aes, byte* out, const byte* in,
        word32 sz, word64 sector)
{
    byte* pt;
    byte  i[WC_AES_BLOCK_SIZE];

    XMEMSET(i, 0, WC_AES_BLOCK_SIZE);
#ifdef BIG_ENDIAN_ORDER
    sector = ByteReverseWord64(sector);
#endif
    pt = (byte*)&sector;
    XMEMCPY(i, pt, sizeof(word64));

    return wc_AesXtsEncrypt(aes, out, in, sz, (const byte*)i, WC_AES_BLOCK_SIZE);
}

#ifdef HAVE_AES_DECRYPT
/* Same process as wc_AesXtsDecrypt but uses a word64 type as the tweak value
 * instead of a byte array. This just converts the word64 to a byte array.
 *
 * aes    AES keys to use for block encrypt/decrypt
 * out    output buffer to hold plain text
 * in     input cipher text buffer to encrypt
 * sz     size of both out and in buffers
 * sector value to use for tweak
 *
 * returns 0 on success
 */
int wc_AesXtsDecryptSector(XtsAes* aes, byte* out, const byte* in, word32 sz,
        word64 sector)
{
    byte* pt;
    byte  i[WC_AES_BLOCK_SIZE];

    XMEMSET(i, 0, WC_AES_BLOCK_SIZE);
#ifdef BIG_ENDIAN_ORDER
    sector = ByteReverseWord64(sector);
#endif
    pt = (byte*)&sector;
    XMEMCPY(i, pt, sizeof(word64));

    return wc_AesXtsDecrypt(aes, out, in, sz, (const byte*)i, WC_AES_BLOCK_SIZE);
}
#endif

#if defined(WOLFSSL_AESNI)

#if defined(USE_INTEL_SPEEDUP_FOR_AES) && !defined(USE_INTEL_SPEEDUP)
    #define USE_INTEL_SPEEDUP
#endif

#if defined(USE_INTEL_SPEEDUP)
    #define HAVE_INTEL_AVX1
    #define HAVE_INTEL_AVX2
#endif

/* aes_xts_x86_asm.S provides the AES-NI routines for 32-bit x86 but has no
 * AVX1 variants, so the wider path must not be used there - AES_XTS_*_avx1
 * would be undefined at link time.  Leaving HAVE_INTEL_AVX1 undefined is not
 * an option: it is already defined above for the AES-GCM code, whose AVX1
 * paths do exist for 32-bit x86 in aes_gcm_x86_asm.S.  VAES and AVX512 need
 * no equivalent - both are already gated on WOLFSSL_X86_64_BUILD. */
#if defined(HAVE_INTEL_AVX1) && !defined(WOLFSSL_X86_BUILD)
    #define WC_AES_XTS_HAVE_AVX1
#endif

void AES_XTS_encrypt_aesni(const unsigned char *in, unsigned char *out, word32 sz,
                     const unsigned char* i, const unsigned char* key,
                     const unsigned char* key2, int nr)
                     XASM_LINK("AES_XTS_encrypt_aesni");
#ifdef WOLFSSL_AESXTS_STREAM
void AES_XTS_init_aesni(unsigned char* i, const unsigned char* tweak_key,
                     int tweak_nr)
                     XASM_LINK("AES_XTS_init_aesni");
void AES_XTS_encrypt_update_aesni(const unsigned char *in, unsigned char *out, word32 sz,
                     const unsigned char* key, unsigned char *i, int nr)
                     XASM_LINK("AES_XTS_encrypt_update_aesni");
#endif
#ifdef WC_AES_XTS_HAVE_AVX1
void AES_XTS_encrypt_avx1(const unsigned char *in, unsigned char *out,
                     word32 sz, const unsigned char* i,
                     const unsigned char* key, const unsigned char* key2,
                     int nr)
                     XASM_LINK("AES_XTS_encrypt_avx1");
#ifdef WOLFSSL_AESXTS_STREAM
void AES_XTS_init_avx1(unsigned char* i, const unsigned char* tweak_key,
                     int tweak_nr)
                     XASM_LINK("AES_XTS_init_avx1");
void AES_XTS_encrypt_update_avx1(const unsigned char *in, unsigned char *out, word32 sz,
                     const unsigned char* key, unsigned char *i, int nr)
                     XASM_LINK("AES_XTS_encrypt_update_avx1");
#endif
#endif /* WC_AES_XTS_HAVE_AVX1 */
#ifdef HAVE_INTEL_VAES
void AES_XTS_encrypt_vaes(const unsigned char *in, unsigned char *out,
                     word32 sz, const unsigned char* i,
                     const unsigned char* key, const unsigned char* key2,
                     int nr)
                     XASM_LINK("AES_XTS_encrypt_vaes");
#ifdef WOLFSSL_AESXTS_STREAM
void AES_XTS_init_vaes(unsigned char* i, const unsigned char* tweak_key,
                     int tweak_nr)
                     XASM_LINK("AES_XTS_init_vaes");
void AES_XTS_encrypt_update_vaes(const unsigned char *in, unsigned char *out, word32 sz,
                     const unsigned char* key, unsigned char *i, int nr)
                     XASM_LINK("AES_XTS_encrypt_update_vaes");
#endif
#endif /* HAVE_INTEL_VAES */
#ifdef HAVE_INTEL_AVX512
void AES_XTS_encrypt_avx512(const unsigned char *in, unsigned char *out,
                     word32 sz, const unsigned char* i,
                     const unsigned char* key, const unsigned char* key2,
                     int nr)
                     XASM_LINK("AES_XTS_encrypt_avx512");
#ifdef WOLFSSL_AESXTS_STREAM
void AES_XTS_init_avx512(unsigned char* i, const unsigned char* tweak_key,
                     int tweak_nr)
                     XASM_LINK("AES_XTS_init_avx512");
void AES_XTS_encrypt_update_avx512(const unsigned char *in, unsigned char *out, word32 sz,
                     const unsigned char* key, unsigned char *i, int nr)
                     XASM_LINK("AES_XTS_encrypt_update_avx512");
#endif
#endif /* HAVE_INTEL_AVX512 */


#ifdef HAVE_AES_DECRYPT
void AES_XTS_decrypt_aesni(const unsigned char *in, unsigned char *out, word32 sz,
                     const unsigned char* i, const unsigned char* key,
                     const unsigned char* key2, int nr)
                     XASM_LINK("AES_XTS_decrypt_aesni");
#ifdef WOLFSSL_AESXTS_STREAM
void AES_XTS_decrypt_update_aesni(const unsigned char *in, unsigned char *out, word32 sz,
                     const unsigned char* key, unsigned char *i, int nr)
                     XASM_LINK("AES_XTS_decrypt_update_aesni");
#endif
#ifdef WC_AES_XTS_HAVE_AVX1
void AES_XTS_decrypt_avx1(const unsigned char *in, unsigned char *out,
                     word32 sz, const unsigned char* i,
                     const unsigned char* key, const unsigned char* key2,
                     int nr)
                     XASM_LINK("AES_XTS_decrypt_avx1");
#ifdef WOLFSSL_AESXTS_STREAM
void AES_XTS_decrypt_update_avx1(const unsigned char *in, unsigned char *out, word32 sz,
                     const unsigned char* key, unsigned char *i, int nr)
                     XASM_LINK("AES_XTS_decrypt_update_avx1");
#endif
#endif /* WC_AES_XTS_HAVE_AVX1 */
#ifdef HAVE_INTEL_VAES
void AES_XTS_decrypt_vaes(const unsigned char *in, unsigned char *out,
                     word32 sz, const unsigned char* i,
                     const unsigned char* key, const unsigned char* key2,
                     int nr)
                     XASM_LINK("AES_XTS_decrypt_vaes");
#ifdef WOLFSSL_AESXTS_STREAM
void AES_XTS_decrypt_update_vaes(const unsigned char *in, unsigned char *out, word32 sz,
                     const unsigned char* key, unsigned char *i, int nr)
                     XASM_LINK("AES_XTS_decrypt_update_vaes");
#endif
#endif /* HAVE_INTEL_VAES */
#ifdef HAVE_INTEL_AVX512
void AES_XTS_decrypt_avx512(const unsigned char *in, unsigned char *out,
                     word32 sz, const unsigned char* i,
                     const unsigned char* key, const unsigned char* key2,
                     int nr)
                     XASM_LINK("AES_XTS_decrypt_avx512");
#ifdef WOLFSSL_AESXTS_STREAM
void AES_XTS_decrypt_update_avx512(const unsigned char *in, unsigned char *out, word32 sz,
                     const unsigned char* key, unsigned char *i, int nr)
                     XASM_LINK("AES_XTS_decrypt_update_avx512");
#endif
#endif /* HAVE_INTEL_AVX512 */
#endif /* HAVE_AES_DECRYPT */

#endif /* WOLFSSL_AESNI */

#if defined(WOLFSSL_AESXTS_STREAM) && \
    defined(WC_AESXTS_STREAM_NO_REQUEST_ACCOUNTING) && FIPS_VERSION3_GE(6,0,0)
    /* SP800-38E's per-tweak limit is enforced from this byte count, so
     * switching the count off would switch the limit off with it. */
    #error "WC_AESXTS_STREAM_NO_REQUEST_ACCOUNTING is not allowed in a FIPS build"
#endif

#ifdef HAVE_AES_ECB
#if (!defined(WC_AES_USE_ARMASM) || (!defined(__aarch64__) && \
    defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)) || \
    defined(WOLFSSL_ARM32_AES_DISPATCH)) || defined(WOLFSSL_AESXTS_STREAM)
/* helper function for encrypting / decrypting full buffer at once */
static WARN_UNUSED_RESULT int _AesXtsHelper(
    Aes* aes, byte* out, const byte* in, word32 sz, int dir)
{
    int    ret;
    word32 outSz   = sz;
    word32 totalSz = (sz / WC_AES_BLOCK_SIZE) * WC_AES_BLOCK_SIZE; /* total bytes */
    byte*  pt      = out;

    outSz -= WC_AES_BLOCK_SIZE;

    while (outSz > 0) {
        word32 j;
        byte carry = 0;

        /* multiply by shift left and propagate carry */
        for (j = 0; j < WC_AES_BLOCK_SIZE && outSz > 0; j++, outSz--) {
            byte tmpC;

            tmpC   = (pt[j] >> 7) & 0x01;
            pt[j+WC_AES_BLOCK_SIZE] = (byte)((pt[j] << 1) + carry);
            carry  = tmpC;
        }
        if (carry) {
            pt[WC_AES_BLOCK_SIZE] ^= GF_XTS;
        }

        pt += WC_AES_BLOCK_SIZE;
    }

    xorbuf(out, in, totalSz);
#ifndef WOLFSSL_RISCV_ASM
    if (dir == AES_ENCRYPTION) {
        ret = _AesEcbEncrypt(aes, out, out, totalSz);
    }
    else {
        ret = _AesEcbDecrypt(aes, out, out, totalSz);
    }
#else
    if (dir == AES_ENCRYPTION) {
        ret = wc_AesEcbEncrypt(aes, out, out, totalSz);
    }
    else {
        ret = wc_AesEcbDecrypt(aes, out, out, totalSz);
    }
#endif
    if (ret != 0) {
        /* out holds the tweak-masked input until the block call succeeds. */
        ForceZero(out, totalSz);
    }
    return ret;
}
#endif
#endif /* HAVE_AES_ECB */

/* AES with XTS mode. (XTS) XEX encryption with Tweak and cipher text Stealing.
 *
 * xaes  AES keys to use for block encrypt/decrypt
 * out   output buffer to hold cipher text
 * in    input plain text buffer to encrypt
 * sz    size of both out and in buffers
 * i     value to use for tweak
 *
 * returns 0 on success
 */
/* Software AES - XTS Encrypt  */

#if (!defined(WC_AES_USE_ARMASM) || (!defined(__aarch64__) && \
     defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)) || \
     defined(WOLFSSL_ARM32_AES_DISPATCH)) && !defined(WOLFSSL_PPC64_ASM)
static int AesXtsEncryptUpdate_sw(XtsAes* xaes, byte* out, const byte* in,
                                  word32 sz,
                                  byte *i);
#if !defined(WOLFSSL_RISCV_ASM)
static int AesXtsEncrypt_sw(XtsAes* xaes, byte* out, const byte* in, word32 sz,
        const byte* i)
{
    int ret;
    byte tweak_block[WC_AES_BLOCK_SIZE];

    /* One claim for the tweak and the data below it. */
    WC_AES_ARM64_SVR_BEGIN();
#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* Zero first: the registration call takes const void*, and a pointer to
     * an uninitialized object trips -Wmaybe-uninitialized under -Werror. */
    XMEMSET(tweak_block, 0, sizeof(tweak_block));
    wc_MemZero_Add("AesXtsEncrypt_sw tweak_block", tweak_block,
        sizeof(tweak_block));
#endif
    ret = wc_AesEncryptDirect(&xaes->tweak, tweak_block, i);
    if (ret == 0)
        ret = AesXtsEncryptUpdate_sw(xaes, out, in, sz, tweak_block);
    WC_AES_ARM64_SVR_END();
    ForceZero(tweak_block, sizeof(tweak_block));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(tweak_block, sizeof(tweak_block));
#endif

    return ret;
}
#endif /* !WOLFSSL_RISCV_ASM */
#endif

#ifdef WOLFSSL_AESXTS_STREAM

/* Block-streaming AES-XTS tweak setup.
 *
 * xaes  AES keys to use for block encrypt/decrypt
 * i     readwrite value to use for tweak
 *
 * returns 0 on success
 */
static int AesXtsInitTweak_sw(XtsAes* xaes, byte* i) {
    int ret;
    WC_AES_ARM64_SVR_BEGIN();
    ret = wc_AesEncryptDirect(&xaes->tweak, i, i);
    WC_AES_ARM64_SVR_END();
    return ret;
}

#endif /* WOLFSSL_AESXTS_STREAM */

/* aarch64 parts with the AES crypto extensions run the same asm as the
 * one-shot entry; NEON and table parts have no streaming asm yet. */
#if defined(WOLFSSL_AESXTS_STREAM) && defined(__aarch64__) && \
    defined(WC_AES_USE_ARMASM) && !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
    #define WC_AES_XTS_STREAM_AARCH64
#endif

#if !defined(WC_AES_USE_ARMASM) || (!defined(__aarch64__) && \
    defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)) || \
    defined(WOLFSSL_ARM32_AES_DISPATCH) || defined(WOLFSSL_AESXTS_STREAM)
/* Block-streaming AES-XTS.
 *
 * Supply block-aligned input data with successive calls.  Final call need not
 * be block aligned.
 *
 * xaes  AES keys to use for block encrypt/decrypt
 * out   output buffer to hold cipher text
 * in    input plain text buffer to encrypt
 * sz    size of both out and in buffers
 *
 * returns 0 on success
 */
/* Software AES - XTS Encrypt  */
static int AesXtsEncryptUpdate_sw(XtsAes* xaes, byte* out, const byte* in,
                                  word32 sz,
                                  byte *i)
{
    int ret = 0;
    word32 blocks = (sz / WC_AES_BLOCK_SIZE);
    Aes *aes = &xaes->aes;
    byte buf[WC_AES_BLOCK_SIZE];

    /* One claim for the call: the block routine below is vector code. */
    WC_AES_ARM64_SVR_BEGIN();
#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* Zero first: the registration call takes const void*, and a pointer to
     * an uninitialized object trips -Wmaybe-uninitialized under -Werror. */
    XMEMSET(buf, 0, sizeof(buf));
    wc_MemZero_Add("AesXtsEncryptUpdate_sw buf", buf, sizeof(buf));
#endif

#ifdef HAVE_AES_ECB
    /* encrypt all of buffer at once when possible */
    if (in != out) { /* can not handle inline */
        XMEMCPY(out, i, WC_AES_BLOCK_SIZE);
        if ((ret = _AesXtsHelper(aes, out, in, sz, AES_ENCRYPTION)) != 0) {
            goto done;
        }
    }
#endif

    while (blocks > 0) {
        word32 j;
        byte carry = 0;

#ifdef HAVE_AES_ECB
        if (in == out)
#endif
        { /* check for if inline */
            XMEMCPY(buf, in, WC_AES_BLOCK_SIZE);
            xorbuf(buf, i, WC_AES_BLOCK_SIZE);
            ret = wc_AesEncryptDirect(aes, out, buf);
            if (ret != 0) {
                goto done;
            }
        }
        xorbuf(out, i, WC_AES_BLOCK_SIZE);

        /* multiply by shift left and propagate carry */
        for (j = 0; j < WC_AES_BLOCK_SIZE; j++) {
            byte tmpC;

            tmpC   = (i[j] >> 7) & 0x01;
            i[j] = (byte)(((i[j] << 1) + carry) & 0xFF);
            carry  = tmpC;
        }
        if (carry) {
            i[0] ^= GF_XTS;
        }

        in  += WC_AES_BLOCK_SIZE;
        out += WC_AES_BLOCK_SIZE;
        sz  -= WC_AES_BLOCK_SIZE;
        blocks--;
    }

    /* stealing operation of XTS to handle left overs */
    if (sz > 0) {
        XMEMCPY(buf, out - WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);
        if (sz >= WC_AES_BLOCK_SIZE) { /* extra sanity check before copy */
            ret = BUFFER_E;
            goto done;
        }
        if (in != out) {
            XMEMCPY(out, buf, sz);
            XMEMCPY(buf, in, sz);
        }
        else {
            byte buf2[WC_AES_BLOCK_SIZE];

            XMEMCPY(buf2, buf, sz);
            XMEMCPY(buf, in, sz);
            XMEMCPY(out, buf2, sz);
        }

        xorbuf(buf, i, WC_AES_BLOCK_SIZE);
        ret = wc_AesEncryptDirect(aes, out - WC_AES_BLOCK_SIZE, buf);
        if (ret == 0)
            xorbuf(out - WC_AES_BLOCK_SIZE, i, WC_AES_BLOCK_SIZE);
    }

done:
    WC_AES_ARM64_SVR_END();
    ForceZero(buf, WC_AES_BLOCK_SIZE);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(buf, sizeof(buf));
#endif

    return ret;
}
#endif

#ifdef WOLF_CRYPTO_CB
/* Offer an XTS op to the device. aes is the data key for the direction. The
 * caller's buffers do not outlive the call, so a pending result is an error. */
static int AesXtsCryptoCb(XtsAes* xaes, Aes* aes, int enc, int op,
    byte* out, const byte* in, word32 sz, const byte* i, word32 iSz,
    XtsAesStreamData* stream)
{
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

#ifndef WOLF_CRYPTO_CB_FIND
    if (aes->devId != INVALID_DEVID)
#endif
    {
        ret = wc_CryptoCb_AesXts(xaes, aes, enc, op, out, in, sz, i, iSz,
            stream);
    }
    if (ret == WC_NO_ERR_TRACE(WC_PENDING_E)) {
        ret = BAD_STATE_E;
    }
    return ret;
}
#endif

/* AES with XTS mode. (XTS) XEX encryption with Tweak and cipher text Stealing.
 *
 * xaes  AES keys to use for block encrypt/decrypt
 * out   output buffer to hold cipher text
 * in    input plain text buffer to encrypt
 * sz    size of both out and in buffers
 * i     value to use for tweak
 * iSz   size of i buffer, should always be WC_AES_BLOCK_SIZE but having this input
 *       adds a sanity check on how the user calls the function.
 *
 * returns 0 on success
 */
int wc_AesXtsEncrypt(XtsAes* xaes, byte* out, const byte* in, word32 sz,
        const byte* i, word32 iSz)
{
    int ret;

    Aes *aes;

    if (xaes == NULL || out == NULL || in == NULL || i == NULL) {
        return BAD_FUNC_ARG;
    }

#if FIPS_VERSION3_GE(6,0,0)
    /* SP 800-38E section 4: a data unit is at most 2^20 AES blocks. */
    if (sz > FIPS_AES_XTS_MAX_BYTES_PER_TWEAK) {
        WOLFSSL_MSG("Request exceeds allowed bytes per SP800-38E");
        return BAD_FUNC_ARG;
    }
#endif

    aes = &xaes->aes;

    if (iSz < WC_AES_BLOCK_SIZE) {
        return BAD_FUNC_ARG;
    }

    if (sz < WC_AES_BLOCK_SIZE) {
        WOLFSSL_MSG("Plain text input too small for encryption");
        return BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    ret = AesXtsCryptoCb(xaes, aes, 1, WC_AES_XTS_OP_ONESHOT,
        out, in, sz, i, iSz, NULL);
    if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
        return ret;
    }
#endif

    if ((aes->keylen == 0) || (aes->rounds == 0)) {
        WOLFSSL_MSG("wc_AesXtsEncrypt called with unset encryption key.");
        return BAD_FUNC_ARG;
    }

#if defined(WOLFSSL_RISCV_ASM)
    AES_XTS_encrypt_RISCV64(in, out, sz, i, (byte*)xaes->aes.key,
        (byte*)xaes->tweak.key, (byte*)xaes->aes.tmp, (int)xaes->aes.rounds);
    ret = 0;
#elif !defined(__aarch64__) && defined(WC_AES_USE_ARMASM) && \
      !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
    /* The base 32-bit AES assembly has no XTS variant, so the run-time
     * fallback is the software XTS (which dispatches per-block via
     * wc_AesEncrypt). */
#ifdef WOLFSSL_ARM32_AES_DISPATCH
    if (xaes->aes.use_aes_hw_crypto) {
        int _svr_ret = AES_XTS_encrypt_AARCH32(in, out, sz, i,
            (byte*)xaes->aes.key, (byte*)xaes->tweak.key,
            (byte*)xaes->aes.tmp, xaes->aes.rounds);
        if (_svr_ret != 0) {
            return _svr_ret;
        }
        ret = 0;
    }
    else {
        ret = AesXtsEncrypt_sw(xaes, out, in, sz, i);
    }
#else
    {
        int _svr_ret = AES_XTS_encrypt_AARCH32(in, out, sz, i,
            (byte*)xaes->aes.key, (byte*)xaes->tweak.key, (byte*)xaes->aes.tmp,
            xaes->aes.rounds);
        if (_svr_ret != 0) {
            return _svr_ret;
        }
    }
    ret = 0;
#endif
#elif defined(WOLFSSL_AESNI)
    if (aes->use_aesni) {
        SAVE_VECTOR_REGISTERS(return _svr_ret;);
#if defined(HAVE_INTEL_AVX512)
        if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_XTS_encrypt_avx512(in, out, sz, i,
                                   (const byte*)aes->key,
                                   (const byte*)xaes->tweak.key,
                                   (int)aes->rounds);
            ret = 0;
        }
        else
#endif
#if defined(HAVE_INTEL_VAES)
        if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_XTS_encrypt_vaes(in, out, sz, i,
                                 (const byte*)aes->key,
                                 (const byte*)xaes->tweak.key,
                                 (int)aes->rounds);
            ret = 0;
        }
        else
#endif
#if defined(WC_AES_XTS_HAVE_AVX1)
        if (IS_INTEL_AVX1(intel_flags)) {
            AES_XTS_encrypt_avx1(in, out, sz, i,
                                 (const byte*)aes->key,
                                 (const byte*)xaes->tweak.key,
                                 (int)aes->rounds);
            ret = 0;
        }
        else
#endif
        {
            AES_XTS_encrypt_aesni(in, out, sz, i,
                                  (const byte*)aes->key,
                                  (const byte*)xaes->tweak.key,
                                  (int)aes->rounds);
            ret = 0;
        }
        RESTORE_VECTOR_REGISTERS();
    }
    else {
        ret = AesXtsEncrypt_sw(xaes, out, in, sz, i);
    }
#elif defined(__aarch64__) && defined(WC_AES_USE_ARMASM)
    /* One claim for the whole aarch64 section below. */
    SAVE_VECTOR_REGISTERS(return _svr_ret;);
#if !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
    if (aes->use_aes_hw_crypto) {
        AES_XTS_encrypt_AARCH64(in, out, sz, i, (byte*)xaes->aes.key,
            (byte*)xaes->tweak.key, (byte*)xaes->aes.tmp, xaes->aes.rounds);
        ret = 0;
    }
    else
#endif
#if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON)
#ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
    if (sz >= 32)
#endif
    {
        AES_XTS_encrypt_NEON(in, out, sz, i, (byte*)xaes->aes.key,
            (byte*)xaes->tweak.key, (byte*)xaes->aes.tmp, xaes->aes.rounds);
        ret = 0;
    }
#ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
    else
#endif
#endif
#ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
    {
        AES_XTS_encrypt(in, out, sz, i, (byte*)xaes->aes.key,
            (byte*)xaes->tweak.key, (byte*)xaes->aes.tmp, xaes->aes.rounds);
        ret = 0;
    }
#endif
    RESTORE_VECTOR_REGISTERS();
#elif defined(WOLFSSL_PPC64_ASM)
    AES_XTS_encrypt(in, out, sz, i, (byte*)xaes->aes.key,
        (byte*)xaes->tweak.key, (byte*)xaes->aes.tmp, xaes->aes.rounds);
    ret = 0;
#else
    ret = AesXtsEncrypt_sw(xaes, out, in, sz, i);
#endif

    return ret;
}

#ifdef WOLFSSL_AESXTS_STREAM

/* Block-streaming AES-XTS.
 *
 * xaes  AES keys to use for block encrypt/decrypt
 * i     readwrite value to use for tweak
 * iSz   size of i buffer, should always be WC_AES_BLOCK_SIZE but having this input
 *       adds a sanity check on how the user calls the function.
 *
 * returns 0 on success
 */
int wc_AesXtsEncryptInit(XtsAes* xaes, const byte* i, word32 iSz,
                         struct XtsAesStreamData *stream)
{
    int ret;

    Aes *aes;

    if ((xaes == NULL) || (i == NULL) || (stream == NULL)) {
        return BAD_FUNC_ARG;
    }

    if (iSz < WC_AES_BLOCK_SIZE) {
        return BAD_FUNC_ARG;
    }

    aes = &xaes->aes;

#ifdef WOLF_CRYPTO_CB
    ret = AesXtsCryptoCb(xaes, aes, 1, WC_AES_XTS_OP_INIT,
        NULL, NULL, 0, i, iSz, stream);
    if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
        if (ret == 0) {
            stream->bytes_crypted_with_this_tweak = 0;
        }
        return ret;
    }
#endif

    if ((aes->keylen == 0) || (aes->rounds == 0)) {
        WOLFSSL_MSG("wc_AesXtsEncrypt called with unset encryption key.");
        return BAD_FUNC_ARG;
    }

    XMEMCPY(stream->tweak_block, i, WC_AES_BLOCK_SIZE);
    stream->bytes_crypted_with_this_tweak = 0;

    {
#if defined(WOLFSSL_AESNI)
        if (aes->use_aesni) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
#if defined(HAVE_INTEL_AVX512)
            if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_XTS_init_avx512(stream->tweak_block,
                                    (const byte*)xaes->tweak.key,
                                    (int)xaes->tweak.rounds);
                ret = 0;
            }
            else
#endif
#if defined(HAVE_INTEL_VAES)
            if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_XTS_init_vaes(stream->tweak_block,
                                  (const byte*)xaes->tweak.key,
                                  (int)xaes->tweak.rounds);
                ret = 0;
            }
            else
#endif
#if defined(WC_AES_XTS_HAVE_AVX1)
            if (IS_INTEL_AVX1(intel_flags)) {
                AES_XTS_init_avx1(stream->tweak_block,
                                  (const byte*)xaes->tweak.key,
                                  (int)xaes->tweak.rounds);
                ret = 0;
            }
            else
#endif
            {
                AES_XTS_init_aesni(stream->tweak_block,
                                   (const byte*)xaes->tweak.key,
                                   (int)xaes->tweak.rounds);
                ret = 0;
            }
            RESTORE_VECTOR_REGISTERS();
        }
        else
#endif /* WOLFSSL_AESNI */
        {
            ret = AesXtsInitTweak_sw(xaes, stream->tweak_block);
        }
    }

    return ret;
}

/* Block-streaming AES-XTS
 *
 * Note that sz must be >= WC_AES_BLOCK_SIZE in each call, and must be a multiple
 * of WC_AES_BLOCK_SIZE in each call to wc_AesXtsEncryptUpdate().
 * wc_AesXtsEncryptFinal() can handle any length >= WC_AES_BLOCK_SIZE.
 *
 * xaes  AES keys to use for block encrypt/decrypt
 * out   output buffer to hold cipher text
 * in    input plain text buffer to encrypt
 * sz    size of both out and in buffers -- must be >= WC_AES_BLOCK_SIZE.
 * i     value to use for tweak
 * iSz   size of i buffer, should always be WC_AES_BLOCK_SIZE but having this input
 *       adds a sanity check on how the user calls the function.
 *
 * returns 0 on success
 */
/* The byte count is written back only after the work succeeds, so a failed
 * claim leaves nothing to undo. */
static int AesXtsEncryptUpdate(XtsAes* xaes, byte* out, const byte* in, word32 sz,
                           struct XtsAesStreamData *stream)
{
    int ret;
#ifndef WC_AESXTS_STREAM_NO_REQUEST_ACCOUNTING
    word32 newTweakBytes;
#endif

#if defined(WOLFSSL_AESNI) || defined(WC_AES_XTS_STREAM_AARCH64)
    Aes *aes;
#endif
#ifdef WC_AES_XTS_STREAM_AARCH64
    /* Scratch for the asm's ciphertext-stealing tail.  Not xaes->aes.tmp:
     * that is shared across concurrent requests on one tfm. */
    ALIGN16 byte xts_tmp[WC_AES_BLOCK_SIZE];
#endif

    if (xaes == NULL || out == NULL || in == NULL) {
        return BAD_FUNC_ARG;
    }

#if defined(WOLFSSL_AESNI) || defined(WC_AES_XTS_STREAM_AARCH64)
    aes = &xaes->aes;
#endif

    if (sz < WC_AES_BLOCK_SIZE) {
        WOLFSSL_MSG("Plain text input too small for encryption");
        return BAD_FUNC_ARG;
    }

    if (stream->bytes_crypted_with_this_tweak & ((word32)WC_AES_BLOCK_SIZE - 1U))
    {
        WOLFSSL_MSG("Call to AesXtsEncryptUpdate after previous finalizing call");
        return BAD_FUNC_ARG;
    }

#ifndef WC_AESXTS_STREAM_NO_REQUEST_ACCOUNTING
    /* Outside FIPS the cap is only a recommendation (SP800-38E p.2, on IEEE
     * 1619 5.1), so a stream may run longer.  Refuse once the count can no
     * longer advance. */
    if (! WC_SAFE_SUM_WORD32(stream->bytes_crypted_with_this_tweak, sz,
                             newTweakBytes))
    {
        WOLFSSL_MSG("Overflow of stream->bytes_crypted_with_this_tweak "
                    "in AesXtsEncryptUpdate().");
        return BAD_FUNC_ARG;
    }
#endif
#if FIPS_VERSION3_GE(6,0,0)
    /* SP 800-38E section 4: a data unit is at most 2^20 AES blocks. */
    if (newTweakBytes > FIPS_AES_XTS_MAX_BYTES_PER_TWEAK)
    {
        WOLFSSL_MSG("Request exceeds allowed bytes per SP800-38E");
        return BAD_FUNC_ARG;
    }
#endif
#ifdef WOLF_CRYPTO_CB
    ret = AesXtsCryptoCb(xaes, &xaes->aes, 1, WC_AES_XTS_OP_UPDATE, out, in, sz,
        NULL, 0, stream);
    if ((ret == WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) &&
            ((xaes->aes.keylen == 0) || (xaes->aes.rounds == 0))) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
#endif
    {
#if defined(WOLFSSL_AESNI)
        if (aes->use_aesni) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
#if defined(HAVE_INTEL_AVX512)
            if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_XTS_encrypt_update_avx512(in, out, sz,
                                              (const byte*)aes->key,
                                              stream->tweak_block,
                                              (int)aes->rounds);
                ret = 0;
            }
            else
#endif
#if defined(HAVE_INTEL_VAES)
            if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_XTS_encrypt_update_vaes(in, out, sz,
                                            (const byte*)aes->key,
                                            stream->tweak_block,
                                            (int)aes->rounds);
                ret = 0;
            }
            else
#endif
#if defined(WC_AES_XTS_HAVE_AVX1)
            if (IS_INTEL_AVX1(intel_flags)) {
                AES_XTS_encrypt_update_avx1(in, out, sz,
                                            (const byte*)aes->key,
                                            stream->tweak_block,
                                            (int)aes->rounds);
                ret = 0;
            }
            else
#endif
            {
                AES_XTS_encrypt_update_aesni(in, out, sz,
                                            (const byte*)aes->key,
                                            stream->tweak_block,
                                            (int)aes->rounds);
                ret = 0;
            }
            RESTORE_VECTOR_REGISTERS();
        }
        else
#endif /* WOLFSSL_AESNI */
#ifdef WC_AES_XTS_STREAM_AARCH64
        if (aes->use_aes_hw_crypto) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
            AES_XTS_encrypt_update_AARCH64(in, out, sz, (byte*)aes->key,
                stream->tweak_block, xts_tmp, (int)aes->rounds);
            ret = 0;
            ForceZero(xts_tmp, sizeof(xts_tmp));
            RESTORE_VECTOR_REGISTERS();
        }
        else
#endif
        {
            ret = AesXtsEncryptUpdate_sw(xaes, out, in, sz, stream->tweak_block);
        }
    }

#ifndef WC_AESXTS_STREAM_NO_REQUEST_ACCOUNTING
    if (ret == 0) {
        stream->bytes_crypted_with_this_tweak = newTweakBytes;
    }
#endif

    return ret;
}

int wc_AesXtsEncryptUpdate(XtsAes* xaes, byte* out, const byte* in, word32 sz,
                           struct XtsAesStreamData *stream)
{
    if (stream == NULL)
        return BAD_FUNC_ARG;
    if (sz & ((word32)WC_AES_BLOCK_SIZE - 1U))
        return BAD_FUNC_ARG;
    return AesXtsEncryptUpdate(xaes, out, in, sz, stream);
}

int wc_AesXtsEncryptFinal(XtsAes* xaes, byte* out, const byte* in, word32 sz,
                           struct XtsAesStreamData *stream)
{
    int ret;
    if (stream == NULL)
        return BAD_FUNC_ARG;
    if (sz > 0)
        ret = AesXtsEncryptUpdate(xaes, out, in, sz, stream);
    else
        ret = 0;
    /* force the count odd, to assure error on attempt to AesXtsEncryptUpdate()
     * after finalization.
     */
    stream->bytes_crypted_with_this_tweak |= 1U;
    ForceZero(stream->tweak_block, WC_AES_BLOCK_SIZE);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(stream->tweak_block, WC_AES_BLOCK_SIZE);
#endif
    return ret;
}

#endif /* WOLFSSL_AESXTS_STREAM */

#ifdef HAVE_AES_DECRYPT

/* Same process as encryption but use aes_decrypt key.
 *
 * xaes  AES keys to use for block encrypt/decrypt
 * out   output buffer to hold plain text
 * in    input cipher text buffer to decrypt
 * sz    size of both out and in buffers
 * i     value to use for tweak
 *
 * returns 0 on success
 */
/* Software AES - XTS Decrypt */

#if (!defined(WC_AES_USE_ARMASM) || (!defined(__aarch64__) && \
     defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)) || \
     defined(WOLFSSL_ARM32_AES_DISPATCH)) && !defined(WOLFSSL_PPC64_ASM)
static int AesXtsDecryptUpdate_sw(XtsAes* xaes, byte* out, const byte* in,
                                  word32 sz, byte *i);

#if !defined(WOLFSSL_RISCV_ASM)
static int AesXtsDecrypt_sw(XtsAes* xaes, byte* out, const byte* in, word32 sz,
        const byte* i)
{
    int ret;
    byte tweak_block[WC_AES_BLOCK_SIZE];

    /* One claim for the tweak and the data below it. */
    WC_AES_ARM64_SVR_BEGIN();
#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* Zero first: the registration call takes const void*, and a pointer to
     * an uninitialized object trips -Wmaybe-uninitialized under -Werror. */
    XMEMSET(tweak_block, 0, sizeof(tweak_block));
    wc_MemZero_Add("AesXtsDecrypt_sw tweak_block", tweak_block,
        sizeof(tweak_block));
#endif
    ret = wc_AesEncryptDirect(&xaes->tweak, tweak_block, i);
    if (ret == 0)
        ret = AesXtsDecryptUpdate_sw(xaes, out, in, sz, tweak_block);
    WC_AES_ARM64_SVR_END();
    ForceZero(tweak_block, sizeof(tweak_block));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(tweak_block, sizeof(tweak_block));
#endif

    return ret;
}
#endif /* !WOLFSSL_RISCV_ASM */
#endif

#if (!defined(WC_AES_USE_ARMASM) || (!defined(__aarch64__) && \
    defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)) || \
    defined(WOLFSSL_ARM32_AES_DISPATCH)) || defined(WOLFSSL_AESXTS_STREAM)
/* Block-streaming AES-XTS.
 *
 * Same process as encryption but use decrypt key.
 *
 * Supply block-aligned input data with successive calls.  Final call need not
 * be block aligned.
 *
 * xaes  AES keys to use for block encrypt/decrypt
 * out   output buffer to hold plain text
 * in    input cipher text buffer to decrypt
 * sz    size of both out and in buffers
 * i     value to use for tweak
 *
 * returns 0 on success
 */
/* Software AES - XTS Decrypt */
static int AesXtsDecryptUpdate_sw(XtsAes* xaes, byte* out, const byte* in,
                                  word32 sz, byte *i)
{
    int ret = 0;
    word32 blocks = (sz / WC_AES_BLOCK_SIZE);
#ifdef WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS
    Aes *aes = &xaes->aes_decrypt;
#else
    Aes *aes = &xaes->aes;
#endif
    word32 j;
    byte carry = 0;
    byte stl = (sz % WC_AES_BLOCK_SIZE);
    byte buf[WC_AES_BLOCK_SIZE];
    byte tmp2[WC_AES_BLOCK_SIZE];

    /* if Stealing then break out of loop one block early to handle special
     * case */
    if (stl > 0) {
        blocks--;
    }

    /* One claim for the call: the block routine below is vector code. */
    WC_AES_ARM64_SVR_BEGIN();
#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* Zero first: the registration call takes const void*, and a pointer to
     * an uninitialized object trips -Wmaybe-uninitialized under -Werror. */
    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(tmp2, 0, sizeof(tmp2));
    wc_MemZero_Add("AesXtsDecryptUpdate_sw buf", buf, sizeof(buf));
    wc_MemZero_Add("AesXtsDecryptUpdate_sw tmp2", tmp2, sizeof(tmp2));
#endif

#ifdef HAVE_AES_ECB
    /* decrypt all of buffer at once when possible */
    if (in != out) { /* can not handle inline */
        XMEMCPY(out, i, WC_AES_BLOCK_SIZE);
        if ((ret = _AesXtsHelper(aes, out, in, sz, AES_DECRYPTION)) != 0) {
            goto done;
        }
    }
#endif

    while (blocks > 0) {
#ifdef HAVE_AES_ECB
        if (in == out)
#endif
        { /* check for if inline */
            XMEMCPY(buf, in, WC_AES_BLOCK_SIZE);
            xorbuf(buf, i, WC_AES_BLOCK_SIZE);
            ret = wc_AesDecryptDirect(aes, out, buf);
            if (ret != 0) {
                goto done;
            }
        }
        xorbuf(out, i, WC_AES_BLOCK_SIZE);

        /* multiply by shift left and propagate carry */
        for (j = 0; j < WC_AES_BLOCK_SIZE; j++) {
            byte tmpC;

            tmpC   = (i[j] >> 7) & 0x01;
            i[j] = (byte)(((i[j] << 1) + carry) & 0xFF);
            carry  = tmpC;
        }
        if (carry) {
            i[0] ^= GF_XTS;
        }
        carry = 0;

        in  += WC_AES_BLOCK_SIZE;
        out += WC_AES_BLOCK_SIZE;
        sz  -= WC_AES_BLOCK_SIZE;
        blocks--;
    }

    /* stealing operation of XTS to handle left overs */
    if (sz >= WC_AES_BLOCK_SIZE) {
        /* multiply by shift left and propagate carry */
        for (j = 0; j < WC_AES_BLOCK_SIZE; j++) {
            byte tmpC;

            tmpC   = (i[j] >> 7) & 0x01;
            tmp2[j] = (byte)((i[j] << 1) + carry);
            carry  = tmpC;
        }
        if (carry) {
            tmp2[0] ^= GF_XTS;
        }

        XMEMCPY(buf, in, WC_AES_BLOCK_SIZE);
        xorbuf(buf, tmp2, WC_AES_BLOCK_SIZE);
        ret = wc_AesDecryptDirect(aes, out, buf);
        if (ret != 0) {
            goto done;
        }
        xorbuf(out, tmp2, WC_AES_BLOCK_SIZE);

        /* tmp2 holds partial | last */
        XMEMCPY(tmp2, out, WC_AES_BLOCK_SIZE);
        in  += WC_AES_BLOCK_SIZE;
        out += WC_AES_BLOCK_SIZE;
        sz  -= WC_AES_BLOCK_SIZE;

        /* Make buffer with end of cipher text | last */
        XMEMCPY(buf, tmp2, WC_AES_BLOCK_SIZE);
        if (sz >= WC_AES_BLOCK_SIZE) { /* extra sanity check before copy */
            ret = BUFFER_E;
            goto done;
        }
        XMEMCPY(buf, in,   sz);
        XMEMCPY(out, tmp2, sz);

        xorbuf(buf, i, WC_AES_BLOCK_SIZE);
        ret = wc_AesDecryptDirect(aes, tmp2, buf);
        if (ret != 0) {
            goto done;
        }
        xorbuf(tmp2, i, WC_AES_BLOCK_SIZE);
        XMEMCPY(out - WC_AES_BLOCK_SIZE, tmp2, WC_AES_BLOCK_SIZE);
    }

done:
    WC_AES_ARM64_SVR_END();
    ForceZero(buf, WC_AES_BLOCK_SIZE);
    ForceZero(tmp2, WC_AES_BLOCK_SIZE);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(buf, sizeof(buf));
    wc_MemZero_Check(tmp2, sizeof(tmp2));
#endif

    return ret;
}
#endif

/* Same process as encryption but Aes key is AES_DECRYPTION type.
 *
 * xaes  AES keys to use for block encrypt/decrypt
 * out   output buffer to hold plain text
 * in    input cipher text buffer to decrypt
 * sz    size of both out and in buffers
 * i     value to use for tweak
 * iSz   size of i buffer, should always be WC_AES_BLOCK_SIZE but having this input
 *       adds a sanity check on how the user calls the function.
 *
 * returns 0 on success
 */
int wc_AesXtsDecrypt(XtsAes* xaes, byte* out, const byte* in, word32 sz,
        const byte* i, word32 iSz)
{
    int ret;
    Aes *aes;

    if (xaes == NULL || out == NULL || in == NULL || i == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS
    aes = &xaes->aes_decrypt;
#else
    aes = &xaes->aes;
#endif

#if FIPS_VERSION3_GE(6,0,0)
    /* SP 800-38E section 4: a data unit is at most 2^20 AES blocks. */
    if (sz > FIPS_AES_XTS_MAX_BYTES_PER_TWEAK) {
        WOLFSSL_MSG("Request exceeds allowed bytes per SP800-38E");
        return BAD_FUNC_ARG;
    }
#endif

    if (iSz < WC_AES_BLOCK_SIZE) {
        return BAD_FUNC_ARG;
    }

    if (sz < WC_AES_BLOCK_SIZE) {
        WOLFSSL_MSG("Cipher text input too small for decryption");
        return BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    ret = AesXtsCryptoCb(xaes, aes, 0, WC_AES_XTS_OP_ONESHOT,
        out, in, sz, i, iSz, NULL);
    if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
        return ret;
    }
#endif

    if ((aes->keylen == 0) || (aes->rounds == 0)) {
        WOLFSSL_MSG("wc_AesXtsDecrypt called with unset decryption key.");
        return BAD_FUNC_ARG;
    }

#if defined(WOLFSSL_RISCV_ASM)
    /* Use the selected decrypt schedule (aes), not xaes->aes - under
     * WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS xaes->aes holds the
     * ENCRYPT schedule; matches the AESNI branch below. */
    AES_XTS_decrypt_RISCV64(in, out, sz, i, (byte*)aes->key,
        (byte*)xaes->tweak.key, (byte*)aes->tmp, (int)aes->rounds);
    ret = 0;
#elif !defined(__aarch64__) && defined(WC_AES_USE_ARMASM) && \
      !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
    /* The base 32-bit AES assembly has no XTS variant, so the run-time
     * fallback is the software XTS (which dispatches per-block via
     * wc_AesDecrypt). */
#ifdef WOLFSSL_ARM32_AES_DISPATCH
    if (aes->use_aes_hw_crypto) {
        ret = AES_XTS_decrypt_AARCH32(in, out, sz, i, (byte*)aes->key,
            (byte*)xaes->tweak.key, (byte*)aes->tmp, aes->rounds);
    }
    else {
        ret = AesXtsDecrypt_sw(xaes, out, in, sz, i);
    }
#else
    ret = AES_XTS_decrypt_AARCH32(in, out, sz, i, (byte*)aes->key,
        (byte*)xaes->tweak.key, (byte*)aes->tmp, aes->rounds);
#endif
#elif defined(WOLFSSL_AESNI)
    if (aes->use_aesni) {
        SAVE_VECTOR_REGISTERS(return _svr_ret;);
#if defined(HAVE_INTEL_AVX512)
        if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_XTS_decrypt_avx512(in, out, sz, i,
                                   (const byte*)aes->key,
                                   (const byte*)xaes->tweak.key,
                                   (int)aes->rounds);
            ret = 0;
        }
        else
#endif
#if defined(HAVE_INTEL_VAES)
        if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
            AES_XTS_decrypt_vaes(in, out, sz, i,
                                 (const byte*)aes->key,
                                 (const byte*)xaes->tweak.key,
                                 (int)aes->rounds);
            ret = 0;
        }
        else
#endif
#if defined(WC_AES_XTS_HAVE_AVX1)
        if (IS_INTEL_AVX1(intel_flags)) {
            AES_XTS_decrypt_avx1(in, out, sz, i,
                                 (const byte*)aes->key,
                                 (const byte*)xaes->tweak.key,
                                 (int)aes->rounds);
            ret = 0;
        }
        else
#endif
        {
            AES_XTS_decrypt_aesni(in, out, sz, i,
                                  (const byte*)aes->key,
                                  (const byte*)xaes->tweak.key,
                                  (int)aes->rounds);
            ret = 0;
        }
        RESTORE_VECTOR_REGISTERS();
    }
    else {
        ret = AesXtsDecrypt_sw(xaes, out, in, sz, i);
    }
#elif defined(__aarch64__) && defined(WC_AES_USE_ARMASM)
    /* One claim for the whole aarch64 section below. */
    SAVE_VECTOR_REGISTERS(return _svr_ret;);
#if !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
    if (aes->use_aes_hw_crypto) {
        AES_XTS_decrypt_AARCH64(in, out, sz, i, (byte*)aes->key,
            (byte*)xaes->tweak.key, (byte*)aes->tmp, aes->rounds);
        ret = 0;
    }
    else
#endif
#if defined(__aarch64__) && !defined(WOLFSSL_ARMASM_NO_NEON)
#ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
    if (sz >= 64)
#endif
    {
        AES_XTS_decrypt_NEON(in, out, sz, i, (byte*)aes->key,
            (byte*)xaes->tweak.key, (byte*)aes->tmp, aes->rounds);
        ret = 0;
    }
#ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
    else
#endif
#endif
#ifndef WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP
    {
        AES_XTS_decrypt(in, out, sz, i, (byte*)aes->key,
            (byte*)xaes->tweak.key, (byte*)aes->tmp, aes->rounds);
        ret = 0;
    }
#endif
    RESTORE_VECTOR_REGISTERS();
#elif defined(WOLFSSL_PPC64_ASM)
    AES_XTS_decrypt(in, out, sz, i, (byte*)aes->key,
        (byte*)xaes->tweak.key, (byte*)aes->tmp, aes->rounds);
    ret = 0;
#else
    ret = AesXtsDecrypt_sw(xaes, out, in, sz, i);
#endif

    return ret;
}

#ifdef WOLFSSL_AESXTS_STREAM

/* Same process as encryption but Aes key is AES_DECRYPTION type.
 *
 * xaes  AES keys to use for block encrypt/decrypt
 * i     readwrite value to use for tweak
 * iSz   size of i buffer, should always be WC_AES_BLOCK_SIZE but having this input
 *       adds a sanity check on how the user calls the function.
 *
 * returns 0 on success
 */
int wc_AesXtsDecryptInit(XtsAes* xaes, const byte* i, word32 iSz,
                         struct XtsAesStreamData *stream)
{
    int ret;
    Aes *aes;

    if ((xaes == NULL) || (i == NULL) || (stream == NULL)) {
        return BAD_FUNC_ARG;
    }

#ifdef WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS
    aes = &xaes->aes_decrypt;
#else
    aes = &xaes->aes;
#endif

    if (iSz < WC_AES_BLOCK_SIZE) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    ret = AesXtsCryptoCb(xaes, aes, 0, WC_AES_XTS_OP_INIT,
        NULL, NULL, 0, i, iSz, stream);
    if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
        if (ret == 0) {
            stream->bytes_crypted_with_this_tweak = 0;
        }
        return ret;
    }
#endif

    if ((aes->keylen == 0) || (aes->rounds == 0)) {
        WOLFSSL_MSG("wc_AesXtsDecrypt called with unset decryption key.");
        return BAD_FUNC_ARG;
    }

    XMEMCPY(stream->tweak_block, i, WC_AES_BLOCK_SIZE);
    stream->bytes_crypted_with_this_tweak = 0;

    {
#if defined(WOLFSSL_AESNI)
        if (aes->use_aesni) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
#if defined(HAVE_INTEL_AVX512)
            if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_XTS_init_avx512(stream->tweak_block,
                                    (const byte*)xaes->tweak.key,
                                    (int)xaes->tweak.rounds);
                ret = 0;
            }
            else
#endif
#if defined(HAVE_INTEL_VAES)
            if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_XTS_init_vaes(stream->tweak_block,
                                  (const byte*)xaes->tweak.key,
                                  (int)xaes->tweak.rounds);
                ret = 0;
            }
            else
#endif
#if defined(WC_AES_XTS_HAVE_AVX1)
            if (IS_INTEL_AVX1(intel_flags)) {
                AES_XTS_init_avx1(stream->tweak_block,
                                  (const byte*)xaes->tweak.key,
                                  (int)xaes->tweak.rounds);
                ret = 0;
            }
            else
#endif
            {
                AES_XTS_init_aesni(stream->tweak_block,
                                   (const byte*)xaes->tweak.key,
                                   (int)xaes->tweak.rounds);
                ret = 0;
            }
            RESTORE_VECTOR_REGISTERS();
        }
        else
#endif /* WOLFSSL_AESNI */
        {
            ret = AesXtsInitTweak_sw(xaes, stream->tweak_block);
        }

    }

    return ret;
}

/* Block-streaming AES-XTS
 *
 * Note that sz must be >= WC_AES_BLOCK_SIZE in each call, and must be a multiple
 * of WC_AES_BLOCK_SIZE in each call to wc_AesXtsDecryptUpdate().
 * wc_AesXtsDecryptFinal() can handle any length >= WC_AES_BLOCK_SIZE.
 *
 * xaes  AES keys to use for block encrypt/decrypt
 * out   output buffer to hold plain text
 * in    input cipher text buffer to decrypt
 * sz    size of both out and in buffers
 * i     tweak buffer of size WC_AES_BLOCK_SIZE.
 *
 * returns 0 on success
 */
/* The byte count is written back only after the work succeeds, so a failed
 * claim leaves nothing to undo. */
static int AesXtsDecryptUpdate(XtsAes* xaes, byte* out, const byte* in, word32 sz,
                           struct XtsAesStreamData *stream)
{
    int ret;
#ifndef WC_AESXTS_STREAM_NO_REQUEST_ACCOUNTING
    word32 newTweakBytes;
#endif
#if defined(WOLFSSL_AESNI) || defined(WC_AES_XTS_STREAM_AARCH64)
    Aes *aes;
#endif
#ifdef WC_AES_XTS_STREAM_AARCH64
    /* Scratch for the asm's ciphertext-stealing tail.  Not xaes->aes.tmp:
     * that is shared across concurrent requests on one tfm. */
    ALIGN16 byte xts_tmp[WC_AES_BLOCK_SIZE];
#endif

    if (xaes == NULL || out == NULL || in == NULL) {
        return BAD_FUNC_ARG;
    }

#if defined(WOLFSSL_AESNI) || defined(WC_AES_XTS_STREAM_AARCH64)
#ifdef WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS
    aes = &xaes->aes_decrypt;
#else
    aes = &xaes->aes;
#endif
#endif

    if (sz < WC_AES_BLOCK_SIZE) {
        WOLFSSL_MSG("Cipher text input too small for decryption");
        return BAD_FUNC_ARG;
    }

    if (stream->bytes_crypted_with_this_tweak &
        ((word32)WC_AES_BLOCK_SIZE - 1U))
    {
        WOLFSSL_MSG("AesXtsDecryptUpdate after previous finalizing call");
        return BAD_FUNC_ARG;
    }

#ifndef WC_AESXTS_STREAM_NO_REQUEST_ACCOUNTING
    /* Outside FIPS the cap is only a recommendation (SP800-38E p.2, on IEEE
     * 1619 5.1), so a stream may run longer.  Refuse once the count can no
     * longer advance. */
    if (! WC_SAFE_SUM_WORD32(stream->bytes_crypted_with_this_tweak, sz,
                             newTweakBytes))
    {
        WOLFSSL_MSG("Overflow of stream->bytes_crypted_with_this_tweak "
                    "in AesXtsDecryptUpdate().");
        return BAD_FUNC_ARG;
    }
#endif
#if FIPS_VERSION3_GE(6,0,0)
    /* SP 800-38E section 4: a data unit is at most 2^20 AES blocks. */
    if (newTweakBytes > FIPS_AES_XTS_MAX_BYTES_PER_TWEAK)
    {
        WOLFSSL_MSG("Request exceeds allowed bytes per SP800-38E");
        return BAD_FUNC_ARG;
    }
#endif

#ifdef WOLF_CRYPTO_CB
    {
    #ifdef WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS
        Aes* key = &xaes->aes_decrypt;
    #else
        Aes* key = &xaes->aes;
    #endif
        ret = AesXtsCryptoCb(xaes, key, 0, WC_AES_XTS_OP_UPDATE, out, in, sz,
            NULL, 0, stream);
        if ((ret == WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) &&
                ((key->keylen == 0) || (key->rounds == 0))) {
            ret = BAD_FUNC_ARG;
        }
    }
    if (ret == WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
#endif
    {
#if defined(WOLFSSL_AESNI)
        if (aes->use_aesni) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
#if defined(HAVE_INTEL_AVX512)
            if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_XTS_decrypt_update_avx512(in, out, sz,
                                              (const byte*)aes->key,
                                              stream->tweak_block,
                                              (int)aes->rounds);
                ret = 0;
            }
            else
#endif
#if defined(HAVE_INTEL_VAES)
            if (IS_INTEL_AVX2(intel_flags) && AES_USE_VAES(intel_flags)) {
                AES_XTS_decrypt_update_vaes(in, out, sz,
                                            (const byte*)aes->key,
                                            stream->tweak_block,
                                            (int)aes->rounds);
                ret = 0;
            }
            else
#endif
#if defined(WC_AES_XTS_HAVE_AVX1)
            if (IS_INTEL_AVX1(intel_flags)) {
                AES_XTS_decrypt_update_avx1(in, out, sz,
                                            (const byte*)aes->key,
                                            stream->tweak_block,
                                            (int)aes->rounds);
                ret = 0;
            }
            else
#endif
            {
                AES_XTS_decrypt_update_aesni(in, out, sz,
                                             (const byte*)aes->key,
                                             stream->tweak_block,
                                             (int)aes->rounds);
                ret = 0;
            }
            RESTORE_VECTOR_REGISTERS();
        }
        else
#endif /* WOLFSSL_AESNI */
#ifdef WC_AES_XTS_STREAM_AARCH64
        if (aes->use_aes_hw_crypto) {
            SAVE_VECTOR_REGISTERS(return _svr_ret;);
            AES_XTS_decrypt_update_AARCH64(in, out, sz, (byte*)aes->key,
                stream->tweak_block, xts_tmp, (int)aes->rounds);
            ret = 0;
            ForceZero(xts_tmp, sizeof(xts_tmp));
            RESTORE_VECTOR_REGISTERS();
        }
        else
#endif
        {
            ret = AesXtsDecryptUpdate_sw(xaes, out, in, sz,
                                         stream->tweak_block);
        }
    }

#ifndef WC_AESXTS_STREAM_NO_REQUEST_ACCOUNTING
    if (ret == 0) {
        stream->bytes_crypted_with_this_tweak = newTweakBytes;
    }
#endif

    return ret;
}

int wc_AesXtsDecryptUpdate(XtsAes* xaes, byte* out, const byte* in, word32 sz,
                           struct XtsAesStreamData *stream)
{
    if (stream == NULL)
        return BAD_FUNC_ARG;
    if (sz & ((word32)WC_AES_BLOCK_SIZE - 1U))
        return BAD_FUNC_ARG;
    return AesXtsDecryptUpdate(xaes, out, in, sz, stream);
}

int wc_AesXtsDecryptFinal(XtsAes* xaes, byte* out, const byte* in, word32 sz,
                           struct XtsAesStreamData *stream)
{
    int ret;
    if (stream == NULL)
        return BAD_FUNC_ARG;
    if (sz > 0)
        ret = AesXtsDecryptUpdate(xaes, out, in, sz, stream);
    else
        ret = 0;
    ForceZero(stream->tweak_block, WC_AES_BLOCK_SIZE);
    /* force the count odd, to assure error on attempt to AesXtsEncryptUpdate()
     * after finalization.
     */
    stream->bytes_crypted_with_this_tweak |= 1U;
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(stream->tweak_block, WC_AES_BLOCK_SIZE);
#endif
    return ret;
}

#endif /* WOLFSSL_AESXTS_STREAM */
#endif /* HAVE_AES_DECRYPT */

/* Same as wc_AesXtsEncryptSector but the sector gets incremented by one every
 * sectorSz bytes
 *
 * xaes     AES keys to use for block encrypt
 * out      output buffer to hold cipher text
 * in       input plain text buffer to encrypt
 * sz       size of both out and in buffers
 * sector   value to use for tweak
 * sectorSz size of the sector
 *
 * returns 0 on success
 */
/* Each sector is its own data unit; wc_AesXtsEncrypt() applies the limit. */
int wc_AesXtsEncryptConsecutiveSectors(XtsAes* aes, byte* out, const byte* in,
        word32 sz, word64 sector, word32 sectorSz)
{
    int ret  = 0;
    word32 iter = 0;
    word32 sectorCount;
    word32 remainder;

    if (aes == NULL || out == NULL || in == NULL || sectorSz == 0) {
        return BAD_FUNC_ARG;
    }

    if (sz < WC_AES_BLOCK_SIZE) {
        WOLFSSL_MSG("Cipher text input too small for encryption");
        return BAD_FUNC_ARG;
    }

    sectorCount  = sz / sectorSz;
    remainder = sz % sectorSz;

    while (sectorCount) {
        ret = wc_AesXtsEncryptSector(aes, out + (iter * sectorSz),
                in + (iter * sectorSz), sectorSz, sector);
        if (ret != 0)
            break;

        sectorCount--;
        iter++;
        sector++;
    }

    if (remainder && ret == 0)
        ret = wc_AesXtsEncryptSector(aes, out + (iter * sectorSz),
                in + (iter * sectorSz), remainder, sector);

    return ret;
}

#ifdef HAVE_AES_DECRYPT

/* Same as wc_AesXtsEncryptConsecutiveSectors but Aes key is AES_DECRYPTION type
 *
 * xaes     AES keys to use for block decrypt
 * out      output buffer to hold cipher text
 * in       input plain text buffer to encrypt
 * sz       size of both out and in buffers
 * sector   value to use for tweak
 * sectorSz size of the sector
 *
 * returns 0 on success
 */
/* Per-sector data unit, as on the encrypt path above. */
int wc_AesXtsDecryptConsecutiveSectors(XtsAes* aes, byte* out, const byte* in,
        word32 sz, word64 sector, word32 sectorSz)
{
    int ret  = 0;
    word32 iter = 0;
    word32 sectorCount;
    word32 remainder;

    if (aes == NULL || out == NULL || in == NULL || sectorSz == 0) {
        return BAD_FUNC_ARG;
    }

    if (sz < WC_AES_BLOCK_SIZE) {
        WOLFSSL_MSG("Cipher text input too small for decryption");
        return BAD_FUNC_ARG;
    }

    sectorCount  = sz / sectorSz;
    remainder = sz % sectorSz;

    while (sectorCount) {
        ret = wc_AesXtsDecryptSector(aes, out + (iter * sectorSz),
                in + (iter * sectorSz), sectorSz, sector);
        if (ret != 0)
            break;

        sectorCount--;
        iter++;
        sector++;
    }

    if (remainder && ret == 0)
        ret = wc_AesXtsDecryptSector(aes, out + (iter * sectorSz),
                in + (iter * sectorSz), remainder, sector);

    return ret;
}
#endif /* HAVE_AES_DECRYPT */
#endif /* WOLFSSL_AES_XTS */

#ifdef WOLFSSL_CMAC

int wc_local_CmacUpdateAes(struct Cmac *cmac, const byte* in, word32 inSz) {
    int ret = 0;
    Aes *aes = &cmac->aes;
#ifdef WC_AES_HAVE_PREFETCH_ARG
    int did_prefetches = 0;
#endif

    VECTOR_REGISTERS_PUSH;

    while ((ret == 0) && (inSz != 0)) {
        word32 add = min(inSz, WC_AES_BLOCK_SIZE - cmac->bufferSz);
        XMEMCPY(&cmac->buffer[cmac->bufferSz], in, add);

        cmac->bufferSz += add;
        inSz -= add;
        in += add;

        if (cmac->bufferSz == WC_AES_BLOCK_SIZE && inSz != 0) {
            xorbuf(cmac->buffer, cmac->digest, WC_AES_BLOCK_SIZE);
            ret = AesEncrypt_preFetchOpt(aes, cmac->buffer,
                                            cmac->digest, &did_prefetches);
            if (ret == 0) {
                cmac->totalSz += WC_AES_BLOCK_SIZE;
                cmac->bufferSz = 0;
            }
        }
    }

    VECTOR_REGISTERS_POP;

    return ret;
}

#endif /* WOLFSSL_CMAC */

/* AES-SIV, EAX, GCM-SIV, CTS and KWP are kept out of the FIPS image. */
#if FIPS_VERSION3_GE(7,0,0) && !defined(WOLFSSL_FIPS_DEV) && \
    (defined(WOLFSSL_AES_SIV) || defined(WOLFSSL_AES_EAX) || \
     defined(WOLFSSL_AESGCM_SIV) || defined(WOLFSSL_AES_CTS) || \
     defined(WOLFSSL_AES_KEYWRAP_PADDING))
    #error "WOLFSSL_AES_SIV, WOLFSSL_AES_EAX, WOLFSSL_AESGCM_SIV, WOLFSSL_AES_CTS and WOLFSSL_AES_KEYWRAP_PADDING are not in the FIPS module boundary."
#endif

#ifdef WOLFSSL_AES_SIV

/*
 * See RFC 5297 Section 2.4.
 */
static WARN_UNUSED_RESULT int S2V(
    const byte* key, word32 keySz, const AesSivAssoc* assoc, word32 numAssoc,
    const byte* nonce, word32 nonceSz, const byte* data,
    word32 dataSz, byte* out)
{
#ifdef WOLFSSL_SMALL_STACK
    byte* tmp[3] = {NULL, NULL, NULL};
    int i;
    Cmac* cmac;
#else
    byte tmp[3][WC_AES_BLOCK_SIZE];
    Cmac cmac[1];
#endif
    word32 macSz = WC_AES_BLOCK_SIZE;
    int ret = 0;
    byte tmpi = 0;
    word32 ai;
    word32 zeroBytes;

#ifdef WOLFSSL_SMALL_STACK
    for (i = 0; i < 3; ++i) {
        tmp[i] = (byte*)XMALLOC(WC_AES_BLOCK_SIZE, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (tmp[i] == NULL) {
            ret = MEMORY_E;
            break;
        }
    }
    if (ret == 0)
#endif

    if ((numAssoc > 126) || ((nonceSz > 0) && (numAssoc > 125))) {
        /* See RFC 5297 Section 7. */
        WOLFSSL_MSG("Maximum number of ADs (including the nonce) for AES SIV is"
                    " 126.");
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        XMEMSET(tmp[1], 0, WC_AES_BLOCK_SIZE);
        XMEMSET(tmp[2], 0, WC_AES_BLOCK_SIZE);

        ret = wc_AesCmacGenerate(tmp[0], &macSz, tmp[1], WC_AES_BLOCK_SIZE,
                                 key, keySz);
    }

    if (ret == 0) {
        /* Loop over authenticated associated data AD1..ADn */
        for (ai = 0; ai < numAssoc; ++ai) {
            ShiftAndXorRb(tmp[1-tmpi], tmp[tmpi]);
            ret = wc_AesCmacGenerate(tmp[tmpi], &macSz, assoc[ai].assoc,
                                     assoc[ai].assocSz, key, keySz);
            if (ret != 0)
                break;
            xorbuf(tmp[1-tmpi], tmp[tmpi], WC_AES_BLOCK_SIZE);
            tmpi = (byte)(1 - tmpi);
        }

        /* Add nonce as final AD. See RFC 5297 Section 3. */
        if ((ret == 0) && (nonceSz > 0)) {
            ShiftAndXorRb(tmp[1-tmpi], tmp[tmpi]);
            ret = wc_AesCmacGenerate(tmp[tmpi], &macSz, nonce,
                                     nonceSz, key, keySz);
            if (ret == 0) {
                xorbuf(tmp[1-tmpi], tmp[tmpi], WC_AES_BLOCK_SIZE);
            }
            tmpi = (byte)(1U - tmpi);
        }

        /* For simplicity of the remaining code, make sure the "final" result
           is always in tmp[0]. */
        if (tmpi == 1) {
            XMEMCPY(tmp[0], tmp[1], WC_AES_BLOCK_SIZE);
        }
    }

    if (ret == 0) {
        if (dataSz >= WC_AES_BLOCK_SIZE) {

#ifdef WOLFSSL_SMALL_STACK
            if ((cmac = WC_ALLOC_CMAC(NULL)) == NULL)
                ret = MEMORY_E;
#endif
            if (WC_VAR_OK(cmac))
            {
            #ifdef WOLFSSL_CHECK_MEM_ZERO
                /* Aes part is checked by wc_AesFree. */
                wc_MemZero_Add("wc_AesCmacGenerate cmac",
                    ((unsigned char *)cmac) + sizeof(Aes),
                    sizeof(Cmac) - sizeof(Aes));
            #endif
                xorbuf(tmp[0], data + (dataSz - WC_AES_BLOCK_SIZE),
                       WC_AES_BLOCK_SIZE);
                ret = wc_InitCmac(cmac, key, keySz, WC_CMAC_AES, NULL);
                if (ret == 0) {
                    ret = wc_CmacUpdate(cmac, data, dataSz - WC_AES_BLOCK_SIZE);
                }
                if (ret == 0) {
                    ret = wc_CmacUpdate(cmac, tmp[0], WC_AES_BLOCK_SIZE);
                }
                if (ret == 0) {
                    ret = wc_CmacFinal(cmac, out, &macSz);
                }
            }
        #ifdef WOLFSSL_SMALL_STACK
            WC_FREE_CMAC(cmac, NULL);
        #elif defined(WOLFSSL_CHECK_MEM_ZERO)
            wc_MemZero_Check(cmac, sizeof(Cmac));
        #endif
        }
        else {
            XMEMCPY(tmp[2], data, dataSz);
            tmp[2][dataSz] |= 0x80;
            zeroBytes = WC_AES_BLOCK_SIZE - (dataSz + 1);
            if (zeroBytes != 0) {
                XMEMSET(tmp[2] + dataSz + 1, 0, zeroBytes);
            }
            ShiftAndXorRb(tmp[1], tmp[0]);
            xorbuf(tmp[1], tmp[2], WC_AES_BLOCK_SIZE);
            ret = wc_AesCmacGenerate(out, &macSz, tmp[1], WC_AES_BLOCK_SIZE, key,
                                     keySz);
        }
    }

#ifdef WOLFSSL_SMALL_STACK
    for (i = 0; i < 3; ++i) {
        if (tmp[i] != NULL) {
            XFREE(tmp[i], NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
    }
#endif

    return ret;
}

static WARN_UNUSED_RESULT int AesSivCipher(
    const byte* key, word32 keySz, const AesSivAssoc* assoc,
    word32 numAssoc, const byte* nonce, word32 nonceSz,
    const byte* data, word32 dataSz, byte* siv, byte* out,
    int enc)
{
    int ret = 0;
    WC_DECLARE_VAR(aes, Aes, 1, 0);
    byte sivTmp[WC_AES_BLOCK_SIZE];

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* Poison before the (conditional) fill so error paths that never write
     * sivTmp still leave it defined; the used paths overwrite it. Register
     * here (the highest point from which every exit funnels to the single
     * ForceZero+Check below). */
    XMEMSET(sivTmp, 0xff, sizeof(sivTmp));
    wc_MemZero_Add("AesSivCipher sivTmp", sivTmp, sizeof(sivTmp));
#endif

    if (key == NULL || siv == NULL || out == NULL) {
        WOLFSSL_MSG("Bad parameter");
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0 && keySz != 32 && keySz != 48 && keySz != 64) {
        WOLFSSL_MSG("Bad key size. Must be 256, 384, or 512 bits.");
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        if (enc == 1) {
            ret = S2V(key, keySz / 2, assoc, numAssoc, nonce, nonceSz, data,
                      dataSz, sivTmp);
            if (ret != 0) {
                WOLFSSL_MSG("S2V failed.");
            }
            else {
                XMEMCPY(siv, sivTmp, WC_AES_BLOCK_SIZE);
            }
        }
        else {
            XMEMCPY(sivTmp, siv, WC_AES_BLOCK_SIZE);
        }
    }

    if (ret == 0) {
#ifdef WOLFSSL_SMALL_STACK
        aes = wc_AesNew(NULL, INVALID_DEVID, &ret);
#else
        ret = wc_AesInit(aes, NULL, INVALID_DEVID);
#endif
        if (ret != 0) {
            WOLFSSL_MSG("Failed to initialized AES object.");
        }
    }

    if (ret == 0) {
        if (dataSz > 0) {
            sivTmp[12] &= 0x7f;
            sivTmp[8] &= 0x7f;
            ret = wc_AesSetKey(aes, key + keySz / 2, keySz / 2, sivTmp,
                               AES_ENCRYPTION);
            if (ret != 0) {
                WOLFSSL_MSG("Failed to set key for AES-CTR.");
            }
            else {
                ret = wc_AesCtrEncrypt(aes, out, data, dataSz);
                if (ret != 0) {
                    WOLFSSL_MSG("AES-CTR encryption failed.");
                }
            }
        }

        if (ret == 0 && enc == 0) {
            ret = S2V(key, keySz / 2, assoc, numAssoc, nonce, nonceSz, out,
                      dataSz, sivTmp);
            if (ret != 0) {
                WOLFSSL_MSG("S2V failed.");
            }

            if (ret == 0 && ConstantCompare(siv, sivTmp, WC_AES_BLOCK_SIZE) != 0) {
                WOLFSSL_MSG("Computed SIV doesn't match received SIV.");
                ret = AES_SIV_AUTH_E;
            }
        }

        if (ret != 0) {
            ForceZero(out, dataSz);
        }

    #ifdef WOLFSSL_SMALL_STACK
        wc_AesDelete(aes, NULL);
    #else
        wc_AesFree(aes);
    #endif
    }

    ForceZero(sivTmp, sizeof(sivTmp));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(sivTmp, sizeof(sivTmp));
#endif

    return ret;
}

/*
 * See RFC 5297 Section 2.6.
 */
int wc_AesSivEncrypt(const byte* key, word32 keySz, const byte* assoc,
                     word32 assocSz, const byte* nonce, word32 nonceSz,
                     const byte* in, word32 inSz, byte* siv, byte* out)
{
    AesSivAssoc ad;
    ad.assoc = assoc;
    ad.assocSz = assocSz;
    return AesSivCipher(key, keySz, &ad, 1U, nonce, nonceSz, in, inSz,
                        siv, out, 1);
}

/*
 * See RFC 5297 Section 2.7.
 */
int wc_AesSivDecrypt(const byte* key, word32 keySz, const byte* assoc,
                     word32 assocSz, const byte* nonce, word32 nonceSz,
                     const byte* in, word32 inSz, byte* siv, byte* out)
{
    AesSivAssoc ad;
    ad.assoc = assoc;
    ad.assocSz = assocSz;
    return AesSivCipher(key, keySz, &ad, 1U, nonce, nonceSz, in, inSz,
                        siv, out, 0);
}

/*
 * See RFC 5297 Section 2.6.
 */
int wc_AesSivEncrypt_ex(const byte* key, word32 keySz, const AesSivAssoc* assoc,
                        word32 numAssoc, const byte* nonce, word32 nonceSz,
                        const byte* in, word32 inSz, byte* siv, byte* out)
{
    return AesSivCipher(key, keySz, assoc, numAssoc, nonce, nonceSz, in, inSz,
                        siv, out, 1);
}

/*
 * See RFC 5297 Section 2.7.
 */
int wc_AesSivDecrypt_ex(const byte* key, word32 keySz, const AesSivAssoc* assoc,
                        word32 numAssoc, const byte* nonce, word32 nonceSz,
                        const byte* in, word32 inSz, byte* siv, byte* out)
{
    return AesSivCipher(key, keySz, assoc, numAssoc, nonce, nonceSz, in, inSz,
                        siv, out, 0);
}

#endif /* WOLFSSL_AES_SIV */

#ifdef WOLFSSL_AESGCM_SIV

/* AES-GCM-SIV - a nonce misuse-resistant AEAD. See RFC 8452.
 *
 * The implementation here is portable C.  AES block operations reuse the
 * internal wc_AesEncrypt(), so HAVE_AESGCM is required for that to be built.
 */
#ifndef HAVE_AESGCM
    #error "WOLFSSL_AESGCM_SIV requires HAVE_AESGCM"
#endif

#define AES_GCM_SIV_NONCE_SZ  12
#define AES_GCM_SIV_TAG_SZ    WC_AES_BLOCK_SIZE

/* The POLYVAL reuses the compiled GCM_INT_MUL GHASH multiply, unless a
 * POLYVAL-only multiply was chosen above. */
#if defined(WC_GCM_INT_MUL_C) && !defined(WC_POLYVAL_W64) && \
    !defined(WC_POLYVAL_W32)
    #define WC_POLYVAL_GHASH_IM
#endif

/* No multiply resolved above: AES-GCM is by AF_ALG, KCAPI or /dev/crypto, so
 * neither the software GHASH nor the POLYVAL choice made with it is compiled.
 * Use a requested self-contained multiply, else bit-serial (constant time).
 * The integer multiplies share the GHASH's helpers, absent here. */
#if !defined(GCM_SMALL) && !defined(WC_POLYVAL_GHASH_IM) && \
    !defined(WC_POLYVAL_W64) && !defined(WC_POLYVAL_W32)
    #if (defined(WC_POLYVAL_W64_TABLE) || defined(WC_POLYVAL_W64_BIT)) && \
        defined(WORD64_AVAILABLE)
        #define WC_POLYVAL_W64
    #elif defined(WC_POLYVAL_W32_TABLE) || defined(WC_POLYVAL_W32_MASKED) || \
          defined(WC_POLYVAL_W32_BIT)
        #define WC_POLYVAL_W32
    #else
        #undef WC_POLYVAL_W64_INT_MUL
        #undef WC_POLYVAL_W32_INT_MUL
        #undef WC_POLYVAL_W64_TABLE
        #undef WC_POLYVAL_W64_BIT
        #define WC_POLYVAL_W32_BIT
        #define WC_POLYVAL_W32
    #endif
#endif

#if (defined(WC_POLYVAL_W64) && defined(WC_POLYVAL_W64_TABLE)) || \
    (defined(WC_POLYVAL_W32) && defined(WC_POLYVAL_W32_TABLE))
/* GF(2^128) reduction table used by the 4-bit table software multiplies; the
 * other variants are table-free or compute the reduction.
 * R[a] is the contribution, to the top two bytes, of reducing a nibble 'a'
 * shifted out past x^127 (the GHASH polynomial x^128+x^7+x^2+x+1). Same table
 * wolfSSL uses for table GHASH. */
static const byte AES_GCM_SIV_R[16][2] = {
    {0x00, 0x00}, {0x1c, 0x20}, {0x38, 0x40}, {0x24, 0x60},
    {0x70, 0x80}, {0x6c, 0xa0}, {0x48, 0xc0}, {0x54, 0xe0},
    {0xe1, 0x00}, {0xfd, 0x20}, {0xd9, 0x40}, {0xc5, 0x60},
    {0x91, 0x80}, {0x8d, 0xa0}, {0xa9, 0xc0}, {0xb5, 0xe0},
};
#endif

/* Reverse the order of the 16 bytes of a block. in and out must not alias. */
static WC_INLINE void AesGcmSivByteReverse(byte* out, const byte* in)
{
#if !defined(WOLFSSL_USE_ALIGN) && defined(WORD64_AVAILABLE)
    /* Unaligned word access is permitted: reverse eight bytes at a time with a
     * hardware byte-swap rather than one byte at a time. Endian independent -
     * load native, reverse the value's bytes, store native: that reverses the
     * bytes in memory on both little- and big-endian. */
    word64 lo, hi;
    XMEMCPY(&lo, in,     sizeof(lo));
    XMEMCPY(&hi, in + 8, sizeof(hi));
    lo = ByteReverseWord64(lo);
    hi = ByteReverseWord64(hi);
    XMEMCPY(out,     &hi, sizeof(hi));
    XMEMCPY(out + 8, &lo, sizeof(lo));
#else
    int i;
    for (i = 0; i < WC_AES_BLOCK_SIZE; i++) {
        out[i] = in[WC_AES_BLOCK_SIZE - 1 - i];
    }
#endif
}

/* POLYVAL state (RFC 8452 Section 3). POLYVAL is GHASH on byte-reversed inputs,
 * so the field is the GHASH field with the most-significant bit of byte 0 the
 * x^0 coefficient (see RFC 8452 Appendix A). The key is one of:
 *  - GCM_SMALL: the 16-byte key (table-free, smallest footprint).
 *  - GCM_INT_MUL: the key prepared for the GCM_INT_MUL multiply (table-free,
 *               cache-attack resistant; the same multiply as GHASH). Used
 *               when GCM_INT_MUL was chosen explicitly, or is the default on
 *               a CPU with no POLYVAL integer multiply default (e.g.
 *               Cortex-M0/M3), and no WC_POLYVAL_* is defined.
 *  - word64:    the 16-byte key, used when a 64-bit type is available and
 *               GCM_WORD32 is not requested. Table-free, cache-attack
 *               resistant: a 64x64 integer-multiply carry-less multiply
 *               (WC_POLYVAL_W64_INT_MUL) on 64-bit CPUs with a constant-time
 *               multiply, else a bit-serial masked multiply
 *               (WC_POLYVAL_W64_BIT).
 *  - word32:    used for GCM_WORD32 or when no 64-bit type is available. On
 *               ARMv7E-M/v8-M Mainline with DSP (e.g. Cortex-M4/M33) the
 *               32-bit integer multiply; else a
 *               Shoup 4-bit table (256 bytes) unless cache-attack resistance
 *               is wanted, then a 32-bit integer-multiply carry-less multiply
 *               (or bit-serial where the multiply may be variable time); a
 *               masked table scan and bit-serial can also be chosen. See
 *               WC_POLYVAL_W32_TABLE and friends.
 *
 * Every variant reads the message, key and running sum a byte at a time and
 * (the word64/word32 variants) load/store their words with explicit shifts or
 * a byte-swap rather than casting buffers, so all are independent of platform
 * endianness; the word loads also respect WOLFSSL_USE_ALIGN, so input, key and
 * output buffers may be little- or big-endian and aligned or unaligned.
 */
/* When the generated x86_64 AES-NI/PCLMUL POLYVAL multiply is available
 * (aes_gcm_asm.S), the per-block multiply can be offloaded to it at runtime.
 * This is the generated external assembly - no assembly lives in this file. */
#if defined(WOLFSSL_AESNI) && defined(WOLFSSL_X86_64_BUILD)
    #define WC_POLYVAL_ASM
#ifdef __cplusplus
    extern "C" {
#endif
    /* s += POLYVAL of 'blocks' 16-byte blocks of data, hash key h prepared as
     * the byte-reversed mulX_GHASH(ByteReverse(authKey)); s is POLYVAL byte
     * order. */
    void AES_GCMSIV_polyval_aesni(unsigned char* s, const unsigned char* h,
        const unsigned char* data, word32 blocks)
        XASM_LINK("AES_GCMSIV_polyval_aesni");
#ifdef HAVE_INTEL_AVX1
    void AES_GCMSIV_polyval_avx1(unsigned char* s, const unsigned char* h,
        const unsigned char* data, word32 blocks)
        XASM_LINK("AES_GCMSIV_polyval_avx1");
#endif
#ifdef HAVE_INTEL_VAES
    /* Aggregated 2-blocks-per-ymm POLYVAL (VPCLMULQDQ). */
    void AES_GCMSIV_polyval_vaes(unsigned char* s, const unsigned char* h,
        const unsigned char* data, word32 blocks)
        XASM_LINK("AES_GCMSIV_polyval_vaes");
#endif
#ifdef HAVE_INTEL_AVX512
    /* Aggregated 4-blocks-per-zmm POLYVAL (VPCLMULQDQ). */
    void AES_GCMSIV_polyval_avx512(unsigned char* s, const unsigned char* h,
        const unsigned char* data, word32 blocks)
        XASM_LINK("AES_GCMSIV_polyval_avx512");
#endif
    /* AES-GCM-SIV CTR keystream (RFC 8452): a 32-bit little-endian counter in
     * the first 4 bytes of the block (mod 2^32, no carry), block used directly
     * as the AES input. Encrypts the full-16-byte-block portion of 'length'
     * bytes (pipelined), advancing and writing 'ctr' back. */
    #define WC_GCMSIV_CTR_ASM
    void AES_GCMSIV_ctr_aesni(const unsigned char* in, unsigned char* out,
        unsigned long length, const unsigned char* KS, int nr,
        unsigned char* ctr) XASM_LINK("AES_GCMSIV_ctr_aesni");
#ifdef HAVE_INTEL_AVX1
    void AES_GCMSIV_ctr_avx1(const unsigned char* in, unsigned char* out,
        unsigned long length, const unsigned char* KS, int nr,
        unsigned char* ctr) XASM_LINK("AES_GCMSIV_ctr_avx1");
#endif
#ifdef HAVE_INTEL_VAES
    void AES_GCMSIV_ctr_vaes(const unsigned char* in, unsigned char* out,
        unsigned long length, const unsigned char* KS, int nr,
        unsigned char* ctr) XASM_LINK("AES_GCMSIV_ctr_vaes");
#endif
#ifdef HAVE_INTEL_AVX512
    void AES_GCMSIV_ctr_avx512(const unsigned char* in, unsigned char* out,
        unsigned long length, const unsigned char* KS, int nr,
        unsigned char* ctr) XASM_LINK("AES_GCMSIV_ctr_avx512");
#endif
#ifdef __cplusplus
    }
#endif
#elif defined(WOLFSSL_ARMASM) && defined(__aarch64__)
    /* The generated AArch64 POLYVAL multiplies (armv8-aes-asm.S) offload the
     * per-block multiply: PMULL when the CPU has the crypto extension, else the
     * 8-bit-pmul NEON variant, else the scalar (base) variant. This is the
     * generated external assembly - no assembly lives here. */
    #define WC_POLYVAL_ASM
    #define WC_POLYVAL_ASM_AARCH64
    /* The base (scalar) variant is a table-free MUL/RBIT carry-less
     * multiply. It is generated only with the base AES
     * (!WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP). Not where the 64-bit multiply
     * may be variable time (Cortex-A53/A55, see GCM_IM_64 in aes.h,
     * WC_GCM_MUL_VAR_TIME) or not to be used (WC_POLYVAL_NO_MUL_64) and cache
     * resistance is wanted: the C multiply is used there. */
    #if !defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP) && \
        ((!defined(WC_GCM_MUL_VAR_TIME) && !defined(WOLFSSL_CORTEX_A55) && \
          !defined(WOLFSSL_CORTEX_A53) && !defined(WC_POLYVAL_NO_MUL_64)) || \
         !defined(WC_AES_GCM_GMULT_CACHE_RESIST))
        #define WC_POLYVAL_ASM_AARCH64_BASE
    #endif
    /* POLYVAL (declared in aes.h): s += POLYVAL of 'blocks' 16-byte blocks of
     * data, h the prepared key (byte-reversed mulX_GHASH(ByteReverse(
     * authKey))) for all three variants, s in POLYVAL byte order. */
    /* AES-GCM-SIV CTR keystream (RFC 8452): 32-bit little-endian counter in the
     * first 4 bytes of the block, mod 2^32, block used directly. Full-block
     * portion only (the C tail finishes any partial block). The crypto variant
     * pipelines aese; the NEON/base variants pipeline software table AES. KS is
     * the AES key schedule in every case. */
    #define WC_GCMSIV_CTR_ASM
    #define WC_GCMSIV_CTR_ASM_AARCH64
#elif defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
      !defined(WOLFSSL_ARMASM_THUMB2)
    /* AArch32 (32-bit ARM). The generated armv8-32-aes-asm.S provides POLYVAL
     * and CTR for the crypto (vmull.p64 / aese) and base (integer-multiply
     * POLYVAL, table CTR) variants. In a run-time dispatch build both are
     * compiled in and the selectors below pick one per CPU
     * (WOLFSSL_ARM32_AES_DISPATCH); otherwise the choice is fixed at compile
     * time by WOLFSSL_ARMASM_NO_HW_CRYPTO - matching the rest of the AArch32
     * AES. */
    #define WC_POLYVAL_ASM
    #define WC_POLYVAL_ASM_AARCH32
    /* Under touch-lines the CTR keystream runs through the C core (see
     * AesGcmSivCtr); POLYVAL stays in asm - it is a carryless multiply. */
    #ifndef WC_AES_TOUCH_LINES_C_CORE
    #define WC_GCMSIV_CTR_ASM
    #define WC_GCMSIV_CTR_ASM_AARCH32
    #endif
    /* The base POLYVAL is a table-free UMULL carry-less multiply on a key
     * prepared by AesGcmSivPolyvalPrepAsm32(), compiled when the crypto
     * extension can be absent at run time (no-crypto build or the run-time
     * dispatch build). Not where UMULL may be variable time (ARMv4/ARMv5,
     * WC_GCM_MUL_VAR_TIME) or not to be used (WC_POLYVAL_MUL_32_ONLY) and
     * cache resistance is wanted: the C multiply is used there. */
    #if (defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) || \
         defined(WOLFSSL_ARM32_AES_DISPATCH)) && \
        ((!defined(WC_GCM_MUL_VAR_TIME) && \
          !defined(WC_POLYVAL_MUL_32_ONLY)) || \
         !defined(WC_AES_GCM_GMULT_CACHE_RESIST))
        #define WC_POLYVAL_ASM_AARCH32_BASE
    #endif
    /* The crypto and base functions are declared in aes.h. Both exist in a
     * dispatch build; the selectors below pick one per CPU at run time. */
#elif defined(WOLFSSL_ARMASM) && defined(WOLFSSL_ARMASM_THUMB2)
    /* Thumb-2 (32-bit ARM, Thumb-2 encoding). A single variant: POLYVAL is a
     * table-free integer-multiply carry-less multiply on a key prepared by
     * AesGcmSivPolyvalPrepAsm32(); CTR is the table AES with the SIV
     * counter. */
    /* Under touch-lines the CTR keystream runs through the C core instead (see
     * the AArch32 note above); POLYVAL stays in assembly. */
    #ifndef WC_AES_TOUCH_LINES_C_CORE
    #define WC_GCMSIV_CTR_ASM
    #define WC_GCMSIV_CTR_ASM_THUMB2
    #endif
    #define WC_POLYVAL_ASM
    #define WC_POLYVAL_ASM_THUMB2
    /* AES_GCMSIV_polyval_thumb2 and AES_GCMSIV_ctr_thumb2: see aes.h. */
#endif

#ifdef WC_POLYVAL_ASM
    typedef void (*AesGcmSivPolyvalFn)(unsigned char* s, const unsigned char* h,
        const unsigned char* data, word32 blocks);
#endif
/* The AArch32 base and Thumb-2 POLYVAL assembly multiply with 32-bit integer
 * multiplies on a key prepared by AesGcmSivPolyvalPrepAsm32(): nine Karatsuba
 * operands of four masked words each or, with 32x32->32 multiplies only
 * (WC_POLYVAL_ASM_MUL_ONLY: Thumb-2 without DSP, WOLFSSL_ARM_ARCH_7M, or
 * with WC_POLYVAL_MUL_32_ONLY), four masked words shifted left by one then four
 * of the operand's bit-reverse. The Thumb-2 assembly makes the same choice. */
#if defined(WC_POLYVAL_ASM_THUMB2) && \
    (defined(WOLFSSL_ARM_ARCH_7M) || defined(WC_POLYVAL_MUL_32_ONLY))
    #define WC_POLYVAL_ASM_MUL_ONLY
#endif
#if defined(WC_POLYVAL_ASM_THUMB2) || defined(WC_POLYVAL_ASM_AARCH32_BASE)
    #define WC_POLYVAL_ASM_KEY32
    #ifdef WC_POLYVAL_ASM_MUL_ONLY
        #define WC_POLYVAL_ASM_KEY32_WORDS  72
    #else
        #define WC_POLYVAL_ASM_KEY32_WORDS  36
    #endif
#endif
#ifdef WC_GCMSIV_CTR_ASM
    typedef void (*AesGcmSivCtrFn)(const unsigned char* in, unsigned char* out,
        unsigned long length, const unsigned char* KS, int nr,
        unsigned char* ctr);
#endif

typedef struct AesGcmSivPolyval {
#ifdef WC_POLYVAL_ASM
    const byte* asmKey;          /* key passed to fn: u.hHw or u.kAsm */
    AesGcmSivPolyvalFn fn;       /* asm multiply, or NULL for software */
#endif
    /* One key form is used per state: the asm's or the software multiply's.
     * Overlaid to keep the state small on the stack (e.g. Cortex-M). */
    union {
#ifdef WC_POLYVAL_ASM
        byte hHw[WC_AES_BLOCK_SIZE]; /* prepared key for the asm multiply */
#endif
#ifdef WC_POLYVAL_ASM_KEY32
        /* Key for the integer-multiply asm: AesGcmSivPolyvalPrepAsm32(). */
        word32 kAsm[WC_POLYVAL_ASM_KEY32_WORDS];
#endif
#if defined(GCM_SMALL)
        byte   h[WC_AES_BLOCK_SIZE]; /* mulX_GHASH(ByteReverse(H)) */
#elif defined(WC_POLYVAL_GHASH_IM)
        GcmIntMulKey key;        /* mulX_GHASH(ByteReverse(H)) for GMULT() */
#elif defined(WC_POLYVAL_W64) && defined(WC_POLYVAL_W64_INT_MUL)
        word64 h[4];             /* K.hi, K.lo, rev(K.hi), rev(K.lo) where */
                                 /* K = mulX_GHASH(ByteReverse(H)) */
#elif defined(WC_POLYVAL_W64) && defined(WC_POLYVAL_W64_BIT)
        word64 h[2];             /* mulX_GHASH(ByteReverse(H)), hi then lo */
#elif defined(WC_POLYVAL_W64) && defined(WC_POLYVAL_W64_TABLE)
        word64 m[16][2];         /* m[i] = i * mulX_GHASH(ByteReverse(H)) */
#elif defined(WC_POLYVAL_W32) && defined(WC_POLYVAL_W32_INT_MUL)
        struct {
            word32 k[GCM_IM32_KEY_WORDS]; /* mulX_GHASH(ByteReverse(H)) */
                                 /* prepared by GcmIm32PrepKey() */
            GcmIm32Scratch scr;  /* multiply scratch, wiped with the state */
        } im;
#elif defined(WC_POLYVAL_W32) && defined(WC_POLYVAL_W32_BIT)
        word32 h[4];             /* mulX_GHASH(ByteReverse(H)), MS word */
                                 /* first */
#else
        word32 m[16][4];         /* m[i] = i * mulX_GHASH(ByteReverse(H)) */
#endif
    } u;
    byte s[WC_AES_BLOCK_SIZE];   /* running sum, GHASH representation */
} AesGcmSivPolyval;

/* Multiply a GF(2^128) element (GHASH bit order: the most-significant bit of
 * byte 0 is the x^0 coefficient) by x: shift the 128-bit value right by one
 * and reduce with the GHASH polynomial. Branch free, so constant time. Used by
 * the GCM_SMALL multiply and to derive the carry-less-multiply asm hash key
 * (mulX_GHASH); the word64/word32 table variants use AesGcmSivMulX64/32, so this
 * is only compiled when one of those two callers is. Placed after the
 * WC_POLYVAL_ASM #defines above so that guard is resolved here. */
#if defined(GCM_SMALL) || defined(WC_POLYVAL_GHASH_IM) || \
    defined(WC_POLYVAL_ASM)
static WC_INLINE void AesGcmSivMulX(byte* x)
{
    int i;
    byte carryIn = 0;
    byte borrow = (byte)((0x00U - (x[WC_AES_BLOCK_SIZE - 1] & 0x01U)) & 0xE1U);

    for (i = 0; i < WC_AES_BLOCK_SIZE; i++) {
        byte carryOut = (byte)((x[i] & 0x01) << 7);
        x[i] = (byte)((x[i] >> 1) | carryIn);
        carryIn = carryOut;
    }
    x[0] ^= borrow;
}
#endif /* GCM_SMALL || WC_POLYVAL_GHASH_IM || WC_POLYVAL_ASM */

#ifdef WC_POLYVAL_ASM_KEY32
#ifdef WC_POLYVAL_ASM_MUL_ONLY
/* Reverse the order of the bits in a 32-bit word. */
static WC_INLINE word32 AesGcmSivBitRev32(word32 x)
{
    x = ((x & 0x55555555U) << 1) | ((x >> 1) & 0x55555555U);
    x = ((x & 0x33333333U) << 2) | ((x >> 2) & 0x33333333U);
    x = ((x & 0x0f0f0f0fU) << 4) | ((x >> 4) & 0x0f0f0f0fU);
    return ByteReverseWord32(x);
}
#endif

/* Prepare the hash key for the 32-bit integer-multiply POLYVAL assembly.
 *
 * K = mulX_GHASH(ByteReverse(h)) as four words w0..w3, least significant first
 * (w[i] = BE32(K + 12 - 4i)), gives nine Karatsuba operands: w0, w1, w2, w3,
 * w0^w1, w2^w3, w0^w2, w1^w3, w0^w1^w2^w3. Each is stored as its four bit-sets
 * (every fourth bit, masks 0x11111111 << j) and, for 32x32->32 multiplies only
 * (WC_POLYVAL_ASM_MUL_ONLY), then as the four bit-sets of its bit-reverse.
 *
 * @param [out] k  WC_POLYVAL_ASM_KEY32_WORDS words of prepared key.
 * @param [in]  h  16-byte POLYVAL hash key.
 */
static void AesGcmSivPolyvalPrepAsm32(word32* k, const byte* h)
{
    byte hk[WC_AES_BLOCK_SIZE];
    word32 op[9];
    word32 r;
    int i;
    int j;
    int n = 0;

#ifdef WOLFSSL_CHECK_MEM_ZERO
    XMEMSET(hk, 0, sizeof(hk));
    XMEMSET(op, 0, sizeof(op));
    wc_MemZero_Add("AesGcmSivPolyvalPrepAsm32 hk", hk, sizeof(hk));
    wc_MemZero_Add("AesGcmSivPolyvalPrepAsm32 op", op, sizeof(op));
#endif

    AesGcmSivByteReverse(hk, h);
    AesGcmSivMulX(hk);
    for (i = 0; i < 4; i++) {
        const byte* p = hk + WC_AES_BLOCK_SIZE - 4 - 4 * i;
        op[i] = ((word32)p[0] << 24) | ((word32)p[1] << 16) |
                ((word32)p[2] << 8) | (word32)p[3];
    }
    op[4] = op[0] ^ op[1];
    op[5] = op[2] ^ op[3];
    op[6] = op[0] ^ op[2];
    op[7] = op[1] ^ op[3];
    op[8] = op[6] ^ op[7];
    for (i = 0; i < 9; i++) {
        r = op[i];
    #ifdef WC_POLYVAL_ASM_MUL_ONLY
        /* Bit-sets shifted left by one: the MUL-only multiply forms each
         * product shifted left by one, as the reflected bit order needs. */
        for (j = 0; j < 4; j++) {
            k[n++] = (r & (0x11111111U << j)) << 1;
        }
        r = AesGcmSivBitRev32(r);
    #endif
        for (j = 0; j < 4; j++) {
            k[n++] = r & (0x11111111U << j);
        }
    }

    /* hk and op held the hash key; wipe them. */
    ForceZero(hk, sizeof(hk));
    ForceZero(op, sizeof(op));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(hk, sizeof(hk));
    wc_MemZero_Check(op, sizeof(op));
#endif
}
#endif /* WC_POLYVAL_ASM_KEY32 */

#if defined(GCM_SMALL)

/* s = s * h with no precomputed table: decompose h bit-by-bit and accumulate
 * shifted copies of s. Mirrors wolfSSL's GCM_SMALL GMULT. */
static void AesGcmSivGMult(AesGcmSivPolyval* poly)
{
    byte Z[WC_AES_BLOCK_SIZE];
    byte V[WC_AES_BLOCK_SIZE];
    int i, j;

    XMEMSET(Z, 0, sizeof(Z));
    XMEMCPY(V, poly->s, WC_AES_BLOCK_SIZE);
    for (i = 0; i < WC_AES_BLOCK_SIZE; i++) {
        byte y = poly->u.h[i];
        for (j = 0; j < 8; j++) {
            byte mask;
            int  k;

            mask = (byte)(0U - ((y >> 7) & 0x01U));
            for (k = 0; k < WC_AES_BLOCK_SIZE; k++) {
                Z[k] ^= (byte)(V[k] & mask);
            }
            AesGcmSivMulX(V);
            y = (byte)(y << 1);
        }
    }
    XMEMCPY(poly->s, Z, WC_AES_BLOCK_SIZE);
}

/* Store the hash key mulX_GHASH(ByteReverse(h)); no table to build. */
static void AesGcmSivPolyvalInitSw(AesGcmSivPolyval* poly, const byte* h)
{
    AesGcmSivByteReverse(poly->u.h, h);
    AesGcmSivMulX(poly->u.h);
    XMEMSET(poly->s, 0, sizeof(poly->s));
}

#elif defined(WC_POLYVAL_GHASH_IM)

/* Prepare the hash key mulX_GHASH(ByteReverse(h)) for the GCM_INT_MUL GMULT();
 * no table to build. The multiply itself is done in AesGcmSivPolyvalUpdate(),
 * which keeps the running sum in GMULT's words across blocks. */
static void AesGcmSivPolyvalInitSw(AesGcmSivPolyval* poly, const byte* h)
{
    byte hk[WC_AES_BLOCK_SIZE];

#ifdef WOLFSSL_CHECK_MEM_ZERO
    XMEMSET(hk, 0, sizeof(hk));
    wc_MemZero_Add("AesGcmSivPolyvalInitSw hk", hk, sizeof(hk));
#endif
    AesGcmSivByteReverse(hk, h);
    AesGcmSivMulX(hk);
    GcmIntMulSetKey(&poly->u.key, hk);
    XMEMSET(poly->s, 0, sizeof(poly->s));
    /* hk held the hash key; wipe the stack copy. */
    ForceZero(hk, sizeof(hk));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(hk, sizeof(hk));
#endif
}

#elif defined(WC_POLYVAL_W64)

/* Load/store a big-endian word64 - the high word is bytes 0..7 of the block,
 * so byte 0 (the x^0..x^7 coefficients) is the most-significant byte.
 *
 * Where unaligned word access is permitted (!WOLFSSL_USE_ALIGN) this is a
 * single word64 load/store plus a hardware byte-swap on little-endian; where
 * alignment is required it is assembled a byte at a time. Both forms are
 * endian independent. */
#ifndef WOLFSSL_USE_ALIGN
static WC_INLINE word64 AesGcmSivLoad64(const byte* b)
{
    word64 v;
    XMEMCPY(&v, b, sizeof(v));
#ifdef LITTLE_ENDIAN_ORDER
    v = ByteReverseWord64(v);
#endif
    return v;
}
static WC_INLINE void AesGcmSivStore64(byte* b, word64 v)
{
#ifdef LITTLE_ENDIAN_ORDER
    v = ByteReverseWord64(v);
#endif
    XMEMCPY(b, &v, sizeof(v));
}
#else
static WC_INLINE word64 AesGcmSivLoad64(const byte* b)
{
    return ((word64)b[0] << 56) | ((word64)b[1] << 48) |
           ((word64)b[2] << 40) | ((word64)b[3] << 32) |
           ((word64)b[4] << 24) | ((word64)b[5] << 16) |
           ((word64)b[6] <<  8) | ((word64)b[7]);
}
static WC_INLINE void AesGcmSivStore64(byte* b, word64 v)
{
    b[0] = (byte)(v >> 56); b[1] = (byte)(v >> 48);
    b[2] = (byte)(v >> 40); b[3] = (byte)(v >> 32);
    b[4] = (byte)(v >> 24); b[5] = (byte)(v >> 16);
    b[6] = (byte)(v >>  8); b[7] = (byte)(v);
}
#endif

/* Multiply the 128-bit value (hi,lo) by x and reduce: a right shift by one of
 * the whole value, XOR-ing the reduction polynomial (0xe1 into byte 0) when a
 * one is shifted out past x^127 (the low bit of lo). */
static WC_INLINE void AesGcmSivMulX64(word64* hi, word64* lo)
{
    word64 carry = *lo & 1;
    *lo = (*lo >> 1) | (*hi << 63);
    *hi = (*hi >> 1) ^ (W64LIT(0xe100000000000000) & (word64)(0 - carry));
}

#ifdef WC_POLYVAL_W64_TABLE
/* Build the word64 4-bit table for mulX_GHASH(ByteReverse(h)) for the
 * WC_POLYVAL_W64_TABLE multiply. */
static void AesGcmSivPolyvalInitTable(AesGcmSivPolyval* poly, const byte* h)
{
    byte hrev[WC_AES_BLOCK_SIZE];
    word64 (*m)[2] = poly->u.m;
    int i;

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* hrev will hold ByteReverse(H), the per-message hash key; register from
     * the top (baseline keeps it defined) so every exit reaches the
     * ForceZero+Check below. */
    XMEMSET(hrev, 0, sizeof(hrev));
    wc_MemZero_Add("AesGcmSivPolyvalInitTable hrev", hrev, sizeof(hrev));
#endif

    /* m[8] = 1 * H = mulX_GHASH(ByteReverse(h)); successive halvings give the
     * power-of-two nibble entries. */
    AesGcmSivByteReverse(hrev, h);
    m[0x8][0] = AesGcmSivLoad64(hrev);
    m[0x8][1] = AesGcmSivLoad64(hrev + 8);
    AesGcmSivMulX64(&m[0x8][0], &m[0x8][1]);
    for (i = 0x4; i != 0; i >>= 1) {
        m[i][0] = m[i << 1][0];
        m[i][1] = m[i << 1][1];
        AesGcmSivMulX64(&m[i][0], &m[i][1]);
    }

    /* The rest are sums of those basis entries (i = high bit + remainder). */
    m[0x0][0] = 0; m[0x0][1] = 0;
    for (i = 0; i < 16; i++) {
        static const byte hibit[16] =
            { 0, 0, 0, 2, 0, 4, 4, 4, 0, 8, 8, 8, 8, 8, 8, 8 };
        int top = hibit[i];
        if (top != 0) {
            m[i][0] = m[top][0] ^ m[i - top][0];
            m[i][1] = m[top][1] ^ m[i - top][1];
        }
    }

    XMEMSET(poly->s, 0, sizeof(poly->s));
    /* hrev held ByteReverse(H), the per-message hash key; wipe it. */
    ForceZero(hrev, sizeof(hrev));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(hrev, sizeof(hrev));
#endif
}
#endif /* WC_POLYVAL_W64_TABLE */

#ifdef WC_POLYVAL_W64_INT_MUL
/* Load a little-endian word64. Same aligned/unaligned split as
 * AesGcmSivLoad64; both forms are endian independent. */
#ifndef WOLFSSL_USE_ALIGN
static WC_INLINE word64 AesGcmSivLoad64LE(const byte* b)
{
    word64 v;
    XMEMCPY(&v, b, sizeof(v));
#ifndef LITTLE_ENDIAN_ORDER
    v = ByteReverseWord64(v);
#endif
    return v;
}
#else
static WC_INLINE word64 AesGcmSivLoad64LE(const byte* b)
{
    return ((word64)b[7] << 56) | ((word64)b[6] << 48) |
           ((word64)b[5] << 40) | ((word64)b[4] << 32) |
           ((word64)b[3] << 24) | ((word64)b[2] << 16) |
           ((word64)b[1] <<  8) | ((word64)b[0]);
}
#endif

/* x = (x ^ ByteReverse(d)) * H on the running sum held as words (x[0] the
 * high word), with the 64x64 integer-multiply carry-less multiply shared with
 * the GCM_INT_MUL GHASH. The big-endian words of the byte-reversed block are
 * the little-endian words of d, swapped, so d is not reversed. No tables, and
 * no branches or memory addresses that depend on H or the sum.
 *
 * @param [in, out] x  Running sum: two words, most significant first.
 * @param [in]      d  16-byte block in POLYVAL byte order.
 * @param [in]      h  Hash key as prepared by AesGcmSivPolyvalInitSw().
 */
static WC_INLINE void AesGcmSivMulBlock64(word64* x, const byte* d,
    const word64* h)
{
    GcmIntMul64(x, x[0] ^ AesGcmSivLoad64LE(d + 8),
        x[1] ^ AesGcmSivLoad64LE(d), h);
}
#elif defined(WC_POLYVAL_W64_BIT)
/* s = s * H, bit-serial: for each bit of s, from the x^0 coefficient up, add
 * V = H * x^j into the product under a mask and multiply V by x. No tables,
 * multiplies or branches that depend on H or s, so constant time on any CPU. */
static void AesGcmSivGMult(AesGcmSivPolyval* poly)
{
    word64 v[2];
    word64 z[2];
    int i;
    int j;

    v[0] = poly->u.h[0];
    v[1] = poly->u.h[1];
    z[0] = 0;
    z[1] = 0;
    for (i = 0; i < 2; i++) {
        word64 y = AesGcmSivLoad64(poly->s + 8 * i);
        for (j = 0; j < 64; j++) {
            word64 mask = (word64)0 - (y >> 63);
            z[0] ^= v[0] & mask;
            z[1] ^= v[1] & mask;
            AesGcmSivMulX64(&v[0], &v[1]);
            y <<= 1;
        }
    }

    AesGcmSivStore64(poly->s,     z[0]);
    AesGcmSivStore64(poly->s + 8, z[1]);
    /* v held H * x^j and z the new sum; wipe them. */
    ForceZero(v, sizeof(v));
    ForceZero(z, sizeof(z));
}
#else /* WC_POLYVAL_W64_TABLE */
/* s = s * H. The accumulator is shifted right a nibble at a time; the nibble
 * that falls off is reduced through AES_GCM_SIV_R into the top two bytes. */
static void AesGcmSivGMult(AesGcmSivPolyval* poly)
{
    byte* x = poly->s;
    word64 (*m)[2] = poly->u.m;
    word64 zHi = 0, zLo = 0;
    int i;

    for (i = WC_AES_BLOCK_SIZE - 1; i >= 0; i--) {
        byte xi = x[i];
        byte a;

        /* low nibble */
        zHi ^= m[xi & 0xf][0];
        zLo ^= m[xi & 0xf][1];
        a = (byte)(zLo & 0xf);
        zLo = (zLo >> 4) | (zHi << 60);
        zHi = zHi >> 4;
        zHi ^= ((word64)AES_GCM_SIV_R[a][0] << 56) |
               ((word64)AES_GCM_SIV_R[a][1] << 48);

        /* high nibble */
        zHi ^= m[xi >> 4][0];
        zLo ^= m[xi >> 4][1];
        if (i == 0) {
            break;
        }
        a = (byte)(zLo & 0xf);
        zLo = (zLo >> 4) | (zHi << 60);
        zHi = zHi >> 4;
        zHi ^= ((word64)AES_GCM_SIV_R[a][0] << 56) |
               ((word64)AES_GCM_SIV_R[a][1] << 48);
    }

    AesGcmSivStore64(x,     zHi);
    AesGcmSivStore64(x + 8, zLo);
}
#endif /* WC_POLYVAL_W64_INT_MUL */


#ifdef WC_POLYVAL_W64_TABLE
/* Build the 4-bit table for mulX_GHASH(ByteReverse(h)). */
static void AesGcmSivPolyvalInitSw(AesGcmSivPolyval* poly, const byte* h)
{
    AesGcmSivPolyvalInitTable(poly, h);
}
#else
/* Store the hash key mulX_GHASH(ByteReverse(h)) as words (and, for the
 * integer-multiply variant, their bit-reversals); no table to build. */
static void AesGcmSivPolyvalInitSw(AesGcmSivPolyval* poly, const byte* h)
{
    byte hrev[WC_AES_BLOCK_SIZE];

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* hrev will hold ByteReverse(H), the per-message hash key; register from
     * the top (baseline keeps it defined) so every exit reaches the
     * ForceZero+Check below. */
    XMEMSET(hrev, 0, sizeof(hrev));
    wc_MemZero_Add("AesGcmSivPolyvalInitSw hrev", hrev, sizeof(hrev));
#endif

    AesGcmSivByteReverse(hrev, h);
    poly->u.h[0] = AesGcmSivLoad64(hrev);
    poly->u.h[1] = AesGcmSivLoad64(hrev + 8);
    AesGcmSivMulX64(&poly->u.h[0], &poly->u.h[1]);
#ifdef WC_POLYVAL_W64_INT_MUL
    poly->u.h[2] = GcmBitRev(poly->u.h[0]);
    poly->u.h[3] = GcmBitRev(poly->u.h[1]);
#endif

    XMEMSET(poly->s, 0, sizeof(poly->s));
    /* hrev held ByteReverse(H), the per-message hash key; wipe it. */
    ForceZero(hrev, sizeof(hrev));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(hrev, sizeof(hrev));
#endif
}
#endif /* WC_POLYVAL_W64_TABLE */


#else /* word32: GCM_WORD32 or no 64-bit type */

/* Load/store a big-endian word32 - byte 0 is the most-significant byte. Same
 * aligned/unaligned split as AesGcmSivLoad64/Store64; both forms are endian
 * independent. */
#ifndef WOLFSSL_USE_ALIGN
static WC_INLINE word32 AesGcmSivLoad32(const byte* b)
{
    word32 v;
    XMEMCPY(&v, b, sizeof(v));
#ifdef LITTLE_ENDIAN_ORDER
    v = ByteReverseWord32(v);
#endif
    return v;
}
static WC_INLINE void AesGcmSivStore32(byte* b, word32 v)
{
#ifdef LITTLE_ENDIAN_ORDER
    v = ByteReverseWord32(v);
#endif
    XMEMCPY(b, &v, sizeof(v));
}
#else
static WC_INLINE word32 AesGcmSivLoad32(const byte* b)
{
    return ((word32)b[0] << 24) | ((word32)b[1] << 16) |
           ((word32)b[2] <<  8) | ((word32)b[3]);
}
static WC_INLINE void AesGcmSivStore32(byte* b, word32 v)
{
    b[0] = (byte)(v >> 24); b[1] = (byte)(v >> 16);
    b[2] = (byte)(v >>  8); b[3] = (byte)(v);
}
#endif

/* Multiply the 128-bit value (z[0] most significant) by x and reduce: shift
 * the whole value right by one, XOR-ing 0xe1 into byte 0 when a one is shifted
 * out past x^127 (the low bit of z[3]). */
static WC_INLINE void AesGcmSivMulX32(word32* z)
{
    word32 carry = z[3] & 1;
    z[3] = (z[3] >> 1) | (z[2] << 31);
    z[2] = (z[2] >> 1) | (z[1] << 31);
    z[1] = (z[1] >> 1) | (z[0] << 31);
    z[0] = (z[0] >> 1) ^ (0xe1000000U & (word32)(0 - carry));
}

#if defined(WC_POLYVAL_W32_INT_MUL)
/* Load a little-endian word32. Same aligned/unaligned split as
 * AesGcmSivLoad32; both forms are endian independent. */
#ifndef WOLFSSL_USE_ALIGN
static WC_INLINE word32 AesGcmSivLoad32LE(const byte* b)
{
    word32 v;
    XMEMCPY(&v, b, sizeof(v));
#ifndef LITTLE_ENDIAN_ORDER
    v = ByteReverseWord32(v);
#endif
    return v;
}
#else
static WC_INLINE word32 AesGcmSivLoad32LE(const byte* b)
{
    return ((word32)b[3] << 24) | ((word32)b[2] << 16) |
           ((word32)b[1] <<  8) | ((word32)b[0]);
}
#endif

/* x = (x ^ ByteReverse(d)) * H on the running sum held as words (x[0] the
 * most significant), with the 32-bit integer-multiply carry-less multiply
 * shared with the GCM_INT_MUL GHASH. Word j (most significant first) of the
 * byte-reversed block is the little-endian word of d at 12 - 4j, so d is not
 * reversed. No tables, and no branches or memory addresses that depend on H
 * or the sum.
 *
 * @param [in, out] x  Running sum: four words, most significant first.
 * @param [in]      d  16-byte block in POLYVAL byte order.
 * @param [in]      k  Hash key as prepared by GcmIm32PrepKey().
 * @param [in]      s  Multiply scratch; reveals H, wiped with the state.
 */
static WC_INLINE void AesGcmSivMulBlock32(word32* x, const byte* d,
    const word32* k, GcmIm32Scratch* WC_RESTRICT s)
{
    int i;

    /* Multiplicand words least significant first. */
    for (i = 0; i < 4; i++) {
        s->w[i] = x[3 - i] ^ AesGcmSivLoad32LE(d + 4 * i);
    }
    GcmIntMul32x4(x, k, s);
}

/* Prepare the hash key mulX_GHASH(ByteReverse(h)) for GcmIntMul32x4(). */
static void AesGcmSivPolyvalInitSw(AesGcmSivPolyval* poly, const byte* h)
{
    byte hrev[WC_AES_BLOCK_SIZE];
    word32 k[4];
    word32 w[4];
    int i;

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* hrev, k and w will hold the per-message hash key; register from the
     * top so every exit reaches the ForceZero+Check below. */
    XMEMSET(hrev, 0, sizeof(hrev));
    XMEMSET(k, 0, sizeof(k));
    XMEMSET(w, 0, sizeof(w));
    wc_MemZero_Add("AesGcmSivPolyvalInitSw hrev", hrev, sizeof(hrev));
    wc_MemZero_Add("AesGcmSivPolyvalInitSw k", k, sizeof(k));
    wc_MemZero_Add("AesGcmSivPolyvalInitSw w", w, sizeof(w));
#endif

    AesGcmSivByteReverse(hrev, h);
    for (i = 0; i < 4; i++) {
        k[i] = AesGcmSivLoad32(hrev + 4 * i);
    }
    AesGcmSivMulX32(k);
    /* GcmIm32PrepKey() takes the words least significant first. */
    for (i = 0; i < 4; i++) {
        w[i] = k[3 - i];
    }
    GcmIm32PrepKey(poly->u.im.k, w);

    XMEMSET(poly->s, 0, sizeof(poly->s));
    /* hrev, k and w held the per-message hash key; wipe them. */
    ForceZero(hrev, sizeof(hrev));
    ForceZero(k, sizeof(k));
    ForceZero(w, sizeof(w));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(hrev, sizeof(hrev));
    wc_MemZero_Check(k, sizeof(k));
    wc_MemZero_Check(w, sizeof(w));
#endif
}

#elif defined(WC_POLYVAL_W32_BIT)
/* s = s * H, bit-serial: for each bit of s, from the x^0 coefficient up, add
 * V = H * x^j into the product under a mask and multiply V by x. No tables,
 * multiplies or branches that depend on H or s, so constant time on any CPU. */
static void AesGcmSivGMult(AesGcmSivPolyval* poly)
{
    word32 v[4];
    word32 z[4];
    int i;
    int j;

    for (i = 0; i < 4; i++) {
        v[i] = poly->u.h[i];
        z[i] = 0;
    }
    for (i = 0; i < 4; i++) {
        word32 y = AesGcmSivLoad32(poly->s + 4 * i);
        for (j = 0; j < 32; j++) {
            word32 mask = (word32)0 - (y >> 31);
            z[0] ^= v[0] & mask;
            z[1] ^= v[1] & mask;
            z[2] ^= v[2] & mask;
            z[3] ^= v[3] & mask;
            AesGcmSivMulX32(v);
            y <<= 1;
        }
    }
    for (i = 0; i < 4; i++) {
        AesGcmSivStore32(poly->s + 4 * i, z[i]);
    }
    /* v held H * x^j and z the new sum; wipe them. */
    ForceZero(v, sizeof(v));
    ForceZero(z, sizeof(z));
}

/* Store the hash key mulX_GHASH(ByteReverse(h)) as words; no table. */
static void AesGcmSivPolyvalInitSw(AesGcmSivPolyval* poly, const byte* h)
{
    byte hrev[WC_AES_BLOCK_SIZE];
    int i;

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* hrev will hold ByteReverse(H), the per-message hash key; register from
     * the top so every exit reaches the ForceZero+Check below. */
    XMEMSET(hrev, 0, sizeof(hrev));
    wc_MemZero_Add("AesGcmSivPolyvalInitSw hrev", hrev, sizeof(hrev));
#endif

    AesGcmSivByteReverse(hrev, h);
    for (i = 0; i < 4; i++) {
        poly->u.h[i] = AesGcmSivLoad32(hrev + 4 * i);
    }
    AesGcmSivMulX32(poly->u.h);

    XMEMSET(poly->s, 0, sizeof(poly->s));
    /* hrev held ByteReverse(H), the per-message hash key; wipe it. */
    ForceZero(hrev, sizeof(hrev));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(hrev, sizeof(hrev));
#endif
}

#else /* WC_POLYVAL_W32_TABLE or WC_POLYVAL_W32_MASKED: the 4-bit table */

#ifdef WC_POLYVAL_W32_MASKED
/* t = m[idx], reading every entry and keeping the one needed by mask, so the
 * memory accesses do not depend on idx. */
static WC_INLINE void AesGcmSivSel32(word32 (*m)[4], word32 idx, word32* t)
{
    word32 j;

    t[0] = 0;
    t[1] = 0;
    t[2] = 0;
    t[3] = 0;
    for (j = 0; j < 16; j++) {
        /* All ones when j == idx: (j ^ idx) - 1 underflows only for 0. */
        word32 msk = (word32)0 - (((j ^ idx) - 1U) >> 31);
        t[0] |= m[j][0] & msk;
        t[1] |= m[j][1] & msk;
        t[2] |= m[j][2] & msk;
        t[3] |= m[j][3] & msk;
    }
}

/* Reduction of the nibble a shifted out past x^127, into the top 16 bits:
 * computed rather than looked up in AES_GCM_SIV_R. R[a] is the carry-less
 * product of a and 0xE1, shifted left 5: R[1] = 0x1C20, R[2] = 0x3840,
 * R[4] = 0x7080, R[8] = 0xE100, and R[a] is the XOR of those for a's bits. */
static WC_INLINE word32 AesGcmSivRed32(word32 a)
{
    word32 r = (((word32)0 - ((a >> 3) & 1U)) & 0xE100U) ^
               (((word32)0 - ((a >> 2) & 1U)) & 0x7080U) ^
               (((word32)0 - ((a >> 1) & 1U)) & 0x3840U) ^
               (((word32)0 - ( a       & 1U)) & 0x1C20U);
    return r << 16;
}

/* s = s * H through the 4-bit table, the table read in full for each nibble
 * (AesGcmSivSel32) and the reduction computed (AesGcmSivRed32), so no memory
 * address or branch depends on H or s. */
static void AesGcmSivGMult(AesGcmSivPolyval* poly)
{
    byte* x = poly->s;
    word32 (*m)[4] = poly->u.m;
    word32 z0 = 0, z1 = 0, z2 = 0, z3 = 0;
    word32 t[4];
    int i;

    for (i = WC_AES_BLOCK_SIZE - 1; i >= 0; i--) {
        word32 xi = x[i];
        word32 a;

        /* low nibble */
        AesGcmSivSel32(m, xi & 0xf, t);
        z0 ^= t[0]; z1 ^= t[1]; z2 ^= t[2]; z3 ^= t[3];
        a = z3 & 0xf;
        z3 = (z3 >> 4) | (z2 << 28);
        z2 = (z2 >> 4) | (z1 << 28);
        z1 = (z1 >> 4) | (z0 << 28);
        z0 = z0 >> 4;
        z0 ^= AesGcmSivRed32(a);

        /* high nibble */
        AesGcmSivSel32(m, xi >> 4, t);
        z0 ^= t[0]; z1 ^= t[1]; z2 ^= t[2]; z3 ^= t[3];
        if (i == 0) {
            break;
        }
        a = z3 & 0xf;
        z3 = (z3 >> 4) | (z2 << 28);
        z2 = (z2 >> 4) | (z1 << 28);
        z1 = (z1 >> 4) | (z0 << 28);
        z0 = z0 >> 4;
        z0 ^= AesGcmSivRed32(a);
    }

    AesGcmSivStore32(x,      z0);
    AesGcmSivStore32(x + 4,  z1);
    AesGcmSivStore32(x + 8,  z2);
    AesGcmSivStore32(x + 12, z3);
    /* t held table entries, i.e. multiples of H; wipe it. */
    ForceZero(t, sizeof(t));
}
#else
/* s = s * H. The accumulator is shifted right a nibble at a time; the nibble
 * that falls off is reduced through AES_GCM_SIV_R into the top two bytes. */
static void AesGcmSivGMult(AesGcmSivPolyval* poly)
{
    byte* x = poly->s;
    word32 (*m)[4] = poly->u.m;
    word32 z0 = 0, z1 = 0, z2 = 0, z3 = 0;
    int i;

    for (i = WC_AES_BLOCK_SIZE - 1; i >= 0; i--) {
        word32* mr;
        byte xi = x[i];
        byte a;

        /* low nibble */
        mr = m[xi & 0xf];
        z0 ^= mr[0]; z1 ^= mr[1]; z2 ^= mr[2]; z3 ^= mr[3];
        a = (byte)(z3 & 0xf);
        z3 = (z3 >> 4) | (z2 << 28);
        z2 = (z2 >> 4) | (z1 << 28);
        z1 = (z1 >> 4) | (z0 << 28);
        z0 = z0 >> 4;
        z0 ^= ((word32)AES_GCM_SIV_R[a][0] << 24) |
              ((word32)AES_GCM_SIV_R[a][1] << 16);

        /* high nibble */
        mr = m[xi >> 4];
        z0 ^= mr[0]; z1 ^= mr[1]; z2 ^= mr[2]; z3 ^= mr[3];
        if (i == 0) {
            break;
        }
        a = (byte)(z3 & 0xf);
        z3 = (z3 >> 4) | (z2 << 28);
        z2 = (z2 >> 4) | (z1 << 28);
        z1 = (z1 >> 4) | (z0 << 28);
        z0 = z0 >> 4;
        z0 ^= ((word32)AES_GCM_SIV_R[a][0] << 24) |
              ((word32)AES_GCM_SIV_R[a][1] << 16);
    }

    AesGcmSivStore32(x,      z0);
    AesGcmSivStore32(x + 4,  z1);
    AesGcmSivStore32(x + 8,  z2);
    AesGcmSivStore32(x + 12, z3);
}
#endif /* WC_POLYVAL_W32_MASKED */

/* Build the 4-bit table for mulX_GHASH(ByteReverse(h)). */
static void AesGcmSivPolyvalInitSw(AesGcmSivPolyval* poly, const byte* h)
{
    byte hrev[WC_AES_BLOCK_SIZE];
    word32 (*m)[4] = poly->u.m;
    int i;

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* hrev will hold ByteReverse(H), the per-message hash key; register from
     * the top (baseline keeps it defined) so every exit reaches the
     * ForceZero+Check below. */
    XMEMSET(hrev, 0, sizeof(hrev));
    wc_MemZero_Add("AesGcmSivPolyvalInitSw hrev", hrev, sizeof(hrev));
#endif

    /* m[8] = 1 * H = mulX_GHASH(ByteReverse(h)); successive halvings give the
     * power-of-two nibble entries. */
    AesGcmSivByteReverse(hrev, h);
    m[0x8][0] = AesGcmSivLoad32(hrev);
    m[0x8][1] = AesGcmSivLoad32(hrev + 4);
    m[0x8][2] = AesGcmSivLoad32(hrev + 8);
    m[0x8][3] = AesGcmSivLoad32(hrev + 12);
    AesGcmSivMulX32(m[0x8]);
    XMEMCPY(m[0x4], m[0x8], sizeof(m[0x4])); AesGcmSivMulX32(m[0x4]);
    XMEMCPY(m[0x2], m[0x4], sizeof(m[0x2])); AesGcmSivMulX32(m[0x2]);
    XMEMCPY(m[0x1], m[0x2], sizeof(m[0x1])); AesGcmSivMulX32(m[0x1]);

    /* The rest are sums of those basis entries (i = high bit + remainder). */
    m[0x0][0] = 0; m[0x0][1] = 0; m[0x0][2] = 0; m[0x0][3] = 0;
    for (i = 0; i < 16; i++) {
        static const byte hibit[16] =
            { 0, 0, 0, 2, 0, 4, 4, 4, 0, 8, 8, 8, 8, 8, 8, 8 };
        int top = hibit[i];
        if (top != 0) {
            m[i][0] = m[top][0] ^ m[i - top][0];
            m[i][1] = m[top][1] ^ m[i - top][1];
            m[i][2] = m[top][2] ^ m[i - top][2];
            m[i][3] = m[top][3] ^ m[i - top][3];
        }
    }

    XMEMSET(poly->s, 0, sizeof(poly->s));
    /* hrev held ByteReverse(H), the per-message hash key; wipe it. */
    ForceZero(hrev, sizeof(hrev));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(hrev, sizeof(hrev));
#endif
}

#endif /* word32 variant */

#endif /* POLYVAL multiply variant */

#ifdef WC_POLYVAL_ASM_THUMB2
/* Thumb-2: the single (integer-multiply) POLYVAL variant. */
static AesGcmSivPolyvalFn AesGcmSivPolyvalAsm(void)
{
    return &AES_GCMSIV_polyval_thumb2;
}
#elif defined(WC_POLYVAL_ASM_AARCH32)
/* AArch32: crypto (vmull.p64) POLYVAL when the CPU implements PMULL, else the
 * base (UMULL integer-multiply) variant.  In a run-time dispatch build the
 * choice is made per CPU - matching the flags Check_CPU_support_HwCrypto set on
 * the Aes object, which AES-GCM-SIV keys through wc_AesSetKey; otherwise it is
 * fixed at compile time. */
static AesGcmSivPolyvalFn AesGcmSivPolyvalAsm(void)
{
#ifdef WOLFSSL_ARM32_AES_DISPATCH
    cpuid_get_flags_ex(&cpuid_flags);
    if (IS_ARM32_PMULL(cpuid_flags)) {
        return &AES_GCMSIV_polyval_crypto;
    }
    /* No base multiply where UMULL may be variable time and cache resistance
     * is wanted; fall back to the C multiply there. */
#ifdef WC_POLYVAL_ASM_AARCH32_BASE
    return &AES_GCMSIV_polyval_base;
#else
    return NULL;
#endif
#elif !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
    return &AES_GCMSIV_polyval_crypto;
#elif defined(WC_POLYVAL_ASM_AARCH32_BASE)
    return &AES_GCMSIV_polyval_base;
#else
    return NULL;
#endif
}
#elif defined(WC_POLYVAL_ASM_AARCH64)
/* Select the best available generated POLYVAL multiply: PMULL when the CPU has
 * the crypto extension, else the 8-bit-pmul NEON variant, else the scalar base
 * variant, else NULL to fall back to software. */
static AesGcmSivPolyvalFn AesGcmSivPolyvalAsm(void)
{
#ifndef WOLFSSL_ARMASM_NO_HW_CRYPTO
    cpuid_get_flags_ex(&cpuid_flags);
    if (IS_AARCH64_PMULL(cpuid_flags)) {
        return &AES_GCMSIV_polyval_pmull;
    }
#endif
#ifndef WOLFSSL_ARMASM_NO_NEON
    return &AES_GCMSIV_polyval_neon;
#elif defined(WC_POLYVAL_ASM_AARCH64_BASE)
    return &AES_GCMSIV_polyval_base;
#else
    return NULL;
#endif
}
#elif defined(WC_POLYVAL_ASM)
/* Select the best available generated POLYVAL multiply for this CPU, or NULL
 * to fall back to software. PCLMUL is present on every AES-NI capable CPU, so
 * AES-NI gates the base path (matching wolfSSL's AES-GCM). */
static AesGcmSivPolyvalFn AesGcmSivPolyvalAsm(void)
{
    cpuid_get_flags_ex(&intel_flags);
    if (!IS_INTEL_AESNI(intel_flags)) {
        return NULL;
    }
#ifdef HAVE_INTEL_AVX512
    if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
        return &AES_GCMSIV_polyval_avx512;
    }
#endif
#ifdef HAVE_INTEL_VAES
    if (AES_USE_VAES(intel_flags) && IS_INTEL_AVX2(intel_flags)) {
        return &AES_GCMSIV_polyval_vaes;
    }
#endif
#ifdef HAVE_INTEL_AVX1
    if (IS_INTEL_AVX1(intel_flags)) {
        return &AES_GCMSIV_polyval_avx1;
    }
#endif
    return &AES_GCMSIV_polyval_aesni;
}
#endif

#ifdef WC_GCMSIV_CTR_ASM_THUMB2
/* Thumb-2: the single table CTR variant. */
static AesGcmSivCtrFn AesGcmSivCtrAsm(void)
{
    return &AES_GCMSIV_ctr_thumb2;
}
#elif defined(WC_GCMSIV_CTR_ASM_AARCH32)
/* AArch32: crypto (aese) CTR when the CPU implements AES, else the base (table)
 * variant.  The CTR keystream runs through the AES key schedule, so the variant
 * must match how the key was expanded (Check_CPU_support_HwCrypto): the crypto
 * schedule is taken only when both AES and PMULL are present. */
static AesGcmSivCtrFn AesGcmSivCtrAsm(void)
{
#ifdef WOLFSSL_ARM32_AES_DISPATCH
    cpuid_get_flags_ex(&cpuid_flags);
    if (IS_ARM32_AES(cpuid_flags) && IS_ARM32_PMULL(cpuid_flags)) {
        return &AES_GCMSIV_ctr_crypto;
    }
    return &AES_GCMSIV_ctr_base;
#elif !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO)
    return &AES_GCMSIV_ctr_crypto;
#else
    return &AES_GCMSIV_ctr_base;
#endif
}
#elif defined(WC_GCMSIV_CTR_ASM_AARCH64)
/* Select the best generated CTR keystream: pipelined aese when the CPU has the
 * AES extension, else the NEON or base software-table variant, else NULL. */
static AesGcmSivCtrFn AesGcmSivCtrAsm(void)
{
#ifndef WOLFSSL_ARMASM_NO_HW_CRYPTO
    cpuid_get_flags_ex(&cpuid_flags);
    if (IS_AARCH64_AES(cpuid_flags)) {
        return &AES_GCMSIV_ctr_aarch64;
    }
#endif
#ifndef WOLFSSL_ARMASM_NO_NEON
    return &AES_GCMSIV_ctr_neon;
#elif !defined(WOLFSSL_ARMASM_NEON_NO_TABLE_LOOKUP)
    return &AES_GCMSIV_ctr_base;
#else
    return NULL;
#endif
}
#elif defined(WC_GCMSIV_CTR_ASM)
/* Select the best generated AES-GCM-SIV CTR keystream for this CPU. AES-NI is
 * the base; AVX1/VAES/AVX512 are progressively wider pipelines. */
static AesGcmSivCtrFn AesGcmSivCtrAsm(void)
{
    cpuid_get_flags_ex(&intel_flags);
    if (!IS_INTEL_AESNI(intel_flags)) {
        return NULL;
    }
#ifdef HAVE_INTEL_AVX512
    if (IS_INTEL_AVX512(intel_flags) && AES_USE_VAES(intel_flags)) {
        return &AES_GCMSIV_ctr_avx512;
    }
#endif
#ifdef HAVE_INTEL_VAES
    if (AES_USE_VAES(intel_flags) && IS_INTEL_AVX2(intel_flags)) {
        return &AES_GCMSIV_ctr_vaes;
    }
#endif
#ifdef HAVE_INTEL_AVX1
    if (IS_INTEL_AVX1(intel_flags)) {
        return &AES_GCMSIV_ctr_avx1;
    }
#endif
    return &AES_GCMSIV_ctr_aesni;
}
#endif

/* Initialize POLYVAL with the 16-byte hash key h, using the generated assembly
 * multiply when the CPU supports it and a software variant otherwise. */
static void AesGcmSivPolyvalInit(AesGcmSivPolyval* poly, const byte* h)
{
#ifdef WC_POLYVAL_ASM
    AesGcmSivPolyvalFn fn = AesGcmSivPolyvalAsm();
    if (fn != NULL) {
#if defined(WC_POLYVAL_ASM_AARCH32_BASE)
        if (fn == &AES_GCMSIV_polyval_base) {
            /* Integer-multiply variant: prepare the key words for it. */
            AesGcmSivPolyvalPrepAsm32(poly->u.kAsm, h);
            XMEMSET(poly->s, 0, sizeof(poly->s));
            poly->asmKey = (const byte*)poly->u.kAsm;
            poly->fn = fn;
            return;
        }
#endif
#ifdef WC_POLYVAL_ASM_THUMB2
        if (fn == &AES_GCMSIV_polyval_thumb2) {
            /* Integer-multiply variant: prepare the key words for it. */
            AesGcmSivPolyvalPrepAsm32(poly->u.kAsm, h);
            XMEMSET(poly->s, 0, sizeof(poly->s));
            poly->asmKey = (const byte*)poly->u.kAsm;
            poly->fn = fn;
            return;
        }
#endif
        {
            byte t[WC_AES_BLOCK_SIZE];
        #ifdef WOLFSSL_CHECK_MEM_ZERO
            /* t will hold the prepared hash key; register from the top
             * (baseline keeps it defined) so every exit of this block reaches
             * the ForceZero+Check below. */
            XMEMSET(t, 0, sizeof(t));
            wc_MemZero_Add("AesGcmSivPolyvalInit t", t, sizeof(t));
        #endif
            /* Prepare the hash key for the asm: byte-reversed
             * mulX_GHASH(ByteReverse(h)). */
            AesGcmSivByteReverse(t, h);
            AesGcmSivMulX(t);
            AesGcmSivByteReverse(poly->u.hHw, t);
            XMEMSET(poly->s, 0, sizeof(poly->s));
            poly->asmKey = poly->u.hHw;
            poly->fn = fn;
            /* t held the prepared hash key; wipe the stack copy. */
            ForceZero(t, sizeof(t));
        #ifdef WOLFSSL_CHECK_MEM_ZERO
            wc_MemZero_Check(t, sizeof(t));
        #endif
        }
        return;
    }
    poly->fn = NULL;
#endif
    AesGcmSivPolyvalInitSw(poly, h);
}

/* Add data to the POLYVAL sum. A trailing partial block is zero-padded to a
 * full block, which is exactly the padding RFC 8452 applies to the AAD and
 * the plaintext independently. */
static void AesGcmSivPolyvalUpdate(AesGcmSivPolyval* poly, const byte* data,
    word32 sz)
{
    byte block[WC_AES_BLOCK_SIZE];
    byte rev[WC_AES_BLOCK_SIZE];
    int k;

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* block holds a padded AAD/plaintext block/tail in both the asm and the
     * scalar path; register from the top (baseline keeps it defined) so every
     * exit reaches a ForceZero+Check. */
    XMEMSET(block, 0, sizeof(block));
    wc_MemZero_Add("AesGcmSivPolyvalUpdate block", block, sizeof(block));
#endif

#ifdef WC_POLYVAL_ASM
    if (poly->fn != NULL) {
        word32 blocks = sz / WC_AES_BLOCK_SIZE;
        word32 partial = sz % WC_AES_BLOCK_SIZE;
        if (blocks > 0) {
            poly->fn(poly->s, poly->asmKey, data, blocks);
            data += blocks * WC_AES_BLOCK_SIZE;
        }
        if (partial > 0) {
            XMEMSET(block, 0, sizeof(block));
            XMEMCPY(block, data, partial);
            poly->fn(poly->s, poly->asmKey, block, 1);
        }
        /* block may have held a padded AAD/plaintext tail; wipe it. */
        ForceZero(block, sizeof(block));
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(block, sizeof(block));
    #endif
        return;
    }
#endif
#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* rev holds a byte-reversed AAD/plaintext block; only the scalar path uses
     * it, so register it here (baseline covers the sz == 0 case). */
    XMEMSET(rev, 0, sizeof(rev));
    wc_MemZero_Add("AesGcmSivPolyvalUpdate rev", rev, sizeof(rev));
#endif
#ifdef WC_POLYVAL_GHASH_IM
    {
        /* Keep the running sum in GMULT's words across blocks: GMULT XORs in
         * each (byte-reversed) block itself. */
        GcmImWord x[GCM_IM_WORDS];
        GcmImScratch scr;

        (void)k;
        GcmImLoadBlock(x, poly->s);
        while (sz >= WC_AES_BLOCK_SIZE) {
            AesGcmSivByteReverse(rev, data);
            GMULT(x, rev, &poly->u.key, &scr);
            data += WC_AES_BLOCK_SIZE;
            sz   -= WC_AES_BLOCK_SIZE;
        }
        if (sz > 0) {
            XMEMSET(block, 0, sizeof(block));
            XMEMCPY(block, data, sz);
            AesGcmSivByteReverse(rev, block);
            GMULT(x, rev, &poly->u.key, &scr);
        }
        GcmImStoreBlock(poly->s, x);
        ForceZero(x, sizeof(x));
        ForceZero(&scr, sizeof(scr));
    }
#elif defined(WC_POLYVAL_W64) && defined(WC_POLYVAL_W64_INT_MUL)
    {
        /* Keep the running sum in words across blocks; the blocks are read
         * without byte-reversing them (AesGcmSivMulBlock64). */
        word64 x[2];

        (void)k;
        x[0] = AesGcmSivLoad64(poly->s);
        x[1] = AesGcmSivLoad64(poly->s + 8);
        while (sz >= WC_AES_BLOCK_SIZE) {
            AesGcmSivMulBlock64(x, data, poly->u.h);
            data += WC_AES_BLOCK_SIZE;
            sz   -= WC_AES_BLOCK_SIZE;
        }
        if (sz > 0) {
            XMEMSET(block, 0, sizeof(block));
            XMEMCPY(block, data, sz);
            AesGcmSivMulBlock64(x, block, poly->u.h);
        }
        AesGcmSivStore64(poly->s,     x[0]);
        AesGcmSivStore64(poly->s + 8, x[1]);
        ForceZero(x, sizeof(x));
    }
#elif defined(WC_POLYVAL_W32) && defined(WC_POLYVAL_W32_INT_MUL)
    {
        /* Keep the running sum in words across blocks; the blocks are read
         * without byte-reversing them (AesGcmSivMulBlock32). */
        word32 x[4];

        for (k = 0; k < 4; k++) {
            x[k] = AesGcmSivLoad32(poly->s + 4 * k);
        }
        while (sz >= WC_AES_BLOCK_SIZE) {
            AesGcmSivMulBlock32(x, data, poly->u.im.k, &poly->u.im.scr);
            data += WC_AES_BLOCK_SIZE;
            sz   -= WC_AES_BLOCK_SIZE;
        }
        if (sz > 0) {
            XMEMSET(block, 0, sizeof(block));
            XMEMCPY(block, data, sz);
            AesGcmSivMulBlock32(x, block, poly->u.im.k, &poly->u.im.scr);
        }
        for (k = 0; k < 4; k++) {
            AesGcmSivStore32(poly->s + 4 * k, x[k]);
        }
        ForceZero(x, sizeof(x));
    }
#else
    while (sz >= WC_AES_BLOCK_SIZE) {
        AesGcmSivByteReverse(rev, data);
        for (k = 0; k < WC_AES_BLOCK_SIZE; k++) {
            poly->s[k] ^= rev[k];
        }
        AesGcmSivGMult(poly);
        data += WC_AES_BLOCK_SIZE;
        sz   -= WC_AES_BLOCK_SIZE;
    }
    if (sz > 0) {
        XMEMSET(block, 0, sizeof(block));
        XMEMCPY(block, data, sz);
        AesGcmSivByteReverse(rev, block);
        for (k = 0; k < WC_AES_BLOCK_SIZE; k++) {
            poly->s[k] ^= rev[k];
        }
        AesGcmSivGMult(poly);
    }
#endif
    /* block/rev held byte-reversed AAD/plaintext blocks; wipe them. */
    ForceZero(block, sizeof(block));
    ForceZero(rev, sizeof(rev));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(block, sizeof(block));
    wc_MemZero_Check(rev, sizeof(rev));
#endif
}

/* Output the 16-byte POLYVAL result and wipe the key material and state. */
static void AesGcmSivPolyvalFinal(AesGcmSivPolyval* poly, byte* out)
{
    AesGcmSivByteReverse(out, poly->s);
    ForceZero(poly, sizeof(*poly));
}

/* Derive the message-authentication-key and message-encryption-key from the
 * key-generating-key (loaded into kgk) and the nonce. See RFC 8452 Section 4.
 *
 * authKey is 16 bytes; encKey is keySz bytes (16 or 32). */
static WARN_UNUSED_RESULT int AesGcmSivDeriveKeys(Aes* kgk, const byte* nonce,
    word32 keySz, byte* authKey, byte* encKey)
{
    byte block[WC_AES_BLOCK_SIZE];
    byte out[WC_AES_BLOCK_SIZE];
    word32 ctr;
    word32 encBlocks = keySz / 8; /* 2 for AES-128, 4 for AES-256 */
    int ret = 0;

    /* Each derivation block is: LE32(counter) || nonce(12 bytes). The low 8
     * bytes of each AES output are concatenated to form the derived keys. */
    XMEMCPY(block + 4, nonce, AES_GCM_SIV_NONCE_SZ);

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* out receives the derived auth/enc key bytes from each AES block. */
    XMEMSET(out, 0xff, sizeof(out));
    wc_MemZero_Add("AesGcmSivDeriveKeys out", out, sizeof(out));
#endif

    for (ctr = 0; ctr < 2; ctr++) {
        block[0] = (byte)ctr;
        block[1] = 0; block[2] = 0; block[3] = 0;
        ret = wc_AesEncrypt(kgk, block, out);
        if (ret != 0)
            break;
        XMEMCPY(authKey + ctr * 8, out, 8);
    }

    for (ctr = 0; (ret == 0) && (ctr < encBlocks); ctr++) {
        block[0] = (byte)(ctr + 2);
        block[1] = 0; block[2] = 0; block[3] = 0;
        ret = wc_AesEncrypt(kgk, block, out);
        if (ret != 0)
            break;
        XMEMCPY(encKey + ctr * 8, out, 8);
    }

    ForceZero(block, sizeof(block));
    ForceZero(out, sizeof(out));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(out, sizeof(out));
#endif

    return ret;
}

/* Compute the AES-GCM-SIV tag over the AAD and plaintext. enc holds the
 * message-encryption-key. See RFC 8452 Section 4. */
static WARN_UNUSED_RESULT int AesGcmSivCalcTag(Aes* enc, const byte* authKey,
    const byte* nonce, const byte* aad, word32 aadSz, const byte* plain,
    word32 plainSz, byte* tag)
{
    AesGcmSivPolyval poly;
    byte lenBlock[WC_AES_BLOCK_SIZE];
    byte s[WC_AES_BLOCK_SIZE];
    /* Bit lengths (sz * 8) as 64-bit values, computed without needing a
     * 64-bit type: low 32 bits and the 3 bits that carry into the next word. */
    word32 aadLo = aadSz << 3, aadHi = aadSz >> 29;
    word32 ptLo  = plainSz << 3, ptHi = plainSz >> 29;
    int i;
    int ret;

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* s holds the POLYVAL result then the pre-encryption tag input. Register
     * from the top (single exit funnels to the ForceZero+Check below);
     * baseline keeps it defined for the checker. */
    XMEMSET(s, 0, sizeof(s));
    wc_MemZero_Add("AesGcmSivCalcTag s", s, sizeof(s));
#endif

    AesGcmSivPolyvalInit(&poly, authKey);
    AesGcmSivPolyvalUpdate(&poly, aad, aadSz);
    AesGcmSivPolyvalUpdate(&poly, plain, plainSz);

    /* Length block: LE64(aad_bits) || LE64(plaintext_bits). */
    lenBlock[0]  = (byte)aadLo; lenBlock[1] = (byte)(aadLo >> 8);
    lenBlock[2]  = (byte)(aadLo >> 16); lenBlock[3] = (byte)(aadLo >> 24);
    lenBlock[4]  = (byte)aadHi; lenBlock[5] = (byte)(aadHi >> 8);
    lenBlock[6]  = (byte)(aadHi >> 16); lenBlock[7] = (byte)(aadHi >> 24);
    lenBlock[8]  = (byte)ptLo; lenBlock[9] = (byte)(ptLo >> 8);
    lenBlock[10] = (byte)(ptLo >> 16); lenBlock[11] = (byte)(ptLo >> 24);
    lenBlock[12] = (byte)ptHi; lenBlock[13] = (byte)(ptHi >> 8);
    lenBlock[14] = (byte)(ptHi >> 16); lenBlock[15] = (byte)(ptHi >> 24);
    AesGcmSivPolyvalUpdate(&poly, lenBlock, WC_AES_BLOCK_SIZE);

    AesGcmSivPolyvalFinal(&poly, s);

    /* XOR the nonce into the first 12 bytes and clear the top bit of the
     * last byte, then encrypt to produce the tag. */
    for (i = 0; i < AES_GCM_SIV_NONCE_SZ; i++) {
        s[i] ^= nonce[i];
    }
    s[WC_AES_BLOCK_SIZE - 1] &= 0x7f;

    ret = wc_AesEncrypt(enc, s, tag);

    ForceZero(s, sizeof(s));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(s, sizeof(s));
#endif
    return ret;
}

/* Apply AES-GCM-SIV's counter mode to in, producing out. enc holds the
 * message-encryption-key, tag is the 16-byte authentication tag. The counter
 * is the tag with the top bit of the last byte set; only the first 4 bytes
 * are incremented, as a little-endian 32-bit value, wrapping modulo 2^32.
 * See RFC 8452 Section 4. */
static WARN_UNUSED_RESULT int AesGcmSivCtr(Aes* enc, const byte* tag,
    const byte* in, word32 sz, byte* out)
{
    byte ctrBlock[WC_AES_BLOCK_SIZE];
    byte ks[WC_AES_BLOCK_SIZE];
    word32 c;
    int ret = 0;
#ifdef WC_AES_HAVE_PREFETCH_ARG
    int did_prefetches = 0;
#endif

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* ks holds the AES-CTR keystream block; register from the top (single
     * exit funnels to the ForceZero+Check below). */
    XMEMSET(ks, 0, sizeof(ks));
    wc_MemZero_Add("AesGcmSivCtr ks", ks, sizeof(ks));
#endif

    XMEMCPY(ctrBlock, tag, WC_AES_BLOCK_SIZE);
    ctrBlock[WC_AES_BLOCK_SIZE - 1] |= 0x80;

#ifdef WC_GCMSIV_CTR_ASM
    /* Offload the full-block keystream to the pipelined assembly; it advances
     * and writes ctrBlock back. The final partial block (if any) is finished by
     * the scalar loop below. */
    {
        AesGcmSivCtrFn fn = AesGcmSivCtrAsm();
        if (fn != NULL) {
            word32 full = sz & ~(word32)(WC_AES_BLOCK_SIZE - 1);
            if (full > 0) {
                fn(in, out, (unsigned long)full, (const byte*)enc->key,
                    (int)enc->rounds, ctrBlock);
                in  += full;
                out += full;
                sz  -= full;
            }
        }
    }
#endif

    c = (word32)ctrBlock[0]        | ((word32)ctrBlock[1] << 8) |
        ((word32)ctrBlock[2] << 16) | ((word32)ctrBlock[3] << 24);

    while (sz > 0) {
        word32 n = (sz < WC_AES_BLOCK_SIZE) ? sz : (word32)WC_AES_BLOCK_SIZE;
        word32 i;

        ret = AesEncrypt_preFetchOpt(enc, ctrBlock, ks, &did_prefetches);
        if (ret != 0)
            break;
        for (i = 0; i < n; i++) {
            out[i] = (byte)(in[i] ^ ks[i]);
        }

        in  += n;
        out += n;
        sz  -= n;

        c++;
        ctrBlock[0] = (byte)c;         ctrBlock[1] = (byte)(c >> 8);
        ctrBlock[2] = (byte)(c >> 16); ctrBlock[3] = (byte)(c >> 24);
    }

    ForceZero(ks, sizeof(ks));
    ForceZero(ctrBlock, sizeof(ctrBlock));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(ks, sizeof(ks));
#endif
    return ret;
}

/* Common validation for the encrypt/decrypt entry points. */
static WARN_UNUSED_RESULT int AesGcmSivCheckArgs(const byte* key, word32 keySz,
    const byte* nonce, word32 nonceSz, const byte* aad, word32 aadSz,
    const byte* in, word32 inSz, const byte* out, const byte* tag,
    word32 tagSz)
{
    if (key == NULL || nonce == NULL || tag == NULL) {
        return BAD_FUNC_ARG;
    }
    if ((inSz != 0) && ((in == NULL) || (out == NULL))) {
        return BAD_FUNC_ARG;
    }
    if ((aadSz != 0) && (aad == NULL)) {
        return BAD_FUNC_ARG;
    }
    if ((keySz != 16) && (keySz != 32)) {
        return BAD_FUNC_ARG;
    }
    if (nonceSz != AES_GCM_SIV_NONCE_SZ) {
        return BAD_FUNC_ARG;
    }
    if (tagSz != AES_GCM_SIV_TAG_SZ) {
        return BAD_FUNC_ARG;
    }
    return 0;
}

/*
 * Encrypt with AES-GCM-SIV. See RFC 8452 Section 4.
 *
 * out receives inSz bytes of ciphertext; tag receives the 16-byte tag.
 */
int wc_AesGcmSivEncrypt(const byte* key, word32 keySz, const byte* nonce,
    word32 nonceSz, const byte* aad, word32 aadSz, const byte* in,
    word32 inSz, byte* out, byte* tag, word32 tagSz)
{
    WC_DECLARE_VAR(aes, Aes, 1, 0);
    byte authKey[WC_AES_BLOCK_SIZE];
    byte encKey[32];
    byte tagTmp[AES_GCM_SIV_TAG_SZ];
    int ret;

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* Derived per-message MAC key, encryption key, and tag. Register from the
     * top; every exit funnels to the shared ForceZero+Check block below. */
    XMEMSET(authKey, 0, sizeof(authKey));
    XMEMSET(encKey, 0, sizeof(encKey));
    XMEMSET(tagTmp, 0, sizeof(tagTmp));
    wc_MemZero_Add("wc_AesGcmSivEncrypt authKey", authKey, sizeof(authKey));
    wc_MemZero_Add("wc_AesGcmSivEncrypt encKey", encKey, sizeof(encKey));
    wc_MemZero_Add("wc_AesGcmSivEncrypt tagTmp", tagTmp, sizeof(tagTmp));
#endif

    ret = AesGcmSivCheckArgs(key, keySz, nonce, nonceSz, aad, aadSz, in, inSz,
                             out, tag, tagSz);

    if (ret == 0) {
    #ifdef WOLFSSL_SMALL_STACK
        aes = wc_AesNew(NULL, INVALID_DEVID, &ret);
    #else
        ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    #endif
    }

    if (ret == 0) {
        /* Load the key-generating-key and derive the per-message keys. */
        ret = wc_AesSetKey(aes, key, keySz, NULL, AES_ENCRYPTION);
        if (ret == 0) {
            ret = AesGcmSivDeriveKeys(aes, nonce, keySz, authKey, encKey);
        }
        /* Switch the AES object to the message-encryption-key. */
        if (ret == 0) {
            ret = wc_AesSetKey(aes, encKey, keySz, NULL, AES_ENCRYPTION);
        }
        /* Tag is computed over the plaintext, then the plaintext is
         * encrypted with the tag-derived counter. */
        if (ret == 0) {
            ret = AesGcmSivCalcTag(aes, authKey, nonce, aad, aadSz, in, inSz,
                                   tagTmp);
        }
        if (ret == 0) {
            ret = AesGcmSivCtr(aes, tagTmp, in, inSz, out);
        }
        if (ret == 0) {
            XMEMCPY(tag, tagTmp, AES_GCM_SIV_TAG_SZ);
        }

    #ifdef WOLFSSL_SMALL_STACK
        wc_AesDelete(aes, NULL);
    #else
        wc_AesFree(aes);
    #endif
    }

    ForceZero(authKey, sizeof(authKey));
    ForceZero(encKey, sizeof(encKey));
    ForceZero(tagTmp, sizeof(tagTmp));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(authKey, sizeof(authKey));
    wc_MemZero_Check(encKey, sizeof(encKey));
    wc_MemZero_Check(tagTmp, sizeof(tagTmp));
#endif

    return ret;
}

/*
 * Decrypt with AES-GCM-SIV. See RFC 8452 Section 4.
 *
 * in is inSz bytes of ciphertext, tag is the received 16-byte tag. On a
 * successful authentication out receives inSz bytes of plaintext; on failure
 * out is zeroed and AES_GCM_AUTH_E is returned.
 */
int wc_AesGcmSivDecrypt(const byte* key, word32 keySz, const byte* nonce,
    word32 nonceSz, const byte* aad, word32 aadSz, const byte* in,
    word32 inSz, byte* out, const byte* tag, word32 tagSz)
{
    WC_DECLARE_VAR(aes, Aes, 1, 0);
    byte authKey[WC_AES_BLOCK_SIZE];
    byte encKey[32];
    byte expTag[AES_GCM_SIV_TAG_SZ];
    int ret;

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* Derived per-message MAC key, encryption key, and recomputed tag.
     * Register from the top; every exit funnels to the shared ForceZero+Check
     * block below. */
    XMEMSET(authKey, 0, sizeof(authKey));
    XMEMSET(encKey, 0, sizeof(encKey));
    XMEMSET(expTag, 0, sizeof(expTag));
    wc_MemZero_Add("wc_AesGcmSivDecrypt authKey", authKey, sizeof(authKey));
    wc_MemZero_Add("wc_AesGcmSivDecrypt encKey", encKey, sizeof(encKey));
    wc_MemZero_Add("wc_AesGcmSivDecrypt expTag", expTag, sizeof(expTag));
#endif

    ret = AesGcmSivCheckArgs(key, keySz, nonce, nonceSz, aad, aadSz, in, inSz,
                             out, tag, tagSz);

    if (ret == 0) {
    #ifdef WOLFSSL_SMALL_STACK
        aes = wc_AesNew(NULL, INVALID_DEVID, &ret);
    #else
        ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    #endif
    }

    if (ret == 0) {
        ret = wc_AesSetKey(aes, key, keySz, NULL, AES_ENCRYPTION);
        if (ret == 0) {
            ret = AesGcmSivDeriveKeys(aes, nonce, keySz, authKey, encKey);
        }
        if (ret == 0) {
            ret = wc_AesSetKey(aes, encKey, keySz, NULL, AES_ENCRYPTION);
        }
        /* Recover the plaintext, then recompute and verify the tag over it. */
        if (ret == 0) {
            ret = AesGcmSivCtr(aes, tag, in, inSz, out);
        }
        if (ret == 0) {
            ret = AesGcmSivCalcTag(aes, authKey, nonce, aad, aadSz, out, inSz,
                                   expTag);
        }
        if (ret == 0) {
            if (ConstantCompare(expTag, tag, AES_GCM_SIV_TAG_SZ) != 0) {
                ret = AES_GCM_AUTH_E;
            }
        }
        if (ret != 0) {
            ForceZero(out, inSz);
        }

    #ifdef WOLFSSL_SMALL_STACK
        wc_AesDelete(aes, NULL);
    #else
        wc_AesFree(aes);
    #endif
    }

    ForceZero(authKey, sizeof(authKey));
    ForceZero(encKey, sizeof(encKey));
    ForceZero(expTag, sizeof(expTag));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(authKey, sizeof(authKey));
    wc_MemZero_Check(encKey, sizeof(encKey));
    wc_MemZero_Check(expTag, sizeof(expTag));
#endif

    return ret;
}

#endif /* WOLFSSL_AESGCM_SIV */

#if defined(WOLFSSL_AES_EAX)

/*
 * AES EAX one-shot API
 * Encrypts input data and computes an auth tag over the input
 * auth data and ciphertext
 *
 * Returns 0 on success
 * Returns error code on failure
 */
int  wc_AesEaxEncryptAuth(const byte* key, word32 keySz, byte* out,
                          const byte* in, word32 inSz,
                          const byte* nonce, word32 nonceSz,
                          /* output computed auth tag */
                          byte* authTag, word32 authTagSz,
                          /* input data to authenticate */
                          const byte* authIn, word32 authInSz)
{
#if defined(WOLFSSL_SMALL_STACK)
    AesEax *eax;
#else
    AesEax eax_mem;
    AesEax *eax = &eax_mem;
#endif
    int ret;
    int eaxInited = 0;

    if (key == NULL || nonce == NULL || authTag == NULL
            || (inSz > 0 && (out == NULL || in == NULL))
            || (authInSz > 0 && authIn == NULL)) {
        return BAD_FUNC_ARG;
    }

#if defined(WOLFSSL_SMALL_STACK)
    if ((eax = (AesEax *)XMALLOC(sizeof(AesEax),
                                 NULL,
                                 DYNAMIC_TYPE_AES_EAX)) == NULL) {
        return MEMORY_E;
    }
#endif

    if ((ret = wc_AesEaxInit(eax,
                             key, keySz,
                             nonce, nonceSz,
                             authIn, authInSz)) != 0) {
        goto cleanup;
    }
    eaxInited = 1;

    if ((ret = wc_AesEaxEncryptUpdate(eax, out, in, inSz, NULL, 0)) != 0) {
        goto cleanup;
    }

    if ((ret = wc_AesEaxEncryptFinal(eax, authTag, authTagSz)) != 0) {
        goto cleanup;
    }

cleanup:
    if (eaxInited)
        wc_AesEaxFree(eax);
#if defined(WOLFSSL_SMALL_STACK)
    XFREE(eax, NULL, DYNAMIC_TYPE_AES_EAX);
#endif
    return ret;
}


/*
 * AES EAX one-shot API
 * Decrypts and authenticates data against a supplied auth tag
 *
 * Returns 0 on success
 * Returns error code on failure
 */
int  wc_AesEaxDecryptAuth(const byte* key, word32 keySz, byte* out,
                          const byte* in, word32 inSz,
                          const byte* nonce, word32 nonceSz,
                          /* auth tag to verify against */
                          const byte* authTag, word32 authTagSz,
                          /* input data to authenticate */
                          const byte* authIn, word32 authInSz)
{
#if defined(WOLFSSL_SMALL_STACK)
    AesEax *eax;
#else
    AesEax eax_mem;
    AesEax *eax = &eax_mem;
#endif
    int ret;
    int eaxInited = 0;

    if (key == NULL || nonce == NULL || authTag == NULL
            || (inSz > 0 && (out == NULL || in == NULL))
            || (authInSz > 0 && authIn == NULL)) {
        return BAD_FUNC_ARG;
    }

    if (authTagSz < WOLFSSL_MIN_AUTH_TAG_SZ
            || authTagSz > WC_AES_BLOCK_SIZE) {
        return BAD_FUNC_ARG;
    }

#if defined(WOLFSSL_SMALL_STACK)
    if ((eax = (AesEax *)XMALLOC(sizeof(AesEax),
                                 NULL,
                                 DYNAMIC_TYPE_AES_EAX)) == NULL) {
        return MEMORY_E;
    }
#endif

    if ((ret = wc_AesEaxInit(eax,
                             key, keySz,
                             nonce, nonceSz,
                             authIn, authInSz)) != 0) {

        goto cleanup;
    }
    eaxInited = 1;

    if ((ret = wc_AesEaxDecryptUpdate(eax, out, in, inSz, NULL, 0)) != 0) {
        goto cleanup;
    }

    if ((ret = wc_AesEaxDecryptFinal(eax, authTag, authTagSz)) != 0) {
        goto cleanup;
    }

cleanup:
    if (eaxInited)
        wc_AesEaxFree(eax);
#if defined(WOLFSSL_SMALL_STACK)
    XFREE(eax, NULL, DYNAMIC_TYPE_AES_EAX);
#endif
    return ret;
}


/*
 * AES EAX Incremental API:
 * Initializes an AES EAX encryption or decryption operation. This must be
 * called before any other EAX APIs are used on the AesEax struct
 *
 * Returns 0 on success
 * Returns error code on failure
 */
int  wc_AesEaxInit(AesEax* eax,
                   const byte* key, word32 keySz,
                   const byte* nonce, word32 nonceSz,
                   const byte* authIn, word32 authInSz)
{
    int ret = 0;
    word32 cmacSize;
    int aesInited = 0;
    int nonceCmacInited = 0;
    int aadCmacInited = 0;

    if (eax == NULL || key == NULL ||  nonce == NULL) {
        return BAD_FUNC_ARG;
    }

    XMEMSET(eax->prefixBuf, 0, sizeof(eax->prefixBuf));

    if ((ret = wc_AesInit(&eax->aes, NULL, INVALID_DEVID)) != 0) {
        goto out;
    }
    aesInited = 1;

    if ((ret = wc_AesSetKey(&eax->aes,
                            key,
                            keySz,
                            NULL,
                            AES_ENCRYPTION)) != 0) {
        goto out;
    }

    /*
    * OMAC the nonce to use as the IV for CTR encryption and auth tag chunk
    *   N' = OMAC^0_K(N)
    */
    if ((ret = wc_InitCmac(&eax->nonceCmac,
                           key,
                           keySz,
                           WC_CMAC_AES,
                           NULL)) != 0) {
        return ret;
    }
    nonceCmacInited = 1;

    if ((ret = wc_CmacUpdate(&eax->nonceCmac,
                             eax->prefixBuf,
                             sizeof(eax->prefixBuf))) != 0) {
        goto out;
    }

    if ((ret = wc_CmacUpdate(&eax->nonceCmac, nonce, nonceSz)) != 0) {
        goto out;
    }

    cmacSize = WC_AES_BLOCK_SIZE;
    if ((ret = wc_CmacFinal(&eax->nonceCmac,
                            eax->nonceCmacFinal,
                            &cmacSize)) != 0) {
        goto out;
    }

    if ((ret = wc_AesSetIV(&eax->aes, eax->nonceCmacFinal)) != 0) {
        goto out;
    }

    /*
     * start the OMAC used to build the auth tag chunk for the AD .
     * This CMAC is continued in subsequent update calls when more auth data is
     * provided
     *   H' = OMAC^1_K(H)
     */
    eax->prefixBuf[WC_AES_BLOCK_SIZE-1] = 1;
    if ((ret = wc_InitCmac(&eax->aadCmac,
                           key,
                           keySz,
                           WC_CMAC_AES,
                           NULL)) != 0) {
        goto out;
    }
    aadCmacInited = 1;

    if ((ret = wc_CmacUpdate(&eax->aadCmac,
                             eax->prefixBuf,
                             sizeof(eax->prefixBuf))) != 0) {
        goto out;
    }

    if (authIn != NULL) {
        if ((ret = wc_CmacUpdate(&eax->aadCmac, authIn, authInSz)) != 0) {
            goto out;
        }
    }

    /*
     * start the OMAC to create auth tag chunk for ciphertext. This MAC will be
     * updated in subsequent calls to encrypt/decrypt
     *  C' = OMAC^2_K(C)
     */
    eax->prefixBuf[WC_AES_BLOCK_SIZE-1] = 2;
    if ((ret = wc_InitCmac(&eax->ciphertextCmac,
                           key,
                           keySz,
                           WC_CMAC_AES,
                           NULL)) != 0) {
        goto out;
    }

    if ((ret = wc_CmacUpdate(&eax->ciphertextCmac,
                             eax->prefixBuf,
                             sizeof(eax->prefixBuf))) != 0) {
        goto out;
    }

out:

    if (ret != 0) {
        if (aesInited)
            wc_AesFree(&eax->aes);
        if (nonceCmacInited)
            wc_CmacFree(&eax->nonceCmac);
        if (aadCmacInited)
            wc_CmacFree(&eax->aadCmac);
    }

    return ret;
}


/*
 * AES EAX Incremental API:
 * Encrypts input plaintext using AES EAX mode, adding optional auth data to
 * the authentication stream
 *
 * Returns 0 on success
 * Returns error code on failure
 */
int  wc_AesEaxEncryptUpdate(AesEax* eax, byte* out,
                            const byte* in, word32 inSz,
                            const byte* authIn, word32 authInSz)
{
    int ret;

    if (eax == NULL || (inSz > 0 && (out == NULL || in == NULL))
            || (authInSz > 0 && authIn == NULL)) {
        return BAD_FUNC_ARG;
    }

    if (inSz > 0) {
        /*
         * Encrypt the plaintext using AES CTR
         *  C = CTR(M)
         */
        if ((ret = wc_AesCtrEncrypt(&eax->aes, out, in, inSz)) != 0) {
            return ret;
        }

        /*
         * update OMAC with new ciphertext
         *  C' = OMAC^2_K(C)
         */
        if ((ret = wc_CmacUpdate(&eax->ciphertextCmac, out, inSz)) != 0) {
            return ret;
        }
    }

    /* If there exists new auth data, update the OMAC for that as well */
    if (authIn != NULL) {
        if ((ret = wc_CmacUpdate(&eax->aadCmac, authIn, authInSz)) != 0) {
            return ret;
        }
    }

    return 0;
}


/*
 * AES EAX Incremental API:
 * Decrypts input ciphertext using AES EAX mode, adding optional auth data to
 * the authentication stream
 *
 * Returns 0 on success
 * Returns error code on failure
 */
int  wc_AesEaxDecryptUpdate(AesEax* eax, byte* out,
                            const byte* in, word32 inSz,
                            const byte* authIn, word32 authInSz)
{
    int ret;

    if (eax == NULL || (inSz > 0 && (out == NULL || in == NULL))
            || (authInSz > 0 && authIn == NULL)) {
        return BAD_FUNC_ARG;
    }

    if (inSz > 0) {
        /*
         * Decrypt the plaintext using AES CTR
         *  C = CTR(M)
         */
        if ((ret = wc_AesCtrEncrypt(&eax->aes, out, in, inSz)) != 0) {
            return ret;
        }

        /*
         * update OMAC with new ciphertext
         *  C' = OMAC^2_K(C)
         */
        if ((ret = wc_CmacUpdate(&eax->ciphertextCmac, in, inSz)) != 0) {
            return ret;
        }
    }

    /* If there exists new auth data, update the OMAC for that as well */
    if (authIn != NULL) {
        if ((ret = wc_CmacUpdate(&eax->aadCmac, authIn, authInSz)) != 0) {
            return ret;
        }
    }

    return 0;
}


/*
 * AES EAX Incremental API:
 * Provides additional auth data information to the authentication
 * stream for an authenticated encryption or decryption operation
 *
 * Returns 0 on success
 * Returns error code on failure
 */
int  wc_AesEaxAuthDataUpdate(AesEax* eax, const byte* authIn, word32 authInSz)
{
    if (eax == NULL) {
        return BAD_FUNC_ARG;
    }
    return wc_CmacUpdate(&eax->aadCmac, authIn, authInSz);
}


/*
 * AES EAX Incremental API:
 * Finalizes the authenticated encryption operation, computing the auth tag
 * over previously supplied auth data and computed ciphertext
 *
 * Returns 0 on success
 * Returns error code on failure
 */
int wc_AesEaxEncryptFinal(AesEax* eax, byte* authTag, word32 authTagSz)
{
    word32 cmacSize;
    int ret;
    word32 i;

    if (eax == NULL || authTag == NULL || authTagSz == 0 ||
            authTagSz > WC_AES_BLOCK_SIZE || authTagSz < WOLFSSL_MIN_AUTH_TAG_SZ) {
        return BAD_FUNC_ARG;
    }

    /* Complete the OMAC for the ciphertext */
    cmacSize = WC_AES_BLOCK_SIZE;
    if ((ret = wc_CmacFinalNoFree(&eax->ciphertextCmac,
                                  eax->ciphertextCmacFinal,
                                  &cmacSize)) != 0) {
        return ret;
    }

    /* Complete the OMAC for auth data */
    cmacSize = WC_AES_BLOCK_SIZE;
    if ((ret = wc_CmacFinalNoFree(&eax->aadCmac,
                                  eax->aadCmacFinal,
                                  &cmacSize)) != 0) {
        return ret;
    }

    /*
     * Concatenate all three auth tag chunks into the final tag, truncating
     * at the specified tag length
     *   T = Tag [first authTagSz bytes]
     */
    for (i = 0; i < authTagSz; i++) {
        authTag[i] = eax->nonceCmacFinal[i]
                    ^ eax->aadCmacFinal[i]
                    ^ eax->ciphertextCmacFinal[i];
    }

    return 0;
}


/*
 * AES EAX Incremental API:
 * Finalizes the authenticated decryption operation, computing the auth tag
 * for the previously supplied auth data and cipher text and validating it
 * against a provided auth tag
 *
 * Returns 0 on success
 * Return error code for failure
 */
int wc_AesEaxDecryptFinal(AesEax* eax,
                          const byte* authIn, word32 authInSz)
{
    int ret;
    word32 i;
    word32 cmacSize;

#if defined(WOLFSSL_SMALL_STACK)
    byte *authTag;
#else
    byte authTag[WC_AES_BLOCK_SIZE];
#endif

    if (eax == NULL || authIn == NULL || authInSz > WC_AES_BLOCK_SIZE
            || authInSz < WOLFSSL_MIN_AUTH_TAG_SZ) {
        return BAD_FUNC_ARG;
    }

    /* Complete the OMAC for the ciphertext */
    cmacSize = WC_AES_BLOCK_SIZE;
    if ((ret = wc_CmacFinalNoFree(&eax->ciphertextCmac,
                                  eax->ciphertextCmacFinal,
                                  &cmacSize)) != 0) {
        return ret;
    }

    /* Complete the OMAC for auth data */
    cmacSize = WC_AES_BLOCK_SIZE;
    if ((ret = wc_CmacFinalNoFree(&eax->aadCmac,
                                  eax->aadCmacFinal,
                                  &cmacSize)) != 0) {
        return ret;
    }

#if defined(WOLFSSL_SMALL_STACK)
    authTag = (byte*)XMALLOC(WC_AES_BLOCK_SIZE, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (authTag == NULL) {
        return MEMORY_E;
    }
#endif

    /*
     * Concatenate all three auth tag chunks into the final tag, truncating
     * at the specified tag length
     *   T = Tag [first authInSz bytes]
     */
    for (i = 0; i < authInSz; i++) {
        authTag[i] = eax->nonceCmacFinal[i]
                    ^ eax->aadCmacFinal[i]
                    ^ eax->ciphertextCmacFinal[i];
    }

    if (ConstantCompare((const byte*)authTag, authIn, (int)authInSz) != 0) {
        ret = AES_EAX_AUTH_E;
    }
    else {
        ret = 0;
    }

#if defined(WOLFSSL_SMALL_STACK)
    XFREE(authTag, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    return ret;
}

/*
 * Frees the underlying CMAC and AES contexts. Must be called when done using
 * the AES EAX context structure.
 *
 * Returns 0 on success
 * Returns error code on failure
 */
int wc_AesEaxFree(AesEax* eax)
{
    int ret;
    int freeRet;

    if (eax == NULL) {
        return BAD_FUNC_ARG;
    }

    ret = wc_CmacFree(&eax->ciphertextCmac);
    freeRet = wc_CmacFree(&eax->aadCmac);
    if (ret == 0)
        ret = freeRet;
    wc_AesFree(&eax->aes);

    return ret;
}

#endif /* WOLFSSL_AES_EAX */

#ifdef WOLFSSL_AES_CTS


/* One-shot API */
int wc_AesCtsEncrypt(const byte* key, word32 keySz, byte* out,
                     const byte* in, word32 inSz,
                     const byte* iv)
{
    WC_DECLARE_VAR(aes, Aes, 1, 0);
    int ret = 0;
    word32 outSz = inSz;

    if (key == NULL || out == NULL || in == NULL || iv == NULL)
        return BAD_FUNC_ARG;

#ifdef WOLFSSL_SMALL_STACK
    aes = wc_AesNew(NULL, INVALID_DEVID, &ret);
#else
    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
#endif
    if (ret == 0)
        ret = wc_AesSetKey(aes, key, keySz, iv, AES_ENCRYPTION);
    if (ret == 0)
        ret = wc_AesCtsEncryptUpdate(aes, out, &outSz, in, inSz);
    if (ret == 0) {
        out += outSz;
        outSz = inSz - outSz;
        ret = wc_AesCtsEncryptFinal(aes, out, &outSz);
    }

#ifdef WOLFSSL_SMALL_STACK
    wc_AesDelete(aes, NULL);
#else
    wc_AesFree(aes);
#endif
    return ret;
}

int wc_AesCtsDecrypt(const byte* key, word32 keySz, byte* out,
                     const byte* in, word32 inSz,
                     const byte* iv)
{
    WC_DECLARE_VAR(aes, Aes, 1, 0);
    int ret = 0;
    word32 outSz = inSz;

    if (key == NULL || out == NULL || in == NULL || iv == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_SMALL_STACK
    aes = wc_AesNew(NULL, INVALID_DEVID, &ret);
#else
    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
#endif
    if (ret == 0)
        ret = wc_AesSetKey(aes, key, keySz, iv, AES_DECRYPTION);
    if (ret == 0)
        ret = wc_AesCtsDecryptUpdate(aes, out, &outSz, in, inSz);
    if (ret == 0) {
        out += outSz;
        outSz = inSz - outSz;
        ret = wc_AesCtsDecryptFinal(aes, out, &outSz);
    }

#ifdef WOLFSSL_SMALL_STACK
    wc_AesDelete(aes, NULL);
#else
    wc_AesFree(aes);
#endif
    return ret;
}

static int AesCtsUpdate(Aes* aes, byte* out, word32* outSz,
                        const byte* in, word32 inSz, int enc)
{
    word32 blocks = 0;
    int ret = 0;
    word32 writtenSz = 0;
    word32 tmpOutSz;

    if (aes == NULL || out == NULL || in == NULL || outSz == NULL)
        return BAD_FUNC_ARG;

    /* Error out early for easy sanity check */
    if (*outSz < inSz)
        return BUFFER_E;
    tmpOutSz = *outSz;

    /* We need to store last two blocks of plaintext */
    if (aes->left > 0) {
        word32 copySz = min(inSz, (WC_AES_BLOCK_SIZE * 2) - aes->left);
        XMEMCPY(aes->ctsBlock + aes->left, in, copySz);
        aes->left += copySz;
        in += copySz;
        inSz -= copySz;

        if (aes->left == WC_AES_BLOCK_SIZE * 2) {
            if (inSz > WC_AES_BLOCK_SIZE) {
                if (tmpOutSz < WC_AES_BLOCK_SIZE * 2)
                    return BUFFER_E;
                if (enc) {
                    ret = wc_AesCbcEncrypt(aes, out, aes->ctsBlock,
                                           WC_AES_BLOCK_SIZE * 2);
                }
                else {
                    ret = wc_AesCbcDecrypt(aes, out, aes->ctsBlock,
                                           WC_AES_BLOCK_SIZE * 2);
                }
                if (ret != 0)
                    return ret;
                out += WC_AES_BLOCK_SIZE * 2;
                writtenSz += WC_AES_BLOCK_SIZE * 2;
                tmpOutSz -= WC_AES_BLOCK_SIZE * 2;
                aes->left = 0;
            }
            else if (inSz > 0) {
                if (tmpOutSz < WC_AES_BLOCK_SIZE)
                    return BUFFER_E;
                if (enc) {
                    ret = wc_AesCbcEncrypt(aes, out, aes->ctsBlock,
                                           WC_AES_BLOCK_SIZE);
                }
                else {
                    ret = wc_AesCbcDecrypt(aes, out, aes->ctsBlock,
                                           WC_AES_BLOCK_SIZE);
                }
                if (ret != 0)
                    return ret;
                out += WC_AES_BLOCK_SIZE;
                writtenSz += WC_AES_BLOCK_SIZE;
                tmpOutSz -= WC_AES_BLOCK_SIZE;
                /* Move the last block in ctsBlock to the beginning for
                 * next operation */
                XMEMCPY(aes->ctsBlock, aes->ctsBlock + WC_AES_BLOCK_SIZE,
                        WC_AES_BLOCK_SIZE);
                XMEMCPY(aes->ctsBlock + WC_AES_BLOCK_SIZE, in, inSz);
                aes->left = WC_AES_BLOCK_SIZE + inSz;
                *outSz = writtenSz;
                return ret; /* Return the result of encryption */
            }
            else {
                /* Can't output data as we need > 1 block for Final call */
                *outSz = writtenSz;
                return 0;
            }
        }
        else {
            /* All input has been absorbed into aes->ctsBlock */
            *outSz = 0;
            return 0;
        }
    }
    if (inSz > WC_AES_BLOCK_SIZE) {
        /* We need to store the last two full or partial blocks */
        blocks = (inSz + (WC_AES_BLOCK_SIZE - 1)) / WC_AES_BLOCK_SIZE;
        blocks -= 2;
    }
    if (tmpOutSz < blocks * WC_AES_BLOCK_SIZE)
        return BUFFER_E;
    if (enc)
        ret = wc_AesCbcEncrypt(aes, out, in, blocks * WC_AES_BLOCK_SIZE);
    else
        ret = wc_AesCbcDecrypt(aes, out, in, blocks * WC_AES_BLOCK_SIZE);
    in += blocks * WC_AES_BLOCK_SIZE;
    inSz -= blocks * WC_AES_BLOCK_SIZE;
    XMEMCPY(aes->ctsBlock, in, inSz);
    aes->left = inSz;
    writtenSz += blocks * WC_AES_BLOCK_SIZE;
    *outSz = writtenSz;
    return ret;
}

/* Incremental API */
int wc_AesCtsEncryptUpdate(Aes* aes, byte* out, word32* outSz,
                           const byte* in, word32 inSz)
{
    return AesCtsUpdate(aes, out, outSz, in, inSz, 1);
}

int wc_AesCtsEncryptFinal(Aes* aes, byte* out, word32* outSz)
{
    int ret = 0;

    if (aes == NULL || out == NULL || outSz == NULL)
        return BAD_FUNC_ARG;
    if (*outSz < aes->left)
        return BUFFER_E;

    /* Input must be at least one complete block. */
    if (aes->left < WC_AES_BLOCK_SIZE)
        return BAD_FUNC_ARG;

    /* Exactly one block has nothing to steal, so it is plain CBC. */
    if (aes->left == WC_AES_BLOCK_SIZE) {
        ret = wc_AesCbcEncrypt(aes, out, aes->ctsBlock, WC_AES_BLOCK_SIZE);
        if (ret == 0)
            *outSz = WC_AES_BLOCK_SIZE;
        return ret;
    }

    /* Zero padding */
    XMEMSET(aes->ctsBlock + aes->left, 0, (WC_AES_BLOCK_SIZE * 2) - aes->left);

    ret = wc_AesCbcEncrypt(aes, aes->ctsBlock, aes->ctsBlock,
                           WC_AES_BLOCK_SIZE * 2);
    if (ret != 0)
        return ret;

    XMEMCPY(out, aes->ctsBlock + WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);
    XMEMCPY(out + WC_AES_BLOCK_SIZE, aes->ctsBlock,
            aes->left - WC_AES_BLOCK_SIZE);
    *outSz = aes->left;
    return ret;
}

int wc_AesCtsDecryptUpdate(Aes* aes, byte* out, word32* outSz,
                           const byte* in, word32 inSz)
{
    return AesCtsUpdate(aes, out, outSz, in, inSz, 0);
}

int wc_AesCtsDecryptFinal(Aes* aes, byte* out, word32* outSz)
{
    int ret = 0;
    byte iv[WC_AES_BLOCK_SIZE];
    byte tmp[WC_AES_BLOCK_SIZE];
    word32 partialSz;
    word32 padSz;

    if (aes == NULL || out == NULL || outSz == NULL)
        return BAD_FUNC_ARG;
    if (*outSz < aes->left)
        return BUFFER_E;

    /* Input must be at least one complete block. */
    if (aes->left < WC_AES_BLOCK_SIZE)
        return BAD_FUNC_ARG;

    /* Exactly one block was never stolen from, so it is plain CBC. */
    if (aes->left == WC_AES_BLOCK_SIZE) {
        ret = wc_AesCbcDecrypt(aes, out, aes->ctsBlock, WC_AES_BLOCK_SIZE);
        if (ret == 0)
            *outSz = WC_AES_BLOCK_SIZE;
        return ret;
    }

    partialSz = aes->left - WC_AES_BLOCK_SIZE;
    padSz = 2 * WC_AES_BLOCK_SIZE - aes->left;
    /* Zero pad */
    XMEMSET(aes->ctsBlock + aes->left, 0, padSz);

    /* Store IV */
    XMEMCPY(iv, aes->reg, WC_AES_BLOCK_SIZE);
    /* Load IV */
    XMEMCPY(aes->reg, aes->ctsBlock + WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE);

    ret = wc_AesCbcDecrypt(aes, tmp, aes->ctsBlock, WC_AES_BLOCK_SIZE);
    if (ret != 0)
        return ret;

    /* Write out partial block */
    XMEMCPY(out + WC_AES_BLOCK_SIZE, tmp, partialSz);
    /* Retrieve the padding */
    XMEMCPY(aes->ctsBlock + aes->left, tmp + partialSz, padSz);
    /* Restore IV */
    XMEMCPY(aes->reg, iv, WC_AES_BLOCK_SIZE);

    ret = wc_AesCbcDecrypt(aes, out, aes->ctsBlock + WC_AES_BLOCK_SIZE,
                           WC_AES_BLOCK_SIZE);
    if (ret != 0)
        return ret;

    *outSz = aes->left;
    return ret;
}

#endif /* WOLFSSL_AES_CTS */

#endif /* !NO_AES */
