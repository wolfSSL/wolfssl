/* lkcapi_aes_glue.c -- glue logic for AES modes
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

/* included by linuxkm/lkcapi_glue.c */
#ifndef WC_SKIP_INCLUDED_C_FILES

#ifndef LINUXKM_LKCAPI_REGISTER
    #error lkcapi_aes_glue.c included in non-LINUXKM_LKCAPI_REGISTER project.
#endif

#if (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
     defined(LINUXKM_LKCAPI_REGISTER_AES_ALL) || \
     (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_AES))) && \
    !defined(LINUXKM_LKCAPI_DONT_REGISTER_AES_ALL) && \
    !defined(LINUXKM_LKCAPI_REGISTER_AES)
    #define LINUXKM_LKCAPI_REGISTER_AES
#endif

#if defined(LINUXKM_LKCAPI_REGISTER_AESCBC) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESCFB) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESGCM) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESCCM) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESXTS) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESCTR) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESOFB) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESECB) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESCMAC) || \
    defined(LINUXKM_LKCAPI_REGISTER_AES_ALL)

    #ifdef NO_AES
        #error LINUXKM_LKCAPI_REGISTER_AES* requires !defined(NO_AES)
    #endif

    #ifndef LINUXKM_LKCAPI_REGISTER_AES
        #define LINUXKM_LKCAPI_REGISTER_AES
    #endif
#endif

#ifdef NO_AES
    #undef LINUXKM_LKCAPI_REGISTER_AES
#endif

#if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && !defined(CONFIG_CRYPTO_AES)
    #undef LINUXKM_LKCAPI_REGISTER_AES
#endif

#if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_AES) && \
    !defined(LINUXKM_LKCAPI_REGISTER_AES)
    #error Config conflict: CONFIG_CRYPTO_AES is defined, but LINUXKM_LKCAPI_REGISTER_AES is not.
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_AES

#include <wolfssl/wolfcrypt/aes.h>

#if defined(WC_FLAG_DONT_USE_AESNI) && !defined(WC_FLAG_DONT_USE_VECTOR_OPS)
    /* backward compat */
    #define WC_FLAG_DONT_USE_VECTOR_OPS WC_FLAG_DONT_USE_AESNI
#endif

#if defined(WC_LINUXKM_C_FALLBACK_IN_SHIMS) && !defined(WC_FLAG_DONT_USE_VECTOR_OPS)
    #error WC_LINUXKM_C_FALLBACK_IN_SHIMS is defined but WC_FLAG_DONT_USE_VECTOR_OPS is missing.
#endif

#if IS_ENABLED(CONFIG_PREEMPT_RT) && !defined(WC_LINUXKM_SVR_NO_BATCHING)
    /* SVR batching holds the FPU section across scatterwalk advancement, which
     * PREEMPT_RT forbids: walk/map paths must run preemptible (see
     * Documentation/core-api/real-time/architecture-porting.rst).  Per-op SVRs
     * remain RT-legal.
     */
    #define WC_LINUXKM_SVR_NO_BATCHING
#endif

/* note the FIPS code will be returned on failure even in non-FIPS builds. */
#define LINUXKM_LKCAPI_AES_KAT_MISMATCH_E AES_KAT_FIPS_E
#define LINUXKM_LKCAPI_AESGCM_KAT_MISMATCH_E AESGCM_KAT_FIPS_E

#define WOLFKM_AESCBC_NAME   "cbc(aes)"
#define WOLFKM_AESCFB_NAME   "cfb(aes)"
#define WOLFKM_AESGCM_NAME   "gcm(aes)"
#define WOLFKM_AESGCM_RFC4106_NAME   "rfc4106(gcm(aes))"
#define WOLFKM_AESCCM_NAME   "ccm(aes)"
#define WOLFKM_AESCCM_RFC4309_NAME   "rfc4309(ccm(aes))"
#define WOLFKM_AESXTS_NAME   "xts(aes)"
#define WOLFKM_AESCTR_NAME   "ctr(aes)"
#define WOLFKM_AESOFB_NAME   "ofb(aes)"
#define WOLFKM_AESECB_NAME   "ecb(aes)"
#define WOLFKM_AESCMAC_NAME  "cmac(aes)"

#if defined(WOLFSSL_X86_64_BUILD) && (defined(USE_INTEL_SPEEDUP) || defined(USE_INTEL_SPEEDUP_FOR_AES))
    #if !defined(NO_AVX512_SUPPORT) && !defined(NO_VAES_SUPPORT)
        #define WOLFKM_AES_DRIVER_ISA_EXT "-vaes-avx512"
    #elif !defined(NO_VAES_SUPPORT)
        #define WOLFKM_AES_DRIVER_ISA_EXT "-vaes-avx2"
    #elif !defined(NO_AVX2_SUPPORT)
        #define WOLFKM_AES_DRIVER_ISA_EXT "-aesni-avx2"
    #else
        #define WOLFKM_AES_DRIVER_ISA_EXT "-aesni-avx"
    #endif
#elif defined(WOLFSSL_AESNI)
    #define WOLFKM_AES_DRIVER_ISA_EXT "-aesni"
#else
    #define WOLFKM_AES_DRIVER_ISA_EXT ""
#endif

#define WOLFKM_AES_DRIVER_SUFFIX \
    WOLFKM_AES_DRIVER_ISA_EXT WOLFKM_DRIVER_SUFFIX_BASE

#define WOLFKM_AESCBC_DRIVER ("cbc-aes" WOLFKM_AES_DRIVER_SUFFIX)
#define WOLFKM_AESCFB_DRIVER ("cfb-aes" WOLFKM_AES_DRIVER_SUFFIX)
#define WOLFKM_AESGCM_DRIVER ("gcm-aes" WOLFKM_AES_DRIVER_SUFFIX)
#define WOLFKM_AESGCM_RFC4106_DRIVER ("rfc4106-gcm-aes" WOLFKM_AES_DRIVER_SUFFIX)
#define WOLFKM_AESCCM_DRIVER ("ccm-aes" WOLFKM_AES_DRIVER_SUFFIX)
#define WOLFKM_AESCCM_RFC4309_DRIVER ("rfc4309-ccm-aes" WOLFKM_AES_DRIVER_SUFFIX)
#define WOLFKM_AESXTS_DRIVER ("xts-aes" WOLFKM_AES_DRIVER_SUFFIX)
#define WOLFKM_AESCTR_DRIVER ("ctr-aes" WOLFKM_AES_DRIVER_SUFFIX)
#define WOLFKM_AESOFB_DRIVER ("ofb-aes" WOLFKM_AES_DRIVER_SUFFIX)
#define WOLFKM_AESECB_DRIVER ("ecb-aes" WOLFKM_AES_DRIVER_SUFFIX)
#define WOLFKM_AESCMAC_DRIVER ("cmac-aes" WOLFKM_AES_DRIVER_SUFFIX)

#ifdef HAVE_AES_CBC
    #if (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
         defined(LINUXKM_LKCAPI_REGISTER_AES_ALL) || \
        (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_CBC))) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESCBC) &&               \
        !defined(LINUXKM_LKCAPI_REGISTER_AESCBC)
        #define LINUXKM_LKCAPI_REGISTER_AESCBC
    #endif
#else
    #if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_CBC) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESCBC)
        #error Config conflict: target kernel has CONFIG_CRYPTO_CBC, but module is missing HAVE_AES_CBC.
    #endif
    #undef LINUXKM_LKCAPI_REGISTER_AESCBC
#endif
#ifdef WOLFSSL_AES_CFB
    #if (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
         defined(LINUXKM_LKCAPI_REGISTER_AES_ALL)) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESCFB) &&      \
        !defined(LINUXKM_LKCAPI_REGISTER_AESCFB)
        #define LINUXKM_LKCAPI_REGISTER_AESCFB
    #endif
#else
    #undef LINUXKM_LKCAPI_REGISTER_AESCFB
#endif
#ifdef HAVE_AESGCM
    #if (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
         defined(LINUXKM_LKCAPI_REGISTER_AES_ALL) || \
         (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_GCM))) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESGCM) &&               \
        !defined(LINUXKM_LKCAPI_REGISTER_AESGCM)
        #define LINUXKM_LKCAPI_REGISTER_AESGCM
    #endif
    #if ((defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
          defined(LINUXKM_LKCAPI_REGISTER_AES_ALL) ||                   \
         (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_GCM))) && \
         !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESGCM_RFC4106)) &&      \
        !defined(LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106)
        #define LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106
    #endif
#else
    #if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_GCM) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESGCM)
        #error Config conflict: target kernel has CONFIG_CRYPTO_GCM, but module is missing HAVE_AESGCM.
    #endif
    #undef LINUXKM_LKCAPI_REGISTER_AESGCM
    #undef LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106
#endif
#ifdef HAVE_AESCCM
    #if (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
         defined(LINUXKM_LKCAPI_REGISTER_AES_ALL) || \
         (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_CCM))) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESCCM) &&               \
        !defined(LINUXKM_LKCAPI_REGISTER_AESCCM)
        #define LINUXKM_LKCAPI_REGISTER_AESCCM
    #endif
    #if ((defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
          defined(LINUXKM_LKCAPI_REGISTER_AES_ALL) ||                  \
         (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_CCM))) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESCCM_RFC4309)) &&      \
        !defined(LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309)
        #define LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309
    #endif
#else
    #if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_CCM) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESCCM)
        #error Config conflict: target kernel has CONFIG_CRYPTO_CCM, but module is missing HAVE_AESCCM.
    #endif
    #undef LINUXKM_LKCAPI_REGISTER_AESCCM
    #undef LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309
#endif
#ifdef WOLFSSL_AES_XTS
    #if (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
         defined(LINUXKM_LKCAPI_REGISTER_AES_ALL) || \
         (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_XTS))) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESXTS) &&               \
        !defined(LINUXKM_LKCAPI_REGISTER_AESXTS)
        #define LINUXKM_LKCAPI_REGISTER_AESXTS
    #endif
#else
    #if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_XTS) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESXTS)
        #error Config conflict: target kernel has CONFIG_CRYPTO_XTS, but module is missing WOLFSSL_AES_XTS.
    #endif
    #undef LINUXKM_LKCAPI_REGISTER_AESXTS
#endif
#ifdef WOLFSSL_AES_COUNTER
    #if (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
         defined(LINUXKM_LKCAPI_REGISTER_AES_ALL) || \
         (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_CTR))) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESCTR) &&               \
        !defined(LINUXKM_LKCAPI_REGISTER_AESCTR)
        #define LINUXKM_LKCAPI_REGISTER_AESCTR
    #endif
#else
    #if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_CTR) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESCTR)
        #error Config conflict: target kernel has CONFIG_CRYPTO_CTR, but module is missing WOLFSSL_AES_COUNTER.
    #endif
    #undef LINUXKM_LKCAPI_REGISTER_AESCTR
#endif
#ifdef WOLFSSL_AES_OFB
    #if (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
         defined(LINUXKM_LKCAPI_REGISTER_AES_ALL)) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESOFB) &&      \
        !defined(LINUXKM_LKCAPI_REGISTER_AESOFB)
        #define LINUXKM_LKCAPI_REGISTER_AESOFB
    #endif
#else
    #undef LINUXKM_LKCAPI_REGISTER_AESOFB
#endif
#ifdef HAVE_AES_ECB
    #if (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
         defined(LINUXKM_LKCAPI_REGISTER_AES_ALL) || \
         (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_ECB))) && \
         !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESECB) &&   \
        !defined(LINUXKM_LKCAPI_REGISTER_AESECB)
        #define LINUXKM_LKCAPI_REGISTER_AESECB
    #endif
#else
    #if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_ECB) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESECB)
        #error Config conflict: target kernel has CONFIG_CRYPTO_ECB, but module is missing HAVE_AES_ECB.
    #endif
    #undef LINUXKM_LKCAPI_REGISTER_AESECB
#endif
#if defined(WOLFSSL_CMAC) && defined(WOLFSSL_AES_DIRECT)
    #if (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
         defined(LINUXKM_LKCAPI_REGISTER_AES_ALL) || \
         (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_CMAC))) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESCMAC) &&              \
        !defined(LINUXKM_LKCAPI_REGISTER_AESCMAC)
        #define LINUXKM_LKCAPI_REGISTER_AESCMAC
    #endif
#else
    #if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_CMAC) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_AESCMAC)
        #error Config conflict: target kernel has CONFIG_CRYPTO_CMAC, but module is missing WOLFSSL_CMAC and/or WOLFSSL_AES_DIRECT.
    #endif
    #undef LINUXKM_LKCAPI_REGISTER_AESCMAC
#endif

#if (LINUX_VERSION_CODE < KERNEL_VERSION(5, 6, 0)) && defined(LINUXKM_LKCAPI_REGISTER_AESCMAC)
    #error LINUXKM_LKCAPI_REGISTER for AES-CMAC is supported only on Linux kernel versions >= 5.6.0.
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 10, 0)
    /* the skcipher_walk interface (commit b286d8b1a690) debuted in 4.10. */
    #define WC_LINUXKM_HAVE_SKCIPHER_WALK
#endif

#ifndef WC_LINUXKM_HAVE_SKCIPHER_WALK
    /* Pre-4.10 kernels lack the skcipher_walk interface, and pre-4.8 kernels
     * additionally lack struct skcipher_alg and crypto_register_skcipher()
     * (commit 4e6c3df4d729).  On these kernels, AES-CBC and AES-XTS are
     * registered via the legacy synchronous blkcipher interface (itself
     * removed in 5.5), to which the kernel's crypto_skcipher consumer API
     * (4.3+) binds transparently.  CBC traverses with blkcipher_walk; XTS
     * (see WC_LINUXKM_AESXTS_BLKCIPHER_SHIM below, which also covers 4.10)
     * and AES-GCM use one-shot paths, which need no walk.  Other AES modes
     * are not currently implemented for these kernels.
     */
    #ifdef LINUXKM_LKCAPI_REGISTER_AESCBC
        /* struct skcipher_alg and crypto_register_skcipher() exist on 4.8 and
         * 4.9, but skcipher_walk still doesn't, so CBC stays on the blkcipher
         * interface.  The shim's registration functions carry a wc_blkcipher
         * class token precisely so they can't collide with the native 4.8+
         * skcipher symbols.
         */
        #define WC_LINUXKM_AESCBC_BLKCIPHER_SHIM
    #endif
    #if defined(LINUXKM_LKCAPI_REGISTER_AESCFB) || \
        defined(LINUXKM_LKCAPI_REGISTER_AESCTR) || \
        defined(LINUXKM_LKCAPI_REGISTER_AESOFB) || \
        defined(LINUXKM_LKCAPI_REGISTER_AESECB) || \
        defined(LINUXKM_LKCAPI_REGISTER_AESCCM) || \
        defined(LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309)
        #error LINUXKM_LKCAPI_REGISTER on pre-4.10 kernels supports only AES-CBC, AES-GCM[-RFC4106], and AES-XTS.
    #endif
#endif /* !WC_LINUXKM_HAVE_SKCIPHER_WALK */

#if (LINUX_VERSION_CODE < KERNEL_VERSION(4, 11, 0)) && \
    defined(LINUXKM_LKCAPI_REGISTER_AESXTS)
    /* Same blkcipher strategy as CBC, but the pivot is 4.11, not 4.10: the
     * modern XTS glue sets skcipher_alg.walksize, which debuted in 4.11, so
     * 4.10 rides the shim too.  Data traversal is a one-shot bounce buffer
     * (see km_AesXtsCrypt_blk()) -- one request is one tweak unit, so no
     * walk or stream state is needed.
     */
    #define WC_LINUXKM_AESXTS_BLKCIPHER_SHIM
#endif

#if defined(WC_LINUXKM_AESCBC_BLKCIPHER_SHIM) || \
    defined(WC_LINUXKM_AESXTS_BLKCIPHER_SHIM)
    #include <crypto/algapi.h>
    #include <crypto/scatterwalk.h>

    /* lkcapi_glue.c's REGISTER_ALG()/UNREGISTER_ALG() access (alg).base.cra_*
     * and call (crypto_register_ ## alg_class)(&(alg)) -- note the
     * parenthesized callee inhibits function-like macro expansion, so these
     * shims must be real functions, and the alg object needs a .base member.
     * The CBC and XTS call sites in lkcapi_glue.c pass alg_class =
     * wc_blkcipher when the corresponding shim is in effect.
     */
    struct wc_linuxkm_blkcipher_alg {
        struct crypto_alg base;
    };
    static inline int crypto_register_wc_blkcipher(
        struct wc_linuxkm_blkcipher_alg *alg)
    {
        return crypto_register_alg(&alg->base);
    }
    static inline void crypto_unregister_wc_blkcipher(
        struct wc_linuxkm_blkcipher_alg *alg)
    {
        crypto_unregister_alg(&alg->base);
    }
#endif /* WC_LINUXKM_AESCBC_BLKCIPHER_SHIM || WC_LINUXKM_AESXTS_BLKCIPHER_SHIM */

#ifdef LINUXKM_LKCAPI_REGISTER_AESCMAC
    #include <wolfssl/wolfcrypt/cmac.h>
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_AESCBC
    static int  linuxkm_test_aescbc(void);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESCFB
    static int  linuxkm_test_aescfb(void);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM
    static int  linuxkm_test_aesgcm(void);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106
    static int  linuxkm_test_aesgcm_rfc4106(void);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESCCM
    static int  linuxkm_test_aesccm(void);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309
    static int  linuxkm_test_aesccm_rfc4309(void);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESXTS
    static int  linuxkm_test_aesxts(void);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESCTR
    static int  linuxkm_test_aesctr(void);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESOFB
    static int  linuxkm_test_aesofb(void);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESECB
    static int  linuxkm_test_aesecb(void);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESCMAC
    static int  linuxkm_test_aescmac(void);
#endif

#if defined(LINUXKM_LKCAPI_REGISTER_AESCBC) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESCFB) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESCTR) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESOFB) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESECB) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESGCM) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESCCM) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESXTS)
    #define LINUXKM_LKCAPI_NEED_AES_COMMON_FUNCS
#endif

#if defined(LINUXKM_LKCAPI_REGISTER_AESCBC) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESCFB) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESCTR) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESOFB) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESECB)
    #define LINUXKM_LKCAPI_NEED_AES_SKCIPHER_COMMON_FUNCS
#endif

#if defined(LINUXKM_LKCAPI_REGISTER_AESGCM) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESCCM) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309)
    #define LINUXKM_LKCAPI_REGISTER_AEADS
#endif

/* km_AesX(): wrappers to wolfcrypt wc_AesX functions and
 * structures.  */

struct km_AesCtx {
    Aes          *aes_encrypt; /* allocated in km_AesInitCommon() to assure
                                * alignment, needed for AESNI.
                                */
    Aes          *aes_decrypt; /* same. */
#ifdef WC_LINUXKM_C_FALLBACK_IN_SHIMS
    Aes          *aes_encrypt_C; /* fallback if vector registers aren't available. */
    Aes          *aes_decrypt_C;
#endif
#if defined(LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309)
    union {
        byte rfc4106_nonce[4];
        byte rfc4309_nonce[3];
    };
#endif
};

#ifdef LINUXKM_LKCAPI_NEED_AES_COMMON_FUNCS

static void km_AesExitCommon(struct km_AesCtx * ctx);

static WC_MAYBE_UNUSED int km_AesInitCommon(
    struct km_AesCtx * ctx,
    const char * name,
    int need_decryption)
{
    int err;

    ctx->aes_encrypt = (Aes *)malloc(sizeof(*ctx->aes_encrypt));

    if (! ctx->aes_encrypt) {
        pr_err("%s: allocation of %zu bytes for encryption key failed.\n",
               name, sizeof(*ctx->aes_encrypt));
        err = -ENOMEM;
        goto out;
    }

    err = wc_AesInit(ctx->aes_encrypt, NULL, INVALID_DEVID);

    if (unlikely(err)) {
        pr_err("%s: wc_AesInit failed: %d\n", name, err);
        free(ctx->aes_encrypt);
        ctx->aes_encrypt = NULL;
        err = lkcapi_wc_errno_ex(err, -EBUSY, -EINVAL);
        goto out;
    }

    if (! need_decryption) {
        ctx->aes_decrypt = NULL;
    }
    else {
        ctx->aes_decrypt = (Aes *)malloc(sizeof(*ctx->aes_decrypt));

        if (! ctx->aes_decrypt) {
            pr_err("%s: allocation of %zu bytes for decryption key failed.\n",
                   name, sizeof(*ctx->aes_decrypt));
            err = -ENOMEM;
            goto out;
        }

        err = wc_AesInit(ctx->aes_decrypt, NULL, INVALID_DEVID);

        if (unlikely(err)) {
            pr_err("%s: wc_AesInit failed: %d\n", name, err);
            free(ctx->aes_decrypt);
            ctx->aes_decrypt = NULL;
            err = lkcapi_wc_errno_ex(err, -EBUSY, -EINVAL);
            goto out;
        }
    }

#ifdef WC_LINUXKM_C_FALLBACK_IN_SHIMS

    ctx->aes_encrypt_C = (Aes *)malloc(sizeof(*ctx->aes_encrypt_C));

    if (! ctx->aes_encrypt_C) {
        pr_err("%s: allocation of %zu bytes for encryption key failed.\n",
               name, sizeof(*ctx->aes_encrypt_C));
        err = -ENOMEM;
        goto out;
    }

    err = wc_AesInit(ctx->aes_encrypt_C, NULL, INVALID_DEVID);

    if (unlikely(err)) {
        pr_err("%s: wc_AesInit failed: %d\n", name, err);
        free(ctx->aes_encrypt_C);
        ctx->aes_encrypt_C = NULL;
        err = lkcapi_wc_errno_ex(err, -EBUSY, -EINVAL);
        goto out;
    }

    if (! need_decryption) {
        ctx->aes_decrypt_C = NULL;
    }
    else {
        ctx->aes_decrypt_C = (Aes *)malloc(sizeof(*ctx->aes_decrypt_C));

        if (! ctx->aes_decrypt_C) {
            pr_err("%s: allocation of %zu bytes for decryption key failed.\n",
                   name, sizeof(*ctx->aes_decrypt_C));
            err = -ENOMEM;
            goto out;
        }

        err = wc_AesInit(ctx->aes_decrypt_C, NULL, INVALID_DEVID);

        if (unlikely(err)) {
            pr_err("%s: wc_AesInit failed: %d\n", name, err);
            free(ctx->aes_decrypt_C);
            ctx->aes_decrypt_C = NULL;
            err = lkcapi_wc_errno_ex(err, -EBUSY, -EINVAL);
            goto out;
        }
    }

#endif /* WC_LINUXKM_C_FALLBACK_IN_SHIMS */

out:

    if (err != 0)
        km_AesExitCommon(ctx);

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesInitCommon: %s: %d\n", name, err);
    #endif /* WOLFKM_DEBUG_AES */

    return err;
}

/* Allocation honoring the crypto request's sleep permission: GFP_ATOMIC when
 * the caller didn't set CRYPTO_TFM_REQ_MAY_SLEEP, else GFP_NOIO, not
 * GFP_KERNEL -- under kcryptd these paths are the encrypted device's own I/O
 * path, where GFP_KERNEL reclaim can recurse into writeback to that same
 * device.  kmalloc, not kvmalloc: the result must stay freeable by free() in
 * every build shape (kfree, kvfree, and wc_linuxkm_free all accept kmalloc'd
 * pointers; kfree doesn't accept kvmalloc'd ones).
 */
static inline void *wc_linuxkm_alloc_for_req(size_t size, u32 req_flags)
{
    return kmalloc(WC_LINUXKM_ROUND_UP_P_OF_2(size),
                   ((req_flags & CRYPTO_TFM_REQ_MAY_SLEEP) && wc_linuxkm_can_block()) ?
                   GFP_NOIO : GFP_ATOMIC);
}

/* A single scatterlist entry is one physically contiguous segment, but
 * scatterwalk_map() maps only the page under the entry's offset.  The
 * mapping covers a span when the span fits in that page's remainder, or when
 * the pages under the span are lowmem (the mapped address is then in the
 * linear map, contiguous across the segment) and single-page mappings aren't
 * being forced.  The segment is physically contiguous, so lowmem first and
 * last pages imply lowmem throughout.
 */
#ifndef nth_page
    /* nth_page() was removed in kernel 6.18 (David Hildenbrand's
     * remove-nth_page() series), which guarantees the memmap is contiguous
     * within a physically contiguous range, making plain pointer arithmetic
     * correct -- exactly the fallback.  It has always been a macro, so test
     * its presence directly.
     */
    #define nth_page(page, n) ((page) + (n))
#endif

static inline int wc_linuxkm_sg_span_is_mappable(struct scatterlist *sg,
                                                 unsigned int span)
{
    if (span == 0)
        return 1;
    if (offset_in_page(sg->offset) + span <= PAGE_SIZE)
        return 1;
    if ((! IS_ENABLED(CONFIG_DEBUG_KMAP_LOCAL_FORCE_MAP)) &&
        (! PageHighMem(nth_page(sg_page(sg), sg->offset >> PAGE_SHIFT))) &&
        (! PageHighMem(nth_page(sg_page(sg),
                                (sg->offset + span - 1) >> PAGE_SHIFT))))
    {
        return 1;
    }
    return 0;
}

/* ECB keeps no chaining state in the Aes object, so per-request state
 * isolation is unneeded, except that when WC_C_DYNAMIC_FALLBACK is defined,
 * VECTOR_REGISTERS_PUSH and VECTOR_REGISTERS_POP in wolfcrypt/src/aes.c
 * read-modify-write Aes.use_aesni, racing concurrent requests on a shared
 * context.  Duplicate the context in the ECB handlers only in that
 * configuration.
 */
#ifdef WC_C_DYNAMIC_FALLBACK
    #define WC_LINUXKM_ECB_COPY_P 1
#else
    #define WC_LINUXKM_ECB_COPY_P 0
#endif

/* Note, when copy_p, km_AesGet() allocates, so callers must call it before
 * starting a walk -- on kernels that map eagerly at walk init, the walk
 * returns holding an atomic kmap, and an allocation that blocks while the
 * mapping is held is unsound.  See the analogous ordering constraint in
 * km_AesCbcCrypt_blk().
 */
static WC_MAYBE_UNUSED int km_AesGet(struct km_AesCtx *ctx, int decrypt_p, int copy_p,
                     u32 req_flags, Aes **aes) {
    Aes *ret;

#ifdef WC_LINUXKM_C_FALLBACK_IN_SHIMS
    /* First, check if AESNI was disabled in the main SetKey for the requested
     * direction.  If so, use it (the fallback schedule won't even be inited).
     */
    if (((! decrypt_p) || (! ctx->aes_decrypt)) && (! ctx->aes_encrypt->use_aesni))
        ret = ctx->aes_encrypt;
    else if (decrypt_p && ctx->aes_decrypt && (! ctx->aes_decrypt->use_aesni))
        ret = ctx->aes_decrypt;
    else if (
#ifdef TEST_WC_LINUXKM_C_FALLBACK_IN_SHIMS
             1
#else
             ! CAN_SAVE_VECTOR_REGISTERS()
#endif
        )
    {
        if (decrypt_p && ctx->aes_decrypt_C)
            ret = ctx->aes_decrypt_C;
        else
            ret = ctx->aes_encrypt_C;
        if (ret->use_aesni)
            return -EINVAL;
    }
    else
#endif /* WC_LINUXKM_C_FALLBACK_IN_SHIMS */
    {
        if (decrypt_p && ctx->aes_decrypt)
            ret = ctx->aes_decrypt;
        else
            ret = ctx->aes_encrypt;
    }

    if (copy_p) {
        /* Copy the cipher state to mitigate races on Aes.reg, Aes.tmp, and dynamic Aes.use_aesni. */
        Aes *aes_copy = (struct Aes *)wc_linuxkm_alloc_for_req(sizeof(Aes),
                                                               req_flags);
        if (aes_copy == NULL)
            return -ENOMEM;
        XMEMCPY(aes_copy, ret, sizeof(Aes));
#if defined(WOLFSSL_AESGCM_STREAM) && defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_AESNI)
        aes_copy->streamData = NULL;
#endif
#ifdef WC_DEBUG_CIPHER_LIFECYCLE
        {
            int ret2 = wc_debug_CipherLifecycleInit(&aes_copy->CipherLifecycleTag, NULL);
            if (ret2 != 0) {
                ForceZero(aes_copy, sizeof *aes_copy);
                free(aes_copy);
                return -ENOMEM;
            }
        }
#endif
        *aes = aes_copy;
    }
    else {
        *aes = ret;
    }

    return 0;
}

static void km_AesFree(Aes **aes) {
    if ((! aes) || (! *aes))
        return;
    wc_AesFree(*aes);
#if defined(HAVE_FIPS) && FIPS_VERSION3_LT(6,0,0)
    ForceZero(*aes, sizeof **aes);
#endif
    free(*aes);
    *aes = NULL;
}

static WC_MAYBE_UNUSED void km_AesExitCommon(struct km_AesCtx * ctx)
{
    if (ctx->aes_encrypt) {
        km_AesFree(&ctx->aes_encrypt);
    }
    if (ctx->aes_decrypt) {
        km_AesFree(&ctx->aes_decrypt);
    }

#ifdef WC_LINUXKM_C_FALLBACK_IN_SHIMS
    if (ctx->aes_encrypt_C) {
        km_AesFree(&ctx->aes_encrypt_C);
    }
    if (ctx->aes_decrypt_C) {
        km_AesFree(&ctx->aes_decrypt_C);
    }
#endif

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesExitCommon\n");
    #endif /* WOLFKM_DEBUG_AES */
}

#ifdef LINUXKM_LKCAPI_NEED_AES_SKCIPHER_COMMON_FUNCS

static int km_AesSetKeyCommon(struct km_AesCtx * ctx, const u8 *in_key,
                              unsigned int key_len, const char * name)
{
    int err;

    err = wc_AesSetKey(ctx->aes_encrypt, in_key, key_len, NULL, AES_ENCRYPTION);

    if (unlikely(err)) {
        if ((! disable_setkey_warnings) && ((key_len == 16) || (key_len == 24) || (key_len == 32)))
            pr_err("%s: wc_AesSetKey for encryption key (len %u) failed: %d\n", name, key_len, err);
        return lkcapi_wc_errno(err, -EINVAL);
    }

    if (ctx->aes_decrypt) {
        err = wc_AesSetKey(ctx->aes_decrypt, in_key, key_len, NULL,
                           AES_DECRYPTION);

        if (unlikely(err)) {
            if ((! disable_setkey_warnings) && ((key_len == 16) || (key_len == 24) || (key_len == 32)))
                pr_err("%s: wc_AesSetKey for decryption key (len %u) failed: %d\n",
                       name, key_len, err);
            return lkcapi_wc_errno(err, -EINVAL);
        }
    }

#ifdef WC_LINUXKM_C_FALLBACK_IN_SHIMS

    if (ctx->aes_encrypt->use_aesni) {
        ctx->aes_encrypt_C->use_aesni = WC_FLAG_DONT_USE_VECTOR_OPS;

        err = wc_AesSetKey(ctx->aes_encrypt_C, in_key, key_len, NULL, AES_ENCRYPTION);

        if (unlikely(err)) {
            if ((! disable_setkey_warnings) && ((key_len == 16) || (key_len == 24) || (key_len == 32)))
                pr_err("%s: wc_AesSetKey for encryption key failed: %d\n", name, err);
            return lkcapi_wc_errno(err, -EINVAL);
        }

        if (ctx->aes_encrypt_C->use_aesni)
            pr_err("%s: after wc_AesSetKey, ctx->aes_encrypt_C has AES-NI asserted.\n", name);

    }

    if (ctx->aes_decrypt_C && ctx->aes_decrypt->use_aesni) {
        ctx->aes_decrypt_C->use_aesni = WC_FLAG_DONT_USE_VECTOR_OPS;

        err = wc_AesSetKey(ctx->aes_decrypt_C, in_key, key_len, NULL,
                           AES_DECRYPTION);

        if (unlikely(err)) {
            if ((! disable_setkey_warnings) && ((key_len == 16) || (key_len == 24) || (key_len == 32)))
                pr_err("%s: wc_AesSetKey for decryption key failed: %d\n",
                       name, err);
            return lkcapi_wc_errno(err, -EINVAL);
        }

        if (ctx->aes_decrypt_C->use_aesni)
            pr_err("%s: after wc_AesSetKey, ctx->aes_decrypt_C has AES-NI asserted.\n", name);
    }

#endif /* WC_LINUXKM_C_FALLBACK_IN_SHIMS */

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesSetKeyCommon: %s: %d\n", name, key_len);
    #endif /* WOLFKM_DEBUG_AES */
    return 0;
}

#ifdef WC_LINUXKM_AESCBC_BLKCIPHER_SHIM
static void km_AesExit_blk(struct crypto_tfm *tfm)
{
    struct km_AesCtx * ctx = crypto_tfm_ctx(tfm);
    km_AesExitCommon(ctx);
}
#else
static void km_AesExit(struct crypto_skcipher *tfm)
{
    struct km_AesCtx * ctx = crypto_skcipher_ctx(tfm);
    km_AesExitCommon(ctx);
}
#endif

#endif /* LINUXKM_LKCAPI_NEED_AES_SKCIPHER_COMMON_FUNCS */

#endif /* LINUXKM_LKCAPI_NEED_AES_COMMON_FUNCS */

#ifdef LINUXKM_LKCAPI_REGISTER_AESCBC

#ifdef WC_LINUXKM_AESCBC_BLKCIPHER_SHIM

/* Legacy synchronous blkcipher implementation of cbc(aes), for pre-4.10
 * kernels.  The kernel's crypto_skcipher consumer interface binds to
 * blkcipher algs transparently (crypto_init_skcipher_ops_blkcipher()), so
 * linuxkm_test_aescbc() and other skcipher-API consumers work unchanged.
 */

static int km_AesCbcInit_blk(struct crypto_tfm *tfm)
{
    struct km_AesCtx * ctx = crypto_tfm_ctx(tfm);
    return km_AesInitCommon(ctx, WOLFKM_AESCBC_DRIVER, 1);
}

static int km_AesCbcSetKey_blk(struct crypto_tfm *tfm, const u8 *in_key,
                               unsigned int key_len)
{
    struct km_AesCtx * ctx = crypto_tfm_ctx(tfm);
    return km_AesSetKeyCommon(ctx, in_key, key_len, WOLFKM_AESCBC_DRIVER);
}

static int km_AesCbcCrypt_blk(struct blkcipher_desc *desc,
                              struct scatterlist *dst,
                              struct scatterlist *src,
                              unsigned int nbytes,
                              int decrypt_p)
{
    struct km_AesCtx *    ctx = crypto_blkcipher_ctx(desc->tfm);
    struct blkcipher_walk walk;
    unsigned int          cur_nbytes;
    int                   err;
    int                   crypt_err;
    Aes                   *aes_copy = NULL;

    /* The allocation must precede blkcipher_walk_virt(): the walk returns
     * with its first segment mapped via scatterwalk_map(), an unconditional
     * kmap_atomic() on era kernels, so from that point until the final
     * blkcipher_walk_done() we are atomic and must neither allocate nor
     * abandon the walk.
     */
    err = km_AesGet(ctx, decrypt_p, 1 /* copy_p */, desc->flags, &aes_copy);
    if (unlikely(err))
        return err;

    /* cra_alignmask is 0, so the walk never bounces the IV: walk.iv is
     * desc->info itself.  Set the IV before starting the walk so that no
     * failure path has to abandon a mapped segment.
     */
    crypt_err = wc_AesSetIV(aes_copy, desc->info);
    if (unlikely(crypt_err))
        pr_err("%s: wc_AesSetIV failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_blkcipher_tfm(desc->tfm)),
               crypt_err);

    blkcipher_walk_init(&walk, dst, src, nbytes);
    err = blkcipher_walk_virt(desc, &walk);
    if (unlikely(err))
        goto out;

    /* On wolfCrypt failure, latch the error and keep draining: passing a
     * negative err to blkcipher_walk_done() skips blkcipher_done_fast(),
     * stranding the current segment's atomic mapping, and on
     * pre-0868def3e410 kernels additionally sends scatterwalk_done()
     * through a bogus-page flush_dcache_page() on flush-dcache
     * architectures.  Draining with err >= 0 is the only clean unwind.
     */
    while ((cur_nbytes = walk.nbytes) != 0) {
        if (likely(! crypt_err)) {
            if (decrypt_p)
                crypt_err = wc_AesCbcDecrypt(
                    aes_copy, walk.dst.virt.addr, walk.src.virt.addr,
                    cur_nbytes & (~(WC_AES_BLOCK_SIZE - 1)));
            else
                crypt_err = wc_AesCbcEncrypt(
                    aes_copy, walk.dst.virt.addr, walk.src.virt.addr,
                    cur_nbytes & (~(WC_AES_BLOCK_SIZE - 1)));

            if (unlikely(crypt_err))
                pr_err("%s: wc_AesCbc%scrypt failed for %u bytes: %d\n",
                       crypto_tfm_alg_driver_name(
                           crypto_blkcipher_tfm(desc->tfm)),
                       decrypt_p ? "De" : "En", cur_nbytes, crypt_err);
        }

        if (unlikely(crypt_err)) {
            /* Zero the destination segment -- in the walk's slow arm,
             * blkcipher_walk_done() copies this (otherwise uninitialized)
             * bounce segment out to the caller's buffer.
             */
            XMEMSET(walk.dst.virt.addr, 0,
                   cur_nbytes & (~(WC_AES_BLOCK_SIZE - 1)));
        }

        err = blkcipher_walk_done(desc, &walk,
                                  cur_nbytes & (WC_AES_BLOCK_SIZE - 1));
        if (unlikely(err < 0))
            break;
    }

    if (unlikely(crypt_err))
        err = -EINVAL;
    else if (likely(! err)) {
        /* Copy the chained IV from wolfCrypt back to the caller.  This must
         * target desc->info, not walk.iv -- the final blkcipher_walk_done()
         * has already performed its own walk.iv -> desc->info copyback and
         * freed any walk-owned IV bounce buffer.
         */
        XMEMCPY(desc->info, aes_copy->reg, WC_AES_BLOCK_SIZE);
    }

out:

    km_AesFree(&aes_copy);

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesCbcCrypt_blk: err %d, nbytes %u\n", err,
            nbytes);
    #endif /* WOLFKM_DEBUG_AES */

    return err;
}

static int km_AesCbcEncrypt_blk(struct blkcipher_desc *desc,
                                struct scatterlist *dst,
                                struct scatterlist *src,
                                unsigned int nbytes)
{
    return km_AesCbcCrypt_blk(desc, dst, src, nbytes, 0 /* decrypt_p */);
}

static int km_AesCbcDecrypt_blk(struct blkcipher_desc *desc,
                                struct scatterlist *dst,
                                struct scatterlist *src,
                                unsigned int nbytes)
{
    return km_AesCbcCrypt_blk(desc, dst, src, nbytes, 1 /* decrypt_p */);
}

static struct wc_linuxkm_blkcipher_alg cbcAesAlg = {
    .base = {
        .cra_name        = WOLFKM_AESCBC_NAME,
        .cra_driver_name = WOLFKM_AESCBC_DRIVER,
        .cra_priority    = WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
        .cra_flags       = CRYPTO_ALG_TYPE_BLKCIPHER,
        .cra_blocksize   = WC_AES_BLOCK_SIZE,
        .cra_ctxsize     = sizeof(struct km_AesCtx),
        .cra_type        = &crypto_blkcipher_type,
        .cra_module      = THIS_MODULE,
        .cra_init        = km_AesCbcInit_blk,
        .cra_exit        = km_AesExit_blk,
        .cra_u.blkcipher = {
            .min_keysize = AES_128_KEY_SIZE,
            .max_keysize = AES_256_KEY_SIZE,
            .ivsize      = WC_AES_BLOCK_SIZE,
            .setkey      = km_AesCbcSetKey_blk,
            .encrypt     = km_AesCbcEncrypt_blk,
            .decrypt     = km_AesCbcDecrypt_blk
        }
    }
};

#else /* !WC_LINUXKM_AESCBC_BLKCIPHER_SHIM */

static int km_AesCbcInit(struct crypto_skcipher *tfm)
{
    struct km_AesCtx * ctx = crypto_skcipher_ctx(tfm);
    return km_AesInitCommon(ctx, WOLFKM_AESCBC_DRIVER, 1);
}

static int km_AesCbcSetKey(struct crypto_skcipher *tfm, const u8 *in_key,
                          unsigned int key_len)
{
    struct km_AesCtx * ctx = crypto_skcipher_ctx(tfm);
    return km_AesSetKeyCommon(ctx, in_key, key_len, WOLFKM_AESCBC_DRIVER);
}

static int km_AesCbcEncrypt(struct skcipher_request *req)
{
    struct crypto_skcipher * tfm = NULL;
    struct km_AesCtx *       ctx = NULL;
    struct skcipher_walk     walk;
    unsigned int             nbytes = 0;
    int                      err;
    Aes                      *aes_copy = NULL;

    tfm = crypto_skcipher_reqtfm(req);
    ctx = crypto_skcipher_ctx(tfm);

    err = km_AesGet(ctx, 0 /* decrypt_p */, 1 /* copy_p */, req->base.flags, &aes_copy);
    if (unlikely(err)) {
        return err;
    }

    err = skcipher_walk_virt(&walk, req, false);
    if (unlikely(err)) {
        goto out_nowalk;
    }

    err = wc_AesSetIV(aes_copy, walk.iv);

    if (unlikely(err)) {
        pr_err("%s: wc_AesSetIV failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        err = lkcapi_wc_errno(err, -EINVAL);
        goto out;
    }

    while ((nbytes = walk.nbytes) != 0) {
        err = wc_AesCbcEncrypt(aes_copy, walk.dst.virt.addr,
                               walk.src.virt.addr, nbytes & (~(WC_AES_BLOCK_SIZE - 1)));

        if (unlikely(err)) {
            pr_err("%s: wc_AesCbcEncrypt failed for %u bytes: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), nbytes, err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }

        nbytes &= WC_AES_BLOCK_SIZE - 1;
        err = skcipher_walk_done(&walk, nbytes);
    }

    /* copy iv from wolfCrypt back to walk.iv */
    XMEMCPY(walk.iv, aes_copy->reg, WC_AES_BLOCK_SIZE);

out:

    if (err && walk.nbytes)
        (void)skcipher_walk_done(&walk, err);

out_nowalk:

    km_AesFree(&aes_copy);

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesCbcEncrypt: err %d, cryptlen %d\n", err,
            req->cryptlen);
    #endif /* WOLFKM_DEBUG_AES */

    return err;
}

static int km_AesCbcDecrypt(struct skcipher_request *req)
{
    struct crypto_skcipher * tfm = NULL;
    struct km_AesCtx *       ctx = NULL;
    struct skcipher_walk     walk;
    unsigned int             nbytes = 0;
    int                      err;
    Aes                      *aes_copy = NULL;

    tfm = crypto_skcipher_reqtfm(req);
    ctx = crypto_skcipher_ctx(tfm);

    err = km_AesGet(ctx, 1 /* decrypt_p */, 1 /* copy_p */, req->base.flags, &aes_copy);
    if (unlikely(err)) {
        return err;
    }

    err = skcipher_walk_virt(&walk, req, false);

    if (unlikely(err)) {
        goto out_nowalk;
    }

    err = wc_AesSetIV(aes_copy, walk.iv);

    if (unlikely(err)) {
        if (! disable_setkey_warnings)
            pr_err("%s: wc_AesSetIV failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        err = lkcapi_wc_errno(err, -EINVAL);
        goto out;
    }

    while ((nbytes = walk.nbytes) != 0) {
        err = wc_AesCbcDecrypt(aes_copy, walk.dst.virt.addr,
                               walk.src.virt.addr, nbytes & (~(WC_AES_BLOCK_SIZE - 1)));

        if (unlikely(err)) {
            pr_err("%s: wc_AesCbcDecrypt failed for %u bytes: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), nbytes, err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }

        nbytes &= WC_AES_BLOCK_SIZE - 1;
        err = skcipher_walk_done(&walk, nbytes);
    }

    /* copy iv from wolfCrypt back to walk.iv */
    XMEMCPY(walk.iv, aes_copy->reg, WC_AES_BLOCK_SIZE);

out:

    if (err && walk.nbytes)
        (void)skcipher_walk_done(&walk, err);

out_nowalk:

    km_AesFree(&aes_copy);

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesCbcDecrypt: err %d, cryptlen %d\n", err,
            req->cryptlen);
    #endif /* WOLFKM_DEBUG_AES */

    return err;
}

static struct skcipher_alg cbcAesAlg = {
    .base.cra_name        = WOLFKM_AESCBC_NAME,
    .base.cra_driver_name = WOLFKM_AESCBC_DRIVER,
    .base.cra_priority    = WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
    .base.cra_blocksize   = WC_AES_BLOCK_SIZE,
    .base.cra_ctxsize     = sizeof(struct km_AesCtx),
    .base.cra_module      = THIS_MODULE,
    .init                 = km_AesCbcInit,
    .exit                 = km_AesExit,
    .min_keysize          = AES_128_KEY_SIZE,
    .max_keysize          = AES_256_KEY_SIZE,
    .ivsize               = WC_AES_BLOCK_SIZE,
    .setkey               = km_AesCbcSetKey,
    .encrypt              = km_AesCbcEncrypt,
    .decrypt              = km_AesCbcDecrypt,
};

#endif /* !WC_LINUXKM_AESCBC_BLKCIPHER_SHIM */

static int cbcAesAlg_loaded = 0;

#endif /* LINUXKM_LKCAPI_REGISTER_AESCBC */

#ifdef LINUXKM_LKCAPI_REGISTER_AESCFB

static int km_AesCfbInit(struct crypto_skcipher *tfm)
{
    struct km_AesCtx * ctx = crypto_skcipher_ctx(tfm);
    return km_AesInitCommon(ctx, WOLFKM_AESCFB_DRIVER, 0);
}

static int km_AesCfbSetKey(struct crypto_skcipher *tfm, const u8 *in_key,
                          unsigned int key_len)
{
    struct km_AesCtx * ctx = crypto_skcipher_ctx(tfm);
    return km_AesSetKeyCommon(ctx, in_key, key_len, WOLFKM_AESCFB_DRIVER);
}

static int km_AesCfbEncrypt(struct skcipher_request *req)
{
    struct crypto_skcipher * tfm = NULL;
    struct km_AesCtx *       ctx = NULL;
    struct skcipher_walk     walk;
    int                      err;
    Aes                      *aes_copy = NULL;

    tfm = crypto_skcipher_reqtfm(req);
    ctx = crypto_skcipher_ctx(tfm);

    err = km_AesGet(ctx, 0 /* decrypt_p */, 1 /* copy_p */, req->base.flags, &aes_copy);
    if (unlikely(err)) {
        return err;
    }

    err = skcipher_walk_virt(&walk, req, false);

    if (unlikely(err)) {
        pr_err("%s: skcipher_walk_virt failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        goto out_nowalk;
    }

    err = wc_AesSetIV(aes_copy, walk.iv);

    if (unlikely(err)) {
        pr_err("%s: wc_AesSetIV failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        err = lkcapi_wc_errno(err, -EINVAL);
        goto out;
    }

    while (walk.nbytes != 0) {
        err = wc_AesCfbEncrypt(aes_copy, walk.dst.virt.addr,
                               walk.src.virt.addr, walk.nbytes);

        if (unlikely(err)) {
            pr_err("%s: wc_AesCfbEncrypt failed %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }

        err = skcipher_walk_done(&walk, 0);

        if (unlikely(err)) {
            pr_err("%s: skcipher_walk_done failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
            goto out;
        }
    }

    /* copy iv from wolfCrypt back to walk.iv */
    XMEMCPY(walk.iv, aes_copy->reg, WC_AES_BLOCK_SIZE);

out:

    if (err && walk.nbytes)
        (void)skcipher_walk_done(&walk, err);

out_nowalk:

    km_AesFree(&aes_copy);

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesCfbEncrypt: err %d, cryptlen %d\n", err,
            req->cryptlen);
    #endif /* WOLFKM_DEBUG_AES */

    return err;
}

static int km_AesCfbDecrypt(struct skcipher_request *req)
{
    struct crypto_skcipher * tfm = NULL;
    struct km_AesCtx *       ctx = NULL;
    struct skcipher_walk     walk;
    int                      err;
    Aes                      *aes_copy = NULL;

    tfm = crypto_skcipher_reqtfm(req);
    ctx = crypto_skcipher_ctx(tfm);

    err = km_AesGet(ctx, 1 /* decrypt_p */, 1 /* copy_p */, req->base.flags, &aes_copy);
    if (unlikely(err)) {
        return err;
    }

    err = skcipher_walk_virt(&walk, req, false);

    if (unlikely(err)) {
        pr_err("%s: skcipher_walk_virt failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        goto out_nowalk;
    }

    err = wc_AesSetIV(aes_copy, walk.iv);

    if (unlikely(err)) {
        if (! disable_setkey_warnings)
            pr_err("%s: wc_AesSetIV failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        err = lkcapi_wc_errno(err, -EINVAL);
        goto out;
    }

    while (walk.nbytes != 0) {
        err = wc_AesCfbDecrypt(aes_copy, walk.dst.virt.addr,
                               walk.src.virt.addr, walk.nbytes);

        if (unlikely(err)) {
            pr_err("%s: wc_AesCfbDecrypt failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }

        err = skcipher_walk_done(&walk, 0);

        if (unlikely(err)) {
            pr_err("%s: skcipher_walk_done failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
            goto out;
        }
    }

    /* copy iv from wolfCrypt back to walk.iv */
    XMEMCPY(walk.iv, aes_copy->reg, WC_AES_BLOCK_SIZE);

out:

    if (err && walk.nbytes)
        (void)skcipher_walk_done(&walk, err);

out_nowalk:

    km_AesFree(&aes_copy);

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesCfbDecrypt: err %d, cryptlen %d\n", err,
            req->cryptlen);
    #endif /* WOLFKM_DEBUG_AES */

    return err;
}

static struct skcipher_alg cfbAesAlg = {
    .base.cra_name        = WOLFKM_AESCFB_NAME,
    .base.cra_driver_name = WOLFKM_AESCFB_DRIVER,
    .base.cra_priority    = WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
    .base.cra_blocksize   = 1,
    .base.cra_ctxsize     = sizeof(struct km_AesCtx),
    .base.cra_module      = THIS_MODULE,
    .init                 = km_AesCfbInit,
    .exit                 = km_AesExit,
    .min_keysize          = AES_128_KEY_SIZE,
    .max_keysize          = AES_256_KEY_SIZE,
    .ivsize               = WC_AES_BLOCK_SIZE,
    .setkey               = km_AesCfbSetKey,
    .encrypt              = km_AesCfbEncrypt,
    .decrypt              = km_AesCfbDecrypt,
};
static int cfbAesAlg_loaded = 0;

#endif /* LINUXKM_LKCAPI_REGISTER_AESCFB */

#if defined(LINUXKM_LKCAPI_REGISTER_AESGCM) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106)

static int km_AesGcmInit(struct crypto_aead * tfm)
{
    struct km_AesCtx * ctx = crypto_aead_ctx(tfm);
    return km_AesInitCommon(ctx, WOLFKM_AESGCM_DRIVER, 0);
}

static void km_AesGcmExit(struct crypto_aead * tfm)
{
    struct km_AesCtx * ctx = crypto_aead_ctx(tfm);
    km_AesExitCommon(ctx);
}

#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM

static int km_AesGcmSetKey(struct crypto_aead *tfm, const u8 *in_key,
                           unsigned int key_len)
{
    int err;
    struct km_AesCtx * ctx = crypto_aead_ctx(tfm);

    err = wc_AesGcmSetKey(ctx->aes_encrypt, in_key, key_len);

    if (unlikely(err)) {
        if ((! disable_setkey_warnings) && ((key_len == 16) || (key_len == 24) || (key_len == 32)))
            pr_err("%s: wc_AesGcmSetKey failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
        return lkcapi_wc_errno(err, -EINVAL);
    }

#ifdef WC_LINUXKM_C_FALLBACK_IN_SHIMS
    if (ctx->aes_encrypt->use_aesni) {
        ctx->aes_encrypt_C->use_aesni = WC_FLAG_DONT_USE_VECTOR_OPS;

        err = wc_AesGcmSetKey(ctx->aes_encrypt_C, in_key, key_len);

        if (unlikely(err)) {
            if ((! disable_setkey_warnings) && ((key_len == 16) || (key_len == 24) || (key_len == 32)))
                pr_err("%s: wc_AesGcmSetKey failed: %d\n",
                       crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
            return lkcapi_wc_errno(err, -EINVAL);
        }

        if (ctx->aes_encrypt_C->use_aesni)
            pr_err("%s: after wc_AesGcmSetKey, ctx->aes_encrypt_C has AES-NI asserted.\n", WOLFKM_AESGCM_DRIVER);
    }
#endif

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesGcmSetKey: %d\n", key_len);
    #endif /* WOLFKM_DEBUG_AES */
    return 0;
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESGCM */

#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106

static int km_AesGcmSetKey_Rfc4106(struct crypto_aead *tfm, const u8 *in_key,
                           unsigned int key_len)
{
    int err;
    struct km_AesCtx * ctx = crypto_aead_ctx(tfm);

    if (key_len < 4)
        return -EINVAL;
    key_len -= 4;
    XMEMCPY(ctx->rfc4106_nonce, in_key + key_len, 4);

    err = wc_AesGcmSetKey(ctx->aes_encrypt, in_key, key_len);

    if (unlikely(err)) {
        if ((! disable_setkey_warnings) && ((key_len == 16) || (key_len == 24) || (key_len == 32)))
            pr_err("%s: wc_AesGcmSetKey failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
        return lkcapi_wc_errno(err, -EINVAL);
    }

#ifdef WC_LINUXKM_C_FALLBACK_IN_SHIMS
    if (ctx->aes_encrypt->use_aesni) {
        ctx->aes_encrypt_C->use_aesni = WC_FLAG_DONT_USE_VECTOR_OPS;

        err = wc_AesGcmSetKey(ctx->aes_encrypt_C, in_key, key_len);

        if (unlikely(err)) {
            if ((! disable_setkey_warnings) && ((key_len == 16) || (key_len == 24) || (key_len == 32)))
                pr_err("%s: wc_AesGcmSetKey failed: %d\n",
                       crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
            return lkcapi_wc_errno(err, -EINVAL);
        }

        if (ctx->aes_encrypt_C->use_aesni)
            pr_err("%s: after wc_AesGcmSetKey, ctx->aes_encrypt_C has AES-NI asserted.\n", WOLFKM_AESGCM_DRIVER);
    }
#endif

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesGcmSetKey_Rfc4106: %d\n", key_len);
    #endif /* WOLFKM_DEBUG_AES */
    return 0;
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106 */

#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM

static int km_AesGcmSetAuthsize(struct crypto_aead *tfm, unsigned int authsize)
{
    (void)tfm;

    switch (authsize) {
    case 4:
    case 8:
    case 12:
    case 13:
    case 14:
    case 15:
    case 16:
        return 0;
    }

#ifdef WOLFSSL_LINUXKM_VERBOSE_LKCAPI_DEBUG
    pr_err("%s: invalid authsize: %d\n",
           crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), authsize);
#endif
    return -EINVAL;
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESGCM */

#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106

static int km_AesGcmSetAuthsize_Rfc4106(struct crypto_aead *tfm, unsigned int authsize)
{
    (void)tfm;

    switch (authsize) {
    case 8:
    case 12:
    case 16:
        return 0;
    }

#ifdef WOLFSSL_LINUXKM_VERBOSE_LKCAPI_DEBUG
    pr_err("%s: invalid authsize: %d\n",
           crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), authsize);
#endif
    return -EINVAL;
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106 */

/*
 * aead ciphers receive data in scatterlists in following order:
 *   encrypt
 *     req->src: aad||plaintext
 *     req->dst: aad||ciphertext||tag
 *   decrypt
 *     req->src: aad||ciphertext||tag
 *     req->dst: aad||plaintext, return 0 or -EBADMSG
 */

#if defined(WOLFSSL_AESGCM_STREAM) && defined(WC_LINUXKM_HAVE_SKCIPHER_WALK)

/* Don't incur the FIPS check overhead inside the loop (intermediate
 * computation) on old FIPS -- the Final() call captures and propagates the
 * error if the module entered degraded state during the loop.  (On FIPS >=v7,
 * inlining and tail calls eliminate wrapper cost.)
 */
#if defined(HAVE_FIPS) && !defined(FIPS_NO_WRAPPERS) && \
    FIPS_VERSION3_LT(7,1,0) && !defined(LINUXKM_LKCAPI_KEEP_FIPS_WRAPPERS)
    #undef wc_AesGcmDecryptUpdate
    #undef wc_AesGcmEncryptUpdate
    typeof(wc_AesGcmDecryptUpdate_fips) wc_AesGcmDecryptUpdate;
    typeof(wc_AesGcmEncryptUpdate_fips) wc_AesGcmEncryptUpdate;
    #define WC_LKCAPI_FIPS_AES_GCM_UPDATE_UNWRAPPED
#endif

#if defined(WOLFSSL_USE_SAVE_VECTOR_REGISTERS) && !defined(WC_LINUXKM_SVR_NO_BATCHING)
    #ifndef WC_LINUXKM_GCM_SVR_BATCH
        #define WC_LINUXKM_GCM_SVR_BATCH (16 * 4096)
    #endif
    #if WC_LINUXKM_GCM_SVR_BATCH > 0
        /* If we're batching multiple chunks in a sequence wrapped in an outer
         * SAVE_VECTOR_REGISTERS2(), we need to make sure the sk walk machinery
         * doesn't try to yield. */
        #define WC_LINUXKM_GCM_WALK_ATOMIC true
    #else
        #define WC_LINUXKM_GCM_WALK_ATOMIC false
    #endif
#else
    #undef WC_LINUXKM_GCM_SVR_BATCH
    #define WC_LINUXKM_GCM_SVR_BATCH 0
    #define WC_LINUXKM_GCM_WALK_ATOMIC false
#endif

static int AesGcmCrypt_1(struct aead_request *req, int decrypt_p, int rfc4106_p)
{
    struct crypto_aead * tfm = NULL;
    struct km_AesCtx *   ctx = NULL;
    struct skcipher_walk walk;
    struct scatter_walk  assocSgWalk;
    u8                   authTag[WC_AES_BLOCK_SIZE];
    int                  err;
    unsigned int         assoclen = req->assoclen;
    u8 *                 assoc = NULL;
    u8 *                 assocmem = NULL;
    Aes                  *aes_copy = NULL;
    unsigned int         noio_flags;
#if WC_LINUXKM_GCM_SVR_BATCH > 0
    unsigned int svr_batch_left = 0;
#endif

    tfm = crypto_aead_reqtfm(req);
    ctx = crypto_aead_ctx(tfm);

    if (((word32)req->assoclen + (word32)req->cryptlen) !=
        ((word64)req->assoclen + (word64)req->cryptlen))
    {
        return -EOVERFLOW;
    }

    if (decrypt_p) {
        /* Copy out original auth tag from req->src. */
        if (req->cryptlen < tfm->authsize)
            return -EINVAL;
        scatterwalk_map_and_copy(authTag, req->src,
                                 req->assoclen + req->cryptlen - tfm->authsize,
                                 tfm->authsize, 0);
    }

    /* Allocate the context copy, and let wc_AesGcmInit() allocate its stream
     * state, before starting the walk -- on kernels that map eagerly at walk
     * init, the walk returns holding an atomic kmap, and an allocation that
     * blocks while the mapping is held is unsound.  The aead alignmask is 0,
     * so the walk would hand back walk.iv == req->iv anyway -- use the
     * request IV directly.
     */
    /* Allocations by the wolfCrypt calls below -- the context copy here, the
     * stream state in wc_AesGcmInit(), and any future additions -- go through
     * the generic heap hook, which selects GFP_KERNEL in any blockable
     * context, without regard to the request flags.  Reclaim entered from
     * this handler must not issue I/O: for a caller in an encrypted device's
     * own I/O path, such as dm-crypt's kcryptd, that I/O can recurse into the
     * device being encrypted.  Scope PF_MEMALLOC_NOIO over the handler so
     * that the page allocator strips __GFP_IO from every allocation herein,
     * matching the GFP_NOIO policy of wc_linuxkm_alloc_for_req().
     */
    noio_flags = memalloc_noio_save();

    err = km_AesGet(ctx, decrypt_p, 1 /* copy_p */, req->base.flags, &aes_copy);
    if (unlikely(err)) {
        goto out_nowalk;
    }

#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106
    if (rfc4106_p) {
        byte rfc4106_iv[12];

        if (unlikely(assoclen != 16 && assoclen != 20)) {
            err = -EINVAL;
            goto out_nowalk;
        }
        assoclen -= 8;

        XMEMCPY(rfc4106_iv, ctx->rfc4106_nonce, 4);
        XMEMCPY(rfc4106_iv + 4, req->iv, 8);
        err = wc_AesGcmInit(aes_copy, NULL /*key*/, 0 /*keylen*/, rfc4106_iv,
                            GCM_NONCE_MID_SZ);
    }
    else
#else
    (void)rfc4106_p;
#endif /* LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106 */
    {
        err = wc_AesGcmInit(aes_copy, NULL /*key*/, 0 /*keylen*/, req->iv,
                            GCM_NONCE_MID_SZ);
    }
    if (unlikely(err)) {
        pr_err("%s: wc_AesGcmInit failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
        err = lkcapi_wc_errno(err, -EINVAL);
        goto out_nowalk;
    }

    if (decrypt_p) {
        err = skcipher_walk_aead_decrypt(&walk, req, WC_LINUXKM_GCM_WALK_ATOMIC);
    }
    else {
        err = skcipher_walk_aead_encrypt(&walk, req, WC_LINUXKM_GCM_WALK_ATOMIC);
    }

    if (unlikely(err)) {
        pr_err("%s: %s failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)),
               decrypt_p ? "skcipher_walk_aead_decrypt" : "skcipher_walk_aead_encrypt",
               err);
        goto out_nowalk;
    }

    if (req->src->length >= assoclen && req->src->length) {
        scatterwalk_start(&assocSgWalk, req->src);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
        scatterwalk_map(&assocSgWalk);
        assoc = assocSgWalk.addr;
#else
        assoc = scatterwalk_map(&assocSgWalk);
#endif
        if (unlikely(IS_ERR(assoc))) {
            err = (int)PTR_ERR(assoc);
            pr_err("%s: scatterwalk_map failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)),
                   (int)PTR_ERR(assoc));
            assoc = NULL;
            goto out;
        }
    }
    else {
        /* assoc can be any length, so if it's noncontiguous, we have to copy it
         * to a contiguous heap allocation.
         */
        assocmem = malloc(assoclen);
        if (unlikely(assocmem == NULL)) {
            err = -ENOMEM;
            goto out;
        }
        assoc = assocmem;
        scatterwalk_map_and_copy(assoc, req->src, 0, assoclen, 0);
    }

    if (decrypt_p) {
        err = wc_AesGcmDecryptUpdate(aes_copy, NULL, NULL, 0,
                                     assoc, assoclen);
    }
    else {
        err = wc_AesGcmEncryptUpdate(aes_copy, NULL, NULL, 0,
                                     assoc, assoclen);
    }

    if (assocmem)
        free(assocmem);
    else {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
        scatterwalk_unmap(&assocSgWalk);
#else
        scatterwalk_unmap(assoc);
#endif
    }

    if (unlikely(err)) {
        pr_err("%s: %s failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)),
               decrypt_p ? "wc_AesGcmDecryptUpdate" : "wc_AesGcmEncryptUpdate",
               err);
        err = lkcapi_wc_errno(err, -EINVAL);
        goto out;
    }

    while (walk.nbytes) {
#if WC_LINUXKM_GCM_SVR_BATCH > 0
        if (svr_batch_left == 0) {
            if (SAVE_VECTOR_REGISTERS2() == 0)
                svr_batch_left = WC_LINUXKM_GCM_SVR_BATCH;
            /* else on failure, continue unbatched -- per-Update SVRs still work
             * (or C fallback engages).
             */
        }
#endif
        if (decrypt_p) {
            err = wc_AesGcmDecryptUpdate(
                aes_copy,
                walk.dst.virt.addr,
                walk.src.virt.addr,
                walk.nbytes,
                NULL, 0);
        }
        else {
            err = wc_AesGcmEncryptUpdate(
                aes_copy,
                walk.dst.virt.addr,
                walk.src.virt.addr,
                walk.nbytes,
                NULL, 0);
        }

        if (unlikely(err)) {
            pr_err("%s: %s failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)),
                   decrypt_p ? "wc_AesGcmDecryptUpdate" : "wc_AesGcmEncryptUpdate",
                   err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }

#if WC_LINUXKM_GCM_SVR_BATCH > 0
        if (svr_batch_left) {
            svr_batch_left = (walk.nbytes >= svr_batch_left) ? 0 : svr_batch_left - walk.nbytes;
            if (svr_batch_left == 0)
                RESTORE_VECTOR_REGISTERS();
        }
#endif

        err = skcipher_walk_done(&walk, 0);

        if (unlikely(err)) {
            pr_err("%s: skcipher_walk_done failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
            goto out;
        }
    }

    if (decrypt_p) {
        err = wc_AesGcmDecryptFinal(aes_copy, authTag, tfm->authsize);
        if (unlikely(err)) {
#ifdef WOLFSSL_LINUXKM_VERBOSE_LKCAPI_DEBUG
            pr_err("%s: wc_AesGcmDecryptFinal failed with return code %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
#endif
            if (err == WC_NO_ERR_TRACE(AES_GCM_AUTH_E)) {
                err = -EBADMSG;
                goto out;
            }
            else {
                err = lkcapi_wc_errno(err, -EINVAL);
                goto out;
            }
        }
    }
    else {
        err = wc_AesGcmEncryptFinal(aes_copy, authTag, tfm->authsize);
        if (unlikely(err)) {
            pr_err("%s: wc_AesGcmEncryptFinal failed with return code %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }
        /* Now copy the auth tag into request scatterlist. */
        scatterwalk_map_and_copy(authTag, req->dst,
                                 req->assoclen + req->cryptlen,
                                 tfm->authsize, 1);
    }

out:

#if WC_LINUXKM_GCM_SVR_BATCH > 0
    if (svr_batch_left)
        RESTORE_VECTOR_REGISTERS();
#endif

    if (err && walk.nbytes)
        (void)skcipher_walk_done(&walk, err);

out_nowalk:

    memalloc_noio_restore(noio_flags);

    km_AesFree(&aes_copy);

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting AesGcmCrypt_1: err %d, dec %d, cryptlen %d, "
            "assoclen %d\n", err, decrypt_p,
            req->cryptlen, req->assoclen);
    #endif /* WOLFKM_DEBUG_AES */

    return err;
}

#ifdef WC_LKCAPI_FIPS_AES_GCM_UPDATE_UNWRAPPED
    #define wc_AesGcmDecryptUpdate wc_AesGcmDecryptUpdate_fips
    #define wc_AesGcmEncryptUpdate wc_AesGcmEncryptUpdate_fips
    #undef WC_LKCAPI_FIPS_AES_GCM_UPDATE_UNWRAPPED
#endif

#else /* !WOLFSSL_AESGCM_STREAM || !WC_LINUXKM_HAVE_SKCIPHER_WALK */

static int AesGcmCrypt_1(struct aead_request *req, int decrypt_p, int rfc4106_p)
{
    struct crypto_aead * tfm = NULL;
    struct km_AesCtx *   ctx = NULL;
    const u8 *           crypt_iv;
    struct scatter_walk  in_walk, out_walk;
    u8                   *in_map = NULL, *out_map = NULL;
    u8                   authTag[WC_AES_BLOCK_SIZE];
    int                  err;
    unsigned int         assoclen = req->assoclen;
    u8 *                 assoc = NULL;
    u8 *                 sg_buf = NULL;
    Aes                  *aes_copy = NULL;
    u8 *                 in_text = NULL;
    u8 *                 out_text = NULL;
#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106
    byte rfc4106_iv[12];
#endif

    tfm = crypto_aead_reqtfm(req);
    ctx = crypto_aead_ctx(tfm);

    if (((word32)req->assoclen + (word32)req->cryptlen) !=
        ((word64)req->assoclen + (word64)req->cryptlen))
    {
        return -EOVERFLOW;
    }

    if (decrypt_p) {
        /* Copy out original auth tag from req->src. */
        if (req->cryptlen < tfm->authsize)
            return -EINVAL;
        scatterwalk_map_and_copy(authTag, req->src,
                                 req->assoclen + req->cryptlen - tfm->authsize,
                                 tfm->authsize, 0);
    }

    /* The aead alignmask is 0, so a skcipher_walk would hand back
     * walk.iv == req->iv anyway -- and starting a walk that this one-shot
     * path never finishes strands the first segment's atomic mapping on
     * kernels that map eagerly at walk init.  Use the request IV directly,
     * on every kernel.
     */
    crypt_iv = req->iv;

    err = km_AesGet(ctx, decrypt_p, 1 /* copy_p */, req->base.flags, &aes_copy);
    if (unlikely(err)) {
        goto out;
    }

#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106
    if (rfc4106_p) {
        if (unlikely(assoclen != 16 && assoclen != 20)) {
            err = -EINVAL;
            goto out;
        }
        assoclen -= 8;

        XMEMCPY(rfc4106_iv, ctx->rfc4106_nonce, 4);
        XMEMCPY(rfc4106_iv + 4, crypt_iv, 8);
    }
#else
    (void)rfc4106_p;
#endif /* LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106 */

    if ((req->src->length >= req->assoclen + req->cryptlen) &&
        (req->dst->length >= req->assoclen + req->cryptlen) &&
        wc_linuxkm_sg_span_is_mappable(req->src,
                                       req->assoclen + req->cryptlen) &&
        wc_linuxkm_sg_span_is_mappable(req->dst,
                                       req->assoclen + req->cryptlen))
    {
        scatterwalk_start(&in_walk, req->src);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
        scatterwalk_map(&in_walk);
        in_map = in_walk.addr;
#else
        in_map = scatterwalk_map(&in_walk);
#endif
        if (unlikely(IS_ERR(in_map))) {
            err = (int)PTR_ERR(in_map);
            pr_err("%s: scatterwalk_map failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)),
                   (int)PTR_ERR(in_map));
            in_map = NULL;
            goto out;
        }
        assoc = in_map;
        in_text = in_map + req->assoclen;

        scatterwalk_start(&out_walk, req->dst);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
        scatterwalk_map(&out_walk);
        out_map = out_walk.addr;
#else
        out_map = scatterwalk_map(&out_walk);
#endif
        if (unlikely(IS_ERR(out_map))) {
            err = (int)PTR_ERR(out_map);
            pr_err("%s: scatterwalk_map failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)),
                   (int)PTR_ERR(out_map));
            out_map = NULL;
            goto out;
        }
        out_text = out_map + req->assoclen;
    }
    else {
        sg_buf = wc_linuxkm_alloc_for_req(req->assoclen + req->cryptlen,
                                          req->base.flags);
        if (unlikely(sg_buf == NULL)) {
            err = -ENOMEM;
            goto out;
        }
        if (decrypt_p)
            scatterwalk_map_and_copy(sg_buf, req->src, 0, req->assoclen + req->cryptlen - tfm->authsize, 0);
        else
            scatterwalk_map_and_copy(sg_buf, req->src, 0, req->assoclen + req->cryptlen, 0);
        assoc = sg_buf;
        in_text = out_text = sg_buf + req->assoclen;
    }

    if (decrypt_p) {
        err = wc_AesGcmDecrypt(aes_copy, out_text, in_text, req->cryptlen - tfm->authsize,
#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106
                               rfc4106_p ? rfc4106_iv :
#endif
                               crypt_iv, GCM_NONCE_MID_SZ,
                               authTag, tfm->authsize,
                               assoc, assoclen);

        if (unlikely(err)) {
#ifdef WOLFSSL_LINUXKM_VERBOSE_LKCAPI_DEBUG
            pr_err("%s: wc_AesGcmDecrypt failed with return code %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
#endif

            if (err == WC_NO_ERR_TRACE(AES_GCM_AUTH_E)) {
                err = -EBADMSG;
                goto out;
            }
            else {
                err = lkcapi_wc_errno(err, -EINVAL);
                goto out;
            }
        }
    }
    else {
        err = wc_AesGcmSetExtIV(aes_copy,
#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106
                                     rfc4106_p ? rfc4106_iv :
#endif
                                     crypt_iv, GCM_NONCE_MID_SZ);
        if (unlikely(err)) {
            pr_err("%s: wc_AesGcmSetExtIV() failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }

        {
            byte ivOut[GCM_NONCE_MID_SZ];
            err = wc_AesGcmEncrypt_ex(aes_copy, out_text, in_text, req->cryptlen, ivOut, GCM_NONCE_MID_SZ, authTag,
                             tfm->authsize, assoc, assoclen);
            ForceZero(ivOut, GCM_NONCE_MID_SZ);
        }

        if (unlikely(err)) {
            pr_err("%s: wc_AesGcmEncrypt failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }
    }

    if (sg_buf) {
        if (decrypt_p)
            scatterwalk_map_and_copy(sg_buf, req->dst, 0, req->assoclen + req->cryptlen - tfm->authsize, 1);
        else
            scatterwalk_map_and_copy(sg_buf, req->dst, 0, req->assoclen + req->cryptlen, 1);
    }

    if (! decrypt_p) {
        /* Now copy the auth tag into request scatterlist. */
        scatterwalk_map_and_copy(authTag, req->dst,
                                 req->assoclen + req->cryptlen,
                                 tfm->authsize, 1);
    }

out:

    if (sg_buf) {
        ForceZero(sg_buf, req->assoclen + req->cryptlen);
        free(sg_buf);
    }
    else {
        if (in_map) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
            scatterwalk_unmap(&in_walk);
#else
            scatterwalk_unmap(in_map);
#endif
        }
        if (out_map) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
            scatterwalk_unmap(&out_walk);
#else
            scatterwalk_unmap(out_map);
#endif
        }
    }

    km_AesFree(&aes_copy);

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting AesGcmCrypt_1: err %d, dec %d, cryptlen %d, "
            "assoclen %d\n", err, decrypt_p,
            req->cryptlen, req->assoclen);
    #endif /* WOLFKM_DEBUG_AES */

    return err;
}

#endif /* !WOLFSSL_AESGCM_STREAM || !WC_LINUXKM_HAVE_SKCIPHER_WALK */

#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM

static int km_AesGcmEncrypt(struct aead_request *req) {
    return AesGcmCrypt_1(req, 0 /* decrypt_p */, 0 /* rfc4106_p */);
}

static int km_AesGcmDecrypt(struct aead_request *req) {
    return AesGcmCrypt_1(req, 1 /* decrypt_p */, 0 /* rfc4106_p */);
}

static struct aead_alg gcmAesAead = {
    .base.cra_name        = WOLFKM_AESGCM_NAME,
    .base.cra_driver_name = WOLFKM_AESGCM_DRIVER,
    .base.cra_priority    = WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
    .base.cra_blocksize   = 1,
    .base.cra_ctxsize     = sizeof(struct km_AesCtx),
    .base.cra_module      = THIS_MODULE,
    .init                 = km_AesGcmInit,
    .exit                 = km_AesGcmExit,
    .setkey               = km_AesGcmSetKey,
    .setauthsize          = km_AesGcmSetAuthsize,
    .encrypt              = km_AesGcmEncrypt,
    .decrypt              = km_AesGcmDecrypt,
    .ivsize               = GCM_NONCE_MID_SZ,
    .maxauthsize          = WC_AES_BLOCK_SIZE,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 8, 0)
    /* no aead_alg chunksize member before 4.8 */
    .chunksize            = WC_AES_BLOCK_SIZE,
#endif
};
static int gcmAesAead_loaded = 0;

#endif /* LINUXKM_LKCAPI_REGISTER_AESGCM */

#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106

static int km_AesGcmEncrypt_Rfc4106(struct aead_request *req) {
    return AesGcmCrypt_1(req, 0 /* decrypt_p */, 1 /* rfc4106 */);
}

static int km_AesGcmDecrypt_Rfc4106(struct aead_request *req) {
    return AesGcmCrypt_1(req, 1 /* decrypt_p */, 1 /* rfc4106 */);
}

static struct aead_alg gcmAesAead_rfc4106 = {
    .base.cra_name        = WOLFKM_AESGCM_RFC4106_NAME,
    .base.cra_driver_name = WOLFKM_AESGCM_RFC4106_DRIVER,
    .base.cra_priority    = WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
    .base.cra_blocksize   = 1,
    .base.cra_ctxsize     = sizeof(struct km_AesCtx),
    .base.cra_module      = THIS_MODULE,
    .init                 = km_AesGcmInit,
    .exit                 = km_AesGcmExit,
    .setkey               = km_AesGcmSetKey_Rfc4106,
    .setauthsize          = km_AesGcmSetAuthsize_Rfc4106,
    .encrypt              = km_AesGcmEncrypt_Rfc4106,
    .decrypt              = km_AesGcmDecrypt_Rfc4106,
    .ivsize               = 8,
    .maxauthsize          = WC_AES_BLOCK_SIZE,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 8, 0)
    /* no aead_alg chunksize member before 4.8 */
    .chunksize            = WC_AES_BLOCK_SIZE,
#endif
};
static int gcmAesAead_rfc4106_loaded = 0;

#endif /* LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106 */

#endif /* LINUXKM_LKCAPI_REGISTER_AESGCM || LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106 */

#if defined(LINUXKM_LKCAPI_REGISTER_AESCCM) || \
    defined(LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309)

static int km_AesCcmInit(struct crypto_aead * tfm)
{
    struct km_AesCtx * ctx = crypto_aead_ctx(tfm);
    return km_AesInitCommon(ctx, WOLFKM_AESCCM_DRIVER, 0);
}

static void km_AesCcmExit(struct crypto_aead * tfm)
{
    struct km_AesCtx * ctx = crypto_aead_ctx(tfm);
    km_AesExitCommon(ctx);
}

#ifdef LINUXKM_LKCAPI_REGISTER_AESCCM

static int km_AesCcmSetKey(struct crypto_aead *tfm, const u8 *in_key,
                           unsigned int key_len)
{
    int err;
    struct km_AesCtx * ctx = crypto_aead_ctx(tfm);

    err = wc_AesCcmSetKey(ctx->aes_encrypt, in_key, key_len);

    if (unlikely(err)) {
        if ((! disable_setkey_warnings) && ((key_len == 16) || (key_len == 24) || (key_len == 32)))
            pr_err("%s: wc_AesCcmSetKey failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
        return lkcapi_wc_errno(err, -EINVAL);
    }

#ifdef WC_LINUXKM_C_FALLBACK_IN_SHIMS
    if (ctx->aes_encrypt->use_aesni) {
        ctx->aes_encrypt_C->use_aesni = WC_FLAG_DONT_USE_VECTOR_OPS;

        err = wc_AesCcmSetKey(ctx->aes_encrypt_C, in_key, key_len);

        if (unlikely(err)) {
            if ((! disable_setkey_warnings) && ((key_len == 16) || (key_len == 24) || (key_len == 32)))
                pr_err("%s: wc_AesCcmSetKey failed: %d\n",
                       crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
            return lkcapi_wc_errno(err, -EINVAL);
        }

        if (ctx->aes_encrypt_C->use_aesni)
            pr_err("%s: after wc_AesCcmSetKey, ctx->aes_encrypt_C has AES-NI asserted.\n", WOLFKM_AESCCM_DRIVER);
    }
#endif

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesCcmSetKey: %d\n", key_len);
    #endif /* WOLFKM_DEBUG_AES */
    return 0;
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESCCM */

#ifdef LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309

static int km_AesCcmSetKey_Rfc4309(struct crypto_aead *tfm, const u8 *in_key,
                                   unsigned int key_len)
{
    int err;
    struct km_AesCtx * ctx = crypto_aead_ctx(tfm);

    if (key_len < 3)
        return -EINVAL;
    key_len -= 3;
    XMEMCPY(ctx->rfc4309_nonce, in_key + key_len, 3);

    err = wc_AesCcmSetKey(ctx->aes_encrypt, in_key, key_len);

    if (unlikely(err)) {
        if ((! disable_setkey_warnings) && ((key_len == 16) || (key_len == 24) || (key_len == 32)))
            pr_err("%s: wc_AesCcmSetKey failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
        return lkcapi_wc_errno(err, -EINVAL);
    }

#ifdef WC_LINUXKM_C_FALLBACK_IN_SHIMS
    if (ctx->aes_encrypt->use_aesni) {
        ctx->aes_encrypt_C->use_aesni = WC_FLAG_DONT_USE_VECTOR_OPS;

        err = wc_AesCcmSetKey(ctx->aes_encrypt_C, in_key, key_len);

        if (unlikely(err)) {
            if ((! disable_setkey_warnings) && ((key_len == 16) || (key_len == 24) || (key_len == 32)))
                pr_err("%s: wc_AesCcmSetKey failed: %d\n",
                       crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
            return lkcapi_wc_errno(err, -EINVAL);
        }

        if (ctx->aes_encrypt_C->use_aesni)
            pr_err("%s: after wc_AesCcmSetKey, ctx->aes_encrypt_C has AES-NI asserted.\n", WOLFKM_AESCCM_RFC4309_DRIVER);
    }
#endif

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesCcmSetKey_Rfc4309: %d\n", key_len);
    #endif /* WOLFKM_DEBUG_AES */
    return 0;
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309 */

#ifdef LINUXKM_LKCAPI_REGISTER_AESCCM

static int km_AesCcmSetAuthsize(struct crypto_aead *tfm, unsigned int authsize)
{
    (void)tfm;

    /* RFC 3610 section 2 */
    switch (authsize) {
    case 4:
    case 6:
    case 8:
    case 10:
    case 12:
    case 14:
    case 16:
        return 0;
    }

#ifdef WOLFSSL_LINUXKM_VERBOSE_LKCAPI_DEBUG
    pr_err("%s: invalid authsize: %d\n",
           crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), authsize);
#endif
    return -EINVAL;
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESCCM */

#ifdef LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309

static int km_AesCcmSetAuthsize_Rfc4309(struct crypto_aead *tfm, unsigned int authsize)
{
    (void)tfm;

    /* RFC 4309 permits 8, 12, and 16; the kernel rfc4309 wrapper enforces
     * the same set, so we match it.
     */
    switch (authsize) {
    case 8:
    case 12:
    case 16:
        return 0;
    }

#ifdef WOLFSSL_LINUXKM_VERBOSE_LKCAPI_DEBUG
    pr_err("%s: invalid authsize: %d\n",
           crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), authsize);
#endif
    return -EINVAL;
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309 */

/*
 *   ccm(aes)             -- the generic kernel CCM convention.  ivsize is 16,
 *                           and req->iv is a partially-formed B0 block where
 *                           req->iv[0] = L - 1, req->iv[1 .. 15-L] = nonce N,
 *                           and bytes [16-L .. 15] are scratch (the kernel's
 *                           generic ccm() template would write the message
 *                           length there before encrypting B0).  We don't need
 *                           that scratch region: wc_AesCcmEncrypt rebuilds B0
 *                           internally from (nonce, nonceSz, inSz, ...).
 *                           So all we have to do is decode L from req->iv[0]
 *                           and present (&req->iv[1], 15 - L) as the nonce.
 *
 *   rfc4309(ccm(aes))    -- IPsec ESP convention per RFC 4309.  The trailing
 *                           three bytes of the key material are a per-SA salt
 *                           that we stash at setkey time, and ivsize is 8 (the
 *                           explicit per-packet IV).  At request time we form
 *                           an 11-byte nonce as salt(3) || req->iv(8), giving
 *                           L = 4, matching RFC 4309 section 4.  RFC 4309
 *                           also packs an extra 8 bytes (a copy of the
 *                           explicit IV) into the AAD region between the real
 *                           AAD and the ciphertext, so the real AAD length is
 *                           req->assoclen - 8, and the ciphertext starts at
 *                           offset req->assoclen.  This mirrors what the GCM
 *                           rfc4106 path does.
 *
 * aead ciphers receive data in scatterlists in the following order:
 *   encrypt
 *     req->src: aad||plaintext
 *     req->dst: aad||ciphertext||tag
 *   decrypt
 *     req->src: aad||ciphertext||tag
 *     req->dst: aad||plaintext, return 0 or -EBADMSG
 *
 * For rfc4309 the AAD region additionally contains an inline 8-byte copy of
 * the explicit IV between the real AAD and the (cipher)text, so:
 *     real AAD length      = req->assoclen - 8
 *     (cipher)text offset  = req->assoclen   (skips the inline IV too)
 *
 * Note that wc_AesCcm has no streaming API, so we always linearize the
 * scatterlists into a single bounce buffer when they aren't already
 * contiguous, exactly as the !WOLFSSL_AESGCM_STREAM branch of the GCM glue
 * does.
 */

static int AesCcmCrypt_1(struct aead_request *req, int decrypt_p, int rfc4309_p)
{
    struct crypto_aead * tfm = NULL;
    struct km_AesCtx *   ctx = NULL;
    struct scatter_walk  in_walk, out_walk;
    u8                   *in_map = NULL, *out_map = NULL;
    u8                   authTag[WC_AES_BLOCK_SIZE];
    int                  err;
    unsigned int         assoclen = req->assoclen;
    u8 *                 assoc = NULL;
    u8 *                 sg_buf = NULL;
    Aes                  *aes_copy = NULL;
    u8 *                 in_text = NULL;
    u8 *                 out_text = NULL;
    const byte *         nonce = NULL;
    word32               nonceSz = 0;
#ifdef LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309
    byte                 rfc4309_iv[CCM_NONCE_MAX_SZ]; /* >= 11 */
#endif

    tfm = crypto_aead_reqtfm(req);
    ctx = crypto_aead_ctx(tfm);

    if (((word32)req->assoclen + (word32)req->cryptlen) !=
        ((word64)req->assoclen + (word64)req->cryptlen))
    {
        return -EOVERFLOW;
    }

    if (decrypt_p) {
        /* Copy out the original auth tag from req->src. */
        if (req->cryptlen < tfm->authsize)
            return -EINVAL;
        scatterwalk_map_and_copy(authTag, req->src,
                                 req->assoclen + req->cryptlen - tfm->authsize,
                                 tfm->authsize, 0);
    }

    /* The aead alignmask is 0, so a skcipher_walk would hand back
     * walk.iv == req->iv anyway -- and starting a walk that this one-shot
     * path never finishes strands the first segment's mapping on kernels
     * that map eagerly at walk init.  Use the request IV directly.
     */

    err = km_AesGet(ctx, decrypt_p, 1 /* copy_p */, req->base.flags, &aes_copy);
    if (unlikely(err)) {
        goto out;
    }

#ifdef LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309
    if (rfc4309_p) {
        if (unlikely(assoclen != 16 && assoclen != 20)) {
            err = -EINVAL;
            goto out;
        }
        assoclen -= 8;

        XMEMCPY(rfc4309_iv, ctx->rfc4309_nonce, 3);
        XMEMCPY(rfc4309_iv + 3, req->iv, 8);
        nonce   = rfc4309_iv;
        nonceSz = 11;
    }
    else
#else
    (void)rfc4309_p;
#endif /* LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309 */
    {
        /* Generic ccm(aes): req->iv is a 16-byte buffer.
         *   req->iv[0]               = L - 1   (2 <= L <= 8)
         *   req->iv[1 .. 15-L]       = nonce N (length 15 - L = nonceSz)
         *   req->iv[16-L .. 15]      = scratch (we don't read it)
         */
        unsigned int L_minus_1 = ((byte *)req->iv)[0];
        unsigned int L         = L_minus_1 + 1U;

        if (unlikely(L < 2U || L > 8U)) {
            err = -EINVAL;
            goto out;
        }
        nonceSz = 15U - L;
        nonce   = &((byte *)req->iv)[1];
    }

    if ((req->src->length >= req->assoclen + req->cryptlen) &&
        (req->dst->length >= req->assoclen + req->cryptlen) &&
        wc_linuxkm_sg_span_is_mappable(req->src,
                                       req->assoclen + req->cryptlen) &&
        wc_linuxkm_sg_span_is_mappable(req->dst,
                                       req->assoclen + req->cryptlen))
    {
        scatterwalk_start(&in_walk, req->src);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
        scatterwalk_map(&in_walk);
        in_map = in_walk.addr;
#else
        in_map = scatterwalk_map(&in_walk);
#endif
        if (unlikely(IS_ERR(in_map))) {
            err = (int)PTR_ERR(in_map);
            pr_err("%s: scatterwalk_map failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)),
                   (int)PTR_ERR(in_map));
            in_map = NULL;
            goto out;
        }
        assoc = in_map;
        in_text = in_map + req->assoclen;

        scatterwalk_start(&out_walk, req->dst);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
        scatterwalk_map(&out_walk);
        out_map = out_walk.addr;
#else
        out_map = scatterwalk_map(&out_walk);
#endif
        if (unlikely(IS_ERR(out_map))) {
            err = (int)PTR_ERR(out_map);
            pr_err("%s: scatterwalk_map failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)),
                   (int)PTR_ERR(out_map));
            out_map = NULL;
            goto out;
        }
        out_text = out_map + req->assoclen;
    }
    else {
        sg_buf = wc_linuxkm_alloc_for_req(req->assoclen + req->cryptlen,
                                          req->base.flags);
        if (unlikely(sg_buf == NULL)) {
            err = -ENOMEM;
            goto out;
        }
        if (decrypt_p)
            scatterwalk_map_and_copy(sg_buf, req->src, 0, req->assoclen + req->cryptlen - tfm->authsize, 0);
        else
            scatterwalk_map_and_copy(sg_buf, req->src, 0, req->assoclen + req->cryptlen, 0);
        assoc = sg_buf;
        in_text = out_text = sg_buf + req->assoclen;
    }

    if (decrypt_p) {
        err = wc_AesCcmDecrypt(aes_copy, out_text, in_text,
                               req->cryptlen - tfm->authsize,
                               nonce, nonceSz,
                               authTag, tfm->authsize,
                               assoc, assoclen);

        if (unlikely(err)) {
#ifdef WOLFSSL_LINUXKM_VERBOSE_LKCAPI_DEBUG
            pr_err("%s: wc_AesCcmDecrypt failed with return code %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
#endif

            if (err == WC_NO_ERR_TRACE(AES_CCM_AUTH_E)) {
                err = -EBADMSG;
                goto out;
            }
            else {
                err = lkcapi_wc_errno(err, -EINVAL);
                goto out;
            }
        }
    }
    else {
        err = wc_AesCcmEncrypt(aes_copy, out_text, in_text, req->cryptlen,
                               nonce, nonceSz,
                               authTag, tfm->authsize,
                               assoc, assoclen);

        if (unlikely(err)) {
            pr_err("%s: wc_AesCcmEncrypt failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm)), err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }
    }

    if (sg_buf) {
        if (decrypt_p)
            scatterwalk_map_and_copy(sg_buf, req->dst, 0, req->assoclen + req->cryptlen - tfm->authsize, 1);
        else
            scatterwalk_map_and_copy(sg_buf, req->dst, 0, req->assoclen + req->cryptlen, 1);
    }

    if (! decrypt_p) {
        /* Now copy the auth tag into the request scatterlist. */
        scatterwalk_map_and_copy(authTag, req->dst,
                                 req->assoclen + req->cryptlen,
                                 tfm->authsize, 1);
    }

out:

    if (sg_buf) {
        ForceZero(sg_buf, req->assoclen + req->cryptlen);
        free(sg_buf);
    }
    else {
        if (in_map) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
            scatterwalk_unmap(&in_walk);
#else
            scatterwalk_unmap(in_map);
#endif
        }
        if (out_map) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
            scatterwalk_unmap(&out_walk);
#else
            scatterwalk_unmap(out_map);
#endif
        }
    }

    km_AesFree(&aes_copy);

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting AesCcmCrypt_1: err %d, dec %d, cryptlen %d, "
            "assoclen %d\n", err, decrypt_p,
            req->cryptlen, req->assoclen);
    #endif /* WOLFKM_DEBUG_AES */

    return err;
}

#ifdef LINUXKM_LKCAPI_REGISTER_AESCCM

static int km_AesCcmEncrypt(struct aead_request *req) {
    return AesCcmCrypt_1(req, 0 /* decrypt_p */, 0 /* rfc4309_p */);
}

static int km_AesCcmDecrypt(struct aead_request *req) {
    return AesCcmCrypt_1(req, 1 /* decrypt_p */, 0 /* rfc4309_p */);
}

static struct aead_alg ccmAesAead = {
    .base.cra_name        = WOLFKM_AESCCM_NAME,
    .base.cra_driver_name = WOLFKM_AESCCM_DRIVER,
    .base.cra_priority    = WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
    .base.cra_blocksize   = 1,
    .base.cra_ctxsize     = sizeof(struct km_AesCtx),
    .base.cra_module      = THIS_MODULE,
    .init                 = km_AesCcmInit,
    .exit                 = km_AesCcmExit,
    .setkey               = km_AesCcmSetKey,
    .setauthsize          = km_AesCcmSetAuthsize,
    .encrypt              = km_AesCcmEncrypt,
    .decrypt              = km_AesCcmDecrypt,
    .ivsize               = WC_AES_BLOCK_SIZE,
    .maxauthsize          = WC_AES_BLOCK_SIZE,
    .chunksize            = 1,
};
static int ccmAesAead_loaded = 0;

#endif /* LINUXKM_LKCAPI_REGISTER_AESCCM */

#ifdef LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309

static int km_AesCcmEncrypt_Rfc4309(struct aead_request *req) {
    return AesCcmCrypt_1(req, 0 /* decrypt_p */, 1 /* rfc4309_p */);
}

static int km_AesCcmDecrypt_Rfc4309(struct aead_request *req) {
    return AesCcmCrypt_1(req, 1 /* decrypt_p */, 1 /* rfc4309_p */);
}

static struct aead_alg ccmAesAead_rfc4309 = {
    .base.cra_name        = WOLFKM_AESCCM_RFC4309_NAME,
    .base.cra_driver_name = WOLFKM_AESCCM_RFC4309_DRIVER,
    .base.cra_priority    = WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
    .base.cra_blocksize   = 1,
    .base.cra_ctxsize     = sizeof(struct km_AesCtx),
    .base.cra_module      = THIS_MODULE,
    .init                 = km_AesCcmInit,
    .exit                 = km_AesCcmExit,
    .setkey               = km_AesCcmSetKey_Rfc4309,
    .setauthsize          = km_AesCcmSetAuthsize_Rfc4309,
    .encrypt              = km_AesCcmEncrypt_Rfc4309,
    .decrypt              = km_AesCcmDecrypt_Rfc4309,
    .ivsize               = 8,
    .maxauthsize          = WC_AES_BLOCK_SIZE,
    .chunksize            = 1,
};
static int ccmAesAead_rfc4309_loaded = 0;

#endif /* LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309 */

#endif /* LINUXKM_LKCAPI_REGISTER_AESCCM || LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309 */

#ifdef LINUXKM_LKCAPI_REGISTER_AESXTS

#ifndef WOLFSSL_AESXTS_STREAM
    #error LKCAPI registration of AES-XTS requires WOLFSSL_AESXTS_STREAM (--enable-aesxts-stream).
#endif

/* AES-XTS asm needs a vector save on every call.  Without the fallback the
 * whole context is pinned to C at setkey, so no save is ever taken. */
#if defined(WOLFSSL_AESNI) && !defined(WC_C_DYNAMIC_FALLBACK) && \
    !defined(WC_SVR_USE_NATIVE_REG_BUFS) && \
    !defined(WC_DEBUG_FORCE_KERNEL_SETTINGS)
    #define WC_LINUXKM_XTS_NO_AESNI
    #ifndef WC_FLAG_DONT_USE_VECTOR_OPS
        #error AES-XTS without WC_C_DYNAMIC_FALLBACK or WC_SVR_USE_NATIVE_REG_BUFS needs WC_FLAG_DONT_USE_VECTOR_OPS.
    #endif
#endif

struct km_AesXtsCtx {
    XtsAes *aesXts; /* allocated in km_AesXtsInitCommon() to assure alignment
                     * for AESNI.
                     */
};

static int km_AesXtsInitCommon(struct km_AesXtsCtx * ctx, const char * name)
{
    int err;

    ctx->aesXts = (XtsAes *)malloc(sizeof(*ctx->aesXts));

    if (! ctx->aesXts)
        return -ENOMEM;

    err = wc_AesXtsInit(ctx->aesXts, NULL, INVALID_DEVID);

    if (unlikely(err)) {
        pr_err("%s: km_AesXtsInitCommon failed: %d\n", name, err);
        free(ctx->aesXts);
        ctx->aesXts = NULL;
        return lkcapi_wc_errno_ex(err, -EBUSY, -EINVAL);
    }

    return 0;
}

#ifdef WC_LINUXKM_AESXTS_BLKCIPHER_SHIM

/* Legacy synchronous blkcipher implementation of xts(aes), for pre-4.11
 * kernels (see WC_LINUXKM_AESCBC_BLKCIPHER_SHIM).  Data traversal is a
 * one-shot bounce buffer: era consumers (dm-crypt, fscrypt) issue
 * sector/block-sized requests, and one request is one tweak unit, which
 * maps directly onto wc_AesXts{En,De}crypt().
 */

static int km_AesXtsInit_blk(struct crypto_tfm *tfm)
{
    struct km_AesXtsCtx * ctx = crypto_tfm_ctx(tfm);
    return km_AesXtsInitCommon(ctx, WOLFKM_AESXTS_DRIVER);
}

static void km_AesXtsExit_blk(struct crypto_tfm *tfm)
{
    struct km_AesXtsCtx * ctx = crypto_tfm_ctx(tfm);
    wc_AesXtsFree(ctx->aesXts);
    free(ctx->aesXts);
    ctx->aesXts = NULL;
}

static int km_AesXtsSetKey_blk(struct crypto_tfm *tfm, const u8 *in_key,
                               unsigned int key_len)
{
    int err;
    struct km_AesXtsCtx * ctx = crypto_tfm_ctx(tfm);

#ifdef WC_LINUXKM_XTS_NO_AESNI
    /* Set before the key schedule is built so the C schedule is the one made. */
    ctx->aesXts->aes.use_aesni = WC_FLAG_DONT_USE_VECTOR_OPS;
    ctx->aesXts->tweak.use_aesni = WC_FLAG_DONT_USE_VECTOR_OPS;
#ifdef WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS
    ctx->aesXts->aes_decrypt.use_aesni = WC_FLAG_DONT_USE_VECTOR_OPS;
#endif
#endif

    err = wc_AesXtsSetKeyNoInit(ctx->aesXts, in_key, key_len,
                                AES_ENCRYPTION_AND_DECRYPTION);

    if (unlikely(err)) {
        if ((! disable_setkey_warnings) &&
            ((key_len == 32) || (key_len == 48) || (key_len == 64)))
        {
            pr_err("%s: wc_AesXtsSetKeyNoInit failed: %d\n",
                   crypto_tfm_alg_driver_name(tfm), err);
        }
        return -EINVAL;
    }

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesXtsSetKey_blk: %d\n", key_len);
    #endif /* WOLFKM_DEBUG_AES */

    return 0;
}

static int km_AesXtsCrypt_blk(struct blkcipher_desc *desc,
                              struct scatterlist *dst,
                              struct scatterlist *src,
                              unsigned int nbytes,
                              int decrypt_p)
{
    struct km_AesXtsCtx * ctx = crypto_blkcipher_ctx(desc->tfm);
    u8 *                  bounce;
    int                   err;

    /* wolfCrypt's one-shot XTS handles ciphertext stealing natively, so
     * nbytes need only be >= one block.  (In-kernel xts(aes) didn't gain
     * stealing support until 5.4, so era consumers only send multiples of
     * WC_AES_BLOCK_SIZE anyway.)
     */
    if (nbytes < WC_AES_BLOCK_SIZE)
        return -EINVAL;

    bounce = (u8 *)wc_linuxkm_alloc_for_req(nbytes, desc->flags);
    if (unlikely(! bounce))
        return -ENOMEM;

    scatterwalk_map_and_copy(bounce, src, 0, nbytes, 0);

    if (decrypt_p)
        err = wc_AesXtsDecrypt(ctx->aesXts, bounce, bounce, nbytes,
                               (u8 *)desc->info, WC_AES_BLOCK_SIZE);
    else
        err = wc_AesXtsEncrypt(ctx->aesXts, bounce, bounce, nbytes,
                               (u8 *)desc->info, WC_AES_BLOCK_SIZE);

    if (unlikely(err)) {
        pr_err("%s: wc_AesXts%scrypt failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_blkcipher_tfm(desc->tfm)),
               decrypt_p ? "De" : "En", err);
        err = -EINVAL;
    }
    else {
        scatterwalk_map_and_copy(bounce, dst, 0, nbytes, 1);
    }

    ForceZero(bounce, nbytes);
    kfree(bounce);

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesXtsCrypt_blk: err %d, nbytes %u\n", err,
            nbytes);
    #endif /* WOLFKM_DEBUG_AES */

    return err;
}

static int km_AesXtsEncrypt_blk(struct blkcipher_desc *desc,
                                struct scatterlist *dst,
                                struct scatterlist *src,
                                unsigned int nbytes)
{
    return km_AesXtsCrypt_blk(desc, dst, src, nbytes, 0 /* decrypt_p */);
}

static int km_AesXtsDecrypt_blk(struct blkcipher_desc *desc,
                                struct scatterlist *dst,
                                struct scatterlist *src,
                                unsigned int nbytes)
{
    return km_AesXtsCrypt_blk(desc, dst, src, nbytes, 1 /* decrypt_p */);
}

static struct wc_linuxkm_blkcipher_alg xtsAesAlg = {
    .base = {
        .cra_name        = WOLFKM_AESXTS_NAME,
        .cra_driver_name = WOLFKM_AESXTS_DRIVER,
        .cra_priority    = WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
        .cra_flags       = CRYPTO_ALG_TYPE_BLKCIPHER,
        .cra_blocksize   = WC_AES_BLOCK_SIZE,
        .cra_ctxsize     = sizeof(struct km_AesXtsCtx),
        .cra_type        = &crypto_blkcipher_type,
        .cra_module      = THIS_MODULE,
        .cra_init        = km_AesXtsInit_blk,
        .cra_exit        = km_AesXtsExit_blk,
        .cra_u.blkcipher = {
            .min_keysize = 2 * AES_128_KEY_SIZE,
            .max_keysize = 2 * AES_256_KEY_SIZE,
            .ivsize      = WC_AES_BLOCK_SIZE,
            .setkey      = km_AesXtsSetKey_blk,
            .encrypt     = km_AesXtsEncrypt_blk,
            .decrypt     = km_AesXtsDecrypt_blk
        }
    }
};

#else /* !WC_LINUXKM_AESXTS_BLKCIPHER_SHIM */

static int km_AesXtsInit(struct crypto_skcipher *tfm)
{
    struct km_AesXtsCtx * ctx = crypto_skcipher_ctx(tfm);
    return km_AesXtsInitCommon(ctx, WOLFKM_AESXTS_DRIVER);
}

static void km_AesXtsExit(struct crypto_skcipher *tfm)
{
    struct km_AesXtsCtx * ctx = crypto_skcipher_ctx(tfm);
    wc_AesXtsFree(ctx->aesXts);
    free(ctx->aesXts);
    ctx->aesXts = NULL;
}

static int km_AesXtsSetKey(struct crypto_skcipher *tfm, const u8 *in_key,
                          unsigned int key_len)
{
    int err;
    struct km_AesXtsCtx * ctx = crypto_skcipher_ctx(tfm);

#ifdef WC_LINUXKM_XTS_NO_AESNI
    /* Set before the key schedule is built so the C schedule is the one made. */
    ctx->aesXts->aes.use_aesni = WC_FLAG_DONT_USE_VECTOR_OPS;
    ctx->aesXts->tweak.use_aesni = WC_FLAG_DONT_USE_VECTOR_OPS;
#ifdef WC_AES_XTS_SUPPORT_SIMULTANEOUS_ENC_AND_DEC_KEYS
    ctx->aesXts->aes_decrypt.use_aesni = WC_FLAG_DONT_USE_VECTOR_OPS;
#endif
#endif

    err = wc_AesXtsSetKeyNoInit(ctx->aesXts, in_key, key_len,
                                AES_ENCRYPTION_AND_DECRYPTION);

    if (unlikely(err)) {
        if ((! disable_setkey_warnings) &&
            ((key_len == 32) || (key_len == 48) || (key_len == 64)))
        {
            pr_err("%s: wc_AesXtsSetKeyNoInit failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        }
        return lkcapi_wc_errno(err, -EINVAL);
    }

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesXtsSetKey: %d\n", key_len);
    #endif /* WOLFKM_DEBUG_AES */

    return 0;
}

/* see /usr/src/linux/drivers/md/dm-crypt.c */

/* Don't incur the FIPS check overhead inside the loop (intermediate
 * computation) on old FIPS -- the Final() call captures and propagates the
 * error if the module entered degraded state during the loop.  (On FIPS >=v7,
 * inlining and tail calls eliminate wrapper cost.)
 */
#if defined(HAVE_FIPS) && !defined(FIPS_NO_WRAPPERS) && \
    FIPS_VERSION3_LT(7,1,0) && !defined(LINUXKM_LKCAPI_KEEP_FIPS_WRAPPERS)
    #undef wc_AesXtsDecryptUpdate
    #undef wc_AesXtsEncryptUpdate
    typeof(wc_AesXtsDecryptUpdate_fips) wc_AesXtsDecryptUpdate;
    typeof(wc_AesXtsEncryptUpdate_fips) wc_AesXtsEncryptUpdate;
    #define WC_LKCAPI_FIPS_AES_XTS_UPDATE_UNWRAPPED
#endif

#if defined(WOLFSSL_USE_SAVE_VECTOR_REGISTERS) && \
    !defined(WC_LINUXKM_SVR_NO_BATCHING) && !defined(WC_LINUXKM_XTS_NO_AESNI)
    #ifndef WC_LINUXKM_XTS_SVR_BATCH
        #define WC_LINUXKM_XTS_SVR_BATCH (16 * 4096)
    #endif
    #if WC_LINUXKM_XTS_SVR_BATCH > 0
        /* If we're batching multiple chunks in a sequence wrapped in an outer
         * SAVE_VECTOR_REGISTERS2(), we need to make sure the sk walk machinery
         * doesn't try to yield. */
        #define WC_LINUXKM_XTS_WALK_ATOMIC true
    #else
        #define WC_LINUXKM_XTS_WALK_ATOMIC false
    #endif
#else
    #undef WC_LINUXKM_XTS_SVR_BATCH
    #define WC_LINUXKM_XTS_SVR_BATCH 0
    #define WC_LINUXKM_XTS_WALK_ATOMIC false
#endif

static int km_AesXtsEncrypt(struct skcipher_request *req)
{
    int                      err;
    struct crypto_skcipher * tfm = NULL;
    struct km_AesXtsCtx *    ctx = NULL;
    struct skcipher_walk     walk;
    unsigned int             nbytes = 0;
#if WC_LINUXKM_XTS_SVR_BATCH > 0
    unsigned int svr_batch_left = 0;
#endif

    tfm = crypto_skcipher_reqtfm(req);
    ctx = crypto_skcipher_ctx(tfm);

    if (req->cryptlen < WC_AES_BLOCK_SIZE)
        return -EINVAL;

    err = skcipher_walk_virt(&walk, req, WC_LINUXKM_XTS_WALK_ATOMIC);

    if (unlikely(err)) {
        pr_err("%s: skcipher_walk_virt failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        return err;
    }

#if WC_LINUXKM_XTS_SVR_BATCH > 0
    if (SAVE_VECTOR_REGISTERS2() == 0) {
        svr_batch_left = WC_LINUXKM_XTS_SVR_BATCH;
        /* all returns henceforth must be via the out: label. */
    }
    /* else on failure, proceed unbatched -- per-call SVRs still work (or C
     * fallback engages).
     */
#endif

    if (walk.nbytes == walk.total) {
        err = wc_AesXtsEncrypt(ctx->aesXts, walk.dst.virt.addr,
                               walk.src.virt.addr, walk.nbytes, walk.iv, walk.ivsize);

        if (unlikely(err)) {
            pr_err("%s: wc_AesXtsEncrypt failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }

        err = skcipher_walk_done(&walk, 0);

    } else {
        int tail = req->cryptlen % WC_AES_BLOCK_SIZE;
        struct skcipher_request subreq;
        struct XtsAesStreamData stream;

        if (tail > 0) {
            int blocks = DIV_ROUND_UP(req->cryptlen, WC_AES_BLOCK_SIZE) - 2;

            (void)skcipher_walk_done(&walk, -ECANCELED);

            skcipher_request_set_tfm(&subreq, tfm);
            skcipher_request_set_callback(&subreq,
#if WC_LINUXKM_XTS_SVR_BATCH > 0
                                          skcipher_request_flags(req) & ~CRYPTO_TFM_REQ_MAY_SLEEP,
#else
                                          skcipher_request_flags(req),
#endif
                                          NULL, NULL);
            skcipher_request_set_crypt(&subreq, req->src, req->dst,
                                       blocks * WC_AES_BLOCK_SIZE, req->iv);
            req = &subreq;

            err = skcipher_walk_virt(&walk, req, WC_LINUXKM_XTS_WALK_ATOMIC);
            if (!walk.nbytes) {
                if (! err)
                    err = -EINVAL;
                goto out;
            }
        } else {
            tail = 0;
        }

        err = wc_AesXtsEncryptInit(ctx->aesXts, walk.iv, walk.ivsize, &stream);

        if (unlikely(err)) {
            pr_err("%s: wc_AesXtsEncryptInit failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }

        while ((nbytes = walk.nbytes) != 0) {
            /* if this isn't the final call, pass block-aligned data to prevent
             * end-of-message ciphertext stealing.
             */
            if (nbytes < walk.total)
                nbytes &= ~(WC_AES_BLOCK_SIZE - 1);

#if WC_LINUXKM_XTS_SVR_BATCH > 0
            if (svr_batch_left == 0) {
                if (SAVE_VECTOR_REGISTERS2() == 0)
                    svr_batch_left = WC_LINUXKM_XTS_SVR_BATCH;
                /* else on failure, proceed unbatched -- per-Update SVRs still
                 * work (or C fallback engages).
                 */
            }
#endif
            if (nbytes & ((unsigned int)WC_AES_BLOCK_SIZE - 1U))
                err = wc_AesXtsEncryptFinal(ctx->aesXts, walk.dst.virt.addr,
                                            walk.src.virt.addr, nbytes,
                                            &stream);
            else
                err = wc_AesXtsEncryptUpdate(ctx->aesXts, walk.dst.virt.addr,
                                             walk.src.virt.addr, nbytes,
                                             &stream);

            if (unlikely(err)) {
                pr_err("%s: wc_AesXtsEncryptUpdate failed: %d\n",
                       crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
                err = lkcapi_wc_errno(err, -EINVAL);
                goto out;
            }

            err = skcipher_walk_done(&walk, walk.nbytes - nbytes);

            if (unlikely(err)) {
                pr_err("%s: skcipher_walk_done failed: %d\n",
                       crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
                goto out;
            }

#if WC_LINUXKM_XTS_SVR_BATCH > 0
            if (svr_batch_left) {
                svr_batch_left = (nbytes >= svr_batch_left) ? 0 : svr_batch_left - nbytes;
                if (svr_batch_left == 0)
                    RESTORE_VECTOR_REGISTERS();
            }
#endif
        }

        if (unlikely(tail > 0)) {
            struct scatterlist sg_src[2], sg_dst[2];
            struct scatterlist *src, *dst;

            dst = src = scatterwalk_ffwd(sg_src, req->src, req->cryptlen);
            if (req->dst != req->src)
                dst = scatterwalk_ffwd(sg_dst, req->dst, req->cryptlen);

            skcipher_request_set_crypt(req, src, dst, WC_AES_BLOCK_SIZE + tail,
                                       req->iv);

            err = skcipher_walk_virt(&walk, &subreq, WC_LINUXKM_XTS_WALK_ATOMIC);
            if (err)
                goto out;

            err = wc_AesXtsEncryptFinal(ctx->aesXts, walk.dst.virt.addr,
                                         walk.src.virt.addr, walk.nbytes,
                                         &stream);

            if (unlikely(err)) {
                pr_err("%s: wc_AesXtsEncryptFinal failed: %d\n",
                       crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
                err = lkcapi_wc_errno(err, -EINVAL);
                goto out;
            }

            err = skcipher_walk_done(&walk, 0);
        } else if (! (stream.bytes_crypted_with_this_tweak & ((word32)WC_AES_BLOCK_SIZE - 1U))) {
            err = wc_AesXtsEncryptFinal(ctx->aesXts, NULL, NULL, 0, &stream);
            if (unlikely(err)) {
                pr_err("%s: wc_AesXtsEncryptFinal failed: %d\n",
                       crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
                err = lkcapi_wc_errno(err, -EINVAL);
            }
        }
    }

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesXtsEncrypt: err %d, cryptlen %d\n", err,
            req->cryptlen);
    #endif /* WOLFKM_DEBUG_AES */

out:

#if WC_LINUXKM_XTS_SVR_BATCH > 0
    if (svr_batch_left)
        RESTORE_VECTOR_REGISTERS();
#endif

    if (err && walk.nbytes)
        (void)skcipher_walk_done(&walk, err);

    return err;
}

static int km_AesXtsDecrypt(struct skcipher_request *req)
{
    int                      err;
    struct crypto_skcipher * tfm = NULL;
    struct km_AesXtsCtx *    ctx = NULL;
    struct skcipher_walk     walk;
    unsigned int             nbytes = 0;
#if WC_LINUXKM_XTS_SVR_BATCH > 0
    unsigned int svr_batch_left = 0;
#endif

    tfm = crypto_skcipher_reqtfm(req);
    ctx = crypto_skcipher_ctx(tfm);

    if (req->cryptlen < WC_AES_BLOCK_SIZE)
        return -EINVAL;

    err = skcipher_walk_virt(&walk, req, WC_LINUXKM_XTS_WALK_ATOMIC);

    if (unlikely(err)) {
        pr_err("%s: skcipher_walk_virt failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        return err;
    }

#if WC_LINUXKM_XTS_SVR_BATCH > 0
    if (SAVE_VECTOR_REGISTERS2() == 0) {
        svr_batch_left = WC_LINUXKM_XTS_SVR_BATCH;
        /* all returns henceforth must be via the out: label. */
    }
    /* else on failure, proceed unbatched -- per-call SVRs still work (or C
     * fallback engages).
     */
#endif

    if (walk.nbytes == walk.total) {
        err = wc_AesXtsDecrypt(ctx->aesXts,
                               walk.dst.virt.addr, walk.src.virt.addr,
                               walk.nbytes, walk.iv, walk.ivsize);

        if (unlikely(err)) {
            pr_err("%s: wc_AesXtsDecrypt failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }

        err = skcipher_walk_done(&walk, 0);
    } else {
        int tail = req->cryptlen % WC_AES_BLOCK_SIZE;
        struct skcipher_request subreq;
        struct XtsAesStreamData stream;

        if (unlikely(tail > 0)) {
            int blocks = DIV_ROUND_UP(req->cryptlen, WC_AES_BLOCK_SIZE) - 2;

            (void)skcipher_walk_done(&walk, -ECANCELED);

            skcipher_request_set_tfm(&subreq, tfm);
            skcipher_request_set_callback(
                &subreq,
#if WC_LINUXKM_XTS_SVR_BATCH > 0
                skcipher_request_flags(req) & ~CRYPTO_TFM_REQ_MAY_SLEEP,
#else
                skcipher_request_flags(req),
#endif
                NULL, NULL);
            skcipher_request_set_crypt(&subreq, req->src, req->dst,
                                       blocks * WC_AES_BLOCK_SIZE, req->iv);
            req = &subreq;

            err = skcipher_walk_virt(&walk, req, WC_LINUXKM_XTS_WALK_ATOMIC);
            if (!walk.nbytes) {
                if (! err)
                    err = -EINVAL;
                goto out;
            }
        } else {
            tail = 0;
        }

        err = wc_AesXtsDecryptInit(ctx->aesXts, walk.iv, walk.ivsize, &stream);

        if (unlikely(err)) {
            pr_err("%s: wc_AesXtsDecryptInit failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }

        while ((nbytes = walk.nbytes) != 0) {
            /* if this isn't the final call, pass block-aligned data to prevent
             * end-of-message ciphertext stealing.
             */
            if (nbytes < walk.total)
                nbytes &= ~(WC_AES_BLOCK_SIZE - 1);

#if WC_LINUXKM_XTS_SVR_BATCH > 0
            if (svr_batch_left == 0) {
                if (SAVE_VECTOR_REGISTERS2() == 0)
                    svr_batch_left = WC_LINUXKM_XTS_SVR_BATCH;
                /* else on failure, continue unbatched -- per-Update SVRs still
                 * work (or C fallback engages). */
            }
#endif
            if (nbytes & ((unsigned int)WC_AES_BLOCK_SIZE - 1U))
                err = wc_AesXtsDecryptFinal(ctx->aesXts, walk.dst.virt.addr,
                                            walk.src.virt.addr, nbytes,
                                            &stream);
            else
                err = wc_AesXtsDecryptUpdate(ctx->aesXts, walk.dst.virt.addr,
                                             walk.src.virt.addr, nbytes,
                                             &stream);

            if (unlikely(err)) {
                pr_err("%s: wc_AesXtsDecryptUpdate failed: %d\n",
                       crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
                err = lkcapi_wc_errno(err, -EINVAL);
                goto out;
            }

            err = skcipher_walk_done(&walk, walk.nbytes - nbytes);

            if (unlikely(err)) {
                pr_err("%s: skcipher_walk_done failed: %d\n",
                       crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
                goto out;
            }

#if WC_LINUXKM_XTS_SVR_BATCH > 0
            if (svr_batch_left) {
                svr_batch_left = (nbytes >= svr_batch_left) ? 0 : svr_batch_left - nbytes;
                if (svr_batch_left == 0)
                    RESTORE_VECTOR_REGISTERS();
            }
#endif
        }

        if (unlikely(tail > 0)) {
            struct scatterlist sg_src[2], sg_dst[2];
            struct scatterlist *src, *dst;

            dst = src = scatterwalk_ffwd(sg_src, req->src, req->cryptlen);
            if (req->dst != req->src)
                dst = scatterwalk_ffwd(sg_dst, req->dst, req->cryptlen);

            skcipher_request_set_crypt(req, src, dst, WC_AES_BLOCK_SIZE + tail,
                                       req->iv);

            err = skcipher_walk_virt(&walk, &subreq, WC_LINUXKM_XTS_WALK_ATOMIC);
            if (err)
                goto out;

            err = wc_AesXtsDecryptFinal(ctx->aesXts, walk.dst.virt.addr,
                                         walk.src.virt.addr, walk.nbytes,
                                         &stream);

            if (unlikely(err)) {
                pr_err("%s: wc_AesXtsDecryptFinal failed: %d\n",
                       crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
                err = lkcapi_wc_errno(err, -EINVAL);
                goto out;
            }

            err = skcipher_walk_done(&walk, 0);
        } else if (! (stream.bytes_crypted_with_this_tweak & ((word32)WC_AES_BLOCK_SIZE - 1U))) {
            err = wc_AesXtsDecryptFinal(ctx->aesXts, NULL, NULL, 0, &stream);
            if (unlikely(err)) {
                pr_err("%s: wc_AesXtsDecryptFinal failed: %d\n",
                       crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
                err = lkcapi_wc_errno(err, -EINVAL);
            }
        }
    }

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesXtsDecrypt: err %d, cryptlen %d\n", err,
            req->cryptlen);
    #endif /* WOLFKM_DEBUG_AES */

out:

#if WC_LINUXKM_XTS_SVR_BATCH > 0
    if (svr_batch_left)
        RESTORE_VECTOR_REGISTERS();
#endif

    if (err && walk.nbytes)
        (void)skcipher_walk_done(&walk, err);

    return err;
}

#ifdef WC_LKCAPI_FIPS_AES_XTS_UPDATE_UNWRAPPED
    #define wc_AesXtsDecryptUpdate wc_AesXtsDecryptUpdate_fips
    #define wc_AesXtsEncryptUpdate wc_AesXtsEncryptUpdate_fips
    #undef WC_LKCAPI_FIPS_AES_XTS_UPDATE_UNWRAPPED
#endif

static struct skcipher_alg xtsAesAlg = {
    .base.cra_name          = WOLFKM_AESXTS_NAME,
    .base.cra_driver_name   = WOLFKM_AESXTS_DRIVER,
    .base.cra_priority      = WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
    .base.cra_blocksize     = WC_AES_BLOCK_SIZE,
    .base.cra_ctxsize       = sizeof(struct km_AesXtsCtx),
    .base.cra_module        = THIS_MODULE,

    .min_keysize            = 2 * AES_128_KEY_SIZE,
    .max_keysize            = 2 * AES_256_KEY_SIZE,
    .ivsize                 = WC_AES_BLOCK_SIZE,
    .walksize               = 2 * WC_AES_BLOCK_SIZE,
    .init                   = km_AesXtsInit,
    .exit                   = km_AesXtsExit,
    .setkey                 = km_AesXtsSetKey,
    .encrypt                = km_AesXtsEncrypt,
    .decrypt                = km_AesXtsDecrypt
};

#endif /* !WC_LINUXKM_AESXTS_BLKCIPHER_SHIM */

static int xtsAesAlg_loaded = 0;

#endif /* LINUXKM_LKCAPI_REGISTER_AESXTS */

#ifdef LINUXKM_LKCAPI_REGISTER_AESCTR

static int km_AesCtrInit(struct crypto_skcipher *tfm)
{
    struct km_AesCtx * ctx = crypto_skcipher_ctx(tfm);
    return km_AesInitCommon(ctx, WOLFKM_AESCTR_DRIVER, 0);
}

static int km_AesCtrSetKey(struct crypto_skcipher *tfm, const u8 *in_key,
                          unsigned int key_len)
{
    struct km_AesCtx * ctx = crypto_skcipher_ctx(tfm);
    return km_AesSetKeyCommon(ctx, in_key, key_len, WOLFKM_AESCTR_DRIVER);
}

static int km_AesCtrEncrypt(struct skcipher_request *req)
{
    struct crypto_skcipher * tfm = NULL;
    struct km_AesCtx *       ctx = NULL;
    struct skcipher_walk     walk;
    int                      err;
    Aes                      *aes_copy = NULL;

    tfm = crypto_skcipher_reqtfm(req);
    ctx = crypto_skcipher_ctx(tfm);

    err = km_AesGet(ctx, 0 /* decrypt_p */, 1 /* copy_p */, req->base.flags, &aes_copy);
    if (unlikely(err)) {
        return err;
    }

    err = skcipher_walk_virt(&walk, req, false);

    if (unlikely(err)) {
        pr_err("%s: skcipher_walk_virt failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        goto out_nowalk;
    }

    err = wc_AesSetIV(aes_copy, walk.iv);

    if (unlikely(err)) {
        pr_err("%s: wc_AesSetIV failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        err = lkcapi_wc_errno(err, -EINVAL);
        goto out;
    }

    while (walk.nbytes != 0) {
        err = wc_AesCtrEncrypt(aes_copy, walk.dst.virt.addr,
                               walk.src.virt.addr, walk.nbytes);

        if (unlikely(err)) {
            pr_err("%s: wc_AesCtrEncrypt failed %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }

        err = skcipher_walk_done(&walk, 0);

        if (unlikely(err)) {
            pr_err("%s: skcipher_walk_done failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
            goto out;
        }
    }

    /* copy iv from wolfCrypt back to walk.iv */
    XMEMCPY(walk.iv, aes_copy->reg, WC_AES_BLOCK_SIZE);

out:

    if (err && walk.nbytes)
        (void)skcipher_walk_done(&walk, err);

out_nowalk:

    km_AesFree(&aes_copy);

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesCtrEncrypt: err %d, cryptlen %d\n", err,
            req->cryptlen);
    #endif /* WOLFKM_DEBUG_AES */

    return err;
}

static int km_AesCtrDecrypt(struct skcipher_request *req)
{
    struct crypto_skcipher * tfm = NULL;
    struct km_AesCtx *       ctx = NULL;
    struct skcipher_walk     walk;
    int                      err;
    Aes                      *aes_copy = NULL;

    tfm = crypto_skcipher_reqtfm(req);
    ctx = crypto_skcipher_ctx(tfm);

    /* CTR uses the same schedule for encrypt and decrypt. */
    err = km_AesGet(ctx, 0 /* decrypt_p */, 1 /* copy_p */, req->base.flags, &aes_copy);
    if (unlikely(err)) {
        return err;
    }

    err = skcipher_walk_virt(&walk, req, false);

    if (unlikely(err)) {
        pr_err("%s: skcipher_walk_virt failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        goto out_nowalk;
    }

    err = wc_AesSetIV(aes_copy, walk.iv);

    if (unlikely(err)) {
        if (! disable_setkey_warnings)
            pr_err("%s: wc_AesSetIV failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        err = lkcapi_wc_errno(err, -EINVAL);
        goto out;
    }

    while (walk.nbytes != 0) {
        /* CTR uses the same function for encrypt and decrypt. */
        err = wc_AesCtrEncrypt(aes_copy, walk.dst.virt.addr,
                               walk.src.virt.addr, walk.nbytes);

        if (unlikely(err)) {
            pr_err("%s: wc_AesCtrDecrypt failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }

        err = skcipher_walk_done(&walk, 0);

        if (unlikely(err)) {
            pr_err("%s: skcipher_walk_done failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
            goto out;
        }
    }

    /* copy iv from wolfCrypt back to walk.iv */
    XMEMCPY(walk.iv, aes_copy->reg, WC_AES_BLOCK_SIZE);

out:

    if (err && walk.nbytes)
        (void)skcipher_walk_done(&walk, err);

out_nowalk:

    km_AesFree(&aes_copy);

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesCtrDecrypt: err %d, cryptlen %d\n", err,
            req->cryptlen);
    #endif /* WOLFKM_DEBUG_AES */

    return err;
}

static struct skcipher_alg ctrAesAlg = {
    .base.cra_name        = WOLFKM_AESCTR_NAME,
    .base.cra_driver_name = WOLFKM_AESCTR_DRIVER,
    .base.cra_priority    = WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
    .base.cra_blocksize   = 1,
    .base.cra_ctxsize     = sizeof(struct km_AesCtx),
    .base.cra_module      = THIS_MODULE,
    .init                 = km_AesCtrInit,
    .exit                 = km_AesExit,
    .min_keysize          = AES_128_KEY_SIZE,
    .max_keysize          = AES_256_KEY_SIZE,
    .ivsize               = WC_AES_BLOCK_SIZE,
    .setkey               = km_AesCtrSetKey,
    .encrypt              = km_AesCtrEncrypt,
    .decrypt              = km_AesCtrDecrypt,
};
static int ctrAesAlg_loaded = 0;

#endif /* LINUXKM_LKCAPI_REGISTER_AESCTR */

#ifdef LINUXKM_LKCAPI_REGISTER_AESOFB

static int km_AesOfbInit(struct crypto_skcipher *tfm)
{
    struct km_AesCtx * ctx = crypto_skcipher_ctx(tfm);
    return km_AesInitCommon(ctx, WOLFKM_AESOFB_DRIVER, 0);
}

static int km_AesOfbSetKey(struct crypto_skcipher *tfm, const u8 *in_key,
                          unsigned int key_len)
{
    struct km_AesCtx * ctx = crypto_skcipher_ctx(tfm);
    return km_AesSetKeyCommon(ctx, in_key, key_len, WOLFKM_AESOFB_DRIVER);
}

static int km_AesOfbEncrypt(struct skcipher_request *req)
{
    struct crypto_skcipher * tfm = NULL;
    struct km_AesCtx *       ctx = NULL;
    struct skcipher_walk     walk;
    int                      err;
    Aes                      *aes_copy = NULL;

    tfm = crypto_skcipher_reqtfm(req);
    ctx = crypto_skcipher_ctx(tfm);

    err = km_AesGet(ctx, 0 /* decrypt_p */, 1 /* copy_p */, req->base.flags, &aes_copy);
    if (unlikely(err)) {
        return err;
    }

    err = skcipher_walk_virt(&walk, req, false);

    if (unlikely(err)) {
        pr_err("%s: skcipher_walk_virt failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        goto out_nowalk;
    }

    err = wc_AesSetIV(aes_copy, walk.iv);

    if (unlikely(err)) {
        pr_err("%s: wc_AesSetIV failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        err = lkcapi_wc_errno(err, -EINVAL);
        goto out;
    }

    while (walk.nbytes != 0) {
        err = wc_AesOfbEncrypt(aes_copy, walk.dst.virt.addr,
                               walk.src.virt.addr, walk.nbytes);

        if (unlikely(err)) {
            pr_err("%s: wc_AesOfbEncrypt failed %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }

        err = skcipher_walk_done(&walk, 0);

        if (unlikely(err)) {
            pr_err("%s: skcipher_walk_done failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
            goto out;
        }
    }

    /* copy iv from wolfCrypt back to walk.iv */
    XMEMCPY(walk.iv, aes_copy->reg, WC_AES_BLOCK_SIZE);

out:

    if (err && walk.nbytes)
        (void)skcipher_walk_done(&walk, err);

out_nowalk:

    km_AesFree(&aes_copy);

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesOfbEncrypt: err %d, cryptlen %d\n", err,
            req->cryptlen);
    #endif /* WOLFKM_DEBUG_AES */

    return err;
}

static int km_AesOfbDecrypt(struct skcipher_request *req)
{
    struct crypto_skcipher * tfm = NULL;
    struct km_AesCtx *       ctx = NULL;
    struct skcipher_walk     walk;
    int                      err;
    Aes                      *aes_copy = NULL;

    tfm = crypto_skcipher_reqtfm(req);
    ctx = crypto_skcipher_ctx(tfm);

    /* OFB uses the same schedule for encrypt and decrypt. */
    err = km_AesGet(ctx, 0 /* decrypt_p */, 1 /* copy_p */, req->base.flags, &aes_copy);
    if (unlikely(err)) {
        return err;
    }

    err = skcipher_walk_virt(&walk, req, false);

    if (unlikely(err)) {
        pr_err("%s: skcipher_walk_virt failed: %d\n",
               crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        goto out_nowalk;
    }

    err = wc_AesSetIV(aes_copy, walk.iv);

    if (unlikely(err)) {
        if (! disable_setkey_warnings)
            pr_err("%s: wc_AesSetIV failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
        err = lkcapi_wc_errno(err, -EINVAL);
        goto out;
    }

    while (walk.nbytes != 0) {
        err = wc_AesOfbDecrypt(aes_copy, walk.dst.virt.addr,
                               walk.src.virt.addr, walk.nbytes);

        if (unlikely(err)) {
            pr_err("%s: wc_AesOfbDecrypt failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }

        err = skcipher_walk_done(&walk, 0);

        if (unlikely(err)) {
            pr_err("%s: skcipher_walk_done failed: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), err);
            goto out;
        }
    }

    /* copy iv from wolfCrypt back to walk.iv */
    XMEMCPY(walk.iv, aes_copy->reg, WC_AES_BLOCK_SIZE);

out:

    if (err && walk.nbytes)
        (void)skcipher_walk_done(&walk, err);

out_nowalk:

    km_AesFree(&aes_copy);

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesOfbDecrypt: err %d, cryptlen %d\n", err,
            req->cryptlen);
    #endif /* WOLFKM_DEBUG_AES */

    return err;
}

static struct skcipher_alg ofbAesAlg = {
    .base.cra_name        = WOLFKM_AESOFB_NAME,
    .base.cra_driver_name = WOLFKM_AESOFB_DRIVER,
    .base.cra_priority    = WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
    .base.cra_blocksize   = 1,
    .base.cra_ctxsize     = sizeof(struct km_AesCtx),
    .base.cra_module      = THIS_MODULE,
    .init                 = km_AesOfbInit,
    .exit                 = km_AesExit,
    .min_keysize          = AES_128_KEY_SIZE,
    .max_keysize          = AES_256_KEY_SIZE,
    .ivsize               = WC_AES_BLOCK_SIZE,
    .setkey               = km_AesOfbSetKey,
    .encrypt              = km_AesOfbEncrypt,
    .decrypt              = km_AesOfbDecrypt,
};
static int ofbAesAlg_loaded = 0;

#endif /* LINUXKM_LKCAPI_REGISTER_AESOFB */

#ifdef LINUXKM_LKCAPI_REGISTER_AESECB

static int km_AesEcbInit(struct crypto_skcipher *tfm)
{
    struct km_AesCtx * ctx = crypto_skcipher_ctx(tfm);
    return km_AesInitCommon(ctx, WOLFKM_AESECB_DRIVER, 1);
}

static int km_AesEcbSetKey(struct crypto_skcipher *tfm, const u8 *in_key,
                          unsigned int key_len)
{
    struct km_AesCtx * ctx = crypto_skcipher_ctx(tfm);
    return km_AesSetKeyCommon(ctx, in_key, key_len, WOLFKM_AESECB_DRIVER);
}

static int km_AesEcbEncrypt(struct skcipher_request *req)
{
    struct crypto_skcipher * tfm = NULL;
    struct km_AesCtx *       ctx = NULL;
    struct skcipher_walk     walk;
    unsigned int             nbytes = 0;
    int                      err;
    Aes                     *aes = NULL;

    tfm = crypto_skcipher_reqtfm(req);
    ctx = crypto_skcipher_ctx(tfm);

    err = km_AesGet(ctx, 0 /* decrypt_p */, WC_LINUXKM_ECB_COPY_P /* copy_p */,
                    req->base.flags, &aes);
    if (unlikely(err)) {
        return err;
    }

    err = skcipher_walk_virt(&walk, req, false);

    if (unlikely(err)) {
        goto out_nowalk;
    }

    while ((nbytes = walk.nbytes) != 0) {
        err = wc_AesEcbEncrypt(aes, walk.dst.virt.addr, walk.src.virt.addr,
                               nbytes & (~(WC_AES_BLOCK_SIZE - 1)));

        if (unlikely(err)) {
            pr_err("%s: wc_AesEcbEncrypt failed for %u bytes: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), nbytes, err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }

        nbytes &= WC_AES_BLOCK_SIZE - 1;
        err = skcipher_walk_done(&walk, nbytes);
    }

out:

    if (err && walk.nbytes)
        (void)skcipher_walk_done(&walk, err);

out_nowalk:

#if WC_LINUXKM_ECB_COPY_P
    km_AesFree(&aes);
#endif

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesEcbEncrypt: err %d, cryptlen %d\n", err,
            req->cryptlen);
    #endif /* WOLFKM_DEBUG_AES */

    return err;
}

static int km_AesEcbDecrypt(struct skcipher_request *req)
{
    struct crypto_skcipher * tfm = NULL;
    struct km_AesCtx *       ctx = NULL;
    struct skcipher_walk     walk;
    unsigned int             nbytes = 0;
    int                      err;
    Aes                     *aes = NULL;

    tfm = crypto_skcipher_reqtfm(req);
    ctx = crypto_skcipher_ctx(tfm);

    err = km_AesGet(ctx, 1 /* decrypt_p */, WC_LINUXKM_ECB_COPY_P /* copy_p */,
                    req->base.flags, &aes);
    if (unlikely(err)) {
        return err;
    }

    err = skcipher_walk_virt(&walk, req, false);

    if (unlikely(err)) {
        goto out_nowalk;
    }

    while ((nbytes = walk.nbytes) != 0) {
        err = wc_AesEcbDecrypt(aes, walk.dst.virt.addr, walk.src.virt.addr,
                               nbytes & (~(WC_AES_BLOCK_SIZE - 1)));

        if (unlikely(err)) {
            pr_err("%s: wc_AesEcbDecrypt failed for %u bytes: %d\n",
                   crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm)), nbytes, err);
            err = lkcapi_wc_errno(err, -EINVAL);
            goto out;
        }

        nbytes &= WC_AES_BLOCK_SIZE - 1;
        err = skcipher_walk_done(&walk, nbytes);
    }

out:

    if (err && walk.nbytes)
        (void)skcipher_walk_done(&walk, err);

out_nowalk:

#if WC_LINUXKM_ECB_COPY_P
    km_AesFree(&aes);
#endif

    #ifdef WOLFKM_DEBUG_AES
    pr_info("info: exiting km_AesEcbDecrypt: err %d, cryptlen %d\n", err,
            req->cryptlen);
    #endif /* WOLFKM_DEBUG_AES */

    return err;
}

static struct skcipher_alg ecbAesAlg = {
    .base.cra_name        = WOLFKM_AESECB_NAME,
    .base.cra_driver_name = WOLFKM_AESECB_DRIVER,
    .base.cra_priority    = WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
    .base.cra_blocksize   = WC_AES_BLOCK_SIZE,
    .base.cra_ctxsize     = sizeof(struct km_AesCtx),
    .base.cra_module      = THIS_MODULE,
    .init                 = km_AesEcbInit,
    .exit                 = km_AesExit,
    .min_keysize          = AES_128_KEY_SIZE,
    .max_keysize          = AES_256_KEY_SIZE,
    .ivsize               = 0,
    .setkey               = km_AesEcbSetKey,
    .encrypt              = km_AesEcbEncrypt,
    .decrypt              = km_AesEcbDecrypt,
};
static int ecbAesAlg_loaded = 0;

#endif /* LINUXKM_LKCAPI_REGISTER_AESECB */

/* cipher tests, cribbed from test.c, with supplementary LKCAPI tests: */

#ifdef LINUXKM_LKCAPI_REGISTER_AESCBC

static int linuxkm_test_aescbc(void)
{
    int    ret = 0;
    struct crypto_skcipher *  tfm = NULL;
    struct skcipher_request * req = NULL;
    struct scatterlist        src, dst;
    Aes    *aes;
    int    aes_inited = 0;
    static const byte key32[] =
    {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    static const byte p_vector[] =
    /* Now is the time for all good men w/o trailing 0 */
    {
        0x4e,0x6f,0x77,0x20,0x69,0x73,0x20,0x74,
        0x68,0x65,0x20,0x74,0x69,0x6d,0x65,0x20,
        0x66,0x6f,0x72,0x20,0x61,0x6c,0x6c,0x20,
        0x67,0x6f,0x6f,0x64,0x20,0x6d,0x65,0x6e
    };
    static const byte iv[] = "1234567890abcdef";

    static const byte c_vector[] =
    {
        0xd7,0xd6,0x04,0x5b,0x4d,0xc4,0x90,0xdf,
        0x4a,0x82,0xed,0x61,0x26,0x4e,0x23,0xb3,
        0xe4,0xb5,0x85,0x30,0x29,0x4c,0x9d,0xcf,
        0x73,0xc9,0x46,0xd1,0xaa,0xc8,0xcb,0x62
    };

    byte    iv_copy[sizeof(iv)];
    byte    enc[sizeof(p_vector)];
    byte    dec[sizeof(p_vector)];
    u8 *    enc2 = NULL;
    u8 *    dec2 = NULL;

    aes = (Aes *)malloc(sizeof(*aes));
    if (aes == NULL)
        return MEMORY_E;

    XMEMSET(enc, 0, sizeof(enc));
    XMEMSET(dec, 0, sizeof(enc));

    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (ret) {
        pr_err("wolfcrypt wc_AesInit failed with return code %d.\n", ret);
        goto test_cbc_end;
    }
    aes_inited = 1;

    ret = wc_AesSetKey(aes, key32, WC_AES_BLOCK_SIZE * 2, iv, AES_ENCRYPTION);
    if (ret) {
        pr_err("wolfcrypt wc_AesSetKey failed with return code %d\n", ret);
        goto test_cbc_end;
    }

    ret = wc_AesCbcEncrypt(aes, enc, p_vector, sizeof(p_vector));
    if (ret) {
        pr_err("wolfcrypt wc_AesCbcEncrypt failed with return code %d\n", ret);
        goto test_cbc_end;
    }

    if (XMEMCMP(enc, c_vector, sizeof(c_vector)) != 0) {
        pr_err("wolfcrypt wc_AesCbcEncrypt KAT mismatch\n");
        return LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
    }

    /* Re init for decrypt and set flag. */
    wc_AesFree(aes);
    aes_inited = 0;

    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (ret) {
        pr_err("wolfcrypt wc_AesInit failed with return code %d.\n", ret);
        goto test_cbc_end;
    }
    aes_inited = 1;

    ret = wc_AesSetKey(aes, key32, WC_AES_BLOCK_SIZE * 2, iv, AES_DECRYPTION);
    if (ret) {
        pr_err("wolfcrypt wc_AesSetKey failed with return code %d.\n", ret);
        goto test_cbc_end;
    }

    ret = wc_AesCbcDecrypt(aes, dec, enc, sizeof(p_vector));
    if (ret) {
        pr_err("wolfcrypt wc_AesCbcDecrypt failed with return code %d\n", ret);
        goto test_cbc_end;
    }

    ret = XMEMCMP(p_vector, dec, sizeof(p_vector));
    if (ret) {
        pr_err("error: p_vector and dec do not match: %d\n", ret);
        goto test_cbc_end;
    }

    /* now the kernel crypto part */
    enc2 = malloc(sizeof(p_vector));
    if (!enc2) {
        pr_err("error: malloc failed\n");
        ret = MEMORY_E;
        goto test_cbc_end;
    }

    dec2 = malloc(sizeof(p_vector));
    if (!dec2) {
        pr_err("error: malloc failed\n");
        ret = MEMORY_E;
        goto test_cbc_end;
    }

    XMEMCPY(dec2, p_vector, sizeof(p_vector));

    tfm = crypto_alloc_skcipher(WOLFKM_AESCBC_NAME, 0, 0);
    if (IS_ERR(tfm)) {
        pr_err("error: allocating AES skcipher algorithm %s failed: %d\n",
               WOLFKM_AESCBC_DRIVER, (int)PTR_ERR(tfm));
        tfm = NULL;
        goto test_cbc_end;
    }

#ifndef LINUXKM_LKCAPI_PRIORITY_ALLOW_MASKING
    {
        const char *driver_name =
            crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm));
        if (strcmp(driver_name, WOLFKM_AESCBC_DRIVER)) {
            pr_err("error: unexpected implementation for %s: %s (expected %s)\n",
                   WOLFKM_AESCBC_NAME, driver_name, WOLFKM_AESCBC_DRIVER);
            ret = -ENOENT;
            goto test_cbc_end;
        }
    }
#endif

    ret = crypto_skcipher_setkey(tfm, key32, WC_AES_BLOCK_SIZE * 2);
    if (ret) {
        pr_err("error: crypto_skcipher_setkey returned: %d\n", ret);
        goto test_cbc_end;
    }

    req = skcipher_request_alloc(tfm, GFP_KERNEL);
    if (! req) {
        ret = -ENOMEM;
        pr_err("error: allocating AES skcipher request %s failed.\n",
               WOLFKM_AESCBC_DRIVER);
        goto test_cbc_end;
    }

    sg_init_one(&src, dec2, sizeof(p_vector));
    sg_init_one(&dst, enc2, sizeof(p_vector));

    XMEMCPY(iv_copy, iv, sizeof(iv));
    skcipher_request_set_crypt(req, &src, &dst, sizeof(p_vector), iv_copy);

    ret = crypto_skcipher_encrypt(req);

    if (ret) {
        pr_err("error: crypto_skcipher_encrypt returned: %d\n", ret);
        goto test_cbc_end;
    }

    ret = XMEMCMP(enc, enc2, sizeof(p_vector));
    if (ret) {
        pr_err("error: enc and enc2 do not match: %d\n", ret);
        goto test_cbc_end;
    }

    XMEMSET(dec2, 0, sizeof(p_vector));
    sg_init_one(&src, enc2, sizeof(p_vector));
    sg_init_one(&dst, dec2, sizeof(p_vector));

    XMEMCPY(iv_copy, iv, sizeof(iv));
    skcipher_request_set_crypt(req, &src, &dst, sizeof(p_vector), iv_copy);

    ret = crypto_skcipher_decrypt(req);

    if (ret) {
        pr_err("ERROR: crypto_skcipher_decrypt returned %d\n", ret);
        goto test_cbc_end;
    }

    ret = XMEMCMP(dec, dec2, sizeof(p_vector));
    if (ret) {
        pr_err("error: dec and dec2 do not match: %d\n", ret);
        goto test_cbc_end;
    }

test_cbc_end:

    if (enc2) { free(enc2); }
    if (dec2) { free(dec2); }
    if (req) { skcipher_request_free(req); }
    if (tfm) { crypto_free_skcipher(tfm); }

    if (aes_inited)
        wc_AesFree(aes);
    free(aes);

    return ret;
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESCBC */

#ifdef LINUXKM_LKCAPI_REGISTER_AESCFB

static int linuxkm_test_aescfb(void)
{
    int    ret = 0;
    struct crypto_skcipher *  tfm = NULL;
    struct skcipher_request * req = NULL;
    struct scatterlist        src, dst;
    Aes    *aes;
    int    aes_inited = 0;
    static const byte key32[] =
    {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    static const byte p_vector[] =
    /* Now is the time for all good men w/o trailing 0 */
    {
        0x4e,0x6f,0x77,0x20,0x69,0x73,0x20,0x74,
        0x68,0x65,0x20,0x74,0x69,0x6d,0x65,0x20,
        0x66,0x6f,0x72,0x20,0x61,0x6c,0x6c,0x20,
        0x67,0x6f,0x6f,0x64,0x20,0x6d,0x65,0x6e
    };
    static const byte iv[] = "1234567890abcdef";
    static const byte c_vector[] =
    {
        0x56,0x35,0x3f,0xdd,0xde,0xa6,0x15,0x87,
        0x57,0xdc,0x34,0x62,0x9a,0x68,0x96,0x51,
        0xc7,0x09,0xb9,0x4e,0x47,0x6b,0x24,0x72,
        0x19,0x5a,0xdf,0x7e,0xba,0xa8,0x01,0xb6
    };
    byte    iv_copy[sizeof(iv)];
    byte    enc[sizeof(p_vector)];
    byte    dec[sizeof(p_vector)];
    u8 *    enc2 = NULL;
    u8 *    dec2 = NULL;

    aes = (Aes *)malloc(sizeof(*aes));
    if (aes == NULL)
        return MEMORY_E;

    ret = aes_cfb_test();
    if (ret) {
        wc_test_render_error_message("aes_cfb_test failed: ", ret);
        ret = WC_TEST_RET_DEC_EC(ret);
        goto test_cfb_end;
    }

    XMEMSET(enc, 0, sizeof(enc));
    XMEMSET(dec, 0, sizeof(enc));

    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (ret) {
        pr_err("wolfcrypt wc_AesInit failed with return code %d.\n", ret);
        goto test_cfb_end;
    }
    aes_inited = 1;

    ret = wc_AesSetKey(aes, key32, WC_AES_BLOCK_SIZE * 2, iv, AES_ENCRYPTION);
    if (ret) {
        pr_err("wolfcrypt wc_AesSetKey failed with return code %d\n", ret);
        goto test_cfb_end;
    }

    ret = wc_AesCfbEncrypt(aes, enc, p_vector, sizeof(p_vector));
    if (ret) {
        pr_err("wolfcrypt wc_AesCfbEncrypt failed with return code %d\n", ret);
        goto test_cfb_end;
    }

    if (XMEMCMP(enc, c_vector, sizeof(c_vector)) != 0) {
        pr_err("wolfcrypt wc_AesCfbEncrypt KAT mismatch\n");
        return LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
    }

    /* Re init for decrypt and set flag. */
    wc_AesFree(aes);
    aes_inited = 0;

    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (ret) {
        pr_err("wolfcrypt wc_AesInit failed with return code %d.\n", ret);
        goto test_cfb_end;
    }
    aes_inited = 1;

    ret = wc_AesSetKey(aes, key32, WC_AES_BLOCK_SIZE * 2, iv, AES_ENCRYPTION);
    if (ret) {
        pr_err("wolfcrypt wc_AesSetKey failed with return code %d.\n", ret);
        goto test_cfb_end;
    }

    ret = wc_AesCfbDecrypt(aes, dec, enc, sizeof(p_vector));
    if (ret) {
        pr_err("wolfcrypt wc_AesCfbDecrypt failed with return code %d\n", ret);
        goto test_cfb_end;
    }

    ret = XMEMCMP(p_vector, dec, sizeof(p_vector));
    if (ret) {
        pr_err("error: p_vector and dec do not match: %d\n", ret);
        goto test_cfb_end;
    }

    /* now the kernel crypto part */
    enc2 = malloc(sizeof(p_vector));
    if (!enc2) {
        pr_err("error: malloc failed\n");
        ret = MEMORY_E;
        goto test_cfb_end;
    }

    dec2 = malloc(sizeof(p_vector));
    if (!dec2) {
        pr_err("error: malloc failed\n");
        ret = MEMORY_E;
        goto test_cfb_end;
    }

    XMEMCPY(dec2, p_vector, sizeof(p_vector));

    tfm = crypto_alloc_skcipher(WOLFKM_AESCFB_NAME, 0, 0);
    if (IS_ERR(tfm)) {
        pr_err("error: allocating AES skcipher algorithm %s failed: %d\n",
               WOLFKM_AESCFB_DRIVER, (int)PTR_ERR(tfm));
        tfm = NULL;
        goto test_cfb_end;
    }

    ret = check_skcipher_driver_masking(tfm, WOLFKM_AESCFB_NAME, WOLFKM_AESCFB_DRIVER);
    if (ret)
        goto test_cfb_end;

    ret = crypto_skcipher_setkey(tfm, key32, WC_AES_BLOCK_SIZE * 2);
    if (ret) {
        pr_err("error: crypto_skcipher_setkey returned: %d\n", ret);
        goto test_cfb_end;
    }

    req = skcipher_request_alloc(tfm, GFP_KERNEL);
    if (! req) {
        ret = -ENOMEM;
        pr_err("error: allocating AES skcipher request %s failed.\n",
               WOLFKM_AESCFB_DRIVER);
        goto test_cfb_end;
    }

    sg_init_one(&src, dec2, sizeof(p_vector));
    sg_init_one(&dst, enc2, sizeof(p_vector));

    XMEMCPY(iv_copy, iv, sizeof(iv));
    skcipher_request_set_crypt(req, &src, &dst, sizeof(p_vector), iv_copy);

    ret = crypto_skcipher_encrypt(req);

    if (ret) {
        pr_err("error: crypto_skcipher_encrypt returned: %d\n", ret);
        goto test_cfb_end;
    }

    ret = XMEMCMP(enc, enc2, sizeof(p_vector));
    if (ret) {
        pr_err("error: enc and enc2 do not match: %d\n", ret);
        goto test_cfb_end;
    }

    XMEMSET(dec2, 0, sizeof(p_vector));
    sg_init_one(&src, enc2, sizeof(p_vector));
    sg_init_one(&dst, dec2, sizeof(p_vector));

    XMEMCPY(iv_copy, iv, sizeof(iv));
    skcipher_request_set_crypt(req, &src, &dst, sizeof(p_vector), iv_copy);

    ret = crypto_skcipher_decrypt(req);

    if (ret) {
        pr_err("error: crypto_skcipher_decrypt returned: %d\n", ret);
        goto test_cfb_end;
    }

    ret = XMEMCMP(dec, dec2, sizeof(p_vector));
    if (ret) {
        pr_err("error: dec and dec2 do not match: %d\n", ret);
        goto test_cfb_end;
    }

test_cfb_end:

    if (enc2) { free(enc2); }
    if (dec2) { free(dec2); }
    if (req) { skcipher_request_free(req); }
    if (tfm) { crypto_free_skcipher(tfm); }

    if (aes_inited)
        wc_AesFree(aes);
    free(aes);

    return ret;
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESCFB */

#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM

static int linuxkm_test_aesgcm(void)
{
#ifndef WOLFSSL_AESGCM_STREAM
    wc_test_ret_t ret = aesgcm_test();
    if (ret >= 0)
        return check_aead_driver_masking(NULL /* tfm */, WOLFKM_AESGCM_NAME, WOLFKM_AESGCM_DRIVER);
    else {
        wc_test_render_error_message("aesgcm_test failed: ", ret);
        return WC_TEST_RET_DEC_EC(ret);
    }
#else
    int     ret = 0;
    struct crypto_aead *  tfm = NULL;
    struct aead_request * req = NULL;
    struct scatterlist *  src = NULL;
    struct scatterlist *  dst = NULL;
    Aes    *aes;
    int    aes_inited = 0;
    static const byte key32[] =
    {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    static const byte p_vector[] =
    /* Now is the time for all w/o trailing 0 */
    {
        0x4e,0x6f,0x77,0x20,0x69,0x73,0x20,0x74,
        0x68,0x65,0x20,0x74,0x69,0x6d,0x65,0x20,
        0x66,0x6f,0x72,0x20,0x61,0x6c,0x6c,0x20
    };
    static const byte assoc[] =
    {
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
        0xab, 0xad, 0xda, 0xd2
    };
    static const byte ivstr[] = "1234567890ab";
    static const byte c_vector[] =
    {
        0x80,0xb9,0x00,0xdc,0x03,0xb8,0x0e,0xaa,
        0x98,0x09,0x75,0x01,0x40,0x09,0xb0,0xc3,
        0x7a,0xed,0x2c,0x2e,0x4d,0xe5,0xca,0x80
    };
    static const byte KAT_authTag[] =
    {
        0x8d,0xf5,0x76,0xae,0x53,0x20,0x5d,0x9c,
        0x01,0x64,0xcd,0xf2,0xec,0x7a,0x13,0x03
    };
    byte    enc[sizeof(p_vector)];
    byte    authTag[WC_AES_BLOCK_SIZE];
    byte    dec[sizeof(p_vector)];
    u8 *    assoc2 = NULL;
    u8 *    enc2 = NULL;
    u8 *    dec2 = NULL;
    u8 *    iv = NULL;
    size_t  encryptLen = sizeof(p_vector);
    size_t  decryptLen = sizeof(p_vector) + sizeof(authTag);

    /* Init stack variables. */
    XMEMSET(enc, 0, sizeof(p_vector));
    XMEMSET(dec, 0, sizeof(p_vector));
    XMEMSET(authTag, 0, WC_AES_BLOCK_SIZE);

    aes = (Aes *)malloc(sizeof(*aes));
    if (aes == NULL)
        return MEMORY_E;

    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (ret) {
        pr_err("error: wc_AesInit failed with return code %d.\n", ret);
        goto test_gcm_end;
    }
    aes_inited = 1;

    ret = wc_AesGcmInit(aes, key32, sizeof(key32)/sizeof(byte), ivstr,
                        GCM_NONCE_MID_SZ);
    if (ret) {
        pr_err("error: wc_AesGcmInit failed with return code %d.\n", ret);
        goto test_gcm_end;
    }

    ret = wc_AesGcmEncryptUpdate(aes, NULL, NULL, 0, assoc, sizeof(assoc));
    if (ret) {
        pr_err("error: wc_AesGcmEncryptUpdate failed with return code %d\n",
               ret);
        goto test_gcm_end;
    }

    ret = wc_AesGcmEncryptUpdate(aes, enc, p_vector, sizeof(p_vector), NULL, 0);
    if (ret) {
        pr_err("error: wc_AesGcmEncryptUpdate failed with return code %d\n",
               ret);
        goto test_gcm_end;
    }

    if (XMEMCMP(enc, c_vector, sizeof(c_vector)) != 0) {
        pr_err("wolfcrypt AES-GCM KAT mismatch on ciphertext\n");
        ret = LINUXKM_LKCAPI_AESGCM_KAT_MISMATCH_E;
        goto test_gcm_end;
    }

    ret = wc_AesGcmEncryptFinal(aes, authTag, WC_AES_BLOCK_SIZE);
    if (ret) {
        pr_err("error: wc_AesGcmEncryptFinal failed with return code %d\n",
               ret);
        goto test_gcm_end;
    }

    if (XMEMCMP(authTag, KAT_authTag, sizeof(KAT_authTag)) != 0) {
        pr_err("wolfcrypt AES-GCM KAT mismatch on authTag\n");
        ret = LINUXKM_LKCAPI_AESGCM_KAT_MISMATCH_E;
        goto test_gcm_end;
    }

    ret = wc_AesGcmInit(aes, key32, sizeof(key32)/sizeof(byte), ivstr,
                        GCM_NONCE_MID_SZ);
    if (ret) {
        pr_err("error: wc_AesGcmInit failed with return code %d.\n", ret);
        goto test_gcm_end;
    }

    ret = wc_AesGcmDecryptUpdate(aes, dec, enc, sizeof(p_vector),
                                 assoc, sizeof(assoc));
    if (ret) {
        pr_err("error: wc_AesGcmDecryptUpdate failed with return code %d\n",
               ret);
        goto test_gcm_end;
    }

    ret = wc_AesGcmDecryptFinal(aes, authTag, WC_AES_BLOCK_SIZE);
    if (ret) {
        pr_err("error: wc_AesGcmEncryptFinal failed with return code %d\n",
               ret);
        goto test_gcm_end;
    }

    ret = XMEMCMP(p_vector, dec, sizeof(p_vector));
    if (ret) {
        pr_err("error: gcm: p_vector and dec do not match: %d\n", ret);
        goto test_gcm_end;
    }

    /* now the kernel crypto part */
    assoc2 = malloc(sizeof(assoc));
    if (! assoc2) {
        pr_err("error: malloc failed\n");
        ret = MEMORY_E;
        goto test_gcm_end;
    }
    XMEMSET(assoc2, 0, sizeof(assoc));
    XMEMCPY(assoc2, assoc, sizeof(assoc));

    iv = malloc(WC_AES_BLOCK_SIZE);
    if (! iv) {
        pr_err("error: malloc failed\n");
        ret = MEMORY_E;
        goto test_gcm_end;
    }
    XMEMSET(iv, 0, WC_AES_BLOCK_SIZE);
    XMEMCPY(iv, ivstr, GCM_NONCE_MID_SZ);

    enc2 = malloc(decryptLen);
    if (! enc2) {
        pr_err("error: malloc failed\n");
        ret = MEMORY_E;
        goto test_gcm_end;
    }

    dec2 = malloc(decryptLen);
    if (! dec2) {
        pr_err("error: malloc failed\n");
        ret = MEMORY_E;
        goto test_gcm_end;
    }

    XMEMSET(enc2, 0, decryptLen);
    XMEMSET(dec2, 0, decryptLen);
    XMEMCPY(dec2, p_vector, sizeof(p_vector));

    tfm = crypto_alloc_aead(WOLFKM_AESGCM_NAME, 0, 0);
    if (IS_ERR(tfm)) {
        pr_err("error: allocating AES aead algorithm %s failed: %d\n",
               WOLFKM_AESGCM_DRIVER, (int)PTR_ERR(tfm));
        tfm = NULL;
        goto test_gcm_end;
    }

    ret = check_aead_driver_masking(tfm, WOLFKM_AESGCM_NAME, WOLFKM_AESGCM_DRIVER);
    if (ret)
        goto test_gcm_end;

    ret = crypto_aead_setkey(tfm, key32, WC_AES_BLOCK_SIZE * 2);
    if (ret) {
        pr_err("error: crypto_aead_setkey returned: %d\n", ret);
        goto test_gcm_end;
    }

    ret = crypto_aead_setauthsize(tfm, sizeof(authTag));
    if (ret) {
        pr_err("error: crypto_aead_setauthsize returned: %d\n", ret);
        goto test_gcm_end;
    }

    req = aead_request_alloc(tfm, GFP_KERNEL);
    if (! req) {
        ret = -ENOMEM;
        pr_err("error: allocating AES aead request %s failed.\n",
               WOLFKM_AESGCM_DRIVER);
        goto test_gcm_end;
    }

    src = malloc(sizeof(struct scatterlist) * 2);

    if (! src) {
        pr_err("error: malloc src failed.\n");
        ret = MEMORY_E;
        goto test_gcm_end;
    }

    dst = malloc(sizeof(struct scatterlist) * 2);

    if (! dst) {
        pr_err("error: malloc dst failed.\n");
        ret = MEMORY_E;
        goto test_gcm_end;
    }

    sg_init_table(src, 2);
    sg_set_buf(src, assoc2, sizeof(assoc));
    sg_set_buf(&src[1], dec2, sizeof(p_vector));

    sg_init_table(dst, 2);
    sg_set_buf(dst, assoc2, sizeof(assoc));
    sg_set_buf(&dst[1], enc2, (unsigned int)decryptLen);

    aead_request_set_callback(req, 0, NULL, NULL);
    aead_request_set_ad(req, sizeof(assoc));
    aead_request_set_crypt(req, src, dst, sizeof(p_vector), iv);

    ret = crypto_aead_encrypt(req);

    if (ret) {
        pr_err("error: crypto_aead_encrypt returned: %d\n", ret);
        goto test_gcm_end;
    }

    ret = XMEMCMP(enc, enc2, sizeof(p_vector));
    if (ret) {
        pr_err("error: enc and enc2 do not match: %d\n", ret);
        goto test_gcm_end;
    }

    ret = XMEMCMP(authTag, enc2 + encryptLen, sizeof(authTag));
    if (ret) {
        pr_err("error: authTags do not match: %d\n", ret);
        goto test_gcm_end;
    }

    /* Now decrypt crypto request. Reverse src and dst. */
    XMEMSET(dec2, 0, decryptLen);
    aead_request_set_ad(req, sizeof(assoc));
    aead_request_set_crypt(req, dst, src, (unsigned int)decryptLen, iv);

    ret = crypto_aead_decrypt(req);

    if (ret) {
        pr_err("error: crypto_aead_decrypt returned: %d\n", ret);
        goto test_gcm_end;
    }

    ret = XMEMCMP(dec, dec2, sizeof(p_vector));
    if (ret) {
        pr_err("error: dec and dec2 do not match: %d\n", ret);
        goto test_gcm_end;
    }

test_gcm_end:
    if (req) { aead_request_free(req); req = NULL; }
    if (tfm) { crypto_free_aead(tfm); tfm = NULL; }

    if (src) { free(src); src = NULL; }
    if (dst) { free(dst); dst = NULL; }

    if (dec2) { free(dec2); dec2 = NULL; }
    if (enc2) { free(enc2); enc2 = NULL; }

    if (assoc2) { free(assoc2); assoc2 = NULL; }
    if (iv) { free(iv); iv = NULL; }

    if (aes_inited)
        wc_AesFree(aes);
    free(aes);

    return ret;
#endif /* WOLFSSL_AESGCM_STREAM */
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESGCM */

#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106

static int linuxkm_test_aesgcm_rfc4106(void)
{
    wc_test_ret_t ret = aesgcm_test();
    if (ret >= 0)
        return check_aead_driver_masking(NULL /* tfm */, WOLFKM_AESGCM_RFC4106_NAME, WOLFKM_AESGCM_RFC4106_DRIVER);
    else {
        wc_test_render_error_message("aesgcm_test failed: ", ret);
        return WC_TEST_RET_DEC_EC(ret);
    }
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106 */

#if defined(LINUXKM_LKCAPI_REGISTER_AESCCM) || defined(LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309)

static int aesccm_test_once(void) {
    static int once = 0;
    static int ret;
    if (! once) {
        ret = aesccm_test();
        once = 1;
    }
    return ret;
}

#ifdef LINUXKM_LKCAPI_REGISTER_AESCCM

static int  linuxkm_test_aesccm(void) {
    return aesccm_test_once();
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESCCM */

#ifdef LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309

static int  linuxkm_test_aesccm_rfc4309(void) {
    return aesccm_test_once();
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309 */

#endif /* LINUXKM_LKCAPI_REGISTER_AESCCM || LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309 */

#ifdef LINUXKM_LKCAPI_REGISTER_AESXTS

/* test vectors from
 * http://csrc.nist.gov/groups/STM/cavp/block-cipher-modes.html
 */
#ifdef WOLFSSL_AES_128
static int aes_xts_128_test(void)
{
    XtsAes *aes = NULL;
    int aes_inited = 0;
    int ret = 0;
#define AES_XTS_128_TEST_BUF_SIZ (WC_AES_BLOCK_SIZE * 2 + 8)
    unsigned char *buf = NULL;
    unsigned char *cipher = NULL;
    u8 *    enc2 = NULL;
    u8 *    dec2 = NULL;
    struct scatterlist *  src = NULL;
    struct scatterlist *  dst = NULL;
    struct crypto_skcipher *tfm = NULL;
    struct skcipher_request *req = NULL;
    struct XtsAesStreamData stream;
    byte* large_input = NULL;

    /* 128 key tests */
    static const unsigned char k1[] = {
        0xa1, 0xb9, 0x0c, 0xba, 0x3f, 0x06, 0xac, 0x35,
        0x3b, 0x2c, 0x34, 0x38, 0x76, 0x08, 0x17, 0x62,
        0x09, 0x09, 0x23, 0x02, 0x6e, 0x91, 0x77, 0x18,
        0x15, 0xf2, 0x9d, 0xab, 0x01, 0x93, 0x2f, 0x2f
    };

    static const unsigned char i1[] = {
        0x4f, 0xae, 0xf7, 0x11, 0x7c, 0xda, 0x59, 0xc6,
        0x6e, 0x4b, 0x92, 0x01, 0x3e, 0x76, 0x8a, 0xd5
    };

    static const unsigned char p1[] = {
        0xeb, 0xab, 0xce, 0x95, 0xb1, 0x4d, 0x3c, 0x8d,
        0x6f, 0xb3, 0x50, 0x39, 0x07, 0x90, 0x31, 0x1c
    };

    /* plain text test of partial block is not from NIST test vector list */
    static const unsigned char pp[] = {
        0xeb, 0xab, 0xce, 0x95, 0xb1, 0x4d, 0x3c, 0x8d,
        0x6f, 0xb3, 0x50, 0x39, 0x07, 0x90, 0x31, 0x1c,
        0x6e, 0x4b, 0x92, 0x01, 0x3e, 0x76, 0x8a, 0xd5
    };

    static const unsigned char c1[] = {
        0x77, 0x8a, 0xe8, 0xb4, 0x3c, 0xb9, 0x8d, 0x5a,
        0x82, 0x50, 0x81, 0xd5, 0xbe, 0x47, 0x1c, 0x63
    };

    /* plain text test of partial block is not from NIST test vector list */
    static const unsigned char cp[] = {
        0x2b, 0xf7, 0x2c, 0xf3, 0xeb, 0x85, 0xef, 0x7b,
        0x0b, 0x76, 0xa0, 0xaa, 0xf3, 0x3f, 0x25, 0x8b,
        0x77, 0x8a, 0xe8, 0xb4, 0x3c, 0xb9, 0x8d, 0x5a
    };

    static const unsigned char k2[] = {
        0x39, 0x25, 0x79, 0x05, 0xdf, 0xcc, 0x77, 0x76,
        0x6c, 0x87, 0x0a, 0x80, 0x6a, 0x60, 0xe3, 0xc0,
        0x93, 0xd1, 0x2a, 0xcf, 0xcb, 0x51, 0x42, 0xfa,
        0x09, 0x69, 0x89, 0x62, 0x5b, 0x60, 0xdb, 0x16
    };

    static const unsigned char i2[] = {
        0x5c, 0xf7, 0x9d, 0xb6, 0xc5, 0xcd, 0x99, 0x1a,
        0x1c, 0x78, 0x81, 0x42, 0x24, 0x95, 0x1e, 0x84
    };

    static const unsigned char p2[] = {
        0xbd, 0xc5, 0x46, 0x8f, 0xbc, 0x8d, 0x50, 0xa1,
        0x0d, 0x1c, 0x85, 0x7f, 0x79, 0x1c, 0x5c, 0xba,
        0xb3, 0x81, 0x0d, 0x0d, 0x73, 0xcf, 0x8f, 0x20,
        0x46, 0xb1, 0xd1, 0x9e, 0x7d, 0x5d, 0x8a, 0x56
    };

    static const unsigned char c2[] = {
        0xd6, 0xbe, 0x04, 0x6d, 0x41, 0xf2, 0x3b, 0x5e,
        0xd7, 0x0b, 0x6b, 0x3d, 0x5c, 0x8e, 0x66, 0x23,
        0x2b, 0xe6, 0xb8, 0x07, 0xd4, 0xdc, 0xc6, 0x0e,
        0xff, 0x8d, 0xbc, 0x1d, 0x9f, 0x7f, 0xc8, 0x22
    };

    static const unsigned char k3[] = {
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x21,
    };
    static const unsigned char i3[] = {
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    };
    static const unsigned char p3[] = {
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0xff, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20
    };
    static const unsigned char c3[] = {
        0x39, 0x06, 0xE7, 0xF3, 0x33, 0x0B, 0x1B, 0x1D,
        0x2B, 0x11, 0xB0, 0xB7, 0xAF, 0x43, 0xB1, 0x8F,
        0xE6, 0xBE, 0x79, 0x34, 0xBD, 0x31, 0x64, 0x3D,
        0xA1, 0x16, 0xB5, 0xF0, 0x9B, 0x1D, 0x41, 0xF2,
        0x3F, 0xED, 0x11, 0x37, 0xCB, 0x4D, 0xAD, 0xA4
    };

    if ((aes = (XtsAes *)XMALLOC(sizeof(*aes), NULL, DYNAMIC_TYPE_AES))
        == NULL)
    {
        ret = MEMORY_E;
        goto out;
    }

    if ((buf = (unsigned char *)XMALLOC(AES_XTS_128_TEST_BUF_SIZ, NULL,
                                        DYNAMIC_TYPE_AES)) == NULL)
    {
        ret = MEMORY_E;
        goto out;
    }
    if ((cipher = (unsigned char *)XMALLOC(AES_XTS_128_TEST_BUF_SIZ, NULL,
                                           DYNAMIC_TYPE_AES)) == NULL)
    {
        ret = MEMORY_E;
        goto out;
    }

    XMEMSET(buf, 0, AES_XTS_128_TEST_BUF_SIZ);
    ret = wc_AesXtsInit(aes, NULL, INVALID_DEVID);
    if (ret != 0)
        goto out;
    else
        aes_inited = 1;

    ret = wc_AesXtsSetKeyNoInit(aes, k2, sizeof(k2), AES_ENCRYPTION);
    if (ret != 0)
        goto out;

    ret = wc_AesXtsEncrypt(aes, buf, p2, sizeof(p2), i2, sizeof(i2));
    if (ret != 0)
        goto out;
    if (XMEMCMP(c2, buf, sizeof(c2))) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

#if defined(DEBUG_VECTOR_REGISTER_ACCESS) && defined(WC_C_DYNAMIC_FALLBACK)
    WC_DEBUG_SET_VECTOR_REGISTERS_RETVAL(WC_NO_ERR_TRACE(SYSLIB_FAILED_E));
    ret = wc_AesXtsEncrypt(aes, buf, p2, sizeof(p2), i2, sizeof(i2));
    WC_DEBUG_SET_VECTOR_REGISTERS_RETVAL(0);
    if (ret != 0)
        goto out;
    if (XMEMCMP(c2, buf, sizeof(c2))) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }
#endif

    XMEMSET(buf, 0, AES_XTS_128_TEST_BUF_SIZ);

    ret = wc_AesXtsEncryptInit(aes, i2, sizeof(i2), &stream);
    if (ret != 0)
        goto out;
    ret = wc_AesXtsEncryptUpdate(aes, buf, p2, WC_AES_BLOCK_SIZE, &stream);
    if (ret != 0)
        goto out;
    ret = wc_AesXtsEncryptFinal(aes, buf + WC_AES_BLOCK_SIZE,
                                 p2 + WC_AES_BLOCK_SIZE,
                                 sizeof(p2) - WC_AES_BLOCK_SIZE, &stream);
    if (ret != 0)
        goto out;
    if (XMEMCMP(c2, buf, sizeof(c2))) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

    XMEMSET(buf, 0, AES_XTS_128_TEST_BUF_SIZ);

    ret = wc_AesXtsSetKeyNoInit(aes, k1, sizeof(k1), AES_ENCRYPTION);
    if (ret != 0)
        goto out;
    ret = wc_AesXtsEncrypt(aes, buf, p1, sizeof(p1), i1, sizeof(i1));
    if (ret != 0)
        goto out;
    if (XMEMCMP(c1, buf, WC_AES_BLOCK_SIZE)) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

#if defined(DEBUG_VECTOR_REGISTER_ACCESS) && defined(WC_C_DYNAMIC_FALLBACK)
    WC_DEBUG_SET_VECTOR_REGISTERS_RETVAL(WC_NO_ERR_TRACE(SYSLIB_FAILED_E));
    ret = wc_AesXtsEncrypt(aes, buf, p1, sizeof(p1), i1, sizeof(i1));
    WC_DEBUG_SET_VECTOR_REGISTERS_RETVAL(0);
    if (ret != 0)
        goto out;
    if (XMEMCMP(c1, buf, WC_AES_BLOCK_SIZE)) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }
#endif

    /* partial block encryption test */
    XMEMSET(cipher, 0, AES_XTS_128_TEST_BUF_SIZ);
    ret = wc_AesXtsEncrypt(aes, cipher, pp, sizeof(pp), i1, sizeof(i1));
    if (ret != 0)
        goto out;
    if (XMEMCMP(cp, cipher, sizeof(cp))) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

#if defined(DEBUG_VECTOR_REGISTER_ACCESS) && defined(WC_C_DYNAMIC_FALLBACK)
    WC_DEBUG_SET_VECTOR_REGISTERS_RETVAL(WC_NO_ERR_TRACE(SYSLIB_FAILED_E));
    XMEMSET(cipher, 0, AES_XTS_128_TEST_BUF_SIZ);
    ret = wc_AesXtsEncrypt(aes, cipher, pp, sizeof(pp), i1, sizeof(i1));
    WC_DEBUG_SET_VECTOR_REGISTERS_RETVAL(0);
    if (ret != 0)
        goto out;
    if (XMEMCMP(cp, cipher, sizeof(cp))) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }
#endif

    /* partial block decrypt test */
    XMEMSET(buf, 0, AES_XTS_128_TEST_BUF_SIZ);
    ret = wc_AesXtsSetKeyNoInit(aes, k1, sizeof(k1), AES_DECRYPTION);
    if (ret != 0)
        goto out;
    ret = wc_AesXtsDecrypt(aes, buf, cipher, sizeof(pp), i1, sizeof(i1));
    if (ret != 0)
        goto out;
    if (XMEMCMP(pp, buf, sizeof(pp))) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

#if defined(DEBUG_VECTOR_REGISTER_ACCESS) && defined(WC_C_DYNAMIC_FALLBACK)
    WC_DEBUG_SET_VECTOR_REGISTERS_RETVAL(WC_NO_ERR_TRACE(SYSLIB_FAILED_E));
    XMEMSET(buf, 0, AES_XTS_128_TEST_BUF_SIZ);
    ret = wc_AesXtsDecrypt(aes, buf, cipher, sizeof(pp), i1, sizeof(i1));
    WC_DEBUG_SET_VECTOR_REGISTERS_RETVAL(0);
    if (ret != 0)
        goto out;
    if (XMEMCMP(pp, buf, sizeof(pp))) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }
#endif

    /* NIST decrypt test vector */
    XMEMSET(buf, 0, AES_XTS_128_TEST_BUF_SIZ);
    ret = wc_AesXtsDecrypt(aes, buf, c1, sizeof(c1), i1, sizeof(i1));
    if (ret != 0)
        goto out;
    if (XMEMCMP(p1, buf, WC_AES_BLOCK_SIZE)) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

#if defined(DEBUG_VECTOR_REGISTER_ACCESS) && defined(WC_C_DYNAMIC_FALLBACK)
    WC_DEBUG_SET_VECTOR_REGISTERS_RETVAL(WC_NO_ERR_TRACE(SYSLIB_FAILED_E));
    XMEMSET(buf, 0, AES_XTS_128_TEST_BUF_SIZ);
    ret = wc_AesXtsDecrypt(aes, buf, c1, sizeof(c1), i1, sizeof(i1));
    WC_DEBUG_SET_VECTOR_REGISTERS_RETVAL(0);
    if (ret != 0)
        goto out;
    if (XMEMCMP(p1, buf, WC_AES_BLOCK_SIZE)) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }
#endif

    /* fail case with decrypting using wrong key */
    XMEMSET(buf, 0, AES_XTS_128_TEST_BUF_SIZ);
    ret = wc_AesXtsDecrypt(aes, buf, c2, sizeof(c2), i2, sizeof(i2));
    if (ret != 0)
        goto out;
    if (XMEMCMP(p2, buf, sizeof(p2)) == 0) { /* fail case with wrong key */
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

    /* set correct key and retest */
    XMEMSET(buf, 0, AES_XTS_128_TEST_BUF_SIZ);
    ret = wc_AesXtsSetKeyNoInit(aes, k2, sizeof(k2), AES_DECRYPTION);
    if (ret != 0)
        goto out;
    ret = wc_AesXtsDecrypt(aes, buf, c2, sizeof(c2), i2, sizeof(i2));
    if (ret != 0)
        goto out;
    if (XMEMCMP(p2, buf, sizeof(p2))) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

    /* Test ciphertext stealing in-place. */
    XMEMCPY(buf, p3, sizeof(p3));
    ret = wc_AesXtsSetKeyNoInit(aes, k3, sizeof(k3), AES_ENCRYPTION);
    if (ret != 0)
        goto out;

    ret = wc_AesXtsEncrypt(aes, buf, buf, sizeof(p3), i3, sizeof(i3));
    if (ret != 0)
        goto out;
    if (XMEMCMP(c3, buf, sizeof(c3))) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

    ret = wc_AesXtsSetKeyNoInit(aes, k3, sizeof(k3), AES_DECRYPTION);
    if (ret != 0)
        goto out;
    ret = wc_AesXtsDecrypt(aes, buf, buf, sizeof(c3), i3, sizeof(i3));
    if (ret != 0)
        goto out;
    if (XMEMCMP(p3, buf, sizeof(p3))) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

    {
    #define LARGE_XTS_SZ        1024
        int i;
        int j;
        int k;

        large_input = (byte *)XMALLOC(LARGE_XTS_SZ, NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
        if (large_input == NULL) {
            ret = MEMORY_E;
            goto out;
        }

        for (i = 0; i < (int)LARGE_XTS_SZ; i++)
            large_input[i] = (byte)i;

        /* first, encrypt block by block then decrypt with a one-shot call. */
        for (j = 16; j < (int)LARGE_XTS_SZ; j++) {
            ret = wc_AesXtsSetKeyNoInit(aes, k1, sizeof(k1), AES_ENCRYPTION);
            if (ret != 0)
                goto out;
            ret = wc_AesXtsEncryptInit(aes, i1, sizeof(i1), &stream);
            if (ret != 0)
                goto out;
            for (k = 0; k < j; k += WC_AES_BLOCK_SIZE) {
                if ((j - k) < WC_AES_BLOCK_SIZE*2)
                    ret = wc_AesXtsEncryptFinal(aes, large_input + k, large_input + k, j - k, &stream);
                else
                    ret = wc_AesXtsEncryptUpdate(aes, large_input + k, large_input + k, WC_AES_BLOCK_SIZE, &stream);
                if (ret != 0)
                    goto out;
                if ((j - k) < WC_AES_BLOCK_SIZE*2)
                    break;
            }
            ret = wc_AesXtsSetKeyNoInit(aes, k1, sizeof(k1), AES_DECRYPTION);
            if (ret != 0)
                goto out;
            ret = wc_AesXtsDecrypt(aes, large_input, large_input, j, i1,
                sizeof(i1));
            if (ret != 0)
                goto out;
            for (i = 0; i < j; i++) {
                if (large_input[i] != (byte)i) {
                    ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
                    goto out;
                }
            }
        }

        /* second, encrypt with a one-shot call then decrypt block by block. */
        for (j = 16; j < (int)LARGE_XTS_SZ; j++) {
            ret = wc_AesXtsSetKeyNoInit(aes, k1, sizeof(k1), AES_ENCRYPTION);
            if (ret != 0)
                goto out;
            ret = wc_AesXtsEncrypt(aes, large_input, large_input, j, i1,
                sizeof(i1));
            if (ret != 0)
                goto out;
            ret = wc_AesXtsSetKeyNoInit(aes, k1, sizeof(k1), AES_DECRYPTION);
            if (ret != 0)
                goto out;
            ret = wc_AesXtsDecryptInit(aes, i1, sizeof(i1), &stream);
            if (ret != 0)
                goto out;
            for (k = 0; k < j; k += WC_AES_BLOCK_SIZE) {
                if ((j - k) < WC_AES_BLOCK_SIZE*2)
                    ret = wc_AesXtsDecryptFinal(aes, large_input + k, large_input + k, j - k, &stream);
                else
                    ret = wc_AesXtsDecryptUpdate(aes, large_input + k, large_input + k, WC_AES_BLOCK_SIZE, &stream);
                if (ret != 0)
                    goto out;
                if ((j - k) < WC_AES_BLOCK_SIZE*2)
                    break;
            }
            for (i = 0; i < j; i++) {
                if (large_input[i] != (byte)i) {
                    ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
                    goto out;
                }
            }
        }
    }

    /* now the kernel crypto part */

    enc2 = XMALLOC(sizeof(pp), NULL, DYNAMIC_TYPE_AES);
    if (!enc2) {
        pr_err("error: malloc failed\n");
        ret = -ENOMEM;
        goto test_xts_end;
    }

    dec2 = XMALLOC(sizeof(pp), NULL, DYNAMIC_TYPE_AES);
    if (!dec2) {
        pr_err("error: malloc failed\n");
        ret = -ENOMEM;
        goto test_xts_end;
    }

    src = XMALLOC(sizeof(*src) * 2, NULL, DYNAMIC_TYPE_AES);
    if (! src) {
        pr_err("error: malloc failed\n");
        ret = -ENOMEM;
        goto test_xts_end;
    }

    dst = XMALLOC(sizeof(*dst) * 2, NULL, DYNAMIC_TYPE_AES);
    if (! dst) {
        pr_err("error: malloc failed\n");
        ret = -ENOMEM;
        goto test_xts_end;
    }

    tfm = crypto_alloc_skcipher(WOLFKM_AESXTS_NAME, 0, 0);
    if (IS_ERR(tfm)) {
        ret = (int)PTR_ERR(tfm);
        pr_err("error: allocating AES skcipher algorithm %s failed: %d\n",
               WOLFKM_AESXTS_DRIVER, ret);
        tfm = NULL;
        goto test_xts_end;
    }

#ifndef LINUXKM_LKCAPI_PRIORITY_ALLOW_MASKING
    {
        const char *driver_name =
            crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm));
        if (strcmp(driver_name, WOLFKM_AESXTS_DRIVER)) {
            pr_err("error: unexpected implementation for %s: %s (expected %s)\n",
                   WOLFKM_AESXTS_NAME, driver_name, WOLFKM_AESXTS_DRIVER);
            ret = -ENOENT;
            goto test_xts_end;
        }
    }
#endif

    ret = crypto_skcipher_ivsize(tfm);
    if (ret != sizeof(stream.tweak_block)) {
        pr_err("error: AES skcipher algorithm %s crypto_skcipher_ivsize()"
               " returned %d but expected %d\n",
               WOLFKM_AESXTS_DRIVER, ret, (int)sizeof(stream.tweak_block));
        ret = -EINVAL;
        goto test_xts_end;
    }

    ret = crypto_skcipher_setkey(tfm, k1, sizeof(k1));
    if (ret) {
        pr_err("error: crypto_skcipher_setkey for %s returned: %d\n",
               WOLFKM_AESXTS_NAME, ret);
        goto test_xts_end;
    }

    req = skcipher_request_alloc(tfm, GFP_KERNEL);
    if (! req) {
        ret = -ENOMEM;
        pr_err("error: allocating AES skcipher request %s failed: %d\n",
               WOLFKM_AESXTS_DRIVER, ret);
        goto test_xts_end;
    }

    XMEMCPY(dec2, p1, sizeof(p1));
    XMEMSET(enc2, 0, sizeof(p1));

    sg_init_one(src, dec2, sizeof(p1));
    sg_init_one(dst, enc2, sizeof(p1));

    XMEMCPY(stream.tweak_block, i1, sizeof(stream.tweak_block));
    skcipher_request_set_crypt(req, src, dst, sizeof(p1), stream.tweak_block);

    ret = crypto_skcipher_encrypt(req);

    if (ret) {
        pr_err("error: crypto_skcipher_encrypt returned: %d\n", ret);
        goto test_xts_end;
    }

    ret = XMEMCMP(c1, enc2, sizeof(c1));
    if (ret) {
        pr_err("error: c1 and enc2 do not match: %d\n", ret);
        ret = -EINVAL;
        goto test_xts_end;
    }

    XMEMSET(dec2, 0, sizeof(p1));
    sg_init_one(src, enc2, sizeof(p1));
    sg_init_one(dst, dec2, sizeof(p1));

    XMEMCPY(stream.tweak_block, i1, sizeof(stream.tweak_block));
    skcipher_request_set_crypt(req, src, dst, sizeof(p1), stream.tweak_block);

    ret = crypto_skcipher_decrypt(req);

    if (ret) {
        pr_err("ERROR: crypto_skcipher_decrypt returned %d\n", ret);
        goto test_xts_end;
    }

    ret = XMEMCMP(p1, dec2, sizeof(p1));
    if (ret) {
        pr_err("error: p1 and dec2 do not match: %d\n", ret);
        ret = -EINVAL;
        goto test_xts_end;
    }

    XMEMCPY(dec2, pp, sizeof(pp));
    XMEMSET(enc2, 0, sizeof(pp));

    sg_init_one(src, dec2, sizeof(pp));
    sg_init_one(dst, enc2, sizeof(pp));

    XMEMCPY(stream.tweak_block, i1, sizeof(stream.tweak_block));
    skcipher_request_set_crypt(req, src, dst, sizeof(pp), stream.tweak_block);

    ret = crypto_skcipher_encrypt(req);

    if (ret) {
        pr_err("error: crypto_skcipher_encrypt returned: %d\n", ret);
        goto test_xts_end;
    }

    ret = XMEMCMP(cp, enc2, sizeof(cp));
    if (ret) {
        pr_err("error: cp and enc2 do not match: %d\n", ret);
        ret = -EINVAL;
        goto test_xts_end;
    }

    XMEMSET(dec2, 0, sizeof(pp));
    sg_init_one(src, enc2, sizeof(pp));
    sg_init_one(dst, dec2, sizeof(pp));

    XMEMCPY(stream.tweak_block, i1, sizeof(stream.tweak_block));
    skcipher_request_set_crypt(req, src, dst, sizeof(pp), stream.tweak_block);

    ret = crypto_skcipher_decrypt(req);

    if (ret) {
        pr_err("ERROR: crypto_skcipher_decrypt returned %d\n", ret);
        goto test_xts_end;
    }

    ret = XMEMCMP(pp, dec2, sizeof(pp));
    if (ret) {
        pr_err("error: pp and dec2 do not match: %d\n", ret);
        ret = -EINVAL;
        goto test_xts_end;
    }

    test_xts_end:

    XFREE(enc2, NULL, DYNAMIC_TYPE_AES);
    XFREE(dec2, NULL, DYNAMIC_TYPE_AES);
    XFREE(src, NULL, DYNAMIC_TYPE_AES);
    XFREE(dst, NULL, DYNAMIC_TYPE_AES);
    if (req)
        skcipher_request_free(req);
    if (tfm)
        crypto_free_skcipher(tfm);

  out:

    XFREE(large_input, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    if (aes_inited)
        wc_AesXtsFree(aes);

    XFREE(buf, NULL, DYNAMIC_TYPE_AES);
    XFREE(cipher, NULL, DYNAMIC_TYPE_AES);
    XFREE(aes, NULL, DYNAMIC_TYPE_AES);

#undef AES_XTS_128_TEST_BUF_SIZ

    return ret;
}
#endif /* WOLFSSL_AES_128 */

#ifdef WOLFSSL_AES_256
static int aes_xts_256_test(void)
{
    XtsAes *aes = NULL;
    int aes_inited = 0;
    int ret = 0;
#define AES_XTS_256_TEST_BUF_SIZ (WC_AES_BLOCK_SIZE * 3)
    unsigned char *buf = NULL;
    unsigned char *cipher = NULL;
    u8 *    enc2 = NULL;
    u8 *    dec2 = NULL;
    struct scatterlist *  src = NULL;
    struct scatterlist *  dst = NULL;
    struct crypto_skcipher *tfm = NULL;
    struct skcipher_request *req = NULL;
    struct XtsAesStreamData stream;
    byte* large_input = NULL;

    /* 256 key tests */
    static const unsigned char k1[] = {
        0x1e, 0xa6, 0x61, 0xc5, 0x8d, 0x94, 0x3a, 0x0e,
        0x48, 0x01, 0xe4, 0x2f, 0x4b, 0x09, 0x47, 0x14,
        0x9e, 0x7f, 0x9f, 0x8e, 0x3e, 0x68, 0xd0, 0xc7,
        0x50, 0x52, 0x10, 0xbd, 0x31, 0x1a, 0x0e, 0x7c,
        0xd6, 0xe1, 0x3f, 0xfd, 0xf2, 0x41, 0x8d, 0x8d,
        0x19, 0x11, 0xc0, 0x04, 0xcd, 0xa5, 0x8d, 0xa3,
        0xd6, 0x19, 0xb7, 0xe2, 0xb9, 0x14, 0x1e, 0x58,
        0x31, 0x8e, 0xea, 0x39, 0x2c, 0xf4, 0x1b, 0x08
    };

    static const unsigned char i1[] = {
        0xad, 0xf8, 0xd9, 0x26, 0x27, 0x46, 0x4a, 0xd2,
        0xf0, 0x42, 0x8e, 0x84, 0xa9, 0xf8, 0x75, 0x64
    };

    static const unsigned char p1[] = {
        0x2e, 0xed, 0xea, 0x52, 0xcd, 0x82, 0x15, 0xe1,
        0xac, 0xc6, 0x47, 0xe8, 0x10, 0xbb, 0xc3, 0x64,
        0x2e, 0x87, 0x28, 0x7f, 0x8d, 0x2e, 0x57, 0xe3,
        0x6c, 0x0a, 0x24, 0xfb, 0xc1, 0x2a, 0x20, 0x2e
    };

    static const unsigned char c1[] = {
        0xcb, 0xaa, 0xd0, 0xe2, 0xf6, 0xce, 0xa3, 0xf5,
        0x0b, 0x37, 0xf9, 0x34, 0xd4, 0x6a, 0x9b, 0x13,
        0x0b, 0x9d, 0x54, 0xf0, 0x7e, 0x34, 0xf3, 0x6a,
        0xf7, 0x93, 0xe8, 0x6f, 0x73, 0xc6, 0xd7, 0xdb
    };

    /* plain text test of partial block is not from NIST test vector list */
    static const unsigned char pp[] = {
        0xeb, 0xab, 0xce, 0x95, 0xb1, 0x4d, 0x3c, 0x8d,
        0x6f, 0xb3, 0x50, 0x39, 0x07, 0x90, 0x31, 0x1c,
        0x6e, 0x4b, 0x92, 0x01, 0x3e, 0x76, 0x8a, 0xd5
    };

    static const unsigned char cp[] = {
        0x65, 0x5e, 0x1d, 0x37, 0x4a, 0x91, 0xe7, 0x6c,
        0x4f, 0x83, 0x92, 0xbc, 0x5a, 0x10, 0x55, 0x27,
        0x61, 0x0e, 0x5a, 0xde, 0xca, 0xc5, 0x12, 0xd8
    };

    static const unsigned char k2[] = {
        0xad, 0x50, 0x4b, 0x85, 0xd7, 0x51, 0xbf, 0xba,
        0x69, 0x13, 0xb4, 0xcc, 0x79, 0xb6, 0x5a, 0x62,
        0xf7, 0xf3, 0x9d, 0x36, 0x0f, 0x35, 0xb5, 0xec,
        0x4a, 0x7e, 0x95, 0xbd, 0x9b, 0xa5, 0xf2, 0xec,
        0xc1, 0xd7, 0x7e, 0xa3, 0xc3, 0x74, 0xbd, 0x4b,
        0x13, 0x1b, 0x07, 0x83, 0x87, 0xdd, 0x55, 0x5a,
        0xb5, 0xb0, 0xc7, 0xe5, 0x2d, 0xb5, 0x06, 0x12,
        0xd2, 0xb5, 0x3a, 0xcb, 0x47, 0x8a, 0x53, 0xb4
    };

    static const unsigned char i2[] = {
        0xe6, 0x42, 0x19, 0xed, 0xe0, 0xe1, 0xc2, 0xa0,
        0x0e, 0xf5, 0x58, 0x6a, 0xc4, 0x9b, 0xeb, 0x6f
    };

    static const unsigned char p2[] = {
        0x24, 0xcb, 0x76, 0x22, 0x55, 0xb5, 0xa8, 0x00,
        0xf4, 0x6e, 0x80, 0x60, 0x56, 0x9e, 0x05, 0x53,
        0xbc, 0xfe, 0x86, 0x55, 0x3b, 0xca, 0xd5, 0x89,
        0xc7, 0x54, 0x1a, 0x73, 0xac, 0xc3, 0x9a, 0xbd,
        0x53, 0xc4, 0x07, 0x76, 0xd8, 0xe8, 0x22, 0x61,
        0x9e, 0xa9, 0xad, 0x77, 0xa0, 0x13, 0x4c, 0xfc
    };

    static const unsigned char c2[] = {
        0xa3, 0xc6, 0xf3, 0xf3, 0x82, 0x79, 0x5b, 0x10,
        0x87, 0xd7, 0x02, 0x50, 0xdb, 0x2c, 0xd3, 0xb1,
        0xa1, 0x62, 0xa8, 0xb6, 0xdc, 0x12, 0x60, 0x61,
        0xc1, 0x0a, 0x84, 0xa5, 0x85, 0x3f, 0x3a, 0x89,
        0xe6, 0x6c, 0xdb, 0xb7, 0x9a, 0xb4, 0x28, 0x9b,
        0xc3, 0xea, 0xd8, 0x10, 0xe9, 0xc0, 0xaf, 0x92
    };

    if ((aes = (XtsAes *)XMALLOC(sizeof(*aes), NULL, DYNAMIC_TYPE_AES))
        == NULL)
    {
        ret = MEMORY_E;
        goto out;
    }

    if ((buf = (unsigned char *)XMALLOC(AES_XTS_256_TEST_BUF_SIZ, NULL,
                                        DYNAMIC_TYPE_AES)) == NULL)
    {
        ret = MEMORY_E;
        goto out;
    }
    if ((cipher = (unsigned char *)XMALLOC(AES_XTS_256_TEST_BUF_SIZ, NULL,
                                           DYNAMIC_TYPE_AES)) == NULL)
    {
        ret = MEMORY_E;
        goto out;
    }

    ret = wc_AesXtsInit(aes, NULL, INVALID_DEVID);
    if (ret != 0)
        goto out;
    else
        aes_inited = 1;

    XMEMSET(buf, 0, AES_XTS_256_TEST_BUF_SIZ);
    ret = wc_AesXtsSetKeyNoInit(aes, k2, sizeof(k2), AES_ENCRYPTION);
    if (ret != 0)
        goto out;

    ret = wc_AesXtsEncrypt(aes, buf, p2, sizeof(p2), i2, sizeof(i2));
    if (ret != 0)
        goto out;
    if (XMEMCMP(c2, buf, sizeof(c2))) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

    XMEMSET(buf, 0, AES_XTS_256_TEST_BUF_SIZ);

    ret = wc_AesXtsEncryptInit(aes, i2, sizeof(i2), &stream);
    if (ret != 0)
        goto out;
    ret = wc_AesXtsEncryptUpdate(aes, buf, p2, WC_AES_BLOCK_SIZE, &stream);
    if (ret != 0)
        goto out;
    ret = wc_AesXtsEncryptFinal(aes, buf + WC_AES_BLOCK_SIZE,
                                 p2 + WC_AES_BLOCK_SIZE,
                                 sizeof(p2) - WC_AES_BLOCK_SIZE, &stream);
    if (ret != 0)
        goto out;
    if (XMEMCMP(c2, buf, sizeof(c2))) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

    XMEMSET(buf, 0, AES_XTS_256_TEST_BUF_SIZ);
    ret = wc_AesXtsSetKeyNoInit(aes, k1, sizeof(k1), AES_ENCRYPTION);
    if (ret != 0)
        goto out;
    ret = wc_AesXtsEncrypt(aes, buf, p1, sizeof(p1), i1, sizeof(i1));
    if (ret != 0)
        goto out;
    if (XMEMCMP(c1, buf, WC_AES_BLOCK_SIZE)) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

#if defined(DEBUG_VECTOR_REGISTER_ACCESS) && defined(WC_C_DYNAMIC_FALLBACK)
    WC_DEBUG_SET_VECTOR_REGISTERS_RETVAL(WC_NO_ERR_TRACE(SYSLIB_FAILED_E));
    ret = wc_AesXtsEncrypt(aes, buf, p1, sizeof(p1), i1, sizeof(i1));
    WC_DEBUG_SET_VECTOR_REGISTERS_RETVAL(0);
    if (ret != 0)
        goto out;
    if (XMEMCMP(c1, buf, WC_AES_BLOCK_SIZE)) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }
#endif

    /* partial block encryption test */
    XMEMSET(cipher, 0, AES_XTS_256_TEST_BUF_SIZ);
    ret = wc_AesXtsEncrypt(aes, cipher, pp, sizeof(pp), i1, sizeof(i1));
    if (ret != 0)
        goto out;
    if (XMEMCMP(cp, cipher, sizeof(cp))) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

    /* partial block decrypt test */
    XMEMSET(buf, 0, AES_XTS_256_TEST_BUF_SIZ);
    ret = wc_AesXtsSetKeyNoInit(aes, k1, sizeof(k1), AES_DECRYPTION);
    if (ret != 0)
        goto out;
    ret = wc_AesXtsDecrypt(aes, buf, cipher, sizeof(pp), i1, sizeof(i1));
    if (ret != 0)
        goto out;
    if (XMEMCMP(pp, buf, sizeof(pp))) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

    /* NIST decrypt test vector */
    XMEMSET(buf, 0, AES_XTS_256_TEST_BUF_SIZ);
    ret = wc_AesXtsDecrypt(aes, buf, c1, sizeof(c1), i1, sizeof(i1));
    if (ret != 0)
        goto out;
    if (XMEMCMP(p1, buf, WC_AES_BLOCK_SIZE)) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

    XMEMSET(buf, 0, AES_XTS_256_TEST_BUF_SIZ);
    ret = wc_AesXtsSetKeyNoInit(aes, k2, sizeof(k2), AES_DECRYPTION);
    if (ret != 0)
        goto out;
    ret = wc_AesXtsDecrypt(aes, buf, c2, sizeof(c2), i2, sizeof(i2));
    if (ret != 0)
        goto out;
    if (XMEMCMP(p2, buf, sizeof(p2))) {
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto out;
    }

    {
    #define LARGE_XTS_SZ        1024
        int i;
        int j;
        int k;

        large_input = (byte *)XMALLOC(LARGE_XTS_SZ, NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
        if (large_input == NULL) {
            ret = MEMORY_E;
            goto out;
        }

        for (i = 0; i < (int)LARGE_XTS_SZ; i++)
            large_input[i] = (byte)i;

        /* first, encrypt block by block then decrypt with a one-shot call. */
        for (j = 16; j < (int)LARGE_XTS_SZ; j++) {
            ret = wc_AesXtsSetKeyNoInit(aes, k1, sizeof(k1), AES_ENCRYPTION);
            if (ret != 0)
                goto out;
            ret = wc_AesXtsEncryptInit(aes, i1, sizeof(i1), &stream);
            if (ret != 0)
                goto out;
            for (k = 0; k < j; k += WC_AES_BLOCK_SIZE) {
                if ((j - k) < WC_AES_BLOCK_SIZE*2)
                    ret = wc_AesXtsEncryptFinal(aes, large_input + k, large_input + k, j - k, &stream);
                else
                    ret = wc_AesXtsEncryptUpdate(aes, large_input + k, large_input + k, WC_AES_BLOCK_SIZE, &stream);
                if (ret != 0)
                    goto out;
                if ((j - k) < WC_AES_BLOCK_SIZE*2)
                    break;
            }
            ret = wc_AesXtsSetKeyNoInit(aes, k1, sizeof(k1), AES_DECRYPTION);
            if (ret != 0)
                goto out;
            ret = wc_AesXtsDecrypt(aes, large_input, large_input, j, i1,
                sizeof(i1));
            if (ret != 0)
                goto out;
            for (i = 0; i < j; i++) {
                if (large_input[i] != (byte)i) {
                    ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
                    goto out;
                }
            }
        }

        /* second, encrypt with a one-shot call then decrypt block by block. */
        for (j = 16; j < (int)LARGE_XTS_SZ; j++) {
            ret = wc_AesXtsSetKeyNoInit(aes, k1, sizeof(k1), AES_ENCRYPTION);
            if (ret != 0)
                goto out;
            ret = wc_AesXtsEncrypt(aes, large_input, large_input, j, i1,
                sizeof(i1));
            if (ret != 0)
                goto out;
            ret = wc_AesXtsSetKeyNoInit(aes, k1, sizeof(k1), AES_DECRYPTION);
            if (ret != 0)
                goto out;
            ret = wc_AesXtsDecryptInit(aes, i1, sizeof(i1), &stream);
            if (ret != 0)
                goto out;
            for (k = 0; k < j; k += WC_AES_BLOCK_SIZE) {
                if ((j - k) < WC_AES_BLOCK_SIZE*2)
                    ret = wc_AesXtsDecryptFinal(aes, large_input + k, large_input + k, j - k, &stream);
                else
                    ret = wc_AesXtsDecryptUpdate(aes, large_input + k, large_input + k, WC_AES_BLOCK_SIZE, &stream);
                if (ret != 0)
                    goto out;
                if ((j - k) < WC_AES_BLOCK_SIZE*2)
                    break;
            }
            for (i = 0; i < j; i++) {
                if (large_input[i] != (byte)i) {
                    ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
                    goto out;
                }
            }
        }
    }

    /* now the kernel crypto part */

    enc2 = XMALLOC(sizeof(p1), NULL, DYNAMIC_TYPE_AES);
    if (!enc2) {
        pr_err("error: malloc failed\n");
        ret = -ENOMEM;
        goto test_xts_end;
    }

    dec2 = XMALLOC(sizeof(p1), NULL, DYNAMIC_TYPE_AES);
    if (!dec2) {
        pr_err("error: malloc failed\n");
        ret = -ENOMEM;
        goto test_xts_end;
    }

    src = XMALLOC(sizeof(*src) * 2, NULL, DYNAMIC_TYPE_AES);
    if (! src) {
        pr_err("error: malloc failed\n");
        ret = -ENOMEM;
        goto test_xts_end;
    }

    dst = XMALLOC(sizeof(*dst) * 2, NULL, DYNAMIC_TYPE_AES);
    if (! dst) {
        pr_err("error: malloc failed\n");
        ret = -ENOMEM;
        goto test_xts_end;
    }

    tfm = crypto_alloc_skcipher(WOLFKM_AESXTS_NAME, 0, 0);
    if (IS_ERR(tfm)) {
        ret = (int)PTR_ERR(tfm);
        pr_err("error: allocating AES skcipher algorithm %s failed: %d\n",
               WOLFKM_AESXTS_DRIVER, ret);
        tfm = NULL;
        goto test_xts_end;
    }

#ifndef LINUXKM_LKCAPI_PRIORITY_ALLOW_MASKING
    {
        const char *driver_name = crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm));
        if (strcmp(driver_name, WOLFKM_AESXTS_DRIVER)) {
            pr_err("error: unexpected implementation for %s: %s (expected %s)\n",
                   WOLFKM_AESXTS_NAME, driver_name, WOLFKM_AESXTS_DRIVER);
            ret = -ENOENT;
            goto test_xts_end;
        }
    }
#endif

    ret = crypto_skcipher_ivsize(tfm);
    if (ret != sizeof(stream.tweak_block)) {
        pr_err("error: AES skcipher algorithm %s crypto_skcipher_ivsize()"
               " returned %d but expected %d\n",
               WOLFKM_AESXTS_DRIVER, ret, (int)sizeof(stream.tweak_block));
        ret = -EINVAL;
        goto test_xts_end;
    }

    ret = crypto_skcipher_setkey(tfm, k1, sizeof(k1));
    if (ret) {
        pr_err("error: crypto_skcipher_setkey for %s returned: %d\n",
               WOLFKM_AESXTS_NAME, ret);
        goto test_xts_end;
    }

    req = skcipher_request_alloc(tfm, GFP_KERNEL);
    if (! req) {
        ret = -ENOMEM;
        pr_err("error: allocating AES skcipher request %s failed.\n",
               WOLFKM_AESXTS_DRIVER);
        goto test_xts_end;
    }

    XMEMCPY(dec2, p1, sizeof(p1));
    XMEMSET(enc2, 0, sizeof(p1));

    sg_init_one(src, dec2, sizeof(p1));
    sg_init_one(dst, enc2, sizeof(p1));

    XMEMCPY(stream.tweak_block, i1, sizeof(stream.tweak_block));
    skcipher_request_set_crypt(req, src, dst, sizeof(p1), stream.tweak_block);

    ret = crypto_skcipher_encrypt(req);

    if (ret) {
        pr_err("error: crypto_skcipher_encrypt returned: %d\n", ret);
        goto test_xts_end;
    }

    ret = XMEMCMP(c1, enc2, sizeof(c1));
    if (ret) {
        pr_err("error: c1 and enc2 do not match: %d\n", ret);
        ret = -EINVAL;
        goto test_xts_end;
    }

    XMEMSET(dec2, 0, sizeof(p1));
    sg_init_one(src, enc2, sizeof(p1));
    sg_init_one(dst, dec2, sizeof(p1));

    XMEMCPY(stream.tweak_block, i1, sizeof(stream.tweak_block));
    skcipher_request_set_crypt(req, src, dst, sizeof(p1), stream.tweak_block);

    ret = crypto_skcipher_decrypt(req);

    if (ret) {
        pr_err("ERROR: crypto_skcipher_decrypt returned %d\n", ret);
        goto test_xts_end;
    }

    ret = XMEMCMP(p1, dec2, sizeof(p1));
    if (ret) {
        pr_err("error: p1 and dec2 do not match: %d\n", ret);
        ret = -EINVAL;
        goto test_xts_end;
    }

    XMEMCPY(dec2, pp, sizeof(pp));
    XMEMSET(enc2, 0, sizeof(pp));

    sg_init_one(src, dec2, sizeof(pp));
    sg_init_one(dst, enc2, sizeof(pp));

    XMEMCPY(stream.tweak_block, i1, sizeof(stream.tweak_block));
    skcipher_request_set_crypt(req, src, dst, sizeof(pp), stream.tweak_block);

    ret = crypto_skcipher_encrypt(req);

    if (ret) {
        pr_err("error: crypto_skcipher_encrypt returned: %d\n", ret);
        goto test_xts_end;
    }

    ret = XMEMCMP(cp, enc2, sizeof(cp));
    if (ret) {
        pr_err("error: cp and enc2 do not match: %d\n", ret);
        ret = -EINVAL;
        goto test_xts_end;
    }

    XMEMSET(dec2, 0, sizeof(pp));
    sg_init_one(src, enc2, sizeof(pp));
    sg_init_one(dst, dec2, sizeof(pp));

    XMEMCPY(stream.tweak_block, i1, sizeof(stream.tweak_block));
    skcipher_request_set_crypt(req, src, dst, sizeof(pp), stream.tweak_block);

    ret = crypto_skcipher_decrypt(req);

    if (ret) {
        pr_err("ERROR: crypto_skcipher_decrypt returned %d\n", ret);
        goto test_xts_end;
    }

    ret = XMEMCMP(pp, dec2, sizeof(pp));
    if (ret) {
        pr_err("error: pp and dec2 do not match: %d\n", ret);
        ret = -EINVAL;
        goto test_xts_end;
    }

    test_xts_end:

    XFREE(enc2, NULL, DYNAMIC_TYPE_AES);
    XFREE(dec2, NULL, DYNAMIC_TYPE_AES);
    XFREE(src, NULL, DYNAMIC_TYPE_AES);
    XFREE(dst, NULL, DYNAMIC_TYPE_AES);
    if (req)
        skcipher_request_free(req);
    if (tfm)
        crypto_free_skcipher(tfm);

  out:

    XFREE(large_input, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    if (aes_inited)
        wc_AesXtsFree(aes);

    XFREE(buf, NULL, DYNAMIC_TYPE_AES);
    XFREE(cipher, NULL, DYNAMIC_TYPE_AES);

    XFREE(aes, NULL, DYNAMIC_TYPE_AES);

#undef AES_XTS_256_TEST_BUF_SIZ

    return ret;
}
#endif /* WOLFSSL_AES_256 */

static int linuxkm_test_aesxts(void) {
    int ret;

    #ifdef WOLFSSL_AES_128
    ret = aes_xts_128_test();
    if (ret != 0) {
        pr_err("aes_xts_128_test() failed with retval %d.\n", ret);
        goto out;
    }
    #endif
    #ifdef WOLFSSL_AES_256
    ret = aes_xts_256_test();
    if (ret != 0) {
        pr_err("aes_xts_256_test() failed with retval %d.\n", ret);
        goto out;
    }
    #endif

out:

    return ret;
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESXTS */

#ifdef LINUXKM_LKCAPI_REGISTER_AESCTR

static int linuxkm_test_aesctr(void) {
    wc_test_ret_t ret = aes_ctr_test();
    if (ret >= 0)
        return check_skcipher_driver_masking(NULL /* tfm */, WOLFKM_AESCTR_NAME, WOLFKM_AESCTR_DRIVER);
    else {
        wc_test_render_error_message("aes_ctr_test failed: ", ret);
        return WC_TEST_RET_DEC_EC(ret);
    }
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESCTR */

#ifdef LINUXKM_LKCAPI_REGISTER_AESOFB

static int linuxkm_test_aesofb(void) {
    wc_test_ret_t ret = aesofb_test();
    if (ret >= 0)
        return check_skcipher_driver_masking(NULL /* tfm */, WOLFKM_AESOFB_NAME, WOLFKM_AESOFB_DRIVER);
    else {
        wc_test_render_error_message("aesofb_test failed: ", ret);
        return WC_TEST_RET_DEC_EC(ret);
    }
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESOFB */

#ifdef LINUXKM_LKCAPI_REGISTER_AESECB

static int linuxkm_test_aesecb(void) {
    wc_test_ret_t ret = aes_test();
    if (ret >= 0)
        return check_skcipher_driver_masking(NULL /* tfm */, WOLFKM_AESECB_NAME, WOLFKM_AESECB_DRIVER);
    else {
        wc_test_render_error_message("aes_test failed: ", ret);
        return WC_TEST_RET_DEC_EC(ret);
    }
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESECB */

#ifdef LINUXKM_LKCAPI_REGISTER_AESCMAC

#if !defined(HAVE_FIPS) || FIPS_VERSION3_GE(6,0,0)
    #define WC_LINUXKM_CMAC_HAVE_CMACFREE
#endif

/* The transient-copy design below struct-copies a keyed Cmac, which is sound
 * only while the embedded Aes owns no heap allocations in module
 * configurations: wc_AesFree()'s only mainstream XFREE() target is the
 * GCM-streaming streamData buffer, which the CMAC path never allocates.
 * _CRYPTO_CB per-instance contexts would break that invariant.
 *
 * The tracking allocation when WC_DEBUG_CIPHER_LIFECYCLE is accommodated
 * explicitly in km_AesCmacMaterialize().
 */
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_FREE)
    #error LINUXKM_LKCAPI_REGISTER_AESCMAC is incompatible with WOLF_CRYPTO_CB_FREE.
#endif

/* Per-tfm state -- a pristine keyed Cmac, built at km_AesCmacSetKey() and
 * owned by the tfm, whose lifecycle (unlike a desc's) has a guaranteed
 * exit_tfm.  descs never own heap: the kernel's desc ctx contract permits
 * memcpy, poisoning, and discard-without-final (cf. testmgr_poison() between
 * export and import in crypto/testmgr.c), under which any desc-owned
 * allocation is structurally leak-prone.
  */
struct km_AesCmacTfmCtx {
    Cmac *pristine;
};

/* Serialized mid-stream state for .export/.import, and also the entire
 * per-desc state, held inline: pure POD, so poison/memcpy/discard are all
 * safe by construction.  Deliberately excludes all key material (raw key,
 * schedule, k1/k2 subkeys) -- ops rematerialize those by struct-copying the
 * tfm-owned pristine Cmac, so the blob that transits caller-owned memory
 * (e.g. AF_ALG state transport) carries only chaining state.  The format is
 * private to this driver: export/import always round-trips within a single
 * tfm, so no cross-implementation compatibility obtains, and native
 * endianness and widths are correct by construction.
 */
struct km_AesCmacExportState {
    byte digest[WC_AES_BLOCK_SIZE];
    byte buffer[WC_AES_BLOCK_SIZE];
    word32 bufferSz;
    word32 totalSz;
};

struct km_AesCmacDescCtx {
    struct km_AesCmacExportState st;
};

/* The state shuttling reaches into struct Cmac internals by field name -- no
 * cryptographic substance, but width-sensitive.  Pin the assumptions at
 * compile time so any divergence across FIPS-boundary or config variants of
 * cmac.h fails the build rather than the runtime.
 */
wc_static_assert(sizeof(((Cmac *)0)->digest) == WC_AES_BLOCK_SIZE);
wc_static_assert(sizeof(((Cmac *)0)->buffer) == WC_AES_BLOCK_SIZE);
wc_static_assert(sizeof(((Cmac *)0)->bufferSz) == sizeof(word32));
wc_static_assert(sizeof(((Cmac *)0)->totalSz) == sizeof(word32));
/* No implicit padding: statesize-sized exports must be fully written, lest
 * uninitialized kernel bytes leak to userspace through AF_ALG.
 */
wc_static_assert(sizeof(struct km_AesCmacExportState) ==
                 (2 * WC_AES_BLOCK_SIZE) + (2 * sizeof(word32)));
wc_static_assert(sizeof(struct km_AesCmacDescCtx) ==
                 sizeof(struct km_AesCmacExportState));

/* full teardown of a live, fully-initialized Cmac. */
static void km_AesCmacDispose(Cmac **cmac)
{
#ifdef WC_LINUXKM_CMAC_HAVE_CMACFREE
    (void)wc_CmacFree(*cmac);
#else
    byte discard[WC_CMAC_TAG_MAX_SZ];
    word32 discard_sz = (word32)sizeof(discard);
    (void)wc_CmacFinal(*cmac, discard, &discard_sz);
    ForceZero(discard, sizeof(discard));
#endif
    free(*cmac);
    *cmac = NULL;
}

static int km_AesCmacSetKey(struct crypto_shash *tfm, const u8 *key,
                            unsigned int keylen)
{
    struct km_AesCmacTfmCtx *t_ctx =
        (struct km_AesCmacTfmCtx *)crypto_shash_ctx(tfm);
    Cmac *new_pristine;
    int ret;

    if ((keylen != AES_128_KEY_SIZE) &&
        (keylen != AES_192_KEY_SIZE) &&
        (keylen != AES_256_KEY_SIZE))
    {
        return -EINVAL;
    }

    new_pristine = (Cmac *)malloc(sizeof(*new_pristine));
    if (! new_pristine)
        return -ENOMEM;

    ret = wc_InitCmac(new_pristine, key, (word32)keylen, WC_CMAC_AES,
                      NULL /* unused */);
    if (ret != 0) {
        /* wc_InitCmac() zeroizes the Cmac before use, but doesn't release the
         * embedded Aes on post-wc_AesInit() failures.
         */
        if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
#ifdef WC_LINUXKM_CMAC_HAVE_CMACFREE
            (void)wc_CmacFree(new_pristine);
#else
            /* no wc_CmacFree() in the boundary -- a failed-init Cmac holds no
             * allocations in pre-v6 FIPS configurations, so zeroization suffices.
             */
            ForceZero(new_pristine, sizeof(*new_pristine));
#endif
        }
        free(new_pristine);
        /* fail closed on rekey failure -- the kernel re-flags NEED_KEY, and a
         * stale pristine would misattribute subsequent traffic to the old
         * key.
         */
        if (t_ctx->pristine)
            km_AesCmacDispose(&t_ctx->pristine);
        return lkcapi_wc_errno(ret, -EINVAL);
    }

    if (t_ctx->pristine)
        km_AesCmacDispose(&t_ctx->pristine);
    t_ctx->pristine = new_pristine;

    return 0;
}

static void km_AesCmacExitTfm(struct crypto_shash *tfm)
{
    struct km_AesCmacTfmCtx *t_ctx =
        (struct km_AesCmacTfmCtx *)crypto_shash_ctx(tfm);
    if (t_ctx->pristine)
        km_AesCmacDispose(&t_ctx->pristine);
    return;
}

/* Materialize a transient working Cmac: struct copy of the tfm-owned pristine
 * (rederiving nothing -- schedule and k1/k2 come along in the image), then
 * install the desc's streaming state.  The transient shares only the value
 * image, never ownership, with the pristine.
 */
static int km_AesCmacMaterialize(struct crypto_shash *tfm,
                                 const struct km_AesCmacExportState *st,
                                 Cmac **cmac_out)
{
    struct km_AesCmacTfmCtx *t_ctx =
        (struct km_AesCmacTfmCtx *)crypto_shash_ctx(tfm);
    Cmac *cmac;

    if (t_ctx->pristine == NULL)
        return -ENOKEY;

    cmac = (Cmac *)malloc(sizeof(*cmac));
    if (! cmac)
        return -ENOMEM;

    XMEMCPY(cmac, t_ctx->pristine, sizeof(*cmac));
#ifdef WC_DEBUG_CIPHER_LIFECYCLE
    {
        int ret = wc_debug_CipherLifecycleInit(&cmac->aes.CipherLifecycleTag, NULL);
        if (ret != 0) {
            ForceZero(cmac, sizeof *cmac);
            free(cmac);
            return -ENOMEM;
        }
    }
#endif

    XMEMCPY(cmac->digest, st->digest, WC_AES_BLOCK_SIZE);
    XMEMCPY(cmac->buffer, st->buffer, WC_AES_BLOCK_SIZE);
    cmac->bufferSz = st->bufferSz;
    cmac->totalSz  = st->totalSz;

    *cmac_out = cmac;
    return 0;
}

static void km_AesCmacExtract(const Cmac *cmac,
                              struct km_AesCmacExportState *st)
{
    XMEMCPY(st->digest, cmac->digest, WC_AES_BLOCK_SIZE);
    XMEMCPY(st->buffer, cmac->buffer, WC_AES_BLOCK_SIZE);
    st->bufferSz = cmac->bufferSz;
    st->totalSz  = cmac->totalSz;
}

static int km_AesCmacInit(struct shash_desc *desc)
{
    struct km_AesCmacDescCtx *d_ctx =
        (struct km_AesCmacDescCtx *)shash_desc_ctx(desc);
    struct km_AesCmacTfmCtx *t_ctx =
        (struct km_AesCmacTfmCtx *)crypto_shash_ctx(desc->tfm);

    if (t_ctx->pristine == NULL)
        return -ENOKEY;

    /* The all-zero state is exactly the streaming state of a freshly
     * wc_InitCmac()ed Cmac.
     */
    XMEMSET(&d_ctx->st, 0, sizeof(d_ctx->st));

    return 0;
}

/* Note, inefficiency here in Update() is to accommodate the LKCAPI's lack of a
 * cleanup hook for the desc ctx.  Otherwise, we could cache a heap-allocated
 * live Cmac object, accessed via a pointer in the shash_desc_ctx(), and just
 * pass it to wc_CmacUpdate() in each call to km_AesCmacUpdate().  If a
 * performance requirement materializes, this is still possible, awkwardly,
 * e.g. by using kmem_cache, or adding a thread-synchronized linked list
 * accessible via the tfm object, assuring deallocation at worst when
 * km_AesCmacExitTfm() is called.
 */
static int km_AesCmacUpdate(struct shash_desc *desc, const u8 *data,
                            unsigned int len)
{
    struct km_AesCmacDescCtx *d_ctx =
        (struct km_AesCmacDescCtx *)shash_desc_ctx(desc);
    Cmac *cmac;
    int ret;

    ret = km_AesCmacMaterialize(desc->tfm, &d_ctx->st, &cmac);
    if (ret != 0)
        return ret;

    ret = wc_CmacUpdate(cmac, data, len);
    if (ret == 0)
        km_AesCmacExtract(cmac, &d_ctx->st);

    km_AesCmacDispose(&cmac);

    /* -EIO, not -EAGAIN: the glue-layer state is only overwritten on
     * success, but algif_hash's hash_sendmsg() clears ctx->more on any
     * error, so a retried send starts a new request and the earlier
     * chunks silently drop out of the MAC. */
    return (ret == 0) ? 0 : lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);
}

static int km_AesCmacFinal(struct shash_desc *desc, u8 *out)
{
    struct km_AesCmacDescCtx *d_ctx =
        (struct km_AesCmacDescCtx *)shash_desc_ctx(desc);
    Cmac *cmac;
    int ret;

    ret = km_AesCmacMaterialize(desc->tfm, &d_ctx->st, &cmac);
    if (ret != 0)
        return ret;

    {
        word32 outSz = WC_AES_BLOCK_SIZE;
        ret = wc_CmacFinal(cmac, out, &outSz);
    }

    if (ret == WC_NO_ERR_TRACE(NOT_READY_E)) {
        /* FIPS v7's wc_CmacFinal_fips() leaves the context standing on
         * NOT_READY_E -- a bare free() here would put the live key
         * schedule on the heap unscrubbed. */
        km_AesCmacDispose(&cmac);
    }
    else {
        /* on all other paths, FIPS and non-FIPS, wc_CmacFinal()
         * zeroizes and releases the Cmac -- only the container
         * allocation remains to be freed. */
        free(cmac);
    }

    /* scrub the spent streaming state. */
    ForceZero(&d_ctx->st, sizeof(d_ctx->st));

    return (ret == 0) ? 0 : lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);
}

static int km_AesCmacFinup(struct shash_desc *desc, const u8 *data,
                           unsigned int len, u8 *out)
{
    struct km_AesCmacDescCtx *d_ctx =
        (struct km_AesCmacDescCtx *)shash_desc_ctx(desc);
    Cmac *cmac;
    int ret;

    /* single materialization for the combined update+final. */
    ret = km_AesCmacMaterialize(desc->tfm, &d_ctx->st, &cmac);
    if (ret != 0)
        return ret;

    ret = wc_CmacUpdate(cmac, data, len);

    if (ret != 0) {
        km_AesCmacDispose(&cmac);
        /* -EIO: see km_AesCmacUpdate(). */
        return lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);
    }

    {
        word32 outSz = WC_AES_BLOCK_SIZE;
        ret = wc_CmacFinal(cmac, out, &outSz);
    }
    if (ret == WC_NO_ERR_TRACE(NOT_READY_E)) {
        /* as in km_AesCmacFinal(): v7 leaves the context standing. */
        km_AesCmacDispose(&cmac);
    }
    else {
        free(cmac);
    }

    ForceZero(&d_ctx->st, sizeof(d_ctx->st));

    return (ret == 0) ? 0 : lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);
}

static int km_AesCmacDigest(struct shash_desc *desc, const u8 *data,
                            unsigned int len, u8 *out)
{
    int ret = km_AesCmacInit(desc);
    if (ret != 0)
        return ret;
    return km_AesCmacFinup(desc, data, len, out);
}

static int km_AesCmacExport(struct shash_desc *desc, void *out)
{
    struct km_AesCmacDescCtx *d_ctx =
        (struct km_AesCmacDescCtx *)shash_desc_ctx(desc);

    /* non-destructive -- the desc remains live and can continue streaming. */
    XMEMCPY(out, &d_ctx->st, sizeof(d_ctx->st));

    return 0;
}

static int km_AesCmacImport(struct shash_desc *desc, const void *in)
{
    struct km_AesCmacDescCtx *d_ctx =
        (struct km_AesCmacDescCtx *)shash_desc_ctx(desc);
    const struct km_AesCmacExportState *st =
        (const struct km_AesCmacExportState *)in;

    /* An out-of-range bufferSz would underflow the remaining-space
     * calculation in the wc_CmacUpdate() buffering path -- reject before
     * installing anything.
     */
    if (st->bufferSz > WC_AES_BLOCK_SIZE)
        return -EINVAL;

    /* Like .init, .import overwrites the desc ctx unconditionally -- the
     * prior contents are the caller's responsibility and may be uninitialized
     * or deliberately poisoned (c.f. testmgr_poison() in crypto/testmgr.c).
     * As pure inline POD, they hold nothing to interpret, free, or zeroize.
     */
    XMEMCPY(&d_ctx->st, st, sizeof(d_ctx->st));

    return 0;
}

static struct shash_alg cmacAesAlg =
{
    .digestsize     =       WC_AES_BLOCK_SIZE,
    .init           =       km_AesCmacInit,
    .update         =       km_AesCmacUpdate,
    .final          =       km_AesCmacFinal,
    .finup          =       km_AesCmacFinup,
    .digest         =       km_AesCmacDigest,
    .setkey         =       km_AesCmacSetKey,
    .export         =       km_AesCmacExport,
    .import         =       km_AesCmacImport,
    .exit_tfm       =       km_AesCmacExitTfm,
    .descsize       =       sizeof(struct km_AesCmacDescCtx),
    .statesize      =       sizeof(struct km_AesCmacExportState),
    .base           =       {
        .cra_name        =      WOLFKM_AESCMAC_NAME,
        .cra_driver_name =      WOLFKM_AESCMAC_DRIVER,
        .cra_priority    =      WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
        .cra_blocksize   =      WC_AES_BLOCK_SIZE,
        .cra_ctxsize     =      sizeof(struct km_AesCmacTfmCtx),
        .cra_module      =      THIS_MODULE
    }
};
static int cmacAesAlg_loaded = 0;

static int linuxkm_test_aescmac(void)
{
    wc_test_ret_t wc_ret;
    int ret = 0;
    struct crypto_shash *tfm = NULL;
    struct shash_desc *desc = NULL;
    struct shash_desc *desc2 = NULL;
    struct km_AesCmacExportState export_state;
    size_t desc_size = 0;

    /* SP 800-38B / RFC 4493 example vectors */
    static const byte key128[AES_128_KEY_SIZE] =
    {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    static const byte key256[AES_256_KEY_SIZE] =
    {
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
        0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
        0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
        0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4
    };
    static const byte m_vector[40] =
    {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
        0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
        0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11
    };
    /* CMAC-AES128, Mlen=128 (first block of m_vector) */
    static const byte tag128_m16[WC_AES_BLOCK_SIZE] =
    {
        0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
        0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c
    };
    /* CMAC-AES128, Mlen=320 */
    static const byte tag128_m40[WC_AES_BLOCK_SIZE] =
    {
        0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30,
        0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27
    };
    /* CMAC-AES256, Mlen=320 */
    static const byte tag256_m40[WC_AES_BLOCK_SIZE] =
    {
        0xaa, 0xf3, 0xd8, 0xf1, 0xde, 0x56, 0x40, 0xc2,
        0x32, 0xf5, 0xb1, 0x69, 0xb9, 0xc9, 0x11, 0xe6
    };
    byte tag[WC_AES_BLOCK_SIZE];

    /* First, the wolfCrypt-native KATs. */
    wc_ret = cmac_test();
    if (wc_ret < 0) {
        wc_test_render_error_message("cmac_test failed: ", wc_ret);
        return WC_TEST_RET_DEC_EC(wc_ret);
    }

    /* Now the kernel crypto part. */

    tfm = crypto_alloc_shash(WOLFKM_AESCMAC_NAME, 0, 0);
    if (IS_ERR(tfm)) {
        ret = (int)PTR_ERR(tfm);
        pr_err("ERROR: allocating shash algorithm %s failed: %d\n",
               WOLFKM_AESCMAC_NAME, ret);
        tfm = NULL;
        goto test_cmac_end;
    }

    ret = check_shash_driver_masking(tfm, WOLFKM_AESCMAC_NAME,
                                     WOLFKM_AESCMAC_DRIVER);
    if (ret)
        goto test_cmac_end;

    if (crypto_shash_digestsize(tfm) != WC_AES_BLOCK_SIZE) {
        pr_err("ERROR: shash algorithm %s crypto_shash_digestsize()"
               " returned %d but expected %d\n",
               WOLFKM_AESCMAC_DRIVER, crypto_shash_digestsize(tfm),
               WC_AES_BLOCK_SIZE);
        ret = -EINVAL;
        goto test_cmac_end;
    }

    desc_size = sizeof(struct shash_desc) + crypto_shash_descsize(tfm);
    desc = (struct shash_desc *)malloc(desc_size);
    if (! desc) {
        pr_err("ERROR: malloc failed\n");
        ret = -ENOMEM;
        goto test_cmac_end;
    }
    XMEMSET(desc, 0, desc_size);
    desc->tfm = tfm;

    /* Undersized/oversized keys must be rejected at setkey time. */
    if (crypto_shash_setkey(tfm, key256, AES_256_KEY_SIZE - 1) == 0) {
        pr_err("ERROR: crypto_shash_setkey for %s accepted an invalid"
               " key length.\n", WOLFKM_AESCMAC_NAME);
        ret = -EINVAL;
        goto test_cmac_end;
    }

    ret = crypto_shash_setkey(tfm, key128, sizeof(key128));
    if (ret) {
        pr_err("ERROR: crypto_shash_setkey for %s returned: %d\n",
               WOLFKM_AESCMAC_NAME, ret);
        goto test_cmac_end;
    }

    /* One-shot digest, single-block message. */
    ret = crypto_shash_digest(desc, m_vector, WC_AES_BLOCK_SIZE, tag);
    if (ret) {
        pr_err("ERROR: crypto_shash_digest for %s returned: %d\n",
               WOLFKM_AESCMAC_NAME, ret);
        goto test_cmac_end;
    }
    if (XMEMCMP(tag, tag128_m16, sizeof(tag)) != 0) {
        pr_err("ERROR: %s one-shot KAT mismatch (AES-128, Mlen=128)\n",
               WOLFKM_AESCMAC_DRIVER);
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto test_cmac_end;
    }

    /* Incremental init/update/final, with an unaligned split that straddles
     * a block boundary, exercising the Cmac buffering path.
     */
    ret = crypto_shash_init(desc);
    if (ret) {
        pr_err("ERROR: crypto_shash_init for %s returned: %d\n",
               WOLFKM_AESCMAC_NAME, ret);
        goto test_cmac_end;
    }
    ret = crypto_shash_update(desc, m_vector, 7);
    if (ret == 0)
        ret = crypto_shash_update(desc, m_vector + 7, sizeof(m_vector) - 7);
    if (ret) {
        pr_err("ERROR: crypto_shash_update for %s returned: %d\n",
               WOLFKM_AESCMAC_NAME, ret);
        goto test_cmac_end;
    }
    ret = crypto_shash_final(desc, tag);
    if (ret) {
        pr_err("ERROR: crypto_shash_final for %s returned: %d\n",
               WOLFKM_AESCMAC_NAME, ret);
        goto test_cmac_end;
    }
    if (XMEMCMP(tag, tag128_m40, sizeof(tag)) != 0) {
        pr_err("ERROR: %s incremental KAT mismatch (AES-128, Mlen=320)\n",
               WOLFKM_AESCMAC_DRIVER);
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto test_cmac_end;
    }

    /* Re-init over a live mid-stream desc: under the kernel's desc ctx
     * contract this discards the prior state without final, which must be
     * loss-free by construction (nothing desc-owned to leak).
     */
    ret = crypto_shash_init(desc);
    if (ret == 0)
        ret = crypto_shash_update(desc, m_vector, 7);
    if (ret == 0)
        ret = crypto_shash_init(desc);
    if (ret == 0)
        ret = crypto_shash_update(desc, m_vector, sizeof(m_vector));
    if (ret == 0)
        ret = crypto_shash_final(desc, tag);
    if (ret) {
        pr_err("ERROR: shash re-init sequence for %s returned: %d\n",
               WOLFKM_AESCMAC_NAME, ret);
        goto test_cmac_end;
    }
    if (XMEMCMP(tag, tag128_m40, sizeof(tag)) != 0) {
        pr_err("ERROR: %s re-init KAT mismatch (AES-128, Mlen=320)\n",
               WOLFKM_AESCMAC_DRIVER);
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto test_cmac_end;
    }

    /* Export/import round trip: export desc mid-stream, import into a second,
     * deliberately poisoned desc, and finish both independently.  This
     * validates true cross-desc snapshot semantics, which testmgr's same-desc
     * reimport sequencing cannot distinguish from pointer aliasing.
     */
    if (crypto_shash_statesize(tfm) !=
        sizeof(struct km_AesCmacExportState))
    {
        pr_err("ERROR: shash algorithm %s crypto_shash_statesize()"
               " returned %d but expected %d\n",
               WOLFKM_AESCMAC_DRIVER, crypto_shash_statesize(tfm),
               (int)sizeof(struct km_AesCmacExportState));
        ret = -EINVAL;
        goto test_cmac_end;
    }

    desc2 = (struct shash_desc *)malloc(desc_size);
    if (! desc2) {
        pr_err("ERROR: malloc failed\n");
        ret = -ENOMEM;
        goto test_cmac_end;
    }
    XMEMSET(desc2, 0xa5, desc_size); /* poison, a la testmgr */
    desc2->tfm = tfm;

    ret = crypto_shash_init(desc);
    if (ret == 0)
        ret = crypto_shash_update(desc, m_vector, 7);
    if (ret == 0)
        ret = crypto_shash_export(desc, &export_state);
    if (ret) {
        pr_err("ERROR: shash export sequence for %s returned: %d\n",
               WOLFKM_AESCMAC_NAME, ret);
        goto test_cmac_end;
    }

    ret = crypto_shash_import(desc2, &export_state);
    if (ret == 0)
        ret = crypto_shash_update(desc2, m_vector + 7, sizeof(m_vector) - 7);
    if (ret == 0)
        ret = crypto_shash_final(desc2, tag);
    if (ret) {
        pr_err("ERROR: shash import sequence for %s returned: %d\n",
               WOLFKM_AESCMAC_NAME, ret);
        goto test_cmac_end;
    }
    if (XMEMCMP(tag, tag128_m40, sizeof(tag)) != 0) {
        pr_err("ERROR: %s import-continuation KAT mismatch"
               " (AES-128, Mlen=320)\n", WOLFKM_AESCMAC_DRIVER);
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto test_cmac_end;
    }

    /* The exporting desc must remain live and correct. */
    ret = crypto_shash_update(desc, m_vector + 7, sizeof(m_vector) - 7);
    if (ret == 0)
        ret = crypto_shash_final(desc, tag);
    if (ret) {
        pr_err("ERROR: shash post-export continuation for %s returned: %d\n",
               WOLFKM_AESCMAC_NAME, ret);
        goto test_cmac_end;
    }
    if (XMEMCMP(tag, tag128_m40, sizeof(tag)) != 0) {
        pr_err("ERROR: %s post-export continuation KAT mismatch"
               " (AES-128, Mlen=320)\n", WOLFKM_AESCMAC_DRIVER);
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto test_cmac_end;
    }

    /* Malformed state must be rejected before installation. */
    export_state.bufferSz = WC_AES_BLOCK_SIZE + 1;
    if (crypto_shash_import(desc2, &export_state) == 0) {
        pr_err("ERROR: crypto_shash_import for %s accepted an"
               " out-of-range bufferSz.\n", WOLFKM_AESCMAC_NAME);
        ret = -EINVAL;
        goto test_cmac_end;
    }

    /* Rekey with AES-256 and confirm one-shot. */
    ret = crypto_shash_setkey(tfm, key256, sizeof(key256));
    if (ret) {
        pr_err("ERROR: crypto_shash_setkey for %s returned: %d\n",
               WOLFKM_AESCMAC_NAME, ret);
        goto test_cmac_end;
    }
    ret = crypto_shash_digest(desc, m_vector, sizeof(m_vector), tag);
    if (ret) {
        pr_err("ERROR: crypto_shash_digest for %s returned: %d\n",
               WOLFKM_AESCMAC_NAME, ret);
        goto test_cmac_end;
    }
    if (XMEMCMP(tag, tag256_m40, sizeof(tag)) != 0) {
        pr_err("ERROR: %s one-shot KAT mismatch (AES-256, Mlen=320)\n",
               WOLFKM_AESCMAC_DRIVER);
        ret = LINUXKM_LKCAPI_AES_KAT_MISMATCH_E;
        goto test_cmac_end;
    }

test_cmac_end:

    ForceZero(&export_state, sizeof(export_state));
    if (desc2) {
        ForceZero(desc2, desc_size);
        free(desc2);
    }
    if (desc) {
        ForceZero(desc, desc_size);
        free(desc);
    }
    if (tfm)
        crypto_free_shash(tfm);

    return ret;
}

#endif /* LINUXKM_LKCAPI_REGISTER_AESCMAC */

#endif /* LINUXKM_LKCAPI_REGISTER_AES */

#endif /* !WC_SKIP_INCLUDED_C_FILES */
