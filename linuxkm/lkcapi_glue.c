/* lkcapi_glue.c -- glue logic to register wolfCrypt implementations with
 * the Linux Kernel Cryptosystem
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

/* included by linuxkm/module_hooks.c */
#ifndef WC_SKIP_INCLUDED_C_FILES

#ifndef LINUXKM_LKCAPI_REGISTER
    #error lkcapi_glue.c included in non-LINUXKM_LKCAPI_REGISTER project.
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 4, 0)
    #error LINUXKM_LKCAPI_REGISTER is supported only on Linux kernel versions >= 4.4.0.
#endif

#ifdef WC_LINUX_CONFIG_SELFTESTS
    /* kernel crypto self-test includes test setups that have different expected
     * results FIPS vs non-FIPS, and the required kernel exported symbol
     * "fips_enabled" is only available in CONFIG_CRYPTO_FIPS kernels (otherwise
     * it's a macro hardcoding it to literal 0).
     */
    #if defined(HAVE_FIPS) && !defined(CONFIG_CRYPTO_FIPS)
        #error wolfCrypt HAVE_FIPS with kernel CONFIG_CRYPTO_MANAGER requires kernel CONFIG_CRYPTO_FIPS.
    #endif
#endif

/* need misc.c for ForceZero(). */
#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#ifndef WOLFSSL_LINUXKM_LKCAPI_PRIORITY
    /* Larger number means higher priority.  The highest in-tree priority is
     * 4001, in the Cavium driver.
     *
     * Note bene, when the kernel dynamically constructs compound algorithms, it
     * computes their priorities by multiplying the priority of the base
     * algorithm by up to 10, and/or adding to it the priority of a second base
     * algorithm, or a constant up to 200, so it's not safe to use a value near
     * INT_MAX here.
     */
    #define WOLFSSL_LINUXKM_LKCAPI_PRIORITY 100000
#endif

#ifdef WC_LINUX_CONFIG_SELFTESTS_FULL
    static int disable_setkey_warnings = 0;
#else
    #define disable_setkey_warnings 0
#endif

#ifdef HAVE_FIPS
    #ifndef HAVE_FIPS_VERSION
        #define WOLFKM_DRIVER_FIPS "-fips-140"
    #elif HAVE_FIPS_VERSION >= 5
        #define WOLFKM_DRIVER_FIPS "-fips-140-3"
    #elif HAVE_FIPS_VERSION == 2
        #define WOLFKM_DRIVER_FIPS "-fips-140-2"
    #else
        #define WOLFKM_DRIVER_FIPS "-fips-140"
    #endif
#else
    #define WOLFKM_DRIVER_FIPS ""
#endif

#define WOLFKM_DRIVER_SUFFIX_BASE "-wolfcrypt" WOLFKM_DRIVER_FIPS

#define WOLFKM_INSTALL_NOTICE(alg)                                      \
    pr_info("%s self-test OK -- "                                       \
            "registered for %s with priority %d.\n",                    \
            (alg).base.cra_driver_name,                                 \
            (alg).base.cra_name,                                        \
            (alg).base.cra_priority);                                   \

#if defined(WOLFSSL_AESNI) || defined(USE_INTEL_SPEEDUP) || \
    defined(USE_INTEL_SPEEDUP_FOR_AES)
    #define LKCAPI_HAVE_ARCH_ACCEL
#endif

/* v7 pins one lane per algorithm, so the shims keep no second key schedule.
 * Tried and failed to make a refused save reach one: skcipher from hardirq is
 * refused (crypto/skcipher.c:449), softirq always has SIMD (fpu/core.c:76). */
#if defined(HAVE_FIPS) && FIPS_VERSION3_GE(7,0,0) && \
    !defined(WOLFSSL_FIPS_DEV) && !defined(WOLFSSL_FIPS_DEV_NO_POST)
    #undef WC_LINUXKM_C_FALLBACK_IN_SHIMS
#elif defined(LKCAPI_HAVE_ARCH_ACCEL) &&                 \
    (!defined(WC_C_DYNAMIC_FALLBACK) ||                  \
     (defined(HAVE_FIPS) && FIPS_VERSION3_LT(6,0,0))) && \
    !defined(WC_LINUXKM_C_FALLBACK_IN_SHIMS)
    #define WC_LINUXKM_C_FALLBACK_IN_SHIMS
#elif !defined(LKCAPI_HAVE_ARCH_ACCEL)
    #undef WC_LINUXKM_C_FALLBACK_IN_SHIMS
#endif

/* With one lane and no fallback, the save has to be available in every context
 * the kernel may call us from.  The module's own XSAVE/FXSAVE area supplies it
 * in hardirq and NMI as well (linuxkm/x86_vector_register_glue.c). */
#if defined(HAVE_FIPS) && FIPS_VERSION3_GE(7,0,0) &&                     \
    !defined(WOLFSSL_FIPS_DEV) && !defined(WOLFSSL_FIPS_DEV_NO_POST) &&  \
    defined(CONFIG_X86) && defined(WOLFSSL_USE_SAVE_VECTOR_REGISTERS) && \
    !defined(WC_SVR_USE_NATIVE_REG_BUFS)
    #error FIPS v7 LKCAPI needs WC_SVR_USE_NATIVE_REG_BUFS: one lane, no fallback.
#endif

#if defined(WC_LINUXKM_C_FALLBACK_IN_SHIMS) && !defined(CAN_SAVE_VECTOR_REGISTERS)
    #error WC_LINUXKM_C_FALLBACK_IN_SHIMS is defined but CAN_SAVE_VECTOR_REGISTERS is missing.
#endif

/* The FIPS v7 approved-mode gates (see the WC_HAVE_FIPS_INDICATOR comment in
 * fips.c) change what the glue sees at the module boundary: refused services
 * must not be registered, and the WC_FIPS_NOT_APPROVED indicator must be
 * absorbed where the LKCAPI calling contract has no ride for it. */
#if defined(HAVE_FIPS) && FIPS_VERSION3_GE(7,0,0) &&                    \
    ((defined(WC_HAVE_FIPS_INDICATOR) && !defined(FIPS_NO_WRAPPERS)) || \
     defined(WC_FIPS_HAVE_NATIVE_TAINT_TRACKING))
    /* Presence test, not lineage test: the gates are needed when either the
     * fips repo attests the indicator (WC_HAVE_FIPS_INDICATOR) or libwolfssl
     * itself generates indications (WC_FIPS_HAVE_NATIVE_TAINT_TRACKING), since a
     * fips lineage without the attestation can still pair with a taint-
     * tracking wolfCrypt that delivers WC_FIPS_NOT_APPROVED to the glue. */
    #define LKCAPI_FIPS_APPROVED_MODE_GATES
#endif

/* A WC_FIPS_NOT_APPROVED indicator from a module service (caller-seeded
 * keygen via CallerSeedResult(), an SSP-bearing op on a fipsTainted key,
 * a non-approved algorithm per IG C.N) has no ride in the LKCAPI calling
 * contract, and is absorbed only inside the two sanctioned self-test
 * contexts, which the two-leg predicate recognizes exactly:
 *
 *   - the crypto manager's larval test window (CRYPTO_ALG_TESTED still
 *     clear on the alg, in-kernel since 2.6.28): testmgr runs in its own
 *     cryptomgr_test kthread, so this leg pivots on the alg's lifecycle,
 *     not the caller's pid.  Every runtime lookup waits on the larval
 *     until the flag is set, so this leg can never leak absorption to a
 *     runtime caller.
 *
 *   - this module's own KAT work: same pid as the registration claim,
 *     task context.  The KATs run after their alg registers (TESTED may
 *     already be set), so the window leg doesn't cover them.  The
 *     in_task() conjunct is load-bearing: an interrupt handler that
 *     fires on top of the registering task would otherwise match its
 *     pid and see self-test semantics for a runtime call.  (The
 *     module's own KAT work is always a regular task -- the insmod --
 *     by design; the kernel's testmgr work is not, which is why the
 *     window leg exists.)
 *
 * Any other caller gets the honest FIPS_UNAPPROVED_E refusal.  This
 * can't mask a failure: the indicator is the only positive return from
 * these services.  LKCAPI_ABSORB_INDICATOR_SELFTEST() is the pid-leg-
 * only form, for the module's internal KAT helpers (no tfm at hand,
 * always the registering task).
 */
#ifdef LKCAPI_FIPS_APPROVED_MODE_GATES
    /* The indication's spelling follows fips_test.h: through the fips.c
     * service layer it is WC_FIPS_NOT_APPROVED; without one
     * (WOLFSSL_FIPS_DEV_NO_POST) it is FIPS_UNAPPROVED_E. */
    #ifdef WOLFSSL_FIPS_DEV_NO_POST
        #define LKCAPI_FIPS_INDICATION WC_NO_ERR_TRACE(FIPS_UNAPPROVED_E)
    #else
        #define LKCAPI_FIPS_INDICATION WC_FIPS_NOT_APPROVED
    #endif
    #define LKCAPI_ABSORB_INDICATOR_SELFTEST(err)          \
        do {                                               \
            if ((err) == LKCAPI_FIPS_INDICATION) {           \
                int lkcapi_asi_pid_ =                      \
                    (int)WOLFSSL_ATOMIC_LOAD(              \
                        linuxkm_lkcapi_registering_pid);   \
                if ((lkcapi_asi_pid_ !=                    \
                     LINUXKM_LKCAPI_REGISTERING_NO_PID) && \
                    in_task() &&                           \
                    (lkcapi_asi_pid_ ==                    \
                     (int)task_pid_nr(current)))           \
                    (err) = 0;                             \
                else                                       \
                    (err) = FIPS_UNAPPROVED_E;             \
            }                                              \
        } while (0)
    #define LKCAPI_ABSORB_INDICATOR_TFM(err, base_tfm)     \
        do {                                               \
            if ((err) == LKCAPI_FIPS_INDICATION) {           \
                if (! ((base_tfm)->__crt_alg->cra_flags &  \
                       CRYPTO_ALG_TESTED))                 \
                    (err) = 0;                             \
                else                                       \
                    LKCAPI_ABSORB_INDICATOR_SELFTEST(err); \
            }                                              \
        } while (0)
#else
    #define LKCAPI_ABSORB_INDICATOR_SELFTEST(err) WC_DO_NOTHING
    /* Consume base_tfm: some call sites (km_xmss_verify_common()) take it
     * as a parameter solely for this macro. */
    #define LKCAPI_ABSORB_INDICATOR_TFM(err, base_tfm) \
        do { (void)(base_tfm); } while (0)
#endif

/* Map a wolfCrypt return to the errno an LKCAPI op callback reports,
 * preserving the FIPS v7 refusal taxonomy (see CastClassify() in
 * fips_test.c).  FIPS_NOT_ALLOWED_E means a FAILED module --
 * reload-only, so the module is gone as a service, which in kernel
 * idiom is -ENODEV (matching FIPS_rerun_self_test_handler() in
 * module_hooks.c).  NOT_READY_E is a transient -- a self-test in
 * flight, or an infrastructure transient -- but the errno that says
 * "retry" is context-dependent, so those call sites pass it:
 *   -EAGAIN  where repeating the same call is sound: setkey, one-shot
 *            crypt/digest/sign/verify/KEM ops, import probes;
 *   -EBUSY   from tfm-init callbacks ONLY -- never from a request op,
 *            where crypto_wait_req() treats -EBUSY as backlogged and
 *            sleeps on a completion that never fires -- because
 *            -EAGAIN at tfm init makes
 *            __crypto_alloc_tfm()/crypto_create_tfm_node() call
 *            crypto_shoot_alg() (CRYPTO_ALG_DYING), killing the
 *            registration so the alloc retry resolves to the
 *            next-priority (unvalidated) implementation;
 *   -EIO     from streaming update/final arms that destroy the
 *            operation state on the way out: the instance is dead, and
 *            -EAGAIN would invite a retry that silently computes on a
 *            fresh (empty) state.
 * Anything else maps to the caller's fallback, -EINVAL at most call
 * sites. */
WC_MAYBE_UNUSED static WC_INLINE int lkcapi_wc_errno_ex(int wc_ret,
                                                        int transient,
                                                        int fallback)
{
    if (wc_ret == WC_NO_ERR_TRACE(NOT_READY_E))
        return transient;
    if (wc_ret == WC_NO_ERR_TRACE(FIPS_NOT_ALLOWED_E))
        return -ENODEV;
    if ((wc_ret == WC_NO_ERR_TRACE(MEMORY_E)) ||
        (wc_ret == WC_NO_ERR_TRACE(MP_MEM)))
        return -ENOMEM;
    if (wc_ret == WC_NO_ERR_TRACE(INTERRUPTED_E))
        return -EINTR;
    return fallback;
}
#define lkcapi_wc_errno(wc_ret, fallback) \
    lkcapi_wc_errno_ex(wc_ret, -EAGAIN, fallback)

WC_MAYBE_UNUSED static int check_skcipher_driver_masking(struct crypto_skcipher *tfm, const char *alg_name, const char *expected_driver_name) {
#ifdef LINUXKM_LKCAPI_PRIORITY_ALLOW_MASKING
    (void)tfm; (void)alg_name; (void)expected_driver_name;
    return 0;
#else
    const char *actual_driver_name;
    int ret;
    int alloced_tfm = 0;

    if (! tfm) {
        alloced_tfm = 1;
        tfm = crypto_alloc_skcipher(alg_name, 0, 0);
    }
    if (IS_ERR(tfm)) {
        pr_err("error: allocating skcipher algorithm %s failed: %d\n",
               alg_name, (int)PTR_ERR(tfm));
        return -EINVAL;
    }
    actual_driver_name = crypto_tfm_alg_driver_name(crypto_skcipher_tfm(tfm));
    if (strcmp(actual_driver_name, expected_driver_name)) {
        pr_err("error: unexpected implementation for %s: %s (expected %s)\n",
               alg_name, actual_driver_name, expected_driver_name);
        ret = -ENOENT;
    } else
        ret = 0;

    if (alloced_tfm)
        crypto_free_skcipher(tfm);

    return ret;
#endif
}

WC_MAYBE_UNUSED static int check_aead_driver_masking(struct crypto_aead *tfm, const char *alg_name, const char *expected_driver_name) {
#ifdef LINUXKM_LKCAPI_PRIORITY_ALLOW_MASKING
    (void)tfm; (void)alg_name; (void)expected_driver_name;
    return 0;
#else
    const char *actual_driver_name;
    int ret;
    int alloced_tfm = 0;

    if (! tfm) {
        alloced_tfm = 1;
        tfm = crypto_alloc_aead(alg_name, 0, 0);
    }
    if (IS_ERR(tfm)) {
        pr_err("error: allocating AEAD algorithm %s failed: %d\n",
               alg_name, (int)PTR_ERR(tfm));
        return -EINVAL;
    }
    actual_driver_name = crypto_tfm_alg_driver_name(crypto_aead_tfm(tfm));
    if (strcmp(actual_driver_name, expected_driver_name)) {
        pr_err("error: unexpected implementation for %s: %s (expected %s)\n",
               alg_name, actual_driver_name, expected_driver_name);
        ret = -ENOENT;
    } else
        ret = 0;

    if (alloced_tfm)
        crypto_free_aead(tfm);

    return ret;
#endif
}

WC_MAYBE_UNUSED static int check_shash_driver_masking(struct crypto_shash *tfm, const char *alg_name, const char *expected_driver_name) {
#ifdef LINUXKM_LKCAPI_PRIORITY_ALLOW_MASKING
    (void)tfm; (void)alg_name; (void)expected_driver_name;
    return 0;
#else
    const char *actual_driver_name;
    int ret;
    int alloced_tfm = 0;

    if (! tfm) {
        alloced_tfm = 1;
        tfm = crypto_alloc_shash(alg_name, 0, 0);
    }
    if (IS_ERR(tfm)) {
        pr_err("error: allocating shash algorithm %s failed: %d\n",
               alg_name, (int)PTR_ERR(tfm));
        return -EINVAL;
    }
    actual_driver_name = crypto_tfm_alg_driver_name(crypto_shash_tfm(tfm));
    if (strcmp(actual_driver_name, expected_driver_name)) {
        pr_err("error: unexpected implementation for %s: %s (expected %s)\n",
               alg_name, actual_driver_name, expected_driver_name);
        ret = -ENOENT;
    } else
        ret = 0;

    if (alloced_tfm)
        crypto_free_shash(tfm);

    return ret;
#endif
}

/* The pid of the task holding the registration claim,
 * LINUXKM_LKCAPI_REGISTERING_NO_PID when none (the in_fips_test
 * idiom): one atomic serves as both the mutual exclusion (claim by
 * compare-exchange from the empty value) and the scope of the
 * seed-indicator absorb, so a concurrent kernel thread's seed-form
 * service call during the registration window gets the honest
 * refusal -- another thread's service is not this module's
 * self-test. */
#define LINUXKM_LKCAPI_REGISTERING_NO_PID (-1)
static wolfSSL_Atomic_Int linuxkm_lkcapi_registering_pid =
    WOLFSSL_ATOMIC_INITIALIZER(LINUXKM_LKCAPI_REGISTERING_NO_PID);

/* Default builds define HAVE_ALL_CURVES rather than the individual HAVE_ECC192
 * and HAVE_ECC521, so keying on HAVE_ECC192 and HAVE_ECC521 alone would leave
 * those curves out of default builds. */
#if (defined(HAVE_ECC192) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 192 && !defined(CONFIG_CRYPTO_FIPS) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_LT(7,0,0) || \
    FIPS_VERSION3_GE(7,1,0))
    /* only register p192 if enabled specifically or via _ALL, and not if the
     * target kernel is FIPS. */
    #ifndef LINUXKM_ECC192
        #define LINUXKM_ECC192
    #endif
#elif defined(LINUXKM_ECC192) && (defined(CONFIG_CRYPTO_FIPS) || \
    (FIPS_VERSION3_GE(7,0,0) && FIPS_VERSION3_LT(7,1,0)))
    #error Unsupported configuration for SECP192R1.
#endif
#if (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 521) && !defined(LINUXKM_ECC521)
    #define LINUXKM_ECC521
#endif

/* With the approved-mode gates active, wc_ecc_shared_secret() refuses P-192
 * (EccCurveAllowed() in fips.c admits only P-256/384/521 for ECDH), so the
 * ECDH P-192 glue cannot work -- leave it out.  ECDSA P-192 stays
 * registered: P-192 verify is allowed for legacy use. */
#if defined(LINUXKM_ECC192) && !defined(LKCAPI_FIPS_APPROVED_MODE_GATES)
    #define LINUXKM_ECDH_ECC192
#endif

#include "lkcapi_aes_glue.c"
#include "lkcapi_sha_glue.c" /* must be included before the PK glue, to make the
                              * crypto_default_rng usable therein when
                              * LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT.
                              */

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 2, 0)
    /* crypto_register_kpp() added in kernel 4.8, and akcipher didn't have its
     * modern verify request layout until 5.2.
     */
    #if defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
        defined(LINUXKM_LKCAPI_REGISTER_ECDSA) || \
        defined(LINUXKM_LKCAPI_REGISTER_ECDH) || \
        defined(LINUXKM_LKCAPI_REGISTER_RSA) || \
        defined(LINUXKM_LKCAPI_REGISTER_DH) || \
        defined(LINUXKM_LKCAPI_REGISTER_ED) || \
        defined(LINUXKM_LKCAPI_REGISTER_FALCON) || \
        defined(LINUXKM_LKCAPI_REGISTER_MLDSA) || \
        defined(LINUXKM_LKCAPI_REGISTER_MLKEM) || \
        defined(LINUXKM_LKCAPI_REGISTER_SLHDSA) || \
        defined(LINUXKM_LKCAPI_REGISTER_LMS) || \
        defined(LINUXKM_LKCAPI_REGISTER_XMSS) || \
        defined(LINUXKM_LKCAPI_REGISTER_FRODOKEM)
        #error LKCAPI PK registrations require kernel >= 5.2.
    #endif
#else /* LINUX_VERSION_CODE >= KERNEL_VERSION(5, 2, 0) */
    #include "lkcapi_ecdsa_glue.c"
    #include "lkcapi_ed_glue.c"
    #include "lkcapi_mldsa_glue.c"
    #include "lkcapi_slhdsa_glue.c"
    #include "lkcapi_falcon_glue.c"
    #include "lkcapi_lms_glue.c"
    #include "lkcapi_xmss_glue.c"
    #include "lkcapi_mlkem_glue.c"
    #include "lkcapi_ecdh_glue.c"
    #include "lkcapi_rsa_glue.c"
    #include "lkcapi_dh_glue.c"
    #include "lkcapi_frodokem_glue.c"
#endif /* LINUX_VERSION_CODE >= KERNEL_VERSION(5, 2, 0) */

static int linuxkm_lkcapi_register(void);
static int linuxkm_lkcapi_unregister(void);

#if defined(HAVE_FIPS) && defined(CONFIG_CRYPTO_FIPS) && defined(WC_LINUX_CONFIG_SELFTESTS)
static int enabled_kernel_fips_enabled = 0;
#endif

static ssize_t install_algs_handler(WC_MODULE_ATTR_CONST struct module_attribute *mattr, struct module_kobject *mk,
                              const char *buf, size_t count)
{
    int arg;
    int ret;

    (void)mattr;
    (void)mk;

    if (kstrtoint(buf, 10, &arg) || arg != 1)
        return -EINVAL;

    pr_info("wolfCrypt: Installing algorithms\n");

    ret = linuxkm_lkcapi_register();
    if (ret != 0)
        return ret;

    return count;
}

static ssize_t deinstall_algs_handler(WC_MODULE_ATTR_CONST struct module_attribute *mattr, struct module_kobject *mk,
                              const char *buf, size_t count)
{
    int arg;
    int ret;

    (void)mattr;
    (void)mk;

    if (kstrtoint(buf, 10, &arg) || arg != 1)
        return -EINVAL;

    pr_info("wolfCrypt: Deinstalling algorithms\n");

    ret = linuxkm_lkcapi_unregister();
    if (ret != 0)
        return ret;

#if defined(HAVE_FIPS) && defined(CONFIG_CRYPTO_FIPS) && defined(WC_LINUX_CONFIG_SELFTESTS)
    if (enabled_kernel_fips_enabled) {
        pr_info("wolfCrypt: restoring fips_enabled to off.\n");
        enabled_kernel_fips_enabled = fips_enabled = 0;
    }
#endif

    return count;
}

/* create control channels at /sys/module/libwolfssl/{install_algs,deinstall_algs} */

static struct module_attribute install_algs_attr = __ATTR(install_algs, 0220, NULL, install_algs_handler);
static struct module_attribute deinstall_algs_attr = __ATTR(deinstall_algs, 0220, NULL, deinstall_algs_handler);

static int installed_sysfs_LKCAPI_files = 0;

static int linuxkm_lkcapi_sysfs_install(void) {
    int ret;
    if (! installed_sysfs_LKCAPI_files) {
        ret = linuxkm_sysfs_install_attr(&install_algs_attr.attr, NULL);
        if (ret)
            return ret;
        ret = linuxkm_sysfs_install_attr(&deinstall_algs_attr.attr, NULL);
        if (ret) {
            (void)linuxkm_sysfs_deinstall_attr(&install_algs_attr.attr, NULL);
            return ret;
        }

#ifdef WC_LINUXKM_HAVE_RNG_STATE_INVALIDATE_HANDLER
        ret = linuxkm_sysfs_install_attr(&wc_linuxkm_rng_state_invalidate_attr.attr,
                                                NULL);
        if (ret) {
            (void)linuxkm_sysfs_deinstall_attr(&deinstall_algs_attr.attr,
                                                      NULL);
            (void)linuxkm_sysfs_deinstall_attr(&install_algs_attr.attr,
                                                      NULL);
            return ret;
        }
#endif
#if defined(LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT) && \
    defined(WC_RNG_DEBUG_STATS)
        ret = linuxkm_sysfs_install_attr(&wc_linuxkm_rng_stats_attr.attr,
                                                NULL);
        if (ret) {
#ifdef WC_LINUXKM_HAVE_RNG_STATE_INVALIDATE_HANDLER
            (void)linuxkm_sysfs_deinstall_attr(&wc_linuxkm_rng_state_invalidate_attr.attr,
                                                      NULL);
#endif
            (void)linuxkm_sysfs_deinstall_attr(&deinstall_algs_attr.attr,
                                                      NULL);
            (void)linuxkm_sysfs_deinstall_attr(&install_algs_attr.attr,
                                                      NULL);
            return ret;
        }
#endif
        installed_sysfs_LKCAPI_files = 1;
    }
    return 0;
}

static int linuxkm_lkcapi_sysfs_deinstall(void) {
    if (installed_sysfs_LKCAPI_files) {
        int ret;
#if defined(LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT) && \
    defined(WC_RNG_DEBUG_STATS)
        ret = linuxkm_sysfs_deinstall_attr(&wc_linuxkm_rng_stats_attr.attr,
                                                  NULL);
        if (ret)
            return ret;
#endif
#ifdef WC_LINUXKM_HAVE_RNG_STATE_INVALIDATE_HANDLER
        /* removed first (LIFO), and in any case before RNG teardown can
         * begin: the store handler walks the registry and reaches the
         * daemon root. */
        ret = linuxkm_sysfs_deinstall_attr(&wc_linuxkm_rng_state_invalidate_attr.attr,
                                                  NULL);
        if (ret)
            return ret;
#endif
        ret = linuxkm_sysfs_deinstall_attr(&install_algs_attr.attr, NULL);
        if (ret)
            return ret;
        ret = linuxkm_sysfs_deinstall_attr(&deinstall_algs_attr.attr, NULL);
        if (ret)
            return ret;
        installed_sysfs_LKCAPI_files = 0;
    }
    return 0;
}

static int linuxkm_lkcapi_registered = 0;
static int linuxkm_lkcapi_n_registered = 0;

static int linuxkm_lkcapi_register(void)
{
    int ret = -1;
    int seen_err = 0;
    int current_linuxkm_lkcapi_registering_pid =
        LINUXKM_LKCAPI_REGISTERING_NO_PID;

#if defined(CONFIG_CRYPTO_FIPS) && !defined(HAVE_FIPS)
    if (fips_enabled) {
        pr_err("ERROR: can't load non-FIPS wolfCrypt module into fips_enabled kernel.\n");
        return -ECANCELED;
    }
#endif

    if (! wolfSSL_Atomic_Int_CompareExchange(
            &linuxkm_lkcapi_registering_pid,
            &current_linuxkm_lkcapi_registering_pid,
            task_pid_nr(current)))
    {
        return -EDEADLK;
    }

    if (WC_SIG_IGNORE_BEGIN() < 0) {
        ret = -ECANCELED;
        pr_err("ERROR: WC_SIG_IGNORE_BEGIN() failed.\n");
        goto out_without_sig_ignored;
    }

    ret = linuxkm_lkcapi_sysfs_install();
    if (ret)
        goto out;

#ifdef WC_LINUX_CONFIG_SELFTESTS_FULL
    /* temporarily disable warnings around setkey failures, which are expected
     * from the crypto fuzzer in FIPS configs, and potentially in others.
     * unexpected setkey failures are fatal errors returned by the fuzzer.
     */
    disable_setkey_warnings = 1;
#endif
#if !defined(LINUXKM_DONT_FORCE_FIPS_ENABLED) && \
    defined(HAVE_FIPS) && defined(CONFIG_CRYPTO_FIPS) && \
    defined(WC_LINUX_CONFIG_SELFTESTS)
    if (! fips_enabled) {
        /* assert system-wide FIPS status, to disable FIPS-forbidden
         * test vectors and fuzzing from the CRYPTO_MANAGER.
         */
        pr_info("wolfCrypt: changing fips_enabled from 0 to 1 for FIPS module.\n");
        enabled_kernel_fips_enabled = fips_enabled = 1;
    }
#endif

#define REGISTER_ALG(alg, alg_class, tester) do {                            \
        if (! alg ## _loaded) {                                              \
            ret =  (crypto_register_ ## alg_class)(&(alg));                  \
            if (ret) {                                                       \
                seen_err = ret;                                              \
                pr_err("ERROR: crypto_register_" #alg_class " for %s failed "\
                       "with return code %d.\n",                             \
                       (alg).base.cra_driver_name, ret);                     \
            } else {                                                         \
                ret = (tester());                                            \
                if (ret) {                                                   \
                    seen_err = -EINVAL;                                      \
                    pr_err("ERROR: wolfCrypt self-test for %s failed "       \
                           "with return code %d.\n",                         \
                           (alg).base.cra_driver_name, ret);                 \
                    (crypto_unregister_ ## alg_class)(&(alg));               \
                    if (! ((alg).base.cra_flags & CRYPTO_ALG_DEAD)) {        \
                        pr_err("ERROR: alg %s not _DEAD "                    \
                               "after crypto_unregister_%s -- "              \
                               "marking as loaded despite test failure.\n",  \
                               (alg).base.cra_driver_name,                   \
                               #alg_class);                                  \
                        alg ## _loaded = 1;                                  \
                        ++linuxkm_lkcapi_n_registered;                       \
                    }                                                        \
                } else {                                                     \
                    alg ## _loaded = 1;                                      \
                    ++linuxkm_lkcapi_n_registered;                           \
                    WOLFKM_INSTALL_NOTICE(alg)                               \
                }                                                            \
            }                                                                \
        }                                                                    \
    } while (0)

#if defined(HAVE_FIPS) && defined(WC_LINUX_CONFIG_SELFTESTS)
/* Same as above, but allow for option to skip problematic algs that are
 * not consistently labeled fips_allowed in crypto/testmgr.c, and hence
 * may be rejected by the kernel at runtime if is_fips is true. */
#define REGISTER_ALG_OPTIONAL(alg, alg_class, tester) do {\
        if (! alg ## _loaded) {                                              \
            ret =  (crypto_register_ ## alg_class)(&(alg));                  \
            if (ret) {                                                       \
                if (ret == WC_NO_ERR_TRACE(FIPS_NOT_ALLOWED_E)) {            \
                    pr_info("wolfCrypt: skipping FIPS-incompatible alg %s.\n", \
                            (alg).base.cra_driver_name);                     \
                }                                                            \
                else {                                                       \
                    seen_err = ret;                                          \
                    pr_err("ERROR: crypto_register_" #alg_class              \
                           " for %s failed "                                 \
                           "with return code %d.\n",                         \
                           (alg).base.cra_driver_name, ret);                 \
                }                                                            \
            } else {                                                         \
                ret = (tester());                                            \
                if (ret) {                                                   \
                    if (ret == WC_NO_ERR_TRACE(FIPS_NOT_ALLOWED_E)) {        \
                        pr_info("wolfCrypt: skipping FIPS-incompatible alg %s.\n", \
                                (alg).base.cra_driver_name);                 \
                    }                                                        \
                    else {                                                   \
                        seen_err = -EINVAL;                                  \
                        pr_err("ERROR: wolfCrypt self-test for %s failed "   \
                               "with return code %d.\n",                     \
                               (alg).base.cra_driver_name, ret);             \
                    }                                                        \
                    (crypto_unregister_ ## alg_class)(&(alg));               \
                    if (! ((alg).base.cra_flags & CRYPTO_ALG_DEAD)) {        \
                        pr_err("ERROR: alg %s not _DEAD "                    \
                               "after crypto_unregister_%s -- "              \
                               "marking as loaded despite test failure.\n",  \
                               (alg).base.cra_driver_name,                   \
                               #alg_class);                                  \
                        alg ## _loaded = 1;                                  \
                        ++linuxkm_lkcapi_n_registered;                       \
                    }                                                        \
                } else {                                                     \
                    alg ## _loaded = 1;                                      \
                    ++linuxkm_lkcapi_n_registered;                           \
                    WOLFKM_INSTALL_NOTICE(alg)                               \
                }                                                            \
            }                                                                \
        }                                                                    \
    } while (0)
#endif /* HAVE_FIPS && CONFIG_CRYPTO_MANAGER && etc.. */

    /* We always register the derivative/composite algs first, to assure that
     * the kernel doesn't synthesize them dynamically from our primitives.
     */

#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106
    REGISTER_ALG(gcmAesAead_rfc4106, aead, linuxkm_test_aesgcm_rfc4106);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM
    REGISTER_ALG(gcmAesAead, aead, linuxkm_test_aesgcm);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309
    REGISTER_ALG(ccmAesAead_rfc4309, aead, linuxkm_test_aesccm_rfc4309);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESCCM
    REGISTER_ALG(ccmAesAead, aead, linuxkm_test_aesccm);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESCMAC
    REGISTER_ALG(cmacAesAlg, shash, linuxkm_test_aescmac);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESXTS
    #ifdef WC_LINUXKM_AESXTS_BLKCIPHER_SHIM
    REGISTER_ALG(xtsAesAlg, wc_blkcipher, linuxkm_test_aesxts);
    #else
    REGISTER_ALG(xtsAesAlg, skcipher, linuxkm_test_aesxts);
    #endif
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESCFB
    REGISTER_ALG(cfbAesAlg, skcipher, linuxkm_test_aescfb);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESOFB
    REGISTER_ALG(ofbAesAlg, skcipher, linuxkm_test_aesofb);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESCBC
    #ifdef WC_LINUXKM_AESCBC_BLKCIPHER_SHIM
    REGISTER_ALG(cbcAesAlg, wc_blkcipher, linuxkm_test_aescbc);
    #else
    REGISTER_ALG(cbcAesAlg, skcipher, linuxkm_test_aescbc);
    #endif
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESCTR
    REGISTER_ALG(ctrAesAlg, skcipher, linuxkm_test_aesctr);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESECB
    REGISTER_ALG(ecbAesAlg, skcipher, linuxkm_test_aesecb);
#endif

/* SHA algs must be registered before PK algs, to make the crypto_default_rng
 * available beforehand when LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT.
 */
#ifdef LINUXKM_LKCAPI_REGISTER_SHA1_HMAC
    REGISTER_ALG(sha1_hmac_alg, shash, linuxkm_test_sha1_hmac);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_224_HMAC
    REGISTER_ALG(sha2_224_hmac_alg, shash, linuxkm_test_sha2_224_hmac);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_256_HMAC
    REGISTER_ALG(sha2_256_hmac_alg, shash, linuxkm_test_sha2_256_hmac);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_384_HMAC
    REGISTER_ALG(sha2_384_hmac_alg, shash, linuxkm_test_sha2_384_hmac);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_512_HMAC
    REGISTER_ALG(sha2_512_hmac_alg, shash, linuxkm_test_sha2_512_hmac);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_224_HMAC
    REGISTER_ALG(sha3_224_hmac_alg, shash, linuxkm_test_sha3_224_hmac);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_256_HMAC
    REGISTER_ALG(sha3_256_hmac_alg, shash, linuxkm_test_sha3_256_hmac);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_384_HMAC
    REGISTER_ALG(sha3_384_hmac_alg, shash, linuxkm_test_sha3_384_hmac);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_512_HMAC
    REGISTER_ALG(sha3_512_hmac_alg, shash, linuxkm_test_sha3_512_hmac);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA1
    REGISTER_ALG(sha1_alg, shash, linuxkm_test_sha1);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_224
    REGISTER_ALG(sha2_224_alg, shash, linuxkm_test_sha2_224);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_256
    REGISTER_ALG(sha2_256_alg, shash, linuxkm_test_sha2_256);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_384
    REGISTER_ALG(sha2_384_alg, shash, linuxkm_test_sha2_384);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_512
    REGISTER_ALG(sha2_512_alg, shash, linuxkm_test_sha2_512);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_224
    REGISTER_ALG(sha3_224_alg, shash, linuxkm_test_sha3_224);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_256
    REGISTER_ALG(sha3_256_alg, shash, linuxkm_test_sha3_256);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_384
    REGISTER_ALG(sha3_384_alg, shash, linuxkm_test_sha3_384);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_512
    REGISTER_ALG(sha3_512_alg, shash, linuxkm_test_sha3_512);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_HASH_DRBG
    /* special installation handler for wc_linuxkm_drbg, to conditionally
     * install it as the system-wide default rng.
     */
    if (! wc_linuxkm_drbg_loaded) {
        ret = wc_linuxkm_drbg_startup();
        if (ret == 0)
            ++linuxkm_lkcapi_n_registered;
        else
            seen_err = ret;
    }
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_ECDSA
    #if defined(LINUXKM_ECDSA_SIG_ALG)
        /* linux 6.13+: the ecdsa-nist-pN algs are struct sig_alg. */
        #if defined(LINUXKM_ECC192)
        REGISTER_ALG(ecdsa_nist_p192, sig,
                     linuxkm_test_ecdsa_nist_p192);
        #endif /* LINUXKM_ECC192 */

        REGISTER_ALG(ecdsa_nist_p256, sig,
                     linuxkm_test_ecdsa_nist_p256);

        REGISTER_ALG(ecdsa_nist_p384, sig,
                     linuxkm_test_ecdsa_nist_p384);

        #if defined(LINUXKM_ECC521)
        REGISTER_ALG(ecdsa_nist_p521, sig,
                     linuxkm_test_ecdsa_nist_p521);
        #endif /* LINUXKM_ECC521 */
    #elif (LINUX_VERSION_CODE < KERNEL_VERSION(6, 3, 0)) &&  \
        defined(HAVE_FIPS) && defined(CONFIG_CRYPTO_FIPS) && \
        defined(WC_LINUX_CONFIG_SELFTESTS)
        /*
         * ecdsa was not recognized as fips_allowed before linux v6.3
         * in kernel crypto/testmgr.c.
         */
        #if defined(LINUXKM_ECC192)
        REGISTER_ALG_OPTIONAL(ecdsa_nist_p192, akcipher,
                              linuxkm_test_ecdsa_nist_p192);
        #endif /* LINUXKM_ECC192 */

        REGISTER_ALG_OPTIONAL(ecdsa_nist_p256, akcipher,
                              linuxkm_test_ecdsa_nist_p256);

        REGISTER_ALG_OPTIONAL(ecdsa_nist_p384, akcipher,
                              linuxkm_test_ecdsa_nist_p384);

        #if defined(LINUXKM_ECC521)
        REGISTER_ALG_OPTIONAL(ecdsa_nist_p521, akcipher,
                              linuxkm_test_ecdsa_nist_p521);
        #endif /* LINUXKM_ECC521 */
    #else /* kernel 6.3-6.12 */
        #if defined(LINUXKM_ECC192)
        REGISTER_ALG(ecdsa_nist_p192, akcipher,
                     linuxkm_test_ecdsa_nist_p192);
        #endif /* LINUXKM_ECC192 */

        REGISTER_ALG(ecdsa_nist_p256, akcipher,
                     linuxkm_test_ecdsa_nist_p256);

        REGISTER_ALG(ecdsa_nist_p384, akcipher,
                     linuxkm_test_ecdsa_nist_p384);

        #if defined(LINUXKM_ECC521)
        REGISTER_ALG(ecdsa_nist_p521, akcipher,
                     linuxkm_test_ecdsa_nist_p521);
        #endif /* LINUXKM_ECC521 */
    #endif /* kernel 6.3-6.12 */

    #if (LINUX_VERSION_CODE < KERNEL_VERSION(6, 3, 0)) &&    \
        defined(HAVE_FIPS) && defined(CONFIG_CRYPTO_FIPS) && \
        defined(WC_LINUX_CONFIG_SELFTESTS)
    #endif

#endif /* LINUXKM_LKCAPI_REGISTER_ECDSA */

#ifdef LINUXKM_LKCAPI_REGISTER_ED25519
    /* the "ed25519"/"ed448" cra_names have no crypto/testmgr.c entries, so
     * alg_test() takes its "notest" path and passes them, with or without
     * fips_enabled -- no REGISTER_ALG_OPTIONAL needed.
     */
    #ifdef LINUXKM_EDDSA_SIG_ALG
    REGISTER_ALG(ed25519, sig, linuxkm_test_ed25519);
    #else /* !LINUXKM_EDDSA_SIG_ALG */
    REGISTER_ALG(ed25519, akcipher, linuxkm_test_ed25519);
    #endif /* !LINUXKM_EDDSA_SIG_ALG */
#endif /* LINUXKM_LKCAPI_REGISTER_ED25519 */

#ifdef LINUXKM_LKCAPI_REGISTER_ED448
    #ifdef LINUXKM_EDDSA_SIG_ALG
    REGISTER_ALG(ed448, sig, linuxkm_test_ed448);
    #else /* !LINUXKM_EDDSA_SIG_ALG */
    REGISTER_ALG(ed448, akcipher, linuxkm_test_ed448);
    #endif /* !LINUXKM_EDDSA_SIG_ALG */
#endif /* LINUXKM_LKCAPI_REGISTER_ED448 */

#ifdef LINUXKM_LKCAPI_REGISTER_MLDSA
    /* the "mldsa44"/"mldsa65"/"mldsa87" cra_names currently have no
     * crypto/testmgr.c entries, so alg_test() takes its "notest" path and
     * passes them, with or without fips_enabled -- no REGISTER_ALG_OPTIONAL
     * needed.  If/when testmgr vectors land upstream, registration will
     * transparently become subject to them.
     */
    #ifdef LINUXKM_MLDSA_SIG_ALG
        #ifdef LINUXKM_MLDSA44
        REGISTER_ALG(mldsa44, sig, linuxkm_test_mldsa44);
        #endif /* LINUXKM_MLDSA44 */
        #ifdef LINUXKM_MLDSA65
        REGISTER_ALG(mldsa65, sig, linuxkm_test_mldsa65);
        #endif /* LINUXKM_MLDSA65 */
        #ifdef LINUXKM_MLDSA87
        REGISTER_ALG(mldsa87, sig, linuxkm_test_mldsa87);
        #endif /* LINUXKM_MLDSA87 */
    #else /* !LINUXKM_MLDSA_SIG_ALG */
        #ifdef LINUXKM_MLDSA44
        REGISTER_ALG(mldsa44, akcipher, linuxkm_test_mldsa44);
        #endif /* LINUXKM_MLDSA44 */
        #ifdef LINUXKM_MLDSA65
        REGISTER_ALG(mldsa65, akcipher, linuxkm_test_mldsa65);
        #endif /* LINUXKM_MLDSA65 */
        #ifdef LINUXKM_MLDSA87
        REGISTER_ALG(mldsa87, akcipher, linuxkm_test_mldsa87);
        #endif /* LINUXKM_MLDSA87 */
    #endif /* !LINUXKM_MLDSA_SIG_ALG */
#endif /* LINUXKM_LKCAPI_REGISTER_MLDSA */

#ifdef LINUXKM_LKCAPI_REGISTER_SLHDSA
    /* as with mldsa, the slh-dsa-* cra_names have no crypto/testmgr.c
     * entries on any kernel version, so alg_test() takes its "notest"
     * path and passes them, with or without fips_enabled. */
    #ifdef LINUXKM_SLHDSA_SIG_ALG
        #ifdef LINUXKM_SLHDSA_SHAKE_128S
        REGISTER_ALG(slhdsa_shake_128s, sig, linuxkm_test_slhdsa_shake_128s);
        #endif /* LINUXKM_SLHDSA_SHAKE_128S */
        #ifdef LINUXKM_SLHDSA_SHAKE_128F
        REGISTER_ALG(slhdsa_shake_128f, sig, linuxkm_test_slhdsa_shake_128f);
        #endif /* LINUXKM_SLHDSA_SHAKE_128F */
        #ifdef LINUXKM_SLHDSA_SHAKE_192S
        REGISTER_ALG(slhdsa_shake_192s, sig, linuxkm_test_slhdsa_shake_192s);
        #endif /* LINUXKM_SLHDSA_SHAKE_192S */
        #ifdef LINUXKM_SLHDSA_SHAKE_192F
        REGISTER_ALG(slhdsa_shake_192f, sig, linuxkm_test_slhdsa_shake_192f);
        #endif /* LINUXKM_SLHDSA_SHAKE_192F */
        #ifdef LINUXKM_SLHDSA_SHAKE_256S
        REGISTER_ALG(slhdsa_shake_256s, sig, linuxkm_test_slhdsa_shake_256s);
        #endif /* LINUXKM_SLHDSA_SHAKE_256S */
        #ifdef LINUXKM_SLHDSA_SHAKE_256F
        REGISTER_ALG(slhdsa_shake_256f, sig, linuxkm_test_slhdsa_shake_256f);
        #endif /* LINUXKM_SLHDSA_SHAKE_256F */
        #ifdef LINUXKM_SLHDSA_SHA2_128S
        REGISTER_ALG(slhdsa_sha2_128s, sig, linuxkm_test_slhdsa_sha2_128s);
        #endif /* LINUXKM_SLHDSA_SHA2_128S */
        #ifdef LINUXKM_SLHDSA_SHA2_128F
        REGISTER_ALG(slhdsa_sha2_128f, sig, linuxkm_test_slhdsa_sha2_128f);
        #endif /* LINUXKM_SLHDSA_SHA2_128F */
        #ifdef LINUXKM_SLHDSA_SHA2_192S
        REGISTER_ALG(slhdsa_sha2_192s, sig, linuxkm_test_slhdsa_sha2_192s);
        #endif /* LINUXKM_SLHDSA_SHA2_192S */
        #ifdef LINUXKM_SLHDSA_SHA2_192F
        REGISTER_ALG(slhdsa_sha2_192f, sig, linuxkm_test_slhdsa_sha2_192f);
        #endif /* LINUXKM_SLHDSA_SHA2_192F */
        #ifdef LINUXKM_SLHDSA_SHA2_256S
        REGISTER_ALG(slhdsa_sha2_256s, sig, linuxkm_test_slhdsa_sha2_256s);
        #endif /* LINUXKM_SLHDSA_SHA2_256S */
        #ifdef LINUXKM_SLHDSA_SHA2_256F
        REGISTER_ALG(slhdsa_sha2_256f, sig, linuxkm_test_slhdsa_sha2_256f);
        #endif /* LINUXKM_SLHDSA_SHA2_256F */
    #else /* !LINUXKM_SLHDSA_SIG_ALG */
        #ifdef LINUXKM_SLHDSA_SHAKE_128S
        REGISTER_ALG(slhdsa_shake_128s, akcipher, linuxkm_test_slhdsa_shake_128s);
        #endif /* LINUXKM_SLHDSA_SHAKE_128S */
        #ifdef LINUXKM_SLHDSA_SHAKE_128F
        REGISTER_ALG(slhdsa_shake_128f, akcipher, linuxkm_test_slhdsa_shake_128f);
        #endif /* LINUXKM_SLHDSA_SHAKE_128F */
        #ifdef LINUXKM_SLHDSA_SHAKE_192S
        REGISTER_ALG(slhdsa_shake_192s, akcipher, linuxkm_test_slhdsa_shake_192s);
        #endif /* LINUXKM_SLHDSA_SHAKE_192S */
        #ifdef LINUXKM_SLHDSA_SHAKE_192F
        REGISTER_ALG(slhdsa_shake_192f, akcipher, linuxkm_test_slhdsa_shake_192f);
        #endif /* LINUXKM_SLHDSA_SHAKE_192F */
        #ifdef LINUXKM_SLHDSA_SHAKE_256S
        REGISTER_ALG(slhdsa_shake_256s, akcipher, linuxkm_test_slhdsa_shake_256s);
        #endif /* LINUXKM_SLHDSA_SHAKE_256S */
        #ifdef LINUXKM_SLHDSA_SHAKE_256F
        REGISTER_ALG(slhdsa_shake_256f, akcipher, linuxkm_test_slhdsa_shake_256f);
        #endif /* LINUXKM_SLHDSA_SHAKE_256F */
        #ifdef LINUXKM_SLHDSA_SHA2_128S
        REGISTER_ALG(slhdsa_sha2_128s, akcipher, linuxkm_test_slhdsa_sha2_128s);
        #endif /* LINUXKM_SLHDSA_SHA2_128S */
        #ifdef LINUXKM_SLHDSA_SHA2_128F
        REGISTER_ALG(slhdsa_sha2_128f, akcipher, linuxkm_test_slhdsa_sha2_128f);
        #endif /* LINUXKM_SLHDSA_SHA2_128F */
        #ifdef LINUXKM_SLHDSA_SHA2_192S
        REGISTER_ALG(slhdsa_sha2_192s, akcipher, linuxkm_test_slhdsa_sha2_192s);
        #endif /* LINUXKM_SLHDSA_SHA2_192S */
        #ifdef LINUXKM_SLHDSA_SHA2_192F
        REGISTER_ALG(slhdsa_sha2_192f, akcipher, linuxkm_test_slhdsa_sha2_192f);
        #endif /* LINUXKM_SLHDSA_SHA2_192F */
        #ifdef LINUXKM_SLHDSA_SHA2_256S
        REGISTER_ALG(slhdsa_sha2_256s, akcipher, linuxkm_test_slhdsa_sha2_256s);
        #endif /* LINUXKM_SLHDSA_SHA2_256S */
        #ifdef LINUXKM_SLHDSA_SHA2_256F
        REGISTER_ALG(slhdsa_sha2_256f, akcipher, linuxkm_test_slhdsa_sha2_256f);
        #endif /* LINUXKM_SLHDSA_SHA2_256F */
    #endif /* !LINUXKM_SLHDSA_SIG_ALG */
#endif /* LINUXKM_LKCAPI_REGISTER_SLHDSA */

#ifdef LINUXKM_LKCAPI_REGISTER_FALCON
    /* as with mldsa, the falcon* cra_names have no crypto/testmgr.c
     * entries on any kernel version, so alg_test() takes its "notest"
     * path and passes them, with or without fips_enabled -- no
     * REGISTER_ALG_OPTIONAL needed.
     */
    #ifdef LINUXKM_FALCON_SIG_ALG
        #ifdef LINUXKM_FALCON512
        REGISTER_ALG(falcon512, sig, linuxkm_test_falcon512);
        #endif /* LINUXKM_FALCON512 */
        #ifdef LINUXKM_FALCON1024
        REGISTER_ALG(falcon1024, sig, linuxkm_test_falcon1024);
        #endif /* LINUXKM_FALCON1024 */
    #else /* !LINUXKM_FALCON_SIG_ALG */
        #ifdef LINUXKM_FALCON512
        REGISTER_ALG(falcon512, akcipher, linuxkm_test_falcon512);
        #endif /* LINUXKM_FALCON512 */
        #ifdef LINUXKM_FALCON1024
        REGISTER_ALG(falcon1024, akcipher, linuxkm_test_falcon1024);
        #endif /* LINUXKM_FALCON1024 */
    #endif /* !LINUXKM_FALCON_SIG_ALG */
#endif /* LINUXKM_LKCAPI_REGISTER_FALCON */

#ifdef LINUXKM_LKCAPI_REGISTER_LMS
    #ifdef LINUXKM_LMS_SIG_ALG
        REGISTER_ALG(lms, sig, linuxkm_test_lms);
    #else
        REGISTER_ALG(lms, akcipher, linuxkm_test_lms);
    #endif
#endif /* LINUXKM_LKCAPI_REGISTER_LMS */

#ifdef LINUXKM_LKCAPI_REGISTER_XMSS
    #ifdef LINUXKM_XMSS_SIG_ALG
        REGISTER_ALG(xmss, sig, linuxkm_test_xmss);
    #else
        REGISTER_ALG(xmss, akcipher, linuxkm_test_xmss);
    #endif
#endif /* LINUXKM_LKCAPI_REGISTER_XMSS */

#ifdef LINUXKM_LKCAPI_REGISTER_XMSS_MT
    #ifdef LINUXKM_XMSS_SIG_ALG
        REGISTER_ALG(xmssmt, sig, linuxkm_test_xmssmt);
    #else
        REGISTER_ALG(xmssmt, akcipher, linuxkm_test_xmssmt);
    #endif
#endif /* LINUXKM_LKCAPI_REGISTER_XMSS_MT */

#ifdef LINUXKM_LKCAPI_REGISTER_MLKEM
    /* kpp: single arm, no sig/akcipher edition fork (kpp is
     * version-stable). */
    #ifdef LINUXKM_MLKEM512
    REGISTER_ALG(mlkem512, kpp, linuxkm_test_mlkem512);
    #endif
    #ifdef LINUXKM_MLKEM768
    REGISTER_ALG(mlkem768, kpp, linuxkm_test_mlkem768);
    #endif
    #ifdef LINUXKM_MLKEM1024
    REGISTER_ALG(mlkem1024, kpp, linuxkm_test_mlkem1024);
    #endif
#endif /* LINUXKM_LKCAPI_REGISTER_MLKEM */

#ifdef LINUXKM_LKCAPI_REGISTER_ECDH

   /* In kernels before 5.13.0, ecdh-nist-p256 was not recognized as
    * fips_allowed, and ecdh-nist-p384 was completely
    * missing before 5.14 and not fips_allowed before 5.15.
    *
    * RedHat also recently patched their crypto manager to mark ECDH
    * !fips_allowed due the vagaries of their own certificate.  (See 5074fb61f6,
    * 2025-Mar-13.)
    *
    * Given the above, and given we're not actually relying on the crypto
    * manager for FIPS self tests, and given the FIPS ECDH implementation passes
    * the non-FIPS ECDH crypto manager tests, the pragmatic solution we settle
    * on here is for ECDH loading to be optional when fips and fips tests are
    * enabled. Failures because of !fips_allowed are skipped over.
    */
    #if defined(HAVE_FIPS) && defined(CONFIG_CRYPTO_FIPS) && \
        defined(WC_LINUX_CONFIG_SELFTESTS)
        #if defined(LINUXKM_ECDH_ECC192)
        REGISTER_ALG_OPTIONAL(ecdh_nist_p192, kpp, linuxkm_test_ecdh_nist_p192);
        #endif /* LINUXKM_ECDH_ECC192 */
        REGISTER_ALG_OPTIONAL(ecdh_nist_p256, kpp, linuxkm_test_ecdh_nist_p256);
        REGISTER_ALG_OPTIONAL(ecdh_nist_p384, kpp, linuxkm_test_ecdh_nist_p384);
    #else
        #if defined(LINUXKM_ECDH_ECC192)
        REGISTER_ALG(ecdh_nist_p192, kpp, linuxkm_test_ecdh_nist_p192);
        #endif /* LINUXKM_ECDH_ECC192 */
        REGISTER_ALG(ecdh_nist_p256, kpp, linuxkm_test_ecdh_nist_p256);
        REGISTER_ALG(ecdh_nist_p384, kpp, linuxkm_test_ecdh_nist_p384);
    #endif /* CONFIG_CRYPTO_FIPS && etc.. */
    #ifdef LINUXKM_ECC521
    /* no upstream P-521 ECDH, hence no testmgr entry: alg_test() takes
     * its "notest" path (PQC-glue precedent). */
    REGISTER_ALG(ecdh_nist_p521, kpp, linuxkm_test_ecdh_nist_p521);
    #endif /* LINUXKM_ECC521 */
#endif /* LINUXKM_LKCAPI_REGISTER_ECDH */

#ifdef LINUXKM_LKCAPI_REGISTER_RSA
    #if !defined(LINUXKM_AKCIPHER_NO_SIGNVERIFY)
        /* linux kernel < 6.13 consists of:
         *   akcipher: "pkcs1pad(<rsa>, <hash>)" */
        #ifdef WOLFSSL_SHA224
        REGISTER_ALG(pkcs1_sha224, akcipher, linuxkm_test_pkcs1_sha224);
        #endif /* WOLFSSL_SHA224 */
        #ifndef NO_SHA256
        REGISTER_ALG(pkcs1_sha256, akcipher, linuxkm_test_pkcs1_sha256);
        #endif /* !NO_SHA256 */
        #ifdef WOLFSSL_SHA384
        REGISTER_ALG(pkcs1_sha384, akcipher, linuxkm_test_pkcs1_sha384);
        #endif /* WOLFSSL_SHA384 */
        #ifdef WOLFSSL_SHA512
        REGISTER_ALG(pkcs1_sha512, akcipher, linuxkm_test_pkcs1_sha512);
        #endif /* WOLFSSL_SHA512 */
        #ifdef WOLFSSL_SHA3
        REGISTER_ALG(pkcs1_sha3_256, akcipher, linuxkm_test_pkcs1_sha3_256);
        REGISTER_ALG(pkcs1_sha3_384, akcipher, linuxkm_test_pkcs1_sha3_384);
        REGISTER_ALG(pkcs1_sha3_512, akcipher, linuxkm_test_pkcs1_sha3_512);
        #endif /* WOLFSSL_SHA3 */
    #else
        /* linux kernel >= 6.13 consists of:
         *   akcipher: "pkcs1pad(<rsa>)"
         *   sig:      "pkcs1(<rsa>, <hash>)" */
        #ifdef WOLFSSL_SHA224
        REGISTER_ALG(pkcs1_sha224, sig, linuxkm_test_pkcs1_sha224);
        #endif /* WOLFSSL_SHA224 */
        #ifndef NO_SHA256
        REGISTER_ALG(pkcs1_sha256, sig, linuxkm_test_pkcs1_sha256);
        #endif /* !NO_SHA256 */
        #ifdef WOLFSSL_SHA384
        REGISTER_ALG(pkcs1_sha384, sig, linuxkm_test_pkcs1_sha384);
        #endif /* WOLFSSL_SHA384 */
        #ifdef WOLFSSL_SHA512
        REGISTER_ALG(pkcs1_sha512, sig, linuxkm_test_pkcs1_sha512);
        #endif /* WOLFSSL_SHA512 */
        #ifdef WOLFSSL_SHA3
        REGISTER_ALG(pkcs1_sha3_256, sig, linuxkm_test_pkcs1_sha3_256);
        REGISTER_ALG(pkcs1_sha3_384, sig, linuxkm_test_pkcs1_sha3_384);
        REGISTER_ALG(pkcs1_sha3_512, sig, linuxkm_test_pkcs1_sha3_512);
        #endif /* WOLFSSL_SHA3 */

        REGISTER_ALG(pkcs1pad, akcipher, linuxkm_test_pkcs1pad);
    #endif /* !LINUXKM_AKCIPHER_NO_SIGNVERIFY */

    #if defined(LINUXKM_DIRECT_RSA)
    /* Note, direct RSA must be registered after all PKCS1 algs have been
     * registered, to assure that the kernel doesn't dynamically synthesize any
     * PKCS1 implementations using the raw primitive.
     */
    REGISTER_ALG(direct_rsa, akcipher, linuxkm_test_rsa);
    #endif /* LINUXKM_DIRECT_RSA */
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_DH
    {
    #ifdef WC_DH_HAVE_RUNTIME_ENABLEMENT
        int need_dh_disable = (wc_dh_enable() == 0);
    #endif

    #ifdef HAVE_FFDHE_2048
    REGISTER_ALG(ffdhe2048, kpp, linuxkm_test_ffdhe2048);
    #endif /* HAVE_FFDHE_2048 */

    #ifdef HAVE_FFDHE_3072
    REGISTER_ALG(ffdhe3072, kpp, linuxkm_test_ffdhe3072);
    #endif /* HAVE_FFDHE_3072 */

    #ifdef HAVE_FFDHE_4096
    REGISTER_ALG(ffdhe4096, kpp, linuxkm_test_ffdhe4096);
    #endif /* HAVE_FFDHE_4096 */

    #ifdef HAVE_FFDHE_6144
    REGISTER_ALG(ffdhe6144, kpp, linuxkm_test_ffdhe6144);
    #endif /* HAVE_FFDHE_6144 */

    #ifdef HAVE_FFDHE_8192
    REGISTER_ALG(ffdhe8192, kpp, linuxkm_test_ffdhe8192);
    #endif /* HAVE_FFDHE_8192 */

    #ifdef LINUXKM_DH
    REGISTER_ALG(dh, kpp, linuxkm_test_dh);
    #endif /* LINUXKM_DH */

    #ifdef WC_DH_HAVE_RUNTIME_ENABLEMENT
    if (need_dh_disable)
        (void)wc_dh_disable();
    #endif
    }
#endif /* LINUXKM_LKCAPI_REGISTER_DH */

#ifdef LINUXKM_LKCAPI_REGISTER_FRODOKEM
    /* The frodokem* and efrodokem* cra_names are unknown to
     * crypto/testmgr.c, so alg_test() takes its "notest" path with or
     * without fips_enabled -- no REGISTER_ALG_OPTIONAL needed.
     */
    #ifdef LINUXKM_FRODOKEM640SHAKE
    REGISTER_ALG(frodokem640shake, kpp, linuxkm_test_frodokem640shake);
    #endif
    #ifdef LINUXKM_FRODOKEM640AES
    REGISTER_ALG(frodokem640aes, kpp, linuxkm_test_frodokem640aes);
    #endif
    #ifdef LINUXKM_FRODOKEM976SHAKE
    REGISTER_ALG(frodokem976shake, kpp, linuxkm_test_frodokem976shake);
    #endif
    #ifdef LINUXKM_FRODOKEM976AES
    REGISTER_ALG(frodokem976aes, kpp, linuxkm_test_frodokem976aes);
    #endif
    #ifdef LINUXKM_FRODOKEM1344SHAKE
    REGISTER_ALG(frodokem1344shake, kpp, linuxkm_test_frodokem1344shake);
    #endif
    #ifdef LINUXKM_FRODOKEM1344AES
    REGISTER_ALG(frodokem1344aes, kpp, linuxkm_test_frodokem1344aes);
    #endif
    #ifdef LINUXKM_EFRODOKEM640SHAKE
    REGISTER_ALG(efrodokem640shake, kpp, linuxkm_test_efrodokem640shake);
    #endif
    #ifdef LINUXKM_EFRODOKEM640AES
    REGISTER_ALG(efrodokem640aes, kpp, linuxkm_test_efrodokem640aes);
    #endif
    #ifdef LINUXKM_EFRODOKEM976SHAKE
    REGISTER_ALG(efrodokem976shake, kpp, linuxkm_test_efrodokem976shake);
    #endif
    #ifdef LINUXKM_EFRODOKEM976AES
    REGISTER_ALG(efrodokem976aes, kpp, linuxkm_test_efrodokem976aes);
    #endif
    #ifdef LINUXKM_EFRODOKEM1344SHAKE
    REGISTER_ALG(efrodokem1344shake, kpp, linuxkm_test_efrodokem1344shake);
    #endif
    #ifdef LINUXKM_EFRODOKEM1344AES
    REGISTER_ALG(efrodokem1344aes, kpp, linuxkm_test_efrodokem1344aes);
    #endif
#endif /* LINUXKM_LKCAPI_REGISTER_FRODOKEM */

#undef REGISTER_ALG
#undef REGISTER_ALG_OPTIONAL

#ifdef WC_LINUX_CONFIG_SELFTESTS_FULL
    disable_setkey_warnings = 0;
#endif

    pr_info("wolfCrypt: %d algorithm%s registered.\n", linuxkm_lkcapi_n_registered,
            linuxkm_lkcapi_n_registered == 1 ? "" : "s");

    if (ret == -1) {
        /* no installations occurred */
        if (linuxkm_lkcapi_registered) {
            ret = -EEXIST;
            goto out;
        }
        else {
            linuxkm_lkcapi_registered = 1;
            ret = 0;
            goto out;
        }
    }
    else {
        /* flag that linuxkm_lkcapi_register has been called, even if an error
         * occurred.
         */
        linuxkm_lkcapi_registered = 1;
        ret = seen_err;
        goto out;
    }

out:

    (void)WC_SIG_IGNORE_END();

out_without_sig_ignored:

    WOLFSSL_ATOMIC_STORE(linuxkm_lkcapi_registering_pid,
                         LINUXKM_LKCAPI_REGISTERING_NO_PID);

    return ret;
}

static int linuxkm_lkcapi_unregister(void)
{
    int seen_err = 0;
    int n_deregistered = 0;
    int ret;
    int current_linuxkm_lkcapi_registering_pid =
        LINUXKM_LKCAPI_REGISTERING_NO_PID;

    if (! wolfSSL_Atomic_Int_CompareExchange(
            &linuxkm_lkcapi_registering_pid,
            &current_linuxkm_lkcapi_registering_pid,
            task_pid_nr(current)))
    {
        return -EDEADLK;
    }

    if (WC_SIG_IGNORE_BEGIN() < 0) {
        ret = -ECANCELED;
        pr_err("ERROR: WC_SIG_IGNORE_BEGIN() failed.\n");
        goto out_without_sig_ignored;
    }

    if (linuxkm_lkcapi_n_registered == 0) {
        ret = -ENOENT;
        goto out;
    }

#define UNREGISTER_ALG(alg, alg_class)                                   \
    do {                                                                 \
        if (alg ## _loaded) {                                            \
            if ((alg).base.cra_flags & CRYPTO_ALG_DEAD) {                \
                pr_err("alg %s already CRYPTO_ALG_DEAD.\n",              \
                       (alg).base.cra_driver_name);                      \
                alg ## _loaded = 0;                                      \
                ++n_deregistered;                                        \
            }                                                            \
            else {                                                       \
                int cur_refcnt =                                         \
                    WC_LKM_REFCOUNT_TO_INT((alg).base.cra_refcnt);       \
                if (cur_refcnt == 1) {                                   \
                    (crypto_unregister_ ## alg_class)(&(alg));           \
                    if (! ((alg).base.cra_flags & CRYPTO_ALG_DEAD)) {    \
                        pr_err("ERROR: alg %s not _DEAD after "          \
                               "crypto_unregister_%s -- "                \
                               "leaving marked as loaded.\n",            \
                               (alg).base.cra_driver_name,               \
                               #alg_class);                              \
                        seen_err = -EBUSY;                               \
                    } else {                                             \
                        alg ## _loaded = 0;                              \
                        ++n_deregistered;                                \
                    }                                                    \
                }                                                        \
                else {                                                   \
                    pr_err("alg %s cannot be uninstalled (refcnt = %d)\n", \
                           (alg).base.cra_driver_name, cur_refcnt);      \
                    if (cur_refcnt > 0) { seen_err = -EBUSY; }           \
                }                                                        \
            }                                                            \
        }                                                                \
    } while (0)

#ifdef WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG
  #ifdef LINUXKM_LKCAPI_REGISTER_HASH_DRBG
    /* If the default stdrng instance is ours, it is a direct driver that
     * doesn't pin any of our other low level crypto drivers, but its tfm
     * context owns the default bank.  It needs to stay instantiated until the
     * later wc_linuxkm_drbg_cleanup(), which properly uninstalls the notifiers
     * and get_random_bytes handlers that depend on that bank.
     */
    if (! wc_linuxkm_drbg_default_instance_registered)
  #endif
    {
        /* When the kernel's native DRBG is instantiated as the default stdrng,
         * it is instantiated lazily atop the highest-priority HMAC-SHA-2,
         * SHA-2, or AES driver, and crypto_put_default_rng() never frees it.
         * If that driver is ours, the instance pins it, so release it before
         * unregistering.  This is a no-op if no default stdrng is currently
         * instantiated. */
        ret = crypto_del_default_rng();
        if (ret)
            pr_err("ERROR: crypto_del_default_rng for alg cleanup returned %d\n", ret);
    }
#endif /* WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG */

#ifdef LINUXKM_LKCAPI_REGISTER_AESCBC
    #ifdef WC_LINUXKM_AESCBC_BLKCIPHER_SHIM
    UNREGISTER_ALG(cbcAesAlg, wc_blkcipher);
    #else
    UNREGISTER_ALG(cbcAesAlg, skcipher);
    #endif
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESCFB
    UNREGISTER_ALG(cfbAesAlg, skcipher);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM
    UNREGISTER_ALG(gcmAesAead, aead);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESGCM_RFC4106
    UNREGISTER_ALG(gcmAesAead_rfc4106, aead);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESCCM
    UNREGISTER_ALG(ccmAesAead, aead);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESCCM_RFC4309
    UNREGISTER_ALG(ccmAesAead_rfc4309, aead);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESCMAC
    UNREGISTER_ALG(cmacAesAlg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESXTS
    #ifdef WC_LINUXKM_AESXTS_BLKCIPHER_SHIM
    UNREGISTER_ALG(xtsAesAlg, wc_blkcipher);
    #else
    UNREGISTER_ALG(xtsAesAlg, skcipher);
    #endif
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESCTR
    UNREGISTER_ALG(ctrAesAlg, skcipher);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESOFB
    UNREGISTER_ALG(ofbAesAlg, skcipher);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_AESECB
    UNREGISTER_ALG(ecbAesAlg, skcipher);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA1
    UNREGISTER_ALG(sha1_alg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_224
    UNREGISTER_ALG(sha2_224_alg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_256
    UNREGISTER_ALG(sha2_256_alg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_384
    UNREGISTER_ALG(sha2_384_alg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_512
    UNREGISTER_ALG(sha2_512_alg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_224
    UNREGISTER_ALG(sha3_224_alg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_256
    UNREGISTER_ALG(sha3_256_alg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_384
    UNREGISTER_ALG(sha3_384_alg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_512
    UNREGISTER_ALG(sha3_512_alg, shash);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA1_HMAC
    UNREGISTER_ALG(sha1_hmac_alg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_224_HMAC
    UNREGISTER_ALG(sha2_224_hmac_alg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_256_HMAC
    UNREGISTER_ALG(sha2_256_hmac_alg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_384_HMAC
    UNREGISTER_ALG(sha2_384_hmac_alg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_512_HMAC
    UNREGISTER_ALG(sha2_512_hmac_alg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_224_HMAC
    UNREGISTER_ALG(sha3_224_hmac_alg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_256_HMAC
    UNREGISTER_ALG(sha3_256_hmac_alg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_384_HMAC
    UNREGISTER_ALG(sha3_384_hmac_alg, shash);
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_512_HMAC
    UNREGISTER_ALG(sha3_512_hmac_alg, shash);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_HASH_DRBG
    /* Special deinstallation handler for wc_linuxkm_drbg, to deinstall it as
     * the system-wide default rng.  Clean up is here, after SHA/HMAC
     * unregistration, so that our stdrng remains registered with top priority
     * until after our SHA/HMAC handlers are unregistered -- otherwise the
     * kernel might instantiate an stdrng atop one of them.
     */
    if (wc_linuxkm_drbg_loaded) {
        ret = wc_linuxkm_drbg_cleanup();
        if (ret == 0)
            ++n_deregistered;
        else
            seen_err = ret;
    }
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_ECDSA
    #if defined(LINUXKM_ECDSA_SIG_ALG)
        /* linux 6.13+: the ecdsa-nist-pN algs are struct sig_alg. */
        #if defined(LINUXKM_ECC192)
            UNREGISTER_ALG(ecdsa_nist_p192, sig);
        #endif /* LINUXKM_ECC192 */
        UNREGISTER_ALG(ecdsa_nist_p256, sig);
        UNREGISTER_ALG(ecdsa_nist_p384, sig);
        #if defined(LINUXKM_ECC521)
            UNREGISTER_ALG(ecdsa_nist_p521, sig);
        #endif /* LINUXKM_ECC521 */
    #else /* !LINUXKM_ECDSA_SIG_ALG */
        #if defined(LINUXKM_ECC192)
            UNREGISTER_ALG(ecdsa_nist_p192, akcipher);
        #endif /* LINUXKM_ECC192 */
        UNREGISTER_ALG(ecdsa_nist_p256, akcipher);
        UNREGISTER_ALG(ecdsa_nist_p384, akcipher);
        #if defined(LINUXKM_ECC521)
            UNREGISTER_ALG(ecdsa_nist_p521, akcipher);
        #endif /* LINUXKM_ECC521 */
    #endif /* !LINUXKM_ECDSA_SIG_ALG */
#endif /* LINUXKM_LKCAPI_REGISTER_ECDSA */

#ifdef LINUXKM_LKCAPI_REGISTER_ED25519
    #ifdef LINUXKM_EDDSA_SIG_ALG
        UNREGISTER_ALG(ed25519, sig);
    #else /* !LINUXKM_EDDSA_SIG_ALG */
        UNREGISTER_ALG(ed25519, akcipher);
    #endif /* !LINUXKM_EDDSA_SIG_ALG */
#endif /* LINUXKM_LKCAPI_REGISTER_ED25519 */

#ifdef LINUXKM_LKCAPI_REGISTER_ED448
    #ifdef LINUXKM_EDDSA_SIG_ALG
        UNREGISTER_ALG(ed448, sig);
    #else /* !LINUXKM_EDDSA_SIG_ALG */
        UNREGISTER_ALG(ed448, akcipher);
    #endif /* !LINUXKM_EDDSA_SIG_ALG */
#endif /* LINUXKM_LKCAPI_REGISTER_ED448 */

#ifdef LINUXKM_LKCAPI_REGISTER_MLDSA
    #ifdef LINUXKM_MLDSA_SIG_ALG
        #ifdef LINUXKM_MLDSA44
            UNREGISTER_ALG(mldsa44, sig);
        #endif /* LINUXKM_MLDSA44 */
        #ifdef LINUXKM_MLDSA65
            UNREGISTER_ALG(mldsa65, sig);
        #endif /* LINUXKM_MLDSA65 */
        #ifdef LINUXKM_MLDSA87
            UNREGISTER_ALG(mldsa87, sig);
        #endif /* LINUXKM_MLDSA87 */
    #else /* !LINUXKM_MLDSA_SIG_ALG */
        #ifdef LINUXKM_MLDSA44
            UNREGISTER_ALG(mldsa44, akcipher);
        #endif /* LINUXKM_MLDSA44 */
        #ifdef LINUXKM_MLDSA65
            UNREGISTER_ALG(mldsa65, akcipher);
        #endif /* LINUXKM_MLDSA65 */
        #ifdef LINUXKM_MLDSA87
            UNREGISTER_ALG(mldsa87, akcipher);
        #endif /* LINUXKM_MLDSA87 */
    #endif /* !LINUXKM_MLDSA_SIG_ALG */
#endif /* LINUXKM_LKCAPI_REGISTER_MLDSA */

#ifdef LINUXKM_LKCAPI_REGISTER_SLHDSA
    #ifdef LINUXKM_SLHDSA_SIG_ALG
        #ifdef LINUXKM_SLHDSA_SHAKE_128S
            UNREGISTER_ALG(slhdsa_shake_128s, sig);
        #endif /* LINUXKM_SLHDSA_SHAKE_128S */
        #ifdef LINUXKM_SLHDSA_SHAKE_128F
            UNREGISTER_ALG(slhdsa_shake_128f, sig);
        #endif /* LINUXKM_SLHDSA_SHAKE_128F */
        #ifdef LINUXKM_SLHDSA_SHAKE_192S
            UNREGISTER_ALG(slhdsa_shake_192s, sig);
        #endif /* LINUXKM_SLHDSA_SHAKE_192S */
        #ifdef LINUXKM_SLHDSA_SHAKE_192F
            UNREGISTER_ALG(slhdsa_shake_192f, sig);
        #endif /* LINUXKM_SLHDSA_SHAKE_192F */
        #ifdef LINUXKM_SLHDSA_SHAKE_256S
            UNREGISTER_ALG(slhdsa_shake_256s, sig);
        #endif /* LINUXKM_SLHDSA_SHAKE_256S */
        #ifdef LINUXKM_SLHDSA_SHAKE_256F
            UNREGISTER_ALG(slhdsa_shake_256f, sig);
        #endif /* LINUXKM_SLHDSA_SHAKE_256F */
        #ifdef LINUXKM_SLHDSA_SHA2_128S
            UNREGISTER_ALG(slhdsa_sha2_128s, sig);
        #endif /* LINUXKM_SLHDSA_SHA2_128S */
        #ifdef LINUXKM_SLHDSA_SHA2_128F
            UNREGISTER_ALG(slhdsa_sha2_128f, sig);
        #endif /* LINUXKM_SLHDSA_SHA2_128F */
        #ifdef LINUXKM_SLHDSA_SHA2_192S
            UNREGISTER_ALG(slhdsa_sha2_192s, sig);
        #endif /* LINUXKM_SLHDSA_SHA2_192S */
        #ifdef LINUXKM_SLHDSA_SHA2_192F
            UNREGISTER_ALG(slhdsa_sha2_192f, sig);
        #endif /* LINUXKM_SLHDSA_SHA2_192F */
        #ifdef LINUXKM_SLHDSA_SHA2_256S
            UNREGISTER_ALG(slhdsa_sha2_256s, sig);
        #endif /* LINUXKM_SLHDSA_SHA2_256S */
        #ifdef LINUXKM_SLHDSA_SHA2_256F
            UNREGISTER_ALG(slhdsa_sha2_256f, sig);
        #endif /* LINUXKM_SLHDSA_SHA2_256F */
    #else /* !LINUXKM_SLHDSA_SIG_ALG */
        #ifdef LINUXKM_SLHDSA_SHAKE_128S
            UNREGISTER_ALG(slhdsa_shake_128s, akcipher);
        #endif /* LINUXKM_SLHDSA_SHAKE_128S */
        #ifdef LINUXKM_SLHDSA_SHAKE_128F
            UNREGISTER_ALG(slhdsa_shake_128f, akcipher);
        #endif /* LINUXKM_SLHDSA_SHAKE_128F */
        #ifdef LINUXKM_SLHDSA_SHAKE_192S
            UNREGISTER_ALG(slhdsa_shake_192s, akcipher);
        #endif /* LINUXKM_SLHDSA_SHAKE_192S */
        #ifdef LINUXKM_SLHDSA_SHAKE_192F
            UNREGISTER_ALG(slhdsa_shake_192f, akcipher);
        #endif /* LINUXKM_SLHDSA_SHAKE_192F */
        #ifdef LINUXKM_SLHDSA_SHAKE_256S
            UNREGISTER_ALG(slhdsa_shake_256s, akcipher);
        #endif /* LINUXKM_SLHDSA_SHAKE_256S */
        #ifdef LINUXKM_SLHDSA_SHAKE_256F
            UNREGISTER_ALG(slhdsa_shake_256f, akcipher);
        #endif /* LINUXKM_SLHDSA_SHAKE_256F */
        #ifdef LINUXKM_SLHDSA_SHA2_128S
            UNREGISTER_ALG(slhdsa_sha2_128s, akcipher);
        #endif /* LINUXKM_SLHDSA_SHA2_128S */
        #ifdef LINUXKM_SLHDSA_SHA2_128F
            UNREGISTER_ALG(slhdsa_sha2_128f, akcipher);
        #endif /* LINUXKM_SLHDSA_SHA2_128F */
        #ifdef LINUXKM_SLHDSA_SHA2_192S
            UNREGISTER_ALG(slhdsa_sha2_192s, akcipher);
        #endif /* LINUXKM_SLHDSA_SHA2_192S */
        #ifdef LINUXKM_SLHDSA_SHA2_192F
            UNREGISTER_ALG(slhdsa_sha2_192f, akcipher);
        #endif /* LINUXKM_SLHDSA_SHA2_192F */
        #ifdef LINUXKM_SLHDSA_SHA2_256S
            UNREGISTER_ALG(slhdsa_sha2_256s, akcipher);
        #endif /* LINUXKM_SLHDSA_SHA2_256S */
        #ifdef LINUXKM_SLHDSA_SHA2_256F
            UNREGISTER_ALG(slhdsa_sha2_256f, akcipher);
        #endif /* LINUXKM_SLHDSA_SHA2_256F */
    #endif /* !LINUXKM_SLHDSA_SIG_ALG */
#endif /* LINUXKM_LKCAPI_REGISTER_SLHDSA */

#ifdef LINUXKM_LKCAPI_REGISTER_FALCON
    #ifdef LINUXKM_FALCON_SIG_ALG
        #ifdef LINUXKM_FALCON512
            UNREGISTER_ALG(falcon512, sig);
        #endif /* LINUXKM_FALCON512 */
        #ifdef LINUXKM_FALCON1024
            UNREGISTER_ALG(falcon1024, sig);
        #endif /* LINUXKM_FALCON1024 */
    #else /* !LINUXKM_FALCON_SIG_ALG */
        #ifdef LINUXKM_FALCON512
            UNREGISTER_ALG(falcon512, akcipher);
        #endif /* LINUXKM_FALCON512 */
        #ifdef LINUXKM_FALCON1024
            UNREGISTER_ALG(falcon1024, akcipher);
        #endif /* LINUXKM_FALCON1024 */
    #endif /* !LINUXKM_FALCON_SIG_ALG */
#endif /* LINUXKM_LKCAPI_REGISTER_FALCON */

#ifdef LINUXKM_LKCAPI_REGISTER_LMS
    #ifdef LINUXKM_LMS_SIG_ALG
        UNREGISTER_ALG(lms, sig);
    #else
        UNREGISTER_ALG(lms, akcipher);
    #endif
#endif /* LINUXKM_LKCAPI_REGISTER_LMS */

#ifdef LINUXKM_LKCAPI_REGISTER_XMSS
    #ifdef LINUXKM_XMSS_SIG_ALG
        UNREGISTER_ALG(xmss, sig);
    #else
        UNREGISTER_ALG(xmss, akcipher);
    #endif
#endif /* LINUXKM_LKCAPI_REGISTER_XMSS */

#ifdef LINUXKM_LKCAPI_REGISTER_XMSS_MT
    #ifdef LINUXKM_XMSS_SIG_ALG
        UNREGISTER_ALG(xmssmt, sig);
    #else
        UNREGISTER_ALG(xmssmt, akcipher);
    #endif
#endif /* LINUXKM_LKCAPI_REGISTER_XMSS_MT */

#ifdef LINUXKM_LKCAPI_REGISTER_MLKEM
    #ifdef LINUXKM_MLKEM512
        UNREGISTER_ALG(mlkem512, kpp);
    #endif
    #ifdef LINUXKM_MLKEM768
        UNREGISTER_ALG(mlkem768, kpp);
    #endif
    #ifdef LINUXKM_MLKEM1024
        UNREGISTER_ALG(mlkem1024, kpp);
    #endif
#endif /* LINUXKM_LKCAPI_REGISTER_MLKEM */

#ifdef LINUXKM_LKCAPI_REGISTER_ECDH
    #if defined(LINUXKM_ECDH_ECC192)
        UNREGISTER_ALG(ecdh_nist_p192, kpp);
    #endif /* LINUXKM_ECDH_ECC192 */
    UNREGISTER_ALG(ecdh_nist_p256, kpp);
    UNREGISTER_ALG(ecdh_nist_p384, kpp);
    #ifdef LINUXKM_ECC521
    UNREGISTER_ALG(ecdh_nist_p521, kpp);
    #endif /* LINUXKM_ECC521 */
#endif /* LINUXKM_LKCAPI_REGISTER_ECDH */

#ifdef LINUXKM_LKCAPI_REGISTER_RSA
    #if defined(LINUXKM_DIRECT_RSA)
        UNREGISTER_ALG(direct_rsa, akcipher);
    #endif /* LINUXKM_DIRECT_RSA */

    #if !defined(LINUXKM_AKCIPHER_NO_SIGNVERIFY)
        #ifdef WOLFSSL_SHA224
            UNREGISTER_ALG(pkcs1_sha224, akcipher);
        #endif /* WOLFSSL_SHA224 */
        #ifndef NO_SHA256
            UNREGISTER_ALG(pkcs1_sha256, akcipher);
        #endif /* !NO_SHA256 */
        #ifdef WOLFSSL_SHA384
            UNREGISTER_ALG(pkcs1_sha384, akcipher);
        #endif /* WOLFSSL_SHA384 */
        #ifdef WOLFSSL_SHA512
            UNREGISTER_ALG(pkcs1_sha512, akcipher);
        #endif /* WOLFSSL_SHA512 */
        #ifdef WOLFSSL_SHA3
            UNREGISTER_ALG(pkcs1_sha3_256, akcipher);
            UNREGISTER_ALG(pkcs1_sha3_384, akcipher);
            UNREGISTER_ALG(pkcs1_sha3_512, akcipher);
        #endif /* WOLFSSL_SHA3 */
    #else
        #ifdef WOLFSSL_SHA224
            UNREGISTER_ALG(pkcs1_sha224, sig);
        #endif /* WOLFSSL_SHA224 */
        #ifndef NO_SHA256
            UNREGISTER_ALG(pkcs1_sha256, sig);
        #endif /* !NO_SHA256 */
        #ifdef WOLFSSL_SHA384
            UNREGISTER_ALG(pkcs1_sha384, sig);
        #endif /* WOLFSSL_SHA384 */
        #ifdef WOLFSSL_SHA512
            UNREGISTER_ALG(pkcs1_sha512, sig);
        #endif /* WOLFSSL_SHA512 */
        #ifdef WOLFSSL_SHA3
            UNREGISTER_ALG(pkcs1_sha3_256, sig);
            UNREGISTER_ALG(pkcs1_sha3_384, sig);
            UNREGISTER_ALG(pkcs1_sha3_512, sig);
        #endif /* WOLFSSL_SHA3 */

        UNREGISTER_ALG(pkcs1pad, akcipher);
    #endif /* !LINUXKM_AKCIPHER_NO_SIGNVERIFY */
#endif /* LINUXKM_LKCAPI_REGISTER_RSA */

#ifdef LINUXKM_LKCAPI_REGISTER_DH
    #ifdef LINUXKM_DH
    UNREGISTER_ALG(dh, kpp);
    #endif /* LINUXKM_DH */
    #ifdef HAVE_FFDHE_2048
    UNREGISTER_ALG(ffdhe2048, kpp);
    #endif /* HAVE_FFDHE_2048 */

    #ifdef HAVE_FFDHE_3072
    UNREGISTER_ALG(ffdhe3072, kpp);
    #endif /* HAVE_FFDHE_3072 */

    #ifdef HAVE_FFDHE_4096
    UNREGISTER_ALG(ffdhe4096, kpp);
    #endif /* HAVE_FFDHE_4096 */

    #ifdef HAVE_FFDHE_6144
    UNREGISTER_ALG(ffdhe6144, kpp);
    #endif /* HAVE_FFDHE_6144 */

    #ifdef HAVE_FFDHE_8192
    UNREGISTER_ALG(ffdhe8192, kpp);
    #endif /* HAVE_FFDHE_8192 */
#endif /* LINUXKM_LKCAPI_REGISTER_DH */

#ifdef LINUXKM_LKCAPI_REGISTER_FRODOKEM
    #ifdef LINUXKM_FRODOKEM640SHAKE
    UNREGISTER_ALG(frodokem640shake, kpp);
    #endif
    #ifdef LINUXKM_FRODOKEM640AES
    UNREGISTER_ALG(frodokem640aes, kpp);
    #endif
    #ifdef LINUXKM_FRODOKEM976SHAKE
    UNREGISTER_ALG(frodokem976shake, kpp);
    #endif
    #ifdef LINUXKM_FRODOKEM976AES
    UNREGISTER_ALG(frodokem976aes, kpp);
    #endif
    #ifdef LINUXKM_FRODOKEM1344SHAKE
    UNREGISTER_ALG(frodokem1344shake, kpp);
    #endif
    #ifdef LINUXKM_FRODOKEM1344AES
    UNREGISTER_ALG(frodokem1344aes, kpp);
    #endif
    #ifdef LINUXKM_EFRODOKEM640SHAKE
    UNREGISTER_ALG(efrodokem640shake, kpp);
    #endif
    #ifdef LINUXKM_EFRODOKEM640AES
    UNREGISTER_ALG(efrodokem640aes, kpp);
    #endif
    #ifdef LINUXKM_EFRODOKEM976SHAKE
    UNREGISTER_ALG(efrodokem976shake, kpp);
    #endif
    #ifdef LINUXKM_EFRODOKEM976AES
    UNREGISTER_ALG(efrodokem976aes, kpp);
    #endif
    #ifdef LINUXKM_EFRODOKEM1344SHAKE
    UNREGISTER_ALG(efrodokem1344shake, kpp);
    #endif
    #ifdef LINUXKM_EFRODOKEM1344AES
    UNREGISTER_ALG(efrodokem1344aes, kpp);
    #endif
#endif /* LINUXKM_LKCAPI_REGISTER_FRODOKEM */

#undef UNREGISTER_ALG

    linuxkm_lkcapi_n_registered -= n_deregistered;
    pr_info("wolfCrypt: %d algorithm%s deregistered, %d remain%s registered.\n",
            n_deregistered, n_deregistered == 1 ? "" : "s",
            linuxkm_lkcapi_n_registered, linuxkm_lkcapi_n_registered == 1 ? "s" : "");

    if (linuxkm_lkcapi_n_registered > 0) {
        ret = -EBUSY;
        goto out;
    }

    linuxkm_lkcapi_registered = 0;

    ret = seen_err;

out:

    (void)WC_SIG_IGNORE_END();

out_without_sig_ignored:

    WOLFSSL_ATOMIC_STORE(linuxkm_lkcapi_registering_pid,
                         LINUXKM_LKCAPI_REGISTERING_NO_PID);

    return ret;
}

#endif /* !WC_SKIP_INCLUDED_C_FILES */
