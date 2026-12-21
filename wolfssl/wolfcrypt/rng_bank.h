/* rng_bank.h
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
    \file wolfssl/wolfcrypt/rng_bank.h
*/

/* This facility allocates and manages a bank of persistent RNGs with thread
 * safety and provisions for automatic affinity.  It is typically used in kernel
 * applications.
 */

#ifndef WOLF_CRYPT_RNG_BANK_H
#define WOLF_CRYPT_RNG_BANK_H

#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/random.h>

#ifdef HAVE_WC_RNG_BANK

#ifdef WC_NO_RNG
    #error HAVE_WC_RNG_BANK requires RNG support.
#endif

#if !defined(WOLFSSL_NO_ATOMICS) && !defined(WC_RNG_BANK_NO_DAEMON_SUPPORT)
    #define WC_RNG_BANK_HAVE_DAEMON_SUPPORT
    #define WC_RNG_BANK_DAEMON_MAGIC_FREE 0U
#endif

#if defined(WC_RNG_HAVE_LOCK) || defined(WC_RNG_HAVE_RBGC) || \
    defined(WC_RNG_HAVE_NEXT_SEED) || defined(WC_RNG_HAVE_POOL)
    #define WC_RNG_BANK_HAVE_ROOT_RNG
#endif

/* The inst-op gate serializes whole-object transitions -- instance and root
 * free/reinstantiate cycles -- when WC_RNG_HAVE_LOCK is unavailable to support it.
 */
#ifndef WC_RNG_HAVE_LOCK
    #define WC_RNG_BANK_HAVE_INST_OP_GATE
#endif

#define WC_RNG_BANK_FLAG_NONE                      0
#define WC_RNG_BANK_FLAG_INITED                    (1U << 0)
#define WC_RNG_BANK_FLAG_CAN_FAIL_OVER_INST        (1U << 1)
#define WC_RNG_BANK_FLAG_CAN_WAIT                  (1U << 2)
#define WC_RNG_BANK_FLAG_NO_VECTOR_OPS             (1U << 3)
#define WC_RNG_BANK_FLAG_PREFER_AFFINITY_INST      (1U << 4)
#define WC_RNG_BANK_FLAG_AFFINITY_LOCK             (1U << 5)
#define WC_RNG_BANK_FLAG_STIR                      (1U << 6)
#define WC_RNG_BANK_FLAG_CONSUME_NEXT_SEED         (1U << 7)
#define WC_RNG_BANK_FLAG_FOR_RECOVERY              (1U << 8)
#define WC_RNG_BANK_FLAG_MAYBE_FOR_RECOVERY        (1U << 9)
#define WC_RNG_BANK_FLAG_ERROR_ON_RNG_FAILED       (1U << 10)
#define WC_RNG_BANK_FLAG_QUIET                     (1U << 11)
#define WC_RNG_BANK_FLAG_NO_CHECKOUT_REFCOUNTING   (1U << 12)
#define WC_RNG_BANK_FLAG_RBGC                      (1U << 13)
#define WC_RNG_BANK_FLAG_DEFAULT_BANK              (1U << 14)
#define WC_RNG_BANK_FLAG_PREDICTION_RESISTANCE     (1U << 15)
#define WC_RNG_BANK_FLAG_AUTO_UPGRADE_FROM_NEXT_SEED (1U << 16)

#ifndef WC_RNG_ERR_IS_TRANSIENT
    /* mirrors random.h, for legacy boundaries that predate it; permanent
     * entropy failure codes are excluded (SP800-90B 4.3 req 2) */
    #define WC_RNG_ERR_IS_TRANSIENT(e)                                  \
        (((e) == WC_NO_ERR_TRACE(BUSY_E)) ||                             \
         ((e) == WC_NO_ERR_TRACE(NOT_READY_E)) ||                        \
         ((e) == WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)) ||                   \
         ((e) == WC_NO_ERR_TRACE(RAN_BLOCK_E)) ||                        \
         ((e) == WC_NO_ERR_TRACE(ENTROPY_RT_E)) ||                       \
         ((e) == WC_NO_ERR_TRACE(ENTROPY_APT_E)))
#endif

#ifndef WC_RNG_HAVE_LOCK
    /* Definitions for backward-compat / WC_RNG_NO_LOCK, mirroring random.h's
     * base layout.  A fragmentary backport of the in-boundary WC_RNG.lock
     * fails to compile against these one way or the other, which is the
     * intended tripwire. */
    #define WC_RNG_LOCK_FREE 0
    #define WC_RNG_LOCK_HELD (1U<<0)
    #define WC_RNG_LOCK_REQUIRED (1U<<1)
    #define WC_RNG_LOCK_ENTROPY_INVALIDATED (1U<<2)
    #define WC_RNG_LOCK_ENTROPY_RECOVERING (1U<<3)
    #define WC_RNG_LOCK_ORPHANED (1U<<4)
    #define WC_RNG_LOCK_EXTRA_SHIFT 5U
    #ifdef WOLFSSL_NO_ATOMICS
        typedef word32 WC_RNG_lock_t;
        typedef word32 WC_RNG_lock_arg_t;
    #else
        typedef wolfSSL_Atomic_Uint WC_RNG_lock_t;
        typedef WC_ATOMIC_UINT_ARG WC_RNG_lock_arg_t;
    #endif
#endif

/* When WC_RNG_HAVE_LOCK, base lock states are in random.h and the lock word
 * itself is in WC_RNG.lock; these annotation bits ride above the base bits via
 * wc_RNG_lock_get() / _set_extra() / _clear_extra(). */
#define WC_RNG_BANK_INST_LOCK_AFFINITY_LOCKED (1U<<(WC_RNG_LOCK_EXTRA_SHIFT+0))
#define WC_RNG_BANK_INST_LOCK_VEC_OPS_INH     (1U<<(WC_RNG_LOCK_EXTRA_SHIFT+1))

typedef int (*wc_affinity_lock_fn_t)(void *arg);
typedef int (*wc_affinity_get_id_fn_t)(void *arg, int *id);
typedef int (*wc_affinity_unlock_fn_t)(void *arg);

struct wc_rng_bank;

typedef int (*wc_rng_bank_free_hook_cb_t)(const struct wc_rng_bank *bank,
                                          void *arg);

#define WC_RNG_BANK_INST_FLAG_NONE 0
#define WC_RNG_BANK_INST_FLAG_ALREADY_WARNED (1U << 0)

struct wc_rng_bank_inst {
    WC_RNG rng;
    #ifdef WC_RNG_HAVE_LOCK
        /* the exclusivity latch lives in rng.lock */
    #else
        #ifdef WOLFSSL_NO_ATOMICS
            word32 lock;
        #else
            wolfSSL_Atomic_Uint lock;
        #endif
    #endif
    struct wc_rng_bank *bank;
    volatile word32 flags;
};

wc_static_assert(WC_OFFSETOF(struct wc_rng_bank_inst, rng) == 0);
#define WC_RNG_BANK_INST_TO_RNG(rng_inst) ((WC_RNG *)(rng_inst))
#define WC_RNG_BANK_OFFSET_TO_RNG(bank, n) \
    ((((int)(n) >= 0) && ((int)(n) < (int)(bank)->n_rngs)) ? \
     WC_RNG_BANK_INST_TO_RNG(&(bank)->rngs[n]) : NULL)

#if defined(WOLFSSL_NO_MALLOC) && defined(NO_WOLFSSL_MEMORY) && \
    !defined(WC_RNG_BANK_STATIC)
    #define WC_RNG_BANK_STATIC
#endif

#ifndef WC_RNG_BANK_STATIC_SIZE
    #define WC_RNG_BANK_STATIC_SIZE 4
#endif

struct wc_rng_bank {
    wolfSSL_Ref refcount;
    void *heap;
    int devId;
    word32 flags;
    wc_rng_bank_free_hook_cb_t free_hook;
    void *free_hook_arg;
    wc_affinity_lock_fn_t affinity_lock_cb;
    wc_affinity_get_id_fn_t affinity_get_id_cb;
    wc_affinity_unlock_fn_t affinity_unlock_cb;
    void *cb_arg; /* if mutable, caller is responsible for thread safety. */
    int n_rngs;
    int first_failover_inst;
#ifdef WC_RNG_BANK_HAVE_INST_OP_GATE
    wolfSSL_Atomic_Int inst_op_gate;
#endif
#ifdef WC_RNG_BANK_STATIC
    struct wc_rng_bank_inst rngs[WC_RNG_BANK_STATIC_SIZE];
#else
    struct wc_rng_bank_inst *rngs;
#endif
#ifdef WC_RNG_BANK_HAVE_DAEMON_SUPPORT
    wolfSSL_Atomic_Uint daemon_magic;
    void *daemon; /* e.g. a task_struct* for a wc_linuxkm_entropy_daemon() */
#endif
#ifdef WC_RNG_BANK_HAVE_ROOT_RNG
    WC_RNG root_rng;
#endif
};

#ifndef WC_RNG_BANK_STATIC
WOLFSSL_API int wc_rng_bank_new(
    struct wc_rng_bank **ctx,
    int n_rngs,
    word32 flags,
    int timeout_secs,
    void *heap,
    int devId);
#endif

WOLFSSL_API int wc_rng_bank_init(
    struct wc_rng_bank *ctx,
    int n_rngs,
    word32 flags,
    int timeout_secs,
    void *heap,
    int devId);

WOLFSSL_API int wc_rng_bank_init_nonce(
    struct wc_rng_bank *ctx,
    int n_rngs,
    word32 flags,
    int timeout_secs,
    void *heap,
    int devId,
    const byte *nonce, word32 nonceSz,
    const byte *perso, word32 persoSz);

WOLFSSL_API int wc_rng_bank_first_failover_inst_set(
    struct wc_rng_bank *ctx,
    int first_failover_inst);

WOLFSSL_API int wc_rng_bank_set_affinity_handlers(
    struct wc_rng_bank *ctx,
    wc_affinity_lock_fn_t affinity_lock_cb,
    wc_affinity_get_id_fn_t affinity_get_id_cb,
    wc_affinity_unlock_fn_t affinity_unlock_cb,
    void *cb_arg);

WOLFSSL_API int wc_rng_bank_fini(struct wc_rng_bank *ctx);

#ifndef WC_RNG_BANK_STATIC
WOLFSSL_API int wc_rng_bank_free(struct wc_rng_bank **ctx);
#endif

#ifdef WC_RNG_BANK_NO_DEFAULT_SUPPORT
#undef WC_RNG_BANK_DEFAULT_SUPPORT
#else /* !WC_RNG_BANK_NO_DEFAULT_SUPPORT */
#ifndef WC_RNG_BANK_DEFAULT_SUPPORT
#define WC_RNG_BANK_DEFAULT_SUPPORT
#endif
WOLFSSL_API int wc_rng_bank_default_set(struct wc_rng_bank *bank);
WOLFSSL_API int wc_rng_bank_default_checkout(struct wc_rng_bank **bank);
WOLFSSL_API int wc_rng_bank_default_checkin(struct wc_rng_bank **bank);
WOLFSSL_API int wc_rng_bank_default_clear(struct wc_rng_bank *bank);
#endif /* !WC_RNG_BANK_NO_DEFAULT_SUPPORT */

WOLFSSL_API int wc_rng_bank_checkout(
    struct wc_rng_bank *bank,
    struct wc_rng_bank_inst **rng_inst,
    int preferred_inst_offset,
    int timeout_secs,
    word32 flags);

#ifdef WC_RNG_BANK_HAVE_DAEMON_SUPPORT
/* Note, these APIs must be called in order, _reserve -> _register ->
 * _unregister -> _release, for lifecycle hygiene.  A registered daemon must be
 * _unregister()ed, and the bank _release()d, before wc_rng_bank_fini(),
 * otherwise _fini() will return BUSY_E. */
WOLFSSL_API int wc_rng_bank_daemon_reserve(struct wc_rng_bank *bank,
                                           WC_ATOMIC_UINT_ARG magic);
WOLFSSL_API int wc_rng_bank_daemon_register(struct wc_rng_bank *bank,
                                            void *daemon,
                                            WC_ATOMIC_UINT_ARG magic);
WOLFSSL_API int wc_rng_bank_daemon_unregister(struct wc_rng_bank *bank,
                                              void **daemon,
                                              WC_ATOMIC_UINT_ARG magic);
WOLFSSL_API int wc_rng_bank_daemon_release(struct wc_rng_bank *bank,
                                           WC_ATOMIC_UINT_ARG magic);
#endif /* WC_RNG_BANK_HAVE_DAEMON_SUPPORT */

#ifdef WC_HAVE_RNG_BANKREF
WOLFSSL_LOCAL int wc_local_rng_bank_checkout_for_bankref(
    struct wc_rng_bank *bank,
    struct wc_rng_bank_inst **rng_inst);
#endif

WOLFSSL_API int wc_rng_bank_get_inst_id(struct wc_rng_bank_inst *rng_inst);

static WC_INLINE int WC_ARG_NOT_NULL(1) wc_rng_bank_inst_flags_up(
    struct wc_rng_bank_inst *rng_inst, word32 flags)
{
    if (! (rng_inst->flags & flags)) {
        rng_inst->flags = rng_inst->flags | flags;
        return 1;
    }
    else
        return 0;
}

static WC_INLINE int WC_ARG_NOT_NULL(1) wc_rng_bank_inst_flags_down(
    struct wc_rng_bank_inst *rng_inst, word32 flags)
{
    if (rng_inst->flags & flags) {
        rng_inst->flags = rng_inst->flags & ~flags;
        return 1;
    }
    else
        return 0;
}

WOLFSSL_API int wc_rng_bank_checkin(
    struct wc_rng_bank *bank,
    struct wc_rng_bank_inst **rng_inst);

WOLFSSL_API int wc_rng_bank_inst_checkin(
    struct wc_rng_bank_inst **rng_inst);

#ifdef WC_RNG_HAVE_NEXT_SEED
WOLFSSL_API int wc_rng_bank_next_seed_generate(
    struct wc_rng_bank *bank,
    int inst_offset,
    word32 n);
#ifdef WC_RNG_HAVE_RBGC
WOLFSSL_API int wc_rng_bank_next_seed_generate_rbgc(
    struct wc_rng_bank *bank,
    int inst_offset,
    word32 n);
#endif
#endif

WOLFSSL_LOCAL int wc_rng_bank_reinit_rng(
    struct wc_rng_bank *bank,
    WC_RNG *rng,
    WC_RNG *seedRng,
    const byte *nonce, word32 nonceSz,
    const byte *perso, word32 persoSz,
    word32 flags);

WOLFSSL_API int wc_rng_bank_inst_reinit(
    struct wc_rng_bank *bank,
    struct wc_rng_bank_inst *rng_inst,
    int timeout_secs,
    word32 flags);

WOLFSSL_API int wc_rng_bank_recover_inst(
    struct wc_rng_bank *bank,
    int inst_offset,
    int timeout_secs,
    word32 flags);

#ifdef WC_RNG_HAVE_RBGC

WOLFSSL_API int wc_rng_bank_spawn(
    struct wc_rng_bank *bank,
    WC_RNG *child_rng,
    byte *nonce, word32 nonceSz,
    const byte *perso, word32 persoSz,
    int preferred_inst_offset,
    int timeout_secs,
    word32 flags);

#ifndef WC_NO_CONSTRUCTORS
WOLFSSL_API int wc_rng_bank_spawn_new(
    struct wc_rng_bank *bank,
    WC_RNG **child_rng,
    byte *nonce, word32 nonceSz,
    const byte *perso, word32 persoSz,
    int preferred_inst_offset,
    int timeout_secs,
    word32 flags);
#endif /* !WC_NO_CONSTRUCTORS */

#endif /* WC_RNG_HAVE_RBGC */

#ifdef HAVE_HASHDRBG

WOLFSSL_API int wc_rng_bank_seed(struct wc_rng_bank *bank,
                                 const byte* seed, word32 seedSz,
                                 const byte *nonce, word32 nonceSz,
                                 int timeout_secs,
                                 word32 flags);

WOLFSSL_API int wc_rng_bank_seed_range(struct wc_rng_bank *bank,
                                       int first_inst, int last_inst,
                                       const byte* seed, word32 seedSz,
                                       const byte *nonce, word32 nonceSz,
                                       int timeout_secs,
                                       word32 flags);

WOLFSSL_API int wc_rng_bank_reseed(struct wc_rng_bank *bank,
                                   const byte *nonce, word32 nonceSz,
                                   int timeout_secs,
                                   word32 flags);

WOLFSSL_API int wc_rng_bank_reseed_range(struct wc_rng_bank *bank,
                                         int first_inst, int last_inst,
                                         const byte *nonce, word32 nonceSz,
                                         int timeout_secs,
                                         word32 flags);

WOLFSSL_API int wc_rng_bank_invalidate_entropy(struct wc_rng_bank *bank,
                                               word32 flags);

#endif /* HAVE_HASHDRBG */

#ifdef WC_RNG_BANK_HAVE_ROOT_RNG
WOLFSSL_API int wc_rng_bank_root_rng_init(struct wc_rng_bank *bank,
                                          const byte *nonce, word32 nonceSz,
                                          const byte *perso, word32 persoSz,
                                          word32 flags);
WOLFSSL_API WC_RNG *wc_rng_bank_root_rng_get(struct wc_rng_bank *bank);
WOLFSSL_API int wc_rng_bank_root_rng_reinit(struct wc_rng_bank *bank,
                                            const byte *nonce, word32 nonceSz,
                                            const byte *perso, word32 persoSz,
                                            word32 flags);
#ifdef HAVE_HASHDRBG
WOLFSSL_API int wc_rng_bank_root_rng_reseed_now(struct wc_rng_bank *bank,
                                                const byte *nonce,
                                                word32 nonceSz);
#endif
#endif

WOLFSSL_API int wc_rng_bank_register_free_hook(struct wc_rng_bank *bank,
    wc_rng_bank_free_hook_cb_t free_hook, void *arg);

#ifdef WC_HAVE_RNG_BANKREF
WOLFSSL_API int wc_InitRng_BankRef(struct wc_rng_bank *bank, WC_RNG *rng);

WOLFSSL_API int wc_BankRef_Release(WC_RNG *rng);

#if !defined(WC_RNG_BANK_STATIC) && !defined(WC_NO_CONSTRUCTORS)
WOLFSSL_API int wc_rng_new_bankref(struct wc_rng_bank *bank, WC_RNG **rng);
/* note, free with wc_rng_free(). */
#endif
#endif /* WC_HAVE_RNG_BANKREF */

#ifdef WC_RNG_HAVE_LOCK
    /* Trivial shims to native lock facility in WC_RNG */
    static WC_INLINE int wc_rng_bank_inst_lock_get(
        struct wc_rng_bank_inst *inst, WC_RNG_lock_arg_t extra_bits)
    {
        return wc_RNG_lock_get(WC_RNG_BANK_INST_TO_RNG(inst), extra_bits);
    }
    static WC_INLINE int wc_rng_bank_inst_lock_get_conditional(
        struct wc_rng_bank_inst *inst, WC_RNG_lock_arg_t expected_extra_bits,
        WC_RNG_lock_arg_t want_extra_bits)
    {
        return wc_RNG_lock_get_conditional(
            WC_RNG_BANK_INST_TO_RNG(inst), expected_extra_bits, want_extra_bits);
    }
    static WC_INLINE int wc_rng_bank_inst_lock_put(
        struct wc_rng_bank_inst *inst)
    {
        return wc_RNG_lock_put(WC_RNG_BANK_INST_TO_RNG(inst), 0);
    }
    static WC_INLINE int wc_rng_bank_inst_lock_put_conditional(
        struct wc_rng_bank_inst *inst, WC_RNG_lock_arg_t expect_extra_bits)
    {
        return wc_RNG_lock_put_conditional(
            WC_RNG_BANK_INST_TO_RNG(inst), expect_extra_bits, 0);
    }
  #ifdef BUILDING_WOLFSSL
    static WC_INLINE int wc_rng_bank_inst_lock_get_unconditional(
        struct wc_rng_bank_inst *inst)
    {
        return wc_RNG_lock_get_unconditional(
            WC_RNG_BANK_INST_TO_RNG(inst));
    }
    static WC_INLINE void wc_rng_bank_inst_lock_put_unconditional(
        struct wc_rng_bank_inst *inst)
    {
        wc_RNG_lock_put_unconditional(WC_RNG_BANK_INST_TO_RNG(inst));
    }
  #endif /* BUILDING_WOLFSSL */
    static WC_INLINE int wc_rng_bank_inst_lock_read(
        struct wc_rng_bank_inst *inst, WC_RNG_lock_arg_t *state)
    {
        return wc_RNG_lock_read(WC_RNG_BANK_INST_TO_RNG(inst), state);
    }
    static WC_INLINE int wc_rng_bank_inst_lock_set_extra(
        struct wc_rng_bank_inst *inst, WC_RNG_lock_arg_t extra_bits)
    {
        return wc_RNG_lock_set_extra(WC_RNG_BANK_INST_TO_RNG(inst), extra_bits);
    }
    static WC_INLINE int wc_rng_bank_inst_lock_add_extra(
        struct wc_rng_bank_inst *inst, WC_RNG_lock_arg_t extra_bits)
    {
        return wc_RNG_lock_add_extra(WC_RNG_BANK_INST_TO_RNG(inst), extra_bits);
    }
    static WC_INLINE int wc_rng_bank_inst_lock_clear_extra(
        struct wc_rng_bank_inst *inst, WC_RNG_lock_arg_t extra_bits)
    {
        return wc_RNG_lock_clear_extra(
            WC_RNG_BANK_INST_TO_RNG(inst), extra_bits);
    }
    #ifdef HAVE_HASHDRBG
    static WC_INLINE int wc_rng_bank_inst_invalidate_entropy(
        struct wc_rng_bank_inst *inst)
    {
        return wc_RNG_invalidate_entropy(WC_RNG_BANK_INST_TO_RNG(inst));
    }
    static WC_INLINE int wc_rng_bank_inst_reseed_now(
        struct wc_rng_bank_inst *inst, const byte *nonce, word32 nonceSz)
    {
        return wc_RNG_DRBG_Reseed_Now(
            WC_RNG_BANK_INST_TO_RNG(inst), nonce, nonceSz);
    }
    #ifdef WC_RNG_HAVE_RBGC
    static WC_INLINE int wc_rng_bank_inst_reseed_rbgc(
        struct wc_rng_bank_inst *inst, WC_RNG *root,
        const byte *nonce, word32 nonceSz)
    {
        return wc_RNG_DRBG_ReseedRBGC(
            WC_RNG_BANK_INST_TO_RNG(inst), root, nonce, nonceSz);
    }
    #endif /* WC_RNG_HAVE_RBGC */
    #endif /* HAVE_HASHDRBG */
#else /* !WC_RNG_HAVE_LOCK */
    /* Prototypes for backward compat implementations in rng_bank.c */
    WOLFSSL_TEST_VIS int wc_rng_bank_inst_lock_get(struct wc_rng_bank_inst *inst, WC_RNG_lock_arg_t extra_bits);
    WOLFSSL_TEST_VIS int wc_rng_bank_inst_lock_get_conditional(
        struct wc_rng_bank_inst *inst, WC_RNG_lock_arg_t expected_extra_bits,
        WC_RNG_lock_arg_t want_extra_bits);
    WOLFSSL_LOCAL int wc_rng_bank_inst_lock_get_unconditional(struct wc_rng_bank_inst *inst);
    WOLFSSL_TEST_VIS int wc_rng_bank_inst_lock_put(struct wc_rng_bank_inst *inst);
    WOLFSSL_TEST_VIS int wc_rng_bank_inst_lock_put_conditional(struct wc_rng_bank_inst *inst, WC_RNG_lock_arg_t extra_bits);
    WOLFSSL_LOCAL void wc_rng_bank_inst_lock_put_unconditional(struct wc_rng_bank_inst *inst);
    WOLFSSL_TEST_VIS int wc_rng_bank_inst_lock_read(struct wc_rng_bank_inst *inst, WC_RNG_lock_arg_t* state);
    WOLFSSL_TEST_VIS int wc_rng_bank_inst_lock_set_extra(struct wc_rng_bank_inst *inst, WC_RNG_lock_arg_t extra_bits);
    WOLFSSL_TEST_VIS int wc_rng_bank_inst_lock_add_extra(struct wc_rng_bank_inst *inst, WC_RNG_lock_arg_t extra_bits);
    WOLFSSL_TEST_VIS int wc_rng_bank_inst_lock_clear_extra(struct wc_rng_bank_inst *inst, WC_RNG_lock_arg_t extra_bits);
    #ifdef HAVE_HASHDRBG
    WOLFSSL_TEST_VIS int wc_rng_bank_inst_invalidate_entropy(
        struct wc_rng_bank_inst *inst);
    WOLFSSL_TEST_VIS int wc_rng_bank_inst_reseed_now(
        struct wc_rng_bank_inst *inst, const byte* nonce, word32 nonceSz);
    #ifdef WC_RNG_HAVE_RBGC
    WOLFSSL_TEST_VIS int wc_rng_bank_inst_reseed_rbgc(
        struct wc_rng_bank_inst *inst, WC_RNG* root, const byte* nonce,
        word32 nonceSz);
    #endif /* WC_RNG_HAVE_RBGC */
    #endif /* HAVE_HASHDRBG */
#endif /* !WC_RNG_HAVE_LOCK */

#if defined(HAVE_FIPS) && FIPS_VERSION3_GE(7,0,0) && FIPS_VERSION3_LT(7,1,0)
   /* No support in FIPS v7.0 for stirs (always !defined(WC_RNG_HAVE_STIR)),
    * reseed scheduling (always !defined(WC_RNG_HAVE_SCHEDULE_RESEED)), or RBGC
    * (always !defined(WC_RNG_HAVE_RBGC)).
    *
    * A pair of trivial read-only accessors gated out in FIPS v7.0 are added
    * back here for compat.
    */
    WOLFSSL_TEST_VIS int wc_RNG_DRBG_Present(const WC_RNG* rng);
    WOLFSSL_TEST_VIS int wc_RNG_GetStatus(const WC_RNG* rng);
    /* In v7.0, wc_RNG_DRBG_Reseed() has the semantics of
     * wc_RNG_DRBG_Reseed_Now() -- the "seed" and "seedSz" are used as nonces,
     * and a primary reseed is performed.  The _AddIn mapping performs the
     * same reseed with fresh module entropy, but the additional input is
     * not supported by the v7.0 service and is knowingly omitted. */
    #define wc_RNG_DRBG_Reseed_Now wc_RNG_DRBG_Reseed
    #define wc_RNG_DRBG_Reseed_AddIn(rng, seed, seedSz, addIn, addInSz) \
        wc_RNG_DRBG_Reseed(rng, seed, seedSz)
#elif defined(HAVE_FIPS) && FIPS_VERSION3_LT(7,1,0)
    #ifndef WC_DRBG_RESEED_CTR_TYPE_DEFINED
        #define WC_DRBG_RESEED_CTR_TYPE_DEFINED
        #if defined(WORD64_AVAILABLE) && FIPS_VERSION3_GE(5,2,4) && \
            FIPS_VERSION3_NE(6,0,0)
        typedef word64 wc_drbg_reseed_ctr_t;
        #else
        typedef word32 wc_drbg_reseed_ctr_t;
        #endif
        wc_static_assert(sizeof(wc_drbg_reseed_ctr_t) ==
                         sizeof(((struct DRBG_internal *)NULL)->reseedCtr));
    #endif

    #ifdef WC_RNG_HAVE_RBGC
    /* no perso/persoSz in backported wc_InitRngNonceRBGC() */
    #undef wc_InitRngNonceRBGC
    #define wc_InitRngNonceRBGC(leaf,root,nonce,nonceSz,perso,persoSz,flags) \
        ((void)(perso), (void)(persoSz),\
            wc_InitRngNonceRBGC_fips(leaf, root, nonce, nonceSz, flags))
    #define wc_InitRngRBGC(leaf, root, flags) \
        wc_InitRngNonceRBGC(leaf, root, NULL, 0, NULL, 0, flags)
    #endif /* WC_RNG_HAVE_RBGC */

    #define wc_RNG_DRBG_Reseed_Now_Primary(rng, nonce, nonceSz) \
        wc_RNG_DRBG_Reseed_Now(rng, nonce, nonceSz)
    WOLFSSL_TEST_VIS int wc_RNG_GetStatus(const WC_RNG* rng);
    #if FIPS_VERSION3_EQ(5,2,4)
    /* The 5.2.4 boundary carries the backported RNG services, and the shims
     * below complete the API surface that consumers outside the boundary
     * (src/ssl.c, src/ssl_crypto.c) gate on, so the capability markers are
     * defined here for it just as random.h defines them on the current
     * boundary.  The other legacy boundaries keep their legacy arms: the
     * backports are pinned to 5.2.4, and a 5.2.5+ that carried them forward
     * would widen this gate then. */
    #define WC_RNG_HAVE_STIR
    #define WC_RNG_HAVE_RESEED_NOW
    #endif
    WOLFSSL_TEST_VIS int wc_RNG_DRBG_Stir(WC_RNG* rng, const byte* seed, word32 seedSz);
    WOLFSSL_TEST_VIS int wc_RNG_DRBG_Present(const WC_RNG* rng);
    WOLFSSL_TEST_VIS int wc_InitRngNonceRBGC_New(WC_RNG** leaf, WC_RNG* root,
                                                const byte* nonce, word32 nonceSz,
                                                const byte *perso, word32 persoSz,
                                                word32 flags);
    WOLFSSL_TEST_VIS int wc_InitRngRBGC_New(WC_RNG** leaf, WC_RNG* root, word32 flags);
    WOLFSSL_TEST_VIS int wc_RNG_DRBG_ScheduleReseed(WC_RNG* rng);
    #define WC_RNG_HAVE_SCHEDULE_RESEED
    #if FIPS_VERSION3_NE(5,2,4)
    WOLFSSL_TEST_VIS int wc_RNG_DRBG_Reseed_Now(WC_RNG* rng, const byte* nonce,
                                                word32 nonceSz);
    #if FIPS_VERSION3_LT(7,0,0)
    WOLFSSL_TEST_VIS int wc_RNG_DRBG_GetReseedCtr(const WC_RNG* rng,
                                                  wc_drbg_reseed_ctr_t* reseedCtr);
    #endif
    #endif
#endif /* HAVE_FIPS && FIPS_VERSION3_LT(7,1,0) */

#if defined(WC_RNG_BANK_HAVE_ROOT_RNG) && defined(HAVE_HASHDRBG)
/* Threshold form of wc_rng_bank_root_rng_reseed_now(): under the same
 * serialization, reseed only when the root's reseed counter has reached
 * threshold (0 means unconditional; a below-threshold counter returns
 * ALREADY_E).  Declared here, after wc_drbg_reseed_ctr_t is defined on
 * all boundaries. */
WOLFSSL_API int wc_rng_bank_root_rng_reseed_if_due(
    struct wc_rng_bank *bank, const byte *nonce, word32 nonceSz,
    wc_drbg_reseed_ctr_t threshold);
#endif

#ifdef WC_RNG_DEBUG_STATS
WOLFSSL_API int wc_rng_bank_debug_stats_snap(struct wc_rng_debug_stats_snapshot *s,
                                             struct wc_rng_bank *bank);
#endif

#endif /* HAVE_WC_RNG_BANK */

#endif /* WOLF_CRYPT_RNG_BANK_H */
