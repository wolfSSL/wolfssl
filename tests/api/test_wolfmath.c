/* test_wolfmath.c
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

#include <tests/unit.h>

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#include <wolfssl/wolfcrypt/wolfmath.h>
#include <wolfssl/wolfcrypt/types.h>
#include <tests/api/api.h>
#include <tests/api/test_wolfmath.h>

/*
 * Testing mp_get_digit_count
 */
int test_mp_get_digit_count(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_SP_MATH) && defined(WOLFSSL_PUBLIC_MP)
    mp_int a;

    XMEMSET(&a, 0, sizeof(mp_int));

    ExpectIntEQ(mp_init(&a), 0);

    ExpectIntEQ(mp_get_digit_count(NULL), 0);
    ExpectIntEQ(mp_get_digit_count(&a), 0);

    mp_clear(&a);
#endif
    return EXPECT_RESULT();
} /* End test_get_digit_count */

/*
 * Testing mp_get_digit
 */
int test_mp_get_digit(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_PUBLIC_MP)
    mp_int a;
    int    n = 0;

    XMEMSET(&a, 0, sizeof(mp_int));

    ExpectIntEQ(mp_init(&a), MP_OKAY);
    ExpectIntEQ(mp_get_digit(NULL, n), 0);
    ExpectIntEQ(mp_get_digit(&a, n), 0);

    /* negative index must return 0, not index out of bounds */
    ExpectIntEQ(mp_get_digit(&a, -1), 0);
    ExpectIntEQ(mp_get_digit(&a, -100), 0);
    ExpectIntEQ(mp_get_digit(NULL, -1), 0);

    mp_clear(&a);
#endif
    return EXPECT_RESULT();
} /* End test_get_digit */

/*
 * Testing mp_get_rand_digit
 */
int test_mp_get_rand_digit(void)
{
    EXPECT_DECLS;
#if !defined(WC_NO_RNG) && defined(WOLFSSL_PUBLIC_MP)
    WC_RNG   rng;
    mp_digit d;

    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_InitRng(&rng), 0);

    ExpectIntEQ(mp_get_rand_digit(&rng, &d), 0);
    ExpectIntEQ(mp_get_rand_digit(NULL, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(mp_get_rand_digit(NULL, &d), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(mp_get_rand_digit(&rng, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* End test_get_rand_digit */

/*
 * Testing mp_cond_copy
 */
int test_mp_cond_copy(void)
{
    EXPECT_DECLS;
#if (defined(HAVE_ECC) || defined(WOLFSSL_MP_COND_COPY)) && \
    defined(WOLFSSL_PUBLIC_MP)
    mp_int a;
    mp_int b;
    int    copy = 0;

    XMEMSET(&a, 0, sizeof(mp_int));
    XMEMSET(&b, 0, sizeof(mp_int));

    ExpectIntEQ(mp_init(&a), MP_OKAY);
    ExpectIntEQ(mp_init(&b), MP_OKAY);

    ExpectIntEQ(mp_cond_copy(NULL, copy, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(mp_cond_copy(NULL, copy, &b), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(mp_cond_copy(&a, copy, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(mp_cond_copy(&a, copy, &b), 0);

    mp_clear(&a);
    mp_clear(&b);
#endif
    return EXPECT_RESULT();
} /* End test_mp_cond_copy */

/*
 * Testing that mp_cond_swap_ct() swaps the signs along with the values.
 */
int test_mp_cond_swap_ct_sign(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(WOLFSSL_PUBLIC_MP) && \
    (defined(USE_FAST_MATH) || defined(USE_INTEGER_HEAP_MATH) || \
     (defined(WOLFSSL_SP_INT_NEGATIVE) && defined(ECC_TIMING_RESISTANT) && \
      !defined(WC_NO_CACHE_RESISTANT)))
    mp_int a;
    mp_int b;
    mp_int negOne;
    mp_int two;

    XMEMSET(&a, 0, sizeof(mp_int));
    XMEMSET(&b, 0, sizeof(mp_int));
    XMEMSET(&negOne, 0, sizeof(mp_int));
    XMEMSET(&two, 0, sizeof(mp_int));

    ExpectIntEQ(mp_init_multi(&a, &b, &negOne, &two, NULL, NULL), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&negOne, "-1", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_set(&two, 2), MP_OKAY);
    ExpectIntEQ(mp_copy(&negOne, &a), MP_OKAY);
    ExpectIntEQ(mp_copy(&two, &b), MP_OKAY);

    ExpectIntEQ(mp_cond_swap_ct(&a, &b, 1, 0), MP_OKAY);
    ExpectIntEQ(mp_cmp(&a, &negOne), MP_EQ);
    ExpectIntEQ(mp_cmp(&b, &two), MP_EQ);
    ExpectTrue(mp_isneg(&a));
    ExpectFalse(mp_isneg(&b));

    ExpectIntEQ(mp_cond_swap_ct(&a, &b, 1, 1), MP_OKAY);
    ExpectIntEQ(mp_cmp(&a, &two), MP_EQ);
    ExpectIntEQ(mp_cmp(&b, &negOne), MP_EQ);
    ExpectFalse(mp_isneg(&a));
    ExpectTrue(mp_isneg(&b));

    ExpectIntEQ(mp_cond_swap_ct(&a, &b, 1, 1), MP_OKAY);
    ExpectIntEQ(mp_cmp(&a, &negOne), MP_EQ);
    ExpectIntEQ(mp_cmp(&b, &two), MP_EQ);

    mp_clear(&two);
    mp_clear(&negOne);
    mp_clear(&b);
    mp_clear(&a);
#endif
    return EXPECT_RESULT();
} /* End test_mp_cond_swap_ct_sign */

#if defined(WOLFSSL_SP_MATH_ALL) && defined(WOLFSSL_SMALL_STACK) && \
    !defined(WOLFSSL_SP_NO_MALLOC) && defined(WOLFSSL_PUBLIC_MP) && \
    !defined(WC_NO_HARDEN) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && (SP_INT_BITS >= 1280) && \
    defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY) && !defined(WOLFSSL_NO_MALLOC)
#define TEST_MP_EXPTMOD_WIPE
#define MP_EXPT_TRACK_MAX 16
static void*       mp_expt_ptr[MP_EXPT_TRACK_MAX];
static size_t      mp_expt_sz[MP_EXPT_TRACK_MAX];
static const byte* mp_expt_needle;
static size_t      mp_expt_needle_sz;
static int         mp_expt_found;

/* Count the freed buffers that still hold the needle. */
static void mp_expt_untrack(void* p)
{
    int i;
    size_t j;

    for (i = 0; i < MP_EXPT_TRACK_MAX; i++) {
        if ((p != NULL) && (mp_expt_ptr[i] == p)) {
            for (j = 0; j + mp_expt_needle_sz <= mp_expt_sz[i];
                 j += sizeof(sp_int_digit)) {
                if (XMEMCMP((byte*)p + j, mp_expt_needle,
                        mp_expt_needle_sz) == 0) {
                    mp_expt_found++;
                    break;
                }
            }
            mp_expt_ptr[i] = NULL;
            break;
        }
    }
}

static void* mp_expt_malloc(size_t sz)
{
    int i;
    /* Zero-filled, so that the scan in mp_expt_untrack() never reads
     * uninitialized bytes from a buffer the library only partly wrote. */
    void* p = calloc(1, sz);

    for (i = 0; (p != NULL) && (i < MP_EXPT_TRACK_MAX); i++) {
        if (mp_expt_ptr[i] == NULL) {
            mp_expt_ptr[i] = p;
            mp_expt_sz[i] = sz;
            break;
        }
    }
    return p;
}

static void mp_expt_free(void* p)
{
    mp_expt_untrack(p);
    free(p);
}

static void* mp_expt_realloc(void* p, size_t sz)
{
    mp_expt_untrack(p);
    return realloc(p, sz);
}

#define MP_WIPE_EXPTMOD         0
#define MP_WIPE_EXPTMOD_NCT     1
#define MP_WIPE_INVMOD          2
#define MP_WIPE_INVMOD_MONT_CT  3

static int mp_wipe_op(int op, mp_int* a, mp_int* b, mp_int* m, mp_int* r)
{
    int ret = WC_NO_ERR_TRACE(MP_VAL);
#ifdef HAVE_ECC
    mp_digit mp = 0;
#endif

    switch (op) {
        case MP_WIPE_EXPTMOD:
            ret = mp_exptmod(a, b, m, r);
            break;
        case MP_WIPE_EXPTMOD_NCT:
            ret = mp_exptmod_nct(a, b, m, r);
            break;
        case MP_WIPE_INVMOD:
            ret = mp_invmod(a, m, r);
            break;
    #ifdef HAVE_ECC
        case MP_WIPE_INVMOD_MONT_CT:
            ret = mp_montgomery_setup(m, &mp);
            if (ret == MP_OKAY) {
                ret = mp_invmod_mont_ct(a, m, r, mp);
            }
            break;
    #endif
        default:
            break;
    }
    return ret;
}

/* Perform the operation with the tracking allocators and check that no freed
 * buffer holds the result, or the modulus when findMod is set. */
static int mp_wipe_run_ex(int op, mp_int* a, mp_int* b, mp_int* m,
    int findMod)
{
    EXPECT_DECLS;
    wolfSSL_Malloc_cb prevM = NULL;
    wolfSSL_Free_cb prevF = NULL;
    wolfSSL_Realloc_cb prevR = NULL;
    mp_int expect;
    mp_int r;

    XMEMSET(&expect, 0, sizeof(mp_int));
    XMEMSET(&r, 0, sizeof(mp_int));
    ExpectIntEQ(mp_init_multi(&expect, &r, NULL, NULL, NULL, NULL), MP_OKAY);
    ExpectIntEQ(mp_wipe_op(op, a, b, m, &expect), MP_OKAY);
    ExpectIntGT(expect.used, 1);

    XMEMSET(mp_expt_ptr, 0, sizeof(mp_expt_ptr));
    if (findMod) {
        mp_expt_needle = (const byte*)m->dp;
        mp_expt_needle_sz = m->used * sizeof(sp_int_digit);
    }
    else {
        mp_expt_needle = (const byte*)expect.dp;
        mp_expt_needle_sz = expect.used * sizeof(sp_int_digit);
    }
    mp_expt_found = 0;
    ExpectIntEQ(wolfSSL_GetAllocators(&prevM, &prevF, &prevR), 0);
    ExpectIntEQ(wolfSSL_SetAllocators(mp_expt_malloc, mp_expt_free,
        mp_expt_realloc), 0);
    ExpectIntEQ(mp_wipe_op(op, a, b, m, &r), MP_OKAY);
    (void)wolfSSL_SetAllocators(prevM, prevF, prevR);

    ExpectIntEQ(mp_cmp(&r, &expect), MP_EQ);
    ExpectIntEQ(mp_expt_found, 0);

    mp_forcezero(&r);
    mp_forcezero(&expect);
    return EXPECT_RESULT();
}

/* Perform the operation with the tracking allocators and check that no freed
 * buffer holds the result. */
static int mp_wipe_run(int op, mp_int* a, mp_int* b, mp_int* m)
{
    return mp_wipe_run_ex(op, a, b, m, 0);
}
#endif

/*
 * Testing that modular exponentiation and inversion wipe their working
 * buffers, which hold the result, before freeing them.
 */
int test_mp_exptmod_wipe(void)
{
    EXPECT_DECLS;
#ifdef TEST_MP_EXPTMOD_WIPE
    mp_int b;
    mp_int e;
    mp_int m;
    mp_int two;
    byte   val[80];
#if (SP_INT_BITS >= 2048) && !defined(WC_SP_FIPS_OLD_MODEXP)
    byte   mod[128];
#endif

    XMEMSET(&b, 0, sizeof(mp_int));
    XMEMSET(&e, 0, sizeof(mp_int));
    XMEMSET(&m, 0, sizeof(mp_int));
    XMEMSET(&two, 0, sizeof(mp_int));
    ExpectIntEQ(mp_init_multi(&b, &e, &m, &two, NULL, NULL), MP_OKAY);
    ExpectIntEQ(mp_set(&two, 2), MP_OKAY);

    XMEMSET(val, 0x5A, sizeof(val));
    val[sizeof(val) - 2] = 0x5B;
    ExpectIntEQ(mp_read_unsigned_bin(&b, val, sizeof(val) - 1), MP_OKAY);
    XMEMSET(val, 0xA7, sizeof(val));
    ExpectIntEQ(mp_read_unsigned_bin(&e, val, sizeof(val)), MP_OKAY);
    /* A 640-bit modulus has no size specific implementation. Odd uses the
     * Montgomery form exponentiation and even the generic one. */
    XMEMSET(val, 0xC3, sizeof(val));
    val[sizeof(val) - 1] = 0xC5;
    ExpectIntEQ(mp_read_unsigned_bin(&m, val, sizeof(val)), MP_OKAY);
    ExpectIntEQ(mp_wipe_run(MP_WIPE_EXPTMOD, &b, &e, &m), TEST_SUCCESS);
    ExpectIntEQ(mp_wipe_run(MP_WIPE_EXPTMOD, &two, &e, &m), TEST_SUCCESS);
    ExpectIntEQ(mp_wipe_run(MP_WIPE_EXPTMOD_NCT, &b, &e, &m), TEST_SUCCESS);
    ExpectIntEQ(mp_wipe_run(MP_WIPE_INVMOD, &b, NULL, &m), TEST_SUCCESS);
#ifdef HAVE_ECC
    ExpectIntEQ(mp_wipe_run(MP_WIPE_INVMOD_MONT_CT, &b, NULL, &m),
        TEST_SUCCESS);
#endif
    val[sizeof(val) - 1] = 0xC4;
    ExpectIntEQ(mp_read_unsigned_bin(&m, val, sizeof(val)), MP_OKAY);
    ExpectIntEQ(mp_wipe_run(MP_WIPE_EXPTMOD, &b, &e, &m), TEST_SUCCESS);
    ExpectIntEQ(mp_wipe_run(MP_WIPE_INVMOD, &b, NULL, &m), TEST_SUCCESS);

#if (SP_INT_BITS >= 2048) && !defined(WC_SP_FIPS_OLD_MODEXP)
    /* A 1024-bit modulus uses the size specific implementation when there is
     * one. The modulus may be a secret prime, as when testing for primality,
     * so no freed buffer may hold it. */
    XMEMSET(mod, 0xC3, sizeof(mod));
    mod[sizeof(mod) - 1] = 0xC5;
    ExpectIntEQ(mp_read_unsigned_bin(&m, mod, sizeof(mod)), MP_OKAY);
    ExpectIntEQ(mp_wipe_run_ex(MP_WIPE_EXPTMOD, &b, &e, &m, 1),
        TEST_SUCCESS);
#endif

    mp_clear(&two);
    mp_clear(&m);
    mp_clear(&e);
    mp_clear(&b);
#endif
    return EXPECT_RESULT();
} /* End test_mp_exptmod_wipe */

#if defined(WOLFSSL_SP_MATH_ALL) && defined(WOLFSSL_SMALL_STACK) && \
    !defined(WOLFSSL_SP_NO_MALLOC) && defined(WOLFSSL_PUBLIC_MP) && \
    (SP_INT_BITS >= 512) && defined(USE_WOLFSSL_MEMORY) && \
    !defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_DEBUG_MEMORY) && \
    !defined(WOLFSSL_NO_MALLOC) && !defined(WOLFSSL_CHECK_MEM_ZERO) && \
    !defined(WOLFSSL_MEMORY_LOG)
/* CHECK_MEM_ZERO and MEMORY_LOG put a size header in each allocation. */
#define TEST_MP_DIV_MUL_WIPE
/* Maximum number of live allocations tracked. */
#define MP_DMW_TRACK_MAX 16
/* Live allocations made through the hooks. */
static void*  mp_dmw_ptr[MP_DMW_TRACK_MAX];
/* Sizes of the live allocations. */
static size_t mp_dmw_sz[MP_DMW_TRACK_MAX];
/* Number of allocations made while tracking. */
static int    mp_dmw_allocs;
/* Number of tracked buffers freed holding non-zero bytes. */
static int    mp_dmw_dirty;
/* Set when an allocation could not be tracked. */
static int    mp_dmw_overflow;

/* Stop tracking a buffer and count it when not fully zeroized.
 *
 * @param [in] p  Buffer being freed or reallocated. May be NULL.
 */
static void mp_dmw_untrack(void* p)
{
    int i;
    size_t j;

    for (i = 0; i < MP_DMW_TRACK_MAX; i++) {
        if ((p != NULL) && (mp_dmw_ptr[i] == p)) {
            for (j = 0; j < mp_dmw_sz[i]; j++) {
                if (((byte*)p)[j] != 0) {
                    mp_dmw_dirty++;
                    break;
                }
            }
            mp_dmw_ptr[i] = NULL;
            break;
        }
    }
}

/* Allocate a zero-filled buffer and track it.
 *
 * Zero-filled, so that bytes the library never writes are not counted.
 *
 * @param [in] sz  Number of bytes to allocate.
 *
 * @return  Allocated buffer on success.
 * @return  NULL when allocation fails.
 */
static void* mp_dmw_malloc(size_t sz)
{
    int i;
    void* p = calloc(1, sz);

    if (p != NULL) {
        mp_dmw_allocs++;
        for (i = 0; i < MP_DMW_TRACK_MAX; i++) {
            if (mp_dmw_ptr[i] == NULL) {
                mp_dmw_ptr[i] = p;
                mp_dmw_sz[i] = sz;
                break;
            }
        }
        if (i == MP_DMW_TRACK_MAX) {
            mp_dmw_overflow = 1;
        }
    }
    return p;
}

/* Check and free a buffer.
 *
 * @param [in] p  Buffer to free. May be NULL.
 */
static void mp_dmw_free(void* p)
{
    mp_dmw_untrack(p);
    free(p);
}

/* Reallocate a buffer. The new buffer is not tracked.
 *
 * @param [in] p   Buffer to reallocate. May be NULL.
 * @param [in] sz  Number of bytes to allocate.
 *
 * @return  Reallocated buffer on success.
 * @return  NULL when reallocation fails.
 */
static void* mp_dmw_realloc(void* p, size_t sz)
{
    mp_dmw_untrack(p);
    return realloc(p, sz);
}

/* Start tracking allocations.
 *
 * @param [out] prevM  Previous malloc callback.
 * @param [out] prevF  Previous free callback.
 * @param [out] prevR  Previous realloc callback.
 *
 * @return  0 on success.
 * @return  Other value when the callbacks could not be set.
 */
static int mp_dmw_start(wolfSSL_Malloc_cb* prevM, wolfSSL_Free_cb* prevF,
    wolfSSL_Realloc_cb* prevR)
{
    int ret;

    XMEMSET(mp_dmw_ptr, 0, sizeof(mp_dmw_ptr));
    mp_dmw_allocs = 0;
    mp_dmw_dirty = 0;
    mp_dmw_overflow = 0;
    ret = wolfSSL_GetAllocators(prevM, prevF, prevR);
    if (ret == 0) {
        ret = wolfSSL_SetAllocators(mp_dmw_malloc, mp_dmw_free,
            mp_dmw_realloc);
    }
    return ret;
}

/* Divide with tracking and check the results and the freed buffers.
 *
 * @param [in]      a      Dividend.
 * @param [in]      d      Divisor.
 * @param [in, out] q      Quotient. May be NULL. May be d.
 * @param [in, out] rem    Remainder. May be NULL. May be a.
 * @param [in]      expQ   Expected quotient.
 * @param [in]      expR   Expected remainder.
 * @param [in]      isMod  Whether to use mp_mod() instead of mp_div().
 *
 * @return  TEST_SUCCESS on success.
 * @return  TEST_FAIL on failure.
 */
static int mp_dmw_div(mp_int* a, mp_int* d, mp_int* q, mp_int* rem,
    const mp_int* expQ, const mp_int* expR, int isMod)
{
    EXPECT_DECLS;
    wolfSSL_Malloc_cb prevM = NULL;
    wolfSSL_Free_cb prevF = NULL;
    wolfSSL_Realloc_cb prevR = NULL;
    int ret = WC_NO_ERR_TRACE(MP_VAL);
    int set;

    set = (mp_dmw_start(&prevM, &prevF, &prevR) == 0);
    ExpectTrue(set);
    if (set) {
        if (isMod) {
            ret = mp_mod(a, d, rem);
        }
        else {
            ret = mp_div(a, d, q, rem);
        }
        (void)wolfSSL_SetAllocators(prevM, prevF, prevR);
    }
    ExpectIntEQ(ret, MP_OKAY);
    /* td must have been allocated and wiped in full. */
    ExpectIntGT(mp_dmw_allocs, 0);
    ExpectIntEQ(mp_dmw_overflow, 0);
    ExpectIntEQ(mp_dmw_dirty, 0);
    if (q != NULL) {
        ExpectIntEQ(mp_cmp((mp_int*)expQ, q), MP_EQ);
    }
    if (rem != NULL) {
        ExpectIntEQ(mp_cmp((mp_int*)expR, rem), MP_EQ);
    }
    return EXPECT_RESULT();
}

/* Multiply or square with tracking and check the freed buffers.
 *
 * Sized implementations may not allocate, so the count is not checked.
 *
 * @param [in]  a    First operand.
 * @param [in]  b    Second operand. NULL to square a.
 * @param [out] r    Result. May be a.
 * @param [in]  exp  Expected result.
 *
 * @return  TEST_SUCCESS on success.
 * @return  TEST_FAIL on failure.
 */
static int mp_dmw_mul(mp_int* a, mp_int* b, mp_int* r, const mp_int* exp)
{
    EXPECT_DECLS;
    wolfSSL_Malloc_cb prevM = NULL;
    wolfSSL_Free_cb prevF = NULL;
    wolfSSL_Realloc_cb prevR = NULL;
    int ret = WC_NO_ERR_TRACE(MP_VAL);
    int set;

    set = (mp_dmw_start(&prevM, &prevF, &prevR) == 0);
    ExpectTrue(set);
    if (set) {
        if (b == NULL) {
            ret = mp_sqr(a, r);
        }
        else {
            ret = mp_mul(a, b, r);
        }
        (void)wolfSSL_SetAllocators(prevM, prevF, prevR);
    }
    ExpectIntEQ(ret, MP_OKAY);
    ExpectIntEQ(mp_dmw_overflow, 0);
    ExpectIntEQ(mp_dmw_dirty, 0);
    ExpectIntEQ(mp_cmp((mp_int*)exp, r), MP_EQ);
    return EXPECT_RESULT();
}

/* Check whether XMALLOC() and XFREE() reach the tracking allocators.
 *
 * Some ports, such as FreeRTOS and embOS, define USE_WOLFSSL_MEMORY but
 * allocate without calling the installed callbacks.
 *
 * @return  1 when both reach them.
 * @return  0 when both bypass them.
 * @return  -1 otherwise, which is a failure.
 */
static int mp_dmw_probe(void)
{
    wolfSSL_Malloc_cb prevM = NULL;
    wolfSSL_Free_cb prevF = NULL;
    wolfSSL_Realloc_cb prevR = NULL;
    void* probe;
    int ret = -1;

    if (mp_dmw_start(&prevM, &prevF, &prevR) == 0) {
        probe = XMALLOC(8, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (probe != NULL) {
            if ((mp_dmw_allocs == 1) && (mp_dmw_ptr[0] == probe)) {
                XFREE(probe, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                /* The free hook stops tracking the buffer. */
                ret = (mp_dmw_ptr[0] == NULL) ? 1 : -1;
            }
            else {
                XFREE(probe, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                ret = (mp_dmw_allocs == 0) ? 0 : -1;
            }
        }
        (void)wolfSSL_SetAllocators(prevM, prevF, prevR);
    }
    return ret;
}

/* Run the division, multiplication and squaring cases with tracking.
 *
 * @return  TEST_SUCCESS on success.
 * @return  TEST_FAIL on failure.
 */
static int mp_dmw_cases(void)
{
    EXPECT_DECLS;
    mp_int a;
    mp_int a2;
    mp_int b;
    mp_int d;
    mp_int d2;
    mp_int q;
    mp_int rem;
    mp_int remS;
    mp_int expQ;
    mp_int expR;
    byte   val[64];
    int    top;

    XMEMSET(&a, 0, sizeof(mp_int));
    XMEMSET(&a2, 0, sizeof(mp_int));
    XMEMSET(&b, 0, sizeof(mp_int));
    XMEMSET(&d, 0, sizeof(mp_int));
    XMEMSET(&d2, 0, sizeof(mp_int));
    XMEMSET(&q, 0, sizeof(mp_int));
    XMEMSET(&rem, 0, sizeof(mp_int));
    XMEMSET(&remS, 0, sizeof(mp_int));
    XMEMSET(&expQ, 0, sizeof(mp_int));
    XMEMSET(&expR, 0, sizeof(mp_int));
    ExpectIntEQ(mp_init_multi(&a, &a2, &b, &d, &d2, &q), MP_OKAY);
    ExpectIntEQ(mp_init_multi(&rem, &expQ, &expR, NULL, NULL, NULL),
        MP_OKAY);

    XMEMSET(val, 0x5A, sizeof(val));
    val[sizeof(val) - 1] = 0x5B;
    ExpectIntEQ(mp_read_unsigned_bin(&a, val, sizeof(val)), MP_OKAY);
    for (top = 0; top < 2; top++) {
        /* A divisor with the top bit set is not shifted. */
        XMEMSET(val, top ? 0xC3 : 0x43, sizeof(val) / 2);
        ExpectIntEQ(mp_read_unsigned_bin(&d, val, sizeof(val) / 2), MP_OKAY);
        ExpectIntEQ(mp_div(&a, &d, &expQ, &expR), MP_OKAY);

        /* Quotient and remainder reused: 2 temporaries. */
        ExpectIntEQ(mp_dmw_div(&a, &d, &q, &rem, &expQ, &expR, 0),
            TEST_SUCCESS);
        /* Remainder reused: 3 temporaries. */
        ExpectIntEQ(mp_dmw_div(&a, &d, NULL, &rem, &expQ, &expR, 0),
            TEST_SUCCESS);
        ExpectIntEQ(mp_dmw_div(&a, &d, NULL, &rem, &expQ, &expR, 1),
            TEST_SUCCESS);
        /* Quotient reused: 3 temporaries. */
        ExpectIntEQ(mp_dmw_div(&a, &d, &q, NULL, &expQ, &expR, 0),
            TEST_SUCCESS);
        /* Remainder too small to reuse: 4 temporaries. */
        mp_clear(&remS);
        ExpectIntEQ(mp_init_size(&remS, d.used + 1), MP_OKAY);
        ExpectIntEQ(mp_dmw_div(&a, &d, NULL, &remS, &expQ, &expR, 0),
            TEST_SUCCESS);
        /* Quotient is the divisor so is not reused. */
        ExpectIntEQ(mp_copy(&d, &d2), MP_OKAY);
        ExpectIntEQ(mp_dmw_div(&a, &d2, &d2, &rem, &expQ, &expR, 0),
            TEST_SUCCESS);
        /* Remainder is the dividend. */
        ExpectIntEQ(mp_copy(&a, &a2), MP_OKAY);
        ExpectIntEQ(mp_dmw_div(&a2, &d, NULL, &a2, &expQ, &expR, 0),
            TEST_SUCCESS);
    }

    /* Operands of uneven and unusual sizes use the generic implementations.
     */
    XMEMSET(val, 0xA7, sizeof(val));
    ExpectIntEQ(mp_read_unsigned_bin(&a, val, 56), MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(&b, val, 40), MP_OKAY);
    ExpectIntEQ(mp_mul(&a, &b, &expQ), MP_OKAY);
    ExpectIntEQ(mp_dmw_mul(&a, &b, &q, &expQ), TEST_SUCCESS);
    ExpectIntEQ(mp_copy(&a, &a2), MP_OKAY);
    ExpectIntEQ(mp_dmw_mul(&a2, &b, &a2, &expQ), TEST_SUCCESS);
    ExpectIntEQ(mp_sqr(&a, &expQ), MP_OKAY);
    ExpectIntEQ(mp_dmw_mul(&a, NULL, &q, &expQ), TEST_SUCCESS);

    mp_forcezero(&expR);
    mp_forcezero(&expQ);
    mp_forcezero(&remS);
    mp_forcezero(&rem);
    mp_forcezero(&q);
    mp_forcezero(&d2);
    mp_forcezero(&d);
    mp_forcezero(&b);
    mp_forcezero(&a2);
    mp_forcezero(&a);
    return EXPECT_RESULT();
}
#endif

/*
 * Testing that division, multiplication and squaring wipe all of their heap
 * temporaries, which hold the secret operands and values from them, before
 * freeing them. Division is checked with the quotient and remainder reused
 * as temporaries, or not, so that each count of temporaries is allocated.
 */
int test_mp_div_mul_wipe(void)
{
    EXPECT_DECLS;
#ifdef TEST_MP_DIV_MUL_WIPE
    int hooked = mp_dmw_probe();

    ExpectIntGE(hooked, 0);
    if (hooked == 1) {
        ExpectIntEQ(mp_dmw_cases(), TEST_SUCCESS);
    }
    if ((hooked == 0) && EXPECT_SUCCESS()) {
        return TEST_SKIPPED;
    }
#endif
    return EXPECT_RESULT();
} /* End test_mp_div_mul_wipe */

/*
 * Testing heap-math mp_addmod_ct, mp_submod_ct and mp_div_2_mod_ct against
 * the variable-time versions, with short operands and the ecc.c aliasing.
 */
int test_mp_addsubmod_ct_heap(void)
{
    EXPECT_DECLS;
#if defined(USE_INTEGER_HEAP_MATH) && defined(HAVE_ECC) && \
    defined(WOLFSSL_PUBLIC_MP)
    mp_int m, a, b, r, t;
    mp_int v[6];
    mp_int z[3];
    mp_int f[3];
    int    k, i, j;
    int    nv = (int)(sizeof(v) / sizeof(v[0]));

    XMEMSET(&m, 0, sizeof(mp_int));
    XMEMSET(&a, 0, sizeof(mp_int));
    XMEMSET(&b, 0, sizeof(mp_int));
    XMEMSET(&r, 0, sizeof(mp_int));
    XMEMSET(&t, 0, sizeof(mp_int));
    XMEMSET(z, 0, sizeof(z));
    XMEMSET(f, 0, sizeof(f));
    XMEMSET(v, 0, sizeof(v));

    ExpectIntEQ(mp_init_multi(&m, &a, &b, &r, &t, NULL), MP_OKAY);
    ExpectIntEQ(mp_init_multi(&z[0], &z[1], &z[2], NULL, NULL, NULL),
        MP_OKAY);
    ExpectIntEQ(mp_init_multi(&v[0], &v[1], &v[2], &v[3], &v[4], &v[5]),
        MP_OKAY);

    /* k == 0: P-256 prime. k == 1: 2^(4*DIGIT_BIT) - 1, whose full top limb
     * makes a + b carry into limb c->used. */
    for (k = 0; (k < 2) && EXPECT_SUCCESS(); k++) {
        if (k == 0) {
            ExpectIntEQ(mp_read_radix(&m,
                "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFF"
                "FFFFFFFF", MP_RADIX_HEX), MP_OKAY);
        }
        else {
            ExpectIntEQ(mp_2expt(&m, 4 * DIGIT_BIT), MP_OKAY);
            ExpectIntEQ(mp_sub_d(&m, 1, &m), MP_OKAY);
        }
        /* 0, 1, 5 (short operands), m-1, m-2, (m-1)/2 */
        ExpectIntEQ(mp_set(&v[0], 0), MP_OKAY);
        ExpectIntEQ(mp_set(&v[1], 1), MP_OKAY);
        ExpectIntEQ(mp_set(&v[2], 5), MP_OKAY);
        ExpectIntEQ(mp_sub_d(&m, 1, &v[3]), MP_OKAY);
        ExpectIntEQ(mp_sub_d(&m, 2, &v[4]), MP_OKAY);
        ExpectIntEQ(mp_div_2(&m, &v[5]), MP_OKAY);

        for (i = 0; (i < nv) && EXPECT_SUCCESS(); i++) {
            for (j = 0; (j < nv) && EXPECT_SUCCESS(); j++) {
                ExpectIntEQ(mp_copy(&v[i], &a), MP_OKAY);
                ExpectIntEQ(mp_copy(&v[j], &b), MP_OKAY);

                ExpectIntEQ(mp_addmod_ct(&a, &b, &m, &r), MP_OKAY);
                ExpectIntEQ(mp_addmod(&a, &b, &m, &t), MP_OKAY);
                ExpectIntEQ(mp_cmp(&r, &t), MP_EQ);

                /* (a - b) + b == a */
                ExpectIntEQ(mp_submod_ct(&a, &b, &m, &r), MP_OKAY);
                ExpectIntEQ(mp_addmod(&r, &b, &m, &t), MP_OKAY);
                ExpectIntEQ(mp_cmp(&t, &a), MP_EQ);

                /* d == a */
                ExpectIntEQ(mp_copy(&a, &r), MP_OKAY);
                ExpectIntEQ(mp_addmod_ct(&r, &b, &m, &r), MP_OKAY);
                ExpectIntEQ(mp_addmod(&a, &b, &m, &t), MP_OKAY);
                ExpectIntEQ(mp_cmp(&r, &t), MP_EQ);
                ExpectIntEQ(mp_copy(&a, &r), MP_OKAY);
                ExpectIntEQ(mp_submod_ct(&r, &b, &m, &r), MP_OKAY);
                ExpectIntEQ(mp_addmod(&r, &b, &m, &t), MP_OKAY);
                ExpectIntEQ(mp_cmp(&t, &a), MP_EQ);

                /* d == b, as in ECDSA signing's s = e + s (mod n). */
                ExpectIntEQ(mp_copy(&b, &r), MP_OKAY);
                ExpectIntEQ(mp_addmod_ct(&a, &r, &m, &r), MP_OKAY);
                ExpectIntEQ(mp_addmod(&a, &b, &m, &t), MP_OKAY);
                ExpectIntEQ(mp_cmp(&r, &t), MP_EQ);
                ExpectIntEQ(mp_copy(&b, &r), MP_OKAY);
                ExpectIntEQ(mp_submod_ct(&a, &r, &m, &r), MP_OKAY);
                ExpectIntEQ(mp_addmod(&r, &b, &m, &t), MP_OKAY);
                ExpectIntEQ(mp_cmp(&t, &a), MP_EQ);

                /* d == c: the result replaces the modulus. */
                ExpectIntEQ(mp_copy(&m, &t), MP_OKAY);
                ExpectIntEQ(mp_addmod_ct(&a, &b, &t, &t), MP_OKAY);
                ExpectIntEQ(mp_addmod(&a, &b, &m, &r), MP_OKAY);
                ExpectIntEQ(mp_cmp(&t, &r), MP_EQ);
                ExpectIntEQ(mp_copy(&m, &t), MP_OKAY);
                ExpectIntEQ(mp_submod_ct(&a, &b, &t, &t), MP_OKAY);
                ExpectIntEQ(mp_addmod(&t, &b, &m, &r), MP_OKAY);
                ExpectIntEQ(mp_cmp(&r, &a), MP_EQ);
            }

            ExpectIntEQ(mp_copy(&v[i], &a), MP_OKAY);

            /* a == b == d */
            ExpectIntEQ(mp_copy(&a, &r), MP_OKAY);
            ExpectIntEQ(mp_addmod_ct(&r, &r, &m, &r), MP_OKAY);
            ExpectIntEQ(mp_addmod(&a, &a, &m, &t), MP_OKAY);
            ExpectIntEQ(mp_cmp(&r, &t), MP_EQ);

            /* a == c: m - a */
            ExpectIntEQ(mp_submod_ct(&m, &a, &m, &r), MP_OKAY);
            ExpectIntEQ(mp_sub(&m, &a, &t), MP_OKAY);
            ExpectIntEQ(mp_cmp(&r, &t), MP_EQ);

            /* div_2: doubling the result gives a back; also with c == a. */
            ExpectIntEQ(mp_div_2_mod_ct(&a, &m, &r), MP_OKAY);
            ExpectIntEQ(mp_addmod(&r, &r, &m, &t), MP_OKAY);
            ExpectIntEQ(mp_cmp(&t, &a), MP_EQ);
            ExpectIntEQ(mp_copy(&a, &t), MP_OKAY);
            ExpectIntEQ(mp_div_2_mod_ct(&t, &m, &t), MP_OKAY);
            ExpectIntEQ(mp_cmp(&t, &r), MP_EQ);
            /* ... and with c == b: the result replaces the modulus. */
            ExpectIntEQ(mp_copy(&m, &t), MP_OKAY);
            ExpectIntEQ(mp_div_2_mod_ct(&a, &t, &t), MP_OKAY);
            ExpectIntEQ(mp_cmp(&t, &r), MP_EQ);
        }
    }

    /* Zero operands that were never grown (dp == NULL). */
    ExpectIntEQ(mp_addmod_ct(&z[0], &v[1], &m, &r), MP_OKAY);
    ExpectIntEQ(mp_cmp_d(&r, 1), MP_EQ);
    ExpectIntEQ(mp_submod_ct(&v[1], &z[1], &m, &r), MP_OKAY);
    ExpectIntEQ(mp_cmp_d(&r, 1), MP_EQ);
    ExpectIntEQ(mp_div_2_mod_ct(&z[2], &m, &r), MP_OKAY);
    ExpectIntEQ(mp_iszero(&r), MP_YES);

    /* Operand wider than the modulus is rejected. */
    ExpectIntEQ(mp_2expt(&a, 5 * DIGIT_BIT), MP_OKAY);
    ExpectIntEQ(mp_addmod_ct(&a, &v[1], &m, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(mp_addmod_ct(&v[1], &a, &m, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(mp_submod_ct(&a, &v[1], &m, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(mp_submod_ct(&v[1], &a, &m, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(mp_div_2_mod_ct(&a, &m, &r), WC_NO_ERR_TRACE(MP_VAL));

    /* Negative operands are rejected. */
    ExpectIntEQ(mp_set(&a, 5), MP_OKAY);
    a.sign = MP_NEG;
    ExpectIntEQ(mp_addmod_ct(&a, &v[1], &m, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(mp_addmod_ct(&v[1], &a, &m, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(mp_submod_ct(&a, &v[1], &m, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(mp_submod_ct(&v[1], &a, &m, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(mp_div_2_mod_ct(&a, &m, &r), WC_NO_ERR_TRACE(MP_VAL));

    /* Short inputs are read in place, not grown to the modulus width. */
    if (EXPECT_SUCCESS()) {
        mp_digit* dp_a;
        mp_digit* dp_b;
        int       alloc_a;
        int       alloc_b;

        mp_clear(&a);
        mp_clear(&b);
        ExpectIntEQ(mp_init_multi(&a, &b, NULL, NULL, NULL, NULL), MP_OKAY);
        ExpectIntEQ(mp_set(&a, 5), MP_OKAY);
        ExpectIntEQ(mp_set(&b, 7), MP_OKAY);
        ExpectIntLT(a.alloc, m.used);
        ExpectIntLT(b.alloc, m.used);
        dp_a = a.dp;
        dp_b = b.dp;
        alloc_a = a.alloc;
        alloc_b = b.alloc;
        ExpectIntEQ(mp_addmod_ct(&a, &b, &m, &r), MP_OKAY);
        ExpectIntEQ(mp_cmp_d(&r, 12), MP_EQ);
        ExpectIntEQ(mp_submod_ct(&b, &a, &m, &r), MP_OKAY);
        ExpectIntEQ(mp_cmp_d(&r, 2), MP_EQ);
        ExpectIntEQ(mp_div_2_mod_ct(&a, &m, &r), MP_OKAY);
        ExpectIntEQ(mp_addmod(&r, &r, &m, &t), MP_OKAY);
        ExpectIntEQ(mp_cmp(&t, &a), MP_EQ);
        ExpectPtrEq(a.dp, dp_a);
        ExpectPtrEq(b.dp, dp_b);
        ExpectIntEQ(a.alloc, alloc_a);
        ExpectIntEQ(b.alloc, alloc_b);
    }

    /* Zero modulus is rejected before any operand is grown. */
    mp_zero(&m);
    ExpectIntEQ(mp_init_multi(&f[0], &f[1], &f[2], NULL, NULL, NULL),
        MP_OKAY);
    ExpectIntEQ(mp_addmod_ct(&f[0], &f[1], &m, &f[2]),
        WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(mp_submod_ct(&f[0], &f[1], &m, &f[2]),
        WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(mp_div_2_mod_ct(&f[0], &m, &f[2]), WC_NO_ERR_TRACE(MP_VAL));
    for (i = 0; i < 3; i++) {
        ExpectNull(f[i].dp);
        ExpectIntEQ(f[i].alloc, 0);
    }

    for (i = 0; i < nv; i++) {
        mp_clear(&v[i]);
    }
    for (i = 0; i < 3; i++) {
        mp_clear(&z[i]);
        mp_clear(&f[i]);
    }
    mp_clear(&m);
    mp_clear(&a);
    mp_clear(&b);
    mp_clear(&r);
    mp_clear(&t);
#endif
    return EXPECT_RESULT();
} /* End test_mp_addsubmod_ct_heap */

/*
 * Testing mp_rand
 */
int test_mp_rand(void)
{
    EXPECT_DECLS;
#if defined(WC_RSA_BLINDING) && defined(WOLFSSL_PUBLIC_MP)
    mp_int a;
    WC_RNG rng;
    int    digits = 1;
    byte   wide[5 * sizeof(mp_digit)];
#if defined(USE_FAST_MATH) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    int    i;
#endif

    XMEMSET(&a, 0, sizeof(mp_int));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(mp_init(&a), MP_OKAY);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    ExpectIntEQ(mp_rand(&a, digits, NULL), WC_NO_ERR_TRACE(MISSING_RNG_E));
    ExpectIntEQ(mp_rand(NULL, digits, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(mp_rand(&a, 0, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* digits greater than the mp_int's capacity (a->size / FP_SIZE) is
     * rejected: drives the "digits > size" operand of that guard true (the
     * valid call below drives it false). This rejection only exists on the
     * fixed-size backends; USE_INTEGER_HEAP_MATH grows the mp_int instead
     * (mp_2expt) and would legally succeed (and force a large allocation),
     * so the vector is limited to the fixed-size backends. */
#ifndef USE_INTEGER_HEAP_MATH
    ExpectIntNE(mp_rand(&a, 100000, &rng), 0);
#endif
    ExpectIntEQ(mp_rand(&a, digits, &rng), 0);
    /* A wider value already in a must not survive into the result. */
    XMEMSET(wide, 0xff, sizeof(wide));
    ExpectIntEQ(mp_read_unsigned_bin(&a, wide, (word32)sizeof(wide)),
        MP_OKAY);
    ExpectIntEQ(mp_rand(&a, 2, &rng), 0);
    ExpectIntLE(mp_count_bits(&a), 2 * DIGIT_BIT);
    ExpectIntGT(mp_count_bits(&a), DIGIT_BIT);
#if defined(USE_FAST_MATH) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    /* Fast math needs every digit at and above used to be zero. */
    for (i = a.used; i < FP_SIZE; i++) {
        ExpectTrue(a.dp[i] == 0);
    }
#endif

    mp_clear(&a);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* End test_mp_rand */

/* An even modulus with a zero low digit must not use single-digit 2k
 * reduction: its setup value is 2^DIGIT_BIT and does not fit in a digit. */
int test_mp_exptmod_even_2k(void)
{
    EXPECT_DECLS;
#if defined(USE_INTEGER_HEAP_MATH) && defined(WOLFSSL_PUBLIC_MP) && \
    defined(BN_MP_REDUCE_IS_2K_C) && defined(BN_S_MP_EXPTMOD_C)
    mp_int g, x, p, y;

    XMEMSET(&g, 0, sizeof(g));
    XMEMSET(&x, 0, sizeof(x));
    XMEMSET(&p, 0, sizeof(p));
    XMEMSET(&y, 0, sizeof(y));
    ExpectIntEQ(mp_init_multi(&g, &x, &p, &y, NULL, NULL), MP_OKAY);

    /* p = 2^DIGIT_BIT, then p = 3 * 2^DIGIT_BIT. */
    ExpectIntEQ(mp_set(&p, 1), MP_OKAY);
    ExpectIntEQ(mp_mul_2d(&p, DIGIT_BIT, &p), MP_OKAY);
    ExpectIntEQ(mp_reduce_is_2k(&p), MP_NO);
    /* (p - 1)^2 mod p = 1. */
    ExpectIntEQ(mp_sub_d(&p, 1, &g), MP_OKAY);
    ExpectIntEQ(mp_set(&x, 2), MP_OKAY);
    ExpectIntEQ(mp_exptmod(&g, &x, &p, &y), MP_OKAY);
    ExpectIntEQ(mp_cmp_d(&y, 1), MP_EQ);

    ExpectIntEQ(mp_set(&p, 3), MP_OKAY);
    ExpectIntEQ(mp_mul_2d(&p, DIGIT_BIT, &p), MP_OKAY);
    ExpectIntEQ(mp_reduce_is_2k(&p), MP_NO);
    ExpectIntEQ(mp_sub_d(&p, 1, &g), MP_OKAY);
    ExpectIntEQ(mp_exptmod(&g, &x, &p, &y), MP_OKAY);
    ExpectIntEQ(mp_cmp_d(&y, 1), MP_EQ);

    /* The adjacent modulus has a representable single-digit setup value. */
    ExpectIntEQ(mp_add_d(&p, 1, &p), MP_OKAY);
    ExpectIntEQ(mp_reduce_is_2k(&p), MP_YES);
    ExpectIntEQ(mp_sub_d(&p, 1, &g), MP_OKAY);
    ExpectIntEQ(mp_exptmod(&g, &x, &p, &y), MP_OKAY);
    ExpectIntEQ(mp_cmp_d(&y, 1), MP_EQ);

    mp_clear(&g);
    mp_clear(&x);
    mp_clear(&p);
    mp_clear(&y);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_PUBLIC_MP) && defined(WOLFSSL_SMALL_STACK) && \
    (defined(USE_FAST_MATH) || (defined(WOLFSSL_SP_MATH_ALL) && \
     !defined(WOLFSSL_SP_NO_MALLOC))) && !defined(WC_NO_MATH_TEMP_ZEROIZE)
    /* Working buffers of the math operations are on the heap and wiped. */
    #define TEST_MP_HEAP_TEMPS
#endif

#if defined(WOLFSSL_PUBLIC_MP) && \
    (defined(USE_INTEGER_HEAP_MATH) || defined(TEST_MP_HEAP_TEMPS)) && \
    defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY) && !defined(WOLFSSL_NO_MALLOC)
#define TEST_MP_TRACK_FREED
/* Allocators that record each live buffer's size and, on free, count the
 * buffers that still hold non-zero bytes. Reallocation always moves the
 * buffer, as realloc() does when it cannot grow it in place, and checks the
 * old one in the same way. */
#define MP_CLEAR_TRACK_MAX 8
static void*  mp_clear_ptr[MP_CLEAR_TRACK_MAX];
static size_t mp_clear_sz[MP_CLEAR_TRACK_MAX];
static int    mp_clear_dirty = 0;

static void mp_clear_track(void* p, size_t sz)
{
    int i;

    for (i = 0; i < MP_CLEAR_TRACK_MAX; i++) {
        if (mp_clear_ptr[i] == NULL) {
            mp_clear_ptr[i] = p;
            mp_clear_sz[i] = sz;
            break;
        }
    }
}

static size_t mp_clear_size(void* p)
{
    int i;

    for (i = 0; i < MP_CLEAR_TRACK_MAX; i++) {
        if ((p != NULL) && (mp_clear_ptr[i] == p)) {
            return mp_clear_sz[i];
        }
    }
    return 0;
}

static void mp_clear_untrack(void* p)
{
    int i;
    size_t j;

    for (i = 0; i < MP_CLEAR_TRACK_MAX; i++) {
        if ((p != NULL) && (mp_clear_ptr[i] == p)) {
            for (j = 0; j < mp_clear_sz[i]; j++) {
                if (((byte*)p)[j] != 0) {
                    mp_clear_dirty++;
                    break;
                }
            }
            mp_clear_ptr[i] = NULL;
            break;
        }
    }
}

static void* mp_clear_malloc(size_t sz)
{
    void* p = malloc(sz);
    if (p != NULL)
        mp_clear_track(p, sz);
    return p;
}

static void mp_clear_free(void* p)
{
    mp_clear_untrack(p);
    free(p);
}

static void* mp_clear_realloc(void* p, size_t sz)
{
    void*  n;
    size_t oldSz = mp_clear_size(p);

    if ((p != NULL) && (oldSz == 0)) {
        /* Not allocated here, so its size is not known. */
        return realloc(p, sz);
    }

    n = malloc(sz);
    if (n != NULL) {
        if (p != NULL) {
            XMEMCPY(n, p, (oldSz < sz) ? oldSz : sz);
            mp_clear_free(p);
        }
        mp_clear_track(n, sz);
    }
    return n;
}
#endif

/*
 * Testing that mp_clear() zeroizes every digit, including those above used.
 * Those can still hold part of an earlier, larger value.
 */
int test_mp_clear_zeroize(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_PUBLIC_MP) && \
    (defined(WOLFSSL_SP_MATH_ALL) || defined(USE_FAST_MATH))
    mp_int a;
    byte   val[32];
    word32 i;
    int    nonZero = 0;

    XMEMSET(val, 0xA5, sizeof(val));
    XMEMSET(&a, 0, sizeof(mp_int));

    ExpectIntEQ(mp_init(&a), MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(&a, val, (word32)sizeof(val)), MP_OKAY);
    /* Make the value smaller. With SP math the digits above used keep the
     * earlier value. */
    ExpectIntEQ(mp_set(&a, 1), MP_OKAY);
    mp_clear(&a);

    /* The digits are held in the mp_int itself, so can be checked. */
    for (i = 0; i < (word32)((sizeof(val) + sizeof(mp_digit) - 1) /
                              sizeof(mp_digit)); i++) {
        nonZero |= (a.dp[i] != 0);
    }
    ExpectIntEQ(nonZero, 0);
#elif defined(USE_WOLFSSL_MEMORY) && defined(WOLFSSL_PUBLIC_MP) && \
    defined(USE_INTEGER_HEAP_MATH) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY) && !defined(WOLFSSL_NO_MALLOC)
    wolfSSL_Malloc_cb prevM = NULL;
    wolfSSL_Free_cb prevF = NULL;
    wolfSSL_Realloc_cb prevR = NULL;
    mp_int a;
    byte   val[32];

    XMEMSET(val, 0xA5, sizeof(val));
    XMEMSET(&a, 0, sizeof(mp_int));
    XMEMSET(mp_clear_ptr, 0, sizeof(mp_clear_ptr));
    mp_clear_dirty = 0;

    ExpectIntEQ(wolfSSL_GetAllocators(&prevM, &prevF, &prevR), 0);
    ExpectIntEQ(wolfSSL_SetAllocators(mp_clear_malloc, mp_clear_free,
        mp_clear_realloc), 0);

    ExpectIntEQ(mp_init(&a), MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(&a, val, (word32)sizeof(val)), MP_OKAY);
    /* Make the value smaller without clearing the digits above used, as an
     * operation that does not clear its excess digits would. */
    a.used = 1;
    mp_clear(&a);

    /* The freed digit buffer must have been wiped in full. */
    ExpectIntEQ(mp_clear_dirty, 0);

    (void)wolfSSL_SetAllocators(prevM, prevF, prevR);
#endif
    return EXPECT_RESULT();
} /* End test_mp_clear_zeroize */

/*
 * Testing that mp_grow() wipes the digit array it replaces, which holds the
 * value, before freeing it.
 */
int test_mp_grow_zeroize(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_PUBLIC_MP) && defined(USE_INTEGER_HEAP_MATH) && \
    defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY) && !defined(WOLFSSL_NO_MALLOC)
    wolfSSL_Malloc_cb prevM = NULL;
    wolfSSL_Free_cb prevF = NULL;
    wolfSSL_Realloc_cb prevR = NULL;
    mp_int a;
    mp_int b;
    byte   val[32];

    XMEMSET(val, 0xA5, sizeof(val));
    XMEMSET(&a, 0, sizeof(mp_int));
    XMEMSET(&b, 0, sizeof(mp_int));
    XMEMSET(mp_clear_ptr, 0, sizeof(mp_clear_ptr));
    mp_clear_dirty = 0;

    ExpectIntEQ(wolfSSL_GetAllocators(&prevM, &prevF, &prevR), 0);
    ExpectIntEQ(wolfSSL_SetAllocators(mp_clear_malloc, mp_clear_free,
        mp_clear_realloc), 0);

    ExpectIntEQ(mp_init(&a), MP_OKAY);
    ExpectIntEQ(mp_init(&b), MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(&a, val, (word32)sizeof(val)), MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(&b, val, (word32)sizeof(val)), MP_OKAY);
    /* Grow beyond the current allocation so that a new array is needed. */
    ExpectIntEQ(mp_grow(&a, a.alloc + 8), MP_OKAY);

    /* The old array must have been wiped, and the value kept. */
    ExpectIntEQ(mp_clear_dirty, 0);
    ExpectIntEQ(mp_cmp(&a, &b), MP_EQ);

    mp_clear(&a);
    mp_clear(&b);
    (void)wolfSSL_SetAllocators(prevM, prevF, prevR);
#endif
    return EXPECT_RESULT();
} /* End test_mp_grow_zeroize */

#if defined(TEST_MP_HEAP_TEMPS) && defined(TEST_MP_TRACK_FREED) && \
    defined(USE_WOLFSSL_MEMORY)
static word32 mp_temps_hash;
static int mp_temps_live;

#ifdef USE_FAST_MATH
    /* Fast math does not take a product that fills every digit. */
    #define TEST_MP_PRODUCT_FITS(len) \
        (((len) * 2) < sizeof(((mp_int*)0)->dp))
#else
    #define TEST_MP_PRODUCT_FITS(len) \
        (((len) * 2) <= sizeof(((mp_int*)0)->dp))
#endif

/* A buffer starts out as zeros so that only what is written to it is seen. */
static void* mp_temps_malloc(size_t sz)
{
    void* p = mp_clear_malloc(sz);
    if (p != NULL) {
        XMEMSET(p, 0, sz);
        mp_temps_live++;
    }
    return p;
}

/* Add what is left in the buffer being freed to the hash. */
static void mp_temps_free(void* p)
{
    size_t sz = mp_clear_size(p);
    size_t j;

    for (j = 0; j < sz; j++) {
        mp_temps_hash = (mp_temps_hash ^ ((byte*)p)[j]) * 16777619U;
    }
    if (p != NULL) {
        mp_temps_live--;
    }
    mp_clear_free(p);
}

/* Divide, multiply, square and reduce values that are len bytes of byteA and
 * of byteB and check the results. The hash is of all that the freed working
 * buffers held. */
static int mp_temps_run(byte byteA, byte byteB, word32 len, word32* hash)
{
    EXPECT_DECLS;
    wolfSSL_Malloc_cb prevM = NULL;
    wolfSSL_Free_cb prevF = NULL;
    wolfSSL_Realloc_cb prevR = NULL;
    mp_int a;
    mp_int b;
    mp_int d;
    mp_int q;
    mp_int r;
    mp_int t;
    mp_int p;
    mp_int s;
    mp_int m;
    mp_int u;
    mp_int v;
    byte   valA[768];
    byte   valB[768];
    /* Operands of 29 and 24 digits make a product shorter than the largest
     * of the multiply that takes them. */
    word32 lenU = 29 * (word32)sizeof(((mp_int*)0)->dp[0]);
    word32 lenV = 24 * (word32)sizeof(((mp_int*)0)->dp[0]);

    XMEMSET(valA, byteA, sizeof(valA));
    XMEMSET(valB, byteB, sizeof(valB));
    XMEMSET(&a, 0, sizeof(mp_int));
    XMEMSET(&b, 0, sizeof(mp_int));
    XMEMSET(&d, 0, sizeof(mp_int));
    XMEMSET(&q, 0, sizeof(mp_int));
    XMEMSET(&r, 0, sizeof(mp_int));
    XMEMSET(&t, 0, sizeof(mp_int));

    ExpectIntEQ(wolfSSL_GetAllocators(&prevM, &prevF, &prevR), 0);
    ExpectIntEQ(mp_init_multi(&a, &b, &d, &q, &r, &t), MP_OKAY);
    XMEMSET(&p, 0, sizeof(mp_int));
    XMEMSET(&s, 0, sizeof(mp_int));
    XMEMSET(&m, 0, sizeof(mp_int));
    XMEMSET(&u, 0, sizeof(mp_int));
    XMEMSET(&v, 0, sizeof(mp_int));
    ExpectIntEQ(mp_init_multi(&p, &s, &m, &u, &v, NULL), MP_OKAY);
    if (!TEST_MP_PRODUCT_FITS(lenU)) {
        lenU = 0;
        lenV = 0;
    }
    ExpectIntEQ(mp_read_unsigned_bin(&u, valA, lenU), MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(&v, valB, lenV), MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(&a, valA, len), MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(&b, valB, len), MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(&d, valB, len / 2 + 3), MP_OKAY);

    XMEMSET(mp_clear_ptr, 0, sizeof(mp_clear_ptr));
    mp_temps_hash = 2166136261U;
    mp_temps_live = 0;
    ExpectIntEQ(wolfSSL_SetAllocators(mp_temps_malloc, mp_temps_free,
        mp_clear_realloc), 0);

    ExpectIntEQ(mp_div(&a, &d, &q, &r), MP_OKAY);
    ExpectIntEQ(mp_mul(&a, &d, &t), MP_OKAY);
    ExpectIntEQ(mp_div(&t, &a, &s, NULL), MP_OKAY);
    ExpectIntEQ(mp_cmp(&s, &d), MP_EQ);
    ExpectIntEQ(mp_mul(&a, &b, &p), MP_OKAY);
    ExpectIntEQ(mp_sqr(&a, &s), MP_OKAY);
    /* Squaring in place has the square put in a temporary. */
    ExpectIntEQ(mp_copy(&a, &m), MP_OKAY);
    ExpectIntEQ(mp_sqr(&m, &m), MP_OKAY);
    ExpectIntEQ(mp_cmp(&m, &s), MP_EQ);
    /* A result that is also the modulus has the product put in a
     * temporary. */
    ExpectIntEQ(mp_copy(&d, &m), MP_OKAY);
    ExpectIntEQ(mp_mulmod(&a, &b, &m, &m), MP_OKAY);
    ExpectIntEQ(mp_mod(&p, &d, &t), MP_OKAY);
    ExpectIntEQ(mp_cmp(&m, &t), MP_EQ);
#if !defined(USE_FAST_MATH) || defined(HAVE_ECC) || defined(WOLFSSL_KEY_GEN)
    ExpectIntEQ(mp_copy(&d, &m), MP_OKAY);
    ExpectIntEQ(mp_sqrmod(&a, &m, &m), MP_OKAY);
    ExpectIntEQ(mp_mod(&s, &d, &t), MP_OKAY);
    ExpectIntEQ(mp_cmp(&m, &t), MP_EQ);
#endif
#ifdef USE_FAST_MATH
    ExpectIntEQ(mp_copy(&d, &m), MP_OKAY);
    ExpectIntEQ(mp_addmod(&a, &b, &m, &m), MP_OKAY);
    ExpectIntEQ(mp_add(&a, &b, &t), MP_OKAY);
    ExpectIntEQ(mp_mod(&t, &d, &t), MP_OKAY);
    ExpectIntEQ(mp_cmp(&m, &t), MP_EQ);
    ExpectIntEQ(mp_copy(&d, &m), MP_OKAY);
    ExpectIntEQ(mp_submod(&a, &d, &m, &m), MP_OKAY);
    ExpectIntEQ(mp_sub(&a, &d, &t), MP_OKAY);
    ExpectIntEQ(mp_mod(&t, &d, &t), MP_OKAY);
    ExpectIntEQ(mp_cmp(&m, &t), MP_EQ);
#endif

    ExpectIntEQ(mp_mul(&u, &v, &m), MP_OKAY);

    (void)wolfSSL_SetAllocators(prevM, prevF, prevR);
    *hash = mp_temps_hash;
    /* Every working buffer was freed. */
    ExpectIntEQ(mp_temps_live, 0);
    if (lenV > 0) {
        ExpectIntEQ(mp_div(&m, &v, &t, NULL), MP_OKAY);
        ExpectIntEQ(mp_cmp(&t, &u), MP_EQ);
    }

    /* (a * b) / b = a, a^2 / a = a */
    ExpectIntEQ(mp_div(&p, &b, &t, NULL), MP_OKAY);
    ExpectIntEQ(mp_cmp(&t, &a), MP_EQ);
    ExpectIntEQ(mp_div(&s, &a, &t, NULL), MP_OKAY);
    ExpectIntEQ(mp_cmp(&t, &a), MP_EQ);
    mp_clear(&p);
    mp_clear(&s);
    mp_clear(&m);
    mp_clear(&u);
    mp_clear(&v);
    /* q * d + r = a */
    ExpectIntEQ(mp_mul(&q, &d, &t), MP_OKAY);
    ExpectIntEQ(mp_add(&t, &r, &t), MP_OKAY);
    ExpectIntEQ(mp_cmp(&t, &a), MP_EQ);

    mp_clear(&a);
    mp_clear(&b);
    mp_clear(&d);
    mp_clear(&q);
    mp_clear(&r);
    mp_clear(&t);
    return EXPECT_RESULT();
}
#endif

/*
 * Testing that divide, multiply, square and modular reduction zeroize the
 * buffers they free.
 */
int test_mp_temps_zeroize(void)
{
    EXPECT_DECLS;
#if defined(TEST_MP_HEAP_TEMPS) && defined(TEST_MP_TRACK_FREED) && \
    defined(USE_WOLFSSL_MEMORY)
    /* Operand lengths in bytes that use different implementations. */
    static const word32 len[] = { 8, 24, 32, 40, 48, 64, 96, 128, 192,
        256, 384, 512, 768 };
    word32 hashA = 0;
    word32 hashB = 1;
    word32 i;

    for (i = 0; i < (word32)(sizeof(len) / sizeof(len[0])); i++) {
        /* A product of two operands must fit. */
        if (!TEST_MP_PRODUCT_FITS(len[i])) {
            break;
        }
        ExpectIntEQ(mp_temps_run(0xA5, 0x3C, len[i], &hashA), TEST_SUCCESS);
        ExpectIntEQ(mp_temps_run(0x96, 0x2D, len[i], &hashB), TEST_SUCCESS);
        ExpectIntEQ(hashA == hashB, 1);
    }
    /* At least one length was checked. */
    ExpectIntGT(i, 0);
#endif
    return EXPECT_RESULT();
} /* End test_mp_temps_zeroize */

/*
 * Testing TFM exponentiation with a modulus of FP_SIZE / 2 digits - the largest
 * accepted. Constant time exponentiation keeps working values at the length of
 * the modulus so products use all FP_SIZE digits.
 */
int test_mp_exptmod_fp_size_boundary(void)
{
    EXPECT_DECLS;
#if defined(USE_FAST_MATH) && defined(WOLFSSL_PUBLIC_MP) && \
    defined(TFM_TIMING_RESISTANT) && !defined(WC_NO_MODEXP_TIMING_RESISTANT)
    mp_int g, x, p, y, e;
    int k = (FP_SIZE / 2) * DIGIT_BIT;

    XMEMSET(&g, 0, sizeof(g));
    XMEMSET(&x, 0, sizeof(x));
    XMEMSET(&p, 0, sizeof(p));
    XMEMSET(&y, 0, sizeof(y));
    XMEMSET(&e, 0, sizeof(e));
    ExpectIntEQ(mp_init_multi(&g, &x, &p, &y, &e, NULL), MP_OKAY);

    /* p = 2^k - 1: odd and all FP_SIZE / 2 digits set. */
    ExpectIntEQ(mp_set(&p, 1), MP_OKAY);
    ExpectIntEQ(mp_mul_2d(&p, k, &p), MP_OKAY);
    ExpectIntEQ(mp_sub_d(&p, 1, &p), MP_OKAY);
    ExpectIntEQ(p.used, FP_SIZE / 2);

    /* Base 2: 2^(k.2^64 + 7) mod (2^k - 1) = 2^7 as 2^k = 1 mod p. */
    ExpectIntEQ(mp_set(&g, 2), MP_OKAY);
    ExpectIntEQ(mp_set_int(&x, (unsigned long)k), MP_OKAY);
    ExpectIntEQ(mp_mul_2d(&x, 64, &x), MP_OKAY);
    ExpectIntEQ(mp_add_d(&x, 7, &x), MP_OKAY);
    ExpectIntEQ(mp_exptmod(&g, &x, &p, &y), MP_OKAY);
    ExpectIntEQ(mp_cmp_d(&y, 128), MP_EQ);

    /* General base: (p - 1)^x mod p = p - 1 when x odd and 1 when x even.
     * Full width base and exponent. */
    ExpectIntEQ(mp_sub_d(&p, 1, &g), MP_OKAY);
    ExpectIntEQ(mp_sub_d(&p, 2, &x), MP_OKAY);
    ExpectIntEQ(mp_exptmod(&g, &x, &p, &y), MP_OKAY);
    ExpectIntEQ(mp_cmp(&y, &g), MP_EQ);
    ExpectIntEQ(mp_sub_d(&p, 3, &x), MP_OKAY);
    ExpectIntEQ(mp_exptmod(&g, &x, &p, &y), MP_OKAY);
    ExpectIntEQ(mp_cmp_d(&y, 1), MP_EQ);

    /* Exponent processed as a fixed number of digits. */
    ExpectIntEQ(mp_sub_d(&p, 2, &x), MP_OKAY);
    ExpectIntEQ(mp_exptmod_ex(&g, &x, x.used, &p, &y), MP_OKAY);
    ExpectIntEQ(mp_cmp(&y, &g), MP_EQ);

    /* One digit more than the boundary is rejected. */
    ExpectIntEQ(mp_mul_2d(&p, DIGIT_BIT, &e), MP_OKAY);
    ExpectIntEQ(mp_add_d(&e, 1, &e), MP_OKAY);
    ExpectIntEQ(mp_exptmod(&g, &x, &e, &y), WC_NO_ERR_TRACE(MP_VAL));

    mp_clear(&g);
    mp_clear(&x);
    mp_clear(&p);
    mp_clear(&y);
    mp_clear(&e);
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_export_int
 */
int test_wc_export_int(void)
{
    EXPECT_DECLS;
#if (defined(HAVE_ECC) || defined(WOLFSSL_EXPORT_INT)) && \
    defined(WOLFSSL_PUBLIC_MP)
    mp_int mp;
    byte   buf[32];
    word32 keySz = (word32)sizeof(buf);
    word32 len = (word32)sizeof(buf);

    XMEMSET(&mp, 0, sizeof(mp_int));

    ExpectIntEQ(mp_init(&mp), MP_OKAY);
    ExpectIntEQ(mp_set(&mp, 1234), 0);

    ExpectIntEQ(wc_export_int(NULL, buf, &len, keySz, WC_TYPE_UNSIGNED_BIN),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Drive the buf==NULL and len==NULL operands of the NULL guard
     * individually (the mp==NULL operand above already covers the first). */
    ExpectIntEQ(wc_export_int(&mp, NULL, &len, keySz, WC_TYPE_UNSIGNED_BIN),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_export_int(&mp, buf, NULL, keySz, WC_TYPE_UNSIGNED_BIN),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    len = sizeof(buf)-1;
    ExpectIntEQ(wc_export_int(&mp, buf, &len, keySz, WC_TYPE_UNSIGNED_BIN),
        WC_NO_ERR_TRACE(BUFFER_E));
    len = sizeof(buf);
    ExpectIntEQ(wc_export_int(&mp, buf, &len, keySz, WC_TYPE_UNSIGNED_BIN), 0);
    len = 4; /* test input too small */
    ExpectIntEQ(wc_export_int(&mp, buf, &len, 0, WC_TYPE_HEX_STR),
        WC_NO_ERR_TRACE(BUFFER_E));
    len = sizeof(buf);
    ExpectIntEQ(wc_export_int(&mp, buf, &len, 0, WC_TYPE_HEX_STR), 0);
    /* hex version of 1234 is 04D2 and should be 4 digits + 1 null */
    ExpectIntEQ(len, 5);
    mp_clear(&mp);

    /* test mp_int too large for export buf */
    len = sizeof(buf);
    ExpectIntEQ(mp_init(&mp), MP_OKAY);
    ExpectIntEQ(mp_set_bit(&mp, 257), 0);
    ExpectIntEQ(wc_export_int(&mp, buf, &len, keySz, WC_TYPE_UNSIGNED_BIN),
        WC_NO_ERR_TRACE(BUFFER_E));

    mp_clear(&mp);
#endif
    return EXPECT_RESULT();
} /* End test_wc_export_int */

/*
 * Testing mp_invmod with an odd modulus of about 8192 bits
 */
int test_mp_invmod_large_odd_modulus(void)
{
    EXPECT_DECLS;
#if defined(USE_INTEGER_HEAP_MATH) && defined(WOLFSSL_PUBLIC_MP) && \
    !defined(WC_NO_RNG) && (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    mp_int a;
    mp_int k;
    mp_int m;
    mp_int r;
    mp_int t;
    WC_RNG rng;
    int    digits = (4096 + DIGIT_BIT - 1) / DIGIT_BIT;

    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(mp_init_multi(&a, &k, &m, &r, &t, NULL), MP_OKAY);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* m = 2*a*k + 1 is odd and coprime to a, so the inverse exists. */
    ExpectIntEQ(mp_rand(&a, digits, &rng), 0);
    ExpectIntEQ(mp_set_bit(&a, 4095), MP_OKAY);
    ExpectIntEQ(mp_rand(&k, digits, &rng), 0);
    ExpectIntEQ(mp_set_bit(&k, 4095), MP_OKAY);
    ExpectIntEQ(mp_mul(&a, &k, &m), MP_OKAY);
    ExpectIntEQ(mp_mul_2d(&m, 1, &m), MP_OKAY);
    ExpectIntEQ(mp_add_d(&m, 1, &m), MP_OKAY);
    ExpectIntGE(mp_count_bits(&m), 8192);

    ExpectIntEQ(mp_invmod(&a, &m, &r), MP_OKAY);
    ExpectIntEQ(mp_isneg(&r), MP_NO);
    ExpectIntEQ(mp_cmp(&r, &m), MP_LT);
    ExpectIntEQ(mp_mulmod(&a, &r, &m, &t), MP_OKAY);
    ExpectIntEQ(mp_cmp_d(&t, 1), MP_EQ);

    mp_clear(&t);
    mp_clear(&r);
    mp_clear(&m);
    mp_clear(&k);
    mp_clear(&a);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* End test_mp_invmod_large_odd_modulus */

/*
 * MC/DC coverage for the sp_int.c multi-precision engine (the sp-math
 * module, iso26262/mcdc-per-module). These call the sp_* primitives
 * directly (not just their mp_* macro aliases in sp_int.h) since that is
 * the actual API under test; sp_* IS mp_* here whenever WOLFSSL_SP_MATH or
 * WOLFSSL_SP_MATH_ALL is the selected math backend. Each test below drives
 * an internal size/capacity guard or argument check that valid-sized inputs
 * never trip, using a deliberately undersized destination sp_int
 * (sp_init_size with a small size) or an out-of-range argument - both
 * legitimate, public ways to reach these decisions (as opposed to the
 * non-normalized-digit internal states that need the white-box supplement,
 * tests/unit-mcdc/test_sp_int_whitebox.c).
 */

/*
 * Testing sp_init_size / sp_grow / sp_copy / sp_exch: allocation and
 * capacity-guard decision branches.
 */
int test_wc_SpIntSizeDecisionCoverage(void)
{
    EXPECT_DECLS;
/* Guard on the union of the sp_* helpers these tests call: several
 * (sp_div_2d/sp_mod_2d/sp_mul_2d/sp_tohex/sp_exch/sp_2expt/sp_exptmod_ex) need
 * WOLFSSL_SP_MATH_ALL && !WOLFSSL_RSA_VERIFY_ONLY, the ct helpers
 * (sp_addmod_ct/sp_submod_ct/sp_div_2_mod_ct/sp_div_2) need HAVE_ECC, and
 * sp_gcd needs !NO_RSA && WOLFSSL_KEY_GEN. This condition (which the harness
 * sp-math config satisfies) guarantees every helper is compiled. */
#if defined(WOLFSSL_SP_MATH_ALL) && defined(WOLFSSL_PUBLIC_MP) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(NO_RSA) && \
    defined(WOLFSSL_KEY_GEN) && defined(HAVE_ECC)
    mp_int a;
    mp_int b;
    mp_int r;

    XMEMSET(&a, 0, sizeof(a));
    XMEMSET(&b, 0, sizeof(b));
    XMEMSET(&r, 0, sizeof(r));

    /* sp_init_size: NULL, size==0, size > SP_INT_DIGITS, normal. */
    ExpectIntEQ(sp_init_size(NULL, 4), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init_size(&a, 0), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init_size(&a, (unsigned int)SP_INT_DIGITS + 1),
        WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init_size(&a, 4), 0);

    /* sp_grow: NULL, negative, too big for a->size, normal. */
    ExpectIntEQ(sp_grow(NULL, 1), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_grow(&a, -1), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_grow(&a, 100), WC_NO_ERR_TRACE(MP_MEM));
    ExpectIntEQ(sp_grow(&a, 2), 0);

    /* sp_copy: NULL args; a->used > r->size (undersized dest); a==r skips
     * the size check; normal. Build a multi-digit 'a' via sp_2expt (bit
     * index well beyond one word on any SP_WORD_SIZE) so the size check has
     * something to reject. */
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_2expt(&a, 200), 0);
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_copy(&a, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_copy(NULL, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_copy(&a, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_copy(&a, &a), 0); /* same pointer: size check skipped */
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_copy(&a, &r), 0);

    /* sp_exch: NULL args; capacity mismatch in either direction; normal. */
    ExpectIntEQ(sp_exch(NULL, &b), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_exch(&a, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init_size(&b, 1), 0);
    /* b.size(1) < a.used: b too small to receive a (isolates the second
     * OR operand, a's size check on the first argument stays false since
     * b->used is 0 here). */
    ExpectIntEQ(sp_exch(&a, &b), WC_NO_ERR_TRACE(MP_VAL));
    /* a.size < b->used: the mirror image, isolating the first OR operand
     * with a small first argument and a bigger-used second argument. */
    {
        mp_int small;
        XMEMSET(&small, 0, sizeof(small));
        ExpectIntEQ(sp_init_size(&small, 1), 0);
        ExpectIntEQ(sp_init(&b), 0);
        ExpectIntEQ(sp_2expt(&b, 200), 0);
        ExpectIntEQ(sp_exch(&small, &b), WC_NO_ERR_TRACE(MP_VAL));
        mp_clear(&small);
    }
    ExpectIntEQ(sp_init(&b), 0);
    ExpectIntEQ(sp_set(&b, 7), 0);
    /* a.size(SP_INT_DIGITS) < b.used never happens here; a<-b<->b<-a swap
     * with both large enough succeeds and exercises the false side. */
    ExpectIntEQ(sp_exch(&a, &b), 0);

    mp_clear(&a);
    mp_clear(&b);
    mp_clear(&r);
#endif
    return EXPECT_RESULT();
} /* End test_wc_SpIntSizeDecisionCoverage */

/*
 * Testing sp_set_bit / sp_2expt / sp_lshd / sp_rshb: bit/digit shift
 * argument and capacity-guard decision branches.
 */
int test_wc_SpIntShiftDecisionCoverage(void)
{
    EXPECT_DECLS;
/* Guard on the union of the sp_* helpers these tests call: several
 * (sp_div_2d/sp_mod_2d/sp_mul_2d/sp_tohex/sp_exch/sp_2expt/sp_exptmod_ex) need
 * WOLFSSL_SP_MATH_ALL && !WOLFSSL_RSA_VERIFY_ONLY, the ct helpers
 * (sp_addmod_ct/sp_submod_ct/sp_div_2_mod_ct/sp_div_2) need HAVE_ECC, and
 * sp_gcd needs !NO_RSA && WOLFSSL_KEY_GEN. This condition (which the harness
 * sp-math config satisfies) guarantees every helper is compiled. */
#if defined(WOLFSSL_SP_MATH_ALL) && defined(WOLFSSL_PUBLIC_MP) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(NO_RSA) && \
    defined(WOLFSSL_KEY_GEN) && defined(HAVE_ECC)
    mp_int a;
    mp_int r;

    XMEMSET(&a, 0, sizeof(a));
    XMEMSET(&r, 0, sizeof(r));

    /* sp_set_bit: negative index (NULL/too-large-index sides covered
     * elsewhere already). */
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_set_bit(&a, -1), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_set_bit(&a, 3), 0);

    /* sp_2expt: NULL, negative exponent, normal. */
    ExpectIntEQ(sp_2expt(NULL, 5), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_2expt(&a, -1), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_2expt(&a, 5), 0);

    /* sp_lshd: NULL, negative shift, overflow (used+s > size), normal. */
    ExpectIntEQ(sp_lshd(NULL, 1), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init_size(&a, 2), 0);
    ExpectIntEQ(sp_set(&a, 1), 0);
    ExpectIntEQ(sp_lshd(&a, -1), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_lshd(&a, 5), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_lshd(&a, 1), 0);

    /* sp_rshb: NULL, negative n, undersized dest, normal (dest != src and
     * dest == src both exercised). */
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_2expt(&a, 200), 0);
    ExpectIntEQ(sp_rshb(NULL, 1, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_rshb(&a, -1, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_rshb(&a, 1, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_rshb(&a, 1, &r), 0);
    ExpectIntEQ(sp_rshb(&a, 1, &a), 0); /* in place: dest == src */
    /* Shift out every digit: hits the "ni >= a->used" short-circuit. */
    ExpectIntEQ(sp_rshb(&a, 4096, &r), 0);

    mp_clear(&a);
    mp_clear(&r);
#endif
    return EXPECT_RESULT();
} /* End test_wc_SpIntShiftDecisionCoverage */

/*
 * Testing sp_add_d / sp_sub_d / sp_mul_d / sp_div_d / sp_mod_d / sp_div_2 /
 * sp_div_2_mod_ct: single-digit arithmetic capacity-guard decision
 * branches, and their WOLFSSL_SP_INT_NEGATIVE sign-path counterparts.
 */
int test_wc_SpIntDigitArithDecisionCoverage(void)
{
    EXPECT_DECLS;
/* Guard on the union of the sp_* helpers these tests call: several
 * (sp_div_2d/sp_mod_2d/sp_mul_2d/sp_tohex/sp_exch/sp_2expt/sp_exptmod_ex) need
 * WOLFSSL_SP_MATH_ALL && !WOLFSSL_RSA_VERIFY_ONLY, the ct helpers
 * (sp_addmod_ct/sp_submod_ct/sp_div_2_mod_ct/sp_div_2) need HAVE_ECC, and
 * sp_gcd needs !NO_RSA && WOLFSSL_KEY_GEN. This condition (which the harness
 * sp-math config satisfies) guarantees every helper is compiled. */
#if defined(WOLFSSL_SP_MATH_ALL) && defined(WOLFSSL_PUBLIC_MP) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(NO_RSA) && \
    defined(WOLFSSL_KEY_GEN) && defined(HAVE_ECC)
    mp_int a;
    mp_int r;
    sp_int_digit rem;

    XMEMSET(&a, 0, sizeof(a));
    XMEMSET(&r, 0, sizeof(r));

    /* sp_add_d: NULL args; undersized dest (a->used+1 > r->size); normal;
     * in-place (r == a, so _sp_add_d's "r != a" copy-tail is skipped). */
    ExpectIntEQ(sp_add_d(NULL, 1, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_add_d(&a, 1, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_set(&a, SP_DIGIT_MAX), 0); /* forces a carry on add */
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_add_d(&a, 1, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_add_d(&a, 1, &r), 0);
    ExpectIntEQ(sp_add_d(&a, 1, &a), 0); /* in place */

    /* sp_sub_d: NULL args; undersized dest; normal. */
    ExpectIntEQ(sp_sub_d(NULL, 1, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_sub_d(&a, 1, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_2expt(&a, 200), 0);
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_sub_d(&a, 1, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_sub_d(&a, 1, &r), 0);

    /* sp_mul_d: NULL args; undersized dest; normal. */
    ExpectIntEQ(sp_mul_d(NULL, 2, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_mul_d(&a, 2, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_mul_d(&a, 2, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_mul_d(&a, 2, &r), 0);
    ExpectIntEQ(sp_mul_d(&a, 0, &r), 0); /* zero digit: used-clearing path */

    /* sp_div_d: NULL a, d==0; undersized dest (r may be NULL: rem-only
     * mode); normal, with a large/small divisor to hit both internal
     * divide strategies. */
    ExpectIntEQ(sp_div_d(NULL, 2, &r, &rem), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_div_d(&a, 0, &r, &rem), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_div_d(&a, 2, &r, &rem), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_div_d(&a, 2, &r, &rem), 0);
    ExpectIntEQ(sp_div_d(&a, 2, NULL, &rem), 0); /* rem-only, r==NULL */
    ExpectIntEQ(sp_div_d(&a, SP_DIGIT_MAX, &r, &rem), 0); /* big divisor */

    /* sp_mod_d: NULL args, d==0; normal (power-of-2 and non-power-of-2
     * divisors take different internal paths). */
    ExpectIntEQ(sp_mod_d(NULL, 2, &rem), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_mod_d(&a, 2, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_mod_d(&a, 0, &rem), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_mod_d(&a, 4, &rem), 0);   /* power of 2 */
    ExpectIntEQ(sp_mod_d(&a, 3, &rem), 0);   /* small, non power of 2 */
    ExpectIntEQ(sp_mod_d(&a, SP_DIGIT_MAX, &rem), 0); /* large divisor */

#if defined(WOLFSSL_SP_MATH_ALL) && defined(HAVE_ECC)
    /* sp_div_2: NULL args; undersized dest; normal. */
    ExpectIntEQ(sp_div_2(NULL, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_div_2(&a, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_div_2(&a, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_div_2(&a, &r), 0);

    /* sp_div_2_mod_ct: NULL args; undersized dest (m->used+1 > r->size);
     * normal. */
    {
        mp_int m;
        XMEMSET(&m, 0, sizeof(m));
        ExpectIntEQ(sp_init(&m), 0);
        ExpectIntEQ(sp_2expt(&m, 200), 0);
        ExpectIntEQ(sp_div_2_mod_ct(NULL, &m, &r), WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_div_2_mod_ct(&a, NULL, &r), WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_div_2_mod_ct(&a, &m, NULL), WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_init_size(&r, 1), 0);
        ExpectIntEQ(sp_div_2_mod_ct(&a, &m, &r), WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_init(&r), 0);
        ExpectIntEQ(sp_div_2_mod_ct(&a, &m, &r), 0);
        mp_clear(&m);
    }
#endif /* WOLFSSL_SP_MATH_ALL && HAVE_ECC */

#ifdef WOLFSSL_SP_INT_NEGATIVE
    /* Negative-sign counterparts: sp_add_d/sp_sub_d select a different
     * capacity guard and internal path (add-magnitude vs subtract-magnitude)
     * when a->sign == MP_NEG. sp_mod_d's negative-remainder-normalize path
     * needs a negative dividend with a non-exact (nonzero remainder)
     * divisor. */
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_2expt(&a, 200), 0);
    sp_setneg(&a);
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    /* a->used > r->size, a negative: sp_add_d's MP_NEG capacity guard. */
    ExpectIntEQ(sp_add_d(&a, 1, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_add_d(&a, 1, &r), 0); /* a negative, bigger than digit */
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_set(&a, 1), 0);
    sp_setneg(&a);
    ExpectIntEQ(sp_add_d(&a, 5, &r), 0); /* a negative, <= digit: r = d-a */

    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_2expt(&a, 200), 0);
    sp_setneg(&a);
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    /* a->used+1 > r->size, a negative: sp_sub_d's MP_NEG capacity guard. */
    ExpectIntEQ(sp_sub_d(&a, 1, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_sub_d(&a, 1, &r), 0);

    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_set(&a, 10), 0);
    sp_setneg(&a);
    /* Negative dividend, remainder nonzero: sign-normalize path taken. */
    ExpectIntEQ(sp_mod_d(&a, 3, &rem), 0);
    ExpectIntEQ(rem, 2); /* -10 mod 3 == 2 in sign-magnitude normalization */
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_set(&a, 9), 0);
    sp_setneg(&a);
    /* Negative dividend, EXACT divisor: remainder zero, normalize skipped
     * (*r != 0 false side of the sign-normalize guard). */
    ExpectIntEQ(sp_mod_d(&a, 3, &rem), 0);
    ExpectIntEQ(rem, 0);
#endif /* WOLFSSL_SP_INT_NEGATIVE */

    mp_clear(&a);
    mp_clear(&r);
#endif
    return EXPECT_RESULT();
} /* End test_wc_SpIntDigitArithDecisionCoverage */

/*
 * Testing sp_add / sp_sub / sp_addmod_ct / sp_submod_ct / sp_div:
 * multi-precision arithmetic capacity-guard decision branches.
 */
int test_wc_SpIntArithDecisionCoverage(void)
{
    EXPECT_DECLS;
/* Guard on the union of the sp_* helpers these tests call: several
 * (sp_div_2d/sp_mod_2d/sp_mul_2d/sp_tohex/sp_exch/sp_2expt/sp_exptmod_ex) need
 * WOLFSSL_SP_MATH_ALL && !WOLFSSL_RSA_VERIFY_ONLY, the ct helpers
 * (sp_addmod_ct/sp_submod_ct/sp_div_2_mod_ct/sp_div_2) need HAVE_ECC, and
 * sp_gcd needs !NO_RSA && WOLFSSL_KEY_GEN. This condition (which the harness
 * sp-math config satisfies) guarantees every helper is compiled. */
#if defined(WOLFSSL_SP_MATH_ALL) && defined(WOLFSSL_PUBLIC_MP) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(NO_RSA) && \
    defined(WOLFSSL_KEY_GEN) && defined(HAVE_ECC)
    mp_int a;
    mp_int b;
    mp_int m;
    mp_int r;

    XMEMSET(&a, 0, sizeof(a));
    XMEMSET(&b, 0, sizeof(b));
    XMEMSET(&m, 0, sizeof(m));
    XMEMSET(&r, 0, sizeof(r));

    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_2expt(&a, 200), 0);
    ExpectIntEQ(sp_init(&b), 0);
    ExpectIntEQ(sp_2expt(&b, 64), 0);

    /* sp_add: NULL args; undersized dest (a/b->used >= r->size); normal. */
    ExpectIntEQ(sp_add(NULL, &b, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_add(&a, NULL, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_add(&a, &b, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_add(&a, &b, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_add(&a, &b, &r), 0);
    ExpectIntEQ(sp_add(&b, &a, &r), 0); /* commute: b->used branch too */
    /* r sized strictly between b->used and a->used: isolates the b->used
     * term (idx1 false, idx2 true) from the a->used term. */
    ExpectIntEQ(sp_init_size(&r, 3), 0);
    ExpectIntEQ(sp_add(&b, &a, &r), WC_NO_ERR_TRACE(MP_VAL));

    /* sp_sub: NULL args; undersized dest; normal (a > b throughout, since
     * without WOLFSSL_SP_INT_NEGATIVE a must be >= b). */
    ExpectIntEQ(sp_sub(NULL, &b, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_sub(&a, NULL, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_sub(&a, &b, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_sub(&a, &b, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_sub(&a, &b, &r), 0);
    /* r sized strictly between the two used counts, with the smaller-used
     * operand first: isolates the second (b->used) term of the size check
     * from the first (a->used) term, mirroring the sp_add case above. The
     * size check itself runs before the sign-aware subtract, so passing
     * the bigger value as the second argument here is fine. */
    ExpectIntEQ(sp_init_size(&r, 3), 0);
    ExpectIntEQ(sp_sub(&b, &a, &r), WC_NO_ERR_TRACE(MP_VAL));

#if defined(WOLFSSL_SP_MATH_ALL) && defined(HAVE_ECC)
    /* sp_addmod_ct / sp_submod_ct: undersized dest (m->used > r->size);
     * r == m aliasing rejected; normal. */
    ExpectIntEQ(sp_init(&m), 0);
    ExpectIntEQ(sp_2expt(&m, 96), 0);
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_addmod_ct(&a, &b, &m, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_addmod_ct(&a, &b, &m, &m), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_addmod_ct(&a, &b, &m, &r), 0);
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_submod_ct(&a, &b, &m, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_submod_ct(&a, &b, &m, &m), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_submod_ct(&a, &b, &m, &r), 0);
#endif /* WOLFSSL_SP_MATH_ALL && HAVE_ECC */

    /* sp_div: NULL args; d == 0; undersized quotient/remainder dest;
     * r-only, rem-only, and both together; a<d, a==d, a and d with the
     * same bit length (a>d, subtract shortcut) and a>>d (real long
     * division) to reach the internal fast-path and general-case
     * decisions. */
    ExpectIntEQ(sp_div(NULL, &b, &r, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_div(&a, NULL, &r, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_div(&a, &b, NULL, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&m), 0); /* zero */
    ExpectIntEQ(sp_div(&a, &m, &r, NULL), WC_NO_ERR_TRACE(MP_VAL));

    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_div(&a, &b, &r, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    {
        mp_int rem;
        XMEMSET(&rem, 0, sizeof(rem));
        ExpectIntEQ(sp_init_size(&rem, 1), 0);
        ExpectIntEQ(sp_div(&a, &b, &r, &rem), WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_init(&rem), 0);

        /* a < d */
        ExpectIntEQ(sp_div(&b, &a, &r, &rem), 0);
        /* a == d */
        ExpectIntEQ(sp_div(&a, &a, &r, &rem), 0);
        /* a, d same bit length, a > d (subtract shortcut) */
        {
            mp_int d2;
            XMEMSET(&d2, 0, sizeof(d2));
            ExpectIntEQ(sp_init(&d2), 0);
            ExpectIntEQ(sp_2expt(&d2, 200), 0);
            ExpectIntEQ(sp_set_bit(&d2, 5), 0); /* a > d2, same bit length */
            ExpectIntEQ(sp_div(&a, &d2, &r, &rem), 0);
            mp_clear(&d2);
        }
        /* a >> d: general long-division path, r-only and rem-only too. */
        ExpectIntEQ(sp_div(&a, &b, &r, &rem), 0);
        ExpectIntEQ(sp_div(&a, &b, &r, NULL), 0);
        ExpectIntEQ(sp_div(&a, &b, NULL, &rem), 0);
        mp_clear(&rem);
    }

    mp_clear(&a);
    mp_clear(&b);
    mp_clear(&m);
    mp_clear(&r);
#endif
    return EXPECT_RESULT();
} /* End test_wc_SpIntArithDecisionCoverage */

/*
 * Testing sp_div_2d / sp_mod_2d / sp_mul_2d / sp_sqrmod / sp_mont_red_ex /
 * sp_to_unsigned_bin_len(_ct) / sp_tohex / sp_read_radix (hex,
 * whitespace-tolerant tail): argument, capacity-guard, and parser decision
 * branches.
 */
int test_wc_SpIntConvDecisionCoverage(void)
{
    EXPECT_DECLS;
/* Guard on the union of the sp_* helpers these tests call: several
 * (sp_div_2d/sp_mod_2d/sp_mul_2d/sp_tohex/sp_exch/sp_2expt/sp_exptmod_ex) need
 * WOLFSSL_SP_MATH_ALL && !WOLFSSL_RSA_VERIFY_ONLY, the ct helpers
 * (sp_addmod_ct/sp_submod_ct/sp_div_2_mod_ct/sp_div_2) need HAVE_ECC, and
 * sp_gcd needs !NO_RSA && WOLFSSL_KEY_GEN. This condition (which the harness
 * sp-math config satisfies) guarantees every helper is compiled. */
#if defined(WOLFSSL_SP_MATH_ALL) && defined(WOLFSSL_PUBLIC_MP) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(NO_RSA) && \
    defined(WOLFSSL_KEY_GEN) && defined(HAVE_ECC)
    mp_int a;
    mp_int r;
    char buf[2048];
    byte bin[512];

    XMEMSET(&a, 0, sizeof(a));
    XMEMSET(&r, 0, sizeof(r));
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_2expt(&a, 200), 0);

#if defined(WOLFSSL_SP_MATH_ALL) || defined(OPENSSL_ALL)
    /* sp_div_2d: NULL args, negative e; undersized dest handled via
     * sp_rshb (covered above); zero-and-shift-out-everything path
     * (remBits <= 0); normal with and without a remainder out-param. */
    ExpectIntEQ(sp_div_2d(NULL, 5, &r, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_div_2d(&a, 5, NULL, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_div_2d(&a, -1, &r, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_div_2d(&a, 4096, &r, NULL), 0); /* shift out everything */
    {
        mp_int rem;
        XMEMSET(&rem, 0, sizeof(rem));
        ExpectIntEQ(sp_init(&rem), 0);
        ExpectIntEQ(sp_div_2d(&a, 4096, &r, &rem), 0);
    #if !defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)
        ExpectTrue(sp_iszero(&r));
        ExpectIntEQ(sp_cmp(&rem, &a), MP_EQ);
        /* Quotient written over the dividend: rem still holds all of a. */
        ExpectIntEQ(sp_copy(&a, &r), 0);
        ExpectIntEQ(sp_div_2d(&r, 4096, &r, &rem), 0);
        ExpectTrue(sp_iszero(&r));
        ExpectIntEQ(sp_cmp(&rem, &a), MP_EQ);
    #ifdef WOLFSSL_SP_INT_NEGATIVE
        /* Negative dividend: rem is |a|, as when only some bits shift out. */
        ExpectIntEQ(sp_copy(&a, &r), 0);
        sp_setneg(&r);
        ExpectIntEQ(sp_div_2d(&r, 4096, &r, &rem), 0);
        ExpectFalse(sp_isneg(&rem));
        ExpectIntEQ(sp_cmp(&rem, &a), MP_EQ);
    #endif
    #endif
        ExpectIntEQ(sp_div_2d(&a, 5, &r, &rem), 0); /* normal remBits > 0 */
        mp_clear(&rem);
    }
    ExpectIntEQ(sp_mul_2d(NULL, 5, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_mul_2d(&a, 5, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_mul_2d(&a, -1, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_mul_2d(&a, 5, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_mul_2d(&a, 5, &r), 0);
    /* sp_lshb's internal partial-word-shift capacity guard
     * ((n != 0) && (r->used + s >= r->size)): a single-digit source with a
     * partial-word shift that exactly fills a single-digit destination
     * passes sp_mul_2d's own (bit-granularity) capacity pre-check but
     * still trips sp_lshb's (digit-granularity) one, since 1 digit's worth
     * of headroom is consumed exactly. Also toggle the "n != 0" side off
     * (whole-word shift) to complete that condition's pair. */
    {
        mp_int one;
        XMEMSET(&one, 0, sizeof(one));
        ExpectIntEQ(sp_init(&one), 0);
        ExpectIntEQ(sp_set(&one, 1), 0);
        ExpectIntEQ(sp_init_size(&r, 1), 0);
        ExpectIntEQ(sp_mul_2d(&one, 63, &r), WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_init(&r), 0);
        ExpectIntEQ(sp_mul_2d(&one, 64, &r), 0); /* whole-word shift: n==0 */
        mp_clear(&one);
    }
#endif /* WOLFSSL_SP_MATH_ALL || OPENSSL_ALL */

#if defined(WOLFSSL_SP_MATH_ALL) || defined(HAVE_ECC) || defined(OPENSSL_ALL)
    /* sp_mod_2d: NULL args, negative e; undersized dest; normal both with
     * digits <= a->used (mask off top digit) and digits > a->used
     * (identity copy). */
    ExpectIntEQ(sp_mod_2d(NULL, 5, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_mod_2d(&a, 5, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_mod_2d(&a, -1, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_mod_2d(&a, 4096, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_mod_2d(&a, 5, &r), 0);      /* digits <= a->used */
    ExpectIntEQ(sp_mod_2d(&a, 4096, &r), 0);   /* digits > a->used */
#endif

    /* sp_sqrmod: NULL args; undersized dest (r != m path); a too big for
     * SP_INT_DIGITS when r == m (skipped: needs an operand at the compile
     * limit, documented residual); normal r != m and r == m. */
    {
        mp_int m;
        XMEMSET(&m, 0, sizeof(m));
        ExpectIntEQ(sp_init(&m), 0);
        ExpectIntEQ(sp_2expt(&m, 300), 0);
        ExpectIntEQ(sp_sqrmod(NULL, &m, &r), WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_sqrmod(&a, NULL, &r), WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_sqrmod(&a, &m, NULL), WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_init_size(&r, 1), 0);
        ExpectIntEQ(sp_sqrmod(&a, &m, &r), WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_init(&r), 0);
        ExpectIntEQ(sp_sqrmod(&a, &m, &r), 0); /* r != m */
        ExpectIntEQ(sp_sqrmod(&m, &m, &m), 0); /* r == m */
        mp_clear(&m);
    }

    /* sp_mont_red_ex: NULL args, m == 0; a too small for the reduction
     * work area (a->size < m->used*2+1); normal. */
    {
        mp_int m;
        sp_int_digit mp;
        XMEMSET(&m, 0, sizeof(m));
        ExpectIntEQ(sp_init(&m), 0);
        ExpectIntEQ(sp_set(&m, 0xF1), 0);
        ExpectIntEQ(sp_mont_setup(&m, &mp), 0);
        ExpectIntEQ(sp_mont_red_ex(NULL, &m, mp, 0),
            WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_mont_red_ex(&a, NULL, mp, 0),
            WC_NO_ERR_TRACE(MP_VAL));
        sp_zero(&m); /* zero modulus */
        ExpectIntEQ(sp_mont_red_ex(&a, &m, mp, 0), WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_init(&m), 0);
        ExpectIntEQ(sp_set(&m, 0xF1), 0);
        ExpectIntEQ(sp_init_size(&a, 1), 0);
        ExpectIntEQ(sp_set(&a, 3), 0);
        ExpectIntEQ(sp_mont_red_ex(&a, &m, mp, 0), WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_init(&a), 0);
        ExpectIntEQ(sp_set(&a, 3), 0);
        ExpectIntEQ(sp_mont_red_ex(&a, &m, mp, 0), 0);
        ExpectIntEQ(sp_init(&a), 0);
        ExpectIntEQ(sp_set(&a, 3), 0);
        ExpectIntEQ(sp_mont_red_ex(&a, &m, mp, 1), 0); /* constant-time */
#ifdef WOLFSSL_SP_INT_NEGATIVE
        ExpectIntEQ(sp_init(&a), 0);
        ExpectIntEQ(sp_set(&a, 3), 0);
        sp_setneg(&a);
        ExpectIntEQ(sp_mont_red_ex(&a, &m, mp, 0),
            WC_NO_ERR_TRACE(MP_VAL)); /* a negative */
        ExpectIntEQ(sp_init(&a), 0);
        ExpectIntEQ(sp_set(&a, 3), 0);
        sp_setneg(&m);
        ExpectIntEQ(sp_mont_red_ex(&a, &m, mp, 0),
            WC_NO_ERR_TRACE(MP_VAL)); /* m negative */
#endif
        mp_clear(&m);
    }

    /* sp_to_unsigned_bin_len(_ct): NULL args, negative outSz; buffer too
     * small for the value (mid-digit truncation); normal. */
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_2expt(&a, 200), 0);
    ExpectIntEQ(sp_to_unsigned_bin_len(NULL, bin, (int)sizeof(bin)),
        WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_to_unsigned_bin_len(&a, NULL, (int)sizeof(bin)),
        WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_to_unsigned_bin_len(&a, bin, -1), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_to_unsigned_bin_len(&a, bin, 1), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_to_unsigned_bin_len(&a, bin, (int)sizeof(bin)), 0);
    ExpectIntEQ(sp_to_unsigned_bin_len_ct(NULL, bin, (int)sizeof(bin)),
        WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_to_unsigned_bin_len_ct(&a, NULL, (int)sizeof(bin)),
        WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_to_unsigned_bin_len_ct(&a, bin, -1),
        WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_to_unsigned_bin_len_ct(&a, bin, (int)sizeof(bin)), 0);

    /* sp_tohex: nowhere else in this file drives it. NULL args + normal
     * (drives the leading-zero-byte skip loop over the top digit). */
    ExpectIntEQ(sp_tohex(NULL, buf), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_tohex(&a, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_tohex(&a, buf), 0);

    /* sp_read_radix (hex): trailing whitespace-only tail is skipped
     * (before any digit has been seen -> !eol_done true); embedded
     * whitespace after digits have started is rejected (eol_done already
     * true -> !eol_done false). The string is parsed from its last
     * character backwards, so a "trailing" separator here is encountered
     * first. */
    ExpectIntEQ(sp_read_radix(&a, "12 \t\n", 16), 0);
    ExpectIntEQ(sp_read_radix(&a, "12 34", 16), WC_NO_ERR_TRACE(MP_VAL));

    mp_clear(&a);
    mp_clear(&r);
#endif
    return EXPECT_RESULT();
} /* End test_wc_SpIntConvDecisionCoverage */

/*
 * Testing sp_invmod / sp_exptmod_ex / sp_gcd / sp_prime_is_prime(_ex):
 * top-level argument-check and degenerate-input decision branches (the
 * inverse-mod / mod-exponent / gcd / primality state machines' internal
 * loops need the exact numeric properties documented as a residual class
 * in reports/sp-math/RESIDUALS.md).
 */
int test_wc_SpIntExptGcdDecisionCoverage(void)
{
    EXPECT_DECLS;
/* Guard on the union of the sp_* helpers these tests call: several
 * (sp_div_2d/sp_mod_2d/sp_mul_2d/sp_tohex/sp_exch/sp_2expt/sp_exptmod_ex) need
 * WOLFSSL_SP_MATH_ALL && !WOLFSSL_RSA_VERIFY_ONLY, the ct helpers
 * (sp_addmod_ct/sp_submod_ct/sp_div_2_mod_ct/sp_div_2) need HAVE_ECC, and
 * sp_gcd needs !NO_RSA && WOLFSSL_KEY_GEN. This condition (which the harness
 * sp-math config satisfies) guarantees every helper is compiled. */
#if defined(WOLFSSL_SP_MATH_ALL) && defined(WOLFSSL_PUBLIC_MP) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(NO_RSA) && \
    defined(WOLFSSL_KEY_GEN) && defined(HAVE_ECC)
    mp_int a;
    mp_int b;
    mp_int m;
    mp_int r;

    XMEMSET(&a, 0, sizeof(a));
    XMEMSET(&b, 0, sizeof(b));
    XMEMSET(&m, 0, sizeof(m));
    XMEMSET(&r, 0, sizeof(r));

    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_set(&a, 7), 0);
    ExpectIntEQ(sp_init(&m), 0);
    ExpectIntEQ(sp_set(&m, 15), 0);

    /* sp_invmod: NULL args, r == m aliasing; undersized dest
     * (m->used*2 > r->size); a == 0 or m == 0; a and m both even
     * (gcd != 1); a == 1 shortcut; normal. */
    ExpectIntEQ(sp_invmod(NULL, &m, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_invmod(&a, NULL, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_invmod(&a, &m, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_invmod(&a, &m, &m), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_invmod(&a, &m, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_invmod(&a, &m, &r), 0);
    sp_zero(&a);
    ExpectIntEQ(sp_invmod(&a, &m, &r), WC_NO_ERR_TRACE(MP_VAL)); /* a == 0 */
    sp_zero(&m);
    ExpectIntEQ(sp_set(&a, 3), 0);
    ExpectIntEQ(sp_invmod(&a, &m, &r), WC_NO_ERR_TRACE(MP_VAL)); /* m == 0 */
    ExpectIntEQ(sp_set(&a, 4), 0);
    ExpectIntEQ(sp_set(&m, 6), 0);
    ExpectIntEQ(sp_invmod(&a, &m, &r), WC_NO_ERR_TRACE(MP_VAL)); /* both even */
    ExpectIntEQ(sp_set(&a, 1), 0);
    ExpectIntEQ(sp_set(&m, 5), 0);
    ExpectIntEQ(sp_invmod(&a, &m, &r), 0); /* a == 1 shortcut */

    /* sp_exptmod_ex: NULL args, negative digits; m == 0; m == 1
     * (degenerate: result forced to 0); r aliasing e or m when base isn't
     * already reduced. */
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_set(&a, 4), 0);
    ExpectIntEQ(sp_init(&b), 0);
    ExpectIntEQ(sp_set(&b, 3), 0);
    ExpectIntEQ(sp_init(&m), 0);
    ExpectIntEQ(sp_set(&m, 15), 0);
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_exptmod_ex(NULL, &b, 0, &m, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_exptmod_ex(&a, NULL, 0, &m, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_exptmod_ex(&a, &b, 0, NULL, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_exptmod_ex(&a, &b, 0, &m, NULL), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_exptmod_ex(&a, &b, -1, &m, &r), WC_NO_ERR_TRACE(MP_VAL));
    /* digits smaller than e->used is rejected. */
    ExpectIntEQ(sp_exptmod_ex(&a, &b, 0, &m, &r), WC_NO_ERR_TRACE(MP_VAL));
    sp_zero(&m);
    ExpectIntEQ(sp_exptmod_ex(&a, &b, (int)b.used, &m, &r),
        WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_set(&m, 1), 0);
    /* m == 1: r = 0 */
    ExpectIntEQ(sp_exptmod_ex(&a, &b, (int)b.used, &m, &r), 0);
    ExpectIntEQ(sp_set(&m, 15), 0);
    /* Base already less than modulus: ordinary path. */
    ExpectIntEQ(sp_exptmod_ex(&a, &b, (int)b.used, &m, &r), 0);
    /* r aliases m, base not reduced (a >= m): rejected. */
    ExpectIntEQ(sp_set(&a, 20), 0);
    ExpectIntEQ(sp_exptmod_ex(&a, &b, (int)b.used, &m, &m),
        WC_NO_ERR_TRACE(MP_VAL));

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    /* Base 2 with a multi-digit exponent, using both a single-digit and
     * a multi-digit odd modulus. The exponent is 2^64 + 5. */
    ExpectIntEQ(sp_set(&a, 2), MP_OKAY);
    ExpectIntEQ(sp_2expt(&b, 64), MP_OKAY);
    ExpectIntEQ(sp_add_d(&b, 5, &b), MP_OKAY);
    ExpectIntEQ(sp_set(&m, 17), MP_OKAY);
    ExpectIntEQ(mp_exptmod(&a, &b, &m, &r), MP_OKAY);
    ExpectIntEQ(mp_cmp_d(&r, 15), MP_EQ);

    /* 2^128 == -1 modulo (2^128 + 1), so 2^256 == 1. */
    ExpectIntEQ(sp_2expt(&m, 128), MP_OKAY);
    ExpectIntEQ(sp_add_d(&m, 1, &m), MP_OKAY);
    ExpectIntEQ(mp_exptmod(&a, &b, &m, &r), MP_OKAY);
    ExpectIntEQ(mp_cmp_d(&r, 32), MP_EQ);
#endif

    /* sp_gcd: NULL args; a or b too big (>= SP_INT_DIGITS, skipped: needs
     * an operand at the compile limit, documented residual); undersized
     * dest; both zero (undefined); a zero, b nonzero (gcd = b); normal;
     * negative operand rejected under WOLFSSL_SP_INT_NEGATIVE. */
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_set(&a, 12), 0);
    ExpectIntEQ(sp_init(&b), 0);
    ExpectIntEQ(sp_set(&b, 18), 0);
    ExpectIntEQ(sp_gcd(NULL, &b, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_gcd(&a, NULL, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_gcd(&a, &b, NULL), WC_NO_ERR_TRACE(MP_VAL));
    /* Undersized dest, a->used(2) <= b->used(3): the size check's FIRST
     * ('a not bigger') clause fires; r sized 1 is below both. */
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_2expt(&a, 70), 0);
    ExpectIntEQ(sp_init(&b), 0);
    ExpectIntEQ(sp_2expt(&b, 140), 0);
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_gcd(&a, &b, &r), WC_NO_ERR_TRACE(MP_VAL));
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_gcd(&a, &b, &r), 0);
    /* Undersized dest, a->used(3) > b->used(2): the size check's SECOND
     * ('a bigger') clause fires; r sized 1 is below both. */
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_2expt(&a, 140), 0);
    ExpectIntEQ(sp_init(&b), 0);
    ExpectIntEQ(sp_2expt(&b, 70), 0);
    ExpectIntEQ(sp_init_size(&r, 1), 0);
    ExpectIntEQ(sp_gcd(&a, &b, &r), WC_NO_ERR_TRACE(MP_VAL));
    /* Same a > b shape, but r sized to cover b->used exactly: the second
     * clause's r->size < b->used half now goes false while a->used <
     * b->used stays true, isolating that operand's independence pair.
     * Size r to b->used (not a hard-coded 2) so this holds regardless of
     * SP_WORD_SIZE - at 32-bit words 2^70 occupies 3 digits, not 2. */
    ExpectIntEQ(sp_init_size(&r, b.used), 0);
    ExpectIntEQ(sp_gcd(&a, &b, &r), 0);
    ExpectIntEQ(sp_init(&r), 0);
    ExpectIntEQ(sp_gcd(&a, &b, &r), 0);
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_set(&a, 12), 0);
    ExpectIntEQ(sp_init(&b), 0);
    ExpectIntEQ(sp_set(&b, 18), 0);
    ExpectIntEQ(sp_gcd(&a, &b, &r), 0);
    sp_zero(&a);
    sp_zero(&b);
    ExpectIntEQ(sp_gcd(&a, &b, &r), WC_NO_ERR_TRACE(MP_VAL)); /* 0, 0 */
    ExpectIntEQ(sp_set(&b, 9), 0);
    ExpectIntEQ(sp_gcd(&a, &b, &r), 0); /* a == 0, b != 0 */
#ifdef WOLFSSL_SP_INT_NEGATIVE
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_set(&a, 12), 0);
    sp_setneg(&a);
    ExpectIntEQ(sp_gcd(&a, &b, &r), WC_NO_ERR_TRACE(MP_VAL)); /* a negative */
    ExpectIntEQ(sp_init(&a), 0);
    ExpectIntEQ(sp_set(&a, 12), 0);
    ExpectIntEQ(sp_init(&b), 0);
    ExpectIntEQ(sp_set(&b, 18), 0);
    sp_setneg(&b);
    ExpectIntEQ(sp_gcd(&a, &b, &r), WC_NO_ERR_TRACE(MP_VAL)); /* b negative */
#endif

    /* sp_prime_is_prime / sp_prime_is_prime_ex: trials out of range;
     * a == 1 shortcut; a even (composite, single-digit fast path). */
    {
        int result = 0;
        ExpectIntEQ(sp_init(&a), 0);
        ExpectIntEQ(sp_set(&a, 17), 0);
        ExpectIntEQ(sp_prime_is_prime(NULL, 8, &result),
            WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_prime_is_prime(&a, 8, NULL), WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_prime_is_prime(&a, 0, &result),
            WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_prime_is_prime(&a, 1000000, &result),
            WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(sp_set(&a, 1), 0);
        ExpectIntEQ(sp_prime_is_prime(&a, 8, &result), 0);
        ExpectIntEQ(result, MP_NO);
        ExpectIntEQ(sp_set(&a, 4), 0);
        ExpectIntEQ(sp_prime_is_prime(&a, 8, &result), 0);
        ExpectIntEQ(result, MP_NO);
        /* Too large to test: an error and no primality claim. */
        ExpectIntEQ(sp_set_bit(&a, (SP_INT_DIGITS / 2) * SP_WORD_SIZE), 0);
        result = MP_YES;
        ExpectIntEQ(sp_prime_is_prime(&a, 8, &result),
            WC_NO_ERR_TRACE(MP_VAL));
        ExpectIntEQ(result, MP_NO);
        ExpectIntEQ(sp_set(&a, 4), 0);

#if !defined(WC_NO_RNG)
        {
            WC_RNG rng;
            XMEMSET(&rng, 0, sizeof(rng));
            ExpectIntEQ(wc_InitRng(&rng), 0);
            ExpectIntEQ(sp_prime_is_prime_ex(NULL, 8, &result, &rng),
                WC_NO_ERR_TRACE(MP_VAL));
            ExpectIntEQ(sp_prime_is_prime_ex(&a, 8, NULL, &rng),
                WC_NO_ERR_TRACE(MP_VAL));
            ExpectIntEQ(sp_prime_is_prime_ex(&a, 8, &result, NULL),
                WC_NO_ERR_TRACE(MP_VAL));
            result = MP_YES;
            ExpectIntEQ(sp_prime_is_prime_ex(&a, 0, &result, &rng),
                WC_NO_ERR_TRACE(MP_VAL));
            ExpectIntEQ(result, MP_NO);
            ExpectIntEQ(sp_prime_is_prime_ex(&a, 1000000, &result, &rng),
                WC_NO_ERR_TRACE(MP_VAL));
            ExpectIntEQ(sp_set_bit(&a, (SP_INT_DIGITS / 2) * SP_WORD_SIZE), 0);
            result = MP_YES;
            ExpectIntEQ(sp_prime_is_prime_ex(&a, 8, &result, &rng),
                WC_NO_ERR_TRACE(MP_VAL));
            ExpectIntEQ(result, MP_NO);
            ExpectIntEQ(sp_set(&a, 1), 0);
            ExpectIntEQ(sp_prime_is_prime_ex(&a, 8, &result, &rng), 0);
            ExpectIntEQ(result, MP_NO);
            DoExpectIntEQ(wc_FreeRng(&rng), 0);
        }
#endif /* !WC_NO_RNG */
    }

    mp_clear(&a);
    mp_clear(&b);
    mp_clear(&m);
    mp_clear(&r);
#endif
    return EXPECT_RESULT();
} /* End test_wc_SpIntExptGcdDecisionCoverage */

/*
 * Testing mp_exptmod and mp_exptmod_nct with a negative base
 */
int test_mp_exptmod_neg_base(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_PUBLIC_MP) && \
    (defined(HAVE_ECC) || !defined(NO_DSA) || defined(OPENSSL_EXTRA)) && \
    (defined(USE_FAST_MATH) || defined(USE_INTEGER_HEAP_MATH) || \
     (defined(WOLFSSL_SP_MATH_ALL) && defined(WOLFSSL_SP_INT_NEGATIVE) && \
      !defined(WOLFSSL_RSA_VERIFY_ONLY))) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    mp_int g;
    mp_int x;
    mp_int p;
    mp_int r;
    mp_int want;

    XMEMSET(&g, 0, sizeof(g));
    XMEMSET(&x, 0, sizeof(x));
    XMEMSET(&p, 0, sizeof(p));
    XMEMSET(&r, 0, sizeof(r));
    XMEMSET(&want, 0, sizeof(want));
    ExpectIntEQ(mp_init_multi(&g, &x, &p, &r, &want, NULL), MP_OKAY);

    /* Base -2 must not take the base-2 shortcut. */
    ExpectIntEQ(mp_read_radix(&g, "-2", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&x, "3", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&p, "65", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&want, "5D", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_exptmod(&g, &x, &p, &r), MP_OKAY);
    ExpectIntEQ(mp_cmp(&r, &want), MP_EQ);

#ifdef WOLFSSL_SP_MATH_ALL
    /* Multi-digit odd modulus on the nct path. */
    ExpectIntEQ(mp_read_radix(&g, "-3", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&x, "5", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&p,
        "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
        MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&want,
        "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFF0C",
        MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_exptmod_nct(&g, &x, &p, &r), MP_OKAY);
    ExpectIntEQ(mp_cmp(&r, &want), MP_EQ);

#ifndef WOLFSSL_RSA_PUBLIC_ONLY
    /* Even modulus on the nct path, single and multi-digit. */
    ExpectIntEQ(mp_read_radix(&g, "-2", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&x, "1", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&p, "4", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&want, "2", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_exptmod_nct(&g, &x, &p, &r), MP_OKAY);
    ExpectIntEQ(mp_cmp(&r, &want), MP_EQ);

    ExpectIntEQ(mp_read_radix(&g, "-FFFFFFFFFFFFFFFF", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&p, "1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE",
        MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&want, "1FFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF",
        MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_exptmod_nct(&g, &x, &p, &r), MP_OKAY);
    ExpectIntEQ(mp_cmp(&r, &want), MP_EQ);
#endif

    /* A negative base is reduced into r, so r may not alias m. */
    ExpectIntEQ(mp_exptmod(&g, &x, &p, &p), WC_NO_ERR_TRACE(MP_VAL));
#endif

    mp_clear(&g);
    mp_clear(&x);
    mp_clear(&p);
    mp_clear(&r);
    mp_clear(&want);
#endif
    return EXPECT_RESULT();
} /* End test_mp_exptmod_neg_base */

/*
 * Testing that heap-math mp_lshd() of zero gives a valid zero for any shift.
 */
int test_mp_lshd_zero(void)
{
    EXPECT_DECLS;
#if defined(USE_INTEGER_HEAP_MATH) && defined(WOLFSSL_PUBLIC_MP) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    mp_int a;
    int    b;

    XMEMSET(&a, 0, sizeof(mp_int));
    ExpectIntEQ(mp_init(&a), MP_OKAY);

    for (b = 0; b <= 3; b++) {
        mp_zero(&a);
        ExpectIntEQ(mp_lshd(&a, b), MP_OKAY);
        ExpectIntEQ(mp_iszero(&a), MP_YES);
        ExpectIntEQ(mp_cmp_d(&a, 0), MP_EQ);
        ExpectIntEQ(mp_count_bits(&a), 0);
        ExpectIntEQ(mp_unsigned_bin_size(&a), 0);
    }

    ExpectIntEQ(mp_set(&a, 5), MP_OKAY);
    ExpectIntEQ(mp_lshd(&a, 1), MP_OKAY);
    ExpectIntEQ(mp_count_bits(&a), DIGIT_BIT + 3);

    mp_clear(&a);
#endif
    return EXPECT_RESULT();
} /* End test_mp_lshd_zero */

/*
 * Testing that heap-math mp_div_3() of zero gives quotient 0 and remainder 0.
 */
int test_mp_div_3_zero(void)
{
    EXPECT_DECLS;
#if defined(USE_INTEGER_HEAP_MATH) && defined(WOLFSSL_PUBLIC_MP) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    mp_int   a;
    mp_int   c;
    mp_digit rem;

    XMEMSET(&a, 0, sizeof(mp_int));
    XMEMSET(&c, 0, sizeof(mp_int));
    ExpectIntEQ(mp_init_multi(&a, &c, NULL, NULL, NULL, NULL), MP_OKAY);

    ExpectIntEQ(mp_set(&c, 7), MP_OKAY);
    rem = 1;
    ExpectIntEQ(mp_div_3(&a, &c, &rem), MP_OKAY);
    ExpectIntEQ(mp_iszero(&c), MP_YES);
    ExpectIntEQ(rem, 0);

    ExpectIntEQ(mp_div_3(&a, &a, NULL), MP_OKAY);
    ExpectIntEQ(mp_iszero(&a), MP_YES);

    rem = 1;
    ExpectIntEQ(mp_div_3(&a, NULL, &rem), MP_OKAY);
    ExpectIntEQ(rem, 0);

    ExpectIntEQ(mp_set(&a, 7), MP_OKAY);
    ExpectIntEQ(mp_div_3(&a, &c, &rem), MP_OKAY);
    ExpectIntEQ(mp_cmp_d(&c, 2), MP_EQ);
    ExpectIntEQ(rem, 1);

    mp_clear(&c);
    mp_clear(&a);
#endif
    return EXPECT_RESULT();
} /* End test_mp_div_3_zero */

#if defined(WOLFSSL_SP_MATH_ALL) && defined(WOLFSSL_PUBLIC_MP) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && defined(HAVE_ECC) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
static int test_mp_zero_result_check(mp_int* z, mp_int* m)
{
    EXPECT_DECLS;
    mp_int r;
#ifdef WOLFSSL_SP_INT_NEGATIVE
    mp_int negOne;
#endif

    XMEMSET(&r, 0, sizeof(r));
    ExpectIntEQ(mp_init(&r), MP_OKAY);

    ExpectIntEQ(mp_iszero(z), MP_YES);
    ExpectIntEQ(mp_div_2(z, &r), MP_OKAY);
    ExpectIntEQ(mp_iszero(&r), MP_YES);
    ExpectIntEQ(mp_div_2_mod_ct(z, m, &r), MP_OKAY);
    ExpectIntEQ(mp_iszero(&r), MP_YES);
#ifdef WOLFSSL_SP_INT_NEGATIVE
    XMEMSET(&negOne, 0, sizeof(negOne));
    ExpectIntEQ(mp_init(&negOne), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&negOne, "-1", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_sub_d(z, 1, &r), MP_OKAY);
    ExpectIntEQ(mp_cmp(&r, &negOne), MP_EQ);
    mp_clear(&negOne);
#endif

    mp_clear(&r);
    return EXPECT_RESULT();
}
#endif

/*
 * Testing that a zero result does not keep the old low digit or sign of the
 * output.
 */
int test_mp_zero_result_low_digit(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SP_MATH_ALL) && defined(WOLFSSL_PUBLIC_MP) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && defined(HAVE_ECC) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    mp_int a;
    mp_int m;
    mp_int q;
    mp_int z;
    mp_digit rem = 0;
    byte buf[1] = { 0x07 };

    XMEMSET(&a, 0, sizeof(a));
    XMEMSET(&m, 0, sizeof(m));
    XMEMSET(&q, 0, sizeof(q));
    XMEMSET(&z, 0, sizeof(z));

    ExpectIntEQ(mp_init(&a), MP_OKAY);
    ExpectIntEQ(mp_init(&m), MP_OKAY);
    ExpectIntEQ(mp_init(&q), MP_OKAY);
    ExpectIntEQ(mp_init(&z), MP_OKAY);
    /* P-256 prime. */
    ExpectIntEQ(mp_read_radix(&m,
        "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
        MP_RADIX_HEX), MP_OKAY);

    /* Each case first leaves an odd low digit in z, then makes z zero. */
    mp_zero(&a);
    ExpectIntEQ(mp_set(&z, 0x77), MP_OKAY);
    ExpectIntEQ(mp_sub(&a, &a, &z), MP_OKAY);
    ExpectIntEQ(test_mp_zero_result_check(&z, &m), TEST_SUCCESS);

    ExpectIntEQ(mp_set(&z, 0x77), MP_OKAY);
    ExpectIntEQ(mp_mul_d(&a, 3, &z), MP_OKAY);
    ExpectIntEQ(test_mp_zero_result_check(&z, &m), TEST_SUCCESS);

    ExpectIntEQ(mp_set(&z, 0x77), MP_OKAY);
    ExpectIntEQ(mp_mod_2d(&a, 8, &z), MP_OKAY);
    ExpectIntEQ(test_mp_zero_result_check(&z, &m), TEST_SUCCESS);

    ExpectIntEQ(mp_set(&z, 0x77), MP_OKAY);
    ExpectIntEQ(mp_div_d(&a, 3, &z, &rem), MP_OKAY);
    ExpectIntEQ(test_mp_zero_result_check(&z, &m), TEST_SUCCESS);

    ExpectIntEQ(mp_set(&z, 0x77), MP_OKAY);
    ExpectIntEQ(mp_div_d(&a, 10, &z, &rem), MP_OKAY);
    ExpectIntEQ(test_mp_zero_result_check(&z, &m), TEST_SUCCESS);

    ExpectIntEQ(mp_set(&z, 0x77), MP_OKAY);
    ExpectIntEQ(mp_div_d(&a, 7, &z, &rem), MP_OKAY);
    ExpectIntEQ(test_mp_zero_result_check(&z, &m), TEST_SUCCESS);

    ExpectIntEQ(mp_set(&z, 0x77), MP_OKAY);
    ExpectIntEQ(mp_div_d(&a, (mp_digit)1 << (DIGIT_BIT - 1), &z, &rem),
        MP_OKAY);
    ExpectIntEQ(test_mp_zero_result_check(&z, &m), TEST_SUCCESS);

    ExpectIntEQ(mp_set(&z, 0x77), MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(&z, buf, 0), MP_OKAY);
    ExpectIntEQ(test_mp_zero_result_check(&z, &m), TEST_SUCCESS);

    ExpectIntEQ(mp_set(&a, 0x1235), MP_OKAY);
    ExpectIntEQ(mp_set(&z, 0x77), MP_OKAY);
    ExpectIntEQ(mp_mod_2d(&a, 0, &z), MP_OKAY);
    ExpectIntEQ(test_mp_zero_result_check(&z, &m), TEST_SUCCESS);

    ExpectIntEQ(mp_set(&z, 0x77), MP_OKAY);
    ExpectIntEQ(mp_div_2d(&a, 0, &q, &z), MP_OKAY);
    ExpectIntEQ(test_mp_zero_result_check(&z, &m), TEST_SUCCESS);

#ifdef WOLFSSL_SP_INT_NEGATIVE
    /* Reading unsigned bytes into a negative value gives a positive one. */
    ExpectIntEQ(mp_read_radix(&z, "-5", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(&z, buf, 1), MP_OKAY);
    ExpectIntEQ(mp_isneg(&z), MP_NO);
    ExpectIntEQ(mp_cmp_d(&z, 7), MP_EQ);
    ExpectIntEQ(mp_read_radix(&z, "-5", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(&z, buf, 0), MP_OKAY);
    ExpectIntEQ(mp_isneg(&z), MP_NO);
    ExpectIntEQ(mp_cmp_d(&z, 0), MP_EQ);
#endif

    mp_clear(&a);
    mp_clear(&m);
    mp_clear(&q);
    mp_clear(&z);
#endif
    return EXPECT_RESULT();
} /* End test_mp_zero_result_low_digit */

/*
 * Testing that halving -1 with mp_div_2 and mp_div_d gives a zero that is
 * not negative.
 */
int test_mp_div_neg_zero_sign(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SP_MATH_ALL) && defined(WOLFSSL_PUBLIC_MP) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && defined(HAVE_ECC) && \
    defined(WOLFSSL_SP_INT_NEGATIVE) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    static const mp_digit divs[] = { 2, 3, 10 };
    mp_int a;
    mp_int r;
    mp_digit rem = 0;
    int i;

    XMEMSET(&a, 0, sizeof(a));
    XMEMSET(&r, 0, sizeof(r));

    ExpectIntEQ(mp_init(&a), MP_OKAY);
    ExpectIntEQ(mp_init(&r), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&a, "-1", MP_RADIX_HEX), MP_OKAY);

    ExpectIntEQ(mp_div_2(&a, &r), MP_OKAY);
    ExpectIntEQ(mp_iszero(&r), MP_YES);
    ExpectIntEQ(mp_isneg(&r), MP_NO);
    ExpectIntEQ(mp_cmp_d(&r, 0), MP_EQ);

    for (i = 0; i < (int)(sizeof(divs) / sizeof(divs[0])); i++) {
        ExpectIntEQ(mp_div_d(&a, divs[i], &r, &rem), MP_OKAY);
        ExpectIntEQ(mp_iszero(&r), MP_YES);
        ExpectIntEQ(mp_isneg(&r), MP_NO);
        ExpectIntEQ(mp_cmp_d(&r, 0), MP_EQ);
    }

    mp_clear(&a);
    mp_clear(&r);
#endif
    return EXPECT_RESULT();
} /* End test_mp_div_neg_zero_sign */

/*
 * Testing mp_exptmod_ex with more digits than the exponent uses, when the
 * exponent's digits above used are not zero.
 */
int test_mp_exptmod_ex_stale_digits(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_PUBLIC_MP) && \
    (defined(HAVE_ECC) || !defined(NO_DSA) || defined(OPENSSL_EXTRA)) && \
    (defined(USE_FAST_MATH) || defined(USE_INTEGER_HEAP_MATH) || \
     (defined(WOLFSSL_SP_MATH_ALL) && !defined(WOLFSSL_RSA_VERIFY_ONLY))) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    static const char* p256 =
        "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF";
    static const char* ones =
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
    /* Base and modulus per generic exponentiation back end:
     * Montgomery, base 2 constant time, base 2 single digit modulus. */
    static const char* g_hex[] = { "3", "2", "2" };
    static const char* p_hex[] = { NULL, NULL, "65" };
    mp_int g;
    mp_int x;
    mp_int p;
    mp_int y;
    mp_int want;
    int i;

    XMEMSET(&g, 0, sizeof(g));
    XMEMSET(&x, 0, sizeof(x));
    XMEMSET(&p, 0, sizeof(p));
    XMEMSET(&y, 0, sizeof(y));
    XMEMSET(&want, 0, sizeof(want));
    ExpectIntEQ(mp_init_multi(&g, &x, &p, &y, &want, NULL), MP_OKAY);

    for (i = 0; i < (int)(sizeof(g_hex) / sizeof(*g_hex)); i++) {
        ExpectIntEQ(mp_read_radix(&g, g_hex[i], MP_RADIX_HEX), MP_OKAY);
        ExpectIntEQ(mp_read_radix(&p, (p_hex[i] != NULL) ? p_hex[i] : p256,
            MP_RADIX_HEX), MP_OKAY);
        /* x = 3, with the digits above x.used left from the larger value. */
        ExpectIntEQ(mp_read_radix(&x, ones, MP_RADIX_HEX), MP_OKAY);
        ExpectIntEQ(mp_set(&x, 3), MP_OKAY);
        ExpectIntEQ(mp_mulmod(&g, &g, &p, &want), MP_OKAY);
        ExpectIntEQ(mp_mulmod(&want, &g, &p, &want), MP_OKAY);
        ExpectIntEQ(mp_exptmod_ex(&g, &x, 4, &p, &y), MP_OKAY);
        ExpectIntEQ(mp_cmp(&y, &want), MP_EQ);
    }

#ifdef WOLFSSL_SP_MATH_ALL
#if !defined(WOLFSSL_RSA_PUBLIC_ONLY) || !defined(NO_DH)
    /* Even modulus: generic implementation. */
    ExpectIntEQ(mp_read_radix(&g, "3", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&p, p256, MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_sub_d(&p, 1, &p), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&x, ones, MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_set(&x, 3), MP_OKAY);
    ExpectIntEQ(mp_mulmod(&g, &g, &p, &want), MP_OKAY);
    ExpectIntEQ(mp_mulmod(&want, &g, &p, &want), MP_OKAY);
    ExpectIntEQ(mp_exptmod_ex(&g, &x, 4, &p, &y), MP_OKAY);
    ExpectIntEQ(mp_cmp(&y, &want), MP_EQ);

    /* x.size is 1, less than the 4 digits passed to mp_exptmod_ex. */
    ExpectIntEQ(mp_init_size(&x, 1), MP_OKAY);
    ExpectIntEQ(mp_set(&x, 3), MP_OKAY);
    ExpectIntEQ(mp_exptmod_ex(&g, &x, 4, &p, &y), MP_VAL);
    ExpectIntEQ(mp_exptmod_ex(&g, &x, 1, &p, &y), MP_OKAY);
    ExpectIntEQ(mp_cmp(&y, &want), MP_EQ);

    /* Fewer digits than x.used. */
    ExpectIntEQ(mp_exptmod_ex(&g, &x, 0, &p, &y), MP_VAL);
#endif
#endif

    mp_clear(&g);
    mp_clear(&x);
    mp_clear(&p);
    mp_clear(&y);
    mp_clear(&want);
#endif
    return EXPECT_RESULT();
} /* End test_mp_exptmod_ex_stale_digits */

/*
 * Testing mp_exptmod_ex with short exponents processed as a fixed number of
 * digits, with moduli that have size specific implementations.
 */
int test_mp_exptmod_ex_fixed_len(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_PUBLIC_MP) && (!defined(NO_DSA) || !defined(NO_DH)) && \
    (defined(USE_FAST_MATH) || defined(USE_INTEGER_HEAP_MATH) || \
     defined(WOLFSSL_SP_MATH_ALL) || \
     (defined(WOLFSSL_SP_MATH) && !defined(NO_DH))) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    static const int modBits[] = { 1024, 1536, 2048, 3072, 4096 };
    /* Top bit of exponent, read from 32 bytes as a DSA nonce is. */
    static const int expBit[] = { 2, 64, 159, 255 };
    byte buf[32];
    mp_int g;
    mp_int x;
    mp_int p;
    mp_int y;
    mp_int want;
    int i;
    int j;
    int expSz;
    int digits = (int)((sizeof(buf) * 8 + DIGIT_BIT - 1) / DIGIT_BIT);

    XMEMSET(&g, 0, sizeof(g));
    XMEMSET(&x, 0, sizeof(x));
    XMEMSET(&p, 0, sizeof(p));
    XMEMSET(&y, 0, sizeof(y));
    XMEMSET(&want, 0, sizeof(want));
    ExpectIntEQ(mp_init_multi(&g, &x, &p, &y, &want, NULL), MP_OKAY);

    for (i = 0; i < (int)(sizeof(modBits) / sizeof(*modBits)); i++) {
    #if defined(WOLFSSL_SP_MATH_ALL) || defined(WOLFSSL_SP_MATH)
        if (modBits[i] > SP_INT_BITS)
            continue;
    #elif defined(USE_FAST_MATH)
        if (modBits[i] > FP_MAX_BITS / 2)
            continue;
    #endif
        /* p = 2^(bits - 1) + 0x61 */
        ExpectIntEQ(mp_set(&p, 0x61), MP_OKAY);
        ExpectIntEQ(mp_set_bit(&p, modBits[i] - 1), MP_OKAY);
        /* g = 2^(bits - 2) + 5 */
        ExpectIntEQ(mp_set(&g, 5), MP_OKAY);
        ExpectIntEQ(mp_set_bit(&g, modBits[i] - 2), MP_OKAY);

        for (j = 0; j < (int)(sizeof(expBit) / sizeof(*expBit)); j++) {
            /* Leave non-zero digits above the used digits of x. */
            XMEMSET(buf, 0xff, sizeof(buf));
            ExpectIntEQ(mp_read_unsigned_bin(&x, buf, (word32)sizeof(buf)),
                MP_OKAY);
            expSz = expBit[j] / 8 + 1;
            XMEMSET(buf, 0, sizeof(buf));
            buf[expSz - 1] = 3;
            buf[0] |= (byte)(1 << (expBit[j] % 8));
            ExpectIntEQ(mp_read_unsigned_bin(&x, buf, (word32)expSz), MP_OKAY);

            ExpectIntEQ(mp_exptmod(&g, &x, &p, &want), MP_OKAY);
            ExpectIntEQ(mp_exptmod_ex(&g, &x, digits, &p, &y), MP_OKAY);
            ExpectIntEQ(mp_cmp(&y, &want), MP_EQ);
        }
    }

    mp_clear(&g);
    mp_clear(&x);
    mp_clear(&p);
    mp_clear(&y);
    mp_clear(&want);
#endif
    return EXPECT_RESULT();
} /* End test_mp_exptmod_ex_fixed_len */

/*
 * Testing mp_exptmod_nct with an even modulus and a base wider than the
 * modulus.
 */
int test_mp_exptmod_nct_even_wide_base(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_PUBLIC_MP) && defined(WOLFSSL_SP_MATH_ALL) && \
    (defined(HAVE_ECC) || !defined(NO_DSA) || defined(OPENSSL_EXTRA)) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    mp_int g;
    mp_int x;
    mp_int p;
    mp_int r;
    mp_int want;

    XMEMSET(&g, 0, sizeof(g));
    XMEMSET(&x, 0, sizeof(x));
    XMEMSET(&p, 0, sizeof(p));
    XMEMSET(&r, 0, sizeof(r));
    XMEMSET(&want, 0, sizeof(want));
    ExpectIntEQ(mp_init_multi(&g, &x, &p, &r, &want, NULL), MP_OKAY);

    /* 256-bit even modulus. */
    ExpectIntEQ(mp_read_radix(&p,
        "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE",
        MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&x, "10001", MP_RADIX_HEX), MP_OKAY);

    /* 384-bit base: more than one digit longer than the modulus. */
    ExpectIntEQ(mp_read_radix(&g,
        "C00000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000005",
        MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_exptmod(&g, &x, &p, &want), MP_OKAY);
    ExpectIntEQ(mp_exptmod_nct(&g, &x, &p, &r), MP_OKAY);
    ExpectIntEQ(mp_cmp(&r, &want), MP_EQ);

    /* Result written over the exponent. */
    ExpectIntEQ(mp_exptmod_nct(&g, &x, &p, &x), MP_OKAY);
    ExpectIntEQ(mp_cmp(&x, &want), MP_EQ);
    ExpectIntEQ(mp_read_radix(&x, "10001", MP_RADIX_HEX), MP_OKAY);

    /* Base less than the modulus. */
    ExpectIntEQ(mp_read_radix(&g, "3", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_exptmod(&g, &x, &p, &want), MP_OKAY);
    ExpectIntEQ(mp_exptmod_nct(&g, &x, &p, &r), MP_OKAY);
    ExpectIntEQ(mp_cmp(&r, &want), MP_EQ);

    /* Base equal to the modulus. */
    ExpectIntEQ(mp_copy(&p, &g), MP_OKAY);
    ExpectIntEQ(mp_exptmod_nct(&g, &x, &p, &r), MP_OKAY);
    ExpectIntEQ(mp_iszero(&r), MP_YES);

    mp_clear(&g);
    mp_clear(&x);
    mp_clear(&p);
    mp_clear(&r);
    mp_clear(&want);
#endif
    return EXPECT_RESULT();
} /* End test_mp_exptmod_nct_even_wide_base */
