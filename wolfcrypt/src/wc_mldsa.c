/* wc_mldsa.c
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

/* Based on ed448.c and reworked for ML-DSA (originally for Dilithium) by
 * Anthony Hu.
 * WolfSSL implementation by Sean Parkinson.
 */

/* ML-DSA (FIPS 204) compile-time options:
 *
 * WOLFSSL_HAVE_MLDSA                                             Default: OFF
 *   Enables the code in this file to be compiled.
 *
 * WOLFSSL_NO_ML_DSA_44                                       Default: OFF
 *   Does not compile in parameter set ML-DSA-44 and any code specific to that
 *   parameter set.
 * WOLFSSL_NO_ML_DSA_65                                       Default: OFF
 *   Does not compile in parameter set ML-DSA-65 and any code specific to that
 *   parameter set.
 * WOLFSSL_NO_ML_DSA_87                                       Default: OFF
 *   Does not compile in parameter set ML-DSA-87 and any code specific to that
 *   parameter set.
 *
 * WOLFSSL_MLDSA_NO_LARGE_CODE                            Default: OFF
 *   Compiles smaller, fast code with speed trade-off.
 * WOLFSSL_MLDSA_SMALL                                    Default: OFF
 *   Compiles to small code size with a speed trade-off.
 * WOLFSSL_MLDSA_VERIFY_ONLY                              Default: OFF
 *   Compiles in only the verification and public key operations.
 * WOLFSSL_MLDSA_VERIFY_SMALL_MEM                         Default: OFF
 *   Compiles verification implementation that uses smaller amounts of memory.
 *   Holds c as the positions and signs of its non-zero coefficients and
 *   rebuilds NTT(c) for each row, unless WC_MLDSA_CACHE_PUB_VECTORS or
 *   WOLFSSL_MLDSA_VERIFY_PRECOMP_A is set. The dense c costs one polynomial
 *   of memory in the smallest and the WOLFSSL_MLDSA_SMALL_MEM_POLY64
 *   verifiers.
 *   Matrix A is sampled straight into the multiply, unless
 *   WOLFSSL_MLDSA_SMALL_MEM_POLY64 is set, and w1 is hashed a row at a time.
 * WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM                      Default: OFF
 *   Implies WOLFSSL_MLDSA_VERIFY_SMALL_MEM. Decodes and transforms vector z a
 *   polynomial at a time instead of holding the whole vector, k times rather
 *   than once, so unlike the signing option it trades time for memory.
 *   WOLFSSL_MLDSA_SMALL_MEM_POLY64 does nothing here.
 *   Add WOLFSSL_MLDSA_VERIFY_NO_MALLOC to pin the buffers against the key.
 * WOLFSSL_MLDSA_VERIFY_NO_MALLOC                         Default: OFF
 *   Only works with WOLFSSL_MLDSA_VERIFY_SMALL_MEM.
 *   Don't allocate memory with XMALLOC. Memory is pinned against key.
 * WOLFSSL_MLDSA_VERIFY_ALLOW_MALLOC                      Default: OFF
 *   Declines the small memory verify and pinned buffers that WOLFSSL_NO_MALLOC
 *   selects automatically, keeping the default verify and a key about 12kB
 *   smaller. Only for a build whose XMALLOC does work.
 * WOLFSSL_MLDSA_ASSIGN_KEY                               Default: OFF
 *   Key data is assigned into ML-DSA key rather than copied.
 *   Life of key data passed in is tightly coupled to life of ML-DSA key.
 *   Cannot be used when make key is enabled.
 * WOLFSSL_MLDSA_DYNAMIC_KEYS                                Default: OFF
 *   Key buffers (public and private) are dynamically allocated on the heap
 *   instead of being static arrays in the key struct. Buffers are right-sized
 *   for the key's ML-DSA level and only allocated when needed (e.g. no private
 *   key buffer for verify-only keys). Reduces memory footprint significantly.
 *   Cannot be used with WOLFSSL_MLDSA_ASSIGN_KEY.
 * WOLFSSL_MLDSA_SIGN_SMALL_MEM                           Default: OFF
 *   Compiles signature implementation that uses smaller amounts of memory but
 *   is considerably slower. Matrix A is sampled straight into the multiply
 *   rather than held, and is walked a column at a time so that each
 *   polynomial of vector y is transformed once rather than once per row of A.
 *   w1 is hashed a row at a time and the hints are made from w - cs2.
 * WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC                   Default: OFF
 *   Compiles signature implementation that uses smaller amounts of memory but
 *   is considerably slower. Allocates vectors and decodes private key data
 *   into them upfront.
 * WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A                 Default: OFF
 *   Compiles signature implementation that uses smaller amounts of memory but
 *   is slower. Allocates matrix A and calculates it upfront.
 * WOLFSSL_MLDSA_SIGN_SMALLEST_MEM                        Default: OFF
 *   Compiles the smallest memory signature implementation, slower again than
 *   WOLFSSL_MLDSA_SIGN_SMALL_MEM, which it implies. Matrix A is generated a
 *   column at a time so only one polynomial of vector y is held, and y is
 *   regenerated for z. A is sampled straight into w, which is held as 24-bit
 *   values.
 *   Cannot be used with WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC or _PRECALC_A.
 *   WOLFSSL_MLDSA_SMALL_MEM_POLY64, WC_MLDSA_CACHE_PRIV_VECTORS and
 *   WC_MLDSA_CACHE_MATRIX_A do nothing in this mode.
 * WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM                       Default: OFF
 *   Compiles key generation implementation that uses smaller amounts of memory
 *   but is slower.
 * WOLFSSL_MLDSA_SMALL_MEM_POLY64                         Default: OFF
 *   Compiles the small memory implementations to use a 64-bit polynomial.
 *   Uses 2KB of memory but is slightly quicker (2.75-7%) in key generation.
 *   Only WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM and WOLFSSL_MLDSA_VERIFY_SMALL_MEM
 *   without WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM are affected. The verify also
 *   samples A into a polynomial again, which without WOLFSSL_MLDSA_SMALL needs
 *   a block of 840 rather than 168 bytes. Signing accumulates a column at a
 *   time and would need a 64-bit accumulator for every row of w, so it does
 *   not use one, and this does nothing at all without one of those two
 *   options.
 *
 * WOLFSSL_MLDSA_ALIGNMENT                                Default: 8
 *   Use to indicate whether loading and storing of words needs to be aligned.
 *   Default is to use WOLFSSL_GENERAL_ALIGNMENT - should be 4 on some ARM CPUs.
 *   Set this value explicitly if specific ML-DSA implementation alignment is
 *   needed.
 *
 * WOLFSSL_MLDSA_NO_ASN1                                  Default: OFF
 *   Disables any ASN.1 encoding or decoding code. Defined when NO_ASN is.
 * WOLFSSL_MLDSA_REVERSE_HASH_OID                         Default: OFF
 *   Reverse the DER encoded hash oid when signing and verifying a pre-hashed
 *   message.
 * WOLFSSL_MLDSA_ALLOW_WEAK_PREHASH                       Default: OFF
 *   Accept any recognised pre-hash with any parameter set when signing or
 *   verifying a pre-hashed message, instead of requiring the digest strength
 *   to match the parameter set. For devices that pre-hash with SHA-256 only.
 *   DO NOT enable this if implementation must be conformant to FIPS 204.
 *   Cannot be used in a FIPS build.
 *
 * WC_MLDSA_CACHE_MATRIX_A                                Default: OFF
 *   Enable caching of the A matrix on import.
 *   Less work is required in sign and verify operations.
 * WC_MLDSA_CACHE_PRIV_VECTORS                            Default: OFF
 *   Enable caching of private key vectors on import.
 *   Enables WC_MLDSA_CACHE_MATRIX_A.
 *   Less work is required in sign operations.
 * WC_MLDSA_CACHE_PUB_VECTORS                             Default: OFF
 *   Enable caching of public key vectors on import.
 *   Enables WC_MLDSA_CACHE_MATRIX_A.
 *   Less work is required in sign operations.
 * WC_MLDSA_CACHE_TR                                      Default: OFF
 *   Keep tr = H(pk) in the key (65 bytes more of key): key generation or the
 *   first verification computes it and later verifications with the key
 *   skip hashing the public key.
 *   Ignored with WOLFSSL_MLDSA_ASSIGN_KEY.
 * WC_MLDSA_RISCV_NO_SIGN_NTT16                           Default: OFF
 *   With the RISC-V vector assembly, sign with c*s1 and c*s2 calculated by
 *   the 32-bit NTT instead of a 16-bit NTT modulo 769.
 * WC_MLDSA_RISCV_NO_SIGN_SPEC                            Default: OFF
 *   With the RISC-V vector assembly, do not generate the next attempt's
 *   mask y alongside each signing attempt's commitment hash. When on (the
 *   default), signing allocates one more vector of l polynomials.
 *   Never on with WOLFSSL_RISCV_SHA3_SCALAR_BATCH.
 * WOLFSSL_RISCV_SHA3_SCALAR_BATCH                        Default: OFF
 *   With the RISC-V vector assembly, permute the Keccak states of ML-KEM and
 *   ML-DSA one at a time with the scalar permutation (and use it for single
 *   states too, unless WOLFSSL_RISCV_SHA3_VECTOR_BLOCK), instead of one state
 *   per 64-bit vector element. Faster on cores whose vector logic, shift and
 *   rotate operations are slow, such as two-cycle units without Zvkb.
 *   configure: --enable-riscv-asm=zv,...,sha3-scalar-batch
 * WOLFSSL_RISCV_SHA3_HYBRID_BATCH                        Default: OFF
 *   Adds to WOLFSSL_RISCV_SHA3_SCALAR_BATCH (which it needs): batches with
 *   enough states go through a kernel holding VLEN / 64 states in vector
 *   elements and 6 in scalar registers, the instructions interleaved, for
 *   cores that issue a scalar and a vector instruction together. Used from
 *   VLEN 256 (SHA3_RISCV64_HYBRID_MIN_V vector states, default 4).
 *   configure: --enable-riscv-asm=zv,...,sha3-hybrid-batch
 * WC_MLDSA_FIXED_ARRAY                                   Default: OFF
 *   Make the matrix and vectors of cached data fixed arrays that have
 *   maximumal sizes for the configured parameters.
 *   Useful in low dynamic memory situations.
 *
 * WOLFSSL_MLDSA_SIGN_CHECK_Y                             Default: OFF
 *   Check vector y is in required range as an early check on valid vector z.
 *   Falsely reports invalid in approximately 1-2% of checks.
 *   All valid reports are true.
 *   Fast fail gives faster signing times on average.
 *   DO NOT enable this if implementation must be conformant to FIPS 204.
 *   Cannot be used in a FIPS build.
 * WOLFSSL_MLDSA_SIGN_CHECK_W0                            Default: OFF
 *   Check vector w0 is in required range as an early check on valid vector r0.
 *   Falsely reports invalid in approximately 3-5% of checks.
 *   All valid reports are true.
 *   Fast fail gives faster signing times on average.
 *   DO NOT enable this if implementation must be conformant to FIPS 204.
 *   Cannot be used in a FIPS build.
 * WOLFSSL_MLDSA_TEST_REJ_NTT_FAIL                        Default: OFF
 *   Test aid: wc_mldsa_test_rej_ntt_fail() makes a chosen later call of
 *   mldsa_rej_ntt_poly_ex() or mldsa_rej_ntt_poly_mul_acc() fail, to test
 *   error handling. Every call counts, including those from
 *   mldsa_expand_a(), except where Intel assembly generates matrix A
 *   instead. The failing call returns BAD_STATE_E.
 *   Not for production builds.
 * WOLFSSL_MLDSA_CHECK_INVNTT_BOUND                       Default: OFF
 *   Test aid: fail with BAD_STATE_E if a coefficient entering the inverse
 *   NTT on a small-mem path is outside (-Q, Q), the range those paths reduce
 *   it into.
 *   Not for production builds.
 *
 * MLDSA_MUL_SLOW                                         Default: OFF
 *   Define when multiplying by Q / 44 is slower than masking.
 *   Only applies to ML-DSA-44.
 * MLDSA_MUL_44_SLOW                                      Default: OFF
 *   Define when multiplying by 44 is slower than by 11.
 *   Only applies to ML-DSA-44.
 * MLDSA_MUL_11_SLOW                                      Default: OFF
 *   Define when multiplying by 11 is slower than adding and shifting.
 *   Only applies to ML-DSA-44.
 * MLDSA_MUL_QINV_SLOW                                    Default: OFF
 *   Define when multiplying by QINV 0x3802001 is slower than add, subtract and
 *   shift equivalent.
 * MLDSA_MUL_Q_SLOW                                       Default: OFF
 *   Define when multiplying by Q 0x7fe001 is slower than add, subtract and
 *   shift equivalent.
 */

#define WC_FIPS_LL_CRYPTO
#define _WC_BUILDING_WC_MLDSA_C

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_HAVE_MLDSA)

#if defined(WOLFSSL_SHA3) && defined(V5_NONFIPS_SHAKE)
    #include <wolfssl/wolfcrypt/shake.h>
#endif

#if FIPS_VERSION3_GE(7,0,0)
    #if defined(USE_WINDOWS_API) && defined(_MSC_VER)
        #pragma code_seg(".fipsA$nc")
        #pragma const_seg(".fipsB$nc")
    #endif
#endif

#ifndef WOLFSSL_MLDSA_NO_ASN1
#include <wolfssl/wolfcrypt/asn.h>
#endif

#if FIPS_VERSION3_GE(7,0,0)
    const unsigned int wolfCrypt_FIPS_mldsa_ro_sanity[2] =
                                                     { 0x1a2b3c4d, 0x00000020 };
    int wolfCrypt_FIPS_MLDSA_sanity(void)
    {
        return 0;
    }
#endif

#if defined(WC_MLDSA_NO_ASM) || defined(WC_SHA3_NO_ASM)
    #undef USE_INTEL_SPEEDUP
    #undef WOLFSSL_ARMASM
    #undef WOLFSSL_RISCV_ASM
#endif

/* Pull in the legacy compatibility shim. wc_mldsa.h pulls in dilithium.h
 * itself for the forward arm of the sub-config gate translation (so the
 * canonical WOLFSSL_MLDSA_* gates are visible to wc_mldsa.h's own
 * conditional declarations regardless of which spelling was used by the
 * build system or user_settings.h). This include brings in the reverse
 * arm (canonical -> legacy) and the legacy macro / inline aliases. */
#include <wolfssl/wolfcrypt/dilithium.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/sha3.h>
#include <wolfssl/wolfcrypt/cpuid.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/memory.h>
#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#ifdef WOLFSSL_X86_BUILD
    #undef USE_INTEL_SPEEDUP
#endif

#if defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC) && \
        defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A)
    #error "PRECALC and PRECALC_A are equivalent to non small mem"
#endif
#if defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A) && \
        ((WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A + 0) < 1)
    #error "PRECALC_A must pre-calculate at least one row of matrix A"
#endif
#ifdef WOLFSSL_MLDSA_SIGN_SMALLEST_MEM
    #if defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC) || \
        defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A)
        #error "SMALLEST_MEM keeps nothing pre-calculated"
    #endif
#endif
#if defined(HAVE_FIPS) && defined(WOLFSSL_MLDSA_ALLOW_WEAK_PREHASH)
    #error "WOLFSSL_MLDSA_ALLOW_WEAK_PREHASH is not allowed in a FIPS build"
#endif
/* Extra rejections change the signature FIPS 204 Algorithm 7 produces. */
#if defined(HAVE_FIPS) && (defined(WOLFSSL_MLDSA_SIGN_CHECK_Y) || \
    defined(WOLFSSL_MLDSA_SIGN_CHECK_W0))
    #error "WOLFSSL_MLDSA_SIGN_CHECK_Y/_W0 are not allowed in a FIPS build"
#endif

/* Non-blocking (chunked) signing/keygen/verify is built only on the
 * small-memory paths, which already process a row/polynomial at a time. */
#ifdef WC_MLDSA_NONBLOCK
    #ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
        #error "WC_MLDSA_NONBLOCK needs the software implementation"
    #endif
    #if !defined(WOLFSSL_MLDSA_NO_SIGN) && \
        !defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM)
        #error "WC_MLDSA_NONBLOCK requires WOLFSSL_MLDSA_SIGN_SMALL_MEM"
    #endif
    #if !defined(WOLFSSL_MLDSA_NO_SIGN) && \
        (defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC) || \
         defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A))
        #error "WC_MLDSA_NONBLOCK sign does not support the PRECALC signers"
    #endif
    #if !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
        !defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM)
        #error "WC_MLDSA_NONBLOCK requires WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM"
    #endif
    #if !defined(WOLFSSL_MLDSA_NO_VERIFY) && \
        !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)
        #error "WC_MLDSA_NONBLOCK requires WOLFSSL_MLDSA_VERIFY_SMALL_MEM"
    #endif
    #if !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
        (FIPS_VERSION3_GE(7,0,0) || defined(WOLFSSL_VALIDATE_MLDSA_KEYGEN))
        #error "WC_MLDSA_NONBLOCK keygen unsupported with the keygen PCT"
    #endif
    #if !defined(WOLFSSL_MLDSA_NO_VERIFY) && \
        defined(WOLFSSL_MLDSA_VERIFY_NO_MALLOC)
        #error "WC_MLDSA_NONBLOCK verify keeps its buffers on the heap"
    #endif
    #ifdef WOLFSSL_NO_MALLOC
        #error "WC_MLDSA_NONBLOCK keeps working vectors on the heap"
    #endif

/* Operation that owns a non-blocking context. */
#define MLDSA_NB_OP_MAKE    1
#define MLDSA_NB_OP_SIGN    2
#define MLDSA_NB_OP_VERIFY  3

/* Release whatever an in-flight non-blocking operation left in the attached
 * context and reset it, so an abandoned operation neither leaks nor leaves
 * secret material behind. */
static void mldsa_nb_release(wc_MlDsaKey* key)
{
    wc_MlDsaNonBlock* nb = key->nb;

    if (nb != NULL) {
        if (nb->work != NULL) {
        #if !defined(WOLFSSL_MLDSA_NO_VERIFY) && \
            defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)
            if (nb->shake != NULL) {
                wc_Shake256_Free(nb->shake);
            }
        #endif
            ForceZero(nb->work, nb->workSz);
            XFREE(nb->work, key->heap, DYNAMIC_TYPE_MLDSA);
        }
        ForceZero(nb, sizeof(*nb));
    }
}

/* Claim the context for an operation, called by the operation itself.
 *
 * The operation resumes when the context is in flight on the same operation,
 * output buffer and bound value. Otherwise whatever another operation left
 * behind is released and the context starts this one.
 *
 * @param [in, out] key   ML-DSA key.
 * @param [in]      op    Operation: MLDSA_NB_OP_*.
 * @param [in]      bind  Value the operation is bound to.
 * @param [in]      off   Offset of the value in the context's seedMu.
 * @param [in]      sz    Size of the value in bytes.
 * @param [in]      out   Output buffer of the operation, or NULL.
 * @return  1 when the operation is starting, 0 when it resumes or there is
 *          no context.
 */
static int mldsa_nb_begin(wc_MlDsaKey* key, byte op, const byte* bind,
    word32 off, word32 sz, const void* out)
{
    wc_MlDsaNonBlock* nb = key->nb;
    int fresh = 0;

    if ((nb != NULL) && ((nb->op != op) || (nb->out != out) ||
            (ConstantCompare(nb->seedMu + off, bind, (int)sz) != 0))) {
        mldsa_nb_release(key);
        nb->op = op;
        nb->out = out;
        XMEMCPY(nb->seedMu + off, bind, sz);
        fresh = 1;
    }

    return fresh;
}

/* Tell a wrapper whether its operation is in flight on the context, giving
 * back what it was started with so the wrapper does not draw new randomness
 * or hash the message again on every call.
 *
 * In flight means the same operation with the message and signature at the
 * same addresses. The wrapper confirms the message is unchanged when the
 * operation completes.
 *
 * @param [in]      key      ML-DSA key.
 * @param [in]      op       Operation: MLDSA_NB_OP_*.
 * @param [in]      in       Message, or NULL when there is none.
 * @param [in]      inLen    Length of message in bytes.
 * @param [in]      out      Signature buffer, or NULL when there is none.
 * @param [in, out] rnd      Seed or rnd. Compared when haveRnd, else set.
 *                           May be NULL.
 * @param [in]      haveRnd  Caller supplied rnd, which must match. Otherwise
 *                           the caller draws it, and resumes only an
 *                           operation whose rnd was drawn the same way.
 * @param [out]     mu       Set to the stored mu. May be NULL.
 * @return  1 when the operation is in flight, 0 otherwise.
 */
static int mldsa_nb_resume(const wc_MlDsaKey* key, byte op, const void* in,
    word32 inLen, const void* out, byte* rnd, int haveRnd, byte* mu)
{
    const wc_MlDsaNonBlock* nb = key->nb;
    int resumed = 0;

    if ((nb != NULL) && (nb->op == op) && (nb->in == in) &&
            (nb->inLen == inLen) && (nb->out == out)) {
        resumed = 1;
        if ((rnd != NULL) && haveRnd) {
            resumed = (ConstantCompare(nb->seedMu, rnd, MLDSA_RND_SZ) == 0);
        }
        else if (rnd != NULL) {
            resumed = nb->fromRng;
            if (resumed) {
                XMEMCPY(rnd, nb->seedMu, MLDSA_RND_SZ);
            }
        }
        if (resumed && (mu != NULL)) {
            XMEMCPY(mu, nb->seedMu + MLDSA_RND_SZ, MLDSA_MU_SZ);
        }
    }

    return resumed;
}

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || !defined(WOLFSSL_MLDSA_NO_MAKE_KEY)
/* Mark an operation that has just yielded as running on randomness drawn by
 * its wrapper, so only that wrapper resumes it without being given the
 * randomness. */
static void mldsa_nb_from_rng(wc_MlDsaKey* key, int ret)
{
    if ((key != NULL) && (key->nb != NULL) &&
            (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK))) {
        key->nb->fromRng = 1;
    }
}
#endif

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || !defined(WOLFSSL_MLDSA_NO_VERIFY)
/* Record the message of an operation that has just yielded, so the next call
 * of its wrapper recognizes it. */
static void mldsa_nb_bind(wc_MlDsaKey* key, int ret, const void* in,
    word32 inLen)
{
    if ((key != NULL) && (key->nb != NULL) &&
            (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK))) {
        key->nb->in = in;
        key->nb->inLen = inLen;
    }
}
#endif

#ifndef WOLFSSL_MLDSA_NO_SIGN
/* A sign resumed on the stored mu has completed: reject it when the message
 * no longer hashes to that mu. */
static int mldsa_nb_sign_check(int ret, const byte* mu, const byte* muChk,
    byte* sig, word32 sigLen)
{
    if ((ret == 0) && (ConstantCompare(mu, muChk, MLDSA_MU_SZ) != 0)) {
        ret = BAD_STATE_E;
    }
    if (ret != 0) {
        ForceZero(sig, sigLen);
    }
    return ret;
}
#endif
#endif /* WC_MLDSA_NONBLOCK */

/* Signing drives the whole-vector helpers when it holds a full vector: the
 * default implementation, and PRECALC_A which multiplies the pre-calculated
 * rows of matrix A as a vector. */
#if !defined(WOLFSSL_MLDSA_NO_SIGN) && \
    (!defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM) || \
     defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A))
    #define MLDSA_SIGN_VEC_HELPERS
#endif

#if defined(USE_INTEL_SPEEDUP) || (defined(__aarch64__) && \
    defined(WOLFSSL_ARMASM))
static cpuid_flags_t cpuid_flags = WC_CPUID_INITIALIZER;

/* cpuid_flags starts out as WC_CPUID_INITIALIZER, which is all ones: a
 * dispatch read before cpuid_get_flags_ex() would report every feature
 * present and send a CPU without the extension into the asm path, where it
 * SIGILLs. The dispatchers can be reached without a prior init (the unit
 * tests and white-box harnesses call them directly), so every dispatch reads
 * the flags through this helper. */
static WC_INLINE cpuid_flags_t mldsa_cpuid_flags(void)
{
    if (cpuid_flags == WC_CPUID_INITIALIZER)
        cpuid_get_flags_ex(&cpuid_flags);
    return cpuid_flags;
}
#endif

#if defined(USE_INTEL_SPEEDUP)

/* Keep the BMI2 Keccak and drop all AVX2/AVX512 code. */
#ifdef WC_MLDSA_NO_AVX2
    #undef  IS_INTEL_AVX2
    #define IS_INTEL_AVX2(f)    0
    #undef  SHA3_USE_AVX2
    #define SHA3_USE_AVX2(f)    0
#endif

/* Single-block Keccak, chosen in the same order as sha3.c: BMI2 ahead of
 * AVX2, unless WOLFSSL_SHA3_AVX2 asks for AVX2 first. The BMI2 block uses
 * general registers only, so it also needs no vector-register save.
 *
 * @param [in, out]  s  Keccak state.
 * @return  0 on success.
 * @return  Error from saving the vector registers.
 */
static WC_INLINE int mldsa_sha3_block(word64* s)
{
    int ret = 0;
#ifndef WC_SHA3_NO_ASM
    cpuid_flags_t f = mldsa_cpuid_flags();

#ifndef WOLFSSL_SHA3_AVX2
    if (SHA3_USE_BMI2(f)) {
        sha3_block_bmi2(s);
    }
    else
#endif
    if (SHA3_USE_AVX2(f)) {
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            sha3_block_avx2(s);
            RESTORE_VECTOR_REGISTERS();
        }
    }
#ifdef WOLFSSL_SHA3_AVX2
    else if (SHA3_USE_BMI2(f)) {
        sha3_block_bmi2(s);
    }
#endif
    else
#endif
    {
        BlockSha3(s);
    }
    return ret;
}

/* Absorb whole SHAKE-256 blocks into the Keccak state, permuting after each,
 * choosing the implementation as mldsa_sha3_block() does.
 *
 * @param [in, out]  s     Keccak state.
 * @param [in]       data  Data to absorb.
 * @param [in]       n     Number of WC_SHA3_256_COUNT * 8 byte blocks.
 * @return  0 on success.
 * @return  Error from saving the vector registers.
 */
static WC_INLINE int mldsa_sha3_block_n(word64* s, const byte* data, word32 n)
{
    int ret = 0;
#ifndef WC_SHA3_NO_ASM
    cpuid_flags_t f = mldsa_cpuid_flags();

#ifndef WOLFSSL_SHA3_AVX2
    if (SHA3_USE_BMI2(f)) {
        sha3_block_n_bmi2(s, data, n, WC_SHA3_256_COUNT * 8);
    }
    else
#endif
    if (SHA3_USE_AVX2(f)) {
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            sha3_block_n_avx2(s, data, n, WC_SHA3_256_COUNT * 8);
            RESTORE_VECTOR_REGISTERS();
        }
    }
#ifdef WOLFSSL_SHA3_AVX2
    else if (SHA3_USE_BMI2(f)) {
        sha3_block_n_bmi2(s, data, n, WC_SHA3_256_COUNT * 8);
    }
#endif
    else
#endif
    {
        for (; n > 0; n--) {
            xorbuf(s, data, WC_SHA3_256_COUNT * 8);
            data += WC_SHA3_256_COUNT * 8;
            BlockSha3(s);
        }
    }
    return ret;
}

/* AVX2 NTT/invNTT flavor selection: the non-full AVX2 NTT/invNTT keep the
 * NTT-domain coefficients in a permuted (lane-interleaved) order that only
 * the non-full AVX2 consumers understand, whereas the full variants and the
 * C implementations all use the standard order.  A refused save in this file
 * is an error, never a switch to another lane, so dispatch no longer changes
 * from one call to the next on its own.  The choice still keys off
 * WC_C_DYNAMIC_FALLBACK, which is where other files still switch lanes at run
 * time, and the standard-order variants stay readable whatever ran before.
 * Without it the slightly faster (~2%/~4% on NTT/invNTT) permuted-order
 * variants are used; they assume the lane in force when NTT-domain data at
 * rest (cached s1/s2/t0 vectors, the challenge polynomial) was produced is the
 * lane that reads it back, so cpuid_set_flag()/cpuid_clear_flag() must not be
 * used to change lanes while such a key is live.
 * Both pipelines yield bit-identical end results. */
#ifdef WC_C_DYNAMIC_FALLBACK
    #define MLDSA_NTT_AVX512(r)        wc_mldsa_ntt_full_1p_avx512(r)
    #define MLDSA_NTT_SMALL_AVX512(r)  wc_mldsa_ntt_small_full_1p_avx512(r)
    #define MLDSA_INVNTT_AVX512(r)     wc_mldsa_invntt_full_1p_avx512(r)
    #define MLDSA_NTT_AVX2(r)          wc_mldsa_ntt_full_avx2(r)
    #define MLDSA_NTT_SMALL_AVX2(r)    wc_mldsa_ntt_small_full_avx2(r)
    #define MLDSA_INVNTT_AVX2(r)       wc_mldsa_invntt_full_avx2(r)
#else
    #define MLDSA_NTT_AVX512(r)        wc_mldsa_ntt_1p_avx512(r)
    #define MLDSA_NTT_SMALL_AVX512(r)  wc_mldsa_ntt_small_1p_avx512(r)
    #define MLDSA_INVNTT_AVX512(r)     wc_mldsa_invntt_1p_avx512(r)
    #define MLDSA_NTT_AVX2(r)          wc_mldsa_ntt_avx2(r)
    #define MLDSA_NTT_SMALL_AVX2(r)    wc_mldsa_ntt_small_avx2(r)
    #define MLDSA_INVNTT_AVX2(r)       wc_mldsa_invntt_avx2(r)
#endif
#endif

#if defined(__aarch64__) && defined(WOLFSSL_ARMASM)
/* NEON NTT/invNTT flavor selection, the same split as AVX2 has: the non-full
 * transforms leave the coefficients lane-permuted (each block of 8 held as
 * 0 2 4 6 1 3 5 7), which saves the un-permute and is understood by the
 * positionwise multiplies and by the matching non-full inverse transform.
 * The _full variants use the standard order, which is what the naturally
 * ordered matrix A and t1 have to be multiplied against. */
#ifndef WOLFSSL_AARCH64_NO_SQRDMLSH
#define MLDSA_NEON_PICK(fn, ...)                                               \
    do {                                                                       \
        if (IS_AARCH64_RDM(mldsa_cpuid_flags())) {                                     \
            fn##_sqrdmlsh_neon(__VA_ARGS__);                                   \
        }                                                                      \
        else {                                                                 \
            fn##_neon(__VA_ARGS__);                                            \
        }                                                                      \
    }                                                                          \
    while (0)
#else
#define MLDSA_NEON_PICK(fn, ...)       fn##_neon(__VA_ARGS__)
#endif

#define MLDSA_NTT_NEON(r)              MLDSA_NEON_PICK(mldsa_ntt, r)
#define MLDSA_NTT_FULL_NEON(r)         MLDSA_NEON_PICK(mldsa_ntt_full, r)
#define MLDSA_INVNTT_NEON(r)           MLDSA_NEON_PICK(mldsa_invntt, r)
#define MLDSA_INVNTT_FULL_NEON(r)      MLDSA_NEON_PICK(mldsa_invntt_full, r)
#define MLDSA_MUL_NEON(r, a, b)        MLDSA_NEON_PICK(mldsa_mul, r, a, b)

/* These come from armv8-sha3-asm, which is built whenever SHA-3 is, so they
 * are available to ML-DSA whether or not ML-KEM is enabled.
 *
 * ML-DSA shares ML-KEM's 3-way-parallel Keccak. Those have a NEON version and
 * a version built on the optional ARMv8.2 SHA-3 instructions (EOR3/RAX1/XAR/
 * BCAX), which is roughly 1.7x the speed. Pick between them at run time from
 * the CPU ID flags, exactly as wc_mlkem_poly.c does -- selecting at build time
 * would SIGILL on an aarch64 CPU without FEAT_SHA3 (e.g. Cortex-A55). */
#ifdef WOLFSSL_ARMASM_CRYPTO_SHA3

/* Same condition as mldsa_expand_a() - the only user of the 128-bit seed. */
#if (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
     !defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM)) || \
    defined(WOLFSSL_MLDSA_CHECK_KEY) || \
    defined(WC_MLDSA_CACHE_MATRIX_A) || \
    (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
     !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)) || \
    defined(MLDSA_SIGN_VEC_HELPERS)
    #define MLDSA_NEON_EXPAND_A
#endif

/* Expanding a, s (make key) and y (sign) all squeeze more blocks. */
#if defined(MLDSA_NEON_EXPAND_A) || \
    (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
     !defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM)) || \
    (!defined(WOLFSSL_MLDSA_NO_SIGN) && \
     !defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM))
static void mlkem_sha3_blocksx3(word64* state)
{
    if (IS_AARCH64_SHA3(mldsa_cpuid_flags())) {
        sha3_blocksx3_crypto(state);
    }
    else {
        sha3_blocksx3_neon(state);
    }
}
#endif

#ifdef MLDSA_NEON_EXPAND_A
static void mlkem_shake128_blocksx3_seed(word64* state, byte* seed)
{
    if (IS_AARCH64_SHA3(mldsa_cpuid_flags())) {
        sha3_128_blocksx3_seed_crypto(state, seed);
    }
    else {
        sha3_128_blocksx3_seed_neon(state, seed);
    }
}
#endif

/* Only expanding s (make key) and y (sign) use the 64-byte seed. */
#if (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
     !defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM)) || \
    (!defined(WOLFSSL_MLDSA_NO_SIGN) && \
     !defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM))
static void mlkem_shake256_blocksx3_seed_64(word64* state, byte* seed)
{
    if (IS_AARCH64_SHA3(mldsa_cpuid_flags())) {
        sha3_256_blocksx3_seed_64_crypto(state, seed);
    }
    else {
        sha3_256_blocksx3_seed_64_neon(state, seed);
    }
}
#endif

#else

#define mlkem_sha3_blocksx3              sha3_blocksx3_neon
#define mlkem_shake128_blocksx3_seed     sha3_128_blocksx3_seed_neon
#define mlkem_shake256_blocksx3_seed_64  sha3_256_blocksx3_seed_64_neon

#endif /* WOLFSSL_ARMASM_CRYPTO_SHA3 */
#endif

#if defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
    !defined(WOLFSSL_ARMASM_THUMB2) && \
    !defined(WOLFSSL_ARMASM_SHA3_NO_NEON) && !defined(WC_SHA3_NO_ASM)

/* AArch32 shares the same batched Keccak but has no SHA-3 instruction
 * extension, so there is nothing to select at run time. */
#define mlkem_sha3_blocksx3              sha3_blocksx3_neon
#define mlkem_shake128_blocksx3_seed     sha3_128_blocksx3_seed_neon
#define mlkem_shake256_blocksx3_seed_64  sha3_256_blocksx3_seed_64_neon

#endif

/* Targets carrying the three-way batched Keccak in assembly. gen_s and gen_y
 * need only that; gen_matrix additionally needs a 32-bit rejection sampler,
 * which every target carrying the batched Keccak now has. */
#if defined(WOLFSSL_ARMASM) && !defined(WC_SHA3_NO_ASM) && \
    (defined(__aarch64__) || (!defined(WOLFSSL_ARMASM_THUMB2) && \
                              !defined(WOLFSSL_ARMASM_SHA3_NO_NEON)))
    #define MLDSA_ASM_BLOCKSX3
#endif

/* Targets with the forward NTT in assembly. */
#if defined(WOLFSSL_ARMASM) && (defined(__aarch64__) || \
    (!defined(WOLFSSL_ARMASM_THUMB2) && !defined(WOLFSSL_ARMASM_NO_NEON)))
    #define MLDSA_ASM_NTT
    #define MLDSA_ASM_INVNTT
    #define MLDSA_ASM_DECOMPOSE
    #define MLDSA_ASM_MUL
    #define MLDSA_ASM_POLY_OPS
    #define MLDSA_ASM_DECODE
    #define MLDSA_ASM_ENCODE
    #define MLDSA_ASM_EXTRACT
    #define MLDSA_ASM_MAKE_HINT
#endif

/* AArch32 without NEON (Cortex-R, ARMv6 and older): the transforms, the
 * multiplies and the polynomial arithmetic are in general-purpose-register
 * assembly; everything else stays in C. */
#if defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
    !defined(WOLFSSL_ARMASM_THUMB2) && defined(WOLFSSL_ARMASM_NO_NEON)
    #define MLDSA_ASM_NTT
    #define MLDSA_ASM_INVNTT
    #define MLDSA_ASM_MUL
    #define MLDSA_ASM_POLY_OPS
    #define MLDSA_ARM32_BASE
#endif
/* The assembly rejection sampler reads the SHAKE output a word at a time as
 * little-endian, so big-endian builds keep the C sampler. */
#if defined(MLDSA_ARM32_BASE) && defined(LITTLE_ENDIAN_ORDER)
    #define MLDSA_ARM32_REJ_UNIFORM
#endif

/* Signing computes c*s1 and c*s2 modulo 769 in 16-bit lanes with the ARMv6
 * DSP multiplies, the private vectors s1 and s2 being kept in that
 * transform's domain. The products are exact integers, so they are the same
 * values the mod q path computes. The small-memory signing code keeps s1 and
 * s2 in other forms, so it stays on the mod q path. */
#if defined(MLDSA_ARM32_BASE) && defined(WOLFSSL_ARM_ARCH) && \
    (WOLFSSL_ARM_ARCH >= 6) && !defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM)
    #define MLDSA_SIGN_SMALL_MOD
#endif

/* Name of the assembly implementation of an operation shared by every Arm
 * target: the NEON one, or the general-purpose-register one on AArch32
 * without NEON. */
#ifdef MLDSA_ARM32_BASE
    #define MLDSA_ASM_FN(fn)    fn##_arm32
#else
    #define MLDSA_ASM_FN(fn)    fn##_neon
#endif
/* Claim the vector registers around such an operation. Only the NEON code
 * uses them: the general-purpose-register code must not claim them, as the
 * claim can be refused (e.g. in a Linux kernel module) where the C, which
 * this code replaces, would have run. */
#ifdef MLDSA_ARM32_BASE
    #define MLDSA_ASM_SAVE_VREGS()      0
    #define MLDSA_ASM_RESTORE_VREGS()   WC_DO_NOTHING
#else
    #define MLDSA_ASM_SAVE_VREGS()      SAVE_VECTOR_REGISTERS2()
    #define MLDSA_ASM_RESTORE_VREGS()   RESTORE_VECTOR_REGISTERS()
#endif

/* AArch32 transforms and pointwise multiply, NEON or not. */
#if defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
    !defined(WOLFSSL_ARMASM_THUMB2)
    #define MLDSA_ASM_ARM32
#endif

/* RISC-V 64-bit: the transforms and multiplies are in assembly
 * (riscv-64-mldsa-asm), scalar or vector; the transforms take and leave
 * natural order. With the vector extension the other operations below are
 * too. */
#if defined(WOLFSSL_RISCV_ASM)
    #define MLDSA_RISCV_NTT
    #define MLDSA_ASM_NTT
    #define MLDSA_ASM_INVNTT
    #define MLDSA_ASM_MUL
#endif
#if defined(WOLFSSL_RISCV_ASM) && defined(WOLFSSL_RISCV_VECTOR)
    #define MLDSA_RISCV_VECTOR
    #define MLDSA_ASM_DECOMPOSE
    #define MLDSA_ASM_POLY_OPS
    #define MLDSA_ASM_DECODE
    #define MLDSA_ASM_ENCODE
    #define MLDSA_ASM_EXTRACT
    #define MLDSA_ASM_MAKE_HINT

    /* The rest of the RISC-V operations have the interfaces of the AArch32
     * NEON ones, so the call sites the two share name them that way. */
    #define mldsa_decompose_q88_neon        mldsa_riscv64_decompose_q88
    #define mldsa_decompose_q32_neon        mldsa_riscv64_decompose_q32
    #define mldsa_use_hint_q88_neon         mldsa_riscv64_use_hint_q88
    #define mldsa_use_hint_q32_neon         mldsa_riscv64_use_hint_q32
    #define mldsa_poly_add_neon             mldsa_riscv64_poly_add
    #define mldsa_poly_sub_neon             mldsa_riscv64_poly_sub
    #define mldsa_poly_make_pos_neon        mldsa_riscv64_poly_make_pos
    #define mldsa_poly_red_neon             mldsa_riscv64_poly_red
    #define mldsa_vec_check_low_neon        mldsa_riscv64_vec_check_low
    #define mldsa_decode_eta_2_neon         mldsa_riscv64_decode_eta_2
    #define mldsa_decode_eta_4_neon         mldsa_riscv64_decode_eta_4
    #define mldsa_decode_t1_neon            mldsa_riscv64_decode_t1
    #define mldsa_decode_t0_neon            mldsa_riscv64_decode_t0
    #define mldsa_decode_gamma1_17_neon     mldsa_riscv64_decode_gamma1_17
    #define mldsa_decode_gamma1_19_neon     mldsa_riscv64_decode_gamma1_19
    #define mldsa_encode_w1_88_neon         mldsa_riscv64_encode_w1_88
    #define mldsa_encode_w1_32_neon         mldsa_riscv64_encode_w1_32
    #define mldsa_encode_gamma1_17_neon     mldsa_riscv64_encode_gamma1_17
    #define mldsa_encode_gamma1_19_neon     mldsa_riscv64_encode_gamma1_19
    #define mldsa_extract_coeffs_eta2_neon  mldsa_riscv64_extract_coeffs_eta2
    #define mldsa_extract_coeffs_eta4_neon  mldsa_riscv64_extract_coeffs_eta4
    #define mldsa_make_hint_neon            mldsa_riscv64_make_hint
#endif
/* RISC-V vector: the n-way Keccak of riscv-64-sha3-asm permutes VLEN / 64
 * states a pass. Matrix A and vectors s1, s2 are expanded up to
 * MLDSA_RISCV_XN_MAX SHAKE streams at a time: 16 fills a pass up to VLEN 1024.
 * Small-stack builds keep 8 (1600 bytes of state rather than 3200). The mask y
 * has at most 7 streams, plus the commitment state when signing, so it is
 * made up to MLDSA_RISCV_Y_XN_MAX at a time. */
#if defined(MLDSA_RISCV_VECTOR) && !defined(WC_SHA3_NO_ASM)
    #define MLDSA_RISCV_BLOCKSXN
    #ifndef MLDSA_RISCV_XN_MAX
        #ifdef WOLFSSL_SMALL_STACK
            #define MLDSA_RISCV_XN_MAX      8
        #elif defined(WOLFSSL_RISCV_SHA3_HYBRID_BATCH)
            /* Hybrid passes take VLEN / 64 + 6 states (10 at VLEN 256):
             * batches of 32 fill more of them (6400 bytes of state). */
            #define MLDSA_RISCV_XN_MAX      32
        #else
            #define MLDSA_RISCV_XN_MAX      16
        #endif
    #endif
    #define MLDSA_RISCV_Y_XN_MAX            8
    /* Batches track their streams in a 32-bit mask. */
    #if MLDSA_RISCV_XN_MAX > 32
        #error "MLDSA_RISCV_XN_MAX must be at most 32"
    #endif
#endif
/* Signing (default memory use): while attempt i's commitment hash is
 * computed, attempt i + 1's mask y is generated speculatively and the hash
 * rides in the lanes the l mask streams leave idle. Taken only when the
 * vector length leaves a lane idle. WC_MLDSA_RISCV_NO_SIGN_SPEC turns it off,
 * as does WOLFSSL_SMALL_STACK (its buffers and the second y) and
 * WOLFSSL_RISCV_SHA3_SCALAR_BATCH (one state at a time: no idle lanes).
 */
#if defined(MLDSA_RISCV_BLOCKSXN) && !defined(WOLFSSL_MLDSA_NO_SIGN) && \
    !defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM) && !defined(WOLFSSL_SMALL_STACK) && \
    !defined(WC_MLDSA_RISCV_NO_SIGN_SPEC) && \
    !defined(WOLFSSL_RISCV_SHA3_SCALAR_BATCH)
    #define MLDSA_RISCV_SIGN_SPEC
#endif

/* Targets that drive the Keccak state directly instead of going through the
 * SHAKE-256 API. There is no run-time instruction-set choice to make on Arm,
 * so the absorb can be written straight into the state and BlockSha3() called
 * on it - which also lets sample_in_ball refill its block in place. Thumb-2 is
 * left on the generic path, as is AArch32 without NEON when the SHAKE object
 * holds sha3.c's bit-interleaved state (WC_SHA3_IL): there the state words are
 * not standard lanes, so only the wc_Shake API may touch them. RISC-V has a
 * single permutation too. */
#if (defined(WOLFSSL_ARMASM) && !defined(WOLFSSL_ARMASM_THUMB2) && \
     !defined(WC_SHA3_IL)) || defined(WOLFSSL_RISCV_ASM)
#define MLDSA_SHAKE_DIRECT
#endif

#ifdef MLDSA_SHAKE_DIRECT
#if (defined(WOLFSSL_ARMASM) && \
     ((defined(__aarch64__) && defined(WOLFSSL_ARMASM_CRYPTO_SHA3)) || \
      (!defined(__aarch64__) && !defined(WOLFSSL_ARMASM_SHA3_NO_NEON)))) || \
    defined(WC_SHA3_RISCV_VECTOR_BLOCK)
/* The direct path calls BlockSha3() without going through sha3.c, so it takes
 * the claim sha3.c would: the AArch32 NEON permutation, the AArch64
 * crypto-extension one and the RISC-V vector one use the vector
 * registers.
 *
 * @return  0 on success, or the error from a refused vector-register save.
 */
static WC_INLINE int mldsa_block_sha3(word64* state)
{
    int ret = SAVE_VECTOR_REGISTERS2();

    if (ret == 0) {
        BlockSha3(state);
        RESTORE_VECTOR_REGISTERS();
    }
    return ret;
}
#else
/* Only general-purpose registers in the permutation: nothing to claim. */
static WC_INLINE int mldsa_block_sha3(word64* state)
{
    BlockSha3(state);
    return 0;
}
#endif
#endif /* MLDSA_SHAKE_DIRECT */

/* Whether a SHAKE object may be driven on its state directly. A crypto
 * callback device has to see the hashing, which then goes through the SHAKE
 * API and leaves the batched Keccak lanes unused. The check is per algorithm
 * type, so a hash device that declines SHAKE still takes the API path. */
#if !defined(WOLF_CRYPTO_CB)
    #define MLDSA_SHAKE_SW_ONLY(shake)  1
#else
    #define MLDSA_SHAKE_SW_ONLY(shake)  \
        (!wc_CryptoCb_HasHashDevice((shake)->devId))
#endif
/* Absorb and squeeze reach the device only with SHAKE XOF dispatch. */
#ifdef WOLF_CRYPTO_CB_SHAKE_XOF
    #define MLDSA_XOF_SW_ONLY(shake)    MLDSA_SHAKE_SW_ONLY(shake)
#else
    #define MLDSA_XOF_SW_ONLY(shake)    1
#endif
#if defined(USE_INTEL_SPEEDUP) || defined(MLDSA_SHAKE_DIRECT)
    #ifdef WOLF_CRYPTO_CB
        /* Both the direct and the API forms are built. */
        #define MLDSA_SHAKE_CB_SWITCH
    #endif
#else
    #define MLDSA_SHAKE_API_ONLY
#endif

#if defined(MLDSA_ASM_BLOCKSX3)
#define MLDSA_REJ_UNIFORM_ASM   mldsa_rej_uniform_neon
#endif


#ifdef DEBUG_MLDSA
void print_polys(const char* name, const sword32* a, int d1, int d2);
void print_polys(const char* name, const sword32* a, int d1, int d2)
{
    int i;
    int j;
    int k;

    fprintf(stderr, "%s: %d %d\n", name, d1, d2);
    for (i = 0; i < d1; i++) {
        for (j = 0; j < d2; j++) {
            for (k = 0; k < 256; k++) {
                fprintf(stderr, "%9d,", a[(i*d2*256) + (j*256) + k]);
                if ((k % 8) == 7) fprintf(stderr, "\n");
            }
            fprintf(stderr, "\n");
        }
    }
}
#endif

#ifdef DEBUG_MLDSA
void print_data(const char* name, const byte* d, int len);
void print_data(const char* name, const byte* d, int len)
{
    int i;

    fprintf(stderr, "%s\n", name);
    for (i = 0; i < len; i++) {
        fprintf(stderr, "0x%02x,", d[i]);
        if ((i % 16) == 15) fprintf(stderr, "\n");
    }
    fprintf(stderr, "\n");
}
#endif

#if defined(WOLFSSL_NO_ML_DSA_44) && defined(WOLFSSL_NO_ML_DSA_65) && \
    defined(WOLFSSL_NO_ML_DSA_87)
    #error "No ML-DSA parameters chosen"
#endif

#if defined(WOLFSSL_MLDSA_ASSIGN_KEY) && \
    !defined(WOLFSSL_MLDSA_NO_MAKE_KEY)
    #error "Cannot use assign key when making keys"
#endif

#if defined(WOLFSSL_MLDSA_DYNAMIC_KEYS) && \
    defined(WOLFSSL_MLDSA_ASSIGN_KEY)
    #error "Cannot use both WOLFSSL_MLDSA_DYNAMIC_KEYS and WOLFSSL_MLDSA_ASSIGN_KEY"
#endif


/* Number of bytes from first block to use for sign. */
#define MLDSA_SIGN_BYTES            8


/* Length of seed in bytes when generating y. */
#define MLDSA_Y_SEED_SZ             (MLDSA_PRIV_RAND_SEED_SZ + 2)


/* Length of seed in bytes used in generating matrix a. */
#define MLDSA_GEN_A_SEED_SZ         (MLDSA_PUB_SEED_SZ + 2)
/* Length of seed in bytes used in generating vectors s1 and s2. */
#define MLDSA_GEN_S_SEED_SZ         (MLDSA_PRIV_SEED_SZ + 2)


/* MAX: (256 * 8 / (17 + 1)) = 576, or ((256 * 8 / (19 + 1)) = 640
 * but need blocks of 17 * 8 bytes: 5 * 17 * 8 = 680 */
#define MLDSA_MAX_V_BLOCKS          5
/* Maximum number of bytes to generate into v to make y. */
#define MLDSA_MAX_V                 (MLDSA_MAX_V_BLOCKS * 8 * 17)
#if !defined(WOLFSSL_MLDSA_NO_SIGN) && defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM)
/* The smallest memory signer expands the mask into a polynomial buffer. */
wc_static_assert(sizeof(sword32) * MLDSA_N >= MLDSA_MAX_V);
#endif
#if !defined(WOLFSSL_MLDSA_NO_SIGN) && defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM)
/* The small memory signers take the A and c sampling blocks from a
 * polynomial buffer. */
wc_static_assert(MLDSA_POLY_SIZE >= MLDSA_GEN_A_BLOCK_BYTES);
wc_static_assert(MLDSA_POLY_SIZE >= MLDSA_GEN_C_BLOCK_BYTES);
#endif
#if !defined(WOLFSSL_MLDSA_NO_SIGN) && defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM)
/* The smallest memory signer regenerates y in the encoding space of z. */
wc_static_assert(MLDSA_GAMMA1_17_ENC_BITS / 2 * MLDSA_N / 4 >=
    WC_SHA3_256_COUNT * 8);
#endif
#if !defined(WOLFSSL_MLDSA_NO_VERIFY) && \
    defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)
/* The small memory verify samples c and A with one block. */
wc_static_assert(MLDSA_VERIFY_BLOCK_SZ >= MLDSA_GEN_C_BLOCK_BYTES);
wc_static_assert(MLDSA_VERIFY_BLOCK_SZ >= MLDSA_GEN_A_BLOCK_BYTES);
#if defined(MLDSA_VERIFY_W1_IN_BLOCK) && !defined(WOLFSSL_NO_ML_DSA_44)
wc_static_assert(MLDSA_VERIFY_BLOCK_SZ >=
    MLDSA_N * MLDSA_Q_HI_88_ENC_BITS / 8);
#elif defined(MLDSA_VERIFY_W1_IN_BLOCK)
wc_static_assert(MLDSA_VERIFY_BLOCK_SZ >=
    MLDSA_N * MLDSA_Q_HI_32_ENC_BITS / 8);
#endif
#endif


/* 2 blocks, each block 136 bytes = 272 bytes.
 * ETA 2: Min req is 128 but reject rate is 2 in 16 so we need 146.3 on average.
 * ETA 4: Min req is 128 but reject rate is 7 in 16 so we need 227.6 on average.
 */
#define MLDSA_GEN_S_NBLOCKS         2
/* Number of bytes to a block of SHAKE-256 when generating s1 and s2. */
#define MLDSA_GEN_S_BLOCK_BYTES    (WC_SHA3_256_COUNT * 8)
/* Number of bytes to generate with SHAKE-256 when generating s1 and s2. */
#define MLDSA_GEN_S_BYTES           \
    (MLDSA_GEN_S_NBLOCKS * MLDSA_GEN_S_BLOCK_BYTES)

/* Number of bytes generated by SHAKE256. */
#define SHA3_256_BYTES                 (WC_SHA3_256_COUNT * 8)

/* Length of the hash OID to include in pre-hash message. */
#define MLDSA_HASH_OID_LEN         11


/* The ML-DSA parameters sets. */
static const wc_MlDsaParams mldsa_params[] = {
#ifndef WOLFSSL_NO_ML_DSA_44
    { WC_ML_DSA_44, PARAMS_ML_DSA_44_K, PARAMS_ML_DSA_44_L,
      PARAMS_ML_DSA_44_ETA, PARAMS_ML_DSA_44_ETA_BITS,
      PARAMS_ML_DSA_44_TAU, PARAMS_ML_DSA_44_BETA, PARAMS_ML_DSA_44_OMEGA,
      PARAMS_ML_DSA_44_LAMBDA,
      PARAMS_ML_DSA_44_GAMMA1_BITS, PARAMS_ML_DSA_44_GAMMA2,
      PARAMS_ML_DSA_44_W1_ENC_SZ, PARAMS_ML_DSA_44_A_SIZE,
      PARAMS_ML_DSA_44_S1_SIZE, PARAMS_ML_DSA_44_S1_ENC_SIZE,
      PARAMS_ML_DSA_44_S2_SIZE, PARAMS_ML_DSA_44_S2_ENC_SIZE,
      PARAMS_ML_DSA_44_Z_ENC_SIZE,
      PARAMS_ML_DSA_44_PK_SIZE, PARAMS_ML_DSA_44_SIG_SIZE },
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
    { WC_ML_DSA_65, PARAMS_ML_DSA_65_K, PARAMS_ML_DSA_65_L,
      PARAMS_ML_DSA_65_ETA, PARAMS_ML_DSA_65_ETA_BITS,
      PARAMS_ML_DSA_65_TAU, PARAMS_ML_DSA_65_BETA, PARAMS_ML_DSA_65_OMEGA,
      PARAMS_ML_DSA_65_LAMBDA,
      PARAMS_ML_DSA_65_GAMMA1_BITS, PARAMS_ML_DSA_65_GAMMA2,
      PARAMS_ML_DSA_65_W1_ENC_SZ, PARAMS_ML_DSA_65_A_SIZE,
      PARAMS_ML_DSA_65_S1_SIZE, PARAMS_ML_DSA_65_S1_ENC_SIZE,
      PARAMS_ML_DSA_65_S2_SIZE, PARAMS_ML_DSA_65_S2_ENC_SIZE,
      PARAMS_ML_DSA_65_Z_ENC_SIZE,
      PARAMS_ML_DSA_65_PK_SIZE, PARAMS_ML_DSA_65_SIG_SIZE },
#endif
#ifndef WOLFSSL_NO_ML_DSA_87
    { WC_ML_DSA_87, PARAMS_ML_DSA_87_K, PARAMS_ML_DSA_87_L,
      PARAMS_ML_DSA_87_ETA, PARAMS_ML_DSA_87_ETA_BITS,
      PARAMS_ML_DSA_87_TAU, PARAMS_ML_DSA_87_BETA, PARAMS_ML_DSA_87_OMEGA,
      PARAMS_ML_DSA_87_LAMBDA,
      PARAMS_ML_DSA_87_GAMMA1_BITS, PARAMS_ML_DSA_87_GAMMA2,
      PARAMS_ML_DSA_87_W1_ENC_SZ, PARAMS_ML_DSA_87_A_SIZE,
      PARAMS_ML_DSA_87_S1_SIZE, PARAMS_ML_DSA_87_S1_ENC_SIZE,
      PARAMS_ML_DSA_87_S2_SIZE, PARAMS_ML_DSA_87_S2_ENC_SIZE,
      PARAMS_ML_DSA_87_Z_ENC_SIZE,
      PARAMS_ML_DSA_87_PK_SIZE, PARAMS_ML_DSA_87_SIG_SIZE },
#endif
#if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
#ifndef WOLFSSL_NO_ML_DSA_44
    { WC_ML_DSA_44_DRAFT, PARAMS_ML_DSA_44_K, PARAMS_ML_DSA_44_L,
      PARAMS_ML_DSA_44_ETA, PARAMS_ML_DSA_44_ETA_BITS,
      PARAMS_ML_DSA_44_TAU, PARAMS_ML_DSA_44_BETA, PARAMS_ML_DSA_44_OMEGA,
      PARAMS_ML_DSA_44_LAMBDA,
      PARAMS_ML_DSA_44_GAMMA1_BITS, PARAMS_ML_DSA_44_GAMMA2,
      PARAMS_ML_DSA_44_W1_ENC_SZ, PARAMS_ML_DSA_44_A_SIZE,
      PARAMS_ML_DSA_44_S1_SIZE, PARAMS_ML_DSA_44_S1_ENC_SIZE,
      PARAMS_ML_DSA_44_S2_SIZE, PARAMS_ML_DSA_44_S2_ENC_SIZE,
      PARAMS_ML_DSA_44_Z_ENC_SIZE,
      PARAMS_ML_DSA_44_PK_SIZE, PARAMS_ML_DSA_44_SIG_SIZE },
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
    { WC_ML_DSA_65_DRAFT, PARAMS_ML_DSA_65_K, PARAMS_ML_DSA_65_L,
      PARAMS_ML_DSA_65_ETA, PARAMS_ML_DSA_65_ETA_BITS,
      PARAMS_ML_DSA_65_TAU, PARAMS_ML_DSA_65_BETA, PARAMS_ML_DSA_65_OMEGA,
      PARAMS_ML_DSA_65_LAMBDA,
      PARAMS_ML_DSA_65_GAMMA1_BITS, PARAMS_ML_DSA_65_GAMMA2,
      PARAMS_ML_DSA_65_W1_ENC_SZ, PARAMS_ML_DSA_65_A_SIZE,
      PARAMS_ML_DSA_65_S1_SIZE, PARAMS_ML_DSA_65_S1_ENC_SIZE,
      PARAMS_ML_DSA_65_S2_SIZE, PARAMS_ML_DSA_65_S2_ENC_SIZE,
      PARAMS_ML_DSA_65_Z_ENC_SIZE,
      PARAMS_ML_DSA_65_PK_SIZE, PARAMS_ML_DSA_65_SIG_SIZE },
#endif
#ifndef WOLFSSL_NO_ML_DSA_87
    { WC_ML_DSA_87_DRAFT, PARAMS_ML_DSA_87_K, PARAMS_ML_DSA_87_L,
      PARAMS_ML_DSA_87_ETA, PARAMS_ML_DSA_87_ETA_BITS,
      PARAMS_ML_DSA_87_TAU, PARAMS_ML_DSA_87_BETA, PARAMS_ML_DSA_87_OMEGA,
      PARAMS_ML_DSA_87_LAMBDA,
      PARAMS_ML_DSA_87_GAMMA1_BITS, PARAMS_ML_DSA_87_GAMMA2,
      PARAMS_ML_DSA_87_W1_ENC_SZ, PARAMS_ML_DSA_87_A_SIZE,
      PARAMS_ML_DSA_87_S1_SIZE, PARAMS_ML_DSA_87_S1_ENC_SIZE,
      PARAMS_ML_DSA_87_S2_SIZE, PARAMS_ML_DSA_87_S2_ENC_SIZE,
      PARAMS_ML_DSA_87_Z_ENC_SIZE,
      PARAMS_ML_DSA_87_PK_SIZE, PARAMS_ML_DSA_87_SIG_SIZE },
#endif
#endif
};
/* Number of ML-DSA parameter sets compiled in. */
#define MLDSA_PARAMS_CNT \
    ((unsigned int)(sizeof(mldsa_params) / sizeof(wc_MlDsaParams)))

/* Get the ML-DSA parameters that match the level.
 *
 * @param [in]  level   Level required.
 * @param [out] params  Parameter set.
 * @return  0 on success.
 * @return  NOT_COMPILED_IN when parameters at level are not compiled in.
 */
static int mldsa_get_params(int level, const wc_MlDsaParams** params)
{
    unsigned int i;
    int ret = WC_NO_ERR_TRACE(NOT_COMPILED_IN);

    for (i = 0; i < MLDSA_PARAMS_CNT; i++) {
        if (mldsa_params[i].level == level) {
            *params = &mldsa_params[i];
            ret = 0;
        }
    }

    return ret;
}

#if defined(WOLFSSL_MLDSA_DYNAMIC_KEYS) && \
    defined(WOLFSSL_MLDSA_PRIVATE_KEY)
/* Allocate the private key buffer for the current level if not already
 * allocated. Buffer is sized via wc_MlDsaKey_Size(key) and the allocated size
 * is stored in key->kSz for later use (ForceZero, free). On failure key->k may
 * remain NULL; callers must not inspect it. */
static int mldsa_alloc_priv_buf(wc_MlDsaKey* key)
{
    int ret = 0;

    if (key->k == NULL) {
        int secSz = wc_MlDsaKey_Size(key);
        if (secSz < 0) {
            /* Should not happen, as the level checks have already been
             * performed, but defense-in-depth. */
            ret = BAD_STATE_E;
        }
        else {
        #ifdef USE_INTEL_SPEEDUP
            secSz += 8;
        #endif
            key->k = (byte*)XMALLOC((word32)secSz, key->heap,
                                    DYNAMIC_TYPE_MLDSA);
            if (key->k == NULL) {
                ret = MEMORY_E;
            }
            else {
                key->kSz = (word32)secSz;
            }
        }
    }
    return ret;
}
#endif

/* Forget the cached tr: the public key is changing or going away. */
#ifdef WC_MLDSA_CACHE_TR
    #define MLDSA_TR_CLEAR(key)     (key)->trSet = 0
#else
    #define MLDSA_TR_CLEAR(key)     WC_DO_NOTHING
#endif

#if defined(WOLFSSL_MLDSA_DYNAMIC_KEYS) && \
    defined(WOLFSSL_MLDSA_PUBLIC_KEY)
/* Allocate the public key buffer for the current level if not already
 * allocated. Buffer is sized via wc_MlDsaKey_PubSize(key). On failure,
 * key->p may remain NULL; callers must not inspect it. */
static int mldsa_alloc_pub_buf(wc_MlDsaKey* key)
{
    int ret = 0;

    if (key->p == NULL) {
        int pubSz = wc_MlDsaKey_PubSize(key);
        if (pubSz < 0) {
            /* Should not happen, as the level checks have already been
             * performed, but defense-in-depth. */
            ret = BAD_STATE_E;
        }
        else {
        #ifdef USE_INTEL_SPEEDUP
            pubSz += 8;
        #endif
            key->p = (byte*)XMALLOC((word32)pubSz, key->heap,
                                    DYNAMIC_TYPE_MLDSA);
            if (key->p == NULL) {
                ret = MEMORY_E;
            }
        }
    }
    return ret;
}
#endif

/* Private key import also runs in callback-only builds. */
#if defined(WOLFSSL_MLDSA_PRIVATE_KEY) || \
    (!defined(WOLFSSL_MLDSA_VERIFY_ONLY) && \
     !defined(WOLF_CRYPTO_CB_ONLY_MLDSA))
#ifdef WC_MLDSA_CACHE_PRIV_VECTORS
/* Wipe the cached private vectors s1, s2 and t0. */
static void mldsa_wipe_priv_vecs(wc_MlDsaKey* key)
{
#ifndef WC_MLDSA_FIXED_ARRAY
    if ((key->s1 != NULL) && (key->params != NULL)) {
        ForceZero(key->s1, (word32)key->params->s1Sz +
            2U * (word32)key->params->s2Sz);
    }
#else
    ForceZero(key->s1, sizeof(key->s1));
    ForceZero(key->s2, sizeof(key->s2));
    ForceZero(key->t0, sizeof(key->t0));
#endif
    key->privVecsSet = 0;
}
#endif

/* Wipe the private key and anything cached from it. */
static void mldsa_wipe_priv(wc_MlDsaKey* key)
{
#if defined(WOLFSSL_MLDSA_DYNAMIC_KEYS)
    if (key->k != NULL) {
        ForceZero(key->k, key->kSz);
    }
#elif !defined(WOLFSSL_MLDSA_ASSIGN_KEY)
    ForceZero(key->k, sizeof(key->k));
#endif
#ifdef WC_MLDSA_CACHE_PRIV_VECTORS
    mldsa_wipe_priv_vecs(key);
#endif
    key->prvKeySet = 0;
}
#endif

#ifndef WOLF_CRYPTO_CB_ONLY_MLDSA
/******************************************************************************
 * Hash operations
 ******************************************************************************/

#if defined(MLDSA_SHAKE_CB_SWITCH) || defined(MLDSA_SHAKE_API_ONLY)
/* mldsa_shake256() through the SHAKE-256 API. */
static int mldsa_shake256_api(wc_Shake* shake256, const byte* data,
    word32 dataLen, byte* hash, word32 hashLen)
{
    int ret;

    /* Initialize SHAKE-256 operation. */
    ret = wc_Shake256_Reset(shake256);
    if (ret == 0) {
        /* Update with data. */
        ret = wc_Shake256_Update(shake256, data, dataLen);
    }
    if (ret == 0) {
        /* Compute hash of data. */
        ret = wc_Shake256_Final(shake256, hash, hashLen);
    }

    return ret;
}
#endif

/* 256-bit hash using SHAKE-256.
 *
 * FIPS 204 Section 3.7: H(v,d) := SHAKE256(v,d)
 *
 * @param [in, out] shake256  SHAKE-256 object.
 * @param [in]      data      Buffer holding data to hash.
 * @param [in]      dataLen   Length of data to hash in bytes.
 * @param [out]     hash      Buffer to hold hash result.
 * @param [in]      hashLen   Number of bytes of hash to return.
 * @return  0 on success.
 * @return  Negative on error.
 */
static int mldsa_shake256(wc_Shake* shake256, const byte* data,
    word32 dataLen, byte* hash, word32 hashLen)
{
    int ret;
#ifdef USE_INTEL_SPEEDUP
    word64* state = shake256->s;
    word8 *state8 = (word8*)state;

#ifdef MLDSA_SHAKE_CB_SWITCH
    if (!MLDSA_SHAKE_SW_ONLY(shake256))
        return mldsa_shake256_api(shake256, data, dataLen, hash, hashLen);
#endif
    if (dataLen >= WC_SHA3_256_COUNT * 8) {
        XMEMCPY(state, data,  WC_SHA3_256_COUNT * 8);
        XMEMSET(state + WC_SHA3_256_COUNT, 0,
            sizeof(shake256->s) - WC_SHA3_256_COUNT * 8);
        dataLen -= WC_SHA3_256_COUNT * 8;
        data    += WC_SHA3_256_COUNT * 8;
        {
            int svr_ret = mldsa_sha3_block(state);
            if (svr_ret != 0)
                return svr_ret;
        }
        if (dataLen >= WC_SHA3_256_COUNT * 8) {
            word32 n = dataLen / (WC_SHA3_256_COUNT * 8);
            int svr_ret = mldsa_sha3_block_n(state, data, n);
            if (svr_ret != 0)
                return svr_ret;
            n *= WC_SHA3_256_COUNT * 8;
            dataLen -= n;
            data    += n;
        }
        if (dataLen > 0) {
            xorbuf(state, data, dataLen);
        }
        state8[dataLen] ^= 0x1f;
        state8[WC_SHA3_256_COUNT * 8 - 1] ^= 0x80;
    }
    else {
        XMEMCPY(state, data, dataLen);
        state8[dataLen] = 0x1f;
        XMEMSET(state8 + dataLen + 1, 0, sizeof(shake256->s) - (dataLen + 1));
        state8[WC_SHA3_256_COUNT * 8 - 1] ^= 0x80;
    }

    {
        int svr_ret = mldsa_sha3_block(state);
        if (svr_ret != 0)
            return svr_ret;
    }
    if (hash != (byte*)shake256->s) {
        XMEMCPY(hash, shake256->s, hashLen);
    }
    ret = 0;
#elif defined(MLDSA_SHAKE_DIRECT)
    word64* state = shake256->s;
    word8 *state8 = (word8*)state;

#ifdef MLDSA_SHAKE_CB_SWITCH
    if (!MLDSA_SHAKE_SW_ONLY(shake256))
        return mldsa_shake256_api(shake256, data, dataLen, hash, hashLen);
#endif
    if (dataLen >= WC_SHA3_256_COUNT * 8) {
        XMEMCPY(state, data,  WC_SHA3_256_COUNT * 8);
        XMEMSET(state + WC_SHA3_256_COUNT, 0,
            sizeof(shake256->s) - WC_SHA3_256_COUNT * 8);
        dataLen -= WC_SHA3_256_COUNT * 8;
        data    += WC_SHA3_256_COUNT * 8;
        ret = mldsa_block_sha3(state);
        if (ret != 0)
            return ret;
        if (dataLen >= WC_SHA3_256_COUNT * 8) {
            while (dataLen >= WC_SHA3_256_COUNT * 8) {
                xorbuf(state, data, WC_SHA3_256_COUNT * 8);
                dataLen -= WC_SHA3_256_COUNT * 8;
                data    += WC_SHA3_256_COUNT * 8;
                ret = mldsa_block_sha3(state);
                if (ret != 0)
                    return ret;
            }
        }
        if (dataLen > 0) {
            xorbuf(state, data, dataLen);
        }
        state8[dataLen] ^= 0x1f;
        state8[WC_SHA3_256_COUNT * 8 - 1] ^= 0x80;
    }
    else {
        XMEMCPY(state, data, dataLen);
        state8[dataLen] = 0x1f;
        XMEMSET(state8 + dataLen + 1, 0, sizeof(shake256->s) - (dataLen + 1));
        state8[WC_SHA3_256_COUNT * 8 - 1] ^= 0x80;
    }

    ret = mldsa_block_sha3(state);
    if (ret != 0)
        return ret;
    if (hash != (byte*)shake256->s) {
        XMEMCPY(hash, shake256->s, hashLen);
    }
    ret = 0;
#else
    ret = mldsa_shake256_api(shake256, data, dataLen, hash, hashLen);
#endif

    return ret;
}

#if !defined(WOLFSSL_MLDSA_NO_VERIFY) || !defined(WOLFSSL_MLDSA_NO_SIGN) || \
    !defined(WOLFSSL_MLDSA_NO_MAKE_KEY)
/* Get tr = H(pk) for the public key in the key: from the cache when it holds
 * it, hashing the public key - and caching the result - when not.
 *
 * @param [in, out] key  ML-DSA key with a public key.
 * @param [out]     tr   Buffer to hold tr. MLDSA_TR_SZ bytes.
 * @return  0 on success.
 * @return  Negative on hash error.
 */
static int mldsa_key_tr(wc_MlDsaKey* key, byte* tr)
{
    int ret;

#ifdef WC_MLDSA_CACHE_TR
    if (key->trSet) {
        XMEMCPY(tr, key->tr, MLDSA_TR_SZ);
        return 0;
    }
#endif
    ret = mldsa_shake256(&key->shake, key->p, key->params->pkSz, tr,
        MLDSA_TR_SZ);
#ifdef WC_MLDSA_CACHE_TR
    if (ret == 0) {
        XMEMCPY(key->tr, tr, MLDSA_TR_SZ);
        key->trSet = 1;
    }
#endif

    return ret;
}
#endif

#if !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLDSA_NO_SIGN) || \
    (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
     (!defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM) || \
      defined(WOLFSSL_MLDSA_NO_CTX)))
#if defined(MLDSA_SHAKE_CB_SWITCH) || defined(MLDSA_SHAKE_API_ONLY)
/* mldsa_hash256() through the SHAKE-256 API. */
static int mldsa_hash256_api(wc_Shake* shake256, const byte* data1,
    word32 data1Len, const byte* data2, word32 data2Len, byte* hash,
    word32 hashLen)
{
    int ret;

    /* Initialize SHAKE-256 operation. */
    ret = wc_Shake256_Reset(shake256);
    if (ret == 0) {
        /* Update with first data. */
        ret = wc_Shake256_Update(shake256, data1, data1Len);
    }
    if (ret == 0) {
        /* Update with second data. */
        ret = wc_Shake256_Update(shake256, data2, data2Len);
    }
    if (ret == 0) {
        /* Compute hash of data. */
        ret = wc_Shake256_Final(shake256, hash, hashLen);
    }

    return ret;
}
#endif

/* 256-bit hash using SHAKE-256.
 *
 * This is the domain-separated version of the hash.
 * See FIPS 204 Appendix D.3.
 *
 * FIPS 204 Section 3.7: H(v,d) := SHAKE256(v,d)
 *
 * @param [in, out] shake256  SHAKE-256 object.
 * @param [in]      data1     First block of data to hash.
 * @param [in]      data1Len  Length of first block in bytes.
 * @param [in]      data2     Second block of data to hash.
 * @param [in]      data2Len  Length of second block in bytes.
 * @param [out]     hash      Buffer to hold hash result.
 * @param [in]      hashLen   Number of bytes of hash to return.
 * @return  0 on success.
 * @return  Negative on error.
 */
static int mldsa_hash256(wc_Shake* shake256, const byte* data1,
    word32 data1Len, const byte* data2, word32 data2Len, byte* hash,
    word32 hashLen)
{
    int ret;

#ifdef USE_INTEL_SPEEDUP
    word64* state = shake256->s;
    word8 *state8 = (word8*)state;

#ifdef MLDSA_SHAKE_CB_SWITCH
    if (!MLDSA_SHAKE_SW_ONLY(shake256))
        return mldsa_hash256_api(shake256, data1, data1Len, data2, data2Len,
            hash, hashLen);
#endif
    if (data2Len > (WOLFSSL_MAX_32BIT - data1Len)) {
        return BAD_FUNC_ARG;
    }
    if (data1Len + data2Len >= WC_SHA3_256_COUNT * 8) {
        XMEMCPY(state8, data1, data1Len);
        XMEMCPY(state8 + data1Len, data2,  WC_SHA3_256_COUNT * 8 - data1Len);
        XMEMSET(state + WC_SHA3_256_COUNT, 0,
            sizeof(shake256->s) - WC_SHA3_256_COUNT * 8);
        data2Len -= WC_SHA3_256_COUNT * 8 - data1Len;
        data2    += WC_SHA3_256_COUNT * 8 - data1Len;
        {
            int svr_ret = mldsa_sha3_block(state);
            if (svr_ret != 0)
                return svr_ret;
        }

        if (data2Len >= WC_SHA3_256_COUNT * 8) {
            word32 n = data2Len / (WC_SHA3_256_COUNT * 8);
            int svr_ret = mldsa_sha3_block_n(state, data2, n);
            if (svr_ret != 0)
                return svr_ret;
            n *= WC_SHA3_256_COUNT * 8;
            data2Len -= n;
            data2    += n;
        }

        if (data2Len > 0) {
            xorbuf(state, data2, data2Len);
        }
        state8[data2Len] ^= 0x1f;
        state8[WC_SHA3_256_COUNT * 8 - 1] ^= 0x80;
    }
    else {
        word32 dataLen = data1Len + data2Len;

        XMEMCPY(state8, data1, data1Len);
        XMEMCPY(state8 + data1Len, data2, data2Len);
        state8[dataLen] = 0x1f;
        XMEMSET(state8 + dataLen + 1, 0, sizeof(shake256->s) - (dataLen + 1));
        state8[WC_SHA3_256_COUNT * 8 - 1] ^= 0x80;
    }

    {
        int svr_ret = mldsa_sha3_block(state);
        if (svr_ret != 0)
            return svr_ret;
    }
    XMEMCPY(hash, shake256->s, hashLen);
    ret = 0;
#elif defined(MLDSA_SHAKE_DIRECT)
    word64* state = shake256->s;
    word8 *state8 = (word8*)state;

#ifdef MLDSA_SHAKE_CB_SWITCH
    if (!MLDSA_SHAKE_SW_ONLY(shake256))
        return mldsa_hash256_api(shake256, data1, data1Len, data2, data2Len,
            hash, hashLen);
#endif
    if (data2Len > (WOLFSSL_MAX_32BIT - data1Len)) {
        return BAD_FUNC_ARG;
    }
    if (data1Len + data2Len >= WC_SHA3_256_COUNT * 8) {
        XMEMCPY(state8, data1, data1Len);
        XMEMCPY(state8 + data1Len, data2,  WC_SHA3_256_COUNT * 8 - data1Len);
        XMEMSET(state + WC_SHA3_256_COUNT, 0,
            sizeof(shake256->s) - WC_SHA3_256_COUNT * 8);
        data2Len -= WC_SHA3_256_COUNT * 8 - data1Len;
        data2    += WC_SHA3_256_COUNT * 8 - data1Len;
        ret = mldsa_block_sha3(state);
        if (ret != 0)
            return ret;

        if (data2Len >= WC_SHA3_256_COUNT * 8) {
            while (data2Len >= WC_SHA3_256_COUNT * 8) {
                xorbuf(state, data2, WC_SHA3_256_COUNT * 8);
                data2Len -= WC_SHA3_256_COUNT * 8;
                data2    += WC_SHA3_256_COUNT * 8;
                ret = mldsa_block_sha3(state);
                if (ret != 0)
                    return ret;
            }
        }

        if (data2Len > 0) {
            xorbuf(state, data2, data2Len);
        }
        state8[data2Len] ^= 0x1f;
        state8[WC_SHA3_256_COUNT * 8 - 1] ^= 0x80;
    }
    else {
        word32 dataLen = data1Len + data2Len;

        XMEMCPY(state8, data1, data1Len);
        XMEMCPY(state8 + data1Len, data2, data2Len);
        state8[dataLen] = 0x1f;
        XMEMSET(state8 + dataLen + 1, 0, sizeof(shake256->s) - (dataLen + 1));
        state8[WC_SHA3_256_COUNT * 8 - 1] ^= 0x80;
    }

    ret = mldsa_block_sha3(state);
    if (ret != 0)
        return ret;
    XMEMCPY(hash, shake256->s, hashLen);
    ret = 0;
#else
    ret = mldsa_hash256_api(shake256, data1, data1Len, data2, data2Len, hash,
        hashLen);
#endif

    return ret;
}
#endif

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || !defined(WOLFSSL_MLDSA_NO_VERIFY)
/* 256-bit hash of context and message using SHAKE-256.
 *
 * FIPS 204 Section 5.2, Algorithm 2 ML-DSA.Sign(sk, M, ctx)
 *   ...
 *   10: M' <- BytesToBits(IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) ||
 *                         ctx) || M
 *   ...
 *
 * FIPS 204 Section 6.2, Algorithm 7 ML-DSA.Sign_internal(sk, M', rnd)
 *   ...
 *   6: mu <- H(BytesToBits(tr)||M', 64))
 *   ...
 *
 * @param [in, out] shake256  SHAKE-256 object.
 * @param [in]      tr        Public key hash.
 * @param [in]      trLen     Length of public key hash in bytes.
 * @param [in]      preHash   0 when message was not hashed,
 *                            1 when message was hashed.
 * @param [in]      ctx       Context of signature.
 * @param [in]      ctxLen    Length of context of signature in bytes.
 * @param [in]      msg       Message to sign.
 * @param [in]      msgLen    Length of message to sign in bytes.
 * @param [out]     hash      Buffer to hold hash result.
 * @param [in]      hashLen   Number of bytes of hash to return.
 * @return  0 on success.
 * @return  Negative on error.
 */
static int mldsa_hash256_ctx_msg(wc_Shake* shake256, const byte* tr,
    byte trLen, byte preHash, const byte* ctx, byte ctxLen, const byte* msg,
    word32 msgLen, byte* hash, word32 hashLen)
{
    int ret;
    byte prefix[2];

    prefix[0] = preHash;
    prefix[1] = ctxLen;

    /* Initialize SHAKE-256 operation. */
    ret = wc_Shake256_Reset(shake256);
    if (ret == 0) {
        /* Update with public key hash. */
        ret = wc_Shake256_Update(shake256, tr, trLen);
    }
    if (ret == 0) {
        /* Update with context prefix - 0 | ctxLen. */
        ret = wc_Shake256_Update(shake256, prefix, (word32)sizeof(prefix));
    }
    if (ret == 0) {
        /* Update with context. */
        ret = wc_Shake256_Update(shake256, ctx, ctxLen);
    }
    if (ret == 0) {
        /* Update with message. */
        ret = wc_Shake256_Update(shake256, msg, msgLen);
    }
    if (ret == 0) {
        /* Compute hash of data. */
        ret = wc_Shake256_Final(shake256, hash, hashLen);
    }

    return ret;
}

/* Pre-hash must give at least lambda bits of collision strength.
 * FIPS 204 sec 5.4; strengths from FIPS 202 Table 4. */
static int mldsa_check_hash_strength(int hashAlg, word16 lambda)
{
    word16 strength;

    switch (hashAlg) {
        case WC_HASH_TYPE_SHA256:
        case WC_HASH_TYPE_SHA512_256:
        case WC_HASH_TYPE_SHA3_256:
        case WC_HASH_TYPE_SHAKE128:
            strength = 128;
            break;
        case WC_HASH_TYPE_SHA384:
        case WC_HASH_TYPE_SHA3_384:
            strength = 192;
            break;
        case WC_HASH_TYPE_SHA512:
        case WC_HASH_TYPE_SHA3_512:
        case WC_HASH_TYPE_SHAKE256:
            strength = 256;
            break;
        default:
            return BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_MLDSA_ALLOW_WEAK_PREHASH
    /* Accept any recognised pre-hash for any parameter set. Not FIPS 204
     * section 5.4 compliant. */
    (void)lambda;
    (void)strength;
    return 0;
#else
    return (strength >= lambda) ? 0 : BAD_FUNC_ARG;
#endif
}

/* Get the OID for the digest hash.
 *
 * @param [in]  hash         Hash algorithm.
 * @param [out] oidBuffer   Buffer to hold OID.
 * @param [out] oidLen      Length of OID in buffer.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG if hash algorithm not known.
 */
static int mldsa_get_hash_oid(int hash, byte* oidBuffer, word32* oidLen)
{
    int ret = 0;
    const byte* oid;

#ifndef WOLFSSL_MLDSA_NO_ASN1

    oid = OidFromId((word32)wc_HashGetOID((enum wc_HashType)hash), oidHashType,
        oidLen);
    if ((oid != NULL) && (*oidLen <= MLDSA_HASH_OID_LEN - 2)) {
#ifndef WOLFSSL_MLDSA_REVERSE_HASH_OID
        oidBuffer[0] = 0x06;             /* ObjectID */
        oidBuffer[1] = (byte)*oidLen;   /* ObjectID */
        oidBuffer += 2;
        XMEMCPY(oidBuffer, oid, *oidLen);
#else
        int i;
        for (i = (int)*oidLen - 1; i >= 0; i--) {
            *(oidBuffer++) = oid[i];
        }
        *(oidBuffer++) = *oidLen;   /* ObjectID */
        * oidBuffer    = 0x06;   /* ObjectID */
#endif
        *oidLen += 2;
     }
     else {
        ret = BAD_FUNC_ARG;
    }

#else

    *oidLen = MLDSA_HASH_OID_LEN;
#ifndef NO_SHA256
    if (hash == WC_HASH_TYPE_SHA256) {
        static byte sha256Oid[MLDSA_HASH_OID_LEN] = {
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01
        };
        oid = sha256Oid;
    }
    else
#endif
#ifdef WOLFSSL_SHA384
    if (hash == WC_HASH_TYPE_SHA384) {
        static byte sha384Oid[MLDSA_HASH_OID_LEN] = {
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02
        };
        oid = sha384Oid;
    }
    else
#endif
#ifdef WOLFSSL_SHA512
    if (hash == WC_HASH_TYPE_SHA512) {
        static byte sha512Oid[MLDSA_HASH_OID_LEN] = {
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03
        };
        oid = sha512Oid;
    }
    else
#ifndef WOLFSSL_NOSHA512_224
    if (hash == WC_HASH_TYPE_SHA512_224) {
        static byte sha512_224Oid[MLDSA_HASH_OID_LEN] = {
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x05
        };
        oid = sha512_224Oid;
    }
    else
#endif
#ifndef WOLFSSL_NOSHA512_256
    if (hash == WC_HASH_TYPE_SHA512_256) {
        static byte sha512_256Oid[MLDSA_HASH_OID_LEN] = {
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x06
        };
        oid = sha512_256Oid;
    }
    else
#endif
#endif
    if (hash == WC_HASH_TYPE_SHAKE128) {
        static byte shake128Oid[MLDSA_HASH_OID_LEN] = {
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0B
        };
        oid = shake128Oid;
    }
    else if (hash == WC_HASH_TYPE_SHAKE256) {
        static byte shake256Oid[MLDSA_HASH_OID_LEN] = {
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0C
        };
        oid = shake256Oid;
    }
    else if (hash == WC_HASH_TYPE_SHA3_256) {
        static byte sha3_256Oid[MLDSA_HASH_OID_LEN] = {
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08
        };
        oid = sha3_256Oid;
    }
    else if (hash == WC_HASH_TYPE_SHA3_384) {
        static byte sha3_384Oid[MLDSA_HASH_OID_LEN] = {
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09
        };
        oid = sha3_384Oid;
    }
    else if (hash == WC_HASH_TYPE_SHA3_512) {
        static byte sha3_512Oid[MLDSA_HASH_OID_LEN] = {
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0A
        };
        oid = sha3_512Oid;
    }
    else {
        oid = NULL;
        ret = BAD_FUNC_ARG;
    }

    if ((oid != NULL) && (*oidLen <= MLDSA_HASH_OID_LEN)) {
#ifndef WOLFSSL_MLDSA_REVERSE_HASH_OID
        XMEMCPY(oidBuffer, oid, *oidLen);
#else
        int i;
        for (i = (int)*oidLen - 1; i >= 0; i--) {
            *(oidBuffer++) = oid[i];
        }
#endif
    }
#endif

    return ret;
}
#endif

#if !defined(WOLFSSL_MLDSA_SMALL) && \
    (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) || \
     defined(WOLFSSL_MLDSA_CHECK_KEY) || \
     defined(WC_MLDSA_CACHE_MATRIX_A) || \
     defined(MLDSA_SIGN_VEC_HELPERS) || \
     (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
      !defined(MLDSA_VERIFY_FUSED_A)))
/* 128-bit hash using SHAKE-128.
 *
 * FIPS 204 Section 3.7: H128(v,d) := SHAKE128(v,d)
 *
 * @param [in, out] shake128  SHAKE-128 object.
 * @param [in]      in        Block of data to hash.
 * @param [in]      inLen     Length of data in bytes.
 * @param [out]     out       Buffer to hold hash result.
 * @param [in]      outBlocks Number of hash blocks to return.
 * @return  0 on success.
 * @return  Negative on error.
 */
static int mldsa_squeeze128(wc_Shake* shake128, const byte* in,
    word32 inLen, byte* out, word32 outBlocks)
{
    int ret;

    /* Initialize SHAKE-128 operation. */
    ret = wc_Shake128_Reset(shake128);
    if (ret == 0) {
        /* Absorb data - update plus final. */
        ret = wc_Shake128_Absorb(shake128, in, inLen);
    }
    if (ret == 0) {
        /* Squeeze out hash data. */
        ret = wc_Shake128_SqueezeBlocks(shake128, out, outBlocks);
    }

    return ret;
}
#endif

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || !defined(WOLFSSL_MLDSA_NO_VERIFY) || \
    (!defined(WOLFSSL_MLDSA_SMALL) && \
     !defined(WOLFSSL_MLDSA_NO_MAKE_KEY))
#if defined(MLDSA_SHAKE_CB_SWITCH) || defined(MLDSA_SHAKE_API_ONLY)
/* mldsa_squeeze256() through the SHAKE-256 API. */
WC_MAYBE_UNUSED static int mldsa_squeeze256_api(wc_Shake* shake256,
    const byte* in, word32 inLen, byte* out, word32 outBlocks)
{
    int ret;

    /* Initialize SHAKE-256 operation. */
    ret = wc_Shake256_Reset(shake256);
    if (ret == 0) {
        /* Absorb data - update plus final. */
        ret = wc_Shake256_Absorb(shake256, in, inLen);
    }
    if (ret == 0) {
        /* Squeeze out hash data. */
        ret = wc_Shake256_SqueezeBlocks(shake256, out, outBlocks);
    }

    return ret;
}
#endif

/* 256-bit hash using SHAKE-256.
 *
 * FIPS 204 Section 3.7: H(v,d) := SHAKE256(v,d)
 * Using SqueezeBlocks interface to get larger amounts of output.
 *
 * @param [in, out] shake256  SHAKE-256 object.
 * @param [in]      in        Block of data to hash.
 * @param [in]      inLen     Length of data in bytes.
 * @param [out]     out       Buffer to hold hash result.
 * @param [in]      outBlocks Number of hash blocks to return.
 * @return  0 on success.
 * @return  Negative on hash error.
 */
WC_MAYBE_UNUSED static int mldsa_squeeze256(wc_Shake* shake256,
    const byte* in, word32 inLen, byte* out, word32 outBlocks)
{
    int ret;
#ifdef USE_INTEL_SPEEDUP
    word64* state = shake256->s;
    word8* state8 = (word8*)state;

#ifdef MLDSA_SHAKE_CB_SWITCH
    if (!MLDSA_SHAKE_SW_ONLY(shake256))
        return mldsa_squeeze256_api(shake256, in, inLen, out, outBlocks);
#endif
    XMEMCPY(state, in, inLen);
    state8[inLen] = 0x1f;
    XMEMSET(state8 + inLen + 1, 0, sizeof(shake256->s) - (inLen + 1));
    state8[WC_SHA3_256_COUNT * 8 - 1] ^= 0x80;

    for (; outBlocks > 0; outBlocks--) {
        {
            int svr_ret = mldsa_sha3_block(state);
            if (svr_ret != 0)
                return svr_ret;
        }
        XMEMCPY(out, shake256->s, WC_SHA3_256_COUNT * 8);
        out += WC_SHA3_256_COUNT * 8;
    }
    ret = 0;
#elif defined(MLDSA_SHAKE_DIRECT)
    word64* state = shake256->s;
    word8* state8 = (word8*)state;

#ifdef MLDSA_SHAKE_CB_SWITCH
    if (!MLDSA_SHAKE_SW_ONLY(shake256))
        return mldsa_squeeze256_api(shake256, in, inLen, out, outBlocks);
#endif
    XMEMCPY(state, in, inLen);
    state8[inLen] = 0x1f;
    XMEMSET(state8 + inLen + 1, 0, sizeof(shake256->s) - (inLen + 1));
    state8[WC_SHA3_256_COUNT * 8 - 1] ^= 0x80;

    for (; outBlocks > 0; outBlocks--) {
        ret = mldsa_block_sha3(state);
        if (ret != 0)
            return ret;
        XMEMCPY(out, shake256->s, WC_SHA3_256_COUNT * 8);
        out += WC_SHA3_256_COUNT * 8;
    }
    ret = 0;
#else
    ret = mldsa_squeeze256_api(shake256, in, inLen, out, outBlocks);
#endif

    return ret;
}
#endif

/******************************************************************************
 * Encode/Decode operations
 ******************************************************************************/

#ifndef WOLFSSL_MLDSA_NO_MAKE_KEY
/* Unreferenced when the RISC-V vector assembly is in use. */
#ifndef MLDSA_RISCV_VECTOR
/* Encode vector of polynomials with range -ETA..ETA.
 *
 * FIPS 204 Section 7.2, Algorithm 24 skEncode(rho, K, tr, s1, s2, t0)
 *   ...
 *   2: for i from 0 to l - 1 do
 *   3:     sk <- sk || BitPack(s1[i], eta, eta)
 *   4: end for
 *   ...
 *   OR
 *   ...
 *   5: for i from 0 to k - 1 do
 *   6:     sk <- sk || BitPack(s2[i], eta, eta)
 *   7: end for
 *   ...
 *
 * FIPS 204 Section 7.2, Algorithm 17 BitPack(w, a, b)
 *   1: z <- ()
 *   2: for i from 0 to 255 do
 *   3:     z <- z||IntegerToBits(b - wi, bitlen(a + b))
 *   4: end for
 *   5: return BitsToBytes(z)
 *
 *   IntegerToBits makes bit array with width specified from integer.
 *   BitToBytes make a byte array from a bit array.
 *
 * @param [in]  s    Vector of polynomials to encode.
 * @param [in]  d    Dimension of vector.
 * @param [in]  eta  Range specifier of each value.
 * @param [out] p    Buffer to encode into.
 */
static void mldsa_vec_encode_eta_bits_c(const sword32* s, byte d, byte eta,
    byte* p)
{
    unsigned int i;
    unsigned int j;

#if !defined(WOLFSSL_NO_ML_DSA_44) || !defined(WOLFSSL_NO_ML_DSA_87)
    /* -2..2 */
    if (eta == MLDSA_ETA_2) {
        /* Setp 2 or 5: For each polynomial of vector. */
        for (i = 0; i < d; i++) {
            /* Step 3 or 6.
             * 3 bits to encode each number.
             * 8 numbers become 3 bytes. (8 * 3 bits = 3 * 8 bits) */
            for (j = 0; j < MLDSA_N; j += 8) {
                /* Make value a positive integer. */
                byte s0 = (byte)(2 - s[j + 0]);
                byte s1 = (byte)(2 - s[j + 1]);
                byte s2 = (byte)(2 - s[j + 2]);
                byte s3 = (byte)(2 - s[j + 3]);
                byte s4 = (byte)(2 - s[j + 4]);
                byte s5 = (byte)(2 - s[j + 5]);
                byte s6 = (byte)(2 - s[j + 6]);
                byte s7 = (byte)(2 - s[j + 7]);

                /* Pack 8 3-bit values into 3 bytes. */
                p[0] = WC_OCTET((s0 >> 0) | (s1 << 3) | (s2 << 6));
                p[1] = WC_OCTET((s2 >> 2) | (s3 << 1) | (s4 << 4) | (s5 << 7));
                p[2] = WC_OCTET((s5 >> 1) | (s6 << 2) | (s7 << 5));
                /* Move to next place to encode into. */
                p += MLDSA_ETA_2_BITS;
            }
            /* Next polynomial. */
            s += MLDSA_N;
        }
    }
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
    /* -4..4 */
    if (eta == MLDSA_ETA_4) {
        for (i = 0; i < d; i++) {
        #ifdef WOLFSSL_MLDSA_SMALL
            /* Step 3 or 6.
             * 4 bits to encode each number.
             * 2 numbers become 1 bytes. (2 * 4 bits = 1 * 8 bits) */
            for (j = 0; j < MLDSA_N / 2; j++) {
                /* Make values positive and pack 2 4-bit values into 1 byte. */
                p[j] = (byte)((((byte)(4 - s[j * 2 + 0])) << 0) |
                              (((byte)(4 - s[j * 2 + 1])) << 4));
            }
        #else
            /* Step 3 or 6.
             * 4 bits to encode each number.
             * 8 numbers become 4 bytes. (8 * 4 bits = 4 * 8 bits) */
            for (j = 0; j < MLDSA_N / 2; j += 4) {
                /* Make values positive and pack 2 4-bit values into 1 byte. */
                p[j + 0] = (byte)((((byte)(4 - s[j * 2 + 0])) << 0) |
                                  (((byte)(4 - s[j * 2 + 1])) << 4));
                p[j + 1] = (byte)((((byte)(4 - s[j * 2 + 2])) << 0) |
                                  (((byte)(4 - s[j * 2 + 3])) << 4));
                p[j + 2] = (byte)((((byte)(4 - s[j * 2 + 4])) << 0) |
                                  (((byte)(4 - s[j * 2 + 5])) << 4));
                p[j + 3] = (byte)((((byte)(4 - s[j * 2 + 6])) << 0) |
                                  (((byte)(4 - s[j * 2 + 7])) << 4));
            }
        #endif
            /* Move to next place to encode into. */
            p += MLDSA_N / 2;
            /* Next polynomial. */
            s += MLDSA_N;
        }
    }
#endif
}
#endif /* !MLDSA_RISCV_VECTOR */

/* Encode vector of polynomials with range -ETA..ETA.
 *
 * @param [in]  s    Vector of polynomials to encode.
 * @param [in]  d    Dimension of vector.
 * @param [in]  eta  Range specifier of each value.
 * @param [out] p    Buffer to encode into.
 */
static int mldsa_vec_encode_eta_bits(const sword32* s, byte d, byte eta,
    byte* p)
{
    int ret = 0;
#if defined(MLDSA_RISCV_VECTOR)
    {
        unsigned int i;
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        for (i = 0; i < d; i++) {
        #if !defined(WOLFSSL_NO_ML_DSA_44) || !defined(WOLFSSL_NO_ML_DSA_87)
            if (eta == MLDSA_ETA_2) {
                mldsa_riscv64_encode_eta_2(s, p);
                p += MLDSA_ETA_2_BITS * MLDSA_N / 8;
            }
        #endif
        #ifndef WOLFSSL_NO_ML_DSA_65
            if (eta == MLDSA_ETA_4) {
                mldsa_riscv64_encode_eta_4(s, p);
                p += MLDSA_ETA_4_BITS * MLDSA_N / 8;
            }
        #endif
            s += MLDSA_N;
        }
        RESTORE_VECTOR_REGISTERS();
    }
#elif defined(USE_INTEL_SPEEDUP)
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    /* eta = 4 packs one polynomial per call - vpmovqb needs no lane pairing.
     * eta = 2 still pairs, so an odd trailing polynomial is left to the C
     * code: the AVX2 entry points take a whole vector, not one polynomial. */
    if (USE_INTEL_AVX512(mldsa_cpuid_flags()) && (eta == MLDSA_ETA_4)) {
        unsigned int i;
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        for (i = 0; i < d; i++) {
            wc_mldsa_encode_eta_4_avx512(s, p);
            s += MLDSA_N;
            p += MLDSA_N / 2;
        }
        RESTORE_VECTOR_REGISTERS();
    }
    else if (USE_INTEL_AVX512(mldsa_cpuid_flags()) && (eta == MLDSA_ETA_2) &&
            ((d & 1) == 0)) {
        unsigned int i;
        unsigned int e = MLDSA_ETA_2_BITS * MLDSA_N / 8;
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        for (i = 0; i < d; i += 2) {
            wc_mldsa_encode_eta_2_x2_avx512(s, s + MLDSA_N, p, p + e);
            s += 2 * MLDSA_N;
            p += 2 * e;
        }
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
    #if !defined(WOLFSSL_NO_ML_DSA_44) || !defined(WOLFSSL_NO_ML_DSA_87)
        /* -2..2 */
        if (eta == MLDSA_ETA_2) {
            wc_mldsa_vec_encode_eta_2_avx2(s, d, p);
        }
    #endif
    #ifndef WOLFSSL_NO_ML_DSA_65
        if (eta == MLDSA_ETA_4) {
            wc_mldsa_vec_encode_eta_4_avx2(s, d, p);
        }
    #endif
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifndef MLDSA_RISCV_VECTOR
    {
        mldsa_vec_encode_eta_bits_c(s, d, eta, p);
    }
#endif
    return ret;
}

WOLFSSL_TEST_VIS int wc_mldsa_vec_encode_eta(const sword32* s, byte d,
    byte eta, byte* p)
{
    return mldsa_vec_encode_eta_bits(s, d, eta, p);
}
#endif /* !WOLFSSL_MLDSA_NO_MAKE_KEY */

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || defined(WOLFSSL_MLDSA_CHECK_KEY) || \
    defined(WC_MLDSA_HAVE_MAKE_PUBLIC_KEY) || \
    (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
     defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM))

#if !defined(WOLFSSL_NO_ML_DSA_44) || !defined(WOLFSSL_NO_ML_DSA_87)
/* Decode polynomial with range -2..2.
 *
 * FIPS 204 Section 7.2, Algorithm 25 skDecode(sk)
 *   ...
 *   5: for i from 0 to l - 1 do
 *   6:     s1[i] <- BitUnpack(yi, eta, eta)
 *   7: end for
 *   ...
 *   OR
 *   ...
 *   8: for i from 0 to k - 1 do
 *   9:     s2[i] <- BitUnpack(zi, eta, eta)
 *  10: end for
 *   ...
 *  Where y and z are arrays of bit arrays.
 *
 * @param [in]  p    Buffer of data to decode.
 * @param [in]  s    Vector of decoded polynomials.
 */
/* Unreferenced when the assembly is in use. */
#if !defined(MLDSA_ASM_DECODE)
static void mldsa_decode_eta_2_bits_c(const byte* p, sword32* s)
{
    unsigned int j;

    /* Step 6 or 9.
     * 3 bits to encode each number.
     * 8 numbers from 3 bytes. (8 * 3 bits = 3 * 8 bits) */
    for (j = 0; j < MLDSA_N; j += 8) {
        /* Get 3 bits, range -2..2.  Cast to sword32 before the subtract: a
         * 16-bit-int byte field promotes unsigned and would zero-extend. */
        s[j + 0] = 2 - (sword32)((p[0] >> 0) & 0x7                      );
        s[j + 1] = 2 - (sword32)((p[0] >> 3) & 0x7                      );
        s[j + 2] = 2 - (sword32)((p[0] >> 6)       | ((p[1] << 2) & 0x7));
        s[j + 3] = 2 - (sword32)((p[1] >> 1) & 0x7                      );
        s[j + 4] = 2 - (sword32)((p[1] >> 4) & 0x7                      );
        s[j + 5] = 2 - (sword32)((p[1] >> 7)       | ((p[2] << 1) & 0x7));
        s[j + 6] = 2 - (sword32)((p[2] >> 2) & 0x7                      );
        s[j + 7] = 2 - (sword32)((p[2] >> 5) & 0x7                      );
        /* Move to next place to decode from. */
        p += MLDSA_ETA_2_BITS;
    }
}
#endif /* !MLDSA_ASM_DECODE */

/* Decode polynomial with range -2..2.
 *
 * @param [in]  p    Buffer of data to decode.
 * @param [in]  s    Vector of decoded polynomials.
 */
static int mldsa_decode_eta_2_bits(const byte* p, sword32* s)
{
    int ret = 0;
#if defined(MLDSA_ASM_DECODE)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mldsa_decode_eta_2_neon(p, s);
        RESTORE_VECTOR_REGISTERS();
    }
#else
#ifdef USE_INTEL_SPEEDUP
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_decode_eta_2_avx2(p, s);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_decode_eta_2_bits_c(p, s);
    }
#endif /* MLDSA_ASM_DECODE */
    return ret;
}
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
/* Decode polynomial with range -4..4.
 *
 * FIPS 204 Section 7.2, Algorithm 25 skDecode(sk)
 *   ...
 *   5: for i from 0 to l - 1 do
 *   6:     s1[i] <- BitUnpack(yi, eta, eta)
 *   7: end for
 *   ...
 *   OR
 *   ...
 *   8: for i from 0 to k - 1 do
 *   9:     s2[i] <- BitUnpack(zi, eta, eta)
 *  10: end for
 *   ...
 *  Where y and z are arrays of bit arrays.
 *
 * @param [in]  p    Buffer of data to decode.
 * @param [in]  s    Vector of decoded polynomials.
 */
/* Unreferenced when the assembly is in use. */
#if !defined(MLDSA_ASM_DECODE)
static void mldsa_decode_eta_4_bits_c(const byte* p, sword32* s)
{
    unsigned int j;

#ifdef WOLFSSL_MLDSA_SMALL
    /* Step 6 or 9.
     * 4 bits to encode each number.
     * 2 numbers from 1 bytes. (2 * 4 bits = 1 * 8 bits) */
    for (j = 0; j < MLDSA_N / 2; j++) {
        /* Get 4 bits and put in range of -4..4. (sword32 cast: see eta-2.) */
        s[j * 2 + 0] = 4 - (sword32)(p[j] & 0xf);
        s[j * 2 + 1] = 4 - (sword32)(p[j] >> 4);
    }
#else
    /* Step 6 or 9.
     * 4 bits to encode each number.
     * 8 numbers from 4 bytes. (8 * 4 bits = 4 * 8 bits) */
    for (j = 0; j < MLDSA_N / 2; j += 4) {
        /* Get 4 bits and put in range of -4..4. (sword32 cast: see eta-2.) */
        s[j * 2 + 0] = 4 - (sword32)(p[j + 0] & 0xf);
        s[j * 2 + 1] = 4 - (sword32)(p[j + 0] >> 4);
        s[j * 2 + 2] = 4 - (sword32)(p[j + 1] & 0xf);
        s[j * 2 + 3] = 4 - (sword32)(p[j + 1] >> 4);
        s[j * 2 + 4] = 4 - (sword32)(p[j + 2] & 0xf);
        s[j * 2 + 5] = 4 - (sword32)(p[j + 2] >> 4);
        s[j * 2 + 6] = 4 - (sword32)(p[j + 3] & 0xf);
        s[j * 2 + 7] = 4 - (sword32)(p[j + 3] >> 4);
    }
#endif /* WOLFSSL_MLDSA_SMALL */
}
#endif /* !MLDSA_ASM_DECODE */

/* Decode polynomial with range -4..4.
 *
 * @param [in]  p    Buffer of data to decode.
 * @param [in]  s    Vector of decoded polynomials.
 */
static int mldsa_decode_eta_4_bits(const byte* p, sword32* s)
{
    int ret = 0;
#if defined(MLDSA_ASM_DECODE)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mldsa_decode_eta_4_neon(p, s);
        RESTORE_VECTOR_REGISTERS();
    }
#else
#ifdef USE_INTEL_SPEEDUP
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_decode_eta_4_avx2(p, s);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_decode_eta_4_bits_c(p, s);
    }
#endif /* MLDSA_ASM_DECODE */
    return ret;
}
#endif

#if defined(WOLFSSL_MLDSA_CHECK_KEY) || \
    defined(WC_MLDSA_HAVE_MAKE_PUBLIC_KEY) || \
    (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
     defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM)) || \
    (!defined(WOLFSSL_MLDSA_NO_SIGN) && \
     (defined(WC_MLDSA_CACHE_PRIV_VECTORS) || \
      defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM) || \
      defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC) || \
      !defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM)))
/* Decode vector of polynomials with range -ETA..ETA.
 *
 * FIPS 204 Section 7.2, Algorithm 25 skDecode(sk)
 *   ...
 *   5: for i from 0 to l - 1 do
 *   6:     s1[i] <- BitUnpack(yi, eta, eta)
 *   7: end for
 *   ...
 *   OR
 *   ...
 *   8: for i from 0 to k - 1 do
 *   9:     s2[i] <- BitUnpack(zi, eta, eta)
 *  10: end for
 *   ...
 *  Where y and z are arrays of bit arrays.
 *
 * @param [in]  p    Buffer of data to decode.
 * @param [in]  eta  Range specifier of each value.
 * @param [in]  s    Vector of decoded polynomials.
 * @param [in]  d    Dimension of vector.
 */
static int mldsa_vec_decode_eta_bits(const byte* p, byte eta, sword32* s,
    byte d)
{
    int ret = 0;
    unsigned int i;

#if !defined(WOLFSSL_NO_ML_DSA_44) || !defined(WOLFSSL_NO_ML_DSA_87)
    /* -2..2 */
    if (eta == MLDSA_ETA_2) {
        unsigned int e = MLDSA_ETA_2_BITS * MLDSA_N / 8;
        i = 0;
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
        /* Two polynomials per call; an odd trailing one falls through. */
        if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            for (; i + 1 < d; i += 2) {
                wc_mldsa_decode_eta_2_x2_avx512(p, p + e, s, s + MLDSA_N);
                p += 2 * e;
                s += 2 * MLDSA_N;
            }
            RESTORE_VECTOR_REGISTERS();
        }
#endif
        /* Step 5 or 8: For each polynomial of vector */
        for (; (ret == 0) && (i < d); i++) {
            ret = mldsa_decode_eta_2_bits(p, s);
            /* Move to next place to decode from. */
            p += e;
            /* Next polynomial. */
            s += MLDSA_N;
        }
    }
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
    /* -4..4 */
    if (eta == MLDSA_ETA_4) {
        unsigned int e = MLDSA_N / 2;
        i = 0;
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
        if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            for (; i + 1 < d; i += 2) {
                wc_mldsa_decode_eta_4_x2_avx512(p, p + e, s, s + MLDSA_N);
                p += 2 * e;
                s += 2 * MLDSA_N;
            }
            RESTORE_VECTOR_REGISTERS();
        }
#endif
        /* Step 5 or 8: For each polynomial of vector */
        for (; (ret == 0) && (i < d); i++) {
            ret = mldsa_decode_eta_4_bits(p, s);
            /* Move to next place to decode from. */
            p += e;
            /* Next polynomial. */
            s += MLDSA_N;
        }
    }
#endif
    return ret;
}
#endif
#endif /* !WOLFSSL_MLDSA_NO_SIGN || WOLFSSL_MLDSA_CHECK_KEY ||
        * WC_MLDSA_HAVE_MAKE_PUBLIC_KEY */

#ifndef WOLFSSL_MLDSA_NO_MAKE_KEY
/* Unreferenced when the RISC-V vector assembly is in use. */
#ifndef MLDSA_RISCV_VECTOR
/* Encode t into t0 and t1.
 *
 * FIPS 204 Section 7.4, Algorithm 35 Power2Round(r)
 *   1: r+ <- r mod q
 *   2: r0 <- r+ mod +/- 2^d
 *   3: return ((r+ - r0) / 2^d, r0)
 *
 * FIPS 204 Section 7.2, Algorithm 24 skEncode(rho, K, tr, s1, s2, t0)
 *   ...
 *   8: for i form 0 to k - 1 do
 *   9:     sk <- sk || BitPack(t0[i], s^(d-1) - 1, 2^(d-1))
 *  10: end for
 *
 * FIPS 204 Section 7.2, Algorithm 22 pkEncode(rho, t1)
 *   ...
 *   2: for i from 0 to k - 1 do
 *   3:     pk <- pk || SimpleBitPack(t1[i], 2^bitlen(q-1) - d - 1)
 *   4: end for
 *
 * @param [in]  t    Vector of polynomials.
 * @param [in]  d    Dimension of vector.
 * @param [out] t0   Buffer to encode bottom part of value of t into.
 * @param [out] t1   Buffer to encode top part of value of t into.
 */
static void mldsa_vec_encode_t0_t1_c(const sword32* t, byte d, byte* t0,
    byte* t1)
{
    unsigned int i;
    unsigned int j;

    /* Alg 24, Step 8 and Alg 22, Step 2. For each polynomial of vector. */
    for (i = 0; i < d; i++) {
        /* Alg 24, Step 9 and Alg 22, Step 3.
         * Do all polynomial values - 8 at a time. */
        for (j = 0; j < MLDSA_N; j += 8) {
            /* Take 8 values of t and take top bits and make positive. */
            word16 n1_0 = (word16)((t[j + 0] + MLDSA_D_MAX_HALF - 1) >>
                MLDSA_D);
            word16 n1_1 = (word16)((t[j + 1] + MLDSA_D_MAX_HALF - 1) >>
                MLDSA_D);
            word16 n1_2 = (word16)((t[j + 2] + MLDSA_D_MAX_HALF - 1) >>
                MLDSA_D);
            word16 n1_3 = (word16)((t[j + 3] + MLDSA_D_MAX_HALF - 1) >>
                MLDSA_D);
            word16 n1_4 = (word16)((t[j + 4] + MLDSA_D_MAX_HALF - 1) >>
                MLDSA_D);
            word16 n1_5 = (word16)((t[j + 5] + MLDSA_D_MAX_HALF - 1) >>
                MLDSA_D);
            word16 n1_6 = (word16)((t[j + 6] + MLDSA_D_MAX_HALF - 1) >>
                MLDSA_D);
            word16 n1_7 = (word16)((t[j + 7] + MLDSA_D_MAX_HALF - 1) >>
                MLDSA_D);
            /* Take 8 values of t and take bottom bits and make positive. */
            word16 n0_0 = (word16)(MLDSA_D_MAX_HALF -
                                   (t[j + 0] - ((sword32)n1_0 << MLDSA_D)));
            word16 n0_1 = (word16)(MLDSA_D_MAX_HALF -
                                   (t[j + 1] - ((sword32)n1_1 << MLDSA_D)));
            word16 n0_2 = (word16)(MLDSA_D_MAX_HALF -
                                   (t[j + 2] - ((sword32)n1_2 << MLDSA_D)));
            word16 n0_3 = (word16)(MLDSA_D_MAX_HALF -
                                   (t[j + 3] - ((sword32)n1_3 << MLDSA_D)));
            word16 n0_4 = (word16)(MLDSA_D_MAX_HALF -
                                   (t[j + 4] - ((sword32)n1_4 << MLDSA_D)));
            word16 n0_5 = (word16)(MLDSA_D_MAX_HALF -
                                   (t[j + 5] - ((sword32)n1_5 << MLDSA_D)));
            word16 n0_6 = (word16)(MLDSA_D_MAX_HALF -
                                   (t[j + 6] - ((sword32)n1_6 << MLDSA_D)));
            word16 n0_7 = (word16)(MLDSA_D_MAX_HALF -
                                   (t[j + 7] - ((sword32)n1_7 << MLDSA_D)));

            /* 13 bits per number.
             * 8 numbers become 13 bytes. (8 * 13 bits = 13 * 8 bits) */
        #if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT == 0)
            writeUnalignedWord32(t0+0, (n0_0      ) | ((word32)n0_1 << 13) |
                ((word32)n0_2 << 26));
            writeUnalignedWord32(t0+4, (n0_2 >>  6) | ((word32)n0_3 <<  7) |
                ((word32)n0_4 << 20));
            writeUnalignedWord32(t0+8, (n0_4 >> 12) | ((word32)n0_5 <<  1) |
                ((word32)n0_6 << 14) | ((word32)n0_7 << 27));
        #else
            t0[ 0] = WC_OCTET(             (n0_0 <<  0));
            t0[ 1] = WC_OCTET((n0_0 >>  8) | (n0_1 <<  5));
            t0[ 2] = WC_OCTET((n0_1 >>  3)               );
            t0[ 3] = WC_OCTET((n0_1 >> 11) | (n0_2 <<  2));
            t0[ 4] = WC_OCTET((n0_2 >>  6) | (n0_3 <<  7));
            t0[ 5] = WC_OCTET((n0_3 >>  1)               );
            t0[ 6] = WC_OCTET((n0_3 >>  9) | (n0_4 <<  4));
            t0[ 7] = WC_OCTET((n0_4 >>  4)               );
            t0[ 8] = WC_OCTET((n0_4 >> 12) | (n0_5 <<  1));
            t0[ 9] = WC_OCTET((n0_5 >>  7) | (n0_6 <<  6));
            t0[10] = WC_OCTET((n0_6 >>  2)               );
            t0[11] = WC_OCTET((n0_6 >> 10) | (n0_7 <<  3));
        #endif
            t0[12] = WC_OCTET((n0_7 >>  5)               );

            /* 10 bits per number.
             * 8 bytes become 10 bytes. (8 * 10 bits = 10 * 8 bits) */
        #if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT <= 2)
            writeUnalignedWord32(t1+0, (n1_0      ) | ((word32)n1_1 << 10) |
                ((word32)n1_2 << 20) | ((word32)n1_3 << 30));
            writeUnalignedWord32(t1+4, (n1_3 >>  2) | ((word32)n1_4 <<  8) |
                ((word32)n1_5 << 18) | ((word32)n1_6 << 28));
        #else
            t1[0] = WC_OCTET(             (n1_0 << 0));
            t1[1] = WC_OCTET((n1_0 >> 8) |  (n1_1 << 2));
            t1[2] = WC_OCTET((n1_1 >> 6) |  (n1_2 << 4));
            t1[3] = WC_OCTET((n1_2 >> 4) |  (n1_3 << 6));
            t1[4] = WC_OCTET((n1_3 >> 2)               );
            t1[5] = WC_OCTET(             (n1_4 << 0));
            t1[6] = WC_OCTET((n1_4 >> 8) |  (n1_5 << 2));
            t1[7] = WC_OCTET((n1_5 >> 6) |  (n1_6 << 4));
        #endif
            t1[8] = WC_OCTET((n1_6 >> 4) |  (n1_7 << 6));
            t1[9] = WC_OCTET((n1_7 >> 2)               );

            /* Move to next place to encode bottom bits to. */
            t0 += MLDSA_D;
            /* Move to next place to encode top bits to. */
            t1 += MLDSA_U;
        }
        /* Next polynomial. */
        t += MLDSA_N;
    }
}
#endif /* !MLDSA_RISCV_VECTOR */

/* Encode t into t0 and t1.
 *
 * @param [in]  t    Vector of polynomials.
 * @param [in]  d    Dimension of vector.
 * @param [out] t0   Buffer to encode bottom part of value of t into.
 * @param [out] t1   Buffer to encode top part of value of t into.
 */
static int mldsa_vec_encode_t0_t1(const sword32* t, byte d, byte* t0,
    byte* t1)
{
    int ret = 0;
#if defined(MLDSA_RISCV_VECTOR)
    {
        unsigned int i;
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        for (i = 0; i < d; i++) {
            mldsa_riscv64_encode_t0(t, t0);
            mldsa_riscv64_encode_t1(t, t1);
            t += MLDSA_N;
            t0 += MLDSA_D * MLDSA_N / 8;
            t1 += MLDSA_U * MLDSA_N / 8;
        }
        RESTORE_VECTOR_REGISTERS();
    }
#elif defined(USE_INTEL_SPEEDUP)
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512_VBMI
    /* vpermb gathers a whole register's encoded bytes, so this needs no
     * polynomial pairing and takes any dimension. */
    if (IS_INTEL_AVX512_VBMI(mldsa_cpuid_flags())) {
        unsigned int i;
        unsigned int e0 = MLDSA_D * MLDSA_N / 8;
        unsigned int e1 = MLDSA_U * MLDSA_N / 8;
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        for (i = 0; i < d; i++) {
            wc_mldsa_encode_t0_t1_avx512_vbmi(t, t0, t1);
            t += MLDSA_N;
            t0 += e0;
            t1 += e1;
        }
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    /* Two polynomials per call; the AVX2 entry takes a whole vector, so an
     * odd dimension stays on it. */
    if (USE_INTEL_AVX512(mldsa_cpuid_flags()) && ((d & 1) == 0)) {
        unsigned int i;
        unsigned int e0 = MLDSA_D * MLDSA_N / 8;
        unsigned int e1 = MLDSA_U * MLDSA_N / 8;
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        for (i = 0; i < d; i += 2) {
            wc_mldsa_encode_t0_t1_x2_avx512(t, t + MLDSA_N, t0, t0 + e0, t1,
                t1 + e1);
            t += 2 * MLDSA_N;
            t0 += 2 * e0;
            t1 += 2 * e1;
        }
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_vec_encode_t0_t1_avx2(t, d, t0, t1);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifndef MLDSA_RISCV_VECTOR
    {
        mldsa_vec_encode_t0_t1_c(t, d, t0, t1);
    }
#endif
    return ret;
}

WOLFSSL_TEST_VIS int wc_mldsa_vec_encode_t0_t1(const sword32* t, byte d,
    byte* t0, byte* t1)
{
    return mldsa_vec_encode_t0_t1(t, d, t0, t1);
}
#endif /* !WOLFSSL_MLDSA_NO_MAKE_KEY */

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || defined(WOLFSSL_MLDSA_CHECK_KEY)
/* Decode bottom D bits of t as t0.
 *
 * FIPS 204 Section 7.2, Algorithm 25 skDecode(sk)
 *   ...
 *   12:     t0[i] <- BitUnpack(wi, 2^(d-1) - 1, 2^(d-1)
 *   ...
 *
 * @param [in]  t0  Encoded values of t0.
 * @param [out] t   Vector of polynomials.
 */
/* Unreferenced when the assembly is in use. */
#if !defined(MLDSA_ASM_DECODE)
static void mldsa_decode_t0_c(const byte* t0, sword32* t)
{
    unsigned int j;

    /* Step 12. Get 13 bits and convert to range (2^(d-1)-1)..2^(d-1). */
    for (j = 0; j < MLDSA_N; j += 8) {
        /* 13 bits used per number.
         * 8 numbers from 13 bytes. (8 * 13 bits = 13 * 8 bits) */
#if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT == 0)
        word32 t32_2 = readUnalignedWord32(t0+8);
    #ifdef WC_64BIT_CPU
        word64 t64 = readUnalignedWord64(t0);
        t[j + 0] = MLDSA_D_MAX_HALF - (sword32)( t64        & 0x1fff);
        t[j + 1] = MLDSA_D_MAX_HALF - (sword32)((t64 >> 13) & 0x1fff);
        t[j + 2] = MLDSA_D_MAX_HALF - (sword32)((t64 >> 26) & 0x1fff);
        t[j + 3] = MLDSA_D_MAX_HALF - (sword32)((t64 >> 39) & 0x1fff);
        t[j + 4] = MLDSA_D_MAX_HALF - (sword32)
                   ((t64 >> 52) | ((t32_2 & 0x0001) << 12));
    #else
        word32 t32_0 = readUnalignedWord32(t0+0);
        word32 t32_1 = readUnalignedWord32(t0+4);
        t[j + 0] = MLDSA_D_MAX_HALF - (sword32)
                    ( t32_0        & 0x1fff);
        t[j + 1] = MLDSA_D_MAX_HALF - (sword32)
                    ((t32_0 >> 13) & 0x1fff);
        t[j + 2] = MLDSA_D_MAX_HALF - (sword32)
                   (( t32_0 >> 26          ) | ((t32_1 & 0x007f) <<  6));
        t[j + 3] = MLDSA_D_MAX_HALF - (sword32)
                    ((t32_1 >>  7) & 0x1fff);
        t[j + 4] = MLDSA_D_MAX_HALF - (sword32)
                   (( t32_1 >> 20          ) | ((t32_2 & 0x0001) << 12));
    #endif
        t[j + 5] = MLDSA_D_MAX_HALF - (sword32)
                    ((t32_2 >>  1) & 0x1fff);
        t[j + 6] = MLDSA_D_MAX_HALF - (sword32)
                    ((t32_2 >> 14) & 0x1fff);
        t[j + 7] = MLDSA_D_MAX_HALF - (sword32)
                   (( t32_2 >> 27          ) | ((word32)t0[12] ) <<  5 );
#else
        /* sword32 cast on the unpacked field: see eta-2 decode - the subtract
         * must be signed/32-bit so a negative t0 sign-extends correctly. */
        t[j + 0] = MLDSA_D_MAX_HALF - (sword32)
                   ((t0[ 0]     ) | (((word16)(t0[ 1] & 0x1f)) <<  8));
        t[j + 1] = MLDSA_D_MAX_HALF - (sword32)
                   ((t0[ 1] >> 5) | (((word16)(t0[ 2]       )) <<  3) |
                                    (((word16)(t0[ 3] & 0x03)) << 11));
        t[j + 2] = MLDSA_D_MAX_HALF - (sword32)
                   ((t0[ 3] >> 2) | (((word16)(t0[ 4] & 0x7f)) <<  6));
        t[j + 3] = MLDSA_D_MAX_HALF - (sword32)
                   ((t0[ 4] >> 7) | (((word16)(t0[ 5]       )) <<  1) |
                                    (((word16)(t0[ 6] & 0x0f)) <<  9));
        t[j + 4] = MLDSA_D_MAX_HALF - (sword32)
                   ((t0[ 6] >> 4) | (((word16)(t0[ 7]       )) <<  4) |
                                    (((word16)(t0[ 8] & 0x01)) << 12));
        t[j + 5] = MLDSA_D_MAX_HALF - (sword32)
                   ((t0[ 8] >> 1) | (((word16)(t0[ 9] & 0x3f)) <<  7));
        t[j + 6] = MLDSA_D_MAX_HALF - (sword32)
                   ((t0[ 9] >> 6) | (((word16)(t0[10]       )) <<  2) |
                                    (((word16)(t0[11] & 0x07)) << 10));
        t[j + 7] = MLDSA_D_MAX_HALF - (sword32)
                   ((t0[11] >> 3) | (((word16)(t0[12]       )) <<  5));
#endif
        /* Move to next place to decode from. */
        t0 += MLDSA_D;
    }
}
#endif /* !MLDSA_ASM_DECODE */

/* Decode bottom D bits of t as t0.
 *
 * @param [in]  t0  Encoded values of t0.
 * @param [out] t   Vector of polynomials.
 */
static int mldsa_decode_t0(const byte* t0, sword32* t)
{
    int ret = 0;
#if defined(MLDSA_ASM_DECODE)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mldsa_decode_t0_neon(t0, t);
        RESTORE_VECTOR_REGISTERS();
    }
#else
#ifdef USE_INTEL_SPEEDUP
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_decode_t0_avx2(t0, t);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_decode_t0_c(t0, t);
    }
#endif /* MLDSA_ASM_DECODE */
    return ret;
}

#if defined(WOLFSSL_MLDSA_CHECK_KEY) || \
    (!defined(WOLFSSL_MLDSA_NO_SIGN) && \
     (defined(WC_MLDSA_CACHE_PRIV_VECTORS) || \
      defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC) || \
      !defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM)))
/* Decode bottom D bits of t as t0.
 *
 * FIPS 204 Section 7.2, Algorithm 25 skDecode(sk)
 *   ...
 *   11: for i from 0 to k - 1 do
 *   12:     t0[i] <- BitUnpack(wi, 2^(d-1) - 1, 2^(d-1)
 *   13: end for
 *   ...
 *
 * @param [in]  t0  Encoded values of t0.
 * @param [in]  d   Dimensions of vector t0.
 * @param [out] t   Vector of polynomials.
 */
static int mldsa_vec_decode_t0(const byte* t0, byte d, sword32* t)
{
    int ret = 0;
    unsigned int i;

    i = 0;
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    /* Two polynomials per call; an odd trailing one falls through. */
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        for (; i + 1 < d; i += 2) {
            wc_mldsa_decode_t0_x2_avx512(t0, t0 + MLDSA_D * MLDSA_N / 8, t,
                t + MLDSA_N);
            t0 += 2 * (MLDSA_D * MLDSA_N / 8);
            t += 2 * MLDSA_N;
        }
        RESTORE_VECTOR_REGISTERS();
    }
#endif
    /* Step 11. For each polynomial of vector. */
    for (; (ret == 0) && (i < d); i++) {
        ret = mldsa_decode_t0(t0, t);
        t0 += MLDSA_D * MLDSA_N / 8;
        /* Next polynomial. */
        t += MLDSA_N;
    }
    return ret;
}
#endif
#endif /* !WOLFSSL_MLDSA_NO_SIGN || WOLFSSL_MLDSA_CHECK_KEY */

#if !defined(WOLFSSL_MLDSA_NO_VERIFY) || \
    defined(WOLFSSL_MLDSA_CHECK_KEY)
/* Decode top bits of t as t1.
 *
 * FIPS 204 Section 7.2, Algorithm 23 pkDecode(pk)
 *   ...
 *   4:     t1[i] <- SimpleBitUnpack(zi, 2^(bitlen(q-1)-d) - 1)
 *   ...
 *
 * @param [in]  t1  Encoded values of t1.
 * @param [out] t   Polynomials.
 */
/* Unreferenced when the assembly is in use. */
#if !defined(MLDSA_ASM_DECODE)
static void mldsa_decode_t1_c(const byte* t1, sword32* t)
{
    unsigned int j;
    /* Step 4. Get 10 bits as a number. */
    for (j = 0; j < MLDSA_N; j += 8) {
        /* 10 bits used per number.
         * 8 numbers from 10 bytes. (8 * 10 bits = 10 * 8 bits) */
#if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT == 0)
    #ifdef WC_64BIT_CPU
        word64 t64 = readUnalignedWord64(t1);
        word16 t16 = readUnalignedWord16(t1 + 8);
        t[j+0] = (sword32)( ( t64                     & 0x03ff) << MLDSA_D);
        t[j+1] = (sword32)( ((t64 >> 10)              & 0x03ff) << MLDSA_D);
        t[j+2] = (sword32)( ((t64 >> 20)              & 0x03ff) << MLDSA_D);
        t[j+3] = (sword32)( ((t64 >> 30)              & 0x03ff) << MLDSA_D);
        t[j+4] = (sword32)( ((t64 >> 40)              & 0x03ff) << MLDSA_D);
        t[j+5] = (sword32)( ((t64 >> 50)              & 0x03ff) << MLDSA_D);
        t[j+6] = (sword32)((((t64 >> 60) |
                             (word64)(t16 << 4))      & 0x03ff) << MLDSA_D);
        t[j+7] = (sword32)( ((t16 >>  6)              & 0x03ff) << MLDSA_D);
    #else
        word32 t32 = readUnalignedWord32(t1);
        t[j + 0] = (sword32)(( t32        & 0x03ff                       ) <<
                   MLDSA_D);
        t[j + 1] = (sword32)(((t32 >> 10) & 0x03ff                       ) <<
                   MLDSA_D);
        t[j + 2] = (sword32)(((t32 >> 20) & 0x03ff                       ) <<
                   MLDSA_D);
        t[j + 3] = (sword32)(((t32 >> 30)          | ((word32)t1[4] << 2)) <<
                   MLDSA_D);
        t32 = readUnalignedWord32(t1 + 5);
        t[j + 4] = (sword32)(( t32        & 0x03ff                       ) <<
                   MLDSA_D);
        t[j + 5] = (sword32)(((t32 >> 10) & 0x03ff                       ) <<
                   MLDSA_D);
        t[j + 6] = (sword32)(((t32 >> 20) & 0x03ff                       ) <<
                   MLDSA_D);
        t[j + 7] = (sword32)(((t32 >> 30)          | ((word32)t1[9] << 2)) <<
                   MLDSA_D);
    #endif
#else
        t[j + 0] = (sword32)((t1[0] >> 0) | (((word16)(t1[1] & 0x03)) << 8))
                   << MLDSA_D;
        t[j + 1] = (sword32)((t1[1] >> 2) | (((word16)(t1[2] & 0x0f)) << 6))
                   << MLDSA_D;
        t[j + 2] = (sword32)((t1[2] >> 4) | (((word16)(t1[3] & 0x3f)) << 4))
                   << MLDSA_D;
        t[j + 3] = (sword32)((t1[3] >> 6) | (((word16)(t1[4]       )) << 2))
                   << MLDSA_D;
        t[j + 4] = (sword32)((t1[5] >> 0) | (((word16)(t1[6] & 0x03)) << 8))
                   << MLDSA_D;
        t[j + 5] = (sword32)((t1[6] >> 2) | (((word16)(t1[7] & 0x0f)) << 6))
                   << MLDSA_D;
        t[j + 6] = (sword32)((t1[7] >> 4) | (((word16)(t1[8] & 0x3f)) << 4))
                   << MLDSA_D;
        t[j + 7] = (sword32)((t1[8] >> 6) | (((word16)(t1[9]       )) << 2))
                   << MLDSA_D;
#endif
        /* Move to next place to decode from. */
        t1 += MLDSA_U;
    }
}
#endif /* !MLDSA_ASM_DECODE */

/* Decode top bits of t as t1.
 *
 * FIPS 204 Section 7.2, Algorithm 23 pkDecode(pk)
 *   ...
 *   4:     t1[i] <- SimpleBitUnpack(zi, 2^(bitlen(q-1)-d) - 1)
 *   ...
 *
 * @param [in]  t1  Encoded values of t1.
 * @param [out] t   Polynomials.
 */
static int mldsa_decode_t1(const byte* t1, sword32* t)
{
    int ret = 0;
#if defined(MLDSA_ASM_DECODE)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mldsa_decode_t1_neon(t1, t);
        RESTORE_VECTOR_REGISTERS();
    }
#else
#ifdef USE_INTEL_SPEEDUP
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_decode_t1_avx2(t1, t);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_decode_t1_c(t1, t);
    }
#endif /* MLDSA_ASM_DECODE */
    return ret;
}
#endif

#if (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
     (!defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM) || \
      defined(WC_MLDSA_CACHE_PUB_VECTORS))) || \
    defined(WOLFSSL_MLDSA_CHECK_KEY)
/* Decode top bits of t as t1.
 *
 * FIPS 204 Section 7.2, Algorithm 23 pkDecode(pk)
 *   ...
 *   3: for i from 0 to k - 1 do
 *   4:     t1[i] <- SimpleBitUnpack(zi, 2^(bitlen(q-1)-d) - 1)
 *   5: end for
 *   ...
 *
 * @param [in]  t1  Encoded values of t1.
 * @param [in]  d   Dimensions of vector t1.
 * @param [out] t   Vector of polynomials.
 */
static int mldsa_vec_decode_t1(const byte* t1, byte d, sword32* t)
{
    int ret = 0;
    unsigned int i;

    i = 0;
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    /* Two polynomials per call; an odd trailing one falls through. */
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        for (; i + 1 < d; i += 2) {
            wc_mldsa_decode_t1_x2_avx512(t1, t1 + MLDSA_U * MLDSA_N / 8, t,
                t + MLDSA_N);
            t1 += 2 * (MLDSA_U * MLDSA_N / 8);
            t += 2 * MLDSA_N;
        }
        RESTORE_VECTOR_REGISTERS();
    }
#endif
    /* Step 3. For each polynomial of vector. */
    for (; (ret == 0) && (i < d); i++) {
        ret = mldsa_decode_t1(t1, t);
        /* Next polynomial. */
        t1 += MLDSA_U * MLDSA_N / 8;
        t += MLDSA_N;
    }
    return ret;
}
#endif

#ifndef WOLFSSL_MLDSA_NO_SIGN

#ifndef WOLFSSL_NO_ML_DSA_44
/* Encode z with range of -(GAMMA1-1)...GAMMA1
 *
 * FIPS 204 Section 7.2, Algorithm 26 sigEncode(c_tilde, z, h)
 *   ...
 *   3:     sigma <- sigma || BitPack(z[i], GAMMA1 - 1, GAMMA1)
 *   ...
 *
 * @param [in]  z     Polynomial to encode.
 * @param [out] s     Buffer to encode into.
 */
/* Unreferenced when the assembly is in use. */
#if !defined(MLDSA_ASM_ENCODE)
static void mldsa_encode_gamma1_17_bits_c(const sword32* z, byte* s)
{
    unsigned int j;

    /* Step 3. Get 18 bits as a number. */
    for (j = 0; j < MLDSA_N; j += 4) {
        word32 z0 = (word32)(MLDSA_GAMMA1_17 - z[j + 0]);
        word32 z1 = (word32)(MLDSA_GAMMA1_17 - z[j + 1]);
        word32 z2 = (word32)(MLDSA_GAMMA1_17 - z[j + 2]);
        word32 z3 = (word32)(MLDSA_GAMMA1_17 - z[j + 3]);

        /* 18 bits per number.
         * 8 numbers become 9 bytes. (8 * 9 bits = 9 * 8 bits) */
#if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT == 0)
    #ifdef WC_64BIT_CPU
        writeUnalignedWord64(s,            z0        | ((word64)z1 << 18) |
                                  ((word64)z2 << 36) | ((word64)z3 << 54));
    #else
        writeUnalignedWord32(s+0, z0        | (z1 << 18)             );
        writeUnalignedWord32(s+4, (z1 >> 14) | (z2 <<  4) | (z3 << 22));
    #endif
#else
        s[0] = WC_OCTET( z0                   );
        s[1] = WC_OCTET( z0 >>  8             );
        s[2] = WC_OCTET((z0 >> 16) | (z1 << 2));
        s[3] = WC_OCTET( z1 >>  6             );
        s[4] = WC_OCTET((z1 >> 14) | (z2 << 4));
        s[5] = WC_OCTET( z2 >>  4             );
        s[6] = WC_OCTET((z2 >> 12) | (z3 << 6));
        s[7] = WC_OCTET( z3 >>  2             );
#endif
        s[8] = WC_OCTET( z3 >> 10             );
        /* Move to next place to encode to. */
        s += MLDSA_GAMMA1_17_ENC_BITS / 2;
    }
}
#endif /* !MLDSA_ASM_ENCODE */

/* Encode z with range of -(GAMMA1-1)...GAMMA1
 *
 * @param [in]  z     Polynomial to encode.
 * @param [out] s     Buffer to encode into.
 */
static int mldsa_encode_gamma1_17_bits(const sword32* z, byte* s)
{
    int ret = 0;
#if defined(MLDSA_ASM_ENCODE)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mldsa_encode_gamma1_17_neon(z, s);
        RESTORE_VECTOR_REGISTERS();
    }
#else
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_encode_gamma1_17_avx512(z, s);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifdef USE_INTEL_SPEEDUP
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_encode_gamma1_17_avx2(z, s);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_encode_gamma1_17_bits_c(z, s);
    }
#endif /* MLDSA_ASM_ENCODE */
    return ret;
}
#endif
#if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
/* Encode z with range of -(GAMMA1-1)...GAMMA1
 *
 * FIPS 204 Section 7.2, Algorithm 26 sigEncode(c_tilde, z, h)
 *   ...
 *   3:     sigma <- sigma || BitPack(z[i], GAMMA1 - 1, GAMMA1)
 *   ...
 *
 * @param [in]  z     Polynomial to encode.
 * @param [out] s     Buffer to encode into.
 */
/* Unreferenced when the assembly is in use. */
#if !defined(MLDSA_ASM_ENCODE)
static void mldsa_encode_gamma1_19_bits_c(const sword32* z, byte* s)
{
    unsigned int j;

    /* Step 3. Get 20 bits as a number. */
    for (j = 0; j < MLDSA_N; j += 4) {
        word32 z0 = (word32)(MLDSA_GAMMA1_19 - z[j + 0]);
        word32 z1 = (word32)(MLDSA_GAMMA1_19 - z[j + 1]);
        word32 z2 = (word32)(MLDSA_GAMMA1_19 - z[j + 2]);
        word32 z3 = (word32)(MLDSA_GAMMA1_19 - z[j + 3]);

        /* 20 bits per number.
         * 4 numbers become 10 bytes. (4 * 20 bits = 10 * 8 bits) */
#if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT <= 2)
    #ifdef WC_64BIT_CPU
        writeUnalignedWord64(s,     (word64)z0        | ((word64)z1 << 20) |
                                   ((word64)z2 << 40) | ((word64)z3 << 60));
    #else
        writeUnalignedWord32(s+0, (word32)( z0        | (z1 << 20)             ));
        writeUnalignedWord32(s+4, (word32)((z1 >> 12) | (z2 <<  8) | (z3 << 28)));
    #endif
        writeUnalignedWord16(s+8, (word16)(z3 >> 4));
#else
        s[0] = WC_OCTET( z0                    );
        s[1] = WC_OCTET((z0 >>  8)             );
        s[2] = WC_OCTET((z0 >> 16) | (z1 << 4));
        s[3] = WC_OCTET((z1 >>  4)             );
        s[4] = WC_OCTET((z1 >> 12)             );
        s[5] = WC_OCTET( z2                    );
        s[6] = WC_OCTET((z2 >>  8)             );
        s[7] = WC_OCTET((z2 >> 16) | (z3 << 4));
        s[8] = WC_OCTET((z3 >>  4)             );
        s[9] = WC_OCTET((z3 >> 12)             );
#endif
        /* Move to next place to encode to. */
        s += MLDSA_GAMMA1_19_ENC_BITS / 2;
    }
}
#endif /* !MLDSA_ASM_ENCODE */

/* Encode z with range of -(GAMMA1-1)...GAMMA1
 *
 * @param [in]  z     Polynomial to encode.
 * @param [out] s     Buffer to encode into.
 */
static int mldsa_encode_gamma1_19_bits(const sword32* z, byte* s)
{
    int ret = 0;
#if defined(MLDSA_ASM_ENCODE)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mldsa_encode_gamma1_19_neon(z, s);
        RESTORE_VECTOR_REGISTERS();
    }
#else
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_encode_gamma1_19_avx512(z, s);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifdef USE_INTEL_SPEEDUP
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_encode_gamma1_19_avx2(z, s);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_encode_gamma1_19_bits_c(z, s);
    }
#endif /* MLDSA_ASM_ENCODE */
    return ret;
}
#endif

#ifndef WOLFSSL_MLDSA_SIGN_SMALL_MEM
/* Encode z with range of -(GAMMA1-1)...GAMMA1
 *
 * FIPS 204 Section 7.2, Algorithm 26 sigEncode(c_tilde, z, h)
 *   ...
 *   2: for i form 0 to l - 1 do
 *   3:     sigma <- sigma || BitPack(z[i], GAMMA1 - 1, GAMMA1)
 *   4: end for
 *   ...
 *
 * @param [in]  z     Vector of polynomials to encode.
 * @param [in]  l     Dimension of vector.
 * @param [in]  bits  Number of bits used in encoding - GAMMA1 bits.
 * @param [out] s     Buffer to encode into.
 */
static int mldsa_vec_encode_gamma1(const sword32* z, byte l, int bits,
    byte* s)
{
    int ret = 0;
    unsigned int i;

    (void)l;

#ifndef WOLFSSL_NO_ML_DSA_44
    if (bits == MLDSA_GAMMA1_BITS_17) {
        /* No AVX512 pair loop here: the gamma1 encoders pack a whole
         * polynomial per call, so the dispatch is inside the per-polynomial
         * function. */
        /* Step 2. For each polynomial of vector. */
        for (i = 0; (ret == 0) && (i < PARAMS_ML_DSA_44_L); i++) {
            ret = mldsa_encode_gamma1_17_bits(z, s);
            /* Move to next place to encode to. */
            s += MLDSA_GAMMA1_17_ENC_BITS / 2 * MLDSA_N / 4;
            /* Next polynomial. */
            z += MLDSA_N;
        }
    }
#endif
#if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
    if (bits == MLDSA_GAMMA1_BITS_19) {
        unsigned int e = MLDSA_GAMMA1_19_ENC_BITS / 2 * MLDSA_N / 4;
        /* Step 2. For each polynomial of vector. */
        for (i = 0; (ret == 0) && (i < l); i++) {
            ret = mldsa_encode_gamma1_19_bits(z, s);
            /* Move to next place to encode to. */
            s += e;
            /* Next polynomial. */
            z += MLDSA_N;
        }
    }
#endif
    return ret;
}
#endif /* WOLFSSL_MLDSA_SIGN_SMALL_MEM */

#endif /* !WOLFSSL_MLDSA_NO_SIGN */

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || !defined(WOLFSSL_MLDSA_NO_VERIFY)
/* Decode polynomial with range -(GAMMA1-1)..GAMMA1.
 *
 * FIPS 204 Section 7.2, Algorithm 27 sigDecode(sigma)
 *   ...
 *   4:     z[i] <- BitUnpack(xi, GAMMA1 - 1, GAMMA1)
 *   ...
 *
 * @param [in]  s     Encoded values of z.
 * @param [in]  bits  Number of bits used in encoding - GAMMA1 bits.
 * @param [out] z     Polynomial to fill.
 */
/* Unreferenced when the assembly is in use. */
#if !defined(MLDSA_ASM_DECODE)
static void mldsa_decode_gamma1_c(const byte* s, int bits, sword32* z)
{
    unsigned int i;

#ifndef WOLFSSL_NO_ML_DSA_44
    if (bits == MLDSA_GAMMA1_BITS_17) {
#if defined(WOLFSSL_MLDSA_NO_LARGE_CODE) || defined(WOLFSSL_MLDSA_SMALL)
        /* Step 4: Get 18 bits as a number. */
        for (i = 0; i < MLDSA_N; i += 4) {
            /* 18 bits per number.
             * 4 numbers from 9 bytes. (4 * 18 bits = 9 * 8 bits) */
    #if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT == 0)
        #ifdef WC_64BIT_CPU
            word64 s64_0 = readUnalignedWord64(s+0);
            z[i+0] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ( s64_0        & 0x3ffff                   ));
            z[i+1] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s64_0 >> 18) & 0x3ffff                   ));
            z[i+2] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s64_0 >> 36) & 0x3ffff                   ));
            z[i+3] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s64_0 >> 54) | (((word32)s[8])     << 10)));
        #else
            word32 s32_0 = readUnalignedWord32(s+0);
            word32 s32_1 = readUnalignedWord32(s+4);
            z[i+0] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ( s32_0        & 0x3ffff                    ));
            z[i+1] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s32_0 >> 18) | (((s32_1 & 0x0000f) << 14))));
            z[i+2] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s32_1 >>  4) & 0x3ffff                    ));
            z[i+3] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s32_1 >> 22) | (((word32)s[8])     << 10 )));
        #endif
    #else
            z[i+0] = MLDSA_GAMMA1_17 -
                     ( (sword32)s[ 0]       | (((sword32)s[ 1] << 8) |
                      (sword32)(s[ 2] & 0x03) << 16));
            z[i+1] = MLDSA_GAMMA1_17 -
                     (((sword32)s[ 2] >> 2) | (((sword32)s[ 3] << 6) |
                      (sword32)(s[ 4] & 0x0f) << 14));
            z[i+2] = MLDSA_GAMMA1_17 -
                     (((sword32)s[ 4] >> 4) | (((sword32)s[ 5] << 4) |
                      (sword32)(s[ 6] & 0x3f) << 12));
            z[i+3] = MLDSA_GAMMA1_17 -
                     (((sword32)s[ 6] >> 6) | (((sword32)s[ 7] << 2) |
                      ((sword32)s[ 8]       ) << 10));
    #endif
            /* Move to next place to decode from. */
            s += MLDSA_GAMMA1_17_ENC_BITS / 2;
        }
#else
        /* Step 4: Get 18 bits as a number. */
        for (i = 0; i < MLDSA_N; i += 8) {
            /* 18 bits per number.
             * 8 numbers from 9 bytes. (8 * 18 bits = 18 * 8 bits) */
    #if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT == 0)
        #ifdef WC_64BIT_CPU
            word64 s64_0 = readUnalignedWord64(s+0);
            word64 s64_1 = readUnalignedWord64(s+9);
            z[i+0] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ( s64_0        & 0x3ffff                   ));
            z[i+1] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s64_0 >> 18) & 0x3ffff                   ));
            z[i+2] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s64_0 >> 36) & 0x3ffff                   ));
            z[i+3] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s64_0 >> 54) | (((word32)s[8])     << 10)));
            z[i+4] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ( s64_1        & 0x3ffff                   ));
            z[i+5] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s64_1 >> 18) & 0x3ffff                   ));
            z[i+6] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s64_1 >> 36) & 0x3ffff                   ));
            z[i+7] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s64_1 >> 54) | (((word32)s[17])    << 10)));
        #else
            word32 s32_0 = readUnalignedWord32(s+ 0);
            word32 s32_1 = readUnalignedWord32(s+ 4);
            word32 s32_2 = readUnalignedWord32(s+ 9);
            word32 s32_3 = readUnalignedWord32(s+13);
            z[i+0] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ( s32_0        & 0x3ffff                    ));
            z[i+1] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s32_0 >> 18) | (((s32_1 & 0x0000f) << 14))));
            z[i+2] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s32_1 >>  4) & 0x3ffff                    ));
            z[i+3] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s32_1 >> 22) | (((word32)s[8])     << 10 )));
            z[i+4] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ( s32_2        & 0x3ffff                    ));
            z[i+5] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s32_2 >> 18) | (((s32_3 & 0x0000f) << 14))));
            z[i+6] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s32_3 >>  4) & 0x3ffff                    ));
            z[i+7] = (sword32)((word32)MLDSA_GAMMA1_17 -
                               ((s32_3 >> 22) | (((word32)s[17])    << 10 )));
        #endif
    #else
            z[i+0] = (sword32)((word32)MLDSA_GAMMA1_17 - (word32)
                               ( (sword32)s[ 0]       | (((sword32)s[ 1] << 8) |
                                ((sword32)s[ 2] & 0x03) << 16)));
            z[i+1] = (sword32)((word32)MLDSA_GAMMA1_17 - (word32)
                               (((sword32)s[ 2] >> 2) | (((sword32)s[ 3] << 6) |
                                ((sword32)s[ 4] & 0x0f) << 14)));
            z[i+2] = (sword32)((word32)MLDSA_GAMMA1_17 - (word32)
                               (((sword32)s[ 4] >> 4) | (((sword32)s[ 5] << 4) |
                                ((sword32)s[ 6] & 0x3f) << 12)));
            z[i+3] = (sword32)((word32)MLDSA_GAMMA1_17 - (word32)
                               (((sword32)s[ 6] >> 6) | (((sword32)s[ 7] << 2) |
                                ((sword32)s[ 8]       ) << 10)));
            z[i+4] = (sword32)((word32)MLDSA_GAMMA1_17 - (word32)
                               ( (sword32)s[ 9]       | (((sword32)s[10] << 8) |
                                ((sword32)s[11] & 0x03) << 16)));
            z[i+5] = (sword32)((word32)MLDSA_GAMMA1_17 - (word32)
                               (((sword32)s[11] >> 2) | (((sword32)s[12] << 6) |
                                ((sword32)s[13] & 0x0f) << 14)));
            z[i+6] = (sword32)((word32)MLDSA_GAMMA1_17 - (word32)
                               (((sword32)s[13] >> 4) | (((sword32)s[14] << 4) |
                                ((sword32)s[15] & 0x3f) << 12)));
            z[i+7] = (sword32)((word32)MLDSA_GAMMA1_17 - (word32)
                               (((sword32)s[15] >> 6) | (((sword32)s[16] << 2) |
                                ((sword32)s[17]       ) << 10)));
    #endif
            /* Move to next place to decode from. */
            s += MLDSA_GAMMA1_17_ENC_BITS;
        }
#endif
    }
#endif
#if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
    if (bits == MLDSA_GAMMA1_BITS_19) {
#if defined(WOLFSSL_MLDSA_NO_LARGE_CODE) || defined(WOLFSSL_MLDSA_SMALL)
        /* Step 4: Get 20 bits as a number. */
        for (i = 0; i < MLDSA_N; i += 4) {
            /* 20 bits per number.
             * 4 numbers from 10 bytes. (4 * 20 bits = 10 * 8 bits) */
    #if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT <= 2)
            word16 s16_0 = readUnalignedWord16(s + 8);
        #ifdef WC_64BIT_CPU
            word64 s64_0 = readUnalignedWord64(s);
            z[i+0] = MLDSA_GAMMA1_19 - ((sword32)( s64_0        & 0xfffff));
            z[i+1] = MLDSA_GAMMA1_19 - ((sword32)((s64_0 >> 20) & 0xfffff));
            z[i+2] = MLDSA_GAMMA1_19 - ((sword32)((s64_0 >> 40) & 0xfffff));
            z[i+3] = MLDSA_GAMMA1_19 - ((sword32)((s64_0 >> 60) & 0xfffff) |
                                            ((sword32) s16_0 <<  4));
        #else
            word32 s32_0 = readUnalignedWord32(s+0);
            word32 s32_1 = readUnalignedWord32(s+4);
            z[i+0] = MLDSA_GAMMA1_19 - (sword32)(  s32_0       & 0xfffff);
            z[i+1] = MLDSA_GAMMA1_19 - (sword32)(( s32_0            >> 20) |
                                                     ((s32_1 & 0x000ff) << 12));
            z[i+2] = MLDSA_GAMMA1_19 - (sword32)( (s32_1 >>  8) & 0xfffff);
            z[i+3] = MLDSA_GAMMA1_19 - (sword32)(( s32_1            >> 28) |
                                                     ((word32)s16_0     <<  4));
        #endif
    #else
            z[i+0] = MLDSA_GAMMA1_19 -
                     ( (sword32)s[0]       | ((sword32)s[1] << 8) |
                     (((sword32)s[2] & 0x0f) << 16));
            z[i+1] = MLDSA_GAMMA1_19 -
                     (((sword32)s[2] >> 4) | ((sword32)s[3] << 4) |
                     (((sword32)s[4]       ) << 12));
            z[i+2] = MLDSA_GAMMA1_19 -
                     ( (sword32)s[5]       | ((sword32)s[6] << 8) |
                     (((sword32)s[7] & 0x0f) << 16));
            z[i+3] = MLDSA_GAMMA1_19 -
                     (((sword32)s[7] >> 4) | ((sword32)s[8] << 4) |
                     (((sword32)s[9]       ) << 12));
    #endif
            /* Move to next place to decode from. */
            s += MLDSA_GAMMA1_19_ENC_BITS / 2;
        }
#else
        /* Step 4: Get 20 bits as a number. */
        for (i = 0; i < MLDSA_N; i += 8) {
            /* 20 bits per number.
             * 8 numbers from 20 bytes. (8 * 20 bits = 20 * 8 bits) */
    #if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT <= 2)
            word16 s16_0 = readUnalignedWord16(s + 8);
            word16 s16_1 = readUnalignedWord16(s + 18);
        #ifdef WC_64BIT_CPU
            word64 s64_0 = readUnalignedWord64(s+0);
            word64 s64_1 = readUnalignedWord64(s+10);
            z[i+0] = MLDSA_GAMMA1_19 -
                     ((sword32)(  s64_0        & 0xfffff))   ;
            z[i+1] = MLDSA_GAMMA1_19 -
                     ((sword32)( (s64_0 >> 20) & 0xfffff))   ;
            z[i+2] = MLDSA_GAMMA1_19 -
                     ((sword32)( (s64_0 >> 40) & 0xfffff))   ;
            z[i+3] = MLDSA_GAMMA1_19 -
                     ((sword32)(((s64_0 >> 60) & 0xfffff))   |
                      ((sword32)s16_0      <<  4));
            z[i+4] = MLDSA_GAMMA1_19 -
                     ((sword32)(  s64_1        & 0xfffff))   ;
            z[i+5] = MLDSA_GAMMA1_19 -
                     ((sword32)( (s64_1 >> 20) & 0xfffff))   ;
            z[i+6] = MLDSA_GAMMA1_19 -
                     ((sword32)( (s64_1 >> 40) & 0xfffff))   ;
            z[i+7] = MLDSA_GAMMA1_19 -
                     ((sword32)(((s64_1 >> 60) & 0xfffff))   |
                      ((sword32)s16_1      <<  4));
        #else
            word32 s32_0 = readUnalignedWord32(s+ 0);
            word32 s32_1 = readUnalignedWord32(s+ 4);
            word32 s32_2 = readUnalignedWord32(s+10);
            word32 s32_3 = readUnalignedWord32(s+14);
            z[i+0] = MLDSA_GAMMA1_19 - (sword32)(  s32_0       & 0xfffff);
            z[i+1] = MLDSA_GAMMA1_19 - (sword32)(( s32_0            >> 20) |
                                                     ((s32_1 & 0x000ff) << 12));
            z[i+2] = MLDSA_GAMMA1_19 - (sword32)( (s32_1 >>  8) & 0xfffff);
            z[i+3] = MLDSA_GAMMA1_19 - (sword32)(( s32_1            >> 28) |
                                                     ((word32)s16_0     <<  4));
            z[i+4] = MLDSA_GAMMA1_19 - (sword32)(  s32_2       & 0xfffff);
            z[i+5] = MLDSA_GAMMA1_19 - (sword32)(( s32_2            >> 20) |
                                                     ((s32_3 & 0x000ff) << 12));
            z[i+6] = MLDSA_GAMMA1_19 - (sword32)( (s32_3 >>  8) & 0xfffff);
            z[i+7] = MLDSA_GAMMA1_19 - (sword32)(( s32_3            >> 28) |
                                                     ((word32)s16_1     <<  4));
        #endif
    #else
            z[i+0] = MLDSA_GAMMA1_19 -
                     (  (sword32)s[ 0]       |
                      ( (sword32)s[ 1] << 8) |
                      (((sword32)s[ 2] & 0x0f) << 16));
            z[i+1] = MLDSA_GAMMA1_19 -
                     (((sword32)s[ 2] >> 4) |
                      ( (sword32)s[ 3] << 4) |
                      (((sword32)s[ 4]       ) << 12));
            z[i+2] = MLDSA_GAMMA1_19 -
                     (  (sword32)s[ 5]       |
                      ( (sword32)s[ 6] << 8) |
                      (((sword32)s[ 7] & 0x0f) << 16));
            z[i+3] = MLDSA_GAMMA1_19 -
                     ( ((sword32)s[ 7] >> 4) |
                      ( (sword32)s[ 8] << 4) |
                      (((sword32)s[ 9]       ) << 12));
            z[i+4] = MLDSA_GAMMA1_19 -
                     (  (sword32)s[10]       |
                      ( (sword32)s[11] << 8) |
                      (((sword32)s[12] & 0x0f) << 16));
            z[i+5] = MLDSA_GAMMA1_19 -
                     ( ((sword32)s[12] >> 4) |
                      ( (sword32)s[13] << 4) |
                      (((sword32)s[14]       ) << 12));
            z[i+6] = MLDSA_GAMMA1_19 -
                     (  (sword32)s[15]       |
                      ( (sword32)s[16] << 8) |
                      (((sword32)s[17] & 0x0f) << 16));
            z[i+7] = MLDSA_GAMMA1_19 -
                     ( ((sword32)s[17] >> 4) |
                      ( (sword32)s[18] << 4) |
                      (((sword32)s[19]       ) << 12));
    #endif
            /* Move to next place to decode from. */
            s += MLDSA_GAMMA1_19_ENC_BITS;
        }
#endif
    }
#endif
}
#endif /* !MLDSA_ASM_DECODE */

/* Decode polynomial with range -(GAMMA1-1)..GAMMA1.
 *
 * @param [in]  s     Encoded values of z.
 * @param [in]  bits  Number of bits used in encoding - GAMMA1 bits.
 * @param [out] z     Polynomial to fill.
 */
static int mldsa_decode_gamma1(const byte* s, int bits, sword32* z)
{
    int ret = 0;
#if defined(MLDSA_ASM_DECODE)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        if (bits == MLDSA_GAMMA1_BITS_17) {
            mldsa_decode_gamma1_17_neon(s, z);
        }
        else {
            mldsa_decode_gamma1_19_neon(s, z);
        }
        RESTORE_VECTOR_REGISTERS();
    }
#else
#ifdef USE_INTEL_SPEEDUP
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        if (bits == MLDSA_GAMMA1_BITS_17) {
            wc_mldsa_decode_gamma1_17_avx2(s, z);
        }
        else {
            wc_mldsa_decode_gamma1_19_avx2(s, z);
        }
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_decode_gamma1_c(s, bits, z);
    }
#endif /* MLDSA_ASM_DECODE */
    return ret;
}
#endif

#ifndef WOLFSSL_MLDSA_NO_VERIFY
/* Decode polynomial with range -(GAMMA1-1)..GAMMA1.
 *
 * FIPS 204 Section 7.2, Algorithm 27 sigDecode(sigma)
 *   ...
 *   3: for i from 0 to l - 1 do
 *   4:     z[i] <- BitUnpack(xi, GAMMA1 - 1, GAMMA1)
 *   5: end for
 *   ...
 *
 * @param [in]  x  Encoded values of t0.
 * @param [in]  l  Dimensions of vector z.
 * @param [in]  bits  Number of bits used in encoding - GAMMA1 bits.
 * @param [out] z  Vector of polynomials.
 */
#ifndef WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM
/* The smallest-mem verify streams z one polynomial at a time with
 * mldsa_decode_gamma1() directly, so the whole-vector wrapper is unused. */
static int mldsa_vec_decode_gamma1(const byte* x, byte l, int bits,
    sword32* z)
{
    int ret = 0;
    unsigned int i;

    unsigned int e = MLDSA_N / 8 * (unsigned int)(bits + 1);

    i = 0;
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    /* Two polynomials per call; an odd trailing one falls through. */
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        for (; i + 1 < l; i += 2) {
            if (bits == MLDSA_GAMMA1_BITS_17) {
                wc_mldsa_decode_gamma1_17_x2_avx512(x, x + e, z, z + MLDSA_N);
            }
            else {
                wc_mldsa_decode_gamma1_19_x2_avx512(x, x + e, z, z + MLDSA_N);
            }
            x += 2 * e;
            z += 2 * MLDSA_N;
        }
        RESTORE_VECTOR_REGISTERS();
    }
#endif
    /* Step 3: For each polynomial of vector. */
    for (; (ret == 0) && (i < l); i++) {
        /* Step 4: Unpack a polynomial. */
        ret = mldsa_decode_gamma1(x, bits, z);
        /* Move pointers on to next polynomial. */
        x += e;
        z += MLDSA_N;
    }
    return ret;
}
#endif /* !WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM */
#endif

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || !defined(WOLFSSL_MLDSA_NO_VERIFY)
#ifndef WOLFSSL_NO_ML_DSA_44
/* Encode w1 with range of 0..((q-1)/(2*GAMMA2)-1).
 *
 * FIPS 204 Section 7.2, Algorithm 28 w1Encode(w1)
 *   ...
 *   3:     w1_tilde <- w1_tilde ||
 *                      ByteToBits(SimpleBitPack(w1[i], (q-1)/(2*GAMMA2)-1))
 *   ...
 *
 * @param [in]  w1      Vector of polynomials to encode.
 * @param [out] w1e     Buffer to encode into.
 */
/* Unreferenced when the assembly is in use. */
#if !defined(MLDSA_ASM_ENCODE)
static void mldsa_encode_w1_88_c(const sword32* w1, byte* w1e)
{
    unsigned int j;

    /* Step 3: Encode a polynomial values 6 bits at a time. */
    for (j = 0; j < MLDSA_N; j += 16) {
        /* 6 bits per number.
         * 16 numbers in 12 bytes. (16 * 6 bits = 12 * 8 bits) */
#if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT <= 4)
        writeUnalignedWord32(w1e+0, (word32)( (word32)w1[j+ 0]        |
                            ((word32)w1[j+ 1] <<  6) |
                            ((word32)w1[j+ 2] << 12) |
                            ((word32)w1[j+ 3] << 18) |
                            ((word32)w1[j+ 4] << 24) |
                            ((word32)w1[j+ 5] << 30)));
        writeUnalignedWord32(w1e+4, (word32)(((word32)w1[j+ 5] >>  2) |
                            ((word32)w1[j+ 6] <<  4) |
                            ((word32)w1[j+ 7] << 10) |
                            ((word32)w1[j+ 8] << 16) |
                            ((word32)w1[j+ 9] << 22) |
                            ((word32)w1[j+10] << 28)));
        writeUnalignedWord32(w1e+8, (word32)(((word32)w1[j+10] >>  4) |
                            ((word32)w1[j+11] <<  2) |
                            ((word32)w1[j+12] <<  8) |
                            ((word32)w1[j+13] << 14) |
                            ((word32)w1[j+14] << 20) |
                            ((word32)w1[j+15] << 26)));
#else
        /* 6-bit values: a shifted operand reaches 43 << 6 = 2752, which a
         * (byte) cast does not reduce to an octet where CHAR_BIT != 8.  The
         * 4-bit packer below cannot exceed an octet and needs no mask. */
        w1e[ 0] = WC_OCTET( w1[j+ 0]       | (w1[j+ 1] << 6));
        w1e[ 1] = WC_OCTET((w1[j+ 1] >> 2) | (w1[j+ 2] << 4));
        w1e[ 2] = WC_OCTET((w1[j+ 2] >> 4) | (w1[j+ 3] << 2));
        w1e[ 3] = WC_OCTET( w1[j+ 4]       | (w1[j+ 5] << 6));
        w1e[ 4] = WC_OCTET((w1[j+ 5] >> 2) | (w1[j+ 6] << 4));
        w1e[ 5] = WC_OCTET((w1[j+ 6] >> 4) | (w1[j+ 7] << 2));
        w1e[ 6] = WC_OCTET( w1[j+ 8]       | (w1[j+ 9] << 6));
        w1e[ 7] = WC_OCTET((w1[j+ 9] >> 2) | (w1[j+10] << 4));
        w1e[ 8] = WC_OCTET((w1[j+10] >> 4) | (w1[j+11] << 2));
        w1e[ 9] = WC_OCTET( w1[j+12]       | (w1[j+13] << 6));
        w1e[10] = WC_OCTET((w1[j+13] >> 2) | (w1[j+14] << 4));
        w1e[11] = WC_OCTET((w1[j+14] >> 4) | (w1[j+15] << 2));
#endif
        /* Move to next place to encode to. */
        w1e += MLDSA_Q_HI_88_ENC_BITS * 2;
    }
}
#endif /* !MLDSA_ASM_ENCODE */

/* Encode w1 with range of 0..((q-1)/(2*GAMMA2)-1).
 *
 * @param [in]  w1      Vector of polynomials to encode.
 * @param [out] w1e     Buffer to encode into.
 */
static int mldsa_encode_w1_88(const sword32* w1, byte* w1e)
{
    int ret = 0;
#if defined(MLDSA_ASM_ENCODE)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mldsa_encode_w1_88_neon(w1, w1e);
        RESTORE_VECTOR_REGISTERS();
    }
#else
#ifdef USE_INTEL_SPEEDUP
    /* Tests call this without wc_MlDsaKey_Init. */
    cpuid_get_flags_ex(&cpuid_flags);
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_encode_w1_88_avx2(w1, w1e);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_encode_w1_88_c(w1, w1e);
    }
#endif /* MLDSA_ASM_ENCODE */
    return ret;
}

WOLFSSL_TEST_VIS int wc_mldsa_encode_w1_88(const sword32* w1, byte* w1e)
{
    return mldsa_encode_w1_88(w1, w1e);
}
#endif /* !WOLFSSL_NO_ML_DSA_44 */

#if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
/* Encode w1 with range of 0..((q-1)/(2*GAMMA2)-1).
 *
 * FIPS 204 Section 7.2, Algorithm 28 w1Encode(w1)
 *   ...
 *   3:     w1_tilde <- w1_tilde ||
 *                      ByteToBits(SimpleBitPack(w1[i], (q-1)/(2*GAMMA2)-1))
 *   ...
 *
 * @param [in]  w1      Vector of polynomials to encode.
 * @param [out] w1e     Buffer to encode into.
 */
/* Unreferenced when the assembly is in use. */
#if !defined(MLDSA_ASM_ENCODE)
static void mldsa_encode_w1_32_c(const sword32* w1, byte* w1e)
{
    unsigned int j;

    /* Step 3: Encode a polynomial values 4 bits at a time. */
    for (j = 0; j < MLDSA_N; j += 16) {
        /* 4 bits per number.
         * 16 numbers in 8 bytes. (16 * 4 bits = 8 * 8 bits) */
#if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT <= 8)
        writeUnalignedWord32(w1e+0, (word32)(((word32)w1[j +  0] <<  0) |
                            ((word32)w1[j +  1] <<  4) |
                            ((word32)w1[j +  2] <<  8) |
                            ((word32)w1[j +  3] << 12) |
                            ((word32)w1[j +  4] << 16) |
                            ((word32)w1[j +  5] << 20) |
                            ((word32)w1[j +  6] << 24) |
                            ((word32)w1[j +  7] << 28)));
        writeUnalignedWord32(w1e+4, (word32)(((word32)w1[j +  8] <<  0) |
                            ((word32)w1[j +  9] <<  4) |
                            ((word32)w1[j + 10] <<  8) |
                            ((word32)w1[j + 11] << 12) |
                            ((word32)w1[j + 12] << 16) |
                            ((word32)w1[j + 13] << 20) |
                            ((word32)w1[j + 14] << 24) |
                            ((word32)w1[j + 15] << 28)));
#else
        w1e[0] = (byte)(w1[j +  0] | (w1[j +  1] << 4));
        w1e[1] = (byte)(w1[j +  2] | (w1[j +  3] << 4));
        w1e[2] = (byte)(w1[j +  4] | (w1[j +  5] << 4));
        w1e[3] = (byte)(w1[j +  6] | (w1[j +  7] << 4));
        w1e[4] = (byte)(w1[j +  8] | (w1[j +  9] << 4));
        w1e[5] = (byte)(w1[j + 10] | (w1[j + 11] << 4));
        w1e[6] = (byte)(w1[j + 12] | (w1[j + 13] << 4));
        w1e[7] = (byte)(w1[j + 14] | (w1[j + 15] << 4));
#endif
        /* Move to next place to encode to. */
        w1e += MLDSA_Q_HI_32_ENC_BITS * 2;
    }
}
#endif /* !MLDSA_ASM_ENCODE */

/* Encode w1 with range of 0..((q-1)/(2*GAMMA2)-1).
 *
 * @param [in]  w1      Vector of polynomials to encode.
 * @param [out] w1e     Buffer to encode into.
 */
static int mldsa_encode_w1_32(const sword32* w1, byte* w1e)
{
    int ret = 0;
#if defined(MLDSA_ASM_ENCODE)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mldsa_encode_w1_32_neon(w1, w1e);
        RESTORE_VECTOR_REGISTERS();
    }
#else
#ifdef USE_INTEL_SPEEDUP
    /* Tests call this without wc_MlDsaKey_Init. */
    cpuid_get_flags_ex(&cpuid_flags);
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_encode_w1_32_avx2(w1, w1e);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_encode_w1_32_c(w1, w1e);
    }
#endif /* MLDSA_ASM_ENCODE */
    return ret;
}

WOLFSSL_TEST_VIS int wc_mldsa_encode_w1_32(const sword32* w1, byte* w1e)
{
    return mldsa_encode_w1_32(w1, w1e);
}
#endif
#endif

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || \
    (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
     !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM))
/* Encode w1 with range of 0..((q-1)/(2*GAMMA2)-1).
 *
 * FIPS 204 Section 7.2, Algorithm 28 w1Encode(w1)
 *   1: w1_tilde = ()
 *   2: for i form 0 to k - 1 do
 *   3:     w1_tilde <- w1_tilde ||
 *                      ByteToBits(SimpleBitPack(w1[i], (q-1)/(2*GAMMA2)-1))
 *   4: end for
 *   5: return w1_tilde
 *
 * @param [in]  w1      Vector of polynomials to encode.
 * @param [in]  k       Dimension of vector.
 * @param [in]  gamma2  Maximum value in range.
 * @param [out] w1e     Buffer to encode into.
 */
static int mldsa_vec_encode_w1(const sword32* w1, byte k, sword32 gamma2,
    byte* w1e)
{
    int ret = 0;
    unsigned int i;

#ifndef WOLFSSL_NO_ML_DSA_44
    if (gamma2 == MLDSA_Q_LOW_88) {
        unsigned int e = MLDSA_Q_HI_88_ENC_BITS * 2 * MLDSA_N / 16;
        i = 0;
#if defined(USE_INTEL_SPEEDUP) && \
    defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512_VBMI)
        /* vpermb gathers the encoded bytes of a whole register, so the VBMI
         * encoder needs no polynomial pairing and does the entire vector. */
        if (IS_INTEL_AVX512_VBMI(mldsa_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            for (; i < k; i++) {
                wc_mldsa_encode_w1_88_avx512_vbmi(w1, w1e);
                w1 += MLDSA_N;
                w1e += e;
            }
            RESTORE_VECTOR_REGISTERS();
        }
#endif
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
        /* Two polynomials per pass; an odd trailing one falls through. */
        if ((i == 0) && USE_INTEL_AVX512(mldsa_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            for (; i + 1 < k; i += 2) {
                wc_mldsa_encode_w1_88_x2_avx512(w1, w1 + MLDSA_N, w1e,
                    w1e + e);
                w1 += 2 * MLDSA_N;
                w1e += 2 * e;
            }
            RESTORE_VECTOR_REGISTERS();
        }
#endif
        /* Step 2. For each polynomial of vector. */
        for (; (ret == 0) && (i < k); i++) {
            ret = mldsa_encode_w1_88(w1, w1e);
            /* Next polynomial. */
            w1 += MLDSA_N;
            w1e += e;
        }
    }
    else
#endif
#if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
    if (gamma2 == MLDSA_Q_LOW_32) {
        unsigned int e = MLDSA_Q_HI_32_ENC_BITS * 2 * MLDSA_N / 16;
        i = 0;
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
        /* One polynomial per pass - vpmovqb needs no lane pairing. */
        if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            for (; i < k; i++) {
                wc_mldsa_encode_w1_32_avx512(w1, w1e);
                w1 += MLDSA_N;
                w1e += e;
            }
            RESTORE_VECTOR_REGISTERS();
        }
#endif
        /* Step 2. For each polynomial of vector. */
        for (; (ret == 0) && (i < k); i++) {
            ret = mldsa_encode_w1_32(w1, w1e);
            /* Next polynomial. */
            w1 += MLDSA_N;
            w1e += e;
        }
    }
    else
#endif
    {
    }
    return ret;
}
#endif

/******************************************************************************
 * Expand operations
 ******************************************************************************/

#ifdef WOLFSSL_MLDSA_TEST_REJ_NTT_FAIL
/* Calls of mldsa_rej_ntt_poly_ex() or _mul_acc() left until one fails; 0 is
 * off. */
static int mldsa_rej_ntt_fail_countdown = 0;

/* Test aid: make a later call of mldsa_rej_ntt_poly_ex() or _mul_acc() fail.
 *
 * @param [in] n  Call to fail, counting from 1; 0 turns failing off.
 * @return  Calls that were left before the previously chosen one failed, so
 *          0 when it has failed or none was chosen.
 * @return  BAD_FUNC_ARG when n is negative.
 */
WOLFSSL_TEST_VIS int wc_mldsa_test_rej_ntt_fail(int n)
{
    int ret;

    if (n < 0) {
        ret = BAD_FUNC_ARG;
    }
    else {
        ret = mldsa_rej_ntt_fail_countdown;
        mldsa_rej_ntt_fail_countdown = n;
    }

    return ret;
}

/* Count down to the call of the A sampler chosen to fail.
 *
 * @return  BAD_STATE_E for the chosen call, 0 otherwise.
 */
static int mldsa_rej_ntt_fail_tick(void)
{
    int ret = 0;

    if (mldsa_rej_ntt_fail_countdown > 0) {
        mldsa_rej_ntt_fail_countdown--;
        if (mldsa_rej_ntt_fail_countdown == 0) {
            ret = BAD_STATE_E;
        }
    }

    return ret;
}
#endif

#if !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) || \
    defined(WOLFSSL_MLDSA_CHECK_KEY) || \
    defined(WC_MLDSA_CACHE_MATRIX_A) || \
    defined(MLDSA_SIGN_VEC_HELPERS) || \
    (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
     !defined(MLDSA_VERIFY_FUSED_A))
#if defined(MLDSA_RISCV_NTT)
/* Sample up to len values from hLen bytes of h into a, adding the number to
 * *cnt. a[0..len-1] may be written past the values sampled.
 *
 * @return  0 on success, or the error from a refused vector-register save.
 */
static int mldsa_riscv64_rej(sword32* a, unsigned int len, const byte* h,
    unsigned int hLen, unsigned int* cnt)
{
#ifdef MLDSA_RISCV_VECTOR
    int svr_ret = SAVE_VECTOR_REGISTERS2();
    if (svr_ret != 0)
        return svr_ret;
#endif
    *cnt += mldsa_riscv64_rej_uniform(a, len, h, hLen);
#ifdef MLDSA_RISCV_VECTOR
    RESTORE_VECTOR_REGISTERS();
#endif
    return 0;
}
#endif

/* Generate a random polynomial by rejection.
 *
 * FIPS 204 Section 7.3, Algorithm 30 RejNTTPoly(rho)
 *   1: j <- 0
 *   2: c <- 0
 *   3: while j < 256 do
 *   4:    a_hat[j] <- CoeffFromThreeBytes(H128(rho)[[c]], H128(rho)[[c+1]],
 *                                         H128(rho)[[c+2]])
 *   5:    c <- c + 3
 *   6:    if a_hat[j] != falsam then
 *   7:       j <- j + 1
 *   8:    end if
 *   9: end while
 *  10: return a_hat
 *
 * FIPS 204 Section 7.1, Algorithm 14 CoeffFromThreeBytes(b0,b1,b2)
 *   1: if b2 > 127 then
 *   2:    b2 <- b2 - 128
 *   3. end if
 *   4. z <- 2^16.b2 + s^8.b1 + b0
 *   5. if z < q then return z
 *   6. else return falsam
 *   7. end if
 *
 * @param [in, out] shake128  SHAKE-128 object.
 * @param [in]      seed      Seed to hash to generate values.
 * @param [out]     a         Polynomial.
 * @param [in]      h         Buffer to hold hashes.
 * @return  0 on success.
 * @return  Negative on hash error.
 */
static int mldsa_rej_ntt_poly_ex(wc_Shake* shake128, byte* seed, sword32* a,
    byte* h)
{
    int ret = 0;
#if defined(MLDSA_RISCV_NTT)
    /* RISC-V: the sampling in assembly (mldsa_riscv64_rej_uniform). */
    unsigned int j = 0;

#ifdef WOLFSSL_MLDSA_SMALL
    /* h holds one block. */
    ret = wc_Shake128_Reset(shake128);
    if (ret == 0) {
        ret = wc_Shake128_Absorb(shake128, seed, MLDSA_GEN_A_SEED_SZ);
    }
#else
    /* Enough blocks to give 256 values with high probability. */
    ret = mldsa_squeeze128(shake128, seed, MLDSA_GEN_A_SEED_SZ, h,
        MLDSA_GEN_A_NBLOCKS);
    if (ret == 0) {
        ret = mldsa_riscv64_rej(a, MLDSA_N, h, MLDSA_GEN_A_BYTES, &j);
    }
#endif
    /* Keep generating more blocks and sampling until we have enough. */
    while ((ret == 0) && (j < MLDSA_N)) {
        /* Squeeze out a block - 168 bytes = 56 values. */
        ret = wc_Shake128_SqueezeBlocks(shake128, h, 1);
        if (ret == 0) {
            ret = mldsa_riscv64_rej(a + j, MLDSA_N - j, h,
                MLDSA_GEN_A_BLOCK_BYTES, &j);
        }
    }
#elif defined(WOLFSSL_MLDSA_SMALL)
    int j = 0;

#if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT == 0)
    /* Reading 4 bytes for 3 so need to set 1 past for last read. */
    h[MLDSA_GEN_A_BLOCK_BYTES] = 0;
#endif

    /* Initialize SHAKE-128 object for new hash. */
    ret = wc_Shake128_Reset(shake128);
    if (ret == 0) {
        /* Absorb the seed. */
        ret = wc_Shake128_Absorb(shake128, seed, MLDSA_GEN_A_SEED_SZ);
    }
    /* Keep generating more blocks and using triplets until we have enough.
     */
    while ((ret == 0) && (j < MLDSA_N)) {
         /* Squeeze out a block - 168 bytes = 56 values. */
        ret = wc_Shake128_SqueezeBlocks(shake128, h, 1);
        if (ret == 0) {
            int c;
            /* Use triplets until run out or have enough for polynomial. */
            for (c = 0; c < MLDSA_GEN_A_BLOCK_BYTES; c += 3) {
            #if defined(LITTLE_ENDIAN_ORDER) && \
                (WOLFSSL_MLDSA_ALIGNMENT == 0)
                /* Load 32-bit value and mask out 23 bits. */
                sword32 t = (sword32)readUnalignedWord32(h + c) & 0x7fffff;
            #else
                /* Load 24-bit value and mask out 23 bits. */
                sword32 t = (h[c] + ((sword32)h[c+1] << 8) +
                             ((sword32)h[c+2] << 16)) & 0x7fffff;
            #endif
                /* Check if value is in valid range. */
                if (t < MLDSA_Q) {
                    /* Store value in polynomial and increment count of values.
                     */
                    a[j++] = t;
                    /* Check we whether we have enough yet. */
                    if (j == MLDSA_N) {
                        break;
                    }
                }
            }
        }
    }
#else
    unsigned int j = 0;
    unsigned int c;

    /* Generate enough SHAKE-128 output blocks to give high probability of
     * being able to get 256 valid 3-byte, 23-bit values from it. */
    ret = mldsa_squeeze128(shake128, seed, MLDSA_GEN_A_SEED_SZ, h,
        MLDSA_GEN_A_NBLOCKS);
#ifdef MLDSA_ARM32_REJ_UNIFORM
    /* The assembly reads the buffer a word at a time, 24 bytes per pass:
     * both 5 and 1 SHAKE-128 blocks are a multiple of that. */
    if ((ret == 0) && ((((wc_ptr_t)h) & 3) == 0)) {
        j = mldsa_rej_uniform_arm32(a, MLDSA_N, h, MLDSA_GEN_A_BYTES);
        while (j < MLDSA_N) {
            ret = wc_Shake128_SqueezeBlocks(shake128, h, 1);
            if (ret != 0) {
                break;
            }
            j += mldsa_rej_uniform_arm32(a + j, MLDSA_N - j, h,
                MLDSA_GEN_A_BLOCK_BYTES);
        }
    }
    else
#endif
    if (ret == 0) {
    #if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT == 0)
        /* Reading 4 bytes for 3 so need to set 1 past for last read. */
        h[MLDSA_GEN_A_BYTES] = 0;
    #endif

        /* Use the first 256 triplets and know we won't exceed required. */
    #ifdef WOLFSSL_MLDSA_NO_LARGE_CODE
        for (c = 0; c < (MLDSA_N - 1) * 3; c += 3) {
        #if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT == 0)
            /* Load 32-bit value and mask out 23 bits. */
            sword32 t = (sword32)readUnalignedWord32(h + c) & 0x7fffff;
        #else
            /* Load 24-bit value and mask out 23 bits. */
            sword32 t = (h[c] + ((sword32)h[c+1] << 8) +
                         ((sword32)h[c+2] << 16)) & 0x7fffff;
        #endif
            /* Check if value is in valid range. */
            if (t < MLDSA_Q) {
                /* Store value in polynomial and increment count of values. */
                a[j++] = t;
            }
        }
        /* Use the remaining triplets, checking we have enough. */
        for (; c < MLDSA_GEN_A_BYTES; c += 3) {
        #if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT == 0)
            /* Load 32-bit value and mask out 23 bits. */
            sword32 t = (sword32)readUnalignedWord32(h + c) & 0x7fffff;
        #else
            /* Load 24-bit value and mask out 23 bits. */
            sword32 t = (h[c] + ((sword32)h[c+1] << 8) +
                         ((sword32)h[c+2] << 16)) & 0x7fffff;
        #endif
            /* Check if value is in valid range. */
            if (t < MLDSA_Q) {
                /* Store value in polynomial and increment count of values. */
                a[j++] = t;
                /* Check we whether we have enough yet. */
                if (j == MLDSA_N) {
                    break;
                }
            }
        }
    #else
        /* Do 24 bytes at a time: 256 * 3 / 24 = 32 */
        for (c = 0; c < MLDSA_N * 3; c += 24) {
        #if defined(LITTLE_ENDIAN_ORDER) && (WOLFSSL_MLDSA_ALIGNMENT == 0)
            /* Load 32-bit value and mask out 23 bits. */
            sword32 t0 = readUnalignedWord32(h + c +  0) & 0x7fffff;
            sword32 t1 = readUnalignedWord32(h + c +  3) & 0x7fffff;
            sword32 t2 = readUnalignedWord32(h + c +  6) & 0x7fffff;
            sword32 t3 = readUnalignedWord32(h + c +  9) & 0x7fffff;
            sword32 t4 = readUnalignedWord32(h + c + 12) & 0x7fffff;
            sword32 t5 = readUnalignedWord32(h + c + 15) & 0x7fffff;
            sword32 t6 = readUnalignedWord32(h + c + 18) & 0x7fffff;
            sword32 t7 = readUnalignedWord32(h + c + 21) & 0x7fffff;
        #else
            /* Load 24-bit value and mask out 23 bits. */
            sword32 t0 = (h[c +  0] + ((sword32)h[c +  1] << 8) +
                          ((sword32)h[c +  2] << 16)) & 0x7fffff;
            sword32 t1 = (h[c +  3] + ((sword32)h[c +  4] << 8) +
                          ((sword32)h[c +  5] << 16)) & 0x7fffff;
            sword32 t2 = (h[c +  6] + ((sword32)h[c +  7] << 8) +
                          ((sword32)h[c +  8] << 16)) & 0x7fffff;
            sword32 t3 = (h[c +  9] + ((sword32)h[c + 10] << 8) +
                          ((sword32)h[c + 11] << 16)) & 0x7fffff;
            sword32 t4 = (h[c + 12] + ((sword32)h[c + 13] << 8) +
                          ((sword32)h[c + 14] << 16)) & 0x7fffff;
            sword32 t5 = (h[c + 15] + ((sword32)h[c + 16] << 8) +
                          ((sword32)h[c + 17] << 16)) & 0x7fffff;
            sword32 t6 = (h[c + 18] + ((sword32)h[c + 19] << 8) +
                          ((sword32)h[c + 20] << 16)) & 0x7fffff;
            sword32 t7 = (h[c + 21] + ((sword32)h[c + 22] << 8) +
                          ((sword32)h[c + 23] << 16)) & 0x7fffff;
        #endif
            a[j] = t0;
            j += (t0 < MLDSA_Q);
            a[j] = t1;
            j += (t1 < MLDSA_Q);
            a[j] = t2;
            j += (t2 < MLDSA_Q);
            a[j] = t3;
            j += (t3 < MLDSA_Q);
            a[j] = t4;
            j += (t4 < MLDSA_Q);
            a[j] = t5;
            j += (t5 < MLDSA_Q);
            a[j] = t6;
            j += (t6 < MLDSA_Q);
            a[j] = t7;
            j += (t7 < MLDSA_Q);
        }
        if (j < MLDSA_N) {
            /* Use the remaining triplets, checking we have enough. */
            for (; c < MLDSA_GEN_A_BYTES; c += 3) {
            #if defined(LITTLE_ENDIAN_ORDER) && \
                (WOLFSSL_MLDSA_ALIGNMENT == 0)
                /* Load 32-bit value and mask out 23 bits. */
                sword32 t = readUnalignedWord32(h + c) & 0x7fffff;
            #else
                /* Load 24-bit value and mask out 23 bits. */
                sword32 t = (h[c] + ((sword32)h[c+1] << 8) +
                             ((sword32)h[c+2] << 16)) & 0x7fffff;
            #endif
                /* Check if value is in valid range. */
                if (t < MLDSA_Q) {
                    /* Store value in polynomial and increment count of values.
                     */
                    a[j++] = t;
                    /* Check we whether we have enough yet. */
                    if (j == MLDSA_N) {
                        break;
                    }
                }
            }
        }
    #endif
        /* Keep generating more blocks and using triplets until we have enough.
         */
        while (j < MLDSA_N) {
            /* Squeeze out a block - 168 bytes = 56 values. */
            ret = wc_Shake128_SqueezeBlocks(shake128, h, 1);
            if (ret != 0) {
                break;
            }
            /* Use triplets until run out or have enough for polynomial. */
            for (c = 0; c < MLDSA_GEN_A_BLOCK_BYTES; c += 3) {
            #if defined(LITTLE_ENDIAN_ORDER) && \
                (WOLFSSL_MLDSA_ALIGNMENT == 0)
                /* Load 32-bit value and mask out 23 bits. */
                sword32 t = (sword32)readUnalignedWord32(h + c) & 0x7fffff;
            #else
                /* Load 24-bit value and mask out 23 bits. */
                sword32 t = (h[c] + ((sword32)h[c+1] << 8) +
                             ((sword32)h[c+2] << 16)) & 0x7fffff;
            #endif
                /* Check if value is in valid range. */
                if (t < MLDSA_Q) {
                    /* Store value in polynomial and increment count of values.
                     */
                    a[j++] = t;
                    /* Check we whether we have enough yet. */
                    if (j == MLDSA_N) {
                        break;
                    }
                }
            }
        }
    }
#endif

#ifdef WOLFSSL_MLDSA_TEST_REJ_NTT_FAIL
    if (ret == 0) {
        ret = mldsa_rej_ntt_fail_tick();
    }
#endif
    return ret;
}
#endif

#if (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
     !defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM)) || \
    defined(WOLFSSL_MLDSA_CHECK_KEY) || \
    defined(WC_MLDSA_CACHE_MATRIX_A) || \
    (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
     !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)) || \
    defined(MLDSA_SIGN_VEC_HELPERS)
/* Generate a random polynomial by rejection.
 *
 * @param [in, out] shake128  SHAKE-128 object.
 * @param [in]      seed      Seed to hash to generate values.
 * @param [out]     a         Polynomial.
 * @param [in]      heap      Dynamic memory hint.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  Negative on hash error.
 */
static int mldsa_rej_ntt_poly(wc_Shake* shake128, byte* seed, sword32* a,
    void* heap)
{
    int ret = 0;
#if defined(WOLFSSL_SMALL_STACK)
    byte* h = NULL;
#elif defined(MLDSA_ARM32_REJ_UNIFORM)
    /* Word aligned, for the assembly sampler. */
    word32 h32[(MLDSA_REJ_NTT_POLY_H_SIZE + 3) / 4];
    byte* h = (byte*)h32;
#else
    byte h[MLDSA_REJ_NTT_POLY_H_SIZE];
#endif

    (void)heap;

#if defined(WOLFSSL_SMALL_STACK)
    h = (byte*)XMALLOC(MLDSA_REJ_NTT_POLY_H_SIZE, heap,
        DYNAMIC_TYPE_MLDSA);
    if (h == NULL) {
        ret = MEMORY_E;
    }
#endif

    if (ret == 0)
        ret = mldsa_rej_ntt_poly_ex(shake128, seed, a, h);

#if defined(WOLFSSL_SMALL_STACK)
    XFREE(h, heap, DYNAMIC_TYPE_MLDSA);
#endif

    return ret;
}
#endif

#if (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
     !defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM)) || \
    defined(WOLFSSL_MLDSA_CHECK_KEY) || \
    defined(WC_MLDSA_CACHE_MATRIX_A) || \
    (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
     !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)) || \
    defined(MLDSA_SIGN_VEC_HELPERS)
#if (defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)) || \
    defined(MLDSA_ASM_BLOCKSX3)

#define SHA3_128_BYTES   (WC_SHA3_128_COUNT * 8)
/* Number of blocks to generate for matrix. */
#define GEN_MATRIX_NBLOCKS  5
/* Number of bytes to generate for matrix. */
#define GEN_MATRIX_SIZE     GEN_MATRIX_NBLOCKS * SHA3_128_BYTES

/* wc_mldsa_rej_uniform_n_avx2()'s wide path walks the buffer without
 * rechecking rLen, so GEN_MATRIX_SIZE has to cover a whole polynomial:
 * three bytes per candidate for MLDSA_N coefficients, before any are
 * rejected. Five blocks leaves headroom for the rejections that do
 * occur; drop GEN_MATRIX_NBLOCKS below that and the sampler reads past
 * the end of the buffer. */
wc_static_assert(GEN_MATRIX_SIZE >= MLDSA_N * 3);

#endif

#if defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)
#ifndef WOLFSSL_NO_ML_DSA_44
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_matrix_4x4_avx2(sword32* a, byte* seed)
{
    int i;
    int k;
    int l;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[4 * GEN_MATRIX_SIZE + 2];
    word64 state[25 * 4];
#endif
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    unsigned int ctr3;
    byte* p;

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(4 * GEN_MATRIX_SIZE + 2, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    /* Loading 64 bits, only using 48 bits. Loading 2 bytes more than used. */
    rand[4 * GEN_MATRIX_SIZE + 0] = 0xff;
    rand[4 * GEN_MATRIX_SIZE + 1] = 0xff;

    for (k = 0; k < 4; k++) {
        for (l = 0; l < 4; l++) {
            state[4*4 + l] = 0x1f0000U + ((word32)k << 8) + (word32)l;
        }

        sha3_128_blocksx4_seed_avx2(state, seed);
        wc_mldsa_redistribute_21_rand_avx2(state,
            rand + 0 * GEN_MATRIX_SIZE, rand + 1 * GEN_MATRIX_SIZE,
            rand + 2 * GEN_MATRIX_SIZE, rand + 3 * GEN_MATRIX_SIZE);
        for (i = SHA3_128_BYTES; i < GEN_MATRIX_SIZE; i += SHA3_128_BYTES) {
            sha3_blocksx4_avx2(state);
            wc_mldsa_redistribute_21_rand_avx2(state,
                rand + i + 0 * GEN_MATRIX_SIZE, rand + i + 1 * GEN_MATRIX_SIZE,
                rand + i + 2 * GEN_MATRIX_SIZE, rand + i + 3 * GEN_MATRIX_SIZE);
        }

        /* Sample random bytes to create a polynomial. */
        p = rand;
        ctr0 = (word32)wc_mldsa_rej_uniform_n_avx2(a + 0 * MLDSA_N, MLDSA_N, p,
            GEN_MATRIX_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr1 = (word32)wc_mldsa_rej_uniform_n_avx2(a + 1 * MLDSA_N, MLDSA_N, p,
            GEN_MATRIX_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr2 = (word32)wc_mldsa_rej_uniform_n_avx2(a + 2 * MLDSA_N, MLDSA_N, p,
            GEN_MATRIX_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr3 = (word32)wc_mldsa_rej_uniform_n_avx2(a + 3 * MLDSA_N, MLDSA_N, p,
            GEN_MATRIX_SIZE);

        /* Create more blocks if too many rejected. */
        while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N) ||
               (ctr3 < MLDSA_N)) {
            sha3_blocksx4_avx2(state);
            wc_mldsa_redistribute_21_rand_avx2(state,
                rand + 0 * GEN_MATRIX_SIZE, rand + 1 * GEN_MATRIX_SIZE,
                rand + 2 * GEN_MATRIX_SIZE, rand + 3 * GEN_MATRIX_SIZE);

            p = rand;
            ctr0 += (word32)wc_mldsa_rej_uniform_avx2(a + 0 * MLDSA_N + ctr0,
                MLDSA_N - ctr0, p, SHA3_128_BYTES);
            p += GEN_MATRIX_SIZE;
            ctr1 += (word32)wc_mldsa_rej_uniform_avx2(a + 1 * MLDSA_N + ctr1,
                MLDSA_N - ctr1, p, SHA3_128_BYTES);
            p += GEN_MATRIX_SIZE;
            ctr2 += (word32)wc_mldsa_rej_uniform_avx2(a + 2 * MLDSA_N + ctr2,
                MLDSA_N - ctr2, p, SHA3_128_BYTES);
            p += GEN_MATRIX_SIZE;
            ctr3 += (word32)wc_mldsa_rej_uniform_avx2(a + 3 * MLDSA_N + ctr3,
                MLDSA_N - ctr3, p, SHA3_128_BYTES);
        }

        a += 4 * MLDSA_N;
    }

    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif

#ifndef WOLFSSL_NO_ML_DSA_65
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_matrix_6x5_avx2(sword32* a, byte* seed)
{
    int i;
    int k;
    int l;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[4 * GEN_MATRIX_SIZE + 2];
    word64 state[25 * 4];
#endif
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    unsigned int ctr3;
    byte* p;

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(4 * GEN_MATRIX_SIZE + 2, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    /* Loading 64 bits, only using 48 bits. Loading 2 bytes more than used. */
    rand[4 * GEN_MATRIX_SIZE + 0] = 0xff;
    rand[4 * GEN_MATRIX_SIZE + 1] = 0xff;

    for (k = 0; k < 6 * 5 - 2; k += 4) {
        for (l = 0; l < 4; l++) {
            state[4*4 + l] = 0x1f0000U + ((word32)((k + l) / 5) << 8) +
                             (word32)((k + l) % 5);
        }

        sha3_128_blocksx4_seed_avx2(state, seed);
        wc_mldsa_redistribute_21_rand_avx2(state,
            rand + 0 * GEN_MATRIX_SIZE, rand + 1 * GEN_MATRIX_SIZE,
            rand + 2 * GEN_MATRIX_SIZE, rand + 3 * GEN_MATRIX_SIZE);
        for (i = SHA3_128_BYTES; i < GEN_MATRIX_SIZE; i += SHA3_128_BYTES) {
            sha3_blocksx4_avx2(state);
            wc_mldsa_redistribute_21_rand_avx2(state,
                rand + i + 0 * GEN_MATRIX_SIZE, rand + i + 1 * GEN_MATRIX_SIZE,
                rand + i + 2 * GEN_MATRIX_SIZE, rand + i + 3 * GEN_MATRIX_SIZE);
        }

        /* Sample random bytes to create a polynomial. */
        p = rand;
        ctr0 = (word32)wc_mldsa_rej_uniform_n_avx2(a + 0 * MLDSA_N, MLDSA_N, p,
            GEN_MATRIX_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr1 = (word32)wc_mldsa_rej_uniform_n_avx2(a + 1 * MLDSA_N, MLDSA_N, p,
            GEN_MATRIX_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr2 = (word32)wc_mldsa_rej_uniform_n_avx2(a + 2 * MLDSA_N, MLDSA_N, p,
            GEN_MATRIX_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr3 = (word32)wc_mldsa_rej_uniform_n_avx2(a + 3 * MLDSA_N, MLDSA_N, p,
            GEN_MATRIX_SIZE);

        /* Create more blocks if too many rejected. */
        while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N) ||
               (ctr3 < MLDSA_N)) {
            sha3_blocksx4_avx2(state);
            wc_mldsa_redistribute_21_rand_avx2(state,
                rand + 0 * GEN_MATRIX_SIZE, rand + 1 * GEN_MATRIX_SIZE,
                rand + 2 * GEN_MATRIX_SIZE, rand + 3 * GEN_MATRIX_SIZE);

            p = rand;
            ctr0 += (word32)wc_mldsa_rej_uniform_avx2(a + 0 * MLDSA_N + ctr0,
                MLDSA_N - ctr0, p, SHA3_128_BYTES);
            p += GEN_MATRIX_SIZE;
            ctr1 += (word32)wc_mldsa_rej_uniform_avx2(a + 1 * MLDSA_N + ctr1,
                MLDSA_N - ctr1, p, SHA3_128_BYTES);
            p += GEN_MATRIX_SIZE;
            ctr2 += (word32)wc_mldsa_rej_uniform_avx2(a + 2 * MLDSA_N + ctr2,
                MLDSA_N - ctr2, p, SHA3_128_BYTES);
            p += GEN_MATRIX_SIZE;
            ctr3 += (word32)wc_mldsa_rej_uniform_avx2(a + 3 * MLDSA_N + ctr3,
                MLDSA_N - ctr3, p, SHA3_128_BYTES);
        }

        a += 4 * MLDSA_N;
    }

    for (l = 0; l < 2; l++) {
        state[4*4 + l] = 0x1f0000U + (5U << 8) + (word32)(l + 3);
    }

    sha3_128_blocksx4_seed_avx2(state, seed);
    wc_mldsa_redistribute_21_rand_avx2(state,
        rand + 0 * GEN_MATRIX_SIZE, rand + 1 * GEN_MATRIX_SIZE,
        rand + 2 * GEN_MATRIX_SIZE, rand + 3 * GEN_MATRIX_SIZE);
    for (i = SHA3_128_BYTES; i < GEN_MATRIX_SIZE; i += SHA3_128_BYTES) {
        sha3_blocksx4_avx2(state);
        wc_mldsa_redistribute_21_rand_avx2(state,
            rand + i + 0 * GEN_MATRIX_SIZE, rand + i + 1 * GEN_MATRIX_SIZE,
            rand + i + 2 * GEN_MATRIX_SIZE, rand + i + 3 * GEN_MATRIX_SIZE);
    }

    /* Sample random bytes to create a polynomial. */
    p = rand;
    ctr0 = (word32)wc_mldsa_rej_uniform_n_avx2(a + 0 * MLDSA_N, MLDSA_N, p,
        GEN_MATRIX_SIZE);
    p += GEN_MATRIX_SIZE;
    ctr1 = (word32)wc_mldsa_rej_uniform_n_avx2(a + 1 * MLDSA_N, MLDSA_N, p,
        GEN_MATRIX_SIZE);

    /* Create more blocks if too many rejected. */
    while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N)) {
        sha3_blocksx4_avx2(state);
        wc_mldsa_redistribute_21_rand_avx2(state, rand + 0 * GEN_MATRIX_SIZE,
            rand + 1 * GEN_MATRIX_SIZE, rand + 2 * GEN_MATRIX_SIZE,
            rand + 3 * GEN_MATRIX_SIZE);

        p = rand;
        ctr0 += (word32)wc_mldsa_rej_uniform_avx2(a + 0 * MLDSA_N + ctr0,
            MLDSA_N - ctr0, p, SHA3_128_BYTES);
        p += GEN_MATRIX_SIZE;
        ctr1 += (word32)wc_mldsa_rej_uniform_avx2(a + 1 * MLDSA_N + ctr1,
            MLDSA_N - ctr1, p, SHA3_128_BYTES);
    }

    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif

#ifndef WOLFSSL_NO_ML_DSA_87
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_matrix_8x7_avx2(sword32* a, byte* seed)
{
    int i;
    int k;
    int l;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[4 * GEN_MATRIX_SIZE + 2];
    word64 state[25 * 4];
#endif
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    unsigned int ctr3;
    byte* p;

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(4 * GEN_MATRIX_SIZE + 2, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    /* Loading 64 bits, only using 48 bits. Loading 2 bytes more than used. */
    rand[4 * GEN_MATRIX_SIZE + 0] = 0xff;
    rand[4 * GEN_MATRIX_SIZE + 1] = 0xff;

    for (k = 0; k < 8 * 7; k += 4) {
        for (l = 0; l < 4; l++) {
            state[4*4 + l] = 0x1f0000U + ((word32)((k + l) / 7) << 8) +
                             (word32)((k + l) % 7);
        }

        sha3_128_blocksx4_seed_avx2(state, seed);
        wc_mldsa_redistribute_21_rand_avx2(state,
            rand + 0 * GEN_MATRIX_SIZE, rand + 1 * GEN_MATRIX_SIZE,
            rand + 2 * GEN_MATRIX_SIZE, rand + 3 * GEN_MATRIX_SIZE);
        for (i = SHA3_128_BYTES; i < GEN_MATRIX_SIZE; i += SHA3_128_BYTES) {
            sha3_blocksx4_avx2(state);
            wc_mldsa_redistribute_21_rand_avx2(state,
                rand + i + 0 * GEN_MATRIX_SIZE, rand + i + 1 * GEN_MATRIX_SIZE,
                rand + i + 2 * GEN_MATRIX_SIZE, rand + i + 3 * GEN_MATRIX_SIZE);
        }

        /* Sample random bytes to create a polynomial. */
        p = rand;
        ctr0 = (word32)wc_mldsa_rej_uniform_n_avx2(a + 0 * MLDSA_N, MLDSA_N, p,
            GEN_MATRIX_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr1 = (word32)wc_mldsa_rej_uniform_n_avx2(a + 1 * MLDSA_N, MLDSA_N, p,
            GEN_MATRIX_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr2 = (word32)wc_mldsa_rej_uniform_n_avx2(a + 2 * MLDSA_N, MLDSA_N, p,
            GEN_MATRIX_SIZE);
        p += GEN_MATRIX_SIZE;
        ctr3 = (word32)wc_mldsa_rej_uniform_n_avx2(a + 3 * MLDSA_N, MLDSA_N, p,
            GEN_MATRIX_SIZE);

        /* Create more blocks if too many rejected. */
        while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N) ||
               (ctr3 < MLDSA_N)) {
            sha3_blocksx4_avx2(state);
            wc_mldsa_redistribute_21_rand_avx2(state,
                rand + 0 * GEN_MATRIX_SIZE, rand + 1 * GEN_MATRIX_SIZE,
                rand + 2 * GEN_MATRIX_SIZE, rand + 3 * GEN_MATRIX_SIZE);

            p = rand;
            ctr0 += (word32)wc_mldsa_rej_uniform_avx2(a + 0 * MLDSA_N + ctr0,
                MLDSA_N - ctr0, p, SHA3_128_BYTES);
            p += GEN_MATRIX_SIZE;
            ctr1 += (word32)wc_mldsa_rej_uniform_avx2(a + 1 * MLDSA_N + ctr1,
                MLDSA_N - ctr1, p, SHA3_128_BYTES);
            p += GEN_MATRIX_SIZE;
            ctr2 += (word32)wc_mldsa_rej_uniform_avx2(a + 2 * MLDSA_N + ctr2,
                MLDSA_N - ctr2, p, SHA3_128_BYTES);
            p += GEN_MATRIX_SIZE;
            ctr3 += (word32)wc_mldsa_rej_uniform_avx2(a + 3 * MLDSA_N + ctr3,
                MLDSA_N - ctr3, p, SHA3_128_BYTES);
        }

        a += 4 * MLDSA_N;
    }

    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif

#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Squeezes eight SHAKE-128 instances at a time with the AVX512 Keccak, one per
 * matrix entry, rather than the four of the AVX2 implementation. Entries are
 * taken in row-major order, so entry n is row n / l and column n % l. A final
 * batch with fewer than eight entries still runs all eight lanes - the surplus
 * lanes are seeded with a harmless nonce and their output ignored, which is
 * cheaper than dropping back to a narrower permutation.
 *
 * @param  [out]  a     Matrix of uniform integers.
 * @param  [in]   seed  Bytes to seed XOF generation.
 * @param  [in]   k     First dimension of matrix.
 * @param  [in]   l     Second dimension of matrix.
 * @param  [in]   heap  Dynamic memory allocation hint.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_matrix_avx512(sword32* a, byte* seed, byte k,
    byte l, void* heap)
{
    unsigned int i;
    unsigned int n;
    unsigned int cnt;
    unsigned int done;
    unsigned int entries = (unsigned int)k * l;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[8 * GEN_MATRIX_SIZE + 2];
    word64 state[25 * 8];
#endif
    unsigned int ctr[8];

    (void)heap;

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(8 * GEN_MATRIX_SIZE + 2, heap,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 8, heap,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, heap, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, heap, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    /* Loading 64 bits, only using 48 bits. Loading 2 bytes more than used. */
    rand[8 * GEN_MATRIX_SIZE + 0] = 0xff;
    rand[8 * GEN_MATRIX_SIZE + 1] = 0xff;

    for (n = 0; n < entries; n += 8) {
        cnt = entries - n;
        if (cnt > 8) {
            cnt = 8;
        }

        for (i = 0; i < 8; i++) {
            if (i < cnt) {
                unsigned int e = n + i;
                state[4 * 8 + i] = 0x1f0000U + ((word32)(e / l) << 8) +
                    (word32)(e % l);
            }
            else {
                /* Unused lane - any nonce will do, the output is discarded. */
                state[4 * 8 + i] = 0x1f0000U;
            }
        }

        sha3_128_blocksx8_seed_avx512(state, seed);
        wc_mldsa_redistribute_21_rand_x8_avx512(state, rand, GEN_MATRIX_SIZE);
        for (i = SHA3_128_BYTES; i < GEN_MATRIX_SIZE; i += SHA3_128_BYTES) {
            sha3_blocksx8_avx512(state);
            wc_mldsa_redistribute_21_rand_x8_avx512(state, rand + i,
                GEN_MATRIX_SIZE);
        }

        /* Sample random bytes to create a polynomial. */
        for (i = 0; i < cnt; i++) {
            ctr[i] = (word32)wc_mldsa_rej_uniform_n_avx512(
                a + (n + i) * MLDSA_N, MLDSA_N, rand + i * GEN_MATRIX_SIZE,
                GEN_MATRIX_SIZE);
        }

        /* Create more blocks if too many rejected. */
        do {
            done = 1;
            for (i = 0; i < cnt; i++) {
                if (ctr[i] < MLDSA_N) {
                    done = 0;
                }
            }
            if (done) {
                break;
            }

            sha3_blocksx8_avx512(state);
            wc_mldsa_redistribute_21_rand_x8_avx512(state, rand,
                GEN_MATRIX_SIZE);
            for (i = 0; i < cnt; i++) {
                ctr[i] += (word32)wc_mldsa_rej_uniform_avx512(
                    a + (n + i) * MLDSA_N + ctr[i], MLDSA_N - ctr[i],
                    rand + i * GEN_MATRIX_SIZE, SHA3_128_BYTES);
            }
        }
        while (!done);
    }

    WC_FREE_VAR_EX(rand, heap, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, heap, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif /* WOLFSSL_MLDSA_HAVE_INTEL_AVX512 */

#elif defined(MLDSA_RISCV_BLOCKSXN)
/* Deterministically generate a matrix of uniform integers mod q.
 *
 * The k * l SHAKE-128 streams are made up to MLDSA_RISCV_XN_MAX at a time, in
 * row-major order (entry e is row e / l, column e % l), and all permuted
 * together until every polynomial of the batch is full.
 *
 * @param  [out]  a     Matrix of uniform integers.
 * @param  [in]   seed  Bytes to seed XOF generation.
 * @param  [in]   k     First dimension of matrix.
 * @param  [in]   l     Second dimension of matrix.
 * @return  0 on success.
 */
static int wc_mldsa_gen_matrix_riscv64(sword32* a, byte* seed, byte k, byte l)
{
    unsigned int ctr[MLDSA_RISCV_XN_MAX];
    unsigned int entries = (unsigned int)k * l;
    unsigned int e;
    unsigned int i;
    unsigned int n;
    word32 more;
    WC_DECLARE_VAR(state, word64, MLDSA_RISCV_XN_MAX * 25, NULL);

    WC_ALLOC_VAR_EX(state, word64, MLDSA_RISCV_XN_MAX * 25, NULL,
        DYNAMIC_TYPE_TMP_BUFFER, return MEMORY_E);

    for (e = 0; e < entries; e += n) {
        n = entries - e;
        if (n > MLDSA_RISCV_XN_MAX) {
            n = MLDSA_RISCV_XN_MAX;
        }
        for (i = 0; i < n; i++) {
            state[i * 25 + 4] = 0x1f0000U + ((word32)((e + i) / l) << 8) +
                (word32)((e + i) % l);
            ctr[i] = 0;
        }

        sha3_128_blocksxn_seed_riscv64(state, seed, n);
        for (;;) {
            /* Sample random bytes to fill each polynomial. */
            more = 0;
            for (i = 0; i < n; i++) {
                if (ctr[i] < MLDSA_N) {
                    ctr[i] += mldsa_riscv64_rej_uniform(
                        a + (e + i) * MLDSA_N + ctr[i], MLDSA_N - ctr[i],
                        (byte*)(state + i * 25), WC_SHA3_128_COUNT * 8);
                    if (ctr[i] < MLDSA_N) {
                        more |= (word32)1 << i;
                    }
                }
            }
            if (!more) {
                break;
            }
            /* Squeeze the next block of the streams not yet full. */
            sha3_blocksxn_mask_riscv64(state, n, more);
        }
    }

    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return 0;
}
#elif defined(MLDSA_ASM_BLOCKSX3)
#ifndef WOLFSSL_NO_ML_DSA_44
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_matrix_4x4_arm(sword32* a, byte* seed)
{
    int j;
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    byte* p;
    WC_DECLARE_VAR(state, word64, 3 * 25, NULL);
    word64* st;

    WC_ALLOC_VAR_EX(state, word64, 3 * 25, NULL, DYNAMIC_TYPE_MLDSA,
                    return MEMORY_E);
    st = (word64*)state;

    /* 0-0 -> 3-2 */
    for (j = 0; j < 15; j += 3) {
        state[0*25 + 4] = 0x1f0000 + (((j + 0) / 4) << 8) + ((j + 0) % 4);
        state[1*25 + 4] = 0x1f0000 + (((j + 1) / 4) << 8) + ((j + 1) % 4);
        state[2*25 + 4] = 0x1f0000 + (((j + 2) / 4) << 8) + ((j + 2) % 4);

        mlkem_shake128_blocksx3_seed(state, seed);
        /* Sample random bytes to create a polynomial. */
        p = (byte*)st;
        ctr0 = MLDSA_REJ_UNIFORM_ASM(a + 0 * MLDSA_N, MLDSA_N, p,
            SHA3_128_BYTES);
        p += 25 * 8;
        ctr1 = MLDSA_REJ_UNIFORM_ASM(a + 1 * MLDSA_N, MLDSA_N, p,
            SHA3_128_BYTES);
        p += 25 * 8;
        ctr2 = MLDSA_REJ_UNIFORM_ASM(a + 2 * MLDSA_N, MLDSA_N, p,
            SHA3_128_BYTES);
        while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N)) {
            mlkem_sha3_blocksx3(st);

            p = (byte*)st;
            ctr0 += MLDSA_REJ_UNIFORM_ASM(a + 0 * MLDSA_N + ctr0,
                MLDSA_N - ctr0, p, SHA3_128_BYTES);
            p += 25 * 8;
            ctr1 += MLDSA_REJ_UNIFORM_ASM(a + 1 * MLDSA_N + ctr1,
                MLDSA_N - ctr1, p, SHA3_128_BYTES);
            p += 25 * 8;
            ctr2 += MLDSA_REJ_UNIFORM_ASM(a + 2 * MLDSA_N + ctr2,
                MLDSA_N - ctr2, p, SHA3_128_BYTES);
        }

        a += 3 * MLDSA_N;
    }

    /* Last one: 3-3 */
    readUnalignedWords64(state, seed, 4);
    state[4] = 0x1f0000 + (3 << 8) + 3;
    XMEMSET(state + 5, 0, sizeof(*state) * (25 - 5));
    state[20] = W64LIT(0x8000000000000000);
    BlockSha3(state);
    p = (byte*)st;
    ctr0 = MLDSA_REJ_UNIFORM_ASM(a, MLDSA_N, p, SHA3_128_BYTES);
    while (ctr0 < MLDSA_N) {
        BlockSha3(state);
        ctr0 += MLDSA_REJ_UNIFORM_ASM(a + ctr0, MLDSA_N - ctr0, p,
            SHA3_128_BYTES);
    }

    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_MLDSA);

    return 0;
}
#endif /* WOLFSSL_NO_ML_DSA_44 */
#ifndef WOLFSSL_NO_ML_DSA_65
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_matrix_6x5_arm(sword32* a, byte* seed)
{
    int j;
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    byte* p;
    WC_DECLARE_VAR(state, word64, 3 * 25, NULL);
    word64* st;

    WC_ALLOC_VAR_EX(state, word64, 3 * 25, NULL, DYNAMIC_TYPE_MLDSA,
                    return MEMORY_E);
    st = (word64*)state;

    /* 0-0 -> 5-4 */
    for (j = 0; j < 30; j += 3) {
        state[0*25 + 4] = 0x1f0000 + (((j + 0) / 5) << 8) + ((j + 0) % 5);
        state[1*25 + 4] = 0x1f0000 + (((j + 1) / 5) << 8) + ((j + 1) % 5);
        state[2*25 + 4] = 0x1f0000 + (((j + 2) / 5) << 8) + ((j + 2) % 5);

        mlkem_shake128_blocksx3_seed(state, seed);
        /* Sample random bytes to create a polynomial. */
        p = (byte*)st;
        ctr0 = MLDSA_REJ_UNIFORM_ASM(a + 0 * MLDSA_N, MLDSA_N, p,
            SHA3_128_BYTES);
        p += 25 * 8;
        ctr1 = MLDSA_REJ_UNIFORM_ASM(a + 1 * MLDSA_N, MLDSA_N, p,
            SHA3_128_BYTES);
        p += 25 * 8;
        ctr2 = MLDSA_REJ_UNIFORM_ASM(a + 2 * MLDSA_N, MLDSA_N, p,
            SHA3_128_BYTES);
        while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N)) {
            mlkem_sha3_blocksx3(st);

            p = (byte*)st;
            ctr0 += MLDSA_REJ_UNIFORM_ASM(a + 0 * MLDSA_N + ctr0,
                MLDSA_N - ctr0, p, SHA3_128_BYTES);
            p += 25 * 8;
            ctr1 += MLDSA_REJ_UNIFORM_ASM(a + 1 * MLDSA_N + ctr1,
                MLDSA_N - ctr1, p, SHA3_128_BYTES);
            p += 25 * 8;
            ctr2 += MLDSA_REJ_UNIFORM_ASM(a + 2 * MLDSA_N + ctr2,
                MLDSA_N - ctr2, p, SHA3_128_BYTES);
        }

        a += 3 * MLDSA_N;
    }

    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_MLDSA);

    return 0;
}
#endif /* WOLFSSL_NO_ML_DSA_65 */
#ifndef WOLFSSL_NO_ML_DSA_87
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Matrix of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_matrix_8x7_arm(sword32* a, byte* seed)
{
    int j;
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    byte* p;
    WC_DECLARE_VAR(state, word64, 3 * 25, NULL);
    word64* st;

    WC_ALLOC_VAR_EX(state, word64, 3 * 25, NULL, DYNAMIC_TYPE_MLDSA,
                    return MEMORY_E);
    st = (word64*)state;

    /* 0-0 -> 7-4 */
    for (j = 0; j < 54; j += 3) {
        state[0*25 + 4] = 0x1f0000 + (((j + 0) / 7) << 8) + ((j + 0) % 7);
        state[1*25 + 4] = 0x1f0000 + (((j + 1) / 7) << 8) + ((j + 1) % 7);
        state[2*25 + 4] = 0x1f0000 + (((j + 2) / 7) << 8) + ((j + 2) % 7);

        mlkem_shake128_blocksx3_seed(state, seed);
        /* Sample random bytes to create a polynomial. */
        p = (byte*)st;
        ctr0 = MLDSA_REJ_UNIFORM_ASM(a + 0 * MLDSA_N, MLDSA_N, p,
            SHA3_128_BYTES);
        p += 25 * 8;
        ctr1 = MLDSA_REJ_UNIFORM_ASM(a + 1 * MLDSA_N, MLDSA_N, p,
            SHA3_128_BYTES);
        p += 25 * 8;
        ctr2 = MLDSA_REJ_UNIFORM_ASM(a + 2 * MLDSA_N, MLDSA_N, p,
            SHA3_128_BYTES);
        while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N)) {
            mlkem_sha3_blocksx3(st);

            p = (byte*)st;
            ctr0 += MLDSA_REJ_UNIFORM_ASM(a + 0 * MLDSA_N + ctr0,
                MLDSA_N - ctr0, p, SHA3_128_BYTES);
            p += 25 * 8;
            ctr1 += MLDSA_REJ_UNIFORM_ASM(a + 1 * MLDSA_N + ctr1,
                MLDSA_N - ctr1, p, SHA3_128_BYTES);
            p += 25 * 8;
            ctr2 += MLDSA_REJ_UNIFORM_ASM(a + 2 * MLDSA_N + ctr2,
                MLDSA_N - ctr2, p, SHA3_128_BYTES);
        }

        a += 3 * MLDSA_N;
    }

    /* Last 2: 7-5, 7-6 */
    state[0*25 + 4] = 0x1f0000 + (7 << 8) + 5;
    state[1*25 + 4] = 0x1f0000 + (7 << 8) + 6;

    mlkem_shake128_blocksx3_seed(state, seed);
    /* Sample random bytes to create a polynomial. */
    p = (byte*)st;
    ctr0 = MLDSA_REJ_UNIFORM_ASM(a + 0 * MLDSA_N, MLDSA_N, p, SHA3_128_BYTES);
    p += 25 * 8;
    ctr1 = MLDSA_REJ_UNIFORM_ASM(a + 1 * MLDSA_N, MLDSA_N, p, SHA3_128_BYTES);
    while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N)) {
        mlkem_sha3_blocksx3(st);

        p = (byte*)st;
        ctr0 += MLDSA_REJ_UNIFORM_ASM(a + 0 * MLDSA_N + ctr0, MLDSA_N - ctr0,
            p, SHA3_128_BYTES);
        p += 25 * 8;
        ctr1 += MLDSA_REJ_UNIFORM_ASM(a + 1 * MLDSA_N + ctr1, MLDSA_N - ctr1,
            p, SHA3_128_BYTES);
    }

    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_MLDSA);

    return 0;
}
#endif /* WOLFSSL_NO_ML_DSA_87 */
#endif

/* Expand the seed to create matrix a.
 *
 * FIPS 204 Section 7.3, Algorithm 32 ExpandA(rho)
 *   1: for r from 0 to k - 1 do
 *   2:     for s from 0 to l - 1 do
 *   3:         A_hat[r,s] <- RejNTTPoly(rho||IntegerToBits(s,8)||
 *                                       IntegerToBits(r,8))
 *   4:     end for
 *   5: end for
 *   6: return A_hat
 *
 * @param [in, out] shake128  SHAKE-128 object.
 * @param [in]      pub_seed  Seed to generate stream of data.
 * @param [in]      k         First dimension of matrix a.
 * @param [in]      l         Second dimension of matrix a.
 * @param [out]     a         Matrix of polynomials.
 * @param [in]      heap      Dynamic memory hint.
 * @return  0 on success.
 * @return  Negative on hash error.
 */
static int mldsa_expand_a_c(wc_Shake* shake128, const byte* pub_seed,
    byte k, byte l, sword32* a, void* heap)
{
    int ret = 0;
    byte r;
    byte s;
    byte seed[MLDSA_GEN_A_SEED_SZ];

    /* Copy the seed into a buffer that has space for s and r. */
    XMEMCPY(seed, pub_seed, MLDSA_PUB_SEED_SZ);
    /* Step 1: Loop over first dimension of matrix. */
    for (r = 0; (ret == 0) && (r < k); r++) {
        /* Put r into buffer to be hashed. */
        seed[MLDSA_PUB_SEED_SZ + 1] = r;
        /* Step 2: Loop over second dimension of matrix. */
        for (s = 0; (ret == 0) && (s < l); s++) {
            /* Put s into buffer to be hashed. */
            seed[MLDSA_PUB_SEED_SZ + 0] = s;
            /* Step 3: Create polynomial from hashing seed. */
            ret = mldsa_rej_ntt_poly(shake128, seed, a, heap);
            /* Next polynomial. */
            a += MLDSA_N;
        }
    }

    return ret;
}

/* Expand the seed to create matrix a.
 *
 * FIPS 204 Section 7.3, Algorithm 32 ExpandA(rho)
 *   1: for r from 0 to k - 1 do
 *   2:     for s from 0 to l - 1 do
 *   3:         A_hat[r,s] <- RejNTTPoly(rho||IntegerToBits(s,8)||
 *                                       IntegerToBits(r,8))
 *   4:     end for
 *   5: end for
 *   6: return A_hat
 *
 * @param [in, out] shake128  SHAKE-128 object.
 * @param [in]      pub_seed  Seed to generate stream of data.
 * @param [in]      k         First dimension of matrix a.
 * @param [in]      l         Second dimension of matrix a.
 * @param [out]     a         Matrix of polynomials.
 * @param [in]      heap      Dynamic memory hint.
 * @return  0 on success.
 * @return  Negative on hash error.
 */
static int mldsa_expand_a(wc_Shake* shake128, const byte* pub_seed,
    byte k, byte l, sword32* a, void* heap)
{
    int ret;
#if (defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)) || \
    defined(MLDSA_ASM_BLOCKSX3) || defined(MLDSA_RISCV_BLOCKSXN)
    byte seed[MLDSA_GEN_A_SEED_SZ];
#endif

#ifdef MLDSA_SHAKE_CB_SWITCH
    if (!MLDSA_XOF_SW_ONLY(shake128)) {
        ret = mldsa_expand_a_c(shake128, pub_seed, k, l, a, heap);
    }
    else
#endif
#if defined(MLDSA_RISCV_BLOCKSXN)
    /* Any k x l: always taken. */
    if (1) {
        XMEMCPY(seed, pub_seed, MLDSA_PUB_SEED_SZ);
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = wc_mldsa_gen_matrix_riscv64(a, seed, k, l);
            RESTORE_VECTOR_REGISTERS();
        }
    }
    else
#elif defined(MLDSA_ASM_BLOCKSX3)
#ifndef WOLFSSL_NO_ML_DSA_44
    if ((k == 4) && (l == 4)) {
        XMEMCPY(seed, pub_seed, MLDSA_PUB_SEED_SZ);
        /* NEON throughout this lane. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = wc_mldsa_gen_matrix_4x4_arm(a, seed);
            RESTORE_VECTOR_REGISTERS();
        }
    }
    else
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
    if ((k == 6) && (l == 5)) {
        XMEMCPY(seed, pub_seed, MLDSA_PUB_SEED_SZ);
        /* NEON throughout this lane. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = wc_mldsa_gen_matrix_6x5_arm(a, seed);
            RESTORE_VECTOR_REGISTERS();
        }
    }
    else
#endif
#ifndef WOLFSSL_NO_ML_DSA_87
    if ((k == 8) && (l == 7)) {
        XMEMCPY(seed, pub_seed, MLDSA_PUB_SEED_SZ);
        /* NEON throughout this lane. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = wc_mldsa_gen_matrix_8x7_arm(a, seed);
            RESTORE_VECTOR_REGISTERS();
        }
    }
    else
#endif
#elif defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)
#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
    /* Eight SHAKE-128 instances per permutation instead of four. Handles any
     * k x l, so it comes before the fixed-size AVX2 implementations. */
    if (USE_INTEL_AVX512(mldsa_cpuid_flags()) && IS_INTEL_BMI2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        XMEMCPY(seed, pub_seed, MLDSA_PUB_SEED_SZ);
        ret = wc_mldsa_gen_matrix_avx512(a, seed, k, l, heap);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifndef WOLFSSL_NO_ML_DSA_44
    if ((k == 4) && (l == 4) && IS_INTEL_AVX2(mldsa_cpuid_flags()) &&
            IS_INTEL_BMI2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        XMEMCPY(seed, pub_seed, MLDSA_PUB_SEED_SZ);
        ret = wc_mldsa_gen_matrix_4x4_avx2(a, seed);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
    if ((k == 6) && (l == 5) && IS_INTEL_AVX2(mldsa_cpuid_flags()) &&
            IS_INTEL_BMI2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        XMEMCPY(seed, pub_seed, MLDSA_PUB_SEED_SZ);
        ret = wc_mldsa_gen_matrix_6x5_avx2(a, seed);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifndef WOLFSSL_NO_ML_DSA_87
    if ((k == 8) && (l == 7) && IS_INTEL_AVX2(mldsa_cpuid_flags()) &&
            IS_INTEL_BMI2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        XMEMCPY(seed, pub_seed, MLDSA_PUB_SEED_SZ);
        ret = wc_mldsa_gen_matrix_8x7_avx2(a, seed);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#endif
    {
        ret = mldsa_expand_a_c(shake128, pub_seed, k, l, a, heap);
    }

    return ret;
}
#endif

#ifndef WOLFSSL_MLDSA_NO_MAKE_KEY

#if !defined(WOLFSSL_NO_ML_DSA_44) || !defined(WOLFSSL_NO_ML_DSA_87)
/* Check random value is in valid range.
 *
 * FIPS 204 Section 7.1, Algorithm 15 CoeffFromHalfByte(b)
 *   1: if             b < 15
 *
 * @param [in] b    Random half-byte (nibble) value.
 * @param [in] eta  Range specifier of result. Will always be 2 - unused.
 * @return  1 when value less than 9.
 * @return  0 when value greater than or equal to 9.
 */
#define MLDSA_COEFF_S_VALID_ETA2(b) \
    ((b) < MLDSA_ETA_2_MOD)

/* Unreferenced when the assembly extractor is in use. */
#if !defined(MLDSA_ASM_EXTRACT)
static const signed char mldsa_coeff_eta2[] = {
    2, 1, 0, -1, -2,
    2, 1, 0, -1, -2,
    2, 1, 0, -1, -2
};
#endif /* !MLDSA_ASM_EXTRACT */
/* Convert random value 0..15 to a value in range of -2..2.
 *
 * FIPS 204 Section 7.1, Algorithm 15 CoeffFromHalfByte(b)
 *   1:                            return 2 - (b mod 5)
 *
 * @param [in] b    Random half-byte (nibble) value.
 * @return  Value in range of -2..2 on success.
 */
#define MLDSA_COEFF_S_ETA2(b)       \
    (mldsa_coeff_eta2[b])
#endif

#ifndef WOLFSSL_NO_ML_DSA_65
/* Check random value is in valid range.
 *
 * FIPS 204 Section 7.1, Algorithm 15 CoeffFromHalfByte(b)
 *   3:     if             b < 9
 *
 * @param [in] b    Random half-byte (nibble) value.
 * @param [in] eta  Range specifier of result. Will always be 4 - unused.
 * @return  1 when value less than 9.
 * @return  0 when value greater than or equal to 9.
 */
#define MLDSA_COEFF_S_VALID_ETA4(b) \
    ((b) < MLDSA_ETA_4_MOD)

/* Convert random value 0..15 to a value in range of -4..4.
 *
 * FIPS 204 Section 7.1, Algorithm 15 CoeffFromHalfByte(b)
 *   3:                               return 4 - b
 *
 * @param [in] b    Random half-byte (nibble) value.
 * @param [in] eta  Range specifier of result. Will always be 4 - unused.
 * @return  Value in range of -4..4 on success.
 */
#define MLDSA_COEFF_S_ETA4(b)       \
    (4 - (b))
#endif

#if !defined(WOLFSSL_NO_ML_DSA_44) || !defined(WOLFSSL_NO_ML_DSA_87)
#ifndef WOLFSSL_NO_ML_DSA_65

/* Check random value is in valid range.
 *
 * FIPS 204 Section 7.1, Algorithm 15 CoeffFromHalfByte(b)
 *   1: if eta = 2 and b < 15
 *   2: else
 *   3:     if eta = 4 and b < 9
 *
 * @param [in] b    Random half-byte (nibble) value.
 * @param [in] eta  Range specifier of result.
 * @return  Value in range of -ETA..ETA on success.
 */
#define MLDSA_COEFF_S_VALID(b, eta)                             \
    (((eta) == MLDSA_ETA_2) ? MLDSA_COEFF_S_VALID_ETA2(b)       \
                                : MLDSA_COEFF_S_VALID_ETA4(b))

/* Convert random value 0..15 to a value in range of -ETA..ETA.
 *
 * FIPS 204 Section 7.1, Algorithm 15 CoeffFromHalfByte(b)
 *   1: if eta = 2            then return 2 - (b mod 5)
 *   2: else
 *   3:     if eta = 4           then return 4 - b
 *   ...
 *   6: end if
 *
 * @param [in] b    Random half-byte (nibble) value.
 * @param [in] eta  Range specifier of result.
 * @return  Value in range of -ETA..ETA on success.
 */
#define MLDSA_COEFF_S(b, eta)                               \
    (((eta) == MLDSA_ETA_2) ? MLDSA_COEFF_S_ETA2(b)         \
                                : MLDSA_COEFF_S_ETA4(b))

#else

/* Check random value is in valid range.
 *
 * FIPS 204 Section 7.1, Algorithm 15 CoeffFromHalfByte(b)
 *   1: if             b < 15
 *
 * @param [in] b    Random half-byte (nibble) value.
 * @param [in] eta  Range specifier of result. Will always be 2 - unused.
 * @return  1 when value less than 9.
 * @return  0 when value greater than or equal to 9.
 */
#define MLDSA_COEFF_S_VALID(b, eta) \
    MLDSA_COEFF_S_VALID_ETA2(b)

/* Convert random value 0..15 to a value in range of -2..2.
 *
 * FIPS 204 Section 7.1, Algorithm 15 CoeffFromHalfByte(b)
 *   1:                            return 2 - (b mod 5)
 *
 * @param [in] b    Random half-byte (nibble) value.
 * @param [in] eta  Range specifier of result. Will always be 2 - unused.
 * @return  Value in range of -2..2 on success.
 */
#define MLDSA_COEFF_S(b, eta)   \
    MLDSA_COEFF_S_ETA2(b)

#endif /*  WOLFSSL_NO_ML_DSA_65 */

#else

/* Check random value is in valid range.
 *
 * FIPS 204 Section 7.1, Algorithm 15 CoeffFromHalfByte(b)
 *   3:     if             b < 9
 *
 * @param [in] b    Random half-byte (nibble) value.
 * @param [in] eta  Range specifier of result. Will always be 4 - unused.
 * @return  1 when value less than 9.
 * @return  0 when value greater than or equal to 9.
 */
#define MLDSA_COEFF_S_VALID(b, eta) \
    MLDSA_COEFF_S_VALID_ETA4(b)

/* Convert random value 0..15 to a value in range of -4..4.
 *
 * FIPS 204 Section 7.1, Algorithm 15 CoeffFromHalfByte(b)
 *   3:                               return 4 - b
 *
 * @param [in] b    Random half-byte (nibble) value.
 * @param [in] eta  Range specifier of result. Will always be 4 - unused.
 * @return  Value in range of -4..4 on success.
 */
#define MLDSA_COEFF_S(b, eta)   \
    MLDSA_COEFF_S_ETA4(b)

#endif /* !WOLFSSL_NO_ML_DSA_44 || !WOLFSSL_NO_ML_DSA_87 */

/* Extract a coefficient from a nibble of z.
 *
 * Breaks out of loop when we have enough coefficients.
 *
 * @param [in] z    A random value.
 * @param [in] rs   Amount to shift right.
 * @param [in] t    Temporary result.
 * @param [in] eta  ETA value from parameters.
 * @return  Value in range -eta..eta on success.
 * @return  Falsam (0x10) when random value out of range.
 */
#define EXTRACT_COEFF_NIBBLE_CHECK_J(z, rs, t, eta)                     \
        (t) = (sword8)(((z) >> (rs)) & 0xf);                            \
        /* Step 7: Check we have a valid coefficient. */                \
        if (MLDSA_COEFF_S_VALID(t, eta)) {                              \
            (t) = (sword8)MLDSA_COEFF_S(t, eta);                        \
            /* Step 8: Store coefficient as next polynomial value.      \
             * Step 9: Increment count of polynomial values set. */     \
            s[j++] = (sword32)(t);                                      \
            if (j == MLDSA_N) {                                         \
                break;                                                  \
            }                                                           \
        }

/* Extract a coefficient from a nibble of z.
 *
 * @param [in] z    A random value.
 * @param [in] rs   Amount to shift right.
 * @param [in] t    Temporary result.
 * @param [in] eta  ETA value from parameters.
 * @return  Value in range -eta..eta on success.
 * @return  Falsam (0x10) when random value out of range.
 */
#define EXTRACT_COEFF_NIBBLE(z, rs, t, eta)                             \
        (t) = (sword8)(((z) >> (rs)) & 0xf);                            \
        /* Step 7: Check we have a valid coefficient. */                \
        if (MLDSA_COEFF_S_VALID(t, eta)) {                              \
            (t) = (sword8)MLDSA_COEFF_S(t, eta);                        \
            /* Step 8: Store coefficient as next polynomial value.      \
             * Step 9: Increment count of polynomial values set. */     \
            s[j++] = (sword32)(t);                                      \
        }


/* Extract coefficients from hash - z.
 *
 * FIPS 204 Section 7.3, Algorithm 31 RejBoundedPoly(rho)
 *   2: c <- 0
 *   5:    z0 <- CoeffFromHalfByte(z mod 16, eta)
 *   6:    z1 <- CoeffFromHalfByte(lower(z / 16), eta)
 *   7:    if z0 != falsam then
 *   8:         aj <- z0
 *   9:         j <- j + 1
 *  10:    end if
 *  11:    if z1 != falsam then
 *  12:         aj <- z1
 *  13:         j <- j + 1
 *  14:    end if
 *  15:    c <- c + 1
 *
 * @param [in]      z     Hash data to extract coefficients from.
 * @param [in]      zLen  Length of z in bytes.
 * @param [in]      eta   Range specifier of each value.
 * @param [out]     s     Polynomial to fill with coefficients.
 * @param [in, out] cnt   Current count of coefficients in polynomial.
 */
static void mldsa_extract_coeffs(const byte* z, unsigned int zLen,
    byte eta, sword32* s, unsigned int* cnt)
{
#if defined(MLDSA_ASM_EXTRACT)
    if (eta == MLDSA_ETA_2) {
        mldsa_extract_coeffs_eta2_neon(z, zLen, s, cnt);
    }
    else {
        mldsa_extract_coeffs_eta4_neon(z, zLen, s, cnt);
    }
#else
#ifdef WOLFSSL_MLDSA_NO_LARGE_CODE
    unsigned int j = *cnt;
    unsigned int c;

    (void)eta;

    /* Extract values from the squeezed data. */
    for (c = 0; c < zLen; c++) {
        sword8 t;

        /* Step 5: Get coefficient from bottom nibble. */
        EXTRACT_COEFF_NIBBLE_CHECK_J(z[c], 0, t, eta);
        /* Step 6: Get coefficient from top nibble. */
        EXTRACT_COEFF_NIBBLE_CHECK_J(z[c], 4, t, eta);
    }

    *cnt = j;
#else
    unsigned int j = *cnt;
    unsigned int c;
    unsigned int min = (MLDSA_N - j) / 2;

    (void)eta;

#if defined(LITTLE_ENDIAN_ORDER)
#ifdef WC_64BIT_CPU
    min &= ~(unsigned int)7;
    /* Extract values from the squeezed data. */
    for (c = 0; c < min; c += 8) {
        word64 z64 = readUnalignedWord64(z + c);
        sword8 t;

        /* Do each nibble from lowest to highest 16 at a time. */
        EXTRACT_COEFF_NIBBLE(z64,  0, t, eta);
        EXTRACT_COEFF_NIBBLE(z64,  4, t, eta);
        EXTRACT_COEFF_NIBBLE(z64,  8, t, eta);
        EXTRACT_COEFF_NIBBLE(z64, 12, t, eta);
        EXTRACT_COEFF_NIBBLE(z64, 16, t, eta);
        EXTRACT_COEFF_NIBBLE(z64, 20, t, eta);
        EXTRACT_COEFF_NIBBLE(z64, 24, t, eta);
        EXTRACT_COEFF_NIBBLE(z64, 28, t, eta);
        EXTRACT_COEFF_NIBBLE(z64, 32, t, eta);
        EXTRACT_COEFF_NIBBLE(z64, 36, t, eta);
        EXTRACT_COEFF_NIBBLE(z64, 40, t, eta);
        EXTRACT_COEFF_NIBBLE(z64, 44, t, eta);
        EXTRACT_COEFF_NIBBLE(z64, 48, t, eta);
        EXTRACT_COEFF_NIBBLE(z64, 52, t, eta);
        EXTRACT_COEFF_NIBBLE(z64, 56, t, eta);
        EXTRACT_COEFF_NIBBLE(z64, 60, t, eta);
    }
#else
    min &= ~(unsigned int)3;
    /* Extract values from the squeezed data. */
    for (c = 0; c < min; c += 4) {
        word32 z32 = readUnalignedWord32(z + c);
        sword8 t;

        /* Do each nibble from lowest to highest 8 at a time. */
        EXTRACT_COEFF_NIBBLE(z32,  0, t, eta);
        EXTRACT_COEFF_NIBBLE(z32,  4, t, eta);
        EXTRACT_COEFF_NIBBLE(z32,  8, t, eta);
        EXTRACT_COEFF_NIBBLE(z32, 12, t, eta);
        EXTRACT_COEFF_NIBBLE(z32, 16, t, eta);
        EXTRACT_COEFF_NIBBLE(z32, 20, t, eta);
        EXTRACT_COEFF_NIBBLE(z32, 24, t, eta);
        EXTRACT_COEFF_NIBBLE(z32, 28, t, eta);
    }
#endif
#else
    /* Extract values from the squeezed data. */
    for (c = 0; c < min; c++) {
        sword8 t;

        /* Step 5: Get coefficient from bottom nibble. */
        EXTRACT_COEFF_NIBBLE(z[c], 0, t, eta);
        EXTRACT_COEFF_NIBBLE(z[c], 4, t, eta);
    }
#endif
    if (j != MLDSA_N) {
        /* Extract values from the squeezed data. */
        for (; c < zLen; c++) {
            sword8 t;

            EXTRACT_COEFF_NIBBLE_CHECK_J(z[c], 0, t, eta);
            EXTRACT_COEFF_NIBBLE_CHECK_J(z[c], 4, t, eta);
        }
    }

    *cnt = j;
#endif
#endif /* MLDSA_ASM_EXTRACT */
}

/* Extract coefficients for a caller not already holding the vector registers.
 * The batched gen_s lanes call mldsa_extract_coeffs() directly - their caller
 * holds the registers for the whole lane - but rej_bound_poly squeezes
 * through the SHA-3 API between extractions, which takes its own claim, so
 * the claim is held around each extraction alone and never nests.
 *
 * @return  0 on success, or the error from a refused vector-register save.
 */
static int mldsa_extract_coeffs_vregs(const byte* z, unsigned int zLen,
    byte eta, sword32* s, unsigned int* cnt)
{
#if defined(MLDSA_ASM_EXTRACT)
    int ret = SAVE_VECTOR_REGISTERS2();

    if (ret == 0) {
        mldsa_extract_coeffs(z, zLen, eta, s, cnt);
        RESTORE_VECTOR_REGISTERS();
    }
    return ret;
#else
    mldsa_extract_coeffs(z, zLen, eta, s, cnt);
    return 0;
#endif
}

/* Create polynomial from hashing the seed with bounded values.
 *
 * FIPS 204 Section 7.3, Algorithm 31 RejBoundedPoly(rho)
 *   1: j <- 0
 *      ...
 *   3: while j < 256 do
 *   4:    z <- H(rho)[[c]]
 *         ... [Extract coefficients into polynomial from z]
 *  16: end while
 *  17: return a
 *
 * @param [in, out] shake256  SHAKE-256 object.
 * @param [in]      seed      Seed, rho, to hash to generate values.
 * @param [out]     s         Polynomial with coefficients in -eta..eta.
 * @param [in]      eta       Range specifier of each value.
 * @return  0 on success.
 * @return  Negative on hash error.
 */
static int mldsa_rej_bound_poly(wc_Shake* shake256, byte* seed, sword32* s,
    byte eta)
{
#ifdef WOLFSSL_MLDSA_SMALL
    int ret;
    unsigned int j = 0;
    byte z[MLDSA_GEN_S_BLOCK_BYTES];

    /* z will hold secret s1/s2 bytes squeezed below; baseline-zero and register
     * it up front so every path to the ForceZero is covered. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    XMEMSET(z, 0, sizeof(z));
    wc_MemZero_Add("mldsa_rej_bound_poly z", z, sizeof(z));
#endif
    /* Initialize SHAKE-256 object for new hash. */
    ret = wc_Shake256_Reset(shake256);
    if (ret == 0) {
        /* Absorb the seed. */
        ret = wc_Shake256_Absorb(shake256, seed, MLDSA_GEN_S_SEED_SZ);
    }
    if (ret == 0) {
        do {
            /* Squeeze out another block. */
            ret = wc_Shake256_SqueezeBlocks(shake256, z, 1);
            if (ret != 0) {
                break;
            }
            /* Extract up to the 256 valid coefficients for polynomial. */
            ret = mldsa_extract_coeffs_vregs(z, MLDSA_GEN_S_BLOCK_BYTES, eta,
                s, &j);
        }
        /* Check we got enough values to fill polynomial. */
        while ((ret == 0) && (j < MLDSA_N));
    }

    /* z holds the secret s1/s2 bytes. */
    ForceZero(z, sizeof(z));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(z, sizeof(z));
#endif
    return ret;
#else
    int ret;
    unsigned int j = 0;
    WC_DECLARE_VAR(z, byte, MLDSA_GEN_S_BYTES, NULL);

    WC_ALLOC_VAR_EX(z, byte, MLDSA_GEN_S_BYTES, NULL, DYNAMIC_TYPE_MLDSA,
                    return MEMORY_E);

    /* Absorb seed and squeeze out some blocks. */
    ret = mldsa_squeeze256(shake256, seed, MLDSA_GEN_S_SEED_SZ, z,
        MLDSA_GEN_S_NBLOCKS);
    if (ret == 0) {
        /* Extract up to 256 valid coefficients for polynomial. */
        ret = mldsa_extract_coeffs_vregs(z, MLDSA_GEN_S_BYTES, eta, s, &j);
        /* Check we got enough values to fill polynomial. */
        while ((ret == 0) && (j < MLDSA_N)) {
            /* Squeeze out another block. */
            ret = wc_Shake256_SqueezeBlocks(shake256, z, 1);
            if (ret != 0) {
                break;
            }
            /* Extract up to the 256 valid coefficients for polynomial. */
            ret = mldsa_extract_coeffs_vregs(z, MLDSA_GEN_S_BLOCK_BYTES, eta,
                s, &j);
        }
    }

    /* z holds the secret s1/s2 bytes. */
    ForceZero(z, MLDSA_GEN_S_BYTES);
    WC_FREE_VAR_EX(z, NULL, DYNAMIC_TYPE_MLDSA);
    return ret;
#endif
}

#ifndef WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM
#if defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)
#ifndef WOLFSSL_NO_ML_DSA_44
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  s           Vectors s1 and s2 of small coefficients.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_s_4_4_avx2(sword32* s[2], byte* seed)
{
    int k;
    int l;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[4 * MLDSA_GEN_S_BLOCK_BYTES];
    word64 state[25 * 4];
#endif
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    unsigned int ctr3;
    byte* p;

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(4 * MLDSA_GEN_S_BLOCK_BYTES, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    for (k = 0; k < 2; k++) {
        for (l = 0; l < 4; l++) {
            state[8*4 + l] = 0x1f0000U + ((word32)k * 4U + (word32)l);
        }

        ctr0 = 0;
        ctr1 = 0;
        ctr2 = 0;
        ctr3 = 0;

        sha3_256_blocksx4_seed_64_avx2(state, seed);
        wc_mldsa_redistribute_17_rand_avx2(state,
            rand + 0 * MLDSA_GEN_S_BLOCK_BYTES,
            rand + 1 * MLDSA_GEN_S_BLOCK_BYTES,
            rand + 2 * MLDSA_GEN_S_BLOCK_BYTES,
            rand + 3 * MLDSA_GEN_S_BLOCK_BYTES);

        do {
            p = rand;
            if (ctr0 < MLDSA_N) {
                wc_mldsa_extract_coeffs_eta2_avx2(p,
                    MLDSA_GEN_S_BLOCK_BYTES, s[k] + 0 * MLDSA_N + ctr0,
                    &ctr0);
            }
            p += MLDSA_GEN_S_BLOCK_BYTES;
            if (ctr1 < MLDSA_N) {
                wc_mldsa_extract_coeffs_eta2_avx2(p,
                    MLDSA_GEN_S_BLOCK_BYTES, s[k] + 1 * MLDSA_N + ctr1,
                    &ctr1);
            }
            p += MLDSA_GEN_S_BLOCK_BYTES;
            if (ctr2 < MLDSA_N) {
                wc_mldsa_extract_coeffs_eta2_avx2(p,
                    MLDSA_GEN_S_BLOCK_BYTES, s[k] + 2 * MLDSA_N + ctr2,
                    &ctr2);
            }
            p += MLDSA_GEN_S_BLOCK_BYTES;
            if (ctr3 < MLDSA_N) {
                wc_mldsa_extract_coeffs_eta2_avx2(p,
                    MLDSA_GEN_S_BLOCK_BYTES, s[k] + 3 * MLDSA_N + ctr3,
                    &ctr3);
            }

            if ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N) ||
                   (ctr3 < MLDSA_N)) {
                sha3_blocksx4_avx2(state);
                wc_mldsa_redistribute_17_rand_avx2(state,
                    rand + 0 * MLDSA_GEN_S_BLOCK_BYTES,
                    rand + 1 * MLDSA_GEN_S_BLOCK_BYTES,
                    rand + 2 * MLDSA_GEN_S_BLOCK_BYTES,
                    rand + 3 * MLDSA_GEN_S_BLOCK_BYTES);
            }
        }
        /* Create more blocks if too many rejected. */
        while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N) ||
               (ctr3 < MLDSA_N));
    }

    /* rand/state hold secret s-vector material. */
    ForceZero(rand, 4 * MLDSA_GEN_S_BLOCK_BYTES);
    ForceZero(state, sizeof(word64) * 25 * 4);
    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif

#ifndef WOLFSSL_NO_ML_DSA_65
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  s           Vectors s1 and s2 of small coefficients.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_s_5_6_avx2(sword32* s[2], byte* seed)
{
    int k;
    int l;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[4 * MLDSA_GEN_S_BLOCK_BYTES];
    word64 state[25 * 4];
#endif
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    unsigned int ctr3;
    byte* p;
    sword32* sa[3][4] = {
        { &s[0][0 * MLDSA_N], &s[0][1 * MLDSA_N],
          &s[0][2 * MLDSA_N], &s[0][3 * MLDSA_N] },
        { &s[0][4 * MLDSA_N], &s[1][0 * MLDSA_N],
          &s[1][1 * MLDSA_N], &s[1][2 * MLDSA_N] },
        { &s[1][3 * MLDSA_N], &s[1][4 * MLDSA_N],
          &s[1][5 * MLDSA_N], NULL               }
    };

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(4 * MLDSA_GEN_S_BLOCK_BYTES, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    for (k = 0; k < 2; k++) {
        for (l = 0; l < 4; l++) {
            state[8*4 + l] = 0x1f0000U + ((word32)k * 4U + (word32)l);
        }

        ctr0 = 0;
        ctr1 = 0;
        ctr2 = 0;
        ctr3 = 0;

        sha3_256_blocksx4_seed_64_avx2(state, seed);
        wc_mldsa_redistribute_17_rand_avx2(state,
            rand + 0 * MLDSA_GEN_S_BLOCK_BYTES,
            rand + 1 * MLDSA_GEN_S_BLOCK_BYTES,
            rand + 2 * MLDSA_GEN_S_BLOCK_BYTES,
            rand + 3 * MLDSA_GEN_S_BLOCK_BYTES);

        do {
            p = rand;
            if (ctr0 < MLDSA_N) {
                wc_mldsa_extract_coeffs_eta4_avx2(p,
                    MLDSA_GEN_S_BLOCK_BYTES, sa[k][0] + ctr0, &ctr0);
            }
            p += MLDSA_GEN_S_BLOCK_BYTES;
            if (ctr1 < MLDSA_N) {
                wc_mldsa_extract_coeffs_eta4_avx2(p,
                    MLDSA_GEN_S_BLOCK_BYTES, sa[k][1] + ctr1, &ctr1);
            }
            p += MLDSA_GEN_S_BLOCK_BYTES;
            if (ctr2 < MLDSA_N) {
                wc_mldsa_extract_coeffs_eta4_avx2(p,
                    MLDSA_GEN_S_BLOCK_BYTES, sa[k][2] + ctr2, &ctr2);
            }
            p += MLDSA_GEN_S_BLOCK_BYTES;
            if (ctr3 < MLDSA_N) {
                wc_mldsa_extract_coeffs_eta4_avx2(p,
                    MLDSA_GEN_S_BLOCK_BYTES, sa[k][3] + ctr3, &ctr3);
            }

            if ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N) ||
                   (ctr3 < MLDSA_N)) {
                sha3_blocksx4_avx2(state);
                wc_mldsa_redistribute_17_rand_avx2(state,
                    rand + 0 * MLDSA_GEN_S_BLOCK_BYTES,
                    rand + 1 * MLDSA_GEN_S_BLOCK_BYTES,
                    rand + 2 * MLDSA_GEN_S_BLOCK_BYTES,
                    rand + 3 * MLDSA_GEN_S_BLOCK_BYTES);
            }
        }
        /* Create more blocks if too many rejected. */
        while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N) ||
               (ctr3 < MLDSA_N));
    }

    for (l = 0; l < 4; l++) {
        state[8*4 + l] = 0x1f0000U + 8U + (word32)l;
    }

    ctr0 = 0;
    ctr1 = 0;
    ctr2 = 0;

    sha3_256_blocksx4_seed_64_avx2(state, seed);
    wc_mldsa_redistribute_17_rand_avx2(state,
        rand + 0 * MLDSA_GEN_S_BLOCK_BYTES,
        rand + 1 * MLDSA_GEN_S_BLOCK_BYTES,
        rand + 2 * MLDSA_GEN_S_BLOCK_BYTES,
        rand + 3 * MLDSA_GEN_S_BLOCK_BYTES);

    do {
        p = rand;
        if (ctr0 < MLDSA_N) {
            wc_mldsa_extract_coeffs_eta4_avx2(p, MLDSA_GEN_S_BLOCK_BYTES,
                sa[k][0] + ctr0, &ctr0);
        }
        p += MLDSA_GEN_S_BLOCK_BYTES;
        if (ctr1 < MLDSA_N) {
            wc_mldsa_extract_coeffs_eta4_avx2(p, MLDSA_GEN_S_BLOCK_BYTES,
                sa[k][1] + ctr1, &ctr1);
        }
        p += MLDSA_GEN_S_BLOCK_BYTES;
        if (ctr2 < MLDSA_N) {
            wc_mldsa_extract_coeffs_eta4_avx2(p, MLDSA_GEN_S_BLOCK_BYTES,
                sa[k][2] + ctr2, &ctr2);
        }

        if ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N)) {
            sha3_blocksx4_avx2(state);
            wc_mldsa_redistribute_17_rand_avx2(state,
                rand + 0 * MLDSA_GEN_S_BLOCK_BYTES,
                rand + 1 * MLDSA_GEN_S_BLOCK_BYTES,
                rand + 2 * MLDSA_GEN_S_BLOCK_BYTES,
                rand + 3 * MLDSA_GEN_S_BLOCK_BYTES);
        }
    }
    /* Create more blocks if too many rejected. */
    while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N));

    /* rand/state hold secret s-vector material. */
    ForceZero(rand, 4 * MLDSA_GEN_S_BLOCK_BYTES);
    ForceZero(state, sizeof(word64) * 25 * 4);
    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif

#ifndef WOLFSSL_NO_ML_DSA_87
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  s           Vectors s1 and s2 of small coefficients.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_s_7_8_avx2(sword32* s[2], byte* seed)
{
    int k;
    int l;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[4 * MLDSA_GEN_S_BLOCK_BYTES];
    word64 state[25 * 4];
#endif
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    unsigned int ctr3;
    byte* p;
    sword32* sa[4][4] = {
        { &s[0][0 * MLDSA_N], &s[0][1 * MLDSA_N],
          &s[0][2 * MLDSA_N], &s[0][3 * MLDSA_N] },
        { &s[0][4 * MLDSA_N], &s[0][5 * MLDSA_N],
          &s[0][6 * MLDSA_N], &s[1][0 * MLDSA_N] },
        { &s[1][1 * MLDSA_N], &s[1][2 * MLDSA_N],
          &s[1][3 * MLDSA_N], &s[1][4 * MLDSA_N] },
        { &s[1][5 * MLDSA_N], &s[1][6 * MLDSA_N],
          &s[1][7 * MLDSA_N], NULL               }
    };

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(4 * MLDSA_GEN_S_BLOCK_BYTES, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    for (k = 0; k < 3; k++) {
        for (l = 0; l < 4; l++) {
            state[8*4 + l] = 0x1f0000U + ((word32)k * 4U + (word32)l);
        }

        ctr0 = 0;
        ctr1 = 0;
        ctr2 = 0;
        ctr3 = 0;

        sha3_256_blocksx4_seed_64_avx2(state, seed);
        wc_mldsa_redistribute_17_rand_avx2(state,
            rand + 0 * MLDSA_GEN_S_BLOCK_BYTES,
            rand + 1 * MLDSA_GEN_S_BLOCK_BYTES,
            rand + 2 * MLDSA_GEN_S_BLOCK_BYTES,
            rand + 3 * MLDSA_GEN_S_BLOCK_BYTES);

        do {
            p = rand;
            if (ctr0 < MLDSA_N) {
                wc_mldsa_extract_coeffs_eta2_avx2(p,
                    MLDSA_GEN_S_BLOCK_BYTES, sa[k][0] + ctr0, &ctr0);
            }
            p += MLDSA_GEN_S_BLOCK_BYTES;
            if (ctr1 < MLDSA_N) {
                wc_mldsa_extract_coeffs_eta2_avx2(p,
                    MLDSA_GEN_S_BLOCK_BYTES, sa[k][1] + ctr1, &ctr1);
            }
            p += MLDSA_GEN_S_BLOCK_BYTES;
            if (ctr2 < MLDSA_N) {
                wc_mldsa_extract_coeffs_eta2_avx2(p,
                    MLDSA_GEN_S_BLOCK_BYTES, sa[k][2] + ctr2, &ctr2);
            }
            p += MLDSA_GEN_S_BLOCK_BYTES;
            if (ctr3 < MLDSA_N) {
                wc_mldsa_extract_coeffs_eta2_avx2(p,
                    MLDSA_GEN_S_BLOCK_BYTES, sa[k][3] + ctr3, &ctr3);
            }

            if ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N) ||
                   (ctr3 < MLDSA_N)) {
                sha3_blocksx4_avx2(state);
                wc_mldsa_redistribute_17_rand_avx2(state,
                    rand + 0 * MLDSA_GEN_S_BLOCK_BYTES,
                    rand + 1 * MLDSA_GEN_S_BLOCK_BYTES,
                    rand + 2 * MLDSA_GEN_S_BLOCK_BYTES,
                    rand + 3 * MLDSA_GEN_S_BLOCK_BYTES);
            }
        }
        /* Create more blocks if too many rejected. */
        while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N) ||
               (ctr3 < MLDSA_N));
    }

    for (l = 0; l < 4; l++) {
        state[8*4 + l] = 0x1f0000U + 12U + (word32)l;
    }

    ctr0 = 0;
    ctr1 = 0;
    ctr2 = 0;

    sha3_256_blocksx4_seed_64_avx2(state, seed);
    wc_mldsa_redistribute_17_rand_avx2(state,
        rand + 0 * MLDSA_GEN_S_BLOCK_BYTES,
        rand + 1 * MLDSA_GEN_S_BLOCK_BYTES,
        rand + 2 * MLDSA_GEN_S_BLOCK_BYTES,
        rand + 3 * MLDSA_GEN_S_BLOCK_BYTES);

    do {
        p = rand;
        if (ctr0 < MLDSA_N) {
            wc_mldsa_extract_coeffs_eta2_avx2(p, MLDSA_GEN_S_BLOCK_BYTES,
                sa[k][0] + ctr0, &ctr0);
        }
        p += MLDSA_GEN_S_BLOCK_BYTES;
        if (ctr1 < MLDSA_N) {
            wc_mldsa_extract_coeffs_eta2_avx2(p, MLDSA_GEN_S_BLOCK_BYTES,
                sa[k][1] + ctr1, &ctr1);
        }
        p += MLDSA_GEN_S_BLOCK_BYTES;
        if (ctr2 < MLDSA_N) {
            wc_mldsa_extract_coeffs_eta2_avx2(p, MLDSA_GEN_S_BLOCK_BYTES,
                sa[k][2] + ctr2, &ctr2);
        }

        if ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N)) {
            sha3_blocksx4_avx2(state);
            wc_mldsa_redistribute_17_rand_avx2(state,
                rand + 0 * MLDSA_GEN_S_BLOCK_BYTES,
                rand + 1 * MLDSA_GEN_S_BLOCK_BYTES,
                rand + 2 * MLDSA_GEN_S_BLOCK_BYTES,
                rand + 3 * MLDSA_GEN_S_BLOCK_BYTES);
        }
    }
    /* Create more blocks if too many rejected. */
    while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N));

    /* rand/state hold secret s-vector material. */
    ForceZero(rand, 4 * MLDSA_GEN_S_BLOCK_BYTES);
    ForceZero(state, sizeof(word64) * 25 * 4);
    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif

#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
/* Deterministically generate the secret vectors s1 and s2.
 *
 * Squeezes eight SHAKE-256 instances at a time with the AVX512 Keccak rather
 * than the four of the AVX2 implementation. The two vectors are sampled as one
 * run of s1Len + s2Len polynomials, nonce n for polynomial n, so a batch may
 * straddle the boundary between them. A final batch with fewer than eight
 * polynomials still runs all eight lanes and discards the surplus.
 *
 * @param  [out]  s1     First vector of polynomials.
 * @param  [in]   s1Len  Dimension of first vector.
 * @param  [out]  s2     Second vector of polynomials.
 * @param  [in]   s2Len  Dimension of second vector.
 * @param  [in]   eta    Range specifier of each value.
 * @param  [in]   seed   Bytes to seed XOF generation.
 * @param  [in]   heap   Dynamic memory allocation hint.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_s_avx512(sword32* s1, byte s1Len, sword32* s2,
    byte s2Len, byte eta, byte* seed, void* heap)
{
    unsigned int i;
    unsigned int n;
    unsigned int cnt;
    unsigned int done;
    unsigned int total = (unsigned int)s1Len + s2Len;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[8 * MLDSA_GEN_S_BLOCK_BYTES];
    word64 state[25 * 8];
#endif
    sword32* sp[8];
    unsigned int ctr[8];

    (void)heap;

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(8 * MLDSA_GEN_S_BLOCK_BYTES, heap,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 8, heap,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, heap, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, heap, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    for (n = 0; n < total; n += 8) {
        cnt = total - n;
        if (cnt > 8) {
            cnt = 8;
        }

        for (i = 0; i < 8; i++) {
            ctr[i] = 0;
            if (i < cnt) {
                unsigned int e = n + i;
                if (e < s1Len) {
                    sp[i] = s1 + e * MLDSA_N;
                }
                else {
                    sp[i] = s2 + (e - s1Len) * MLDSA_N;
                }
                state[8 * 8 + i] = 0x1f0000U + e;
            }
            else {
                /* Unused lane - any nonce will do, the output is discarded. */
                sp[i] = NULL;
                state[8 * 8 + i] = 0x1f0000U;
            }
        }

        sha3_256_blocksx8_seed_64_avx512(state, seed);
        wc_mldsa_redistribute_17_rand_x8_avx512(state, rand,
            MLDSA_GEN_S_BLOCK_BYTES);

        do {
            for (i = 0; i < cnt; i++) {
                if (ctr[i] < MLDSA_N) {
                    byte* p = rand + i * MLDSA_GEN_S_BLOCK_BYTES;
                    if (eta == MLDSA_ETA_2) {
                        wc_mldsa_extract_coeffs_eta2_avx512(p,
                            MLDSA_GEN_S_BLOCK_BYTES, sp[i] + ctr[i], &ctr[i]);
                    }
                    else {
                        wc_mldsa_extract_coeffs_eta4_avx512(p,
                            MLDSA_GEN_S_BLOCK_BYTES, sp[i] + ctr[i], &ctr[i]);
                    }
                }
            }

            done = 1;
            for (i = 0; i < cnt; i++) {
                if (ctr[i] < MLDSA_N) {
                    done = 0;
                }
            }
            if (!done) {
                sha3_blocksx8_avx512(state);
                wc_mldsa_redistribute_17_rand_x8_avx512(state, rand,
                    MLDSA_GEN_S_BLOCK_BYTES);
            }
        }
        /* Create more blocks if too many rejected. */
        while (!done);
    }

    /* rand/state hold secret s-vector material. */
    ForceZero(rand, 8 * MLDSA_GEN_S_BLOCK_BYTES);
    ForceZero(state, sizeof(word64) * 25 * 8);
    WC_FREE_VAR_EX(rand, heap, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, heap, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif /* WOLFSSL_MLDSA_HAVE_INTEL_AVX512 */
#elif defined(MLDSA_RISCV_BLOCKSXN)
/* Deterministically generate the vectors s1 and s2 with small coefficients.
 *
 * The s1Len + s2Len SHAKE-256 streams (nonce = vector index) are made up to
 * MLDSA_RISCV_XN_MAX at a time and all permuted together until every
 * polynomial of the batch is full.
 *
 * @param  [out]  s1     First vector of polynomials.
 * @param  [in]   s1Len  Dimension of first vector.
 * @param  [out]  s2     Second vector of polynomials.
 * @param  [in]   s2Len  Dimension of second vector.
 * @param  [in]   eta    Range specifier of each value.
 * @param  [in]   seed   64-byte private seed.
 * @return  0 on success.
 */
static int wc_mldsa_gen_s_riscv64(sword32* s1, byte s1Len, sword32* s2,
    byte s2Len, byte eta, byte* seed)
{
    unsigned int ctr[MLDSA_RISCV_XN_MAX];
    unsigned int entries = (unsigned int)s1Len + s2Len;
    unsigned int e;
    unsigned int i;
    unsigned int n;
    word32 more;
    WC_DECLARE_VAR(state, word64, MLDSA_RISCV_XN_MAX * 25, NULL);

    WC_ALLOC_VAR_EX(state, word64, MLDSA_RISCV_XN_MAX * 25, NULL,
        DYNAMIC_TYPE_TMP_BUFFER, return MEMORY_E);

    for (e = 0; e < entries; e += n) {
        n = entries - e;
        if (n > MLDSA_RISCV_XN_MAX) {
            n = MLDSA_RISCV_XN_MAX;
        }
        for (i = 0; i < n; i++) {
            state[i * 25 + 8] = 0x1f0000U + e + i;
            ctr[i] = 0;
        }

        sha3_256_blocksxn_seed_64_riscv64(state, seed, n);
        for (;;) {
            /* Extract coefficients to fill each polynomial. */
            more = 0;
            for (i = 0; i < n; i++) {
                if (ctr[i] < MLDSA_N) {
                    unsigned int v = e + i;
                    sword32* poly = (v < s1Len) ? (s1 + v * MLDSA_N) :
                        (s2 + (v - s1Len) * MLDSA_N);
                    mldsa_extract_coeffs((byte*)(state + i * 25),
                        MLDSA_GEN_S_BLOCK_BYTES, eta, poly, &ctr[i]);
                    if (ctr[i] < MLDSA_N) {
                        more |= (word32)1 << i;
                    }
                }
            }
            if (!more) {
                break;
            }
            /* Squeeze the next block of the streams not yet full. */
            sha3_blocksxn_mask_riscv64(state, n, more);
        }
    }

    /* state holds secret s-vector material. */
    ForceZero(state, sizeof(word64) * MLDSA_RISCV_XN_MAX * 25);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#elif defined(MLDSA_ASM_BLOCKSX3)
#ifndef WOLFSSL_NO_ML_DSA_44
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Vectos of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_s_4_4_arm(sword32* s[2], byte* seed)
{
    int l;
#ifdef WOLFSSL_SMALL_STACK
    word64 *state = NULL;
#else
    word64 state[25 * 3];
#endif
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    byte* p;

#ifdef WOLFSSL_SMALL_STACK
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 3, NULL,
                             DYNAMIC_TYPE_TMP_BUFFER);
    if (state == NULL) {
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    /* 4xN arrays for s1 + 2xN arrays for s2. */
    for (l = 0; l < 6; l += 3) {
        state[0*25 + 8] = 0x1f0000 + l + 0;
        state[1*25 + 8] = 0x1f0000 + l + 1;
        state[2*25 + 8] = 0x1f0000 + l + 2;

        mlkem_shake256_blocksx3_seed_64(state, seed);

        ctr0 = 0;
        ctr1 = 0;
        ctr2 = 0;

        do {
            p = (byte*)state;

            if (ctr0 < MLDSA_N) {
                mldsa_extract_coeffs(p, MLDSA_GEN_S_BLOCK_BYTES,
                    MLDSA_ETA_2,
                    s[(l + 0) / 4] + ((l + 0) % 4) * MLDSA_N, &ctr0);
            }
            p += 25 * 8;
            if (ctr1 < MLDSA_N) {
                mldsa_extract_coeffs(p, MLDSA_GEN_S_BLOCK_BYTES,
                    MLDSA_ETA_2,
                    s[(l + 1) / 4] + ((l + 1) % 4) * MLDSA_N, &ctr1);
            }
            p += 25 * 8;
            if (ctr2 < MLDSA_N) {
                mldsa_extract_coeffs(p, MLDSA_GEN_S_BLOCK_BYTES,
                    MLDSA_ETA_2,
                    s[(l + 2) / 4] + ((l + 2) % 4) * MLDSA_N, &ctr2);
            }

            if ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N)) {
                mlkem_sha3_blocksx3(state);
            }
        }
        /* Create more blocks if too many rejected. */
        while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N));
    }

    /* 2xN arrays for s2 */
    state[0*25 + 8] = 0x1f0000 + 6;
    state[1*25 + 8] = 0x1f0000 + 7;

    mlkem_shake256_blocksx3_seed_64(state, seed);

    ctr0 = 0;
    ctr1 = 0;

    do {
        p = (byte*)state;

        if (ctr0 < MLDSA_N) {
            mldsa_extract_coeffs(p, MLDSA_GEN_S_BLOCK_BYTES,
                MLDSA_ETA_2, s[1] + 2 * MLDSA_N, &ctr0);
        }
        p += 25 * 8;
        if (ctr1 < MLDSA_N) {
            mldsa_extract_coeffs(p, MLDSA_GEN_S_BLOCK_BYTES,
                MLDSA_ETA_2, s[1] + 3 * MLDSA_N, &ctr1);
        }

        if ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N)) {
            mlkem_sha3_blocksx3(state);
        }
    }
    /* Create more blocks if too many rejected. */
    while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N));

    /* state holds secret s-vector material. */
    ForceZero(state, sizeof(word64) * 25 * 3);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Vectos of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_s_5_6_arm(sword32* s[2], byte* seed)
{
    int l;
#ifdef WOLFSSL_SMALL_STACK
    word64 *state = NULL;
#else
    word64 state[25 * 3];
#endif
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    byte* p;

#ifdef WOLFSSL_SMALL_STACK
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 3, NULL,
                             DYNAMIC_TYPE_TMP_BUFFER);
    if (state == NULL) {
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    /* 5xN arrays for s1 + 4xN arrays for s2. */
    for (l = 0; l < 9; l += 3) {
        state[0*25 + 8] = 0x1f0000 + l + 0;
        state[1*25 + 8] = 0x1f0000 + l + 1;
        state[2*25 + 8] = 0x1f0000 + l + 2;

        mlkem_shake256_blocksx3_seed_64(state, seed);

        ctr0 = 0;
        ctr1 = 0;
        ctr2 = 0;

        do {
            p = (byte*)state;

            if (ctr0 < MLDSA_N) {
                mldsa_extract_coeffs(p, MLDSA_GEN_S_BLOCK_BYTES,
                    MLDSA_ETA_4,
                    s[(l + 0) / 5] + ((l + 0) % 5) * MLDSA_N, &ctr0);
            }
            p += 25 * 8;
            if (ctr1 < MLDSA_N) {
                mldsa_extract_coeffs(p, MLDSA_GEN_S_BLOCK_BYTES,
                    MLDSA_ETA_4,
                    s[(l + 1) / 5] + ((l + 1) % 5) * MLDSA_N, &ctr1);
            }
            p += 25 * 8;
            if (ctr2 < MLDSA_N) {
                mldsa_extract_coeffs(p, MLDSA_GEN_S_BLOCK_BYTES,
                    MLDSA_ETA_4,
                    s[(l + 2) / 5] + ((l + 2) % 5) * MLDSA_N, &ctr2);
            }

            if ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N)) {
                mlkem_sha3_blocksx3(state);
            }
        }
        /* Create more blocks if too many rejected. */
        while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N));
    }

    /* 2xN arrays for s2 */
    state[0*25 + 8] = 0x1f0000 + 9;
    state[1*25 + 8] = 0x1f0000 + 10;

    mlkem_shake256_blocksx3_seed_64(state, seed);

    ctr0 = 0;
    ctr1 = 0;

    do {
        p = (byte*)state;

        if (ctr0 < MLDSA_N) {
            mldsa_extract_coeffs(p, MLDSA_GEN_S_BLOCK_BYTES,
                MLDSA_ETA_4, s[1] + 4 * MLDSA_N, &ctr0);
        }
        p += 25 * 8;
        if (ctr1 < MLDSA_N) {
            mldsa_extract_coeffs(p, MLDSA_GEN_S_BLOCK_BYTES,
                MLDSA_ETA_4, s[1] + 5 * MLDSA_N, &ctr1);
        }

        if ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N)) {
            mlkem_sha3_blocksx3(state);
        }
    }
    /* Create more blocks if too many rejected. */
    while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N));

    /* state holds secret s-vector material. */
    ForceZero(state, sizeof(word64) * 25 * 3);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif
#ifndef WOLFSSL_NO_ML_DSA_87
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Vectos of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_s_7_8_arm(sword32* s[2], byte* seed)
{
    int l;
#ifdef WOLFSSL_SMALL_STACK
    word64 *state = NULL;
#else
    word64 state[25 * 3];
#endif
    unsigned int ctr0;
    unsigned int ctr1;
    unsigned int ctr2;
    byte* p;
    sword32* sa[5][3] = {
        { &s[0][0 * MLDSA_N], &s[0][1 * MLDSA_N], &s[0][2 * MLDSA_N] },
        { &s[0][3 * MLDSA_N], &s[0][4 * MLDSA_N], &s[0][5 * MLDSA_N] },
        { &s[0][6 * MLDSA_N], &s[1][0 * MLDSA_N], &s[1][1 * MLDSA_N] },
        { &s[1][2 * MLDSA_N], &s[1][3 * MLDSA_N], &s[1][4 * MLDSA_N] },
        { &s[1][5 * MLDSA_N], &s[1][6 * MLDSA_N], &s[1][7 * MLDSA_N] },
    };

#ifdef WOLFSSL_SMALL_STACK
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 3, NULL,
                             DYNAMIC_TYPE_TMP_BUFFER);
    if (state == NULL) {
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    /* 7xN arrays for s1 + 8xN arrays for s2. */
    for (l = 0; l < 15; l += 3) {
        state[0*25 + 8] = 0x1f0000 + l + 0;
        state[1*25 + 8] = 0x1f0000 + l + 1;
        state[2*25 + 8] = 0x1f0000 + l + 2;

        mlkem_shake256_blocksx3_seed_64(state, seed);

        ctr0 = 0;
        ctr1 = 0;
        ctr2 = 0;

        do {
            p = (byte*)state;

            if (ctr0 < MLDSA_N) {
                mldsa_extract_coeffs(p, MLDSA_GEN_S_BLOCK_BYTES,
                    MLDSA_ETA_2, sa[l/3][0] , &ctr0);
            }
            p += 25 * 8;
            if (ctr1 < MLDSA_N) {
                mldsa_extract_coeffs(p, MLDSA_GEN_S_BLOCK_BYTES,
                    MLDSA_ETA_2, sa[l/3][1] , &ctr1);
            }
            p += 25 * 8;
            if (ctr2 < MLDSA_N) {
                mldsa_extract_coeffs(p, MLDSA_GEN_S_BLOCK_BYTES,
                    MLDSA_ETA_2, sa[l/3][2] , &ctr2);
            }

            if ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N)) {
                mlkem_sha3_blocksx3(state);
            }
        }
        /* Create more blocks if too many rejected. */
        while ((ctr0 < MLDSA_N) || (ctr1 < MLDSA_N) || (ctr2 < MLDSA_N));
    }

    /* state holds secret s-vector material. */
    ForceZero(state, sizeof(word64) * 25 * 3);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif
#endif
#endif /* !WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM */

/* Expand private seed into vectors s1 and s2.
 *
 * FIPS 204 Section 7.3, Algorithm 33 ExpandS(rho)
 *   1: for r from 0 to l - 1 do
 *   2:     s1[r] <- RejBoundedPoly(rho||IntegerToBits(r,16))
 *   3: end for
 *   4: for r from 0 to k - 1 do
 *   5:     s2[r] <- RejBoundedPoly(rho||IntegerToBits(r + l,16))
 *   6: end for
 *   7: return (s1,s2)
 *
 * @param [in, out] shake256   SHAKE-256 object.
 * @param [in]      priv_seed  Private seed, rho, to expand.
 * @param [in]      eta        Range specifier of each value.
 * @param [out]     s1         First vector of polynomials.
 * @param [in]      s1Len      Dimension of first vector.
 * @param [out]     s2         Second vector of polynomials.
 * @param [in]      s2Len      Dimension of second vector.
 * @return  0 on success.
 * @return  Negative on hash error.
 */
static int mldsa_expand_s_c(wc_Shake* shake256, byte* priv_seed, byte eta,
    sword32* s1, byte s1Len, sword32* s2, byte s2Len)
{
    int ret = 0;
    byte r;
    byte seed[MLDSA_GEN_S_SEED_SZ];

    /* Copy the seed into a buffer that has space for r. */
    XMEMCPY(seed, priv_seed, MLDSA_PRIV_SEED_SZ);
    /* Set top 8-bits of r in buffer to 0. */
    seed[MLDSA_PRIV_SEED_SZ + 1] = 0;
    /* seed now holds a copy of the secret private seed (rho_prime); register
     * it before the s1/s2 sampling loops so any later exit is covered. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mldsa gen_s seed", seed, sizeof(seed));
#endif
    /* Step 1: Each polynomial in s1. */
    for (r = 0; (ret == 0) && (r < s1Len); r++) {
        /* Set bottom 8-bits of r into buffer - little endian. */
        seed[MLDSA_PRIV_SEED_SZ] = r;

        /* Step 2: Generate polynomial for s1. */
        ret = mldsa_rej_bound_poly(shake256, seed, s1, eta);
        /* Next polynomial in s1. */
        s1 += MLDSA_N;
    }
    /* Step 4: Each polynomial in s2. */
    for (r = 0; (ret == 0) && (r < s2Len); r++) {
        /* Set bottom 8-bits of r + l into buffer - little endian. */
        seed[MLDSA_PRIV_SEED_SZ] = (byte)(r + s1Len);
        /* Step 5: Generate polynomial for s1. */
        ret = mldsa_rej_bound_poly(shake256, seed, s2, eta);
        /* Next polynomial in s2. */
        s2 += MLDSA_N;
    }

    /* seed holds a copy of the secret private seed (rho_prime) from which the
     * s1/s2 vectors are derived; zeroize it before return. */
    ForceZero(seed, sizeof(seed));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(seed, sizeof(seed));
#endif

    return ret;
}

#ifndef WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM
/* Expand private seed into vectors s1 and s2.
 *
 * @param [in, out] shake256   SHAKE-256 object.
 * @param [in]      priv_seed  Private seed, rho, to expand.
 * @param [in]      eta        Range specifier of each value.
 * @param [out]     s1         First vector of polynomials.
 * @param [in]      s1Len      Dimension of first vector.
 * @param [out]     s2         Second vector of polynomials.
 * @param [in]      s2Len      Dimension of second vector.
 * @param [in]      heap       Dynamic memory allocation hint.
 * @return  0 on success.
 * @return  Negative on hash error.
 */
static int mldsa_expand_s(wc_Shake* shake256, byte* priv_seed, byte eta,
    sword32* s1, byte s1Len, sword32* s2, byte s2Len, void* heap)
{
    int ret = 0;

    (void)heap;

#ifdef MLDSA_SHAKE_CB_SWITCH
    if (!MLDSA_XOF_SW_ONLY(shake256)) {
        ret = mldsa_expand_s_c(shake256, priv_seed, eta, s1, s1Len, s2,
            s2Len);
    }
    else
#endif
#if defined(MLDSA_RISCV_BLOCKSXN)
    /* Any dimensions: always taken. */
    if (1) {
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = wc_mldsa_gen_s_riscv64(s1, s1Len, s2, s2Len, eta,
                priv_seed);
            RESTORE_VECTOR_REGISTERS();
        }
    }
    else
#elif defined(MLDSA_ASM_BLOCKSX3)
    #ifndef WOLFSSL_NO_ML_DSA_44
    if (s1Len == 4) {
        sword32* s[2] = { s1, s2 };
        /* NEON throughout this lane. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = wc_mldsa_gen_s_4_4_arm(s, priv_seed);
            RESTORE_VECTOR_REGISTERS();
        }
    }
    else
    #endif
    #ifndef WOLFSSL_NO_ML_DSA_65
    if (s1Len == 5) {
        sword32* s[2] = { s1, s2 };
        /* NEON throughout this lane. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = wc_mldsa_gen_s_5_6_arm(s, priv_seed);
            RESTORE_VECTOR_REGISTERS();
        }
    }
    else
    #endif
    #ifndef WOLFSSL_NO_ML_DSA_87
    if (s1Len == 7) {
        sword32* s[2] = { s1, s2 };
        /* NEON throughout this lane. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = wc_mldsa_gen_s_7_8_arm(s, priv_seed);
            RESTORE_VECTOR_REGISTERS();
        }
    }
    else
    #endif
#elif defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)
    #ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
    /* Eight SHAKE-256 instances per permutation instead of four. Handles any
     * vector dimensions, so it comes before the fixed-size AVX2 code. */
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        ret = wc_mldsa_gen_s_avx512(s1, s1Len, s2, s2Len, eta, priv_seed,
            heap);
        RESTORE_VECTOR_REGISTERS();
    }
    else
    #endif
    #ifndef WOLFSSL_NO_ML_DSA_44
    if ((s1Len == 4) && IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        sword32* s[2] = { s1, s2 };
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        ret = wc_mldsa_gen_s_4_4_avx2(s, priv_seed);
        RESTORE_VECTOR_REGISTERS();
    }
    else
    #endif
    #ifndef WOLFSSL_NO_ML_DSA_65
    if ((s1Len == 5) && IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        sword32* s[2] = { s1, s2 };
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        ret = wc_mldsa_gen_s_5_6_avx2(s, priv_seed);
        RESTORE_VECTOR_REGISTERS();
    }
    else
    #endif
    #ifndef WOLFSSL_NO_ML_DSA_87
    if ((s1Len == 7) && IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        sword32* s[2] = { s1, s2 };
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        ret = wc_mldsa_gen_s_7_8_avx2(s, priv_seed);
        RESTORE_VECTOR_REGISTERS();
    }
    else
    #endif
#endif
    {
        ret = mldsa_expand_s_c(shake256, priv_seed, eta, s1, s1Len, s2,
            s2Len);
    }

    return ret;
}
#endif /* !WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM */
#endif /* !WOLFSSL_MLDSA_NO_MAKE_KEY */

#ifndef WOLFSSL_MLDSA_NO_SIGN
#if defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM) && \
    !defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM)

#ifndef WOLFSSL_NO_ML_DSA_44
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  y           Vector of masking polynomials.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @param  [in]   kappa       Base value to append to seed.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_y_4_avx2(sword32* y, byte* seed, word16 kappa)
{
    int l;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[4 * MLDSA_MAX_V];
    word64 state[25 * 4];
#endif

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(4 * MLDSA_MAX_V, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    for (l = 0; l < 4; l++) {
        state[8*4 + l] = 0x1f0000U + (word32)kappa + (word32)l;
    }
    sha3_256_blocksx4_seed_64_avx2(state, seed);
    wc_mldsa_redistribute_17_rand_avx2(state,
        rand + 0 * MLDSA_MAX_V,
        rand + 1 * MLDSA_MAX_V,
        rand + 2 * MLDSA_MAX_V,
        rand + 3 * MLDSA_MAX_V);
    for (l = 1; l < MLDSA_MAX_V_BLOCKS; l++) {
        sha3_blocksx4_avx2(state);
        wc_mldsa_redistribute_17_rand_avx2(state,
            rand + 0 * MLDSA_MAX_V + l * SHA3_256_BYTES,
            rand + 1 * MLDSA_MAX_V + l * SHA3_256_BYTES,
            rand + 2 * MLDSA_MAX_V + l * SHA3_256_BYTES,
            rand + 3 * MLDSA_MAX_V + l * SHA3_256_BYTES);
    }
    wc_mldsa_decode_gamma1_17_avx2(rand + 0 * MLDSA_MAX_V,
        y + 0 * MLDSA_N);
    wc_mldsa_decode_gamma1_17_avx2(rand + 1 * MLDSA_MAX_V,
        y + 1 * MLDSA_N);
    wc_mldsa_decode_gamma1_17_avx2(rand + 2 * MLDSA_MAX_V,
        y + 2 * MLDSA_N);
    wc_mldsa_decode_gamma1_17_avx2(rand + 3 * MLDSA_MAX_V,
        y + 3 * MLDSA_N);

    /* rand/state hold the secret mask y. */
    ForceZero(rand, 4 * MLDSA_MAX_V);
    ForceZero(state, sizeof(word64) * 25 * 4);
    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif

#ifndef WOLFSSL_NO_ML_DSA_65
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]      y         Vector of masking polynomials.
 * @param  [in]       seed      Bytes to seed XOF generation.
 * @param  [in]       kappa     Base value to append to seed.
 * @param  [in, out]  shake256  SHAKE-256 object for the odd polynomial.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_y_5_avx2(sword32* y, byte* seed, word16 kappa,
    wc_Shake* shake256)
{
    int ret;
    int l;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[4 * MLDSA_MAX_V];
    word64 state[25 * 4];
#endif

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(4 * MLDSA_MAX_V, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    /* Polynomials: 0-3 */
    for (l = 0; l < 4; l++) {
        state[8*4 + l] = 0x1f0000U + (word32)kappa + (word32)l;
    }
    sha3_256_blocksx4_seed_64_avx2(state, seed);
    wc_mldsa_redistribute_17_rand_avx2(state,
        rand + 0 * MLDSA_MAX_V,
        rand + 1 * MLDSA_MAX_V,
        rand + 2 * MLDSA_MAX_V,
        rand + 3 * MLDSA_MAX_V);
    for (l = 1; l < MLDSA_MAX_V_BLOCKS; l++) {
        sha3_blocksx4_avx2(state);
        wc_mldsa_redistribute_17_rand_avx2(state,
            rand + 0 * MLDSA_MAX_V + l * SHA3_256_BYTES,
            rand + 1 * MLDSA_MAX_V + l * SHA3_256_BYTES,
            rand + 2 * MLDSA_MAX_V + l * SHA3_256_BYTES,
            rand + 3 * MLDSA_MAX_V + l * SHA3_256_BYTES);
    }
    wc_mldsa_decode_gamma1_19_avx2(rand + 0 * MLDSA_MAX_V,
        y + 0 * MLDSA_N);
    wc_mldsa_decode_gamma1_19_avx2(rand + 1 * MLDSA_MAX_V,
        y + 1 * MLDSA_N);
    wc_mldsa_decode_gamma1_19_avx2(rand + 2 * MLDSA_MAX_V,
        y + 2 * MLDSA_N);
    wc_mldsa_decode_gamma1_19_avx2(rand + 3 * MLDSA_MAX_V,
        y + 3 * MLDSA_N);

    kappa = (word16)(kappa + 4);

    seed[MLDSA_PRIV_RAND_SEED_SZ + 0] = (byte)kappa;
    seed[MLDSA_PRIV_RAND_SEED_SZ + 1] = (byte)(kappa >> 8);
    ret = mldsa_squeeze256(shake256, seed, MLDSA_Y_SEED_SZ, rand,
        MLDSA_MAX_V_BLOCKS);
    if (ret == 0) {
        wc_mldsa_decode_gamma1_19_avx2(rand, y + 4 * MLDSA_N);
    }

    /* rand/state hold the secret mask y. */
    ForceZero(rand, 4 * MLDSA_MAX_V);
    ForceZero(state, sizeof(word64) * 25 * 4);
    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}
#endif

#ifndef WOLFSSL_NO_ML_DSA_87
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  y           Vector of masking polynomials.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @param  [in]   kappa       Base value to append to seed.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_y_7_avx2(sword32* y, byte* seed, word16 kappa)
{
    int l;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[4 * MLDSA_MAX_V];
    word64 state[25 * 4];
#endif

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(4 * MLDSA_MAX_V, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 4, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    /* Polynomials: 0-3 */
    for (l = 0; l < 4; l++) {
        state[8*4 + l] = 0x1f0000U + (word32)kappa + (word32)l;
    }
    sha3_256_blocksx4_seed_64_avx2(state, seed);
    wc_mldsa_redistribute_17_rand_avx2(state,
        rand + 0 * MLDSA_MAX_V,
        rand + 1 * MLDSA_MAX_V,
        rand + 2 * MLDSA_MAX_V,
        rand + 3 * MLDSA_MAX_V);
    for (l = 1; l < MLDSA_MAX_V_BLOCKS; l++) {
        sha3_blocksx4_avx2(state);
        wc_mldsa_redistribute_17_rand_avx2(state,
            rand + 0 * MLDSA_MAX_V + l * SHA3_256_BYTES,
            rand + 1 * MLDSA_MAX_V + l * SHA3_256_BYTES,
            rand + 2 * MLDSA_MAX_V + l * SHA3_256_BYTES,
            rand + 3 * MLDSA_MAX_V + l * SHA3_256_BYTES);
    }
    wc_mldsa_decode_gamma1_19_avx2(rand + 0 * MLDSA_MAX_V,
        y + 0 * MLDSA_N);
    wc_mldsa_decode_gamma1_19_avx2(rand + 1 * MLDSA_MAX_V,
        y + 1 * MLDSA_N);
    wc_mldsa_decode_gamma1_19_avx2(rand + 2 * MLDSA_MAX_V,
        y + 2 * MLDSA_N);
    wc_mldsa_decode_gamma1_19_avx2(rand + 3 * MLDSA_MAX_V,
        y + 3 * MLDSA_N);

    kappa = (word16)(kappa + 4);

    /* Polynomials: 4-7 */
    for (l = 0; l < 3; l++) {
        state[8*4 + l] = 0x1f0000U + (word32)kappa + (word32)l;
    }
    sha3_256_blocksx4_seed_64_avx2(state, seed);
    wc_mldsa_redistribute_17_rand_avx2(state,
        rand + 0 * MLDSA_MAX_V,
        rand + 1 * MLDSA_MAX_V,
        rand + 2 * MLDSA_MAX_V,
        rand + 3 * MLDSA_MAX_V);
    for (l = 1; l < MLDSA_MAX_V_BLOCKS; l++) {
        sha3_blocksx4_avx2(state);
        wc_mldsa_redistribute_17_rand_avx2(state,
            rand + 0 * MLDSA_MAX_V + l * SHA3_256_BYTES,
            rand + 1 * MLDSA_MAX_V + l * SHA3_256_BYTES,
            rand + 2 * MLDSA_MAX_V + l * SHA3_256_BYTES,
            rand + 3 * MLDSA_MAX_V + l * SHA3_256_BYTES);
    }
    wc_mldsa_decode_gamma1_19_avx2(rand + 0 * MLDSA_MAX_V,
        y + 4 * MLDSA_N);
    wc_mldsa_decode_gamma1_19_avx2(rand + 1 * MLDSA_MAX_V,
        y + 5 * MLDSA_N);
    wc_mldsa_decode_gamma1_19_avx2(rand + 2 * MLDSA_MAX_V,
        y + 6 * MLDSA_N);

    /* rand/state hold the secret mask y. */
    ForceZero(rand, 4 * MLDSA_MAX_V);
    ForceZero(state, sizeof(word64) * 25 * 4);
    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif


#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
/* Deterministically expand the private random seed into the vector y.
 *
 * Every dimension in use (4, 5 or 7) is at most eight, so the whole vector is
 * squeezed in one eight-way AVX512 SHAKE-256 run - unlike the AVX2 code, which
 * needs a second four-way run, or a scalar squeeze, for the polynomials past
 * the fourth. There is no rejection here, so the block count is fixed and no
 * lane can need a further permutation. Surplus lanes are squeezed with the
 * nonces of the next kappa round and discarded.
 *
 * @param  [out]  y            Vector of polynomials.
 * @param  [in]   seed         Bytes to seed XOF generation.
 * @param  [in]   kappa        Base value to append to seed.
 * @param  [in]   gamma1_bits  Number of bits per value.
 * @param  [in]   l            Dimension of vector.
 * @param  [in]   heap         Dynamic memory allocation hint.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_y_avx512(sword32* y, byte* seed, word16 kappa,
    byte gamma1_bits, byte l, void* heap)
{
    unsigned int i;
    unsigned int b;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[8 * MLDSA_MAX_V];
    word64 state[25 * 8];
#endif

    (void)heap;

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(8 * MLDSA_MAX_V, heap, DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 8, heap,
                          DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, heap, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, heap, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    for (i = 0; i < 8; i++) {
        state[8 * 8 + i] = 0x1f0000U + (word32)kappa + i;
    }

    sha3_256_blocksx8_seed_64_avx512(state, seed);
    wc_mldsa_redistribute_17_rand_x8_avx512(state, rand, MLDSA_MAX_V);
    for (b = 1; b < MLDSA_MAX_V_BLOCKS; b++) {
        sha3_blocksx8_avx512(state);
        wc_mldsa_redistribute_17_rand_x8_avx512(state,
            rand + b * SHA3_256_BYTES, MLDSA_MAX_V);
    }

    /* Two polynomials per call; an odd trailing one is done singly. */
    for (i = 0; i + 1 < l; i += 2) {
        if (gamma1_bits == MLDSA_GAMMA1_BITS_17) {
            wc_mldsa_decode_gamma1_17_x2_avx512(rand + i * MLDSA_MAX_V,
                rand + (i + 1) * MLDSA_MAX_V, y + i * MLDSA_N,
                y + (i + 1) * MLDSA_N);
        }
        else {
            wc_mldsa_decode_gamma1_19_x2_avx512(rand + i * MLDSA_MAX_V,
                rand + (i + 1) * MLDSA_MAX_V, y + i * MLDSA_N,
                y + (i + 1) * MLDSA_N);
        }
    }
    for (; i < l; i++) {
        if (gamma1_bits == MLDSA_GAMMA1_BITS_17) {
            wc_mldsa_decode_gamma1_17_avx2(rand + i * MLDSA_MAX_V,
                y + i * MLDSA_N);
        }
        else {
            wc_mldsa_decode_gamma1_19_avx2(rand + i * MLDSA_MAX_V,
                y + i * MLDSA_N);
        }
    }

    /* rand/state hold the secret mask y. */
    ForceZero(rand, 8 * MLDSA_MAX_V);
    ForceZero(state, sizeof(word64) * 25 * 8);
    WC_FREE_VAR_EX(rand, heap, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, heap, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif /* WOLFSSL_MLDSA_HAVE_INTEL_AVX512 */
#elif defined(MLDSA_RISCV_BLOCKSXN) && \
      !defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM)
/* Deterministically generate the mask vector y.
 *
 * The l SHAKE-256 streams (nonce = kappa + index) are made up to
 * MLDSA_RISCV_Y_XN_MAX at a time, MLDSA_MAX_V_BLOCKS blocks each, then each
 * polynomial is decoded from its stream.
 *
 * @param  [out]  y            Vector of polynomials.
 * @param  [in]   seed         64-byte seed.
 * @param  [in]   kappa        Base value of the nonce.
 * @param  [in]   gamma1_bits  Number of bits per value.
 * @param  [in]   l            Dimension of vector.
 * @param  [in]   heap         Dynamic memory allocation hint.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_y_riscv64(sword32* y, byte* seed, word16 kappa,
    byte gamma1_bits, byte l, void* heap)
{
    unsigned int i;
    unsigned int j;
    unsigned int n;
    unsigned int e;
    WC_DECLARE_VAR(rand, byte, MLDSA_RISCV_Y_XN_MAX * MLDSA_MAX_V, heap);
    WC_DECLARE_VAR(state, word64, MLDSA_RISCV_Y_XN_MAX * 25, heap);

    (void)heap;

    WC_ALLOC_VAR_EX(rand, byte, MLDSA_RISCV_Y_XN_MAX * MLDSA_MAX_V, heap,
        DYNAMIC_TYPE_TMP_BUFFER, return MEMORY_E);
    WC_ALLOC_VAR_EX(state, word64, MLDSA_RISCV_Y_XN_MAX * 25, heap,
        DYNAMIC_TYPE_TMP_BUFFER,
        WC_FREE_VAR_EX(rand, heap, DYNAMIC_TYPE_TMP_BUFFER); return MEMORY_E);

    for (e = 0; e < l; e += n) {
        n = (unsigned int)l - e;
        if (n > MLDSA_RISCV_Y_XN_MAX) {
            n = MLDSA_RISCV_Y_XN_MAX;
        }
        for (i = 0; i < n; i++) {
            state[i * 25 + 8] = 0x1f0000U + (word16)(kappa + e + i);
        }

        sha3_256_blocksxn_seed_64_riscv64(state, seed, n);
        for (j = 0; ; ) {
            for (i = 0; i < n; i++) {
                XMEMCPY(rand + i * MLDSA_MAX_V + j * SHA3_256_BYTES,
                    state + i * 25, SHA3_256_BYTES);
            }
            if (++j == MLDSA_MAX_V_BLOCKS) {
                break;
            }
            sha3_blocksxn_riscv64(state, n);
        }

        for (i = 0; i < n; i++) {
        #if defined(MLDSA_ASM_DECODE)
            /* The caller holds the vector registers for the whole lane. */
            if (gamma1_bits == MLDSA_GAMMA1_BITS_17) {
                mldsa_riscv64_decode_gamma1_17(rand + i * MLDSA_MAX_V,
                    y + (e + i) * MLDSA_N);
            }
            else {
                mldsa_riscv64_decode_gamma1_19(rand + i * MLDSA_MAX_V,
                    y + (e + i) * MLDSA_N);
            }
        #else
            mldsa_decode_gamma1_c(rand + i * MLDSA_MAX_V, gamma1_bits,
                y + (e + i) * MLDSA_N);
        #endif
        }
    }

    /* rand/state hold the secret mask y. */
    ForceZero(rand, MLDSA_RISCV_Y_XN_MAX * MLDSA_MAX_V);
    ForceZero(state, sizeof(word64) * MLDSA_RISCV_Y_XN_MAX * 25);
    WC_FREE_VAR_EX(state, heap, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(rand, heap, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}

#ifdef MLDSA_RISCV_SIGN_SPEC
/* Most SHAKE-256 blocks absorbed for the commitment: 64-byte mu, the
 * largest encoded w1 and at least one byte of padding. */
#define MLDSA_RISCV_COMMIT_BLOCKS \
    ((MLDSA_MU_SZ + MLDSA_MAX_W1_ENC_SZ) / (WC_SHA3_256_COUNT * 8) + 1)

/* Whether a sign attempt's commitment hash rides along with the next
 * attempt's mask: only when the l mask streams leave a lane idle in their
 * last pass of VLEN / 64 states, and take at most three passes a round. The
 * hash saves about five single-state permutations an attempt; the mask made
 * after the last attempt is wasted, and at four passes a round (ML-DSA-87,
 * VLEN 128) that costs more than the saving at the expected attempt count.
 *
 * @param [in]  l  Dimension of vector y.
 * @return  1 when the speculative mask is worth generating, 0 otherwise.
 */
static int mldsa_riscv64_sign_spec(byte l)
{
    unsigned int lanes = sha3_riscv64_vlen64();

    return ((l + 1 <= MLDSA_RISCV_Y_XN_MAX) && ((l % lanes) != 0) &&
            (l <= 3 * lanes));
}

/* Generate the mask vector y and, in the same batched permutations,
 * commit = SHAKE256(mu || w1e) truncated to commitSz bytes.
 *
 * The commitment state is state l: one message block is absorbed before each
 * of the mask's MLDSA_MAX_V_BLOCKS rounds; any blocks left are absorbed and
 * permuted on their own afterwards. The caller holds the vector registers.
 *
 * @param  [out]  y            Vector of polynomials.
 * @param  [in]   seed         64-byte seed.
 * @param  [in]   kappa        Base value of the nonce.
 * @param  [in]   gamma1_bits  Number of bits per value.
 * @param  [in]   l            Dimension of vector.
 * @param  [in]   mu           64-byte message representative.
 * @param  [in]   w1e          Encoded w1.
 * @param  [in]   w1eSz        Size of encoded w1 in bytes.
 * @param  [out]  commit       Commitment hash.
 * @param  [in]   commitSz     Size of commitment in bytes.
 * @param  [in]   heap         Dynamic memory allocation hint.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_y_commit_riscv64(sword32* y, const byte* seed,
    word16 kappa, byte gamma1_bits, byte l, const byte* mu, const byte* w1e,
    word32 w1eSz, byte* commit, word32 commitSz, void* heap)
{
    word64 state[MLDSA_RISCV_Y_XN_MAX * 25];
    word64 msg[MLDSA_RISCV_COMMIT_BLOCKS * WC_SHA3_256_COUNT];
    word64* cs = state + (unsigned int)l * 25;
    byte* m8 = (byte*)msg;
    word32 len = MLDSA_MU_SZ + w1eSz;
    unsigned int blocks = len / (WC_SHA3_256_COUNT * 8) + 1;
    unsigned int i;
    unsigned int j;
    WC_DECLARE_VAR(rand, byte, MLDSA_RISCV_Y_XN_MAX * MLDSA_MAX_V, heap);

    (void)heap;

    if ((l + 1 > MLDSA_RISCV_Y_XN_MAX) ||
            (blocks > MLDSA_RISCV_COMMIT_BLOCKS) ||
            (commitSz > WC_SHA3_256_COUNT * 8)) {
        return BAD_FUNC_ARG;
    }
    WC_ALLOC_VAR_EX(rand, byte, MLDSA_RISCV_Y_XN_MAX * MLDSA_MAX_V, heap,
        DYNAMIC_TYPE_TMP_BUFFER, return MEMORY_E);

    /* Padded message mu || w1e || 0x1f 0..0 0x80. */
    XMEMCPY(m8, mu, MLDSA_MU_SZ);
    XMEMCPY(m8 + MLDSA_MU_SZ, w1e, w1eSz);
    XMEMSET(m8 + len, 0, blocks * WC_SHA3_256_COUNT * 8 - len);
    m8[len] ^= 0x1f;
    m8[blocks * WC_SHA3_256_COUNT * 8 - 1] ^= 0x80;

    /* Mask states: seed || kappa + i, SHAKE-256 padded (one block). */
    XMEMSET(state, 0, sizeof(word64) * 25 * ((unsigned int)l + 1));
    for (i = 0; i < l; i++) {
        XMEMCPY(state + i * 25, seed, 64);
        state[i * 25 + 8] = 0x1f0000U + (word16)(kappa + i);
        state[i * 25 + WC_SHA3_256_COUNT - 1] = W64LIT(0x8000000000000000);
    }

    for (j = 0; j < MLDSA_MAX_V_BLOCKS; j++) {
        unsigned int n = l;
        if (j < blocks) {
            for (i = 0; i < WC_SHA3_256_COUNT; i++) {
                cs[i] ^= msg[j * WC_SHA3_256_COUNT + i];
            }
            n++;
        }
        sha3_blocksxn_riscv64(state, n);
        for (i = 0; i < l; i++) {
            XMEMCPY(rand + i * MLDSA_MAX_V + j * SHA3_256_BYTES,
                state + i * 25, SHA3_256_BYTES);
        }
    }
    for (; j < blocks; j++) {
        for (i = 0; i < WC_SHA3_256_COUNT; i++) {
            cs[i] ^= msg[j * WC_SHA3_256_COUNT + i];
        }
        BlockSha3(cs);
    }
    XMEMCPY(commit, cs, commitSz);

    for (i = 0; i < l; i++) {
    #if defined(MLDSA_ASM_DECODE)
        if (gamma1_bits == MLDSA_GAMMA1_BITS_17) {
            mldsa_riscv64_decode_gamma1_17(rand + i * MLDSA_MAX_V,
                y + i * MLDSA_N);
        }
        else {
            mldsa_riscv64_decode_gamma1_19(rand + i * MLDSA_MAX_V,
                y + i * MLDSA_N);
        }
    #else
        mldsa_decode_gamma1_c(rand + i * MLDSA_MAX_V, gamma1_bits,
            y + i * MLDSA_N);
    #endif
    }

    /* rand/state hold the secret mask y. */
    ForceZero(rand, MLDSA_RISCV_Y_XN_MAX * MLDSA_MAX_V);
    ForceZero(state, sizeof(state));
    /* msg holds mu || w1e: w1 of a rejected attempt is never published. */
    ForceZero(msg, sizeof(msg));
    WC_FREE_VAR_EX(rand, heap, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif /* MLDSA_RISCV_SIGN_SPEC */
#elif defined(MLDSA_ASM_BLOCKSX3) && !defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM)
/* Decode polynomial with range -(GAMMA1-1)..GAMMA1 inside a gen_y lane.
 *
 * The lane's caller already holds the vector registers, so this calls the
 * assembly directly rather than mldsa_decode_gamma1(), which would take a
 * nested claim whose refusal the lane has no way to report.
 *
 * @param [in]  s     Encoded values of z.
 * @param [in]  bits  Number of bits used in encoding - GAMMA1 bits.
 * @param [out] z     Polynomial to fill.
 */
static void mldsa_decode_gamma1_held(const byte* s, int bits, sword32* z)
{
    if (bits == MLDSA_GAMMA1_BITS_17) {
        mldsa_decode_gamma1_17_neon(s, z);
    }
    else {
        mldsa_decode_gamma1_19_neon(s, z);
    }
}

#ifndef WOLFSSL_NO_ML_DSA_44
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Vectos of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_y_4_arm(sword32* s, byte* seed, word16 kappa)
{
    int l;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[3 * MLDSA_MAX_V];
    word64 state[25 * 3];
#endif
    byte* p;

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(3 * MLDSA_MAX_V, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 3, NULL,
                             DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    state[0*25 + 8] = 0x1f0000 + kappa + 0;
    state[1*25 + 8] = 0x1f0000 + kappa + 1;
    state[2*25 + 8] = 0x1f0000 + kappa + 2;

    mlkem_shake256_blocksx3_seed_64(state, seed);
    XMEMCPY(rand + 0 * MLDSA_MAX_V, state + 0 * 25, SHA3_256_BYTES);
    XMEMCPY(rand + 1 * MLDSA_MAX_V, state + 1 * 25, SHA3_256_BYTES);
    XMEMCPY(rand + 2 * MLDSA_MAX_V, state + 2 * 25, SHA3_256_BYTES);
    for (l = 1; l < MLDSA_MAX_V_BLOCKS; l++) {
        mlkem_sha3_blocksx3(state);
        XMEMCPY(rand + 0 * MLDSA_MAX_V + l * SHA3_256_BYTES, state + 0 * 25,
            SHA3_256_BYTES);
        XMEMCPY(rand + 1 * MLDSA_MAX_V + l * SHA3_256_BYTES, state + 1 * 25,
            SHA3_256_BYTES);
        XMEMCPY(rand + 2 * MLDSA_MAX_V + l * SHA3_256_BYTES, state + 2 * 25,
            SHA3_256_BYTES);
    }

    p = (byte*)rand;
    mldsa_decode_gamma1_held(p, PARAMS_ML_DSA_44_GAMMA1_BITS, s + 0 * MLDSA_N);
    p += MLDSA_MAX_V;
    mldsa_decode_gamma1_held(p, PARAMS_ML_DSA_44_GAMMA1_BITS, s + 1 * MLDSA_N);
    p += MLDSA_MAX_V;
    mldsa_decode_gamma1_held(p, PARAMS_ML_DSA_44_GAMMA1_BITS, s + 2 * MLDSA_N);

    readUnalignedWords64(state, seed, 8);
    state[8] = 0x1f0000 + kappa + 3;
    XMEMSET(state + 9, 0, sizeof(*state) * (25 - 9));
    state[16] = W64LIT(0x8000000000000000);
    BlockSha3(state);
    XMEMCPY(rand, state, SHA3_256_BYTES);
    for (l = 1; l < MLDSA_MAX_V_BLOCKS; l++) {
        BlockSha3(state);
        XMEMCPY(rand + l * SHA3_256_BYTES, state, SHA3_256_BYTES);
    }
    mldsa_decode_gamma1_held(rand, PARAMS_ML_DSA_44_GAMMA1_BITS,
        s + 3 * MLDSA_N);

    /* rand/state hold the secret mask y. */
    ForceZero(rand, 3 * MLDSA_MAX_V);
    ForceZero(state, sizeof(word64) * 25 * 3);
    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif

#ifndef WOLFSSL_NO_ML_DSA_65
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Vectos of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_y_5_arm(sword32* s, byte* seed, word16 kappa)
{
    int l;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[3 * MLDSA_MAX_V];
    word64 state[25 * 3];
#endif
    byte* p;

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(3 * MLDSA_MAX_V, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 3, NULL,
                             DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    state[0*25 + 8] = 0x1f0000 + kappa + 0;
    state[1*25 + 8] = 0x1f0000 + kappa + 1;
    state[2*25 + 8] = 0x1f0000 + kappa + 2;

    mlkem_shake256_blocksx3_seed_64(state, seed);
    XMEMCPY(rand + 0 * MLDSA_MAX_V, state + 0 * 25, SHA3_256_BYTES);
    XMEMCPY(rand + 1 * MLDSA_MAX_V, state + 1 * 25, SHA3_256_BYTES);
    XMEMCPY(rand + 2 * MLDSA_MAX_V, state + 2 * 25, SHA3_256_BYTES);
    for (l = 1; l < MLDSA_MAX_V_BLOCKS; l++) {
        mlkem_sha3_blocksx3(state);
        XMEMCPY(rand + 0 * MLDSA_MAX_V + l * SHA3_256_BYTES, state + 0 * 25,
            SHA3_256_BYTES);
        XMEMCPY(rand + 1 * MLDSA_MAX_V + l * SHA3_256_BYTES, state + 1 * 25,
            SHA3_256_BYTES);
        XMEMCPY(rand + 2 * MLDSA_MAX_V + l * SHA3_256_BYTES, state + 2 * 25,
            SHA3_256_BYTES);
    }

    p = (byte*)rand;
    mldsa_decode_gamma1_held(p, PARAMS_ML_DSA_65_GAMMA1_BITS, s + 0 * MLDSA_N);
    p += MLDSA_MAX_V;
    mldsa_decode_gamma1_held(p, PARAMS_ML_DSA_65_GAMMA1_BITS, s + 1 * MLDSA_N);
    p += MLDSA_MAX_V;
    mldsa_decode_gamma1_held(p, PARAMS_ML_DSA_65_GAMMA1_BITS, s + 2 * MLDSA_N);

    state[0*25 + 8] = 0x1f0000 + kappa + 3;
    state[1*25 + 8] = 0x1f0000 + kappa + 4;

    mlkem_shake256_blocksx3_seed_64(state, seed);
    XMEMCPY(rand + 0 * MLDSA_MAX_V, state + 0 * 25, SHA3_256_BYTES);
    XMEMCPY(rand + 1 * MLDSA_MAX_V, state + 1 * 25, SHA3_256_BYTES);
    for (l = 1; l < MLDSA_MAX_V_BLOCKS; l++) {
        mlkem_sha3_blocksx3(state);
        XMEMCPY(rand + 0 * MLDSA_MAX_V + l * SHA3_256_BYTES, state + 0 * 25,
            SHA3_256_BYTES);
        XMEMCPY(rand + 1 * MLDSA_MAX_V + l * SHA3_256_BYTES, state + 1 * 25,
            SHA3_256_BYTES);
    }

    p = (byte*)rand;
    mldsa_decode_gamma1_held(p, PARAMS_ML_DSA_65_GAMMA1_BITS, s + 3 * MLDSA_N);
    p += MLDSA_MAX_V;
    mldsa_decode_gamma1_held(p, PARAMS_ML_DSA_65_GAMMA1_BITS, s + 4 * MLDSA_N);

    /* rand/state hold the secret mask y. */
    ForceZero(rand, 3 * MLDSA_MAX_V);
    ForceZero(state, sizeof(word64) * 25 * 3);
    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif

#ifndef WOLFSSL_NO_ML_DSA_87
/* Deterministically generate a matrix (or transpose) of uniform integers mod q.
 *
 * Seed used with XOF to generate random bytes.
 *
 * @param  [out]  a           Vectos of uniform integers.
 * @param  [in]   seed        Bytes to seed XOF generation.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails. Only possible when
 * WOLFSSL_SMALL_STACK is defined.
 */
static int wc_mldsa_gen_y_7_arm(sword32* s, byte* seed, word16 kappa)
{
    int i;
    int l;
#ifdef WOLFSSL_SMALL_STACK
    byte *rand = NULL;
    word64 *state = NULL;
#else
    byte rand[3 * MLDSA_MAX_V];
    word64 state[25 * 3];
#endif
    byte* p;

#ifdef WOLFSSL_SMALL_STACK
    rand = (byte*)XMALLOC(3 * MLDSA_MAX_V, NULL,
                          DYNAMIC_TYPE_TMP_BUFFER);
    state = (word64*)XMALLOC(sizeof(word64) * 25 * 3, NULL,
                             DYNAMIC_TYPE_TMP_BUFFER);
    if ((rand == NULL) || (state == NULL)) {
        XFREE(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    for (i = 0; i < 6; i += 3) {
        state[0*25 + 8] = 0x1f0000 + kappa + i + 0;
        state[1*25 + 8] = 0x1f0000 + kappa + i + 1;
        state[2*25 + 8] = 0x1f0000 + kappa + i + 2;

        mlkem_shake256_blocksx3_seed_64(state, seed);
        XMEMCPY(rand + 0 * MLDSA_MAX_V, state + 0 * 25, SHA3_256_BYTES);
        XMEMCPY(rand + 1 * MLDSA_MAX_V, state + 1 * 25, SHA3_256_BYTES);
        XMEMCPY(rand + 2 * MLDSA_MAX_V, state + 2 * 25, SHA3_256_BYTES);
        for (l = 1; l < MLDSA_MAX_V_BLOCKS; l++) {
            mlkem_sha3_blocksx3(state);
            XMEMCPY(rand + 0 * MLDSA_MAX_V + l * SHA3_256_BYTES,
                state + 0 * 25, SHA3_256_BYTES);
            XMEMCPY(rand + 1 * MLDSA_MAX_V + l * SHA3_256_BYTES,
                state + 1 * 25, SHA3_256_BYTES);
            XMEMCPY(rand + 2 * MLDSA_MAX_V + l * SHA3_256_BYTES,
                state + 2 * 25, SHA3_256_BYTES);
        }

        p = (byte*)rand;
        mldsa_decode_gamma1_held(p, PARAMS_ML_DSA_87_GAMMA1_BITS,
            s + (i + 0) * MLDSA_N);
        p += MLDSA_MAX_V;
        mldsa_decode_gamma1_held(p, PARAMS_ML_DSA_87_GAMMA1_BITS,
            s + (i + 1) * MLDSA_N);
        p += MLDSA_MAX_V;
        mldsa_decode_gamma1_held(p, PARAMS_ML_DSA_87_GAMMA1_BITS,
            s + (i + 2) * MLDSA_N);
    }

    readUnalignedWords64(state, seed, 8);
    state[8] = 0x1f0000 + kappa + 6;
    XMEMSET(state + 9, 0, sizeof(*state) * (25 - 9));
    state[16] = W64LIT(0x8000000000000000);
    BlockSha3(state);
    XMEMCPY(rand, state, SHA3_256_BYTES);
    for (l = 1; l < MLDSA_MAX_V_BLOCKS; l++) {
        BlockSha3(state);
        XMEMCPY(rand + l * SHA3_256_BYTES, state, SHA3_256_BYTES);
    }
    mldsa_decode_gamma1_held(rand, PARAMS_ML_DSA_87_GAMMA1_BITS,
        s + 6 * MLDSA_N);

    /* rand/state hold the secret mask y. */
    ForceZero(rand, 3 * MLDSA_MAX_V);
    ForceZero(state, sizeof(word64) * 25 * 3);
    WC_FREE_VAR_EX(rand, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(state, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return 0;
}
#endif /* WOLFSSL_NO_ML_DSA_87 */
#endif

/* Expand the private random seed into one polynomial of vector y.
 *
 * @param [in, out] shake256     SHAKE-256 object.
 * @param [in, out] seed         Buffer containing seed to expand.
 *                               Has space for two bytes to be appended.
 * @param [in]      n            Value to append to seed.
 * @param [in]      gamma1_bits  Number of bits per value.
 * @param [out]     y            Polynomial.
 * @param [out]     v            Scratch of MLDSA_MAX_V bytes. Holds the
 *                               secret mask, so the caller must zeroize it.
 * @return  0 on success.
 * @return  Negative on hash error.
 */
static int mldsa_expand_mask_poly(wc_Shake* shake256, byte* seed, word16 n,
    byte gamma1_bits, sword32* y, byte* v)
{
    int ret;

    /* Step 4: Append to seed and squeeze out data. */
    seed[MLDSA_PRIV_RAND_SEED_SZ + 0] = (byte)n;
    seed[MLDSA_PRIV_RAND_SEED_SZ + 1] = (byte)(n >> 8);
    ret = mldsa_squeeze256(shake256, seed, MLDSA_Y_SEED_SZ, v,
        MLDSA_MAX_V_BLOCKS);
    if (ret == 0) {
        /* Decode v into polynomial. */
        ret = mldsa_decode_gamma1(v, gamma1_bits, y);
    }

    return ret;
}

#ifndef WOLFSSL_MLDSA_SIGN_SMALLEST_MEM
/* Expand the private random seed into vector y.
 *
 * FIPS 204 Section 7.3, Algorithm 34 ExpandMask(rho, mu)
 *   1: c <- 1 + bitlen(GAMMA1 - 1)
 *   2: for r from 0 to l - 1 do
 *   3:     n <- IntegerToBits(mu + r, 16)
 *   4:     v <- (H(rho||n)[[32rc]], H(rho||n)[[32rc + 1]], ...,
 *                H(rho||n)[[32rc + 32c - 1]])
 *   5:     s[r] <- BitUnpack(v, GAMMA-1, GAMMA1)
 *   6: end for
 *   7: return s
 *
 * @param [in, out] shake256     SHAKE-256 object.
 * @param [in, out] seed         Buffer containing seed to expand.
 *                               Has space for two bytes to be appended.
 * @param [in]      kappa        Base value to append to seed.
 * @param [in]      gamma1_bits  Number of bits per value.
 * @param [out]     y            Vector of polynomials.
 * @param [in]      l            Dimension of vector.
 * @return  0 on success.
 * @return  Negative on hash error.
 */
static int mldsa_vec_expand_mask_c(wc_Shake* shake256, byte* seed,
    word16 kappa, byte gamma1_bits, sword32* y, byte l)
{
    int ret = 0;
    byte r;
    WC_DECLARE_VAR(v, byte, MLDSA_MAX_V, NULL);

    WC_ALLOC_VAR_EX(v, byte, MLDSA_MAX_V, NULL, DYNAMIC_TYPE_MLDSA,
                    return MEMORY_E);

    /* Step 2: For each polynomial of vector. */
    for (r = 0; (ret == 0) && (r < l); r++) {
        /* Step 3: Calculate value to append to seed. */
        ret = mldsa_expand_mask_poly(shake256, seed, (word16)(kappa + r),
            gamma1_bits, y, v);
        /* Next polynomial. */
        y += MLDSA_N;
    }

    /* v holds the secret mask y. */
    ForceZero(v, MLDSA_MAX_V);
    WC_FREE_VAR_EX(v, NULL, DYNAMIC_TYPE_MLDSA);
    return ret;
}

/* Expand the private random seed into vector y.
 *
 * @param [in, out] shake256     SHAKE-256 object.
 * @param [in, out] seed         Buffer containing seed to expand.
 *                               Has space for two bytes to be appended.
 * @param [in]      kappa        Base value to append to seed.
 * @param [in]      gamma1_bits  Number of bits per value.
 * @param [out]     y            Vector of polynomials.
 * @param [in]      l            Dimension of vector.
 * @param [in]      heap         Dynamic memory allocation hint.
 * @return  0 on success.
 * @return  Negative on hash error.
 */
static int mldsa_vec_expand_mask(wc_Shake* shake256, byte* seed,
    word16 kappa, byte gamma1_bits, sword32* y, byte l, void* heap)
{
    int ret = 0;

    (void)heap;

#ifdef MLDSA_SHAKE_CB_SWITCH
    if (!MLDSA_XOF_SW_ONLY(shake256)) {
        ret = mldsa_vec_expand_mask_c(shake256, seed, kappa, gamma1_bits, y,
            l);
    }
    else
#endif
#if defined(MLDSA_RISCV_BLOCKSXN)
    /* Any dimension: always taken. */
    if (1) {
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = wc_mldsa_gen_y_riscv64(y, seed, kappa, gamma1_bits, l,
                heap);
            RESTORE_VECTOR_REGISTERS();
        }
    }
    else
#elif defined(MLDSA_ASM_BLOCKSX3)
    #ifndef WOLFSSL_NO_ML_DSA_44
    if (l == 4) {
        /* NEON throughout this lane. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = wc_mldsa_gen_y_4_arm(y, seed, kappa);
            RESTORE_VECTOR_REGISTERS();
        }
    }
    else
    #endif
    #ifndef WOLFSSL_NO_ML_DSA_65
    if (l == 5) {
        /* NEON throughout this lane. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = wc_mldsa_gen_y_5_arm(y, seed, kappa);
            RESTORE_VECTOR_REGISTERS();
        }
    }
    else
    #endif
    #ifndef WOLFSSL_NO_ML_DSA_87
    if (l == 7) {
        /* NEON throughout this lane. */
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            ret = wc_mldsa_gen_y_7_arm(y, seed, kappa);
            RESTORE_VECTOR_REGISTERS();
        }
    }
    else
    #endif
#elif defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)
#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
    /* Whole vector in one eight-way run, whatever the dimension. */
    if (USE_INTEL_AVX512(mldsa_cpuid_flags()) && IS_INTEL_BMI2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        ret = wc_mldsa_gen_y_avx512(y, seed, kappa, gamma1_bits, l, heap);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    /* Each generator handles one dimension only, so test it before saving
     * the vector registers. */
#ifndef WOLFSSL_NO_ML_DSA_44
    if ((l == 4) && IS_INTEL_AVX2(mldsa_cpuid_flags()) && IS_INTEL_BMI2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        ret = wc_mldsa_gen_y_4_avx2(y, seed, kappa);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
    if ((l == 5) && IS_INTEL_AVX2(mldsa_cpuid_flags()) && IS_INTEL_BMI2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        ret = wc_mldsa_gen_y_5_avx2(y, seed, kappa, shake256);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifndef WOLFSSL_NO_ML_DSA_87
    if ((l == 7) && IS_INTEL_AVX2(mldsa_cpuid_flags()) && IS_INTEL_BMI2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        ret = wc_mldsa_gen_y_7_avx2(y, seed, kappa);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#endif
    {
        ret = mldsa_vec_expand_mask_c(shake256, seed, kappa, gamma1_bits, y,
            l);
    }

    return ret;
}
#endif /* !WOLFSSL_MLDSA_SIGN_SMALLEST_MEM */
#endif

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || !defined(WOLFSSL_MLDSA_NO_VERIFY)
#if defined(MLDSA_SHAKE_CB_SWITCH) || defined(MLDSA_SHAKE_API_ONLY)
/* mldsa_sample_in_ball_ex() through the SHAKE-256 API. */
static int mldsa_sample_in_ball_api(int level, wc_Shake* shake256,
   const byte* seed, word32 seedLen, byte tau, sword32* c, byte* block)
{
    int ret = 0;
    byte signs[MLDSA_SIGN_BYTES];
    unsigned int i;
    /* Step 1: Initialize sign bit index. */
    unsigned int s = 0;
    /* Step 2: First 8 bytes are used for sign. */
    unsigned int k = MLDSA_SIGN_BYTES;

    /* Set polynomial to all zeros. */
    XMEMSET(c, 0, MLDSA_POLY_SIZE);

    /* Absorb once and squeeze, so a refill below continues the same
     * SHAKE256 context: FIPS 204 Algorithm 29 steps 2-4, 7 and 9. */
#ifdef WOLFSSL_MLDSA_FIPS204_DRAFT
    if (level >= WC_ML_DSA_DRAFT) {
        ret = mldsa_squeeze256(shake256, seed, MLDSA_SEED_SZ, block, 1);
    }
    else
#endif
    {
        (void)level;
        ret = mldsa_squeeze256(shake256, seed, seedLen, block, 1);
    }
    if (ret == 0) {
        /* Copy first 8 bytes of first hash block as random sign bits. */
        XMEMCPY(signs, block, MLDSA_SIGN_BYTES);
    }

    /* Step 3: Put in TAU +/- 1s. */
    for (i = (unsigned int)MLDSA_N - tau; (ret == 0) && (i < MLDSA_N); i++) {
        unsigned int j;
        do {
            /* Check whether block is exhausted. */
            if (k == MLDSA_GEN_C_BLOCK_BYTES) {
                /* Generate a new block. */
                ret = wc_Shake256_SqueezeBlocks(shake256, block, 1);

                /* Restart hash block index. */
                k = 0;
            }
            /* Step 7: Get random byte from block as index.
             * Step 5 and 10: Increment hash block index.
             */
            j = block[k++];
        }
        /* Step 4: Get another random if random index is a future swap index. */
        while ((ret == 0) && (j > i));

        /* Step 8: Move value from random index to current index. */
        c[i] = c[j];
        /* Step 9: Set value at random index to +/- 1.
         * Cast to sword32 before the subtract: where a byte is as wide as int,
         * signs[] promotes to unsigned and -1 would widen as 0x0000ffff.
         * Matches the USE_INTEL_SPEEDUP path. */
        c[j] = (sword32)1 -
               (sword32)((((signs[s >> 3]) >> (s & 0x7)) & 0x1) << 1);
        /* Next sign bit index. */
        s++;
    }

    return ret;
}
#endif

/* Expand commit to a polynomial.
 *
 * FIPS 204 Section 7.3, Algorithm 29 SampleInBall(rho)
 *   1: c <- 0
 *   2: k <- 8
 *   3: for i from 256 - TAU to 255 do
 *   4:     while H(rho)[[k]] > i do
 *   5:        k <- k + 1
 *   6:     end while
 *   7:     j <- H(rho)[[k]]
 *   8:     c[i] <- c[j]
 *   9:     c[j] <- (-1)^H(rho)[i+TAU-256]
 *  10:     k <- k + 1
 *  11: end for
 *  12: return c
 *
 * @param [in]  level     Security level of the parameter set.
 * @param [in]  shake256  SHAKE-256 object.
 * @param [in]  seed      Buffer containing seed to expand.
 * @param [in]  seedLen   Length of seed in bytes.
 * @param [in]  tau       Number of +/- 1s in polynomial.
 * @param [out] c         Commit polynomial.
 * @param [in]  block     Memory to use for block from key.
 * @return  0 on success.
 * @return  Negative on hash error.
 */
static int mldsa_sample_in_ball_ex(int level, wc_Shake* shake256,
   const byte* seed, word32 seedLen, byte tau, sword32* c, byte* block)
{
#ifdef USE_INTEL_SPEEDUP
    int ret = 0;
    /* SHA-3 state. */
    word64* state = shake256->s;
    word64 signs;
    unsigned int i;
    /* Step 2: First 8 bytes are used for sign. */
    unsigned int k = MLDSA_SIGN_BYTES;

#ifdef MLDSA_SHAKE_CB_SWITCH
    if (!MLDSA_SHAKE_SW_ONLY(shake256)) {
        return mldsa_sample_in_ball_api(level, shake256, seed, seedLen, tau,
            c, block);
    }
#endif
    block = (byte*)state;

    /* Set polynomial to all zeros. */
    XMEMSET(c, 0, MLDSA_POLY_SIZE);

    /* Generate a block of data from seed. */
#ifdef WOLFSSL_MLDSA_FIPS204_DRAFT
    if (level >= WC_ML_DSA_DRAFT) {
        ret = mldsa_shake256(shake256, seed, MLDSA_SEED_SZ, block,
            MLDSA_GEN_C_BLOCK_BYTES);
    }
    else
#endif
    {
        (void)level;
        ret = mldsa_shake256(shake256, seed, seedLen, block,
            MLDSA_GEN_C_BLOCK_BYTES);
    }
    if (ret == 0) {
        /* Step 1: Initialize sign bit index. */
        /* Copy first 8 bytes of first hash block as random sign bits. */
        signs = readUnalignedWord64(block);

        /* Step 3: Put in TAU +/- 1s. */
        for (i = (unsigned int)MLDSA_N - tau; i < MLDSA_N; i++) {
            unsigned int j;
            do {
                /* Check whether block is exhausted. */
                if (k == MLDSA_GEN_C_BLOCK_BYTES) {
                    /* Generate a new block. */
                    {
                        int svr_ret = mldsa_sha3_block(state);
                        if (svr_ret != 0)
                            return svr_ret;
                    }

                    /* Restart hash block index. */
                    k = 0;
                }
                /* Step 7: Get random byte from block as index.
                 * Step 5 and 10: Increment hash block index.
                 */
                j = block[k++];
            }
            /* Step 4: Get another random if random index is a future swap
             * index. */
            while (j > i);

            /* Step 8: Move value from random index to current index. */
            c[i] = c[j];
            /* Step 9: Set value at random index to +/- 1. */
            c[j] = (sword32)1 - (sword32)((sword32)(signs & 0x1) << 1);
            /* Next sign bit index. */
            signs >>= 1;
        }
    }

    return ret;
#elif defined(MLDSA_SHAKE_DIRECT)
    int ret = 0;
    /* SHA-3 state. */
    word64* state = shake256->s;
    word64 signs;
    unsigned int i;
    /* Step 2: First 8 bytes are used for sign. */
    unsigned int k = MLDSA_SIGN_BYTES;

#ifdef MLDSA_SHAKE_CB_SWITCH
    if (!MLDSA_SHAKE_SW_ONLY(shake256)) {
        return mldsa_sample_in_ball_api(level, shake256, seed, seedLen, tau,
            c, block);
    }
#endif
    block = (byte*)state;

    /* Set polynomial to all zeros. */
    XMEMSET(c, 0, MLDSA_POLY_SIZE);

    /* Generate a block of data from seed. */
#ifdef WOLFSSL_MLDSA_FIPS204_DRAFT
    if (level >= WC_ML_DSA_DRAFT) {
        ret = mldsa_shake256(shake256, seed, MLDSA_SEED_SZ, block,
            MLDSA_GEN_C_BLOCK_BYTES);
    }
    else
#endif
    {
        (void)level;
        ret = mldsa_shake256(shake256, seed, seedLen, block,
            MLDSA_GEN_C_BLOCK_BYTES);
    }
    if (ret == 0) {
        /* Step 1: Initialize sign bit index. */
        /* Copy first 8 bytes of first hash block as random sign bits. */
        signs = *(word64*)block;

        /* Step 3: Put in TAU +/- 1s. */
        for (i = MLDSA_N - tau; i < MLDSA_N; i++) {
            unsigned int j;
            do {
                /* Check whether block is exhausted. */
                if (k == MLDSA_GEN_C_BLOCK_BYTES) {
                    /* Generate a new block. */
                    ret = mldsa_block_sha3(state);
                    if (ret != 0)
                        return ret;

                    /* Restart hash block index. */
                    k = 0;
                }
                /* Step 7: Get random byte from block as index.
                 * Step 5 and 10: Increment hash block index.
                 */
                j = block[k++];
            }
            /* Step 4: Get another random if random index is a future swap
             * index. */
            while (j > i);

            /* Step 8: Move value from random index to current index. */
            c[i] = c[j];
            /* Step 9: Set value at random index to +/- 1. */
            c[j] = (sword32)1 - (sword32)((sword32)(signs & 0x1) << 1);
            /* Next sign bit index. */
            signs >>= 1;
        }
    }

    return ret;
#else
    return mldsa_sample_in_ball_api(level, shake256, seed, seedLen, tau, c,
        block);
#endif
}

#if (!defined(WOLFSSL_MLDSA_NO_SIGN) && \
     !defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM)) || \
    (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
     !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM))
/* Expand commit to a polynomial.
 *
 * @param [in]  level     Security level of the parameter set.
 * @param [in]  shake256  SHAKE-256 object.
 * @param [in]  seed      Buffer containing seed to expand.
 * @param [in]  seedLen   Length of seed in bytes.
 * @param [in]  tau       Number of +/- 1s in polynomial.
 * @param [out] c         Commit polynomial.
 * @param [in]  heap      Dynamic memory hint.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  Negative on hash error.
 */
static int mldsa_sample_in_ball(int level, wc_Shake* shake256,
   const byte* seed, word32 seedLen, byte tau, sword32* c, void* heap)
{
    int ret = 0;
#if defined(WOLFSSL_SMALL_STACK)
    byte* block = NULL;
#else
    byte block[MLDSA_GEN_C_BLOCK_BYTES];
#endif

    (void)heap;

#if defined(WOLFSSL_SMALL_STACK)
    block = (byte*)XMALLOC(MLDSA_GEN_C_BLOCK_BYTES, heap,
        DYNAMIC_TYPE_MLDSA);
    if (block == NULL) {
        ret = MEMORY_E;
    }
#endif

    if (ret == 0) {
        ret = mldsa_sample_in_ball_ex(level, shake256, seed, seedLen, tau,
            c, block);
    }

#if defined(WOLFSSL_SMALL_STACK)
    XFREE(block, heap, DYNAMIC_TYPE_MLDSA);
#endif
    return ret;
}
#endif

#endif

/******************************************************************************
 * Decompose operations
 ******************************************************************************/

/* Callers of the per-value decompose: mldsa_vec_decompose_c() when signing
 * without the assembly, the small-memory sign path, and use_hint on
 * every target. With the assembly in use, a non-small-memory sign-only build
 * has none of those, so they must not be defined there. */
#if !defined(WOLFSSL_MLDSA_NO_VERIFY) || \
    (!defined(WOLFSSL_MLDSA_NO_SIGN) && \
     (!defined(MLDSA_ASM_DECOMPOSE) || \
      defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM)))
#ifndef WOLFSSL_NO_ML_DSA_44
/* Decompose value into high and low based on GAMMA2 being ((q-1) / 88).
 *
 * FIPS 204 Section 7.4, Algorithm 36 Decompose(r)
 *   1: r+ <- r mod q
 *   2: r0 <- r+ mod+/- (2 * GAMMA2)
 *   3: if r+ - r0 = q - 1 then
 *   4:     r1 <- 0
 *   5:     r0 <- r0 - 1
 *   6: else r1 <- (r+ - r0) / (2 * GAMMA2)
 *   7: end if
 *   8: return (r1, r0)
 *
 * MLDSA_Q_LOW_88_2 = 0x2e800 = 0b101110100000000000
 * t1 * MLDSA_Q_LOW_88_2 = (t1 << 18) - (t1 << 16) - (t1 << 12) - (t1 << 11)
 *                           = ((93 * t1) << 11)
 * Nothing faster than straight multiply.
 *
 * Implementation using Barrett Reduction.
 *
 * @param [in]  r   Value to decompose.
 * @param [out] r0  Low bits.
 * @param [out] r1  High bits.
 */
static void mldsa_decompose_q88(sword32 r, sword32* r0, sword32* r1)
{
    sword32 t0;
    sword32 t1;
#ifdef MLDSA_MUL_SLOW
    sword32 t2;
#endif

    /* Roundup r and calculate approx high value. */
#if !defined(MLDSA_MUL_44_SLOW)
    t1 = ((r * 44) + ((MLDSA_Q_LOW_88 - 1) * 44)) >> 23;
#elif !defined(MLDSA_MUL_11_SLOW)
    t1 = ((r * 11) + ((MLDSA_Q_LOW_88 - 1) * 11)) >> 21;
#else
    t0 = r + MLDSA_Q_LOW_88 - 1;
    t1 = ((t0 << 3) + (t0 << 1) + t0) >> 21;
#endif
    /* Calculate approx low value. */
    t0 = r - (t1 * MLDSA_Q_LOW_88_2);
#ifndef MLDSA_MUL_SLOW
    /* Calculate real high value, When t0 > modulus, +1 to approx high value.
     * Sign-extraction trick: each ((word32)A - (word32)B) >> 31 evaluates
     * to 1 if (signed) A - B was negative thanks to two's-complement
     * wrap-around. The outer (sword32) cast lets us add the 0/1 flag back into
     * a sword32 accumulator without -Wsign- conversion firing on the implicit
     * narrowing. */
    t1 += (sword32)(((word32)MLDSA_Q_LOW_88 - (word32)t0) >> 31);
    /* Calculate real low value. */
    t0 = r - (t1 * MLDSA_Q_LOW_88_2);
#else
    /* Calculate real high value, When t0 > modulus, +1 to approx high value. */
    t2 = (sword32)(((word32)MLDSA_Q_LOW_88 - (word32)t0) >> 31);
    t1 += t2;
    /* Calculate real low value. */
    t0 -= (sword32)((word32)(0 - t2) & MLDSA_Q_LOW_88_2);
#endif
    /* -1 from low value if high value is 44. Was 43 but low is negative. */
    t0 -= (sword32)(((word32)43 - (word32)t1) >> 31);
    /* When high value is 44, too large, set to 0. */
    t1 &= (sword32)(0U - (((word32)t1 - 44U) >> 31));

    *r0 = t0;
    *r1 = t1;
}
#endif

#if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
/* Decompose value into high and low based on GAMMA2 being ((q-1) / 32).
 *
 * FIPS 204 Section 7.4, Algorithm 36 Decompose(r)
 *   1: r+ <- r mod q
 *   2: r0 <- r+ mod+/- (2 * GAMMA2)
 *   3: if r+ - r0 = q - 1 then
 *   4:     r1 <- 0
 *   5:     r0 <- r0 - 1
 *   6: else r1 <- (r+ - r0) / (2 * GAMMA2)
 *   7: end if
 *   8: return (r1, r0)
 *
 * MLDSA_Q_LOW_32_2 = 0x7fe00 = 0b1111111111000000000
 * t1 * MLDSA_Q_LOW_32_2 = (t1 << 19) - (t1 << 9)
 *
 * Implementation using Barrett Reduction.
 *
 * @param [in]  r   Value to decompose.
 * @param [out] r0  Low bits.
 * @param [out] r1  High bits.
 */
static void mldsa_decompose_q32(sword32 r, sword32* r0, sword32* r1)
{
    sword32 t0;
    sword32 t1;

    /* Roundup r and calculate approx high value. */
    t1 = (r + MLDSA_Q_LOW_32 - 1) >> 19;
    /* Calculate approx low value. */
    t0 = r - (t1 << 19) + (t1 << 9);
    /* Calculate real high value, When t0 > modulus, +1 to approx high value. */
    t1 += (sword32)(((word32)MLDSA_Q_LOW_32 - (word32)t0) >> 31);
    /* Calculate real low value. */
    t0 = r - (t1 << 19) + (t1 << 9);
    /* -1 from low value if high value is 16. Was 15 but low is negative. */
    t0 -= t1 >> 4;
    /* When high value is 16, too large, set to 0. */
    t1 &= 0xf;

    *r0 = t0;
    *r1 = t1;
}
#endif
#endif

#ifndef WOLFSSL_MLDSA_NO_SIGN

#ifndef WOLFSSL_MLDSA_SIGN_SMALL_MEM
/* Decompose vector of polynomials into high and low based on GAMMA2.
 *
 * @param [in]  r       Vector of polynomials to decompose.
 * @param [in]  k       Dimension of vector.
 * @param [in]  gamma2  Low-order rounding range, GAMMA2.
 * @param [out] r0      Low parts in vector of polynomials.
 * @param [out] r1      High parts in vector of polynomials.
 */
/* Unreferenced when the assembly is in use. The per-value
 * mldsa_decompose_q88/q32 above stay: use_hint and the small-memory sign
 * path call them. */
#if !defined(MLDSA_ASM_DECOMPOSE)
static void mldsa_vec_decompose_c(const sword32* r, byte k, sword32 gamma2,
    sword32* r0, sword32* r1)
{
    unsigned int i;
    unsigned int j;

#ifndef WOLFSSL_NO_ML_DSA_44
    if (gamma2 == MLDSA_Q_LOW_88) {
        /* For each polynomial of vector. */
        for (i = 0; i < k; i++) {
            /* For each value of polynomial. */
            for (j = 0; j < MLDSA_N; j++) {
                /* Decompose value into two vectors. */
                mldsa_decompose_q88(r[j], &r0[j], &r1[j]);
            }
            /* Next polynomial of vectors. */
            r += MLDSA_N;
            r0 += MLDSA_N;
            r1 += MLDSA_N;
        }
    }
#endif
#if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
    if (gamma2 == MLDSA_Q_LOW_32) {
        /* For each polynomial of vector. */
        for (i = 0; i < k; i++) {
            /* For each value of polynomial. */
            for (j = 0; j < MLDSA_N; j++) {
                /* Decompose value into two vectors. */
                mldsa_decompose_q32(r[j], &r0[j], &r1[j]);
            }
            /* Next polynomial of vectors. */
            r += MLDSA_N;
            r0 += MLDSA_N;
            r1 += MLDSA_N;
        }
    }
#endif
}
#endif /* !MLDSA_ASM_DECOMPOSE */

/* Decompose vector of polynomials into high and low based on GAMMA2.
 *
 * @param [in]  r       Vector of polynomials to decompose.
 * @param [in]  k       Dimension of vector.
 * @param [in]  gamma2  Low-order rounding range, GAMMA2.
 * @param [out] r0      Low parts in vector of polynomials.
 * @param [out] r1      High parts in vector of polynomials.
 */
static int mldsa_vec_decompose(const sword32* r, byte k, sword32 gamma2,
    sword32* r0, sword32* r1)
{
    int ret = 0;
#if defined(MLDSA_ASM_DECOMPOSE)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        {
            unsigned int i;
            for (i = 0; i < k; i++) {
            #ifndef WOLFSSL_NO_ML_DSA_44
                if (gamma2 == MLDSA_Q_LOW_88) {
                    mldsa_decompose_q88_neon(r, r0, r1);
                }
            #endif
            #if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
                if (gamma2 == MLDSA_Q_LOW_32) {
                    mldsa_decompose_q32_neon(r, r0, r1);
                }
            #endif
                r += MLDSA_N;
                r0 += MLDSA_N;
                r1 += MLDSA_N;
            }
        }
        RESTORE_VECTOR_REGISTERS();
    }
#else
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
    #ifndef WOLFSSL_NO_ML_DSA_44
        if (gamma2 == MLDSA_Q_LOW_88) {
            wc_mldsa_decompose_q88_avx512(r, r0, r1);
        }
    #endif
    #if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
        if (gamma2 == MLDSA_Q_LOW_32) {
            wc_mldsa_decompose_q32_avx512(r, k, r0, r1);
        }
    #endif
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
    #ifndef WOLFSSL_NO_ML_DSA_44
        if (gamma2 == MLDSA_Q_LOW_88) {
            wc_mldsa_decompose_q88_avx2(r, r0, r1);
        }
    #endif
    #if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
        if (gamma2 == MLDSA_Q_LOW_32) {
            wc_mldsa_decompose_q32_avx2(r, k, r0, r1);
        }
    #endif
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_vec_decompose_c(r, k, gamma2, r0, r1);
    }
#endif /* MLDSA_ASM_DECOMPOSE */
    return ret;
}
#endif

#endif /* !WOLFSSL_MLDSA_NO_SIGN */

/******************************************************************************
 * Range check operation
 ******************************************************************************/

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || !defined(WOLFSSL_MLDSA_NO_VERIFY)
/* Check that the values of the polynomial are in range.
 *
 * Many places in FIPS 204. One example from Algorithm 2:
 *   23:    if ||z||inf >= GAMMA1 - BETA or ..., then (z, h) = falsam
 *
 * Constant time with respect to the values of the polynomial. Whether any
 * value is out of range is public - it is the result of the check - but which
 * value is out of range is not. Therefore every value is checked and no early
 * exit is performed.
 *
 * Values are always small - magnitude less than MLDSA_Q - and hi is positive
 * and less than MLDSA_Q. The differences calculated below therefore never
 * overflow 32 bits.
 *
 * @param [in] a   Polynomial.
 * @param [in] hi  Largest value in range.
 * @return  1 when all values are in range.
 * @return  0 when at least one value is out of range.
 */
WC_MAYBE_UNUSED static int mldsa_check_low(const sword32* a, sword32 hi)
{
    unsigned int j;
    /* Calculate lowest range value. */
    sword32 nhi = -hi;
    /* Top bit stays set while all values checked are in range. */
    word32 in = 0xffffffffU;

    /* For each value of polynomial. */
    for (j = 0; j < MLDSA_N; j++) {
        /* Check range is -(hi-1)..(hi-1).
         * Top bit of a[j] - hi is set when a[j] < hi.
         * Top bit of nhi - a[j] is set when a[j] > nhi. */
        in &= ((word32)a[j] - (word32)hi) & ((word32)nhi - (word32)a[j]);
    }

    /* Top bit set when all values are in range. */
    return (int)(in >> 31);
}

#if (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
     !defined(WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM)) || \
    (!defined(WOLFSSL_MLDSA_NO_SIGN) && \
     (!defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM) || \
      (defined(WOLFSSL_MLDSA_SIGN_CHECK_Y) && \
       !defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM))))
/* Check that the values of the vector are in range.
 *
 * Many places in FIPS 204. One example from Algorithm 2:
 *   23:    if ||z||inf >= GAMMA1 - BETA or ..., then (z, h) = falsam
 *
 * @param [in] a   Vector of polynomials.
 * @param [in] l   Dimension of vector.
 * @param [in] hi  Largest value in range.
 */
/* Unreferenced when the assembly is in use. */
#if !defined(MLDSA_ASM_POLY_OPS)
static int mldsa_vec_check_low_c(const sword32* a, byte l, sword32 hi)
{
    int ret = 1;
    unsigned int i;

    /* For each polynomial of vector.
     * Constant time - all polynomials are checked. */
    for (i = 0; i < l; i++) {
        ret &= mldsa_check_low(a, hi);
        /* Next polynomial. */
        a += MLDSA_N;
    }

    return ret;
}
#endif /* !MLDSA_ASM_POLY_OPS */

/* Check that the values of the vector are in range.
 *
 * @param [in] a   Vector of polynomials.
 * @param [in] l   Dimension of vector.
 * @param [in] hi  Largest value in range.
 * @param [out] valid  1 when every value is in range, 0 otherwise.
 * @return  0 on success, or the error from a refused vector-register save.
 */
static int mldsa_vec_check_low(const sword32* a, byte l, sword32 hi,
    int* valid)
{
#if defined(MLDSA_ASM_POLY_OPS)
    {
        int svr_ret = MLDSA_ASM_SAVE_VREGS();

        if (svr_ret != 0) {
            /* Say "not valid" so a refused save cannot read as a pass. */
            *valid = 0;
            return svr_ret;
        }
        *valid = MLDSA_ASM_FN(mldsa_vec_check_low)(a, l, hi);
        MLDSA_ASM_RESTORE_VREGS();
    }
#else
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0) {
            /* Say "not valid" so a refused save cannot read as a pass. */
            *valid = 0;
            return svr_ret;
        }
        *valid = wc_mldsa_vec_check_low_avx512(a, l, hi);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0) {
            /* Say "not valid" so a refused save cannot read as a pass. */
            *valid = 0;
            return svr_ret;
        }
        *valid = wc_mldsa_vec_check_low_avx2(a, l, hi);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        *valid = mldsa_vec_check_low_c(a, l, hi);
    }

#endif /* MLDSA_ASM_POLY_OPS */

    return 0;
}
#endif
#endif

/******************************************************************************
 * Hint operations
 ******************************************************************************/

#ifndef WOLFSSL_MLDSA_NO_SIGN

#ifndef WOLFSSL_MLDSA_SIGN_SMALL_MEM
#ifndef WOLFSSL_NO_ML_DSA_44
/* Compute hints indicating whether adding ct0 to w alters high bits of w.
 *
 * FIPS 204 Section 5.2, Algorithm 2 ML-DSA.Sign(sk, M, ctx)
 *   ...
 *  26: h <- MakeHint(-<<ct0>>, w - <<sc2>> + <<ct0>>)
 *  27: if ... or the number of 1's in h is greater than OMEGA, then
 *      (z, h) <- falsam
 *   ...
 *  32: sigma <- sigEncode(c_tilda, z mod+/- q, h)
 *   ...
 *
 * FIPS 204 Section 7.4, Algorithm 39 MakeHint(z, r)
 *   1: r1 <- HighBits(r)
 *   2: v1 <- HightBits(r+z)
 *   3: return [[r1 != v1]]
 *
 * FIPS 204 Section 7.2, Algorithm 26 sigEncode(c_tilde, z, h)
 *   ...
 *   5: sigma <- sigma || HintBitPack(h)
 *   ...
 *
 * FIPS 204 Section 7.2, Algorithm 20 HintBitPack(h)
 *   ...
 *   4:     for j from 0 to 255 do
 *   5:         if h[i]j != 0 then
 *   6:             y[Index] <- j
 *   7:             Index <- Index + 1
 *   8:         end if
 *   9:     end for
 *   ...
 *
 * @param [in]      s       Vector of polynomials that is sum of ct0 and w0.
 * @param [in]      w1      Vector of polynomials that is high part of w.
 * @param [out]     h       Encoded hints.
 * @param [in, out] idxp    Index to write next hint into.
 * @param [out]     valid   1 when the hints fit, 0 when there are too many.
 * @return  0 on success, or the error from a refused vector-register save.
 */
static int mldsa_make_hint_88(const sword32* s, const sword32* w1, byte* h,
    byte *idxp, int* valid)
{
#if defined(MLDSA_ASM_MAKE_HINT)
    {
        int n;
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0) {
            /* Say "not valid" so a refused save cannot read as a pass. */
            *valid = 0;
            return svr_ret;
        }
        n = mldsa_make_hint_neon(s, w1, h + *idxp, (int)*idxp,
            PARAMS_ML_DSA_44_OMEGA, (sword32)MLDSA_Q_LOW_88);
        RESTORE_VECTOR_REGISTERS();
        /* Negative: more than omega hints - not valid, but not an error. */
        *valid = (n >= 0);
        if (n >= 0) {
            *idxp = (byte)n;
        }
        return 0;
    }
#else
    unsigned int j;
    byte idx;

#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0) {
            /* Say "not valid" so a refused save cannot read as a pass. */
            *valid = 0;
            return svr_ret;
        }
        *valid = (wc_mldsa_make_hint_88_avx512(s, w1, PARAMS_ML_DSA_44_OMEGA,
            h, idxp) == 0);
        RESTORE_VECTOR_REGISTERS();
        return 0;
    }
#endif

    idx = *idxp;

    /* Alg 14, Step 3: For each value of polynomial. */
    for (j = 0; j < MLDSA_N; j++) {
        /* Alg 14, Step 4: Check whether hint is required.
         * Did sum end up greater than low modulus or
         * sum end up less than the negative of low modulus or
         * sum is the negative of the low modulus and w1 is not zero,
         * then w1 will be modified.
         */
        if ((s[j] > (sword32)MLDSA_Q_LOW_88) ||
                (s[j] < -(sword32)MLDSA_Q_LOW_88) ||
                ((s[j] == -(sword32)MLDSA_Q_LOW_88) &&
                 (w1[j] != 0))) {
            /* Alg 14, Step 6, 7: Put index as hint modifier. */
            h[idx++] = (byte)j;
            /* Alg 2, Step 27: If there are too many hints, return
             *                 falsam of -1. */
            if (idx > PARAMS_ML_DSA_44_OMEGA) {
                *valid = 0;
                return 0;
            }
        }
    }

    *idxp = idx;
    *valid = 1;
    return 0;
#endif /* MLDSA_ASM_MAKE_HINT */
}
#endif
#if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
/* Compute hints indicating whether adding ct0 to w alters high bits of w.
 *
 * FIPS 204 Section 5.2, Algorithm 2 ML-DSA.Sign(sk, M, ctx)
 *   ...
 *  26: h <- MakeHint(-<<ct0>>, w - <<sc2>> + <<ct0>>)
 *  27: if ... or the number of 1's in h is greater than OMEGA, then
 *      (z, h) <- falsam
 *   ...
 *  32: sigma <- sigEncode(c_tilda, z mod+/- q, h)
 *   ...
 *
 * FIPS 204 Section 7.4, Algorithm 39 MakeHint(z, r)
 *   1: r1 <- HighBits(r)
 *   2: v1 <- HightBits(r+z)
 *   3: return [[r1 != v1]]
 *
 * FIPS 204 Section 7.2, Algorithm 26 sigEncode(c_tilde, z, h)
 *   ...
 *   5: sigma <- sigma || HintBitPack(h)
 *   ...
 *
 * FIPS 204 Section 7.2, Algorithm 20 HintBitPack(h)
 *   ...
 *   4:     for j from 0 to 255 do
 *   5:         if h[i]j != 0 then
 *   6:             y[Index] <- j
 *   7:             Index <- Index + 1
 *   8:         end if
 *   9:     end for
 *   ...
 *
 * @param [in]      s       Vector of polynomials that is sum of ct0 and w0.
 * @param [in]      w1      Vector of polynomials that is high part of w.
 * @param [in]      omega   Maximum number of hints allowed.
 * @param [out]     h       Encoded hints.
 * @param [in, out] idxp    Index to write next hint into.
 * @param [out]     valid   1 when the hints fit, 0 when there are too many.
 * @return  0 on success, or the error from a refused vector-register save.
 */
static int mldsa_make_hint_32(const sword32* s, const sword32* w1,
    byte omega, byte* h, byte *idxp, int* valid)
{
#if defined(MLDSA_ASM_MAKE_HINT)
    {
        int n;
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0) {
            /* Say "not valid" so a refused save cannot read as a pass. */
            *valid = 0;
            return svr_ret;
        }
        n = mldsa_make_hint_neon(s, w1, h + *idxp, (int)*idxp,
            (int)omega, (sword32)MLDSA_Q_LOW_32);
        RESTORE_VECTOR_REGISTERS();
        /* Negative: more than omega hints - not valid, but not an error. */
        *valid = (n >= 0);
        if (n >= 0) {
            *idxp = (byte)n;
        }
        return 0;
    }
#else
    unsigned int j;
    byte idx;

    (void)omega;

#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0) {
            /* Say "not valid" so a refused save cannot read as a pass. */
            *valid = 0;
            return svr_ret;
        }
        *valid = (wc_mldsa_make_hint_32_avx512(s, w1, omega, h, idxp) == 0);
        RESTORE_VECTOR_REGISTERS();
        return 0;
    }
#endif

    idx = *idxp;

    /* Alg 14, Step 3: For each value of polynomial. */
    for (j = 0; j < MLDSA_N; j++) {
        /* Alg 14, Step 4: Check whether hint is required.
         * Did sum end up greater than low modulus or
         * sum end up less than the negative of low modulus or
         * sum is the negative of the low modulus and w1 is not zero,
         * then w1 will be modified.
         */
        if ((s[j] > (sword32)MLDSA_Q_LOW_32) ||
                (s[j] < -(sword32)MLDSA_Q_LOW_32) ||
                ((s[j] == -(sword32)MLDSA_Q_LOW_32) &&
                 (w1[j] != 0))) {
            /* Alg 14, Step 6, 7: Put index as hint modifier. */
            h[idx++] = (byte)j;
            /* Alg 2, Step 27: If there are too many hints, return
             *                 falsam of -1. */
            if (idx > omega) {
                *valid = 0;
                return 0;
            }
        }
    }

    *idxp = idx;
    *valid = 1;
    return 0;
#endif /* MLDSA_ASM_MAKE_HINT */
}
#endif

/* Compute hints indicating whether adding ct0 to w alters high bits of w.
 *
 * FIPS 204 Section 5.2, Algorithm 2 ML-DSA.Sign(sk, M, ctx)
 *   ...
 *  26: h <- MakeHint(-<<ct0>>, w - <<sc2>> + <<ct0>>)
 *  27: if ... or the number of 1's in h is greater than OMEGA, then
 *      (z, h) <- falsam
 *   ...
 *  32: sigma <- sigEncode(c_tilda, z mod+/- q, h)
 *   ...
 *
 * FIPS 204 Section 7.4, Algorithm 39 MakeHint(z, r)
 *   1: r1 <- HighBits(r)
 *   2: v1 <- HightBits(r+z)
 *   3: return [[r1 != v1]]
 *
 * FIPS 204 Section 7.2, Algorithm 26 sigEncode(c_tilde, z, h)
 *   ...
 *   5: sigma <- sigma || HintBitPack(h)
 *   ...
 *
 * FIPS 204 Section 7.2, Algorithm 20 HintBitPack(h)
 *   ...
 *   2: Index <- 0
 *   3. for i from 0 to k - 1 do
 *   4:     for j from 0 to 255 do
 *   5:         if h[i]j != 0 then
 *   6:             y[Index] <- j
 *   7:             Index <- Index + 1
 *   8:         end if
 *   9:     end for
 *  10:     y[OMEGA + i] <- Index
 *  11: end for
 *  12: return y
 *
 * @param [in]  s       Vector of polynomials that is sum of ct0 and w0.
 * @param [in]  w1      Vector of polynomials that is high part of w.
 * @param [in]  k       Dimension of vectors.
 * @param [in]  gamma2  Low-order rounding range, GAMMA2.
 * @param [in]  omega   Maximum number of hints allowed.
 * @param [out] h       Encoded hints.
 * @param [out] valid   1 when the hints fit, 0 when there are too many.
 * @return  0 on success, or the error from a refused vector-register save.
 */
static int mldsa_make_hint(const sword32* s, const sword32* w1, byte k,
    sword32 gamma2, byte omega, byte* h, int* valid)
{
    int ret = 0;
    unsigned int i;
    byte idx = 0;

    (void)k;
    (void)omega;

    *valid = 1;
#ifndef WOLFSSL_NO_ML_DSA_44
    if (gamma2 == MLDSA_Q_LOW_88) {
        /* Alg 14, Step 2: For each polynomial of vector. */
        for (i = 0; i < PARAMS_ML_DSA_44_K; i++) {
            ret = mldsa_make_hint_88(s, w1, h, &idx, valid);
            if ((ret != 0) || (!*valid)) {
                /* Hint count of a rejected candidate. */
                ForceZero(&idx, sizeof(idx));
                return ret;
            }
            /* Alg 14, Step 10: Store count of hints for polynomial at end of
             *                  list. */
            h[PARAMS_ML_DSA_44_OMEGA + i] = idx;
            /* Next polynomial. */
            s  += MLDSA_N;
            w1 += MLDSA_N;
        }
    }
    else
#endif
#if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
    if (gamma2 == MLDSA_Q_LOW_32) {
        /* Alg 14, Step 2: For each polynomial of vector. */
        for (i = 0; i < k; i++) {
            ret = mldsa_make_hint_32(s, w1, omega, h, &idx, valid);
            if ((ret != 0) || (!*valid)) {
                /* Hint count of a rejected candidate. */
                ForceZero(&idx, sizeof(idx));
                return ret;
            }
            /* Alg 14, Step 10: Store count of hints for polynomial at end of
             *                  list. */
            h[omega + i] = idx;
            /* Next polynomial. */
            s  += MLDSA_N;
            w1 += MLDSA_N;
        }
    }
    else
#endif
    {
    }

    /* Set remaining hints to zero. */
    XMEMSET(h + idx, 0, (size_t)(omega - idx));
    return 0;
}
#endif /* !WOLFSSL_MLDSA_SIGN_SMALL_MEM */

#endif /* !WOLFSSL_MLDSA_NO_SIGN */

#ifndef WOLFSSL_MLDSA_NO_VERIFY
/* Check that the hints are valid.
 *
 * @param [in] h      Hints to check
 * @param [in] k      Dimension of vector.
 * @param [in] omega  Maximum number of hints. Hint counts after this index.
 * @return  0 when hints valid.
 * @return  SIG_VERIFY_E when hints invalid.
 */
static int mldsa_check_hint(const byte* h, byte k, byte omega)
{
    int ret = 0;
    unsigned int o = 0;
    unsigned int i;

    /* Skip polynomial index while count is 0. */
    while ((o < k) && (h[omega + o] == 0)) {
        o++;
    }
    /* Check all possible hints. */
    for (i = 1; (o < k) && (i < omega); i++) {
        /* Done with polynomial if index equals count of hints. */
        if (i == h[omega + o]) {
            /* Next polynomial index while count is index. */
            do {
                o++;
            }
            while ((o < k) && (i == h[omega + o]));
            /* Stop if hints for all polynomials checked. */
            if (o == k) {
                break;
            }
        }
        /* Ensure the last hint is less than the current hint. */
        else if (h[i - 1] >= h[i]) {
            ret = SIG_VERIFY_E;
            break;
        }
    }
    if (ret == 0) {
        /* Use up any sizes that are the last element. */
        while ((o < k) && (i == h[omega + o])) {
            o++;
        }
        /* Ensure all sizes were used. */
        if (o != k) {
            ret = SIG_VERIFY_E;
        }
    }
    /* Check remaining hints are 0.  Start at the total hint count, which is
     * the last cumulative count, rather than wherever the loop above stopped:
     * with no hints at all that loop never runs and i is still 1, which left
     * h[0] unchecked.  FIPS 204 Alg 21 step 8 rejects any non-zero entry from
     * the count to omega. */
    for (i = h[omega + k - 1]; (ret == 0) && (i < omega); i++) {
        if (h[i] != 0) {
           ret = SIG_VERIFY_E;
        }
    }

    return ret;
}

#ifndef WOLFSSL_NO_ML_DSA_44
/* Use hints to modify w1.
 *
 * FIPS 204 Section 7.4, Algorithm 40 UseHint(h, r)
 *   1: m <- (q - 1) / (2 * GAMMA2)
 *   2: (r1, r0) <- Decompose(r)
 *   3: if h == 1 and r0 > 0 return (r1 + 1) mod m
 *   4: if h == 1 and r0 <= 0 return (r1 - 1) mod m
 *   5: return r1
 *
 * @param [in, out] w1  Vector of polynomials needing hints applied to.
 * @param [in]      h   Hints to apply. In signature encoding.
 * @param [in]      i   Dimension index.
 * @param [in, out] op  Pointer to current offset into hints.
 */
/* Replaced by mldsa_use_hint_neon() when the assembly is in use. */
#if !defined(MLDSA_ASM_DECOMPOSE)
static void mldsa_use_hint_88(sword32* w1, const byte* h, unsigned int i,
    byte* op)
{
    byte o = *op;
    unsigned int j;

    /* For each value of polynomial. */
    for (j = 0; j < MLDSA_N; j++) {
        sword32 r;
        sword32 r0;
        sword32 r1;
#ifdef MLDSA_USE_HINT_CT
        /* Hint is 1 when index is next in hint list. */
        sword32 hint = ((o < h[PARAMS_ML_DSA_44_OMEGA + i]) &
                        (h[o] == (byte)j));

        /* Increment hint offset if this index has hint. */
        o += hint;
        /* Convert value to positive only range. */
        r = w1[j] + ((0 - (((word32)w1[j]) >> 31)) & MLDSA_Q);
        /* Decompose value into low and high parts. */
        mldsa_decompose_q88(r, &r0, &r1);
        /* Make hint positive or negative: r0 > 0 adds, r0 <= 0 subtracts
         * (FIPS 204). (r0 - 1) >> 31 is 1 when r0 <= 0. */
        hint = (1 - (2 * (((word32)(r0 - 1)) >> 31))) & (0 - hint);
        /* Make w1 only the top part plus the hint. */
        w1[j] = r1 + hint;

        /* Fix up w1 to not be 44 but 0. */
        w1[j] &= (sword32)(0 - (((word32)(w1[j] - 44)) >> 31));
        /* Hint may have reduced 0 to -1 which is actually 43. */
        w1[j] += (sword32)((0 - (((word32)w1[j]) >> 31)) & 44);
#else
        /* Convert value to positive only range. */
        r = w1[j] + (sword32)((0 - (((word32)w1[j]) >> 31)) & MLDSA_Q);
        /* Decompose value into low and high parts. */
        mldsa_decompose_q88(r, &r0, &r1);
        /* Check for hint. */
        if ((o < h[PARAMS_ML_DSA_44_OMEGA + i]) && (h[o] == (byte)j)) {
            /* Add or subtract hint: r0 > 0 adds, r0 <= 0 subtracts
             * (FIPS 204). (r0 - 1) >> 31 is 1 when r0 <= 0. */
            r1 += (sword32)(1U - (2U * (((word32)(r0 - 1)) >> 31)));
            /* Go to next hint offset. */
            o++;
        }
        /* Fix up w1 to not be 44 but 0. */
        r1 &= (sword32)(0U - (((word32)r1 - 44U) >> 31));
        /* Hint may have reduced 0 to -1 which is actually 43. */
        r1 += (sword32)((0U - (((word32)r1) >> 31)) & 44U);
        /* Make w1 only the top part plus any hint. */
        w1[j] = r1;
#endif
    }
    *op = o;
}
#endif /* !MLDSA_ASM_DECOMPOSE */
#endif /* !WOLFSSL_NO_ML_DSA_44 */

#if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
/* Use hints to modify w1.
 *
 * FIPS 204 Section 7.4, Algorithm 40 UseHint(h, r)
 *   1: m <- (q - 1) / (2 * GAMMA2)
 *   2: (r1, r0) <- Decompose(r)
 *   3: if h == 1 and r0 > 0 return (r1 + 1) mod m
 *   4: if h == 1 and r0 <= 0 return (r1 - 1) mod m
 *   5: return r1
 *
 * @param [in, out] w1     Vector of polynomials needing hints applied to.
 * @param [in]      h      Hints to apply. In signature encoding.
 * @param [in]      omega  Max number of hints. Hint counts after this index.
 * @param [in]      i      Dimension index.
 * @param [in, out] op     Pointer to current offset into hints.
 */
/* Replaced by mldsa_use_hint_neon() when the assembly is in use. */
#if !defined(MLDSA_ASM_DECOMPOSE)
static void mldsa_use_hint_32(sword32* w1, const byte* h, byte omega,
    unsigned int i, byte* op)
{
    byte o = *op;
    unsigned int j;

    /* For each value of polynomial. */
    for (j = 0; j < MLDSA_N; j++) {
        sword32 r;
        sword32 r0;
        sword32 r1;
#ifdef MLDSA_USE_HINT_CT
        /* Hint is 1 when index is next in hint list. */
        sword32 hint = ((o < h[omega + i]) & (h[o] == (byte)j));

        /* Increment hint offset if this index has hint. */
        o += hint;
        /* Convert value to positive only range. */
        r = w1[j] + (sword32)((0 - (((word32)w1[j]) >> 31)) & MLDSA_Q);
        /* Decompose value into low and high parts. */
        mldsa_decompose_q32(r, &r0, &r1);
        /* Make hint positive or negative: r0 > 0 adds, r0 <= 0 subtracts
         * (FIPS 204). (r0 - 1) >> 31 is 1 when r0 <= 0. */
        hint = (sword32)((1 - (2 * (((word32)(r0 - 1)) >> 31))) & (0 - hint));
        /* Make w1 only the top part plus the hint. */
        w1[j] = r1 + hint;

        /* Fix up w1 not be 16 (-> 0) or -1 (-> 15). */
        w1[j] &= 0xf;
#else
        /* Convert value to positive only range. */
        r = w1[j] + (sword32)((0 - (((word32)w1[j]) >> 31)) & MLDSA_Q);
        /* Decompose value into low and high parts. */
        mldsa_decompose_q32(r, &r0, &r1);
        /* Check for hint. */
        if ((o < h[omega + i]) && (h[o] == (byte)j)) {
            /* Add or subtract hint: r0 > 0 adds, r0 <= 0 subtracts
             * (FIPS 204). (r0 - 1) >> 31 is 1 when r0 <= 0. */
            r1 += (sword32)(1 - (2 * (((word32)(r0 - 1)) >> 31)));
            /* Go to next hint offset. */
            o++;
        }
        /* Fix up w1 not be 16 (-> 0) or -1 (-> 15). */
        w1[j] = r1 & 0xf;
#endif
    }
    *op = o;
}
#endif /* !MLDSA_ASM_DECOMPOSE */
#endif

/* Outside the WOLFSSL_MLDSA_VERIFY_SMALL_MEM guard below: the small-memory
 * verify path applies hints a polynomial at a time and calls this directly,
 * so it is needed in both modes. Only mldsa_vec_use_hint(), which walks the
 * whole vector, is specific to the non-small-memory path. */
#if defined(MLDSA_ASM_DECOMPOSE)

/* Largest OMEGA over the parameter sets built here, which bounds the number
 * of hints in any one polynomial. mldsa_check_hint() has already rejected a
 * signature whose per-polynomial counts exceed OMEGA. */
#ifndef WOLFSSL_NO_ML_DSA_44
#define MLDSA_USE_HINT_MAX_H    PARAMS_ML_DSA_44_OMEGA
#elif !defined(WOLFSSL_NO_ML_DSA_87)
#define MLDSA_USE_HINT_MAX_H    PARAMS_ML_DSA_87_OMEGA
#else
#define MLDSA_USE_HINT_MAX_H    PARAMS_ML_DSA_65_OMEGA
#endif

/* Apply hints to one polynomial with the assembly.
 *
 * The assembly does every coefficient as if no hint applied - convert to the
 * positive range, decompose, keep the high part - which is the whole loop bar
 * the at most OMEGA coefficients a hint touches. Those need the low part as
 * well, so they are computed from the original values first and written back
 * over the assembly's result. The high part is 0..43 (0..15 for q32), so a
 * byte holds it.
 *
 * @param [in, out] w1   Polynomial to apply hints to.
 * @param [in]      h    Hints to apply, in signature encoding.
 * @param [in]      end  Index one past this polynomial's last hint.
 * @param [in]      q88  Whether GAMMA2 is (q-1)/88.
 * @param [in, out] op   Pointer to current offset into hints.
 */
static void mldsa_use_hint_neon(sword32* w1, const byte* h, byte end, int q88,
    byte* op)
{
    byte o = *op;
    byte n = 0;
    byte idx[MLDSA_USE_HINT_MAX_H];
    byte val[MLDSA_USE_HINT_MAX_H];

    /* Work out the hinted coefficients before the bulk pass overwrites them. */
    while ((o + n < end) && (n < (byte)MLDSA_USE_HINT_MAX_H)) {
        sword32 r0;
        /* Set by whichever decompose below is compiled in. */
        sword32 r1 = 0;
        sword32 w = w1[h[o + n]];
        sword32 r = w + (sword32)((0 - (((word32)w) >> 31)) & MLDSA_Q);

    #ifndef WOLFSSL_NO_ML_DSA_44
        if (q88) {
            mldsa_decompose_q88(r, &r0, &r1);
            /* r0 > 0 adds, r0 <= 0 subtracts (FIPS 204). */
            r1 += (sword32)(1U - (2U * (((word32)(r0 - 1)) >> 31)));
            /* 44 is too large and wraps to 0; -1 is really 43. */
            r1 &= (sword32)(0U - (((word32)r1 - 44U) >> 31));
            r1 += (sword32)((0U - (((word32)r1) >> 31)) & 44U);
        }
    #endif
    #if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
        if (!q88) {
            mldsa_decompose_q32(r, &r0, &r1);
            r1 += (sword32)(1 - (2 * (((word32)(r0 - 1)) >> 31)));
            /* Masking maps 16 to 0 and -1 to 15. */
            r1 &= 0xf;
        }
    #endif
        idx[n] = h[o + n];
        val[n] = (byte)r1;
        n++;
    }

    /* Every coefficient no hint touches. */
#ifndef WOLFSSL_NO_ML_DSA_44
    if (q88) {
        mldsa_use_hint_q88_neon(w1);
    }
#endif
#if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
    if (!q88) {
        mldsa_use_hint_q32_neon(w1);
    }
#endif

    {
        byte t;
        for (t = 0; t < n; t++) {
            w1[idx[t]] = (sword32)val[t];
        }
    }

    *op = (byte)(o + n);
}
#endif

#ifndef WOLFSSL_MLDSA_VERIFY_SMALL_MEM
/* Use hints to modify w1.
 *
 * FIPS 204 Section 7.4, Algorithm 40 UseHint(h, r)
 *   1: m <- (q - 1) / (2 * GAMMA2)
 *   2: (r1, r0) <- Decompose(r)
 *   3: if h == 1 and r0 > 0 return (r1 + 1) mod m
 *   4: if h == 1 and r0 <= 0 return (r1 - 1) mod m
 *   5: return r1
 *
 * @param [in, out] w1      Vector of polynomials needing hints applied to.
 * @param [in]      k       Dimension of vector.
 * @param [in]      gamma2  Low-order rounding range, GAMMA2.
 * @param [in]      omega   Max number of hints. Hint counts after this index.
 * @param [in]      h       Hints to apply. In signature encoding.
 */
static int mldsa_vec_use_hint(sword32* w1, byte k, sword32 gamma2,
    byte omega, const byte* h)
{
    int ret = 0;
    unsigned int i;
    byte o = 0;

    (void)k;
    (void)omega;

#ifndef WOLFSSL_NO_ML_DSA_44
    if (gamma2 == MLDSA_Q_LOW_88) {
    #ifdef USE_INTEL_SPEEDUP
    #ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
        if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            wc_mldsa_use_hint_88_avx512(w1, h);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif
        if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            wc_mldsa_use_hint_88_avx2(w1, h);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif
        {
            /* For each polynomial of vector. */
            for (i = 0; i < PARAMS_ML_DSA_44_K; i++) {
#if defined(MLDSA_ASM_DECOMPOSE)
                int svr_ret = SAVE_VECTOR_REGISTERS2();
                if (svr_ret != 0)
                    return svr_ret;
                mldsa_use_hint_neon(w1, h,
                    h[PARAMS_ML_DSA_44_OMEGA + i], 1, &o);
                RESTORE_VECTOR_REGISTERS();
#else
                mldsa_use_hint_88(w1, h, i, &o);
#endif
                w1 += MLDSA_N;
            }
        }
    }
#endif
#if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
    if (gamma2 == MLDSA_Q_LOW_32) {
    #ifdef USE_INTEL_SPEEDUP
    #ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
        if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            wc_mldsa_use_hint_32_avx512(w1, k, h);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif
        if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
            int svr_ret = SAVE_VECTOR_REGISTERS2();
            if (svr_ret != 0)
                return svr_ret;
            wc_mldsa_use_hint_32_avx2(w1, k, h);
            RESTORE_VECTOR_REGISTERS();
        }
        else
    #endif
        {
            /* For each polynomial of vector. */
            for (i = 0; i < k; i++) {
#if defined(MLDSA_ASM_DECOMPOSE)
                int svr_ret = SAVE_VECTOR_REGISTERS2();
                if (svr_ret != 0)
                    return svr_ret;
                mldsa_use_hint_neon(w1, h, h[omega + i], 0, &o);
                RESTORE_VECTOR_REGISTERS();
#else
                mldsa_use_hint_32(w1, h, omega, i, &o);
#endif
                w1 += MLDSA_N;
            }
        }
    }
#endif
    return ret;
}
#endif
#endif /* !WOLFSSL_MLDSA_NO_VERIFY */

/******************************************************************************
 * Maths operations
 ******************************************************************************/

/* q^-1 mod 2^32 (inverse of 8380417 mod 2^32 = 58728449 = 0x3802001) */
#define MLDSA_QINV          58728449

/* Montgomery reduce a.
 *
 * Whether this is referenced depends on the build: where the transforms and
 * multiplies are all assembly, only the small-memory paths are left as
 * callers, and those are themselves optional.
 *
 * @param  [in]  a  64-bit value to be reduced.
 * @return  Montgomery reduction result.
 */
WC_MAYBE_UNUSED static sword32 mldsa_mont_red(sword64 a)
{
#ifndef MLDSA_MUL_QINV_SLOW
#ifdef MLDSA_MUL_QINV_WIDE64
    /* Low 32 bits of the q^-1 product via the 64-bit multiply; see
     * MLDSA_MUL_QINV_WIDE64 in dilithium.h. */
    sword64 t = (sword32)((sword64)(sword32)a * (sword64)MLDSA_QINV);
#else
    /* Multiplied on word32: only the low 32 bits are kept, so unsigned
     * wrap-around gives the identical result. */
    sword64 t = (sword32)((word32)a * (word32)MLDSA_QINV);
#endif
#else
    /* Shifts are done on word32: a is routinely negative and left-shifting
     * a negative signed value is UB. Only the low 32 bits are kept, so
     * unsigned wrap-around gives the identical result. */
    sword64 t = (sword32)((word32)a + ((word32)a << 13) -
        ((word32)a << 23) + ((word32)a << 26));
#endif
#ifndef MLDSA_MUL_Q_SLOW
    return (sword32)((a - (t * (sword32)MLDSA_Q)) >> 32);
#else
    /* The whole expression is computed in word64 with a single conversion
     * back: shifts on word64 avoid the signed-shift UB, |t << 23| < 2^54
     * keeps every term exact, so the one conversion to sword64 is
     * value-preserving ahead of the arithmetic >> 32. */
    return (sword32)((sword64)((word64)a - ((word64)t << 23) +
        ((word64)t << 13) - (word64)t) >> 32);
#endif
}

#if !defined(WOLFSSL_MLDSA_SMALL) || \
    (!defined(WOLFSSL_MLDSA_NO_SIGN) || \
     (!defined(MLDSA_VERIFY_POLY64) && \
      !defined(WOLFSSL_MLDSA_NO_VERIFY) && \
      defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)) || \
     (defined(WOLFSSL_MLDSA_SMALL) && \
      (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) || \
       (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
        !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)) || \
       defined(WOLFSSL_MLDSA_CHECK_KEY))))
/* Reduce 32-bit a modulo q. r = a mod q.
 *
 * Barrett reduction.
 *
 * @param  [in]  a  32-bit value to be reduced to range of q.
 * @return  Modulo result.
 */
WC_MAYBE_UNUSED static sword32 mldsa_red(sword32 a)
{
    sword32 t = (sword32)((a + ((sword32)1 << 22)) >> 23);
#ifndef MLDSA_MUL_Q_SLOW
    return (sword32)(a - (t * MLDSA_Q));
#else
    /* Shifts are done on word32: t is routinely negative and left-shifting
     * a negative signed value is UB. Result is taken mod 2^32. */
    return (sword32)((word32)a - ((word32)t << 23) + ((word32)t << 13) -
        (word32)t);
#endif
}
#endif

/* Only mldsa_ntt_c() and mldsa_ntt_small_c() read these, so they go with them
 * when the assembly replaces them. */
#if !defined(MLDSA_ASM_NTT)
/* Zetas for NTT. */
static const sword32 zetas[MLDSA_N] = {
   -41978,    25847, -2608894,  -518909,   237124,  -777960,  -876248,   466468,
  1826347,  2353451,  -359251, -2091905,  3119733, -2884855,  3111497,  2680103,
  2725464,  1024112, -1079900,  3585928,  -549488, -1119584,  2619752, -2108549,
 -2118186, -3859737, -1399561, -3277672,  1757237,   -19422,  4010497,   280005,
  2706023,    95776,  3077325,  3530437, -1661693, -3592148, -2537516,  3915439,
 -3861115, -3043716,  3574422, -2867647,  3539968,  -300467,  2348700,  -539299,
 -1699267, -1643818,  3505694, -3821735,  3507263, -2140649, -1600420,  3699596,
   811944,   531354,   954230,  3881043,  3900724, -2556880,  2071892, -2797779,
 -3930395, -1528703, -3677745, -3041255, -1452451,  3475950,  2176455, -1585221,
 -1257611,  1939314, -4083598, -1000202, -3190144, -3157330, -3632928,   126922,
  3412210,  -983419,  2147896,  2715295, -2967645, -3693493,  -411027, -2477047,
  -671102, -1228525,   -22981, -1308169,  -381987,  1349076,  1852771, -1430430,
 -3343383,   264944,   508951,  3097992,    44288, -1100098,   904516,  3958618,
 -3724342,    -8578,  1653064, -3249728,  2389356,  -210977,   759969, -1316856,
   189548, -3553272,  3159746, -1851402, -2409325,  -177440,  1315589,  1341330,
  1285669, -1584928,  -812732, -1439742, -3019102, -3881060, -3628969,  3839961,
  2091667,  3407706,  2316500,  3817976, -3342478,  2244091, -2446433, -3562462,
   266997,  2434439, -1235728,  3513181, -3520352, -3759364, -1197226, -3193378,
   900702,  1859098,   909542,   819034,   495491, -1613174,   -43260,  -522500,
  -655327, -3122442,  2031748,  3207046, -3556995,  -525098,  -768622, -3595838,
   342297,   286988, -2437823,  4108315,  3437287, -3342277,  1735879,   203044,
  2842341,  2691481, -2590150,  1265009,  4055324,  1247620,  2486353,  1595974,
 -3767016,  1250494,  2635921, -3548272, -2994039,  1869119,  1903435, -1050970,
 -1333058,  1237275, -3318210, -1430225,  -451100,  1312455,  3306115, -1962642,
 -1279661,  1917081, -2546312, -1374803,  1500165,   777191,  2235880,  3406031,
  -542412, -2831860, -1671176, -1846953, -2584293, -3724270,   594136, -3776993,
 -2013608,  2432395,  2454455,  -164721,  1957272,  3369112,   185531, -1207385,
 -3183426,   162844,  1616392,  3014001,   810149,  1652634, -3694233, -1799107,
 -3038916,  3523897,  3866901,   269760,  2213111,  -975884,  1717735,   472078,
  -426683,  1723600, -1803090,  1910376, -1667432, -1104333,  -260646, -3833893,
 -2939036, -2235985,  -420899, -2286327,   183443,  -976891,  1612842, -3545687,
  -554416,  3919660,   -48306, -1362209,  3937738,  1400424,  -846154,  1976782
};
#endif /* !MLDSA_ASM_NTT */

/* Zetas for inverse NTT. Only mldsa_invntt_c() reads these, so they go with
 * it when the assembly replaces it. */
#if !defined(WOLFSSL_MLDSA_SMALL) && !defined(MLDSA_ASM_INVNTT)
static const sword32 zetas_inv[MLDSA_N] = {
 -1976782,   846154, -1400424, -3937738,  1362209,    48306, -3919660,   554416,
  3545687, -1612842,   976891,  -183443,  2286327,   420899,  2235985,  2939036,
  3833893,   260646,  1104333,  1667432, -1910376,  1803090, -1723600,   426683,
  -472078, -1717735,   975884, -2213111,  -269760, -3866901, -3523897,  3038916,
  1799107,  3694233, -1652634,  -810149, -3014001, -1616392,  -162844,  3183426,
  1207385,  -185531, -3369112, -1957272,   164721, -2454455, -2432395,  2013608,
  3776993,  -594136,  3724270,  2584293,  1846953,  1671176,  2831860,   542412,
 -3406031, -2235880,  -777191, -1500165,  1374803,  2546312, -1917081,  1279661,
  1962642, -3306115, -1312455,   451100,  1430225,  3318210, -1237275,  1333058,
  1050970, -1903435, -1869119,  2994039,  3548272, -2635921, -1250494,  3767016,
 -1595974, -2486353, -1247620, -4055324, -1265009,  2590150, -2691481, -2842341,
  -203044, -1735879,  3342277, -3437287, -4108315,  2437823,  -286988,  -342297,
  3595838,   768622,   525098,  3556995, -3207046, -2031748,  3122442,   655327,
   522500,    43260,  1613174,  -495491,  -819034,  -909542, -1859098,  -900702,
  3193378,  1197226,  3759364,  3520352, -3513181,  1235728, -2434439,  -266997,
  3562462,  2446433, -2244091,  3342478, -3817976, -2316500, -3407706, -2091667,
 -3839961,  3628969,  3881060,  3019102,  1439742,   812732,  1584928, -1285669,
 -1341330, -1315589,   177440,  2409325,  1851402, -3159746,  3553272,  -189548,
  1316856,  -759969,   210977, -2389356,  3249728, -1653064,     8578,  3724342,
 -3958618,  -904516,  1100098,   -44288, -3097992,  -508951,  -264944,  3343383,
  1430430, -1852771, -1349076,   381987,  1308169,    22981,  1228525,   671102,
  2477047,   411027,  3693493,  2967645, -2715295, -2147896,   983419, -3412210,
  -126922,  3632928,  3157330,  3190144,  1000202,  4083598, -1939314,  1257611,
  1585221, -2176455, -3475950,  1452451,  3041255,  3677745,  1528703,  3930395,
  2797779, -2071892,  2556880, -3900724, -3881043,  -954230,  -531354,  -811944,
 -3699596,  1600420,  2140649, -3507263,  3821735, -3505694,  1643818,  1699267,
   539299, -2348700,   300467, -3539968,  2867647, -3574422,  3043716,  3861115,
 -3915439,  2537516,  3592148,  1661693, -3530437, -3077325,   -95776, -2706023,
  -280005, -4010497,    19422, -1757237,  3277672,  1399561,  3859737,  2118186,
  2108549, -2619752,  1119584,   549488, -3585928,  1079900, -1024112, -2725464,
 -2680103, -3111497,  2884855, -3119733,  2091905,   359251, -2353451, -1826347,
  -466468,   876248,   777960,  -237124,   518909,  2608894,   -25847,    41978
};
#endif

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || \
    !defined(WOLFSSL_MLDSA_NO_VERIFY) || \
    (!defined(WOLFSSL_MLDSA_NO_MAKE) && \
     (defined(WOLFSSL_MLDSA_SMALL) || defined(MLDSA_ASM_NTT)))

/* One iteration of Number-Theoretic Transform.
 *
 * @param [in] len  Length of sequence.
 */
#define NTT(len)                                                            \
do {                                                                        \
    for (start = 0; start < MLDSA_N; start += 2 * (len)) {                  \
        zeta = zetas[++k];                                                  \
        for (j = 0; j < (len); ++j) {                                       \
            sword32 t =                                                     \
                mldsa_mont_red((sword64)zeta * r[start + j + (len)]);       \
            sword32 rj = r[start + j];                                      \
            r[start + j + (len)] = rj - t;                                  \
            r[start + j] = rj + t;                                          \
        }                                                                   \
    }                                                                       \
}                                                                           \
while (0)

/* Number-Theoretic Transform.
 *
 * Not built when the assembly is in use: both entry points go to the
 * NEON transform there, leaving this unreferenced.
 *
 * @param [in, out] r  Polynomial to transform.
 */
#if !defined(MLDSA_ASM_NTT)
static void mldsa_ntt_c(sword32* r)
{
#ifdef WOLFSSL_MLDSA_SMALL
    unsigned int len;
    unsigned int k;
    unsigned int j;

    k = 0;
    for (len = MLDSA_N / 2; len >= 1; len >>= 1) {
        unsigned int start;
        for (start = 0; start < MLDSA_N; start = j + len) {
            sword32 zeta = zetas[++k];
            for (j = start; j < start + len; ++j) {
                sword32 t = mldsa_mont_red((sword64)zeta * r[j + len]);
                sword32 rj = r[j];
                r[j + len] = rj - t;
                r[j] = rj + t;
            }
        }
    }
#elif defined(WOLFSSL_MLDSA_NO_LARGE_CODE)
    unsigned int j;
    unsigned int k;
    unsigned int start;
    sword32 zeta;

    zeta = zetas[1];
    for (j = 0; j < MLDSA_N / 2; j++) {
        sword32 t =
            mldsa_mont_red((sword64)zeta * r[j + MLDSA_N / 2]);
        sword32 rj = r[j];
        r[j + MLDSA_N / 2] = rj - t;
        r[j] = rj + t;
    }

    k = 1;
    NTT(64);
    NTT(32);
    NTT(16);
    NTT(8);
    NTT(4);
    NTT(2);

    for (j = 0; j < MLDSA_N; j += 2) {
        sword32 t = mldsa_mont_red((sword64)zetas[++k] * r[j + 1]);
        sword32 rj = r[j];
        r[j + 1] = rj - t;
        r[j] = rj + t;
    }
#elif defined(WC_32BIT_CPU)
    unsigned int j;
    unsigned int k;
    sword32 t0;
    sword32 t2;

    sword32 zeta128 = zetas[1];
    sword32 zeta640 = zetas[2];
    sword32 zeta641 = zetas[3];
    for (j = 0; j < MLDSA_N / 4; j++) {
        sword32 r0 = r[j +   0];
        sword32 r2 = r[j +  64];
        sword32 r4 = r[j + 128];
        sword32 r6 = r[j + 192];

        t0 = mldsa_mont_red((sword64)zeta128 * r4);
        t2 = mldsa_mont_red((sword64)zeta128 * r6);
        r4 = r0 - t0;
        r6 = r2 - t2;
        r0 += t0;
        r2 += t2;

        t0 = mldsa_mont_red((sword64)zeta640 * r2);
        t2 = mldsa_mont_red((sword64)zeta641 * r6);
        r2 = r0 - t0;
        r6 = r4 - t2;
        r0 += t0;
        r4 += t2;

        r[j +   0] = r0;
        r[j +  64] = r2;
        r[j + 128] = r4;
        r[j + 192] = r6;
    }

    for (j = 0; j < MLDSA_N; j += 64) {
        unsigned int i;
        sword32 zeta32  = zetas[ 4 + j / 64 + 0];
        sword32 zeta160 = zetas[ 8 + j / 32 + 0];
        sword32 zeta161 = zetas[ 8 + j / 32 + 1];
        for (i = 0; i < 16; i++) {
            sword32 r0 = r[j + i +  0];
            sword32 r2 = r[j + i + 16];
            sword32 r4 = r[j + i + 32];
            sword32 r6 = r[j + i + 48];

            t0 = mldsa_mont_red((sword64)zeta32 * r4);
            t2 = mldsa_mont_red((sword64)zeta32 * r6);
            r4 = r0 - t0;
            r6 = r2 - t2;
            r0 += t0;
            r2 += t2;

            t0 = mldsa_mont_red((sword64)zeta160 * r2);
            t2 = mldsa_mont_red((sword64)zeta161 * r6);
            r2 = r0 - t0;
            r6 = r4 - t2;
            r0 += t0;
            r4 += t2;

            r[j + i +  0] = r0;
            r[j + i + 16] = r2;
            r[j + i + 32] = r4;
            r[j + i + 48] = r6;
        }
    }

    for (j = 0; j < MLDSA_N; j += 16) {
        unsigned int i;
        sword32 zeta8   = zetas[16 + j / 16];
        sword32 zeta40  = zetas[32 + j / 8 + 0];
        sword32 zeta41  = zetas[32 + j / 8 + 1];
        for (i = 0; i < 4; i++) {
            sword32 r0 = r[j + i +  0];
            sword32 r2 = r[j + i +  4];
            sword32 r4 = r[j + i +  8];
            sword32 r6 = r[j + i + 12];

            t0 = mldsa_mont_red((sword64)zeta8 * r4);
            t2 = mldsa_mont_red((sword64)zeta8 * r6);
            r4 = r0 - t0;
            r6 = r2 - t2;
            r0 += t0;
            r2 += t2;

            t0 = mldsa_mont_red((sword64)zeta40 * r2);
            t2 = mldsa_mont_red((sword64)zeta41 * r6);
            r2 = r0 - t0;
            r6 = r4 - t2;
            r0 += t0;
            r4 += t2;

            r[j + i +  0] = r0;
            r[j + i +  4] = r2;
            r[j + i +  8] = r4;
            r[j + i + 12] = r6;
        }
    }

    k = 128;
    for (j = 0; j < MLDSA_N; j += 4) {
        sword32 zeta2 = zetas[64 + j / 4];
        sword32 r0 = r[j + 0];
        sword32 r2 = r[j + 1];
        sword32 r4 = r[j + 2];
        sword32 r6 = r[j + 3];

        t0 = mldsa_mont_red((sword64)zeta2 * r4);
        t2 = mldsa_mont_red((sword64)zeta2 * r6);
        r4 = r0 - t0;
        r6 = r2 - t2;
        r0 += t0;
        r2 += t2;

        t0 = mldsa_mont_red((sword64)zetas[k++] * r2);
        t2 = mldsa_mont_red((sword64)zetas[k++] * r6);
        r2 = r0 - t0;
        r6 = r4 - t2;
        r0 += t0;
        r4 += t2;

        r[j + 0] = r0;
        r[j + 1] = r2;
        r[j + 2] = r4;
        r[j + 3] = r6;
    }
#else
    unsigned int j;
    unsigned int k;
    sword32 t0;
    sword32 t1;
    sword32 t2;
    sword32 t3;

    sword32 zeta128 = zetas[1];
    sword32 zeta640 = zetas[2];
    sword32 zeta641 = zetas[3];
    for (j = 0; j < MLDSA_N / 8; j++) {
        sword32 r0 = r[j +   0];
        sword32 r1 = r[j +  32];
        sword32 r2 = r[j +  64];
        sword32 r3 = r[j +  96];
        sword32 r4 = r[j + 128];
        sword32 r5 = r[j + 160];
        sword32 r6 = r[j + 192];
        sword32 r7 = r[j + 224];

        t0 = mldsa_mont_red((sword64)zeta128 * r4);
        t1 = mldsa_mont_red((sword64)zeta128 * r5);
        t2 = mldsa_mont_red((sword64)zeta128 * r6);
        t3 = mldsa_mont_red((sword64)zeta128 * r7);
        r4 = r0 - t0;
        r5 = r1 - t1;
        r6 = r2 - t2;
        r7 = r3 - t3;
        r0 += t0;
        r1 += t1;
        r2 += t2;
        r3 += t3;

        t0 = mldsa_mont_red((sword64)zeta640 * r2);
        t1 = mldsa_mont_red((sword64)zeta640 * r3);
        t2 = mldsa_mont_red((sword64)zeta641 * r6);
        t3 = mldsa_mont_red((sword64)zeta641 * r7);
        r2 = r0 - t0;
        r3 = r1 - t1;
        r6 = r4 - t2;
        r7 = r5 - t3;
        r0 += t0;
        r1 += t1;
        r4 += t2;
        r5 += t3;

        r[j +   0] = r0;
        r[j +  32] = r1;
        r[j +  64] = r2;
        r[j +  96] = r3;
        r[j + 128] = r4;
        r[j + 160] = r5;
        r[j + 192] = r6;
        r[j + 224] = r7;
    }

    for (j = 0; j < MLDSA_N; j += 64) {
        unsigned int i;
        sword32 zeta32  = zetas[ 4 + j / 64 + 0];
        sword32 zeta160 = zetas[ 8 + j / 32 + 0];
        sword32 zeta161 = zetas[ 8 + j / 32 + 1];
        sword32 zeta80  = zetas[16 + j / 16 + 0];
        sword32 zeta81  = zetas[16 + j / 16 + 1];
        sword32 zeta82  = zetas[16 + j / 16 + 2];
        sword32 zeta83  = zetas[16 + j / 16 + 3];
        for (i = 0; i < 8; i++) {
            sword32 r0 = r[j + i +  0];
            sword32 r1 = r[j + i +  8];
            sword32 r2 = r[j + i + 16];
            sword32 r3 = r[j + i + 24];
            sword32 r4 = r[j + i + 32];
            sword32 r5 = r[j + i + 40];
            sword32 r6 = r[j + i + 48];
            sword32 r7 = r[j + i + 56];

            t0 = mldsa_mont_red((sword64)zeta32 * r4);
            t1 = mldsa_mont_red((sword64)zeta32 * r5);
            t2 = mldsa_mont_red((sword64)zeta32 * r6);
            t3 = mldsa_mont_red((sword64)zeta32 * r7);
            r4 = r0 - t0;
            r5 = r1 - t1;
            r6 = r2 - t2;
            r7 = r3 - t3;
            r0 += t0;
            r1 += t1;
            r2 += t2;
            r3 += t3;

            t0 = mldsa_mont_red((sword64)zeta160 * r2);
            t1 = mldsa_mont_red((sword64)zeta160 * r3);
            t2 = mldsa_mont_red((sword64)zeta161 * r6);
            t3 = mldsa_mont_red((sword64)zeta161 * r7);
            r2 = r0 - t0;
            r3 = r1 - t1;
            r6 = r4 - t2;
            r7 = r5 - t3;
            r0 += t0;
            r1 += t1;
            r4 += t2;
            r5 += t3;

            t0 = mldsa_mont_red((sword64)zeta80 * r1);
            t1 = mldsa_mont_red((sword64)zeta81 * r3);
            t2 = mldsa_mont_red((sword64)zeta82 * r5);
            t3 = mldsa_mont_red((sword64)zeta83 * r7);
            r1 = r0 - t0;
            r3 = r2 - t1;
            r5 = r4 - t2;
            r7 = r6 - t3;
            r0 += t0;
            r2 += t1;
            r4 += t2;
            r6 += t3;

            r[j + i +  0] = r0;
            r[j + i +  8] = r1;
            r[j + i + 16] = r2;
            r[j + i + 24] = r3;
            r[j + i + 32] = r4;
            r[j + i + 40] = r5;
            r[j + i + 48] = r6;
            r[j + i + 56] = r7;
        }
    }

    k = 128;
    for (j = 0; j < MLDSA_N; j += 8) {
        sword32 zeta4  = zetas[32 + j / 8 + 0];
        sword32 zeta20 = zetas[64 + j / 4 + 0];
        sword32 zeta21 = zetas[64 + j / 4 + 1];
        sword32 r0 = r[j + 0];
        sword32 r1 = r[j + 1];
        sword32 r2 = r[j + 2];
        sword32 r3 = r[j + 3];
        sword32 r4 = r[j + 4];
        sword32 r5 = r[j + 5];
        sword32 r6 = r[j + 6];
        sword32 r7 = r[j + 7];

        t0 = mldsa_mont_red((sword64)zeta4 * r4);
        t1 = mldsa_mont_red((sword64)zeta4 * r5);
        t2 = mldsa_mont_red((sword64)zeta4 * r6);
        t3 = mldsa_mont_red((sword64)zeta4 * r7);
        r4 = r0 - t0;
        r5 = r1 - t1;
        r6 = r2 - t2;
        r7 = r3 - t3;
        r0 += t0;
        r1 += t1;
        r2 += t2;
        r3 += t3;

        t0 = mldsa_mont_red((sword64)zeta20 * r2);
        t1 = mldsa_mont_red((sword64)zeta20 * r3);
        t2 = mldsa_mont_red((sword64)zeta21 * r6);
        t3 = mldsa_mont_red((sword64)zeta21 * r7);
        r2 = r0 - t0;
        r3 = r1 - t1;
        r6 = r4 - t2;
        r7 = r5 - t3;
        r0 += t0;
        r1 += t1;
        r4 += t2;
        r5 += t3;

        t0 = mldsa_mont_red((sword64)zetas[k++] * r1);
        t1 = mldsa_mont_red((sword64)zetas[k++] * r3);
        t2 = mldsa_mont_red((sword64)zetas[k++] * r5);
        t3 = mldsa_mont_red((sword64)zetas[k++] * r7);
        r1 = r0 - t0;
        r3 = r2 - t1;
        r5 = r4 - t2;
        r7 = r6 - t3;
        r0 += t0;
        r2 += t1;
        r4 += t2;
        r6 += t3;

        r[j + 0] = r0;
        r[j + 1] = r1;
        r[j + 2] = r2;
        r[j + 3] = r3;
        r[j + 4] = r4;
        r[j + 5] = r5;
        r[j + 6] = r6;
        r[j + 7] = r7;
    }
#endif
}
#endif /* !MLDSA_ASM_NTT */

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || \
     defined(WC_MLDSA_CACHE_PRIV_VECTORS)
/* Number-Theoretic Transform.
 *
 * @param [in, out] r  Polynomial to transform.
 */
static int mldsa_ntt(sword32* r)
{
    int ret = 0;
#if defined(__aarch64__) && defined(WOLFSSL_ARMASM)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_NTT_NEON(r);
        RESTORE_VECTOR_REGISTERS();
    }
#elif defined(MLDSA_RISCV_NTT)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mldsa_riscv64_ntt(r);
        RESTORE_VECTOR_REGISTERS();
    }
#elif defined(MLDSA_ASM_ARM32)
    /* AArch32 transforms in place and leaves the coefficients in their natural
     * order, which is what the C inverse transform expects. It therefore
     * serves both the plain and the "full" entry points. */
    {
        int svr_ret = MLDSA_ASM_SAVE_VREGS();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_ASM_FN(mldsa_ntt)(r);
        MLDSA_ASM_RESTORE_VREGS();
    }
#else
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_NTT_AVX512(r);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifdef USE_INTEL_SPEEDUP
    /* MLDSA_NTT_AVX2: see the flavor-selection note by its definition. */
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_NTT_AVX2(r);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_ntt_c(r);
    }
#endif /* __aarch64__ && WOLFSSL_ARMASM */
    return ret;
}
#endif

#if !defined(WOLFSSL_MLDSA_NO_VERIFY) || \
    !defined(WOLFSSL_MLDSA_NO_SIGN) || \
    ((defined(WOLFSSL_MLDSA_SMALL) || defined(MLDSA_ASM_NTT)) && \
     (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) || \
      defined(WOLFSSL_MLDSA_CHECK_KEY)))
/* Number-Theoretic Transform.
 *
 * @param [in, out] r  Polynomial to transform.
 */
static int mldsa_ntt_full(sword32* r)
{
    int ret = 0;
#if defined(__aarch64__) && defined(WOLFSSL_ARMASM)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_NTT_FULL_NEON(r);
        RESTORE_VECTOR_REGISTERS();
    }
#elif defined(MLDSA_RISCV_NTT)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mldsa_riscv64_ntt(r);
        RESTORE_VECTOR_REGISTERS();
    }
#elif defined(MLDSA_ASM_ARM32)
    /* AArch32 transforms in place and leaves the coefficients in their natural
     * order, which is what the C inverse transform expects. It therefore
     * serves both the plain and the "full" entry points. */
    {
        int svr_ret = MLDSA_ASM_SAVE_VREGS();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_ASM_FN(mldsa_ntt)(r);
        MLDSA_ASM_RESTORE_VREGS();
    }
#else
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_ntt_full_1p_avx512(r);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifdef USE_INTEL_SPEEDUP
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_ntt_full_avx2(r);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_ntt_c(r);
    }
#endif /* __aarch64__ && WOLFSSL_ARMASM */
    return ret;
}
#endif

#if !defined(WOLFSSL_MLDSA_NO_SIGN) && \
    (!defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM) || \
     defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC) || \
     defined(WC_MLDSA_CACHE_PRIV_VECTORS))
/* Number-Theoretic Transform.
 *
 * @param [in, out]  r  Vector of polynomials to transform.
 * @param [in]       l  Dimension of polynomial.
 */
static int mldsa_vec_ntt(sword32* r, byte l)
{
    int ret = 0;
    unsigned int i = 0;

#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    /* One polynomial per call, so there is no odd trailing polynomial to
     * hand back to mldsa_ntt() below. */
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        for (; i < l; i++) {
            /* MLDSA_NTT_AVX512: see the flavor-selection note by its
             * definition. */
            MLDSA_NTT_AVX512(r);
            r += MLDSA_N;
        }
        RESTORE_VECTOR_REGISTERS();
    }
#endif
    for (; (ret == 0) && (i < l); i++) {
        ret = mldsa_ntt(r);
        r += MLDSA_N;
    }
    return ret;
}
#endif
#endif

#if (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
     (!defined(WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM) || \
      defined(WC_MLDSA_CACHE_PUB_VECTORS))) || \
    defined(MLDSA_SIGN_VEC_HELPERS) || \
    ((defined(WOLFSSL_MLDSA_SMALL) || defined(MLDSA_ASM_NTT)) && \
     (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) || \
      defined(WOLFSSL_MLDSA_CHECK_KEY)))
/* Number-Theoretic Transform.
 *
 * @param [in, out]  r  Vector of polynomials to transform.
 * @param [in]       l  Dimension of polynomial.
 */
static int mldsa_vec_ntt_full(sword32* r, byte l)
{
    int ret = 0;
    unsigned int i;

    for (i = 0; (ret == 0) && (i < l); i++) {
        ret = mldsa_ntt_full(r);
        r += MLDSA_N;
    }
    return ret;
}
#endif

/* The specialised small-coefficient transform only pays off against the C
 * general one. An assembly transform is faster than either and, as the comment
 * below records, produces identical output for the -26..26 inputs this is
 * called with, so those targets take the same aliases as a small build. */
#if !defined(WOLFSSL_MLDSA_SMALL) && !defined(MLDSA_ASM_NTT)

/* Zeta index value 1 not in montgomery form. */
#define MLDSA_NTT_ZETA_1    ((sword32)-3572223)

/* Number-Theoretic Transform of a polynomial with small coefficients.
 *
 * Level 1 uses a plain multiply and Barrett reduction rather than a
 * Montgomery one. That is only equivalent while the coefficients are small:
 * the two agree exactly for any |coefficient| up to 26, and diverge silently
 * above that. Callers pass the challenge polynomial, whose coefficients are
 * -1, 0 or 1, or a noise vector bounded by eta, which is at most 4.
 *
 * @param [in, out] r  Polynomial to transform, coefficients in -26..26.
 */
static void mldsa_ntt_small_c(sword32* r)
{
    unsigned int k;
    unsigned int j;
#ifdef WOLFSSL_MLDSA_NO_LARGE_CODE
    unsigned int start;
    sword32 zeta;

    for (j = 0; j < MLDSA_N / 2; ++j) {
        sword32 t = mldsa_red(MLDSA_NTT_ZETA_1 *
                                  r[j + MLDSA_N / 2]);
        sword32 rj = r[j];
        r[j + MLDSA_N / 2] = rj - t;
        r[j] = rj + t;
    }

    k = 1;
    NTT(64);
    NTT(32);
    NTT(16);
    NTT(8);
    NTT(4);
    NTT(2);

    for (j = 0; j < MLDSA_N; j += 2) {
        sword32 t = mldsa_mont_red((sword64)zetas[++k] * r[j + 1]);
        sword32 rj = r[j];
        r[j + 1] = rj - t;
        r[j] = rj + t;
    }
#elif defined(WC_32BIT_CPU)
    sword32 t0;
    sword32 t2;

    sword32 zeta640 = zetas[2];
    sword32 zeta641 = zetas[3];
    for (j = 0; j < MLDSA_N / 4; j++) {
        sword32 r0 = r[j +   0];
        sword32 r2 = r[j +  64];
        sword32 r4 = r[j + 128];
        sword32 r6 = r[j + 192];

        t0 = mldsa_red(MLDSA_NTT_ZETA_1 * r4);
        t2 = mldsa_red(MLDSA_NTT_ZETA_1 * r6);
        r4 = r0 - t0;
        r6 = r2 - t2;
        r0 += t0;
        r2 += t2;

        t0 = mldsa_mont_red((sword64)zeta640 * r2);
        t2 = mldsa_mont_red((sword64)zeta641 * r6);
        r2 = r0 - t0;
        r6 = r4 - t2;
        r0 += t0;
        r4 += t2;

        r[j +   0] = r0;
        r[j +  64] = r2;
        r[j + 128] = r4;
        r[j + 192] = r6;
    }

    for (j = 0; j < MLDSA_N; j += 64) {
        unsigned int i;
        sword32 zeta32  = zetas[ 4 + j / 64 + 0];
        sword32 zeta160 = zetas[ 8 + j / 32 + 0];
        sword32 zeta161 = zetas[ 8 + j / 32 + 1];
        for (i = 0; i < 16; i++) {
            sword32 r0 = r[j + i +  0];
            sword32 r2 = r[j + i + 16];
            sword32 r4 = r[j + i + 32];
            sword32 r6 = r[j + i + 48];

            t0 = mldsa_mont_red((sword64)zeta32 * r4);
            t2 = mldsa_mont_red((sword64)zeta32 * r6);
            r4 = r0 - t0;
            r6 = r2 - t2;
            r0 += t0;
            r2 += t2;

            t0 = mldsa_mont_red((sword64)zeta160 * r2);
            t2 = mldsa_mont_red((sword64)zeta161 * r6);
            r2 = r0 - t0;
            r6 = r4 - t2;
            r0 += t0;
            r4 += t2;

            r[j + i +  0] = r0;
            r[j + i + 16] = r2;
            r[j + i + 32] = r4;
            r[j + i + 48] = r6;
        }
    }

    for (j = 0; j < MLDSA_N; j += 16) {
        unsigned int i;
        sword32 zeta8   = zetas[16 + j / 16];
        sword32 zeta40  = zetas[32 + j / 8 + 0];
        sword32 zeta41  = zetas[32 + j / 8 + 1];
        for (i = 0; i < 4; i++) {
            sword32 r0 = r[j + i +  0];
            sword32 r2 = r[j + i +  4];
            sword32 r4 = r[j + i +  8];
            sword32 r6 = r[j + i + 12];

            t0 = mldsa_mont_red((sword64)zeta8 * r4);
            t2 = mldsa_mont_red((sword64)zeta8 * r6);
            r4 = r0 - t0;
            r6 = r2 - t2;
            r0 += t0;
            r2 += t2;

            t0 = mldsa_mont_red((sword64)zeta40 * r2);
            t2 = mldsa_mont_red((sword64)zeta41 * r6);
            r2 = r0 - t0;
            r6 = r4 - t2;
            r0 += t0;
            r4 += t2;

            r[j + i +  0] = r0;
            r[j + i +  4] = r2;
            r[j + i +  8] = r4;
            r[j + i + 12] = r6;
        }
    }

    k = 128;
    for (j = 0; j < MLDSA_N; j += 4) {
        sword32 zeta2 = zetas[64 + j / 4];
        sword32 r0 = r[j + 0];
        sword32 r2 = r[j + 1];
        sword32 r4 = r[j + 2];
        sword32 r6 = r[j + 3];

        t0 = mldsa_mont_red((sword64)zeta2 * r4);
        t2 = mldsa_mont_red((sword64)zeta2 * r6);
        r4 = r0 - t0;
        r6 = r2 - t2;
        r0 += t0;
        r2 += t2;

        t0 = mldsa_mont_red((sword64)zetas[k++] * r2);
        t2 = mldsa_mont_red((sword64)zetas[k++] * r6);
        r2 = r0 - t0;
        r6 = r4 - t2;
        r0 += t0;
        r4 += t2;

        r[j + 0] = r0;
        r[j + 1] = r2;
        r[j + 2] = r4;
        r[j + 3] = r6;
    }
#else
    sword32 t0;
    sword32 t1;
    sword32 t2;
    sword32 t3;
    sword32 zeta640 = zetas[2];
    sword32 zeta641 = zetas[3];
    for (j = 0; j < MLDSA_N / 8; j++) {
        sword32 r0 = r[j +   0];
        sword32 r1 = r[j +  32];
        sword32 r2 = r[j +  64];
        sword32 r3 = r[j +  96];
        sword32 r4 = r[j + 128];
        sword32 r5 = r[j + 160];
        sword32 r6 = r[j + 192];
        sword32 r7 = r[j + 224];

        t0 = mldsa_red(MLDSA_NTT_ZETA_1 * r4);
        t1 = mldsa_red(MLDSA_NTT_ZETA_1 * r5);
        t2 = mldsa_red(MLDSA_NTT_ZETA_1 * r6);
        t3 = mldsa_red(MLDSA_NTT_ZETA_1 * r7);
        r4 = r0 - t0;
        r5 = r1 - t1;
        r6 = r2 - t2;
        r7 = r3 - t3;
        r0 += t0;
        r1 += t1;
        r2 += t2;
        r3 += t3;

        t0 = mldsa_mont_red((sword64)zeta640 * r2);
        t1 = mldsa_mont_red((sword64)zeta640 * r3);
        t2 = mldsa_mont_red((sword64)zeta641 * r6);
        t3 = mldsa_mont_red((sword64)zeta641 * r7);
        r2 = r0 - t0;
        r3 = r1 - t1;
        r6 = r4 - t2;
        r7 = r5 - t3;
        r0 += t0;
        r1 += t1;
        r4 += t2;
        r5 += t3;

        r[j +   0] = r0;
        r[j +  32] = r1;
        r[j +  64] = r2;
        r[j +  96] = r3;
        r[j + 128] = r4;
        r[j + 160] = r5;
        r[j + 192] = r6;
        r[j + 224] = r7;
    }

    for (j = 0; j < MLDSA_N; j += 64) {
        unsigned int i;
        sword32 zeta32  = zetas[ 4 + j / 64 + 0];
        sword32 zeta160 = zetas[ 8 + j / 32 + 0];
        sword32 zeta161 = zetas[ 8 + j / 32 + 1];
        sword32 zeta80  = zetas[16 + j / 16 + 0];
        sword32 zeta81  = zetas[16 + j / 16 + 1];
        sword32 zeta82  = zetas[16 + j / 16 + 2];
        sword32 zeta83  = zetas[16 + j / 16 + 3];
        for (i = 0; i < 8; i++) {
            sword32 r0 = r[j + i +  0];
            sword32 r1 = r[j + i +  8];
            sword32 r2 = r[j + i + 16];
            sword32 r3 = r[j + i + 24];
            sword32 r4 = r[j + i + 32];
            sword32 r5 = r[j + i + 40];
            sword32 r6 = r[j + i + 48];
            sword32 r7 = r[j + i + 56];

            t0 = mldsa_mont_red((sword64)zeta32 * r4);
            t1 = mldsa_mont_red((sword64)zeta32 * r5);
            t2 = mldsa_mont_red((sword64)zeta32 * r6);
            t3 = mldsa_mont_red((sword64)zeta32 * r7);
            r4 = r0 - t0;
            r5 = r1 - t1;
            r6 = r2 - t2;
            r7 = r3 - t3;
            r0 += t0;
            r1 += t1;
            r2 += t2;
            r3 += t3;

            t0 = mldsa_mont_red((sword64)zeta160 * r2);
            t1 = mldsa_mont_red((sword64)zeta160 * r3);
            t2 = mldsa_mont_red((sword64)zeta161 * r6);
            t3 = mldsa_mont_red((sword64)zeta161 * r7);
            r2 = r0 - t0;
            r3 = r1 - t1;
            r6 = r4 - t2;
            r7 = r5 - t3;
            r0 += t0;
            r1 += t1;
            r4 += t2;
            r5 += t3;

            t0 = mldsa_mont_red((sword64)zeta80 * r1);
            t1 = mldsa_mont_red((sword64)zeta81 * r3);
            t2 = mldsa_mont_red((sword64)zeta82 * r5);
            t3 = mldsa_mont_red((sword64)zeta83 * r7);
            r1 = r0 - t0;
            r3 = r2 - t1;
            r5 = r4 - t2;
            r7 = r6 - t3;
            r0 += t0;
            r2 += t1;
            r4 += t2;
            r6 += t3;

            r[j + i +  0] = r0;
            r[j + i +  8] = r1;
            r[j + i + 16] = r2;
            r[j + i + 24] = r3;
            r[j + i + 32] = r4;
            r[j + i + 40] = r5;
            r[j + i + 48] = r6;
            r[j + i + 56] = r7;
        }
    }

    k = 128;
    for (j = 0; j < MLDSA_N; j += 8) {
        sword32 zeta4  = zetas[32 + j / 8 + 0];
        sword32 zeta20 = zetas[64 + j / 4 + 0];
        sword32 zeta21 = zetas[64 + j / 4 + 1];
        sword32 r0 = r[j + 0];
        sword32 r1 = r[j + 1];
        sword32 r2 = r[j + 2];
        sword32 r3 = r[j + 3];
        sword32 r4 = r[j + 4];
        sword32 r5 = r[j + 5];
        sword32 r6 = r[j + 6];
        sword32 r7 = r[j + 7];

        t0 = mldsa_mont_red((sword64)zeta4 * r4);
        t1 = mldsa_mont_red((sword64)zeta4 * r5);
        t2 = mldsa_mont_red((sword64)zeta4 * r6);
        t3 = mldsa_mont_red((sword64)zeta4 * r7);
        r4 = r0 - t0;
        r5 = r1 - t1;
        r6 = r2 - t2;
        r7 = r3 - t3;
        r0 += t0;
        r1 += t1;
        r2 += t2;
        r3 += t3;

        t0 = mldsa_mont_red((sword64)zeta20 * r2);
        t1 = mldsa_mont_red((sword64)zeta20 * r3);
        t2 = mldsa_mont_red((sword64)zeta21 * r6);
        t3 = mldsa_mont_red((sword64)zeta21 * r7);
        r2 = r0 - t0;
        r3 = r1 - t1;
        r6 = r4 - t2;
        r7 = r5 - t3;
        r0 += t0;
        r1 += t1;
        r4 += t2;
        r5 += t3;

        t0 = mldsa_mont_red((sword64)zetas[k++] * r1);
        t1 = mldsa_mont_red((sword64)zetas[k++] * r3);
        t2 = mldsa_mont_red((sword64)zetas[k++] * r5);
        t3 = mldsa_mont_red((sword64)zetas[k++] * r7);
        r1 = r0 - t0;
        r3 = r2 - t1;
        r5 = r4 - t2;
        r7 = r6 - t3;
        r0 += t0;
        r2 += t1;
        r4 += t2;
        r6 += t3;

        r[j + 0] = r0;
        r[j + 1] = r1;
        r[j + 2] = r2;
        r[j + 3] = r3;
        r[j + 4] = r4;
        r[j + 5] = r5;
        r[j + 6] = r6;
        r[j + 7] = r7;
    }
#endif
}

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || \
     defined(WC_MLDSA_CACHE_PRIV_VECTORS)
/* Number-Theoretic Transform of a polynomial with small coefficients.
 *
 * Level 1 uses a plain multiply and Barrett reduction rather than a
 * Montgomery one. That is only equivalent while the coefficients are small:
 * the two agree exactly for any |coefficient| up to 26, and diverge silently
 * above that. Callers pass the challenge polynomial, whose coefficients are
 * -1, 0 or 1, or a noise vector bounded by eta, which is at most 4.
 *
 * @param [in, out] r  Polynomial to transform, coefficients in -26..26.
 */
static int mldsa_ntt_small(sword32* r)
{
    int ret = 0;
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_NTT_SMALL_AVX512(r);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifdef USE_INTEL_SPEEDUP
    /* MLDSA_NTT_SMALL_AVX2: see the flavor-selection note by its
     * definition. */
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_NTT_SMALL_AVX2(r);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_ntt_small_c(r);
    }
    return ret;
}
#endif

#if !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) || \
    !defined(WOLFSSL_MLDSA_NO_VERIFY) || \
     defined(WOLFSSL_MLDSA_CHECK_KEY)
/* Number-Theoretic Transform of a polynomial with small coefficients.
 *
 * Level 1 uses a plain multiply and Barrett reduction rather than a
 * Montgomery one. That is only equivalent while the coefficients are small:
 * the two agree exactly for any |coefficient| up to 26, and diverge silently
 * above that. Callers pass the challenge polynomial, whose coefficients are
 * -1, 0 or 1, or a noise vector bounded by eta, which is at most 4.
 *
 * @param [in, out] r  Polynomial to transform, coefficients in -26..26.
 */
static int mldsa_ntt_small_full(sword32* r)
{
    int ret = 0;
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_ntt_small_full_1p_avx512(r);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifdef USE_INTEL_SPEEDUP
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_ntt_small_full_avx2(r);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_ntt_small_c(r);
    }
    return ret;
}
#endif

#if !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) || \
     defined(WOLFSSL_MLDSA_CHECK_KEY)
/* Number-Theoretic Transform with small initial values.
 *
 * @param [in, out]  r  Vector of polynomials to transform.
 * @param [in]       l  Dimension of polynomial.
 */
static int mldsa_vec_ntt_small_full(sword32* r, byte l)
{
    int ret = 0;
    unsigned int i;

    for (i = 0; (ret == 0) && (i < l); i++) {
        ret = mldsa_ntt_small_full(r);
        r += MLDSA_N;
    }
    return ret;
}
#endif

#else

/* Number-Theoretic Transform with small initial values.
 *
 * @param [in, out] r  Polynomial to transform.
 */
#define mldsa_ntt_small          mldsa_ntt
/* Number-Theoretic Transform with small initial values.
 *
 * @param [in, out] r  Polynomial to transform.
 */
#define mldsa_ntt_small_full     mldsa_ntt_full
/* Number-Theoretic Transform with small initial values.
 *
 * @param [in, out]  r  Vector of polynomials to transform.
 * @param [in]       l  Dimension of polynomial.
 */
#define mldsa_vec_ntt_small_full mldsa_vec_ntt_full


#endif /* !WOLFSSL_MLDSA_SMALL && !MLDSA_ASM_NTT */


/* One iteration of Inverse Number-Theoretic Transform.
 *
 * @param [in] len  Length of sequence.
 */
#define INVNTT(len)                                                         \
do {                                                                        \
    for (start = 0; start < MLDSA_N; start += 2 * (len)) {                  \
        zeta = zetas_inv[k++];                                              \
        for (j = 0; j < (len); ++j) {                                       \
            sword32 rj = r[start + j];                                      \
            sword32 rjl = r[start + j + (len)];                             \
            sword32 t = rj + rjl;                                           \
            r[start + j] = t;                                               \
            rjl = rj - rjl;                                                 \
            r[start + j + (len)] = mldsa_mont_red((sword64)zeta * rjl);     \
        }                                                                   \
    }                                                                       \
}                                                                           \
while (0)

/* Inverse Number-Theoretic Transform.
 *
 * @param [in, out] r  Polynomial to transform.
 */
/* Not built when the assembly is in use - both entry points
 * go to the NEON transform there, leaving this unreferenced. */
#if !defined(MLDSA_ASM_INVNTT)
static void mldsa_invntt_c(sword32* r)
{
#ifdef WOLFSSL_MLDSA_SMALL
    unsigned int len;
    unsigned int k;
    unsigned int j;
    sword32 zeta;

    k = 256;
    for (len = 1; len <= MLDSA_N / 2; len <<= 1) {
        unsigned int start;
        for (start = 0; start < MLDSA_N; start = j + len) {
            zeta = -zetas[--k];
            for (j = start; j < start + len; ++j) {
                sword32 rj = r[j];
                sword32 rjl = r[j + len];
                sword32 t = rj + rjl;
                r[j] = t;
                rjl = rj - rjl;
                r[j + len] = mldsa_mont_red((sword64)zeta * rjl);
            }
        }
    }

    zeta = -zetas[0];
    for (j = 0; j < MLDSA_N; ++j) {
        r[j] = mldsa_mont_red((sword64)zeta * r[j]);
    }
#elif defined(WOLFSSL_MLDSA_NO_LARGE_CODE)
    unsigned int j;
    unsigned int k = 0;
    unsigned int start;
    sword32 zeta;

    for (j = 0; j < MLDSA_N; j += 2) {
        sword32 rj = r[j];
        sword32 rjl = r[j + 1];
        sword32 t = rj + rjl;
        r[j] = t;
        rjl = rj - rjl;
        r[j + 1] = mldsa_mont_red((sword64)zetas_inv[k++] * rjl);
    }

    INVNTT(2);
    INVNTT(4);
    INVNTT(8);
    INVNTT(16);
    INVNTT(32);
    INVNTT(64);
    INVNTT(128);

    zeta = zetas_inv[255];
    for (j = 0; j < MLDSA_N; ++j) {
        r[j] = mldsa_mont_red((sword64)zeta * r[j]);
    }
#elif defined(WC_32BIT_CPU)
    unsigned int j;
    unsigned int k = 0;
    sword32 t0;
    sword32 t2;

    sword32 zeta640;
    sword32 zeta641;
    sword32 zeta128;
    sword32 zeta256;
    for (j = 0; j < MLDSA_N; j += 4) {
        sword32 zeta2 = zetas_inv[128 + j / 4];
        sword32 r0 = r[j + 0];
        sword32 r2 = r[j + 1];
        sword32 r4 = r[j + 2];
        sword32 r6 = r[j + 3];

        t0 = mldsa_mont_red((sword64)zetas_inv[k++] * (r0 - r2));
        t2 = mldsa_mont_red((sword64)zetas_inv[k++] * (r4 - r6));
        r0 += r2;
        r4 += r6;
        r2 = t0;
        r6 = t2;

        t0 = mldsa_mont_red((sword64)zeta2 * (r0 - r4));
        t2 = mldsa_mont_red((sword64)zeta2 * (r2 - r6));
        r0 += r4;
        r2 += r6;
        r4 = t0;
        r6 = t2;

        r[j + 0] = r0;
        r[j + 1] = r2;
        r[j + 2] = r4;
        r[j + 3] = r6;
    }

    for (j = 0; j < MLDSA_N; j += 16) {
        unsigned int i;
        sword32 zeta40 = zetas_inv[192 + j / 8 + 0];
        sword32 zeta41 = zetas_inv[192 + j / 8 + 1];
        sword32 zeta8  = zetas_inv[224 + j / 16 + 0];
        for (i = 0; i < 4; i++) {
            sword32 r0 = r[j + i +  0];
            sword32 r2 = r[j + i +  4];
            sword32 r4 = r[j + i +  8];
            sword32 r6 = r[j + i + 12];

            t0 = mldsa_mont_red((sword64)zeta40 * (r0 - r2));
            t2 = mldsa_mont_red((sword64)zeta41 * (r4 - r6));
            r0 += r2;
            r4 += r6;
            r2 = t0;
            r6 = t2;

            t0 = mldsa_mont_red((sword64)zeta8 * (r0 - r4));
            t2 = mldsa_mont_red((sword64)zeta8 * (r2 - r6));
            r0 += r4;
            r2 += r6;
            r4 = t0;
            r6 = t2;

            r[j + i +  0] = r0;
            r[j + i +  4] = r2;
            r[j + i +  8] = r4;
            r[j + i + 12] = r6;
        }
    }

    for (j = 0; j < MLDSA_N; j += 64) {
        unsigned int i;
        sword32 zeta160 = zetas_inv[240 + j / 32 + 0];
        sword32 zeta161 = zetas_inv[240 + j / 32 + 1];
        sword32 zeta32  = zetas_inv[248 + j / 64 + 0];
        for (i = 0; i < 16; i++) {
            sword32 r0 = r[j + i +  0];
            sword32 r2 = r[j + i + 16];
            sword32 r4 = r[j + i + 32];
            sword32 r6 = r[j + i + 48];

            t0 = mldsa_mont_red((sword64)zeta160 * (r0 - r2));
            t2 = mldsa_mont_red((sword64)zeta161 * (r4 - r6));
            r0 += r2;
            r4 += r6;
            r2 = t0;
            r6 = t2;

            t0 = mldsa_mont_red((sword64)zeta32 * (r0 - r4));
            t2 = mldsa_mont_red((sword64)zeta32 * (r2 - r6));
            r0 += r4;
            r2 += r6;
            r4 = t0;
            r6 = t2;

            r[j + i +  0] = r0;
            r[j + i + 16] = r2;
            r[j + i + 32] = r4;
            r[j + i + 48] = r6;
        }
    }

    zeta640 = zetas_inv[252];
    zeta641 = zetas_inv[253];
    zeta128 = zetas_inv[254];
    zeta256 = zetas_inv[255];
    for (j = 0; j < MLDSA_N / 4; j++) {
        sword32 r0 = r[j +   0];
        sword32 r2 = r[j +  64];
        sword32 r4 = r[j + 128];
        sword32 r6 = r[j + 192];

        t0 = mldsa_mont_red((sword64)zeta640 * (r0 - r2));
        t2 = mldsa_mont_red((sword64)zeta641 * (r4 - r6));
        r0 += r2;
        r4 += r6;
        r2 = t0;
        r6 = t2;

        t0 = mldsa_mont_red((sword64)zeta128 * (r0 - r4));
        t2 = mldsa_mont_red((sword64)zeta128 * (r2 - r6));
        r0 += r4;
        r2 += r6;
        r4 = t0;
        r6 = t2;

        r0 = mldsa_mont_red((sword64)zeta256 * r0);
        r2 = mldsa_mont_red((sword64)zeta256 * r2);
        r4 = mldsa_mont_red((sword64)zeta256 * r4);
        r6 = mldsa_mont_red((sword64)zeta256 * r6);

        r[j +   0] = r0;
        r[j +  64] = r2;
        r[j + 128] = r4;
        r[j + 192] = r6;
    }
#else
    unsigned int j;
    unsigned int k = 0;
    sword32 t0;
    sword32 t1;
    sword32 t2;
    sword32 t3;

    sword32 zeta640;
    sword32 zeta641;
    sword32 zeta128;
    sword32 zeta256;
    for (j = 0; j < MLDSA_N; j += 8) {
        sword32 zeta20 = zetas_inv[128 + j / 4 + 0];
        sword32 zeta21 = zetas_inv[128 + j / 4 + 1];
        sword32 zeta4  = zetas_inv[192 + j / 8 + 0];
        sword32 r0 = r[j + 0];
        sword32 r1 = r[j + 1];
        sword32 r2 = r[j + 2];
        sword32 r3 = r[j + 3];
        sword32 r4 = r[j + 4];
        sword32 r5 = r[j + 5];
        sword32 r6 = r[j + 6];
        sword32 r7 = r[j + 7];

        t0 = mldsa_mont_red((sword64)zetas_inv[k++] * (r0 - r1));
        t1 = mldsa_mont_red((sword64)zetas_inv[k++] * (r2 - r3));
        t2 = mldsa_mont_red((sword64)zetas_inv[k++] * (r4 - r5));
        t3 = mldsa_mont_red((sword64)zetas_inv[k++] * (r6 - r7));
        r0 += r1;
        r2 += r3;
        r4 += r5;
        r6 += r7;
        r1 = t0;
        r3 = t1;
        r5 = t2;
        r7 = t3;

        t0 = mldsa_mont_red((sword64)zeta20 * (r0 - r2));
        t1 = mldsa_mont_red((sword64)zeta20 * (r1 - r3));
        t2 = mldsa_mont_red((sword64)zeta21 * (r4 - r6));
        t3 = mldsa_mont_red((sword64)zeta21 * (r5 - r7));
        r0 += r2;
        r1 += r3;
        r4 += r6;
        r5 += r7;
        r2 = t0;
        r3 = t1;
        r6 = t2;
        r7 = t3;

        t0 = mldsa_mont_red((sword64)zeta4 * (r0 - r4));
        t1 = mldsa_mont_red((sword64)zeta4 * (r1 - r5));
        t2 = mldsa_mont_red((sword64)zeta4 * (r2 - r6));
        t3 = mldsa_mont_red((sword64)zeta4 * (r3 - r7));
        r0 += r4;
        r1 += r5;
        r2 += r6;
        r3 += r7;
        r4 = t0;
        r5 = t1;
        r6 = t2;
        r7 = t3;

        r[j + 0] = r0;
        r[j + 1] = r1;
        r[j + 2] = r2;
        r[j + 3] = r3;
        r[j + 4] = r4;
        r[j + 5] = r5;
        r[j + 6] = r6;
        r[j + 7] = r7;
    }

    for (j = 0; j < MLDSA_N; j += 64) {
        unsigned int i;
        sword32 zeta80  = zetas_inv[224 + j / 16 + 0];
        sword32 zeta81  = zetas_inv[224 + j / 16 + 1];
        sword32 zeta82  = zetas_inv[224 + j / 16 + 2];
        sword32 zeta83  = zetas_inv[224 + j / 16 + 3];
        sword32 zeta160 = zetas_inv[240 + j / 32 + 0];
        sword32 zeta161 = zetas_inv[240 + j / 32 + 1];
        sword32 zeta32  = zetas_inv[248 + j / 64 + 0];
        for (i = 0; i < 8; i++) {
            sword32 r0 = r[j + i +  0];
            sword32 r1 = r[j + i +  8];
            sword32 r2 = r[j + i + 16];
            sword32 r3 = r[j + i + 24];
            sword32 r4 = r[j + i + 32];
            sword32 r5 = r[j + i + 40];
            sword32 r6 = r[j + i + 48];
            sword32 r7 = r[j + i + 56];

            t0 = mldsa_mont_red((sword64)zeta80 * (r0 - r1));
            t1 = mldsa_mont_red((sword64)zeta81 * (r2 - r3));
            t2 = mldsa_mont_red((sword64)zeta82 * (r4 - r5));
            t3 = mldsa_mont_red((sword64)zeta83 * (r6 - r7));
            r0 += r1;
            r2 += r3;
            r4 += r5;
            r6 += r7;
            r1 = t0;
            r3 = t1;
            r5 = t2;
            r7 = t3;

            t0 = mldsa_mont_red((sword64)zeta160 * (r0 - r2));
            t1 = mldsa_mont_red((sword64)zeta160 * (r1 - r3));
            t2 = mldsa_mont_red((sword64)zeta161 * (r4 - r6));
            t3 = mldsa_mont_red((sword64)zeta161 * (r5 - r7));
            r0 += r2;
            r1 += r3;
            r4 += r6;
            r5 += r7;
            r2 = t0;
            r3 = t1;
            r6 = t2;
            r7 = t3;

            t0 = mldsa_mont_red((sword64)zeta32 * (r0 - r4));
            t1 = mldsa_mont_red((sword64)zeta32 * (r1 - r5));
            t2 = mldsa_mont_red((sword64)zeta32 * (r2 - r6));
            t3 = mldsa_mont_red((sword64)zeta32 * (r3 - r7));
            r0 += r4;
            r1 += r5;
            r2 += r6;
            r3 += r7;
            r4 = t0;
            r5 = t1;
            r6 = t2;
            r7 = t3;

            r[j + i +  0] = r0;
            r[j + i +  8] = r1;
            r[j + i + 16] = r2;
            r[j + i + 24] = r3;
            r[j + i + 32] = r4;
            r[j + i + 40] = r5;
            r[j + i + 48] = r6;
            r[j + i + 56] = r7;
        }
    }

    zeta640 = zetas_inv[252];
    zeta641 = zetas_inv[253];
    zeta128 = zetas_inv[254];
    zeta256 = zetas_inv[255];
    for (j = 0; j < MLDSA_N / 8; j++) {
        sword32 r0 = r[j +   0];
        sword32 r1 = r[j +  32];
        sword32 r2 = r[j +  64];
        sword32 r3 = r[j +  96];
        sword32 r4 = r[j + 128];
        sword32 r5 = r[j + 160];
        sword32 r6 = r[j + 192];
        sword32 r7 = r[j + 224];

        t0 = mldsa_mont_red((sword64)zeta640 * (r0 - r2));
        t1 = mldsa_mont_red((sword64)zeta640 * (r1 - r3));
        t2 = mldsa_mont_red((sword64)zeta641 * (r4 - r6));
        t3 = mldsa_mont_red((sword64)zeta641 * (r5 - r7));
        r0 += r2;
        r1 += r3;
        r4 += r6;
        r5 += r7;
        r2 = t0;
        r3 = t1;
        r6 = t2;
        r7 = t3;

        t0 = mldsa_mont_red((sword64)zeta128 * (r0 - r4));
        t1 = mldsa_mont_red((sword64)zeta128 * (r1 - r5));
        t2 = mldsa_mont_red((sword64)zeta128 * (r2 - r6));
        t3 = mldsa_mont_red((sword64)zeta128 * (r3 - r7));
        r0 += r4;
        r1 += r5;
        r2 += r6;
        r3 += r7;
        r4 = t0;
        r5 = t1;
        r6 = t2;
        r7 = t3;

        r0 = mldsa_mont_red((sword64)zeta256 * r0);
        r1 = mldsa_mont_red((sword64)zeta256 * r1);
        r2 = mldsa_mont_red((sword64)zeta256 * r2);
        r3 = mldsa_mont_red((sword64)zeta256 * r3);
        r4 = mldsa_mont_red((sword64)zeta256 * r4);
        r5 = mldsa_mont_red((sword64)zeta256 * r5);
        r6 = mldsa_mont_red((sword64)zeta256 * r6);
        r7 = mldsa_mont_red((sword64)zeta256 * r7);

        r[j +   0] = r0;
        r[j +  32] = r1;
        r[j +  64] = r2;
        r[j +  96] = r3;
        r[j + 128] = r4;
        r[j + 160] = r5;
        r[j + 192] = r6;
        r[j + 224] = r7;
    }
#endif
}
#endif /* !MLDSA_ASM_INVNTT */

#if !defined(WOLFSSL_MLDSA_NO_SIGN)
/* Inverse Number-Theoretic Transform.
 *
 * @param [in, out] r  Polynomial to transform.
 */
static int mldsa_invntt(sword32* r)
{
    int ret = 0;
#if defined(__aarch64__) && defined(WOLFSSL_ARMASM)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_INVNTT_NEON(r);
        RESTORE_VECTOR_REGISTERS();
    }
#elif defined(MLDSA_RISCV_NTT)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mldsa_riscv64_invntt(r);
        RESTORE_VECTOR_REGISTERS();
    }
#elif defined(MLDSA_ASM_ARM32)
    /* AArch32 takes and leaves natural order, so serves both entry points. */
    {
        int svr_ret = MLDSA_ASM_SAVE_VREGS();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_ASM_FN(mldsa_invntt)(r);
        MLDSA_ASM_RESTORE_VREGS();
    }
#else
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        /* MLDSA_INVNTT_AVX512: see the flavor-selection note by its
         * definition. */
        MLDSA_INVNTT_AVX512(r);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifdef USE_INTEL_SPEEDUP
    /* MLDSA_INVNTT_AVX2: see the flavor-selection note by its definition. */
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_INVNTT_AVX2(r);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_invntt_c(r);
    }
#endif /* __aarch64__ && WOLFSSL_ARMASM */
    return ret;
}
#endif

#if defined(WOLFSSL_MLDSA_CHECK_INVNTT_BOUND) && \
    ((!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
      defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM)) || \
     (!defined(WOLFSSL_MLDSA_NO_SIGN) && \
      defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM)) || \
     (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
      defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)))
/* Test aid: check a polynomial about to enter mldsa_invntt_full() on a
 * small-mem path is inside (-Q, Q), the range those paths reduce it into.
 *
 * @param [in] r  Polynomial about to be inverse transformed.
 * @return  0 when every coefficient is in range.
 * @return  BAD_STATE_E when one is not.
 */
static int mldsa_check_invntt_bound(const sword32* r)
{
    int ret = 0;
    unsigned int i;

    for (i = 0; i < MLDSA_N; i++) {
        if ((r[i] <= -MLDSA_Q) || (r[i] >= MLDSA_Q)) {
            WOLFSSL_MSG("ML-DSA inverse NTT input outside (-Q, Q)");
            ret = BAD_STATE_E;
            break;
        }
    }

    return ret;
}
#endif

/* Inverse Number-Theoretic Transform.
 *
 * Cannot overflow when |r[i]| < Q: the sum lane is left unreduced across
 * all 8 levels, so it reaches 256 times the input bound, and
 * 256 * Q < 2^31.
 *
 * @param [in, out] r  Polynomial to transform.
 */
static int mldsa_invntt_full(sword32* r)
{
    int ret = 0;
#if defined(__aarch64__) && defined(WOLFSSL_ARMASM)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_INVNTT_FULL_NEON(r);
        RESTORE_VECTOR_REGISTERS();
    }
#elif defined(MLDSA_RISCV_NTT)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mldsa_riscv64_invntt(r);
        RESTORE_VECTOR_REGISTERS();
    }
#elif defined(MLDSA_ASM_ARM32)
    /* AArch32 takes and leaves natural order, so serves both entry points. */
    {
        int svr_ret = MLDSA_ASM_SAVE_VREGS();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_ASM_FN(mldsa_invntt)(r);
        MLDSA_ASM_RESTORE_VREGS();
    }
#else
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_invntt_full_1p_avx512(r);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
#ifdef USE_INTEL_SPEEDUP
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_invntt_full_avx2(r);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_invntt_c(r);
    }
#endif /* __aarch64__ && WOLFSSL_ARMASM */
    return ret;
}

#if (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
     !defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM)) || \
     defined(WOLFSSL_MLDSA_CHECK_KEY) || \
    (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
     !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)) || \
    defined(MLDSA_SIGN_VEC_HELPERS)
/* Inverse Number-Theoretic Transform.
 *
 * @param [in, out]  r  Vector of polynomials to transform.
 * @param [in]       l  Dimension of polynomial.
 */
static int mldsa_vec_invntt_full(sword32* r, byte l)
{
    int ret = 0;
    unsigned int i = 0;

#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    /* One polynomial per call, so there is no odd trailing polynomial to
     * hand back to mldsa_invntt_full() below. */
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        for (; i < l; i++) {
            wc_mldsa_invntt_full_1p_avx512(r);
            r += MLDSA_N;
        }
        RESTORE_VECTOR_REGISTERS();
    }
#endif
    for (; (ret == 0) && (i < l); i++) {
        ret = mldsa_invntt_full(r);
        r += MLDSA_N;
    }
    return ret;
}
#endif

#if (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
     !defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM)) || \
     defined(WOLFSSL_MLDSA_CHECK_KEY) || \
    (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
     !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)) || \
    defined(MLDSA_SIGN_VEC_HELPERS)
/* Matrix multiplication.
 *
 * @param [out] r  Vector of polynomials that is result.
 * @param [in]  m  Matrix of polynomials.
 * @param [in]  v  Vector of polynomials.
 * @param [in]  k  First dimension of matrix and dimension of result.
 * @param [in]  l  Second dimension of matrix and dimension of v.
 */
/* Unreferenced when the assembly is in use. */
#if !defined(MLDSA_ASM_MUL)
static void mldsa_matrix_mul_c(sword32* r, const sword32* m,
    const sword32* v, byte k, byte l)
{
    byte i;

    for (i = 0; i < k; i++) {
        byte j;
        unsigned int e;
        const sword32* vt = v;

#ifdef WOLFSSL_MLDSA_SMALL
        for (e = 0; e < MLDSA_N; e++) {
            r[e] = mldsa_mont_red((sword64)m[e] * vt[e]);
        }
        m += MLDSA_N;
        vt += MLDSA_N;
        for (j = 1; j < l; j++) {
            for (e = 0; e < MLDSA_N; e++) {
                r[e] += mldsa_mont_red((sword64)m[e] * vt[e]);
            }
            m += MLDSA_N;
            vt += MLDSA_N;
        }
#elif defined(WOLFSSL_MLDSA_NO_LARGE_CODE)
        (void)j;
        if (l == 4) {
            for (e = 0; e < MLDSA_N; e++) {
                sword64 t = ((sword64)m[e + 0 * 256] * vt[e + 0 * 256]) +
                            ((sword64)m[e + 1 * 256] * vt[e + 1 * 256]) +
                            ((sword64)m[e + 2 * 256] * vt[e + 2 * 256]) +
                            ((sword64)m[e + 3 * 256] * vt[e + 3 * 256]);
                r[e] = mldsa_mont_red(t);
            }
            m += MLDSA_N * 4;
        }
        if (l == 5) {
            for (e = 0; e < MLDSA_N; e++) {
                sword64 t = ((sword64)m[e + 0 * 256] * vt[e + 0 * 256]) +
                            ((sword64)m[e + 1 * 256] * vt[e + 1 * 256]) +
                            ((sword64)m[e + 2 * 256] * vt[e + 2 * 256]) +
                            ((sword64)m[e + 3 * 256] * vt[e + 3 * 256]) +
                            ((sword64)m[e + 4 * 256] * vt[e + 4 * 256]);
                r[e] = mldsa_mont_red(t);
            }
            m += MLDSA_N * 5;
        }
        if (l == 7) {
            for (e = 0; e < MLDSA_N; e++) {
                sword64 t = ((sword64)m[e + 0 * 256] * vt[e + 0 * 256]) +
                            ((sword64)m[e + 1 * 256] * vt[e + 1 * 256]) +
                            ((sword64)m[e + 2 * 256] * vt[e + 2 * 256]) +
                            ((sword64)m[e + 3 * 256] * vt[e + 3 * 256]) +
                            ((sword64)m[e + 4 * 256] * vt[e + 4 * 256]) +
                            ((sword64)m[e + 5 * 256] * vt[e + 5 * 256]) +
                            ((sword64)m[e + 6 * 256] * vt[e + 6 * 256]);
                r[e] = mldsa_mont_red(t);
            }
            m += MLDSA_N * 7;
        }
#else
        sword64 t0;
        sword64 t1;
#if !defined(WOLFSSL_NO_ML_DSA_44) || !defined(WOLFSSL_NO_ML_DSA_65)
        sword64 t2;
        sword64 t3;
#endif

        (void)j;
#ifndef WOLFSSL_NO_ML_DSA_44
        if (l == 4) {
            for (e = 0; e < MLDSA_N; e += 4) {
                t0 = ((sword64)m[e + 0 + 0 * 256] * vt[e + 0 + 0 * 256]) +
                     ((sword64)m[e + 0 + 1 * 256] * vt[e + 0 + 1 * 256]) +
                     ((sword64)m[e + 0 + 2 * 256] * vt[e + 0 + 2 * 256]) +
                     ((sword64)m[e + 0 + 3 * 256] * vt[e + 0 + 3 * 256]);
                t1 = ((sword64)m[e + 1 + 0 * 256] * vt[e + 1 + 0 * 256]) +
                     ((sword64)m[e + 1 + 1 * 256] * vt[e + 1 + 1 * 256]) +
                     ((sword64)m[e + 1 + 2 * 256] * vt[e + 1 + 2 * 256]) +
                     ((sword64)m[e + 1 + 3 * 256] * vt[e + 1 + 3 * 256]);
                t2 = ((sword64)m[e + 2 + 0 * 256] * vt[e + 2 + 0 * 256]) +
                     ((sword64)m[e + 2 + 1 * 256] * vt[e + 2 + 1 * 256]) +
                     ((sword64)m[e + 2 + 2 * 256] * vt[e + 2 + 2 * 256]) +
                     ((sword64)m[e + 2 + 3 * 256] * vt[e + 2 + 3 * 256]);
                t3 = ((sword64)m[e + 3 + 0 * 256] * vt[e + 3 + 0 * 256]) +
                     ((sword64)m[e + 3 + 1 * 256] * vt[e + 3 + 1 * 256]) +
                     ((sword64)m[e + 3 + 2 * 256] * vt[e + 3 + 2 * 256]) +
                     ((sword64)m[e + 3 + 3 * 256] * vt[e + 3 + 3 * 256]);
                r[e + 0] = mldsa_mont_red(t0);
                r[e + 1] = mldsa_mont_red(t1);
                r[e + 2] = mldsa_mont_red(t2);
                r[e + 3] = mldsa_mont_red(t3);
            }
            m += MLDSA_N * 4;
        }
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
        if (l == 5) {
            for (e = 0; e < MLDSA_N; e += 4) {
                t0 = ((sword64)m[e + 0 + 0 * 256] * vt[e + 0 + 0 * 256]) +
                     ((sword64)m[e + 0 + 1 * 256] * vt[e + 0 + 1 * 256]) +
                     ((sword64)m[e + 0 + 2 * 256] * vt[e + 0 + 2 * 256]) +
                     ((sword64)m[e + 0 + 3 * 256] * vt[e + 0 + 3 * 256]) +
                     ((sword64)m[e + 0 + 4 * 256] * vt[e + 0 + 4 * 256]);
                t1 = ((sword64)m[e + 1 + 0 * 256] * vt[e + 1 + 0 * 256]) +
                     ((sword64)m[e + 1 + 1 * 256] * vt[e + 1 + 1 * 256]) +
                     ((sword64)m[e + 1 + 2 * 256] * vt[e + 1 + 2 * 256]) +
                     ((sword64)m[e + 1 + 3 * 256] * vt[e + 1 + 3 * 256]) +
                     ((sword64)m[e + 1 + 4 * 256] * vt[e + 1 + 4 * 256]);
                t2 = ((sword64)m[e + 2 + 0 * 256] * vt[e + 2 + 0 * 256]) +
                     ((sword64)m[e + 2 + 1 * 256] * vt[e + 2 + 1 * 256]) +
                     ((sword64)m[e + 2 + 2 * 256] * vt[e + 2 + 2 * 256]) +
                     ((sword64)m[e + 2 + 3 * 256] * vt[e + 2 + 3 * 256]) +
                     ((sword64)m[e + 2 + 4 * 256] * vt[e + 2 + 4 * 256]);
                t3 = ((sword64)m[e + 3 + 0 * 256] * vt[e + 3 + 0 * 256]) +
                     ((sword64)m[e + 3 + 1 * 256] * vt[e + 3 + 1 * 256]) +
                     ((sword64)m[e + 3 + 2 * 256] * vt[e + 3 + 2 * 256]) +
                     ((sword64)m[e + 3 + 3 * 256] * vt[e + 3 + 3 * 256]) +
                     ((sword64)m[e + 3 + 4 * 256] * vt[e + 3 + 4 * 256]);
                r[e + 0] = mldsa_mont_red(t0);
                r[e + 1] = mldsa_mont_red(t1);
                r[e + 2] = mldsa_mont_red(t2);
                r[e + 3] = mldsa_mont_red(t3);
            }
            m += MLDSA_N * 5;
        }
#endif
#ifndef WOLFSSL_NO_ML_DSA_87
        if (l == 7) {
            for (e = 0; e < MLDSA_N; e += 2) {
                t0 = ((sword64)m[e + 0 + 0 * 256] * vt[e + 0 + 0 * 256]) +
                     ((sword64)m[e + 0 + 1 * 256] * vt[e + 0 + 1 * 256]) +
                     ((sword64)m[e + 0 + 2 * 256] * vt[e + 0 + 2 * 256]) +
                     ((sword64)m[e + 0 + 3 * 256] * vt[e + 0 + 3 * 256]) +
                     ((sword64)m[e + 0 + 4 * 256] * vt[e + 0 + 4 * 256]) +
                     ((sword64)m[e + 0 + 5 * 256] * vt[e + 0 + 5 * 256]) +
                     ((sword64)m[e + 0 + 6 * 256] * vt[e + 0 + 6 * 256]);
                t1 = ((sword64)m[e + 1 + 0 * 256] * vt[e + 1 + 0 * 256]) +
                     ((sword64)m[e + 1 + 1 * 256] * vt[e + 1 + 1 * 256]) +
                     ((sword64)m[e + 1 + 2 * 256] * vt[e + 1 + 2 * 256]) +
                     ((sword64)m[e + 1 + 3 * 256] * vt[e + 1 + 3 * 256]) +
                     ((sword64)m[e + 1 + 4 * 256] * vt[e + 1 + 4 * 256]) +
                     ((sword64)m[e + 1 + 5 * 256] * vt[e + 1 + 5 * 256]) +
                     ((sword64)m[e + 1 + 6 * 256] * vt[e + 1 + 6 * 256]);
                r[e + 0] = mldsa_mont_red(t0);
                r[e + 1] = mldsa_mont_red(t1);
            }
            m += MLDSA_N * 7;
        }
#endif
#endif
        r += MLDSA_N;
    }
}
#endif /* !MLDSA_ASM_MUL */

/* Matrix multiplication.
 *
 * @param [out] r  Vector of polynomials that is result.
 * @param [in]  m  Matrix of polynomials.
 * @param [in]  v  Vector of polynomials.
 * @param [in]  k  First dimension of matrix and dimension of result.
 * @param [in]  l  Second dimension of matrix and dimension of v.
 */
static int mldsa_matrix_mul(sword32* r, const sword32* m, const sword32* v,
     byte k, byte l)
{
    int ret = 0;
#if defined(MLDSA_ASM_MUL)
    {
        int svr_ret = MLDSA_ASM_SAVE_VREGS();
        if (svr_ret != 0)
            return svr_ret;
        {
            int i;
            for (i = 0; i < (int)k; i++) {
            #ifdef MLDSA_RISCV_NTT
                mldsa_riscv64_mul_vec(r, m, v, l);
            #else
                if (l == 4) {
                    MLDSA_ASM_FN(mldsa_mul_vec_4)(r, m, v);
                }
                else if (l == 5) {
                    MLDSA_ASM_FN(mldsa_mul_vec_5)(r, m, v);
                }
                else {
                    MLDSA_ASM_FN(mldsa_mul_vec_7)(r, m, v);
                }
            #endif
                m += (unsigned int)l * MLDSA_N;
                r += MLDSA_N;
            }
        }
        MLDSA_ASM_RESTORE_VREGS();
    }
#else
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int i;
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        if (l == 4) {
            for (i = 0; i < k; i++) {
                wc_mldsa_mul_vec_4_avx512(r, m, v);
                m += l * MLDSA_N;
                r += MLDSA_N;
            }
        }
        else if (l == 5) {
            for (i = 0; i < k; i++) {
                wc_mldsa_mul_vec_5_avx512(r, m, v);
                m += l * MLDSA_N;
                r += MLDSA_N;
            }
        }
        else {
            for (i = 0; i < k; i++) {
                wc_mldsa_mul_vec_7_avx512(r, m, v);
                m += l * MLDSA_N;
                r += MLDSA_N;
            }
        }
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int i;
        int svr_ret = SAVE_VECTOR_REGISTERS2();

        if (svr_ret != 0)
            return svr_ret;
        if (l == 4) {
            for (i = 0; i < k; i++) {
                wc_mldsa_mul_vec_4_avx2(r, m, v);
                m += l * MLDSA_N;
                r += MLDSA_N;
            }
        }
        else if (l == 5) {
            for (i = 0; i < k; i++) {
                wc_mldsa_mul_vec_5_avx2(r, m, v);
                m += l * MLDSA_N;
                r += MLDSA_N;
            }
        }
        else {
            for (i = 0; i < k; i++) {
                wc_mldsa_mul_vec_7_avx2(r, m, v);
                m += l * MLDSA_N;
                r += MLDSA_N;
            }
        }
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_matrix_mul_c(r, m, v, k, l);
    }
#endif /* MLDSA_ASM_MUL */
    return ret;
}
#endif

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || \
    (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
     !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM))
/* Polynomial multiplication.
 *
 * @param [out] r  Polynomial result.
 * @param [in]  a  Polynomial
 * @param [in]  b  Polynomial.
 */
/* Unreferenced when the assembly is in use. */
#if !defined(MLDSA_ASM_MUL)
static void mldsa_mul_c(sword32* r, sword32* a, sword32* b)
{
    unsigned int e;
#ifdef WOLFSSL_MLDSA_SMALL
    for (e = 0; e < MLDSA_N; e++) {
        r[e] = mldsa_mont_red((sword64)a[e] * b[e]);
    }
#elif defined(WOLFSSL_MLDSA_NO_LARGE_CODE)
    for (e = 0; e < MLDSA_N; e += 8) {
        r[e+0] = mldsa_mont_red((sword64)a[e+0] * b[e+0]);
        r[e+1] = mldsa_mont_red((sword64)a[e+1] * b[e+1]);
        r[e+2] = mldsa_mont_red((sword64)a[e+2] * b[e+2]);
        r[e+3] = mldsa_mont_red((sword64)a[e+3] * b[e+3]);
        r[e+4] = mldsa_mont_red((sword64)a[e+4] * b[e+4]);
        r[e+5] = mldsa_mont_red((sword64)a[e+5] * b[e+5]);
        r[e+6] = mldsa_mont_red((sword64)a[e+6] * b[e+6]);
        r[e+7] = mldsa_mont_red((sword64)a[e+7] * b[e+7]);
    }
#else
    for (e = 0; e < MLDSA_N; e += 16) {
        r[e+ 0] = mldsa_mont_red((sword64)a[e+ 0] * b[e+ 0]);
        r[e+ 1] = mldsa_mont_red((sword64)a[e+ 1] * b[e+ 1]);
        r[e+ 2] = mldsa_mont_red((sword64)a[e+ 2] * b[e+ 2]);
        r[e+ 3] = mldsa_mont_red((sword64)a[e+ 3] * b[e+ 3]);
        r[e+ 4] = mldsa_mont_red((sword64)a[e+ 4] * b[e+ 4]);
        r[e+ 5] = mldsa_mont_red((sword64)a[e+ 5] * b[e+ 5]);
        r[e+ 6] = mldsa_mont_red((sword64)a[e+ 6] * b[e+ 6]);
        r[e+ 7] = mldsa_mont_red((sword64)a[e+ 7] * b[e+ 7]);
        r[e+ 8] = mldsa_mont_red((sword64)a[e+ 8] * b[e+ 8]);
        r[e+ 9] = mldsa_mont_red((sword64)a[e+ 9] * b[e+ 9]);
        r[e+10] = mldsa_mont_red((sword64)a[e+10] * b[e+10]);
        r[e+11] = mldsa_mont_red((sword64)a[e+11] * b[e+11]);
        r[e+12] = mldsa_mont_red((sword64)a[e+12] * b[e+12]);
        r[e+13] = mldsa_mont_red((sword64)a[e+13] * b[e+13]);
        r[e+14] = mldsa_mont_red((sword64)a[e+14] * b[e+14]);
        r[e+15] = mldsa_mont_red((sword64)a[e+15] * b[e+15]);
    }
#endif
}
#endif /* !MLDSA_ASM_MUL */

#if !defined(WOLFSSL_MLDSA_NO_SIGN)
/* Polynomial multiplication.
 *
 * @param [out] r  Polynomial result.
 * @param [in]  a  Polynomial
 * @param [in]  b  Polynomial.
 */
static int mldsa_mul(sword32* r, sword32* a, sword32* b)
{
    int ret = 0;
#if defined(__aarch64__) && defined(WOLFSSL_ARMASM)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_MUL_NEON(r, a, b);
        RESTORE_VECTOR_REGISTERS();
    }
#elif defined(MLDSA_RISCV_NTT)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        mldsa_riscv64_mul(r, a, b);
        RESTORE_VECTOR_REGISTERS();
    }
#elif defined(MLDSA_ASM_ARM32)
    /* AArch32 has one implementation - no run-time choice to make. */
    {
        int svr_ret = MLDSA_ASM_SAVE_VREGS();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_ASM_FN(mldsa_mul)(r, a, b);
        MLDSA_ASM_RESTORE_VREGS();
    }
#else
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_mul_avx512(r, a, b);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_mul_avx2(r, a, b);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_mul_c(r, a, b);
    }
#endif /* __aarch64__ && WOLFSSL_ARMASM */
    return ret;
}

#ifdef MLDSA_SIGN_SMALL_MOD
/* c*s for a private vector polynomial, modulo 769: the exact product, so
 * the same values as mldsa_mul_invntt() gives on the NTT(s) polynomial.
 *
 * @param [out] r   Product, 256 sword32.
 * @param [in]  c   Challenge polynomial, small-modulus NTT domain.
 * @param [in]  cp  c with odd coefficients premultiplied.
 * @param [in]  s   Polynomial of s1 or s2, small-modulus NTT domain (256
 *                  sword16 in the first half of its space).
 * @param [in]  t   Workspace of 256 sword16.
 */
static void mldsa_small_mul_invntt(sword32* r, const sword16* c,
    const sword16* cp, const sword32* s, sword16* t)
{
    mldsa_small_basemul_arm32(t, (const sword16*)s, c, cp);
    mldsa_small_invntt_arm32(r, t);
}
#endif

#ifndef WOLFSSL_MLDSA_SIGN_SMALL_MEM
/* Multiply the challenge polynomial into one polynomial of a vector and
 * inverse transform the product.
 *
 * @param [out] r  Polynomial that is the result.
 * @param [in]  c  Challenge polynomial in NTT form.
 * @param [in]  v  Polynomial of vector in NTT form.
 */
static int mldsa_mul_invntt(sword32* r, sword32* c, sword32* v)
{
    int ret = 0;
#if defined(USE_INTEL_SPEEDUP) && defined(WOLFSSL_MLDSA_HAVE_INTEL_AVX512)
    /* Both steps under one save/restore of the vector registers. */
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_mul_avx512(r, c, v);
        /* MLDSA_INVNTT_AVX512: see the flavor-selection note by its
         * definition.  wc_mldsa_mul_avx512() is positionwise, so its output
         * order matches its operands' order in both configurations. */
        MLDSA_INVNTT_AVX512(r);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        if (ret == 0) {
            ret = mldsa_mul(r, c, v);
        }
        if (ret == 0) {
            ret = mldsa_invntt(r);
        }
    }
    return ret;
}
#endif /* !WOLFSSL_MLDSA_SIGN_SMALL_MEM */
#endif

#if !defined(WOLFSSL_MLDSA_NO_VERIFY) && \
    !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)
/* Vector multiplication.
 *
 * @param [out] r  Vector of polynomials that is result.
 * @param [in]  a  Polynomials
 * @param [in]  b  Vector of polynomials.
 * @param [in]  l  Dimension of vectors.
 */
static int mldsa_vec_mul(sword32* r, sword32* a, sword32* b, byte l)
{
    int ret = 0;
#if defined(__aarch64__) && defined(WOLFSSL_ARMASM)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        {
            int i;
            for (i = 0; i < l; i++) {
                MLDSA_MUL_NEON(r, a, b);
                r += MLDSA_N;
                b += MLDSA_N;
            }
        }
        RESTORE_VECTOR_REGISTERS();
    }
#elif defined(MLDSA_RISCV_NTT)
    {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        {
            int i;
            for (i = 0; i < l; i++) {
                mldsa_riscv64_mul(r, a, b);
                r += MLDSA_N;
                b += MLDSA_N;
            }
        }
        RESTORE_VECTOR_REGISTERS();
    }
#elif defined(MLDSA_ASM_ARM32)
    {
        int svr_ret = MLDSA_ASM_SAVE_VREGS();
        if (svr_ret != 0)
            return svr_ret;
        {
            /* These are l independent products, so the single-polynomial
             * assembly serves here too. */
            int i;
            for (i = 0; i < l; i++) {
                MLDSA_ASM_FN(mldsa_mul)(r, a, b);
                r += MLDSA_N;
                b += MLDSA_N;
            }
        }
        MLDSA_ASM_RESTORE_VREGS();
    }
#else
    byte i;

#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        for (i = 0; i < l; i++) {
            wc_mldsa_mul_avx512(r, a, b);
            r += MLDSA_N;
            b += MLDSA_N;
        }
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        for (i = 0; i < l; i++) {
            wc_mldsa_mul_avx2(r, a, b);
            r += MLDSA_N;
            b += MLDSA_N;
        }
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        for (i = 0; i < l; i++) {
            mldsa_mul_c(r, a, b);
            r += MLDSA_N;
            b += MLDSA_N;
        }
    }
#endif /* __aarch64__ && WOLFSSL_ARMASM */
    return ret;
}
#endif
#endif

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || \
    (!defined(WOLFSSL_MLDSA_SMALL_MEM_POLY64) && \
     !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
     defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM)) || \
    (!defined(MLDSA_VERIFY_POLY64) && \
     !defined(WOLFSSL_MLDSA_NO_VERIFY) && \
     defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)) || \
    (defined(WOLFSSL_MLDSA_SMALL) && \
     (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) || \
      (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
       !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)) || \
      defined(WOLFSSL_MLDSA_CHECK_KEY)))
/* Modulo reduce values in polynomial. Range (-2^31)..(2^31-1).
 *
 * @param [in, out] a  Polynomial.
 */
/* Unreferenced when the assembly is in use. */
#if !defined(MLDSA_ASM_POLY_OPS)
static void mldsa_poly_red_c(sword32* a)
{
    unsigned int j;
#ifdef WOLFSSL_MLDSA_SMALL
    for (j = 0; j < MLDSA_N; j++) {
        a[j] = mldsa_red(a[j]);
    }
#else
    for (j = 0; j < MLDSA_N; j += 8) {
        a[j+0] = mldsa_red(a[j+0]);
        a[j+1] = mldsa_red(a[j+1]);
        a[j+2] = mldsa_red(a[j+2]);
        a[j+3] = mldsa_red(a[j+3]);
        a[j+4] = mldsa_red(a[j+4]);
        a[j+5] = mldsa_red(a[j+5]);
        a[j+6] = mldsa_red(a[j+6]);
        a[j+7] = mldsa_red(a[j+7]);
    }
#endif
}
#endif /* !MLDSA_ASM_POLY_OPS */

/* Modulo reduce values in polynomial. Range (-2^31)..(2^31-1).
 *
 * @param [in, out] a  Polynomial.
 */
static int mldsa_poly_red(sword32* a)
{
    int ret = 0;
#if defined(MLDSA_ASM_POLY_OPS)
    {
        int svr_ret = MLDSA_ASM_SAVE_VREGS();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_ASM_FN(mldsa_poly_red)(a);
        MLDSA_ASM_RESTORE_VREGS();
    }
#else
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_poly_red_avx512(a);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_poly_red_avx2(a);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_poly_red_c(a);
    }
#endif /* MLDSA_ASM_POLY_OPS */
    return ret;
}

#if !defined(WOLFSSL_MLDSA_NO_SIGN) && \
    defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM)
/* Checksum of a polynomial.
 *
 * Binds two computations of a value that is not kept between them, so a fault
 * in the second is detectable. Fletcher style sums detect any change to one or
 * two coefficients of a mask polynomial and use no multiply on secret data.
 *
 * @param [in] a  Polynomial to checksum.
 * @return  Checksum of the polynomial.
 */
static word64 mldsa_poly_checksum(const sword32* a)
{
    unsigned int i;
    word32 sum = 0;
    word32 chk = 0;

    for (i = 0; i < MLDSA_N; i++) {
        sum += (word32)a[i];
        chk += sum;
    }

    return ((word64)chk << 32) | sum;
}
#endif

#if !defined(WOLFSSL_MLDSA_NO_SIGN) && \
    defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM)
/* Bytes of a polynomial held as 24-bit values. */
#define MLDSA_W24_POLY_SIZE     (MLDSA_N * 3)

/* Get value i of a polynomial held as 24-bit values.
 *
 * @param [in] w  Polynomial as 24-bit values.
 * @param [in] i  Index of value.
 * @return  Value in range 0..Q-1.
 */
static WC_INLINE sword32 mldsa_w24_get(const byte* w, unsigned int i)
{
    const byte* t = w + 3 * i;

    return (sword32)t[0] | ((sword32)t[1] << 8) | ((sword32)t[2] << 16);
}

/* Set value i of a polynomial held as 24-bit values.
 *
 * @param [in, out] w  Polynomial as 24-bit values.
 * @param [in]      i  Index of value.
 * @param [in]      v  Value of up to 24 bits.
 */
static WC_INLINE void mldsa_w24_set(byte* w, unsigned int i, sword32 v)
{
    byte* t = w + 3 * i;

    t[0] = (byte)v;
    t[1] = (byte)(v >> 8);
    t[2] = (byte)(v >> 16);
}

/* Hold a polynomial as 24-bit values.
 *
 * @param [out] w  Polynomial as 24-bit values.
 * @param [in]  a  Polynomial with values in range 0..Q-1.
 */
static void mldsa_w24_pack(byte* w, const sword32* a)
{
    unsigned int i;

    for (i = 0; i < MLDSA_N; i++) {
        mldsa_w24_set(w, i, a[i]);
    }
}

/* Get a polynomial held as 24-bit values.
 *
 * @param [out] a  Polynomial.
 * @param [in]  w  Polynomial as 24-bit values.
 */
static void mldsa_w24_unpack(sword32* a, const byte* w)
{
    unsigned int i;

    for (i = 0; i < MLDSA_N; i++) {
        a[i] = mldsa_w24_get(w, i);
    }
}

/* Add polynomial n of mask y to z, expanding it a SHAKE-256 block at a time.
 *
 * Gives the values mldsa_expand_mask_poly() decodes without holding all of
 * their encoding.
 *
 * @param [in, out] shake256     SHAKE-256 object.
 * @param [in, out] seed         Private random seed with space for n.
 * @param [in]      n            Index of polynomial of y.
 * @param [in]      gamma1_bits  Number of bits of GAMMA1.
 * @param [in, out] z            Polynomial to add y to.
 * @param [in]      h            Buffer to hold a block of SHAKE-256 output,
 *                               left holding part of y.
 * @param [out]     chk          mldsa_poly_checksum() of the polynomial of y.
 * @return  0 on success.
 * @return  Negative on hash error.
 */
static int mldsa_expand_mask_poly_add(wc_Shake* shake256, byte* seed,
    word16 n, byte gamma1_bits, sword32* z, byte* h, word64* chk)
{
    int ret;
    unsigned int j;
    unsigned int blockSz = WC_SHA3_256_COUNT * 8;
    unsigned int pos = blockSz;
    unsigned int bits = 0;
    unsigned int nb = (unsigned int)gamma1_bits + 1U;
    word64 acc = 0;
    word32 sum = 0;
    word32 cs = 0;

    seed[MLDSA_PRIV_RAND_SEED_SZ + 0] = (byte)n;
    seed[MLDSA_PRIV_RAND_SEED_SZ + 1] = (byte)(n >> 8);
    ret = wc_Shake256_Reset(shake256);
    if (ret == 0) {
        ret = wc_Shake256_Absorb(shake256, seed, MLDSA_Y_SEED_SZ);
    }
    for (j = 0; (ret == 0) && (j < MLDSA_N); j++) {
        sword32 v;

        while (bits < nb) {
            if (pos == blockSz) {
                ret = wc_Shake256_SqueezeBlocks(shake256, h, 1);
                if (ret != 0) {
                    break;
                }
                pos = 0;
            }
            acc |= (word64)h[pos++] << bits;
            bits += 8;
        }
        if (ret != 0) {
            break;
        }
        /* FIPS 204, Algorithm 19 BitUnpack(v, GAMMA1 - 1, GAMMA1) */
        v = ((sword32)1 << gamma1_bits) -
            (sword32)(acc & (((word64)1 << nb) - 1));
        acc >>= nb;
        bits -= nb;
        z[j] += v;
        sum += (word32)v;
        cs += sum;
    }
    *chk = ((word64)cs << 32) | sum;

    return ret;
}
#endif

#if !defined(WOLFSSL_MLDSA_NO_SIGN) && defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM)
/* Encode r0 and whether r1 is set for mldsa_make_hint_r().
 *
 * @param [in] r0      Low bits, in range -GAMMA2..GAMMA2.
 * @param [in] r1      High bits, not negative.
 * @param [in] gamma2  Low-order rounding range, GAMMA2.
 * @return  Encoded value in 24 bits.
 */
static WC_INLINE sword32 mldsa_hint_r(sword32 r0, sword32 r1, sword32 gamma2)
{
    /* r1 != 0 without a branch, as r1 is not negative. */
    return (r0 + gamma2) | ((sword32)((word32)(-r1) >> 31) << 23);
}

/* Make hints for a polynomial from ct0 and the decomposition of w - cs2.
 *
 * Same hints as mldsa_make_hint_88() and mldsa_make_hint_32() with
 * ct0 + w0 - cs2 and w1, as the r0 check passed.
 *
 * @param [in]      ct0     Polynomial ct0.
 * @param [in]      r       Decomposition of w - cs2 from mldsa_hint_r(), or
 *                          NULL.
 * @param [in]      r24     r as 24-bit values when r is NULL.
 * @param [in]      gamma2  Low-order rounding range, GAMMA2.
 * @param [in]      omega   Maximum number of hints allowed.
 * @param [out]     h       Encoded hints.
 * @param [in, out] idxp    Index to write next hint into.
 * @param [out]     valid   1 when the hints fit, 0 when there are too many.
 */
static void mldsa_make_hint_r(const sword32* ct0, const sword32* r,
    const byte* r24, sword32 gamma2, byte omega, byte* h, byte* idxp,
    int* valid)
{
    unsigned int j;
    byte idx = *idxp;
    sword32 e;
    sword32 v;

    *valid = 1;
    for (j = 0; j < MLDSA_N; j++) {
    #ifdef WOLFSSL_MLDSA_SIGN_SMALLEST_MEM
        e = (r != NULL) ? r[j] : mldsa_w24_get(r24, j);
    #else
        e = r[j];
    #endif
        v = mldsa_red(ct0[j] + (e & 0x7fffff) - gamma2);
        if ((v > gamma2) || (v < -gamma2) || ((v == -gamma2) && (e >> 23))) {
            /* Alg 2, Step 27: If there are too many hints, return falsam. */
            if (idx == omega) {
                *valid = 0;
                break;
            }
            h[idx++] = (byte)j;
        }
    }
#ifndef WOLFSSL_MLDSA_SIGN_SMALLEST_MEM
    (void)r24;
#endif
    *idxp = idx;
}
#endif

#if (!defined(WOLFSSL_MLDSA_NO_SIGN) && \
     defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM)) || \
    (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
     defined(MLDSA_VERIFY_FUSED_A))
/* Generate a polynomial of A by rejection and multiply-accumulate it with y.
 *
 * Each value of A is used as it is sampled, so the polynomial is never held.
 * Sums go to w, or as values in range 0..Q-1 to w24 when w is NULL.
 *
 * @param [in, out] shake128  SHAKE-128 object.
 * @param [in]      seed      Seed to hash to generate values.
 * @param [in]      y         Polynomial to multiply by, in NTT form.
 * @param [in, out] w         Polynomial to accumulate into, or NULL.
 * @param [in, out] w24       Polynomial as 24-bit values to accumulate into.
 * @param [in]      first     1 when w24 has no sum to add to yet.
 * @param [in]      h         Buffer to hold a block of SHAKE-128 output.
 * @return  0 on success.
 * @return  Negative on hash error.
 */
static int mldsa_rej_ntt_poly_mul_acc(wc_Shake* shake128, byte* seed,
    const sword32* y, sword32* w, byte* w24, int first, byte* h)
{
    int ret;
    unsigned int j = 0;
    unsigned int c;

    ret = wc_Shake128_Reset(shake128);
    if (ret == 0) {
        ret = wc_Shake128_Absorb(shake128, seed, MLDSA_GEN_A_SEED_SZ);
    }
    while ((ret == 0) && (j < MLDSA_N)) {
        /* Squeeze out a block - 168 bytes = 56 values. */
        ret = wc_Shake128_SqueezeBlocks(shake128, h, 1);
        for (c = 0; (ret == 0) && (c < MLDSA_GEN_A_BLOCK_BYTES) &&
                (j < MLDSA_N); c += 3) {
            /* Load 24-bit value and mask out 23 bits. */
            sword32 t = (h[c] + ((sword32)h[c+1] << 8) +
                         ((sword32)h[c+2] << 16)) & 0x7fffff;
            if (t < MLDSA_Q) {
                t = mldsa_mont_red((sword64)t * y[j]);
                if (w != NULL) {
                    w[j] += t;
                }
            #if !defined(WOLFSSL_MLDSA_NO_SIGN) && \
                defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM)
                else {
                    if (!first) {
                        t += mldsa_w24_get(w24, j);
                    }
                    /* -Q..2Q-1 to 0..Q-1 */
                    t += (sword32)((0U - ((word32)t >> 31)) & MLDSA_Q);
                    t -= MLDSA_Q;
                    t += (sword32)((0U - ((word32)t >> 31)) & MLDSA_Q);
                    mldsa_w24_set(w24, j, t);
                }
            #endif
                j++;
            }
        }
    }
#if defined(WOLFSSL_MLDSA_NO_SIGN) || \
    !defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM)
    (void)w24;
    (void)first;
#endif

#ifdef WOLFSSL_MLDSA_TEST_REJ_NTT_FAIL
    if (ret == 0) {
        ret = mldsa_rej_ntt_fail_tick();
    }
#endif
    return ret;
}
#endif

#if (defined(WOLFSSL_MLDSA_SMALL) && \
     ((!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
       !defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM)) || \
      (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
       !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)) || \
      defined(WOLFSSL_MLDSA_CHECK_KEY))) || \
    (!defined(WOLFSSL_MLDSA_NO_SIGN) && \
     !defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM)) || \
    (defined(MLDSA_SIGN_VEC_HELPERS) && defined(WOLFSSL_MLDSA_SMALL))
/* Modulo reduce values in polynomials of vector. Range (-2^31)..(2^31-1).
 *
 * @param [in, out] a  Vector of polynomials.
 * @param [in]      l  Dimension of vector.
 */
static int mldsa_vec_red(sword32* a, byte l)
{
    int ret = 0;
    byte i;

    for (i = 0; (ret == 0) && (i < l); i++) {
        ret = mldsa_poly_red(a);
        a += MLDSA_N;
    }
    return ret;
}
#endif
#endif

#if (!defined(WOLFSSL_MLDSA_NO_SIGN) && \
     !defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM)) || \
    (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
     !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM)) || \
    defined(WOLFSSL_MLDSA_CHECK_KEY)
/* Subtract polynomials a from r. r -= a.
 *
 * @param [out] r  Polynomial to subtract from.
 * @param [in]  a  Polynomial to subtract.
 */
/* Unreferenced when the assembly is in use. */
#if !defined(MLDSA_ASM_POLY_OPS)
static void mldsa_sub_c(sword32* r, const sword32* a)
{
    unsigned int j;
#ifdef WOLFSSL_MLDSA_SMALL
    for (j = 0; j < MLDSA_N; j++) {
        r[j] -= a[j];
    }
#else
    for (j = 0; j < MLDSA_N; j += 8) {
        r[j+0] -= a[j+0];
        r[j+1] -= a[j+1];
        r[j+2] -= a[j+2];
        r[j+3] -= a[j+3];
        r[j+4] -= a[j+4];
        r[j+5] -= a[j+5];
        r[j+6] -= a[j+6];
        r[j+7] -= a[j+7];
    }
#endif
}
#endif /* !MLDSA_ASM_POLY_OPS */

/* Subtract polynomials a from r. r -= a.
 *
 * @param [out] r  Polynomial to subtract from.
 * @param [in]  a  Polynomial to subtract.
 */
static int mldsa_sub(sword32* r, const sword32* a)
{
    int ret = 0;
#if defined(MLDSA_ASM_POLY_OPS)
    {
        int svr_ret = MLDSA_ASM_SAVE_VREGS();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_ASM_FN(mldsa_poly_sub)(r, a);
        MLDSA_ASM_RESTORE_VREGS();
    }
#else
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_poly_sub_avx512(r, a);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_poly_sub_avx2(r, a);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_sub_c(r, a);
    }
#endif /* MLDSA_ASM_POLY_OPS */
    return ret;
}

#if defined(WOLFSSL_MLDSA_CHECK_KEY) || \
   (!defined(WOLFSSL_MLDSA_NO_VERIFY) && \
    !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM))
/* Subtract vector a from r. r -= a.
 *
 * @param [out] r  Vector of polynomials that is result.
 * @param [in]  a  Vector of polynomials to subtract.
 * @param [in]  l  Dimension of vectors.
 */
static int mldsa_vec_sub(sword32* r, const sword32* a, byte l)
{
    int ret = 0;
    byte i;

    for (i = 0; (ret == 0) && (i < l); i++) {
        ret = mldsa_sub(r, a);
        r += MLDSA_N;
        a += MLDSA_N;
    }
    return ret;
}
#endif
#endif

#ifndef WOLFSSL_MLDSA_VERIFY_ONLY
#if !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) || \
    defined(WOLFSSL_MLDSA_CHECK_KEY) || \
    (!defined(WOLFSSL_MLDSA_NO_SIGN) && \
     !defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM))
/* Add polynomials a to r. r += a.
 *
 * @param [out] r  Polynomial to add to.
 * @param [in]  a  Polynomial to add.
 */
/* Unreferenced when the assembly is in use. */
#if !defined(MLDSA_ASM_POLY_OPS)
static void mldsa_add_c(sword32* r, const sword32* a)
{
    unsigned int j;
#ifdef WOLFSSL_MLDSA_SMALL
    for (j = 0; j < MLDSA_N; j++) {
        r[j] += a[j];
    }
#else
    for (j = 0; j < MLDSA_N; j += 8) {
        r[j+0] += a[j+0];
        r[j+1] += a[j+1];
        r[j+2] += a[j+2];
        r[j+3] += a[j+3];
        r[j+4] += a[j+4];
        r[j+5] += a[j+5];
        r[j+6] += a[j+6];
        r[j+7] += a[j+7];
    }
#endif
}
#endif /* !MLDSA_ASM_POLY_OPS */

/* Add polynomials a to r. r += a.
 *
 * @param [out] r  Polynomial to add to.
 * @param [in]  a  Polynomial to add.
 */
static int mldsa_add(sword32* r, const sword32* a)
{
    int ret = 0;
#if defined(MLDSA_ASM_POLY_OPS)
    {
        int svr_ret = MLDSA_ASM_SAVE_VREGS();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_ASM_FN(mldsa_poly_add)(r, a);
        MLDSA_ASM_RESTORE_VREGS();
    }
#else
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_poly_add_avx512(r, a);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_poly_add_avx2(r, a);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_add_c(r, a);
    }
#endif /* MLDSA_ASM_POLY_OPS */
    return ret;
}
#endif

#if (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
     !defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM)) || \
    defined(WOLFSSL_MLDSA_CHECK_KEY) || \
    (!defined(WOLFSSL_MLDSA_NO_SIGN) && \
     !defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM))
/* Add vector a to r. r += a.
 *
 * @param [out] r  Vector of polynomials that is result.
 * @param [in]  a  Vector of polynomials to add.
 * @param [in]  l  Dimension of vectors.
 */
static int mldsa_vec_add(sword32* r, const sword32* a, byte l)
{
    int ret = 0;
    byte i;

    for (i = 0; (ret == 0) && (i < l); i++) {
        ret = mldsa_add(r, a);
        r += MLDSA_N;
        a += MLDSA_N;
    }
    return ret;
}
#endif

/* If v is negative, evaluate to Q. Otherwise evaluate to 0. Constant-time.
 * (word32)v >> 31 is 1 when v's sign bit is set. 0U - 1 = all-ones,
 * 0U - 0 = 0. & Q yields Q or 0. */
#define MLDSA_POS_OFFSET(v) \
    ((sword32)((0U - (((word32)(v)) >> 31)) & MLDSA_Q))

/* Make values in polynomial be in positive range.
 *
 * @param [in, out] a  Polynomial.
 */
/* Unreferenced when the assembly is in use. */
#if !defined(MLDSA_ASM_POLY_OPS)
static void mldsa_make_pos_c(sword32* a)
{
    unsigned int j;
#ifdef WOLFSSL_MLDSA_SMALL
    for (j = 0; j < MLDSA_N; j++) {
        a[j] += MLDSA_POS_OFFSET(a[j]);
    }
#else
    for (j = 0; j < MLDSA_N; j += 8) {
        a[j+0] += MLDSA_POS_OFFSET(a[j+0]);
        a[j+1] += MLDSA_POS_OFFSET(a[j+1]);
        a[j+2] += MLDSA_POS_OFFSET(a[j+2]);
        a[j+3] += MLDSA_POS_OFFSET(a[j+3]);
        a[j+4] += MLDSA_POS_OFFSET(a[j+4]);
        a[j+5] += MLDSA_POS_OFFSET(a[j+5]);
        a[j+6] += MLDSA_POS_OFFSET(a[j+6]);
        a[j+7] += MLDSA_POS_OFFSET(a[j+7]);
    }
#endif
}
#endif /* !MLDSA_ASM_POLY_OPS */

/* Make values in polynomial be in positive range.
 *
 * @param [in, out] a  Polynomial.
 */
static int mldsa_make_pos(sword32* a)
{
    int ret = 0;
#if defined(MLDSA_ASM_POLY_OPS)
    {
        int svr_ret = MLDSA_ASM_SAVE_VREGS();
        if (svr_ret != 0)
            return svr_ret;
        MLDSA_ASM_FN(mldsa_poly_make_pos)(a);
        MLDSA_ASM_RESTORE_VREGS();
    }
#else
#ifdef USE_INTEL_SPEEDUP
#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_poly_make_pos_avx512(a);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    if (IS_INTEL_AVX2(mldsa_cpuid_flags())) {
        int svr_ret = SAVE_VECTOR_REGISTERS2();
        if (svr_ret != 0)
            return svr_ret;
        wc_mldsa_poly_make_pos_avx2(a);
        RESTORE_VECTOR_REGISTERS();
    }
    else
#endif
    {
        mldsa_make_pos_c(a);
    }
#endif /* MLDSA_ASM_POLY_OPS */
    return ret;
}

#if (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
     !defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM)) || \
    defined(WOLFSSL_MLDSA_CHECK_KEY) || \
    defined(MLDSA_SIGN_VEC_HELPERS)
/* Make values in polynomials of vector be in positive range.
 *
 * @param [in, out] a  Vector of polynomials.
 * @param [in]      l  Dimension of vector.
 */
static int mldsa_vec_make_pos(sword32* a, byte l)
{
    int ret = 0;
    byte i;

    for (i = 0; (ret == 0) && (i < l); i++) {
        ret = mldsa_make_pos(a);
        a += MLDSA_N;
    }
    return ret;
}
#endif

#if (!defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && \
     !defined(WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM)) || \
    defined(WOLFSSL_MLDSA_CHECK_KEY)
/* Calculate t = NTT-1(A o NTT(s1)) + s2.
 *
 * FIPS 204 Section 6.1, Algorithm 6 ML-DSA.KeyGen_internal(xi)
 *   5: t <- NTT-1(A_circum o NTT(s1)) + s2
 *
 * t is not made positive as callers decompose it differently.
 *
 * @param [out]     t   Vector t (k polynomials).
 * @param [in]      a   Matrix A in NTT form (k x l polynomials).
 * @param [in, out] s1  Vector s1 (l polynomials). Transformed to NTT form.
 * @param [in]      s2  Vector s2 (k polynomials).
 * @param [in]      k   Number of rows of A.
 * @param [in]      l   Number of columns of A.
 * @return  0 on success.
 * @return  Negative when an error occurs.
 */
static int mldsa_calc_t(sword32* t, const sword32* a, sword32* s1,
    const sword32* s2, byte k, byte l)
{
    int ret;

    ret = mldsa_vec_ntt_small_full(s1, l);
    if (ret == 0) {
        ret = mldsa_matrix_mul(t, a, s1, k, l);
    }
#ifdef WOLFSSL_MLDSA_SMALL
    if (ret == 0) {
        ret = mldsa_vec_red(t, k);
    }
#endif
    if (ret == 0) {
        ret = mldsa_vec_invntt_full(t, k);
    }
    if (ret == 0) {
        ret = mldsa_vec_add(t, s2, k);
    }

    return ret;
}
#endif

#endif /* !WOLFSSL_MLDSA_VERIFY_ONLY */

#ifndef WOLFSSL_MLDSA_VERIFY_ONLY
/* Wipe a SHAKE object that a failed step left mid-operation. */
static void mldsa_shake_wipe(wc_Shake* shake)
{
#ifndef PSOC6_HASH_SHA3
    ForceZero(shake->s, sizeof(shake->s));
    ForceZero(shake->t, sizeof(shake->t));
    shake->i = 0;
    #ifdef WOLF_CRYPTO_CB
    /* A device holding the stream has to drop it too. */
    #ifndef WOLF_CRYPTO_CB_FIND
    if (shake->devId != INVALID_DEVID)
    #endif
    {
        /* The free callback sees the type the object was created with. */
        shake->hashType = WC_HASH_TYPE_SHAKE256;
        if (wc_Shake256_Reset(shake) != 0)
            WOLFSSL_MSG("ML-DSA SHAKE wipe failed");
    }
    #endif
#else
    if (wc_Shake256_Reset(shake) != 0)
        WOLFSSL_MSG("ML-DSA SHAKE wipe failed");
#endif
}
#endif /* !WOLFSSL_MLDSA_VERIFY_ONLY */

/******************************************************************************/

#ifndef WOLFSSL_MLDSA_NO_MAKE_KEY

#ifdef WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM
/* Calculate row r of t = NTT-1(A o NTT(s1)) + s2 and make it positive.
 *
 * Matrix A is expanded a polynomial at a time and the row of s2 is decoded
 * from its encoding into the same scratch polynomial once A is done with.
 *
 * @param [in, out] shake  SHAKE-128 object to expand A with.
 * @param [in, out] aseed  Public seed followed by space for column and row.
 * @param [in]      r      Row of t to calculate.
 * @param [in]      s1     Vector s1 in NTT form (l polynomials).
 * @param [in]      l      Number of columns of A.
 * @param [in]      s2p    Encoding of row r of s2.
 * @param [in]      eta    Range of s2 coefficients.
 * @param [out]     tt     Row r of t, made positive.
 * @param [out]     a      Scratch polynomial for an element of A and the row
 *                         of s2.
 * @param [out]     h      Rejection sampling scratch.
 * @param [out]     t64    Accumulator polynomial. Only used with
 *                         WOLFSSL_MLDSA_SMALL_MEM_POLY64.
 * @return  0 on success.
 * @return  Negative when an error occurs.
 */
static int mldsa_calc_t_row(wc_Shake* shake, byte* aseed, byte r,
    const sword32* s1, byte l, const byte* s2p, byte eta, sword32* tt,
    sword32* a, byte* h, sword64* t64)
{
    int ret = 0;
    const sword32* s1t = s1;
    unsigned int s;
    unsigned int e;

#ifndef WOLFSSL_MLDSA_SMALL_MEM_POLY64
    (void)t64;
#endif

    /* Put r/i into buffer to be hashed. */
    aseed[MLDSA_PUB_SEED_SZ + 1] = (byte)r;
    for (s = 0; s < l; s++) {
        /* Put s into buffer to be hashed. */
        aseed[MLDSA_PUB_SEED_SZ + 0] = (byte)s;
        /* Step 3: Expand public seed into a matrix of polynomials. */
        ret = mldsa_rej_ntt_poly_ex(shake, aseed, a, h);
        if (ret != 0) {
            break;
        }
        /* Matrix multiply. */
    #ifndef WOLFSSL_MLDSA_SMALL_MEM_POLY64
        if (s == 0) {
        #ifdef WOLFSSL_MLDSA_SMALL
            for (e = 0; e < MLDSA_N; e++) {
                tt[e] = mldsa_mont_red((sword64)a[e] * s1t[e]);
            }
        #else
            for (e = 0; e < MLDSA_N; e += 8) {
                tt[e+0] = mldsa_mont_red((sword64)a[e+0]*s1t[e+0]);
                tt[e+1] = mldsa_mont_red((sword64)a[e+1]*s1t[e+1]);
                tt[e+2] = mldsa_mont_red((sword64)a[e+2]*s1t[e+2]);
                tt[e+3] = mldsa_mont_red((sword64)a[e+3]*s1t[e+3]);
                tt[e+4] = mldsa_mont_red((sword64)a[e+4]*s1t[e+4]);
                tt[e+5] = mldsa_mont_red((sword64)a[e+5]*s1t[e+5]);
                tt[e+6] = mldsa_mont_red((sword64)a[e+6]*s1t[e+6]);
                tt[e+7] = mldsa_mont_red((sword64)a[e+7]*s1t[e+7]);
            }
        #endif
        }
        else {
        #ifdef WOLFSSL_MLDSA_SMALL
            for (e = 0; e < MLDSA_N; e++) {
                tt[e] += mldsa_mont_red((sword64)a[e] * s1t[e]);
            }
        #else
            for (e = 0; e < MLDSA_N; e += 8) {
                tt[e+0] += mldsa_mont_red((sword64)a[e+0]*s1t[e+0]);
                tt[e+1] += mldsa_mont_red((sword64)a[e+1]*s1t[e+1]);
                tt[e+2] += mldsa_mont_red((sword64)a[e+2]*s1t[e+2]);
                tt[e+3] += mldsa_mont_red((sword64)a[e+3]*s1t[e+3]);
                tt[e+4] += mldsa_mont_red((sword64)a[e+4]*s1t[e+4]);
                tt[e+5] += mldsa_mont_red((sword64)a[e+5]*s1t[e+5]);
                tt[e+6] += mldsa_mont_red((sword64)a[e+6]*s1t[e+6]);
                tt[e+7] += mldsa_mont_red((sword64)a[e+7]*s1t[e+7]);
            }
        #endif
        }
    #else
        if (s == 0) {
        #ifdef WOLFSSL_MLDSA_SMALL
            for (e = 0; e < MLDSA_N; e++) {
                t64[e] = (sword64)a[e] * s1t[e];
            }
        #else
            for (e = 0; e < MLDSA_N; e += 8) {
                t64[e+0] = (sword64)a[e+0] * s1t[e+0];
                t64[e+1] = (sword64)a[e+1] * s1t[e+1];
                t64[e+2] = (sword64)a[e+2] * s1t[e+2];
                t64[e+3] = (sword64)a[e+3] * s1t[e+3];
                t64[e+4] = (sword64)a[e+4] * s1t[e+4];
                t64[e+5] = (sword64)a[e+5] * s1t[e+5];
                t64[e+6] = (sword64)a[e+6] * s1t[e+6];
                t64[e+7] = (sword64)a[e+7] * s1t[e+7];
            }
        #endif
        }
        else {
        #ifdef WOLFSSL_MLDSA_SMALL
            for (e = 0; e < MLDSA_N; e++) {
                t64[e] += (sword64)a[e] * s1t[e];
            }
        #else
            for (e = 0; e < MLDSA_N; e += 8) {
                t64[e+0] += (sword64)a[e+0] * s1t[e+0];
                t64[e+1] += (sword64)a[e+1] * s1t[e+1];
                t64[e+2] += (sword64)a[e+2] * s1t[e+2];
                t64[e+3] += (sword64)a[e+3] * s1t[e+3];
                t64[e+4] += (sword64)a[e+4] * s1t[e+4];
                t64[e+5] += (sword64)a[e+5] * s1t[e+5];
                t64[e+6] += (sword64)a[e+6] * s1t[e+6];
                t64[e+7] += (sword64)a[e+7] * s1t[e+7];
            }
        #endif
        }
    #endif
        /* Next polynomial. */
        s1t += MLDSA_N;
    }
#ifdef WOLFSSL_MLDSA_SMALL_MEM_POLY64
    /* A failed row's accumulator was never fully written. */
    if (ret == 0) {
        for (e = 0; e < MLDSA_N; e++) {
            tt[e] = mldsa_mont_red(t64[e]);
        }
    }
#else
    /* Sum of l Montgomery products reaches l*Q; bring it back
     * inside |x| < Q, where mldsa_invntt_full() cannot overflow. */
    if (ret == 0) {
        ret = mldsa_poly_red(tt);
    }
#endif
#ifdef WOLFSSL_MLDSA_CHECK_INVNTT_BOUND
    /* Out-of-range input would overflow the inverse NTT. */
    if (ret == 0) {
        ret = mldsa_check_invntt_bound(tt);
    }
#endif
    if (ret == 0) {
        ret = mldsa_invntt_full(tt);
    }
    /* Decode the row of s2 as the vector is not kept by the callers. */
    if (ret == 0) {
        ret = mldsa_vec_decode_eta_bits(s2p, eta, a, 1);
    }
    if (ret == 0) {
        ret = mldsa_add(tt, a);
    }
    /* Make positive for decomposing. */
    if (ret == 0) {
        ret = mldsa_make_pos(tt);
    }

    return ret;
}
#endif /* WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM */

/* Make a key from a random seed.
 *
 * xi is seed passed in.
 * FIPS 204 Section 6.1, Algorithm 6 ML-DSA.KeyGen_internal(xi)
 *   1: (rho, rho', K) E B32 x B64 x B32 <- H(xi||k||l, 1024)
 *   2:
 *   3: A_circum <- ExpandA(rho)
 *   4: (s1,s2) <- ExpandS(rho')
 *   5: t <- NTT-1(A_circum o NTT(s1)) + s2
 *   6: (t1, t0) <- Power2Round(t, d)
 *   7: pk <- pkEncode(rho, t1)
 *   8: tr <- H(pk, 64)
 *   9: sk <- skEncode(rho, K, tr, s1, s2, t0)
 *  10: return (pk, sk)
 *
 * FIPS 204 Section 7.2, Algorithm 22 pkEncode(rho, t1)
 *   1: pk <- rho
 *   2: for i from 0 to k - 1 do
 *   3:     pk <- pk || SimpleBitPack(t1[i], 2^(bitlen(q-1)-d) - 1)
 *   4: end for
 *   5: return pk
 *
 * FIPS 204 Section 7.2, Algorithm 24 skEncode(rho, K, tr, s1, s2, t0)
 *   1: sk <- rho || K || tr
 *   2: for i from 0 to l - 1 do
 *   3:     sk <- sk || BitPack(s1[i], eta, eta)
 *   4: end for
 *   5: for i from 0 to k - 1 do
 *   6:     sk <- sk || BitPack(s2[i], eta, eta)
 *   7: end for
 *   8: for i from 0 to k - 1 do
 *   9:     sk <- sk || BitPack(t0[i], 2^(d-1)-1, 2^(d-1))
 *  10: end for
 *  11: return sk
 *
 * Public and private key store in key.
 *
 * @param [in, out] key   ML-DSA key.
 * @param [in]      seed  Seed to hash to generate values.
 * @return  0 on success.
 * @return  MEMORY_E when memory allocation fails.
 * @return  Other negative when an error occurs.
 */
static int mldsa_make_key_from_seed(wc_MlDsaKey* key, const byte* seed)
{
#ifndef WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM
    int ret = 0;
    const wc_MlDsaParams* params = key->params;
    sword32* a = NULL;
    sword32* s1 = NULL;
    sword32* s2 = NULL;
    sword32* t = NULL;
    byte* pub_seed = NULL;
    byte kl[2];

#ifdef WOLFSSL_MLDSA_DYNAMIC_KEYS
    ret = mldsa_alloc_priv_buf(key);
    if (ret == 0) {
        ret = mldsa_alloc_pub_buf(key);
    }
#endif

    if (ret == 0) {
        pub_seed = key->k;
        if (key->prvKeySet) {
            /* Do not write the new key over the old one. */
            mldsa_wipe_priv(key);
        }
    }

    /* Allocate memory for large intermediates. */
#ifdef WC_MLDSA_CACHE_MATRIX_A
#ifndef WC_MLDSA_FIXED_ARRAY
    if (key->a == NULL) {
        key->a = (sword32*)XMALLOC(params->aSz, key->heap,
            DYNAMIC_TYPE_MLDSA);
        if (key->a == NULL) {
            ret = MEMORY_E;
        }
    }
#endif
    if (ret == 0) {
        a = key->a;
    }
#endif
#ifdef WC_MLDSA_CACHE_PRIV_VECTORS
#ifndef WC_MLDSA_FIXED_ARRAY
    if ((ret == 0) && (key->s1 == NULL)) {
        key->s1 = (sword32*)XMALLOC(params->aSz, key->heap,
            DYNAMIC_TYPE_MLDSA);
        if (key->s1 == NULL) {
            ret = MEMORY_E;
        }
        else {
            key->s2 = key->s1  + params->s1Sz / sizeof(*s1);
            key->t0 = key->s2  + params->s2Sz / sizeof(*s2);
        }
    }
#endif
    if (ret == 0) {
        s1 = key->s1;
        s2 = key->s2;
        t  = key->t0;
    }
#else
    if (ret == 0) {
        unsigned int allocSz;

        allocSz = (unsigned int)params->s1Sz + params->s2Sz + params->s2Sz;
#ifndef WC_MLDSA_CACHE_MATRIX_A
        allocSz += params->aSz;
#endif

        /* s1, s2, t, a */
        s1 = (sword32*)XMALLOC(allocSz, key->heap, DYNAMIC_TYPE_MLDSA);
        if (s1 == NULL) {
            ret = MEMORY_E;
        }
        else {
            s2 = s1 + params->s1Sz / sizeof(*s1);
            t  = s2 + params->s2Sz / sizeof(*s2);
#ifndef WC_MLDSA_CACHE_MATRIX_A
            a  = t  + params->s2Sz / sizeof(*t);
#endif
        }
    }
#endif

    if (ret == 0) {
#ifdef WOLFSSL_MLDSA_FIPS204_DRAFT
        if (key->params->level >= WC_ML_DSA_DRAFT) {
            /* Step 2: Create public seed, private seed and K from seed.
             * Step 9; Alg 18, Step 1: Public seed is placed into private key.
             */
            ret = mldsa_shake256(&key->shake, seed, MLDSA_SEED_SZ,
                pub_seed, MLDSA_SEEDS_SZ);
        }
        else
#endif
        {
            kl[0] = params->k;
            kl[1] = params->l;
            /* Step 1: Create public seed, private seed and K from seed.
             * Step 9; Alg 24, Step 1: Public seed is placed into private key.
             */
            ret = mldsa_hash256(&key->shake, seed, MLDSA_SEED_SZ, kl, 2,
                pub_seed, MLDSA_SEEDS_SZ);
        }
    }
    if (ret == 0) {
        /* Step 7; Alg 22 Step 1: Copy public seed into public key. */
        MLDSA_TR_CLEAR(key);
        XMEMCPY(key->p, pub_seed, MLDSA_PUB_SEED_SZ);

        /* Step 3: Expand public seed into a matrix of polynomials. */
        ret = mldsa_expand_a(&key->shake, pub_seed, params->k, params->l,
            a, key->heap);
#ifdef WC_MLDSA_CACHE_MATRIX_A
        XMEMCPY(key->aRho, pub_seed, MLDSA_PUB_SEED_SZ);
        key->aSet = (ret == 0);
#endif
    }
    if (ret == 0) {
        byte* priv_seed = key->k + MLDSA_PUB_SEED_SZ;

        /* Step 4: Expand private seed into to vectors of polynomials. */
        ret = mldsa_expand_s(&key->shake, priv_seed, params->eta, s1,
            params->l, s2, params->k, key->heap);
    }
    if (ret == 0) {
        byte* k = pub_seed + MLDSA_PUB_SEED_SZ;
        byte* tr = k + MLDSA_K_SZ;
        byte* s1p = tr + MLDSA_TR_SZ;
        byte* s2p = s1p + params->s1EncSz;
        byte* t0 = s2p + params->s2EncSz;
        byte* t1 = key->p + MLDSA_PUB_SEED_SZ;
        byte kBuf[MLDSA_K_SZ];

    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("mldsa make_key kBuf", kBuf, sizeof(kBuf));
    #endif
        /* Step 9: Move k down to after public seed; rho' is done with. */
        XMEMCPY(kBuf, k + MLDSA_PRIV_SEED_SZ, MLDSA_K_SZ);
        ForceZero(k, MLDSA_PRIV_SEED_SZ + MLDSA_K_SZ);
        XMEMCPY(k, kBuf, MLDSA_K_SZ);
        ForceZero(kBuf, sizeof(kBuf));
        /* Step 9. Alg 24 Steps 2-4: Encode s1 into private key. */
        if (ret == 0) {
            ret = mldsa_vec_encode_eta_bits(s1, params->l, params->eta, s1p);
        }
        /* Step 9. Alg 24 Steps 5-7: Encode s2 into private key. */
        if (ret == 0) {
            ret = mldsa_vec_encode_eta_bits(s2, params->k, params->eta, s2p);
        }

        /* Step 5: t <- NTT-1(A_circum o NTT(s1)) + s2 */
        if (ret == 0) {
            ret = mldsa_calc_t(t, a, s1, s2, params->k, params->l);
        }

        /* Make positive for decomposing. */
        if (ret == 0) {
            ret = mldsa_vec_make_pos(t, params->k);
        }
        /* Step 6, Step 7, Step 9. Alg 22 Steps 2-4, Alg 24 Steps 8-10.
         * Decompose t in t0 and t1 and encode into public and private key.
         */
        if (ret == 0) {
            ret = mldsa_vec_encode_t0_t1(t, params->k, t0, t1);
        }
        if (ret == 0) {
            /* Step 8. Alg 24, Step 1: Hash public key into private key.
             * Always the finished public key: a tr cached while it was
             * being written (a call between non-blocking steps) is stale. */
            MLDSA_TR_CLEAR(key);
            ret = mldsa_key_tr(key, tr);
        }
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(kBuf, sizeof(kBuf));
    #endif
    }
    if (ret == 0) {
        /* Public key and private key are available. */
        key->prvKeySet = 1;
        key->pubKeySet = 1;
#ifdef WC_MLDSA_CACHE_PRIV_VECTORS
        /* Private vectors are not available as they were overwritten. */
        key->privVecsSet = 0;
#endif
#ifdef WC_MLDSA_CACHE_PUB_VECTORS
        /* Public vector, t1, is not available as it was not created. */
        key->pubVecSet = 0;
#endif
    }

#ifndef WC_MLDSA_CACHE_PRIV_VECTORS
    /* Zeroize the private vectors s1, s2 and t before freeing. These occupy
     * the front of the buffer; any matrix A that follows is public (expanded
     * from the public seed) and need not be cleared. */
    if (s1 != NULL) {
        ForceZero(s1, (word32)params->s1Sz + 2U * (word32)params->s2Sz);
    }
    XFREE(s1, key->heap, DYNAMIC_TYPE_MLDSA);
#endif
    if (ret != 0) {
        mldsa_wipe_priv(key);
        mldsa_shake_wipe(&key->shake);
    }
    return ret;
#else
    int ret = 0;
    const wc_MlDsaParams* params = key->params;
    sword32* a = NULL;
    sword32* s1 = NULL;
    sword32* t = NULL;
    sword64* t64 = NULL;
    byte* h = NULL;
    byte* pub_seed = NULL;
    unsigned int r;
    byte kl[2];
    unsigned int allocSz = 0;
    /* Phase cursor for the resumable switch below. Stays 0 (runs every phase
     * via fall-through) unless a non-blocking context advances it. */
    int nbState = 0;

#ifdef WOLFSSL_MLDSA_DYNAMIC_KEYS
    ret = mldsa_alloc_priv_buf(key);
    if (ret == 0) {
        ret = mldsa_alloc_pub_buf(key);
    }
#endif

    if (ret == 0) {
        pub_seed = key->k;
        if (key->prvKeySet) {
            /* Do not write the new key over the old one. */
            mldsa_wipe_priv(key);
        }
    }

    /* Allocate memory for large intermediates. */
    if (ret == 0) {
        /* s1-l, t-1, a-1, [t64], h. s2 and t are encoded a polynomial at a
         * time. h is last as its size may be odd. */
        allocSz  = (unsigned int)params->s1Sz +
                   2U * (unsigned int)MLDSA_POLY_SIZE +
                   (unsigned int)MLDSA_REJ_NTT_POLY_H_SIZE;
    #ifdef WOLFSSL_MLDSA_SMALL_MEM_POLY64
        /* t64 */
        allocSz += (unsigned int)MLDSA_POLY_SIZE * 2U;
    #endif
    #ifdef WC_MLDSA_NONBLOCK
        if (mldsa_nb_begin(key, MLDSA_NB_OP_MAKE, seed, 0, MLDSA_SEED_SZ,
                NULL) == 1) {
            WOLFSSL_MSG("ML-DSA non-blocking make key starting");
        } else {
            WOLFSSL_MSG("ML-DSA non-blocking make key resuming or unset");
        }
        if ((key->nb != NULL) && (key->nb->work != NULL)) {
            /* Resume: reuse the working allocation from the previous call. */
            s1 = (sword32*)key->nb->work;
        }
        else
    #endif
        {
            s1 = (sword32*)XMALLOC(allocSz, key->heap, DYNAMIC_TYPE_MLDSA);
        #ifdef WC_MLDSA_NONBLOCK
            if ((s1 != NULL) && (key->nb != NULL)) {
                key->nb->work = s1;
                key->nb->workSz = allocSz;
            }
        #endif
        }
        if (s1 == NULL) {
            ret = MEMORY_E;
        }
        else {
            t  = s1 + params->s1Sz / sizeof(*s1);
            a  = t + MLDSA_N;
        #ifdef WOLFSSL_MLDSA_SMALL_MEM_POLY64
            t64 = (sword64*)(a + MLDSA_N);
            h  = (byte*)(t64 + MLDSA_N);
        #else
            h  = (byte*)(a + MLDSA_N);
        #endif
        }
    }

#ifdef WC_MLDSA_NONBLOCK
    if (key->nb != NULL) {
        nbState = key->nb->state;
    }
#endif
    /* Resumable phases: with a non-blocking context each case yields after it
     * runs; a NULL context falls through them all and generates the key. */
    switch (nbState) {
    case 0:
    if (ret == 0) {
#ifdef WOLFSSL_MLDSA_FIPS204_DRAFT
        if (key->params->level >= WC_ML_DSA_DRAFT) {
            /* Step 2: Create public seed, private seed and K from seed.
             * Step 9; Alg 18, Step 1: Public seed is placed into private key.
             */
            ret = mldsa_shake256(&key->shake, seed, MLDSA_SEED_SZ,
                pub_seed, MLDSA_SEEDS_SZ);
        }
        else
#endif
        {
            kl[0] = params->k;
            kl[1] = params->l;
            /* Step 1: Create public seed, private seed and K from seed.
             * Step 9; Alg 24, Step 1: Public seed is placed into private key.
             */
            ret = mldsa_hash256(&key->shake, seed, MLDSA_SEED_SZ, kl, 2,
                pub_seed, MLDSA_SEEDS_SZ);
        }
    }
#ifdef WC_MLDSA_NONBLOCK
    if ((key->nb != NULL) && (ret == 0)) {
        key->nb->state = 1;
        ret = MP_WOULDBLOCK;
        break;
    }
#endif
    FALL_THROUGH;
    case 1:
    if (ret == 0) {
        byte* priv_seed = key->k + MLDSA_PUB_SEED_SZ;
        byte* s2p = priv_seed + MLDSA_K_SZ + MLDSA_TR_SZ + params->s1EncSz;
        word32 s2Stride = (word32)params->s2EncSz / params->k;
        byte sseed[MLDSA_GEN_S_SEED_SZ];

        /* Step 7; Alg 22 Step 1: Copy public seed into public key. */
        MLDSA_TR_CLEAR(key);
        XMEMCPY(key->p, pub_seed, MLDSA_PUB_SEED_SZ);

        /* Step 4: Expand private seed into vector s1. */
        ret = mldsa_expand_s_c(&key->shake, priv_seed, params->eta, s1,
            params->l, NULL, 0);
        /* Step 9. Alg 24 Steps 2-4: Encode s1 into private key. */
        if (ret == 0) {
            ret = mldsa_vec_encode_eta_bits(s1, params->l, params->eta,
                s2p - params->s1EncSz);
        }
        /* Step 4, Step 9. Alg 24 Steps 5-7: Expand and encode s2 a polynomial
         * at a time. The encoding lies past rho' and K, still in use. */
        XMEMCPY(sseed, priv_seed, MLDSA_PRIV_SEED_SZ);
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("mldsa make_key sseed", sseed, sizeof(sseed));
    #endif
        sseed[MLDSA_PRIV_SEED_SZ + 1] = 0;
        for (r = 0; (ret == 0) && (r < params->k); r++) {
            sseed[MLDSA_PRIV_SEED_SZ] = (byte)(r + params->l);
            ret = mldsa_rej_bound_poly(&key->shake, sseed, a, params->eta);
            if (ret == 0) {
                ret = mldsa_vec_encode_eta_bits(a, 1, params->eta,
                    s2p + (size_t)r * s2Stride);
            }
        }
        ForceZero(sseed, sizeof(sseed));
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(sseed, sizeof(sseed));
    #endif
    }
#ifdef WC_MLDSA_NONBLOCK
    if ((key->nb != NULL) && (ret == 0)) {
        key->nb->state = 2;
        ret = MP_WOULDBLOCK;
        break;
    }
#endif
    FALL_THROUGH;
    case 2:
    if (ret == 0) {
        byte* k = pub_seed + MLDSA_PUB_SEED_SZ;
        byte kBuf[MLDSA_K_SZ];

    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("mldsa make_key kBuf", kBuf, sizeof(kBuf));
    #endif
        /* Step 9: Move k down to after public seed; rho' is done with. */
        XMEMCPY(kBuf, k + MLDSA_PRIV_SEED_SZ, MLDSA_K_SZ);
        ForceZero(k, MLDSA_PRIV_SEED_SZ + MLDSA_K_SZ);
        XMEMCPY(k, kBuf, MLDSA_K_SZ);
        ForceZero(kBuf, sizeof(kBuf));
        /* Step 5: NTT(s1) */
        if (ret == 0) {
            ret = mldsa_vec_ntt_small_full(s1, params->l);
        }
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(kBuf, sizeof(kBuf));
    #endif
    }
#ifdef WC_MLDSA_NONBLOCK
    if ((key->nb != NULL) && (ret == 0)) {
        key->nb->state = 3;
        key->nb->row = 0;
        ret = MP_WOULDBLOCK;
        break;
    }
#endif
    FALL_THROUGH;
    case 3:
    if (ret == 0) {
        /* Step 5: t <- NTT-1(A_circum o NTT(s1)) + s2. One row of t per call
         * when non-blocking, resuming at the saved row. */
        byte* k = pub_seed + MLDSA_PUB_SEED_SZ;
        byte* s1p = k + MLDSA_K_SZ + MLDSA_TR_SZ;
        byte* s2p = s1p + params->s1EncSz;
        byte* t0base = s2p + params->s2EncSz;
        byte* t1base = key->p + MLDSA_PUB_SEED_SZ;
        word32 s2Stride = (word32)params->s2EncSz / params->k;
        unsigned int r0 = 0;
        byte aseed[MLDSA_GEN_A_SEED_SZ];
        sword32* tt = t;
        const byte* s2pt;
        byte* t0;
        byte* t1;

    #ifdef WC_MLDSA_NONBLOCK
        if (key->nb != NULL) {
            r0 = key->nb->row;
        }
    #endif
        /* Per-row output offsets are recomputed from the resume row. */
        s2pt = s2p + (size_t)r0 * s2Stride;
        t0 = t0base + (size_t)r0 * (MLDSA_D * MLDSA_N / 8);
        t1 = t1base + (size_t)r0 * (MLDSA_U * MLDSA_N / 8);
        XMEMCPY(aseed, pub_seed, MLDSA_PUB_SEED_SZ);
        for (r = r0; (ret == 0) && (r < params->k); r++) {
            ret = mldsa_calc_t_row(&key->shake, aseed, (byte)r, s1,
                params->l, s2pt, params->eta, tt, a, h, t64);
            /* Decompose t into t0 and t1 and encode into the keys, one poly. */
            if (ret == 0) {
                ret = mldsa_vec_encode_t0_t1(tt, 1, t0, t1);
            }
            s2pt += s2Stride;
            t0 += MLDSA_D * MLDSA_N / 8;
            t1 += MLDSA_U * MLDSA_N / 8;
        #ifdef WC_MLDSA_NONBLOCK
            /* Yield per row so one slice is about a single row's work. */
            if ((key->nb != NULL) && (ret == 0) &&
                    (r + 1 < (unsigned int)params->k)) {
                key->nb->row = (word16)(r + 1);
                key->nb->state = 3;
                ret = MP_WOULDBLOCK;
            }
        #endif
        }
    }
    if (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK)) {
        break;
    }
    FALL_THROUGH;
    case 4:
    if (ret == 0) {
        byte* tr = pub_seed + MLDSA_PUB_SEED_SZ + MLDSA_K_SZ;
        /* Step 8. Alg 24, Step 1: Hash public key into private key.
         * Always the finished public key: a tr cached while it was being
         * written (a call between non-blocking steps) is stale. */
        MLDSA_TR_CLEAR(key);
        ret = mldsa_key_tr(key, tr);
    }
    if (ret == 0) {
        /* Public key and private key are available. */
        key->prvKeySet = 1;
        key->pubKeySet = 1;
        /* Any cached matrix or vectors belong to the key this replaced. */
#ifdef WC_MLDSA_CACHE_MATRIX_A
        key->aSet = 0;
#endif
#ifdef WC_MLDSA_CACHE_PRIV_VECTORS
        key->privVecsSet = 0;
#endif
#ifdef WC_MLDSA_CACHE_PUB_VECTORS
        key->pubVecSet = 0;
#endif
    }

        break;
    default:
        break;
    }

#ifdef WC_MLDSA_NONBLOCK
    if ((key->nb != NULL) && (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK))) {
        /* Yielding: keep the working allocation for the next call. */
    }
    else if (key->nb != NULL) {
        /* Final success or error: release the working allocation, which the
         * context owns even when this call failed before picking it up, and
         * reset the context. */
        mldsa_nb_release(key);
    }
    else
#endif
    {
        if (s1 != NULL) {
            ForceZero(s1, allocSz);
        }
        XFREE(s1, key->heap, DYNAMIC_TYPE_MLDSA);
    }
    if ((ret != 0)
#ifdef WC_MLDSA_NONBLOCK
        && (ret != WC_NO_ERR_TRACE(MP_WOULDBLOCK))
#endif
        ) {
        mldsa_wipe_priv(key);
        mldsa_shake_wipe(&key->shake);
    }
    return ret;
#endif
}

/* ML-KEM, ML-DSA, SLH-DSA, LMS and XMSS were never FIPS approved before the v7
 * module, so this test stays gated on v7 and must never be widened to plain
 * HAVE_FIPS.  WOLFSSL_VALIDATE_MLDSA_KEYGEN opts a non-FIPS build in, off by
 * default. */
#if FIPS_VERSION3_GE(7,0,0) || defined(WOLFSSL_VALIDATE_MLDSA_KEYGEN)
#if defined(WOLFSSL_MLDSA_NO_SIGN) || defined(WOLFSSL_MLDSA_NO_VERIFY)
    #error "ML-DSA key generation needs sign and verify for the \
key-pair test required by ISO/IEC 19790:2012 sec 7.10.3.3"
#endif
/* Test every new key pair by signing and verifying with it.
 * ISO/IEC 19790:2012 sec 7.10.3.3.  Fixed rnd: no RNG on this path.
 *
 * @param  [in, out]  key  ML-DSA key pair to test.  Freed on failure.
 * @return  0 on success.
 * @return  ML_DSA_PCT_E when the signature does not verify.
 */
static int mldsa_pct(wc_MlDsaKey* key)
{
    int ret = 0;
    static const byte pct_msg[] = "wolfSSL ML-DSA PCT";
    /* Deterministic signing randomness (FIPS 204 Alg 7 "rnd").  A constant is
     * correct for a self-test: it is not signing randomness for a real
     * signature, and it keeps the test reproducible across OEs. */
    static const byte pct_seed[MLDSA_SEED_SZ] = { 0 };
    WC_DECLARE_VAR(pct_sig, byte, MLDSA_MAX_SIG_SIZE, key->heap);
    word32 pct_sigSz = MLDSA_MAX_SIG_SIZE;
    int pct_res = 0;

    WC_ALLOC_VAR_EX(pct_sig, byte, MLDSA_MAX_SIG_SIZE, key->heap,
        DYNAMIC_TYPE_MLDSA, ret = MEMORY_E);

    if (ret == 0) {
        ret = wc_MlDsaKey_SignCtxWithSeed(key, NULL, 0, pct_sig, &pct_sigSz,
            pct_msg, sizeof(pct_msg), pct_seed);
    }
    if (ret == 0) {
        ret = wc_MlDsaKey_VerifyCtx(key, pct_sig, pct_sigSz, NULL, 0, pct_msg,
            sizeof(pct_msg), &pct_res);
    }
    if ((ret == 0) && (pct_res != 1)) {
        ret = ML_DSA_PCT_E;
    }

    if (WC_VAR_OK(pct_sig))
        ForceZero(pct_sig, MLDSA_MAX_SIG_SIZE);
    WC_FREE_VAR_EX(pct_sig, key->heap, DYNAMIC_TYPE_MLDSA);

    /* Free a key that failed the test, so a caller ignoring the return
     * value cannot sign with it.  ISO/IEC 19790:2012 sec 7.10.1 forbids using
     * anything that failed a self-test.  MEMORY_E is excluded: it
     * means the test never ran, so the key is not implicated. */
    if ((ret != 0) && (ret != WC_NO_ERR_TRACE(MEMORY_E))) {
        wc_MlDsaKey_Free(key);
    }

    return ret;
}
#endif /* FIPS v7 or WOLFSSL_VALIDATE_MLDSA_KEYGEN */

/* Make a key from a random seed.
 *
 * FIPS 204 Section 5.1, Algorithm 1 ML-DSA.KeyGen()
 *   1: xi <- B32  [Choose random seed]
 *   2: if xi = NULL then
 *   3:   return falsam
 *   4: end if
 *   5: return ML-DSA.KeyGen_internal(xi)
 *
 * @param [in, out] key  ML-DSA key.
 * @param [in]      rng  Random number generator.
 * @return  0 on success.
 * @return  MEMORY_E when memory allocation fails.
 * @return  Other negative when an error occurs.
 */

/* Forward declaration: the software path below calls this directly so it
 * does not re-enter the crypto callback. */
static int mldsa_key_from_seed_checked(wc_MlDsaKey* key, const byte* seed,
    int runPct);

static int mldsa_make_key(wc_MlDsaKey* key, WC_RNG* rng)
{
    int ret;
    byte seed[MLDSA_SEED_SZ];

#ifdef WC_MLDSA_NONBLOCK
    if (mldsa_nb_resume(key, MLDSA_NB_OP_MAKE, NULL, 0, NULL, seed, 0,
            NULL)) {
        /* Resume: reuse the seed drawn on the first call so each resumed phase
         * derives the same key. */
        ret = 0;
    }
    else
#endif
    {
        /* Step 1: Generate a 32 byte random seed. */
        ret = wc_RNG_GenerateBlock(rng, seed, MLDSA_SEED_SZ);
    }
    /* seed now holds the secret key seed; register before the derive step so a
     * future early-exit ahead of the ForceZero cannot leak it. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("wc_MlDsaKey_MakeKey seed", seed, sizeof(seed));
#endif
    /* Step 2: Check for error. */
    if (ret == 0) {
        /* Step 5: Make key with random seed. Straight to the helper:
         * wc_MlDsaKey_MakeKeyFromSeed() would offer the seed to the
         * device that already declined this generation. */
        ret = mldsa_key_from_seed_checked(key, seed, 1);
    #ifdef WC_MLDSA_NONBLOCK
        mldsa_nb_from_rng(key, ret);
    #endif
    }

    ForceZero(seed, sizeof(seed));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(seed, sizeof(seed));
#endif
    return ret;
}
#endif /* !WOLFSSL_MLDSA_NO_MAKE_KEY */

#ifndef WOLFSSL_MLDSA_NO_SIGN

#if !defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM) || \
    defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC) || \
    defined(WC_MLDSA_CACHE_PRIV_VECTORS)
#if defined(USE_INTEL_SPEEDUP) && !defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM) && \
    !defined(WOLFSSL_MLDSA_NO_SIGN) && !defined(WC_MLDSA_NO_AVX2) && \
    !defined(NO_AVX2_SUPPORT)
/* Sign with c*s1 and c*s2 calculated by a 16-bit NTT modulo 769.
 *
 * c has tau coefficients of +/-1 and s1, s2 have coefficients in [-eta, eta],
 * so each coefficient of c*s is at most tau*eta = 196 in absolute value: less
 * than 769/2, so the product modulo 769, centered, is the product itself. The
 * 16-bit NTT does twice the work per instruction of the 32-bit one.
 */
#define WC_MLDSA_SIGN_NTT16

/* 16-bit NTT functions to sign with. Both produce the same NTT-domain order,
 * so either reads what the other wrote. */
#define MLDSA_NTT16_AVX2        1
#define MLDSA_NTT16_AVX512      2

/* Whether to sign with the 16-bit NTT, and which functions to use.
 *
 * @return  MLDSA_NTT16_AVX512 or MLDSA_NTT16_AVX2 when the 16-bit NTT is used,
 *          0 otherwise.
 */
static WC_INLINE int mldsa_sign_ntt16(void)
{
#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
    if (USE_INTEL_AVX512(mldsa_cpuid_flags())) {
        return MLDSA_NTT16_AVX512;
    }
#endif
    return IS_INTEL_AVX2(mldsa_cpuid_flags()) ? MLDSA_NTT16_AVX2 : 0;
}

/* Transform the challenge polynomial to the 16-bit NTT domain.
 *
 * @param [out] r      c in the 16-bit NTT domain.
 * @param [in]  c      Challenge polynomial.
 * @param [in]  use16  Functions to use: MLDSA_NTT16_AVX2/AVX512.
 * @return  0 on success.
 */
static int mldsa_ntt16(sword16* r, const sword32* c, int use16)
{
    int ret = SAVE_VECTOR_REGISTERS2();

    if (ret == 0) {
    #ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
        if (use16 == MLDSA_NTT16_AVX512) {
            wc_mldsa_ntt16_avx512(r, c);
        }
        else
    #endif
        {
            (void)use16;
            wc_mldsa_ntt16_avx2(r, c);
        }
        RESTORE_VECTOR_REGISTERS();
    }
    return ret;
}

/* Transform polynomial i of a vector with small coefficients to the 16-bit
 * NTT domain, its 16-bit form left in the first half of its space.
 *
 * With AVX-512 the polynomials are transformed in pairs, for the cost of one:
 * for an even i polynomial i + 1 is transformed too, so for an odd i it is
 * already done.
 *
 * @param [in, out] r      Polynomial i of the vector.
 * @param [in]      i      Index of the polynomial in the vector.
 * @param [in]      n      Number of polynomials in the vector.
 * @param [in]      use16  Functions to use: MLDSA_NTT16_AVX2/AVX512.
 * @return  0 on success.
 */
static int mldsa_vec_ntt16(sword32* r, byte i, byte n, int use16)
{
    int ret = 0;

#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
    if (use16 == MLDSA_NTT16_AVX512) {
        if ((i & 1) == 0) {
            ret = SAVE_VECTOR_REGISTERS2();
            if (ret == 0) {
                if (i + 1 < n) {
                    wc_mldsa_ntt16_x2_avx512((sword16*)r, r,
                        (sword16*)(r + MLDSA_N), r + MLDSA_N);
                }
                else {
                    wc_mldsa_ntt16_avx512((sword16*)r, r);
                }
                RESTORE_VECTOR_REGISTERS();
            }
        }
    }
    else
#endif
    {
        (void)i;
        (void)n;
        ret = mldsa_ntt16((sword16*)r, r, use16);
    }
    return ret;
}

/* Multiply in the 16-bit NTT domain and transform back: r[i] = c * s[i].
 *
 * With AVX-512 the products are calculated in pairs, for the cost of one: for
 * an even i the product for i + 1 is calculated too, so for an odd i it is
 * already there.
 *
 * @param [out] r      Vector of products, centered, with 32-bit coefficients.
 * @param [in]  c      Challenge polynomial in the 16-bit NTT domain.
 * @param [in]  s      Vector in the 16-bit NTT domain (first halves).
 * @param [in]  i      Index of the product wanted.
 * @param [in]  n      Number of polynomials in the vectors.
 * @param [in]  use16  Functions to use: MLDSA_NTT16_AVX2/AVX512.
 * @return  0 on success.
 */
static int mldsa_vec_mul_invntt16(sword32* r, const sword16* c,
    const sword32* s, byte i, byte n, int use16)
{
    int ret = 0;

#ifdef WOLFSSL_MLDSA_HAVE_INTEL_AVX512
    if (use16 == MLDSA_NTT16_AVX512) {
        if ((i & 1) == 0) {
            ret = SAVE_VECTOR_REGISTERS2();
            if (ret == 0) {
                if (i + 1 < n) {
                    wc_mldsa_mul_invntt16_x2_avx512(r + i * MLDSA_N,
                        r + (i + 1) * MLDSA_N, c,
                        (const sword16*)(s + i * MLDSA_N),
                        (const sword16*)(s + (i + 1) * MLDSA_N));
                }
                else {
                    wc_mldsa_mul_invntt16_avx512(r + i * MLDSA_N, c,
                        (const sword16*)(s + i * MLDSA_N));
                }
                RESTORE_VECTOR_REGISTERS();
            }
        }
    }
    else
#endif
    {
        (void)n;
        (void)use16;
        ret = SAVE_VECTOR_REGISTERS2();
        if (ret == 0) {
            wc_mldsa_mul_invntt16_avx2(r + i * MLDSA_N, c,
                (const sword16*)(s + i * MLDSA_N));
            RESTORE_VECTOR_REGISTERS();
        }
    }
    return ret;
}
#elif defined(MLDSA_RISCV_VECTOR) && \
    !defined(WC_MLDSA_RISCV_NO_SIGN_NTT16) && \
    !defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM) && !defined(WOLFSSL_MLDSA_NO_SIGN)
/* Sign with c*s1 and c*s2 calculated by a 16-bit NTT modulo 769: the ML-KEM
 * vector NTT generated for that modulus, 16 coefficients an instruction. See
 * the x86 version above for why the product modulo 769, centered, is the
 * product itself. */
#define WC_MLDSA_SIGN_NTT16

/* Whether to sign with the 16-bit NTT: always, with the vector extension.
 *
 * @return  1.
 */
static WC_INLINE int mldsa_sign_ntt16(void)
{
    return 1;
}

/* Transform the challenge polynomial to the 16-bit NTT domain.
 *
 * @param [out] r      c in the 16-bit NTT domain. May be c.
 * @param [in]  c      Challenge polynomial.
 * @param [in]  use16  Unused.
 * @return  0 on success.
 */
static int mldsa_ntt16(sword16* r, const sword32* c, int use16)
{
    int ret = SAVE_VECTOR_REGISTERS2();

    (void)use16;
    if (ret == 0) {
        mldsa_riscv64_ntt16_pack(r, c);
        mldsa_riscv64_ntt16_ntt(r);
        RESTORE_VECTOR_REGISTERS();
    }
    return ret;
}

/* Transform polynomial i of a vector with small coefficients to the 16-bit
 * NTT domain, its 16-bit form left in the first half of its space.
 *
 * @param [in, out] r      Polynomial i of the vector.
 * @param [in]      i      Unused.
 * @param [in]      n      Unused.
 * @param [in]      use16  Unused.
 * @return  0 on success.
 */
static int mldsa_vec_ntt16(sword32* r, byte i, byte n, int use16)
{
    (void)i;
    (void)n;
    return mldsa_ntt16((sword16*)r, r, use16);
}

/* Multiply in the 16-bit NTT domain and transform back: r[i] = c * s[i].
 *
 * The 16-bit product is formed in the second half of polynomial i of r, then
 * centered and widened into the whole of it.
 *
 * @param [out] r      Vector of products, centered, with 32-bit coefficients.
 * @param [in]  c      Challenge polynomial in the 16-bit NTT domain.
 * @param [in]  s      Vector in the 16-bit NTT domain (first halves).
 * @param [in]  i      Index of the product wanted.
 * @param [in]  n      Unused.
 * @param [in]  use16  Unused.
 * @return  0 on success.
 */
static int mldsa_vec_mul_invntt16(sword32* r, const sword16* c,
    const sword32* s, byte i, byte n, int use16)
{
    int ret = SAVE_VECTOR_REGISTERS2();

    (void)n;
    (void)use16;
    if (ret == 0) {
        sword32* ri = r + i * MLDSA_N;
        sword16* p = (sword16*)ri + MLDSA_N;

        mldsa_riscv64_ntt16_basemul(p, c, (const sword16*)(s + i * MLDSA_N));
        mldsa_riscv64_ntt16_invntt(p);
        mldsa_riscv64_ntt16_widen(ri, p);
        RESTORE_VECTOR_REGISTERS();
    }
    return ret;
}
#endif

#ifndef MLDSA_SIGN_SMALL_MOD
/* Number-Theoretic Transform of private key vectors s1 and s2, which have
 * small coefficients.
 *
 * With ntt16, each polynomial is transformed modulo 769 instead, its 16-bit
 * form left in the first half of its space.
 *
 * @param [in, out]  r      Vector of polynomials to transform.
 * @param [in]       l      Dimension of polynomial.
 * @param [in]       ntt16  16-bit NTT functions to use (MLDSA_NTT16_*), or 0
 *                          for the 32-bit NTT.
 * @return  0 on success.
 */
static int mldsa_vec_ntt_priv(sword32* r, byte l, int ntt16)
{
    int ret = 0;
    unsigned int i;

    for (i = 0; (ret == 0) && (i < l); i++) {
    #ifdef WC_MLDSA_SIGN_NTT16
        if (ntt16) {
            ret = mldsa_vec_ntt16(r, (byte)i, l, ntt16);
        }
        else
    #endif
        {
            ret = mldsa_ntt_small(r);
        }
        r += MLDSA_N;
    }
    (void)ntt16;
    return ret;
}
#endif /* !MLDSA_SIGN_SMALL_MOD */

/* Decode, from private key, and NTT private key vectors s1, s2, and t0.
 *
 * FIPS 204 Section 5.2, Algorithm 2 ML-DSA.Sign(sk, M, ctx)
 *   1: (rho, K, tr, s1, s2, t0) <- skDecode(sk)
 *   2: s1_circum <- NTT(s1)
 *   3: s2_circum <- NTT(s2)
 *   4: t0_circum <- NTT(t0)
 *
 * @param [in, out] key  ML-DSA key.
 * @param [out]     s1   Vector of polynomials s1.
 * @param [out]     s2   Vector of polynomials s2.
 * @param [out]     t0   Vector of polynomials t0.
 * @param [in]      ntt16  Put s1 and s2 in the 16-bit NTT domain with these
 *                         functions (MLDSA_NTT16_*), or 0 for the 32-bit one.
 */
static int mldsa_make_priv_vecs(wc_MlDsaKey* key, sword32* s1,
    sword32* s2, sword32* t0, int ntt16)
{
    int ret = 0;
    const wc_MlDsaParams* params = key->params;
    const byte* pubSeed = key->k;
    const byte* k = pubSeed + MLDSA_PUB_SEED_SZ;
    const byte* tr = k + MLDSA_K_SZ;
    const byte* s1p = tr + MLDSA_TR_SZ;
    const byte* s2p = s1p + params->s1EncSz;
    const byte* t0p = s2p + params->s2EncSz;

    /* Step 1: Decode s1, s2, t0. */
    if (ret == 0) {
        ret = mldsa_vec_decode_eta_bits(s1p, params->eta, s1, params->l);
    }
    if (ret == 0) {
        ret = mldsa_vec_decode_eta_bits(s2p, params->eta, s2, params->k);
    }
    if (ret == 0) {
        ret = mldsa_vec_decode_t0(t0p, params->k, t0);
    }

#ifdef MLDSA_SIGN_SMALL_MOD
    /* Steps 2-3: s1 and s2 are only ever multiplied by c, which is done
     * modulo 769: transform them in place into that domain, each polynomial
     * becoming 256 sword16 in the first half of its space. */
    if (ret == 0) {
        unsigned int i;

        for (i = 0; i < params->l; i++) {
            mldsa_small_ntt_arm32((sword16*)(s1 + i * MLDSA_N),
                s1 + i * MLDSA_N);
        }
        for (i = 0; i < params->k; i++) {
            mldsa_small_ntt_arm32((sword16*)(s2 + i * MLDSA_N),
                s2 + i * MLDSA_N);
        }
    }
    /* Only the x86 16-bit NTT is chosen by ntt16. */
    (void)ntt16;
#else
    /* Step 2: NTT s1. */
    if (ret == 0) {
        ret = mldsa_vec_ntt_priv(s1, params->l, ntt16);
    }
    /* Step 3: NTT s2. */
    if (ret == 0) {
        ret = mldsa_vec_ntt_priv(s2, params->k, ntt16);
    }
#endif
    /* Step 4: NTT t0. */
    if (ret == 0) {
        ret = mldsa_vec_ntt(t0, params->k);
    }

#ifdef WC_MLDSA_CACHE_PRIV_VECTORS
    if (ret == 0) {
        /* Private key vectors have been created. */
        key->privVecsSet = 1;
    }
#endif
    return ret;
}
#endif

/* Sign a message with the key and a seed.
 *
 * FIPS 204 Section 5.2, Algorithm 2 ML-DSA.Sign(sk, M, ctx)
 *   ...
 *  10: M' <- ByyesToBits(IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) ||
 *                        ctx) || M
 *   ...
 *
 * FIPS 204 Section 5.2, Algorithm 2 ML-DSA.Sign(sk, M, ctx)
 *   1: (rho, K, tr, s1, s2, t0) <- skDecode(sk)
 *   2: s1_circum <- NTT(s1)
 *   3: s2_circum <- NTT(s2)
 *   4: t0_circum <- NTT(t0)
 *   5: A_circum <- ExpandA(rho)
 *   6: mu <- H(tr||M, 512)
 *   7: rnd <- {0,1}256
 *   8: rho' <- H(K||rnd||mu, 512)
 *   9: kappa <- 0
 *  10: (z, h) <- falsam
 *  11: while (z, h) = falsam do
 *  12:    y <- ExpandMask(rho', kappa)
 *  13:    w <- NTT-1(A_circum o NTT(y))
 *  14:    w1 <- HighBits(w)
 *  15:    c_tilde E {0,1}2*lambda <- H(mu|w1Encode(w1), 2 * lambda)
 *  16:    (c1_tilde, c2_tilde) E {0,1}256 x {0,1}2*lambda-256 <- c_tilde
 *  17:     c < SampleInBall(c1_tilde)
 *  18:     c_circum <- NTT(c)
 *  19:     <<cs1>> <- NTT-1(c_circum o s1_circum)
 *  20:     <<cs2>> <- NTT-1(c_circum o s2_circum)
 *  21:     z <- y + <<cs1>>
 *  22:     r0 <- LowBits(w - <<cs2>>
 *  23:     if ||z||inf >= GAMMA1 - BETA or ||r0||inf GAMMA2 - BETA then
 *                                                             (z, h) <- falsam
 *  24:     else
 *  25:         <<ct0>> <- NTT-1(c_circum o t0_circum)
 *  26:         h < MakeHint(-<<ct0>>, w - <<sc2>> + <<ct0>>)
 *  27:         if (||<<ct>>||inf >= GAMMMA1 or
 *                 the number of 1's in h is greater than OMEGA, then
 *                                                             (z, h) <- falsam
 *  28:         end if
 *  29:     end if
 *  30:     kappa <- kappa + l
 *  31: end while
 *  32: sigma <- sigEncode(c_tilde, z mod +/- q, h)
 *  33: return sigma
 *
 * @param [in, out] key     ML-DSA key.
 * @param [in]      seedMu  Random seed || mu.
 * @param [out]     sig     Buffer to hold signature.
 * @param [in, out] sigLen  On in, length of buffer in bytes.
 *                          On out, the length of the signature in bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when context length is greater than 255.
 * @return  BUFFER_E when the signature buffer is too small.
 * @return  MEMORY_E when memory allocation fails.
 * @return  Other negative when an error occurs.
 */
static int mldsa_sign_with_seed_mu(wc_MlDsaKey* key,
    const byte* seedMu, byte* sig, word32 *sigLen)
{
#ifndef WOLFSSL_MLDSA_SIGN_SMALL_MEM
    int ret = 0;
    const wc_MlDsaParams* params = key->params;
    const byte* pub_seed = key->k;
    const byte* k = pub_seed + MLDSA_PUB_SEED_SZ;
    const byte* mu = seedMu + MLDSA_RND_SZ;
    sword32* a = NULL;
    sword32* s1 = NULL;
    sword32* s2 = NULL;
    sword32* t0 = NULL;
    sword32* y = NULL;
    sword32* w0 = NULL;
    sword32* w1 = NULL;
    sword32* c = NULL;
    sword32* z = NULL;
    sword32* ct0 = NULL;
#ifdef WC_MLDSA_SIGN_NTT16
    /* c in the 16-bit NTT domain, when used. */
    sword16* c16 = NULL;
    int use16 = mldsa_sign_ntt16();
#else
    const int use16 = 0;
#endif
#ifdef MLDSA_SIGN_SMALL_MOD
    /* c in the small-modulus domain, and with its odd coefficients
     * premultiplied, and a product's workspace: 256 sword16 each. */
    sword16* c16 = NULL;
    sword16* cp16 = NULL;
    sword16* t16 = NULL;
#endif
    byte priv_rand_seed[MLDSA_Y_SEED_SZ];
    byte* h = sig + params->lambda / 4 + params->zEncSz;
    unsigned int allocSz = 0;
    unsigned int rejSz = 0;
#ifdef WC_MLDSA_FAULT_HARDEN
   sword32* y_check;
#endif
#ifdef MLDSA_RISCV_SIGN_SPEC
    /* The next attempt's mask, made with this attempt's commitment. */
    sword32* yNext = NULL;
    int spec = 0;
    int haveNext = 0;
#endif

    /* priv_rand_seed will hold the secret signing seed (rho'') derived below;
     * baseline-zero and register it up front (single-exit function) so any
     * later exit before the ForceZero is covered. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    XMEMSET(priv_rand_seed, 0, sizeof(priv_rand_seed));
    wc_MemZero_Add("mldsa sign priv_rand_seed", priv_rand_seed,
        sizeof(priv_rand_seed));
#endif
    /* Check the signature buffer isn't too small. */
    if (*sigLen < params->sigSz) {
        ret = BUFFER_E;
    }
    if (ret == 0) {
        /* Return the size of the signature. */
        *sigLen = params->sigSz;
    }

    /* Allocate memory for large intermediates. */
#ifdef WC_MLDSA_CACHE_MATRIX_A
#ifndef WC_MLDSA_FIXED_ARRAY
    if ((ret == 0) && (key->a == NULL)
#ifdef WOLFSSL_MLDSA_VERIFY_PRECOMP_A
            && (aPre == NULL)
#endif
            ) {
        key->a = (sword32*)XMALLOC((size_t)params->aSz, key->heap,
            DYNAMIC_TYPE_MLDSA);
        if (key->a == NULL) {
            ret = MEMORY_E;
        }
        else {
            XMEMSET(key->a, 0, (size_t)params->aSz);
        }
    }
#endif
    if (ret == 0) {
        a = key->a;
    }
#endif
#ifdef WC_MLDSA_CACHE_PRIV_VECTORS
#ifndef WC_MLDSA_FIXED_ARRAY
    if ((ret == 0) && (key->s1 == NULL)) {
        key->s1 = (sword32*)XMALLOC(params->aSz, key->heap,
            DYNAMIC_TYPE_MLDSA);
        if (key->s1 == NULL) {
            ret = MEMORY_E;
        }
        else {
            XMEMSET(key->s1, 0, params->aSz);
            key->s2 = key->s1  + params->s1Sz / sizeof(*s1);
            key->t0 = key->s2  + params->s2Sz / sizeof(*s2);
        }
    }
#endif
    if (ret == 0) {
        s1 = key->s1;
        s2 = key->s2;
        t0 = key->t0;
    }
#endif
    if (ret == 0) {
        /* y-l, w0-k, w1-k, c-1, z-l, ct0-k */
        allocSz = (unsigned int)params->s1Sz + params->s2Sz + params->s2Sz +
            (unsigned int)MLDSA_POLY_SIZE + params->s1Sz + params->s2Sz;
#ifdef WC_MLDSA_SIGN_NTT16
        /* c16 */
        allocSz += (unsigned int)(MLDSA_N * sizeof(sword16));
#endif
#ifdef MLDSA_SIGN_SMALL_MOD
        /* c16, cp16, t16: a candidate's c and c*s, so wiped with it. */
        allocSz += 3U * MLDSA_N * (unsigned int)sizeof(sword16);
#endif
        rejSz = allocSz;
#ifndef WC_MLDSA_CACHE_PRIV_VECTORS
        /* s1-l, s2-k, t0-k */
        allocSz += (unsigned int)params->s1Sz + params->s2Sz + params->s2Sz;
#endif
#ifndef WC_MLDSA_CACHE_MATRIX_A
        /* A - last, as the final wipe leaves it out. */
        allocSz += params->aSz;
#endif
#ifdef MLDSA_RISCV_SIGN_SPEC
        /* The fused path makes both the mask and the commitment hash in
         * software: only when neither would go to a device. */
        spec = mldsa_riscv64_sign_spec(params->l) &&
            MLDSA_XOF_SW_ONLY(&key->shake) &&
            MLDSA_SHAKE_SW_ONLY(&key->shake);
        if (spec) {
            /* Next y-l, at the end. */
            allocSz += (unsigned int)params->s1Sz;
        }
#endif
        y = (sword32*)XMALLOC(allocSz, key->heap, DYNAMIC_TYPE_MLDSA);
        if (y == NULL) {
            ret = MEMORY_E;
        }
        else {
        #ifdef WC_MLDSA_FAULT_HARDEN
            y_check = y;
        #endif
            w0  = y   + params->s1Sz / sizeof(*y);
            w1  = w0  + params->s2Sz / sizeof(*w0);
            c   = w1  + params->s2Sz / sizeof(*w1);
            z   = c   + MLDSA_N;
            ct0 = z   + params->s1Sz / sizeof(*z);
#ifdef WC_MLDSA_SIGN_NTT16
            c16 = (sword16*)(ct0 + params->s2Sz / sizeof(*ct0));
#endif
#ifdef MLDSA_SIGN_SMALL_MOD
            c16 = (sword16*)(ct0 + params->s2Sz / sizeof(*ct0));
            cp16 = c16 + MLDSA_N;
            t16 = cp16 + MLDSA_N;
#endif
#ifndef WC_MLDSA_CACHE_PRIV_VECTORS
            /* The private vectors follow the candidate's buffers. */
            s1  = (sword32*)((byte*)y + rejSz);
            s2  = s1  + params->s1Sz / sizeof(*s1);
            t0  = s2  + params->s2Sz / sizeof(*s2);
#endif
#ifndef WC_MLDSA_CACHE_MATRIX_A
            a   = t0  + params->s2Sz / sizeof(*s2);
#endif
#ifdef MLDSA_RISCV_SIGN_SPEC
            if (spec) {
                yNext = (sword32*)((byte*)y + allocSz - params->s1Sz);
            }
#endif
        }
    }

    if (ret == 0) {
#ifdef WC_MLDSA_CACHE_PRIV_VECTORS
        /* Check that we haven't already cached the private vectors. */
        if (!key->privVecsSet)
#endif
        {
            /* Steps 1-4: Decode and NTT vectors s1, s2, and t0. */
            ret = mldsa_make_priv_vecs(key, s1, s2, t0, use16);
        }

#ifdef WC_MLDSA_CACHE_MATRIX_A
        /* Use the cached matrix A only if it is the private key's. */
        if ((ret == 0) && ((!key->aSet) ||
                (XMEMCMP(key->aRho, pub_seed, MLDSA_PUB_SEED_SZ) != 0)))
#else
        if (ret == 0)
#endif
        {
            /* Step 5: Create the matrix A from the public seed. */
            ret = mldsa_expand_a(&key->shake, pub_seed, params->k,
                params->l, a, key->heap);
#ifdef WC_MLDSA_CACHE_MATRIX_A
            XMEMCPY(key->aRho, pub_seed, MLDSA_PUB_SEED_SZ);
            key->aSet = (ret == 0);
#endif
        }
    }
    if (ret == 0) {
        /* Step 9: Compute private random using hash. */
        ret = mldsa_hash256(&key->shake, k, MLDSA_K_SZ, seedMu,
            MLDSA_RND_SZ + MLDSA_MU_SZ, priv_rand_seed,
            MLDSA_PRIV_RAND_SEED_SZ);
    }
    if (ret == 0) {
        word16 kappa = 0;
        int valid = 0;

        /* Step 11: Start rejection sampling loop */
        do {
            WC_DECLARE_VAR(w1e, byte, MLDSA_MAX_W1_ENC_SZ, 0);
            sword32* w = w1;
            sword32* y_ntt = z;
            sword32* cs2 = ct0;
            byte* commit = sig;

            /* Step 12: Compute vector y from private random seed and kappa. */
        #ifdef MLDSA_RISCV_SIGN_SPEC
            if (haveNext) {
                /* Made by the previous attempt with its commitment. */
                XMEMCPY(y, yNext, params->s1Sz);
                haveNext = 0;
            }
            else
        #endif
            {
                ret = mldsa_vec_expand_mask(&key->shake, priv_rand_seed, kappa,
                    params->gamma1_bits, y, params->l, key->heap);
            }
            if (ret != 0) {
                break;
            }
        #ifdef WOLFSSL_MLDSA_SIGN_CHECK_Y
            if (ret == 0) {
                ret = mldsa_vec_check_low(y, params->l,
                    ((sword32)1 << params->gamma1_bits) - params->beta,
                    &valid);
            }
            if ((ret == 0) && valid)
        #endif
            {
                /* Step 13: NTT-1(A o NTT(y)) */
                XMEMCPY(y_ntt, y, params->s1Sz);
            #ifdef WC_MLDSA_FAULT_HARDEN
                if (y_check != y) {
                    valid = 0;
                    ret = BAD_COND_E;
                }
            #endif
                if (ret == 0) {
                    ret = mldsa_vec_ntt_full(y_ntt, params->l);
                }
                if (ret == 0) {
                    ret = mldsa_matrix_mul(w, a, y_ntt, params->k, params->l);
                }
            #ifdef WOLFSSL_MLDSA_SMALL
                if (ret == 0) {
                    ret = mldsa_vec_red(w, params->k);
                }
            #endif
                if (ret == 0) {
                    ret = mldsa_vec_invntt_full(w, params->k);
                }
                /* Step 14, Step 22: Make values positive and decompose. */
                if (ret == 0) {
                    ret = mldsa_vec_make_pos(w, params->k);
                }
                if (ret == 0) {
                    ret = mldsa_vec_decompose(w, params->k, params->gamma2, w0,
                        w1);
                }
        #ifdef WOLFSSL_MLDSA_SIGN_CHECK_W0
                if (ret == 0) {
                    ret = mldsa_vec_check_low(w0, params->k,
                        params->gamma2 - params->beta, &valid);
                }
            }
            if ((ret == 0) && valid) {
        #endif
                /* Step 15: Encode w1. */
                WC_ALLOC_VAR_EX(w1e, byte, MLDSA_MAX_W1_ENC_SZ, key->heap,
                    DYNAMIC_TYPE_MLDSA, ret=MEMORY_E);
                if (WC_VAR_OK(w1e))
                {
                #ifdef WOLFSSL_CHECK_MEM_ZERO
                    wc_MemZero_Add("mldsa sign w1e", w1e, MLDSA_MAX_W1_ENC_SZ);
                #endif
                    if (ret == 0) {
                        ret = mldsa_vec_encode_w1(w1, params->k,
                            params->gamma2, w1e);
                    }
                #ifdef MLDSA_RISCV_SIGN_SPEC
                    if ((ret == 0) && spec) {
                        /* Step 15, Step 32: as below, with the next
                         * attempt's y (Step 12) generated alongside. */
                        ret = SAVE_VECTOR_REGISTERS2();
                        if (ret == 0) {
                            ret = wc_mldsa_gen_y_commit_riscv64(yNext,
                                priv_rand_seed, (word16)(kappa + params->l),
                                params->gamma1_bits, params->l, mu, w1e,
                                params->w1EncSz, commit, params->lambda / 4,
                                key->heap);
                            RESTORE_VECTOR_REGISTERS();
                        }
                        haveNext = (ret == 0);
                    }
                    else
                #endif
                    if (ret == 0) {
                        /* Step 15: Hash mu and encoded w1.
                         * Step 32: Hash is stored in signature. */
                        ret = mldsa_hash256(&key->shake, mu, MLDSA_MU_SZ,
                            w1e, params->w1EncSz, commit, params->lambda / 4);
                    }
                }
                if (ret == 0) {
                    /* Step 17: Compute c from first 256 bits of commit. */
                    ret = mldsa_sample_in_ball(params->level, &key->shake,
                        commit, params->lambda / 4, params->tau, c, key->heap);
                }
                if (ret == 0) {
                    sword32 hi;
                    byte i;

                    valid = 1;
                    /* Step 18: NTT(c). With the 16-bit NTT, c is kept for the
                     * 32-bit NTT needed by ct0. */
                #if defined(MLDSA_SIGN_SMALL_MOD)
                    /* In the small-modulus domain for c*s1 and c*s2. The
                     * mod q NTT is only needed for c*t0. */
                    mldsa_small_ntt_arm32(c16, c);
                    mldsa_small_prep_arm32(cp16, c16);
                #else
                #ifdef WC_MLDSA_SIGN_NTT16
                    if (use16) {
                        ret = mldsa_ntt16(c16, c, use16);
                    }
                    else
                #endif
                    {
                        ret = mldsa_ntt_small(c);
                    }
                #endif
                    hi = params->gamma2 - params->beta;
                    for (i = 0; (ret == 0) && valid && (i < params->k); i++) {
                        /* Step 20: cs2 = NTT-1(c o s2) */
                    #if defined(MLDSA_SIGN_SMALL_MOD)
                        mldsa_small_mul_invntt(cs2 + i * MLDSA_N, c16, cp16,
                            s2 + i * MLDSA_N, t16);
                    #else
                    #ifdef WC_MLDSA_SIGN_NTT16
                        if (use16) {
                            ret = mldsa_vec_mul_invntt16(cs2, c16, s2, i,
                                params->k, use16);
                        }
                        else
                    #endif
                        {
                            ret = mldsa_mul_invntt(cs2 + i * MLDSA_N, c,
                                s2 + i * MLDSA_N);
                        }
                    #endif
                        /* Step 22: w0 - cs2 */
                        if (ret == 0) {
                            ret = mldsa_sub(w0 + i * MLDSA_N,
                                cs2 + i * MLDSA_N);
                        }
                        /* Step 23: Check w0 - cs2 has low enough values. */
                        if (ret == 0) {
                            ret = mldsa_vec_check_low(w0 + i * MLDSA_N, 1, hi,
                                &valid);
                        }
                    }
                    hi = ((sword32)1 << params->gamma1_bits) - params->beta;
                    for (i = 0; (ret == 0) && valid && (i < params->l); i++) {
                        /* Step 19: cs1 = NTT-1(c o s1) */
                    #if defined(MLDSA_SIGN_SMALL_MOD)
                        mldsa_small_mul_invntt(z + i * MLDSA_N, c16, cp16,
                            s1 + i * MLDSA_N, t16);
                    #else
                    #ifdef WC_MLDSA_SIGN_NTT16
                        if (use16) {
                            ret = mldsa_vec_mul_invntt16(z, c16, s1, i,
                                params->l, use16);
                        }
                        else
                    #endif
                        {
                            ret = mldsa_mul_invntt(z + i * MLDSA_N, c,
                                s1 + i * MLDSA_N);
                        }
                    #endif
                        /* Step 21: z = y + cs1 */
                        if (ret == 0) {
                            ret = mldsa_add(z + i * MLDSA_N, y + i * MLDSA_N);
                        }
                        if (ret == 0) {
                            ret = mldsa_poly_red(z + i * MLDSA_N);
                        }
                        /* Step 23: Check z has low enough values. */
                        if (ret == 0) {
                            ret = mldsa_vec_check_low(z + i * MLDSA_N, 1, hi,
                                &valid);
                        }
                    }
                #ifdef MLDSA_SIGN_SMALL_MOD
                    /* Step 18: NTT(c), mod q, for c*t0. */
                    if ((ret == 0) && valid) {
                        ret = mldsa_ntt_small(c);
                    }
                #endif
                    if ((ret == 0) && valid) {
                        hi = params->gamma2;
                    #ifdef WC_MLDSA_SIGN_NTT16
                        if (use16) {
                            /* Step 18: NTT(c), 32-bit, for ct0. */
                            ret = mldsa_ntt_small(c);
                        }
                    #endif
                        /* Unlike z and w0-cs2, ct0 carries no uniform mask, so
                         * the index of a failing polynomial depends on t0.
                         * Check them all. */
                        for (i = 0; (ret == 0) && (i < params->k); i++) {
                            int ct0Valid = 0;

                            /* Step 25: ct0 = NTT-1(c o t0) */
                            ret = mldsa_mul_invntt(ct0 + i * MLDSA_N, c,
                                t0 + i * MLDSA_N);
                            /* Step 27: Check ct0 has low enough values. */
                            if (ret == 0) {
                                ret = mldsa_vec_check_low(ct0 + i * MLDSA_N, 1,
                                    hi, &ct0Valid);
                            }
                            valid &= ct0Valid;
                        }
                    }
                    if ((ret == 0) && valid) {
                        /* Step 26: ct0 = ct0 + w0 */
                        ret = mldsa_vec_add(ct0, w0, params->k);
                        if (ret == 0) {
                            ret = mldsa_vec_red(ct0, params->k);
                        }
                        /* Step 26, 27: Make hint from ct0 and w1 and check
                         * number of hints is valid.
                         * Step 32: h is encoded into signature.
                         */
                        if (ret == 0) {
                            ret = mldsa_make_hint(ct0, w1, params->k,
                                params->gamma2, params->omega, h, &valid);
                        }
                    }
                }

                if (WC_VAR_OK(w1e)) {
                    ForceZero(w1e, MLDSA_MAX_W1_ENC_SZ);
                #ifdef WOLFSSL_CHECK_MEM_ZERO
                    wc_MemZero_Check(w1e, MLDSA_MAX_W1_ENC_SZ);
                #endif
                }
                WC_FREE_VAR_EX(w1e, key->heap, DYNAMIC_TYPE_MLDSA);
            }

            if (!valid) {
                /* Wipe the rejected candidate rather than overwrite it. */
                ForceZero(y, rejSz);
                ForceZero(sig, params->sigSz);
                /* Too many attempts - something wrong with implementation. */
                if ((kappa > (word16)(kappa + params->l))) {
                    ret = BAD_COND_E;
                }

                /* Step 30: increment value to append to seed to unique value.
                 */
                kappa = (word16)(kappa + params->l);
            }
        }
        /* Step 11: Check we have a valid signature. */
        while ((ret == 0) && (!valid));
        if (ret != 0) {
            /* sig holds a rejected candidate (ISO/IEC 19790:2012 7.9.7). */
            ForceZero(sig, params->sigSz);
        }
    }
    if (ret == 0) {
        byte* ze = sig + params->lambda / 4;
        /* Step 32: Encode z into signature.
         * Commit (c) and h already encoded into signature. */
        ret = mldsa_vec_encode_gamma1(z, params->l, params->gamma1_bits, ze);
    }

    if ((ret != 0) && (*sigLen == params->sigSz)) {
        /* FIPS 204 3.6.3: a failed sign leaves no part of a signature. */
        ForceZero(sig, params->sigSz);
    }
    ForceZero(priv_rand_seed, sizeof(priv_rand_seed));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(priv_rand_seed, sizeof(priv_rand_seed));
#endif
    if (y != NULL) {
        word32 zeroSz = allocSz;
#ifndef WC_MLDSA_CACHE_MATRIX_A
        /* The public matrix A is appended at the end of the buffer and is
         * expanded from the public seed - it need not be zeroized. The
         * preceding vectors (y, w0, s1, s2, t0, ...) are secret dependent. */
        zeroSz -= (word32)params->aSz;
#endif
#ifdef MLDSA_RISCV_SIGN_SPEC
        if (yNext != NULL) {
            /* The unused next mask follows A. */
            zeroSz -= (word32)params->s1Sz;
            ForceZero(yNext, params->s1Sz);
        }
#endif
        ForceZero(y, zeroSz);
    }
    XFREE(y, key->heap, DYNAMIC_TYPE_MLDSA);
    if (ret != 0) {
        mldsa_shake_wipe(&key->shake);
    }
    return ret;
#elif !defined(WOLFSSL_MLDSA_SIGN_SMALLEST_MEM)
    int ret = 0;
    const wc_MlDsaParams* params = key->params;
    const byte* pub_seed = key->k;
    const byte* k = pub_seed + MLDSA_PUB_SEED_SZ;
#ifndef WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC
    const byte* tr = k + MLDSA_K_SZ;
    const byte* s1p = tr + MLDSA_TR_SZ;
    const byte* s2p = s1p + params->s1EncSz;
    const byte* t0p = s2p + params->s2EncSz;
#endif
    const byte* mu = seedMu + MLDSA_RND_SZ;
#ifdef WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A
    sword32* a = NULL;
#endif
    sword32* s1 = NULL;
    sword32* s2 = NULL;
    sword32* t0 = NULL;
    sword32* y = NULL;
    sword32* y_ntt = NULL;
    sword32* w = NULL;
    sword32* c = NULL;
    sword32* z = NULL;
    sword32* ct0 = NULL;
    byte* blocks = NULL;
#if defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A) || \
    defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC)
    /* Start of the pre-calculated data a rejected attempt keeps. */
    byte* keep = NULL;
#endif
    byte priv_rand_seed[MLDSA_Y_SEED_SZ];
    byte* h = sig + params->lambda / 4 + params->zEncSz;
    unsigned int allocSz = 0;
    /* Bytes of encoded w1 per polynomial. */
    unsigned int w1Stride = (unsigned int)params->w1EncSz / params->k;
#ifdef WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A
    byte maxK = (byte)min(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A,
        params->k);
#endif
#ifdef WC_MLDSA_FAULT_HARDEN
    sword32* y_check;
#endif

    /* priv_rand_seed will hold the secret signing seed (rho'') derived below;
     * baseline-zero and register it up front (single-exit function) so any
     * later exit before the ForceZero is covered. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    XMEMSET(priv_rand_seed, 0, sizeof(priv_rand_seed));
    wc_MemZero_Add("mldsa sign priv_rand_seed", priv_rand_seed,
        sizeof(priv_rand_seed));
#endif
#ifdef WC_MLDSA_NONBLOCK
    /* Resume only the sign of this rnd||mu into this buffer. */
    if (mldsa_nb_begin(key, MLDSA_NB_OP_SIGN, seedMu, 0,
            MLDSA_RND_SZ + MLDSA_MU_SZ, sig) == 1) {
        WOLFSSL_MSG("ML-DSA non-blocking sign starting");
    } else {
        WOLFSSL_MSG("ML-DSA non-blocking sign resuming or unset");
    }
#endif
    /* Check the signature buffer isn't too small. */
    if (*sigLen < params->sigSz) {
        ret = BUFFER_E;
    }
    if (ret == 0) {
        /* Return the size of the signature. */
        *sigLen = params->sigSz;
    }

    /* Allocate memory for large intermediates. */
    if (ret == 0) {
        /* y-l, w-k, c-1, z-1. w accumulates a column at a time and A is
         * sampled straight into it; the sampling blocks share c. */
        allocSz  = (unsigned int)params->s1Sz + params->s2Sz +
                   2U * (unsigned int)MLDSA_POLY_SIZE;
    #ifdef WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC
        /* blocks, s1-l, s2-k, t0-k */
        allocSz += (unsigned int)MLDSA_GEN_A_BLOCK_BYTES +
                   (unsigned int)params->s1Sz + params->s2Sz + params->s2Sz;
    #elif defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A)
        /* y_ntt-l, blocks, pre-calculated rows of A */
        allocSz += (unsigned int)params->s1Sz +
                   (unsigned int)MLDSA_GEN_A_BLOCK_BYTES +
                   (unsigned int)maxK * params->l *
                   (unsigned int)MLDSA_POLY_SIZE;
    #endif
    #ifdef WC_MLDSA_NONBLOCK
        if ((key->nb != NULL) && (key->nb->work != NULL)) {
            /* Resume: reuse the working allocation from the previous call. */
            y = (sword32*)key->nb->work;
        }
        else
    #endif
        {
            y = (sword32*)XMALLOC(allocSz, key->heap, DYNAMIC_TYPE_MLDSA);
        #ifdef WC_MLDSA_NONBLOCK
            if ((y != NULL) && (key->nb != NULL)) {
                key->nb->work = y;
                key->nb->workSz = allocSz;
            }
        #endif
        }
        if (y == NULL) {
            ret = MEMORY_E;
        }
        else {
        #ifdef WC_MLDSA_FAULT_HARDEN
            y_check = y;
        #endif
            w      = y + params->s1Sz / sizeof(*y);
            c      = w + params->s2Sz / sizeof(*w);
            z      = c + MLDSA_N;
            ct0    = z;
    #if defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A)
            y_ntt  = z + MLDSA_N;
            s1     = z;
            s2     = z;
            t0     = z;
            blocks = (byte*)(y_ntt + params->s1Sz / sizeof(*y_ntt));
            a      = (sword32*)(blocks + MLDSA_GEN_A_BLOCK_BYTES);
            keep   = (byte*)a;
    #elif defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC)
            y_ntt  = z;
            blocks = (byte*)(z + MLDSA_N);
            s1     = (sword32*)(blocks + MLDSA_GEN_A_BLOCK_BYTES);
            s2     = s1 + params->s1Sz / sizeof(*s1);
            t0     = s2 + params->s2Sz / sizeof(*s2);
            keep   = (byte*)s1;
    #else
            y_ntt  = z;
            s1     = z;
            s2     = z;
            t0     = z;
            blocks = (byte*)c;
    #endif
        }
    }

    if (ret == 0
    #ifdef WC_MLDSA_NONBLOCK
        /* Resuming part way through an attempt: its y is still in the working
         * allocation, so the seed it is expanded from is not needed. */
        && ((key->nb == NULL) || (key->nb->row == 0))
    #endif
        ) {
        /* Step 9: Compute private random using hash. */
        ret = mldsa_hash256(&key->shake, k, MLDSA_K_SZ, seedMu,
            MLDSA_RND_SZ + MLDSA_MU_SZ, priv_rand_seed,
            MLDSA_PRIV_RAND_SEED_SZ);
    }
#ifdef WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC
    if (ret == 0) {
        ret = mldsa_make_priv_vecs(key, s1, s2, t0, 0);
    }
#endif
#ifdef WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A
    if (ret == 0) {
        /* Step 5: Create the matrix A from the public seed. */
        ret = mldsa_expand_a(&key->shake, pub_seed, maxK, params->l, a,
            key->heap);
    }
#endif
    if (ret == 0) {
    #ifdef WC_MLDSA_NONBLOCK
        word16 kappa = (key->nb != NULL) ? key->nb->kappa : 0;
    #else
        word16 kappa = 0;
    #endif
        int valid;

        /* Step 11: Start rejection sampling loop */
        do {
            byte aseed[MLDSA_GEN_A_SEED_SZ];
            byte* commit = sig;
            byte r;
            byte s;
            byte rStart;
            sword32 hi;
            sword32* wt;
            sword32* y_ntt_t;
        #ifdef WC_MLDSA_FAULT_HARDEN
            const sword32* yc = y;
        #endif
        #ifdef WOLFSSL_MLDSA_SIGN_CHECK_W0
            int w1Open;
        #endif

            valid = 1;
        #ifdef WC_MLDSA_NONBLOCK
            /* y is expanded once per attempt: a resume at a later column
             * finds it in the working allocation. */
            if ((key->nb == NULL) || (key->nb->row == 0))
        #endif
            {
            /* Step 12: Compute vector y from private random seed and kappa. */
            ret = mldsa_vec_expand_mask(&key->shake, priv_rand_seed, kappa,
                params->gamma1_bits, y, params->l, key->heap);
            }
            if (ret != 0) {
                break;
            }
        #ifdef WOLFSSL_MLDSA_SIGN_CHECK_Y
            if (ret == 0) {
                ret = mldsa_vec_check_low(y, params->l,
                    ((sword32)1 << params->gamma1_bits) - params->beta,
                    &valid);
            }
        #endif

        #ifdef WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A
            /* Step 13: NTT-1(A o NTT(y)) for the pre-calculated rows. */
            XMEMCPY(y_ntt, y, params->s1Sz);
            if (ret == 0) {
                ret = mldsa_vec_ntt_full(y_ntt, params->l);
            }
            if (ret == 0) {
                ret = mldsa_matrix_mul(w, a, y_ntt, maxK, params->l);
            }
        #ifdef WOLFSSL_MLDSA_SMALL
            if (ret == 0) {
                ret = mldsa_vec_red(w, maxK);
            }
        #endif
        #ifdef WOLFSSL_MLDSA_CHECK_INVNTT_BOUND
            /* Out-of-range input would overflow the inverse NTT. */
            for (r = 0; (ret == 0) && (r < maxK); r++) {
                ret = mldsa_check_invntt_bound(w + (word32)r * MLDSA_N);
            }
        #endif
            if (ret == 0) {
                ret = mldsa_vec_invntt_full(w, maxK);
            }
            /* Step 14, Step 22: Make values positive. */
            if (ret == 0) {
                ret = mldsa_vec_make_pos(w, maxK);
            }
        #endif
            /* Step 5: Create the matrix A from the public seed. */
            /* Copy the seed into a buffer that has space for s and r. */
            XMEMCPY(aseed, pub_seed, MLDSA_PUB_SEED_SZ);
        #ifdef WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A
            rStart = (byte)maxK;
            y_ntt_t = z;
        #else
            rStart = 0;
            y_ntt_t = y_ntt;
        #endif
            /* Alg 26. Step 2: Loop over second dimension of matrix.
             * A column at a time transforms each polynomial of y once. With
             * every row pre-calculated there is nothing left to stream. */
            s = 0;
        #ifdef WC_MLDSA_NONBLOCK
            /* Resume the column loop at the row saved on the last yield. */
            if (key->nb != NULL) {
                s = (byte)key->nb->row;
            #ifdef WC_MLDSA_FAULT_HARDEN
                /* The fault-check shadow of the column index resumes too. */
                yc = y + (unsigned int)s * MLDSA_N;
            #endif
            }
        #endif
            for (; (ret == 0) && valid && (rStart < params->k) &&
                    (s < params->l); s++) {
            #ifdef WC_MLDSA_FAULT_HARDEN
                if (y_check != y) {
                    valid = 0;
                    ret = BAD_COND_E;
                    break;
                }
                /* yc walks y independently of s: a fault in either the index
                 * or the pointer breaks the agreement. */
                if (yc != y + (unsigned int)s * MLDSA_N) {
                    valid = 0;
                    ret = BAD_COND_E;
                    break;
                }
            #endif
                /* Step 13: NTT(y) for this column of the matrix. */
                XMEMCPY(y_ntt_t, y + (unsigned int)s * MLDSA_N,
                    MLDSA_POLY_SIZE);
                ret = mldsa_ntt_full(y_ntt_t);
                if (ret != 0) {
                    break;
                }

                /* Put s into buffer to be hashed. */
                aseed[MLDSA_PUB_SEED_SZ + 0] = s;
                wt = w + (unsigned int)rStart * MLDSA_N;
                /* Alg 26. Step 1: Loop over first dimension of matrix. */
                for (r = rStart; r < params->k; r++) {
                #ifdef WC_MLDSA_FAULT_HARDEN
                    if (wt != w + (unsigned int)r * MLDSA_N) {
                        valid = 0;
                        ret = BAD_COND_E;
                        break;
                    }
                #endif
                    /* Put r/i into buffer to be hashed. */
                    aseed[MLDSA_PUB_SEED_SZ + 1] = r;
                    if (s == 0) {
                        XMEMSET(wt, 0, MLDSA_POLY_SIZE);
                    }
                    /* Alg 26. Step 3, Step 13: A o NTT(y), accumulated down
                     * the column as each value of A is sampled. */
                    ret = mldsa_rej_ntt_poly_mul_acc(&key->shake, aseed,
                        y_ntt_t, wt, NULL, 0, blocks);
                    if (ret != 0) {
                        break;
                    }
                    wt += MLDSA_N;
                }
            #ifdef WC_MLDSA_FAULT_HARDEN
                yc += MLDSA_N;
            #endif
            #ifdef WC_MLDSA_NONBLOCK
                /* Yield per column so one slice is about a single row's work.
                 * y and the w accumulators persist in the working
                 * allocation. */
                if ((key->nb != NULL) && (ret == 0) && valid &&
                        (s + 1 < params->l)) {
                    key->nb->row = (word16)(s + 1);
                    ret = MP_WOULDBLOCK;
                }
            #endif
            }

            /* Step 15: Hash mu and the encoded w1 a polynomial at a time.
             * Nothing was accumulated when y was rejected. */
        #ifdef WOLFSSL_MLDSA_SIGN_CHECK_W0
            w1Open = valid;
        #endif
            if ((ret == 0) && valid) {
                ret = wc_Shake256_Reset(&key->shake);
            }
            if ((ret == 0) && valid) {
                ret = wc_Shake256_Update(&key->shake, mu, MLDSA_MU_SZ);
            }
            wt = w;
            for (r = valid ? 0 : params->k; (ret == 0) && (r < params->k);
                    r++) {
                unsigned int e;

                if (r >= rStart) {
                    /* Step 13: w = NTT-1(A o NTT(y)) */
                    ret = mldsa_poly_red(wt);
                #ifdef WOLFSSL_MLDSA_CHECK_INVNTT_BOUND
                    /* Out-of-range input would overflow the inverse NTT. */
                    if (ret == 0) {
                        ret = mldsa_check_invntt_bound(wt);
                    }
                #endif
                    if (ret == 0) {
                        ret = mldsa_invntt_full(wt);
                    }
                    /* Step 14, Step 22: Make values positive. w is kept and
                     * decomposed again for the hints. */
                    if (ret == 0) {
                        ret = mldsa_make_pos(wt);
                    }
                }
            #ifndef WOLFSSL_NO_ML_DSA_44
                if (params->gamma2 == MLDSA_Q_LOW_88) {
                    /* For each value of polynomial. */
                    for (e = 0; e < MLDSA_N; e++) {
                        /* w0 goes to z, w1 to c. */
                        mldsa_decompose_q88(wt[e], &z[e], &c[e]);
                    }
                }
            #endif
            #if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
                if (params->gamma2 == MLDSA_Q_LOW_32) {
                    /* For each value of polynomial. */
                    for (e = 0; e < MLDSA_N; e++) {
                        /* w0 goes to z, w1 to c. */
                        mldsa_decompose_q32(wt[e], &z[e], &c[e]);
                    }
                }
            #endif
            #ifdef WOLFSSL_MLDSA_SIGN_CHECK_W0
                valid &= mldsa_check_low(z, params->gamma2 - params->beta);
            #endif
                /* Step 15: Encode this polynomial of w1 over w0. */
                if (ret == 0) {
                    ret = mldsa_vec_encode_w1(c, 1, params->gamma2, (byte*)z);
                }
                if (ret == 0) {
                    ret = wc_Shake256_Update(&key->shake, (byte*)z, w1Stride);
                }
                wt += MLDSA_N;
            }
        #ifdef WOLFSSL_MLDSA_SIGN_CHECK_W0
            /* A hash device keeps an unfinished w1 stream past Reset. */
            if ((ret == 0) && w1Open && !valid) {
                ret = wc_Shake256_Final(&key->shake, commit,
                    params->lambda / 4);
            }
        #endif
            if ((ret == 0) && valid) {
                sword32* yt = y;
            #ifndef WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC
                const byte* s1pt = s1p;
            #endif
                byte* ze = sig + params->lambda / 4;

                /* Step 32: Hash is stored in signature. */
                ret = wc_Shake256_Final(&key->shake, commit,
                    params->lambda / 4);
                if (ret == 0) {
                    /* Step 17: Compute c from first 256 bits of commit. */
                    ret = mldsa_sample_in_ball_ex(params->level,
                        &key->shake, commit, params->lambda / 4, params->tau, c,
                        (byte*)z);
                }
                if (ret == 0) {
                    /* Step 18: NTT(c). */
                    ret = mldsa_ntt_small(c);
                }

                for (s = 0; (ret == 0) && valid && (s < params->l); s++) {
            #ifndef WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC
                #if !defined(WOLFSSL_NO_ML_DSA_44) || \
                    !defined(WOLFSSL_NO_ML_DSA_87)
                    /* -2..2 */
                    if (params->eta == MLDSA_ETA_2) {
                        if (ret == 0) {
                            ret = mldsa_decode_eta_2_bits(s1pt, s1);
                        }
                        s1pt += MLDSA_ETA_2_BITS * MLDSA_N / 8;
                    }
                #endif
                #ifndef WOLFSSL_NO_ML_DSA_65
                    /* -4..4 */
                    if (params->eta == MLDSA_ETA_4) {
                        if (ret == 0) {
                            ret = mldsa_decode_eta_4_bits(s1pt, s1);
                        }
                        s1pt += MLDSA_N / 2;
                    }
                #endif
                    if (ret == 0) {
                        ret = mldsa_ntt_small(s1);
                    }
                    if (ret == 0) {
                        ret = mldsa_mul(z, c, s1);
                    }
            #else
                    if (ret == 0) {
                        ret = mldsa_mul(z, c, s1 + s * MLDSA_N);
                    }
            #endif
                    /* Step 19: cs1 = NTT-1(c o s1) */
                    if (ret == 0) {
                        ret = mldsa_invntt(z);
                    }
                    /* Step 21: z = y + cs1 */
                    if (ret == 0) {
                        ret = mldsa_add(z, yt);
                    }
                    if (ret == 0) {
                        ret = mldsa_poly_red(z);
                    }
                    /* Step 23: Check z has low enough values. */
                    hi = ((sword32)1 << params->gamma1_bits) - params->beta;
                    valid = mldsa_check_low(z, hi);
                    if (valid) {
                        /* Step 32: Encode z into signature.
                         * Commit (c) and h already encoded into signature. */
                    #if !defined(WOLFSSL_NO_ML_DSA_44)
                        if (params->gamma1_bits == MLDSA_GAMMA1_BITS_17) {
                            if (ret == 0) {
                                ret = mldsa_encode_gamma1_17_bits(z, ze);
                            }
                            /* Move to next place to encode to. */
                            ze += MLDSA_GAMMA1_17_ENC_BITS / 2 *
                                  MLDSA_N / 4;
                        }
                    #endif
                    #if !defined(WOLFSSL_NO_ML_DSA_65) || \
                        !defined(WOLFSSL_NO_ML_DSA_87)
                        if (params->gamma1_bits == MLDSA_GAMMA1_BITS_19) {
                            if (ret == 0) {
                                ret = mldsa_encode_gamma1_19_bits(z, ze);
                            }
                            /* Move to next place to encode to. */
                            ze += MLDSA_GAMMA1_19_ENC_BITS / 2 *
                                  MLDSA_N / 4;
                        }
                    #endif
                    }

                    yt += MLDSA_N;
                }
            }
            if ((ret == 0) && valid) {
            #ifndef WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC
                const byte* t0pt = t0p;
                const byte* s2pt = s2p;
            #endif
                sword32* cs2 = ct0;
                byte idx = 0;
                int ct0Valid = 1;
                sword32 r1;
                wt = w;

                for (r = 0; (ret == 0) && valid && (r < params->k); r++) {
                    unsigned int e;

            #ifndef WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC
                #if !defined(WOLFSSL_NO_ML_DSA_44) || \
                    !defined(WOLFSSL_NO_ML_DSA_87)
                    /* -2..2 */
                    if (params->eta == MLDSA_ETA_2) {
                        if (ret == 0) {
                            ret = mldsa_decode_eta_2_bits(s2pt, s2);
                        }
                        s2pt += MLDSA_ETA_2_BITS * MLDSA_N / 8;
                    }
                #endif
                #ifndef WOLFSSL_NO_ML_DSA_65
                    /* -4..4 */
                    if (params->eta == MLDSA_ETA_4) {
                        if (ret == 0) {
                            ret = mldsa_decode_eta_4_bits(s2pt, s2);
                        }
                        s2pt += MLDSA_N / 2;
                    }
                #endif
                    if (ret == 0) {
                        ret = mldsa_ntt_small(s2);
                    }
                    /* Step 20: cs2 = NTT-1(c o s2) */
                    if (ret == 0) {
                        ret = mldsa_mul(cs2, c, s2);
                    }
            #else
                    /* Step 20: cs2 = NTT-1(c o s2) */
                    if (ret == 0) {
                        ret = mldsa_mul(cs2, c, s2 + r * MLDSA_N);
                    }
            #endif
                    if (ret == 0) {
                        ret = mldsa_invntt(cs2);
                    }
                    /* Step 22: w - cs2 */
                    if (ret == 0) {
                        ret = mldsa_sub(wt, cs2);
                    }
                    if (ret == 0) {
                        ret = mldsa_poly_red(wt);
                    }
                    if (ret == 0) {
                        ret = mldsa_make_pos(wt);
                    }
                    /* Step 22: r0 = LowBits(w - cs2), kept with r1 in w for
                     * the hints. */
                #ifndef WOLFSSL_NO_ML_DSA_44
                    if (params->gamma2 == MLDSA_Q_LOW_88) {
                        for (e = 0; e < MLDSA_N; e++) {
                            mldsa_decompose_q88(wt[e], &cs2[e], &r1);
                            wt[e] = mldsa_hint_r(cs2[e], r1, params->gamma2);
                        }
                    }
                #endif
                #if !defined(WOLFSSL_NO_ML_DSA_65) || \
                    !defined(WOLFSSL_NO_ML_DSA_87)
                    if (params->gamma2 == MLDSA_Q_LOW_32) {
                        for (e = 0; e < MLDSA_N; e++) {
                            mldsa_decompose_q32(wt[e], &cs2[e], &r1);
                            wt[e] = mldsa_hint_r(cs2[e], r1, params->gamma2);
                        }
                    }
                #endif
                    /* Step 23: Check r0 has low enough values. */
                    hi = params->gamma2 - params->beta;
                    valid = mldsa_check_low(cs2, hi);
                    if (valid) {
                    #ifndef WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC
                        if (ret == 0) {
                            ret = mldsa_decode_t0(t0pt, t0);
                        }
                        if (ret == 0) {
                            ret = mldsa_ntt(t0);
                        }

                        /* Step 25: ct0 = NTT-1(c o t0) */
                        if (ret == 0) {
                            ret = mldsa_mul(ct0, c, t0);
                        }
                    #else
                        /* Step 25: ct0 = NTT-1(c o t0) */
                        if (ret == 0) {
                            ret = mldsa_mul(ct0, c, t0 + r * MLDSA_N);
                        }
                    #endif
                        if (ret == 0) {
                            ret = mldsa_invntt(ct0);
                        }
                        /* Step 27: Check ct0 has low enough values. Every
                         * row: ct0 has no mask, so a failing index leaks t0. */
                        ct0Valid &= mldsa_check_low(ct0, params->gamma2);

                        /* Step 26, 27, 32: Make the hints into h and check
                         * their number. */
                        if (ret == 0) {
                            mldsa_make_hint_r(ct0, wt, NULL, params->gamma2,
                                params->omega, h, &idx, &valid);
                            /* Alg 14, Step 10: Store count of hints for
                             *                  polynomial at end of list. */
                            h[params->omega + r] = idx;
                        }
                    }

                #ifndef WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC
                    t0pt += MLDSA_D * MLDSA_N / 8;
                #endif
                    wt += MLDSA_N;
                }
                valid &= ct0Valid;
                /* Set remaining hints to zero; a rejected attempt is wiped. */
                if (valid) {
                    XMEMSET(h + idx, 0, (size_t)(params->omega - idx));
                }
            }

            if (!valid) {
                /* Wipe the rejected candidate; cached A and keys stay. */
            #if defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC_A) || \
                defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM_PRECALC)
                ForceZero(y, (size_t)(keep - (byte*)y));
            #else
                ForceZero(y, allocSz);
            #endif
                ForceZero(sig, params->sigSz);
                /* Too many attempts - something wrong with implementation. */
                if ((kappa > (word16)(kappa + params->l))) {
                    ret = BAD_COND_E;
                }

                /* Step 30: increment value to append to seed to unique value.
                 */
                kappa = (word16)(kappa + params->l);
            }
        #ifdef WC_MLDSA_NONBLOCK
            /* Rejected attempt: advance the nonce, restart the column loop at
             * row 0 for the next attempt, and yield. */
            if ((key->nb != NULL) && (ret == 0) && (!valid)) {
                key->nb->kappa = kappa;
                key->nb->row = 0;
                ret = MP_WOULDBLOCK;
            }
        #endif
        }
        /* Step 11: Check we have a valid signature. */
        while ((ret == 0) && (!valid));
        if ((ret != 0)
        #ifdef WC_MLDSA_NONBLOCK
            && (ret != WC_NO_ERR_TRACE(MP_WOULDBLOCK))
        #endif
            ) {
            /* sig holds a rejected candidate (ISO/IEC 19790:2012 7.9.7). */
            ForceZero(sig, params->sigSz);
        }
    }

    if ((ret != 0) &&
#ifdef WC_MLDSA_NONBLOCK
        (ret != WC_NO_ERR_TRACE(MP_WOULDBLOCK)) &&
#endif
        (*sigLen == params->sigSz)) {
        /* FIPS 204 3.6.3: a failed sign leaves no part of a signature. */
        ForceZero(sig, params->sigSz);
    }
    ForceZero(priv_rand_seed, sizeof(priv_rand_seed));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(priv_rand_seed, sizeof(priv_rand_seed));
#endif
#ifdef WC_MLDSA_NONBLOCK
    if ((key->nb != NULL) && (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK))) {
        /* Yielding: keep the working allocation for the next call. */
    }
    else if (key->nb != NULL) {
        /* Final success or error: release the working allocation, which the
         * context owns even when this call failed before picking it up, and
         * reset the context. */
        mldsa_nb_release(key);
    }
    else
#endif
    {
        if (y != NULL) {
            ForceZero(y, allocSz);
        }
        XFREE(y, key->heap, DYNAMIC_TYPE_MLDSA);
    }
    if ((ret != 0)
#ifdef WC_MLDSA_NONBLOCK
        && (ret != WC_NO_ERR_TRACE(MP_WOULDBLOCK))
#endif
        ) {
        mldsa_shake_wipe(&key->shake);
    }
    return ret;
#else
    int ret = 0;
    const wc_MlDsaParams* params = key->params;
    const byte* pub_seed = key->k;
    const byte* k = pub_seed + MLDSA_PUB_SEED_SZ;
    const byte* tr = k + MLDSA_K_SZ;
    const byte* s1p = tr + MLDSA_TR_SZ;
    const byte* s2p = s1p + params->s1EncSz;
    const byte* t0p = s2p + params->s2EncSz;
    const byte* mu = seedMu + MLDSA_RND_SZ;
    /* Holds y, then a row of w, then z, cs2 and ct0. */
    sword32* p = NULL;
    sword32* c = NULL;
    byte* w = NULL;
    byte priv_rand_seed[MLDSA_Y_SEED_SZ];
    byte* h = sig + params->lambda / 4 + params->zEncSz;
    unsigned int allocSz = 0;
    /* Bytes of encoded w1 per polynomial. */
    unsigned int w1Stride = (unsigned int)params->w1EncSz / params->k;
    /* Bytes of encoded s1 or s2 per polynomial. */
    unsigned int sStride = (unsigned int)params->s2EncSz / params->k;
    /* Checksum of each polynomial of y, to bind the two derivations. */
#ifdef WC_MLDSA_NONBLOCK
    word64* yChk = NULL;
    int resume = 0;
#else
    word64 yChk[MLDSA_MAX_L_VECTOR_COUNT / MLDSA_N];
#endif
#ifdef WC_MLDSA_FAULT_HARDEN
    sword32* p_check;
#endif

    /* rho'' and, in blocking builds, the yChk checksums of y are on the stack;
     * register them up front so every exit before the ForceZero is covered. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    XMEMSET(priv_rand_seed, 0, sizeof(priv_rand_seed));
    wc_MemZero_Add("mldsa sign priv_rand_seed", priv_rand_seed,
        sizeof(priv_rand_seed));
#ifndef WC_MLDSA_NONBLOCK
    XMEMSET(yChk, 0, sizeof(yChk));
    wc_MemZero_Add("mldsa sign yChk", yChk, sizeof(yChk));
#endif
#endif
#ifdef WC_MLDSA_NONBLOCK
    /* Resume only the sign of this rnd||mu into this buffer. */
    if (mldsa_nb_begin(key, MLDSA_NB_OP_SIGN, seedMu, 0,
            MLDSA_RND_SZ + MLDSA_MU_SZ, sig) == 1) {
        WOLFSSL_MSG("ML-DSA non-blocking sign starting");
    } else {
        WOLFSSL_MSG("ML-DSA non-blocking sign resuming or unset");
    }
#endif
    /* Check the signature buffer isn't too small. */
    if (*sigLen < params->sigSz) {
        ret = BUFFER_E;
    }
    if (ret == 0) {
        /* Return the size of the signature. */
        *sigLen = params->sigSz;
    }

    /* Allocate memory for large intermediates. */
    if (ret == 0) {
        /* p-1, c-1, w-k as 24-bit values, [yChk]. */
        allocSz = 2U * (unsigned int)MLDSA_POLY_SIZE +
                  (unsigned int)params->k * MLDSA_W24_POLY_SIZE;
    #ifdef WC_MLDSA_NONBLOCK
        /* yChk and the column walk's validity carried across yields. */
        allocSz += ((unsigned int)params->l + 1U) *
                   (unsigned int)sizeof(word64);
        if ((key->nb != NULL) && (key->nb->work != NULL)) {
            /* Resume: reuse the working allocation from the previous call. */
            p = (sword32*)key->nb->work;
            resume = 1;
        }
        else
    #endif
        {
            p = (sword32*)XMALLOC(allocSz, key->heap, DYNAMIC_TYPE_MLDSA);
        #ifdef WC_MLDSA_NONBLOCK
            if ((p != NULL) && (key->nb != NULL)) {
                key->nb->work = p;
                key->nb->workSz = allocSz;
            }
        #endif
        }
        if (p == NULL) {
            ret = MEMORY_E;
        }
        else {
        #ifdef WC_MLDSA_FAULT_HARDEN
            p_check = p;
        #endif
            c      = p + MLDSA_N;
            w      = (byte*)(c + MLDSA_N);
        #ifdef WC_MLDSA_NONBLOCK
            yChk   = (word64*)(w + (unsigned int)params->k *
                               MLDSA_W24_POLY_SIZE);
        #endif
        }
    }

    if (ret == 0) {
        /* Step 9: Compute private random using hash. */
        ret = mldsa_hash256(&key->shake, k, MLDSA_K_SZ, seedMu,
            MLDSA_RND_SZ + MLDSA_MU_SZ, priv_rand_seed,
            MLDSA_PRIV_RAND_SEED_SZ);
    }
    if (ret == 0) {
    #ifdef WC_MLDSA_NONBLOCK
        word16 kappa = (key->nb != NULL) ? key->nb->kappa : 0;
    #else
        word16 kappa = 0;
    #endif
        int valid;

        /* Step 11: Start rejection sampling loop */
        do {
            byte aseed[MLDSA_GEN_A_SEED_SZ];
            byte* commit = sig;
            const byte* sp;
            byte* wr;
            unsigned int e;
            sword32 hi;
            byte r;
            byte s = 0;
        #ifdef WOLFSSL_MLDSA_SIGN_CHECK_W0
            int w1Open;
        #endif

            valid = 1;
        #ifdef WC_MLDSA_NONBLOCK
            /* Resume the column walk where the last yield left it. */
            if (resume) {
                s = (byte)key->nb->row;
                valid = (int)yChk[params->l];
                resume = 0;
            }
        #endif
            /* Copy the seed into a buffer that has space for s and r. */
            XMEMCPY(aseed, pub_seed, MLDSA_PUB_SEED_SZ);

            /* Alg 26. Step 2: Loop over second dimension of matrix. Working
             * down the columns keeps one polynomial of y and transforms it
             * once rather than once per row. */
            for (; (ret == 0) && (s < params->l); s++) {
            #ifdef WC_MLDSA_FAULT_HARDEN
                if (p_check != p) {
                    valid = 0;
                    ret = BAD_COND_E;
                    break;
                }
            #endif
                /* Step 12: Compute polynomial of y from seed and kappa. */
                /* c is not live yet, so it doubles as the expansion scratch
                 * and then as the sampling block of A. */
                ret = mldsa_expand_mask_poly(&key->shake, priv_rand_seed,
                    (word16)(kappa + s), params->gamma1_bits, p, (byte*)c);
                if (ret != 0) {
                    break;
                }
                /* Bind this polynomial of y to the one regenerated for z. */
                yChk[s] = mldsa_poly_checksum(p);
            #ifdef WOLFSSL_MLDSA_SIGN_CHECK_Y
                /* Accumulate rather than leave the loop: an early exit would
                 * make the number of polynomials of matrix A generated depend
                 * on the secret mask y. */
                valid &= mldsa_check_low(p,
                    ((sword32)1 << params->gamma1_bits) - params->beta);
            #endif
                /* Step 13: NTT(y) */
                ret = mldsa_ntt_full(p);
                if (ret != 0) {
                    break;
                }

                /* Put s into buffer to be hashed. */
                aseed[MLDSA_PUB_SEED_SZ + 0] = s;
                /* Alg 26. Step 1: Loop over first dimension of matrix. */
                for (r = 0; (ret == 0) && (r < params->k); r++) {
                    /* Put r/i into buffer to be hashed. */
                    aseed[MLDSA_PUB_SEED_SZ + 1] = r;
                    /* Alg 26. Step 3, Step 13: A o NTT(y), accumulated down
                     * the column as each value of A is sampled. */
                    ret = mldsa_rej_ntt_poly_mul_acc(&key->shake, aseed, p,
                        NULL, w + (unsigned int)r * MLDSA_W24_POLY_SIZE,
                        s == 0, (byte*)c);
                }
            #ifdef WC_MLDSA_NONBLOCK
                /* Yield per column; w and yChk persist in the allocation. */
                if ((key->nb != NULL) && (ret == 0) &&
                        (s + 1 < params->l)) {
                    key->nb->row = (word16)(s + 1);
                    yChk[params->l] = (word64)valid;
                    ret = MP_WOULDBLOCK;
                }
            #endif
            }

            /* Step 15: Hash mu and the encoded w1 a polynomial at a time. An
             * attempt the y check rejected needs no commitment. */
        #ifdef WOLFSSL_MLDSA_SIGN_CHECK_W0
            w1Open = valid;
        #endif
            if ((ret == 0) && valid) {
                ret = wc_Shake256_Reset(&key->shake);
            }
            if ((ret == 0) && valid) {
                ret = wc_Shake256_Update(&key->shake, mu, MLDSA_MU_SZ);
            }
            for (r = valid ? 0 : params->k; (ret == 0) && (r < params->k);
                    r++) {
                wr = w + (unsigned int)r * MLDSA_W24_POLY_SIZE;
                /* Step 13: w = NTT-1(A o NTT(y)) */
                mldsa_w24_unpack(p, wr);
            #ifdef WOLFSSL_MLDSA_CHECK_INVNTT_BOUND
                /* Out-of-range input would overflow the inverse NTT. */
                ret = mldsa_check_invntt_bound(p);
            #endif
                if (ret == 0) {
                    ret = mldsa_invntt_full(p);
                }
                /* Step 14, Step 22: Make values positive and decompose. w is
                 * kept and decomposed again for the hints. */
                if (ret == 0) {
                    ret = mldsa_make_pos(p);
                }
                if (ret == 0) {
                    mldsa_w24_pack(wr, p);
                }
            #ifndef WOLFSSL_NO_ML_DSA_44
                if (params->gamma2 == MLDSA_Q_LOW_88) {
                    /* For each value of polynomial. */
                    for (e = 0; e < MLDSA_N; e++) {
                        /* w0 stays in p, w1 goes to c. */
                        mldsa_decompose_q88(p[e], &p[e], &c[e]);
                    }
                }
            #endif
            #if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
                if (params->gamma2 == MLDSA_Q_LOW_32) {
                    /* For each value of polynomial. */
                    for (e = 0; e < MLDSA_N; e++) {
                        /* w0 stays in p, w1 goes to c. */
                        mldsa_decompose_q32(p[e], &p[e], &c[e]);
                    }
                }
            #endif
            #ifdef WOLFSSL_MLDSA_SIGN_CHECK_W0
                /* Accumulate: w0 comes from the secret mask, so an early exit
                 * would leak which row rejected. */
                valid &= mldsa_check_low(p,
                    params->gamma2 - params->beta);
            #endif
                /* Step 15: Encode this polynomial of w1 over w0. */
                if (ret == 0) {
                    ret = mldsa_vec_encode_w1(c, 1, params->gamma2, (byte*)p);
                }
                if (ret == 0) {
                    ret = wc_Shake256_Update(&key->shake, (byte*)p, w1Stride);
                }
            }

        #ifdef WOLFSSL_MLDSA_SIGN_CHECK_W0
            if ((ret == 0) && w1Open && !valid) {
                ret = wc_Shake256_Final(&key->shake, commit,
                    params->lambda / 4);
            }
        #endif
            if ((ret == 0) && valid) {
                /* Step 32: Hash is stored in signature. */
                ret = wc_Shake256_Final(&key->shake, commit,
                    params->lambda / 4);
            }
            if ((ret == 0) && valid) {
                /* Step 17: Compute c from first 256 bits of commit. */
                ret = mldsa_sample_in_ball_ex(params->level, &key->shake,
                    commit, params->lambda / 4, params->tau, c, (byte*)p);
            }
            if ((ret == 0) && valid) {
                /* Step 18: NTT(c). */
                ret = mldsa_ntt_small(c);
            }

            if ((ret == 0) && valid) {
                byte* ze = sig + params->lambda / 4;

                sp = s1p;
                hi = ((sword32)1 << params->gamma1_bits) - params->beta;
                /* z and w0 - cs2 stop at the first rejecting polynomial of a
                 * discarded round; y masks which one it was. */
                for (s = 0; (ret == 0) && valid && (s < params->l); s++) {
                    word64 chk = 0;

                    ret = mldsa_vec_decode_eta_bits(sp, params->eta, p, 1);
                    if (ret == 0) {
                        ret = mldsa_ntt_small(p);
                    }
                    /* Step 19: cs1 = NTT-1(c o s1) */
                    if (ret == 0) {
                        ret = mldsa_mul(p, c, p);
                    }
                    if (ret == 0) {
                        ret = mldsa_invntt(p);
                    }
                    /* Step 21: z = y + cs1. y is regenerated a block at a time
                     * into the space z is encoded to. */
                    if (ret == 0) {
                        ret = mldsa_expand_mask_poly_add(&key->shake,
                            priv_rand_seed, (word16)(kappa + s),
                            params->gamma1_bits, p, ze, &chk);
                    }
                    /* y must match the derivation w was built from. */
                    if ((ret == 0) && (yChk[s] != chk)) {
                        valid = 0;
                        ret = BAD_COND_E;
                    }
                    ForceZero(&chk, sizeof(chk));
                    if (ret != 0) {
                        break;
                    }
                    if (ret == 0) {
                        ret = mldsa_poly_red(p);
                    }
                    /* Step 23: Check z has low enough values. */
                    valid = mldsa_check_low(p, hi);
                    if ((ret == 0) && valid) {
                        /* Step 32: Encode z into signature.
                         * Commit (c) and h already encoded into signature. */
                    #if !defined(WOLFSSL_NO_ML_DSA_44)
                        if (params->gamma1_bits == MLDSA_GAMMA1_BITS_17) {
                            ret = mldsa_encode_gamma1_17_bits(p, ze);
                            /* Move to next place to encode to. */
                            ze += MLDSA_GAMMA1_17_ENC_BITS / 2 * MLDSA_N / 4;
                        }
                    #endif
                    #if !defined(WOLFSSL_NO_ML_DSA_65) || \
                        !defined(WOLFSSL_NO_ML_DSA_87)
                        if (params->gamma1_bits == MLDSA_GAMMA1_BITS_19) {
                            ret = mldsa_encode_gamma1_19_bits(p, ze);
                            /* Move to next place to encode to. */
                            ze += MLDSA_GAMMA1_19_ENC_BITS / 2 * MLDSA_N / 4;
                        }
                    #endif
                    }
                    sp += sStride;
                }
            }
            if ((ret == 0) && valid) {
                const byte* t0pt = t0p;
                byte idx = 0;
                int ct0Valid = 1;
                sword32 r1;

                sp = s2p;
                for (r = 0; (ret == 0) && valid && (r < params->k); r++) {
                    wr = w + (unsigned int)r * MLDSA_W24_POLY_SIZE;
                    ret = mldsa_vec_decode_eta_bits(sp, params->eta, p, 1);
                    if (ret == 0) {
                        ret = mldsa_ntt_small(p);
                    }
                    /* Step 20: cs2 = NTT-1(c o s2) */
                    if (ret == 0) {
                        ret = mldsa_mul(p, c, p);
                    }
                    if (ret == 0) {
                        ret = mldsa_invntt(p);
                    }
                    /* Step 22: w - cs2 */
                    if (ret == 0) {
                        for (e = 0; e < MLDSA_N; e++) {
                            p[e] = mldsa_w24_get(wr, e) - p[e];
                        }
                        ret = mldsa_poly_red(p);
                    }
                    if (ret == 0) {
                        ret = mldsa_make_pos(p);
                    }
                    /* Step 22: r0 = LowBits(w - cs2), with r1 in the first
                     * bytes of the row of w. */
                #ifndef WOLFSSL_NO_ML_DSA_44
                    if (params->gamma2 == MLDSA_Q_LOW_88) {
                        for (e = 0; e < MLDSA_N; e++) {
                            mldsa_decompose_q88(p[e], &p[e], &r1);
                            wr[e] = (byte)r1;
                        }
                    }
                #endif
                #if !defined(WOLFSSL_NO_ML_DSA_65) || \
                    !defined(WOLFSSL_NO_ML_DSA_87)
                    if (params->gamma2 == MLDSA_Q_LOW_32) {
                        for (e = 0; e < MLDSA_N; e++) {
                            mldsa_decompose_q32(p[e], &p[e], &r1);
                            wr[e] = (byte)r1;
                        }
                    }
                #endif
                    /* Step 23: Check r0 has low enough values. */
                    valid = mldsa_check_low(p,
                        params->gamma2 - params->beta);
                    if ((ret == 0) && valid) {
                        /* r0 and r1 replace the row of w for the hints. */
                        for (e = 0; e < MLDSA_N; e++) {
                            p[e] = mldsa_hint_r(p[e], wr[e], params->gamma2);
                        }
                        mldsa_w24_pack(wr, p);
                        ret = mldsa_decode_t0(t0pt, p);
                        if (ret == 0) {
                            ret = mldsa_ntt(p);
                        }
                        /* Step 25: ct0 = NTT-1(c o t0) */
                        if (ret == 0) {
                            ret = mldsa_mul(p, c, p);
                        }
                        if (ret == 0) {
                            ret = mldsa_invntt(p);
                        }
                        /* Step 27: Check ct0 has low enough values. Every
                         * row: ct0 has no mask, so a failing index leaks t0. */
                        ct0Valid &= mldsa_check_low(p, params->gamma2);

                        /* Step 26, 27, 32: Make the hints into h and check
                         * their number. */
                        if (ret == 0) {
                            mldsa_make_hint_r(p, NULL, wr, params->gamma2,
                                params->omega, h, &idx, &valid);
                            /* Alg 14, Step 10: Store count of hints for
                             *                  polynomial at end of list. */
                            h[params->omega + r] = idx;
                        }
                    }

                    sp += sStride;
                    t0pt += MLDSA_D * MLDSA_N / 8;
                }
                valid &= ct0Valid;
                /* Set remaining hints to zero. Only for a valid attempt: a
                 * rejected one leaves a partial count that is never
                 * published, and the next attempt rebuilds from index 0. */
                if (valid) {
                    XMEMSET(h + idx, 0, (size_t)(params->omega - idx));
                }
            }

            if ((ret == 0) && (!valid)) {
                /* Wipe the rejected candidate; yChk is rebuilt per column. */
                ForceZero(p, allocSz);
                ForceZero(sig, params->sigSz);
                /* Too many attempts - something wrong with implementation. */
                if ((kappa > (word16)(kappa + params->l))) {
                    ret = BAD_COND_E;
                }

                /* Step 30: increment value to append to seed to unique value.
                 */
                kappa = (word16)(kappa + params->l);
            #ifdef WC_MLDSA_NONBLOCK
                /* Rejected attempt: restart the column walk and yield. */
                if ((key->nb != NULL) && (ret == 0)) {
                    key->nb->kappa = kappa;
                    key->nb->row = 0;
                    yChk[params->l] = 1;
                    ret = MP_WOULDBLOCK;
                }
            #endif
            }
        }
        /* Step 11: Check we have a valid signature. */
        while ((ret == 0) && (!valid));
    }

    if ((ret != 0) &&
#ifdef WC_MLDSA_NONBLOCK
        (ret != WC_NO_ERR_TRACE(MP_WOULDBLOCK)) &&
#endif
        (*sigLen == params->sigSz)) {
        /* FIPS 204 3.6.3: a failed sign leaves no part of a signature. */
        ForceZero(sig, params->sigSz);
    }
    ForceZero(priv_rand_seed, sizeof(priv_rand_seed));
    /* The last expansion of y leaves rho'' recoverable from key->shake. */
    mldsa_shake_wipe(&key->shake);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(priv_rand_seed, sizeof(priv_rand_seed));
#endif
#ifndef WC_MLDSA_NONBLOCK
    /* Checksums are derived from the secret mask y. */
    ForceZero(yChk, sizeof(yChk));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(yChk, sizeof(yChk));
#endif
#endif
#ifdef WC_MLDSA_NONBLOCK
    if ((key->nb != NULL) && (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK))) {
        /* Yielding: keep the working allocation for the next call. */
    }
    else if (key->nb != NULL) {
        /* Final result: the context owns the allocation, even when this call
         * failed before picking it up. */
        mldsa_nb_release(key);
    }
    else
#endif
    {
        if (p != NULL) {
            ForceZero(p, allocSz);
        }
        XFREE(p, key->heap, DYNAMIC_TYPE_MLDSA);
    }
    return ret;
#endif
}

/* Sign a message with the key and a seed.
 *
 * FIPS 204 Section 5.2, Algorithm 2 ML-DSA.Sign(sk, M, ctx)
 *   ...
 *  10: M' <- BytesToBits(IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) ||
 *                        ctx || M)
 *  11: sigma <- ML-DSA.Sign_internal(sk, M', rnd)
 *  12: return sigma
 *
 * FIPS 204 Section 6.2, Algorithm 7 ML-DSA.Sign_internal(sk, M', rnd)
 *   ...
 *   6: mu <- H(BytesToBits(tr)||M', 64)
 *   ...
 *
 * @param [in, out] key     ML-DSA key.
 * @param [in]      seed    Random seed.
 * @param [in]      ctx     Context of signature.
 * @param [in]      ctxLen  Length of context in bytes.
 * @param [in]      msg     Message data to sign.
 * @param [in]      msgLen  Length of message data in bytes.
 * @param [out]     sig     Buffer to hold signature.
 * @param [in, out] sigLen  On in, length of buffer in bytes.
 *                          On out, the length of the signature in bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when context length is greater than 255.
 * @return  BUFFER_E when the signature buffer is too small.
 * @return  MEMORY_E when memory allocation fails.
 * @return  Other negative when an error occurs.
 */
static int mldsa_sign_ctx_msg_with_seed(wc_MlDsaKey* key,
    const byte* seed, const byte* ctx, byte ctxLen, const byte* msg,
    word32 msgLen, byte* sig, word32 *sigLen)
{
    int ret = 0;
    const byte* pub_seed = key->k;
    const byte* k = pub_seed + MLDSA_PUB_SEED_SZ;
    const byte* tr = k + MLDSA_K_SZ;
    byte seedMu[MLDSA_RND_SZ + MLDSA_MU_SZ];
    byte* mu = seedMu + MLDSA_RND_SZ;
#ifdef WC_MLDSA_NONBLOCK
    int resumed = 0;
    byte muChk[MLDSA_MU_SZ];
#endif

    /* seedMu will hold the secret rnd||mu; baseline-zero and register it up
     * front (single-exit function) so any later exit is covered. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    XMEMSET(seedMu, 0, sizeof(seedMu));
    wc_MemZero_Add("mldsa sign seedMu", seedMu, sizeof(seedMu));
#endif
    XMEMCPY(seedMu, seed, MLDSA_RND_SZ);
#ifdef WC_MLDSA_NONBLOCK
    resumed = mldsa_nb_resume(key, MLDSA_NB_OP_SIGN, msg, msgLen, sig, seedMu,
        1, mu);
    if (!resumed)
#endif
    {
        /* Step 6. Calculate mu. */
        ret = mldsa_hash256_ctx_msg(&key->shake, tr, MLDSA_TR_SZ, 0,
            ctx, ctxLen, msg, msgLen, mu, MLDSA_MU_SZ);
    }
    if (ret == 0) {
        ret = mldsa_sign_with_seed_mu(key, seedMu, sig, sigLen);
    }
#ifdef WC_MLDSA_NONBLOCK
    if (resumed && (ret == 0)) {
        /* Resumed on the stored mu: the message must still hash to it. */
        ret = mldsa_hash256_ctx_msg(&key->shake, tr, MLDSA_TR_SZ, 0,
            ctx, ctxLen, msg, msgLen, muChk, MLDSA_MU_SZ);
        ret = mldsa_nb_sign_check(ret, mu, muChk, sig, *sigLen);
    }
    mldsa_nb_bind(key, ret, msg, msgLen);
#endif

    ForceZero(seedMu, sizeof(seedMu));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(seedMu, sizeof(seedMu));
#endif
    return ret;
}

/* Sign a message with the key and a seed.
 *
 * FIPS 204 Section 5.2, Algorithm 2 ML-DSA.Sign(sk, M, ctx)
 *   ...
 *  10: M' <- BytesToBits(IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) ||
 *                        ctx || M)
 *  11: sigma <- ML-DSA.Sign_internal(sk, M', rnd)
 *  12: return sigma
 *
 * FIPS 204 Section 6.2, Algorithm 7 ML-DSA.Sign_internal(sk, M', rnd)
 *   ...
 *   6: mu <- H(BytesToBits(tr)||M', 64)
 *   ...
 *
 * @param [in, out] key     ML-DSA key.
 * @param [in]      seed    Random seed.
 * @param [in]      msg     Message data to sign.
 * @param [in]      msgLen  Length of message data in bytes.
 * @param [out]     sig     Buffer to hold signature.
 * @param [in, out] sigLen  On in, length of buffer in bytes.
 *                          On out, the length of the signature in bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when context length is greater than 255.
 * @return  BUFFER_E when the signature buffer is too small.
 * @return  MEMORY_E when memory allocation fails.
 * @return  Other negative when an error occurs.
 */
#ifdef WOLFSSL_MLDSA_NO_CTX
static int mldsa_sign_msg_with_seed(wc_MlDsaKey* key, const byte* seed,
    const byte* msg, word32 msgLen, byte* sig, word32 *sigLen)
{
    int ret = 0;
    const byte* pub_seed = key->k;
    const byte* k = pub_seed + MLDSA_PUB_SEED_SZ;
    const byte* tr = k + MLDSA_K_SZ;
    byte seedMu[MLDSA_RND_SZ + MLDSA_MU_SZ];
    byte* mu = seedMu + MLDSA_RND_SZ;
#ifdef WC_MLDSA_NONBLOCK
    int resumed = 0;
    byte muChk[MLDSA_MU_SZ];
#endif

    /* seedMu will hold the secret rnd||mu; baseline-zero and register it up
     * front (single-exit function) so any later exit is covered. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    XMEMSET(seedMu, 0, sizeof(seedMu));
    wc_MemZero_Add("mldsa sign seedMu", seedMu, sizeof(seedMu));
#endif
    XMEMCPY(seedMu, seed, MLDSA_RND_SZ);
#ifdef WC_MLDSA_NONBLOCK
    resumed = mldsa_nb_resume(key, MLDSA_NB_OP_SIGN, msg, msgLen, sig, seedMu,
        1, mu);
    if (!resumed)
#endif
    {
        /* Step 6. Calculate mu. */
        ret = mldsa_hash256(&key->shake, tr, MLDSA_TR_SZ, msg, msgLen, mu,
            MLDSA_MU_SZ);
    }
    if (ret == 0) {
        ret = mldsa_sign_with_seed_mu(key, seedMu, sig, sigLen);
    }
#ifdef WC_MLDSA_NONBLOCK
    if (resumed && (ret == 0)) {
        /* Resumed on the stored mu: the message must still hash to it. */
        ret = mldsa_hash256(&key->shake, tr, MLDSA_TR_SZ, msg, msgLen,
            muChk, MLDSA_MU_SZ);
        ret = mldsa_nb_sign_check(ret, mu, muChk, sig, *sigLen);
    }
    mldsa_nb_bind(key, ret, msg, msgLen);
#endif

    ForceZero(seedMu, sizeof(seedMu));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(seedMu, sizeof(seedMu));
#endif
    return ret;
}
#endif /* WOLFSSL_MLDSA_NO_CTX */

/* Sign a message with the key and a random number generator.
 *
 * FIPS 204 Section 5.2, Algorithm 2 ML-DSA.Sign(sk, M, ctx)
 *   ...
 *   5: rnd <- B32  [Randomly generated.]
 *   6: if rnd = NULL then
 *   7:     return falsam
 *   8: end if
 *   9:
 *  10: M' <- BytesToBits(IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) ||
 *                        ctx || M)
 *   ...
 *
 * FIPS 204 Section 6.2, Algorithm 7 ML-DSA.Sign_internal(sk, M', rnd)
 *   ...
 *   6: mu <- H(BytesToBits(tr)||M', 64)
 *   ...
 *
 * @param [in, out] key     ML-DSA key.
 * @param [in, out] rng     Random number generator.
 * @param [in]      ctx     Context of signature.
 * @param [in]      ctxLen  Length of context.
 * @param [in]      msg     Message data to sign.
 * @param [in]      msgLen  Length of message data in bytes.
 * @param [out]     sig     Buffer to hold signature.
 * @param [in, out] sigLen  On in, length of buffer in bytes.
 *                          On out, the length of the signature in bytes.
 * @return  0 on success.
 * @return  BUFFER_E when the signature buffer is too small.
 * @return  MEMORY_E when memory allocation fails.
 * @return  Other negative when an error occurs.
 */
static int mldsa_sign_ctx_msg(wc_MlDsaKey* key, WC_RNG* rng,
    const byte* ctx, byte ctxLen, const byte* msg, word32 msgLen, byte* sig,
    word32 *sigLen)
{
    int ret = 0;
    const byte* pub_seed = key->k;
    const byte* k = pub_seed + MLDSA_PUB_SEED_SZ;
    const byte* tr = k + MLDSA_K_SZ;
    byte seedMu[MLDSA_RND_SZ + MLDSA_MU_SZ];
    byte* mu = seedMu + MLDSA_RND_SZ;
#ifdef WC_MLDSA_NONBLOCK
    int resumed = 0;
    byte muChk[MLDSA_MU_SZ];
#endif

    /* seedMu will hold the secret rnd||mu; baseline-zero and register it up
     * front (single-exit function) so any later exit is covered. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    XMEMSET(seedMu, 0, sizeof(seedMu));
    wc_MemZero_Add("mldsa sign seedMu", seedMu, sizeof(seedMu));
#endif
    /* Must have a random number generator. */
    if (rng == NULL) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WC_MLDSA_NONBLOCK
    if (ret == 0) {
        /* Resume: reuse the rnd||mu drawn on the first call so every attempt
         * signs under the same secret mask. */
        resumed = mldsa_nb_resume(key, MLDSA_NB_OP_SIGN, msg, msgLen, sig,
            seedMu, 0, mu);
    }
    if (!resumed)
#endif
    {
        if (ret == 0) {
            /* Step 7: Generate random seed. */
            ret = wc_RNG_GenerateBlock(rng, seedMu, MLDSA_RND_SZ);
        }
        if (ret == 0) {
            /* Step 6. Calculate mu. */
            ret = mldsa_hash256_ctx_msg(&key->shake, tr, MLDSA_TR_SZ, 0,
                ctx, ctxLen, msg, msgLen, mu, MLDSA_MU_SZ);
        }
    }
    if (ret == 0) {
        ret = mldsa_sign_with_seed_mu(key, seedMu, sig, sigLen);
    }
#ifdef WC_MLDSA_NONBLOCK
    if (resumed && (ret == 0)) {
        /* Resumed on the stored mu: the message must still hash to it. */
        ret = mldsa_hash256_ctx_msg(&key->shake, tr, MLDSA_TR_SZ, 0,
            ctx, ctxLen, msg, msgLen, muChk, MLDSA_MU_SZ);
        ret = mldsa_nb_sign_check(ret, mu, muChk, sig, *sigLen);
    }
    mldsa_nb_from_rng(key, ret);
    mldsa_nb_bind(key, ret, msg, msgLen);
#endif

    ForceZero(seedMu, sizeof(seedMu));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(seedMu, sizeof(seedMu));
#endif
    return ret;
}

/* Sign a message with the key and a random number generator.
 *
 * FIPS 204 Section 5.2, Algorithm 2 ML-DSA.Sign(sk, M, ctx)
 *   ...
 *   5: rnd <- B32  [Randomly generated.]
 *   6: if rnd = NULL then
 *   7:     return falsam
 *   8: end if
 *   9:
 *  10: M' <- BytesToBits(IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) ||
 *                        ctx || M)
 *   ...
 *
 * FIPS 204 Section 6.2, Algorithm 7 ML-DSA.Sign_internal(sk, M', rnd)
 *   ...
 *   6: mu <- H(BytesToBits(tr)||M', 64)
 *   ...
 *
 * @param [in, out] key     ML-DSA key.
 * @param [in, out] rng     Random number generator.
 * @param [in]      msg     Message data to sign.
 * @param [in]      msgLen  Length of message data in bytes.
 * @param [out]     sig     Buffer to hold signature.
 * @param [in, out] sigLen  On in, length of buffer in bytes.
 *                          On out, the length of the signature in bytes.
 * @return  0 on success.
 * @return  BUFFER_E when the signature buffer is too small.
 * @return  MEMORY_E when memory allocation fails.
 * @return  Other negative when an error occurs.
 */
#ifdef WOLFSSL_MLDSA_NO_CTX
static int mldsa_sign_msg(wc_MlDsaKey* key, WC_RNG* rng,
    const byte* msg, word32 msgLen, byte* sig, word32 *sigLen)
{
    int ret = 0;
    const byte* pub_seed = key->k;
    const byte* k = pub_seed + MLDSA_PUB_SEED_SZ;
    const byte* tr = k + MLDSA_K_SZ;
    byte seedMu[MLDSA_RND_SZ + MLDSA_MU_SZ];
    byte* mu = seedMu + MLDSA_RND_SZ;
#ifdef WC_MLDSA_NONBLOCK
    int resumed = 0;
    byte muChk[MLDSA_MU_SZ];
#endif

    /* seedMu will hold the secret rnd||mu; baseline-zero and register it up
     * front (single-exit function) so any later exit is covered. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    XMEMSET(seedMu, 0, sizeof(seedMu));
    wc_MemZero_Add("mldsa sign seedMu", seedMu, sizeof(seedMu));
#endif
    /* Must have a random number generator. */
    if (rng == NULL) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WC_MLDSA_NONBLOCK
    if (ret == 0) {
        /* Resume: reuse the rnd||mu drawn on the first call so every attempt
         * signs under the same secret mask. */
        resumed = mldsa_nb_resume(key, MLDSA_NB_OP_SIGN, msg, msgLen, sig,
            seedMu, 0, mu);
    }
    if (!resumed)
#endif
    {
        if (ret == 0) {
            /* Step 7: Generate random seed. */
            ret = wc_RNG_GenerateBlock(rng, seedMu, MLDSA_RND_SZ);
        }
        if (ret == 0) {
            /* Step 6. Calculate mu. */
            ret = mldsa_hash256(&key->shake, tr, MLDSA_TR_SZ, msg, msgLen,
                mu, MLDSA_MU_SZ);
        }
    }
    if (ret == 0) {
        ret = mldsa_sign_with_seed_mu(key, seedMu, sig, sigLen);
    }
#ifdef WC_MLDSA_NONBLOCK
    if (resumed && (ret == 0)) {
        /* Resumed on the stored mu: the message must still hash to it. */
        ret = mldsa_hash256(&key->shake, tr, MLDSA_TR_SZ, msg, msgLen,
            muChk, MLDSA_MU_SZ);
        ret = mldsa_nb_sign_check(ret, mu, muChk, sig, *sigLen);
    }
    mldsa_nb_from_rng(key, ret);
    mldsa_nb_bind(key, ret, msg, msgLen);
#endif

    ForceZero(seedMu, sizeof(seedMu));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(seedMu, sizeof(seedMu));
#endif
    return ret;
}
#endif /* WOLFSSL_MLDSA_NO_CTX */

/* Sign a pre-hashed message with the key and a seed.
 *
 * FIPS 204 Section 5.4.1, Algorithm 4 HashML-DSA.Sign(sk, M, ctx, PH)
 *   ...
 *  10: switch PH do
 *  11:    case SHA-256:
 *  12:       OID <-  IntegerToBytes(0x0609608648016503040201, 11)
 *  13:       PHm <- SHA256(M)    (not done here as hash is passed in)
 *   ...
 *  22: end switch
 *  23: M' <- BytesToBits(IntegerToBytes(1, 1) || IntegerToBytes(|ctx|, 1) ||
 *                        ctx || OID || PHm)
 *  24: sigma <- ML-DSA.Sign_internal(sk, M', rnd)
 *  25: return sigma
 *
 * FIPS 204 Section 6.2, Algorithm 7 ML-DSA.Sign_internal(sk, M', rnd)
 *   ...
 *   6: mu <- H(BytesToBits(tr)||M', 64)
 *   ...
 *
 * @param [in, out] key      ML-DSA key.
 * @param [in]      seed     Random seed.
 * @param [in]      ctx      Context of signature.
 * @param [in]      ctxLen   Length of context.
 * @param [in]      hashAlg  Hash algorithm used on message.
 * @param [in]      hash     Message hash to sign.
 * @param [in]      hashLen  Length of message hash in bytes.
 * @param [out]     sig      Buffer to hold signature.
 * @param [in, out] sigLen   On in, length of buffer in bytes.
 *                           On out, the length of the signature in bytes.
 * @return  0 on success.
 * @return  BUFFER_E when the signature buffer is too small.
 * @return  MEMORY_E when memory allocation fails.
 * @return  Other negative when an error occurs.
 */
static int mldsa_sign_ctx_hash_with_seed(wc_MlDsaKey* key,
    const byte* seed, const byte* ctx, byte ctxLen, int hashAlg,
    const byte* hash, word32 hashLen, byte* sig, word32 *sigLen)
{
    int ret = 0;
    const byte* pub_seed = key->k;
    const byte* k = pub_seed + MLDSA_PUB_SEED_SZ;
    const byte* tr = k + MLDSA_K_SZ;
    byte seedMu[MLDSA_RND_SZ + MLDSA_MU_SZ];
    byte* mu = seedMu + MLDSA_RND_SZ;
    byte oidMsgHash[MLDSA_HASH_OID_LEN + WC_MAX_DIGEST_SIZE];
    word32 oidMsgHashLen = 0;
#ifdef WC_MLDSA_NONBLOCK
    int resumed = 0;
    byte muChk[MLDSA_MU_SZ];
#endif

    /* seedMu will hold the secret rnd||mu; baseline-zero and register it up
     * front (single-exit function) so any later exit is covered. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    XMEMSET(seedMu, 0, sizeof(seedMu));
    wc_MemZero_Add("mldsa sign seedMu", seedMu, sizeof(seedMu));
#endif
    /* Check that the input hash length is valid. */
    if ((int)hashLen != wc_HashGetDigestSize((enum wc_HashType)hashAlg)) {
        ret = BAD_LENGTH_E;
    }
    if (ret == 0) {
        ret = mldsa_check_hash_strength(hashAlg, key->params->lambda);
    }

    if (ret == 0) {
        XMEMCPY(seedMu, seed, MLDSA_RND_SZ);

        ret = mldsa_get_hash_oid(hashAlg, oidMsgHash, &oidMsgHashLen);
    }
    if (ret == 0) {
        XMEMCPY(oidMsgHash + oidMsgHashLen, hash, hashLen);
        oidMsgHashLen += hashLen;

    #ifdef WC_MLDSA_NONBLOCK
        resumed = mldsa_nb_resume(key, MLDSA_NB_OP_SIGN, hash, hashLen, sig,
            seedMu, 1, mu);
        if (!resumed)
    #endif
        {
            /* Step 6. Calculate mu. */
            ret = mldsa_hash256_ctx_msg(&key->shake, tr, MLDSA_TR_SZ, 1,
                ctx, ctxLen, oidMsgHash, oidMsgHashLen, mu, MLDSA_MU_SZ);
        }
    }
    if (ret == 0) {
        ret = mldsa_sign_with_seed_mu(key, seedMu, sig, sigLen);
    }
#ifdef WC_MLDSA_NONBLOCK
    if (resumed && (ret == 0)) {
        /* Resumed on the stored mu: the message must still hash to it. */
        ret = mldsa_hash256_ctx_msg(&key->shake, tr, MLDSA_TR_SZ, 1,
            ctx, ctxLen, oidMsgHash, oidMsgHashLen, muChk, MLDSA_MU_SZ);
        ret = mldsa_nb_sign_check(ret, mu, muChk, sig, *sigLen);
    }
    mldsa_nb_bind(key, ret, hash, hashLen);
#endif

    ForceZero(seedMu, sizeof(seedMu));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(seedMu, sizeof(seedMu));
#endif
    return ret;
}

/* Sign a pre-hashed message with the key and a random number generator.
 *
 * FIPS 204 Section 5.4.1, Algorithm 4 HashML-DSA.Sign(sk, M, ctx, PH)
 *   ...
 *   5: rnd <- B32  [Randomly generated.]
 *   6: if rnd = NULL then
 *   7:     return falsam
 *   8: end if
 *   ...
 *
 * @param [in, out] key      ML-DSA key.
 * @param [in, out] rng      Random number generator.
 * @param [in]      ctx      Context of signature.
 * @param [in]      ctxLen   Length of context.
 * @param [in]      hashAlg  Hash algorithm used on message.
 * @param [in]      hash     Message hash to sign.
 * @param [in]      hashLen  Length of message hash in bytes.
 * @param [out]     sig      Buffer to hold signature.
 * @param [in, out] sigLen   On in, length of buffer in bytes.
 *                           On out, the length of the signature in bytes.
 * @return  0 on success.
 * @return  BUFFER_E when the signature buffer is too small.
 * @return  MEMORY_E when memory allocation fails.
 * @return  Other negative when an error occurs.
 */
static int mldsa_sign_ctx_hash(wc_MlDsaKey* key, WC_RNG* rng,
    const byte* ctx, byte ctxLen, int hashAlg, const byte* hash, word32 hashLen,
    byte* sig, word32 *sigLen)
{
    int ret = 0;
    byte seed[MLDSA_RND_SZ];

    /* Must have a random number generator. */
    if (rng == NULL) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
    #ifdef WC_MLDSA_NONBLOCK
        /* Resume: reuse the rnd drawn on the first call so every attempt
         * signs under the same secret mask. */
        if (!mldsa_nb_resume(key, MLDSA_NB_OP_SIGN, hash, hashLen, sig, seed,
                0, NULL))
    #endif
        {
            /* Step 7: Generate random seed. */
            ret = wc_RNG_GenerateBlock(rng, seed, MLDSA_RND_SZ);
        }
        /* seed now holds the secret signing randomness; register before use. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("mldsa sign_ctx_hash seed", seed, sizeof(seed));
#endif
    }

    if (ret == 0) {
        ret = mldsa_sign_ctx_hash_with_seed(key, seed, ctx, ctxLen, hashAlg,
            hash, hashLen, sig, sigLen);
    #ifdef WC_MLDSA_NONBLOCK
        mldsa_nb_from_rng(key, ret);
    #endif
    }

    ForceZero(seed, sizeof(seed));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(seed, sizeof(seed));
#endif
    return ret;
}

#endif /* !WOLFSSL_MLDSA_NO_SIGN */

#ifndef WOLFSSL_MLDSA_NO_VERIFY

#if !defined(WOLFSSL_MLDSA_VERIFY_SMALL_MEM) || \
     defined(WC_MLDSA_CACHE_PUB_VECTORS)
/* Make public vector from public key data.
 *
 * @param [in, out] key  Key with public key data.
 * @param [out]     t1   Vector in NTT form.
 */
static int mldsa_make_pub_vec(wc_MlDsaKey* key, sword32* t1)
{
    int ret;
    const wc_MlDsaParams* params = key->params;
    const byte* t1p = key->p + MLDSA_PUB_SEED_SZ;

    ret = mldsa_vec_decode_t1(t1p, params->k, t1);
    if (ret == 0) {
        ret = mldsa_vec_ntt_full(t1, params->k);
    }

#ifdef WC_MLDSA_CACHE_PUB_VECTORS
    if (ret == 0) {
        key->pubVecSet = 1;
    }
#endif
    return ret;
}
#endif

#ifdef MLDSA_VERIFY_SPARSE_C
/* Record the positions and signs of the tau non-zero coefficients of c.
 *
 * @param [in]  c        Polynomial with tau coefficients of 1 or -1.
 * @param [in]  tau      Number of non-zero coefficients.
 * @param [out] cSparse  Positions, then sign flags (1 for -1), tau bytes each.
 */
static void mldsa_make_sparse(const sword32* c, byte tau, byte* cSparse)
{
    unsigned int e;
    unsigned int j = 0;

    for (e = 0; (e < MLDSA_N) && (j < tau); e++) {
        if (c[e] != 0) {
            cSparse[j] = (byte)e;
            cSparse[tau + j] = (byte)(c[e] < 0);
            j++;
        }
    }
}

/* Rebuild c from its positions and signs.
 *
 * @param [in]  cSparse  Positions, then sign flags (1 for -1), tau bytes each.
 * @param [in]  tau      Number of non-zero coefficients.
 * @param [out] c        Polynomial with tau coefficients of 1 or -1.
 */
static void mldsa_expand_sparse(const byte* cSparse, byte tau, sword32* c)
{
    unsigned int j;

    XMEMSET(c, 0, MLDSA_POLY_SIZE);
    for (j = 0; j < tau; j++) {
        c[cSparse[j]] = 1 - 2 * (sword32)cSparse[tau + j];
    }
}
#endif /* MLDSA_VERIFY_SPARSE_C */

/* Verify signature of message using public key.
 *
 * FIPS 204 Section 5.3, Algorithm 3 ML-DSA.Verify(pk, M, sigma, ctx)
 *  1: (rho, t1) <- pkDecode(pk)
 *  2: (c_tilde, z, h) <- sigDecode(sigma)
 *  3: if h = falsam then return false
 *  4: end if
 *  5: A_circum <- ExpandS(rho)
 *  6: tr <- H(BytesToBits(pk), 512)
 *  7: mu <- H(tr||M, 512)
 *  8: (c1_tilde, c2_tilde) E {0,1}256 x {0,1)2*lambda-256 <- c_tilde
 *  9: c <- SampleInBall(c1_tilde)
 * 10: w'approx <- NTT-1(A_circum o NTT(z) - NTT(c) o NTT(t1.2^d))
 * 11: w1' <- UseHint(h, w'approx)
 * 12: c'_tilde < H(mu||w1Encode(w1'), 2*lambda)
 * 13: return [[ ||z||inf < GAMMA1 - BETA]] and [[c_tilde = c'_tilde]] and
 *             [[number of 1's in h is <= OMEGA
 *
 * @param [in, out] key     ML-DSA key.
 * @param [in]      mu      Data to verify.
 * @param [in]      sig     Signature to verify message.
 * @param [in]      sigLen  Length of message in bytes.
 * @param [out]     res     1 when the signature is valid, else 0, including
 *                          when an error is returned.
 * @return  0 on success.
 * @return  SIG_VERIFY_E when hint is malformed.
 * @return  BUFFER_E when the length of the signature does not match
 *          parameters.
 * @return  MEMORY_E when memory allocation fails.
 * @return  Other negative when an error occurs.
 */
#ifdef WOLFSSL_MLDSA_VERIFY_PRECOMP_A
/* Return the attached matrix A only while it still matches the key.
 *
 * The setter checks rho once, but SetParams(), a public-key import or key
 * generation can replace the key underneath a matrix that is already
 * attached.  Indexing a level-44 matrix with level-87 k and l would read off
 * the end of the caller's array, so re-derive validity here rather than trust
 * the one-time check.  A mismatch simply falls back to expanding A, which is
 * always correct - only slower. */
static const sword32* mldsa_precomp_a(const wc_MlDsaKey* key)
{
    const wc_MlDsaParams* params = key->params;

    if ((key->aPre == NULL) || (params == NULL) || (!key->pubKeySet)) {
        return NULL;
    }
    if (key->aPreLen !=
            (word32)params->k * (word32)params->l * MLDSA_N) {
        return NULL;
    }
    if (XMEMCMP(key->aPreRho, key->p, MLDSA_PUB_SEED_SZ) != 0) {
        return NULL;
    }

    return key->aPre;
}
#endif /* WOLFSSL_MLDSA_VERIFY_PRECOMP_A */

static int mldsa_verify_with_mu(wc_MlDsaKey* key, const byte* mu,
    const byte* sig, word32 sigLen, int* res)
{
#ifndef WOLFSSL_MLDSA_VERIFY_SMALL_MEM
    int ret = 0;
    const wc_MlDsaParams* params = key->params;
    const byte* pub_seed = key->p;
    const byte* commit = sig;
    const byte* ze = sig + params->lambda / 4;
    const byte* h = ze + params->zEncSz;
    sword32* a = NULL;
    sword32* t1 = NULL;
    sword32* c = NULL;
    sword32* z = NULL;
    sword32* w = NULL;
    sword32* t1c = NULL;
#ifdef WOLFSSL_MLDSA_VERIFY_PRECOMP_A
    /* aPre is the caller's flash-resident matrix when usable; aRead is what
     * the multiply consumes, so the expansion and its buffer drop out. */
    const sword32* aPre = mldsa_precomp_a(key);
#endif
    const sword32* aRead = NULL;
    byte commit_calc[MLDSA_TR_SZ];
    byte* w1e = NULL;
    int valid = 0;
    sword32 hi;

    /* Ensure the signature is the right size for the parameters. */
    if (sigLen != params->sigSz) {
        ret = BUFFER_E;
    }
    if (ret == 0) {
        /* Step 13: Verify the hint is well-formed. */
        ret = mldsa_check_hint(h, params->k, params->omega);
    }

    /* Allocate memory for large intermediates. */
#ifdef WC_MLDSA_CACHE_MATRIX_A
#ifndef WC_MLDSA_FIXED_ARRAY
    if ((ret == 0) && (key->a == NULL)) {
        key->a = (sword32*)XMALLOC(params->aSz, key->heap,
            DYNAMIC_TYPE_MLDSA);
        if (key->a == NULL) {
            ret = MEMORY_E;
        }
        else {
            XMEMSET(key->a, 0, params->aSz);
        }
    }
#endif
    if (ret == 0) {
        a = key->a;
    }
#endif
#ifdef WC_MLDSA_CACHE_PUB_VECTORS
#ifndef WC_MLDSA_FIXED_ARRAY
    if ((ret == 0) && (key->t1 == NULL)) {
        key->t1 = (sword32*)XMALLOC(params->s2Sz, key->heap,
            DYNAMIC_TYPE_MLDSA);
        if (key->t1 == NULL) {
            ret = MEMORY_E;
        }
        else {
            XMEMSET(key->t1, 0, params->s2Sz);
        }
    }
#endif
    if (ret == 0) {
        t1 = key->t1;
    }
#endif
    if (ret == 0) {
        unsigned int allocSz;

        /* z, c, w, t1/t1c */
        allocSz = (unsigned int)MLDSA_POLY_SIZE + params->s1Sz +
            params->s2Sz + params->s2Sz;
#ifndef WC_MLDSA_CACHE_MATRIX_A
        /* a - not needed when the caller supplied the matrix. */
#ifdef WOLFSSL_MLDSA_VERIFY_PRECOMP_A
        if (aPre == NULL)
#endif
        {
            allocSz += params->aSz;
        }
#endif

        z = (sword32*)XMALLOC(allocSz, key->heap, DYNAMIC_TYPE_MLDSA);
        if (z == NULL) {
            ret = MEMORY_E;
        }
        else {
            XMEMSET(z, 0, allocSz);
            c   = z  + params->s1Sz / sizeof(*z);
            w   = c  + MLDSA_N;
#ifndef WC_MLDSA_CACHE_PUB_VECTORS
            t1  = w  + params->s2Sz / sizeof(*w);
            t1c = t1;
#else
            t1c = w  + params->s2Sz / sizeof(*w);
#endif
#ifndef WC_MLDSA_CACHE_MATRIX_A
            a   = t1 + params->s2Sz / sizeof(*t1);
#endif
            w1e = (byte*)c;
        }
    }

    if (ret == 0) {
        /* Step 2: Decode z from signature. */
        ret = mldsa_vec_decode_gamma1(ze, params->l, params->gamma1_bits, z);
        /* Step 13: Check z is valid - values are low enough. */
        hi = ((sword32)1 << params->gamma1_bits) - params->beta;
        if (ret == 0) {
            ret = mldsa_vec_check_low(z, params->l, hi, &valid);
        }
    }
    if ((ret == 0) && valid) {
#ifdef WC_MLDSA_CACHE_PUB_VECTORS
        /* Check that we haven't already cached the public vector. */
        if (!key->pubVecSet)
#endif
        {
            /* Step 1: Decode and NTT vector t1. */
            ret = mldsa_make_pub_vec(key, t1);
        }

#ifdef WOLFSSL_MLDSA_VERIFY_PRECOMP_A
        if (aPre != NULL) {
            /* A was expanded off target and lives in flash: no allocation and
             * no SHAKE128 rejection sampling. */
            aRead = aPre;
        }
        else
#endif
        {
#ifdef WC_MLDSA_CACHE_MATRIX_A
            /* Use the cached matrix A only if it is the public key's. */
            if ((ret == 0) && ((!key->aSet) ||
                    (XMEMCMP(key->aRho, pub_seed, MLDSA_PUB_SEED_SZ) != 0)))
#else
            if (ret == 0)
#endif
            {
                /* Step 5: Expand pub seed to compute matrix A. */
                ret = mldsa_expand_a(&key->shake, pub_seed, params->k,
                    params->l, a, key->heap);
#ifdef WC_MLDSA_CACHE_MATRIX_A
                /* Whether we have cached A is dependent on success of
                 * operation. */
                XMEMCPY(key->aRho, pub_seed, MLDSA_PUB_SEED_SZ);
                key->aSet = (ret == 0);
#endif
            }
            aRead = a;
        }
    }
    if ((ret == 0) && valid) {
        /* Step 9: Compute c from commit. */
        ret = mldsa_sample_in_ball(params->level, &key->shake, commit,
            params->lambda / 4, params->tau, c, key->heap);
    }
    if ((ret == 0) && valid) {
        /* Step 10: w = NTT-1(A o NTT(z) - NTT(c) o NTT(t1)) */
        ret = mldsa_vec_ntt_full(z, params->l);
        if (ret == 0) {
            ret = mldsa_matrix_mul(w, aRead, z, params->k, params->l);
        }
    #ifdef WOLFSSL_MLDSA_SMALL
        if (ret == 0) {
            ret = mldsa_vec_red(w, params->k);
        }
    #endif
        if (ret == 0) {
            ret = mldsa_ntt_small_full(c);
        }
        if (ret == 0) {
            ret = mldsa_vec_mul(t1c, c, t1, params->k);
        }
        if (ret == 0) {
            ret = mldsa_vec_sub(w, t1c, params->k);
        }
        if (ret == 0) {
            ret = mldsa_vec_invntt_full(w, params->k);
        }
        /* Step 11: Use hint to give full w1. */
        if (ret == 0) {
            ret = mldsa_vec_use_hint(w, params->k, params->gamma2,
                params->omega, h);
        }
        /* Step 12: Encode w1. */
        if (ret == 0) {
            ret = mldsa_vec_encode_w1(w, params->k, params->gamma2, w1e);
        }
        if (ret == 0) {
            /* Step 12: Hash mu and encoded w1. */
            ret = mldsa_hash256(&key->shake, mu, MLDSA_MU_SZ, w1e,
                params->w1EncSz, commit_calc, params->lambda / 4);
        }
    }
    if ((ret == 0) && valid) {
        /* Step 13: Compare commit. */
        valid = (XMEMCMP(commit, commit_calc, params->lambda / 4) == 0);
    }

    *res = (ret == 0) ? valid : 0;
    XFREE(z, key->heap, DYNAMIC_TYPE_MLDSA);
    return ret;
#else
    int ret = 0;
    const wc_MlDsaParams* params = key->params;
    const byte* pub_seed = key->p;
    const byte* t1p = pub_seed + MLDSA_PUB_SEED_SZ;
    const byte* commit = sig;
    const byte* ze = sig + params->lambda / 4;
    const byte* h = ze + params->zEncSz;
#if !defined(WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM) && \
    !defined(MLDSA_VERIFY_W1_IN_BLOCK)
    sword32* t1 = NULL;
    /* aBuf is the scratch the rejection sampler writes; a is what the pointwise
     * loops read.  With a precomputed matrix they differ - a points straight at
     * the caller's flash-resident A and aBuf is unused. */
    sword32* aBuf = NULL;
#endif
    const sword32* a = NULL;
#ifdef WOLFSSL_MLDSA_VERIFY_PRECOMP_A
    const sword32* aPre = mldsa_precomp_a(key);
#endif
#ifdef MLDSA_VERIFY_SPARSE_C
    byte* cSparse = NULL;
#endif
    sword32* c = NULL;
    sword32* z = NULL;
    sword32* w = NULL;
#ifdef MLDSA_VERIFY_POLY64
    sword64* t64 = NULL;
#endif
    byte*    block = NULL;
#ifndef WOLFSSL_MLDSA_VERIFY_NO_MALLOC
    void* work = NULL;
#endif
    wc_Shake* w1Shake = NULL;
    int w1ShakeInit = 0;
    byte commit_calc[MLDSA_TR_SZ];
    int valid = 0;
    sword32 hi;
    unsigned int r;
    byte o;
    byte* encW1;
    byte* seed = commit_calc;
    /* Phase cursor for the resumable switch below. Stays 0 (runs every phase
     * via fall-through) unless a non-blocking context advances it. */
    int nbState = 0;
#ifdef WC_MLDSA_NONBLOCK
    int nbFresh;
#endif
#ifdef WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM
    /* Bytes of encoded z per polynomial - z is streamed one poly at a time. */
    word32 zStride = (word32)(MLDSA_N / 8) * (word32)(params->gamma1_bits + 1);
#endif
#ifndef WOLFSSL_MLDSA_VERIFY_NO_MALLOC
#ifdef WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM
    /* Only one polynomial of z is held at a time in this mode. */
    unsigned int zSz = (unsigned int)MLDSA_POLY_SIZE;
#else
    unsigned int zSz = (unsigned int)params->s1Sz;
#endif
#endif

#ifdef WC_MLDSA_NONBLOCK
    /* Resume only the verify of this mu against the signature here. */
    nbFresh = mldsa_nb_begin(key, MLDSA_NB_OP_VERIFY, mu, MLDSA_RND_SZ,
        MLDSA_MU_SZ, sig);
#endif
    /* Ensure the signature is the right size for the parameters. */
    if (sigLen != params->sigSz) {
        ret = BUFFER_E;
    }
    if (ret == 0) {
        /* Step 13: Verify the hint is well-formed. */
        ret = mldsa_check_hint(h, params->k, params->omega);
    }
#ifdef WC_MLDSA_NONBLOCK
    if ((ret == 0) && nbFresh) {
        /* z and c are taken from the signature now, the hint and commitment
         * later: bind the operation to all of it. */
        ret = mldsa_shake256(&key->shake, sig, sigLen, key->nb->seedMu,
            MLDSA_RND_SZ);
    }
#endif

#ifndef WOLFSSL_MLDSA_VERIFY_NO_MALLOC
    /* Allocate memory for large intermediates. */
    if (ret == 0) {
        unsigned int allocSz;

    #if defined(WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM) || \
        defined(MLDSA_VERIFY_W1_IN_BLOCK)
        /* w1Shake, z, [c-1], w-1, block, [cSparse]. The smallest holds one
         * polynomial of z and NTT(c) in it while a row starts. */
        allocSz  = zSz + (unsigned int)MLDSA_POLY_SIZE;
    #else
        /* w1Shake, z, [c-1], w-1, t1-1, [t64], block, [cSparse] */
        allocSz  = zSz + 2U * (unsigned int)MLDSA_POLY_SIZE;
    #endif
        allocSz += (unsigned int)sizeof(wc_Shake) +
                   (unsigned int)MLDSA_VERIFY_BLOCK_SZ;
    #ifdef MLDSA_VERIFY_SPARSE_C
        allocSz += 2U * (unsigned int)params->tau;
    #else
        allocSz += (unsigned int)MLDSA_POLY_SIZE;
    #endif
    #ifdef MLDSA_VERIFY_POLY64
        allocSz += (unsigned int)MLDSA_POLY_SIZE * 2U;
    #endif
    #ifdef WC_MLDSA_NONBLOCK
        if ((key->nb != NULL) && (key->nb->work != NULL)) {
            /* Resume: reuse the working allocation from the previous call. */
            work = key->nb->work;
        }
        else
    #endif
        {
            work = XMALLOC(allocSz, key->heap, DYNAMIC_TYPE_MLDSA);
        #ifdef WC_MLDSA_NONBLOCK
            if ((work != NULL) && (key->nb != NULL)) {
                key->nb->work = work;
                key->nb->workSz = allocSz;
            }
        #endif
        }
        if (work == NULL) {
            ret = MEMORY_E;
        }
        else {
        #ifdef WC_MLDSA_NONBLOCK
            /* Only zero the buffers on the first call; a resume must keep what
             * earlier phases wrote. */
            if ((key->nb == NULL) || (key->nb->state == 0))
        #endif
            {
                XMEMSET(work, 0, allocSz);
            }
            w1Shake = (wc_Shake*)work;
            z     = (sword32*)(w1Shake + 1);
        #ifdef MLDSA_VERIFY_SPARSE_C
            w     = z + zSz / sizeof(*z);
        #else
            c     = z + zSz / sizeof(*z);
            w     = c + MLDSA_N;
        #endif
        #if defined(WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM) || \
            defined(MLDSA_VERIFY_W1_IN_BLOCK)
            block = (byte*)(w + MLDSA_N);
        #else
            t1    = w + MLDSA_N;
            aBuf  = t1;
        #ifdef MLDSA_VERIFY_POLY64
            t64   = (sword64*)(t1 + MLDSA_N);
            block = (byte*)(t64 + MLDSA_N);
        #else
            block = (byte*)(t1 + MLDSA_N);
        #endif
        #endif
        #ifdef MLDSA_VERIFY_SPARSE_C
            cSparse = block + MLDSA_VERIFY_BLOCK_SZ;
        #endif
        }
    }
#else
    if (ret == 0) {
        z = key->z;
    #ifdef MLDSA_VERIFY_SPARSE_C
        cSparse = key->cSparse;
    #else
        c = key->c;
    #endif
        w = key->w;
        w1Shake = &key->w1Shake;
    #if !defined(WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM) && \
        !defined(MLDSA_VERIFY_W1_IN_BLOCK)
        t1 = key->vt1;
        aBuf = t1;
    #endif
        block = key->h;
    #ifdef MLDSA_VERIFY_POLY64
        t64 = key->t64;
    #endif
    }
#endif

#ifdef WC_MLDSA_NONBLOCK
    if (key->nb != NULL) {
        nbState = key->nb->state;
    }
    /* State only advances past the decode/NTT/sample phases once z checked out
     * valid, so on resume valid is implied. */
    if (nbState >= 1) {
        valid = 1;
    }
#endif
    /* Resumable phases: each case yields after it runs for a non-blocking
     * context; a NULL context falls through them all and verifies in one
     * call. */
    switch (nbState) {
    case 0:
    if (ret == 0) {
        /* Step 13: Check z is valid - values are low enough. */
        hi = ((sword32)1 << params->gamma1_bits) - params->beta;
#ifdef WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM
        {
            /* Step 2/13: Stream z one polynomial at a time for the range check;
             * the per-poly NTT happens inside the matrix loop below. */
            const byte*  zp = ze;
            unsigned int zi;

            valid = 1;
            for (zi = 0; (ret == 0) && valid && (zi < params->l); zi++) {
                ret = mldsa_decode_gamma1(zp, params->gamma1_bits, z);
                valid = mldsa_check_low(z, hi);
                zp += zStride;
            }
        }
#else
        /* Step 2: Decode z from signature. */
        if (ret == 0) {
            ret = mldsa_vec_decode_gamma1(ze, params->l,
                params->gamma1_bits, z);
        }
        if (ret == 0) {
            ret = mldsa_vec_check_low(z, params->l, hi, &valid);
        }
#endif
    }
    if ((ret == 0) && valid) {
#ifndef WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM
        /* Step 10: NTT(z) */
        ret = mldsa_vec_ntt_full(z, params->l);
#endif
    }
    if ((ret == 0) && valid) {

         /* Step 9: Compute c from first 256 bits of commit. */
#ifdef MLDSA_VERIFY_SPARSE_C
         ret = mldsa_sample_in_ball_ex(params->level, &key->shake, commit,
             params->lambda / 4, params->tau, w, block);
         if (ret == 0) {
             mldsa_make_sparse(w, params->tau, cSparse);
         }
#else
         ret = mldsa_sample_in_ball_ex(params->level, &key->shake, commit,
             params->lambda / 4, params->tau, c, block);
#endif
    }
#ifdef WC_MLDSA_NONBLOCK
    /* Yield before the expensive per-row matrix loop. Only reached when the
     * signature decoded valid; an invalid z falls through to the result. */
    if ((key->nb != NULL) && (ret == 0) && valid) {
        key->nb->state = 1;
        ret = MP_WOULDBLOCK;
        break;
    }
#endif
    FALL_THROUGH;
    case 1:
#ifndef MLDSA_VERIFY_SPARSE_C
    if ((ret == 0) && valid) {
        ret = mldsa_ntt_small_full(c);
    }
#endif
#ifdef WC_MLDSA_NONBLOCK
    if ((key->nb != NULL) && (ret == 0) && valid) {
        key->nb->state = 2;
        key->nb->row = 0;
        key->nb->hintPos = 0;
    #ifndef MLDSA_VERIFY_SPARSE_C
        ret = MP_WOULDBLOCK;
        break;
    #endif
    }
#endif
    FALL_THROUGH;
    case 2:
    if ((ret == 0) && valid) {
        unsigned int r0 = 0;

        o = 0;
    #ifdef WC_MLDSA_NONBLOCK
        if (key->nb != NULL) {
            r0 = key->nb->row;
            o = key->nb->hintPos;
        }
    #endif
    #ifdef WC_MLDSA_NONBLOCK
        if ((key->nb != NULL) && (key->nb->shake != NULL)) {
            /* A resumed row finds the hash already started. */
            w1ShakeInit = 1;
        }
        else
    #endif
        {
            /* Step 12: Hash mu now and w1 as each row is made. */
        #ifdef WOLF_CRYPTO_CB
            ret = wc_InitShake256(w1Shake, key->heap, key->devId);
        #else
            ret = wc_InitShake256(w1Shake, key->heap, INVALID_DEVID);
        #endif
            if (ret == 0) {
                w1ShakeInit = 1;
            #ifdef WC_MLDSA_NONBLOCK
                if (key->nb != NULL) {
                    key->nb->shake = w1Shake;
                }
            #endif
                ret = wc_Shake256_Update(w1Shake, mu, MLDSA_MU_SZ);
            }
        }
        t1p = pub_seed + MLDSA_PUB_SEED_SZ +
            (size_t)r0 * (MLDSA_U * MLDSA_N / 8);

        /* Copy the seed into a buffer that has space for s and r. */
        XMEMCPY(seed, pub_seed, MLDSA_PUB_SEED_SZ);
        /* Step 1: Loop over first dimension of matrix. */
        for (r = r0; (ret == 0) && (r < params->k); r++) {
            unsigned int s;
            unsigned int e;
            const sword32* zt = z;
            /* Source of this polynomial of t1 for the multiply below. The
             * result goes to w either way, so a cached polynomial is read in
             * place rather than copied. */
            const sword32* t1v = w;
#ifdef MLDSA_VERIFY_SPARSE_C
        #ifdef WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM
            /* Rebuild NTT(c) in z, which is free until below. */
            c = z;
        #else
            /* Rebuild NTT(c) in the scratch of A, which is free until below. */
            c = aBuf;
        #endif
            if (ret == 0) {
                mldsa_expand_sparse(cSparse, params->tau, c);
                ret = mldsa_ntt_small_full(c);
            }
#endif

#ifdef WC_MLDSA_CACHE_PUB_VECTORS
            if (key->pubVecSet) {
                /* Cached vector is already decoded and transformed. */
                t1v = key->t1 + (size_t)r * MLDSA_N;
            }
            else
#endif
            {
                /* Step 1: Decode and NTT vector t1. */
                if (ret == 0) {
                    ret = mldsa_decode_t1(t1p, w);
                }
                if (ret == 0) {
                    ret = mldsa_ntt_full(w);
                }
            }
            /* Next polynomial. */
            t1p += MLDSA_U * MLDSA_N / 8;

    #ifndef MLDSA_VERIFY_POLY64
        #ifdef WOLFSSL_MLDSA_SMALL
            for (e = 0; e < MLDSA_N; e++) {
                w[e] = -mldsa_mont_red((sword64)c[e] * t1v[e]);
            }
        #else
            for (e = 0; e < MLDSA_N; e += 8) {
                w[e+0] = -mldsa_mont_red((sword64)c[e+0] * t1v[e+0]);
                w[e+1] = -mldsa_mont_red((sword64)c[e+1] * t1v[e+1]);
                w[e+2] = -mldsa_mont_red((sword64)c[e+2] * t1v[e+2]);
                w[e+3] = -mldsa_mont_red((sword64)c[e+3] * t1v[e+3]);
                w[e+4] = -mldsa_mont_red((sword64)c[e+4] * t1v[e+4]);
                w[e+5] = -mldsa_mont_red((sword64)c[e+5] * t1v[e+5]);
                w[e+6] = -mldsa_mont_red((sword64)c[e+6] * t1v[e+6]);
                w[e+7] = -mldsa_mont_red((sword64)c[e+7] * t1v[e+7]);
            }
        #endif
    #else
        #ifdef WOLFSSL_MLDSA_SMALL
            for (e = 0; e < MLDSA_N; e++) {
                t64[e] = -(sword64)c[e] * t1v[e];
            }
        #else
            for (e = 0; e < MLDSA_N; e += 8) {
                t64[e+0] = -(sword64)c[e+0] * t1v[e+0];
                t64[e+1] = -(sword64)c[e+1] * t1v[e+1];
                t64[e+2] = -(sword64)c[e+2] * t1v[e+2];
                t64[e+3] = -(sword64)c[e+3] * t1v[e+3];
                t64[e+4] = -(sword64)c[e+4] * t1v[e+4];
                t64[e+5] = -(sword64)c[e+5] * t1v[e+5];
                t64[e+6] = -(sword64)c[e+6] * t1v[e+6];
                t64[e+7] = -(sword64)c[e+7] * t1v[e+7];
            }
        #endif
    #endif

            /* Step 5: Expand pub seed to compute matrix A. */
            /* Put r into buffer to be hashed. */
            seed[MLDSA_PUB_SEED_SZ + 1] = (byte)r;
            for (s = 0; (ret == 0) && (s < params->l); s++) {
                /* Put s into buffer to be hashed. */
                seed[MLDSA_PUB_SEED_SZ + 0] = (byte)s;
            #ifdef WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM
                /* Step 2/10: Decode and NTT this z polynomial on demand (z is
                 * not kept as a whole vector in this mode). */
                if (ret == 0) {
                    ret = mldsa_decode_gamma1(ze + (word32)s * zStride,
                        params->gamma1_bits, z);
                }
                if (ret == 0) {
                    ret = mldsa_ntt_full(z);
                }
                zt = z;
            #endif
                /* Step 3: Create polynomial from hashing seed. */
                a = NULL;
            #ifdef WOLFSSL_MLDSA_VERIFY_PRECOMP_A
                if (aPre != NULL) {
                    /* A was expanded off-target and lives in flash: skip the
                     * SHAKE128 rejection sampling entirely. */
                    a = aPre +
                        ((word32)r * (word32)params->l + (word32)s) * MLDSA_N;
                }
                else
            #endif
                {
            #if defined(MLDSA_VERIFY_FUSED_A)
                    /* Step 10: A o NTT(z) added to w as A is sampled. */
                    if (ret == 0) {
                        ret = mldsa_rej_ntt_poly_mul_acc(&key->shake, seed,
                            zt, w, NULL, 0, block);
                    }
            #else
                    if (ret == 0) {
                        ret = mldsa_rej_ntt_poly_ex(&key->shake, seed, aBuf,
                            block);
                    }
                    a = aBuf;
            #endif
                }

                /* Step 10: w = A o NTT(z) - NTT(c) o NTT(t1) */
                if (a != NULL) {
            #ifndef MLDSA_VERIFY_POLY64
                #ifdef WOLFSSL_MLDSA_SMALL
                    for (e = 0; e < MLDSA_N; e++) {
                        w[e] += mldsa_mont_red((sword64)a[e] * zt[e]);
                    }
                #else
                    for (e = 0; e < MLDSA_N; e += 8) {
                        w[e+0] += mldsa_mont_red((sword64)a[e+0] * zt[e+0]);
                        w[e+1] += mldsa_mont_red((sword64)a[e+1] * zt[e+1]);
                        w[e+2] += mldsa_mont_red((sword64)a[e+2] * zt[e+2]);
                        w[e+3] += mldsa_mont_red((sword64)a[e+3] * zt[e+3]);
                        w[e+4] += mldsa_mont_red((sword64)a[e+4] * zt[e+4]);
                        w[e+5] += mldsa_mont_red((sword64)a[e+5] * zt[e+5]);
                        w[e+6] += mldsa_mont_red((sword64)a[e+6] * zt[e+6]);
                        w[e+7] += mldsa_mont_red((sword64)a[e+7] * zt[e+7]);
                    }
                #endif
            #else
                #ifdef WOLFSSL_MLDSA_SMALL
                    for (e = 0; e < MLDSA_N; e++) {
                        t64[e] += (sword64)a[e] * zt[e];
                    }
                #else
                    for (e = 0; e < MLDSA_N; e += 8) {
                        t64[e+0] += (sword64)a[e+0] * zt[e+0];
                        t64[e+1] += (sword64)a[e+1] * zt[e+1];
                        t64[e+2] += (sword64)a[e+2] * zt[e+2];
                        t64[e+3] += (sword64)a[e+3] * zt[e+3];
                        t64[e+4] += (sword64)a[e+4] * zt[e+4];
                        t64[e+5] += (sword64)a[e+5] * zt[e+5];
                        t64[e+6] += (sword64)a[e+6] * zt[e+6];
                        t64[e+7] += (sword64)a[e+7] * zt[e+7];
                    }
                #endif
            #endif
                }
                /* Next polynomial. */
                zt += MLDSA_N;
            }
        #ifdef MLDSA_VERIFY_POLY64
            if (ret == 0) {
                for (e = 0; e < MLDSA_N; e++) {
                    w[e] = mldsa_mont_red(t64[e]);
                }
            }
        #else
            /* Sum of l + 1 Montgomery products reaches (l + 1)*Q; bring it
             * back inside |x| < Q, where mldsa_invntt_full() cannot
             * overflow. */
            if (ret == 0) {
                ret = mldsa_poly_red(w);
            }
        #endif
        #ifdef WOLFSSL_MLDSA_CHECK_INVNTT_BOUND
            /* Out-of-range input would overflow the inverse NTT. */
            if (ret == 0) {
                ret = mldsa_check_invntt_bound(w);
            }
        #endif

            /* Step 10: w = NTT-1(A o NTT(z) - NTT(c) o NTT(t1)) */
            if (ret == 0) {
                ret = mldsa_invntt_full(w);
            }
            /* This row of w1 is encoded into free scratch and hashed. */
        #ifdef WOLFSSL_MLDSA_VERIFY_SMALLEST_MEM
            encW1 = (byte*)z;
        #elif defined(MLDSA_VERIFY_W1_IN_BLOCK)
            encW1 = block;
        #else
            encW1 = (byte*)aBuf;
        #endif

        #ifndef WOLFSSL_NO_ML_DSA_44
            if (params->gamma2 == MLDSA_Q_LOW_88) {
                if (ret == 0) {
                    /* Step 11: Use hint to give full w1. */
#if defined(MLDSA_ASM_DECOMPOSE)
                    ret = SAVE_VECTOR_REGISTERS2();
                    if (ret == 0) {
                        mldsa_use_hint_neon(w, h, h[params->omega + r], 1,
                            &o);
                        RESTORE_VECTOR_REGISTERS();
                    }
#else
                    mldsa_use_hint_88(w, h, r, &o);
#endif
                }
                if (ret == 0) {
                    /* Step 12: Encode w1. */
                    ret = mldsa_encode_w1_88(w, encW1);
                }
            }
            else
        #endif
        #if !defined(WOLFSSL_NO_ML_DSA_65) || !defined(WOLFSSL_NO_ML_DSA_87)
            if (params->gamma2 == MLDSA_Q_LOW_32) {
                if (ret == 0) {
                    /* Step 11: Use hint to give full w1. */
#if defined(MLDSA_ASM_DECOMPOSE)
                    ret = SAVE_VECTOR_REGISTERS2();
                    if (ret == 0) {
                        mldsa_use_hint_neon(w, h, h[params->omega + r], 0,
                            &o);
                        RESTORE_VECTOR_REGISTERS();
                    }
#else
                    mldsa_use_hint_32(w, h, params->omega, r, &o);
#endif
                }
                if (ret == 0) {
                    /* Step 12: Encode w1. */
                    ret = mldsa_encode_w1_32(w, encW1);
                }
            }
            else
        #endif
            {
            }
            if (ret == 0) {
                ret = wc_Shake256_Update(w1Shake, encW1,
                    (word32)params->w1EncSz / params->k);
            }
        #ifdef WC_MLDSA_NONBLOCK
            /* Yield per row so one slice is about a single row's work. */
            if ((key->nb != NULL) && (ret == 0) &&
                    (r + 1 < (unsigned int)params->k)) {
                key->nb->row = (word16)(r + 1);
                key->nb->hintPos = o;
                key->nb->state = 2;
                ret = MP_WOULDBLOCK;
            }
        #endif
        }
    }
    if (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK)) {
        break;
    }
    FALL_THROUGH;
    case 3:
    if ((ret == 0) && valid) {
        ret = wc_Shake256_Final(w1Shake, commit_calc, params->lambda / 4);
    }
    if ((ret == 0) && valid) {
        /* Step 13: Compare commit. */
        valid = (XMEMCMP(commit, commit_calc, params->lambda / 4) == 0);
    }
        break;
    default:
        break;
    }
    if (w1ShakeInit && (ret != WC_NO_ERR_TRACE(MP_WOULDBLOCK))) {
        wc_Shake256_Free(w1Shake);
    #ifdef WC_MLDSA_NONBLOCK
        if (key->nb != NULL) {
            key->nb->shake = NULL;
        }
    #endif
    }

#ifdef WC_MLDSA_NONBLOCK
    if ((ret == 0) && (key->nb != NULL) && (!nbFresh)) {
        /* A final result, accepting or not, on a resumed call: the signature
         * must still be the one the operation started on. */
        ret = mldsa_shake256(&key->shake, sig, sigLen, commit_calc,
            MLDSA_RND_SZ);
        if ((ret == 0) && (XMEMCMP(commit_calc, key->nb->seedMu,
                MLDSA_RND_SZ) != 0)) {
            ret = BAD_STATE_E;
        }
    }
#endif
    *res = (ret == 0) ? valid : 0;
#ifndef WOLFSSL_MLDSA_VERIFY_NO_MALLOC
#ifdef WC_MLDSA_NONBLOCK
    if ((key->nb != NULL) && (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK))) {
        /* Yielding: keep the working allocation for the next call. */
    }
    else if (key->nb != NULL) {
        /* Final result or error: release the working allocation, which the
         * context owns even when this call failed before picking it up, and
         * reset the context. */
        mldsa_nb_release(key);
    }
    else
#endif
    {
        XFREE(work, key->heap, DYNAMIC_TYPE_MLDSA);
    }
#endif
    return ret;
#endif /* !WOLFSSL_MLDSA_VERIFY_SMALL_MEM */
}

/* Check the key can be used to verify.
 *
 * @param [in] key  ML-DSA key.
 * @return  0 when the key has parameters and a public key.
 * @return  BAD_FUNC_ARG when key is NULL or parameters are not set.
 * @return  PUBLIC_KEY_E when no public key is set.
 */
static int mldsa_verify_key_check(const wc_MlDsaKey* key)
{
    int ret = 0;

    if ((key == NULL) || (key->params == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    else if (!key->pubKeySet) {
        ret = PUBLIC_KEY_E;
    }

    return ret;
}

/* Verify signature of message using public key.
 *
 * @param [in, out] key     ML-DSA key.
 * @param [in]      ctx     Context of verification.
 * @param [in]      ctxLen  Length of context in bytes.
 * @param [in]      msg     Message to verify.
 * @param [in]      msgLen  Length of message in bytes.
 * @param [in]      sig     Signature to verify message.
 * @param [in]      sigLen  Length of message in bytes.
 * @param [out]     res     Result of verification. Early errors here
 *                          leave it as the caller set it.
 * @return  0 on success.
 * @return  PUBLIC_KEY_E when no public key is set.
 * @return  SIG_VERIFY_E when hint is malformed.
 * @return  BUFFER_E when the length of the signature does not match
 *          parameters.
 * @return  MEMORY_E when memory allocation fails.
 * @return  Other negative when an error occurs.
 */
static int mldsa_verify_ctx_msg(wc_MlDsaKey* key, const byte* ctx,
    byte ctxLen, const byte* msg, word32 msgLen, const byte* sig, word32 sigLen,
    int* res)
{
    int ret;
    byte tr[MLDSA_TR_SZ];
    byte* mu = tr;
#ifdef WC_MLDSA_NONBLOCK
    int resumed = 0;
    byte muChk[MLDSA_TR_SZ];
#endif

    ret = mldsa_verify_key_check(key);

#ifdef WC_MLDSA_NONBLOCK
    if (ret == 0) {
        resumed = mldsa_nb_resume(key, MLDSA_NB_OP_VERIFY, msg, msgLen, sig,
            NULL, 0, mu);
    }
    if (!resumed)
#endif
    {
        if (ret == 0) {
            /* Step 6: Hash public key. */
            ret = mldsa_key_tr(key, tr);
        }
        if (ret == 0) {
            /* Step 6. Calculate mu. */
            ret = mldsa_hash256_ctx_msg(&key->shake, tr, MLDSA_TR_SZ, 0,
                ctx, (byte)ctxLen, msg, msgLen, mu, MLDSA_MU_SZ);
        }
    }
    if (ret == 0) {
        ret = mldsa_verify_with_mu(key, mu, sig, sigLen, res);
    }
#ifdef WC_MLDSA_NONBLOCK
    if (resumed && (ret == 0)) {
        /* Resumed on the stored mu: the message must still hash to it. */
        ret = mldsa_key_tr(key, muChk);
        if (ret == 0) {
            ret = mldsa_hash256_ctx_msg(&key->shake, muChk, MLDSA_TR_SZ, 0,
                ctx, (byte)ctxLen, msg, msgLen, muChk, MLDSA_MU_SZ);
        }
        if ((ret == 0) && (XMEMCMP(mu, muChk, MLDSA_MU_SZ) != 0)) {
            ret = BAD_STATE_E;
        }
        if (ret != 0) {
            *res = 0;
        }
    }
    mldsa_nb_bind(key, ret, msg, msgLen);
#endif

    return ret;
}

#ifdef WOLFSSL_MLDSA_NO_CTX
/* Verify signature of message using public key.
 *
 * @param [in, out] key     ML-DSA key.
 * @param [in]      msg     Message to verify.
 * @param [in]      msgLen  Length of message in bytes.
 * @param [in]      sig     Signature to verify message.
 * @param [in]      sigLen  Length of message in bytes.
 * @param [out]     res     Result of verification. Early errors here
 *                          leave it as the caller set it.
 * @return  0 on success.
 * @return  PUBLIC_KEY_E when no public key is set.
 * @return  SIG_VERIFY_E when hint is malformed.
 * @return  BUFFER_E when the length of the signature does not match
 *          parameters.
 * @return  MEMORY_E when memory allocation fails.
 * @return  Other negative when an error occurs.
 */
static int mldsa_verify_msg(wc_MlDsaKey* key, const byte* msg,
    word32 msgLen, const byte* sig, word32 sigLen, int* res)
{
    int ret;
    byte tr[MLDSA_TR_SZ];
    byte* mu = tr;
#ifdef WC_MLDSA_NONBLOCK
    int resumed = 0;
    byte muChk[MLDSA_TR_SZ];
#endif

    ret = mldsa_verify_key_check(key);

#ifdef WC_MLDSA_NONBLOCK
    if (ret == 0) {
        resumed = mldsa_nb_resume(key, MLDSA_NB_OP_VERIFY, msg, msgLen, sig,
            NULL, 0, mu);
    }
    if (!resumed)
#endif
    {
        if (ret == 0) {
            /* Step 6: Hash public key. */
            ret = mldsa_key_tr(key, tr);
        }
        if (ret == 0) {
            /* Step 6. Calculate mu. */
            ret = mldsa_hash256(&key->shake, tr, MLDSA_TR_SZ, msg, msgLen,
                mu, MLDSA_MU_SZ);
        }
    }
    if (ret == 0) {
        ret = mldsa_verify_with_mu(key, mu, sig, sigLen, res);
    }
#ifdef WC_MLDSA_NONBLOCK
    if (resumed && (ret == 0)) {
        /* Resumed on the stored mu: the message must still hash to it. */
        ret = mldsa_key_tr(key, muChk);
        if (ret == 0) {
            ret = mldsa_hash256(&key->shake, muChk, MLDSA_TR_SZ, msg, msgLen,
                muChk, MLDSA_MU_SZ);
        }
        if ((ret == 0) && (XMEMCMP(mu, muChk, MLDSA_MU_SZ) != 0)) {
            ret = BAD_STATE_E;
        }
        if (ret != 0) {
            *res = 0;
        }
    }
    mldsa_nb_bind(key, ret, msg, msgLen);
#endif

    return ret;
}
#endif /* WOLFSSL_MLDSA_NO_CTX */

/* Verify signature of message using public key.
 *
 * @param [in, out] key       ML-DSA key.
 * @param [in]      ctx       Context of verification.
 * @param [in]      ctxLen    Length of context in bytes.
 * @param [iu]      hashAlg   Hash algorithm used on message.
 * @param [in]      hash      Hash of message to verify.
 * @param [in]      hashLen   Length of message hash in bytes.
 * @param [in]      sig       Signature to verify message.
 * @param [in]      sigLen    Length of message in bytes.
 * @param [out]     res       Result of verification. Early errors here
 *                            leave it as the caller set it.
 * @return  0 on success.
 * @return  PUBLIC_KEY_E when no public key is set.
 * @return  SIG_VERIFY_E when hint is malformed.
 * @return  BUFFER_E when the length of the signature does not match
 *          parameters.
 * @return  MEMORY_E when memory allocation fails.
 * @return  Other negative when an error occurs.
 */
static int mldsa_verify_ctx_hash(wc_MlDsaKey* key, const byte* ctx,
    byte ctxLen, int hashAlg, const byte* hash, word32 hashLen, const byte* sig,
    word32 sigLen, int* res)
{
    int ret;
    byte tr[MLDSA_TR_SZ];
    byte* mu = tr;
    byte oidMsgHash[MLDSA_HASH_OID_LEN + WC_MAX_DIGEST_SIZE];
    word32 oidMsgHashLen = 0;
#ifdef WC_MLDSA_NONBLOCK
    int resumed = 0;
    byte muChk[MLDSA_TR_SZ];
#endif

    ret = mldsa_verify_key_check(key);
    /* Check that the input hash length is valid. */
    if ((ret == 0) &&
        ((int)hashLen != wc_HashGetDigestSize((enum wc_HashType)hashAlg)))
    {
        ret = BAD_LENGTH_E;
    }
    if (ret == 0) {
        ret = mldsa_check_hash_strength(hashAlg, key->params->lambda);
    }

    if (ret == 0) {
        ret = mldsa_get_hash_oid(hashAlg, oidMsgHash, &oidMsgHashLen);
    }
    if (ret == 0) {
        XMEMCPY(oidMsgHash + oidMsgHashLen, hash, hashLen);
        oidMsgHashLen += hashLen;
    }
#ifdef WC_MLDSA_NONBLOCK
    if (ret == 0) {
        resumed = mldsa_nb_resume(key, MLDSA_NB_OP_VERIFY, hash, hashLen, sig,
            NULL, 0, mu);
    }
    if (!resumed)
#endif
    {
        if (ret == 0) {
            /* Step 6: Hash public key. */
            ret = mldsa_key_tr(key, tr);
        }
        if (ret == 0) {
            /* Step 6. Calculate mu. */
            ret = mldsa_hash256_ctx_msg(&key->shake, tr, MLDSA_TR_SZ, 1,
                ctx, (byte)ctxLen, oidMsgHash, oidMsgHashLen, mu,
                MLDSA_MU_SZ);
        }
    }
    if (ret == 0) {
        ret = mldsa_verify_with_mu(key, mu, sig, sigLen, res);
    }
#ifdef WC_MLDSA_NONBLOCK
    if (resumed && (ret == 0)) {
        /* Resumed on the stored mu: the message must still hash to it. */
        ret = mldsa_key_tr(key, muChk);
        if (ret == 0) {
            ret = mldsa_hash256_ctx_msg(&key->shake, muChk, MLDSA_TR_SZ, 1,
                ctx, (byte)ctxLen, oidMsgHash, oidMsgHashLen, muChk,
                MLDSA_MU_SZ);
        }
        if ((ret == 0) && (XMEMCMP(mu, muChk, MLDSA_MU_SZ) != 0)) {
            ret = BAD_STATE_E;
        }
        if (ret != 0) {
            *res = 0;
        }
    }
    mldsa_nb_bind(key, ret, hash, hashLen);
#endif

    return ret;
}
#endif /* WOLFSSL_MLDSA_NO_VERIFY */
#endif /* !WOLF_CRYPTO_CB_ONLY_MLDSA */

/* Used by wc_MlDsaKey_MakePublicKey(), wc_MlDsaKey_CheckKey() and, through
 * mldsa_check_key_pair(), by wc_MlDsaKey_ExportKey() and
 * wc_MlDsaKey_KeyToDer(). */
#if !defined(WOLF_CRYPTO_CB_ONLY_MLDSA) && \
    defined(WOLFSSL_MLDSA_PRIVATE_KEY) && defined(WOLFSSL_MLDSA_PUBLIC_KEY)
/* Check the public key against the private key's tr, which is H(pk).
 *
 * @param [in, out] key  ML-DSA key with the private key and key->p set.
 * @return  0 when the public key belongs to the private key.
 * @return  PUBLIC_KEY_E when it does not.
 * @return  Negative on hash error.
 */
static int mldsa_check_pub_tr(wc_MlDsaKey* key)
{
    int ret;
    byte trCalc[MLDSA_TR_SZ];
    const byte* tr = key->k + MLDSA_PUB_SEED_SZ + MLDSA_K_SZ;

    ret = mldsa_shake256(&key->shake, key->p, key->params->pkSz, trCalc,
        MLDSA_TR_SZ);
    if ((ret == 0) && (ConstantCompare(trCalc, tr, MLDSA_TR_SZ) != 0)) {
        ret = PUBLIC_KEY_E;
    }

    return ret;
}
#endif

#ifndef WOLFSSL_MLDSA_NO_MAKE_KEY
int wc_MlDsaKey_MakeKey(wc_MlDsaKey* key, WC_RNG* rng)
{
    int ret = 0;
#ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
    int idKey = 0;
    int idDevId = INVALID_DEVID;
#endif

    /* Validate parameters. */
    if ((key == NULL) || (rng == NULL)) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
    if (ret == 0) {
        idKey = WC_CRYPTOCB_HAS_ID(key);
        idDevId = key->devId;
    }
#endif
#ifdef WOLF_CRYPTO_CB
    if (ret == 0) {
    #ifndef WOLF_CRYPTO_CB_FIND
        if (key->devId != INVALID_DEVID)
    #endif
        {
            ret = wc_CryptoCb_MakePqcSignatureKey(rng,
                WC_PQC_SIG_TYPE_MLDSA, key->level, key);
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return ret;
            /* fall-through when unavailable */
            ret = 0;
        }
    }
    #ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
    if ((ret == 0) && idKey && wc_CryptoCb_HasPkDevice(idDevId)) {
        ret = NO_VALID_DEVID;
    }
    #endif
#endif

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_MLDSA) && \
    defined(WOLFSSL_ASYNC_CRYPT_SW) && defined(WC_MLDSA_NONBLOCK) && \
    !defined(WOLF_CRYPTO_CB_ONLY_MLDSA)
    if ((ret == 0) && (key->asyncDev.marker == WOLFSSL_ASYNC_MARKER_MLDSA) &&
            (key->nb != NULL) && (key->params != NULL)) {
        if (wc_AsyncSwInit(&key->asyncDev, ASYNC_SW_MLDSA_MAKE)) {
            WC_ASYNC_SW* sw = &key->asyncDev.sw;
            sw->mldsaMake.key = key;
            sw->mldsaMake.rng = rng;
            return WC_PENDING_E;
        }
    }
#endif

#ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
    if (ret == 0) {
        ret = NO_VALID_DEVID;
    }
#else
    if (ret == 0) {
        /* Check the level or parameters have been set. */
        if (key->params == NULL) {
            ret = BAD_STATE_E;
        }
        else {
            /* Make the key. */
            ret = mldsa_make_key(key, rng);
        }
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLDSA */

    /* No key-pair test here: mldsa_key_from_seed_checked(), reached from
     * mldsa_make_key() above, runs it whenever the build tests key pairs. */

    return ret;
}

#ifndef WOLF_CRYPTO_CB_ONLY_MLDSA
/* Expand a seed into an ML-DSA key pair and test it.
 *
 * @param  [in, out]  key   ML-DSA key to fill in.
 * @param  [in]       seed  Seed of MLDSA_SEED_SZ bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key or seed is NULL.
 * @return  BAD_STATE_E when the parameters have not been set.
 * @return  ML_DSA_PCT_E on a failed test; the key is freed and must be
 *          re-initialised before reuse.
 */
/* Expand a seed into a key pair, validating arguments first.
 *
 * runPct is 0 for the ASN.1 decode path: FIPS 140-3 IG 10.3.A Additional
 * Comment 1 does not require a key-pair test on a key imported from outside
 * the module.
 */
static int mldsa_key_from_seed_checked(wc_MlDsaKey* key, const byte* seed,
    int runPct)
{
    int ret = 0;

    if ((key == NULL) || (seed == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    else if (key->params == NULL) {
        ret = BAD_STATE_E;
    }
    else {
        ret = mldsa_make_key_from_seed(key, seed);
    }

#if FIPS_VERSION3_GE(7,0,0) || defined(WOLFSSL_VALIDATE_MLDSA_KEYGEN)
    if ((ret == 0) && runPct) {
        ret = mldsa_pct(key);
    }
#else
    (void)runPct;
#endif

    return ret;
}
#endif /* !WOLF_CRYPTO_CB_ONLY_MLDSA */

/* Expand a seed into a key pair, offering it to a device first.
 *
 * A device that generates ML-DSA keys already expands a seed of its own
 * choosing, so it can take this one. runPct is 0 for the ASN.1 decode path.
 * The software key generation path calls mldsa_key_from_seed_checked()
 * directly rather than coming back through here.
 */
static int mldsa_key_from_seed_dev(wc_MlDsaKey* key, const byte* seed,
    int runPct)
{
    int ret = 0;

    /* Validate parameters. */
    if ((key == NULL) || (seed == NULL)) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    if (ret == 0) {
    #ifndef WOLF_CRYPTO_CB_FIND
        if (key->devId != INVALID_DEVID)
    #endif
        {
            ret = wc_CryptoCb_MakePqcSignatureKeyEx(NULL,
                WC_PQC_SIG_TYPE_MLDSA, key->level, seed, MLDSA_SEED_SZ, key);
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return ret;
            /* fall-through when unavailable */
            ret = 0;
        }
    }
#endif

#ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
    if (ret == 0) {
        ret = NO_VALID_DEVID;
    }
    (void)runPct;
#else
    if (ret == 0) {
        ret = mldsa_key_from_seed_checked(key, seed, runPct);
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLDSA */

    return ret;
}

int wc_MlDsaKey_MakeKeyFromSeed(wc_MlDsaKey* key, const byte* seed)
{
    return mldsa_key_from_seed_dev(key, seed, 1);
}

#ifdef WC_MLDSA_HAVE_MAKE_PUBLIC_KEY

#ifndef WOLF_CRYPTO_CB_ONLY_MLDSA
/* Encoded size of one polynomial of t0 and of t1. */
#define MLDSA_T0_POLY_ENC_SZ    (MLDSA_D * MLDSA_N / 8)
#define MLDSA_T1_POLY_ENC_SZ    (MLDSA_U * MLDSA_N / 8)
/* Buffer headroom required for AVX2 encoder. Do not reduce to 0. */
#define MLDSA_POLY_ENC_SLACK    8
#ifndef WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM
/* Polynomials encoded per call. Two keeps the paired AVX-512 encoder, which
 * needs an even count, in use. */
#define MLDSA_T_ENC_POLYS       2
#else
/* t is calculated a polynomial at a time. */
#define MLDSA_T_ENC_POLYS       1
#endif
/* Encode scratch size for MLDSA_T_ENC_POLYS polynomials of t0. */
#define MLDSA_T0_ENC_SCRATCH_SZ \
    ((MLDSA_T_ENC_POLYS * MLDSA_T0_POLY_ENC_SZ) + MLDSA_POLY_ENC_SLACK)

/* Encode t into t1 and check its t0 against the private key's t0.
 *
 * t1 is written straight into the public key, which has the encoder's
 * headroom as in key generation. t0 is encoded into scratch,
 * MLDSA_T_ENC_POLYS polynomials at a time.
 *
 * @param [in]      t      Vector t (k polynomials), made positive.
 * @param [in]      k      Number of polynomials in t.
 * @param [in]      t0p    Encoded t0 from the private key to compare against.
 * @param [out]     t1     Buffer to write encoded t1 into.
 * @param [in, out] t0Enc  Encode scratch of MLDSA_T0_ENC_SCRATCH_SZ bytes.
 * @param [in, out] diff   Non-zero bits are accumulated on a t0 mismatch.
 * @return  0 on success.
 * @return  Negative when encoding fails.
 */
static int mldsa_encode_t_check(const sword32* t, byte k, const byte* t0p,
    byte* t1, byte* t0Enc, int* diff)
{
    int ret = 0;
    unsigned int i;
    unsigned int n;

    for (i = 0; i < (unsigned int)k; i += n) {
        n = (unsigned int)k - i;
        if (n > MLDSA_T_ENC_POLYS) {
            n = MLDSA_T_ENC_POLYS;
        }
        ret = mldsa_vec_encode_t0_t1(t + ((size_t)i * MLDSA_N), (byte)n, t0Enc,
            t1 + ((size_t)i * MLDSA_T1_POLY_ENC_SZ));
        if (ret != 0) {
            break;
        }

        /* Accumulate rather than break early so the work stays independent
         * of where a mismatch falls. */
        *diff |= ConstantCompare(t0Enc,
            t0p + ((size_t)i * MLDSA_T0_POLY_ENC_SZ),
            (int)(n * MLDSA_T0_POLY_ENC_SZ));
    }

    return ret;
}

/* Derive the public key (rho || t1) from the private key.
 *
 * @param [in, out] key  ML-DSA key with the private key set and no public key.
 * @return  0 on success.
 * @return  PUBLIC_KEY_E when the derived key does not match the private key.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  Other negative when an error occurs.
 */
static int mldsa_make_pub_key(wc_MlDsaKey* key)
{
    int ret = 0;
    const wc_MlDsaParams* params = key->params;
    sword32* s1 = NULL;
    sword32* t  = NULL;
    sword32* a  = NULL;
#ifndef WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM
    sword32* s2 = NULL;
#else
    sword64* t64 = NULL;
    byte* h = NULL;
#endif
    WC_DECLARE_VAR(t0Enc, byte, MLDSA_T0_ENC_SCRATCH_SZ, NULL);
    unsigned int allocSz = 0;
    int diff = 0;

#ifdef WOLFSSL_MLDSA_DYNAMIC_KEYS
    ret = mldsa_alloc_pub_buf(key);
#endif

#ifndef WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM
#ifdef WC_MLDSA_CACHE_MATRIX_A
#ifndef WC_MLDSA_FIXED_ARRAY
    /* Importing or generating the private key allocates the matrix cache,
     * so this only guards against a key without one. */
    if ((ret == 0) && (key->a == NULL)) {
        key->a = (sword32*)XMALLOC(params->aSz, key->heap,
            DYNAMIC_TYPE_MLDSA);
        if (key->a == NULL) {
            ret = MEMORY_E;
        }
        else {
            key->aSet = 0;
        }
    }
#endif
    if (ret == 0) {
        a = key->a;
    }
#endif

    /* s1, s2 and t are always local: the private-vector cache holds the
     * NTT-domain vectors the next sign reuses, so it is left intact. */
    if (ret == 0) {
        /* s1-l, s2-k, t-k. Note: t has same size as s2 */
        allocSz = (unsigned int)params->s1Sz + params->s2Sz +
            params->s2Sz;
#ifndef WC_MLDSA_CACHE_MATRIX_A
        /* A-KxL */
        allocSz += params->aSz;
#endif

        s1 = (sword32*)XMALLOC(allocSz, key->heap, DYNAMIC_TYPE_MLDSA);
        if (s1 == NULL) {
            ret = MEMORY_E;
        }
        else {
            s2 = s1 + params->s1Sz / sizeof(*s1);
            t  = s2 + params->s2Sz / sizeof(*s2);
#ifndef WC_MLDSA_CACHE_MATRIX_A
            a  = t  + params->s2Sz / sizeof(*t);
#endif
        }
    }
#else
    /* Matrix A is expanded a polynomial at a time, so any cache is left
     * alone. */
    if (ret == 0) {
        /* s1-l, t-1, a-1, [t64], h. h is last as its size may be odd. */
        allocSz = (unsigned int)params->s1Sz +
            2U * (unsigned int)MLDSA_POLY_SIZE +
            (unsigned int)MLDSA_REJ_NTT_POLY_H_SIZE;
    #ifdef WOLFSSL_MLDSA_SMALL_MEM_POLY64
        /* t64 */
        allocSz += 2U * (unsigned int)MLDSA_POLY_SIZE;
    #endif

        s1 = (sword32*)XMALLOC(allocSz, key->heap, DYNAMIC_TYPE_MLDSA);
        if (s1 == NULL) {
            ret = MEMORY_E;
        }
        else {
            t   = s1 + params->s1Sz / sizeof(*s1);
            a   = t + MLDSA_N;
        #ifdef WOLFSSL_MLDSA_SMALL_MEM_POLY64
            t64 = (sword64*)(a + MLDSA_N);
            h   = (byte*)(t64 + MLDSA_N);
        #else
            h   = (byte*)(a + MLDSA_N);
        #endif
        }
    }
#endif

    if (ret == 0) {
        /* MLDSA_T_ENC_POLYS polynomials of encode scratch, so up to about
         * 850 bytes on the stack unless WOLFSSL_SMALL_STACK asks for it to
         * be allocated. */
        WC_ALLOC_VAR_EX(t0Enc, byte, MLDSA_T0_ENC_SCRATCH_SZ, key->heap,
            DYNAMIC_TYPE_MLDSA, ret = MEMORY_E);
    }

    if (ret == 0) {
        const byte* rho = key->k;
        const byte* s1p = key->k + MLDSA_PUB_SEED_SZ + MLDSA_K_SZ +
            MLDSA_TR_SZ;
        const byte* s2p = s1p + params->s1EncSz;
        const byte* t0p = s2p + params->s2EncSz;
        byte* t1 = key->p + MLDSA_PUB_SEED_SZ;

        MLDSA_TR_CLEAR(key);
        XMEMCPY(key->p, rho, MLDSA_PUB_SEED_SZ);
#ifdef WC_MLDSA_CACHE_PUB_VECTORS
        /* Clear cached NTT(t1) since key->p is being rewritten,
         * preventing reused keys from verifying against a stale t1. */
        key->pubVecSet = 0;
#endif

        ret = mldsa_vec_decode_eta_bits(s1p, params->eta, s1, params->l);
#ifndef WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM
        if (ret == 0) {
            ret = mldsa_vec_decode_eta_bits(s2p, params->eta, s2,
                params->k);
        }

        /* Expand matrix A, unless already cached for the private key. */
    #ifdef WC_MLDSA_CACHE_MATRIX_A
        if ((ret == 0) && ((!key->aSet) ||
                (XMEMCMP(key->aRho, rho, MLDSA_PUB_SEED_SZ) != 0)))
    #else
        if (ret == 0)
    #endif
        {
            ret = mldsa_expand_a(&key->shake, rho, params->k, params->l,
                a, key->heap);
        #ifdef WC_MLDSA_CACHE_MATRIX_A
            XMEMCPY(key->aRho, rho, MLDSA_PUB_SEED_SZ);
            key->aSet = (ret == 0);
        #endif
        }

        /* Calculate t = NTT-1(A o NTT(s1)) + s2 */
        if (ret == 0) {
            ret = mldsa_calc_t(t, a, s1, s2, params->k, params->l);
        }
        /* Make t positive for decomposing. */
        if (ret == 0) {
            ret = mldsa_vec_make_pos(t, params->k);
        }
        /* Encode t1 into the public key and check the derived t0 against
         * the private key's authentic t0. (Since t0/t1 split t,
         * derivation faults are caught here). */
        if (ret == 0) {
            ret = mldsa_encode_t_check(t, params->k, t0p, t1, t0Enc, &diff);
        }
#else
        if (ret == 0) {
            ret = mldsa_vec_ntt_small_full(s1, params->l);
        }
        if (ret == 0) {
            byte aseed[MLDSA_GEN_A_SEED_SZ];
            word32 s2Stride = (word32)params->s2EncSz / params->k;
            unsigned int r;

            XMEMCPY(aseed, rho, MLDSA_PUB_SEED_SZ);
            for (r = 0; (ret == 0) && (r < params->k); r++) {
                /* Calculate row r of t = NTT-1(A o NTT(s1)) + s2 */
                ret = mldsa_calc_t_row(&key->shake, aseed, (byte)r, s1,
                    params->l, s2p + (r * s2Stride), params->eta, t, a, h,
                    t64);
                /* Encode row r of t1 into the public key and check row r
                 * of the derived t0 against the private key's t0. */
                if (ret == 0) {
                    ret = mldsa_encode_t_check(t, 1,
                        t0p + (r * MLDSA_T0_POLY_ENC_SZ),
                        t1 + (r * MLDSA_T1_POLY_ENC_SZ), t0Enc, &diff);
                }
            }
        }
#endif
        if ((ret == 0) && (diff != 0)) {
            ret = PUBLIC_KEY_E;
        }

        /* Once t0 matches, also verify the derived public key against the
         * private key's authentic 'tr' hash. Combined with the t0 check,
         * every bit of derived t is verified. */
        if (ret == 0) {
            ret = mldsa_check_pub_tr(key);
        }
        if (ret == 0) {
            key->pubKeySet = 1;
        }
        else {
            /* Don't leave a partial or mismatched public key behind. */
            XMEMSET(key->p, 0, params->pkSz);
            MLDSA_TR_CLEAR(key);
        }
    }

    /* --- Cleanup --------------------------------------------------- */
    if (s1 != NULL) {
#ifndef WOLFSSL_MLDSA_MAKE_KEY_SMALL_MEM
        /* s1, s2 and t at the front are secret; any A after is public. */
        ForceZero(s1, (unsigned int)params->s1Sz + (2U * params->s2Sz));
#else
        /* a also holds the secret s2 rows, so zeroize the entire allocation. */
        ForceZero(s1, allocSz);
#endif
        XFREE(s1, key->heap, DYNAMIC_TYPE_MLDSA);
    }
    /* t0 is private key material, so scrub the encode buffer. */
    if (WC_VAR_OK(t0Enc)) {
        ForceZero(t0Enc, MLDSA_T0_ENC_SCRATCH_SZ);
    }
    WC_FREE_VAR_EX(t0Enc, key->heap, DYNAMIC_TYPE_MLDSA);

    return ret;
}
#endif /* !WOLF_CRYPTO_CB_ONLY_MLDSA */

#ifdef WOLF_CRYPTO_CB
/* Get the public key from the device for a key with no key held here.
 *
 * The device writes the public key into a temporary buffer, which is then
 * imported with wc_MlDsaKey_ImportPubRaw(). On failure the key keeps its
 * level and has no public key set.
 *
 * @param [in, out] key  ML-DSA key with the parameters set and no public or
 *                       private key set.
 * @return  0 on success.
 * @return  CRYPTOCB_UNAVAILABLE when no device does the operation.
 * @return  BUFFER_E when the device's public key is the wrong size, or a
 *          smaller level's key written without its size.
 * @return  PUBLIC_KEY_E when the device's public key is all zeros.
 * @return  BAD_STATE_E when the device changed the key's parameters.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  Other negative when an error occurs.
 */
static int mldsa_make_pub_key_dev(wc_MlDsaKey* key)
{
    int ret;
    /* Kept here: a device that frees the key clears key->heap. */
    void* heap = key->heap;
    const wc_MlDsaParams* params = key->params;
    /* Parameters of the device's key. */
    const wc_MlDsaParams* pubParams = params;
    /* With the level open this is the largest level: any key fits. */
    word32 pubSz = params->pkSz;
    int levelTaken = 0;
    word32 i;
    WC_DECLARE_VAR(pub, byte, MLDSA_MAX_PUB_KEY_SIZE, heap);

    WC_ALLOC_VAR_EX(pub, byte, MLDSA_MAX_PUB_KEY_SIZE, heap,
        DYNAMIC_TYPE_MLDSA, return MEMORY_E);
    /* Zeros show a device that reports success without writing. */
    XMEMSET(pub, 0, MLDSA_MAX_PUB_KEY_SIZE);

    ret = wc_CryptoCb_PqcSignatureMakePub(key, WC_PQC_SIG_TYPE_MLDSA, pub,
        &pubSz);
    /* Whatever the device returned, it must not have reset the key. */
    if (key->params != params) {
        ret = BAD_STATE_E;
    }
#ifdef WOLF_PRIVATE_KEY_ID
    if ((ret == 0) && key->devLevelOpen) {
        /* Level not chosen by the caller: the device key's, when this build
         * has it. */
        static const byte levels[] = {
            WC_ML_DSA_44, WC_ML_DSA_65, WC_ML_DSA_87
        };
        const wc_MlDsaParams* lvlParams = NULL;

        pubParams = NULL;
        for (i = 0; i < (word32)XELEM_CNT(levels); i++) {
            if ((mldsa_get_params(levels[i], &lvlParams) == 0) &&
                    (lvlParams->pkSz == pubSz)) {
                pubParams = lvlParams;
            }
        }
        levelTaken = 1;
    }
#endif
    if ((ret == 0) && ((pubParams == NULL) || (pubSz != pubParams->pkSz))) {
        ret = BUFFER_E;
    }
    /* A public key is never all zeros: nothing was written. */
    if (ret == 0) {
        byte acc = 0;

        for (i = 0; i < pubSz; i++) {
            acc |= pub[i];
        }
        if (acc == 0) {
            ret = PUBLIC_KEY_E;
        }
    }
    /* A device that left *pubOutSz as given and wrote a smaller level's key
     * leaves the end of the buffer zero. Every standard size counts, compiled
     * in or not: the device may hold a level this build lacks. */
    if (ret == 0) {
        static const word32 stdPkSz[] = {
            WC_MLDSA_44_PUB_KEY_SIZE, WC_MLDSA_65_PUB_KEY_SIZE,
            WC_MLDSA_87_PUB_KEY_SIZE
        };
        word32 tailStart = 0;
        byte acc = 0;

        for (i = 0; i < (word32)XELEM_CNT(stdPkSz); i++) {
            if (stdPkSz[i] < pubSz) {
                tailStart = stdPkSz[i];
            }
        }
        if (tailStart > 0) {
            for (i = tailStart; i < pubSz; i++) {
                acc |= pub[i];
            }
            if (acc == 0) {
                ret = BUFFER_E;
            }
        }
    }
    if ((ret == 0) && levelTaken) {
        ret = wc_MlDsaKey_SetParams(key, pubParams->level);
    }
    if (ret == 0) {
        ret = wc_MlDsaKey_ImportPubRaw(key, pub, pubSz);
        if (ret != 0) {
            /* Import failed: put the key back as it was given. */
        #ifdef WOLFSSL_MLDSA_DYNAMIC_KEYS
            if (key->p != NULL)
        #endif
            {
                XMEMSET(key->p, 0, key->params->pkSz);
            }
            MLDSA_TR_CLEAR(key);
        #ifdef WOLF_PRIVATE_KEY_ID
            if (levelTaken) {
                (void)wc_MlDsaKey_SetParams(key, params->level);
                key->devLevelOpen = 1;
            }
        #endif
        }
    }
    if (ret != 0) {
        /* A public key the device set through the API isn't left set. */
        key->pubKeySet = 0;
    }

    WC_FREE_VAR_EX(pub, heap, DYNAMIC_TYPE_MLDSA);
    (void)heap;
    return ret;
}
#endif /* WOLF_CRYPTO_CB */

/* Derive the public key (rho || t1) from the private key.
 *
 * When the public key is already set it is only checked against the private
 * key's tr.
 *
 * A device-bound key with no private or public key held here gets the
 * public key from the device. A key from wc_MlDsaKey_InitId() or
 * wc_MlDsaKey_InitLabel() with no wc_MlDsaKey_SetParams() call takes the
 * level of the device's key. A key whose public key came from a device has
 * no private key here, so a repeat call returns BAD_FUNC_ARG.
 *
 * @param [in, out] key  ML-DSA key with the private key set, or bound to a
 *                       device that holds it.
 * @return  0 on success, or when the set public key matches tr.
 * @return  BAD_FUNC_ARG when key is NULL, or the private key or parameters
 *          are not set.
 * @return  BUFFER_E when the device's public key is the wrong size.
 * @return  PUBLIC_KEY_E when the public key does not match the private key
 *          or the device's public key is all zeros.
 * @return  BAD_STATE_E when the device changed the key's parameters.
 * @return  NO_VALID_DEVID when the private key is set and the software
 *          implementation is not compiled in.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  Other negative when an error occurs.
 */
int wc_MlDsaKey_MakePublicKey(wc_MlDsaKey* key)
{
    int ret = 0;

    if ((key == NULL) || (key->params == NULL)) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    /* A device/id-backed key has no local private material (prvKeySet == 0),
     * so ask the device before the prvKeySet check. A private key held here
     * is not sent: the device's public key could not be checked against it.
     * A public key set here is not sent either: the device's key would
     * replace it. */
    if ((ret == 0) && (!key->prvKeySet) && (!key->pubKeySet)) {
    #ifndef WOLF_CRYPTO_CB_FIND
        if (key->devId != INVALID_DEVID)
    #endif
        {
            ret = mldsa_make_pub_key_dev(key);
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return ret;
            /* No device answered: there is no private key to derive from. */
            ret = 0;
        }
    }
#endif

    if ((ret == 0) && (!key->prvKeySet)) {
        ret = BAD_FUNC_ARG;
    }
#ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
    /* No software check or derivation, and no device operation for it. */
    if (ret == 0) {
        ret = NO_VALID_DEVID;
    }
#else
    /* A private-only import leaves any earlier public key set, so check
     * that it belongs to this private key before reporting success. */
    if ((ret == 0) && key->pubKeySet) {
        ret = mldsa_check_pub_tr(key);
    }
    else if (ret == 0) {
        ret = mldsa_make_pub_key(key);
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLDSA */

    return ret;
}
#endif /* WC_MLDSA_HAVE_MAKE_PUBLIC_KEY */
#endif

/* Longest message SignCtx, SignCtxWithSeed and VerifyCtx accept, so every
 * signature the module makes it will also verify. */
#define MLDSA_MAX_MSG_SZ    (WOLFSSL_MAX_32BIT / 2)

#ifndef WOLFSSL_MLDSA_NO_SIGN
/* Sign the message using the ML-DSA private key.
 *
 *  ctx         [in]      Context of signature.
 *  ctxLen      [in]      Length of context in bytes.
 *  msg         [in]      Message to sign.
 *  msgLen      [in]      Length of the message in bytes.
 *  sig         [out]     Buffer to write signature into.
 *  sigLen      [in/out]  On in, size of buffer.
 *                        On out, the length of the signature in bytes.
 *  key         [in]      ML-DSA key to use when signing
 *  returns BAD_FUNC_ARG when a parameter is NULL, private key not set,
 *          ctx is NULL and ctxLen is not 0 or msgLen > MLDSA_MAX_MSG_SZ,
 *          BUFFER_E when outLen is less than WC_MLDSA_44_SIG_SIZE,
 *          0 otherwise.
 */
int wc_MlDsaKey_SignCtx(wc_MlDsaKey* key, const byte* ctx, byte ctxLen,
    byte* sig, word32 *sigLen, const byte* msg, word32 msgLen, WC_RNG* rng)
{
    int ret = 0;

    /* Validate parameters. */
    if ((sig == NULL) || (sigLen == NULL) || (key == NULL) ||
            ((msg == NULL) && (msgLen != 0))) {
        ret = BAD_FUNC_ARG;
    }
    /* An empty message may be passed as (NULL, 0); canonicalize it to a
     * readable stand-in so that downstream consumers -- hash updates and
     * crypto callbacks -- never see a NULL pointer. */
    if ((ret == 0) && (msg == NULL)) {
        static const byte mldsa_empty_msg[] = {0};
        msg = mldsa_empty_msg;
    }
    if ((ret == 0) && (ctx == NULL) && (ctxLen > 0)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (msgLen > MLDSA_MAX_MSG_SZ)) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    /* A device/id-backed key has no local private material (prvKeySet == 0), so
     * dispatch to the callback before the prvKeySet check. */
    if (ret == 0) {
    #ifndef WOLF_CRYPTO_CB_FIND
        if (key->devId != INVALID_DEVID)
    #endif
        {
            ret = wc_CryptoCb_PqcSign(msg, msgLen, sig, sigLen, ctx, ctxLen,
                    WC_HASH_TYPE_NONE, rng, WC_PQC_SIG_TYPE_MLDSA, key);
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return ret;
            /* fall-through when unavailable */
            ret = 0;
        }
    }
#endif

    if ((ret == 0) && (!key->prvKeySet)) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
    if (ret == 0) {
        ret = NO_VALID_DEVID;
    }
#else
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_MLDSA) && \
    defined(WOLFSSL_ASYNC_CRYPT_SW) && defined(WC_MLDSA_NONBLOCK)
    if ((ret == 0) && (key->asyncDev.marker == WOLFSSL_ASYNC_MARKER_MLDSA) &&
            (key->nb != NULL)) {
        if (wc_AsyncSwInit(&key->asyncDev, ASYNC_SW_MLDSA_SIGN)) {
            WC_ASYNC_SW* sw = &key->asyncDev.sw;
            sw->mldsaSign.key = key;
            sw->mldsaSign.ctx = ctx;
            sw->mldsaSign.ctxLen = ctxLen;
            sw->mldsaSign.sig = sig;
            sw->mldsaSign.sigLen = sigLen;
            sw->mldsaSign.msg = msg;
            sw->mldsaSign.msgLen = msgLen;
            sw->mldsaSign.rng = rng;
            return WC_PENDING_E;
        }
    }
#endif
    if (ret == 0) {
        /* Sign message. */
        ret = mldsa_sign_ctx_msg(key, rng, ctx, ctxLen, msg, msgLen, sig,
            sigLen);
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLDSA */

    return ret;
}

#ifdef WOLFSSL_MLDSA_NO_CTX
/* Sign the message using the ML-DSA private key.
 *
 *  msg         [in]      Message to sign.
 *  msgLen      [in]      Length of the message in bytes.
 *  sig         [out]     Buffer to write signature into.
 *  sigLen      [in/out]  On in, size of buffer.
 *                        On out, the length of the signature in bytes.
 *  key         [in]      ML-DSA key to use when signing
 *  returns BAD_FUNC_ARG when a parameter is NULL or private key not set,
 *          BUFFER_E when outLen is less than WC_MLDSA_44_SIG_SIZE,
 *          0 otherwise.
 * NOTE: This is a pre-FIPS 204 API without context support. New code should
 *       use wc_MlDsaKey_SignCtx() with ctx=NULL/ctxLen=0 instead.
 */
int wc_MlDsaKey_Sign(wc_MlDsaKey* key, byte* sig, word32 *sigLen,
    const byte* msg, word32 msgLen, WC_RNG* rng)
{
    int ret = 0;

    /* Validate parameters. */
    if ((sig == NULL) || (sigLen == NULL) || (key == NULL) ||
            ((msg == NULL) && (msgLen != 0))) {
        ret = BAD_FUNC_ARG;
    }
    /* An empty message may be passed as (NULL, 0); canonicalize it to a
     * readable stand-in so that downstream consumers -- hash updates and
     * crypto callbacks -- never see a NULL pointer. */
    if ((ret == 0) && (msg == NULL)) {
        static const byte mldsa_empty_msg[] = {0};
        msg = mldsa_empty_msg;
    }

#ifdef WOLF_CRYPTO_CB
    if (ret == 0) {
    #ifndef WOLF_CRYPTO_CB_FIND
        if (key->devId != INVALID_DEVID)
    #endif
        {
            ret = wc_CryptoCb_PqcSign(msg, msgLen, sig, sigLen, NULL, 0,
                    WC_HASH_TYPE_NONE, rng, WC_PQC_SIG_TYPE_MLDSA, key);
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return ret;
            /* fall-through when unavailable */
            ret = 0;
        }
    }
#endif

    if ((ret == 0) && (!key->prvKeySet)) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
    if (ret == 0) {
        ret = NO_VALID_DEVID;
    }
#else
    if (ret == 0) {
        /* Sign message. */
        ret = mldsa_sign_msg(key, rng, msg, msgLen, sig, sigLen);
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLDSA */

    return ret;
}
#endif /* WOLFSSL_MLDSA_NO_CTX */

/* Sign the message hash using the ML-DSA private key.
 *
 *  ctx         [in]      Context of signature.
 *  ctxLen      [in]      Length of context in bytes.
 *  hashAlg     [in]      Hash algorithm used on message.
 *  hash        [in]      Hash of message to sign.
 *  hashLen     [in]      Length of the message hash in bytes.
 *  sig         [out]     Buffer to write signature into.
 *  sigLen      [in/out]  On in, size of buffer.
 *                        On out, the length of the signature in bytes.
 *  key         [in]      ML-DSA key to use when signing
 *  returns BAD_FUNC_ARG when a parameter is NULL, private key not set
 *          or ctx is NULL and ctxLen is not 0,
 *          BUFFER_E when outLen is less than WC_MLDSA_44_SIG_SIZE,
 *          0 otherwise.
 */
int wc_MlDsaKey_SignCtxHash(wc_MlDsaKey* key, const byte* ctx, byte ctxLen,
   byte* sig, word32 *sigLen, const byte* hash, word32 hashLen,
   int hashAlg, WC_RNG* rng)
{
    int ret = 0;

    /* Validate parameters. */
    if ((hash == NULL) || (sig == NULL) || (sigLen == NULL) || (key == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (ctx == NULL) && (ctxLen > 0)) {
        ret = BAD_FUNC_ARG;
    }
    /* A callback reads WC_HASH_TYPE_NONE as pure ML-DSA, so reject it. */
    if ((ret == 0) && (hashAlg == WC_HASH_TYPE_NONE)) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    if (ret == 0) {
    #ifndef WOLF_CRYPTO_CB_FIND
        if (key->devId != INVALID_DEVID)
    #endif
        {
            ret = wc_CryptoCb_PqcSign(hash, hashLen, sig, sigLen, ctx, ctxLen,
                    (word32)hashAlg, rng, WC_PQC_SIG_TYPE_MLDSA, key);
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return ret;
            /* fall-through when unavailable */
            ret = 0;
        }
    }
#endif

    if ((ret == 0) && (!key->prvKeySet)) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
    if (ret == 0) {
        ret = NO_VALID_DEVID;
    }
#else
    if (ret == 0) {
        /* Sign message. */
        ret = mldsa_sign_ctx_hash(key, rng, ctx, ctxLen, hashAlg, hash,
            hashLen, sig, sigLen);
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLDSA */

    return ret;
}

/* Sign the message using the ML-DSA private key.
 *
 *  ctx         [in]      Context of signature.
 *  ctxLen      [in]      Length of context in bytes.
 *  msg         [in]      Message to sign.
 *  msgLen      [in]      Length of the message in bytes.
 *  sig         [out]     Buffer to write signature into.
 *  sigLen      [in/out]  On in, size of buffer.
 *                        On out, the length of the signature in bytes.
 *  key         [in]      ML-DSA key to use when signing
 *  returns BAD_FUNC_ARG when a parameter is NULL, private key not set,
 *          ctx is NULL and ctxLen is not 0 or msgLen > MLDSA_MAX_MSG_SZ,
 *          BUFFER_E when outLen is less than WC_MLDSA_44_SIG_SIZE,
 *          0 otherwise.
 */
int wc_MlDsaKey_SignCtxWithSeed(wc_MlDsaKey* key, const byte* ctx, byte ctxLen,
    byte* sig, word32 *sigLen, const byte* msg, word32 msgLen,
    const byte* seed)
{
    int ret = 0;

    /* Validate parameters. */
    if ((sig == NULL) || (sigLen == NULL) || (key == NULL) ||
            (seed == NULL) || ((msg == NULL) && (msgLen != 0))) {
        ret = BAD_FUNC_ARG;
    }
    /* An empty message may be passed as (NULL, 0); canonicalize it to a
     * readable stand-in so that downstream consumers -- hash updates and
     * crypto callbacks -- never see a NULL pointer. */
    if ((ret == 0) && (msg == NULL)) {
        static const byte mldsa_empty_msg[] = {0};
        msg = mldsa_empty_msg;
    }
    if ((ret == 0) && (ctx == NULL) && (ctxLen > 0)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (msgLen > MLDSA_MAX_MSG_SZ)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (!key->prvKeySet)) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
    if (ret == 0) {
        ret = NOT_COMPILED_IN;
    }
#else
    if (ret == 0) {
        /* Sign message. */
        ret = mldsa_sign_ctx_msg_with_seed(key, seed, ctx, ctxLen, msg,
            msgLen, sig, sigLen);
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLDSA */

    return ret;
}

#ifdef WOLFSSL_MLDSA_NO_CTX
/* Sign the message using the ML-DSA private key.
 *
 *  msg         [in]      Message to sign.
 *  msgLen      [in]      Length of the message in bytes.
 *  sig         [out]     Buffer to write signature into.
 *  sigLen      [in/out]  On in, size of buffer.
 *                        On out, the length of the signature in bytes.
 *  key         [in]      ML-DSA key to use when signing
 *  returns BAD_FUNC_ARG when a parameter is NULL or private key not set,
 *          BUFFER_E when outLen is less than WC_MLDSA_44_SIG_SIZE,
 *          0 otherwise.
 * NOTE: This is a pre-FIPS 204 API without context support. New code should
 *       use wc_MlDsaKey_SignCtxWithSeed() instead.
 */
int wc_MlDsaKey_SignWithSeed(wc_MlDsaKey* key, byte* sig, word32 *sigLen,
    const byte* msg, word32 msgLen, const byte* seed)
{
    int ret = 0;

    /* Validate parameters. */
    if ((sig == NULL) || (sigLen == NULL) || (key == NULL) ||
            (seed == NULL) || ((msg == NULL) && (msgLen != 0))) {
        ret = BAD_FUNC_ARG;
    }
    /* An empty message may be passed as (NULL, 0); canonicalize it to a
     * readable stand-in so that downstream consumers -- hash updates and
     * crypto callbacks -- never see a NULL pointer. */
    if ((ret == 0) && (msg == NULL)) {
        static const byte mldsa_empty_msg[] = {0};
        msg = mldsa_empty_msg;
    }
    if ((ret == 0) && (!key->prvKeySet)) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
    (void)msgLen;
    if (ret == 0) {
        ret = NOT_COMPILED_IN;
    }
#else
    if (ret == 0) {
        /* Sign message. */
        ret = mldsa_sign_msg_with_seed(key, seed, msg, msgLen, sig, sigLen);
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLDSA */

    return ret;
}
#endif /* WOLFSSL_MLDSA_NO_CTX */

/* Sign the message using the ML-DSA private key.
 *
 *  ctx         [in]      Context of signature.
 *  ctxLen      [in]      Length of context in bytes.
 *  hashAlg     [in]      Hash algorithm used on message.
 *  hash        [in]      Hash of message to sign.
 *  hashLen     [in]      Length of the message hash in bytes.
 *  sig         [out]     Buffer to write signature into.
 *  sigLen      [in/out]  On in, size of buffer.
 *                        On out, the length of the signature in bytes.
 *  key         [in]      ML-DSA key to use when signing
 *  returns BAD_FUNC_ARG when a parameter is NULL, private key not set
 *          or ctx is NULL and ctxLen is not 0,
 *          BUFFER_E when outLen is less than WC_MLDSA_44_SIG_SIZE,
 *          0 otherwise.
 */
int wc_MlDsaKey_SignCtxHashWithSeed(wc_MlDsaKey* key, const byte* ctx,
    byte ctxLen, byte* sig, word32 *sigLen, const byte* hash,
    word32 hashLen, int hashAlg, const byte* seed)
{
    int ret = 0;

    /* Validate parameters. */
    if ((hash == NULL) || (sig == NULL) || (sigLen == NULL) || (key == NULL) ||
            (seed == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (ctx == NULL) && (ctxLen > 0)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (!key->prvKeySet)) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
    if (ret == 0) {
        ret = NOT_COMPILED_IN;
    }
    (void)hashLen;
    (void)hashAlg;
#else
    if (ret == 0) {
        /* Sign message. */
        ret = mldsa_sign_ctx_hash_with_seed(key, seed, ctx, ctxLen,
            hashAlg, hash, hashLen, sig, sigLen);
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLDSA */

    return ret;
}

/* Sign using the ML-DSA internal interface with a pre-computed mu value.
 *
 * This implements ML-DSA.Sign_internal from FIPS 204 Section 6.2.
 * The caller provides mu directly (already computed from tr||M'), bypassing
 * the external message hashing step. Used by ACVP internal interface tests.
 *
 *  mu          [in]      Pre-computed mu value (64 bytes).
 *  muLen       [in]      Length of mu in bytes (must be 64).
 *  sig         [out]     Buffer to write signature into.
 *  sigLen      [in/out]  On in, size of buffer.
 *                        On out, the length of the signature in bytes.
 *  key         [in]      ML-DSA key to use when signing.
 *  seed        [in]      32-byte random seed (rnd).
 *  returns BAD_FUNC_ARG when a parameter is NULL, muLen is not 64 or
 *          private key not set,
 *          BUFFER_E when sigLen is too small,
 *          0 otherwise.
 */
int wc_MlDsaKey_SignMuWithSeed(wc_MlDsaKey* key, byte* sig, word32 *sigLen,
    const byte* mu, word32 muLen, const byte* seed)
{
    int ret = 0;

    /* Validate parameters. */
    if ((mu == NULL) || (sig == NULL) || (sigLen == NULL) || (key == NULL) ||
            (seed == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (muLen != MLDSA_MU_SZ)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (!key->prvKeySet)) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
    if (ret == 0) {
        ret = NOT_COMPILED_IN;
    }
#else
    if (ret == 0) {
        /* Build [seed||mu] buffer and call internal sign function. */
        byte seedMu[MLDSA_RND_SZ + MLDSA_MU_SZ];
        XMEMCPY(seedMu, seed, MLDSA_RND_SZ);
        XMEMCPY(seedMu + MLDSA_RND_SZ, mu, MLDSA_MU_SZ);
        /* seedMu now holds the secret rnd||mu; register before the sign call. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("mldsa sign_mu seedMu", seedMu, sizeof(seedMu));
#endif
        ret = mldsa_sign_with_seed_mu(key, seedMu, sig, sigLen);
        ForceZero(seedMu, sizeof(seedMu));
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(seedMu, sizeof(seedMu));
#endif
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLDSA */

    return ret;
}
#endif /* !WOLFSSL_MLDSA_NO_SIGN */

#ifndef WOLFSSL_MLDSA_NO_VERIFY
/* Verify the message using the ML-DSA public key.
 *
 *  sig         [in]  Signature to verify.
 *  sigLen      [in]  Size of signature in bytes.
 *  ctx         [in]  Context of signature.
 *  ctxLen      [in]  Length of context in bytes.
 *  msg         [in]  Message to verify.
 *  msgLen      [in]  Length of the message in bytes.
 *  res         [out] *res is set to 1 on successful verification and 0
 *                    otherwise, including when an error is returned.
 *  key         [in]  ML-DSA key to use to verify.
 *  returns BAD_FUNC_ARG when a parameter is NULL or ctx is NULL and
 *          ctxLen is not 0,
 *          PUBLIC_KEY_E if no public key,
 *          BUFFER_E when sigLen is less than WC_MLDSA_44_SIG_SIZE,
 *          0 otherwise.
 */
int wc_MlDsaKey_VerifyCtx(wc_MlDsaKey* key, const byte* sig, word32 sigLen,
    const byte* ctx, byte ctxLen, const byte* msg, word32 msgLen, int* res)
{
    int ret = 0;

    /* Validate parameters. */
    if ((key == NULL) || (sig == NULL) || (res == NULL) ||
            ((msg == NULL) && (msgLen != 0))) {
        ret = BAD_FUNC_ARG;
    }
    /* Any error return leaves the signature reported as invalid. */
    if (res != NULL) {
        *res = 0;
    }
    /* An empty message may be passed as (NULL, 0); canonicalize it to a
     * readable stand-in so that downstream consumers -- hash updates and
     * crypto callbacks -- never see a NULL pointer. */
    if ((ret == 0) && (msg == NULL)) {
        static const byte mldsa_empty_msg[] = {0};
        msg = mldsa_empty_msg;
    }
    if ((ret == 0) && (ctx == NULL) && (ctxLen > 0)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (msgLen > MLDSA_MAX_MSG_SZ)) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    if (ret == 0) {
    #ifndef WOLF_CRYPTO_CB_FIND
        if (key->devId != INVALID_DEVID)
    #endif
        {
            ret = wc_CryptoCb_PqcVerify(sig, sigLen, msg, msgLen, ctx, ctxLen,
                    WC_HASH_TYPE_NONE, res, WC_PQC_SIG_TYPE_MLDSA, key);
            /* Includes a device that wrote *res and then declined. */
            if (ret != 0) {
                *res = 0;
            }
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return ret;
            /* fall-through when unavailable */
            ret = 0;
        }
    }
#endif

#ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
    if (ret == 0) {
        ret = NO_VALID_DEVID;
    }
#else
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_MLDSA) && \
    defined(WOLFSSL_ASYNC_CRYPT_SW) && defined(WC_MLDSA_NONBLOCK)
    if ((ret == 0) && (key->asyncDev.marker == WOLFSSL_ASYNC_MARKER_MLDSA) &&
            (key->nb != NULL)) {
        if (wc_AsyncSwInit(&key->asyncDev, ASYNC_SW_MLDSA_VERIFY)) {
            WC_ASYNC_SW* sw = &key->asyncDev.sw;
            sw->mldsaVerify.key = key;
            sw->mldsaVerify.sig = sig;
            sw->mldsaVerify.sigLen = sigLen;
            sw->mldsaVerify.ctx = ctx;
            sw->mldsaVerify.ctxLen = ctxLen;
            sw->mldsaVerify.msg = msg;
            sw->mldsaVerify.msgLen = msgLen;
            sw->mldsaVerify.res = res;
            return WC_PENDING_E;
        }
    }
#endif
    if (ret == 0) {
        /* Verify message with signature. */
        ret = mldsa_verify_ctx_msg(key, ctx, ctxLen, msg, msgLen, sig,
            sigLen, res);
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLDSA */

    return ret;
}

#ifdef WOLFSSL_MLDSA_NO_CTX
/* Verify the message using the ML-DSA public key.
 *
 *  sig         [in]  Signature to verify.
 *  sigLen      [in]  Size of signature in bytes.
 *  msg         [in]  Message to verify.
 *  msgLen      [in]  Length of the message in bytes.
 *  res         [out] *res is set to 1 on successful verification and 0
 *                    otherwise, including when an error is returned.
 *  key         [in]  ML-DSA key to use to verify.
 *  returns BAD_FUNC_ARG when a parameter is NULL,
 *          PUBLIC_KEY_E if no public key,
 *          BUFFER_E when sigLen is less than WC_MLDSA_44_SIG_SIZE,
 *          0 otherwise.
 * NOTE: This is a pre-FIPS 204 API without context support. New code should
 *       use wc_MlDsaKey_VerifyCtx() with ctx=NULL/ctxLen=0 instead.
 */
int wc_MlDsaKey_Verify(wc_MlDsaKey* key, const byte* sig, word32 sigLen,
    const byte* msg, word32 msgLen, int* res)
{
    int ret = 0;

    /* Validate parameters. */
    if ((key == NULL) || (sig == NULL) || (res == NULL) ||
            ((msg == NULL) && (msgLen != 0))) {
        ret = BAD_FUNC_ARG;
    }
    /* Any error return leaves the signature reported as invalid. */
    if (res != NULL) {
        *res = 0;
    }
    /* An empty message may be passed as (NULL, 0); canonicalize it to a
     * readable stand-in so that downstream consumers -- hash updates and
     * crypto callbacks -- never see a NULL pointer. */
    if ((ret == 0) && (msg == NULL)) {
        static const byte mldsa_empty_msg[] = {0};
        msg = mldsa_empty_msg;
    }

#ifdef WOLF_CRYPTO_CB
    if (ret == 0) {
    #ifndef WOLF_CRYPTO_CB_FIND
        if (key->devId != INVALID_DEVID)
    #endif
        {
            ret = wc_CryptoCb_PqcVerify(sig, sigLen, msg, msgLen, NULL, 0,
                    WC_HASH_TYPE_NONE, res, WC_PQC_SIG_TYPE_MLDSA, key);
            /* Includes a device that wrote *res and then declined. */
            if (ret != 0) {
                *res = 0;
            }
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return ret;
            /* fall-through when unavailable */
            ret = 0;
        }
    }
#endif

#ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
    if (ret == 0) {
        ret = NO_VALID_DEVID;
    }
#else
    if (ret == 0) {
        /* Verify message with signature. */
        ret = mldsa_verify_msg(key, msg, msgLen, sig, sigLen, res);
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLDSA */

    return ret;
}
#endif /* WOLFSSL_MLDSA_NO_CTX */

/* Verify the message using the ML-DSA public key.
 *
 *  sig         [in]  Signature to verify.
 *  sigLen      [in]  Size of signature in bytes.
 *  ctx         [in]  Context of signature.
 *  ctxLen      [in]  Length of context in bytes.
 *  hashAlg     [in]  Hash algorithm used on message.
 *  hash        [in]  Hash of message to verify.
 *  hashLen     [in]  Length of the message hash in bytes.
 *  res         [out] *res is set to 1 on successful verification and 0
 *                    otherwise, including when an error is returned.
 *  key         [in]  ML-DSA key to use to verify.
 *  returns BAD_FUNC_ARG when a parameter is NULL or ctx is NULL and
 *          ctxLen is not 0,
 *          PUBLIC_KEY_E if no public key,
 *          BUFFER_E when sigLen is less than WC_MLDSA_44_SIG_SIZE,
 *          0 otherwise.
 */
int wc_MlDsaKey_VerifyCtxHash(wc_MlDsaKey* key, const byte* sig, word32 sigLen,
    const byte* ctx, byte ctxLen, const byte* hash, word32 hashLen,
    int hashAlg, int* res)
{
    int ret = 0;

    /* Validate parameters. */
    if ((key == NULL) || (sig == NULL) || (hash == NULL) || (res == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    /* Any error return leaves the signature reported as invalid. */
    if (res != NULL) {
        *res = 0;
    }
    if ((ret == 0) && (ctx == NULL) && (ctxLen > 0)) {
        ret = BAD_FUNC_ARG;
    }
    /* A callback reads WC_HASH_TYPE_NONE as pure ML-DSA, so reject it. */
    if ((ret == 0) && (hashAlg == WC_HASH_TYPE_NONE)) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    if (ret == 0) {
    #ifndef WOLF_CRYPTO_CB_FIND
        if (key->devId != INVALID_DEVID)
    #endif
        {
            ret = wc_CryptoCb_PqcVerify(sig, sigLen, hash, hashLen, ctx, ctxLen,
                    (word32)hashAlg, res, WC_PQC_SIG_TYPE_MLDSA, key);
            /* Includes a device that wrote *res and then declined. */
            if (ret != 0) {
                *res = 0;
            }
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return ret;
            /* fall-through when unavailable */
            ret = 0;
        }
    }
#endif

#ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
    if (ret == 0) {
        ret = NO_VALID_DEVID;
    }
#else
    if (ret == 0) {
        /* Verify message with signature. */
        ret = mldsa_verify_ctx_hash(key, ctx, ctxLen, hashAlg, hash,
            hashLen, sig, sigLen, res);
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLDSA */

    return ret;
}

#ifdef WOLFSSL_MLDSA_VERIFY_PRECOMP_A
/* Attach a precomputed matrix A.  See wc_mldsa.h for the contract and the
 * security requirement. */
int wc_MlDsaKey_SetPrecompA(wc_MlDsaKey* key, const sword32* a, word32 aLen,
    const byte* rho, word32 rhoLen)
{
    if ((key == NULL) || (a == NULL) || (rho == NULL) ||
            (key->params == NULL)) {
        return BAD_FUNC_ARG;
    }
    if (rhoLen != MLDSA_PUB_SEED_SZ) {
        return BAD_FUNC_ARG;
    }
    /* Row-major k x l polynomials of MLDSA_N coefficients. */
    if (aLen != (word32)key->params->k * (word32)key->params->l * MLDSA_N) {
        return BAD_FUNC_ARG;
    }
    /* A is a function of rho alone.  Reject a matrix built for a different
     * key rather than silently verifying against the wrong one.  key->p only
     * holds rho once a public key has been imported, so require that first. */
    if (!key->pubKeySet) {
        return PUBLIC_KEY_E;
    }
    if (XMEMCMP(rho, key->p, MLDSA_PUB_SEED_SZ) != 0) {
        return PUBLIC_KEY_E;
    }

    key->aPre    = a;
    key->aPreLen = aLen;
    XMEMCPY(key->aPreRho, rho, MLDSA_PUB_SEED_SZ);

    return 0;
}
#endif /* WOLFSSL_MLDSA_VERIFY_PRECOMP_A */

/* Verify using the ML-DSA internal interface with a pre-computed mu value.
 *
 * This implements ML-DSA.Verify_internal from FIPS 204 Section 6.3.
 * The caller provides mu directly (already computed from tr||M'), bypassing
 * the external message hashing step. Used by ACVP internal interface tests.
 *
 *  sig         [in]  Signature to verify.
 *  sigLen      [in]  Size of signature in bytes.
 *  mu          [in]  Pre-computed mu value (64 bytes).
 *  muLen       [in]  Length of mu in bytes (must be 64).
 *  res         [out] *res is set to 1 on successful verification and 0
 *                    otherwise, including when an error is returned.
 *  key         [in]  ML-DSA key to use to verify.
 *  returns BAD_FUNC_ARG when a parameter is NULL or muLen is not 64,
 *          PUBLIC_KEY_E if no public key,
 *          0 otherwise.
 */
int wc_MlDsaKey_VerifyMu(wc_MlDsaKey* key, const byte* sig, word32 sigLen,
    const byte* mu, word32 muLen, int* res)
{
    int ret = 0;

    /* Validate parameters. */
    if ((key == NULL) || (key->params == NULL) || (sig == NULL) ||
            (mu == NULL) || (res == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    /* Any error return leaves the signature reported as invalid. */
    if (res != NULL) {
        *res = 0;
    }
    if ((ret == 0) && (muLen != MLDSA_MU_SZ)) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
    if (ret == 0) {
        ret = NOT_COMPILED_IN;
    }
    (void)sigLen;
#else
    if (ret == 0) {
        ret = mldsa_verify_key_check(key);
    }
    if (ret == 0) {
        ret = mldsa_verify_with_mu(key, mu, sig, sigLen, res);
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLDSA */

    return ret;
}
#endif /* WOLFSSL_MLDSA_NO_VERIFY */

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || !defined(WOLFSSL_MLDSA_NO_VERIFY)
/* Compute the external mu value for a message.
 *
 * FIPS 204 Section 5.2, Algorithm 2 ML-DSA.Sign(sk, M, ctx)
 *  10: M' <- BytesToBits(IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) ||
 *                        ctx) || M
 * FIPS 204 Section 6.2, Algorithm 7 ML-DSA.Sign_internal(sk, M', rnd)
 *   6: mu <- H(BytesToBits(tr)||M', 64)
 *
 * The result is the mu that wc_MlDsaKey_SignMuWithSeed() and
 * wc_MlDsaKey_VerifyMu() take, so a message can be hashed apart from the
 * holder of the private key.
 *
 * tr is H(pk, 64). It is taken from the private key when the key holds one,
 * as signing does, otherwise it is computed from the public key.
 *
 *  key         [in]  ML-DSA key holding a public or private key.
 *  ctx         [in]  Context of signature. May be NULL when ctxLen is 0.
 *  ctxLen      [in]  Length of context in bytes.
 *  msg         [in]  Message. May be NULL when msgLen is 0.
 *  msgLen      [in]  Length of the message in bytes.
 *  mu          [out] Buffer to hold mu.
 *  muLen       [in]  Length of mu buffer in bytes (must be 64).
 *  returns BAD_FUNC_ARG when key or mu is NULL, ctx or msg is NULL with a
 *          non-zero length, muLen is not 64, no key is set or the key is a
 *          FIPS 204 draft key,
 *          NOT_COMPILED_IN when built with WOLF_CRYPTO_CB_ONLY_MLDSA,
 *          0 otherwise.
 */
int wc_MlDsaKey_GenMu(wc_MlDsaKey* key, const byte* ctx, byte ctxLen,
    const byte* msg, word32 msgLen, byte* mu, word32 muLen)
{
    int ret = 0;

    /* Validate parameters. */
    if ((key == NULL) || (mu == NULL) || ((ctx == NULL) && (ctxLen > 0)) ||
            ((msg == NULL) && (msgLen != 0))) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (muLen != MLDSA_MU_SZ)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && ((key->params == NULL) ||
            (!key->pubKeySet && !key->prvKeySet))) {
        ret = BAD_FUNC_ARG;
    }
#ifdef WOLFSSL_MLDSA_FIPS204_DRAFT
    /* GenMu produces the FIPS 204 final mu (with the 0 || ctxLen prefix).
     * Draft keys sign with H(tr || M), the form the legacy no-context API
     * uses for all parameter sets; reject rather than guess. */
    if ((ret == 0) && (key->params->level >= WC_ML_DSA_DRAFT)) {
        ret = BAD_FUNC_ARG;
    }
#endif
    /* Substitute a non-NULL pointer for an empty message so the hash update
     * never sees a NULL pointer. */
    if ((ret == 0) && (msg == NULL)) {
        static const byte mldsa_empty_msg[] = {0};
        msg = mldsa_empty_msg;
    }

#ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
    if (ret == 0) {
        ret = NOT_COMPILED_IN;
    }
#else
    if (ret == 0) {
        byte trBuf[MLDSA_TR_SZ];
        const byte* tr = trBuf;

    #ifdef WOLFSSL_MLDSA_PRIVATE_KEY
        if (key->prvKeySet) {
            /* sk = rho || K || tr || ... - the tr signing uses. */
            tr = key->k + MLDSA_PUB_SEED_SZ + MLDSA_K_SZ;
        }
        else
    #endif
        {
            /* tr <- H(pk, 64) */
            ret = mldsa_key_tr(key, trBuf);
        }
        if (ret == 0) {
            ret = mldsa_hash256_ctx_msg(&key->shake, tr, MLDSA_TR_SZ, 0, ctx,
                ctxLen, msg, msgLen, mu, MLDSA_MU_SZ);
        }
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLDSA */

    return ret;
}
#endif /* !WOLFSSL_MLDSA_NO_SIGN || !WOLFSSL_MLDSA_NO_VERIFY */

#ifndef WC_NO_CONSTRUCTORS
/**
 * Create a new ML-DSA key object.
 *
 * heap  [in]  Dynamic memory hint.
 * devId [in]  Device Id.
 * returns MEMORY_E when dynamic memory allocation fails
 */

wc_MlDsaKey* wc_MlDsaKey_New(void* heap, int devId)
{
    int ret;
    wc_MlDsaKey* key = (wc_MlDsaKey*)XMALLOC(sizeof(wc_MlDsaKey), heap,
        DYNAMIC_TYPE_MLDSA);
    if (key != NULL) {
        ret = wc_MlDsaKey_Init(key, heap, devId);
        if (ret != 0) {
            XFREE(key, heap, DYNAMIC_TYPE_MLDSA);
            key = NULL;
        }
    }

    return key;
}

/**
 * Delete and free a ML-DSA key object.
 *
 * key   [in]       ML-DSA key object to delete.
 * key_p [in, out]  Pointer to key pointer to set to NULL.
 * returns BAD_FUNC_ARG when key is NULL
 */

int wc_MlDsaKey_Delete(wc_MlDsaKey* key, wc_MlDsaKey** key_p)
{
    void* heap;
    if (key == NULL)
        return BAD_FUNC_ARG;
    heap = key->heap;
    wc_MlDsaKey_Free(key);
    XFREE(key, heap, DYNAMIC_TYPE_MLDSA);
    if (key_p != NULL)
        *key_p = NULL;

    return 0;
}
#endif /* !WC_NO_CONSTRUCTORS */

/* Initialize the ML-DSA private/public key.
 *
 * key  [in]  ML-DSA key.
 * heap [in]  Heap hint.
 * devId[in]  Device ID.
 * returns BAD_FUNC_ARG when key is NULL
 * returns other negative value when initializing the SHAKE object fails
 */
int wc_MlDsaKey_Init(wc_MlDsaKey* key, void* heap, int devId)
{
    int ret = 0;

    /* Validate parameters. */
    if (key == NULL) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        /* Ensure all fields reset. */
        XMEMSET(key, 0, sizeof(*key));

    #ifdef WOLF_CRYPTO_CB
        key->devCtx = NULL;
        key->devId = devId;
    #endif
    #ifdef WOLF_PRIVATE_KEY_ID
        key->idLen = 0;
        key->labelLen = 0;
    #endif
        key->heap = heap;

        ret = wc_InitShake256(&key->shake, heap, devId);
    }

#if defined(USE_INTEL_SPEEDUP) || (defined(__aarch64__) && \
    defined(WOLFSSL_ARMASM))
    /* AArch64 needs these for the FEAT_RDM check that picks the NTT flavor and
     * the FEAT_SHA3 check that picks the Keccak one. The dispatchers are
     * self-guarding (mldsa_cpuid_flags() resolves the all-ones sentinel), so
     * this call is what turns the fast paths on from the first operation. */
    cpuid_get_flags_ex(&cpuid_flags);
#endif
#if defined(MLDSA_SHAKE_DIRECT)
    /* The direct-state paths never take the object through wc_InitShake*(), so
     * do it here: the heap hint and device id have to reach it, and freeing a
     * SHAKE object that was never initialized is not safe under
     * WOLFSSL_ASYNC_CRYPT. */
    if (ret == 0) {
        ret = wc_InitShake128(&key->shake, heap, devId);
    }
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_MLDSA) && \
    defined(WOLFSSL_ASYNC_CRYPT_SW) && defined(WC_MLDSA_NONBLOCK)
    if (ret == 0) {
        ret = wolfAsync_DevCtxInit(&key->asyncDev, WOLFSSL_ASYNC_MARKER_MLDSA,
            heap, devId);
    }
#endif

    return ret;
}

#ifdef WC_MLDSA_NONBLOCK
/* Attach a non-blocking context to the key, or clear it with nb == NULL. While
 * set, MakeKey/Sign/Verify run one chunk per call and return MP_WOULDBLOCK
 * until the operation completes. The context is owned by the caller and must
 * outlive the operation. Attaching, clearing or freeing the key abandons any
 * operation still in flight on the current context, as do starting another
 * operation and importing or decoding a key into the key. Decoding a private
 * key always runs to completion. */
int wc_MlDsaKey_set_nonblock(wc_MlDsaKey* key, wc_MlDsaNonBlock* nb)
{
    int ret = 0;

    if (key == NULL) {
        ret = BAD_FUNC_ARG;
    }
    else {
        mldsa_nb_release(key);
        if (nb != NULL) {
            XMEMSET(nb, 0, sizeof(*nb));
        }
        key->nb = nb;
    }

    return ret;
}
#endif /* WC_MLDSA_NONBLOCK */

#ifdef WOLF_PRIVATE_KEY_ID
/* Level set on a key held by a device: the highest this build has, as the
 * level of the device key is not known here. */
#ifndef WOLFSSL_NO_ML_DSA_87
    #define MLDSA_DEV_KEY_LEVEL     WC_ML_DSA_87
#elif !defined(WOLFSSL_NO_ML_DSA_65)
    #define MLDSA_DEV_KEY_LEVEL     WC_ML_DSA_65
#else
    #define MLDSA_DEV_KEY_LEVEL     WC_ML_DSA_44
#endif

/* Initialize the ML-DSA key and set the id of the device key.
 *
 * The security level is set to the highest one compiled in, as the level of
 * the key held by the device is not known here.
 *
 * @param [out] key    ML-DSA key.
 * @param [in]  id     Identifier of key on device.
 * @param [in]  len    Length of identifier in bytes.
 * @param [in]  heap   Dynamic memory allocation hint.
 * @param [in]  devId  Device identifier.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key is NULL or id is NULL and len is positive.
 * @return  BUFFER_E when len is negative or too long for the id field.
 */
int wc_MlDsaKey_InitId(wc_MlDsaKey* key, const unsigned char* id, int len,
    void* heap, int devId)
{
    int ret = 0;

    if ((key == NULL) || ((id == NULL) && (len > 0))) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && ((len < 0) || (len > MLDSA_MAX_ID_LEN))) {
        ret = BUFFER_E;
    }

    if (ret == 0) {
        ret = wc_MlDsaKey_Init(key, heap, devId);
    }
    if ((ret == 0) && (id != NULL) && (len != 0)) {
        XMEMCPY(key->id, id, (size_t)len);
        key->idLen = len;
    }

    /* Set the highest level this build has. Only when the key was
     * initialized: on an argument error the caller's object is untouched. */
    if (ret == 0) {
        ret = wc_MlDsaKey_SetParams(key, MLDSA_DEV_KEY_LEVEL);
    }
    /* Not chosen by the caller: the device's key may be of another level. */
    if (ret == 0) {
        key->devLevelOpen = 1;
    }

    return ret;
}

/* Initialize the ML-DSA key and set the label of the device key.
 *
 * The security level is set to the highest one compiled in, as the level of
 * the key held by the device is not known here.
 *
 * @param [out] key    ML-DSA key.
 * @param [in]  label  Label of key on device. NUL terminated.
 * @param [in]  heap   Dynamic memory allocation hint.
 * @param [in]  devId  Device identifier.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key or label is NULL.
 * @return  BUFFER_E when the label is empty or too long for the label field.
 */
int wc_MlDsaKey_InitLabel(wc_MlDsaKey* key, const char* label, void* heap,
    int devId)
{
    int ret = 0;
    int labelLen = 0;

    if ((key == NULL) || (label == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
        labelLen = (int)XSTRLEN(label);
        if ((labelLen == 0) || (labelLen > MLDSA_MAX_LABEL_LEN)) {
            ret = BUFFER_E;
        }
    }

    if (ret == 0) {
        ret = wc_MlDsaKey_Init(key, heap, devId);
    }
    if (ret == 0) {
        XMEMCPY(key->label, label, (size_t)labelLen);
        key->labelLen = labelLen;
    }

    /* Set the highest level this build has; see wc_MlDsaKey_InitId. */
    if (ret == 0) {
        ret = wc_MlDsaKey_SetParams(key, MLDSA_DEV_KEY_LEVEL);
    }
    if (ret == 0) {
        key->devLevelOpen = 1;
    }

    return ret;
}
#endif

/* Set the level of the ML-DSA private/public key.
 *
 * key   [out]  ML-DSA key.
 * level [in]   Either 2,3 or 5.
 * returns BAD_FUNC_ARG when key is NULL or level is a bad values.
 */
int wc_MlDsaKey_SetParams(wc_MlDsaKey* key, byte level)
{
    int ret = 0;
#if !defined(WC_MLDSA_FIXED_ARRAY) && defined(WC_MLDSA_CACHE_PRIV_VECTORS)
    const wc_MlDsaParams* oldParams = NULL;
#endif

    /* Validate parameters. */
    if (key == NULL) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && ((level == WC_ML_DSA_44) || (level == WC_ML_DSA_65) ||
            (level == WC_ML_DSA_87))) {
        /* Nothing to do. */
    }
#if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
    else if ((ret == 0) && ((level == WC_ML_DSA_44_DRAFT) ||
             (level == WC_ML_DSA_65_DRAFT) || (level == WC_ML_DSA_87_DRAFT))) {
        /* Nothing to do. */
    }
#endif
    else {
        ret = BAD_FUNC_ARG;
    }
#ifdef WC_MLDSA_NONBLOCK
    if ((ret == 0) && (key->nb != NULL) && (key->nb->op != 0)) {
        ret = BAD_STATE_E;
    }
#endif

    if (ret == 0) {
#if !defined(WC_MLDSA_FIXED_ARRAY) && defined(WC_MLDSA_CACHE_PRIV_VECTORS)
        /* Save old params to size the cached-vector wipe below (key->params
         * is about to change to the new level). */
        oldParams = key->params;
#endif
        /* Get the parameters for level into key. */
        ret = mldsa_get_params(level, &key->params);
        /* tr hashes the public key of the old parameters, if any. */
        MLDSA_TR_CLEAR(key);
    }
    if (ret == 0) {
        /* Clear any cached items. */
#ifdef WOLFSSL_MLDSA_VERIFY_PRECOMP_A
        /* The attached matrix was sized for the old level.  mldsa_precomp_a()
         * would reject it anyway, but drop it here so the borrowed pointer
         * does not outlive the key it was bound to. */
        key->aPre = NULL;
        key->aPreLen = 0;
        XMEMSET(key->aPreRho, 0, sizeof(key->aPreRho));
#endif
#ifndef WC_MLDSA_FIXED_ARRAY
    #ifdef WC_MLDSA_CACHE_MATRIX_A
        XFREE(key->a, key->heap, DYNAMIC_TYPE_MLDSA);
        key->a = NULL;
        key->aSet = 0;
    #endif
    #ifdef WC_MLDSA_CACHE_PRIV_VECTORS
        /* Cached buffer holds secret s1/s2/t0; zeroize before free. */
        if ((key->s1 != NULL) && (oldParams != NULL)) {
            ForceZero(key->s1, (word32)oldParams->s1Sz +
                2U * (word32)oldParams->s2Sz);
        }
        XFREE(key->s1, key->heap, DYNAMIC_TYPE_MLDSA);
        key->s1 = NULL;
        key->s2 = NULL;
        key->t0 = NULL;
        key->privVecsSet = 0;
    #endif
    #ifdef WC_MLDSA_CACHE_PUB_VECTORS
        XFREE(key->t1, key->heap, DYNAMIC_TYPE_MLDSA);
        key->t1 = NULL;
        key->pubVecSet = 0;
    #endif
#endif

#ifdef WOLFSSL_MLDSA_DYNAMIC_KEYS
        if (key->k != NULL) {
            ForceZero(key->k, key->kSz);
            XFREE(key->k, key->heap, DYNAMIC_TYPE_MLDSA);
            key->k = NULL;
            key->kSz = 0;
        }
        if (key->p != NULL) {
            XFREE(key->p, key->heap, DYNAMIC_TYPE_MLDSA);
            key->p = NULL;
        }
#endif

#if !defined(WOLFSSL_MLDSA_DYNAMIC_KEYS) && \
    !defined(WOLFSSL_MLDSA_ASSIGN_KEY) && !defined(WOLFSSL_MLDSA_VERIFY_ONLY)
        ForceZero(key->k, sizeof(key->k));
#endif
        /* Store level and indicate public and private key are not set. */
        key->level = level % WC_ML_DSA_DRAFT;
        key->pubKeySet = 0;
        key->prvKeySet = 0;
    #ifdef WOLF_PRIVATE_KEY_ID
        /* The level is now the caller's choice. */
        key->devLevelOpen = 0;
    #endif
    }

    return ret;
}

/* Get the level of the ML-DSA private/public key.
 *
 * key   [in]  ML-DSA key.
 * level [out] The level.
 * returns BAD_FUNC_ARG when key is NULL or level has not been set.
 */
int wc_MlDsaKey_GetParams(wc_MlDsaKey* key, byte* level)
{
    int ret = 0;

    /* Validate parameters. */
    if ((key == NULL) || (level == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (key->level != WC_ML_DSA_44) &&
            (key->level != WC_ML_DSA_65) && (key->level != WC_ML_DSA_87)) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        /* Return level. */
        *level = key->level;
    }

    return ret;
}

/* Clears the ML-DSA key data
 *
 * key  [in]  ML-DSA key.
 */
void wc_MlDsaKey_Free(wc_MlDsaKey* key)
{
    if (key != NULL) {
#ifdef WC_MLDSA_NONBLOCK
        /* An operation abandoned mid-flight must not leak its scratch. */
        mldsa_nb_release(key);
        key->nb = NULL;
#endif
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_FREE)
        if (key->devId != INVALID_DEVID) {
            (void)wc_CryptoCb_Free(key->devId, WC_ALGO_TYPE_PK,
                             WC_PK_TYPE_PQC_SIG_KEYGEN,
                             WC_PQC_SIG_TYPE_MLDSA,
                             (void*)key);
            /* always continue to software cleanup */
        }
#endif
#ifndef WC_MLDSA_FIXED_ARRAY
        /* Dispose of cached items. */
    #ifdef WC_MLDSA_CACHE_PUB_VECTORS
        XFREE(key->t1, key->heap, DYNAMIC_TYPE_MLDSA);
    #endif
    #ifdef WC_MLDSA_CACHE_PRIV_VECTORS
        /* Cached buffer holds secret s1/s2/t0; zeroize before free (the
         * ForceZero(key) below only clears the pointer). */
        if ((key->s1 != NULL) && (key->params != NULL)) {
            ForceZero(key->s1, (word32)key->params->s1Sz +
                2U * (word32)key->params->s2Sz);
        }
        XFREE(key->s1, key->heap, DYNAMIC_TYPE_MLDSA);
    #endif
    #ifdef WC_MLDSA_CACHE_MATRIX_A
        XFREE(key->a, key->heap, DYNAMIC_TYPE_MLDSA);
    #endif
#endif
        /* Free the SHAKE-128/256 object, typed as it was created. */
#if defined(WOLF_CRYPTO_CB) && !defined(PSOC6_HASH_SHA3)
        key->shake.hashType = WC_HASH_TYPE_SHAKE256;
#endif
        wc_Shake256_Free(&key->shake);
#ifdef WOLFSSL_MLDSA_DYNAMIC_KEYS
        if (key->k != NULL) {
            ForceZero(key->k, key->kSz);
            XFREE(key->k, key->heap, DYNAMIC_TYPE_MLDSA);
        }
        if (key->p != NULL) {
            XFREE(key->p, key->heap, DYNAMIC_TYPE_MLDSA);
        }
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_MLDSA) && \
    defined(WOLFSSL_ASYNC_CRYPT_SW) && defined(WC_MLDSA_NONBLOCK)
        wolfAsync_DevCtxFree(&key->asyncDev, WOLFSSL_ASYNC_MARKER_MLDSA);
#endif
        /* Ensure all private data is zeroized. */
        ForceZero(key, sizeof(*key));
#ifdef WOLF_CRYPTO_CB
        /* Zeroing leaves devId at 0, which is a usable device id. Mark the
         * key and the SHAKE object inside it as having no device: a second
         * free runs the SHAKE free again and would otherwise call out. */
        key->devId = INVALID_DEVID;
        key->shake.devId = INVALID_DEVID;
#endif
    }
}

#ifdef WOLFSSL_MLDSA_PRIVATE_KEY
/* Returns the size of a ML-DSA private key.
 *
 * @param [in] key  ML-DSA private/public key.
 * @return  Private key size on success for set level.
 * @return  BAD_FUNC_ARG when key is NULL or level not set,
 */
int wc_MlDsaKey_Size(wc_MlDsaKey* key)
{
    int ret = WC_NO_ERR_TRACE(BAD_FUNC_ARG);

    if (key != NULL) {
    #if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
        if (key->params == NULL) {
            ret = BAD_FUNC_ARG;
        }
        else if (key->params->level == WC_ML_DSA_44_DRAFT) {
            ret = WC_MLDSA_44_KEY_SIZE;
        }
        else if (key->params->level == WC_ML_DSA_65_DRAFT) {
            ret = WC_MLDSA_65_KEY_SIZE;
        }
        else if (key->params->level == WC_ML_DSA_87_DRAFT) {
            ret = WC_MLDSA_87_KEY_SIZE;
        }
        else
    #endif
        if (key->level == WC_ML_DSA_44) {
            ret = WC_MLDSA_44_KEY_SIZE;
        }
        else if (key->level == WC_ML_DSA_65) {
            ret = WC_MLDSA_65_KEY_SIZE;
        }
        else if (key->level == WC_ML_DSA_87) {
            ret = WC_MLDSA_87_KEY_SIZE;
        }
    }

    return ret;
}

#ifdef WOLFSSL_MLDSA_PUBLIC_KEY
/* Returns the size of a ML-DSA private key with the public key appended,
 * the encoding wc_MlDsaKey_ImportKey() and wc_MlDsaKey_PrivateKeyDecode()
 * accept. wc_MlDsaKey_Size() is the private key alone.
 *
 * @param [in] key  ML-DSA private/public key.
 * @return  Private plus public key size on success for set level.
 * @return  BAD_FUNC_ARG when key is NULL or level not set,
 */
int wc_MlDsaKey_PrivSize(wc_MlDsaKey* key)
{
    int ret = WC_NO_ERR_TRACE(BAD_FUNC_ARG);

    if (key != NULL) {
    #if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
        if (key->params == NULL) {
            ret = BAD_FUNC_ARG;
        }
        else if (key->params->level == WC_ML_DSA_44_DRAFT) {
            ret = WC_MLDSA_44_PRV_KEY_SIZE;
        }
        else if (key->params->level == WC_ML_DSA_65_DRAFT) {
            ret = WC_MLDSA_65_PRV_KEY_SIZE;
        }
        else if (key->params->level == WC_ML_DSA_87_DRAFT) {
            ret = WC_MLDSA_87_PRV_KEY_SIZE;
        }
        else
    #endif
        if (key->level == WC_ML_DSA_44) {
            ret = WC_MLDSA_44_PRV_KEY_SIZE;
        }
        else if (key->level == WC_ML_DSA_65) {
            ret = WC_MLDSA_65_PRV_KEY_SIZE;
        }
        else if (key->level == WC_ML_DSA_87) {
            ret = WC_MLDSA_87_PRV_KEY_SIZE;
        }
    }

    return ret;
}

/* Returns the size of a ML-DSA private key with the public key appended.
 * Same value as wc_MlDsaKey_PrivSize().
 *
 * @param [in]  key  ML-DSA private/public key.
 * @param [out] len  Private plus public key size for set level.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key or len is NULL or level not set,
 */
int wc_MlDsaKey_GetPrivLen(wc_MlDsaKey* key, int* len)
{
    int ret = 0;

    if (len == NULL) {
        ret = BAD_FUNC_ARG;
    }
    else {
        *len = wc_MlDsaKey_PrivSize(key);
        if (*len < 0) {
            ret = *len;
        }
    }

    return ret;
}
#endif /* WOLFSSL_MLDSA_PUBLIC_KEY */
#endif /* WOLFSSL_MLDSA_PRIVATE_KEY */

#ifdef WOLFSSL_MLDSA_PUBLIC_KEY
/* Returns the size of a ML-DSA public key.
 *
 * @param [in] key  ML-DSA private/public key.
 * @return  Public key size on success for set level.
 * @return  BAD_FUNC_ARG when key is NULL or level not set,
 */
int wc_MlDsaKey_PubSize(wc_MlDsaKey* key)
{
    int ret = WC_NO_ERR_TRACE(BAD_FUNC_ARG);

    if (key != NULL) {
    #if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
        if (key->params == NULL) {
            ret = BAD_FUNC_ARG;
        }
        else if (key->params->level == WC_ML_DSA_44_DRAFT) {
            ret = WC_MLDSA_44_PUB_KEY_SIZE;
        }
        else if (key->params->level == WC_ML_DSA_65_DRAFT) {
            ret = WC_MLDSA_65_PUB_KEY_SIZE;
        }
        else if (key->params->level == WC_ML_DSA_87_DRAFT) {
            ret = WC_MLDSA_87_PUB_KEY_SIZE;
        }
        else
    #endif
        if (key->level == WC_ML_DSA_44) {
            ret = WC_MLDSA_44_PUB_KEY_SIZE;
        }
        else if (key->level == WC_ML_DSA_65) {
            ret = WC_MLDSA_65_PUB_KEY_SIZE;
        }
        else if (key->level == WC_ML_DSA_87) {
            ret = WC_MLDSA_87_PUB_KEY_SIZE;
        }
    }

    return ret;
}

/* Returns the size of a ML-DSA public key.
 *
 * @param [in]  key  ML-DSA private/public key.
 * @param [out] len  Public key size for set level.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key or len is NULL or level not set,
 */
int wc_MlDsaKey_GetPubLen(wc_MlDsaKey* key, int* len)
{
    int ret = 0;

    if (len == NULL) {
        ret = BAD_FUNC_ARG;
    }
    else {
        *len = wc_MlDsaKey_PubSize(key);
        if (*len < 0) {
            ret = *len;
        }
    }

    return ret;
}
#endif

#if !defined(WOLFSSL_MLDSA_NO_SIGN) || !defined(WOLFSSL_MLDSA_NO_VERIFY)
/* Returns the size of a ML-DSA signature.
 *
 * @param [in] key  ML-DSA private/public key.
 * @return  Signature size on success for set level.
 * @return  BAD_FUNC_ARG when key is NULL or level not set,
 */
int wc_MlDsaKey_SigSize(wc_MlDsaKey* key)
{
    int ret = WC_NO_ERR_TRACE(BAD_FUNC_ARG);

    if (key != NULL) {
    #if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
        if (key->params == NULL) {
            ret = BAD_FUNC_ARG;
        }
        else if (key->params->level == WC_ML_DSA_44_DRAFT) {
            ret = WC_MLDSA_44_SIG_SIZE;
        }
        else if (key->params->level == WC_ML_DSA_65_DRAFT) {
            ret = WC_MLDSA_65_SIG_SIZE;
        }
        else if (key->params->level == WC_ML_DSA_87_DRAFT) {
            ret = WC_MLDSA_87_SIG_SIZE;
        }
        else
    #endif
        if (key->level == WC_ML_DSA_44) {
            ret = WC_MLDSA_44_SIG_SIZE;
        }
        else if (key->level == WC_ML_DSA_65) {
            ret = WC_MLDSA_65_SIG_SIZE;
        }
        else if (key->level == WC_ML_DSA_87) {
            ret = WC_MLDSA_87_SIG_SIZE;
        }
    }

    return ret;
}

/* Returns the size of a ML-DSA signature.
 *
 * @param [in]  key  ML-DSA private/public key.
 * @param [out] len  Signature size for set level.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key or len is NULL or level not set,
 */
int wc_MlDsaKey_GetSigLen(wc_MlDsaKey* key, int* len)
{
    int ret = 0;

    if (len == NULL) {
        ret = BAD_FUNC_ARG;
    }
    else {
        *len = wc_MlDsaKey_SigSize(key);
        if (*len < 0) {
            ret = *len;
        }
    }

    return ret;
}
#endif

#ifdef WOLFSSL_MLDSA_CHECK_KEY
/* Check the public key of the ML-DSA key matches the private key.
 *
 * @param [in] key  ML-DSA private/public key.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key is NULL or no private key available,
 * @return  PUBLIC_KEY_E when the public key is not set or doesn't match,
 * @return  MEMORY_E when dynamic memory allocation fails.
 */
int wc_MlDsaKey_CheckKey(wc_MlDsaKey* key)
{
    int ret = 0;
#ifndef WOLF_CRYPTO_CB_ONLY_MLDSA
    const wc_MlDsaParams* params = NULL;
    sword32* a  = NULL;
    sword32* s1 = NULL;
    sword32* s2 = NULL;
    sword32* t  = NULL;
    sword32* t0 = NULL;
    sword32* t1 = NULL;
#endif

    /* Validate parameter. */
    if (key == NULL) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    /* A device-backed key holds no local private material, so dispatch before
     * the prvKeySet check the software path makes. */
    if (ret == 0) {
    #ifndef WOLF_CRYPTO_CB_FIND
        if (key->devId != INVALID_DEVID)
    #endif
        {
            const byte* pub = NULL;
            word32 pubSz = 0;

            /* pubKeySet means this object holds the public key bytes. A key
             * the device generated has none here, so nothing is sent and the
             * device works from its own copy. */
            if (key->pubKeySet) {
                int sz = wc_MlDsaKey_PubSize(key);
                int have = (sz > 0);

            #if defined(WOLFSSL_MLDSA_DYNAMIC_KEYS) || \
                defined(WOLFSSL_MLDSA_ASSIGN_KEY)
                /* p is a pointer in these layouts and may be unset. */
                have = have && (key->p != NULL);
            #endif
                if (have) {
                    pub = key->p;
                    pubSz = (word32)sz;
                }
            }
            ret = wc_CryptoCb_PqcSignatureCheckPrivKey(key,
                WC_PQC_SIG_TYPE_MLDSA, pub, pubSz);
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return ret;
            /* fall-through when unavailable */
            ret = 0;
        }
    }
#endif /* WOLF_CRYPTO_CB */

#ifdef WOLF_CRYPTO_CB_ONLY_MLDSA
    /* No software fallback: the check recomputes the public key from the
     * private key, which only the device holding it can do. */
    if (ret == 0) {
        ret = NO_VALID_DEVID;
    }
#else
    if ((ret == 0) && (!key->prvKeySet)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (!key->pubKeySet)) {
        ret = PUBLIC_KEY_E;
    }

    /* Any value in public key are valid.
     * Public seed is hashed to generate matrix A.
     * t1 is the top 10 bits of a number in range of 0..(Q-1).
     * Q >> 13 = 0x3ff so all encoded values are valid.
     */

    if (ret == 0) {
        unsigned int allocSz;

        params = key->params;

        /* s1-L, s2-K, t0-K, t-K, t1-K */
        allocSz = (unsigned int)params->s1Sz + 4U * params->s2Sz;
#if !defined(WC_MLDSA_CACHE_MATRIX_A)
        /* A-KxL */
        allocSz += params->aSz;
#endif

        /* Allocate memory for large intermediates. */
        s1 = (sword32*)XMALLOC(allocSz, key->heap, DYNAMIC_TYPE_MLDSA);
        if (s1 == NULL) {
            ret = MEMORY_E;
        }
        else {
            XMEMSET(s1, 0, allocSz);
        #ifdef WOLFSSL_CHECK_MEM_ZERO
            wc_MemZero_Add("mldsa check_key s1 s2 t0 t", s1,
                (size_t)params->s1Sz + 3U * (size_t)params->s2Sz);
        #endif
            s2 = s1 + params->s1Sz / sizeof(*s1);
            t0 = s2 + params->s2Sz / sizeof(*s2);
            t  = t0 + params->s2Sz / sizeof(*t0);
            t1 = t  + params->s2Sz / sizeof(*t);
#if !defined(WC_MLDSA_CACHE_MATRIX_A)
            a  = t1 + params->s2Sz / sizeof(*t1);
#else
            a = key->a;
#endif
        }
    }
#if defined(WC_MLDSA_CACHE_MATRIX_A) && !defined(WC_MLDSA_FIXED_ARRAY)
    /* The small memory key generation does not allocate the cache. */
    if ((ret == 0) && (key->a == NULL)) {
        key->a = (sword32*)XMALLOC(params->aSz, key->heap,
            DYNAMIC_TYPE_MLDSA);
        if (key->a == NULL) {
            ret = MEMORY_E;
        }
        a = key->a;
    }
#endif

    if (ret == 0) {
        const byte* pub_seed = key->p;

#ifdef WC_MLDSA_CACHE_MATRIX_A
        /* Use the cached matrix A only if it is the public key's. */
        if ((!key->aSet) ||
                (XMEMCMP(key->aRho, pub_seed, MLDSA_PUB_SEED_SZ) != 0))
#endif
        {
            ret = mldsa_expand_a(&key->shake, pub_seed, params->k,
                params->l, a, key->heap);
#ifdef WC_MLDSA_CACHE_MATRIX_A
            XMEMCPY(key->aRho, pub_seed, MLDSA_PUB_SEED_SZ);
            key->aSet = (ret == 0);
#endif
        }
    }
    if (ret == 0) {
        const byte* s1p = key->k + MLDSA_PUB_SEED_SZ + MLDSA_K_SZ +
                                   MLDSA_TR_SZ;
        const byte* s2p = s1p + params->s1EncSz;
        const byte* t0p = s2p + params->s2EncSz;
        const byte* t1p = key->p + MLDSA_PUB_SEED_SZ;
        sword32* tt = t;
        unsigned int i;
        unsigned int j;
        sword32 x = 0;

        /* Get s1, s2 and t0 from private key. */
        if (ret == 0) {
            ret = mldsa_vec_decode_eta_bits(s1p, params->eta, s1, params->l);
        }
        if (ret == 0) {
            ret = mldsa_vec_decode_eta_bits(s2p, params->eta, s2, params->k);
        }
        /* Validate s1 and s2 coefficients are within [-eta, eta]. */
        {
            sword32 eta = (sword32)params->eta;
            word32 c;
            for (c = 0; c < (word32)(params->l * MLDSA_N); c++) {
                if (s1[c] < -eta || s1[c] > eta) {
                    ret = PUBLIC_KEY_E;
                    break;
                }
            }
            for (c = 0; (ret == 0) && (c < (word32)(params->k * MLDSA_N)); c++) {
                if (s2[c] < -eta || s2[c] > eta) {
                    ret = PUBLIC_KEY_E;
                    break;
                }
            }
        }
        if (ret == 0) {
            ret = mldsa_vec_decode_t0(t0p, params->k, t0);

            /* Get t1 from public key. */
            if (ret == 0) {
                ret = mldsa_vec_decode_t1(t1p, params->k, t1);
            }

            /* Calculate t = NTT-1(A o NTT(s1)) + s2 */
            if (ret == 0) {
                ret = mldsa_calc_t(t, a, s1, s2, params->k, params->l);
            }
            /* Subtract t0 from t. */
            if (ret == 0) {
                ret = mldsa_vec_sub(t, t0, params->k);
            }
            /* Make t positive to match t1. */
            if (ret == 0) {
                ret = mldsa_vec_make_pos(t, params->k);
            }

            /* Check t - t0 and t1 are the same. */
            for (i = 0; i < params->k; i++) {
                for (j = 0; j < MLDSA_N; j++) {
                    x |= tt[j] ^ t1[j];
                }
                tt += MLDSA_N;
                t1 += MLDSA_N;
            }
            /* Check the public seed is the same in private and public key. */
            for (i = 0; i < MLDSA_PUB_SEED_SZ; i++) {
                x |= key->p[i] ^ key->k[i];
            }

            if ((ret == 0) && (x != 0)) {
                ret = PUBLIC_KEY_E;
            }
        }
    }
#if defined(WOLFSSL_MLDSA_PRIVATE_KEY) && defined(WOLFSSL_MLDSA_PUBLIC_KEY)
    /* Check tr in the private key is H(pk): signing binds messages with tr,
     * so a wrong one gives signatures that the public key never verifies. */
    if (ret == 0) {
        ret = mldsa_check_pub_tr(key);
    }
#endif

    if (key != NULL) {
        /* s1, s2, t0 and t, which held t0; t1 and A are public. */
        if ((s1 != NULL) && (params != NULL)) {
            ForceZero(s1, (word32)params->s1Sz + 3U * (word32)params->s2Sz);
        }
        /* Dispose of allocated memory. */
        XFREE(s1, key->heap, DYNAMIC_TYPE_MLDSA);
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLDSA */

    return ret;
}
#endif /* WOLFSSL_MLDSA_CHECK_KEY */

#ifdef WOLFSSL_MLDSA_PUBLIC_KEY

/* Export the ML-DSA public key.
 *
 * @param [in]      key     ML-DSA public key.
 * @param [out]     out     Array to hold public key.
 * @param [in, out] outLen  On in, the number of bytes in array.
 *                          On out, the number bytes put into array.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a parameter is NULL.
 * @return  PUBLIC_KEY_E when the public key is not set.
 * @return  BUFFER_E when outLen is less than WC_MLDSA_44_PUB_KEY_SIZE.
 */
int wc_MlDsaKey_ExportPubRaw(wc_MlDsaKey* key, byte* out, word32* outLen)
{
    int ret = 0;
    int pubLen = 0;

    /* Validate parameters */
    if ((key == NULL) || (out == NULL) || (outLen == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
        pubLen = wc_MlDsaKey_PubSize(key);
        if (pubLen <= 0) {
            /* Level not set. */
            ret = BAD_FUNC_ARG;
        }
    }
    /* Check public key available before reporting its size. */
    if ((ret == 0) && (!key->pubKeySet)) {
        ret = PUBLIC_KEY_E;
    }
    if (ret == 0) {
        /* Validate length passed in, then set out length. */
        if (*outLen < (word32)pubLen) {
            ret = BUFFER_E;
        }
        *outLen = (word32)pubLen;
    }

    if (ret == 0) {
        /* Copy public key out. */
        XMEMCPY(out, key->p, *outLen);
    }

    return ret;
}

/* Import a ML-DSA public key from a byte array.
 *
 * Public key encoded in big-endian.
 *
 * @param [in]      in     Array holding public key.
 * @param [in]      inLen  Number of bytes of data in array.
 * @param [in, out] key    ML-DSA public key.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when in or key is NULL or key format is not supported.
 */
int wc_MlDsaKey_ImportPubRaw(wc_MlDsaKey* key, const byte* in, word32 inLen)
{
    int ret = 0;

    /* Validate parameters. */
    if ((in == NULL) || (key == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
    #if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
        if (key->params == NULL) {
            ret = BAD_FUNC_ARG;
        }
        else if (key->params->level == WC_ML_DSA_44_DRAFT) {
            /* Check length. */
            if (inLen != WC_MLDSA_44_PUB_KEY_SIZE) {
                ret = BAD_FUNC_ARG;
            }
        }
        else if (key->params->level == WC_ML_DSA_65_DRAFT) {
            /* Check length. */
            if (inLen != WC_MLDSA_65_PUB_KEY_SIZE) {
                ret = BAD_FUNC_ARG;
            }
        }
        else if (key->params->level == WC_ML_DSA_87_DRAFT) {
            /* Check length. */
            if (inLen != WC_MLDSA_87_PUB_KEY_SIZE) {
                ret = BAD_FUNC_ARG;
            }
        }
        else
    #endif
        if (key->level == WC_ML_DSA_44) {
            /* Check length. */
            if (inLen != WC_MLDSA_44_PUB_KEY_SIZE) {
                ret = BAD_FUNC_ARG;
            }
        }
        else if (key->level == WC_ML_DSA_65) {
            /* Check length. */
            if (inLen != WC_MLDSA_65_PUB_KEY_SIZE) {
                ret = BAD_FUNC_ARG;
            }
        }
        else if (key->level == WC_ML_DSA_87) {
            /* Check length. */
            if (inLen != WC_MLDSA_87_PUB_KEY_SIZE) {
                ret = BAD_FUNC_ARG;
            }
        }
        else {
            /* Level not set. */
            ret = BAD_FUNC_ARG;
        }
    }

#ifdef WC_MLDSA_NONBLOCK
    if (ret == 0) {
        mldsa_nb_release(key);
    }
#endif
#ifdef WOLFSSL_MLDSA_DYNAMIC_KEYS
    if (ret == 0) {
        ret = mldsa_alloc_pub_buf(key);
    }
#endif

    if (ret == 0) {
        /* A failed rebuild below must not leave the old key usable. */
        key->pubKeySet = 0;
        MLDSA_TR_CLEAR(key);
    #ifdef WC_MLDSA_CACHE_PUB_VECTORS
        key->pubVecSet = 0;
    #endif
    #ifdef WC_MLDSA_CACHE_MATRIX_A
        key->aSet = 0;
    #endif
        /* Copy the private key data in or copy pointer. */
    #ifdef WOLFSSL_MLDSA_ASSIGN_KEY
        key->p = in;
    #else
        XMEMCPY(key->p, in, inLen);
    #endif

#if defined(WC_MLDSA_CACHE_PUB_VECTORS) && !defined(WOLF_CRYPTO_CB_ONLY_MLDSA)
    /* The caches only feed the native signer and verifier. */
    #ifndef WC_MLDSA_FIXED_ARRAY
        /* Allocate t1 if required. */
        if (key->t1 == NULL) {
            key->t1 = (sword32*)XMALLOC(key->params->s2Sz, key->heap,
                DYNAMIC_TYPE_MLDSA);
            if (key->t1 == NULL) {
                ret = MEMORY_E;
            }
            else {
                XMEMSET(key->t1, 0, key->params->s2Sz);
            }
        }
    #endif
    }
    if (ret == 0) {
        /* Compute t1 from public key data. */
        ret = mldsa_make_pub_vec(key, key->t1);
#endif
#if defined(WC_MLDSA_CACHE_MATRIX_A) && !defined(WOLF_CRYPTO_CB_ONLY_MLDSA)
    #ifndef WC_MLDSA_FIXED_ARRAY
        /* Allocate matrix a if required. */
        if (key->a == NULL) {
            key->a = (sword32*)XMALLOC(key->params->aSz, key->heap,
                DYNAMIC_TYPE_MLDSA);
            if (key->a == NULL) {
                ret = MEMORY_E;
            }
            else {
                XMEMSET(key->a, 0, key->params->aSz);
            }
        }
    #endif
    }
    if (ret == 0) {
        /* Compute matrix a from public key data. */
        ret = mldsa_expand_a(&key->shake, key->p, key->params->k,
            key->params->l, key->a, key->heap);
        if (ret == 0) {
            XMEMCPY(key->aRho, key->p, MLDSA_PUB_SEED_SZ);
            key->aSet = 1;
        }
    }
    if (ret == 0) {
#endif
        /* Public key is set. */
        key->pubKeySet = 1;
    }

    return ret;
}

#endif /* WOLFSSL_MLDSA_PUBLIC_KEY */

#ifdef WOLFSSL_MLDSA_PRIVATE_KEY

/* Check the s1 and s2 vectors of a private key are in range [-eta, eta].
 *
 * FIPS 204, Algorithm 25 skDecode: s1 and s2 are BitPack encodings of
 * (eta - coeff), so each packed value must be no greater than 2*eta. Reject
 * a private key with any value outside this range rather than silently
 * accepting a non-conforming key.
 *
 * @param [in] p    Encoded s1 followed by s2.
 * @param [in] eta  Coefficient range specifier (2 or 4).
 * @param [in] len  Number of encoded bytes covering s1 and s2.
 * @return  0 when all values are in range.
 * @return  PUBLIC_KEY_E when at least one value is out of range.
 */
static int mldsa_check_eta_range(const byte* p, byte eta, word32 len)
{
    int ret = 0;
    word32 i;
    word32 j;
    word32 bits;
    byte max = (byte)(2 * eta);

    if (eta == MLDSA_ETA_4) {
        /* 4 bits per coefficient, two coefficients per byte. */
        for (i = 0; i < len; i++) {
            if (((p[i] & 0xf) > max) || ((p[i] >> 4) > max)) {
                ret = PUBLIC_KEY_E;
                break;
            }
        }
    }
    else {
        /* 3 bits per coefficient, eight coefficients per three bytes. len
         * (s1EncSz + s2EncSz) is always a multiple of 3, so no trailing
         * partial group is skipped. */
        for (i = 0; (ret == 0) && (i + 3 <= len); i += 3) {
            bits = (word32)p[i] | ((word32)p[i + 1] << 8) |
                   ((word32)p[i + 2] << 16);
            for (j = 0; j < 8; j++) {
                if (((bits >> (3 * j)) & 0x7) > max) {
                    ret = PUBLIC_KEY_E;
                    break;
                }
            }
        }
    }

    return ret;
}

/* Set the private key data into key.
 *
 * @param [in]     priv    Private key data.
 * @param [in]     privSz  Size of private key data in bytes.
 * @param [in, out] key  ML-DSA key to set into.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when private key size is invalid.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  PUBLIC_KEY_E when an s1 or s2 coefficient is out of range.
 * @return  Other negative on hash error.
 */
static int mldsa_set_priv_key(const byte* priv, word32 privSz,
    wc_MlDsaKey* key)
{
    int ret = 0;
    int expPrivSz;
    int copied = 0;
#if (defined(WC_MLDSA_CACHE_MATRIX_A) || \
     defined(WC_MLDSA_CACHE_PRIV_VECTORS)) && \
    !defined(WOLF_CRYPTO_CB_ONLY_MLDSA)
    const wc_MlDsaParams* params = key->params;
#endif

    /* Validate parameters. privSz must match the expected size for the
     * level set on the key. This is required so that subsequent code
     * which reads via key->params stays within the (possibly dynamically
     * sized) buffer. */
    expPrivSz = wc_MlDsaKey_Size(key);
    if (expPrivSz < 0) {
        ret = BAD_FUNC_ARG;
    }
    else if (privSz != (word32)expPrivSz) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_MLDSA_DYNAMIC_KEYS
    if (ret == 0) {
        ret = mldsa_alloc_priv_buf(key);
    }
#endif

    if (ret == 0) {
        /* Reject a private key whose s1 or s2 coefficients are out of range
         * before copying it in, so a failed import never overwrites an
         * existing key or leaves the object in an inconsistent state. */
        const byte* s1p = priv + MLDSA_PUB_SEED_SZ + MLDSA_K_SZ + MLDSA_TR_SZ;
        ret = mldsa_check_eta_range(s1p, key->params->eta,
            (word32)key->params->s1EncSz + key->params->s2EncSz);
    }

    if (ret == 0) {
#ifdef WC_MLDSA_NONBLOCK
        mldsa_nb_release(key);
#endif
        /* A failed rebuild below must not leave the old key usable. */
        key->prvKeySet = 0;
    #ifdef WC_MLDSA_CACHE_PRIV_VECTORS
        key->privVecsSet = 0;
    #endif
    #ifdef WC_MLDSA_CACHE_MATRIX_A
        key->aSet = 0;
    #endif
        /* Copy the private key data in or copy pointer. */
    #ifdef WOLFSSL_MLDSA_ASSIGN_KEY
        key->k = priv;
    #else
        /* An exact-alias re-import (priv == key->k) already has the new key
         * in place: skip the wipe, which would destroy the source before the
         * copy, and the copy itself, which is undefined for an exact alias.
         * The sibling import sites preserve aliased input in a stack bounce
         * buffer instead; at ML-DSA private-key sizes that is not an option,
         * and in the non-aliased case the same-size overwrite leaves no
         * residue of the old key. */
        if (priv != (const byte*)key->k) {
            ForceZero(key->k, privSz);
            XMEMCPY(key->k, priv, privSz);
        }
    #endif
        copied = 1;
    }

        /* Allocate and create cached values. The caches only feed the
         * native signer and verifier. */
#if defined(WC_MLDSA_CACHE_MATRIX_A) && !defined(WOLF_CRYPTO_CB_ONLY_MLDSA)
#ifndef WC_MLDSA_FIXED_ARRAY
    if (ret == 0) {
        /* Allocate matrix a if required. */
        if (key->a == NULL) {
            key->a = (sword32*)XMALLOC(params->aSz, key->heap,
                DYNAMIC_TYPE_MLDSA);
            if (key->a == NULL) {
                ret = MEMORY_E;
            }
            else {
                XMEMSET(key->a, 0, params->aSz);
            }
        }
    }
#endif
    if (ret == 0) {
        /* Compute matrix a from private key data. */
        ret = mldsa_expand_a(&key->shake, key->k, params->k, params->l,
            key->a, key->heap);
        if (ret == 0) {
            XMEMCPY(key->aRho, key->k, MLDSA_PUB_SEED_SZ);
            key->aSet = 1;
        }
    }
#endif
#if defined(WC_MLDSA_CACHE_PRIV_VECTORS) && !defined(WOLF_CRYPTO_CB_ONLY_MLDSA)
#ifndef WC_MLDSA_FIXED_ARRAY
    if ((ret == 0) && (key->s1 == NULL)) {
        /* Allocate L vector s1, K vector s2 and K vector t0 if required. */
        key->s1 = (sword32*)XMALLOC((unsigned int)params->s1Sz + params->s2Sz +
            params->s2Sz, key->heap, DYNAMIC_TYPE_MLDSA);
        if (key->s1 == NULL) {
            ret = MEMORY_E;
        }
        else {
            XMEMSET(key->s1, 0, (unsigned int)params->s1Sz + params->s2Sz +
                params->s2Sz);
        }
        if (ret == 0) {
            /* Set pointers into allocated memory. */
            key->s2 = key->s1 + params->s1Sz / sizeof(*key->s1);
            key->t0 = key->s2 + params->s2Sz / sizeof(*key->s2);
        }
    }
#endif
    if (ret == 0) {
        mldsa_wipe_priv_vecs(key);
        /* Compute vectors from private key, in the form signing uses. */
    #ifdef WC_MLDSA_SIGN_NTT16
        ret = mldsa_make_priv_vecs(key, key->s1, key->s2, key->t0,
            mldsa_sign_ntt16());
    #else
        ret = mldsa_make_priv_vecs(key, key->s1, key->s2, key->t0, 0);
    #endif
    }
#endif
    if (ret == 0) {
        /* Private key is set. */
        key->prvKeySet = 1;
    }
    else if (copied) {
        mldsa_wipe_priv(key);
    }

    return ret;
}

/* Import a ML-DSA private key from a byte array.
 *
 * @param [in]      priv    Array holding private key.
 * @param [in]      privSz  Number of bytes of data in array.
 * @param [in, out] key     ML-DSA private key.
 * @return  0 otherwise.
 * @return  BAD_FUNC_ARG when a parameter is NULL or privSz is less than size
 *          required for level,
 */
int wc_MlDsaKey_ImportPrivRaw(wc_MlDsaKey* key, const byte* priv, word32 privSz)
{
    int ret = 0;

    /* Validate parameters. */
    if ((priv == NULL) || (key == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (key->level != WC_ML_DSA_44) &&
            (key->level != WC_ML_DSA_65) && (key->level != WC_ML_DSA_87)) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        /* Set the private key data. */
        ret = mldsa_set_priv_key(priv, privSz, key);
    }

    return ret;
}

#if defined(WOLFSSL_MLDSA_PUBLIC_KEY)
/* Import a ML-DSA private and public keys from byte array(s).
 *
 * @param [in] priv    Array holding private key or private+public keys
 * @param [in] privSz  Number of bytes of data in private key array.
 * @param [in] pub     Array holding public key (or NULL).
 * @param [in] pubSz   Number of bytes of data in public key array (or 0).
 * @param [in] key     ML-DSA private/public key.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a required parameter is NULL an invalid
 *          combination of keys/lengths is supplied.
 */
int wc_MlDsaKey_ImportKey(wc_MlDsaKey* key, const byte* priv, word32 privSz,
    const byte* pub, word32 pubSz)
{
    int ret = 0;

    /* Validate parameters. */
    if ((priv == NULL) || (key == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((pub == NULL) && (pubSz != 0)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (key->level != WC_ML_DSA_44) &&
            (key->level != WC_ML_DSA_65) && (key->level != WC_ML_DSA_87)) {
        ret = BAD_FUNC_ARG;
    }

    if ((ret == 0) && (pub != NULL)) {
        /* Import public key. */
        ret = wc_MlDsaKey_ImportPubRaw(key, pub, pubSz);
    }
    if (ret == 0) {
        ret = mldsa_set_priv_key(priv, privSz, key);
    }

    return ret;
}
#endif /* WOLFSSL_MLDSA_PUBLIC_KEY */

/* Export the ML-DSA private key.
 *
 * @param [in]      key     ML-DSA private key.
 * @param [out]     out     Array to hold private key.
 * @param [in, out] outLen  On in, the number of bytes in array.
 *                          On out, the number bytes put into array.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a parameter is NULL, the private key is not set
 *          or the level is not set.
 * @return  BUFFER_E when outLen is less than the private key size.
 */
int wc_MlDsaKey_ExportPrivRaw(wc_MlDsaKey* key, byte* out,
    word32* outLen)
{
    int ret = 0;
    int privLen = 0;

    /* Validate parameters. */
    if ((key == NULL) || (out == NULL) || (outLen == NULL)) {
        ret = BAD_FUNC_ARG;
    }

    /* Check private key available. */
    if ((ret == 0) && (!key->prvKeySet)) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        privLen = wc_MlDsaKey_Size(key);
        if (privLen <= 0) {
            /* Level not set. */
            ret = BAD_FUNC_ARG;
        }
    }
    if (ret == 0) {
        /* Validate length passed in, then set out length. */
        if (*outLen < (word32)privLen) {
            ret = BUFFER_E;
        }
        *outLen = (word32)privLen;
    }

    if (ret == 0) {
        /* Copy private key out. */
        XMEMCPY(out, key->k, (size_t)privLen);
    }

    return ret;
}

#ifdef WOLFSSL_MLDSA_PUBLIC_KEY
/* Check the key holds a private key and the public key that belongs to it.
 *
 * Imports do not check that the two halves match, so anything that encodes
 * them together checks here first. With WOLF_CRYPTO_CB_ONLY_MLDSA the hash
 * that does the check is not compiled in, so only that both are set is
 * checked.
 *
 * @param [in, out] key  ML-DSA key.
 * @return  0 when both are set and match.
 * @return  BAD_FUNC_ARG when the private key is not set.
 * @return  PUBLIC_KEY_E when the public key is not set or does not belong to
 *          the private key.
 * @return  Negative on hash error.
 */
static int mldsa_check_key_pair(wc_MlDsaKey* key)
{
    int ret = 0;

    if (!key->prvKeySet) {
        ret = BAD_FUNC_ARG;
    }
    else if (!key->pubKeySet) {
        ret = PUBLIC_KEY_E;
    }
#ifndef WOLF_CRYPTO_CB_ONLY_MLDSA
    else {
        ret = mldsa_check_pub_tr(key);
    }
#endif

    return ret;
}

/* Export the ML-DSA private and public key.
 *
 * Nothing is written to priv or pub unless both are exported. When either
 * array is too small, both lengths are set to the required sizes.
 *
 * @param [in, out] key     ML-DSA private/public key. Its SHAKE object is
 *                          used to check the public key against tr.
 * @param [out]     priv    Array to hold private key.
 * @param [in, out] privSz  On in, the number of bytes in private key array.
 *                          On out, the number bytes put into private key.
 * @param [out]     pub     Array to hold  public key.
 * @param [in, out] pubSz   On in, the number of bytes in public key array.
 *                          On out, the number bytes put into public key.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a key, priv, privSz, pub or pubSz is NULL, or
 *          the private key is not set.
 * @return  PUBLIC_KEY_E when the public key is not set or does not belong to
 *          the private key.
 * @return  BUFFER_E when privSz or pubSz is less than required size.
 */
int wc_MlDsaKey_ExportKey(wc_MlDsaKey* key, byte* priv, word32 *privSz,
    byte* pub, word32 *pubSz)
{
    int ret = 0;
    int privLen = 0;
    int pubLen = 0;

    /* Validate parameters. */
    if ((key == NULL) || (priv == NULL) || (privSz == NULL) ||
            (pub == NULL) || (pubSz == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
        ret = mldsa_check_key_pair(key);
    }
    if (ret == 0) {
        /* The private key is set, so the level is and both sizes are
         * positive. */
        privLen = wc_MlDsaKey_Size(key);
        pubLen = wc_MlDsaKey_PubSize(key);
        /* Report both sizes before writing either key. */
        if ((*privSz < (word32)privLen) || (*pubSz < (word32)pubLen)) {
            ret = BUFFER_E;
        }
        *privSz = (word32)privLen;
        *pubSz = (word32)pubLen;
    }
    if (ret == 0) {
        XMEMCPY(priv, key->k, (size_t)privLen);
        XMEMCPY(pub, key->p, (size_t)pubLen);
    }

    return ret;
}
#endif /* WOLFSSL_MLDSA_PUBLIC_KEY */

#endif /* WOLFSSL_MLDSA_PRIVATE_KEY */

/* Get the OID sum that identifies the key's security level.
 *
 * Has no ASN.1 dependency, so it is available even when
 * WOLFSSL_MLDSA_NO_ASN1 is defined.
 *
 * @param [in]  key        ML-DSA key.
 * @param [out] keyFormat  OID sum for the key's security level.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key has no parameters set. Only possible when
 * WOLFSSL_MLDSA_FIPS204_DRAFT is defined.
 * @return  ALGO_ID_E when the security level of key is not set.
 */
int mldsa_get_oid_sum(wc_MlDsaKey* key, int* keyFormat)
{
    int ret = 0;

    #if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
    if (key->params == NULL) {
        ret = BAD_FUNC_ARG;
    }
    else if (key->params->level == WC_ML_DSA_44_DRAFT) {
        *keyFormat = DILITHIUM_LEVEL2k;
    }
    else if (key->params->level == WC_ML_DSA_65_DRAFT) {
        *keyFormat = DILITHIUM_LEVEL3k;
    }
    else if (key->params->level == WC_ML_DSA_87_DRAFT) {
        *keyFormat = DILITHIUM_LEVEL5k;
    }
    else
    #endif /* WOLFSSL_MLDSA_FIPS204_DRAFT */
    if (key->level == WC_ML_DSA_44) {
        *keyFormat = ML_DSA_44k;
    }
    else if (key->level == WC_ML_DSA_65) {
        *keyFormat = ML_DSA_65k;
    }
    else if (key->level == WC_ML_DSA_87) {
        *keyFormat = ML_DSA_87k;
    }
    else {
        /* Level is not set */
        ret = ALGO_ID_E;
    }

    return ret;
}

#ifndef WOLFSSL_MLDSA_NO_ASN1

/* Map an ASN.1 OID sum to the wolfCrypt security level.
 *
 * @param [in]  oid  OID sum from a decoded AlgorithmIdentifier.
 * @return  Security level - one of the WC_ML_DSA_* values.
 * @return  ASN_UNKNOWN_OID_E when the OID sum is not an ML-DSA one.
 */
static int mapOidToSecLevel(int oid)
{
    switch (oid) {
        case ML_DSA_44k:
            return WC_ML_DSA_44;
        case ML_DSA_65k:
            return WC_ML_DSA_65;
        case ML_DSA_87k:
            return WC_ML_DSA_87;
#ifdef WOLFSSL_MLDSA_FIPS204_DRAFT
        case DILITHIUM_LEVEL2k:
            return WC_ML_DSA_44_DRAFT;
        case DILITHIUM_LEVEL3k:
            return WC_ML_DSA_65_DRAFT;
        case DILITHIUM_LEVEL5k:
            return WC_ML_DSA_87_DRAFT;
#endif
        default:
            return ASN_UNKNOWN_OID_E;
    }
}

#if defined(WOLFSSL_MLDSA_PRIVATE_KEY)

/* Decode the DER encoded ML-DSA key.
 *
 * @param [in]      input     Array holding DER encoded data.
 * @param [in, out] inOutIdx  On in, index into array of start of DER encoding.
 *                            On out, index into array after DER encoding.
 * @param [in, out] key       ML-DSA key structure to hold the decoded key.
 *                            If the security level is set in the key structure
 *                            on input, the DER key will be decoded as such and
 *                            will fail if there is a mismatch. If the level
 *                            and parameters are not set in the key structure on
 *                            input, the level will be detected from the DER
 *                            file based on the algorithm OID, appropriately
 *                            decoded, then updated in the key structure on
 *                            output. Auto-detection of the security level is
 *                            not supported if compiled for FIPS 204 draft mode.
 * @param [in]      inSz      Total size of the input DER buffer array.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when input, inOutIdx or key is NULL or inSz is 0.
 * @return  Other negative on parse error.
 */
int wc_MlDsaKey_PrivateKeyDecode(wc_MlDsaKey* key, const byte* input,
    word32 inSz, word32* inOutIdx)
{
    int ret = 0;
    const byte* seed = NULL;
    const byte* privKey = NULL;
    const byte* pubKey = NULL;
    word32 seedLen = 0;
    word32 privKeyLen = 0;
    word32 pubKeyLen = 0;
    int keyType = 0;
    int autoKeyType = ANONk;

    /* Validate parameters. */
    if ((input == NULL) || (inOutIdx == NULL) || (key == NULL) || (inSz == 0)) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        /* Get OID sum for level. */
        if (key->level == 0) { /* Check first, because key->params will be NULL
                               * when key->level = 0 */
            /* Level not set by caller, decode from DER */
            keyType = ANONk;
        }
    #if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
        else if (key->params == NULL) {
            ret = BAD_FUNC_ARG;
        }
        else if (key->params->level == WC_ML_DSA_44_DRAFT) {
            keyType = DILITHIUM_LEVEL2k;
        }
        else if (key->params->level == WC_ML_DSA_65_DRAFT) {
            keyType = DILITHIUM_LEVEL3k;
        }
        else if (key->params->level == WC_ML_DSA_87_DRAFT) {
            keyType = DILITHIUM_LEVEL5k;
        }
    #endif
        else if (key->level == WC_ML_DSA_44) {
            keyType = ML_DSA_44k;
        }
        else if (key->level == WC_ML_DSA_65) {
            keyType = ML_DSA_65k;
        }
        else if (key->level == WC_ML_DSA_87) {
            keyType = ML_DSA_87k;
        }
        else {
            ret = BAD_FUNC_ARG;
        }
    }

    if (ret == 0) {
        /* Decode the asymmetric key and get out private and public key data. */
#ifndef WOLFSSL_ASN_TEMPLATE
        ret = DecodeAsymKey_Assign(input, inOutIdx, inSz,
                                   NULL, NULL,
                                   &privKey, &privKeyLen,
                                   &pubKey, &pubKeyLen, &autoKeyType);
#else
        ret = DecodeAsymKey_Assign(input, inOutIdx, inSz,
                                   &seed, &seedLen,
                                   &privKey, &privKeyLen,
                                   &pubKey, &pubKeyLen, &autoKeyType);
#endif /* WOLFSSL_ASN_TEMPLATE */
    }

    if (ret == 0) {
        if (keyType == ANONk && autoKeyType != ANONk) {
            /* Set the security level based on the decoded key. */
            ret = mapOidToSecLevel(autoKeyType);
            if (ret > 0) {
                ret = wc_MlDsaKey_SetParams(key, (byte)ret);
            }
        }
        else if (keyType != ANONk && autoKeyType != ANONk) {
            if (keyType == autoKeyType)
                ret = 0;
            else
                ret = ASN_PARSE_E;
        }
        else if (keyType != ANONk && autoKeyType == ANONk) {
            ret = 0;
        }
        else { /* keyType == ANONk && autoKeyType == ANONk */
            /*
             * When decoding traditional format with not specifying a level will
             * cause this error.
             */
            ret = ASN_PARSE_E;
        }
    }

    if ((ret == 0) && (pubKey == NULL) && (pubKeyLen == 0)) {
        /* Check if the public key is included in the private key. */
    #if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
        if (key->params == NULL) {
            ret = BAD_FUNC_ARG;
        }
        else if ((key->params->level == WC_ML_DSA_44_DRAFT) &&
            (privKeyLen == WC_MLDSA_44_PRV_KEY_SIZE)) {
            pubKey = privKey + WC_MLDSA_44_KEY_SIZE;
            pubKeyLen = WC_MLDSA_44_PUB_KEY_SIZE;
            privKeyLen -= WC_MLDSA_44_PUB_KEY_SIZE;
        }
        else if ((key->params->level == WC_ML_DSA_65_DRAFT) &&
                 (privKeyLen == WC_MLDSA_65_PRV_KEY_SIZE)) {
            pubKey = privKey + WC_MLDSA_65_KEY_SIZE;
            pubKeyLen = WC_MLDSA_65_PUB_KEY_SIZE;
            privKeyLen -= WC_MLDSA_65_PUB_KEY_SIZE;
        }
        else if ((key->params->level == WC_ML_DSA_87_DRAFT) &&
                 (privKeyLen == WC_MLDSA_87_PRV_KEY_SIZE)) {
            pubKey = privKey + WC_MLDSA_87_KEY_SIZE;
            pubKeyLen = WC_MLDSA_87_PUB_KEY_SIZE;
            privKeyLen -= WC_MLDSA_87_PUB_KEY_SIZE;
        }
        else
    #endif
        if ((key->level == WC_ML_DSA_44) &&
            (privKeyLen == WC_MLDSA_44_PRV_KEY_SIZE)) {
            pubKey = privKey + WC_MLDSA_44_KEY_SIZE;
            pubKeyLen = WC_MLDSA_44_PUB_KEY_SIZE;
            privKeyLen -= WC_MLDSA_44_PUB_KEY_SIZE;
        }
        else if ((key->level == WC_ML_DSA_65) &&
                 (privKeyLen == WC_MLDSA_65_PRV_KEY_SIZE)) {
            pubKey = privKey + WC_MLDSA_65_KEY_SIZE;
            pubKeyLen = WC_MLDSA_65_PUB_KEY_SIZE;
            privKeyLen -= WC_MLDSA_65_PUB_KEY_SIZE;
        }
        else if ((key->level == WC_ML_DSA_87) &&
                 (privKeyLen == WC_MLDSA_87_PRV_KEY_SIZE)) {
            pubKey = privKey + WC_MLDSA_87_KEY_SIZE;
            pubKeyLen = WC_MLDSA_87_PUB_KEY_SIZE;
            privKeyLen -= WC_MLDSA_87_PUB_KEY_SIZE;
        }
    }

    if (ret == 0) {
        /* Generate a key pair if seed exists and decoded key pair is ignored */
        if (seedLen != 0) {
#ifndef WOLFSSL_MLDSA_NO_MAKE_KEY
            /* The seed is the source of truth and any expanded key alongside
             * it is discarded, so both build modes derive the same key. */
            if (seedLen == MLDSA_SEED_SZ) {
            #ifdef WC_MLDSA_NONBLOCK
                /* A decode runs to completion: abandon what is in flight on
                 * the key being replaced and expand the seed blocking. */
                wc_MlDsaNonBlock* nb = key->nb;

                mldsa_nb_release(key);
                key->nb = NULL;
            #endif
                /* runPct 0: this is an import, not a generation. */
                ret = mldsa_key_from_seed_dev(key, seed, 0);
            #ifdef WC_MLDSA_NONBLOCK
                key->nb = nb;
            #endif
            }
            else {
                ret = ASN_PARSE_E;
            }
#else
            ret = NOT_COMPILED_IN;
#endif
        }
#if defined(WOLFSSL_MLDSA_PUBLIC_KEY)
        /* Check whether public key data was found. */
        else if (pubKeyLen != 0 && privKeyLen != 0) {
            /* Import private and public key data. */
            ret = wc_MlDsaKey_ImportKey(key, privKey, privKeyLen, pubKey, pubKeyLen);
        }
#endif
        else if (pubKeyLen == 0 && privKeyLen != 0)
        {
            /* No public key data, only import private key data. */
            ret = wc_MlDsaKey_ImportPrivRaw(key, privKey, privKeyLen);
        }
        else {
            /* Not a problem of ASN.1 structure, but the contents is invalid */
            ret = ASN_PARSE_E;
        }
    }

    (void)seed;
    (void)pubKey;
    (void)pubKeyLen;

    return ret;
}

#endif /* WOLFSSL_MLDSA_PRIVATE_KEY */

#endif /* WOLFSSL_MLDSA_NO_ASN1 */

#ifdef WOLFSSL_MLDSA_PUBLIC_KEY

#if defined(WOLFSSL_MLDSA_NO_ASN1)
#ifndef WOLFSSL_NO_ML_DSA_44
static unsigned char ml_dsa_oid_44[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11
};
#if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
static unsigned char mldsa_oid_44[] = {
    0x2b, 0x06, 0x01, 0x04, 0x01, 0x02, 0x82, 0x0b,
    0x0c, 0x04, 0x04
};
#endif
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
static unsigned char ml_dsa_oid_65[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12
};
#if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
static unsigned char mldsa_oid_65[] = {
    0x2b, 0x06, 0x01, 0x04, 0x01, 0x02, 0x82, 0x0b,
    0x0c, 0x06, 0x05
};
#endif
#endif
#ifndef WOLFSSL_NO_ML_DSA_87
static unsigned char ml_dsa_oid_87[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13
};
#if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
static unsigned char mldsa_oid_87[] = {
    0x2b, 0x06, 0x01, 0x04, 0x01, 0x02, 0x82, 0x0b,
    0x0c, 0x08, 0x07
};
#endif
#endif

/* Get the length of a DER encoded ASN.1 item.
 *
 * Handles the short form and the one and two byte long forms. Rejects the
 * indefinite form, non-minimal encodings and any length that would run past
 * the end of the buffer.
 *
 * @param [in]      input     Array holding DER encoded data.
 * @param [in, out] inOutIdx  On in, index into array of start of length.
 *                            On out, index into array after length.
 * @param [out]     length    Length of the item's content in bytes.
 * @param [in]      inSz      Number of bytes in array.
 * @return  0 on success.
 * @return  ASN_PARSE_E when the length is malformed or too large for the
 * data available.
 */
static int mldsa_get_der_length(const byte* input, word32* inOutIdx,
    int *length, word32 inSz)
{
    int ret = 0;
    word32 idx = *inOutIdx;
    word32 len = 0;

    if (idx >= inSz) {
        ret = ASN_PARSE_E;
    }
    else if (input[idx] < 0x80) {
        len = input[idx];
        idx++;
    }
    else if ((input[idx] == 0x80) || (input[idx] >= 0x83)) {
        ret = ASN_PARSE_E;
    }
    else if (input[idx] == 0x81) {
        if (idx + 1 >= inSz) {
            ret = ASN_PARSE_E;
        }
        else if (input[idx + 1] < 0x80) {
            ret = ASN_PARSE_E;
        }
        else {
            len = input[idx + 1];
            idx += 2;
        }
    }
    else if (input[idx] == 0x82) {
        if (idx + 2 >= inSz) {
            ret = ASN_PARSE_E;
        }
        else {
            len = ((word32)input[idx + 1] << 8) + input[idx + 2];
            idx += 3;
            if (len < 0x100) {
                ret = ASN_PARSE_E;
            }
        }
    }

    if ((ret == 0) && ((idx + len) > inSz)) {
        ret = ASN_PARSE_E;
    }

    *length = (int)len;
    *inOutIdx = idx;
    return ret;
}

/* Check the ASN.1 tag of the next DER encoded item.
 *
 * The index is only advanced when the tag matches.
 *
 * @param [in]      input     Array holding DER encoded data.
 * @param [in, out] inOutIdx  On in, index into array of the tag.
 *                            On out, index into array after the tag.
 * @param [in]      type      ASN.1 tag expected.
 * @param [in]      inSz      Number of bytes in array.
 * @return  0 on success.
 * @return  ASN_PARSE_E when there is no data left or the tag does not match.
 */
static int mldsa_check_type(const byte* input, word32* inOutIdx, byte type,
    word32 inSz)
{
    int ret = 0;
    word32 idx = *inOutIdx;

    if (idx >= inSz) {
        ret = ASN_PARSE_E;
    }
    else if (input[idx] != type){
        ret = ASN_PARSE_E;
    }
    else {
        idx++;
    }

    *inOutIdx = idx;
    return ret;
}

/* Map an AlgorithmIdentifier OID byte string to a security level.
 *
 * Used to detect the level when it is not already set on the key.
 *
 * @param [in]  oid     Encoded OID from an AlgorithmIdentifier.
 * @param [in]  oidLen  Length of encoded OID in bytes.
 * @param [out] level   Security level - one of the WC_ML_DSA_* values.
 * @return  0 on success.
 * @return  ASN_PARSE_E when the OID is not a recognised ML-DSA one.
 */
static int mldsa_oid_to_level(const byte* oid, word32 oidLen, byte* level)
{
    int ret = WC_NO_ERR_TRACE(ASN_PARSE_E);

#if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
#ifndef WOLFSSL_NO_ML_DSA_44
    if ((oidLen == sizeof(mldsa_oid_44)) &&
            (XMEMCMP(oid, mldsa_oid_44, oidLen) == 0)) {
        *level = WC_ML_DSA_44_DRAFT;
        ret = 0;
    }
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
#ifndef WOLFSSL_NO_ML_DSA_44
    else
#endif
    if ((oidLen == sizeof(mldsa_oid_65)) &&
            (XMEMCMP(oid, mldsa_oid_65, oidLen) == 0)) {
        *level = WC_ML_DSA_65_DRAFT;
        ret = 0;
    }
#endif
#ifndef WOLFSSL_NO_ML_DSA_87
#if !defined(WOLFSSL_NO_ML_DSA_44) || !defined(WOLFSSL_NO_ML_DSA_65)
    else
#endif
    if ((oidLen == sizeof(mldsa_oid_87)) &&
            (XMEMCMP(oid, mldsa_oid_87, oidLen) == 0)) {
        *level = WC_ML_DSA_87_DRAFT;
        ret = 0;
    }
#endif
#endif /* WOLFSSL_MLDSA_FIPS204_DRAFT */
#ifndef WOLFSSL_NO_ML_DSA_44
    if ((ret != 0) && (oidLen == sizeof(ml_dsa_oid_44)) &&
            (XMEMCMP(oid, ml_dsa_oid_44, oidLen) == 0)) {
        *level = WC_ML_DSA_44;
        ret = 0;
    }
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
    if ((ret != 0) && (oidLen == sizeof(ml_dsa_oid_65)) &&
            (XMEMCMP(oid, ml_dsa_oid_65, oidLen) == 0)) {
        *level = WC_ML_DSA_65;
        ret = 0;
    }
#endif
#ifndef WOLFSSL_NO_ML_DSA_87
    if ((ret != 0) && (oidLen == sizeof(ml_dsa_oid_87)) &&
            (XMEMCMP(oid, ml_dsa_oid_87, oidLen) == 0)) {
        *level = WC_ML_DSA_87;
        ret = 0;
    }
#endif

    return ret;
}

#endif /* WOLFSSL_MLDSA_NO_ASN1 */

/* Decode the DER encoded ML-DSA public key.
 *
 * @param [in]      input     Array holding DER encoded data.
 * @param [in, out] inOutIdx  On in, index into array of start of DER encoding.
 *                            On out, index into array after DER encoding.
 * @param [in, out] key       ML-DSA key structure to hold the decoded key.
 *                            If the security level is set in the key structure
 *                            on input, the DER key will be decoded as such
 *                            and will fail if there is a mismatch. If the level
 *                            and parameters are not set in the key structure on
 *                            input, the level will be detected from the DER
 *                            file based on the algorithm OID, appropriately
 *                            decoded, then updated in the key structure on
 *                            output.
 * @param [in]      inSz      Total size of data in array.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when input, inOutIdx or key is NULL or inSz is 0.
 * @return  Other negative on parse error.
 */
int wc_MlDsaKey_PublicKeyDecode(wc_MlDsaKey* key, const byte* input,
    word32 inSz, word32* inOutIdx)
{
    int ret = 0;
    const byte* pubKey = NULL;
    word32 pubKeyLen = 0;

    /* Validate parameters. */
    if ((input == NULL) || (inOutIdx == NULL) || (key == NULL) || (inSz == 0)) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        /* Try to import the key directly. */
        ret = wc_MlDsaKey_ImportPubRaw(key, input, inSz);
        if (ret != 0) {
        #if !defined(WOLFSSL_MLDSA_NO_ASN1)
            int keyType = 0;
        #else
            int length = 0;
            const unsigned char* oid = NULL;
            word32 oidLen = 0;
            word32 idx = *inOutIdx;
            word32 outerEnd = 0;
        #endif

            /* Start again. */
            ret = 0;

    #if !defined(WOLFSSL_MLDSA_NO_ASN1)
            /* Get OID sum for level. */
            if (key->level == 0) { /* Check first, because key->params will
                                   * be NULL when key->level = 0 */
                /* Level not set by caller, decode from DER */
                keyType = ANONk; /* 0, not a valid key type in this situation*/
            }
        #if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
            else if (key->params == NULL) {
                ret = BAD_FUNC_ARG;
            }
            else if (key->params->level == WC_ML_DSA_44_DRAFT) {
                keyType = DILITHIUM_LEVEL2k;
            }
            else if (key->params->level == WC_ML_DSA_65_DRAFT) {
                keyType = DILITHIUM_LEVEL3k;
            }
            else if (key->params->level == WC_ML_DSA_87_DRAFT) {
                keyType = DILITHIUM_LEVEL5k;
            }
        #endif
            else if (key->level == WC_ML_DSA_44) {
                keyType = ML_DSA_44k;
            }
            else if (key->level == WC_ML_DSA_65) {
                keyType = ML_DSA_65k;
            }
            else if (key->level == WC_ML_DSA_87) {
                keyType = ML_DSA_87k;
            }
            else {
                ret = BAD_FUNC_ARG;
            }
            if (ret == 0) {
                /* Decode the asymmetric key and get out public key data. */
                ret = DecodeAsymKeyPublic_Assign(input, inOutIdx, inSz,
                                                 &pubKey, &pubKeyLen,
                                                 &keyType);
                if (ret == 0 && key->params == NULL) {
                    /* Set the security level based on the decoded key. */
                    ret = mapOidToSecLevel(keyType);
                    if (ret > 0) {
                        ret = wc_MlDsaKey_SetParams(key, (byte)ret);
                    }
                }
            }
    #else
            /* Parse: SEQUENCE { SEQUENCE { OID } BIT STRING }, detecting the
             * level from the OID. */
            if (ret == 0) {
                ret = mldsa_check_type(input, &idx, 0x30, inSz);
            }
            if (ret == 0) {
                ret = mldsa_get_der_length(input, &idx, &length, inSz);
            }
            if (ret == 0) {
                outerEnd = idx + (word32)length;
                /* Reject trailing bytes after the outer SEQUENCE. */
                if (outerEnd != inSz) {
                    ret = ASN_PARSE_E;
                }
            }
            if (ret == 0) {
                ret = mldsa_check_type(input, &idx, 0x30, outerEnd);
            }
            if (ret == 0) {
                ret = mldsa_get_der_length(input, &idx, &length, outerEnd);
            }
            if (ret == 0) {
                ret = mldsa_check_type(input, &idx, 0x06, outerEnd);
            }
            if (ret == 0) {
                ret = mldsa_get_der_length(input, &idx, &length, outerEnd);
            }
            if (ret == 0) {
                oid = input + idx;
                oidLen = (word32)length;
                idx += oidLen;
            }
            if (ret == 0) {
                byte detectedLevel = 0;
                byte curLevel = 0;

                ret = mldsa_oid_to_level(oid, oidLen, &detectedLevel);
        #if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
                if ((ret == 0) && (key->params != NULL)) {
                    curLevel = key->params->level;
                }
        #else
                if (ret == 0) {
                    curLevel = key->level;
                }
        #endif
                if (ret == 0) {
                    if (curLevel == 0) {
                        /* Level not set by caller - use the detected one. */
                        ret = wc_MlDsaKey_SetParams(key, detectedLevel);
                    }
                    else if (curLevel != detectedLevel) {
                        ret = ASN_PARSE_E;
                    }
                }
            }
            if (ret == 0) {
                ret = mldsa_check_type(input, &idx, 0x03, outerEnd);
            }
            if (ret == 0) {
                ret = mldsa_get_der_length(input, &idx, &length, outerEnd);
            }
            if ((ret == 0) && (length == 0)) {
                /* Reject before reading input[idx] below, else a
                 * zero-length BIT STRING causes a one-byte over-read. */
                ret = ASN_PARSE_E;
            }
            if (ret == 0) {
                if (input[idx] != 0) {
                    ret = ASN_PARSE_E;
                }
                idx++;
                length--;
            }
            if ((ret == 0) && ((idx + (word32)length) != outerEnd)) {
                /* BIT STRING must exactly fill the outer SEQUENCE. */
                ret = ASN_PARSE_E;
            }
            if (ret == 0) {
                /* This is the raw point data compressed or uncompressed. */
                pubKeyLen = (word32)length;
                pubKey = input + idx;

                *inOutIdx = idx;
            }
    #endif
            if (ret == 0) {
                /* Import public key data. */
                ret = wc_MlDsaKey_ImportPubRaw(key, pubKey, pubKeyLen);
            }
        }
    }
    return ret;
}

#ifndef WOLFSSL_MLDSA_NO_ASN1

#ifdef WC_ENABLE_ASYM_KEY_EXPORT
/* Encode the public part of a ML-DSA key in DER.
 *
 * Pass NULL for output to get the size of the encoding.
 *
 * @param [in]  key      ML-DSA key object.
 * @param [out] output   Buffer to put encoded data in.
 * @param [in]  len      Size of buffer in bytes.
 * @param [in]  withAlg  Whether to use SubjectPublicKeyInfo format.
 * @return  Size of encoded data in bytes on success.
 * @return  BAD_FUNC_ARG when key is NULL.
 * @return  PUBLIC_KEY_E when the public key is not set.
 * @return  MEMORY_E when dynamic memory allocation failed.
 */
int wc_MlDsaKey_PublicKeyToDer(wc_MlDsaKey* key, byte* output, word32 len,
    int withAlg)
{
    int ret = 0;
    int keyType = 0;
    word32 pubKeyLen = 0;

    /* Validate parameters. */
    if (key == NULL) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        /* Get OID and length for level. */
    #if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
        if (key->params == NULL) {
            ret = BAD_FUNC_ARG;
        }
        else if (key->params->level == WC_ML_DSA_44_DRAFT) {
            keyType = DILITHIUM_LEVEL2k;
            pubKeyLen = WC_MLDSA_44_PUB_KEY_SIZE;
        }
        else if (key->params->level == WC_ML_DSA_65_DRAFT) {
            keyType = DILITHIUM_LEVEL3k;
            pubKeyLen = WC_MLDSA_65_PUB_KEY_SIZE;
        }
        else if (key->params->level == WC_ML_DSA_87_DRAFT) {
            keyType = DILITHIUM_LEVEL5k;
            pubKeyLen = WC_MLDSA_87_PUB_KEY_SIZE;
        }
        else
    #endif
        if (key->level == WC_ML_DSA_44) {
            keyType = ML_DSA_44k;
            pubKeyLen = WC_MLDSA_44_PUB_KEY_SIZE;
        }
        else if (key->level == WC_ML_DSA_65) {
            keyType = ML_DSA_65k;
            pubKeyLen = WC_MLDSA_65_PUB_KEY_SIZE;
        }
        else if (key->level == WC_ML_DSA_87) {
            keyType = ML_DSA_87k;
            pubKeyLen = WC_MLDSA_87_PUB_KEY_SIZE;
        }
        else {
            /* Level not set. */
            ret = BAD_FUNC_ARG;
        }
    }
    /* Check we have a public key to encode. */
    if ((ret == 0) && (!key->pubKeySet)) {
        ret = PUBLIC_KEY_E;
    }

    if (ret == 0) {
        ret = SetAsymKeyDerPublic(key->p, pubKeyLen, output, len, keyType,
            withAlg);
    }

    return ret;
}
#endif /* WC_ENABLE_ASYM_KEY_EXPORT */

#endif /* !WOLFSSL_MLDSA_NO_ASN1 */

#endif /* WOLFSSL_MLDSA_PUBLIC_KEY */

#ifdef WOLFSSL_MLDSA_PRIVATE_KEY

#ifndef WOLFSSL_MLDSA_NO_ASN1

#ifdef WOLFSSL_MLDSA_PUBLIC_KEY
/* Encode the private and public data of a ML-DSA key in DER.
 *
 * Pass NULL for output to get the size of the encoding.
 *
 * @param [in, out] key     ML-DSA key object. Its SHAKE object is used to
 *                          check the public key against tr.
 * @param [out]     output  Buffer to put encoded data in.
 * @param [in]      len     Size of buffer in bytes.
 * @return  Size of encoded data in bytes on success.
 * @return  BAD_FUNC_ARG when key is NULL or the private key is not set.
 * @return  PUBLIC_KEY_E when the public key is not set or does not belong to
 *          the private key.
 * @return  MEMORY_E when dynamic memory allocation failed.
 */
int wc_MlDsaKey_KeyToDer(wc_MlDsaKey* key, byte* output, word32 len)
{
    int ret;

    /* Validate parameters and check the key holds a matching key pair. */
    if (key == NULL) {
        ret = BAD_FUNC_ARG;
    }
    else {
        ret = mldsa_check_key_pair(key);
    }
    if (ret == 0) {
        /* Create DER for level. */
    #if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
        if (key->params == NULL) {
            ret = BAD_FUNC_ARG;
        }
        else if (key->params->level == WC_ML_DSA_44_DRAFT) {
            ret = SetAsymKeyDer(key->k, WC_MLDSA_44_KEY_SIZE, key->p,
                WC_MLDSA_44_PUB_KEY_SIZE, output, len, DILITHIUM_LEVEL2k);
        }
        else if (key->params->level == WC_ML_DSA_65_DRAFT) {
            ret = SetAsymKeyDer(key->k, WC_MLDSA_65_KEY_SIZE, key->p,
                WC_MLDSA_65_PUB_KEY_SIZE, output, len, DILITHIUM_LEVEL3k);
        }
        else if (key->params->level == WC_ML_DSA_87_DRAFT) {
            ret = SetAsymKeyDer(key->k, WC_MLDSA_87_KEY_SIZE, key->p,
                WC_MLDSA_87_PUB_KEY_SIZE, output, len, DILITHIUM_LEVEL5k);
        }
        else
    #endif
        if (key->level == WC_ML_DSA_44) {
            ret = SetAsymKeyDer(key->k, WC_MLDSA_44_KEY_SIZE, key->p,
                WC_MLDSA_44_PUB_KEY_SIZE, output, len, ML_DSA_44k);
        }
        else if (key->level == WC_ML_DSA_65) {
            ret = SetAsymKeyDer(key->k, WC_MLDSA_65_KEY_SIZE, key->p,
                WC_MLDSA_65_PUB_KEY_SIZE, output, len, ML_DSA_65k);
        }
        else if (key->level == WC_ML_DSA_87) {
            ret = SetAsymKeyDer(key->k, WC_MLDSA_87_KEY_SIZE, key->p,
                WC_MLDSA_87_PUB_KEY_SIZE, output, len, ML_DSA_87k);
        }
        else {
            ret = BAD_FUNC_ARG;
        }
    }

    return ret;
}
#endif /* WOLFSSL_MLDSA_PUBLIC_KEY */

/* Encode the private data of a ML-DSA key in DER.
 *
 * Pass NULL for output to get the size of the encoding.
 *
 * @param [in]  key     ML-DSA key object.
 * @param [out] output  Buffer to put encoded data in.
 * @param [in]  len     Size of buffer in bytes.
 * @return  Size of encoded data in bytes on success.
 * @return  BAD_FUNC_ARG when key is NULL.
 * @return  MEMORY_E when dynamic memory allocation failed.
 */
int wc_MlDsaKey_PrivateKeyToDer(wc_MlDsaKey* key, byte* output, word32 len)
{
    int ret = WC_NO_ERR_TRACE(BAD_FUNC_ARG);

    /* Validate parameters and check private key set. */
    if ((key != NULL) && key->prvKeySet) {
        /* Create DER for level. */
    #if defined(WOLFSSL_MLDSA_FIPS204_DRAFT)
        if (key->params == NULL) {
            ret = BAD_FUNC_ARG;
        }
        else if (key->params->level == WC_ML_DSA_44_DRAFT) {
            ret = SetAsymKeyDer(key->k, WC_MLDSA_44_KEY_SIZE, NULL, 0,
                output, len, DILITHIUM_LEVEL2k);
        }
        else if (key->params->level == WC_ML_DSA_65_DRAFT) {
            ret = SetAsymKeyDer(key->k, WC_MLDSA_65_KEY_SIZE, NULL, 0,
                output, len, DILITHIUM_LEVEL3k);
        }
        else if (key->params->level == WC_ML_DSA_87_DRAFT) {
            ret = SetAsymKeyDer(key->k, WC_MLDSA_87_KEY_SIZE, NULL, 0,
                output, len, DILITHIUM_LEVEL5k);
        }
        else
    #endif
        if (key->level == WC_ML_DSA_44) {
            ret = SetAsymKeyDer(key->k, WC_MLDSA_44_KEY_SIZE, NULL, 0, output,
                len, ML_DSA_44k);
        }
        else if (key->level == WC_ML_DSA_65) {
            ret = SetAsymKeyDer(key->k, WC_MLDSA_65_KEY_SIZE, NULL, 0, output,
                len, ML_DSA_65k);
        }
        else if (key->level == WC_ML_DSA_87) {
            ret = SetAsymKeyDer(key->k, WC_MLDSA_87_KEY_SIZE, NULL, 0, output,
                len, ML_DSA_87k);
        }
    }

    return ret;
}

#endif /* WOLFSSL_MLDSA_NO_ASN1 */

#endif /* WOLFSSL_MLDSA_PRIVATE_KEY */


#endif /* WOLFSSL_HAVE_MLDSA */
