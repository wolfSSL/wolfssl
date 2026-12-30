/* ge_operations.h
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


 /* Based On Daniel J Bernstein's ed25519 Public Domain ref10 work. */

#ifndef WOLF_CRYPT_GE_OPERATIONS_H
#define WOLF_CRYPT_GE_OPERATIONS_H

#include <wolfssl/wolfcrypt/settings.h>

#include <wolfssl/wolfcrypt/fe_operations.h>

#if defined(HAVE_ED25519) || defined(WOLFSSL_CURVE25519_USE_ED25519)

/*
ge means group element.

Here the group is the set of pairs (x,y) of field elements (see fe.h)
satisfying -x^2 + y^2 = 1 + d x^2y^2
where d = -121665/121666.

Representations:
  ge_p2 (projective): (X:Y:Z) satisfying x=X/Z, y=Y/Z
  ge_p3 (extended): (X:Y:Z:T) satisfying x=X/Z, y=Y/Z, XY=ZT
  ge_p1p1 (completed): ((X:Z),(Y:T)) satisfying x=X/Z, y=Y/T
  ge_precomp (Duif): (y+x,y-x,2dxy)
*/

#ifdef ED25519_SMALL
  ALIGN16 typedef byte     ge[F25519_SIZE];
#elif defined(CURVED25519_ASM_64BIT)
  ALIGN16 typedef sword64  ge[4];
#elif defined(CURVED25519_ASM_32BIT)
  ALIGN16 typedef sword32  ge[8];
#elif defined(CURVED25519_128BIT)
  ALIGN16 typedef sword64  ge[5];
#else
  ALIGN16 typedef sword32  ge[10];
#endif

typedef struct {
  ge X;
  ge Y;
  ge Z;
} ge_p2;

typedef struct {
  ge X;
  ge Y;
  ge Z;
  ge T;
} ge_p3;

#ifdef __cplusplus
    extern "C" {
#endif

WOLFSSL_LOCAL int  ge_compress_key(byte* out, const byte* xIn, const byte* yIn,
                                                                word32 keySz);
WOLFSSL_LOCAL int  ge_frombytes_negate_vartime(ge_p3 *h,const unsigned char *s);

WOLFSSL_LOCAL int  ge_double_scalarmult_vartime(ge_p2 *r, const unsigned char *a,
                                 const ge_p3 *A, const unsigned char *b);
WOLFSSL_LOCAL void ge_scalarmult_base(ge_p3 *h,const unsigned char *a);
WOLFSSL_LOCAL void sc_reduce(byte* s);
WOLFSSL_LOCAL void sc_muladd(byte* s, const byte* a, const byte* b,
                             const byte* c);
WOLFSSL_LOCAL void ge_tobytes(unsigned char *s,const ge_p2 *h);
#ifdef HAVE_ED25519_VERIFY
#if !defined(ED25519_SMALL) && defined(CURVED25519_ASM_64BIT)
WOLFSSL_LOCAL void ge_tobytes_nct(unsigned char *s,const ge_p2 *h);
#else
#define ge_tobytes_nct ge_tobytes
#endif
#endif /* HAVE_ED25519_VERIFY */
#ifndef GE_P3_TOBYTES_IMPL
#define ge_p3_tobytes(s, h) ge_tobytes((s), (const ge_p2 *)(h))
#else
WOLFSSL_LOCAL void ge_p3_tobytes(unsigned char *s,const ge_p3 *h);
#endif


#ifndef ED25519_SMALL
typedef struct {
  ge X;
  ge Y;
  ge Z;
  ge T;
} ge_p1p1;

typedef struct {
  ge yplusx;
  ge yminusx;
  ge xy2d;
} ge_precomp;

typedef struct {
  ge YplusX;
  ge YminusX;
  ge Z;
  ge T2d;
} ge_cached;

#ifdef CURVED25519_ASM
WOLFSSL_LOCAL void ge_p1p1_to_p2(ge_p2 *r, const ge_p1p1 *p);
WOLFSSL_LOCAL void ge_p1p1_to_p3(ge_p3 *r, const ge_p1p1 *p);
WOLFSSL_LOCAL void ge_p2_dbl(ge_p1p1 *r, const ge_p2 *p);
#define ge_p3_dbl(r, p)     ge_p2_dbl((ge_p1p1 *)(r), (const ge_p2 *)(p))
WOLFSSL_LOCAL void ge_madd(ge_p1p1 *r, const ge_p3 *p, const ge_precomp *q);
WOLFSSL_LOCAL void ge_msub(ge_p1p1 *r, const ge_p3 *p, const ge_precomp *q);
WOLFSSL_LOCAL void ge_add(ge_p1p1 *r, const ge_p3 *p, const ge_cached *q);
WOLFSSL_LOCAL void ge_sub(ge_p1p1 *r, const ge_p3 *p, const ge_cached *q);

/* RISC-V 64-bit double scalar multiplication (riscv-64-curve25519-asm).  The
 * assembly only emits it inside HAVE_ED25519.  It works out the window digits
 * and the multiples of A itself, in a buffer from the caller (8-byte aligned;
 * its size, GE_DSM_RV64_TMP_SIZE, is in ge_operations.c).  Returns 0, or 1
 * under WOLFSSL_CHECK_VER_FAULTS when the digit loop did not complete.
 * WOLFSSL_RISCV_CURVE25519_51BIT - the default, see settings.h - selects the
 * five 51-bit limb versions of the ladder, base point and double scalar
 * multiplications. */
#if defined(CURVED25519_RISCV64) && defined(HAVE_ED25519)
    #define WOLFSSL_GE_HAVE_RISCV64_DSM
    #ifdef WOLFSSL_RISCV_CURVE25519_51BIT
/* The 51-bit limb version has its own table of multiples of B. */
WOLFSSL_LOCAL int ge_double_scalarmult_vartime_riscv64(ge_p2 *r,
    const unsigned char *a, const ge_p3 *A,
    const unsigned char *b, byte *buf);
    #else
WOLFSSL_LOCAL int ge_double_scalarmult_vartime_riscv64(ge_p2 *r,
    const unsigned char *a, const ge_p3 *A,
    const unsigned char *b, const ge_precomp *Bi, byte *buf);
    #endif
#endif

/* RISC-V 64-bit base point multiplication (riscv-64-curve25519-asm) - works out
 * the digits and does the 64 x 8 table lookups itself: in its own table with
 * WOLFSSL_RISCV_CURVE25519_51BIT, else in the base table passed in.  The
 * assembly emits it with the group operations. */
#if defined(CURVED25519_RISCV64) && (defined(HAVE_ED25519) || \
    defined(WOLFSSL_CURVE25519_USE_ED25519))
    #define WOLFSSL_GE_HAVE_RISCV64_SMB
    #ifdef WOLFSSL_RISCV_CURVE25519_51BIT
/* The 51-bit limb version has its own table of multiples of B. */
WOLFSSL_LOCAL void ge_scalarmult_base_riscv64(ge_p3 *h,
    const unsigned char *a);
    #else
WOLFSSL_LOCAL void ge_scalarmult_base_riscv64(ge_p3 *h,
    const unsigned char *a, const ge_precomp *base);
    #endif
#endif

/* AVX512-IFMA double scalar multiplication.  The guards mirror the ones the
 * assembly self-enables with in fe_x25519_asm.S, so that the C dispatch and
 * the assembly agree on whether the function exists.  Runtime CPUID decides
 * whether it is called.
 *
 * HAVE_ED25519 is one of them: the assembly only emits these two inside it.
 * A curve25519-only build still compiles ge_double_scalarmult_vartime -
 * WOLFSSL_CURVE25519_USE_ED25519 brings the file in - but nothing calls it
 * there, so it just uses the C implementation.
 *
 * NO_AVX2_SUPPORT is another: the assembly nests all of the AVX512 code
 * inside the block it self-enables HAVE_INTEL_AVX2 with. */
#if defined(CURVED25519_X64) && defined(HAVE_ED25519) && \
    !defined(NO_AVX2_SUPPORT) && !defined(NO_AVX512_SUPPORT) && \
    !defined(NO_AVX512_IFMA_SUPPORT)
    #define WOLFSSL_GE_HAVE_INTEL_AVX512_IFMA
/* Works out the window digits and the table of odd multiples of A itself -
 * both are cheaper in limb form than converted from the C representation.
 * Everything it works on lives in the caller's buffer, so that the caller
 * decides between the stack and the heap; see GE_DSM_IFMA_TMP_SIZE. */
WOLFSSL_LOCAL int ge_double_scalarmult_vartime_avx512_ifma(ge_p2 *r,
    const unsigned char *a, const ge_p3 *A,
    const unsigned char *b, const ge_precomp *Bi, byte *buf);
/* Folds the reduction with VPMULLQ - one uop on AMD, several on Intel. */
WOLFSSL_LOCAL int ge_double_scalarmult_vartime_avx512_ifma_dq(ge_p2 *r,
    const unsigned char *a, const ge_p3 *A,
    const unsigned char *b, const ge_precomp *Bi, byte *buf);
#endif
#endif
#endif /* !ED25519_SMALL */

#ifdef __cplusplus
    }    /* extern "C" */
#endif

#endif /* HAVE_ED25519 */

#endif /* WOLF_CRYPT_GE_OPERATIONS_H */
