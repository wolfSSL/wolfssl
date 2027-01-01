/* test_slhdsa_sign_fault_whitebox.c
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
 * Fault-injection white-box for the WOLFSSL_CHECK_SIG_FAULTS signing checks in
 * wolfcrypt/src/wc_slhdsa.c.
 *
 * The SHA-3 and SHA-256 primitives that wc_slhdsa.c calls are interposed for
 * this translation unit, and one chosen call has a bit of its output flipped.
 * A fault in a FORS or XMSS node that the signer takes from its own signature
 * is signed by the next layer and still verifies, so verify-after-sign alone
 * releases it. With the root checks, deterministic signing with a fault at
 * any call must either fail or return the fault-free signature. A different
 * signature with the same randomizer R fails this test, which covers a fault in
 * the H_msg digest. A fault in R only picks another randomizer and is
 * allowed.
 *
 * Without WOLFSSL_CHECK_SIG_FAULTS, or without signing, nothing is driven.
 * main() always returns 0; failures are reported as "with failures".
 */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/wc_slhdsa.h>

#if defined(__GNUC__) || defined(__clang__)
    #define WB_MAYBE_UNUSED __attribute__((unused))
#else
    #define WB_MAYBE_UNUSED
#endif

#ifdef WOLFSSL_HAVE_SLHDSA
/* Primitive calls seen, and the call to flip (0 = none). */
static long wb_calls = 0;
static long wb_flip_at = 0;

WB_MAYBE_UNUSED static void wb_hit(byte* out)
{
    wb_calls++;
    if (wb_calls == wb_flip_at) {
        out[0] ^= 0x01;
    }
}

WB_MAYBE_UNUSED static void wb_BlockSha3(word64* s)
{
    BlockSha3(s);
    wb_hit((byte*)s);
}
#if defined(USE_INTEL_SPEEDUP) && !defined(WC_SHA3_NO_ASM)
WB_MAYBE_UNUSED static void wb_sha3_block_avx2(word64* s)
{
    sha3_block_avx2(s);
    wb_hit((byte*)s);
}
WB_MAYBE_UNUSED static void wb_sha3_block_bmi2(word64* s)
{
    sha3_block_bmi2(s);
    wb_hit((byte*)s);
}
WB_MAYBE_UNUSED static void wb_sha3_blocksx4_avx2(word64* s)
{
    sha3_blocksx4_avx2(s);
    wb_hit((byte*)s);
}
#ifdef WOLFSSL_SLHDSA_HAVE_INTEL_AVX512
WB_MAYBE_UNUSED static void wb_sha3_blocksx8_avx512(word64* s)
{
    sha3_blocksx8_avx512(s);
    wb_hit((byte*)s);
}
#endif
#endif
WB_MAYBE_UNUSED static int wb_Shake256_Final(wc_Shake* shake, byte* hash,
    word32 hashLen)
{
    int ret = wc_Shake256_Final(shake, hash, hashLen);
    wb_hit(hash);
    return ret;
}
#ifdef WOLFSSL_SLHDSA_SHA2
WB_MAYBE_UNUSED static int wb_Sha256Final(wc_Sha256* sha, byte* hash)
{
    int ret = wc_Sha256Final(sha, hash);
    wb_hit(hash);
    return ret;
}
#ifdef WOLFSSL_HAVE_SHA256_HASH_BLOCK
WB_MAYBE_UNUSED static int wb_Sha256HashBlock(wc_Sha256* sha,
    const unsigned char* data, unsigned char* hash)
{
    int ret = wc_Sha256HashBlock(sha, data, hash);
    wb_hit(hash);
    return ret;
}
#endif
#endif

/* The wrappers above reach the real functions; the included source does not. */
#define BlockSha3               wb_BlockSha3
#define sha3_block_avx2         wb_sha3_block_avx2
#define sha3_block_bmi2         wb_sha3_block_bmi2
#define sha3_blocksx4_avx2      wb_sha3_blocksx4_avx2
#define sha3_blocksx8_avx512    wb_sha3_blocksx8_avx512
#define wc_Shake256_Final       wb_Shake256_Final
#define wc_Sha256Final          wb_Sha256Final
#define wc_Sha256HashBlock      wb_Sha256HashBlock
#endif /* WOLFSSL_HAVE_SLHDSA */

#include <wolfcrypt/src/wc_slhdsa.c>

#include <wolfssl/wolfcrypt/random.h>
#include <stdio.h>
#include <string.h>

static int wb_fail = 0;

#if defined(WOLFSSL_HAVE_SLHDSA) && defined(WOLFSSL_CHECK_SIG_FAULTS) && \
    !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && !defined(WOLF_CRYPTO_CB_ONLY_SLHDSA)

#define WB_HAVE_DRIVER 1

/* Fault points per parameter set: every one of the first WB_HEAD calls
 * (PRF_msg and H_msg), then WB_POINTS spread evenly over the signing calls. */
#ifndef WB_HEAD
    #define WB_HEAD 16
#endif
#ifndef WB_POINTS
    #define WB_POINTS 256
#endif

static const int wb_params_list[] = {
    SLHDSA_SHAKE128F,
#ifdef WOLFSSL_SLHDSA_SHA2
    SLHDSA_SHA2_128F,
#endif
    -1
};

static WC_RNG wb_rng;
static SlhDsaKey wb_key;
static byte wb_ref[WC_SLHDSA_SHAKE128F_SIG_LEN];
static byte wb_sig[WC_SLHDSA_SHAKE128F_SIG_LEN];

static void wb_run_param(int param)
{
    static const byte msg[] = "SLH-DSA sign fault white-box";
    word32 refSz = (word32)sizeof(wb_ref);
    word32 sigSz;
    long total;
    long pt;
    long n;
    long detected = 0;
    long same = 0;
    long newR = 0;
    long grafted = 0;
    int ret;

    ret = wc_SlhDsaKey_Init(&wb_key, (enum SlhDsaParam)param, NULL,
        INVALID_DEVID);
    if (ret != 0) {
        printf("  [wb] param %d not compiled in\n", param);
        return;
    }
    ret = wc_SlhDsaKey_MakeKey(&wb_key, &wb_rng);
    if (ret == 0) {
        wb_flip_at = 0;
        wb_calls = 0;
        ret = wc_SlhDsaKey_SignDeterministic(&wb_key, NULL, 0, msg,
            (word32)sizeof(msg), wb_ref, &refSz);
    }
    if (ret != 0) {
        printf("  [wb] param %d: fault-free sign failed: %d\n", param, ret);
        wb_fail = 1;
        wc_SlhDsaKey_Free(&wb_key);
        return;
    }
    total = wb_calls;

    for (pt = 1; pt <= WB_HEAD + WB_POINTS; pt++) {
        if (pt <= WB_HEAD) {
            n = pt;
        }
        else {
            n = ((pt - WB_HEAD) * total) / (WB_POINTS + 1);
        }
        if (n < 1) {
            n = 1;
        }
        sigSz = (word32)sizeof(wb_sig);
        wb_calls = 0;
        wb_flip_at = n;
        ret = wc_SlhDsaKey_SignDeterministic(&wb_key, NULL, 0, msg,
            (word32)sizeof(msg), wb_sig, &sigSz);
        wb_flip_at = 0;
        if (ret != 0) {
            detected++;
        }
        else if ((sigSz == refSz) && (XMEMCMP(wb_sig, wb_ref, refSz) == 0)) {
            same++;
        }
        else if (XMEMCMP(wb_sig, wb_ref, wb_key.params->n) != 0) {
            newR++;
        }
        else {
            grafted++;
            printf("  [wb] param %d: fault at call %ld of %ld released a "
                   "different signature\n", param, n, total);
        }
    }
    printf("  [wb] param %d: %ld calls, %d points: %ld detected, %ld no "
           "effect, %ld new R, %ld released\n", param, total,
           WB_HEAD + WB_POINTS,
           detected, same, newR, grafted);
    if (grafted != 0) {
        wb_fail = 1;
    }
    wc_SlhDsaKey_Free(&wb_key);
}

#endif /* WB_HAVE_DRIVER conditions */

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("wc_slhdsa.c sign fault white-box\n");

#ifdef WB_HAVE_DRIVER
    {
        size_t i;

        if (wc_InitRng(&wb_rng) != 0) {
            printf("  [wb] wc_InitRng failed\n");
            wb_fail = 1;
        }
        else {
            for (i = 0;
                 i < sizeof(wb_params_list) / sizeof(wb_params_list[0]); i++) {
                if (wb_params_list[i] < 0)
                    break;
                wb_run_param(wb_params_list[i]);
            }
            wc_FreeRng(&wb_rng);
        }
    }
#else
    printf("  [wb] SLH-DSA signing with WOLFSSL_CHECK_SIG_FAULTS not compiled "
           "in; nothing to do\n");
#endif

    printf("done (%s)\n", wb_fail ? "with failures" : "ok");
    return 0;
}
