/* test_chacha_dispatch_whitebox.c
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

/* Check dispatch independently of host features. Every assembly entry
 * point is a recorder in this binary. The normal white-box and API
 * tests still exercise the real kernels supported by the host. */
#define chacha_encrypt_x64      wb_x64
#define chacha_encrypt_sse3     wb_ssse3
#define chacha_encrypt_avx1     wb_avx1
#define chacha_encrypt_avx2     wb_avx2
#define chacha_encrypt_avx512   wb_zmm
#define chacha_encrypt_avx512vl wb_vl
#include <wolfcrypt/src/chacha.c>
#include <stdio.h>

#if defined(HAVE_CHACHA) && defined(USE_INTEL_CHACHA_SPEEDUP)
enum { SCALAR, SSSE3, AVX1, AVX2, ZMM, VL };
static int selected;
static word32 processed;

#define RECORD_KERNEL(fn, id)                                            \
    void fn(ChaCha* ctx, const byte* input, byte* output, word32 len)     \
    {                                                                    \
        (void)ctx; (void)input; (void)output;                             \
        selected = id;                                                   \
        processed += len;                                                \
    }

RECORD_KERNEL(wb_x64, SCALAR)
RECORD_KERNEL(wb_ssse3, SSSE3)
RECORD_KERNEL(wb_avx1, AVX1)
RECORD_KERNEL(wb_avx2, AVX2)
RECORD_KERNEL(wb_zmm, ZMM)
RECORD_KERNEL(wb_vl, VL)

#ifdef HAVE_INTEL_AVX512
static int wb_routes(void)
{
    static const struct {
        cpuid_flags_t flags;
        word32 len;
        int expected;
    } cases[] = {
        { 0, 64, SCALAR },
#ifdef HAVE_INTEL_AVX1
        { CPUID_AVX1, 64, AVX1 },
        { CPUID_AVX1 | CPUID_AVX512 | CPUID_AVX512_VL, 64, SCALAR },
#endif
        { 0, 128, SCALAR },
#ifdef HAVE_INTEL_SSSE3
        { CPUID_SSSE3, 128, SSSE3 },
        { CPUID_SSSE3, 256, SSSE3 },
#endif
        { CPUID_AVX512 | CPUID_AVX512_VL, 128, VL },
        { CPUID_AVX512 | CPUID_AVX512_VL, 511, VL },
        { CPUID_AVX512 | CPUID_AVX512_VL, 512, SCALAR },
        { CPUID_AVX512, 1024, SCALAR },
        { CPUID_VAES, 1024, SCALAR },
        { CPUID_AVX512 | CPUID_VAES, 1023, SCALAR },
        { CPUID_AVX512 | CPUID_VAES, 1024, ZMM }
    };
    byte in[1024] = {0};
    byte out[1024];
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        ChaCha ctx;
        XMEMSET(&ctx, 0, sizeof(ctx));
        cpuidFlags = cases[i].flags;
        selected = -1;
        processed = 0;
        if (Chacha_ProcessInternal(&ctx, out, in, cases[i].len) != 0 ||
            selected != cases[i].expected || processed != cases[i].len) {
            printf("ChaCha dispatch failed at row %u\n", (unsigned)i);
            return 1;
        }
    }
    return 0;
}
#endif /* HAVE_INTEL_AVX512 */
#endif

int main(void)
{
#if defined(HAVE_CHACHA) && defined(USE_INTEL_CHACHA_SPEEDUP) && \
    defined(HAVE_INTEL_AVX512)
    return wb_routes();
#else
    return 0;
#endif
}
