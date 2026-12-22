/* test_poly1305_dispatch_whitebox.c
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

/* Replace assembly with recorders in this binary only. This tests that
 * Update and Final select the same backend across CPU capabilities and
 * the two overrides used by the fused ChaCha20-Poly1305 implementation. */
#define poly1305_block_avx              wb_block
#define poly1305_blocks_avx             wb_blocks
#define poly1305_setkey_avx             wb_set
#define poly1305_final_avx              wb_final
#define poly1305_blocks_avx2            wb_blocks2
#define poly1305_calc_powers_avx2       wb_powers2
#define poly1305_setkey_avx2            wb_set2
#define poly1305_final_avx2             wb_final2
#define poly1305_blocks_avx512          wb_blocks512
#define poly1305_calc_powers_avx512     wb_powers512
#define poly1305_final_avx512           wb_final512
#define poly1305_blocks_avx512ifma      wb_blocks_ifma
#define poly1305_calc_powers_avx512ifma wb_powers_ifma
#define poly1305_setkey_avx512ifma      wb_set_ifma
#define poly1305_final_avx512ifma       wb_final_ifma

#include <wolfcrypt/src/poly1305.c>
#include <stdio.h>

#if defined(HAVE_POLY1305) && defined(USE_INTEL_POLY1305_SPEEDUP)
enum { SINGLE, FOUR, EIGHT, IFMA };
static int blocks, final, setup;

#define RECORD_KEY(fn, id)                             \
    void fn(Poly1305* ctx, const byte* key)             \
    { (void)ctx; (void)key; setup = id; }
#define RECORD_BLOCKS(fn, id)                                      \
    void fn(Poly1305* ctx, const byte* data, size_t len)            \
    { (void)ctx; (void)data; (void)len; blocks = id; }
#define RECORD_FINAL(fn, id)                           \
    void fn(Poly1305* ctx, byte* mac)                   \
    { (void)ctx; (void)mac; final = id; }

RECORD_KEY(wb_set, SINGLE)
RECORD_KEY(wb_set2, FOUR)
RECORD_KEY(wb_set_ifma, IFMA)
RECORD_BLOCKS(wb_blocks, SINGLE)
RECORD_BLOCKS(wb_blocks2, FOUR)
RECORD_BLOCKS(wb_blocks512, EIGHT)
RECORD_BLOCKS(wb_blocks_ifma, IFMA)
RECORD_FINAL(wb_final, SINGLE)
RECORD_FINAL(wb_final2, FOUR)
RECORD_FINAL(wb_final512, EIGHT)
RECORD_FINAL(wb_final_ifma, IFMA)
void wb_powers2(Poly1305* ctx) { (void)ctx; }
void wb_powers512(Poly1305* ctx) { (void)ctx; }
void wb_powers_ifma(Poly1305* ctx) { (void)ctx; }
void wb_block(Poly1305* ctx, const byte* data)
{
    wb_blocks(ctx, data, POLY1305_BLOCK_SIZE);
}

#ifdef HAVE_INTEL_AVX512
static int wb_routes(void)
{
    const cpuid_flags_t wide = CPUID_AVX2 | CPUID_AVX512 | CPUID_VAES;
    const cpuid_flags_t ifma = wide | CPUID_AVX512_IFMA | CPUID_INTEL;
    const struct {
        cpuid_flags_t flags;
        int keyRoute;
        int forceFour;
        int forceSingle;
        int route;
    } cases[] = {
        { CPUID_AVX1, SINGLE, 0, 0, SINGLE },
        { CPUID_AVX2 | CPUID_AVX512, FOUR, 0, 0, FOUR },
        { CPUID_AVX2 | CPUID_VAES, FOUR, 0, 0, FOUR },
        { wide, FOUR, 0, 0, EIGHT },
        { ifma & ~CPUID_INTEL, FOUR, 0, 0, EIGHT },
        { ifma, IFMA, 0, 0, IFMA },
#ifdef WOLFSSL_CHACHA20_POLY1305_FUSED
        { wide, FOUR, 1, 0, FOUR },
        { ifma, IFMA, 1, 0, FOUR },
#endif
#ifdef WOLFSSL_CHACHA20_POLY1305_FUSED_IFMA
        { wide, FOUR, 0, 1, SINGLE },
        { ifma, IFMA, 0, 1, SINGLE },
#endif
    };
    byte key[32] = {0};
    byte msg[256] = {0};
    byte tag[WC_POLY1305_MAC_SZ];
    Poly1305 ctx;
    size_t i;

    if (wc_Poly1305SetKey(&ctx, NULL, sizeof(key)) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        return 1;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        XMEMSET(&ctx, 0, sizeof(ctx));
        intel_flags = cases[i].flags;
        blocks = final = setup = -1;
        if (wc_Poly1305SetKey(&ctx, key, sizeof(key)) != 0 ||
                setup != cases[i].keyRoute)
            return 1;
#ifdef WOLFSSL_CHACHA20_POLY1305_FUSED
        ctx.forceAvx2 = cases[i].forceFour;
#endif
#ifdef WOLFSSL_CHACHA20_POLY1305_FUSED_IFMA
        ctx.forceScalar = cases[i].forceSingle;
#endif
        if (wc_Poly1305Update(&ctx, msg, sizeof(msg)) != 0 ||
            wc_Poly1305Final(&ctx, tag) != 0 ||
            blocks != cases[i].route || final != cases[i].route) {
            printf("Poly1305 dispatch failed at row %u\n", (unsigned)i);
            return 1;
        }
    }
    return 0;
}
#endif /* HAVE_INTEL_AVX512 */
#endif

int main(void)
{
#if defined(HAVE_POLY1305) && defined(USE_INTEL_POLY1305_SPEEDUP) && \
    defined(HAVE_INTEL_AVX512)
    return wb_routes();
#else
    return 0;
#endif
}
