/* test_sp_point_cases.h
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

/* Include after the SP implementation and mcdc_fault_alloc.h. The ARM
 * assembly tests use the small-stack driver so that multiplication can
 * report an allocation error in the same binary as a zero-Z result. */
#define WB_SP_POINT_NOTE(msg) printf("  [wb] %s\n", (msg))

/* On these backends the small-stack driver supplies the error case.
 * Also check the second product's zero-Z representation in that driver. */
#if defined(WOLFSSL_SP_ARM64_ASM) || defined(WOLFSSL_SP_ARM32_ASM) || \
    defined(WOLFSSL_SP_ARM_THUMB_ASM)
    #define WB_SPC_VERIFY_ROWS 4
#else
    #define WB_SPC_VERIFY_ROWS 3
#endif

/* Exercise the fallback for an unmarked zero-Z result directly. Supplying
 * infinity as the first operand passes the second through to add_points.
 * Only (0,0,0) takes the doubling branch. Either nonzero coordinate must
 * select the sentinel with X zero and Z equal to Montgomery one. */
#define WB_SPC_POINT_CASES(BITS, N)                                          \
    do {                                                                     \
        sp_point_##BITS a, b;                                                \
        sp_digit tmp[12 * (N)];                                              \
        int row;                                                             \
        for (row = 0; row < 3; row++) {                                      \
            XMEMSET(&a, 0, sizeof(a));                                       \
            XMEMSET(&b, 0, sizeof(b));                                       \
            a.infinity = 1;                                                  \
            b.x[0] = (sp_digit)(row == 1);                                   \
            b.y[0] = (sp_digit)(row == 2);                                   \
            (void)sp_##BITS##_add_points_##N(&a, &b, tmp);                   \
            if (!sp_##BITS##_iszero_##N(a.x) ||                              \
                (row == 0 ? !sp_##BITS##_iszero_##N(a.z) :                   \
                 sp_##BITS##_cmp_##N(a.z, p##BITS##_norm_mod) != 0)) {       \
                WB_SP_POINT_NOTE("FAIL: P-" #BITS " zero-Z addition");       \
                failed = 1;                                                  \
            }                                                                \
        }                                                                    \
        for (row = 0; row < WB_SPC_VERIFY_ROWS; row++) {                     \
            sp_digit s[2 * (N)] = { 1 };                                     \
            sp_digit u1[2 * (N)] = { 0 };                                    \
            sp_digit u2[2 * (N)] = { 1 };                                    \
            int ret;                                                         \
            XMEMSET(&a, 0, sizeof(a));                                       \
            ret = sp_##BITS##_ecc_mulmod_base_##N(&b, u2, 1, 0, NULL);       \
            if (ret != MP_OKAY) {                                            \
                WB_SP_POINT_NOTE("FAIL: P-" #BITS " base point setup");      \
                failed = 1;                                                  \
                break;                                                       \
            }                                                                \
            u1[0] = (sp_digit)(row == 0 || row == 3);                        \
            if (row == 1 || row == 3) {                                      \
                if (row == 3)                                                \
                    u2[0] = 0;                                               \
                wb_point_out = (row == 1) ? &a : &b;                         \
                wb_point_size = sizeof(a);                                   \
            }                                                                \
            if (row == 2)                                                    \
                mcdc_fa_arm_only(1);                                         \
            ret = sp_##BITS##_calc_vfy_point_##N(&a, &b, s, u1, u2, tmp,     \
                NULL);                                                       \
            mcdc_fa_disarm();                                                \
            if (row == 2 && ret == WC_NO_ERR_TRACE(MEMORY_E))                \
                continue;                                                    \
            if (ret != MP_OKAY || wb_point_out != NULL ||                    \
                (row == 3 && (!b.infinity || a.infinity)) ||                 \
                (row == 1 && (a.infinity ||                                  \
                 sp_##BITS##_cmp_##N(a.x, b.x) != 0 ||                       \
                 sp_##BITS##_cmp_##N(a.y, b.y) != 0 ||                       \
                 sp_##BITS##_cmp_##N(a.z, b.z) != 0))) {                     \
                WB_SP_POINT_NOTE("FAIL: P-" #BITS " verification point");    \
                failed = 1;                                                  \
            }                                                                \
            wb_point_out = NULL;                                             \
        }                                                                    \
    } while (0)

#define WB_SPC_POINTS(BITS, N) WB_SPC_POINT_CASES(BITS, N)
static int wb_spc_point_cases(void)
{
    int failed = 0;

#if defined(WOLFSSL_SP_X86_64_ASM) || defined(WOLFSSL_SP_ARM64_ASM)
    #define WB_SPC_N256 4
    #define WB_SPC_N384 6
    #define WB_SPC_N521 9
#elif defined(WOLFSSL_SP_ARM32_ASM) || defined(WOLFSSL_SP_ARM_THUMB_ASM) ||  \
      defined(WOLFSSL_SP_ARM_CORTEX_M_ASM)
    #define WB_SPC_N256 8
    #define WB_SPC_N384 12
    #define WB_SPC_N521 17
#elif SP_WORD_SIZE == 32
    #define WB_SPC_N256 9
    #define WB_SPC_N384 15
    #define WB_SPC_N521 21
#else
    #define WB_SPC_N256 5
    #define WB_SPC_N384 7
    #define WB_SPC_N521 9
#endif
#ifndef WOLFSSL_SP_NO_256
    WB_SPC_POINTS(256, WB_SPC_N256);
#endif
#ifdef WOLFSSL_SP_384
    WB_SPC_POINTS(384, WB_SPC_N384);
#endif
#ifdef WOLFSSL_SP_521
    WB_SPC_POINTS(521, WB_SPC_N521);
#endif
    return failed;
}
