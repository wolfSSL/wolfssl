/* test_wc_hqc_whitebox.c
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

/* White-box test of HQC's Reed-Solomon decoder in wolfcrypt/src/wc_hqc.c.
 *
 * Decapsulation only reaches the error correcting parts of the Reed-Solomon
 * decoder (Berlekamp-Massey, root finding and Forney's algorithm, and their
 * GFNI kernels) when Reed-Muller decoding leaves wrong symbols behind. Valid
 * ciphertexts leave at most one or two, and only occasionally. A modified
 * ciphertext cannot show whether it was corrected, as the re-encryption check
 * rejects it. The public API therefore cannot test multi-error correction.
 *
 * This TU #includes wc_hqc.c so that hqc_rs_encode() and hqc_rs_decode() are
 * in scope. For each parameter set it encodes pseudo-random messages, puts 0
 * to t (the error correcting capability) errors with random non-zero values
 * at random distinct positions, message and parity alike, decodes and checks
 * that the message is recovered. More than t errors are decoded once each to
 * check that nothing goes wrong outside the guarantee. With the x86_64
 * assembly, it is run with the GFNI kernels and again with GFNI removed so
 * that the C decoder is tested on the same CPU.
 *
 * Deterministic: the messages, positions and values come from a fixed-seed
 * xorshift generator. Prints "done (ok)" or "done (with failures)" and
 * returns 0 either way, as the white-box harness expects.
 */

#include <wolfcrypt/src/wc_hqc.c>

#include <stdio.h>

#if defined(WOLFSSL_HAVE_HQC) && defined(HQC_PKE_ENCRYPT) && \
    !defined(WOLFSSL_HQC_NO_DECAPSULATE)

/* Number of messages decoded for each number of errors. */
#define WB_HQC_TRIALS       20

static int wb_fail = 0;
static word64 wb_state = 0x9e3779b97f4a7c15ULL;

/* Next pseudo-random 32-bit value (xorshift64*).
 *
 * @return  Pseudo-random value.
 */
static word32 wb_rand(void)
{
    wb_state ^= wb_state >> 12;
    wb_state ^= wb_state << 25;
    wb_state ^= wb_state >> 27;
    return (word32)((wb_state * 0x2545F4914F6CDD1DULL) >> 32);
}

/* Decode codewords with errors for one parameter set.
 *
 * Algorithm:
 *  1. For each number of errors e from 0 to t + 2:
 *   1.1. For each trial:
 *    1.1.1. Encode a random message
 *    1.1.2. Add a random non-zero value at e random distinct positions
 *    1.1.3. Decode
 *    1.1.4. If e <= t, the message must be recovered
 *
 * @param [in] p     Parameters of the parameter set.
 * @param [in] name  Name of the parameter set.
 * @param [in] path  Name of the code path being tested.
 * @param [in] dw    Decapsulation scratch memory.
 */
static void wb_rs_set(const HqcParams* p, const char* name, const char* path,
    HqcDecWs* dw)
{
    byte msg[HQC_MAX_K];
    byte out[HQC_MAX_K];
    byte cdw[HQC_MAX_N1];
    byte pos[HQC_MAX_N1];
    word32 e;
    word32 trial;
    word32 i;
    word32 j;
    word32 errs = 0;
    byte tmp;

    /* 1. For each number of errors e from 0 to t + 2: */
    for (e = 0; e <= p->t + 2; e++) {
        /* 1.1. For each trial: */
        for (trial = 0; trial < ((e <= p->t) ? WB_HQC_TRIALS : 1); trial++) {
            /* 1.1.1. Encode a random message */
            for (i = 0; i < p->k; i++) {
                msg[i] = (byte)wb_rand();
            }
            hqc_rs_encode(p, cdw, msg);
            XMEMCPY(dw->cdw, cdw, p->n1);

            /* 1.1.2. Add a random non-zero value at e random distinct
             *        positions (partial Fisher-Yates shuffle) */
            for (i = 0; i < p->n1; i++) {
                pos[i] = (byte)i;
            }
            for (i = 0; i < e; i++) {
                j = i + (wb_rand() % (p->n1 - i));
                tmp = pos[i];
                pos[i] = pos[j];
                pos[j] = tmp;
                dw->cdw[pos[i]] ^= (byte)(1 + (wb_rand() % 255));
            }

            /* 1.1.3. Decode */
            XMEMSET(out, 0, sizeof(out));
            hqc_rs_decode(p, out, dw);

            /* 1.1.4. If e <= t, the message must be recovered */
            if ((e <= p->t) && (XMEMCMP(out, msg, p->k) != 0)) {
                if (errs < 5) {
                    printf("  [wb] FAIL %s %s: %u errors not corrected "
                        "(trial %u)\n", name, path, (unsigned)e,
                        (unsigned)trial);
                }
                errs++;
            }
        }
    }

    if (errs != 0) {
        wb_fail = 1;
    }
    printf("  [wb] %s %s: 0 to %u errors, %u trials each: %s\n", name, path,
        (unsigned)p->t, (unsigned)WB_HQC_TRIALS,
        (errs == 0) ? "corrected" : "FAILED");
}

/* Decode codewords with errors for each enabled parameter set.
 *
 * @param [in] path  Name of the code path being tested.
 * @param [in] dw    Decapsulation scratch memory.
 */
static void wb_rs_all(const char* path, HqcDecWs* dw)
{
#ifdef WOLFSSL_WC_HQC_1
    wb_rs_set(&hqc_params_1, "HQC-1", path, dw);
#endif
#ifdef WOLFSSL_WC_HQC_3
    wb_rs_set(&hqc_params_3, "HQC-3", path, dw);
#endif
#ifdef WOLFSSL_WC_HQC_5
    wb_rs_set(&hqc_params_5, "HQC-5", path, dw);
#endif
}

int main(void)
{
    HqcDecWs* dw;

    printf("wc_hqc.c white-box: Reed-Solomon error correction\n");
    dw = (HqcDecWs*)XMALLOC(sizeof(*dw), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (dw == NULL) {
        printf("  [wb] allocation failed: skipped\n");
        printf("done (ok)\n");
        return 0;
    }
    XMEMSET(dw, 0, sizeof(*dw));

#ifdef HQC_RS_ASM
    {
        cpuid_flags_t f = hqc_cpuid_get();
    #ifdef HQC_X86_64_ASM
        const char* name = "GFNI";
        cpuid_flags_t flag = (cpuid_flags_t)CPUID_GFNI;
    #else
        const char* name = "PMULL";
        cpuid_flags_t flag = (cpuid_flags_t)CPUID_PMULL;
    #endif

        if (HQC_RS_ASM_CPU(f)) {
            wb_rs_all(name, dw);
        }
        else {
            printf("  [wb] CPU has no %s: %s kernels not tested\n", name,
                name);
        }
        /* Remove the feature to test the C decoder. */
        cpuid_clear_flag(flag);
        wb_rs_all("C", dw);
        cpuid_select_flags((cpuid_flags_t)WC_CPUID_INITIALIZER);
    }
#else
    wb_rs_all("C", dw);
#endif

    XFREE(dw, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    printf("done (%s)\n", wb_fail ? "with failures" : "ok");
    return 0;
}

#else

int main(void)
{
    printf("wc_hqc.c white-box: skipped (HQC with encapsulation and "
        "decapsulation not built)\n");
    printf("done (ok)\n");
    return 0;
}

#endif
