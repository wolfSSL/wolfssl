/* test_hqc_fault_whitebox.c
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

/* Fault-injection white-box test of wolfcrypt/src/wc_hqc.c.
 *
 * HQC's operations only fail when a heap allocation or a SHA-3/SHAKE call
 * fails. Neither happens in normal use, so the error paths - the
 * "(ret == 0) && ..." success chains, the cleanup and zeroization on failure,
 * and the clearing of the key's state - are not reached by the other tests.
 *
 * Two levers make the n-th call fail, and every later one:
 *  - heap allocations, with mcdc_fault_alloc.h's allocator callbacks,
 *  - SHA-3 and SHAKE calls, with mcdc_fault_hash.h's macro interposers. They
 *    are installed before wc_hqc.c is #included, so only this TU's copy of
 *    wc_hqc.c is affected. The fixed-length SHA3-256 and SHA3-512 calls are
 *    interposed here, on the same counter, as that header does not.
 *
 * For each parameter set, lever and operation (decode private key, make key,
 * decode public key, encapsulate, decapsulate a valid and an invalid
 * ciphertext), the calls made by the operation are counted, then the fault
 * index n is swept from 1 to one past that count. Each faulted operation is
 * run on a key set up while not armed. Checked:
 *  - n = 1 makes the operation fail and n = count + 1 lets it succeed,
 *  - a successful operation gives the known output - a fault in a late
 *    best-effort step, such as wiping the SHAKE state, must not change it,
 *  - after a failed key operation the key has nothing set: encoding reports
 *    BAD_STATE_E,
 *  - after any failure the key object still works: the operation, run again
 *    without faults, gives the known output. With WOLFSSL_HQC_LAZY_HEK this
 *    checks that a failed first use does not leave H(ek) marked as set.
 * Built with -fsanitize=address, it also checks that nothing leaks or is
 * used after being freed on the error paths.
 *
 * Prints "done (ok)" or "done (with failures)" and returns 0 either way, as
 * the white-box harness expects. The allocation lever is skipped when the
 * build's allocator callbacks have another signature (static or debug
 * memory).
 */

/* Fault wc_InitShake256() too: HQC initializes the XOF in each operation. The
 * key objects are initialized while not armed. */
#define MCDC_FH_WITH_SHAKE_INIT
#include "mcdc_fault_hash.h"

#if defined(WOLFSSL_HAVE_HQC) && defined(MCDC_FH_HAVE_SHAKE)
/* Interposers for the fixed-length SHA-3 hashes HQC uses: H and J are
 * SHA3-256, G and I are SHA3-512. Counted with the SHAKE calls. */
MCDC_FH_MAYBE_UNUSED static int wb_InitSha3_256(wc_Sha3* sha3, void* heap,
    int devId)
{
    if (mcdc_fh_hit())
        return MCDC_FH_ERR;
    return wc_InitSha3_256(sha3, heap, devId);
}
MCDC_FH_MAYBE_UNUSED static int wb_Sha3_256_Update(wc_Sha3* sha3,
    const byte* data, word32 len)
{
    if (mcdc_fh_hit())
        return MCDC_FH_ERR;
    return wc_Sha3_256_Update(sha3, data, len);
}
MCDC_FH_MAYBE_UNUSED static int wb_Sha3_256_Final(wc_Sha3* sha3, byte* hash)
{
    if (mcdc_fh_hit())
        return MCDC_FH_ERR;
    return wc_Sha3_256_Final(sha3, hash);
}
MCDC_FH_MAYBE_UNUSED static int wb_InitSha3_512(wc_Sha3* sha3, void* heap,
    int devId)
{
    if (mcdc_fh_hit())
        return MCDC_FH_ERR;
    return wc_InitSha3_512(sha3, heap, devId);
}
MCDC_FH_MAYBE_UNUSED static int wb_Sha3_512_Update(wc_Sha3* sha3,
    const byte* data, word32 len)
{
    if (mcdc_fh_hit())
        return MCDC_FH_ERR;
    return wc_Sha3_512_Update(sha3, data, len);
}
MCDC_FH_MAYBE_UNUSED static int wb_Sha3_512_Final(wc_Sha3* sha3, byte* hash)
{
    if (mcdc_fh_hit())
        return MCDC_FH_ERR;
    return wc_Sha3_512_Final(sha3, hash);
}

#undef  wc_InitSha3_256
#define wc_InitSha3_256(a, b, c)        wb_InitSha3_256((a), (b), (c))
#undef  wc_Sha3_256_Update
#define wc_Sha3_256_Update(a, b, c)     wb_Sha3_256_Update((a), (b), (c))
#undef  wc_Sha3_256_Final
#define wc_Sha3_256_Final(a, b)         wb_Sha3_256_Final((a), (b))
#undef  wc_InitSha3_512
#define wc_InitSha3_512(a, b, c)        wb_InitSha3_512((a), (b), (c))
#undef  wc_Sha3_512_Update
#define wc_Sha3_512_Update(a, b, c)     wb_Sha3_512_Update((a), (b), (c))
#undef  wc_Sha3_512_Final
#define wc_Sha3_512_Final(a, b)         wb_Sha3_512_Final((a), (b))
#endif /* WOLFSSL_HAVE_HQC && MCDC_FH_HAVE_SHAKE */

/* wc_hqc.c is #included AFTER the interposers are installed. */
#include <wolfcrypt/src/wc_hqc.c>

#include "mcdc_fault_alloc.h"

#include <stdio.h>

#if defined(WOLFSSL_HAVE_HQC) && defined(MCDC_FH_HAVE_SHAKE)

/* Arm at this index to count calls without failing any. */
#define WB_COUNT_ONLY       1000000

/* The levers. */
#define WB_LEVER_ALLOC      0
#define WB_LEVER_HASH       1

/* The operations. */
#define WB_OP_DECODE_PRIV   0
#define WB_OP_MAKE_KEY      1
#define WB_OP_DECODE_PUB    2
#define WB_OP_ENCAPS        3
#define WB_OP_DECAPS        4
#define WB_OP_DECAPS_BAD    5
#define WB_OP_NUM           6

static const char* wb_op_name[WB_OP_NUM] = {
    "decode private key", "make key", "decode public key", "encapsulate",
    "decapsulate valid", "decapsulate invalid"
};

static int wb_fail = 0;

/* Key object under test and the known answers for the parameter set. */
static HqcKey wb_key;
static byte wb_seed[WC_HQC_SEED_SZ];
static byte wb_encRand[WC_HQC_MAX_ENC_RAND_SZ];
static byte wb_pub[WC_HQC_MAX_PUBLIC_KEY_SIZE];
static byte wb_ct[WC_HQC_MAX_CIPHER_TEXT_SIZE];
static byte wb_ctBad[WC_HQC_MAX_CIPHER_TEXT_SIZE];
static byte wb_ss[WC_HQC_SS_SZ];
static byte wb_ssDec[WC_HQC_SS_SZ];
static byte wb_ssBad[WC_HQC_SS_SZ];
static byte wb_out[WC_HQC_MAX_CIPHER_TEXT_SIZE];
static byte wb_outSs[WC_HQC_SS_SZ];
static word32 wb_pubSz;
static word32 wb_ctSz;
static word32 wb_encRandSz;

/* Report a failed check.
 *
 * @param [in] name  Name of the parameter set.
 * @param [in] lev   Lever.
 * @param [in] op    Operation.
 * @param [in] n     Fault index.
 * @param [in] what  Description of the failed check.
 */
static void wb_report(const char* name, int lev, int op, long n,
    const char* what)
{
    if (wb_fail < 10) {
        printf("  [wb] FAIL %s %s %s n=%ld: %s\n", name,
            (lev == WB_LEVER_ALLOC) ? "alloc" : "hash", wb_op_name[op], n,
            what);
    }
    wb_fail++;
}

/* Arm a lever: the n-th call from now on, and every later one, fails.
 *
 * @param [in] lev  Lever.
 * @param [in] n    Fault index.
 */
static void wb_arm(int lev, long n)
{
    if (lev == WB_LEVER_ALLOC) {
        mcdc_fa_arm((int)n);
    }
    else {
        mcdc_fh_arm(n);
    }
}

/* Disarm both levers. */
static void wb_disarm(void)
{
    mcdc_fa_disarm();
    mcdc_fh_disarm();
}

/* Number of calls seen by a lever since it was armed.
 *
 * @param [in] lev  Lever.
 *
 * @return  Number of calls.
 */
static long wb_seen(int lev)
{
#ifndef MCDC_FA_UNAVAILABLE
    if (lev == WB_LEVER_ALLOC) {
        return (long)mcdc_fa_count;
    }
#endif
    return mcdc_fh_seen();
}

/* Set up the key object for an operation. Called while not armed.
 *
 * @param [in] type  HQC parameter set.
 * @param [in] op    Operation.
 *
 * @return  0 on success.
 */
static int wb_setup(int type, int op)
{
    int ret;

    (void)wc_HqcKey_Free(&wb_key);
    ret = wc_HqcKey_Init(&wb_key, type, NULL, INVALID_DEVID);
    if ((ret == 0) && (op == WB_OP_ENCAPS)) {
        /* A fresh public key, so a lazy H(ek) is calculated by the
         * operation. */
        ret = wc_HqcKey_DecodePublicKey(&wb_key, wb_pub, wb_pubSz);
    }
    if ((ret == 0) && ((op == WB_OP_DECAPS) || (op == WB_OP_DECAPS_BAD))) {
        ret = wc_HqcKey_DecodePrivateKey(&wb_key, wb_seed, sizeof(wb_seed));
    }
    return ret;
}

/* Run an operation on the key object.
 *
 * @param [in] op  Operation.
 *
 * @return  Return value of the operation.
 */
static int wb_run(int op)
{
    int ret = WC_NO_ERR_TRACE(NOT_COMPILED_IN);

    switch (op) {
        case WB_OP_DECODE_PRIV:
            ret = wc_HqcKey_DecodePrivateKey(&wb_key, wb_seed,
                sizeof(wb_seed));
            break;
        case WB_OP_MAKE_KEY:
        #ifndef WOLFSSL_HQC_NO_MAKE_KEY
            ret = wc_HqcKey_MakeKeyWithRandom(&wb_key, wb_seed,
                (int)sizeof(wb_seed));
        #endif
            break;
        case WB_OP_DECODE_PUB:
            ret = wc_HqcKey_DecodePublicKey(&wb_key, wb_pub, wb_pubSz);
            break;
        case WB_OP_ENCAPS:
        #ifndef WOLFSSL_HQC_NO_ENCAPSULATE
            ret = wc_HqcKey_EncapsulateWithRandom(&wb_key, wb_out, wb_outSs,
                wb_encRand, (int)wb_encRandSz);
        #endif
            break;
        case WB_OP_DECAPS:
        #ifndef WOLFSSL_HQC_NO_DECAPSULATE
            ret = wc_HqcKey_Decapsulate(&wb_key, wb_outSs, wb_ct, wb_ctSz);
        #endif
            break;
        case WB_OP_DECAPS_BAD:
        #ifndef WOLFSSL_HQC_NO_DECAPSULATE
            ret = wc_HqcKey_Decapsulate(&wb_key, wb_outSs, wb_ctBad,
                wb_ctSz);
        #endif
            break;
        default:
            break;
    }
    return ret;
}

/* Check the output of a successful operation against the known answer.
 *
 * @param [in] op  Operation.
 *
 * @return  1 when the output is the known answer.
 */
static int wb_output_ok(int op)
{
    int ok = 0;

    switch (op) {
        case WB_OP_DECODE_PRIV:
        case WB_OP_MAKE_KEY:
        case WB_OP_DECODE_PUB:
            ok = (wc_HqcKey_EncodePublicKey(&wb_key, wb_out, wb_pubSz) == 0) &&
                 (XMEMCMP(wb_out, wb_pub, wb_pubSz) == 0);
            if (ok && (op != WB_OP_DECODE_PUB)) {
                ok = (wc_HqcKey_EncodePrivateKey(&wb_key, wb_outSs,
                    WC_HQC_SEED_SZ) == 0) &&
                    (XMEMCMP(wb_outSs, wb_seed, WC_HQC_SEED_SZ) == 0);
            }
            break;
        case WB_OP_ENCAPS:
            ok = (XMEMCMP(wb_out, wb_ct, wb_ctSz) == 0) &&
                 (XMEMCMP(wb_outSs, wb_ss, WC_HQC_SS_SZ) == 0);
            break;
        case WB_OP_DECAPS:
            ok = (XMEMCMP(wb_outSs, wb_ssDec, WC_HQC_SS_SZ) == 0);
            break;
        case WB_OP_DECAPS_BAD:
            ok = (XMEMCMP(wb_outSs, wb_ssBad, WC_HQC_SS_SZ) == 0);
            break;
        default:
            break;
    }
    return ok;
}

/* Sweep the fault index over one operation.
 *
 * Algorithm:
 *  1. Count the calls the operation makes, not failing any
 *  2. For n from 1 to count + 1:
 *   2.1. Set up the key, not armed, then run the operation armed at n
 *   2.2. On success, the output must be the known answer
 *   2.3. On failure, a key operation must leave nothing set in the key
 *   2.4. On failure, the operation run again without faults must give the
 *        known answer
 *  3. n = 1 must fail and n = count + 1 must succeed
 *
 * @param [in] type  HQC parameter set.
 * @param [in] name  Name of the parameter set.
 * @param [in] lev   Lever.
 * @param [in] op    Operation.
 */
static void wb_sweep(int type, const char* name, int lev, int op)
{
    long count;
    long n;
    long failed = 0;
    int ret;

    /* 1. Count the calls the operation makes, not failing any */
    if (wb_setup(type, op) != 0) {
        wb_report(name, lev, op, 0, "setup failed");
        return;
    }
    wb_arm(lev, WB_COUNT_ONLY);
    ret = wb_run(op);
    count = wb_seen(lev);
    wb_disarm();
    if (ret == WC_NO_ERR_TRACE(NOT_COMPILED_IN)) {
        return;
    }
    if ((ret != 0) || !wb_output_ok(op)) {
        wb_report(name, lev, op, 0, "operation without faults failed");
        return;
    }

    /* 2. For n from 1 to count + 1: */
    for (n = 1; n <= count + 1; n++) {
        /* 2.1. Set up the key, not armed, then run the operation armed at
         *      n */
        if (wb_setup(type, op) != 0) {
            wb_report(name, lev, op, n, "setup failed");
            continue;
        }
        XMEMSET(wb_out, 0, sizeof(wb_out));
        XMEMSET(wb_outSs, 0, sizeof(wb_outSs));
        wb_arm(lev, n);
        ret = wb_run(op);
        wb_disarm();

        if (ret == 0) {
            /* 2.2. On success, the output must be the known answer */
            if (!wb_output_ok(op)) {
                wb_report(name, lev, op, n, "success with wrong output");
            }
            /* 3. n = 1 must fail */
            if ((n == 1) && (count > 0)) {
                wb_report(name, lev, op, n, "first call faulted, no error");
            }
            continue;
        }
        failed++;
        /* 3. n = count + 1 must succeed */
        if (n == count + 1) {
            wb_report(name, lev, op, n, "failed with no call faulted");
        }

        /* 2.3. On failure, a key operation must leave nothing set in the
         *      key */
        if ((op == WB_OP_DECODE_PRIV) || (op == WB_OP_MAKE_KEY) ||
                (op == WB_OP_DECODE_PUB)) {
            if (wc_HqcKey_EncodePublicKey(&wb_key, wb_out, wb_pubSz) !=
                    WC_NO_ERR_TRACE(BAD_STATE_E)) {
                wb_report(name, lev, op, n, "public key set after failure");
            }
            if (wc_HqcKey_EncodePrivateKey(&wb_key, wb_outSs,
                    WC_HQC_SEED_SZ) != WC_NO_ERR_TRACE(BAD_STATE_E)) {
                wb_report(name, lev, op, n, "private key set after failure");
            }
        }

        /* 2.4. On failure, the operation run again without faults must give
         *      the known answer */
        XMEMSET(wb_out, 0, sizeof(wb_out));
        XMEMSET(wb_outSs, 0, sizeof(wb_outSs));
        if ((wb_run(op) != 0) || !wb_output_ok(op)) {
            wb_report(name, lev, op, n, "key unusable after failure");
        }
    }

    printf("  [wb] %s %-5s %-19s: %3ld calls, %3ld faults failed cleanly\n",
        name, (lev == WB_LEVER_ALLOC) ? "alloc" : "hash", wb_op_name[op],
        count, failed);
}

/* Calculate the known answers for a parameter set, not armed.
 *
 * @param [in] type  HQC parameter set.
 *
 * @return  0 on success.
 */
static int wb_known_answers(int type)
{
    int ret;
    word32 i;

    for (i = 0; i < sizeof(wb_seed); i++) {
        wb_seed[i] = (byte)(0x5a + 7 * i);
    }
    for (i = 0; i < sizeof(wb_encRand); i++) {
        wb_encRand[i] = (byte)(0xa5 + 13 * i);
    }

    (void)wc_HqcKey_Free(&wb_key);
    ret = wc_HqcKey_Init(&wb_key, type, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_HqcKey_DecodePrivateKey(&wb_key, wb_seed, sizeof(wb_seed));
    }
    if (ret == 0) {
        ret = wc_HqcKey_PublicKeySize(&wb_key, &wb_pubSz);
    }
    if (ret == 0) {
        ret = wc_HqcKey_CipherTextSize(&wb_key, &wb_ctSz);
    }
    if (ret == 0) {
        ret = wc_HqcKey_EncodePublicKey(&wb_key, wb_pub, wb_pubSz);
    }
    if (ret == 0) {
        wb_encRandSz = wb_key.params->k + WC_HQC_SALT_SZ;
        /* Without encapsulation, decapsulate a fixed ciphertext. */
        for (i = 0; i < wb_ctSz; i++) {
            wb_ct[i] = (byte)(i * 31);
        }
        wb_ct[wb_pubSz - WC_HQC_SEED_SZ - 1] = 0;
    #ifndef WOLFSSL_HQC_NO_ENCAPSULATE
        ret = wc_HqcKey_EncapsulateWithRandom(&wb_key, wb_ct, wb_ss,
            wb_encRand, (int)wb_encRandSz);
    #endif
    }
    if (ret == 0) {
        XMEMCPY(wb_ctBad, wb_ct, wb_ctSz);
        wb_ctBad[0] ^= 1;
    #ifndef WOLFSSL_HQC_NO_DECAPSULATE
        ret = wc_HqcKey_Decapsulate(&wb_key, wb_ssDec, wb_ct, wb_ctSz);
        if (ret == 0) {
            ret = wc_HqcKey_Decapsulate(&wb_key, wb_ssBad, wb_ctBad,
                wb_ctSz);
        }
    #endif
    }
    return ret;
}

/* Sweep both levers over every operation of a parameter set.
 *
 * @param [in] type  HQC parameter set.
 * @param [in] name  Name of the parameter set.
 */
static void wb_set(int type, const char* name)
{
    int op;
    int ret;

    wb_disarm();
    if (wb_known_answers(type) != 0) {
        wb_report(name, WB_LEVER_HASH, WB_OP_DECODE_PRIV, 0,
            "known answers failed");
        return;
    }

    /* Initialization fails when SHAKE256 does. */
    (void)wc_HqcKey_Free(&wb_key);
    mcdc_fh_arm(1);
    ret = wc_HqcKey_Init(&wb_key, type, NULL, INVALID_DEVID);
    mcdc_fh_disarm();
    if (ret == 0) {
        wb_report(name, WB_LEVER_HASH, WB_OP_DECODE_PRIV, 1,
            "Init succeeded with SHAKE256 faulted");
    }

    for (op = 0; op < WB_OP_NUM; op++) {
    #ifndef MCDC_FA_UNAVAILABLE
        wb_sweep(type, name, WB_LEVER_ALLOC, op);
    #endif
        wb_sweep(type, name, WB_LEVER_HASH, op);
    }
    (void)wc_HqcKey_Free(&wb_key);
}

int main(void)
{
    printf("wc_hqc.c fault white-box: allocation and SHA-3 failures\n");
    XMEMSET(&wb_key, 0, sizeof(wb_key));
    mcdc_fa_install();
#ifdef MCDC_FA_UNAVAILABLE
    printf("  [wb] allocator callbacks not available: alloc lever skipped\n");
#endif

#ifdef WOLFSSL_WC_HQC_1
    wb_set(WC_HQC_1, "HQC-1");
#endif
#ifdef WOLFSSL_WC_HQC_3
    wb_set(WC_HQC_3, "HQC-3");
#endif
#ifdef WOLFSSL_WC_HQC_5
    wb_set(WC_HQC_5, "HQC-5");
#endif

    wb_disarm();
    mcdc_fa_restore();
    printf("done (%s)\n", (wb_fail != 0) ? "with failures" : "ok");
    return 0;
}

#else

int main(void)
{
    printf("wc_hqc.c fault white-box: skipped (HQC not built)\n");
    printf("done (ok)\n");
    return 0;
}

#endif
