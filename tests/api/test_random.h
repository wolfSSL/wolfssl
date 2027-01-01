/* test_random.h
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

#ifndef WOLFCRYPT_TEST_RANDOM_H
#define WOLFCRYPT_TEST_RANDOM_H

#include <tests/api/api_decl.h>

int test_wc_InitRng(void);
int test_wc_RNG_GenerateBlock_Reseed(void);
int test_wc_RNG_ReseedBoundary(void);
int test_wc_RNG_GenerateBlock(void);
int test_wc_RNG_GenerateByte(void);
int test_wc_InitRngNonce(void);
int test_wc_InitRngNonce_ex(void);
int test_wc_GenerateSeed(void);
int test_wc_rng_new(void);
int test_wc_RNG_DRBG_Reseed(void);
int test_wc_RNG_EntropyEpoch(void);
int test_wc_RNG_TestSeed(void);
int test_wc_RNG_HealthTest(void);
int test_wc_RNG_HealthTest_SHA512(void);
int test_wc_RNG_HealthTest_SHA256_Ext(void);
int test_wc_RNG_HealthTest_SHA512_Ext(void);
int test_wc_RNG_SeedCb(void);
int test_wc_RNG_ReseedVerdict(void);
int test_wc_RNG_CustomRandBlock(void);
int test_wc_RNG_DrbgDisable(void);
int test_wc_DrbgDecisionCoverage(void);
int test_wc_DrbgFeatureCoverage(void);
int test_wc_DrbgReworkDecisionCoverage(void);
int test_wc_RngInitFlagsDecisionCoverage(void);
int test_wc_RngExtrasDecisionCoverage(void);
int test_wc_RngExtrasStateMachines(void);
int test_wc_RNG_CtrDrbg_AtRest(void);
int test_wc_RNG_CtrDrbgSelect(void);
int test_wc_RNG_CtrDrbg_FailureState(void);
int test_wc_RNG_CtrDrbg_HealthTestFaults(void);
int test_wc_RNG_CtrDrbgDecisionCoverage(void);
int test_wc_RNG_HealthTest_CTR_CAVP(void);
int test_wc_Entropy_Get(void);
int test_wc_RNG_Fork(void);

#define TEST_RANDOM_DECLS                                           \
    TEST_DECL_GROUP("random", test_wc_InitRng),                     \
    TEST_DECL_GROUP("random", test_wc_RNG_GenerateBlock_Reseed),    \
    TEST_DECL_GROUP("random", test_wc_RNG_ReseedBoundary),          \
    TEST_DECL_GROUP("random", test_wc_RNG_GenerateBlock),           \
    TEST_DECL_GROUP("random", test_wc_RNG_GenerateByte),            \
    TEST_DECL_GROUP("random", test_wc_InitRngNonce),                \
    TEST_DECL_GROUP("random", test_wc_InitRngNonce_ex),             \
    TEST_DECL_GROUP("random", test_wc_GenerateSeed),                \
    TEST_DECL_GROUP("random", test_wc_rng_new),                     \
    TEST_DECL_GROUP("random", test_wc_RNG_DRBG_Reseed),             \
    TEST_DECL_GROUP("random", test_wc_RNG_EntropyEpoch),            \
    TEST_DECL_GROUP("random", test_wc_RNG_TestSeed),                \
    TEST_DECL_GROUP("random", test_wc_RNG_HealthTest),              \
    TEST_DECL_GROUP("random", test_wc_RNG_HealthTest_SHA512),       \
    TEST_DECL_GROUP("random", test_wc_RNG_HealthTest_SHA256_Ext),   \
    TEST_DECL_GROUP("random", test_wc_RNG_HealthTest_SHA512_Ext),   \
    TEST_DECL_GROUP("random", test_wc_RNG_SeedCb),                  \
    TEST_DECL_GROUP("random", test_wc_RNG_ReseedVerdict),           \
    TEST_DECL_GROUP("random", test_wc_RNG_CustomRandBlock),         \
    TEST_DECL_GROUP("random", test_wc_RNG_DrbgDisable),             \
    TEST_DECL_GROUP("random", test_wc_DrbgDecisionCoverage),        \
    TEST_DECL_GROUP("random", test_wc_DrbgFeatureCoverage),         \
    TEST_DECL_GROUP("random", test_wc_DrbgReworkDecisionCoverage),  \
    TEST_DECL_GROUP("random", test_wc_Entropy_Get), \
    TEST_DECL_GROUP("random", test_wc_RngInitFlagsDecisionCoverage), \
    TEST_DECL_GROUP("random", test_wc_RngExtrasDecisionCoverage), \
    TEST_DECL_GROUP("random", test_wc_RngExtrasStateMachines), \
    TEST_DECL_GROUP("random", test_wc_RNG_Fork),                     \
    TEST_DECL_GROUP("random", test_wc_RNG_CtrDrbg_AtRest),           \
    TEST_DECL_GROUP("random", test_wc_RNG_CtrDrbgSelect),            \
    TEST_DECL_GROUP("random", test_wc_RNG_CtrDrbg_FailureState),     \
    TEST_DECL_GROUP("random", test_wc_RNG_CtrDrbg_HealthTestFaults), \
    TEST_DECL_GROUP("random", test_wc_RNG_CtrDrbgDecisionCoverage),  \
    TEST_DECL_GROUP("random", test_wc_RNG_HealthTest_CTR_CAVP)

#endif /* WOLFCRYPT_TEST_RANDOM_H */
