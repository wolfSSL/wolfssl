/* test_chacha.h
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

#ifndef WOLFCRYPT_TEST_CHACHA_H
#define WOLFCRYPT_TEST_CHACHA_H

#include <tests/api/api_decl.h>

int test_wc_Chacha_SetKey(void);
int test_wc_Chacha_Process(void);
int test_wc_Chacha_Process_Chunking(void);
int test_wc_Chacha_MonteCarlo(void);
int test_wc_Chacha_CounterOverflow(void);
int test_wc_Chacha_XChachaCounterCarry(void);
int test_wc_Chacha_InPlace(void);
int test_wc_Chacha_UnalignedBuffers(void);
int test_wc_Chacha_CachedAlignment(void);
int test_wc_Chacha_XChachaSetKey(void);
int test_wc_Chacha_MissingKey(void);

#define TEST_CHACHA_DECLS                                               \
    TEST_DECL_GROUP("chacha", test_wc_Chacha_SetKey),                   \
    TEST_DECL_GROUP("chacha", test_wc_Chacha_Process),                  \
    TEST_DECL_GROUP("chacha", test_wc_Chacha_Process_Chunking),         \
    TEST_DECL_GROUP("chacha", test_wc_Chacha_MonteCarlo),               \
    TEST_DECL_GROUP("chacha", test_wc_Chacha_CounterOverflow),          \
    TEST_DECL_GROUP("chacha", test_wc_Chacha_XChachaCounterCarry),      \
    TEST_DECL_GROUP("chacha", test_wc_Chacha_InPlace),                  \
    TEST_DECL_GROUP("chacha", test_wc_Chacha_UnalignedBuffers),         \
    TEST_DECL_GROUP("chacha", test_wc_Chacha_CachedAlignment),          \
    TEST_DECL_GROUP("chacha", test_wc_Chacha_XChachaSetKey),            \
    TEST_DECL_GROUP("chacha", test_wc_Chacha_MissingKey)

#endif /* WOLFCRYPT_TEST_CHACHA_H */
