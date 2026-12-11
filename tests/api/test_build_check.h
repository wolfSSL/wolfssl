/* test_build_check.c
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

#ifndef WOLFCRYPT_TEST_BUILD_CHECK_H
#define WOLFCRYPT_TEST_BUILD_CHECK_H

#include <tests/api/api_decl.h>

int test_wc_BuildConfig(void);
int test_wc_BuildConfigNames(void);
int test_wolfSSL_BuildConfig(void);
int test_wolfSSL_BuildConfigNames(void);

/* The wolfCrypt check is in wolfcrypt/src/logging.c, the TLS layer check in
 * src/ssl.c. */
#define TEST_BUILD_CHECK_DECLS                                               \
    TEST_DECL_GROUP("logging", test_wc_BuildConfig),                         \
    TEST_DECL_GROUP("logging", test_wc_BuildConfigNames),                    \
    TEST_DECL_GROUP("ssl", test_wolfSSL_BuildConfig),                        \
    TEST_DECL_GROUP("ssl", test_wolfSSL_BuildConfigNames)

#endif /* WOLFCRYPT_TEST_BUILD_CHECK_H */
