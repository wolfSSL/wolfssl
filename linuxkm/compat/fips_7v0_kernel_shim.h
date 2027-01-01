/* fips_7v0_kernel_shim.h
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

/* included by compiler -include in linuxkm/Kbuild */

/* FIPS v7.0.x compliance tooling expects a user mode build -- fix the resulting
 * residual GOT function pointer by remapping wc_GenerateSeed() to
 * WC_PIE_INDIRECT_SYM(wc_GenerateSeed).
 */

/* Pull in the real declarations first, so the include guard makes
 * fips.c's own #include of random.h a no-op... */

#define FIPS_NO_WRAPPERS
#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

/* Make sure the conversion is properly scoped. */
#if !defined(HAVE_FIPS) || FIPS_VERSION3_LT(7,0,0) || FIPS_VERSION3_GE(7,1,0) || \
    (!defined(WOLFSSL_KERNEL_MODE) && !defined(WOLFSSL_KERNEL_MODE_DEFAULTS))
    #error fips_test_7v0_kernel_shim.h is only for FIPS v7.0 in kernel mode.
#endif

#ifndef WOLFSSL_EXPERIMENTAL_SETTINGS
    #error FIPS v7.0 with WOLFSSL_KERNEL_MODE requires WOLFSSL_EXPERIMENTAL_SETTINGS.
#endif

#include <wolfssl/wolfcrypt/random.h>

/* ...then route subsequent references through the redirect table.
 * Object-like, so it rewrites both bare address uses (cb = wc_GenerateSeed)
 * and calls (which become (table->wc_GenerateSeed)(os, ...)). */

#define wc_GenerateSeed WC_PIE_INDIRECT_SYM(wc_GenerateSeed)

/* fips.c itself defines FIPS_NO_WRAPPERS before its first inclusion. */
#undef FIPS_NO_WRAPPERS
