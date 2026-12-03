/* fips_pie_shims.h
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

/* Pull in the real declarations first, so the include guard makes
 * fips.c's own #include of random.h a no-op... */
#define FIPS_NO_WRAPPERS
#include <wolfssl/wolfcrypt/libwolfssl_sources.h>
#if FIPS_VERSION3_GE(7,0,0) && FIPS_VERSION3_LT(7,1,0)
    #include <wolfssl/wolfcrypt/random.h>
    /* ...then route subsequent references through the redirect table.
     * Object-like, so it rewrites both bare address uses (cb = wc_GenerateSeed)
     * and calls (which become (table->wc_GenerateSeed)(os, ...)). */
    #define wc_GenerateSeed WC_PIE_INDIRECT_SYM(wc_GenerateSeed)
#endif /* FIPS_VERSION3_GE(7,0,0) && FIPS_VERSION3_LT(7,1,0) */
#undef FIPS_NO_WRAPPERS
