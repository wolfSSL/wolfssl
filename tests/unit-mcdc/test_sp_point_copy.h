/* test_sp_point_copy.h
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

/* Only the direct calc_vfy_point test arms this mock. Replace the full
 * multiplication result for scalar zero with the alternative Z == 0 encoding
 * of infinity. The caller must set the infinity flag before adding the
 * other point. All other copies use the configured memory primitive. */
#include <wolfssl/wolfcrypt/types.h>

#if defined(WOLFSSL_HAVE_SP_ECC) && defined(HAVE_ECC_VERIFY) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static void* wb_point_out;
static size_t wb_point_size;

static void* wb_point_copy(void* dst, const void* src, size_t len)
{
    if (wb_point_out == dst && len == wb_point_size && dst != NULL) {
        wb_point_out = NULL;
        XMEMSET(dst, 0, len);
        return dst;
    }
    XMEMCPY(dst, src, len);
    return dst;
}

#pragma push_macro("XMEMCPY")
#undef XMEMCPY
#define XMEMCPY(d,s,n) wb_point_copy((d),(s),(n))
#define WB_SP_POINT_COPY
#endif
