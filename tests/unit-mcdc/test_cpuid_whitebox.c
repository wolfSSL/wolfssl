/* test_cpuid_whitebox.c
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

/*
 * White-box test for wolfcrypt/src/cpuid.c: cpuid_set_flag() and
 * cpuid_clear_flag() called before the CPU has been read must change the
 * detected flags, not WC_CPUID_INITIALIZER, the "not yet detected" value.
 * cpuid_get_flags() is not exported from a shared library, so this cannot be
 * checked from wolfcrypt/test.
 */

#include <wolfcrypt/src/cpuid.c>

#include <stdio.h>

int main(void)
{
    int bad = 0;

    printf("cpuid.c white-box\n");
#if defined(HAVE_CPUID) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    {
        cpuid_flags_t detected;
        cpuid_flags_t setBit;
        cpuid_flags_t clearBit;

        cpuid_select_flags((cpuid_flags_t)WC_CPUID_INITIALIZER);
        detected = cpuid_get_flags();
        /* A bit the CPU reports, so clearing it changes the flags, and one it
         * does not, so setting it does. Never all ones: that is the
         * not-detected value. */
        clearBit = (detected != 0) ? (detected & (0 - detected)) :
                                     (cpuid_flags_t)1;
        setBit = ~detected & (detected + 1);

        cpuid_select_flags((cpuid_flags_t)WC_CPUID_INITIALIZER);
        cpuid_clear_flag(clearBit);
        if (cpuid_get_flags() != (detected & ~clearBit)) {
            printf("  [wb] clear before first read: not the detected flags\n");
            bad = 1;
        }

        cpuid_select_flags((cpuid_flags_t)WC_CPUID_INITIALIZER);
        cpuid_set_flag(setBit);
        if (cpuid_get_flags() != (detected | setBit)) {
            printf("  [wb] set before first read: not the detected flags\n");
            bad = 1;
        }

        cpuid_select_flags((cpuid_flags_t)WC_CPUID_INITIALIZER);
    }
    printf("done (%s)\n", bad ? "with failures" : "ok");
#else
    printf("  no run-time CPU id in this build; nothing to exercise\n");
#endif
    return bad;
}
