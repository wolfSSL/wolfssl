/* test_internal_async_whitebox.c -- MC/DC white-box driver for
 * wolfssl_local_AsyncSlotBusy in src/internal.c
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

/* The record layer pops ssl->asyncDev only when it is empty or holds one of
 * the cipher's own devices. From the API an event is never pending while the
 * cipher has no object of that type, so those operands are paired here. */

#include <wolfssl/options.h>

#include <src/internal.c>

#include <stdio.h>

#if defined(WOLFSSL_ASYNC_CRYPT) && !defined(WOLFCRYPT_ONLY) && \
    !defined(NO_TLS)

static WOLFSSL g_ssl;
static WC_ASYNC_DEV g_other;
#if defined(BUILD_AES) || defined(BUILD_AESGCM)
static Aes g_aes;
#endif
#ifdef BUILD_DES3
static Des3 g_des3;
#endif

typedef struct {
    WC_ASYNC_DEV* slot;  /* ssl->asyncDev */
    int useAes;          /* cipher->aes set */
    int useDes3;         /* cipher->des3 set */
    int busy;            /* expected result */
    const char* what;
} Row;

int main(void)
{
    int failed = 0;
    int rows = 0;
    size_t i;
    Ciphers cipher;
    const Row tbl[] = {
        { NULL,     1, 1, 0, "empty slot" },
        { &g_other, 1, 1, 1, "foreign device" },
    #if defined(BUILD_AES) || defined(BUILD_AESGCM)
        { &g_aes.asyncDev, 1, 0, 0, "own AES device" },
        { &g_aes.asyncDev, 0, 0, 1, "AES device, cipher without AES" },
    #endif
    #ifdef BUILD_DES3
        { &g_des3.asyncDev, 0, 1, 0, "own 3DES device" },
        { &g_des3.asyncDev, 0, 0, 1, "3DES device, cipher without 3DES" },
    #endif
    };

    for (i = 0; i < sizeof(tbl) / sizeof(tbl[0]); i++) {
        XMEMSET(&cipher, 0, sizeof(cipher));
    #if defined(BUILD_AES) || defined(BUILD_AESGCM)
        if (tbl[i].useAes)
            cipher.aes = &g_aes;
    #endif
    #ifdef BUILD_DES3
        if (tbl[i].useDes3)
            cipher.des3 = &g_des3;
    #endif
        g_ssl.asyncDev = tbl[i].slot;
        if (wolfssl_local_AsyncSlotBusy(&g_ssl, &cipher) != tbl[i].busy) {
            printf("internal async white-box: row \"%s\" failed\n",
                   tbl[i].what);
            failed++;
        }
        rows++;
    }
    g_ssl.asyncDev = NULL;

    printf("internal async white-box: %d rows%s\n", rows,
           (failed != 0) ? ", with failures" : "");
    return 0;
}

#else

int main(void)
{
    printf("internal async white-box: skipped (async crypt not built)\n");
    return 0;
}

#endif
