/* test_internal_async_whitebox.c -- MC/DC white-box driver for
 * wolfssl_local_AsyncSlotBusy and wolfSSL_AsyncPush in src/internal.c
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

/* From the API, no event is pending while the cipher has no object of that
 * type, and wolfSSL_AsyncPush() never meets an occupied slot. The rows here
 * reach both. */

#include <wolfssl/options.h>

#include <src/internal.c>

#include <stdio.h>

#if defined(WOLFSSL_ASYNC_CRYPT) && !defined(WOLFCRYPT_ONLY) && \
    !defined(NO_TLS)

static WOLFSSL g_ssl;
static WOLFSSL_CTX g_ctx;
static WC_ASYNC_DEV g_queued;
static WC_ASYNC_DEV g_other;
#if defined(BUILD_AES) || defined(BUILD_AESGCM)
static Aes g_aes;
#endif
#ifdef BUILD_DES3
static Des3 g_des3;
#endif
static int g_rows;
static int g_failed;

typedef struct {
    WC_ASYNC_DEV* slot;  /* ssl->asyncDev */
    int useAes;          /* cipher->aes set */
    int useDes3;         /* cipher->des3 set */
    int busy;            /* expected result */
    const char* what;
} Row;

static void wb_check(int ok, const char* what)
{
    if (!ok) {
        printf("internal async white-box: row \"%s\" failed\n", what);
        g_failed++;
    }
    g_rows++;
}

static void wb_slot_busy_rows(void)
{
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
        wb_check(wolfssl_local_AsyncSlotBusy(&g_ssl, &cipher) == tbl[i].busy,
                 tbl[i].what);
    }
    g_ssl.asyncDev = NULL;
}

/* A rejected push leaves the slot and the queue as they were. */
static void wb_push_rows(void)
{
    WOLF_EVENT_QUEUE* queue = &g_ctx.event_queue;

    if (wolfEventQueue_Init(queue) != 0) {
        wb_check(0, "event queue init");
        return;
    }
    g_ssl.ctx = &g_ctx;
    g_ssl.asyncDev = NULL;

    wb_check(wolfSSL_AsyncPush(NULL, &g_queued) ==
                 WC_NO_ERR_TRACE(BAD_FUNC_ARG),
             "push without ssl");
    wb_check(wolfSSL_AsyncPush(&g_ssl, NULL) ==
                 WC_NO_ERR_TRACE(BAD_FUNC_ARG),
             "push without device");

    wb_check((wolfSSL_AsyncInit(&g_ssl, &g_queued, 0) == 0) &&
             (wolfSSL_AsyncPush(&g_ssl, &g_queued) ==
                 WC_NO_ERR_TRACE(WC_PENDING_E)) &&
             (g_ssl.asyncDev == &g_queued) &&
             (wolfEventQueue_Count(queue) == 1),
             "push into empty slot");
    wb_check((wolfSSL_AsyncInit(&g_ssl, &g_other, 0) == 0) &&
             (wolfSSL_AsyncPush(&g_ssl, &g_other) ==
                 WC_NO_ERR_TRACE(BAD_STATE_E)) &&
             (g_ssl.asyncDev == &g_queued) &&
             (wolfEventQueue_Count(queue) == 1),
             "push over another device's event");
    wb_check((wolfSSL_AsyncPush(&g_ssl, &g_queued) ==
                 WC_NO_ERR_TRACE(BAD_STATE_E)) &&
             (g_ssl.asyncDev == &g_queued) &&
             (wolfEventQueue_Count(queue) == 1),
             "push of the queued event again");

    (void)wolfEventQueue_Remove(queue, &g_queued.event);
    g_ssl.asyncDev = NULL;
    g_ssl.ctx = NULL;
    wolfEventQueue_Free(queue);
}

int main(void)
{
    wb_slot_busy_rows();
    wb_push_rows();

    printf("internal async white-box: %d rows%s\n", g_rows,
           (g_failed != 0) ? ", with failures" : "");
    return 0;
}

#else

int main(void)
{
    printf("internal async white-box: skipped (async crypt not built)\n");
    return 0;
}

#endif
