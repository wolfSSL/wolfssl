/* test_ssl_sess_whitebox.c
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA
 */

/* Both session caches walk their row backwards from the most recently used
 * entry, and both start that walk the same way:
 *
 *     idx = row->nextIdx - 1;
 *     if (idx < 0 || idx >= SESSIONS_PER_ROW)
 *         idx = SESSIONS_PER_ROW - 1;      -- back to front, previous was end
 *
 * nextIdx is the ring's insertion point and lives in [0, SESSIONS_PER_ROW), so
 * idx lands in [-1, SESSIONS_PER_ROW-1]. The first operand is true exactly
 * when nextIdx is 0 -- an untouched row, or one that has just wrapped. The
 * second cannot be true at all while the ring is maintained correctly; it
 * defends against a corrupted row, and is recorded as an exclusion rather than
 * chased.
 *
 * Both halves have to run in this one binary or neither operand pairs: a
 * lookup that only ever starts on an empty ring shows idx < 0 true and never
 * false, which is no independence pair and scores nothing. Each vector below
 * is therefore run twice, once against nextIdx 0 and once against a nextIdx
 * in the middle of the ring.
 *
 * Whether the first operand is covered therefore depends on what the cache
 * happens to hold when some earlier test in the same binary last touched it --
 * not on anything this file does. That is not a hypothetical: ssl_sess.c
 * measured 32/120 one night and 33/120 the next from identical wolfssl and
 * campaign commits on the same host. Driving the lookup against a row that is
 * known to be empty makes the operand a property of the test instead.
 *
 * The caches are file-static in ssl_sess.c, which is #included into ssl.c, so
 * this white-box includes src/ssl.c and the module entry names src/ssl.c as
 * its "tu" while reporting against src/ssl_sess.c.
 *
 * Rules, as for the sibling drivers:
 *   - options.h FIRST, or the smoke build compiles this with the feature
 *     macros undefined and it silently becomes a no-op that still exits 0.
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#include <wolfssl/wolfcrypt/wc_port.h>

#if defined(OPENSSL_EXTRA) && defined(HAVE_SESSION_TICKET) && \
    !defined(NO_WOLFSSL_SERVER) && defined(HAVE_AES_CBC) && \
    defined(HAVE_AES_DECRYPT) && defined(WOLFSSL_AES_256) && \
    !defined(NO_SHA256) && !defined(NO_HMAC) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(NO_SESSION_CACHE) \
    && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_CLIENT_CACHE) && \
    !defined(NO_CERTS)
    #include <wolfssl/wolfcrypt/aes.h>
    #include <wolfssl/wolfcrypt/hmac.h>
    #define WB_TICKET_ERRORS
    /* Fail one operation in the ticket wrapper, including each of the
     * three HMAC updates. All other calls use the real implementation. */
    static int wb_ticket_fail_at;
    static int wb_ticket_fail(void)
    {
        return wb_ticket_fail_at > 0 && --wb_ticket_fail_at == 0;
    }
    #define wc_HmacUpdate(h, p, n) (wb_ticket_fail() ? WC_HW_E : \
        wc_HmacUpdate(h, p, n))
    #define wc_HmacFinal(h, p) (wb_ticket_fail() ? WC_HW_E : wc_HmacFinal(h, p))
    #define wc_AesCbcEncrypt(a, o, i, n) (wb_ticket_fail() ? WC_HW_E : \
        wc_AesCbcEncrypt(a, o, i, n))
    #define wc_AesCbcDecrypt(a, o, i, n) (wb_ticket_fail() ? WC_HW_E : \
        wc_AesCbcDecrypt(a, o, i, n))
#endif

#if defined(WOLFSSL_PTHREADS) && !defined(WC_RWLOCK_OPS_INLINE) && \
    !defined(SINGLE_THREADED) && !defined(WOLFCRYPT_ONLY) && \
    !defined(NO_TLS) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_CLIENT_CACHE) && \
    !defined(NO_CERTS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    #define WB_SESSION_LOCK_FAILURES
    #ifndef ENABLE_SESSION_CACHE_ROW_LOCK
        #define WB_FREE_SESSION_LOCK
        static int wb_free_session_lock(wolfSSL_RwLock* lock);
        #define wc_FreeRwLock(lock) wb_free_session_lock(lock)
    #endif
    static int wb_cache_rd_lock(wolfSSL_RwLock* lock);
    static int wb_cache_wr_lock(wolfSSL_RwLock* lock);
    static int wb_client_lock(wolfSSL_Mutex* lock);
    #define wc_LockRwLock_Rd(lock) wb_cache_rd_lock(lock)
    #define wc_LockRwLock_Wr(lock) wb_cache_wr_lock(lock)
    #define wc_LockMutex(lock) wb_client_lock(lock)
#endif
#include <src/ssl.c>
#ifdef WB_TICKET_ERRORS
    #undef wc_HmacUpdate
    #undef wc_HmacFinal
    #undef wc_AesCbcEncrypt
    #undef wc_AesCbcDecrypt
#endif
#ifdef WB_SESSION_LOCK_FAILURES
    #undef wc_LockRwLock_Rd
    #undef wc_LockRwLock_Wr
    #undef wc_LockMutex
    #ifdef WB_FREE_SESSION_LOCK
        #undef wc_FreeRwLock
    #endif
#endif
#include "mcdc_fault_alloc.h"

#include <stdio.h>
#include <string.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(NO_SESSION_CACHE) \
    && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_CLIENT_CACHE) \
    && !defined(NO_CERTS)

static int g_checks;

#ifdef WB_SESSION_LOCK_FAILURES
#ifdef WB_FREE_SESSION_LOCK
static int wb_fail_free;

static int wb_free_session_lock(wolfSSL_RwLock* lock)
{
    /* Always release the real lock, including the error row. */
    int ret = wc_FreeRwLock(lock);
    if (lock == &session_lock && wb_fail_free)
        return BAD_MUTEX_E;
    return ret;
}

/* Model a failed release and cleanup after a partial initialization. */
static int wb_lock_cleanup(void)
{
    int ret;
    if (wolfSSL_Init() != WOLFSSL_SUCCESS)
        return 1;
    wb_fail_free = 1;
    ret = wolfSSL_Cleanup();
    wb_fail_free = 0;
    if (ret != WC_NO_ERR_TRACE(BAD_MUTEX_E) ||
            wolfSSL_Init() != WOLFSSL_SUCCESS)
        return 1;
    if (wc_FreeRwLock(&session_lock) != 0) {
        (void)wolfSSL_Cleanup();
        return 1;
    }
    session_lock_valid = 0;
    if (wolfSSL_Cleanup() != WOLFSSL_SUCCESS ||
            wolfSSL_Init() != WOLFSSL_SUCCESS)
        return 1;
    return wolfSSL_Cleanup() != WOLFSSL_SUCCESS;
}
#endif

static int wb_fail_read_lock;
static int wb_fail_write_lock;
static WOLFSSL_SESSION* wb_evict;
static int wb_fail_client_lock;

static int wb_cache_rd_lock(wolfSSL_RwLock* lock)
{
    if (wb_fail_read_lock)
        return BAD_MUTEX_E;
    return wc_LockRwLock_Rd(lock);
}

static int wb_cache_wr_lock(wolfSSL_RwLock* lock)
{
    int ret;
    if (wb_fail_write_lock)
        return BAD_MUTEX_E;
    ret = wc_LockRwLock_Wr(lock);
    if (ret == 0 && wb_evict != NULL) {
        /* Model another writer evicting this entry during a lock upgrade.
         * Do the eviction under the real row lock, before the next search. */
        EvictSessionFromCache(wb_evict);
        wb_evict = NULL;
    }
    return ret;
}

static int wb_client_lock(wolfSSL_Mutex* lock)
{
    if (wb_fail_client_lock && lock == &clisession_mutex)
        return BAD_MUTEX_E;
    return wc_LockMutex(lock);
}
#endif

/* Exercise the copy helper directly: normal callers own both sessions and
 * never ask it to copy onto the source. */
static int wb_session_copy_guards(void)
{
    WOLFSSL_SESSION* input = wolfSSL_SESSION_new();
    WOLFSSL_SESSION* output = wolfSSL_SESSION_new();
    int failed = 0;

    if (input == NULL || output == NULL) {
        failed = 1;
        goto done;
    }
    if (wolfSSL_DupSession(NULL, output, 0) != WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        failed = 1;
    if (wolfSSL_DupSession(input, NULL, 0) != WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        failed = 1;
    if (wolfSSL_DupSession(input, input, 0) != WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        failed = 1;
    if (wolfSSL_DupSession(input, output, 0) != WOLFSSL_SUCCESS)
        failed = 1;

done:
    wolfSSL_SESSION_free(output);
    wolfSSL_SESSION_free(input);
    return failed;
}

#if defined(HAVE_SESSION_TICKET) && !defined(MCDC_FA_UNAVAILABLE) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_session_ticket_copy(void)
{
    WOLFSSL_SESSION* input = wolfSSL_SESSION_new();
    WOLFSSL_SESSION* output = wolfSSL_SESSION_new();
    WOLFSSL_SESSION* copy = NULL;
    byte ticket[sizeof(input->staticTicket) + 16];
    word16 length = (word16)sizeof(ticket);
    int failed = 0;

    if (input == NULL || output == NULL) {
        failed = 1;
        goto done;
    }
    XMEMSET(ticket, 0x6a, sizeof(ticket));
    /* A fresh session can be copied without an allocated ticket. */
    input->ticket = NULL;
    copy = wolfSSL_SESSION_dup(input);
    input->ticket = input->staticTicket;
    if (copy == NULL || copy->ticketLen != 0)
        failed = 1;
    wolfSSL_SESSION_free(copy);
    copy = NULL;
    if (SetSessionTicket(input, ticket, length) != 0) {
        failed = 1;
        goto done;
    }

    /* The duplicator must reject a missing ticket backing buffer. */
    {
        byte* saved = input->ticket;
        input->ticket = NULL;
        copy = wolfSSL_SESSION_dup(input);
        input->ticket = saved;
        if (copy != NULL) {
            failed = 1;
            wolfSSL_SESSION_free(copy);
            copy = NULL;
        }
    }

    if (wolfSSL_DupSession(input, output, 1) !=
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        failed = 1;
    if (SetSessionTicket(output, ticket, length - 1) != 0)
        failed = 1;
    if (wolfSSL_DupSession(input, output, 1) !=
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        failed = 1;

    if (wolfSSL_DupSession(input, output, 0) != WOLFSSL_SUCCESS ||
            output->ticket == input->ticket || output->ticketLen != length ||
            XMEMCMP(output->ticket, ticket, length) != 0)
        failed = 1;
    if (wolfSSL_DupSession(input, output, 1) != WOLFSSL_SUCCESS ||
            output->ticketLen != length)
        failed = 1;

    mcdc_fa_install();
    mcdc_fa_arm_only(1);
    copy = wolfSSL_SESSION_dup(input);
    mcdc_fa_restore();
    if (copy != NULL) {
        failed = 1;
        wolfSSL_SESSION_free(copy);
    }
    mcdc_fa_install();
    mcdc_fa_arm_only(2);
    copy = wolfSSL_SESSION_dup(input);
    mcdc_fa_restore();
    if (copy != NULL) {
        failed = 1;
        wolfSSL_SESSION_free(copy);
    }
    copy = wolfSSL_SESSION_dup(input);
    if (copy == NULL || copy->ticket == input->ticket ||
            copy->ticketLen != length ||
            XMEMCMP(copy->ticket, ticket, length) != 0)
        failed = 1;

done:
    wolfSSL_SESSION_free(copy);
    wolfSSL_SESSION_free(output);
    wolfSSL_SESSION_free(input);
    return failed;
}
#endif

#if defined(WOLFSSL_TLS13) && defined(HAVE_SESSION_TICKET) && \
    defined(WOLFSSL_TICKET_NONCE_MALLOC) && !defined(MCDC_FA_UNAVAILABLE) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_session_nonce_copy(void)
{
    WOLFSSL_SESSION* input = wolfSSL_SESSION_new();
    WOLFSSL_SESSION* output = wolfSSL_SESSION_new();
    byte nonce[MAX_TICKET_NONCE_STATIC_SZ + 1];
    byte prealloc[sizeof(nonce)];
    byte capacity, used;
    int ret, failed = 0;

    if (input == NULL || output == NULL) {
        failed = 1;
        goto done;
    }
    XMEMSET(nonce, 0x3e, sizeof(nonce));
    if (SessionTicketNoncePopulate(input, nonce, sizeof(nonce)) != 0) {
        failed = 1;
        goto done;
    }

    /* A cache lookup supplies ticket and nonce buffers under the row lock.
     * An undersized ticket buffer must leave the nonce buffer untouched. */
    {
        static const byte ticket[] = { 0x31, 0x32 };
        byte* buffer = (byte*)XMALLOC(sizeof(ticket), output->heap,
            DYNAMIC_TYPE_SESSION_TICK);

        if (buffer == NULL) {
            failed = 1;
            goto done;
        }
        output->ticket = buffer;
        output->ticketLenAlloc = 1;
        if (SetSessionTicket(input, ticket, sizeof(ticket)) != 0) {
            failed = 1;
            goto done;
        }
        XMEMSET(buffer, 0xcc, sizeof(ticket));
        XMEMSET(prealloc, 0xdd, sizeof(prealloc));
        capacity = sizeof(prealloc);
        used = 0;
        ret = wolfSSL_DupSessionEx(input, output, 1, 0, prealloc,
            &capacity, &used);
        if (ret != WC_NO_ERR_TRACE(WOLFSSL_FAILURE) || used ||
                output->ticketLen != 0 || buffer[0] != 0xcc ||
                prealloc[0] != 0xdd)
            failed = 1;
        output->ticketLenAlloc = sizeof(ticket);
        ret = wolfSSL_DupSessionEx(input, output, 1, 0, prealloc,
            &capacity, &used);
        if (ret != WOLFSSL_SUCCESS || !used || output->ticket != buffer ||
                output->ticketLen != sizeof(ticket) ||
                XMEMCMP(buffer, ticket, sizeof(ticket)) != 0 ||
                XMEMCMP(prealloc, nonce, sizeof(nonce)) != 0)
            failed = 1;
    }

    capacity = sizeof(prealloc);
    used = 0;
    if (wolfSSL_DupSessionEx(input, output, 1, 0, NULL, &capacity, &used) !=
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE) || used)
        failed = 1;
    capacity = sizeof(prealloc) - 1;
    if (wolfSSL_DupSessionEx(input, output, 1, 0, prealloc, &capacity, &used)
            != WC_NO_ERR_TRACE(WOLFSSL_FAILURE) || used)
        failed = 1;
    capacity = sizeof(prealloc);
    if (wolfSSL_DupSessionEx(input, output, 1, 0, prealloc, &capacity, &used)
            != WOLFSSL_SUCCESS || !used || capacity != sizeof(nonce) ||
            XMEMCMP(prealloc, nonce, sizeof(nonce)) != 0)
        failed = 1;

    mcdc_fa_install();
    mcdc_fa_arm_only(1);
    ret = wolfSSL_DupSession(input, output, 0);
    mcdc_fa_restore();
    if (ret != WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        failed = 1;
    if (wolfSSL_DupSession(input, output, 0) != WOLFSSL_SUCCESS ||
            output->ticketNonce.data == NULL ||
            output->ticketNonce.data == input->ticketNonce.data ||
            output->ticketNonce.len != sizeof(nonce) ||
            XMEMCMP(output->ticketNonce.data, nonce, sizeof(nonce)) != 0)
        failed = 1;

done:
    wolfSSL_SESSION_free(output);
    wolfSSL_SESSION_free(input);
    return failed;
}
#endif

#if defined(HAVE_EXT_CACHE) && defined(WOLFSSL_TLS13) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
struct wb_external_cache {
    WOLFSSL_SESSION* session;
    int transfer;
    int lookups;
};

static WOLFSSL_SESSION* wb_external_get(WOLFSSL* ssl, const byte* id, int len,
    int* copy)
{
    struct wb_external_cache* cache =
        (struct wb_external_cache*)wolfSSL_GetIOReadCtx(ssl);
    WOLFSSL_SESSION* session = cache->session;

    if (id == NULL || len != ID_LEN)
        return NULL;
    cache->lookups++;
    *copy = !cache->transfer;
    if (cache->transfer)
        cache->session = NULL;
    return session;
}

/* Drive the internal cache lookup with independently owned sessions. */
static int wb_external_cache_lookup(WOLFSSL_CTX* ctx)
{
    struct wb_external_cache cache = { NULL, 0, 0 };
    WOLFSSL* ssl = wolfSSL_new(ctx);
    WOLFSSL_SESSION* output = wolfSSL_SESSION_new();
    int failed = 1;

    cache.session = wolfSSL_SESSION_new();
    if (ssl == NULL || output == NULL || cache.session == NULL)
        goto done;

    wolfSSL_SetIOReadCtx(ssl, &cache);
    wolfSSL_CTX_sess_set_get_cb(ctx, wb_external_get);
    ssl->options.internalCacheLookupOff = 1;
    ssl->version = MakeTLSv1_2();
    cache.session->version = MakeTLSv1_2();

    if (CheckSessionMatch(NULL, cache.session) ||
            CheckSessionMatch(ssl, NULL) ||
            !CheckSessionMatch(ssl, cache.session))
        goto done;
    if (GetSessionFromCache(ssl, output, 0) !=
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE) ||
            cache.lookups != 0)
        goto done;

    ssl->options.haveSessionId = 1;
    if (GetSessionFromCache(ssl, NULL, 0) != WC_NO_ERR_TRACE(WOLFSSL_FAILURE) ||
            GetSessionFromCache(ssl, output, 1) !=
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE) ||
            cache.lookups != 0)
        goto done;
    if (GetSessionFromCache(ssl, output, 0) != WOLFSSL_SUCCESS ||
            cache.lookups != 1)
        goto done;

    cache.session->version = MakeTLSv1_3();
    if (GetSessionFromCache(ssl, output, 0) !=
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE) ||
            cache.lookups != 2)
        goto done;
    ssl->version = MakeTLSv1_3();
    ssl->options.haveSessionId = 0;
    ssl->session->haveAltSessionID = 1;
    cache.session->haveAltSessionID = 1;
    if (GetSessionFromCache(ssl, output, 0) != WOLFSSL_SUCCESS ||
            cache.lookups != 3)
        goto done;
    cache.transfer = 1;
    if (GetSessionFromCache(ssl, ssl->session, 0) != WOLFSSL_SUCCESS ||
            cache.lookups != 4 || cache.session != NULL)
        goto done;
    if (GetSessionFromCache(ssl, output, 0) !=
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE) ||
            cache.lookups != 5)
        goto done;
    failed = 0;

done:
    wolfSSL_CTX_sess_set_get_cb(ctx, NULL);
    wolfSSL_SESSION_free(cache.session);
    wolfSSL_SESSION_free(output);
    wolfSSL_free(ssl);
    return failed;
}
#endif

#if !defined(WOLFSSL_NO_TLS12) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_client_cache_insert(void)
{
    byte id[ID_LEN];
    byte name[] = { 'h', 'o', 's', 't' };
    ClientSession* entry;
    int failed = 0;

    XMEMSET(id, 0x45, sizeof(id));
    if (AddSessionToClientCache(WOLFSSL_SERVER_END, 0, 0, name,
            sizeof(name), id, 0, 3) != NULL ||
        AddSessionToClientCache(WOLFSSL_CLIENT_END, INVALID_SESSION_ROW, 0,
            name, sizeof(name), id, 0, 3) != NULL ||
        AddSessionToClientCache(WOLFSSL_CLIENT_END, 0, 0, NULL, 0, id, 0,
            3) != NULL)
        failed = 1;
#ifdef HAVE_SESSION_TICKET
    if (AddSessionToClientCache(WOLFSSL_CLIENT_END, 0, 0, NULL, 0, id, 1,
            3) != NULL)
        failed = 1;
#endif
#ifdef WB_SESSION_LOCK_FAILURES
    wb_fail_client_lock = 1;
    entry = AddSessionToClientCache(WOLFSSL_CLIENT_END, 0, 0, name,
        sizeof(name), id, 0, 3);
    wb_fail_client_lock = 0;
    if (entry != NULL)
        failed = 1;
#endif
    entry = AddSessionToClientCache(WOLFSSL_CLIENT_END, 0, 0, name,
        sizeof(name), id, 0, 3);
    if (entry == NULL || entry->serverRow != 0 || entry->serverIdx != 0 ||
            entry->cacheGen != 3)
        failed = 1;
    entry = AddSessionToClientCache(WOLFSSL_CLIENT_END, 0, 0, name, 0, id, 0,
        4);
    if (entry == NULL || entry->serverRow != 0 || entry->serverIdx != 0 ||
            entry->cacheGen != 4)
        failed = 1;
    entry = AddSessionToClientCache(WOLFSSL_CLIENT_END, 0, 0, name,
        sizeof(name), NULL, 0, 5);
    if (entry == NULL || entry->cacheGen != 5)
        failed = 1;
    return failed;
}

static int wb_internal_cache_roundtrip(WOLFSSL_CTX* ctx)
{
    static const byte serverId[] = { 'c', 'a', 'c', 'h', 'e' };
    WOLFSSL* ssl = wolfSSL_new(ctx);
    WOLFSSL_SESSION* source = wolfSSL_SESSION_new();
    WOLFSSL_SESSION* destination = wolfSSL_SESSION_new();
    WOLFSSL_SESSION* secondRef = NULL;
    WOLFSSL_SESSION* cached;
    const WOLFSSL_SESSION* locked = NULL;
    ClientSession* clientEntry = NULL;
    byte id[ID_LEN];
    byte secret[SECRET_LEN];
    word32 row = 0;
    int failed = 1;

    if (ssl == NULL || source == NULL || destination == NULL ||
            ssl->arrays == NULL)
        goto done;
    XMEMSET(id, 0x48, sizeof(id));
    XMEMSET(source->masterSecret, 0x51, sizeof(source->masterSecret));
    XMEMCPY(source->sessionID, id, sizeof(id));
    XMEMCPY(source->serverID, serverId, sizeof(serverId));
    source->sessionIDSz = sizeof(id);
    source->idLen = sizeof(serverId);
    source->version = MakeTLSv1_2();
    source->bornOn = LowResTimer();
    source->timeout = 3600;
    source->side = WOLFSSL_CLIENT_END;
    source->isSetup = 1;
    source->haveAltSessionID = 1;
    XMEMCPY(source->altSessionID, id, sizeof(id));
    ssl->version = MakeTLSv1_2();
    ssl->options.haveSessionId = 1;
    XMEMCPY(ssl->arrays->sessionID, id, sizeof(id));

#ifdef HAVE_SESSION_TICKET
    {
        byte ticket[sizeof(source->staticTicket) + 16];
        XMEMSET(ticket, 0x2f, sizeof(ticket));
        if (SetSessionTicket(source, ticket, sizeof(ticket)) != 0)
            goto done;
    }
    /* A server with tickets uses its ticket lookup path instead. */
    ssl->options.side = WOLFSSL_SERVER_END;
    ssl->options.useTicket = 1;
    if (GetSessionFromCache(ssl, ssl->session, 0) !=
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        goto done;
    ssl->options.useTicket = 0;
    if (GetSessionFromCache(ssl, ssl->session, 0) !=
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        goto done;
    ssl->options.side = WOLFSSL_CLIENT_END;
    ssl->options.useTicket = 1;
#endif

    if (AddSessionToCache(ctx, source, id, sizeof(id), NULL,
            WOLFSSL_CLIENT_END, 0, &clientEntry) != 0 ||
        clientEntry == NULL)
        goto done;
#if defined(WB_SESSION_LOCK_FAILURES) && defined(OPENSSL_EXTRA)
    {
        int ret;
        wb_fail_write_lock = 1;
        ret = wolfSSL_SSL_CTX_remove_session(ctx, source);
        wb_fail_write_lock = 0;
        /* A failed removal must leave the entry available below. */
        if (ret != 0)
            goto done;
    }
#endif
    {
        /* A stale client index must be rejected before the row is read. */
        ClientSession saved = *clientEntry;

        clientEntry->serverRow = SESSION_ROWS;
        cached = wolfSSL_GetSessionClient(ssl, serverId, sizeof(serverId));
        *clientEntry = saved;
        if (cached != NULL)
            goto done;
        clientEntry->serverIdx = SESSIONS_PER_ROW;
        cached = wolfSSL_GetSessionClient(ssl, serverId, sizeof(serverId));
        *clientEntry = saved;
        if (cached != NULL)
            goto done;
    }
    if (TlsSessionCacheGetAndRdLock(id, &locked, &row,
            WOLFSSL_CLIENT_END) != 0 || locked == NULL)
        goto done;
    TlsSessionCacheUnlockRow(row);

#ifdef WB_SESSION_LOCK_FAILURES
    {
        int ret;
        wb_fail_read_lock = 1;
        ret = GetSessionFromCache(ssl, destination, 0);
        wb_fail_read_lock = 0;
        if (ret != WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
            goto done;
    }
#endif

    cached = wolfSSL_GetSessionClient(ssl, serverId, sizeof(serverId));
    if (cached != locked ||
        wolfSSL_SESSION_up_ref(cached) != WC_NO_ERR_TRACE(WOLFSSL_FAILURE) ||
        wolfSSL_GetSession(ssl, NULL, 0) != ssl->session ||
        wolfSSL_GetSession(ssl, secret, 0) != ssl->session ||
        XMEMCMP(secret, source->masterSecret, sizeof(secret)) != 0)
        goto done;

    /* The alternate ID can resume a cached session even without a TLS
     * session ID. Preserve the connection's wire ID on an in-place lookup. */
    ssl->options.haveSessionId = 0;
    ssl->session->haveAltSessionID = 0;
    if (GetSessionFromCache(ssl, destination, 0) !=
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        goto done;
    ssl->session->haveAltSessionID = 1;
    XMEMCPY(ssl->session->altSessionID, id, sizeof(id));
    XMEMSET(ssl->session->sessionID, 0x32, ID_LEN);
    ssl->session->sessionIDSz = 1;
#ifdef HAVE_SESSION_TICKET
    /* Require temporary ticket storage on the first successful lookup. */
    if (destination->ticketLenAlloc == 0)
        destination->ticket = NULL;
#endif
    if (GetSessionFromCache(ssl, destination, 0) != WOLFSSL_SUCCESS ||
            XMEMCMP(destination->masterSecret, source->masterSecret,
                SECRET_LEN) != 0 ||
            GetSessionFromCache(ssl, ssl->session, 0) != WOLFSSL_SUCCESS ||
            ssl->session->sessionIDSz != 1 || ssl->session->sessionID[0] != 0x32)
        goto done;
    ssl->session->haveAltSessionID = 0;
    ssl->options.haveSessionId = 1;

    if (wolfSSL_SESSION_up_ref(source) != WOLFSSL_SUCCESS)
        goto done;
    secondRef = source;
    wolfSSL_CTX_flush_sessions(ctx, source->bornOn);
    {
        Arrays* arrays = ssl->arrays;

        ssl->arrays = NULL;
        ssl->session->haveAltSessionID = 0;
        XMEMCPY(ssl->session->sessionID, id, sizeof(id));
        ssl->session->sessionIDSz = sizeof(id);
        SetupSession(ssl);
        if (GetSessionFromCache(ssl, destination, 0) != WOLFSSL_SUCCESS) {
            ssl->arrays = arrays;
            goto done;
        }
        ssl->arrays = arrays;
        SetupSession(ssl);
#ifdef WOLFSSL_SESSION_ID_CTX
        ssl->sessionCtx[0] = 0x53;
        ssl->sessionCtxSz = 1;
        SetupSession(ssl);
        if (ssl->session->sessionCtxSz != 1 ||
                ssl->session->sessionCtx[0] != 0x53)
            goto done;
        ssl->sessionCtxSz = ID_LEN;
        SetupSession(ssl);
        if (ssl->session->sessionCtxSz != 1)
            goto done;
        ssl->sessionCtxSz = 0;
        ssl->session->sessionCtxSz = 0;
#endif
    }
    /* The alternate ID precedes the bytes copied by wolfSSL_DupSession. */
    cached->haveAltSessionID = 1;
    XMEMCPY(cached->altSessionID, id, ID_LEN);
    ssl->options.side = WOLFSSL_SERVER_END;
    if (wolfSSL_SetSession(ssl, cached) != WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        goto done;
    ssl->options.side = WOLFSSL_NEITHER_END;
    if (wolfSSL_SetSession(ssl, cached) != WOLFSSL_SUCCESS ||
        !ssl->options.resuming || !ssl->session->haveAltSessionID ||
        XMEMCMP(ssl->session->altSessionID, id, ID_LEN) != 0)
        goto done;
    cached->haveAltSessionID = 0;
    ssl->options.side = WOLFSSL_CLIENT_END;
    if (wolfSSL_SetSession(ssl, ssl->session) != WOLFSSL_SUCCESS ||
        !ssl->options.resuming)
        goto done;
    ssl->session->haveAltSessionID = 0;

#ifdef HAVE_SESSION_TICKET
    {
        byte* ticket = (byte*)XMALLOC(PREALLOC_SESSION_TICKET_LEN, NULL,
            DYNAMIC_TYPE_SESSION_TICK);
        int ret;

        if (ticket == NULL)
            goto done;
        XMEMSET(ticket, 0x38, PREALLOC_SESSION_TICKET_LEN);
        ret = SetSessionTicket(destination, ticket, PREALLOC_SESSION_TICKET_LEN);
        XFREE(ticket, NULL, DYNAMIC_TYPE_SESSION_TICK);
        if (ret != 0 || GetSessionFromCache(ssl, destination, 0) !=
                WOLFSSL_SUCCESS)
            goto done;
    }
#endif


    /* A client-cache reference can outlive a replaced server ID. */
    source->serverID[0] = 'C';
    if (AddSessionToCache(ctx, source, id, sizeof(id), NULL,
            WOLFSSL_CLIENT_END, 0, NULL) != 0 ||
        wolfSSL_GetSessionClient(ssl, serverId, sizeof(serverId)) != NULL)
        goto done;
    source->serverID[0] = serverId[0];

    /* Expiring a genuine cached entry should evict it on the next lookup. */
    source->timeout = 0;
    if (AddSessionToCache(ctx, source, id, sizeof(id), NULL,
            WOLFSSL_CLIENT_END, 0, &clientEntry) != 0)
        goto done;
#ifdef WB_SESSION_LOCK_FAILURES
    {
        WOLFSSL_SESSION* slot = NULL;
        int ret;
        wb_fail_write_lock = 1;
        ret = GetSessionFromCache(ssl, ssl->session, 0);
        wb_fail_write_lock = 0;
        if (ret != WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
            goto done;

        if (TlsSessionCacheGetAndWrLock(id, &slot, &row,
                WOLFSSL_CLIENT_END) != 0 || slot == NULL)
            goto done;
        TlsSessionCacheUnlockRow(row);
        wb_evict = slot;
        ret = GetSessionFromCache(ssl, ssl->session, 0);
        if (wb_evict != NULL || ret != WC_NO_ERR_TRACE(WOLFSSL_FAILURE)) {
            wb_evict = NULL;
            goto done;
        }
        if (AddSessionToCache(ctx, source, id, sizeof(id), NULL,
                WOLFSSL_CLIENT_END, 0, &clientEntry) != 0)
            goto done;
    }
#endif
    if (GetSessionFromCache(ssl, ssl->session, 0) !=
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        goto done;
    locked = NULL;
    if (TlsSessionCacheGetAndRdLock(id, &locked, &row,
            WOLFSSL_CLIENT_END) != 0)
        goto done;
    if (locked != NULL) {
        TlsSessionCacheUnlockRow(row);
        goto done;
    }

    if (AddSessionToCache(ctx, source, id, sizeof(id), NULL,
            WOLFSSL_CLIENT_END, 0, NULL) != 0)
        goto done;
#if defined(WB_SESSION_LOCK_FAILURES) && defined(OPENSSL_EXTRA)
    if (wolfSSL_SSL_CTX_remove_session(ctx, source) != 1 ||
        wolfSSL_SSL_CTX_remove_session(ctx, source) != 0 ||
        AddSessionToCache(ctx, source, id, sizeof(id), NULL,
            WOLFSSL_CLIENT_END, 0, NULL) != 0)
        goto done;
#endif
    wolfSSL_CTX_flush_sessions(ctx, (long)source->bornOn + 1);
    if (GetSessionFromCache(ssl, ssl->session, 0) !=
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE) ||
        wolfSSL_GetSessionClient(ssl, serverId, sizeof(serverId)) != NULL)
        goto done;

    /* Add again after flushing so dynamic caches also visit an empty slot
     * before inserting the next entry. */
    source->timeout = 3600;
    if (AddSessionToCache(ctx, source, id, sizeof(id), NULL,
            WOLFSSL_CLIENT_END, 0, NULL) != 0)
        goto done;
#if !defined(NO_WOLFSSL_SERVER) && SESSIONS_PER_ROW > 1
    {
        WOLFSSL_SESSION* slot = NULL;

        /* The two roles normally hash to different rows. Give the entry
         * just inserted the other role to check that a matching ID alone
         * cannot cause the next insertion to overwrite it. */
        if (TlsSessionCacheGetAndWrLock(id, &slot, &row,
                WOLFSSL_CLIENT_END) != 0 || slot == NULL)
            goto done;
        slot->side = WOLFSSL_SERVER_END;
        TlsSessionCacheUnlockRow(row);
        if (AddSessionToCache(ctx, source, id, sizeof(id), NULL,
                WOLFSSL_CLIENT_END, 0, NULL) != 0)
            goto done;
        locked = NULL;
        if (TlsSessionCacheGetAndRdLock(id, &locked, &row,
                WOLFSSL_CLIENT_END) != 0 || locked == NULL)
            goto done;
        TlsSessionCacheUnlockRow(row);
        if (locked == slot)
            goto done;
    }
#endif
    wolfSSL_CTX_flush_sessions(ctx, (long)source->bornOn + source->timeout + 1);

    failed = 0;

done:
    wolfSSL_SESSION_free(destination);
    wolfSSL_SESSION_free(secondRef);
    wolfSSL_SESSION_free(source);
    wolfSSL_free(ssl);
    return failed;
}
#endif

#if defined(WOLFSSL_TLS13) && defined(HAVE_SESSION_TICKET) && \
    defined(WOLFSSL_TICKET_NONCE_MALLOC) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
static int wb_internal_cache_nonce(WOLFSSL_CTX* ctx)
{
    WOLFSSL* ssl = wolfSSL_new(ctx);
    WOLFSSL_SESSION* source = wolfSSL_SESSION_new();
    WOLFSSL_SESSION* output = wolfSSL_SESSION_new();
    byte id[ID_LEN];
    byte nonce[MAX_TICKET_NONCE_STATIC_SZ + 1];
    int failed = 1;

    if (ssl == NULL || source == NULL || output == NULL)
        goto done;
    XMEMSET(id, 0x3b, sizeof(id));
    XMEMSET(nonce, 0x7e, sizeof(nonce));
    XMEMCPY(source->sessionID, id, sizeof(id));
    source->sessionIDSz = sizeof(id);
    source->version = MakeTLSv1_3();
    source->bornOn = LowResTimer();
    source->timeout = 3600;
    source->side = WOLFSSL_CLIENT_END;
    source->isSetup = 1;
    ssl->version = MakeTLSv1_3();
    ssl->options.haveSessionId = 1;
    XMEMCPY(ssl->session->sessionID, id, sizeof(id));
    ssl->session->sessionIDSz = sizeof(id);

    if (SessionTicketNoncePopulate(source, nonce, sizeof(nonce)) != 0 ||
        AddSessionToCache(ctx, source, id, sizeof(id), NULL,
            WOLFSSL_CLIENT_END, 0, NULL) != 0)
        goto done;

    /* Start with a fresh output, then repeat with its owned nonce buffer. */
    if (GetSessionFromCache(ssl, output, 0) != WOLFSSL_SUCCESS ||
        GetSessionFromCache(ssl, output, 0) != WOLFSSL_SUCCESS ||
        output->ticketNonce.data == NULL ||
        output->ticketNonce.data == source->ticketNonce.data ||
        output->ticketNonce.len != sizeof(nonce) ||
        XMEMCMP(output->ticketNonce.data, nonce, sizeof(nonce)) != 0)
        goto done;

    /* The source still owns a buffer but its shorter nonce fits inline. */
    source->ticketNonce.dataStatic[0] = nonce[0];
    source->ticketNonce.len = 1;
    if (AddSessionToCache(ctx, source, id, sizeof(id), NULL,
            WOLFSSL_CLIENT_END, 0, NULL) != 0 ||
        GetSessionFromCache(ssl, output, 0) != WOLFSSL_SUCCESS ||
        output->ticketNonce.len != 1 || output->ticketNonce.data == NULL ||
        output->ticketNonce.data[0] != nonce[0])
        goto done;

    /* With inline storage the cache does not preallocate. The locked copy
     * must reject a length that would require allocation. */
    {
        byte* owned = source->ticketNonce.data;
        ClientSession* entry = NULL;
        int ret;

        source->ticketNonce.data = source->ticketNonce.dataStatic;
        source->ticketNonce.len = sizeof(nonce);
        ret = AddSessionToCache(ctx, source, id, sizeof(id), NULL,
            WOLFSSL_CLIENT_END, 0, &entry);
        source->ticketNonce.data = owned;
        if (ret != 1 || entry != NULL)
            goto done;
    }

    wolfSSL_CTX_flush_sessions(ctx, (long)source->bornOn + source->timeout + 1);
    failed = 0;

done:
    wolfSSL_SESSION_free(output);
    wolfSSL_SESSION_free(source);
    wolfSSL_free(ssl);
    return failed;
}
#endif

#if defined(HAVE_EXTENDED_MASTER) && defined(WOLFSSL_TLS13) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_session_ems_policy(WOLFSSL_CTX* ctx)
{
    WOLFSSL* ssl = wolfSSL_new(ctx);
    WOLFSSL_SESSION* session = wolfSSL_SESSION_new();
    int failed = 1;

    if (ssl == NULL || session == NULL)
        goto done;
    session->isSetup = 1;
    session->bornOn = LowResTimer();
    session->timeout = 3600;
    session->version = MakeTLSv1_2();
    session->side = WOLFSSL_CLIENT_END;
    session->haveEMS = 1;
    ssl->version = MakeTLSv1_2();

    if (wolfSSL_RequireExtendedMasterSecret(ssl) != WOLFSSL_SUCCESS ||
        wolfSSL_SetSession(ssl, session) != WOLFSSL_SUCCESS ||
        !ssl->options.haveEMS)
        goto done;

    /* A server retaining this policy uses the session's indicator. */
    ssl->options.side = WOLFSSL_SERVER_END;
    session->side = WOLFSSL_SERVER_END;
    session->haveEMS = 0;
    if (wolfSSL_SetSession(ssl, session) != WOLFSSL_SUCCESS ||
        ssl->options.haveEMS)
        goto done;

    ssl->options.side = WOLFSSL_CLIENT_END;
    session->side = WOLFSSL_CLIENT_END;
    session->haveEMS = 1;
    if (wolfSSL_DisableExtendedMasterSecret(ssl) != WOLFSSL_SUCCESS ||
        wolfSSL_SetSession(ssl, session) != WC_NO_ERR_TRACE(WOLFSSL_FAILURE) ||
        ssl->options.resuming)
        goto done;

    /* TLS 1.3 records the RFC 8446 EMS indicator but never negotiates the
     * TLS 1.2 extension during resumption. */
    session->version = MakeTLSv1_3();
    if (wolfSSL_SetSession(ssl, session) != WOLFSSL_SUCCESS ||
        !ssl->options.resuming)
        goto done;
    failed = 0;

done:
    wolfSSL_SESSION_free(session);
    wolfSSL_free(ssl);
    return failed;
}
#endif

#if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_resume_version(WOLFSSL_CTX* ctx)
{
    WOLFSSL* ssl = wolfSSL_new(ctx);
    WOLFSSL_SESSION* sess = wolfSSL_SESSION_new();
    int failed = 1;

    if (ssl == NULL || sess == NULL)
        goto done;
    sess->side = WOLFSSL_CLIENT_END;
    sess->bornOn = LowResTimer();
    sess->timeout = 3600;
    sess->version = MakeTLSv1_2();
    ssl->version = MakeTLSv1_2();

    if (CheckSessionMatch(NULL, sess) || CheckSessionMatch(ssl, NULL) ||
            !CheckSessionMatch(ssl, sess) ||
            wolfSSL_SetSession(ssl, sess) != WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        goto done;
    sess->isSetup = 1;
    if (wolfSSL_SetSession(NULL, sess) != WC_NO_ERR_TRACE(WOLFSSL_FAILURE) ||
            wolfSSL_SetSession(ssl, NULL) != WC_NO_ERR_TRACE(WOLFSSL_FAILURE) ||
            wolfSSL_SetSession(ssl, sess) != WOLFSSL_SUCCESS)
        goto done;
    sess->version = MakeTLSv1_3();
    if (CheckSessionMatch(ssl, sess))
        goto done;

#if !defined(MCDC_FA_UNAVAILABLE) && !defined(WOLFSSL_NO_MALLOC)
    {
        Suites* saved = ssl->suites;
        int ret;

        /* An allocation failure while raising the offered version must
         * restore the previous version and clear the resume flag. */
        ssl->suites = NULL;
        mcdc_fa_install();
        mcdc_fa_arm_only(1);
        ret = wolfSSL_SetSession(ssl, sess);
        mcdc_fa_restore();
        XFREE(ssl->suites, ssl->heap, DYNAMIC_TYPE_SUITES);
        ssl->suites = saved;
        if (ret != WC_NO_ERR_TRACE(WOLFSSL_FAILURE) ||
                ssl->version.minor != TLSv1_2_MINOR || ssl->options.resuming)
            goto done;
    }
#endif
    if (wolfSSL_SetSession(ssl, sess) != WOLFSSL_SUCCESS ||
            ssl->version.minor != TLSv1_3_MINOR || !ssl->options.resuming)
        goto done;
    failed = 0;
done:
    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl);
    return failed;
}
#endif

/* Keep older-version entries, remove newer-only entries, and preserve
 * explicit entries outside either version's defaults. */
static int wb_filter_suites(void)
{
    static const byte suites[] = { 0xc0, 0x2f, 0x13, 0x01, 0xfe, 0x01 };
    static const byte sigs[] = { 0x04, 0x01, 0x08, 0x04, 0xfe, 0x01 };
    SuitesFilter f;
    Suites src;
    Suites out;

    XMEMSET(&f, 0, sizeof(f));
    XMEMSET(&src, 0, sizeof(src));
    XMEMSET(&out, 0, sizeof(out));
    XMEMCPY(src.suites, suites, sizeof(suites));
    XMEMCPY(src.hashSigAlgo, sigs, sizeof(sigs));
    src.suiteSz = sizeof(suites);
    src.hashSigAlgoSz = sizeof(sigs);
    f.allowed = src;
    f.allowed.suiteSz = f.allowed.hashSigAlgoSz = 2;
    f.newest = src;
    f.newest.suiteSz = f.newest.hashSigAlgoSz = 4;
    if (FilterSuites(NULL, &src, &f, 1) != 2 ||
        FilterSuites(&out, &src, &f, 1) != 2 || out.suiteSz != 4 ||
        out.hashSigAlgoSz != 4 || XMEMCMP(out.suites, suites, 2) != 0 ||
        XMEMCMP(out.suites + 2, suites + 4, 2) != 0 ||
        XMEMCMP(out.hashSigAlgo, sigs, 2) != 0 ||
        XMEMCMP(out.hashSigAlgo + 2, sigs + 4, 2) != 0)
        return 1;
    if (FilterSuites(&out, &src, NULL, 1) != 0 ||
        out.suiteSz != sizeof(suites) || out.hashSigAlgoSz != sizeof(sigs) ||
        XMEMCMP(out.suites, suites, sizeof(suites)) != 0 ||
        XMEMCMP(out.hashSigAlgo, sigs, sizeof(sigs)) != 0)
        return 1;

    /* With no surviving signature, preserve the explicit list. */
    XMEMCPY(src.hashSigAlgo, sigs + 2, 2);
    src.hashSigAlgoSz = 2;
    if (FilterSuites(NULL, &src, &f, 0) != 0 ||
        FilterSuites(&out, &src, &f, 0) != 0 ||
        FilterSuites(&src, &src, &f, 0) != 0 ||
        out.hashSigAlgoSz != 2 || src.hashSigAlgoSz != 2 ||
        XMEMCMP(out.hashSigAlgo, sigs + 2, 2) != 0 ||
        XMEMCMP(src.hashSigAlgo, sigs + 2, 2) != 0)
        return 1;
    return 0;
}

#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_LEANPSK)
static int wb_minimum_versions(WOLFSSL_CTX* ctx)
{
    static const int versions[] = {
        WOLFSSL_DTLSV1, WOLFSSL_DTLSV1_2, WOLFSSL_DTLSV1_3
    };
    WOLFSSL_CTX* dtls = wolfSSL_CTX_new(wolfDTLS_client_method());
    size_t i;
    int failed = 0;

    if (dtls == NULL)
        return 1;
    for (i = 0; i < sizeof(versions) / sizeof(versions[0]); i++) {
        int expected = WOLFSSL_SUCCESS;
#ifndef WOLFSSL_DTLS13
        if (versions[i] == WOLFSSL_DTLSV1_3)
            expected = WC_NO_ERR_TRACE(BAD_FUNC_ARG);
#endif
        if (wolfSSL_CTX_SetMinVersion(ctx, versions[i]) !=
                WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
            wolfSSL_CTX_SetMinVersion(dtls, versions[i]) != expected)
            failed = 1;
    }
    {
        byte minimum = 0;
        if (SetMinVersionHelper(&minimum, -1, ctx->method->version.major) !=
                WC_NO_ERR_TRACE(BAD_FUNC_ARG))
            failed = 1;
    }
    wolfSSL_CTX_free(dtls);
    return failed;
}
#endif

#if defined(BUILD_TLS_AES_128_GCM_SHA256) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(WOLFSSL_LEANPSK)
static int wb_negotiation_defaults(WOLFSSL_CTX* ctx)
{
    WOLFSSL* ssl = wolfSSL_new(ctx);
    WOLFSSL_SESSION* session;
    int requirePsk, haveMin, savedVersion, attached, server, failed = 0;
    if (ssl == NULL)
        return 1;
    ssl->options.versionSet = 1;
    for (requirePsk = 0; requirePsk < 2; requirePsk++) {
        for (haveMin = 0; haveMin < 2; haveMin++) {
            ssl->options.failNoPSK = (byte)requirePsk;
            ssl->options.minVersionSet = (byte)haveMin;
            ssl->options.downgrade = 1;
            RestoreDowngrade(ssl);
            failed |= ssl->options.downgrade !=
                (!requirePsk && haveMin && ctx->method->downgrade);
        }
    }
    session = ssl->session;
    if (session == NULL) {
        wolfSSL_free(ssl);
        return 1;
    }
    ssl->options.failNoPSK = 0;
    ssl->options.versionSet = 0;
    ssl->options.downgrade = 1;
    for (savedVersion = 0; savedVersion < 2; savedVersion++) {
        for (attached = 0; attached < 2; attached++) {
            for (server = 0; server < 2; server++) {
                ssl->options.resuming = 1;
                ssl->version = MakeTLSv1_3();
                ssl->options.tls1_3 = 1;
                ssl->options.side = server ? WOLFSSL_SERVER_END :
                                             WOLFSSL_CLIENT_END;
                session->version = MakeTLSv1_2();
                if (!savedVersion)
                    session->version.major = 0;
                ssl->session = attached ? session : NULL;
                failed |= SslReconcileVersion(ssl) != 0;
                failed |= ssl->version.minor !=
                    (savedVersion && attached && !server ? TLSv1_2_MINOR :
                                                           TLSv1_3_MINOR);
            }
        }
    }
    ssl->options.side = WOLFSSL_CLIENT_END;
    ssl->session = session;
#if !defined(MCDC_FA_UNAVAILABLE) && defined(WOLFSSL_DTLS)
    {
        Suites* saved = ssl->suites;
        ssl->suites = NULL;
        ssl->version = MakeTLSv1_3();
        session->version = MakeTLSv1_2();
        ssl->options.resuming = 1;
        mcdc_fa_install();
        mcdc_fa_arm_only(1);
        failed |= SslReconcileVersion(ssl) != WC_NO_ERR_TRACE(MEMORY_E);
        mcdc_fa_restore();
        ssl->suites = saved;
    }
#endif
#if defined(WOLFSSL_DTLS13) && !defined(NO_WOLFSSL_SERVER)
    {
        WOLFSSL_CTX* dtls = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
        WOLFSSL* peer = dtls != NULL ? wolfSSL_new(dtls) : NULL;

        if (peer == NULL)
            failed = 1;
        else {
            int ret;
            peer->options.side = WOLFSSL_SERVER_END;
            peer->options.dtls = 1;
            peer->options.sendCookie = 0;
            peer->options.minDowngrade = DTLSv1_2_MINOR;
            peer->options.downgrade = 1;
            peer->version = MakeDTLSv1_2();
            ret = SslReconcileVersion(peer);
            if (ret != 0 || peer->version.minor != DTLSv1_3_MINOR) {
                printf("DTLS reconciliation returned %d and version %u\n",
                       ret, (unsigned)peer->version.minor);
                failed = 1;
            }
            wolfSSL_free(peer);
        }
        wolfSSL_CTX_free(dtls);
    }
#endif
    wolfSSL_free(ssl);
    return failed;
}

#if defined(OPENSSL_EXTRA) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
static int wb_cipher_list_inputs(WOLFSSL_CTX* ctx)
{
    const byte id[] = { TLS13_BYTE, TLS_AES_128_GCM_SHA256 };
    const char* list = "TLS13-AES128-GCM-SHA256";
    const int fail = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    WOLFSSL* ssl = wolfSSL_new(ctx);
    Suites suites;
    int failed = 0;

    if (ssl == NULL)
        return 1;
    /* Public setters first allocate suites and require an attached CTX. */
    XMEMSET(&suites, 0, sizeof(suites));
    if (wolfSSL_parse_cipher_list_ex(ctx, NULL, NULL, list) != fail ||
            wolfSSL_parse_cipher_list_ex(ctx, NULL, &suites, NULL) != fail ||
            wolfSSL_parse_cipher_list_ex(ctx, NULL, &suites, list) !=
                WOLFSSL_SUCCESS ||
#ifdef HAVE_RENEGOTIATION_INDICATION
            suites.suiteSz != sizeof(id) + 2 ||
            !SCSV_Check(suites.suites[2], suites.suites[3]) ||
#else
            suites.suiteSz != sizeof(id) ||
#endif
            XMEMCMP(suites.suites, id, sizeof(id)) != 0)
        failed = 1;
    ssl->ctx = NULL;
    if (wolfSSL_set_cipher_list_bytes(ssl, id, sizeof(id)) != fail)
        failed = 1;
    ssl->ctx = ctx;
    if (wolfSSL_set_cipher_list_bytes(ssl, id, sizeof(id)) != WOLFSSL_SUCCESS)
        failed = 1;
    if (!TlsUpTo12Masked(TLSv1_1_MINOR, WOLFSSL_OP_NO_TLSv1_1 |
                                           WOLFSSL_OP_NO_TLSv1_2) ||
        TlsUpTo12Masked(TLSv1_1_MINOR, WOLFSSL_OP_NO_TLSv1_2) ||
        !TlsUpTo12Masked(TLSv1_2_MINOR, WOLFSSL_OP_NO_TLSv1_2))
        failed = 1;
    /* A truncated cached stack must be rebuilt even if the recorded
     * count still agrees with the configured list. */
    {
        WOLFSSL_STACK head;
        XMEMSET(&head, 0, sizeof(head));
        head.num = 1;
        head.data.cipher.cipherSuite0 = id[0];
        head.data.cipher.cipherSuite = id[1];
        if (!CipherStackMatches(&head, &suites, TLSv1_2_MINOR, 0))
            failed = 1;
        head.num = 2;
        XMEMCPY(suites.suites + sizeof(id), id, sizeof(id));
        suites.suiteSz = 2 * sizeof(id);
        if (CipherStackMatches(&head, &suites, TLSv1_2_MINOR, 0))
            failed = 1;
    }
#ifdef HAVE_RENEGOTIATION_INDICATION
    /* SCSV does not occupy a position in the public cipher list. */
    suites.suites[0] = CIPHER_BYTE;
    suites.suites[1] = TLS_EMPTY_RENEGOTIATION_INFO_SCSV;
    if (ssl->suites == NULL)
        failed = 1;
    else {
        XMEMCPY(ssl->suites->suites, suites.suites, suites.suiteSz);
        ssl->suites->suiteSz = suites.suiteSz;
        if (!CipherStackSkip(&suites, 0, TLSv1_2_MINOR, 0) ||
                CipherStackSkip(&suites, 2, TLSv1_2_MINOR, 0) ||
                wolfSSL_get_cipher_list_compat(ssl, 0) == NULL ||
                wolfSSL_get_cipher_list_compat(ssl, 1) != NULL)
            failed = 1;
    }
#endif
#ifdef BUILD_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    if (!CipherMinMaxCheck(TLSv1_3_MINOR, 0, ECC_BYTE,
                           TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA) ||
        CipherMinMaxCheck(TLSv1_2_MINOR, 0, ECC_BYTE,
                          TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA))
        failed = 1;
#endif
    /* Clear a downgraded connection and recover its method maximum. */
    ssl->version = MakeTLSv1_2();
    ssl->options.downgrade = 1;
    ssl->options.mask = 0;
    if (ClearSSL(ssl, 0) != WOLFSSL_SUCCESS ||
            ssl->version.minor != TLSv1_3_MINOR)
        failed = 1;
    /* Clear a connection with all versions masked, then with a method
     * that predates extended master secrets. */
    ssl->options.downgrade = 1;
    ssl->options.mask = WOLFSSL_OP_NO_TLSv1_3 | WOLFSSL_OP_NO_TLSv1_2 |
        WOLFSSL_OP_NO_TLSv1_1 | WOLFSSL_OP_NO_TLSv1 | WOLFSSL_OP_NO_SSLv3;
    if (ClearSSL(ssl, 0) != WOLFSSL_SUCCESS)
        failed = 1;
#ifdef HAVE_EXTENDED_MASTER
    {
        ProtocolVersion version = ctx->method->version;
        ctx->method->version.minor = SSLv3_MINOR;
        ssl->options.disableEMS = 0;
        if (ClearSSL(ssl, 0) != WOLFSSL_SUCCESS || ssl->options.haveEMS)
            failed = 1;
        ctx->method->version = version;
    }
#endif
    wolfSSL_free(ssl);
    return failed;
}
#endif

static int wb_version_cipher_list(WOLFSSL_CTX* ctx)
{
    WOLFSSL* ssl = wolfSSL_new(ctx);
    int failed = 1;

    if (ssl == NULL)
        return 1;
    if (wolfSSL_SetVersion(ssl, WOLFSSL_TLSV1_3) != WOLFSSL_SUCCESS ||
        wolfSSL_set_cipher_list(ssl, "TLS13-AES128-GCM-SHA256") !=
            WOLFSSL_SUCCESS)
        goto done;
#ifdef HAVE_RENEGOTIATION_INDICATION
    /* The client setter appends an indication, which is independent
     * of the negotiated cipher being filtered here. */
    if (ssl->suites->suiteSz != 4 ||
            !SCSV_Check(ssl->suites->suites[2], ssl->suites->suites[3]))
        goto done;
    ssl->suites->suiteSz -= 2;
#endif
    if (ssl->suites->suiteSz != 2)
        goto done;
    /* A version with only user entries outside both defaults needs no copy. */
    {
        Suites saved = *ssl->suites;
        ssl->suites->suites[0] = 0xfe;
        ssl->suites->suites[1] = 0x01;
        ssl->suites->hashSigAlgoSz = 0;
        ssl->version = MakeTLSv1_2();
        if (FilterSuitesForVersion(ssl) != 0 || ssl->suitesUser != NULL ||
            ssl->suites->suiteSz != 2)
            goto done;
        *ssl->suites = saved;
    }
#if !defined(MCDC_FA_UNAVAILABLE) && !defined(WOLFSSL_NO_MALLOC)
    {
        Suites saved = *ssl->suites;
        int ret;

        /* Fail the saved-list allocation, after the temporary filter in
         * a small-stack build. Filter in place and preserve the error. */
        mcdc_fa_install();
#ifdef WOLFSSL_SMALL_STACK
        mcdc_fa_arm_only(2);
#else
        mcdc_fa_arm_only(1);
#endif
        ret = FilterSuitesForVersion(ssl);
        mcdc_fa_restore();
        if (ret != WC_NO_ERR_TRACE(MEMORY_E) || ssl->suitesUser != NULL ||
                ssl->suites->suiteSz != 0)
            goto done;
        *ssl->suites = saved;
    }
#endif
    if (wolfSSL_SetVersion(ssl, WOLFSSL_TLSV1_2) != WOLFSSL_SUCCESS ||
        ssl->suitesUser == NULL || ssl->suites->suiteSz != 0 ||
        ssl->suitesUser->suiteSz != 2 ||
        wolfSSL_SetVersion(ssl, WOLFSSL_TLSV1_2) != WOLFSSL_SUCCESS ||
        ssl->suites->suiteSz != 0)
        goto done;
    /* A method with an unselected side must tolerate deferred suites. */
    {
        Suites* current = ssl->suites;
        Suites* user = ssl->suitesUser;
        int ret;
        ssl->options.side = WOLFSSL_NEITHER_END;
        ssl->suitesUser = NULL;
        ret = ResetSuitesForVersion(ssl);
        ssl->suitesUser = user;
        ssl->suites = NULL;
        ret |= ResetSuitesForVersion(ssl);
        ssl->suites = current;
        user->setSuites = 0;
        if (SslSuitesToSet(ssl) != user)
            ret = -1;
        ret |= ResetSuitesForVersion(ssl);
        user->setSuites = 1;
        ret |= ResetSuitesForVersion(ssl);
        ssl->options.side = WOLFSSL_CLIENT_END;
        if (ret != 0 || current->suiteSz != 0)
            goto done;
    }
    if (wolfSSL_SetVersion(ssl, WOLFSSL_TLSV1_3) == WOLFSSL_SUCCESS &&
        ssl->suites->suiteSz == 2 && ssl->suites->suites[0] == TLS13_BYTE &&
        ssl->suites->suites[1] == TLS_AES_128_GCM_SHA256)
        failed = 0;
done:
    wolfSSL_free(ssl);
    return failed;
}
#endif

#ifndef NO_PSK
static int wb_psk_arrays(WOLFSSL_CTX* ctx)
{
    WOLFSSL* ssl = wolfSSL_new(ctx);
    const char* hint;
    int failed = 1;

    if (ssl == NULL)
        return 1;
    if (wolfSSL_get_psk_identity(NULL) != NULL ||
        wolfSSL_get_psk_identity_hint(NULL) != NULL ||
        wolfSSL_use_psk_identity_hint(NULL, "identity") !=
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE) ||
        wolfSSL_use_psk_identity_hint(ssl, "identity") != WOLFSSL_SUCCESS)
        goto done;
    hint = wolfSSL_get_psk_identity_hint(ssl);
    if (hint == NULL || XSTRCMP(hint, "identity") != 0 ||
        wolfSSL_get_psk_identity(ssl) == NULL)
        goto done;
    ssl->options.handShakeState = HANDSHAKE_DONE;
    wolfSSL_FreeArrays(ssl);
    if (wolfSSL_get_psk_identity(ssl) == NULL &&
        wolfSSL_get_psk_identity_hint(ssl) == NULL &&
        wolfSSL_use_psk_identity_hint(ssl, "new") ==
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        failed = 0;
done:
    wolfSSL_free(ssl);
    return failed;
}
#endif

#ifdef WB_TICKET_ERRORS
static int wb_wrong_direction;

static int wb_ticket_init(WOLFSSL* ssl, byte* name, byte* iv,
    WOLFSSL_EVP_CIPHER_CTX* cipher, WOLFSSL_HMAC_CTX* hmac, int enc)
{
    static const byte key[32] = { 1 };
    static const byte macKey[32] = { 2 };

    (void)ssl;
    (void)name;
    if (wolfSSL_HMAC_Init_ex(hmac, macKey, sizeof(macKey),
            wolfSSL_EVP_sha256(), NULL) != 1 ||
        wolfSSL_EVP_CipherInit_ex(cipher, wolfSSL_EVP_aes_256_cbc(), NULL,
            key, iv, enc || wb_wrong_direction) != 1)
        return TICKET_KEY_CB_RET_FAILURE;
    return TICKET_KEY_CB_RET_RENEW;
}

static int wb_ticket_errors(WOLFSSL* ssl)
{
    WOLFSSL_CTX* ctx = ssl->ctx;
    ticketCompatCb saved = ctx->ticketEncWrapCb;
    ProtocolVersion version = ssl->version;
    byte name[WOLFSSL_TICKET_NAME_SZ] = { 1 };
    byte iv[WOLFSSL_TICKET_IV_SZ] = { 2 };
    byte mac[WOLFSSL_TICKET_MAC_SZ] = { 0 };
    const byte plain[20] = { 3 };
    byte ticket[sizeof(plain) + WC_AES_BLOCK_SIZE];
    byte copy[sizeof(ticket)];
    int len, sz, i;
    int failed = 0;

    ctx->ticketEncWrapCb = NULL;
    ssl->version = MakeTLSv1_2();
    for (i = 0; i < 3; i++) {
        ssl->ctx = i == 1 ? NULL : ctx;
        len = sizeof(ticket);
        if (wolfSSL_TicketKeyCb(i == 0 ? NULL : ssl, name, iv, mac, 1, ticket,
                sizeof(plain), &len, NULL) != WOLFSSL_TICKET_RET_FATAL)
            failed = 1;
    }
    ctx->ticketEncWrapCb = wb_ticket_init;
    /* One full block and a partial block exercise update and finalization.
     * Each direction also processes the name, IV, ciphertext and HMAC. */
    for (i = 6; i >= 0; i--) {
        XMEMCPY(ticket, plain, sizeof(plain));
        len = sizeof(ticket);
        wb_ticket_fail_at = i;
        if (wolfSSL_TicketKeyCb(ssl, name, iv, mac, 1, ticket, sizeof(plain),
                &len, NULL) != (i ? WOLFSSL_TICKET_RET_FATAL :
                WOLFSSL_TICKET_RET_OK) || wb_ticket_fail_at != 0 ||
                len != (i ? (int)sizeof(ticket) : 2 * WC_AES_BLOCK_SIZE))
            failed = 1;
        wb_ticket_fail_at = 0;
    }
    sz = len;
    if (!failed) {
        /* A different MAC must leave the ticket and length unchanged. */
        mac[0] ^= 1;
        XMEMCPY(copy, ticket, sz);
        len = sizeof(copy);
        if (wolfSSL_TicketKeyCb(ssl, name, iv, mac, 0, copy, sz, &len,
                NULL) != WOLFSSL_TICKET_RET_FATAL || len != (int)sizeof(copy) ||
                XMEMCMP(copy, ticket, sz) != 0)
            failed = 1;
        mac[0] ^= 1;
        /* A callback that configured the wrong cipher direction must
         * fail at DecryptFinal even after a successful MAC check. */
        wb_wrong_direction = 1;
        XMEMCPY(copy, ticket, sz);
        len = sizeof(copy);
        if (wolfSSL_TicketKeyCb(ssl, name, iv, mac, 0, copy, sz, &len,
                NULL) != WOLFSSL_TICKET_RET_FATAL || len != (int)sizeof(copy))
            failed = 1;
        wb_wrong_direction = 0;
        for (i = 5; i >= 0; i--) {
            XMEMCPY(copy, ticket, sz);
            len = sizeof(copy);
            wb_ticket_fail_at = i;
            if (wolfSSL_TicketKeyCb(ssl, name, iv, mac, 0, copy, sz, &len,
                    NULL) != (i ? WOLFSSL_TICKET_RET_FATAL :
                    WOLFSSL_TICKET_RET_CREATE) || wb_ticket_fail_at != 0 ||
                    len != (i ? (int)sizeof(copy) : (int)sizeof(plain)))
                failed = 1;
            wb_ticket_fail_at = 0;
        }
        if (XMEMCMP(copy, plain, sizeof(plain)) != 0)
            failed = 1;
#ifdef WOLFSSL_TLS13
        /* A TLS 1.3 renewal is handled separately by the handshake. */
        ssl->version = MakeTLSv1_3();
        len = sizeof(ticket);
        if (wolfSSL_TicketKeyCb(ssl, name, iv, mac, 0, ticket, sz, &len,
                NULL) != WOLFSSL_TICKET_RET_OK || len != (int)sizeof(plain) ||
                XMEMCMP(ticket, plain, sizeof(plain)) != 0)
            failed = 1;
#endif
    }
    ssl->version = version;
    ctx->ticketEncWrapCb = saved;
    return failed;
}
#endif

#if defined(OPENSSL_EXTRA) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
static int wb_session_accessors(WOLFSSL* ssl)
{
    WOLFSSL_CIPHER a, b;
    Arrays* arrays = ssl->arrays;
    int failed = 0;

    XMEMSET(&a, 0, sizeof(a));
    XMEMSET(&b, 0, sizeof(b));
    a.cipherSuite = 1;
    wolfSSL_CIPHER_copy(NULL, &b);
    wolfSSL_CIPHER_copy(&a, NULL);
    if (b.cipherSuite != 0)
        failed = 1;
    wolfSSL_CIPHER_copy(&a, &b);
    if (b.cipherSuite != a.cipherSuite)
        failed = 1;

    ssl->arrays = NULL;
    if (wolfSSL_get_keys(ssl, NULL, NULL, NULL, NULL, NULL, NULL) !=
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR))
        failed = 1;
    ssl->arrays = arrays;
    if (wolfSSL_get_keys(NULL, NULL, NULL, NULL, NULL, NULL, NULL) !=
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR))
        failed = 1;
    {
        byte *ms, *sr, *cr;
        unsigned int msSz, srSz, crSz;

        if (wolfSSL_get_keys(ssl, &ms, &msSz, &sr, &srSz, &cr, &crSz) !=
                WOLFSSL_SUCCESS || ms != arrays->masterSecret)
            failed = 1;
    }
#if defined(HAVE_SESSION_TICKET) && !defined(NO_FILESYSTEM) && !defined(NO_BIO)
    {
        WOLFSSL_SESSION* sess = wolfSSL_SESSION_new();
        WOLFSSL_BIO* bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem());
        byte text[] = "ABCDEFGHIJKLMNOABCD";
        const int bad = WC_NO_ERR_TRACE(BAD_FUNC_ARG);

        if (sess == NULL || bio == NULL)
            failed = 1;
        else {
            byte* saved = sess->ticket;
            char* data = NULL;
            int len;
            if (wolfSSL_SESSION_print_ticket(bio, NULL, "") != bad ||
                wolfSSL_SESSION_print_ticket(NULL, sess, "") != bad)
                failed = 1;
            sess->ticket = text;
            /* End inside each half of a row and cross a row boundary. */
            sess->ticketLen = 12;
            if (wolfSSL_SESSION_print_ticket(bio, sess, "") != WOLFSSL_SUCCESS)
                failed = 1;
            sess->ticketLen = sizeof(text) - 1;
            if (wolfSSL_SESSION_print_ticket(bio, sess, "") != WOLFSSL_SUCCESS)
                failed = 1;
            len = wolfSSL_BIO_get_mem_data(bio, &data);
            if (len <= 0 || data == NULL ||
                XSTRNSTR(data, "41 42 43 44 45 46 47 48-49 4A 4B 4C ", len)
                    == NULL ||
                XSTRNSTR(data, "ABCDEFGHIJKL\n", len) == NULL ||
                XSTRNSTR(data, "ABCDEFGHIJKLMNOA\n", len) == NULL ||
                XSTRNSTR(data, "BCD\n", len) == NULL)
                failed = 1;
            sess->ticket = saved;
            sess->ticketLen = 0;
        }
        wolfSSL_BIO_free(bio);
        wolfSSL_SESSION_free(sess);
    }
#endif
    return failed;
}
#endif

#if defined(HAVE_EXTENDED_MASTER) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
static int wb_ems_version(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
    WOLFSSL* ssl = ctx ? wolfSSL_new(ctx) : NULL;
    int failed = 0;

    if (ssl == NULL)
        failed = 1;
    else {
        WOLFSSL_METHOD* method = ctx->method;
        int i;

        ctx->method = NULL;
        if (wolfSSL_CTX_EnableExtendedMasterSecret(ctx) != WOLFSSL_SUCCESS ||
            wolfSSL_CTX_RequireExtendedMasterSecret(ctx) != WOLFSSL_SUCCESS)
            failed = 1;
        ctx->method = method;
        for (i = 0; i < 3; i++) {
            /* Neither an unknown protocol family nor SSLv3 advertises EMS. */
            method->version.major = i == 0 ? 0 : SSLv3_MAJOR;
            method->version.minor = i == 1 ? SSLv3_MINOR : TLSv1_2_MINOR;
            ctx->haveEMS = ssl->options.haveEMS = 0;
            if (wolfSSL_CTX_EnableExtendedMasterSecret(ctx) != WOLFSSL_SUCCESS ||
                wolfSSL_EnableExtendedMasterSecret(ssl) != WOLFSSL_SUCCESS ||
                ctx->haveEMS != (i == 2) || ssl->options.haveEMS != (i == 2))
                failed = 1;
            ctx->haveEMS = ssl->options.haveEMS = 0;
            if (wolfSSL_CTX_RequireExtendedMasterSecret(ctx) != WOLFSSL_SUCCESS ||
                wolfSSL_RequireExtendedMasterSecret(ssl) != WOLFSSL_SUCCESS ||
                ctx->haveEMS != (i == 2) || ssl->options.haveEMS != (i == 2))
                failed = 1;
        }
        ssl->options.acceptState = ACCEPT_BEGIN + 1;
        if (wolfSSL_DisableExtendedMasterSecret(ssl) !=
                WC_NO_ERR_TRACE(BAD_STATE_E) || !ssl->options.requireEMS)
            failed = 1;
        ssl->options.acceptState = ACCEPT_BEGIN;
        if (wolfSSL_DisableExtendedMasterSecret(ssl) != WOLFSSL_SUCCESS)
            failed = 1;
    }
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

#if defined(WB_SESSION_LOCK_FAILURES) && defined(WB_TICKET_ERRORS) && \
    (defined(WOLFSSL_DTLS) || defined(WOLFSSL_SEND_HRR_COOKIE))
/* A failed derivation or lock acquisition must leave the context unchanged. */
static int wb_cookie_updates(WOLFSSL* ssl)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_server_method());
    const byte input[32] = { 1 };
    const int bad = WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    const int mutex = WC_NO_ERR_TRACE(BAD_MUTEX_E);
    buffer secret;
    CookieSecretCtx empty;
    int failed = 0;
    int ret;

    if (ctx == NULL)
        return 1;
    if (NewCookieSecret(ssl, &secret, NULL, sizeof(input)) != bad ||
        NewCookieSecret(ssl, &secret, input, 0) != bad ||
        NewCookieSecret(ssl, &secret, input, sizeof(input)) != 0 ||
        secret.length != sizeof(input) || secret.buffer == NULL ||
        XMEMCMP(secret.buffer, input, sizeof(input)) != 0)
        failed = 1;
    FreeCookieSecret(ssl, &secret);
    XMEMSET(&empty, 0, sizeof(empty));
    if (CookieSecretLockRd(&empty) != 0 || CookieSecretLockWr(&empty) != 0)
        failed = 1;
    wb_fail_read_lock = 1;
    ret = CookieSecretLockRd(&ctx->cookieSecret);
    wb_fail_read_lock = 0;
    if (ret != mutex)
        failed = 1;
    ret = CookieSecretLockRd(&ctx->cookieSecret);
    if (ret != 0)
        failed = 1;
    else
        CookieSecretUnlock(&ctx->cookieSecret);

    ctx->cookieSecret.keySz[0] = 0;
    wb_fail_write_lock = 1;
    ret = CtxCookieSecretUpdate(ctx, CTX_COOKIE_SET, input, sizeof(input));
    wb_fail_write_lock = 0;
    if (ret != mutex || ctx->cookieSecret.keySz[0] != 0)
        failed = 1;
    wb_ticket_fail_at = 1;
    ret = CtxCookieSecretUpdate(ctx, CTX_COOKIE_SET, input, sizeof(input));
    wb_ticket_fail_at = 0;
    if (ret != WC_NO_ERR_TRACE(WC_HW_E) || ctx->cookieSecret.keySz[0] != 0)
        failed = 1;
    if (CtxCookieSecretUpdate(ctx, CTX_COOKIE_DEFAULT, input, sizeof(input)) !=
            WOLFSSL_SUCCESS || ctx->cookieSecret.keySz[0] != CTX_COOKIE_KEY_SZ ||
        CtxCookieSecretUpdate(ctx, CTX_COOKIE_DEFAULT, input, sizeof(input)) !=
            WOLFSSL_SUCCESS ||
        CtxCookieSecretUpdate(ctx, CTX_COOKIE_SET, input, sizeof(input)) !=
            WOLFSSL_SUCCESS)
        failed = 1;
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

int main(void)
{
    int failed = 0;
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL*     ssl = NULL;
    byte         id[ID_LEN];
    WOLFSSL_SESSION* got;

    wolfSSL_Init();

    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    if (ctx == NULL) {
        printf("ssl_sess white-box: no CTX\n");
        goto done;
    }
    ssl = wolfSSL_new(ctx);
    if (ssl == NULL) {
        printf("ssl_sess white-box: no SSL\n");
        goto done;
    }

#ifdef WB_TICKET_ERRORS
    if (wb_ticket_errors(ssl)) {
        puts("Unexpected ticket callback result");
        failed = 1;
    }
#endif
#if defined(OPENSSL_EXTRA) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    failed |= wb_session_accessors(ssl);
#endif
#if defined(HAVE_EXTENDED_MASTER) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    failed |= wb_ems_version();
#endif
#if defined(WB_SESSION_LOCK_FAILURES) && defined(WB_TICKET_ERRORS) && \
    (defined(WOLFSSL_DTLS) || defined(WOLFSSL_SEND_HRR_COOKIE))
    if (wb_cookie_updates(ssl)) {
        puts("Unexpected cookie update result");
        failed = 1;
    }
#endif
    failed |= wb_filter_suites();
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_LEANPSK)
    failed |= wb_minimum_versions(ctx);
#endif
#if defined(BUILD_TLS_AES_128_GCM_SHA256) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(WOLFSSL_LEANPSK)
    failed |= wb_negotiation_defaults(ctx);
    failed |= wb_version_cipher_list(ctx);
#if defined(OPENSSL_EXTRA) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    failed |= wb_cipher_list_inputs(ctx);
#endif
#endif
#ifndef NO_PSK
    failed |= wb_psk_arrays(ctx);
#endif
    XMEMSET(id, 0x5C, sizeof(id));

    /* wolfSSL_GetSessionClient returns before the ring walk if the context has
     * the cache switched off, which would make every vector below a no-op. */
    ctx->sessionCacheOff = 0;
    ssl->options.side = WOLFSSL_CLIENT_END;

    /* Every client row emptied: nextIdx 0 everywhere, so the backwards walk
     * starts at idx == -1 whichever row the id hashes to. totalCount 0 keeps
     * the loop below it from reading entries that were never written. */
    {
        int r;
        for (r = 0; r < CLIENT_SESSION_ROWS; r++) {
            ClientCache[r].nextIdx    = 0;
            ClientCache[r].totalCount = 0;
        }
    }
    got = wolfSSL_GetSessionClient(ssl, id, (int)sizeof(id));
    printf("  GetSessionClient on an empty ring (nextIdx 0) -> %s\n",
           got == NULL ? "no session" : "session");
    g_checks++;

    /* Same shape on the server-side cache, reached through the lookup that
     * TlsSessionCacheGetAndLock serves. */
    {
        int r;
        for (r = 0; r < SESSION_ROWS; r++) {
            SessionCache[r].nextIdx    = 0;
            SessionCache[r].totalCount = 0;
        }
    }
    {
        const WOLFSSL_SESSION* s = NULL;
        word32 lockedRow = 0;
        int    ret;

        ret = TlsSessionCacheGetAndLock(id, &s, &lockedRow, 1,
                                        WOLFSSL_CLIENT_END);
        if (ret == 0)
            TlsSessionCacheUnlockRow(lockedRow);
        printf("  TlsSessionCacheGetAndLock on an empty ring    -> ret %d\n",
               ret);
        g_checks++;
    }

    /* And once more with a row that has wrapped: nextIdx back at 0 with
     * entries present, which is the other way the first operand goes true. */
    {
        int r;
        for (r = 0; r < CLIENT_SESSION_ROWS; r++) {
            ClientCache[r].nextIdx    = 0;
            ClientCache[r].totalCount = CLIENT_SESSIONS_PER_ROW;
        }
    }
    got = wolfSSL_GetSessionClient(ssl, id, (int)sizeof(id));
    printf("  GetSessionClient on a wrapped ring            -> %s\n",
           got == NULL ? "no match" : "match");
    g_checks++;

    /* The accepting partner for both, without which neither operand pairs:
     * nextIdx in the middle of the ring, so idx is >= 0 and < the row size and
     * the guard is (F,F). */
    {
        int r;
        for (r = 0; r < CLIENT_SESSION_ROWS; r++) {
            ClientCache[r].nextIdx    = 1;
            ClientCache[r].totalCount = 1;
        }
        for (r = 0; r < SESSION_ROWS; r++) {
            SessionCache[r].nextIdx    = 1;
            SessionCache[r].totalCount = 1;
        }
    }
    got = wolfSSL_GetSessionClient(ssl, id, (int)sizeof(id));
    printf("  GetSessionClient mid-ring (nextIdx 1)         -> %s\n",
           got == NULL ? "no match" : "match");
    g_checks++;
    {
        const WOLFSSL_SESSION* s2 = NULL;
        word32 lockedRow2 = 0;
        int    ret2;

        ret2 = TlsSessionCacheGetAndLock(id, &s2, &lockedRow2, 1,
                                         WOLFSSL_CLIENT_END);
        if (ret2 == 0)
            TlsSessionCacheUnlockRow(lockedRow2);
        printf("  TlsSessionCacheGetAndLock mid-ring            -> ret %d\n",
               ret2);
        g_checks++;
    }

    /* Leave the caches as they were found. */
    {
        int r;
        for (r = 0; r < CLIENT_SESSION_ROWS; r++) {
            ClientCache[r].nextIdx    = 0;
            ClientCache[r].totalCount = 0;
        }
        for (r = 0; r < SESSION_ROWS; r++) {
            SessionCache[r].nextIdx    = 0;
            SessionCache[r].totalCount = 0;
        }
    }

#if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_resume_version(ctx)) {
        puts("ssl_sess white-box: unexpected resume version result");
        failed = 1;
    }
#endif
    if (wb_session_copy_guards()) {
        puts("ssl_sess white-box: unexpected session copy guard result");
        failed = 1;
    }
#if defined(HAVE_SESSION_TICKET) && !defined(MCDC_FA_UNAVAILABLE) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_session_ticket_copy()) {
        puts("ssl_sess white-box: unexpected ticket copy result");
        failed = 1;
    }
#endif

#if defined(WOLFSSL_TLS13) && defined(HAVE_SESSION_TICKET) && \
    defined(WOLFSSL_TICKET_NONCE_MALLOC) && !defined(MCDC_FA_UNAVAILABLE) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_session_nonce_copy()) {
        puts("ssl_sess white-box: unexpected nonce copy result");
        failed = 1;
    }
#endif

#if defined(HAVE_EXT_CACHE) && defined(WOLFSSL_TLS13) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_external_cache_lookup(ctx)) {
        puts("ssl_sess white-box: unexpected external cache result");
        failed = 1;
    }
#endif

#if !defined(WOLFSSL_NO_TLS12) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_internal_cache_roundtrip(ctx)) {
        puts("ssl_sess white-box: unexpected internal cache result");
        failed = 1;
    }
    if (wb_client_cache_insert()) {
        puts("ssl_sess white-box: unexpected client cache insertion result");
        failed = 1;
    }
#endif

#if defined(WOLFSSL_TLS13) && defined(HAVE_SESSION_TICKET) && \
    defined(WOLFSSL_TICKET_NONCE_MALLOC) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    if (wb_internal_cache_nonce(ctx)) {
        puts("ssl_sess white-box: unexpected cached ticket nonce");
        failed = 1;
    }
#endif

#if defined(HAVE_EXTENDED_MASTER) && defined(WOLFSSL_TLS13) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_session_ems_policy(ctx)) {
        puts("ssl_sess white-box: unexpected EMS policy result");
        failed = 1;
    }
#endif

    printf("ssl_sess white-box: %d vectors driven\n", g_checks);

done:
    if (ssl != NULL)
        wolfSSL_free(ssl);
    if (ctx != NULL)
        wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();
#ifdef WB_FREE_SESSION_LOCK
    failed |= wb_lock_cleanup();
#endif
    return failed;
}

#else

int main(void)
{
    printf("ssl_sess white-box: skipped (needs the session and client caches)\n");
    return 0;
}

#endif
