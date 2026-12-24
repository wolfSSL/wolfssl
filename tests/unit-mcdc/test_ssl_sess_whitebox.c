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

#include <wolfssl/wolfcrypt/wc_port.h>

#if defined(WOLFSSL_PTHREADS) && !defined(WC_RWLOCK_OPS_INLINE) && \
    !defined(SINGLE_THREADED) && !defined(WOLFCRYPT_ONLY) && \
    !defined(NO_TLS) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_CLIENT_CACHE) && \
    !defined(NO_CERTS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    #define WB_SESSION_LOCK_FAILURES
    static int wb_cache_rd_lock(wolfSSL_RwLock* lock);
    static int wb_cache_wr_lock(wolfSSL_RwLock* lock);
    static int wb_client_lock(wolfSSL_Mutex* lock);
    #define wc_LockRwLock_Rd(lock) wb_cache_rd_lock(lock)
    #define wc_LockRwLock_Wr(lock) wb_cache_wr_lock(lock)
    #define wc_LockMutex(lock) wb_client_lock(lock)
#endif
#include <src/ssl.c>
#ifdef WB_SESSION_LOCK_FAILURES
    #undef wc_LockRwLock_Rd
    #undef wc_LockRwLock_Wr
    #undef wc_LockMutex
#endif
#include "mcdc_fault_alloc.h"

#include <stdio.h>
#include <string.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(NO_SESSION_CACHE) \
    && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_CLIENT_CACHE) \
    && !defined(NO_CERTS)

static int g_checks;

#ifdef WB_SESSION_LOCK_FAILURES
static int wb_fail_read_lock;
static int wb_fail_write_lock;
static int wb_fail_client_lock;

static int wb_cache_rd_lock(wolfSSL_RwLock* lock)
{
    if (wb_fail_read_lock)
        return BAD_MUTEX_E;
    return wc_LockRwLock_Rd(lock);
}

static int wb_cache_wr_lock(wolfSSL_RwLock* lock)
{
    if (wb_fail_write_lock) {
        wb_fail_write_lock = 0;
        return BAD_MUTEX_E;
    }
    return wc_LockRwLock_Wr(lock);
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
#ifdef HAVE_EX_DATA
    /* The internal cache owns the ex_data: fetching adds no second owner. */
    cache.session->side = WOLFSSL_CLIENT_END;
    cache.session->sessionIDSz = ID_LEN;
    (void)wolfSSL_SESSION_set_ex_data(cache.session, 0, &cache);
    if (AddSessionToCache(ctx, cache.session, cache.session->sessionID, ID_LEN,
            NULL, WOLFSSL_CLIENT_END, 0, NULL) != 0)
        goto done;
#endif
    if (GetSessionFromCache(ssl, output, 0) != WOLFSSL_SUCCESS ||
            cache.lookups != 1)
        goto done;
#ifdef HAVE_EX_DATA
    if (cache.session->ownExData || output->ownExData)
        goto done;
    /* Nor does one stored without its ex_data, which then has the cached. */
    XMEMSET(&cache.session->ex_data, 0, sizeof(cache.session->ex_data));
    cache.session->ownExData = 1;
    if (GetSessionFromCache(ssl, output, 0) != WOLFSSL_SUCCESS ||
            wolfSSL_SESSION_get_ex_data(output, 0) != &cache ||
            wolfSSL_SSL_CTX_remove_session(ctx, cache.session) != 1)
        goto done;
    cache.lookups--;
#endif

    cache.session->version = MakeTLSv1_3();
    if (GetSessionFromCache(ssl, output, 0) !=
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE) ||
            cache.lookups != 2)
        goto done;
    ssl->version = MakeTLSv1_3();
    ssl->options.haveSessionId = 0;
    ssl->session->haveAltSessionID = 1;
    cache.session->haveAltSessionID = 1;
#ifdef HAVE_EX_DATA
    /* One that the internal cache does not have comes with its ex_data. */
    (void)wolfSSL_SESSION_set_ex_data(cache.session, 0, &cache);
#endif
    if (GetSessionFromCache(ssl, output, 0) != WOLFSSL_SUCCESS ||
            cache.lookups != 3)
        goto done;
#ifdef HAVE_EX_DATA
    if (wolfSSL_SESSION_get_ex_data(output, 0) != &cache)
        goto done;
#endif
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
    }
    ssl->options.side = WOLFSSL_SERVER_END;
    if (wolfSSL_SetSession(ssl, cached) != WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        goto done;
    ssl->options.side = WOLFSSL_NEITHER_END;
    if (wolfSSL_SetSession(ssl, cached) != WOLFSSL_SUCCESS ||
        !ssl->options.resuming)
        goto done;
    ssl->options.side = WOLFSSL_CLIENT_END;
    if (wolfSSL_SetSession(ssl, ssl->session) != WOLFSSL_SUCCESS ||
        !ssl->options.resuming)
        goto done;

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
        int ret;
        wb_fail_write_lock = 1;
        ret = GetSessionFromCache(ssl, ssl->session, 0);
        wb_fail_write_lock = 0;
        if (ret != WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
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

#if defined(HAVE_EX_DATA_CRYPTO) && !defined(NO_CLIENT_CACHE) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
#define WB_CLIENT_CACHE_SOURCE
#if defined(PERSIST_SESSION_CACHE) && !defined(SESSION_CACHE_DYNAMIC_MEM)
#define WB_CLIENT_CACHE_WIPE
#endif
#define WB_NEED(cond) do { if (!(cond)) { \
    printf("ssl_sess white-box: client cache, line %d\n", __LINE__); \
    return 1; } } while (0)

static int wb_frees, wb_copies, wb_tag;
static ClientSession* wb_entry;

/* Index 0 can only be freed, index 1 is counted when set, copied and freed. */
static void wb_free(void* p, void* ptr, WOLFSSL_CRYPTO_EX_DATA* a,
        int idx, long argValue, void* arg)
{
    (void)p; (void)ptr; (void)argValue;
    if (wolfSSL_CRYPTO_get_ex_data(a, idx) != NULL)
        *(int*)arg += (idx == 0) ? 1 : -1;
}

static int wb_copy(WOLFSSL_CRYPTO_EX_DATA* out,
    const WOLFSSL_CRYPTO_EX_DATA* in, void* ptr, int idx, long argl, void* argp)
{
    (void)out; (void)in; (void)idx; (void)argl;
    *(int*)argp += (*(void**)ptr != NULL);
    return 1;
}

#define wb_set(session, data) (wolfSSL_SESSION_set_ex_data(session, 0, data))
#define wb_get(session)       (wolfSSL_SESSION_get_ex_data(session, 0))
#define wb_get_copied(sess)   (wolfSSL_SESSION_get_ex_data(sess, 1))
#define wb_held(entry)        ((entry)->ex_data.ex_data[0])
#define wb_del(session)       (wolfSSL_SSL_CTX_remove_session(ctx, session))
#define wb_add(session)       (wb_client_add(ctx, session))
#define wb_load(session, tag) (wb_client_load(ctx, ssl, session, tag))
#define wb_from(entry)        (SessionCameFrom(ssl->session, entry))
#define wb_declined()         (wolfssl_local_SessionDeclined(ssl) == 0)

static int wb_client_add(WOLFSSL_CTX* ctx, WOLFSSL_SESSION* session)
{
    wb_entry = NULL;
    return AddSessionToCache(ctx, session, session->sessionID, ID_LEN, NULL,
        WOLFSSL_CLIENT_END, 0, &wb_entry) == 0;
}

/* Caches the session with data and loads it into ssl. Returns the entry. */
static WOLFSSL_SESSION* wb_client_load(WOLFSSL_CTX* ctx, WOLFSSL* ssl,
        WOLFSSL_SESSION* session, void* data)
{
    if (!wb_set(session, data) || !wb_add(session) || wolfSSL_SetServerID(
            ssl, session->serverID, session->idLen, 0) != WOLFSSL_SUCCESS)
        return NULL;
    return wolfSSL_GetSessionClient(ssl, session->serverID, session->idLen);
}

/* A loaded session added back continues its entry until that is rewritten. */
static int wb_client_source(WOLFSSL_CTX* ctx, WOLFSSL* ssl, WOLFSSL_SESSION** s)
{
    WOLFSSL_SESSION *cached, *held;

    WB_NEED((cached = wb_load(s[0], &wb_tag)) != NULL);
    /* A server resuming a ticket, again after a retry, shares the ex_data. */
    WB_NEED(wolfSSL_DupSession(cached, ssl->session, 1) == 1);
    WB_NEED(wolfSSL_DupSession(cached, ssl->session, 1) == 1 && !wb_frees);
    WB_NEED(!ssl->session->ownExData && wb_get(ssl->session) == &wb_tag);
    WB_NEED(wolfSSL_SetSession(ssl, cached) == 1);
    /* A copy has what a callback copied, not what it can only free. */
    WB_NEED(ssl->session->ownExData && wb_get(ssl->session) == NULL);
    WB_NEED(wb_get_copied(ssl->session) == &wb_tag && wb_from(cached));
    WB_NEED(wolfSSL_SESSION_set_ex_data(s[0], 2, ssl) == WOLFSSL_SUCCESS);
    WB_NEED((held = wolfSSL_SESSION_dup(s[0])) != NULL && held->ownExData);
    WB_NEED(wb_get(held) == &wb_tag && wb_get_copied(held) == &wb_tag);
    WB_NEED(wolfSSL_SESSION_get_ex_data(held, 2) == ssl && wb_set(held, NULL));
    wolfSSL_SESSION_free(held);
#ifdef WB_SESSION_LOCK_FAILURES
    /* Without the lock there is no copy, and no add under a new ID. */
    wb_fail_read_lock = 1;
    held = wolfSSL_SESSION_dup(s[0]);
    wb_fail_read_lock = 0;
    wb_fail_write_lock = 1;
    s[0]->sessionID[0] ^= 1;
    WB_NEED(held == NULL && !wb_add(s[0]));
    s[0]->sessionID[0] ^= 1;
#endif
    /* A copy for the connection keeps the ID a client made up for a ticket. */
    held = ssl->session;
    XMEMCPY(held->altSessionID, held->sessionID, ID_LEN);
    held->haveAltSessionID = 1;
    WB_NEED(wolfSSL_SESSION_up_ref(held) == 1 && HaveUniqueSessionObj(ssl));
    wolfSSL_SESSION_free(held);
    WB_NEED(ssl->session->haveAltSessionID);
    ssl->session->haveAltSessionID = 0;
    XMEMSET(ssl->session->masterSecret, 0x62, SECRET_LEN);
    WB_NEED(wb_add(ssl->session) && !wb_frees && wb_held(cached) == &wb_tag);
    ssl->session->cacheGen++;
    XMEMSET(ssl->session->masterSecret, 0x63, SECRET_LEN);
    WB_NEED(wb_add(ssl->session) && wb_frees == 1 && !wb_held(cached));
#ifndef SESSION_CACHE_DYNAMIC_MEM
    /* A removed entry can still be loaded, without the ex_data given back. */
    WB_NEED(wb_set(ssl->session, &wb_tag) && wb_del(ssl->session) == 1);
    WB_NEED(wolfSSL_GetSessionClient(ssl, s[0]->serverID, 8) == cached &&
        !wb_held(cached));
#endif
    return 0;
}

#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
static void wb_client_hook(void* data)
{
    wb_frees += (data != NULL);
}
#define wb_set_hook(session, idx, data) \
    (wolfSSL_SESSION_set_ex_data_with_cleanup(session, idx, data, \
        wb_client_hook) == WOLFSSL_SUCCESS)
#endif

/* New IDs, copies, declined sessions and an entry pushed out of its row. */
static int wb_client_moved(WOLFSSL_CTX* ctx, WOLFSSL* ssl, WOLFSSL_SESSION** s)
{
    WOLFSSL_SESSION* cached = wb_load(s[0], NULL);
    SessionRow* sessRow;
    word32 row;
    int slot, error = 0, tries = 0;

    WB_NEED(cached != NULL && wb_set(s[0], &wb_tag));
    XMEMSET(ssl->session->sessionID, 0x4e, ID_LEN);
    WB_NEED(wb_add(ssl->session) && wb_get(ssl->session) == NULL);
    WB_NEED(wolfSSL_SetSession(ssl, cached) == 1 && ssl->session->ownExData);
    WB_NEED(wb_get(s[0]) == &wb_tag);
    XMEMSET(s[0]->sessionID, 0x51, ID_LEN);
    row = SessionCacheRow(s[0]->sessionID, WOLFSSL_CLIENT_END, &error);
    sessRow = &SessionCache[row];
    slot = sessRow->nextIdx;
    WB_NEED(wb_add(s[0]) && cached->ex_data.ex_data[0] == NULL);
    WB_NEED(error == 0 && wb_get(s[0]) == &wb_tag);
    /* A pointer to what moved on does not get back into the old entry. */
    s[2]->ownExData = 0;
    wb_copies--;
    XMEMCPY(s[2]->masterSecret, cached->masterSecret, SECRET_LEN);
    WB_NEED(wb_add(s[2]) && cached->ex_data.ex_data[1] == NULL);
    s[2]->masterSecret[0] ^= 1;
    s[2]->cacheRow = INVALID_SESSION_ROW;
    s[2]->ex_data.ex_data[1] = &wb_tag;
    WB_NEED(wb_add(s[2]) && cached->ex_data.ex_data[1] == NULL);
    WB_NEED(wb_set(s[1], ssl) && wolfSSL_SetSession(ssl, s[1]) == 1);
    WB_NEED(wb_declined() && ssl->session != s[1] && wb_get(s[1]) == ssl);
    WB_NEED(wb_frees == 0 && wolfSSL_SetSession(ssl, s[0]) == 1);
    wolfSSL_SESSION_free(s[0]);
    s[0] = NULL;
    WB_NEED(wb_declined() && wb_get(ssl->session) == NULL);
    WB_NEED(ssl->session->cacheRow == INVALID_SESSION_ROW);
    WB_NEED(wb_set(ssl->session, ssl) && wb_declined() && wb_frees == 1);
#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
    /* What has a cleanup routine stays until the session is freed. */
    WB_NEED(wb_set_hook(ssl->session, 0, ssl) && wb_declined());
    WB_NEED(wb_get(ssl->session) == ssl && wb_frees == 1);
#endif
    /* Another ID of that row, put where the entry with the ex_data is. */
    sessRow->nextIdx = slot;
    do {
        XMEMCPY(s[1]->sessionID, &tries, sizeof(tries));
    } while (SessionCacheRow(s[1]->sessionID, WOLFSSL_CLIENT_END, &error) !=
            row && ++tries < 1000000);
    WB_NEED(tries < 1000000 && wb_set(s[1], &wb_tag) && wb_add(s[1]));
    WB_NEED(wb_frees == 2 && wb_get(s[1]) == &wb_tag);
    return 0;
}

/* What another session cached under the same ID holds is left alone. */
static int wb_client_clash(WOLFSSL_CTX* ctx, WOLFSSL* ssl, WOLFSSL_SESSION** s)
{
    int data[3];

    WB_NEED(wb_load(s[0], &data[0]) && wb_get(s[0]) == &data[0]);
    /* The other session takes the entry, which lets go of the first's. */
    XMEMSET(s[1]->masterSecret, 0, SECRET_LEN);
    WB_NEED(wb_set(s[1], &data[1]) && wb_add(s[1]) && wb_frees == 1);
    WB_NEED(wb_get(s[0]) == NULL && wb_set(s[0], &data[0]));
    WB_NEED(wb_get(s[1]) == &data[1] && wb_del(s[0]) == 0);
    WB_NEED(wb_get(s[0]) == &data[0] && wb_get(s[1]) == &data[1]);
    /* The third has a reference of its own to what the entry holds. */
    WB_NEED(wb_set(s[2], &data[1]) && wb_add(s[2]));
    WB_NEED(wb_frees == 2 && wb_get(s[2]) == &data[1] && wb_del(s[1]) == 0);
    s[1]->cacheRow = INVALID_SESSION_ROW;
    WB_NEED(!s[1]->ownExData && wb_del(s[1]) == 1 && !s[1]->ownExData);
    WB_NEED(wb_add(s[2]) && wb_set(s[1], &data[2]) && wb_del(s[1]) == 1);
    WB_NEED(wb_frees == 3 && wb_get(s[1]) == &data[2] && wb_del(s[2]) == 0);
#ifdef HAVE_EX_DATA_CLEANUP_HOOKS
    /* What has a cleanup routine stays with the session that runs it. */
    WB_NEED(wb_add(s[0]) && wb_set_hook(s[0], 0, &data[0]));
    WB_NEED(wb_add(s[1]) && wb_frees == 4);
    WB_NEED(wb_get(s[0]) == &data[0] && wb_set(s[0], NULL) && wb_frees == 5);
    /* Making a copy of the data does not run the routine for the source. */
    wb_copies++;
    WB_NEED(wb_set_hook(s[0], 1, &wb_tag));
    wolfSSL_SESSION_free(s[2]);
    WB_NEED((s[2] = wolfSSL_SESSION_dup(s[0])) != NULL && wb_frees == 5);
#endif
    return 0;
}

static void wb_remove_cb(WOLFSSL_CTX* ctx, WOLFSSL_SESSION* session)
{
    WOLFSSL_SESSION* copy = wolfSSL_SESSION_dup(session); /* row is locked */

    (void)ctx;
    wb_frees += (copy != NULL) & (session->ex_data.ex_data[0] != NULL);
    wolfSSL_SESSION_free(copy);
}

/* A remove callback is told of the ex_data once, also of another context. */
static int wb_client_remove(WOLFSSL_CTX* ctx, WOLFSSL* ssl, WOLFSSL_SESSION** s)
{
    WOLFSSL_SESSION* cached;
    int i;

    wolfSSL_CTX_sess_set_remove_cb(ctx, wb_remove_cb);
    WB_NEED((cached = wb_load(s[0], &wb_tag)) != NULL);
    XMEMSET(s[0]->sessionID, 0x52, ID_LEN);
    WB_NEED(wb_add(s[0]));
    EvictSessionFromCache(cached);
    WB_NEED(wb_frees == 0);
    s[0]->masterSecret[0] ^= 1;
    s[0]->cacheGen++;
    WB_NEED(wb_add(s[0]) && wb_frees == 1);
    WB_NEED(wb_set(s[0], &wb_tag) && wb_del(s[0]) == 1 && wb_frees == 2);
    for (i = 1; i < 3; i++) {
        wolfSSL_CTX_sess_set_remove_cb(ctx, wb_remove_cb);
        WB_NEED((cached = wb_load(s[i], &wb_tag)) != NULL);
        if (i == 1)
            EvictSessionFromCache(cached);
        wolfSSL_CTX_sess_set_remove_cb(ctx, NULL);
        s[i]->sessionID[0] ^= 1;
        WB_NEED(wb_add(s[i]) && wb_get(s[i]) == NULL && wb_frees == 3);
    }
    return 0;
}

static int wb_client_stamp(WOLFSSL_CTX* ctx, WOLFSSL* ssl, WOLFSSL_SESSION** s)
{
    WOLFSSL_SESSION* cached = wb_load(s[0], NULL);
    SessionRow* sessRow;
    word32 rowGen;
#ifdef WB_CLIENT_CACHE_WIPE
    int sz = wolfSSL_get_session_cache_memsize();
    SessionRow* saved;
    byte* mem;
#endif

    WB_NEED(cached != NULL);
    sessRow = &SessionCache[cached->cacheRow];
#ifdef WB_CLIENT_CACHE_WIPE
    /* A restored entry with the same generation is not the one loaded. */
    mem = (byte*)XMALLOC((size_t)sz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WB_NEED(mem != NULL && wolfSSL_memsave_session_cache(mem, sz) == 1);
    /* A restore that fails, on a bad row, does not restart the count. */
    saved = (SessionRow*)(mem + sizeof(cache_header_t));
    saved->nextIdx -= SESSIONS_PER_ROW;
    sessRow->restores = 5;
    WB_NEED(wolfSSL_memrestore_session_cache(mem, sz) != WOLFSSL_SUCCESS);
    saved->nextIdx += SESSIONS_PER_ROW;
    WB_NEED(wolfSSL_memrestore_session_cache(mem, sz) == WOLFSSL_SUCCESS);
    XFREE(mem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WB_NEED(sessRow->restores > 5);
    WB_NEED(ssl->session->cacheGen == cached->cacheGen && !wb_from(cached));
    WB_NEED(wolfSSL_SetSession(ssl, cached) == 1 && wb_from(cached));
    /* The restore count stays on its last value, which matches nothing. */
    sessRow->restores = WOLFSSL_MAX_32BIT;
    WB_NEED(SessionSanityPointerSet(cached->cacheRow) == 0);
    WB_NEED(sessRow->restores == WOLFSSL_MAX_32BIT);
    WB_NEED(wolfSSL_SetSession(ssl, cached) == 1 && !wb_from(cached));
    sessRow->restores = 0;
#endif
    WB_NEED(wb_del(s[0]) == 1);
    /* A row out of generations names no entry, by stamp or cache handle. */
    rowGen = sessRow->cacheGen;
    sessRow->cacheGen = WOLFSSL_MAX_32BIT - 1;
    WB_NEED(wb_add(s[0]) && s[0]->cacheGen == WOLFSSL_MAX_32BIT && wb_entry);
#ifndef NO_SESSION_CACHE_REF
    WB_NEED(ClientSessionToSession((WOLFSSL_SESSION*)wb_entry) == NULL);
#endif
    s[0]->masterSecret[0] ^= 1;
    WB_NEED(wb_del(s[0]) == 0);
    s[0]->masterSecret[0] ^= 1;
    WB_NEED(wb_del(s[0]) == 1);
    s[0]->masterSecret[0] ^= 1;
    WB_NEED(wb_add(s[0]) && sessRow->cacheGen == WOLFSSL_MAX_32BIT);
    sessRow->cacheGen = rowGen;
    return 0;
}

#if defined(HAVE_SESSION_TICKET) && !defined(MCDC_FA_UNAVAILABLE)
#define WB_CLIENT_CACHE_TICKET
/* A load that fails late leaves the ex_data pointers it took to the entry. */
static int wb_client_ticket(WOLFSSL_CTX* ctx, WOLFSSL* ssl, WOLFSSL_SESSION** s)
{
    byte ticket[SESSION_TICKET_STATIC_LEN + 1]; /* so it is allocated */
    WOLFSSL_SESSION* cached;
    int loaded;

    XMEMSET(ticket, 0x5a, sizeof(ticket));
    WB_NEED(SetSessionTicket(s[0], ticket, sizeof(ticket)) == 0);
    WB_NEED(wb_set(s[0], &wb_tag) && wb_add(s[0]));
    cached = wolfSSL_GetSessionClient(ssl, s[0]->serverID, s[0]->idLen);
    WB_NEED(cached != NULL);
    mcdc_fa_install();
    mcdc_fa_arm(1);
    loaded = wolfSSL_SetSession(ssl, cached);
    mcdc_fa_disarm();
    mcdc_fa_restore();
    WB_NEED(loaded != 1 && !wb_get(ssl->session) && wb_get(s[0]) == &wb_tag);
    return 0;
}
#endif

/* Three sessions with one ID. What index 1 had must be freed by the end. */
static int wb_client_run(WOLFSSL_CTX* ctx, byte id,
    int (*test)(WOLFSSL_CTX*, WOLFSSL*, WOLFSSL_SESSION**))
{
    WOLFSSL* ssl;
    WOLFSSL_SESSION* s[3];
    int failed = 0, i, idSz;

    for (idSz = 1; idSz <= ID_LEN; idSz += ID_LEN - 1) {
        WB_NEED((ssl = wolfSSL_new(ctx)) != NULL);
        wb_frees = 0;
        wb_copies = 3;
        for (i = 0; i < 3; i++) {
            WB_NEED((s[i] = wolfSSL_SESSION_new()) != NULL);
            XMEMSET(s[i]->masterSecret, id + 0x20 + i, SECRET_LEN);
            XMEMSET(s[i]->sessionID, id, idSz);
            XMEMSET(s[i]->serverID, id, 8);
            s[i]->sessionIDSz = (byte)idSz;
            s[i]->idLen = 8;
            s[i]->version = MakeTLSv1_2();
            s[i]->bornOn = LowResTimer();
            s[i]->timeout = 3600;
            s[i]->side = WOLFSSL_CLIENT_END;
            s[i]->isSetup = 1;
            s[i]->ex_data.ex_data[1] = &wb_tag;
        }
        failed |= test(ctx, ssl, s);
        for (i = 0; i < 3; i++) {
            (void)wolfSSL_SSL_CTX_remove_session(ctx, s[i]);
            wolfSSL_SESSION_free(s[i]);
        }
        wolfSSL_free(ssl);
#ifdef WB_CLIENT_CACHE_WIPE
        WB_NEED(WipeSessionCache() == 0);
        WB_NEED(crypto_ex_cb_ctx_session == NULL || wb_copies == 0);
#endif
    }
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

    /* The version is chosen at connect, not here. */
    if (wolfSSL_SetSession(ssl, sess) != WOLFSSL_SUCCESS ||
            ssl->version.minor != TLSv1_2_MINOR || !ssl->options.resuming)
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
    wolfSSL_free(ssl);
    return failed;
}

static int wb_version_cipher_list(WOLFSSL_CTX* ctx)
{
    WOLFSSL* ssl = wolfSSL_new(ctx);
    int failed = 1;

    if (ssl == NULL)
        return 1;
    if (wolfSSL_SetVersion(ssl, WOLFSSL_TLSV1_3) != WOLFSSL_SUCCESS ||
        wolfSSL_set_cipher_list(ssl, "TLS13-AES128-GCM-SHA256") !=
            WOLFSSL_SUCCESS || ssl->suites->suiteSz != 2)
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

    failed |= wb_filter_suites();
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_LEANPSK)
    failed |= wb_minimum_versions(ctx);
#endif
#if defined(BUILD_TLS_AES_128_GCM_SHA256) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(WOLFSSL_LEANPSK)
    failed |= wb_negotiation_defaults(ctx);
    failed |= wb_version_cipher_list(ctx);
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

        ret = TlsSessionCacheGetAndLock(id, ID_LEN, &s, &lockedRow, 1,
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

        ret2 = TlsSessionCacheGetAndLock(id, ID_LEN, &s2, &lockedRow2, 1,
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
#ifdef WB_CLIENT_CACHE_SOURCE
    crypto_ex_cb_free(crypto_ex_cb_ctx_session);
    crypto_ex_cb_ctx_session = NULL;
    (void)wolfSSL_SESSION_get_ex_new_index(0, &wb_frees, NULL, NULL, wb_free);
    (void)wolfSSL_SESSION_get_ex_new_index(0, &wb_copies, NULL,
        wb_copy, wb_free);
    failed |= wb_client_run(ctx, 0x4a, wb_client_source);
    failed |= wb_client_run(ctx, 0x4d, wb_client_moved);
    failed |= wb_client_run(ctx, 0x4b, wb_client_clash);
    failed |= wb_client_run(ctx, 0x4c, wb_client_stamp);
#ifdef WB_CLIENT_CACHE_TICKET
    failed |= wb_client_run(ctx, 0x4f, wb_client_ticket);
#endif
    crypto_ex_cb_free(crypto_ex_cb_ctx_session);
    crypto_ex_cb_ctx_session = NULL;
    failed |= wb_client_run(ctx, 0x50, wb_client_remove);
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
    return failed;
}

#else

int main(void)
{
    printf("ssl_sess white-box: skipped (needs the session and client caches)\n");
    return 0;
}

#endif
