/* test_internal_eddsa_whitebox.c -- MC/DC white-box driver for the
 * file-static EdDSA_Update message-cache allocation guard in src/internal.c
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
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

/* WHY A WHITE-BOX.
 *
 * EdDSA_Update()'s cache-growth guard is
 *     if ((ret == 0) && (ssl->hsHashes->messages != NULL))
 * `ret` is 0 unless the growth allocation just above it failed, and a real
 * client-auth handshake never sees that allocation fail, so `ret == 0` is
 * pinned true across the whole real corpus -- the operand this driver targets
 * never gets to flip there. (The other operand, hsHashes->messages != NULL,
 * already gets both values across a real cached handshake, as successive
 * updates append to a buffer that starts NULL -- that is why only one operand
 * is a gap here.)
 *
 * The only way to make the allocation fail on demand, without a real
 * out-of-memory condition, is mcdc_fault_alloc.h's counted allocator mock:
 * arm it for exactly the one XMALLOC inside this call, so this call's
 * allocation fails while everything the driver itself allocates around it
 * (the fixture's own buffers) does not.
 *
 * MC/DC's independence pair has to be demonstrated inside ONE binary's own
 * execution trace -- the campaign's union is a logical OR of per-binary
 * covered bits, not a merge of raw traces -- so both the failing and the
 * succeeding vector are produced by THIS driver.
 *
 * Rules, as for the sibling drivers:
 *   - options.h FIRST, or the smoke build compiles this with the feature
 *     macros undefined and it silently becomes a no-op that still exits 0.
 *   - The target carries the SAME preprocessor guard that encloses it in
 *     internal.c.
 */

#include <wolfssl/options.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SHA256) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    #include <wolfssl/wolfcrypt/sha256.h>
    static int wb_sha256_copy(wc_Sha256* source, wc_Sha256* destination);
    #define wc_Sha256Copy(source, destination) \
        wb_sha256_copy((source), (destination))
#endif
#include <src/internal.c>
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SHA256) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    #undef wc_Sha256Copy
    #include <wolfssl/wolfcrypt/error-crypt.h>
    static int wb_copy_failed;
    static int wb_sha256_copy(wc_Sha256* source, wc_Sha256* destination)
    {
        if (wb_copy_failed)
            return WC_HW_E;
        return wc_Sha256Copy(source, destination);
    }
#endif

#include "mcdc_fault_alloc.h"

#include <stdio.h>
#include <string.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12)

#ifndef NO_TLS
#if !defined(WOLFSSL_NO_CLIENT_AUTH) && \
               ((defined(WOLFSSL_SM2) && defined(WOLFSSL_SM3)) || \
                (defined(HAVE_ED25519) && !defined(NO_ED25519_CLIENT_AUTH)) || \
                (defined(HAVE_ED448) && !defined(NO_ED448_CLIENT_AUTH)))

static int g_calls;

static void wb_eddsa_update(void)
{
    WOLFSSL   ssl;
    HS_Hashes hashes;
    byte      old_msgs1[4];
    byte      old_msgs2[4];
    byte*     prepped;
    static const byte data[4] = { 0xAA, 0xBB, 0xCC, 0xDD };

    XMEMSET(&ssl, 0, sizeof(ssl));
    ssl.heap = NULL;
    ssl.options.cacheMessages = 1;

    mcdc_fa_install();

    /* operand false: the growth allocation for this call fails, so ret !=
     * 0 and the guard short-circuits on its first operand. hsHashes->
     * messages is left untouched (still old_msgs1, which this driver owns
     * and frees itself -- the function never reached the free-the-old-
     * buffer step). */
    XMEMSET(&hashes, 0, sizeof(hashes));
    XMEMCPY(old_msgs1, data, sizeof(old_msgs1));
    prepped = (byte*)XMALLOC(sizeof(old_msgs1), NULL, DYNAMIC_TYPE_HASHES);
    if (prepped != NULL) {
        XMEMCPY(prepped, old_msgs1, sizeof(old_msgs1));
        hashes.messages = prepped;
        hashes.length   = (int)sizeof(old_msgs1);
        ssl.hsHashes = &hashes;

        mcdc_fa_arm_only(1);   /* the one XMALLOC inside EdDSA_Update */
        (void)EdDSA_Update(&ssl, data, (int)sizeof(data));
        mcdc_fa_disarm();
        g_calls++;

        XFREE(hashes.messages, NULL, DYNAMIC_TYPE_HASHES);
        hashes.messages = NULL;
    }

    /* operand true: the same call, unarmed. The allocation succeeds, the
     * old buffer is freed BY THE FUNCTION and replaced, and the driver
     * frees the new one afterward. */
    XMEMSET(&hashes, 0, sizeof(hashes));
    XMEMCPY(old_msgs2, data, sizeof(old_msgs2));
    prepped = (byte*)XMALLOC(sizeof(old_msgs2), NULL, DYNAMIC_TYPE_HASHES);
    if (prepped != NULL) {
        XMEMCPY(prepped, old_msgs2, sizeof(old_msgs2));
        hashes.messages = prepped;
        hashes.length   = (int)sizeof(old_msgs2);
        ssl.hsHashes = &hashes;

        (void)EdDSA_Update(&ssl, data, (int)sizeof(data));
        g_calls++;

        /* the function replaced hashes.messages with a freshly grown
         * buffer (old length + sizeof(data)); that is what needs freeing
         * now, not "prepped" (which the function already freed). */
        XFREE(hashes.messages, NULL, DYNAMIC_TYPE_HASHES);
        hashes.messages = NULL;
    }

    mcdc_fa_restore();
    ssl.hsHashes = NULL;
}

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_eddsa_update_bounds(void)
{
    static const byte data = 0xAA;
    WOLFSSL ssl;
    HS_Hashes hashes;
    int failed = 0;

    XMEMSET(&ssl, 0, sizeof(ssl));
    XMEMSET(&hashes, 0, sizeof(hashes));
    ssl.hsHashes = &hashes;
    if (EdDSA_Update(&ssl, &data, 1) != 0 || hashes.messages != NULL)
        failed = 1;

    ssl.options.cacheMessages = 1;
    if (EdDSA_Update(&ssl, &data, -1) != WC_NO_ERR_TRACE(BUFFER_ERROR))
        failed = 1;
    hashes.length = -1;
    if (EdDSA_Update(&ssl, &data, 1) != WC_NO_ERR_TRACE(BUFFER_ERROR))
        failed = 1;
    hashes.length = INT_MAX;
    if (EdDSA_Update(&ssl, &data, 1) != WC_NO_ERR_TRACE(BUFFER_ERROR))
        failed = 1;
    if (hashes.messages != NULL)
        failed = 1;
    return failed;
}
#endif

#if !defined(NO_SHA256) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(MCDC_FA_UNAVAILABLE) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_transcript_copy(void)
{
    static const byte transcript[] = { 1, 2, 3, 4 };
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    WOLFSSL* ssl = ctx != NULL ? wolfSSL_new(ctx) : NULL;
    HS_Hashes* duplicate = NULL;
    byte sourceHash[WC_SHA256_DIGEST_SIZE];
    byte duplicateHash[WC_SHA256_DIGEST_SIZE];
    int failed = 1;
    int ret;

    if (ssl == NULL)
        goto done;
    if (ssl->hsHashes == NULL && InitHandshakeHashes(ssl) != 0)
        goto done;
    if (InitHandshakeHashesAndCopy(NULL, ssl->hsHashes, &duplicate) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        InitHandshakeHashesAndCopy(ssl, NULL, &duplicate) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        InitHandshakeHashesAndCopy(ssl, ssl->hsHashes, NULL) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        goto done;

    ssl->options.cacheMessages = 1;
    if (wc_Sha256Update(&ssl->hsHashes->hashSha256, transcript,
            sizeof(transcript)) != 0 ||
        InitHandshakeHashesAndCopy(ssl, ssl->hsHashes, &duplicate) != 0 ||
        EdDSA_Update(ssl, transcript, sizeof(transcript)) != 0 ||
        InitHandshakeHashesAndCopy(ssl, ssl->hsHashes, &duplicate) != 0)
        goto done;

    if (duplicate->messages == ssl->hsHashes->messages ||
        duplicate->length != sizeof(transcript) ||
        XMEMCMP(duplicate->messages, transcript, sizeof(transcript)) != 0 ||
        wc_Sha256GetHash(&ssl->hsHashes->hashSha256, sourceHash) != 0 ||
        wc_Sha256GetHash(&duplicate->hashSha256, duplicateHash) != 0 ||
        XMEMCMP(sourceHash, duplicateHash, sizeof(sourceHash)) != 0)
        goto done;

    wb_copy_failed = 1;
    ret = InitHandshakeHashesAndCopy(ssl, ssl->hsHashes, &duplicate);
    wb_copy_failed = 0;
    if (ret != WC_NO_ERR_TRACE(WC_HW_E) || duplicate == NULL ||
        duplicate->messages != NULL)
        goto done;

    mcdc_fa_install();
    mcdc_fa_arm_only(1);
    ret = InitHandshakeHashesAndCopy(ssl, ssl->hsHashes, &duplicate);
    mcdc_fa_restore();
    if (ret != WC_NO_ERR_TRACE(MEMORY_E) || duplicate != NULL)
        goto done;

    failed = 0;

done:
    if (ssl != NULL)
        Free_HS_Hashes(duplicate, ssl->heap);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

#endif /* !WOLFSSL_NO_CLIENT_AUTH && (SM2 || ED25519 || ED448) */
#endif /* !NO_TLS */

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && !defined(NO_CERTS) && \
    ((defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_IMPORT)) || \
     (defined(HAVE_ED448) && defined(HAVE_ED448_KEY_IMPORT)))
#define WB_ED_PUBKEY
/* A missing certificate buffer is reported only when a signing key
 * exists and still needs its public component. */
static int wb_eddsa_public_key(void)
{
    static WOLFSSL ssl;
    static DerBuffer cert;
    ssl.buffers.certificate = &cert;

#if defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_IMPORT)
    {
        static ed25519_key key;
        if (Ed25519CheckPubKey(&ssl) != 0)
            return 1;
        ssl.hsKey = &key;
        if (Ed25519CheckPubKey(&ssl) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
            return 1;
        key.pubKeySet = 1;
        if (Ed25519CheckPubKey(&ssl) != 0)
            return 1;
        ssl.hsKey = NULL;
    }
#endif
#if defined(HAVE_ED448) && defined(HAVE_ED448_KEY_IMPORT)
    {
        static ed448_key key;
        if (Ed448CheckPubKey(&ssl) != 0)
            return 1;
        ssl.hsKey = &key;
        if (Ed448CheckPubKey(&ssl) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
            return 1;
        key.pubKeySet = 1;
        if (Ed448CheckPubKey(&ssl) != 0)
            return 1;
        ssl.hsKey = NULL;
    }
#endif
    return 0;
}
#endif

/* ---------------------------------------------------------------------- main */

int main(void)
{
    int failed = 0;
    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        printf("internal EdDSA white-box: wolfSSL_Init failed\n");
        return 0;
    }

#ifdef WB_ED_PUBKEY
    if (wb_eddsa_public_key()) {
        puts("internal EdDSA white-box: public key lookup failed");
        failed = 1;
    }
#endif

#ifndef NO_TLS
#if !defined(WOLFSSL_NO_CLIENT_AUTH) && \
               ((defined(WOLFSSL_SM2) && defined(WOLFSSL_SM3)) || \
                (defined(HAVE_ED25519) && !defined(NO_ED25519_CLIENT_AUTH)) || \
                (defined(HAVE_ED448) && !defined(NO_ED448_CLIENT_AUTH)))
    wb_eddsa_update();
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_eddsa_update_bounds()) {
        puts("internal EdDSA white-box: message cache bounds failed");
        failed = 1;
    }
#endif
#if !defined(NO_SHA256) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(MCDC_FA_UNAVAILABLE) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_transcript_copy()) {
        puts("internal EdDSA white-box: transcript copy failed");
        failed = 1;
    }
#endif
    printf("internal EdDSA white-box: %d static-guard calls\n", g_calls);
#else
    printf("internal EdDSA white-box: skipped (no EdDSA client auth)\n");
#endif
#else
    printf("internal EdDSA white-box: skipped (NO_TLS)\n");
#endif

    wolfSSL_Cleanup();
    return failed;
}

#else

int main(void)
{
    printf("internal EdDSA white-box: skipped (TLS 1.2 not built)\n");
    return 0;
}

#endif
