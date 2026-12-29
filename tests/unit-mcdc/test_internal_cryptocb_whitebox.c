/* test_internal_cryptocb_whitebox.c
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

/* The signature-verify wrappers in internal.c all end in the same guard:
 *
 *     if (ret != 0 || ssl->eccVerifyRes == 0)      EccVerify
 *     ret = (ret != 0 || ssl->eccVerifyRes == 0) ? VERIFY_SIGN_ERROR : 0;
 *                                                  Ed25519Verify, Ed448Verify
 *
 * Two operands, and an ordinary handshake pairs neither. A good signature
 * gives (F,F); a bad one gives... still (F,F) at this line, because a bad
 * signature is not an error -- wc_*_verify_* returns 0 and reports the verdict
 * in eccVerifyRes, which the black-box tests cannot set to 0 without a
 * genuinely forged signature, and cannot make the call itself fail at all.
 * The first operand is true only when the maths breaks: out of memory in the
 * bignum layer, or an offload device that refuses.
 *
 * WOLF_CRYPTO_CB is the supported way to be that device. mcdc_fault_cryptocb.h
 * registers one that answers CRYPTOCB_UNAVAILABLE to everything except the
 * operation a vector selects, so each wrapper can be driven three ways:
 *
 *   device returns an error   -> (T,-)  first operand, second short-circuited
 *   device returns 0, res 0   -> (F,T)  second operand: "verify said no"
 *   device returns 0, res 1   -> (F,F)  the good path
 *
 * The dispatch in wc_ecc_verify_hash / wc_ed25519_verify_msg /
 * wc_ed448_verify_msg happens after the argument checks but before any key
 * material is touched, so these vectors need a key object with a devId and
 * nothing else -- no certificate, no peer, no valid public point. That is the
 * whole reason this is cheap: the device intercepts before the maths.
 *
 * EccMakeKey gets the same treatment for a different guard, and it is the one
 * that did not work -- recorded here because the reason is the useful part.
 * Its
 *
 *     if (ret == 0 && key->dp)
 *
 * looked like the same shape: let a device claim the key was generated without
 * generating anything, and dp should still be NULL. It is not. _ecc_make_key_ex
 * calls wc_ecc_set_curve() before it consults the device, and set_curve either
 * fails -- making ret non-zero -- or assigns dp from the curve table. There is
 * no path through this device callback that returns 0 with dp unset. The TLS
 * EccKeyGenCb runs before software curve selection; the peer-key driver
 * covers both outcomes there.
 *
 * VerifyRsaSign's NULL checks are here too. They are not fault injection --
 * they are a WOLFSSL_LOCAL entry point whose arguments are always non-NULL by
 * construction in the protocol code, so only a direct call reaches them.
 *
 * Rules, as for the sibling drivers:
 *   - options.h FIRST, or the smoke build compiles this with the feature
 *     macros undefined and it silently becomes a no-op that still exits 0.
 *   - The RSA round trips check the signature and verification results.
 */

#include <wolfssl/options.h>

#include "tests/unit-mcdc/mcdc_fault_cryptocb.h"

/* VerifyRsaSign checks the RECOVERED plaintext against the expected one:
 *
 *     if (ret > 0) {
 *         if (ret != (int)plainSz || !out || XMEMCMP(plain, out, plainSz) != 0)
 *
 * A device cannot drive this. RsaPublicDecrypt routes every operation except
 * verify through the callback ("Everything except verify goes to crypto cb"),
 * and the one path that does dispatch feeds its output back through PKCS#1
 * unpadding, so a device that returns anything but a correctly padded block
 * makes ret negative and the guard is never reached at all. Reaching it needs
 * a positive ret with a chosen length and a chosen buffer -- including a NULL
 * buffer, which no real implementation ever produces alongside a positive
 * length, and which is exactly what the middle operand is defending against.
 *
 * So this one uses the #define idiom instead: a white-box that #includes the
 * .c under test can redirect any function that .c calls but does not define.
 * Two levers on one guard, each where it fits. */
/* One condition decides both the redirect and the body that defines what the
 * redirect points at. They were separate once: the #define sat outside the
 * feature guard and the mock inside it, so a build without WOLF_CRYPTO_CB
 * redirected internal.c's calls to a function that had been compiled away.
 * That fails at link, and the smoke harness files a link failure under "not
 * built here" -- indistinguishable from a driver legitimately skipped for its
 * configuration. Keep them on one macro. */
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && defined(WOLF_CRYPTO_CB) && \
    !defined(HAVE_PK_CALLBACKS) && !defined(WOLFSSL_ASYNC_CRYPT)
    #define MCDC_CRYPTOCB_WB
#endif

#if defined(MCDC_CRYPTOCB_WB) && !defined(NO_RSA)
    static int mcdc_rsa_verify_inline(byte* in, word32 inLen, byte** out,
                                      RsaKey* key);
    #define wc_RsaSSL_VerifyInline(a, b, c, d) \
            mcdc_rsa_verify_inline((a), (b), (c), (d))
#endif

#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(WOLFSSL_ASYNC_CRYPT)
#define WB_SESSION_TICKET
#endif

#if defined(WB_SESSION_TICKET) && defined(WOLFSSL_TLS13)
    #define TimeNowInMilliseconds wb_ticket_time_ms
#endif

#include <src/internal.c>
#if defined(MCDC_CRYPTOCB_WB) && !defined(NO_RSA)
    #undef wc_RsaSSL_VerifyInline
#endif

#if defined(WB_SESSION_TICKET) && defined(WOLFSSL_TLS13)
    #undef TimeNowInMilliseconds
    /* Later than the maximum ticket lifetime, even on a freshly booted host. */
    #ifdef WOLFSSL_32BIT_MILLI_TIME
        word32 wb_ticket_time_ms(void)
    #else
        sword64 wb_ticket_time_ms(void)
    #endif
    {
        return 1000000000;
    }
#endif

#include <stdio.h>
#include <string.h>

#ifdef WB_SESSION_TICKET
enum wbTicketReply { WB_TICKET_NORMAL, WB_TICKET_SHORT, WB_TICKET_LONG,
                     WB_TICKET_PLAINTEXT };
static enum wbTicketReply wbTicketReply;

static int wb_ticket_callback(WOLFSSL* ssl, byte* name, byte* iv, byte* mac,
                int enc, byte* ticket, int inLen, int* outLen, void* ctx)
{
    if (wbTicketReply == WB_TICKET_SHORT) {
        *outLen = (int)WOLFSSL_INTERNAL_TICKET_LEN - 1;
        return WOLFSSL_TICKET_RET_OK;
    }
    if (wbTicketReply == WB_TICKET_LONG) {
        (*outLen)++;
        return WOLFSSL_TICKET_RET_OK;
    }
    if (wbTicketReply == WB_TICKET_PLAINTEXT)
        return WOLFSSL_TICKET_RET_OK;
    return DefTicketEncCb(ssl, name, iv, mac, enc, ticket, inLen, outLen, ctx);
}

#if defined(WOLFSSL_TLS13) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
static int wb_ticket_age(WOLFSSL* ssl)
{
    static const struct {
        word32 age, timeout, report;
        int valid;
    } rows[] = {
        { 5, 10, 5, 1 },
        { 5, 1, 5, 0 },
        { TLS13_MAX_TICKET_AGE + 1U, TLS13_MAX_TICKET_AGE + 10U,
          TLS13_MAX_TICKET_AGE + 1U, 0 },
        { 5, 10, 8, 0 },
        { MAX_TICKET_AGE_DIFF + 5U, MAX_TICKET_AGE_DIFF + 10U, 0, 0 }
    };
    InternalTicket it;
    PreSharedKey psk;
    unsigned int i;
    sword64 now = wb_ticket_time_ms();

    XMEMSET(&it, 0, sizeof(it));
    XMEMSET(&psk, 0, sizeof(psk));
    psk.it = &it;
#if defined(WOLFSSL_PSK_ONE_ID) || defined(WOLFSSL_PRIORITIZE_PSK)
    /* These configurations check the connection's enabled suites. */
    if (WOLFSSL_SUITES(ssl) == NULL || WOLFSSL_SUITES(ssl)->suiteSz < SUITE_LEN)
        return 1;
    XMEMCPY(it.suite, WOLFSSL_SUITES(ssl)->suites, SUITE_LEN);
#else
    it.suite[0] = TLS13_BYTE;
    it.suite[1] = TLS_AES_128_GCM_SHA256;
#endif
    c32toa(321, it.ageAdd);
    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        sword64 seen = now - (sword64)rows[i].age * 1000;
        int ret;
#ifdef WOLFSSL_32BIT_MILLI_TIME
        c32toa((word32)seen, it.timestamp);
#else
        c32toa((word32)(seen >> 32), it.timestamp);
        c32toa((word32)seen, it.timestamp + OPAQUE32_LEN);
#endif
        psk.ticketAge = rows[i].report * 1000 + 321;
        ret = DoClientTicketCheck(ssl, &psk, rows[i].timeout, it.suite);
        if (ret != (rows[i].valid ? 0 : WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)))
            return 1;
    }
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_SESSION_ID_CTX)
    {
        const byte id[] = {1, 2};
        int err = WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR);

        /* The last row has a known age. Restore an accurate report before
         * varying only the application context length and bytes. */
        psk.ticketAge = rows[i-1].age * 1000 + 321;
        if (wolfSSL_set_session_id_context(ssl, id, sizeof(id)) !=
                WOLFSSL_SUCCESS)
            return 1;
        if (DoClientTicketCheck(ssl, &psk, rows[i-1].timeout, it.suite) != err)
            return 1;
        it.sessionCtxSz = sizeof(id);
        if (DoClientTicketCheck(ssl, &psk, rows[i-1].timeout, it.suite) != err)
            return 1;
        XMEMCPY(it.sessionCtx, id, sizeof(id));
        if (DoClientTicketCheck(ssl, &psk, rows[i-1].timeout, it.suite) != 0)
            return 1;
    }
#endif
    return 0;
}
#endif

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
/* Compare an uninitialized ticket pointer with a reusable allocation.
 * Replacing the ticket with an empty one releases the dynamic storage. */
static int wb_ticket_storage(void)
{
    static WOLFSSL_SESSION session;
    static byte data[sizeof(session.staticTicket) + 1];
    byte* first;
    int failed = 0;
    word16 len = (word16)sizeof(data);

    if (sizeof(data) > WOLFSSL_MAX_16BIT)
        return 0;
    if (SetSessionTicket(&session, data, len) != 0)
        return 1;
    first = session.ticket;
    data[0] = 1;
    if (first == NULL || first == session.staticTicket ||
            SetSessionTicket(&session, data, len) != 0 ||
            session.ticket != first || session.ticket[0] != 1)
        failed = 1;
    if (SetSessionTicket(&session, NULL, 0) != 0 ||
            session.ticket != session.staticTicket)
        failed = 1;
    return failed;
}
#endif

static int wb_session_tickets(void)
{
    static byte wire[SESSION_TICKET_LEN + 1];
    static const int createErrors[] = {
        WC_NO_ERR_TRACE(BAD_TICKET_KEY_CB_SZ),
        WC_NO_ERR_TRACE(BAD_TICKET_KEY_CB_SZ),
        WC_NO_ERR_TRACE(BAD_TICKET_ENCRYPT)
    };
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* issuer = NULL;
    WOLFSSL* peer = NULL;
    InternalTicket* it = NULL;
#ifdef WOLFSSL_TLS13
    InternalTicket nonceTicket;
#endif
    word32 len;
    int failed = 1, ret, v, versions = 1, expected, outLen;
    unsigned int i;
    byte secret[SECRET_LEN], name[WOLFSSL_TICKET_NAME_SZ];
    byte iv[WOLFSSL_TICKET_IV_SZ], mac[WOLFSSL_TICKET_MAC_SZ];

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    if (wb_ticket_storage())
        goto done;
#endif
    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    if (ctx == NULL)
        goto done;
    issuer = wolfSSL_new(ctx);
    peer = wolfSSL_new(ctx);
    if (issuer == NULL || peer == NULL)
        goto done;
    XMEMSET(secret, 0x37, sizeof(secret));
    ctx->ticketEncCb = wb_ticket_callback;
#ifdef WOLFSSL_TLS13
    versions++;
#endif
    for (v = 0; v < versions; v++) {
        issuer->version.minor = peer->version.minor =
            v == 0 ? TLSv1_2_MINOR : TLSv1_3_MINOR;
        issuer->options.tls1_3 = peer->options.tls1_3 = v != 0;
        XMEMCPY(v ? issuer->session->masterSecret :
                    issuer->arrays->masterSecret, secret, sizeof(secret));
#ifdef WOLFSSL_TLS13
        XMEMSET(&nonceTicket, 0, sizeof(nonceTicket));
        nonceTicket.pv = issuer->version;
        nonceTicket.ticketNonceLen = INTERNAL_TICKET_NONCE_SZ;
        if (DoClientTicketCheckVersion(peer, &nonceTicket) != 0)
            goto done;
        nonceTicket.ticketNonceLen++;
        if (DoClientTicketCheckVersion(peer, &nonceTicket) !=
                (v ? WC_NO_ERR_TRACE(BAD_TICKET_ENCRYPT) : 0))
            goto done;
#endif
        expected = WOLFSSL_TICKET_RET_OK;
#ifndef WOLFSSL_TICKET_DECRYPT_NO_CREATE
        if (v == 0)
            expected = WOLFSSL_TICKET_RET_CREATE;
#endif
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
        ctx->ticketEncCb = NULL;
        if (CreateTicket(issuer) != WC_NO_ERR_TRACE(BAD_TICKET_ENCRYPT))
            goto done;
        ctx->ticketEncCb = wb_ticket_callback;
#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
    defined(WOLFSSL_WPAS_SMALL)
        /* NO_TICKET blocks TLS 1.2. Keep the bit set during the TLS 1.3
         * round trip, where the normal callback must still be used. */
        issuer->options.mask |= WOLFSSL_OP_NO_TICKET;
        if (v == 0) {
            if (CreateTicket(issuer) != WC_NO_ERR_TRACE(BAD_TICKET_ENCRYPT))
                goto done;
            issuer->options.mask &= ~WOLFSSL_OP_NO_TICKET;
        }
#endif
#endif
        for (i = 0; i < sizeof(createErrors) / sizeof(createErrors[0]); i++) {
            wbTicketReply = (enum wbTicketReply)(WB_TICKET_SHORT + i);
            if (CreateTicket(issuer) != createErrors[i] ||
                    issuer->session->ticketLen != 0)
                goto done;
        }
        wbTicketReply = WB_TICKET_NORMAL;
        if (CreateTicket(issuer) != 0)
            goto done;
        len = issuer->session->ticketLen;
        if (len < WOLFSSL_INTERNAL_TICKET_LEN + WOLFSSL_TICKET_FIXED_SZ ||
                len > sizeof(wire))
            goto done;
        XMEMCPY(wire, issuer->session->ticket, len);
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
        ctx->ticketEncCb = NULL;
        if (DoDecryptTicket(peer, wire, len, &it) != WOLFSSL_TICKET_RET_REJECT)
            goto done;
        ctx->ticketEncCb = wb_ticket_callback;
#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
    defined(WOLFSSL_WPAS_SMALL)
        peer->options.mask |= WOLFSSL_OP_NO_TICKET;
        if (v == 0) {
            if (DoDecryptTicket(peer, wire, len, &it) !=
                    WOLFSSL_TICKET_RET_REJECT)
                goto done;
            peer->options.mask &= ~WOLFSSL_OP_NO_TICKET;
        }
#endif
#endif
        if (DoDecryptTicket(peer, wire, (word32)sizeof(wire), &it) !=
                WOLFSSL_TICKET_RET_REJECT ||
            DoDecryptTicket(peer, wire, 1, &it) != WOLFSSL_TICKET_RET_REJECT)
            goto done;
        for (i = WB_TICKET_SHORT; i <= WB_TICKET_LONG; i++) {
            wbTicketReply = (enum wbTicketReply)i;
            if (DoDecryptTicket(peer, wire, len, &it) !=
                    WC_NO_ERR_TRACE(BAD_TICKET_KEY_CB_SZ))
                goto done;
        }
        wbTicketReply = WB_TICKET_NORMAL;
        if (DoClientTicket(peer, wire, ID_LEN) != WOLFSSL_TICKET_RET_REJECT)
            goto done;
        ret = DoClientTicket(peer, wire, len);
        if (ret != expected ||
                XMEMCMP(v ? peer->session->masterSecret :
                            peer->arrays->masterSecret, secret, sizeof(secret)) != 0)
            goto done;
    }
    /* A short plaintext can be encrypted. A short ciphertext cannot encode
     * an internal ticket, so the default callback rejects it before opening. */
    outLen = (int)sizeof(wire);
    ret = DefTicketEncCb(peer, name, iv, mac, 1, wire, 16, &outLen,
                         ctx->ticketEncCtx);
    if (ret != WOLFSSL_TICKET_RET_OK ||
            DefTicketEncCb(peer, name, iv, mac, 0, wire, 16, &outLen,
                           ctx->ticketEncCtx) != WC_NO_ERR_TRACE(BUFFER_E))
        goto done;
#if defined(WOLFSSL_TLS13) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    if (wb_ticket_age(peer))
        goto done;
#endif
    failed = 0;
done:
    wbTicketReply = WB_TICKET_NORMAL;
    wolfSSL_free(peer);
    wolfSSL_free(issuer);
    wolfSSL_CTX_free(ctx);
    puts(failed ? "internal ticket lifecycle failed" :
                  "internal ticket lifecycle passed");
    return failed;
}
#endif /* WB_SESSION_TICKET */

#ifdef MCDC_CRYPTOCB_WB

static int g_checks;

/* A digest length the verify entry points accept: inside
 * [WC_MIN_DIGEST_SIZE_FOR_VERIFY, WC_MAX_DIGEST_SIZE], so the length check
 * above the callback dispatch lets the vector through. */
static byte g_sig[72];
static byte g_hash[32];

/* The three answers a device can give, named for what they mean at the guard
 * rather than for what the device does. */
enum {
    WB_DEV_ERROR,      /* refuses: ret != 0                      */
    WB_DEV_SAYS_NO,    /* succeeds, verdict is "bad signature"   */
    WB_DEV_SAYS_YES    /* succeeds, verdict is "good signature"  */
};

static const char* wb_answer_name(int answer)
{
    switch (answer) {
        case WB_DEV_ERROR:   return "device error";
        case WB_DEV_SAYS_NO: return "verify says no";
        default:             return "verify says yes";
    }
}

/* Arm the device for one vector. eccVerifyRes is the out-parameter the
 * wrappers read, and the device deliberately does not write it: leaving it as
 * the caller set it is what separates SAYS_NO from SAYS_YES. */
static void wb_arm(WOLFSSL* ssl, int pkType, int answer)
{
    mcdc_cb_answer_pk(pkType, answer == WB_DEV_ERROR ? WC_HW_E : 0);
    /* wc_ed448_verify_msg zeroes *res before dispatching and the other two do
     * not, so the device sets the verdict rather than the caller. */
    mcdc_cb_verdict(answer == WB_DEV_SAYS_YES ? 1 : 0);
    ssl->eccVerifyRes = (answer == WB_DEV_SAYS_YES) ? 1 : 0;
}

/* ------------------------------------------------------------- EccVerify */

#ifdef HAVE_ECC
static void wb_ecc_verify(WOLFSSL* ssl)
{
    static const int kAnswers[] = { WB_DEV_ERROR, WB_DEV_SAYS_NO,
                                    WB_DEV_SAYS_YES };
    size_t i;

    for (i = 0; i < sizeof(kAnswers) / sizeof(kAnswers[0]); i++) {
        ecc_key key;
        int ret;

        if (wc_ecc_init_ex(&key, NULL, MCDC_CB_DEVID) != 0)
            continue;

        wb_arm(ssl, WC_PK_TYPE_ECDSA_VERIFY, kAnswers[i]);
        ret = EccVerify(ssl, g_sig, (word32)sizeof(g_sig),
                        g_hash, (word32)sizeof(g_hash), &key, NULL);
        printf("  EccVerify %-16s -> %d (res %d, device hit %d)\n",
               wb_answer_name(kAnswers[i]), ret, ssl->eccVerifyRes,
               mcdc_cb_matched());
        g_checks++;

        wc_ecc_free(&key);
    }

    /* The same guard once more with the device silent, so the wrapper is also
     * seen taking the software path it takes in every other test. */
    mcdc_cb_disarm();
}

/* ------------------------------------------------------------ EccMakeKey */

static void wb_ecc_make_key(WOLFSSL* ssl, WC_RNG* rng)
{
    ecc_key key;

    /* _ecc_make_key_ex rejects a NULL rng before it reaches the callback
     * dispatch, so these vectors need a real one on the WOLFSSL. */
    ssl->rng = rng;

    /* Device claims the key was generated but generates nothing. dp is set
     * anyway, by the wc_ecc_set_curve() that ran before the dispatch -- this
     * is the vector that demonstrates the operand is unpairable. */
    if (wc_ecc_init_ex(&key, NULL, MCDC_CB_DEVID) == 0) {
        int ret;

        mcdc_cb_answer_pk(WC_PK_TYPE_EC_KEYGEN, 0);
        ret = EccMakeKey(ssl, &key, NULL);
        printf("  EccMakeKey  empty success -> %d (dp %s)\n",
               ret, key.dp == NULL ? "NULL" : "set");
        g_checks++;
        wc_ecc_free(&key);
    }

    /* And the refusing device, for the ret operand. */
    if (wc_ecc_init_ex(&key, NULL, MCDC_CB_DEVID) == 0) {
        int ret;

        mcdc_cb_answer_pk(WC_PK_TYPE_EC_KEYGEN, WC_HW_E);
        ret = EccMakeKey(ssl, &key, NULL);
        printf("  EccMakeKey  device error  -> %d\n", ret);
        g_checks++;
        wc_ecc_free(&key);
    }

    mcdc_cb_disarm();
    ssl->rng = NULL;
}
#endif /* HAVE_ECC */

/* --------------------------------------------------------- Ed25519Verify */

#if defined(HAVE_ED25519) && defined(HAVE_ED25519_VERIFY)
static void wb_ed25519_verify(WOLFSSL* ssl)
{
    static const int kAnswers[] = { WB_DEV_ERROR, WB_DEV_SAYS_NO,
                                    WB_DEV_SAYS_YES };
    size_t i;

    for (i = 0; i < sizeof(kAnswers) / sizeof(kAnswers[0]); i++) {
        ed25519_key key;
        int ret;

        if (wc_ed25519_init_ex(&key, NULL, MCDC_CB_DEVID) != 0)
            continue;

        wb_arm(ssl, WC_PK_TYPE_ED25519_VERIFY, kAnswers[i]);
        ret = Ed25519Verify(ssl, g_sig, ED25519_SIG_SIZE,
                            g_hash, (word32)sizeof(g_hash), &key, NULL);
        printf("  Ed25519Verify %-16s -> %d (res %d)\n",
               wb_answer_name(kAnswers[i]), ret, ssl->eccVerifyRes);
        g_checks++;

        wc_ed25519_free(&key);
    }

    mcdc_cb_disarm();
}
#endif

/* ----------------------------------------------------------- Ed448Verify */

#if defined(HAVE_ED448) && defined(HAVE_ED448_VERIFY)
static void wb_ed448_verify(WOLFSSL* ssl)
{
    static const int kAnswers[] = { WB_DEV_ERROR, WB_DEV_SAYS_NO,
                                    WB_DEV_SAYS_YES };
    static byte sig448[ED448_SIG_SIZE];
    size_t i;

    for (i = 0; i < sizeof(kAnswers) / sizeof(kAnswers[0]); i++) {
        ed448_key key;
        int ret;

        if (wc_ed448_init_ex(&key, NULL, MCDC_CB_DEVID) != 0)
            continue;

        wb_arm(ssl, WC_PK_TYPE_ED448_VERIFY, kAnswers[i]);
        ret = Ed448Verify(ssl, sig448, (word32)sizeof(sig448),
                          g_hash, (word32)sizeof(g_hash), &key, NULL);
        printf("  Ed448Verify %-16s -> %d (res %d)\n",
               wb_answer_name(kAnswers[i]), ret, ssl->eccVerifyRes);
        g_checks++;

        wc_ed448_free(&key);
    }

    mcdc_cb_disarm();
}
#endif

/* ---------------------------------------------------------- VerifyRsaSign */

#ifndef NO_RSA

/* What the next redirected wc_RsaSSL_VerifyInline reports. */
static int   g_rsaRet;
static byte* g_rsaOut;

static int mcdc_rsa_verify_inline(byte* in, word32 inLen, byte** out,
                                  RsaKey* key)
{
    if (key != NULL)
        return wc_RsaSSL_VerifyInline(in, inLen, out, key);

    if (out != NULL)
        *out = g_rsaOut;
    return g_rsaRet;
}

/* The recovered-plaintext comparison, one vector per operand. */
static void wb_rsa_recovered_plain(WOLFSSL* ssl)
{
    static byte plain[32];
    static byte recovered[32];
    static byte wrong[32];
    int ret;
    size_t i;

    static const struct {
        const char* name;
        int         retVal;   /* what the verify reports as the length */
        int         useOut;   /* 0 -> NULL buffer, 1 -> recovered, 2 -> wrong */
    } kRows[] = {
        /* length disagrees: first operand true, rest short-circuited */
        { "short length",   (int)sizeof(plain) - 1, 1 },
        /* length agrees but no buffer came back: second operand */
        { "NULL plaintext", (int)sizeof(plain),     0 },
        /* length and buffer agree, content does not: third operand */
        { "wrong content",  (int)sizeof(plain),     2 },
        /* everything agrees: the accepting path, all three false */
        { "match",          (int)sizeof(plain),     1 },
        /* not a positive return at all, so the guard is skipped */
        { "verify failed",  -1,                     1 }
    };

    XMEMSET(plain,     0x33, sizeof(plain));
    XMEMSET(recovered, 0x33, sizeof(recovered));
    XMEMSET(wrong,     0x44, sizeof(wrong));

    for (i = 0; i < sizeof(kRows) / sizeof(kRows[0]); i++) {
        g_rsaRet = kRows[i].retVal;
        g_rsaOut = (kRows[i].useOut == 0) ? NULL :
                   (kRows[i].useOut == 1) ? recovered : wrong;

        ret = VerifyRsaSign(ssl, g_sig, (word32)sizeof(g_sig),
                            plain, (word32)sizeof(plain), 0, 0, NULL, NULL);
        printf("  VerifyRsaSign %-15s -> %d\n", kRows[i].name, ret);
        g_checks++;
    }

    g_rsaRet = 0;
    g_rsaOut = NULL;
}

static void wb_rsa_null_args(WOLFSSL* ssl)
{
    static byte plain[32];
    int ret;

    /* First operand: signature buffer NULL, plain valid. */
    ret = VerifyRsaSign(ssl, NULL, (word32)sizeof(g_sig),
                        plain, (word32)sizeof(plain), 0, 0, NULL, NULL);
    printf("  VerifyRsaSign sig NULL   -> %d\n", ret);
    g_checks++;

    /* Second operand: signature valid, plain NULL. The first operand must be
     * false for this one to be evaluated at all. */
    ret = VerifyRsaSign(ssl, g_sig, (word32)sizeof(g_sig),
                        NULL, (word32)sizeof(plain), 0, 0, NULL, NULL);
    printf("  VerifyRsaSign plain NULL -> %d\n", ret);
    g_checks++;

    /* Both non-NULL, but the signature is longer than the engine accepts, so
     * the size guard below the NULL checks is reached with (F,F) above it. */
    ret = VerifyRsaSign(ssl, g_sig, ENCRYPT_LEN + 1,
                        plain, (word32)sizeof(plain), 0, 0, NULL, NULL);
    printf("  VerifyRsaSign oversize   -> %d\n", ret);
    g_checks++;
}
#endif

#endif /* MCDC_CRYPTOCB_WB */

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(NO_RSA) && \
    defined(WC_RSA_PSS) && !defined(NO_SHA256) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_CERTS) && !defined(WOLFSSL_NO_TLS12) && !defined(NO_ASN) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_ASYNC_CRYPT)
#define WB_RSA_SIGNATURES
#ifndef USE_CERT_BUFFERS_2048
    #define USE_CERT_BUFFERS_2048
#endif
#include <wolfssl/certs_test.h>
#if !defined(WOLFSSL_NO_TLS12) && defined(WOLFSSL_TLS13) && \
    !defined(NO_CERTS) && defined(WOLFSSL_SHA384)
static int wb_rsa_signature_policy(WOLFSSL* ssl)
{
    static const byte allowedPss[] = { NEW_SA_MAJOR, RSA_PSS_PSS_SHA256_MINOR };
    static const byte allowedRsa[] = {
        sha256_mac, rsa_sa_algo, sha384_mac, rsa_sa_algo
    };
    static const byte reversedRsa[] = {
        sha384_mac, rsa_sa_algo, sha256_mac, rsa_sa_algo
    };
    int failed = 1;

    ssl->version = MakeTLSv1_2();
    ssl->options.tls = 1;
    ssl->options.tls1_1 = 1;
    ssl->options.side = WOLFSSL_SERVER_END;
    ssl->specs.sig_algo = rsa_sa_algo;
    ssl->buffers.keyType = rsa_sa_algo;
    ssl->buffers.keySz = 256;
    ssl->useRsaPss = 1;

    if (PickHashSigAlgo(ssl, NULL, 0, 0) !=
        WC_NO_ERR_TRACE(MATCH_SUITE_ERROR) ||
        PickHashSigAlgo(ssl, allowedPss, sizeof(allowedPss), 0) != 0 ||
        ssl->options.sigAlgo != rsa_pss_pss_algo)
        goto done;

    ssl->options.side = WOLFSSL_CLIENT_END;
    if (PickHashSigAlgo(ssl, NULL, 0, 0) != 0)
        goto done;
    ssl->options.side = WOLFSSL_SERVER_END;
    ssl->specs.sig_algo = ecc_dsa_sa_algo;
    if (PickHashSigAlgo(ssl, NULL, 0, 0) != 0)
        goto done;
    ssl->specs.sig_algo = rsa_sa_algo;
    ssl->version = MakeTLSv1_3();
    if (PickHashSigAlgo(ssl, NULL, 0, 0) != 0)
        goto done;

    ssl->version = MakeTLSv1_2();
    ssl->useRsaPss = 0;
    if (PickHashSigAlgo(ssl, NULL, 0, 0) != 0 ||
        PickHashSigAlgo(ssl, allowedRsa, sizeof(allowedRsa), 0) != 0 ||
        PickHashSigAlgo(ssl, reversedRsa, sizeof(reversedRsa), 0) != 0)
        goto done;
#ifdef WOLFSSL_STRONGEST_HASH_SIG
    if (ssl->options.hashAlgo != sha384_mac)
        goto done;
#else
    if (ssl->options.hashAlgo != sha256_mac)
        goto done;
#endif

    ssl->peerRsaPss = 1;
    ssl->peerRsaPssHash = WC_HASH_TYPE_SHA256;
    ssl->peerRsaPssMgf = WC_MGF1SHA256;
    ssl->peerRsaPssSaltLen = WC_SHA256_DIGEST_SIZE;
    if (CheckPeerRsaSigAlgo(ssl, rsa_pss_pss_algo, sha256_mac) != 0 ||
        CheckPeerRsaSigAlgo(ssl, rsa_pss_sa_algo, sha256_mac) !=
            WC_NO_ERR_TRACE(INVALID_PARAMETER) ||
        CheckPeerRsaSigAlgo(ssl, rsa_pss_pss_algo, sha384_mac) !=
            WC_NO_ERR_TRACE(INVALID_PARAMETER))
        goto done;
    ssl->peerRsaPssMgf = WC_MGF1SHA384;
    if (CheckPeerRsaSigAlgo(ssl, rsa_pss_pss_algo,
        sha256_mac) != WC_NO_ERR_TRACE(INVALID_PARAMETER))
        goto done;
    ssl->peerRsaPssMgf = WC_MGF1SHA256;
    ssl->peerRsaPssSaltLen++;
    if (CheckPeerRsaSigAlgo(ssl, rsa_pss_pss_algo,
        sha256_mac) != WC_NO_ERR_TRACE(INVALID_PARAMETER))
        goto done;
    failed = 0;

done:
    ssl->options.side = WOLFSSL_CLIENT_END;
    return failed;
}
#endif

static int wb_rsa_pss(WOLFSSL_CTX* ctx)
{
    static const int algorithms[] = {
        rsa_sa_algo, rsa_pss_sa_algo, rsa_pss_pss_algo
    };
    WOLFSSL* ssl = wolfSSL_new(ctx);
    RsaKey key;
    byte digest[WC_SHA256_DIGEST_SIZE];
    byte signature[256];
    byte verify[sizeof(signature)];
    word32 idx = 0;
    size_t i;
    int initialized = 0;
    int failed = 1;

    if (ssl == NULL || wc_InitRsaKey(&key, NULL) != 0)
        goto done;
    initialized = 1;
#if !defined(WOLFSSL_NO_TLS12) && defined(WOLFSSL_TLS13) && \
    !defined(NO_CERTS) && defined(WOLFSSL_SHA384)
    if (wb_rsa_signature_policy(ssl))
        goto done;
#endif
    if (wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &key,
            sizeof_client_key_der_2048) != 0)
        goto done;
    if (VerifyRsaSign(ssl, NULL, 0, digest, sizeof(digest), rsa_sa_algo,
            sha256_mac, &key, NULL) != WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        VerifyRsaSign(ssl, signature, sizeof(signature), NULL, 0, rsa_sa_algo,
            sha256_mac, &key, NULL) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        goto done;
    XMEMSET(digest, 0x31, sizeof(digest));
    for (i = 0; i < sizeof(algorithms) / sizeof(algorithms[0]); i++) {
        int algo = algorithms[i];
        word32 sigLen = sizeof(signature);
        byte* recovered = NULL;
        int mismatch = algo == rsa_sa_algo ? WC_NO_ERR_TRACE(RSA_SIGN_FAULT) :
            WC_NO_ERR_TRACE(VERIFY_CERT_ERROR);

        if (RsaSign(ssl, digest, sizeof(digest), signature, &sigLen, algo,
                sha256_mac, &key, NULL) != 0 || sigLen != sizeof(signature))
            goto done;
        XMEMCPY(verify, signature, sigLen);
        if (VerifyRsaSign(ssl, verify, sigLen, digest, sizeof(digest), algo,
                sha256_mac, &key, NULL) != 0)
            goto done;
        XMEMCPY(verify, signature, sigLen);
        digest[0] ^= 1;
        if (VerifyRsaSign(ssl, verify, sigLen, digest, sizeof(digest), algo,
                sha256_mac, &key, NULL) != mismatch)
            goto done;
        digest[0] ^= 1;
        XMEMCPY(verify, signature, sigLen);
        if (RsaVerify(ssl, verify, sigLen, &recovered, algo, sha256_mac,
                &key, NULL) <= 0 || recovered == NULL)
            goto done;
    }
    failed = 0;

done:
    if (initialized)
        wc_FreeRsaKey(&key);
    wolfSSL_free(ssl);
    return failed;
}
#endif

#ifdef MCDC_CRYPTOCB_WB
int main(void)
{
    int failed = 0;
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL*     ssl = NULL;
#ifdef HAVE_ECC
    WC_RNG       rng;
    int          rngReady = 0;
#endif

    wolfSSL_Init();
#ifdef WB_SESSION_TICKET
    failed = wb_session_tickets();
#endif

    XMEMSET(g_sig,  0xA5, sizeof(g_sig));
    XMEMSET(g_hash, 0x5A, sizeof(g_hash));

    if (mcdc_cb_install() != 0) {
        printf("internal cryptocb white-box: device registration refused\n");
        goto done;
    }

    /* The wrappers read ssl->eccVerifyRes and, on some builds, ssl->ctx; a
     * zeroed WOLFSSL with a real CTX behind it is all they need. */
    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    if (ctx == NULL) {
        printf("internal cryptocb white-box: no CTX\n");
        goto done;
    }

    ssl = (WOLFSSL*)XMALLOC(sizeof(WOLFSSL), NULL, DYNAMIC_TYPE_SSL);
    if (ssl == NULL) {
        printf("internal cryptocb white-box: no SSL\n");
        goto done;
    }
    XMEMSET(ssl, 0, sizeof(WOLFSSL));
    ssl->ctx = ctx;

#ifdef HAVE_ECC
    wb_ecc_verify(ssl);
    if (wc_InitRng(&rng) == 0) {
        rngReady = 1;
        wb_ecc_make_key(ssl, &rng);
    }
#endif
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_VERIFY)
    wb_ed25519_verify(ssl);
#endif
#if defined(HAVE_ED448) && defined(HAVE_ED448_VERIFY)
    wb_ed448_verify(ssl);
#endif
#ifndef NO_RSA
    wb_rsa_null_args(ssl);
    wb_rsa_recovered_plain(ssl);
#endif

#ifdef WB_RSA_SIGNATURES
    if (wb_rsa_pss(ctx)) {
        puts("internal cryptocb white-box: RSA-PSS round trip failed");
        failed = 1;
    }
#endif

    printf("internal cryptocb white-box: %d vectors driven\n", g_checks);

done:
#ifdef HAVE_ECC
    if (rngReady)
        wc_FreeRng(&rng);
#endif
    mcdc_cb_uninstall();
    XFREE(ssl, NULL, DYNAMIC_TYPE_SSL);
    if (ctx != NULL)
        wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();
    return failed;
}

#else

int main(void)
{
#if defined(WB_SESSION_TICKET) || defined(WB_RSA_SIGNATURES)
    int failed = 0;
#ifdef WB_RSA_SIGNATURES
    WOLFSSL_CTX* ctx;
#endif
    if (wolfSSL_Init() != WOLFSSL_SUCCESS)
        return 1;
#ifdef WB_SESSION_TICKET
    failed = wb_session_tickets();
#endif
#ifdef WB_RSA_SIGNATURES
    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    if (ctx == NULL || wb_rsa_pss(ctx)) {
        puts("RSA signature round trip failed");
        failed = 1;
    }
    wolfSSL_CTX_free(ctx);
#endif
    wolfSSL_Cleanup();
    return failed;
#else
    printf("internal cryptocb white-box: skipped "
           "(needs WOLF_CRYPTO_CB, no pk-callbacks, no async)\n");
    return 0;
#endif
}

#endif
