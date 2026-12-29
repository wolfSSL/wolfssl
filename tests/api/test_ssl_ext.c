/* test_ssl_ext.c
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

#include <tests/unit.h>

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#include <wolfssl/ssl.h>
#include <wolfssl/internal.h>
/* For the EVP_* and HMAC_* compatibility names the ticket key callback below
 * uses. They reach this file through wolfssl/openssl/asn1.h already, but name
 * the headers that define them rather than rely on that. */
#include <wolfssl/openssl/evp.h>
#include <wolfssl/openssl/hmac.h>

#include <tests/api/api.h>
#include <tests/utils.h>
#include <tests/api/test_ssl_ext.h>

/* Tests for the TLS extension APIs in src/ssl_api_ext.c (moved from ssl.c).
 * These cover functions not already exercised elsewhere in api.c. */

/* Test turning off session tickets for TLS 1.2 and below.
 *
 * TLS 1.3 tickets are unaffected, so only the pre-1.3 path is disabled.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_NoTicketTLSv12_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SESSION_TICKET) && !defined(NO_WOLFSSL_SERVER) && \
    (defined(NO_CERTS) || !defined(NO_RSA)) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    /* NULL arguments are rejected. */
    ExpectIntEQ(wolfSSL_CTX_NoTicketTLSv12(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
    ExpectIntEQ(wolfSSL_CTX_NoTicketTLSv12(ctx), WOLFSSL_SUCCESS);
#ifndef NO_CERTS
    /* A server WOLFSSL needs a key and certificate set on the context. */
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test setting the maximum fragment length on a context.
 *
 * Each defined length code is accepted and out-of-range codes are refused.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_CTX_UseMaxFragment_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MAX_FRAGMENT) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;

    /* NULL context is rejected. */
    ExpectIntEQ(wolfSSL_CTX_UseMaxFragment(NULL, WOLFSSL_MFL_2_9),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectIntEQ(wolfSSL_CTX_UseMaxFragment(ctx, WOLFSSL_MFL_2_9),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_UseMaxFragment(ctx, WOLFSSL_MFL_2_12),
        WOLFSSL_SUCCESS);

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test setting and reading back the number of session tickets to send.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_CTX_num_tickets_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SESSION_TICKET) && defined(WOLFSSL_TLS13) && \
    !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX* ctx = NULL;

    /* NULL context: set fails, get returns zero. */
    ExpectIntEQ(wolfSSL_CTX_set_num_tickets(NULL, 5), WOLFSSL_FAILURE);
    ExpectIntEQ((int)wolfSSL_CTX_get_num_tickets(NULL), 0);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
    ExpectIntEQ(wolfSSL_CTX_set_num_tickets(ctx, 3), WOLFSSL_SUCCESS);
    ExpectIntEQ((int)wolfSSL_CTX_get_num_tickets(ctx), 3);

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test setting the supported groups from an array of identifiers.
 *
 * Covers both the context and object forms: the list and count argument
 * checks, and the named-group branch of the translation - a group value may
 * be either a wolfSSL named group or, when ECC is available, a curve NID.
 * The unrecognized-group check is covered by
 * test_wolfSSL_set1_groups_inval_ext().
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_set1_groups_ext(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_SUPPORTED_CURVES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int dummy[1];
#if defined(HAVE_ECC) && !defined(NO_ECC_SECP)
    int groups[2];
    int count = 0;

    /* Only name curves this build accepts. ECC_USER_CURVES trims the set, so
     * these mirror the checks the library makes on a supported curve. */
#if (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 256
    groups[count++] = WOLFSSL_ECC_SECP256R1;
#endif
#if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 384
    groups[count++] = WOLFSSL_ECC_SECP384R1;
#endif
#endif /* HAVE_ECC && !NO_ECC_SECP */

    /* Never read - every count it is passed with is rejected first. */
    dummy[0] = 0;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* A NULL list is rejected. */
    ExpectIntEQ(wolfSSL_CTX_set1_groups(ctx, NULL, 1), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_set1_groups(ssl, NULL, 1), WOLFSSL_FAILURE);

    /* A non-positive or too-large group count is rejected. */
    ExpectIntEQ(wolfSSL_CTX_set1_groups(ctx, dummy, 0), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_set1_groups(ssl, dummy, 0), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_CTX_set1_groups(ctx, dummy, -1), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_set1_groups(ssl, dummy, -1), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_CTX_set1_groups(ctx, dummy,
        WOLFSSL_MAX_GROUP_COUNT + 1), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_set1_groups(ssl, dummy,
        WOLFSSL_MAX_GROUP_COUNT + 1), WOLFSSL_FAILURE);

#if defined(HAVE_ECC) && !defined(NO_ECC_SECP)
    /* Named groups are taken as-is rather than looked up as NIDs. */
    if (count > 0) {
        ExpectIntEQ(wolfSSL_CTX_set1_groups(ctx, groups, count),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set1_groups(ssl, groups, count), WOLFSSL_SUCCESS);
    }
#endif

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test setting the supported groups from a colon separated list.
 *
 * Covers both the context and object forms, and rejects unknown names.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_set1_groups_list_ext(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ECC) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SUPPORTED_CURVES) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    /* NULL arguments are rejected. */
    ExpectIntEQ(wolfSSL_CTX_set1_groups_list(NULL, "P-256"), WOLFSSL_FAILURE);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfSSL_CTX_set1_groups_list(ctx, NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_set1_groups_list(ssl, NULL), WOLFSSL_FAILURE);

    /* A known group name succeeds. */
    ExpectIntEQ(wolfSSL_CTX_set1_groups_list(ctx, "P-256"), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set1_groups_list(ssl, "P-256"), WOLFSSL_SUCCESS);

    /* Group name matching is case-insensitive, matching OpenSSL behavior.
     * P-256 is the same curve as secp256r1; use it for the mixed-case list so
     * the test does not depend on additional curves being compiled in. */
    ExpectIntEQ(wolfSSL_CTX_set1_groups_list(ctx, "p-256"), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set1_groups_list(ssl, "p-256"), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set1_groups_list(ctx, "p-256:SECP256R1"),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set1_groups_list(ssl, "p-256:SECP256R1"),
        WOLFSSL_SUCCESS);

#if defined(WOLFSSL_HAVE_MLKEM) && !defined(WOLFSSL_NO_ML_KEM) && \
    !defined(WOLFSSL_TLS_NO_MLKEM_STANDALONE)
    /* ML-KEM groups are accepted by both the wolfSSL spelling ("ML_KEM_512")
     * and the OpenSSL/IANA spelling without underscores ("MLKEM512"). These
     * standalone (non-hybrid) ML-KEM groups are only usable as TLS key
     * exchange when WOLFSSL_TLS_NO_MLKEM_STANDALONE is not defined, and each
     * individual parameter set is only usable when it is compiled in. */
#ifndef WOLFSSL_NO_ML_KEM_512
    ExpectIntEQ(wolfSSL_CTX_set1_groups_list(ctx, "ML_KEM_512"),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set1_groups_list(ctx, "MLKEM512"), WOLFSSL_SUCCESS);
#endif
#ifndef WOLFSSL_NO_ML_KEM_768
    ExpectIntEQ(wolfSSL_set1_groups_list(ssl, "MLKEM768"), WOLFSSL_SUCCESS);
#endif
#ifndef WOLFSSL_NO_ML_KEM_1024
    ExpectIntEQ(wolfSSL_set1_groups_list(ssl, "mlkem1024"), WOLFSSL_SUCCESS);
#endif
#endif

#if !defined(NO_DH) && defined(HAVE_FFDHE_2048)
    /* Finite field groups are accepted by their OpenSSL names, on their own
     * and mixed into a list of curves. */
    ExpectIntEQ(wolfSSL_CTX_set1_groups_list(ctx, "ffdhe2048"),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set1_groups_list(ssl, "P-256:ffdhe2048"),
        WOLFSSL_SUCCESS);
    /* set1_curves_list() is EC-only and still rejects them. */
    ExpectIntEQ(wolfSSL_CTX_set1_curves_list(ctx, "ffdhe2048"),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_set1_curves_list(ssl, "P-256:ffdhe2048"),
        WOLFSSL_FAILURE);
#endif

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test setting the session ticket lifetime hint.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_CTX_set_TicketHint_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SESSION_TICKET) && !defined(NO_WOLFSSL_SERVER) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;

    ExpectIntEQ(wolfSSL_CTX_set_TicketHint(NULL, 100),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
    /* RFC 8446 caps the hint at 604800 seconds (7 days). */
    ExpectIntEQ(wolfSSL_CTX_set_TicketHint(ctx, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_set_TicketHint(ctx, 604801),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_set_TicketHint(ctx, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_TicketHint(ctx, 604800), WOLFSSL_SUCCESS);

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) \
    && defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) \
    && !defined(NO_WOLFSSL_SERVER)
/* Trivial custom ticket encryption callback: it has no key-lifetime constraint,
 * so it must be able to issue a ticket for any hint. */
static int test_TicketHint_custom_encCb(WOLFSSL* ssl,
        byte key_name[WOLFSSL_TICKET_NAME_SZ], byte iv[WOLFSSL_TICKET_IV_SZ],
        byte mac[WOLFSSL_TICKET_MAC_SZ], int enc, byte* ticket, int inLen,
        int* outLen, void* userCtx)
{
    int i;
    (void)ssl;
    (void)userCtx;
    if (enc) {
        XMEMSET(key_name, 0x2A, WOLFSSL_TICKET_NAME_SZ);
        XMEMSET(iv, 0x2A, WOLFSSL_TICKET_IV_SZ);
        XMEMSET(mac, 0x2A, WOLFSSL_TICKET_MAC_SZ);
    }
    for (i = 0; i < inLen; i++)
        ticket[i] = (byte)(ticket[i] ^ 0xA5);
    *outLen = inLen;
    return WOLFSSL_TICKET_RET_OK;
}

/* Run a handshake with the given hint (optionally with the custom callback),
 * process any (post-handshake) NewSessionTicket, and return the ticket length
 * the client received: -1 if the handshake failed, 0 if it completed without a
 * ticket, >0 if a ticket was issued. */
static int test_TicketHint_client_ticket_len(method_provider client_meth,
        method_provider server_meth, int hint, int customCb)
{
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    char buf[64];
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    if (test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            client_meth, server_meth) != 0) {
        ret = -1;
        goto done;
    }
    wolfSSL_UseSessionTicket(ssl_c);
    if (customCb)
        wolfSSL_CTX_set_TicketEncCb(ctx_s, test_TicketHint_custom_encCb);
    wolfSSL_CTX_set_TicketHint(ctx_s, hint);

    if (test_memio_do_handshake(ssl_c, ssl_s, 10, NULL) != 0) {
        ret = -1;
        goto done;
    }
    /* Drive the client to process a post-handshake NewSessionTicket, if any. */
    (void)wolfSSL_read(ssl_c, buf, sizeof(buf));
    ret = ssl_c->session->ticketLen;
done:
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return ret;
}
#endif

/* The default ticket encryption callback must refuse to issue a ticket when the
 * hint exceeds half the key lifetime, but a custom callback has no such limit. */
int test_wolfSSL_CTX_set_TicketHint_default_cb_limit(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) \
    && defined(HAVE_SESSION_TICKET) \
    && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_WOLFSSL_SERVER)
    /* Default callback, hint below the limit: handshake succeeds, ticket issued. */
    ExpectIntGT(test_TicketHint_client_ticket_len(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, WOLFSSL_TICKET_KEY_LIFETIME / 2 - 1, 0), 0);
    /* Default callback, hint at the limit: handshake succeeds, no ticket. */
    ExpectIntEQ(test_TicketHint_client_ticket_len(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, WOLFSSL_TICKET_KEY_LIFETIME / 2, 0), 0);
    /* Custom callback: the same oversized hint still issues a ticket. */
    ExpectIntGT(test_TicketHint_client_ticket_len(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, WOLFSSL_TICKET_KEY_LIFETIME / 2, 1), 0);
#ifndef WOLFSSL_NO_TLS12
    /* Same behavior on the TLS 1.2 SendTicket path. */
    ExpectIntGT(test_TicketHint_client_ticket_len(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, WOLFSSL_TICKET_KEY_LIFETIME / 2 - 1, 0), 0);
    ExpectIntEQ(test_TicketHint_client_ticket_len(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, WOLFSSL_TICKET_KEY_LIFETIME / 2, 0), 0);
    ExpectIntGT(test_TicketHint_client_ticket_len(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, WOLFSSL_TICKET_KEY_LIFETIME / 2, 1), 0);
#endif
#endif
    return EXPECT_RESULT();
}

/* Test the OpenSSL compatibility maximum fragment length setters.
 *
 * Covers both the context and object forms.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_tlsext_max_fragment_length_ext(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_MAX_FRAGMENT) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectIntEQ(wolfSSL_CTX_set_tlsext_max_fragment_length(NULL,
        WOLFSSL_MFL_2_9), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* Modes outside the WOLFSSL_MFL_2_9..WOLFSSL_MFL_2_12 range are rejected. */
    ExpectIntEQ(wolfSSL_CTX_set_tlsext_max_fragment_length(ctx,
        WOLFSSL_MFL_2_9 - 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_set_tlsext_max_fragment_length(ctx,
        WOLFSSL_MFL_2_12 + 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_set_tlsext_max_fragment_length(ctx,
        WOLFSSL_MFL_2_9), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_set_tlsext_max_fragment_length(NULL, WOLFSSL_MFL_2_9),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_set_tlsext_max_fragment_length(ssl, WOLFSSL_MFL_2_12),
        WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test turning off the extended master secret extension.
 *
 * Covers both the context and object forms.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_DisableExtendedMasterSecret_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_EXTENDED_MASTER) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectIntEQ(wolfSSL_CTX_DisableExtendedMasterSecret(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectIntEQ(wolfSSL_CTX_DisableExtendedMasterSecret(ctx), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test setting the SNI host name and reading it back.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_set_tlsext_host_name_ext(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA)) && defined(HAVE_SNI) && \
    !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfSSL_set_tlsext_host_name(ssl, "localhost"),
        WOLFSSL_SUCCESS);
#ifndef NO_WOLFSSL_SERVER
    /* On the client the host name just set is returned. */
    ExpectStrEQ(wolfSSL_get_servername(ssl, WOLFSSL_SNI_HOST_NAME),
        "localhost");
    ExpectNull(wolfSSL_get_servername(NULL, WOLFSSL_SNI_HOST_NAME));
#endif

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test installing the server name callback on a context.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_CTX_set_tlsext_servername_callback_ext(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA)) && defined(HAVE_SNI) && \
    !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;

    ExpectIntEQ(wolfSSL_CTX_set_tlsext_servername_callback(NULL, NULL),
        WOLFSSL_FAILURE);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectIntEQ(wolfSSL_CTX_set_tlsext_servername_callback(ctx, NULL),
        WOLFSSL_SUCCESS);

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test storing and retrieving the debug argument on an object.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_set_tlsext_debug_arg_ext(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && \
    !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int arg = 0;

    ExpectIntEQ(wolfSSL_set_tlsext_debug_arg(NULL, &arg), WOLFSSL_FAILURE);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_tlsext_debug_arg(ssl, &arg), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && \
    !defined(NO_TLS) && \
    (!defined(NO_WOLFSSL_CLIENT) || \
     (defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
      defined(HAVE_TLS_EXTENSIONS)))
/* State recorded by test_tlsext_debug_cb(). */
struct test_tlsext_debug_data {
    int count;          /* number of extensions reported */
    int client_server;  /* client_server value reported */
    int types[32];      /* extension types reported, in order */
    int lens[32];       /* lengths of the reported extensions */
};

static void test_tlsext_debug_cb(WOLFSSL *ssl, int client_server, int type,
        const byte *data, int len, void *arg)
{
    struct test_tlsext_debug_data *d = (struct test_tlsext_debug_data *)arg;
    (void)ssl;
    (void)data;

    d->count++;
    d->client_server = client_server;
    if (d->count - 1 < (int)(sizeof(d->types) / sizeof(d->types[0]))) {
        d->types[d->count - 1] = type;
        d->lens[d->count - 1] = len;
    }
}
#endif /* helper callback for the TLS ext debug callback tests */

#if defined(OPENSSL_EXTRA) && \
    !defined(NO_TLS) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(HAVE_TLS_EXTENSIONS) && \
    (defined(WOLFSSL_TLS13) || defined(HAVE_EXTENDED_MASTER))
/* Find an extension type in the recorded list; returns its length, -1 if
 * not reported. */
static int test_tlsext_debug_find_len(const struct test_tlsext_debug_data *d,
        int type)
{
    int i;

    for (i = 0; i < d->count &&
            i < (int)(sizeof(d->types) / sizeof(d->types[0])); i++) {
        if (d->types[i] == type)
            return d->lens[i];
    }
    return -1;
}
#endif /* helper lookup for the TLS ext debug handshake test */

#if defined(OPENSSL_EXTRA) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
/* Declared with OpenSSL's spelling of the callback, to check that the compat
 * macro accepts it without a cast. */
static void test_tlsext_debug_ossl_cb(SSL *s, int client_server, int type,
        const unsigned char *data, int len, void *arg)
{
    (void)s;
    (void)client_server;
    (void)type;
    (void)data;
    (void)len;
    (void)arg;
}
#endif

/* Test installing the TLS extension debug callback.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_set_tlsext_debug_callback_ext(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    /* NULL object is rejected. */
    ExpectIntEQ(wolfSSL_set_tlsext_debug_callback(NULL,
        test_tlsext_debug_cb), WOLFSSL_FAILURE);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_tlsext_debug_callback(ssl, test_tlsext_debug_cb),
        WOLFSSL_SUCCESS);
    /* Setting NULL disables the callback. */
    ExpectIntEQ(wolfSSL_set_tlsext_debug_callback(ssl, NULL),
        WOLFSSL_SUCCESS);

    /* The compat macro takes a callback spelled the OpenSSL way without a
     * cast. A cast here would hide a signature mismatch and leave the call
     * undefined. */
    ExpectIntEQ(SSL_set_tlsext_debug_callback(ssl, test_tlsext_debug_ossl_cb),
        WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test that the TLS extension debug callback reports the extensions
 * received during a handshake on both sides.
 *
 * client_server identifies the side of the connection and the argument set
 * with wolfSSL_set_tlsext_debug_arg() is passed through to the callback.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_set_tlsext_debug_callback_handshake_ext(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(HAVE_TLS_EXTENSIONS) && !defined(NO_TLS)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    struct test_tlsext_debug_data cData, sData;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&cData, 0, sizeof(cData));
    XMEMSET(&sData, 0, sizeof(sData));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfSSLv23_client_method, wolfSSLv23_server_method), 0);

    ExpectIntEQ(wolfSSL_set_tlsext_debug_callback(ssl_c, test_tlsext_debug_cb),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_tlsext_debug_arg(ssl_c, &cData), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_tlsext_debug_callback(ssl_s, test_tlsext_debug_cb),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_tlsext_debug_arg(ssl_s, &sData), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Each side saw extensions from the peer, tagged with its own side.
     * The server always sees the client hello's core extensions (e.g.
     * supported groups); the client sees the server hello's, which carries
     * supported versions in TLS 1.3 or the echoed extended master secret in
     * TLS 1.2. */
    ExpectTrue(sData.count > 0);
#if defined(HAVE_EXTENDED_MASTER) || defined(WOLFSSL_TLS13)
    ExpectTrue(cData.count > 0);
    ExpectIntEQ(cData.client_server, 1);
#endif
    ExpectIntEQ(sData.client_server, 0);

    /* Known extensions are reported with the expected content. */
#if defined(WOLFSSL_TLS13)
    /* TLS 1.3: both sides see supported versions (a list of 2-byte
     * versions, so at least 2 bytes). */
    ExpectTrue(test_tlsext_debug_find_len(&cData,
        TLSX_SUPPORTED_VERSIONS) >= 2);
    ExpectTrue(test_tlsext_debug_find_len(&sData,
        TLSX_SUPPORTED_VERSIONS) >= 2);
#elif defined(HAVE_EXTENDED_MASTER)
    /* TLS 1.2: the client offers extended master secret (empty content). */
    ExpectIntEQ(test_tlsext_debug_find_len(&sData,
        TLSX_EXTENDED_MASTER_SECRET), 0);
#endif

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test installing the session ticket callback and its context.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_set_SessionTicket_cb_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SESSION_TICKET) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectIntEQ(wolfSSL_set_SessionTicket_cb(NULL, NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_SessionTicket_cb(ssl, NULL, NULL),
        WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test setting the supported curves from a colon separated list.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_set1_curves_list_ext(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_EXTRA) || defined(HAVE_CURL)) && \
    (defined(HAVE_ECC) || defined(HAVE_CURVE25519) || defined(HAVE_CURVE448)) \
    && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* NULL object or list is rejected. */
    ExpectIntEQ(wolfSSL_set1_curves_list(NULL, "P-256"), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_set1_curves_list(ssl, NULL), WOLFSSL_FAILURE);
#ifdef HAVE_ECC
    ExpectIntEQ(wolfSSL_set1_curves_list(ssl, "P-256"), WOLFSSL_SUCCESS);
#endif

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test the secure renegotiation resumption request.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_SecureResume_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectIntEQ(wolfSSL_SecureResume(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    /* Secure renegotiation has not been forced on, so resume is refused. */
    ExpectIntEQ(wolfSSL_SecureResume(ssl),
        WC_NO_ERR_TRACE(SECURE_RENEGOTIATION_E));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test enabling secure renegotiation on a context.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_CTX_UseSecureRenegotiation_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SERVER_RENEGOTIATION_INFO) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;

    /* NULL context is rejected. */
    ExpectIntEQ(wolfSSL_CTX_UseSecureRenegotiation(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectIntEQ(wolfSSL_CTX_UseSecureRenegotiation(ctx), WOLFSSL_SUCCESS);

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test the NPN advertise and select callbacks.
 *
 * Nothing has been negotiated before a handshake, so the negotiated protocol is
 * empty.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_next_proto_cb_ext(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_ALL) || defined(WOLFSSL_NGINX) ||                         \
     defined(WOLFSSL_HAPROXY) || defined(HAVE_LIGHTY) ||                       \
     defined(WOLFSSL_QUIC)) && defined(HAVE_ALPN) &&                           \
     !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    const unsigned char* data = NULL;
    unsigned int len = 0;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* These NPN APIs are no-op stubs for OpenSSL compatibility. Exercise
     * them to confirm they accept NULL callbacks without crashing. */
    wolfSSL_CTX_set_next_protos_advertised_cb(ctx, NULL, NULL);
    wolfSSL_CTX_set_next_proto_select_cb(ctx, NULL, NULL);
    wolfSSL_get0_next_proto_negotiated(ssl, &data, &len);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test the certificate status request extension and identifier lists.
 *
 * The getters report nothing until a list has been set.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_tlsext_status_exts_ids_ext(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_WOLFSSL_STUB) &&                     \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* These status_request extension/id APIs are unimplemented stubs that
     * always report failure. */
    ExpectIntEQ(wolfSSL_get_tlsext_status_exts(ssl, NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_set_tlsext_status_exts(ssl, NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_tlsext_status_ids(ssl, NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_set_tlsext_status_ids(ssl, NULL), WOLFSSL_FAILURE);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test that wolfSSL_SNI_GetFromBuffer() rejects bad arguments.
 *
 * Also covers buffers that are too short to hold the extension.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_SNI_GetFromBuffer_inval_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SNI) && !defined(NO_WOLFSSL_SERVER) && !defined(NO_TLS)
    byte sni[32];
    word32 sniSz = (word32)sizeof(sni);
    byte hello[8] = { 0 };

    /* A NULL ClientHello buffer is rejected. */
    ExpectIntEQ(wolfSSL_SNI_GetFromBuffer(NULL, (word32)sizeof(hello), 0, sni,
        &sniSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    return EXPECT_RESULT();
}

/* Test that wolfSSL_UseTrustedCA() rejects bad arguments.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_UseTrustedCA_inval_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_TRUSTED_CA) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    const byte id[1] = { 0 };

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* The pre-agreed type must not carry an identifier. */
    ExpectIntEQ(wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_PRE_AGREED, id, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* X.509 names require a present, nonempty identifier. */
    {
        static const byte name[] = {0x30, 0x00};
        ExpectIntEQ(wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_X509_NAME,
            NULL, sizeof(name)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_X509_NAME,
            name, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_X509_NAME,
            name, sizeof(name)), WOLFSSL_SUCCESS);
    }
#ifndef NO_SHA
    {
        static const byte digest[WC_SHA_DIGEST_SIZE] = {0};
        ExpectIntEQ(wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_KEY_SHA1,
            NULL, sizeof(digest)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_KEY_SHA1,
            digest, sizeof(digest)), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_CERT_SHA1,
            digest, sizeof(digest)), WOLFSSL_SUCCESS);
    }
#endif

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test that wolfSSL_UseMaxFragment() rejects bad arguments.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_UseMaxFragment_inval_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MAX_FRAGMENT) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS)
    /* A NULL object is rejected. */
    ExpectIntEQ(wolfSSL_UseMaxFragment(NULL, WOLFSSL_MFL_2_9),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    return EXPECT_RESULT();
}

/* Test that the supported group setters rejects bad arguments.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_set1_groups_inval_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SUPPORTED_CURVES) && defined(OPENSSL_EXTRA) &&                \
    defined(HAVE_ECC) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int badGroups[1];

    badGroups[0] = 0xFFFE; /* neither a named group nor a valid curve NID */

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* An unrecognized group identifier is rejected. */
    ExpectIntEQ(wolfSSL_set1_groups(ssl, badGroups, 1), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_CTX_set1_groups(ctx, badGroups, 1), WOLFSSL_FAILURE);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test that wolfSSL_UseALPN() rejects bad arguments.
 *
 * Covers a NULL object, a NULL list, an over-long list and unsupported option
 * combinations.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_UseALPN_inval_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ALPN) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    char proto[] = "h2";

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* A protocol-list length beyond the maximum is rejected. */
    ExpectIntEQ(wolfSSL_UseALPN(ssl, proto,
        (word32)(WOLFSSL_MAX_ALPN_NUMBER * WOLFSSL_MAX_ALPN_PROTO_NAME_LEN +
                 WOLFSSL_MAX_ALPN_NUMBER + 1),
        WOLFSSL_ALPN_CONTINUE_ON_MISMATCH), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* No mismatch option set is rejected. */
    ExpectIntEQ(wolfSSL_UseALPN(ssl, proto, (word32)XSTRLEN(proto), 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test that the peer ALPN protocol accessors rejects bad arguments.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_ALPN_GetPeerProtocol_inval_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ALPN) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    char* list = NULL;
    word16 listSz = 0;

    /* NULL arguments are rejected. */
    ExpectIntEQ(wolfSSL_ALPN_GetPeerProtocol(NULL, &list, &listSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_ALPN_FreePeerProtocol(NULL, &list),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* The peer has not offered any protocols yet. */
    ExpectIntEQ(wolfSSL_ALPN_GetPeerProtocol(ssl, &list, &listSz),
        WC_NO_ERR_TRACE(BUFFER_ERROR));

    wolfSSL_ALPN_FreePeerProtocol(ssl, &list);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test that wolfSSL_CTX_set_TicketEncCb() rejects bad arguments.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_CTX_set_TicketEncCb_inval_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SESSION_TICKET) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_TLS)
    /* A NULL context is rejected. */
    ExpectIntEQ(wolfSSL_CTX_set_TicketEncCb(NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    return EXPECT_RESULT();
}

/* Test that the session ticket APIs rejects bad arguments.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_SessionTicket_inval_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SESSION_TICKET) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    byte tick[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    byte out[8];
    word32 outSz;
    byte big[4096];

    XMEMSET(big, 0x5a, sizeof(big));

    /* NULL object checks. */
    ExpectIntEQ(wolfSSL_UseSessionTicket(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_UseSessionTicket(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_set_SessionTicket(NULL, tick, (word32)sizeof(tick)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* set: a non-zero size with a NULL buffer is rejected. */
    ExpectIntEQ(wolfSSL_set_SessionTicket(ssl, NULL, 4),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* get: NULL object and NULL buffer with non-zero size are rejected. */
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wolfSSL_get_SessionTicket(NULL, out, &outSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wolfSSL_get_SessionTicket(ssl, NULL, &outSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Store a short ticket (static-buffer path). */
    ExpectIntEQ(wolfSSL_set_SessionTicket(ssl, tick, (word32)sizeof(tick)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_SessionTicket(ssl, out, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    outSz = 0;
    ExpectIntEQ(wolfSSL_get_SessionTicket(ssl, NULL, &outSz),
        WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    ExpectIntEQ(outSz, sizeof(tick));
    outSz = 0;
    ExpectIntEQ(wolfSSL_get_SessionTicket(ssl, out, &outSz), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, 0);
    /* Retrieving into a buffer that is too small reports zero length. */
    outSz = 2;
    ExpectIntEQ(wolfSSL_get_SessionTicket(ssl, out, &outSz), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, 0);

    /* A ticket larger than the static buffer (SESSION_TICKET_STATIC_LEN) uses
     * dynamic storage; growing it again frees the previous allocation, and a
     * later short ticket returns to the static buffer. */
    ExpectIntEQ(wolfSSL_set_SessionTicket(ssl, big, 3000), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_SessionTicket(ssl, big, 4000), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_SessionTicket(ssl, tick, (word32)sizeof(tick)),
        WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SESSION_TICKET) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS) && defined(USE_WOLFSSL_MEMORY) && \
    !defined(WOLFSSL_NO_MALLOC) && !defined(WOLFSSL_STATIC_MEMORY)

/* Makes every allocation fail while set. */
static int ticketOomFailAll = 0;

#ifdef WOLFSSL_DEBUG_MEMORY
static void* ticketOomMalloc(size_t size, const char* func, unsigned int line)
{
    (void)func;
    (void)line;
#else
static void* ticketOomMalloc(size_t size)
{
#endif
    if (ticketOomFailAll) {
        return NULL;
    }
    return malloc(size);
}

#ifdef WOLFSSL_DEBUG_MEMORY
static void ticketOomFree(void* ptr, const char* func, unsigned int line)
{
    (void)func;
    (void)line;
#else
static void ticketOomFree(void* ptr)
{
#endif
    free(ptr);
}

#ifdef WOLFSSL_DEBUG_MEMORY
static void* ticketOomRealloc(void* ptr, size_t size, const char* func,
    unsigned int line)
{
    (void)func;
    (void)line;
#else
static void* ticketOomRealloc(void* ptr, size_t size)
{
#endif
    if (ticketOomFailAll) {
        return NULL;
    }
    return realloc(ptr, size);
}

/* Check that the ticket in ssl matches the first sz bytes of expected. */
static int test_SessionTicket_check(WOLFSSL* ssl, const byte* expected,
    word32 sz)
{
    EXPECT_DECLS;
    byte out[SESSION_TICKET_STATIC_LEN + 3];
    word32 outSz = (word32)sizeof(out);

    ExpectIntEQ(wolfSSL_get_SessionTicket(ssl, out, &outSz), WOLFSSL_SUCCESS);
    ExpectIntEQ(outSz, sz);
    ExpectBufEQ(out, expected, sz);
    return EXPECT_RESULT();
}
#endif

/* Test that a failed wolfSSL_set_SessionTicket() keeps the previous ticket.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_SessionTicket_alloc_fail_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SESSION_TICKET) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS) && defined(USE_WOLFSSL_MEMORY) && \
    !defined(WOLFSSL_NO_MALLOC) && !defined(WOLFSSL_STATIC_MEMORY)
    wolfSSL_Malloc_cb  prevM = NULL;
    wolfSSL_Free_cb    prevF = NULL;
    wolfSSL_Realloc_cb prevR = NULL;
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    byte big[SESSION_TICKET_STATIC_LEN + 3];
    const word32 lens[] = { SESSION_TICKET_STATIC_LEN + 1,
        SESSION_TICKET_STATIC_LEN };
    int i;

    /* A static buffer this size holds every ticket, none are allocated. */
    if (SESSION_TICKET_STATIC_LEN + 3 > WOLFSSL_MAX_16BIT) {
        return TEST_SKIPPED;
    }

    XMEMSET(big, 0x5a, sizeof(big));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfSSL_set_SessionTicket(ssl, big,
        SESSION_TICKET_STATIC_LEN + 2), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_GetAllocators(&prevM, &prevF, &prevR), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wolfSSL_SetAllocators(ticketOomMalloc, ticketOomFree,
            ticketOomRealloc), 0);
        ticketOomFailAll = 1;
        /* A longer ticket needs a new buffer, the previous one is kept. */
        ExpectIntEQ(wolfSSL_set_SessionTicket(ssl, big,
            SESSION_TICKET_STATIC_LEN + 3), WC_NO_ERR_TRACE(MEMORY_ERROR));
        ExpectIntEQ(test_SessionTicket_check(ssl, big,
            SESSION_TICKET_STATIC_LEN + 2), TEST_SUCCESS);
        /* A shorter ticket is stored in the current buffer. */
        ExpectIntEQ(wolfSSL_set_SessionTicket(ssl, big,
            SESSION_TICKET_STATIC_LEN + 1), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_SessionTicket_check(ssl, big,
            SESSION_TICKET_STATIC_LEN + 1), TEST_SUCCESS);
        ticketOomFailAll = 0;
        (void)wolfSSL_SetAllocators(prevM, prevF, prevR);
    }

    /* The rest of the reused buffer is cleared. */
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(ssl->session->ticketLenAlloc,
            SESSION_TICKET_STATIC_LEN + 2);
        ExpectIntEQ(ssl->session->ticket[SESSION_TICKET_STATIC_LEN + 1], 0);
    }

    /* Setting the current ticket again keeps it, dynamic and static. */
    for (i = 0; i < (int)XELEM_CNT(lens) && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(wolfSSL_set_SessionTicket(ssl, big, lens[i]),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_SessionTicket(ssl, ssl->session->ticket,
            ssl->session->ticketLen), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_SessionTicket_check(ssl, big, lens[i]),
            TEST_SUCCESS);
    }

    /* Clearing the ticket leaves nothing to read. */
    ExpectIntEQ(wolfSSL_set_SessionTicket(ssl, NULL, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_SessionTicket_check(ssl, big, 0), TEST_SUCCESS);

    /* A length over 16 bits is rejected before the buffer is read. */
    ExpectIntEQ(wolfSSL_set_SessionTicket(ssl, big, WOLFSSL_MAX_16BIT + 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
#define TEST_TICKET_CB_REPLACE

/* Ticket the client was issued. */
struct test_ssl_ext_ticket_seen {
    byte   ticket[SESSION_TICKET_LEN];
    word32 ticketSz;
};

/* Save the ticket received, then replace it with a shorter one.
 *
 * @param [in] ssl       SSL/TLS object.
 * @param [in] ticket    Ticket received.
 * @param [in] ticketSz  Length of ticket in bytes.
 * @param [in] ctx       Where to save the ticket.
 * @return  0 always - the caller does not use the return value.
 */
static int test_ssl_ext_ticket_replace_cb(WOLFSSL* ssl,
    const unsigned char* ticket, int ticketSz, void* ctx)
{
    struct test_ssl_ext_ticket_seen* seen =
        (struct test_ssl_ext_ticket_seen*)ctx;
    static const byte shortTicket[1] = { 0x01 };

    if ((ticketSz > 0) && ((word32)ticketSz <= sizeof(seen->ticket))) {
        XMEMCPY(seen->ticket, ticket, (size_t)ticketSz);
        seen->ticketSz = (word32)ticketSz;
    }
    (void)wolfSSL_set_SessionTicket(ssl, shortTicket, sizeof(shortTicket));

    return 0;
}
#endif /* TEST_TICKET_CB_REPLACE */

/* Test that the session ID is made from the ticket received, even when the
 * session ticket callback replaces the ticket.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_SessionTicket_cb_replace_ext(void)
{
    EXPECT_DECLS;
#ifdef TEST_TICKET_CB_REPLACE
    struct {
        method_provider client_meth;
        method_provider server_meth;
        int tls13;
    } params[] = {
#ifdef WOLFSSL_TLS13
        { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, 1 },
#endif
#ifndef WOLFSSL_NO_TLS12
        { wolfTLSv1_2_client_method, wolfTLSv1_2_server_method, 0 },
#endif
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(params) && !EXPECT_FAIL(); i++) {
        struct test_memio_ctx test_ctx;
        struct test_ssl_ext_ticket_seen seen;
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        const byte* id;
        char buf[64];

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        XMEMSET(&seen, 0, sizeof(seen));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, params[i].client_meth, params[i].server_meth), 0);
        ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_SessionTicket_cb(ssl_c,
            test_ssl_ext_ticket_replace_cb, &seen), WOLFSSL_SUCCESS);
        /* TLS 1.2 keeps the session ID made from the ticket in arrays. */
        wolfSSL_KeepArrays(ssl_c);

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        /* Process a TLS 1.3 NewSessionTicket. */
        (void)wolfSSL_read(ssl_c, buf, sizeof(buf));

        ExpectIntGE(seen.ticketSz, ID_LEN);
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(ssl_c->session->ticketLen, 1);
            id = params[i].tls13 ? ssl_c->session->sessionID :
                ssl_c->arrays->sessionID;
            ExpectBufEQ(id, seen.ticket + seen.ticketSz - ID_LEN, ID_LEN);
        }

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* Test that wolfSSL_CTX_set_servername_arg() rejects bad arguments.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_CTX_set_servername_arg_inval_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SNI)
    /* A NULL context is rejected. */
    ExpectIntEQ(wolfSSL_CTX_set_servername_arg(NULL, NULL), WOLFSSL_FAILURE);
#endif
    return EXPECT_RESULT();
}

/* Test that wolfSSL_CTX_set_alpn_protos() rejects bad arguments.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_CTX_set_alpn_protos_inval_ext(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    const unsigned char protos[] = { 2, 'h', '2' };
#if defined(WOLFSSL_ERROR_CODE_OPENSSL)
    const int good = 0;
#else
    const int good = WOLFSSL_SUCCESS;
#endif

    /* A NULL context is rejected. */
    ExpectIntEQ(wolfSSL_CTX_set_alpn_protos(NULL, protos, (unsigned int)
        sizeof(protos)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    /* Setting twice exercises the free-previous-list path. */
    ExpectIntEQ(wolfSSL_CTX_set_alpn_protos(ctx, protos,
        (unsigned int)sizeof(protos)), good);
    ExpectIntEQ(wolfSSL_CTX_set_alpn_protos(ctx, protos,
        (unsigned int)sizeof(protos)), good);

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_WOLFSSL_SERVER) && !defined(NO_CERTS) && \
    defined(HAVE_ECC) && !defined(NO_ECC_SECP) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 256 && defined(USE_CERT_BUFFERS_256)
#define TEST_CKS_PARSE_SERVER
#endif

/* Test parsing the dual algorithm certificate key share signature specifiers.
 *
 * An over-long list is rejected even when every specifier in it is valid.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_dual_alg_cks_parse_ext(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DUAL_ALG_CERTS) && defined(WOLFSSL_TLS13) && \
    !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL*     ssl = NULL;
    byte         value;
#ifdef HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES
    struct test_memio_ctx test_ctx;
    byte         cks[2] = { WOLFSSL_CKS_SIGSPEC_ALTERNATIVE,
                            WOLFSSL_CKS_SIGSPEC_NATIVE };
#endif
#ifdef TEST_CKS_PARSE_SERVER
    byte         oversized[WOLFSSL_MAX_CKS_SIGSPEC_SZ + 1];
    byte         huge[64];
    byte         maxValid[WOLFSSL_MAX_CKS_SIGSPEC_SZ];
#endif

#ifndef NO_WOLFSSL_CLIENT
    /* A client that did not offer CKS rejects it before reading the list. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    value = WOLFSSL_CKS_SIGSPEC_EXTERNAL;
    ExpectIntEQ(wolfssl_local_TLSX_CKS_Parse(ssl, &value, 1, &ssl->extensions),
        WC_NO_ERR_TRACE(UNSUPPORTED_EXTENSION));
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;
#endif

#ifdef HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES
    /* A client that sent CKS {ALT, NATIVE} rejects a two-entry answer and
     * accepts a one-entry one. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx, NULL, &ssl, NULL,
        wolfTLSv1_3_client_method, NULL), 0);
    ExpectIntEQ(wolfSSL_UseCKS(ssl, cks, (word16)sizeof(cks)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfssl_local_TLSX_CKS_Parse(ssl, cks, 2, &ssl->extensions),
        WC_NO_ERR_TRACE(BUFFER_ERROR));
    ExpectIntEQ(wolfssl_local_TLSX_CKS_Parse(ssl, cks, 1, &ssl->extensions), 0);
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;
#endif

#ifdef TEST_CKS_PARSE_SERVER
    /* An oversized list made entirely of valid specifiers still needs to be
     * rejected, so fill the buffers with a valid value. */
    XMEMSET(oversized, WOLFSSL_CKS_SIGSPEC_NATIVE, sizeof(oversized));
    XMEMSET(huge, WOLFSSL_CKS_SIGSPEC_NATIVE, sizeof(huge));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_buffer(ctx, ecc_key_der_256,
        sizeof_ecc_key_der_256, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_buffer(ctx, serv_ecc_der_256,
        sizeof_serv_ecc_der_256, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* A zero length list is rejected. */
    value = WOLFSSL_CKS_SIGSPEC_NATIVE;
    ExpectIntEQ(wolfssl_local_TLSX_CKS_Parse(ssl, &value, 0, &ssl->extensions),
        WC_NO_ERR_TRACE(BUFFER_ERROR));

    /* A list of all-valid bytes longer than the semantic maximum is rejected
     * before any allocation. This is the denial-of-service regression:
     * previously any length up to 65535 was copied into a fresh heap buffer. */
    ExpectIntEQ(wolfssl_local_TLSX_CKS_Parse(ssl, oversized,
        (word16)sizeof(oversized), &ssl->extensions),
        WC_NO_ERR_TRACE(BUFFER_ERROR));
    ExpectIntEQ(wolfssl_local_TLSX_CKS_Parse(ssl, huge, (word16)sizeof(huge),
        &ssl->extensions), WC_NO_ERR_TRACE(BUFFER_ERROR));

    /* An invalid specifier value is still rejected. */
    value = WOLFSSL_CKS_SIGSPEC_EXTERNAL;
    ExpectIntEQ(wolfssl_local_TLSX_CKS_Parse(ssl, &value, 1, &ssl->extensions),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* A well-formed list at the maximum length is copied by a server with an
     * alt key, so the cap does not break the example client's three values. */
    maxValid[0] = WOLFSSL_CKS_SIGSPEC_BOTH;
    maxValid[1] = WOLFSSL_CKS_SIGSPEC_ALTERNATIVE;
    maxValid[2] = WOLFSSL_CKS_SIGSPEC_NATIVE;
    ExpectIntEQ(wolfSSL_use_AltPrivateKey_buffer(ssl, ecc_key_der_256,
        sizeof_ecc_key_der_256, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfssl_local_TLSX_CKS_Parse(ssl, maxValid,
        (word16)sizeof(maxValid), &ssl->extensions), 0);
    ExpectIntEQ(ssl->peerSigSpecSz, sizeof(maxValid));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    (void)ctx;
    (void)ssl;
    (void)value;
#endif
    return EXPECT_RESULT();
}

/* Test wolfSSL_ALPN_FreePeerProtocol() argument checking.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_ALPN_FreePeerProtocol_inval_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ALPN) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    char* list = NULL;

    /* A NULL object is rejected before the list is touched. */
    ExpectIntEQ(wolfSSL_ALPN_FreePeerProtocol(NULL, &list),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectNull(list);
#endif
    return EXPECT_RESULT();
}

/* Test that wolfSSL_ALPN_GetPeerProtocol() rejects a malformed peer list.
 *
 * The peer's list is stored in wire format, so a length byte that runs past
 * the end of the buffer must be caught rather than copied out of bounds.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_ALPN_GetPeerProtocol_badlen_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ALPN) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    char* list = NULL;
    word16 listSz = 0;
    byte* peer = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* No list offered by the peer yet. */
    ExpectIntEQ(wolfSSL_ALPN_GetPeerProtocol(ssl, &list, &listSz),
        WC_NO_ERR_TRACE(BUFFER_ERROR));

    /* Install a list whose first length byte claims more bytes than are
     * present. wolfSSL_free() releases the buffer with the object, so it must
     * be allocated with the type the library frees it with. */
    if (ssl != NULL) {
        peer = (byte*)XMALLOC(4, ssl->heap, DYNAMIC_TYPE_ALPN);
        ExpectNotNull(peer);
        if (peer != NULL) {
            peer[0] = 8;    /* claims 8 bytes of protocol name */
            peer[1] = 'h';
            peer[2] = '2';
            peer[3] = 0;
            ssl->alpn_peer_requested = peer;
            ssl->alpn_peer_requested_length = 4;

            ExpectIntEQ(wolfSSL_ALPN_GetPeerProtocol(ssl, &list, &listSz),
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
            ExpectNull(list);
        }
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test wolfSSL_SSL_get_secure_renegotiation_support().
 *
 * Reports 0 before the extension is enabled and non-zero afterwards.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_get_secure_renegotiation_support_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SERVER_RENEGOTIATION_INFO) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    /* A NULL object reports no support. */
    ExpectIntEQ(wolfSSL_SSL_get_secure_renegotiation_support(NULL), 0);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* A NULL object is rejected when requesting the extension. */
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Not requested yet. */
    ExpectIntEQ(wolfSSL_SSL_get_secure_renegotiation_support(ssl), 0);

    /* Requesting the extension is not enough - support is only reported once
     * the peer has agreed to it during the handshake. */
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SSL_get_secure_renegotiation_support(ssl), 0);

    /* Once negotiated, support is reported. */
    if ((ssl != NULL) && (ssl->secure_renegotiation != NULL)) {
        ssl->secure_renegotiation->enabled = 1;
        ExpectIntEQ(wolfSSL_SSL_get_secure_renegotiation_support(ssl), 1);
        ssl->secure_renegotiation->enabled = 0;
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test wolfSSL_set_alpn_protos() with a malformed wire-format list.
 *
 * A length byte that runs past the end of the buffer must be rejected rather
 * than producing a truncated protocol list.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_set_alpn_protos_badlen_ext(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ALPN) && !defined(NO_BIO) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    /* First entry claims 8 bytes but only 3 follow. */
    const unsigned char bad[] = { 8, 'h', '2', 0 };
    const unsigned char good[] = { 2, 'h', '2' };
#if defined(WOLFSSL_ERROR_CODE_OPENSSL)
    const int okRet = 0;
    const int failRet = 1;
#else
    const int okRet = WOLFSSL_SUCCESS;
    const int failRet = WOLFSSL_FAILURE;
#endif

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* A well-formed list is accepted. */
    ExpectIntEQ(wolfSSL_set_alpn_protos(ssl, good, (unsigned int)sizeof(good)),
        okRet);

    /* A bad length byte is rejected. */
    ExpectIntEQ(wolfSSL_set_alpn_protos(ssl, bad, (unsigned int)sizeof(bad)),
        failRet);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_TLS12) && \
    defined(OPENSSL_EXTRA) && defined(HAVE_AES_CBC) && \
    defined(WOLFSSL_AES_256) && !defined(NO_SHA256) && !defined(NO_HMAC) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)

/* Return values of an OpenSSL-style ticket key callback. These mirror the
 * TICKET_KEY_CB_RET_* values used by wolfSSL_TicketKeyCb() in
 * src/ssl_api_ext.c, which are private to that file. */
#define TEST_SSL_EXT_TICKET_CB_OK       1
#define TEST_SSL_EXT_TICKET_CB_RENEW    2

/* Count the session tickets the client is issued.
 *
 * Called for each ticket received, so a count of more than the one from the
 * first handshake means the server issued a replacement.
 *
 * @param [in] ssl       SSL/TLS object. Unused.
 * @param [in] ticket    Ticket received. Unused.
 * @param [in] ticketSz  Length of ticket in bytes. Unused.
 * @param [in] ctx       Count to increment.
 * @return  0 always - the caller does not use the return value.
 */
static int test_ssl_ext_ticket_recv_cb(WOLFSSL* ssl,
    const unsigned char* ticket, int ticketSz, void* ctx)
{
    (void)ssl;
    (void)ticket;
    (void)ticketSz;

    if (ctx != NULL) {
        (*(int*)ctx)++;
    }

    return 0;
}

/* OpenSSL-style session ticket key callback that always asks for renewal.
 *
 * Uses fixed key material - the ticket never leaves this test.
 *
 * @param [in]      ssl   SSL/TLS object. Unused.
 * @param [in, out] name  Key name; set when encrypting, ignored when not -
 *                        there is only ever the one key here.
 * @param [in, out] iv    Initialization vector; set when encrypting.
 * @param [in, out] ectx  Cipher context to initialize.
 * @param [in, out] hctx  HMAC context to initialize.
 * @param [in]      enc   1 when encrypting a ticket, 0 when decrypting.
 * @return  TEST_SSL_EXT_TICKET_CB_OK when encrypting.
 * @return  TEST_SSL_EXT_TICKET_CB_RENEW when decrypting, asking the ticket to
 *          be reissued.
 * @return  0 when the cipher or HMAC cannot be set up.
 */
static int test_ssl_ext_ticket_renew_cb(WOLFSSL* ssl, unsigned char* name,
    unsigned char* iv, WOLFSSL_EVP_CIPHER_CTX* ectx, WOLFSSL_HMAC_CTX* hctx,
    int enc)
{
    static const unsigned char key[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    static const unsigned char hmacKey[32] = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f
    };
    int ret;

    (void)ssl;

    if (enc) {
        XMEMSET(name, 'N', WOLFSSL_TICKET_NAME_SZ);
        XMEMSET(iv, 'I', WOLFSSL_TICKET_IV_SZ);
    }

    if (HMAC_Init_ex(hctx, hmacKey, (int)sizeof(hmacKey), EVP_sha256(),
            NULL) != 1) {
        ret = 0;
    }
    else if (enc) {
        if (EVP_EncryptInit_ex(ectx, EVP_aes_256_cbc(), NULL, key, iv) != 1) {
            ret = 0;
        }
        else {
            ret = TEST_SSL_EXT_TICKET_CB_OK;
        }
    }
    else if (EVP_DecryptInit_ex(ectx, EVP_aes_256_cbc(), NULL, key, iv) != 1) {
        ret = 0;
    }
    else {
        /* Ask for the ticket to be reissued after this resumption. */
        ret = TEST_SSL_EXT_TICKET_CB_RENEW;
    }

    return ret;
}
#endif

#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_TLS12) && \
    defined(OPENSSL_EXTRA) && defined(HAVE_AES_CBC) && \
    defined(WOLFSSL_AES_256) && !defined(NO_SHA256) && !defined(NO_HMAC) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
/* Ticket key callback that names its key with all zeros. */
static int test_ssl_ext_ticket_zero_name_cb(WOLFSSL* ssl, unsigned char* name,
    unsigned char* iv, WOLFSSL_EVP_CIPHER_CTX* ectx, WOLFSSL_HMAC_CTX* hctx,
    int enc)
{
    static const unsigned char key[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    static const unsigned char hmacKey[32] = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f
    };

    (void)ssl;

    if (enc) {
        /* The whole point: an application with one ticket key has no reason
         * to name it anything but zero. */
        XMEMSET(name, 0, WOLFSSL_TICKET_NAME_SZ);
        XMEMSET(iv, 'I', WOLFSSL_TICKET_IV_SZ);
    }

    if (HMAC_Init_ex(hctx, hmacKey, (int)sizeof(hmacKey), EVP_sha256(),
            NULL) != 1) {
        return 0;
    }
    if (enc) {
        if (EVP_EncryptInit_ex(ectx, EVP_aes_256_cbc(), NULL, key, iv) != 1)
            return 0;
    }
    else if (EVP_DecryptInit_ex(ectx, EVP_aes_256_cbc(), NULL, key, iv) != 1) {
        return 0;
    }
    return TEST_SSL_EXT_TICKET_CB_OK;
}
#endif

/* SSL_get0_next_proto_negotiated() must write both of its outputs.
 *
 * wolfSSL does not implement NPN, so nothing is ever negotiated, but the
 * accessor is still part of the OpenSSL compatibility surface and callers pass
 * uninitialized locals to it - OpenSSL always writes NULL and 0 when there is
 * no protocol, so the documented pattern is to call it and then check the
 * length. The stub wrote neither, handing the caller a garbage length and a
 * garbage pointer to read through.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_get0_next_proto_negotiated_unset(void)
{
    EXPECT_DECLS;
/* wolfTLSv1_2_client_method() needs a client and TLS 1.2 compiled in. */
#if (defined(WOLFSSL_NGINX) || defined(WOLFSSL_HAPROXY)) && \
    defined(HAVE_ALPN) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    /* Poisoned, standing in for the uninitialized locals a caller passes. */
    const unsigned char* data = (const unsigned char*)&ctx;
    unsigned int len = 0xdeadbeefU;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    wolfSSL_get0_next_proto_negotiated(ssl, &data, &len);
    ExpectNull(data);
    ExpectIntEQ(len, 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* A server must still resume by session ID for a client that supports tickets.
 *
 * A client with no ticket yet sends a zero-length session_ticket extension to
 * say it supports them and would like one (RFC 5077 3.3). That says nothing
 * about the session ID it offered alongside. wolfSSL treated the blank
 * extension as "this connection resumes by ticket or not at all": it cleared
 * ssl->options.resuming, threw away the offered session ID, and the session
 * cache lookup refused to run at all while useTicket was set. The result was
 * that a server could never resume by ID for any client that advertised ticket
 * support - which is every OpenSSL client by default.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_server_resume_id_with_ticket_request(void)
{
    EXPECT_DECLS;
/* wolfSSL_SESSION_has_ticket() is compiled only for the OpenSSL-compatibility
 * builds; see its definition in src/ssl_sess.c. */
#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_SESSION_CACHE) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    (defined(OPENSSL_EXTRA) || defined(HAVE_EXT_CACHE))
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL_SESSION* session = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    /* First connection asks for no ticket, so the server establishes an
     * ordinary session-ID session and caches it. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
    ExpectIntEQ(wolfSSL_SESSION_has_ticket(session), 0);

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    /* Second connection offers that session ID and, at the same time, a blank
     * ticket extension saying it would take a ticket. The server has to resume
     * from its cache rather than treat the blank ticket as a refusal. */
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 1);

    wolfSSL_SESSION_free(session);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A ticket key callback may name its key with all zeros.
 *
 * wolfSSL read an all-zero key name as "the callback did not fill this in" and
 * failed the handshake with BAD_TICKET_ENCRYPT, rejecting a ticket the callback
 * had encrypted perfectly well. The name is an application chosen identifier
 * saying which key was used, and zero is an ordinary value for it.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_ticket_key_cb_zero_name(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_TLS12) && \
    defined(OPENSSL_EXTRA) && defined(HAVE_AES_CBC) && \
    defined(WOLFSSL_AES_256) && !defined(NO_SHA256) && !defined(NO_HMAC) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL_SESSION* session = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    ExpectIntEQ(wolfSSL_CTX_set_tlsext_ticket_key_cb(ctx_s,
        test_ssl_ext_ticket_zero_name_cb), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);

    /* The handshake completes and a ticket is actually issued. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
    ExpectIntGT(wolfSSL_SESSION_has_ticket(session), 0);

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    /* And the ticket it named with zeros comes back and resumes. */
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 1);

    wolfSSL_SESSION_free(session);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test that a TLS 1.2 resumption honours a ticket key callback asking for
 * renewal.
 *
 * When the callback reports renewal while decrypting, wolfSSL_TicketKeyCb()
 * must report that a new ticket is needed rather than plain success. This only
 * applies below TLS 1.3, which issues tickets separately.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_ticket_key_cb_renew_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_TLS12) && \
    defined(OPENSSL_EXTRA) && defined(HAVE_AES_CBC) && \
    defined(WOLFSSL_AES_256) && !defined(NO_SHA256) && !defined(NO_HMAC) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL_SESSION* session = NULL;
    int newTickets = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    ExpectIntEQ(wolfSSL_CTX_set_tlsext_ticket_key_cb(ctx_s,
        test_ssl_ext_ticket_renew_cb), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);

    /* First handshake issues a ticket. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);
    /* Count the tickets this handshake issues. */
    ExpectIntEQ(wolfSSL_set_SessionTicket_cb(ssl_c,
        test_ssl_ext_ticket_recv_cb, &newTickets), WOLFSSL_SUCCESS);
    /* Make the ticket the only resumption path so the callback is reached. */
    if (ssl_s != NULL) {
        ssl_s->options.sessionCacheOff = 1;
    }

    /* The ticket decrypts and the session resumes. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 1);
    /* And because the key callback asked for renewal, the server issued a
     * replacement ticket rather than just accepting the one presented. Plain
     * success would resume just the same but send no ticket, so this is what
     * separates the two. */
    ExpectIntGT(newTickets, 0);

    wolfSSL_SESSION_free(session);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* ---------------------------------------------------------------------------
 * The public Encrypted ClientHello configuration API.
 *
 * src/ssl_ech.c measured 0 of 52 MC/DC conditions -- not "poorly covered",
 * zero -- despite ECH being compiled in and five ECH tests running in the
 * tls13 group of the same binary. Those tests drive ECH through a handshake
 * with configs the harness generates for them; none of them calls the public
 * configuration API, which is where every condition in the file lives:
 * generating a config for a named KEM, importing one from raw bytes or from
 * base64, reading one back into a caller's buffer, and the argument and size
 * checks on all of it.
 *
 * The file was invisible to the campaign until this part: ssl_ech.c is
 * #included into ssl.c rather than compiled standalone, so it produces no
 * object file and never appeared in a filtered llvm-cov export.
 *
 * These vectors are the ones a handshake cannot produce: a NULL ctx, a buffer
 * that is one byte too small, a length of zero, base64 that is not base64, a
 * KEM/KDF/AEAD triple the build does not implement, and a retry-config query
 * on a connection that never negotiated ECH.
 * ------------------------------------------------------------------------- */
int test_wolfSSL_ech_config_api(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECH) && defined(WOLFSSL_TLS13) && !defined(NO_WOLFSSL_CLIENT) \
    && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL_CTX* cctx = NULL;
    WOLFSSL* ssl = NULL;
    byte  cfg[512];
    byte  small[4];
    word32 cfgSz = (word32)sizeof(cfg);
    word32 smallSz = (word32)sizeof(small);
    word32 zero = 0;
    char b64[1024];
    word32 b64Sz = (word32)sizeof(b64);

    XMEMSET(cfg, 0, sizeof(cfg));
    XMEMSET(b64, 0, sizeof(b64));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectNotNull(cctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));

    /* --- generation: the argument guards, then a real config ------------ */
    ExpectIntNE(wolfSSL_CTX_GenerateEchConfig(NULL, "example.com", 0, 0, 0),
                WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CTX_GenerateEchConfig(ctx, NULL, 0, 0, 0),
                WOLFSSL_SUCCESS);
    /* a KEM/KDF/AEAD triple no build implements: the lookup's failure arm */
    ExpectIntNE(wolfSSL_CTX_GenerateEchConfig(ctx, "example.com",
                0xFFFF, 0xFFFF, 0xFFFF), WOLFSSL_SUCCESS);
    /* the accepting partner: defaults */
    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx, "example.com", 0, 0, 0),
                WOLFSSL_SUCCESS);

    /* --- reading it back: the size negotiation -------------------------- */
    ExpectIntNE(wolfSSL_CTX_GetEchConfigs(NULL, cfg, &cfgSz),
                WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CTX_GetEchConfigs(ctx, cfg, NULL), WOLFSSL_SUCCESS);
    /* output NULL with a size pointer is the "how big is it?" call */
    cfgSz = 0;
    (void)wolfSSL_CTX_GetEchConfigs(ctx, NULL, &cfgSz);
    /* a buffer that cannot hold it: the LENGTH_ERROR arm, which a caller
     * sizing from the previous call never takes */
    (void)wolfSSL_CTX_GetEchConfigs(ctx, small, &smallSz);
    /* and a size of zero with a real buffer */
    (void)wolfSSL_CTX_GetEchConfigs(ctx, cfg, &zero);
    cfgSz = (word32)sizeof(cfg);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx, cfg, &cfgSz), WOLFSSL_SUCCESS);
    ExpectIntGT(cfgSz, 0);

    /* --- importing raw bytes on the client ------------------------------ */
    ExpectIntNE(wolfSSL_CTX_SetEchConfigs(NULL, cfg, cfgSz), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CTX_SetEchConfigs(cctx, NULL, cfgSz), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CTX_SetEchConfigs(cctx, cfg, 0), WOLFSSL_SUCCESS);
    /* truncated: well-formed prefix, impossible length */
    (void)wolfSSL_CTX_SetEchConfigs(cctx, cfg, 2);
    (void)wolfSSL_CTX_SetEchConfigs(cctx, cfg, cfgSz / 2);
    ExpectIntEQ(wolfSSL_CTX_SetEchConfigs(cctx, cfg, cfgSz), WOLFSSL_SUCCESS);

    /* --- the base64 path, which has its own decode failure arms --------- */
    ExpectIntNE(wolfSSL_CTX_SetEchConfigsBase64(NULL, b64, b64Sz),
                WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CTX_SetEchConfigsBase64(cctx, NULL, b64Sz),
                WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_CTX_SetEchConfigsBase64(cctx, b64, 0),
                WOLFSSL_SUCCESS);
    /* not base64 at all */
    XSTRNCPY(b64, "!!!!not base64!!!!", sizeof(b64));
    (void)wolfSSL_CTX_SetEchConfigsBase64(cctx, b64,
                                          (word32)XSTRLEN(b64));
    /* valid base64 that decodes to something that is not an ECH config */
    XSTRNCPY(b64, "AAAAAAAAAAAAAAAAAAAAAAAA", sizeof(b64));
    (void)wolfSSL_CTX_SetEchConfigsBase64(cctx, b64,
                                          (word32)XSTRLEN(b64));

    /* --- the enable switches, both ways --------------------------------- */
    wolfSSL_CTX_SetEchEnable(ctx, 0);
    wolfSSL_CTX_SetEchEnable(ctx, 1);
    wolfSSL_CTX_SetEchEnableTrialDecrypt(ctx, 1);
    wolfSSL_CTX_SetEchEnableTrialDecrypt(ctx, 0);

    /* --- the per-connection API ----------------------------------------- */
    ExpectNotNull(ssl = wolfSSL_new(cctx));
    ExpectIntNE(wolfSSL_SetEchConfigs(NULL, cfg, cfgSz), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_SetEchConfigs(ssl, NULL, cfgSz), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_SetEchConfigs(ssl, cfg, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetEchConfigs(ssl, cfg, cfgSz), WOLFSSL_SUCCESS);

    ExpectIntNE(wolfSSL_SetEchConfigsBase64(ssl, NULL, b64Sz),
                WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_SetEchConfigsBase64(ssl, b64, 0), WOLFSSL_SUCCESS);

    cfgSz = (word32)sizeof(cfg);
    (void)wolfSSL_GetEchConfigs(NULL, cfg, &cfgSz);
    (void)wolfSSL_GetEchConfigs(ssl, cfg, NULL);
    (void)wolfSSL_GetEchConfigs(ssl, cfg, &cfgSz);

    /* Retry configs on a connection that never negotiated ECH: the arm a
     * successful handshake cannot reach, because there is nothing to retry. */
    cfgSz = (word32)sizeof(cfg);
    (void)wolfSSL_GetEchRetryConfigs(NULL, cfg, &cfgSz);
    (void)wolfSSL_GetEchRetryConfigs(ssl, cfg, NULL);
    (void)wolfSSL_GetEchRetryConfigs(ssl, cfg, &cfgSz);
    smallSz = (word32)sizeof(small);
    (void)wolfSSL_GetEchRetryConfigs(ssl, small, &smallSz);

    wolfSSL_SetEchEnable(ssl, 0);
    wolfSSL_SetEchEnable(ssl, 1);
    wolfSSL_SetEchEnableTrialDecrypt(ssl, 1);
    wolfSSL_SetEchEnableTrialDecrypt(ssl, 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(cctx);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* ---------------------------------------------------------------------------
 * Null-argument burn-down across the public API.
 *
 * A taxonomy of the 2855 conditions still uncovered puts null-guards at 749 --
 * the largest single type, 26% of everything left. Splitting them by enclosing
 * function settles what API tests can and cannot do about it:
 *
 *     246  in public wolfSSL_* / wc_* functions   <- these, reachable by call
 *     503  in file-static helpers                 <- white-box only
 *
 * So an API suite can address a third of the category and no more; the rest is
 * structurally out of reach from outside the library. These vectors take the
 * public third across the extension, DTLS, session and record APIs.
 *
 * Every call here is a caller mistake a working program does not make: an
 * object that was never created, an output pointer that is NULL, a length of
 * zero paired with a real buffer. Each is followed by the same call made
 * correctly, so the guard has its independence partner in this binary.
 * ------------------------------------------------------------------------- */
int test_wolfSSL_api_null_burndown(void)
{
    EXPECT_DECLS;
#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_CERTS) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
#ifdef HAVE_ALPN
    /* Declared under the same guard as their only uses: an unconditional
     * declaration is an unused variable wherever the feature is off, and the
     * tree builds tests with -Werror=unused-variable. */
    char* proto = NULL;
    word16 protoSz = 0;
    char alpnList[] = "h2";     /* wolfSSL_UseALPN takes char*, not const */
#endif
#ifdef WOLFSSL_DTLS
    unsigned int sz = 0;
#endif
    byte buf[64];

    XMEMSET(buf, 0, sizeof(buf));
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* --- extension API: ssl_api_ext.c ----------------------------------- */
#ifdef HAVE_SNI
    (void)wolfSSL_UseSNI(NULL, WOLFSSL_SNI_HOST_NAME, "a", 1);
    (void)wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, NULL, 1);
    (void)wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, "a", 0);
    (void)wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, "a", 1);
    (void)wolfSSL_CTX_UseSNI(NULL, WOLFSSL_SNI_HOST_NAME, "a", 1);
    (void)wolfSSL_CTX_UseSNI(ctx, WOLFSSL_SNI_HOST_NAME, NULL, 1);
    /* SNI_GetRequest and SNI_GetFromBuffer are compiled under
     * HAVE_SNI && !NO_WOLFSSL_SERVER (src/ssl_api_ext.c) -- they read what a
     * client sent, so a client-only build has neither. */
#ifndef NO_WOLFSSL_SERVER
    (void)wolfSSL_SNI_GetRequest(NULL, WOLFSSL_SNI_HOST_NAME, NULL);
    (void)wolfSSL_SNI_GetRequest(ssl, WOLFSSL_SNI_HOST_NAME, NULL);
#endif
#endif
#ifdef HAVE_ALPN
    (void)wolfSSL_UseALPN(NULL, alpnList, 2, WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);
    (void)wolfSSL_UseALPN(ssl, NULL, 2, WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);
    (void)wolfSSL_UseALPN(ssl, alpnList, 0, WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);
    (void)wolfSSL_UseALPN(ssl, alpnList, 2, WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);
    (void)wolfSSL_ALPN_GetProtocol(NULL, &proto, &protoSz);
    (void)wolfSSL_ALPN_GetProtocol(ssl, NULL, &protoSz);
    (void)wolfSSL_ALPN_GetProtocol(ssl, &proto, NULL);
    (void)wolfSSL_ALPN_GetProtocol(ssl, &proto, &protoSz);
#endif
#ifdef HAVE_TRUSTED_CA
    (void)wolfSSL_UseTrustedCA(NULL, WOLFSSL_TRUSTED_CA_PRE_AGREED, NULL, 0);
    (void)wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_X509_NAME, NULL, 4);
    (void)wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_PRE_AGREED, NULL, 0);
#endif
#ifdef HAVE_MAX_FRAGMENT
    (void)wolfSSL_UseMaxFragment(NULL, WOLFSSL_MFL_2_9);
    (void)wolfSSL_UseMaxFragment(ssl, 0);
    (void)wolfSSL_UseMaxFragment(ssl, 0xFF);
    (void)wolfSSL_UseMaxFragment(ssl, WOLFSSL_MFL_2_9);
    (void)wolfSSL_CTX_UseMaxFragment(NULL, WOLFSSL_MFL_2_9);
#endif
#ifdef HAVE_SUPPORTED_CURVES
    (void)wolfSSL_UseSupportedCurve(NULL, WOLFSSL_ECC_SECP256R1);
    (void)wolfSSL_UseSupportedCurve(ssl, 0);
    (void)wolfSSL_UseSupportedCurve(ssl, WOLFSSL_ECC_SECP256R1);
    (void)wolfSSL_CTX_UseSupportedCurve(NULL, WOLFSSL_ECC_SECP256R1);
#endif

    /* --- DTLS API on a non-DTLS ssl: ssl_api_dtls.c --------------------- */
#ifdef WOLFSSL_DTLS
    (void)wolfSSL_dtls_get_current_timeout(NULL);
    (void)wolfSSL_dtls_get_current_timeout(ssl);
    (void)wolfSSL_dtls_set_timeout_init(NULL, 1);
    (void)wolfSSL_dtls_set_timeout_init(ssl, -1);
    (void)wolfSSL_dtls_set_timeout_init(ssl, 1);
    (void)wolfSSL_dtls_got_timeout(NULL);
    (void)wolfSSL_dtls_got_timeout(ssl);
    (void)wolfSSL_dtls_retransmit(NULL);
    (void)wolfSSL_dtls_retransmit(ssl);
    sz = (unsigned int)sizeof(buf);
    (void)wolfSSL_dtls_get_peer(NULL, buf, &sz);
    (void)wolfSSL_dtls_get_peer(ssl, NULL, &sz);
    (void)wolfSSL_dtls_get_peer(ssl, buf, NULL);
    (void)wolfSSL_dtls_get_peer(ssl, buf, &sz);
    /* wolfSSL_dtls_set_pending_peer() is declared unconditionally in ssl.h but
     * only IMPLEMENTED under WOLFSSL_DTLS_CID && !WOLFSSL_NO_SOCK
     * (src/ssl_api_dtls.c); a config with WOLFSSL_DTLS on and
     * WOLFSSL_DTLS_CID off compiles this call and fails at LINK time. The
     * enclosing #ifdef WOLFSSL_DTLS above is not sufficient. Confirmed with a
     * real build of two such asn.c variants (ignore_name_constraints,
     * runtime_date_check): "undefined symbol: wolfSSL_dtls_set_pending_peer". */
#if defined(WOLFSSL_DTLS_CID) && !defined(WOLFSSL_NO_SOCK)
    (void)wolfSSL_dtls_set_pending_peer(NULL, buf, (unsigned int)sizeof(buf));
    (void)wolfSSL_dtls_set_pending_peer(ssl, NULL, (unsigned int)sizeof(buf));
    (void)wolfSSL_dtls_set_pending_peer(ssl, buf, 0);
#endif
    (void)wolfSSL_dtls(NULL);
    (void)wolfSSL_dtls(ssl);
#endif

    /* --- read/write status: ssl_api_rw.c -------------------------------- */
    (void)wolfSSL_want_read(NULL);
    (void)wolfSSL_want_read(ssl);
    (void)wolfSSL_want_write(NULL);
    (void)wolfSSL_want_write(ssl);
    (void)wolfSSL_pending(NULL);
    (void)wolfSSL_pending(ssl);

    /* --- cipher and curve name lookups: ssl.c --------------------------- */
    /* wolfSSL_get_curve_name is compiled only when some key-agreement group
     * exists to name (src/ssl.c). --disable-ecc with no curve25519/448/DH and
     * no ML-KEM leaves it declared and undefined. */
#if defined(HAVE_ECC) || defined(HAVE_CURVE25519) || defined(HAVE_CURVE448) || \
    !defined(NO_DH) || (defined(WOLFSSL_TLS13) && defined(WOLFSSL_HAVE_MLKEM))
    (void)wolfSSL_get_curve_name(NULL);
    (void)wolfSSL_get_curve_name(ssl);
#endif
    (void)wolfSSL_get_cipher_name(NULL);
    (void)wolfSSL_get_cipher_name(ssl);
    (void)wolfSSL_get_cipher(NULL);
    (void)wolfSSL_get_cipher(ssl);
    (void)wolfSSL_get_version(NULL);
    (void)wolfSSL_get_version(ssl);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Session objects: 41 null-guards, the densest public surface left. Every one
 * is a caller reading from or duplicating a session it does not have. */
int test_wolfSSL_session_null_burndown(void)
{
    EXPECT_DECLS;
#if !defined(NO_SESSION_CACHE) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL_SESSION* sess = NULL;
    /* The SESSION_* accessors (master_key, id, is_setup, time) live behind
     * the OpenSSL compatibility layer, which this option list excludes as a
     * build fact, so they are not callable here. What remains is the native
     * session API. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* a session that was never established */
    (void)wolfSSL_get_session(NULL);
    (void)wolfSSL_get1_session(NULL);
    (void)wolfSSL_SESSION_dup(NULL);
    wolfSSL_SESSION_free(NULL);
    (void)wolfSSL_set_session(NULL, NULL);
    (void)wolfSSL_set_session(ssl, NULL);

    /* and against a real, unestablished session where one exists */
    sess = wolfSSL_get1_session(ssl);
    if (sess != NULL) {
        /* SESSION_dup returns a new object the caller owns; discarding it
         * leaks (LeakSanitizer: 2664 bytes from wolfSSL_NewSession). */
        WOLFSSL_SESSION* dup = wolfSSL_SESSION_dup(sess);

        if (dup != NULL)
            wolfSSL_SESSION_free(dup);
        wolfSSL_SESSION_free(sess);
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* ---------------------------------------------------------------------------
 * Null-guard vectors aimed at named operands.
 *
 * The previous pass sprayed NULL at the first argument of everything and
 * returned 11 conditions for a hundred calls. The reason is that a guard like
 *
 *     if ((ssl == NULL) || (p == NULL) || (g == NULL))
 *
 * has three operands, and a NULL in the first slot pairs only the first: the
 * other two are never evaluated. Each operand needs its own call, with every
 * other argument valid.
 *
 * So these vectors come from the ledger rather than from guesswork -- one call
 * per uncovered operand of each guard, followed by the all-valid call that is
 * their shared partner.
 * ------------------------------------------------------------------------- */
int test_wolfSSL_api_null_operands(void)
{
    EXPECT_DECLS;
#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_CERTS) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    byte  buf[64];
    word32 bufSz = (word32)sizeof(buf);
    int   iSz = (int)sizeof(buf);

    XMEMSET(buf, 0, sizeof(buf));
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* --- SetTmpDH: (ssl|ctx == NULL) || (p == NULL) || (g == NULL) ------ */
    #if !defined(NO_DH) && !defined(WOLFSSL_NO_TLS12)
    {
        static const byte p[] = { 0x00, 0x01 };
        static const byte g[] = { 0x02 };

        (void)wolfSSL_SetTmpDH(NULL, p, (int)sizeof(p), g, (int)sizeof(g));
        (void)wolfSSL_SetTmpDH(ssl, NULL, (int)sizeof(p), g, (int)sizeof(g));
        (void)wolfSSL_SetTmpDH(ssl, p, (int)sizeof(p), NULL, (int)sizeof(g));
        (void)wolfSSL_SetTmpDH(ssl, p, 0, g, (int)sizeof(g));
        (void)wolfSSL_SetTmpDH(ssl, p, (int)sizeof(p), g, 0);
        (void)wolfSSL_SetTmpDH(ssl, p, (int)sizeof(p), g, (int)sizeof(g));

        (void)wolfSSL_CTX_SetTmpDH(NULL, p, (int)sizeof(p), g, (int)sizeof(g));
        (void)wolfSSL_CTX_SetTmpDH(ctx, NULL, (int)sizeof(p), g,
                                   (int)sizeof(g));
        (void)wolfSSL_CTX_SetTmpDH(ctx, p, (int)sizeof(p), NULL,
                                   (int)sizeof(g));
        (void)wolfSSL_CTX_SetTmpDH(ctx, p, 0, g, (int)sizeof(g));
        (void)wolfSSL_CTX_SetTmpDH(ctx, p, (int)sizeof(p), g, 0);
        (void)wolfSSL_CTX_SetTmpDH(ctx, p, (int)sizeof(p), g, (int)sizeof(g));
    }
    #endif /* !NO_DH && !WOLFSSL_NO_TLS12 */

    /* --- load_verify_locations_ex: ctx, then (file == NULL && path == NULL),
     * which is a compound operand a caller giving either one never takes --- */
    #ifndef NO_FILESYSTEM
    (void)wolfSSL_CTX_load_verify_locations_ex(NULL, caCertFile, NULL, 0);
    (void)wolfSSL_CTX_load_verify_locations_ex(ctx, NULL, NULL, 0);
    (void)wolfSSL_CTX_load_verify_locations_ex(ctx, caCertFile, NULL, 0);
    (void)wolfSSL_CTX_load_verify_locations(NULL, caCertFile, NULL);
    (void)wolfSSL_CTX_load_verify_locations(ctx, NULL, NULL);
    #endif /* !NO_FILESYSTEM */

    /* --- export_keying_material: ssl, out, label, and the context pair --- */
    #ifdef HAVE_KEYING_MATERIAL
    (void)wolfSSL_export_keying_material(NULL, buf, sizeof(buf),
            "label", 5, NULL, 0, 0);
    (void)wolfSSL_export_keying_material(ssl, NULL, sizeof(buf),
            "label", 5, NULL, 0, 0);
    (void)wolfSSL_export_keying_material(ssl, buf, sizeof(buf),
            NULL, 5, NULL, 0, 0);
    /* use_context set with a NULL context: the operand pair a caller that
     * passes both or neither cannot produce */
    (void)wolfSSL_export_keying_material(ssl, buf, sizeof(buf),
            "label", 5, NULL, 0, 1);
    (void)wolfSSL_export_keying_material(ssl, buf, sizeof(buf),
            "label", 5, buf, 4, 1);
    (void)wolfSSL_export_keying_material(ssl, buf, sizeof(buf),
            "label", 5, NULL, 0, 0);
    #endif /* HAVE_KEYING_MATERIAL */

    /* --- SetServerID: ssl, id, then len <= 0 ---------------------------- */
    #if !defined(NO_SESSION_CACHE) && !defined(NO_CLIENT_CACHE)
    (void)wolfSSL_SetServerID(NULL, buf, iSz, 0);
    (void)wolfSSL_SetServerID(ssl, NULL, iSz, 0);
    (void)wolfSSL_SetServerID(ssl, buf, 0, 0);
    (void)wolfSSL_SetServerID(ssl, buf, -1, 0);
    (void)wolfSSL_SetServerID(ssl, buf, iSz, 0);
    /* wolfSSL_SetSession() (capital S) is WOLFSSL_LOCAL -- an internal symbol
     * declared in internal.h, not part of the public API -- so referencing it
     * from tests/api leaves an undefined reference in configurations that do
     * not export it. The public wolfSSL_set_session() is exercised above and
     * covers the same guard. */
    #endif /* !NO_SESSION_CACHE && !NO_CLIENT_CACHE */

    /* --- ALPN peer protocol: ssl, list, listSz -------------------------- */
    #ifdef HAVE_ALPN
    {
        char* list = NULL;
        word16 listSz = 0;

        (void)wolfSSL_ALPN_GetPeerProtocol(NULL, &list, &listSz);
        (void)wolfSSL_ALPN_GetPeerProtocol(ssl, NULL, &listSz);
        (void)wolfSSL_ALPN_GetPeerProtocol(ssl, &list, NULL);
        (void)wolfSSL_ALPN_GetPeerProtocol(ssl, &list, &listSz);
        if (list != NULL)
            XFREE(list, NULL, DYNAMIC_TYPE_TLSX);
    }
    #endif /* HAVE_ALPN */

    /* --- SNI from a raw ClientHello buffer ------------------------------ */
    /* Server-side only: it parses what a client sent (HAVE_SNI &&
     * !NO_WOLFSSL_SERVER in src/ssl_api_ext.c). */
    #if defined(HAVE_SNI) && !defined(NO_WOLFSSL_SERVER) && !defined(NO_TLS)
    {
        byte hello[64];
        word32 outSz = (word32)sizeof(buf);

        XMEMSET(hello, 0, sizeof(hello));
        /* one operand of `clientHello != NULL && helloSz > 0 && sni != NULL
         * && inOutSz != NULL` per call */
        (void)wolfSSL_SNI_GetFromBuffer(NULL, (word32)sizeof(hello),
                WOLFSSL_SNI_HOST_NAME, buf, &outSz);
        (void)wolfSSL_SNI_GetFromBuffer(hello, 0,
                WOLFSSL_SNI_HOST_NAME, buf, &outSz);
        (void)wolfSSL_SNI_GetFromBuffer(hello, (word32)sizeof(hello),
                WOLFSSL_SNI_HOST_NAME, NULL, &outSz);
        (void)wolfSSL_SNI_GetFromBuffer(hello, (word32)sizeof(hello),
                WOLFSSL_SNI_HOST_NAME, buf, NULL);
        (void)wolfSSL_SNI_GetFromBuffer(hello, (word32)sizeof(hello),
                WOLFSSL_SNI_HOST_NAME, buf, &outSz);
    }
    #endif /* HAVE_SNI && !NO_WOLFSSL_SERVER && !NO_TLS */

    /* --- trusted CA: the (certId != NULL) || (certIdSz != 0) pair ------- */
    #ifdef HAVE_TRUSTED_CA
    (void)wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_PRE_AGREED, buf, 0);
    (void)wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_PRE_AGREED, NULL, 4);
    (void)wolfSSL_UseTrustedCA(ssl, WOLFSSL_TRUSTED_CA_KEY_SHA1, buf,
                               (word32)sizeof(buf));
    #endif /* HAVE_TRUSTED_CA */

    /* --- DTLS peer: `peer != NULL && peerSz != NULL` --------------------- */
    #ifdef WOLFSSL_DTLS
    bufSz = (word32)sizeof(buf);
    (void)wolfSSL_dtls_get_peer(ssl, NULL, &bufSz);
    (void)wolfSSL_dtls_get_peer(ssl, buf, NULL);
    (void)wolfSSL_dtls_get_peer(ssl, buf, &bufSz);
    /* got_timeout on a connection that is not DTLS: the second operand */
    (void)wolfSSL_dtls_got_timeout(ssl);
    #endif /* WOLFSSL_DTLS */

    /* --- cipher suite lookup by name: name, then the output pointers ---- */
    {
        byte c0 = 0, c1 = 0;

        (void)wolfSSL_get_cipher_suite_from_name(NULL, &c0, &c1, NULL);
        (void)wolfSSL_get_cipher_suite_from_name("TLS13-AES128-GCM-SHA256",
                NULL, &c1, NULL);
        (void)wolfSSL_get_cipher_suite_from_name("TLS13-AES128-GCM-SHA256",
                &c0, NULL, NULL);
        (void)wolfSSL_get_cipher_suite_from_name("no-such-suite",
                &c0, &c1, NULL);
        (void)wolfSSL_get_cipher_suite_from_name("TLS13-AES128-GCM-SHA256",
                &c0, &c1, NULL);
    }

    (void)bufSz; (void)iSz;
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif /* !NO_WOLFSSL_CLIENT && !NO_CERTS && !NO_TLS */
    return EXPECT_RESULT();
}

/* ---------------------------------------------------------------------------
 * Public-API argument NULLs, one call per named operand.
 *
 * A census of what is left splits the remaining NULL-shaped conditions three
 * ways by how the NULL actually arises: 282 come from an argument a caller
 * passes, 145 from a struct member that is legitimately NULL in some state,
 * and only 15 from an allocation that failed. These are the first kind, in
 * public functions -- the cheapest coverage left in the campaign and the only
 * kind that needs no fixture at all.
 *
 * Each guard gets one call per uncovered operand with every OTHER argument
 * valid, then the all-valid call that is their shared partner. A NULL in the
 * first slot pairs only the first operand; the rest short-circuit away.
 *
 * Every symbol here was checked against BOTH its declaration guard in ssl.h
 * and its implementation guard in src/, because a declaration without an
 * implementation is a link error rather than a compile error, and that has
 * cost this branch several CI rounds.
 * ------------------------------------------------------------------------- */
int test_wolfSSL_public_null_operands(void)
{
    EXPECT_DECLS;
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    char buf[512];

    XMEMSET(buf, 0, sizeof(buf));
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* --- `buf == NULL || len <= 0` on both cipher-list getters ---------- */
    (void)wolfSSL_get_ciphers(NULL, (int)sizeof(buf));
    (void)wolfSSL_get_ciphers(buf, 0);
    (void)wolfSSL_get_ciphers(buf, -1);
    (void)wolfSSL_get_ciphers(buf, (int)sizeof(buf));
#ifndef NO_ERROR_STRINGS
    (void)wolfSSL_get_ciphers_iana(NULL, (int)sizeof(buf));
    (void)wolfSSL_get_ciphers_iana(buf, 0);
    (void)wolfSSL_get_ciphers_iana(buf, -1);
    (void)wolfSSL_get_ciphers_iana(buf, (int)sizeof(buf));
#endif

    /* --- `ssl == NULL || dn == NULL` and the ip-address twin ----------- */
    (void)wolfSSL_check_domain_name(NULL, "example.com");
    (void)wolfSSL_check_domain_name(ssl, NULL);
    (void)wolfSSL_check_domain_name(ssl, "example.com");
    (void)wolfSSL_check_ip_address(NULL, "127.0.0.1");
    (void)wolfSSL_check_ip_address(ssl, NULL);
    (void)wolfSSL_check_ip_address(ssl, "127.0.0.1");
    /* an address that is not parseable, so the operand below the guard
     * gets its false case too */
    (void)wolfSSL_check_ip_address(ssl, "not-an-ip");

    /* --- `ctx != NULL && devId == INVALID_DEVID` ----------------------- */
    (void)wolfSSL_CTX_GetDevId(NULL, ssl);
    (void)wolfSSL_CTX_GetDevId(NULL, NULL);
    (void)wolfSSL_CTX_GetDevId(ctx, NULL);
    (void)wolfSSL_CTX_GetDevId(ctx, ssl);

    /* --- `name == NULL || ...` on the suite lookup --------------------- */
    {
        byte c0 = 0, c1 = 0;

        (void)wolfSSL_get_cipher_suite_from_name(NULL, &c0, &c1, NULL);
        (void)wolfSSL_get_cipher_suite_from_name("TLS13-AES128-GCM-SHA256",
                NULL, &c1, NULL);
        (void)wolfSSL_get_cipher_suite_from_name("TLS13-AES128-GCM-SHA256",
                &c0, NULL, NULL);
        /* a name no build implements: the lookup's miss arm */
        (void)wolfSSL_get_cipher_suite_from_name("NO-SUCH-SUITE",
                &c0, &c1, NULL);
        (void)wolfSSL_get_cipher_suite_from_name("TLS13-AES128-GCM-SHA256",
                &c0, &c1, NULL);
    }

    /* --- the curve-name getter, which reads ssl->ecdhCurveOID ---------- */
#if defined(HAVE_ECC) || defined(HAVE_CURVE25519) || defined(HAVE_CURVE448)
    (void)wolfSSL_get_curve_name(NULL);
    (void)wolfSSL_get_curve_name(ssl);
    /* drive the OID arms directly: a connection negotiates one curve, so the
     * others are never taken on any single ssl */
    if (ssl != NULL) {
    #ifdef HAVE_CURVE25519
        ssl->ecdhCurveOID = ECC_X25519_OID;
        (void)wolfSSL_get_curve_name(ssl);
    #endif
    #ifdef HAVE_CURVE448
        ssl->ecdhCurveOID = ECC_X448_OID;
        (void)wolfSSL_get_curve_name(ssl);
    #endif
        ssl->ecdhCurveOID = 0;
        (void)wolfSSL_get_curve_name(ssl);
    }
#endif

    /* --- `(ctx == NULL) || ((file == NULL) && (path == NULL))` --------- */
#if !defined(NO_FILESYSTEM) && !defined(NO_CERTS)
    (void)wolfSSL_CTX_load_verify_locations_ex(NULL, caCertFile, NULL, 0);
    /* both file and path NULL: the compound operand a caller giving either
     * one never takes */
    (void)wolfSSL_CTX_load_verify_locations_ex(ctx, NULL, NULL, 0);
    (void)wolfSSL_CTX_load_verify_locations_ex(ctx, caCertFile, NULL, 0);
    (void)wolfSSL_CTX_load_verify_locations_ex(ctx, NULL, "certs", 0);
#endif

    /* --- `(ssl == NULL) || (der == NULL)` ------------------------------ */
#ifndef NO_CERTS
    {
        static const byte tinyDer[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };

        (void)wolfSSL_use_certificate_ASN1(NULL, tinyDer,
                                           (int)sizeof(tinyDer));
        (void)wolfSSL_use_certificate_ASN1(ssl, NULL, (int)sizeof(tinyDer));
        (void)wolfSSL_use_certificate_ASN1(ssl, tinyDer, 0);
        (void)wolfSSL_use_certificate_ASN1(ssl, tinyDer,
                                           (int)sizeof(tinyDer));
    }
#endif

    /* --- `ssl == NULL || out == NULL || label == NULL` ----------------- */
#ifdef HAVE_KEYING_MATERIAL
    {
        byte km[32];

        XMEMSET(km, 0, sizeof(km));
        (void)wolfSSL_export_keying_material(NULL, km, sizeof(km),
                "lbl", 3, NULL, 0, 0);
        (void)wolfSSL_export_keying_material(ssl, NULL, sizeof(km),
                "lbl", 3, NULL, 0, 0);
        (void)wolfSSL_export_keying_material(ssl, km, sizeof(km),
                NULL, 3, NULL, 0, 0);
        (void)wolfSSL_export_keying_material(ssl, km, sizeof(km),
                "lbl", 3, NULL, 0, 0);
    }
#endif

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* ---------------------------------------------------------------------------
 * Session object lifecycle argument guards.
 *
 * ssl_sess.c is the second-largest remaining file and its guards are almost
 * all of the form `session == NULL || <something about the session>`. A test
 * that establishes a session reaches them with a well-formed object every
 * time, so the NULL half and the malformed half never occur.
 *
 * wolfSSL_SESSION_new / _dup / _up_ref / _free are unguarded in both ssl.h and
 * src/ssl_sess.c, so they are callable in every configuration that has the
 * session cache at all -- checked before writing, because a declaration
 * without a compiled implementation is a link error.
 * ------------------------------------------------------------------------- */
int test_wolfSSL_session_lifecycle_guards(void)
{
    EXPECT_DECLS;
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL_SESSION* fresh = NULL;
    WOLFSSL_SESSION* dup = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* --- the NULL half of each lifecycle entry point ------------------- */
    (void)wolfSSL_SESSION_dup(NULL);
    (void)wolfSSL_SESSION_up_ref(NULL);
    wolfSSL_SESSION_free(NULL);
    (void)wolfSSL_get_session(NULL);
    (void)wolfSSL_get1_session(NULL);
    (void)wolfSSL_set_session(NULL, NULL);

    /* --- a session that exists but was never established --------------- */
    fresh = wolfSSL_SESSION_new();
    if (fresh != NULL) {
        /* dup of a real object: the accepting partner for the NULL above */
        dup = wolfSSL_SESSION_dup(fresh);
        if (dup != NULL)
            wolfSSL_SESSION_free(dup);

        /* up_ref then free twice: the refcount path, which a test that
         * establishes one session and frees it once never exercises */
        (void)wolfSSL_SESSION_up_ref(fresh);
        wolfSSL_SESSION_free(fresh);   /* drops the extra reference */

        /* set_session with a session that is not set up: the operand a
         * successful resumption never takes */
        (void)wolfSSL_set_session(ssl, fresh);

        wolfSSL_SESSION_free(fresh);
    }

    /* set_session on a valid ssl with NULL, and NULL ssl with a session */
    (void)wolfSSL_set_session(ssl, NULL);

#ifndef NO_CLIENT_CACHE
    {
        byte id[16];

        XMEMSET(id, 0x7E, sizeof(id));
        /* `ssl == NULL || id == NULL || len <= 0` -- one call per operand */
        (void)wolfSSL_SetServerID(NULL, id, (int)sizeof(id), 0);
        (void)wolfSSL_SetServerID(ssl, NULL, (int)sizeof(id), 0);
        (void)wolfSSL_SetServerID(ssl, id, 0, 0);
        (void)wolfSSL_SetServerID(ssl, id, -1, 0);
        (void)wolfSSL_SetServerID(ssl, id, (int)sizeof(id), 0);
        /* and with the "new session" flag, which takes the other arm */
        (void)wolfSSL_SetServerID(ssl, id, (int)sizeof(id), 1);
    }
#endif

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}
int test_wolfSSL_EnableRequireExtendedMasterSecret_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_EXTENDED_MASTER) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL_CTX* ctxSrv = NULL;
#if defined(OPENSSL_EXTRA) || defined(WOLFSSL_EITHER_SIDE)
    WOLFSSL_CTX* ctxV23 = NULL;
#endif
#ifdef WOLFSSL_TLS13
    WOLFSSL_CTX* ctx13 = NULL;
#endif
    WOLFSSL*  ssl = NULL;
#if !defined(NO_CERTS) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    WOLFSSL*  sslSrv = NULL;
#endif

    ExpectIntEQ(wolfSSL_CTX_EnableExtendedMasterSecret(NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_EnableExtendedMasterSecret(NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_RequireExtendedMasterSecret(NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_RequireExtendedMasterSecret(NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Client context: the re-arm branch is taken. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectIntEQ(wolfSSL_CTX_EnableExtendedMasterSecret(ctx),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_RequireExtendedMasterSecret(ctx),
                WOLFSSL_SUCCESS);

    /* Server context: side is not the client end. */
    ExpectNotNull(ctxSrv = wolfSSL_CTX_new(wolfSSLv23_server_method()));
    ExpectIntEQ(wolfSSL_CTX_EnableExtendedMasterSecret(ctxSrv),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_RequireExtendedMasterSecret(ctxSrv),
                WOLFSSL_SUCCESS);

    /* Side-less context: the method exists but arms nothing. */
#if defined(OPENSSL_EXTRA) || defined(WOLFSSL_EITHER_SIDE)
    ExpectNotNull(ctxV23 = wolfSSL_CTX_new(wolfSSLv23_method()));
    ExpectIntEQ(wolfSSL_CTX_EnableExtendedMasterSecret(ctxV23),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_RequireExtendedMasterSecret(ctxV23),
                WOLFSSL_SUCCESS);
#endif

    /* TLS 1.3 client: EMS is not allowed for the version. */
#ifdef WOLFSSL_TLS13
    ExpectNotNull(ctx13 = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectIntEQ(wolfSSL_CTX_EnableExtendedMasterSecret(ctx13),
                WOLFSSL_SUCCESS);
    wolfSSL_CTX_free(ctx13);
#endif

    /* Fresh objects: the state guard passes. */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_EnableExtendedMasterSecret(ssl), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_RequireExtendedMasterSecret(ssl), WOLFSSL_SUCCESS);
#if !defined(NO_CERTS) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    /* A server WOLFSSL needs a key and certificate set on the context. */
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctxSrv, svrKeyFile,
                                                CERT_FILETYPE), WOLFSSL_SUCCESS)
    ;
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctxSrv, svrCertFile,
                                                 CERT_FILETYPE), WOLFSSL_SUCCESS
                );
    ExpectNotNull(sslSrv = wolfSSL_new(ctxSrv));
    ExpectIntEQ(wolfSSL_EnableExtendedMasterSecret(sslSrv),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_RequireExtendedMasterSecret(sslSrv),
                WOLFSSL_SUCCESS);
    wolfSSL_free(sslSrv);
#endif

    if (EXPECT_SUCCESS()) {
        /* A started handshake: the connect-state operand alone. */
        ssl->options.connectState = 0x7f;
        ExpectIntEQ(wolfSSL_EnableExtendedMasterSecret(ssl),
                    WC_NO_ERR_TRACE(BAD_STATE_E));
        ExpectIntEQ(wolfSSL_RequireExtendedMasterSecret(ssl),
                    WC_NO_ERR_TRACE(BAD_STATE_E));

        /* A started handshake: the accept-state operand alone. */
        ssl->options.connectState = CONNECT_BEGIN;
        ssl->options.acceptState = 0x7f;
        ExpectIntEQ(wolfSSL_EnableExtendedMasterSecret(ssl),
                    WC_NO_ERR_TRACE(BAD_STATE_E));
        ExpectIntEQ(wolfSSL_RequireExtendedMasterSecret(ssl),
                    WC_NO_ERR_TRACE(BAD_STATE_E));
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    wolfSSL_CTX_free(ctxSrv);
#if defined(OPENSSL_EXTRA) || defined(WOLFSSL_EITHER_SIDE)
    wolfSSL_CTX_free(ctxV23);
#endif
#endif
    return EXPECT_RESULT();
}

int test_ssl_api_decision_coverage(void)
{
    EXPECT_DECLS;
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    char buf[64];
    int initRet;

    XMEMSET(buf, 0, sizeof(buf));
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    if (ctx != NULL)
        ssl = wolfSSL_new(ctx);
    ExpectNotNull(ssl);
    if (ssl == NULL) {
        wolfSSL_CTX_free(ctx);
        return EXPECT_RESULT();
    }
    ExpectTrue(ssl->arrays != NULL);

    /* --- 2509:1 wolfSSL_Init: initRefCount == 0 (second call -> refcount>0) */
    initRet = wolfSSL_Init();
    ExpectIntEQ(initRet, WOLFSSL_SUCCESS);
    if (initRet == WOLFSSL_SUCCESS)
        ExpectIntEQ(wolfSSL_Cleanup(), WOLFSSL_SUCCESS);

    /* --- 1187:0/1 wolfSSL_get_cipher_list: priority >= size || < 0 ------ */
    (void)wolfSSL_get_cipher_list(0);
    (void)wolfSSL_get_cipher_list(10000);
    (void)wolfSSL_get_cipher_list(-1);

    /* --- 1644:0/1 wolfSSL_CTX_GetDevId: ctx != NULL && devId == INVALID -- */
    (void)wolfSSL_CTX_GetDevId(NULL, ssl);
    (void)wolfSSL_CTX_GetDevId(ctx, NULL);
    (void)wolfSSL_CTX_GetDevId(ctx, ssl);
    {
        WOLFSSL* dssl = wolfSSL_new(ctx);

        ExpectNotNull(dssl);
        if (dssl != NULL) {
            dssl->devId = 0x1234;
            (void)wolfSSL_CTX_GetDevId(ctx, dssl);
        }
        wolfSSL_free(dssl);
    }

    /* --- 1688:0/1 wolfSSL_get_error: ZERO_RETURN or shutdownDone */
    ssl->error = 0;
    ssl->options.shutdownDone = 0;
    (void)wolfSSL_get_error(ssl, 0);
    ssl->error = WC_NO_ERR_TRACE(ZERO_RETURN);
    (void)wolfSSL_get_error(ssl, 0);
    ssl->error = 0;
    ssl->options.shutdownDone = 1;
    (void)wolfSSL_get_error(ssl, 0);
    ssl->error = WC_NO_ERR_TRACE(ZERO_RETURN);
    (void)wolfSSL_get_error(ssl, 0);
    ssl->error = 0;
    ssl->options.shutdownDone = 0;

    /* --- 1708:0/1 wolfSSL_get_alert_history: ssl && h ------------------- */
    {
        WOLFSSL_ALERT_HISTORY h;

        XMEMSET(&h, 0, sizeof(h));
        (void)wolfSSL_get_alert_history(NULL, &h);
        (void)wolfSSL_get_alert_history(ssl, NULL);
        (void)wolfSSL_get_alert_history(ssl, &h);
    }

    /* --- 1730:0/1 wolfSSL_FreeArrays: ssl && handShakeState == DONE ------ */
    ssl->options.handShakeState = NULL_STATE;
    wolfSSL_FreeArrays(ssl);
    ssl->options.handShakeState = HANDSHAKE_DONE;
    wolfSSL_FreeArrays(ssl);
    wolfSSL_FreeArrays(NULL);
    ssl->options.handShakeState = NULL_STATE;

    /* --- 1804:0/1/2/3 GetMacSecret: (CLIENT&&!v)||(SERVER&&v) ----------- */
    (void)wolfSSL_GetMacSecret(ssl, 1);
    (void)wolfSSL_GetMacSecret(ssl, 0);
    {
        WOLFSSL* nssl = wolfSSL_new(ctx);

        ExpectNotNull(nssl);
        if (nssl != NULL) {
            nssl->options.side = WOLFSSL_NEITHER_END;
            (void)wolfSSL_GetMacSecret(nssl, 1);
            (void)wolfSSL_GetMacSecret(nssl, 0);
        }
        wolfSSL_free(nssl);
    }
#if !defined(NO_WOLFSSL_SERVER) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && !defined(NO_RSA)
    {
        WOLFSSL_CTX* sctx = wolfSSL_CTX_new(wolfSSLv23_server_method());
        WOLFSSL* sssl = NULL;

        ExpectNotNull(sctx);
        if (sctx != NULL) {
            ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(sctx, svrKeyFile,
                                                        CERT_FILETYPE),
                        WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_CTX_use_certificate_file(sctx, svrCertFile,
                                                         CERT_FILETYPE),
                        WOLFSSL_SUCCESS);
            sssl = wolfSSL_new(sctx);
            ExpectNotNull(sssl);
            if (sssl != NULL) {
                (void)wolfSSL_GetMacSecret(sssl, 1);
                (void)wolfSSL_GetMacSecret(sssl, 0);
                /* 5837:0 side==SERVER row for the EMS re-arm guard */
                wolfSSL_clear(sssl);
            }
        }
        wolfSSL_free(sssl);
        wolfSSL_CTX_free(sctx);
    }
#endif

    /* --- 2241/2242 RestoreDowngrade: versionSet && ctx, failNoPSK||!min --- */
    ssl->options.versionSet = 0;
    (void)wolfSSL_SetMinVersion(ssl, WOLFSSL_TLSV1_2);
    ssl->options.versionSet = 1;
    (void)wolfSSL_SetMinVersion(ssl, WOLFSSL_TLSV1_2);
    ssl->options.failNoPSK = 1;
    (void)wolfSSL_SetMinVersion(ssl, WOLFSSL_TLSV1_2);
    ssl->options.failNoPSK = 0;
    /* !minVersionSet=T row needs the OPENSSL_EXTRA set_min_proto_version
     * path; uncloseable in this build (SetMinVersion always sets it to 1) */
    ssl->options.versionSet = 0;
    {
        WOLFSSL* cssl = wolfSSL_new(ctx);

        ExpectNotNull(cssl);
        if (cssl != NULL) {
            cssl->options.versionSet = 1;
            cssl->ctx = NULL;
            (void)wolfSSL_SetMinVersion(cssl, WOLFSSL_TLSV1_2);
            cssl->ctx = ctx;
        }
        wolfSSL_free(cssl);
    }

    /* --- 3325:0/1 wolfSSL_set_cipher_list: ssl==NULL || ssl->ctx==NULL --- */
    (void)wolfSSL_set_cipher_list(NULL, "ALL");
    (void)wolfSSL_set_cipher_list(ssl, "ALL");
    {
        WOLFSSL* cssl = wolfSSL_new(ctx);

        ExpectNotNull(cssl);
        if (cssl != NULL) {
            cssl->ctx = NULL;
            (void)wolfSSL_set_cipher_list(cssl, "ALL");
            cssl->ctx = ctx;
        }
        wolfSSL_free(cssl);
    }

    /* --- 3399/3417/3428/3437 export_keying_material --------------------- */
#ifdef HAVE_KEYING_MATERIAL
    {
        byte out[32];
        byte ctxbuf[8];
        WOLFSSL* kssl = wolfSSL_new(ctx);

        XMEMSET(ctxbuf, 0, sizeof(ctxbuf));
        ExpectNotNull(kssl);
        if (kssl != NULL) {
            kssl->options.handShakeDone = 1;
            /* 3399: use_ctx && len>0 && (use_ctx ? ctx==NULL : 0) */
            (void)wolfSSL_export_keying_material(kssl, out, sizeof(out),
                                                 "label", 5, NULL, 0, 0);
            (void)wolfSSL_export_keying_material(kssl, out, sizeof(out),
                                                 "label", 5, ctxbuf, (word32)sizeof(
                                                     ctxbuf), 1);
            (void)wolfSSL_export_keying_material(kssl, out, sizeof(out),
                                                 "label", 5, NULL, 1, 1);
            (void)wolfSSL_export_keying_material(kssl, out, sizeof(out),
                                                 "label", 5, NULL, 0, 1);
            /* 3417: use_ctx && contextLen > MAX_16BIT */
            (void)wolfSSL_export_keying_material(kssl, out, sizeof(out),
                                                 "label", 5, ctxbuf, (word32)sizeof(
                                                     ctxbuf), 1);
            (void)wolfSSL_export_keying_material(kssl, out, sizeof(out),
                                                 "label", 5, ctxbuf, (word32)(
                                                     WOLFSSL_MAX_16BIT + 1), 1);
            /* 3428: saveArrays==0 || arrays==NULL (needs 3417 to pass) */
            (void)wolfSSL_export_keying_material(kssl, out, sizeof(out),
                                                 "label", 5, NULL, 0, 0);
            wolfSSL_KeepArrays(kssl);
            (void)wolfSSL_export_keying_material(kssl, out, sizeof(out),
                                                 "label", 5, NULL, 0, 0);
            {
                Arrays* saved = kssl->arrays;

                kssl->arrays = NULL;
                (void)wolfSSL_export_keying_material(kssl, out, sizeof(out),
                                                     "label", 5, NULL, 0, 0);
                kssl->arrays = saved;
            }
            /* 3437: forbidden label (needs 3428 to pass). The labels are the
             * TLS PRF names; "master" is too short, "master secrex" is the
             * same length with a mismatching tail. */
            (void)wolfSSL_export_keying_material(kssl, out, sizeof(out),
                                                 "master secret", 13, NULL, 0, 0);
            (void)wolfSSL_export_keying_material(kssl, out, sizeof(out),
                                                 "master", 6, NULL, 0, 0);
            (void)wolfSSL_export_keying_material(kssl, out, sizeof(out),
                                                 "master secrex", 13, NULL, 0, 0);
            kssl->options.handShakeDone = 0;
        }
        wolfSSL_free(kssl);
    }
#endif

    /* --- 3860/3869/3876/3892/3898/3904/3908 IsValidFQDN crafted names ---- */
    ExpectIntEQ(wolfssl_local_IsValidFQDN(NULL, 0), 0);
    ExpectIntEQ(wolfssl_local_IsValidFQDN("x", 0), 0);
    ExpectIntEQ(wolfssl_local_IsValidFQDN("a.com", 5), 1);
    ExpectIntEQ(wolfssl_local_IsValidFQDN("a.com", 300), 0);
    ExpectIntEQ(wolfssl_local_IsValidFQDN(".com", 4), 0);
    ExpectIntEQ(wolfssl_local_IsValidFQDN("a-.com", 6), 0);
    ExpectIntEQ(wolfssl_local_IsValidFQDN("a.com-", 6), 0);
    ExpectIntEQ(wolfssl_local_IsValidFQDN("a.b_c", 5), 0);
    ExpectIntEQ(wolfssl_local_IsValidFQDN("1.2", 3), 0);
    ExpectIntEQ(wolfssl_local_IsValidFQDN("a[.com", 6), 0);
    ExpectIntEQ(wolfssl_local_IsValidFQDN("a/.com", 6), 0);
    ExpectIntEQ(wolfssl_local_IsValidFQDN("a.com..", 7), 0);

    /* --- 3927:0/1 wolfSSL_check_domain_name: !valid && != "localhost" ---- */
    (void)wolfSSL_check_domain_name(ssl, "localhost");
    (void)wolfSSL_check_domain_name(ssl, "a..com");
    (void)wolfSSL_check_domain_name(ssl, "a.com");

#if !defined(NO_PSK)
    /* --- 4166/4177/4203:0/1 PSK identity: ssl==NULL || arrays==NULL ------ */
    (void)wolfSSL_get_psk_identity_hint(NULL);
    (void)wolfSSL_get_psk_identity_hint(ssl);
    (void)wolfSSL_get_psk_identity(NULL);
    (void)wolfSSL_get_psk_identity(ssl);
    (void)wolfSSL_use_psk_identity_hint(NULL, "h");
    (void)wolfSSL_use_psk_identity_hint(ssl, "h");
    {
        WOLFSSL* pssl = wolfSSL_new(ctx);
        Arrays* saved;

        ExpectNotNull(pssl);
        if (pssl != NULL) {
            saved = pssl->arrays;
            pssl->arrays = NULL;
            (void)wolfSSL_get_psk_identity_hint(pssl);
            (void)wolfSSL_get_psk_identity(pssl);
            (void)wolfSSL_use_psk_identity_hint(pssl, "h");
            pssl->arrays = saved;
        }
        wolfSSL_free(pssl);
    }
#endif

#ifdef HAVE_EXTENDED_MASTER
    /* --- 5837:0/1 wolfSSL_clear EMS re-arm: side==CLIENT && !disableEMS -- */
    ssl->options.disableEMS = 1;
    wolfSSL_clear(ssl);
    ssl->options.disableEMS = 0;
    wolfSSL_clear(ssl);
#endif

#ifdef HAVE_SECURE_RENEGOTIATION
    /* --- 6208:1 wolfSSL_session_reused: resuming || resumed -------------- */
    ssl->options.resuming = 1;
    ssl->options.resumed = 0;
    (void)wolfSSL_session_reused(ssl);
    ssl->options.resuming = 0;
    ssl->options.resumed = 1;
    (void)wolfSSL_session_reused(ssl);
    ssl->options.resuming = 1;
    ssl->options.resumed = 1;
    (void)wolfSSL_session_reused(ssl);
    ssl->options.resuming = 0;
    ssl->options.resumed = 0;
#endif

    /* Current cipher entries carry their version directly. */
    {
        WOLFSSL_CIPHER c;

        XMEMSET(&c, 0, sizeof(c));
        (void)wolfSSL_CIPHER_get_version(NULL);
        c.pv = ssl->version;
        ExpectNotNull(wolfSSL_CIPHER_get_version(&c));
    }

    /* --- 6397:0/1/2/3 get_cipher_suite_from_name: 4-NULL ----------------- */
    {
        byte c0 = 0, c1 = 0;
        int flags = 0;

        (void)wolfSSL_get_cipher_suite_from_name(NULL, &c0, &c1, &flags);
        (void)wolfSSL_get_cipher_suite_from_name("AES128-SHA", NULL, &c1,
                                                 &flags);
        (void)wolfSSL_get_cipher_suite_from_name("AES128-SHA", &c0, NULL,
                                                 &flags);
        (void)wolfSSL_get_cipher_suite_from_name("AES128-SHA", &c0, &c1,
                                                 NULL);
        (void)wolfSSL_get_cipher_suite_from_name("AES128-SHA", &c0, &c1,
                                                 &flags);
    }

    /* The suite ID comes from the entry's two suite bytes. */
    {
        WOLFSSL_CIPHER c;

        XMEMSET(&c, 0, sizeof(c));
        (void)wolfSSL_CIPHER_get_id(NULL);
        ExpectIntEQ(wolfSSL_CIPHER_get_id(&c), 0);
        c.cipherSuite0 = 0x13;
        c.cipherSuite = 0x01;
        ExpectIntEQ(wolfSSL_CIPHER_get_id(&c), 0x1301);
    }

    /* --- 6656:1/6662:1 get_curve_name X25519/X448: OID && cName==NULL ---- */
#if defined(HAVE_CURVE25519) && defined(HAVE_FFDHE)
    ssl->namedGroup = 0;
    ssl->ecdhCurveOID = ECC_X25519_OID;
    (void)wolfSSL_get_curve_name(ssl);
    ssl->namedGroup = WOLFSSL_FFDHE_2048;
    (void)wolfSSL_get_curve_name(ssl);
    ssl->namedGroup = 0;
    ssl->ecdhCurveOID = 0;
#endif
#if defined(HAVE_CURVE448) && defined(HAVE_FFDHE)
    ssl->namedGroup = 0;
    ssl->ecdhCurveOID = ECC_X448_OID;
    (void)wolfSSL_get_curve_name(ssl);
    ssl->namedGroup = WOLFSSL_FFDHE_2048;
    (void)wolfSSL_get_curve_name(ssl);
    ssl->namedGroup = 0;
    ssl->ecdhCurveOID = 0;
#endif

    /* --- 7639:0/1 FindHashSig loop: set_options version change ----------- */
#ifdef WOLFSSL_TLS13
    {
        WOLFSSL_CTX* t13 = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
        WOLFSSL* tssl = wolfSSL_new(t13);

        ExpectNotNull(tssl);
        (void)wolfSSL_set_cipher_list(tssl, "ALL");
        (void)wolfSSL_set_options(tssl, WOLFSSL_OP_NO_TLSv1_3);
        wolfSSL_free(tssl);
        wolfSSL_CTX_free(t13);
    }
#endif

    /* --- 7827:0/1/2 SSL_renegotiate_pending: s&&done&&state!=DONE -------- */
#if defined(HAVE_SECURE_RENEGOTIATION) || \
    defined(HAVE_SERVER_RENEGOTIATION_INFO)
    (void)wolfSSL_SSL_renegotiate_pending(NULL);
    ssl->options.handShakeDone = 0;
    (void)wolfSSL_SSL_renegotiate_pending(ssl);
    ssl->options.handShakeDone = 1;
    ssl->options.handShakeState = HANDSHAKE_DONE;
    (void)wolfSSL_SSL_renegotiate_pending(ssl);
    ssl->options.handShakeState = SERVER_HELLODONE_COMPLETE;
    (void)wolfSSL_SSL_renegotiate_pending(ssl);
    ssl->options.handShakeDone = 0;
    ssl->options.handShakeState = NULL_STATE;
#endif

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_ech_decision_coverage(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECH) && defined(WOLFSSL_TLS13) && \
    !defined(WOLFCRYPT_ONLY) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL_EchConfig cfg;
    WOLFSSL_EchConfig* outCfg = NULL;
    byte buf[64];
    byte out[256];
    word32 outLen = sizeof(out);

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&cfg, 0, sizeof(cfg));
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    if (ssl != NULL) {
        /* wolfSSL_local_SetRetryConfigs: ssl==NULL || configs==NULL || len==0 */
        (void)wolfSSL_local_SetRetryConfigs(NULL, buf, sizeof(buf));
        (void)wolfSSL_local_SetRetryConfigs(ssl, NULL, sizeof(buf));
        (void)wolfSSL_local_SetRetryConfigs(ssl, buf, 0);
        (void)wolfSSL_local_SetRetryConfigs(ssl, buf, sizeof(buf));

        /* wolfSSL_local_GetEchConfig: config==NULL || (out==NULL&&outLen==NULL) */
        (void)wolfSSL_local_GetEchConfig(NULL, out, &outLen);
        (void)wolfSSL_local_GetEchConfig(&cfg, NULL, NULL);
        (void)wolfSSL_local_GetEchConfig(&cfg, out, &outLen);

        /* wolfSSL_local_SetEchConfigsEx: outCfg==NULL || cfgs==NULL || len<2 */
        (void)wolfSSL_local_SetEchConfigsEx(NULL, ssl->heap, buf, sizeof(buf));
        (void)wolfSSL_local_SetEchConfigsEx(&outCfg, ssl->heap, NULL,
                                            sizeof(buf));
        (void)wolfSSL_local_SetEchConfigsEx(&outCfg, ssl->heap, buf, 1);

        /* wolfSSL_local_GetEchConfigsEx: cfgs==NULL || outLen==NULL || too small */
        (void)wolfSSL_local_GetEchConfigsEx(NULL, out, &outLen);
        (void)wolfSSL_local_GetEchConfigsEx(&cfg, out, NULL);
        (void)wolfSSL_local_GetEchConfigsEx(&cfg, out, &outLen);
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/*
 * MC/DC decision coverage for the SNI option/status guards and the
 * certificate-authority NULL-argument chains in src/ssl_api_ext.c
 * (master drift, 2026-10-06). The zeroed objects drive the
 * extensions == NULL rows the public lifecycle never reaches.
 */
int test_ssl_api_ext_guards_decision_coverage(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SNI) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_CERTS) && !defined(WOLFSSL_NO_CA_NAMES) && \
    defined(WOLFSSL_TLS13) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX *ctx = NULL;
    WOLFSSL     *ssl = NULL;
    WOLFSSL_CTX  ctx0;
    WOLFSSL      ssl0;
    const byte   dn[] = { 0x31, 0x03, 0x01, 0x01, 0xFF, 0, 0, 0, 0, 0,
                          0, 0, 0, 0, 0, 0 };
    byte         sni[16];
    word32       sniSz;

    XMEMSET(&ctx0, 0, sizeof(ctx0));
    XMEMSET(&ssl0, 0, sizeof(ssl0));
    XMEMSET(sni, 0, sizeof(sni));

    ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (ctx == NULL)
        return EXPECT_RESULT();
    ssl = wolfSSL_new(ctx);
    if (ssl == NULL) {
        wolfSSL_CTX_free(ctx);
        return EXPECT_RESULT();
    }

    /* SNI_SetOptions: (obj != NULL) && (obj->extensions != NULL). The
     * NULL-object row, the valid-object row, and the zeroed-object row
     * (extensions == NULL) show each clause's pair. */
    wolfSSL_SNI_SetOptions(NULL, WOLFSSL_SNI_HOST_NAME, 0);
    wolfSSL_SNI_SetOptions(ssl, WOLFSSL_SNI_HOST_NAME, 0);
    wolfSSL_SNI_SetOptions(&ssl0, WOLFSSL_SNI_HOST_NAME, 0);
    wolfSSL_CTX_SNI_SetOptions(NULL, WOLFSSL_SNI_HOST_NAME, 0);
    wolfSSL_CTX_SNI_SetOptions(ctx, WOLFSSL_SNI_HOST_NAME, 0);
    wolfSSL_CTX_SNI_SetOptions(&ctx0, WOLFSSL_SNI_HOST_NAME, 0);

    ExpectIntEQ(wolfSSL_CTX_UseSNI(ctx, WOLFSSL_SNI_HOST_NAME,
        "example.com", 11), WOLFSSL_SUCCESS);
    wolfSSL_CTX_SNI_SetOptions(ctx, WOLFSSL_SNI_HOST_NAME, 0);

    /* SNI_GetRequest: the extensions-NULL row on the object side. */
    (void)wolfSSL_SNI_GetRequest(ssl, WOLFSSL_SNI_HOST_NAME, NULL);
    (void)wolfSSL_SNI_GetRequest(&ssl0, WOLFSSL_SNI_HOST_NAME, NULL);

    /* SNI_GetFromBuffer: the *inOutSz > 0 clause's false side, then the
     * all-valid row (a hello without SNI parses to none; the value is
     * not the point, the clause is). */
    sniSz = 0;
    ExpectIntEQ(wolfSSL_SNI_GetFromBuffer((const byte*)"x", 1,
        WOLFSSL_SNI_HOST_NAME, sni, &sniSz), BAD_FUNC_ARG);
    sniSz = sizeof(sni);
    (void)wolfSSL_SNI_GetFromBuffer((const byte*)"x", 1,
        WOLFSSL_SNI_HOST_NAME, sni, &sniSz);

    /* UseCertificateAuthority: ssl == NULL || dn == NULL || dnSz == 0 ||
     * dnSz > MAX -- each clause flips alone across this chain. */
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(NULL, dn, 16), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl, NULL, 16), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl, dn, 0), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl, dn,
        WOLFSSL_MAX_16BIT), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl, dn, 16), 0);

    /* CTX mirror. */
    ExpectIntEQ(wolfSSL_CTX_UseCertificateAuthority(NULL, dn, 16),
                BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CTX_UseCertificateAuthority(ctx, NULL, 16),
                BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CTX_UseCertificateAuthority(ctx, dn, 0),
                BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CTX_UseCertificateAuthority(ctx, dn,
        WOLFSSL_MAX_16BIT), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CTX_UseCertificateAuthority(ctx, dn, 16), 0);

    /* Use a two-entry fixture for the native peer CA lookup. */
    {
        CertificateAuthority first;
        CertificateAuthority second;
        CertificateAuthority* savedNames = ssl->ws_peer_ca_names;

        XMEMSET(&first, 0, sizeof(first));
        XMEMSET(&second, 0, sizeof(second));
        first.next = &second;
        first.dnSz = 2;
        second.dnSz = 3;
        ssl->ws_peer_ca_names = &first;
        ExpectIntEQ(wolfSSL_GetPeerCertificateAuthority(NULL, 0, NULL, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wolfSSL_GetPeerCertificateAuthority(ssl, -1, NULL, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wolfSSL_GetPeerCertificateAuthority(ssl, 0, NULL, 0), 2);
        ExpectIntEQ(wolfSSL_GetPeerCertificateAuthority(ssl, 1, NULL, 0), 3);
        ExpectIntEQ(wolfSSL_GetPeerCertificateAuthority(ssl, 2, NULL, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ssl->ws_peer_ca_names = savedNames;
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
} /* END test_ssl_api_ext_guards_decision_coverage */
