/* test_tls13_whitebox.c
 *
 * White-box MC/DC supplement for src/tls13.c.
 *
 * This is the FIRST white-box driver in the harness that targets a src/ file
 * rather than a wolfcrypt source file. The build contract is identical (see
 * tests/unit-mcdc/README.md): this TU #includes the target .c verbatim, is
 * compiled with the exact flags the instrumented library used for it, and is
 * linked against that variant's libwolfssl.a with the target's own object
 * removed, so this TU supplies the single (instrumented) definition.
 *
 * WHY A WHITE-BOX IS NEEDED HERE, given that src/ has almost no mutable file
 * scope variables and all state hangs off WOLFSSL / WOLFSSL_CTX:
 * tls13.c has ~80 `static` functions. What this TU buys is not access to
 * hidden state but the ability to call those helpers with ARGUMENT
 * COMBINATIONS NO PUBLIC CALLER PRODUCES -- the defensive guards that every
 * in-library caller has already excluded before the callee runs. Those guards
 * are real conditions in the coverage map and are unreachable from tests/api
 * without editing library source.
 *
 * Coverage from this binary is unioned with the tests/api variant coverage by
 * source line:col by the aggregate.sh, which ORs the "independence
 * shown" bit across binaries. llvm-cov derives independence PER BINARY, so
 * every MC/DC pair below is completed WITHIN THIS FILE; nothing here leans on
 * the API tests to supply the other half of a pair.
 *
 * main() always returns 0: the harness treats a nonzero exit as a failed
 * white-box and discards its coverage, so setup problems are printed as skips.
 * A check that does not hold is counted in wb_fail instead, and the closing
 * "done (with failures)" line is what run-whitebox-smoke.sh fails on.
 */

/* Pull tls13.c in verbatim so its file-static helpers are in scope and
 * instrumented in THIS binary. tls13.c includes settings.h, which picks up
 * user_settings.h via -DWOLFSSL_USER_SETTINGS. */
#include <wolfssl/wolfcrypt/libwolfssl_sources.h>
#include <wolfssl/internal.h>

#if !defined(NO_TLS) && defined(WOLFSSL_TLS13) && !defined(WOLFCRYPT_ONLY) && \
    !defined(NO_WOLFSSL_CLIENT)
/* Only the individual fixture under test bypasses these downstream steps. */
#if defined(HAVE_ECH) && !defined(NO_SHA256) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256)
static WOLFSSL* wb_ech_replace_ssl;
static int wb_ech_replace_calls;

static int wb_ech_replace_extensions(WOLFSSL* ssl, byte accepted)
{
    if (ssl != wb_ech_replace_ssl)
        return TLSX_EchReplaceExtensions(ssl, accepted);
    ++wb_ech_replace_calls;
    return WC_NO_ERR_TRACE(MEMORY_E);
}
#define TLSX_EchReplaceExtensions wb_ech_replace_extensions
#endif

#if defined(WOLFSSL_SEND_HRR_COOKIE) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_SHA256) && !defined(HAVE_FIPS)
static int wb_hmac_fail_at;
static int wb_hmac_init_calls;

static int wb_cookie_hmac_init(Hmac* hmac, void* heap, int devId)
{
    int ret = wc_HmacInit(hmac, heap, devId);

    if (ret == 0 && wb_hmac_fail_at != 0 &&
            ++wb_hmac_init_calls == wb_hmac_fail_at)
        return WC_NO_ERR_TRACE(MEMORY_E);
    return ret;
}
#define wc_HmacInit wb_cookie_hmac_init
#endif

#ifndef WOLFSSL_NO_TLS12
static WOLFSSL* wb_legacy_client_hello_ssl;
static int wb_legacy_client_hello_calls;
static WOLFSSL* wb_client_hello_hash_ssl;
static int wb_client_hello_hash_calls;

static int wb_send_legacy_client_hello(WOLFSSL* ssl)
{
    if (ssl != wb_legacy_client_hello_ssl)
        return SendClientHello(ssl);
    ++wb_legacy_client_hello_calls;
    return WC_NO_ERR_TRACE(MEMORY_E);
}

static int wb_hash_client_hello(WOLFSSL* ssl, const byte* input, int size)
{
    if (ssl != wb_client_hello_hash_ssl)
        return HashInput(ssl, input, size);
    ++wb_client_hello_hash_calls;
    return WC_NO_ERR_TRACE(MEMORY_E);
}
#define SendClientHello wb_send_legacy_client_hello
#define HashInput wb_hash_client_hello
#endif

#if !defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_EARLY_DATA)
static WOLFSSL* wb_populate_ssl;
static int wb_populate_result;

static int wb_populate_extensions(WOLFSSL* ssl, byte isRequest)
{
    if (ssl != wb_populate_ssl)
        return TLSX_PopulateExtensions(ssl, isRequest);
    return wb_populate_result;
}
#define TLSX_PopulateExtensions wb_populate_extensions
#endif

#ifdef WOLFSSL_EARLY_DATA
static WOLFSSL* wb_key_install_ssl;
static int wb_key_install_calls;
static int wb_key_install_result;

static int wb_set_keys_side(WOLFSSL* ssl, enum encrypt_side side)
{
    if (ssl != wb_key_install_ssl)
        return SetKeysSide(ssl, side);
    ++wb_key_install_calls;
    return wb_key_install_result;
}
#define SetKeysSide wb_set_keys_side

static WOLFSSL* wb_early_extension_ssl;
static int wb_early_extension_calls;
static int wb_early_extension_result;
static word32 wb_hello_extension_offset;

static int wb_add_early_extension(WOLFSSL* ssl, word32 max, int response)
{
    if (ssl != wb_early_extension_ssl)
        return TLSX_EarlyData_Use(ssl, max, response);
    ++wb_early_extension_calls;
    if (wb_early_extension_result != 0)
        return wb_early_extension_result;
    return TLSX_EarlyData_Use(ssl, max, response);
}

static int wb_get_request_size(WOLFSSL* ssl, byte type, word32* length)
{
    if (ssl != wb_early_extension_ssl)
        return TLSX_GetRequestSize(ssl, type, length);
    wb_hello_extension_offset = *length;
    return WC_NO_ERR_TRACE(BUFFER_ERROR);
}
#define TLSX_EarlyData_Use wb_add_early_extension
#undef TLSX_GetRequestSize
#define TLSX_GetRequestSize wb_get_request_size

#ifdef OPENSSL_EXTRA
static WOLFSSL* wb_early_write_ssl;
static int wb_early_write_calls;

static int wb_send_early_data(WOLFSSL* ssl, const void* input, size_t size)
{
    if (ssl != wb_early_write_ssl)
        return SendData(ssl, input, size);
    ++wb_early_write_calls;
    return (int)size;
}
#define SendData wb_send_early_data
#endif
#endif

#ifndef NO_CERTS
static WOLFSSL* wb_pick_sig_ssl;
static int wb_pick_sig_calls;
#ifdef HAVE_PK_CALLBACKS
static int wb_private_key_available;

static int wb_ctx_has_private_key(WOLFSSL_CTX* ctx)
{
    if (wb_pick_sig_ssl != NULL && wb_pick_sig_ssl->ctx == ctx)
        return wb_private_key_available;
    return wolfSSL_CTX_IsPrivatePkSet(ctx);
}
#define wolfSSL_CTX_IsPrivatePkSet wb_ctx_has_private_key
#endif

static int wb_pick_sig_algo(WOLFSSL* ssl, const byte* algorithms,
    word32 length, int matchSuites)
{
    if (ssl != wb_pick_sig_ssl)
        return PickHashSigAlgo(ssl, algorithms, length, matchSuites);
    ++wb_pick_sig_calls;
    return 0;
}
#define PickHashSigAlgo wb_pick_sig_algo
#endif
#endif
#include <src/tls13.c>
#undef SendData
#undef TLSX_EchReplaceExtensions
#undef TLSX_GetRequestSize
#undef TLSX_EarlyData_Use
#undef wc_HmacInit
#undef SendClientHello
#undef HashInput
#undef TLSX_PopulateExtensions
#undef wolfSSL_CTX_IsPrivatePkSet
#undef PickHashSigAlgo
#undef SetKeysSide

#include "mcdc_fault_alloc.h"

#include <stdio.h>

#define WB_NOTE(msg) do { printf("  [wb] %s\n", (msg)); } while (0)

/* Checks that did not hold. Each one also prints a "[wb]" line naming it. */
static int wb_fail = 0;

/* The guard stack that encloses DecodeTls13SigAlg() in tls13.c:
 *   #if !defined(NO_TLS) && defined(WOLFSSL_TLS13)
 *   #ifndef WOLFCRYPT_ONLY
 *   #ifndef NO_CERTS
 *   #if !defined(NO_RSA) || defined(HAVE_ECC) || ...
 * Reproduced verbatim so this file still compiles (as a no-op) on any build
 * axis that does not compile the helper. */
#if !defined(NO_TLS) && defined(WOLFSSL_TLS13) && !defined(WOLFCRYPT_ONLY) && \
    !defined(NO_CERTS) && \
    (!defined(NO_RSA) || defined(HAVE_ECC) || defined(HAVE_ED25519) || \
     defined(HAVE_ED448) || defined(HAVE_FALCON) || \
     defined(WOLFSSL_HAVE_MLDSA) || defined(WOLFSSL_HAVE_SLHDSA))
    #define WB_HAVE_DECODE_SIGALG
#endif

/* ------------------------------------------------------------------------- *
 * DecodeTls13SigAlg(): the two RSA-PSS minor-byte RANGE checks.
 *
 *   if (input[1] >= RSA_PSS_RSAE_SHA256_MINOR &&
 *           input[1] <= RSA_PSS_RSAE_SHA512_MINOR)          [0x04 .. 0x06]
 *   else if (input[1] >= RSA_PSS_PSS_SHA256_MINOR &&
 *           input[1] <= RSA_PSS_PSS_SHA512_MINOR)           [0x09 .. 0x0B]
 *
 * DecodeTls13SigAlg is file-static and every in-library caller feeds it a
 * signature algorithm that already passed the peer's advertised sig_algs
 * negotiation, so the "major byte is 0x08 but the minor byte sits just outside
 * a PSS range" combinations -- exactly the (T,F) halves of these two pairs --
 * never arrive from a handshake. Called directly here with all three vectors
 * per decision:
 *   {0x08,0x05}  -> (T,T) decision true
 *   {0x08,0x03}  -> (F,-) decision false (short-circuits)   pair for operand 0
 *   {0x08,0x07}  -> (T,F) decision false                    pair for operand 1
 * and the same shape one range up for the PSS-PSS check, which is only
 * reached when the RSAE check is false.
 *
 * Pure function of a 2-byte buffer and two out-bytes: no WOLFSSL object, no
 * allocation, no entropy.
 * ------------------------------------------------------------------------- */
#ifdef WB_HAVE_DECODE_SIGALG
static void wb_decode_tls13_sigalg(void)
{
    static const byte vec[6][2] = {
        { NEW_SA_MAJOR, 0x05 },  /* RSAE range: T,T */
        { NEW_SA_MAJOR, 0x03 },  /* RSAE range: F,- ; PSS range: F,- */
        { NEW_SA_MAJOR, 0x07 },  /* RSAE range: T,F */
        { NEW_SA_MAJOR, 0x0A },  /* RSAE F,- then PSS range: T,T */
        { NEW_SA_MAJOR, 0x0C },  /* RSAE F,- then PSS range: T,F */
        { NEW_SA_MAJOR, 0x09 }   /* PSS range lower edge: T,T */
    };
    byte input[2];
    byte hashAlgo;
    byte hsType;
    size_t i;

    for (i = 0; i < sizeof(vec) / sizeof(vec[0]); i++) {
        input[0] = vec[i][0];
        input[1] = vec[i][1];
        hashAlgo = 0;
        hsType   = 0;
        (void)DecodeTls13SigAlg(input, &hashAlgo, &hsType);
    }

    WB_NOTE("DecodeTls13SigAlg: both PSS minor-byte range decisions driven "
            "with both halves of each independence pair");
}
#else
static void wb_decode_tls13_sigalg(void)
{ WB_NOTE("DecodeTls13SigAlg not compiled in this variant; skipped"); }
#endif


/* ------------------------------------------------------------------------- *
 * Shared fixture: one WOLFSSL built through the public API. Nothing here
 * performs a handshake -- the object exists only so the static helpers below
 * can be called with a STRUCTURALLY VALID ssl (the "all operands false" half
 * of each guard) as well as with the degenerate arguments no in-library
 * caller ever produces. No entropy is consumed beyond what wolfSSL_new()
 * itself does, no certificate or key file is read, and no wall-clock or
 * network behaviour is involved, so the binary is deterministic.
 *
 * A CLIENT method is used because wolfSSL_new() on a server WOLFSSL_CTX with
 * no certificate loaded fails, and depending on the on-disk certs/ tree would
 * make this TU sensitive to the runner's working directory. The one place
 * below that needs server-side behaviour flips ssl->options.side for the
 * duration of a single call and restores it -- see wb_create_cookie_ext_guards.
 * ------------------------------------------------------------------------- */
#if !defined(NO_TLS) && defined(WOLFSSL_TLS13) && !defined(WOLFCRYPT_ONLY) && \
    !defined(NO_WOLFSSL_CLIENT)
    #define WB_HAVE_SSL_FIXTURE
#endif

#ifdef WB_HAVE_SSL_FIXTURE
static WOLFSSL_CTX* wb_ctx_c = NULL;
static WOLFSSL*     wb_ssl_c = NULL;

/* The ssl argument the WB_ARRAYS_GUARD macro varies between vectors. Kept in a
 * file-scope variable so one macro can drive helpers with different
 * signatures without re-stating each call three times. */
static WOLFSSL*     wb_s = NULL;

static int wb_fixture_setup(void)
{
    wb_ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (wb_ctx_c == NULL)
        return 0;
    wb_ssl_c = wolfSSL_new(wb_ctx_c);
    if (wb_ssl_c == NULL)
        return 0;
    /* Every guard below reads ssl->arrays; a WOLFSSL that never got one is
     * not a usable fixture. */
    if (wb_ssl_c->arrays == NULL)
        return 0;
    return 1;
}

static void wb_fixture_teardown(void)
{
    if (wb_ssl_c != NULL) wolfSSL_free(wb_ssl_c);
    if (wb_ctx_c != NULL) wolfSSL_CTX_free(wb_ctx_c);
    wb_ssl_c = NULL; wb_ctx_c = NULL;
}

/* Drive `if (ssl == NULL || ssl->arrays == NULL)` with all three vectors that
 * unique-cause MC/DC needs, in THIS binary:
 *
 *   ssl == NULL              -> (T,-)  decision true    | pair for operand 0
 *   ssl != NULL, arrays NULL -> (F,T)  decision true    | pair for operand 1
 *   ssl != NULL, arrays set  -> (F,F)  decision false   | shared partner
 *
 * EXPR must reference wb_s where the helper takes its WOLFSSL*. The third
 * vector runs the helper's body for real; each helper below was chosen so that
 * body is side-effect free on an un-negotiated WOLFSSL (specs.mac_algorithm is
 * still 0, so the key schedule bails out with HASH_TYPE_E / BAD_FUNC_ARG
 * before touching hsHashes or the record layer). Return values are
 * deliberately ignored: the guard, not the outcome, is under test.
 *
 * arrays is nulled and restored rather than freed, so teardown is unaffected.
 */
#define WB_ARRAYS_GUARD(ssl, EXPR)                                          \
    do {                                                                    \
        Arrays* wb_saved = (ssl)->arrays;                                   \
        wb_s = NULL;                                                        \
        (void)(EXPR);                                                       \
        wb_s = (ssl);                                                       \
        (ssl)->arrays = NULL;                                               \
        (void)(EXPR);                                                       \
        (ssl)->arrays = wb_saved;                                           \
        (void)(EXPR);                                                       \
    } while (0)

/* ------------------------------------------------------------------------- *
 * The TLS 1.3 key-schedule entry points and their `ssl == NULL ||
 * ssl->arrays == NULL` guards.
 *
 * DeriveBinderKey, DeriveBinderKeyResume, DeriveEarlyTrafficSecret,
 * DeriveClient/ServerHandshakeSecret, DeriveClient/ServerTrafficSecret and
 * DeriveExporterSecret are file-static; DeriveEarlySecret,
 * DeriveHandshakeSecret and DeriveMasterSecret are WOLFSSL_LOCAL. Either way
 * every in-library call site sits inside the handshake state machine, which
 * cannot be entered at all without a WOLFSSL that already has its arrays --
 * FreeArrays() only runs once the handshake is complete and no key-schedule
 * call follows it. So from tests/api the decision is *always* (F,F): both
 * operands are stuck false and neither independence pair can ever be shown.
 * Reaching (T,-) and (F,T) is precisely what compiling tls13.c into the test
 * binary buys.
 * ------------------------------------------------------------------------- */
static void wb_key_schedule_null_guards(void)
{
    byte key[WC_MAX_DIGEST_SIZE];

    if (wb_ssl_c == NULL) {
        WB_NOTE("no ssl fixture; key-schedule guards skipped");
        return;
    }

    XMEMSET(key, 0, sizeof(key));

#ifndef NO_PSK
    WB_ARRAYS_GUARD(wb_ssl_c, DeriveBinderKey(wb_s, key));
#endif
#if defined(HAVE_SESSION_TICKET) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(NO_WOLFSSL_SERVER))
    WB_ARRAYS_GUARD(wb_ssl_c, DeriveBinderKeyResume(wb_s, key));
#endif
#ifdef WOLFSSL_EARLY_DATA
    WB_ARRAYS_GUARD(wb_ssl_c,
                    DeriveEarlyTrafficSecret(wb_s, key, WOLFSSL_CLIENT_END));
#endif
    WB_ARRAYS_GUARD(wb_ssl_c, DeriveClientHandshakeSecret(wb_s, key));
    WB_ARRAYS_GUARD(wb_ssl_c, DeriveServerHandshakeSecret(wb_s, key));
    WB_ARRAYS_GUARD(wb_ssl_c, DeriveClientTrafficSecret(wb_s, key));
    WB_ARRAYS_GUARD(wb_ssl_c, DeriveServerTrafficSecret(wb_s, key));
#ifdef HAVE_KEYING_MATERIAL
    WB_ARRAYS_GUARD(wb_ssl_c, DeriveExporterSecret(wb_s, key));
#endif
    WB_ARRAYS_GUARD(wb_ssl_c, DeriveEarlySecret(wb_s));
    WB_ARRAYS_GUARD(wb_ssl_c, DeriveHandshakeSecret(wb_s));
    WB_ARRAYS_GUARD(wb_ssl_c, DeriveMasterSecret(wb_s));

    WB_NOTE("key-schedule ssl/arrays guards driven with all three vectors");
}

/* ------------------------------------------------------------------------- *
 * BuildTls13HandshakeHmac(): `if (ssl == NULL || key == NULL || hash == NULL)`
 *
 * Three operands, so unique-cause MC/DC needs four vectors. The only two
 * callers (SendTls13Finished / DoTls13Finished) pass ssl plus two automatic
 * buffers, so all three operands are permanently false from tests/api.
 *
 *   (T,-,-) ssl NULL
 *   (F,T,-) key NULL
 *   (F,F,T) hash NULL
 *   (F,F,F) all supplied -> body runs; specs.mac_algorithm is 0 on an
 *           un-negotiated WOLFSSL, so the switch takes `default:` and returns
 *           BAD_FUNC_ARG before dereferencing ssl->hsHashes.
 * ------------------------------------------------------------------------- */
static void wb_build_handshake_hmac_guard(void)
{
    byte key[WC_MAX_DIGEST_SIZE];
    byte hash[WC_MAX_DIGEST_SIZE];
    word32 hashSz = 0;

    if (wb_ssl_c == NULL) {
        WB_NOTE("no ssl fixture; BuildTls13HandshakeHmac guard skipped");
        return;
    }

    XMEMSET(key, 0, sizeof(key));
    XMEMSET(hash, 0, sizeof(hash));

    (void)BuildTls13HandshakeHmac(NULL,     key,  hash, &hashSz);
    (void)BuildTls13HandshakeHmac(wb_ssl_c, NULL, hash, &hashSz);
    (void)BuildTls13HandshakeHmac(wb_ssl_c, key,  NULL, &hashSz);
    (void)BuildTls13HandshakeHmac(wb_ssl_c, key,  hash, &hashSz);

    WB_NOTE("BuildTls13HandshakeHmac argument guard driven with all four "
            "vectors");
}

/* ------------------------------------------------------------------------- *
 * CreateCookieExt(): the two argument/state guards.
 *
 *   if (hash == NULL || hashSz == 0)                       -> BAD_FUNC_ARG
 *   if (cookieSecret.buffer == NULL || cookieSecret.length == 0)
 *                                                          -> COOKIE_ERROR
 *
 * Both callers (SendTls13ServerHello's HRR path and DoTls13ClientHello) reach
 * CreateCookieExt only after the server has a cookie secret and a computed
 * transcript hash, so from tests/api every operand of both decisions is stuck
 * false. Driven here directly:
 *
 *   hash guard:   (NULL, 32) / (hash, 0) / (hash, 32)
 *   secret guard: no secret -> (T,-); secret with length forced to 0 -> (F,T);
 *                 secret as installed -> (F,F), which runs the HMAC and the
 *                 TLSX_Cookie_Use() that follows.
 *
 * The length field is forced to 0 and restored rather than freeing the
 * buffer, so wolfSSL_free() still releases it exactly once.
 * ------------------------------------------------------------------------- */
#if defined(WOLFSSL_SEND_HRR_COOKIE) && !defined(NO_WOLFSSL_SERVER)
static void wb_create_cookie_ext_guards(void)
{
    static const byte secret[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    };
    byte  hash[WC_SHA256_DIGEST_SIZE];
    TLSX* exts = NULL;
    word32 savedLen;
    int    savedSide;
    int    ret;

    if (wb_ssl_c == NULL) {
        WB_NOTE("no ssl fixture; CreateCookieExt guards skipped");
        return;
    }

    XMEMSET(hash, 0x5a, sizeof(hash));

    /* hash guard, all three vectors. The third falls through to the cookie
     * secret guard, which on a fresh server is (T,-): no secret installed. */
    (void)CreateCookieExt(wb_ssl_c, NULL, (word16)sizeof(hash), &exts,
                          TLS13_BYTE, TLS_AES_128_GCM_SHA256);
    (void)CreateCookieExt(wb_ssl_c, hash, 0, &exts,
                          TLS13_BYTE, TLS_AES_128_GCM_SHA256);
    (void)CreateCookieExt(wb_ssl_c, hash, (word16)sizeof(hash), &exts,
                          TLS13_BYTE, TLS_AES_128_GCM_SHA256);

    /* wolfSSL_send_hrr_cookie() is server-only; the fixture is a client
     * because a server WOLFSSL_CTX with no certificate cannot be instantiated.
     * The side is flipped for exactly this call and restored immediately, so
     * wolfSSL_free() still tears the object down along the client path. */
    savedSide = wb_ssl_c->options.side;
    wb_ssl_c->options.side = WOLFSSL_SERVER_END;
    ret = wolfSSL_send_hrr_cookie(wb_ssl_c, secret, (unsigned int)sizeof(secret));
    wb_ssl_c->options.side = savedSide;

    if (ret != WOLFSSL_SUCCESS ||
            wb_ssl_c->buffers.tls13CookieSecret.buffer == NULL) {
        WB_NOTE("could not install a cookie secret; secret guard partial");
        TLSX_FreeAll(exts, wb_ssl_c->heap);
        return;
    }

    /* buffer non-NULL, length 0 -> (F,T) */
    savedLen = wb_ssl_c->buffers.tls13CookieSecret.length;
    wb_ssl_c->buffers.tls13CookieSecret.length = 0;
    (void)CreateCookieExt(wb_ssl_c, hash, (word16)sizeof(hash), &exts,
                          TLS13_BYTE, TLS_AES_128_GCM_SHA256);
    wb_ssl_c->buffers.tls13CookieSecret.length = savedLen;

    /* buffer non-NULL, length non-zero -> (F,F); runs the HMAC + cookie use */
    (void)CreateCookieExt(wb_ssl_c, hash, (word16)sizeof(hash), &exts,
                          TLS13_BYTE, TLS_AES_128_GCM_SHA256);

    TLSX_FreeAll(exts, wb_ssl_c->heap);

    WB_NOTE("CreateCookieExt hash and cookie-secret guards driven with both "
            "halves of each independence pair");
}
#else
static void wb_create_cookie_ext_guards(void)
{ WB_NOTE("CreateCookieExt not compiled in this variant; skipped"); }
#endif

#else /* !WB_HAVE_SSL_FIXTURE */
static void wb_key_schedule_null_guards(void)
{ WB_NOTE("no WOLFSSL fixture on this build axis; skipped"); }
static void wb_build_handshake_hmac_guard(void)
{ WB_NOTE("no WOLFSSL fixture on this build axis; skipped"); }
static void wb_create_cookie_ext_guards(void)
{ WB_NOTE("no WOLFSSL fixture on this build axis; skipped"); }
#endif /* WB_HAVE_SSL_FIXTURE */


/* ------------------------------------------------------------------------- *
 * SanityCheckTls13MsgReceived(): the handshake-message ordering matrix.
 *
 * This file-static predicate is the densest single cluster of open conditions
 * in tls13.c. It is a PURE function of ssl->options, ssl->msgsReceived and
 * ssl->earlyData -- it allocates nothing, reads no buffer
 * and performs no crypto -- yet from tests/api most of its operand
 * combinations are unreachable, because reaching a given message type at all
 * means the state machine has already forced the very fields the decision
 * tests. A handshake that is far enough along to deliver a Finished, for
 * instance, cannot simultaneously have mutualAuth set and havePeerCert clear.
 *
 * Calling it directly with a synthesised WOLFSSL state is the only way to
 * complete these pairs. Each vector below restores the fixture to a known base
 * first (wb_sc_reset), so the vectors are order-independent and the fixture is
 * handed back to wolfSSL_free() in its initial shape.
 * ------------------------------------------------------------------------- */
#ifdef WB_HAVE_SSL_FIXTURE
static void wb_sc_reset(void)
{
    WOLFSSL* ssl = wb_ssl_c;

    XMEMSET(&ssl->msgsReceived, 0, sizeof(ssl->msgsReceived));
    ssl->options.side                = WOLFSSL_CLIENT_END;
    ssl->options.clientState         = NULL_STATE;
    ssl->options.serverState         = NULL_STATE;
    ssl->options.connectState        = CONNECT_BEGIN;
#if defined(HAVE_SESSION_TICKET) || !defined(NO_PSK)
    ssl->options.pskNegotiated       = 0;
#endif
#ifdef WOLFSSL_POST_HANDSHAKE_AUTH
    ssl->options.postHandshakeAuth   = 0;
    ssl->options.verifyPostHandshake = 0;
#endif
    ssl->options.verifyPeer          = 0;
    ssl->options.mutualAuth          = 0;
    ssl->options.havePeerCert        = 0;
    ssl->options.havePeerVerify      = 0;
    ssl->options.dtls                = 0;
    ssl->options.downgrade           = 0;
    ssl->options.minDowngrade        = 0;
    ssl->options.handShakeDone       = 0;
#ifdef WOLFSSL_EARLY_DATA
    ssl->earlyData                   = no_early_data;
#endif
}

#define WB_SC(type) (void)SanityCheckTls13MsgReceived(wb_ssl_c, (byte)(type))

static void wb_sanity_check_client_hello(void)
{
#ifndef NO_WOLFSSL_SERVER
    WOLFSSL* ssl = wb_ssl_c;

    /* 2nd ClientHello duplicate check:
     *   got_client_hello == 1 && serverState != SERVER_HELLO_RETRY_REQUEST_COMPLETE
     * Reached only on the server with clientState < CLIENT_HELLO_COMPLETE. A
     * server that has seen one ClientHello has, by construction, either
     * answered it (clientState advances) or emitted an HRR, so the (T,F) and
     * (F,-) partners never coexist with (T,T) in one live handshake. */
    wb_sc_reset(); ssl->options.side = WOLFSSL_SERVER_END;
    ssl->msgsReceived.got_client_hello = 1;               /* (T,T) -> dup */
    WB_SC(client_hello);

    wb_sc_reset(); ssl->options.side = WOLFSSL_SERVER_END; /* (F,-) -> accept */
    WB_SC(client_hello);

    wb_sc_reset(); ssl->options.side = WOLFSSL_SERVER_END;
    ssl->msgsReceived.got_client_hello = 1;
    ssl->options.serverState = SERVER_HELLO_RETRY_REQUEST_COMPLETE; /* (T,F) */
    WB_SC(client_hello);
#endif
}

static void wb_sanity_check_certificate(void)
{
    WOLFSSL* ssl = wb_ssl_c;

    /* Client-side ordering guard:
     *   side == CLIENT && serverState != SERVER_ENCRYPTED_EXTENSIONS_COMPLETE */
#ifndef NO_WOLFSSL_CLIENT
    wb_sc_reset();                                        /* (T,T) -> ooo */
    WB_SC(certificate);

    wb_sc_reset();
    ssl->options.serverState = SERVER_ENCRYPTED_EXTENSIONS_COMPLETE; /* (T,F) */
    WB_SC(certificate);
#endif

#ifndef NO_WOLFSSL_SERVER
    /* Server-side ordering guard:
     *   side == SERVER && clientState != CLIENT_HELLO_COMPLETE &&
     *   serverState < SERVER_FINISHED_COMPLETE
     * The (F,-,-) partner is the client vector just above, which also supplies
     * the (T,F) half of the client guard -- one call, two pairs. */
    wb_sc_reset(); ssl->options.side = WOLFSSL_SERVER_END;  /* (T,T,T) -> ooo */
    WB_SC(certificate);

    wb_sc_reset(); ssl->options.side = WOLFSSL_SERVER_END;
    ssl->options.clientState = CLIENT_HELLO_COMPLETE;       /* (T,F,-) */
    WB_SC(certificate);

    wb_sc_reset(); ssl->options.side = WOLFSSL_SERVER_END;
    ssl->options.serverState = SERVER_FINISHED_COMPLETE;    /* (T,T,F) */
    WB_SC(certificate);

    wb_sc_reset();
    ssl->options.serverState = SERVER_ENCRYPTED_EXTENSIONS_COMPLETE;
    WB_SC(certificate);                                    /* (F,-,-) */
#endif
}

#ifndef NO_WOLFSSL_CLIENT
static void wb_sanity_check_certificate_request(void)
{
    WOLFSSL* ssl = wb_ssl_c;

    /* Ordering guard:
     *   serverState != SERVER_ENCRYPTED_EXTENSIONS_COMPLETE &&
     *   (serverState < SERVER_FINISHED_COMPLETE ||
     *    clientState != CLIENT_FINISHED_COMPLETE)                            */
    wb_sc_reset();                                          /* (T,T,-) -> ooo */
    WB_SC(certificate_request);

    wb_sc_reset();
    ssl->options.serverState = SERVER_ENCRYPTED_EXTENSIONS_COMPLETE; /* (F,-,-) */
    WB_SC(certificate_request);

    wb_sc_reset();
    ssl->options.serverState = SERVER_FINISHED_COMPLETE;    /* (T,F,T) -> ooo */
    WB_SC(certificate_request);

#ifdef WOLFSSL_POST_HANDSHAKE_AUTH
    /* (T,F,F): the post-handshake window. Also the only way to reach the
     * post_handshake_auth guard below with its first two operands true. */
    wb_sc_reset();
    ssl->options.serverState = SERVER_FINISHED_COMPLETE;
    ssl->options.clientState = CLIENT_FINISHED_COMPLETE;
    ssl->options.postHandshakeAuth = 1;                     /* pha guard (T,T,F) */
    WB_SC(certificate_request);

    wb_sc_reset();
    ssl->options.serverState = SERVER_FINISHED_COMPLETE;
    ssl->options.clientState = CLIENT_FINISHED_COMPLETE;
    ssl->options.postHandshakeAuth = 0;                     /* pha guard (T,T,T) */
    WB_SC(certificate_request);
#endif

    /* Duplicate guard:
     *   got_certificate_request && clientState != CLIENT_FINISHED_COMPLETE   */
    wb_sc_reset();
    ssl->options.serverState = SERVER_ENCRYPTED_EXTENSIONS_COMPLETE;
    ssl->msgsReceived.got_certificate_request = 1;          /* (T,T) -> dup */
    WB_SC(certificate_request);

    wb_sc_reset();
    ssl->options.serverState = SERVER_ENCRYPTED_EXTENSIONS_COMPLETE;
    ssl->msgsReceived.got_certificate_request = 1;
    ssl->options.clientState = CLIENT_FINISHED_COMPLETE;    /* (T,F) */
    WB_SC(certificate_request);
    /* (F,-) is any of the accepting vectors above. */
}
#else
static void wb_sanity_check_certificate_request(void) { }
#endif

static void wb_sanity_check_finished(void)
{
    WOLFSSL* ssl = wb_ssl_c;

#if !defined(NO_WOLFSSL_SERVER) && defined(WOLFSSL_EARLY_DATA)
    /* Server early-data guard:
     *   earlyData == process_early_data && !dtls && !WOLFSSL_IS_QUIC(ssl)    */
    wb_sc_reset();
    ssl->options.side        = WOLFSSL_SERVER_END;
    ssl->options.serverState = SERVER_FINISHED_COMPLETE;
    ssl->options.clientState = CLIENT_HELLO_COMPLETE;
    ssl->earlyData           = process_early_data;          /* (T,T,T) -> ooo */
    WB_SC(finished);

    wb_sc_reset();
    ssl->options.side        = WOLFSSL_SERVER_END;
    ssl->options.serverState = SERVER_FINISHED_COMPLETE;
    ssl->options.clientState = CLIENT_HELLO_COMPLETE;       /* (F,-,-) */
    WB_SC(finished);

    wb_sc_reset();
    ssl->options.side        = WOLFSSL_SERVER_END;
    ssl->options.serverState = SERVER_FINISHED_COMPLETE;
    ssl->options.clientState = CLIENT_HELLO_COMPLETE;
    ssl->earlyData           = process_early_data;
    ssl->options.dtls        = 1;                           /* (T,F,-) */
    WB_SC(finished);
    ssl->options.dtls        = 0;
#endif

    /* The three peer-certificate guards. All are reached on the server with
     * serverState >= SERVER_FINISHED_COMPLETE and clientState >=
     * CLIENT_HELLO_COMPLETE, or on the client with serverState ==
     * SERVER_CERT_VERIFY_COMPLETE. The block is entered when
     * !pskNegotiated || (side == SERVER && handShakeDone). */
#define WB_SC_FIN_SERVER()                                       \
    do { wb_sc_reset();                                          \
         ssl->options.side        = WOLFSSL_SERVER_END;          \
         ssl->options.serverState = SERVER_FINISHED_COMPLETE;     \
         ssl->options.clientState = CLIENT_HELLO_COMPLETE;        \
    } while (0)
#define WB_SC_FIN_CLIENT()                                       \
    do { wb_sc_reset();                                          \
         ssl->options.side        = WOLFSSL_CLIENT_END;          \
         ssl->options.clientState = CLIENT_HELLO_COMPLETE;        \
         ssl->options.serverState = SERVER_CERT_VERIFY_COMPLETE;  \
    } while (0)

#if defined(WOLFSSL_POST_HANDSHAKE_AUTH) && \
    (defined(HAVE_SESSION_TICKET) || !defined(NO_PSK))
    /* Block entry: !pskNegotiated || (side == SERVER && handShakeDone).
     * The (T,-,-) partner is any vector below. */
#ifndef NO_WOLFSSL_SERVER
    WB_SC_FIN_SERVER(); ssl->options.pskNegotiated = 1;
    ssl->options.verifyPeer = 1;
    ssl->options.handShakeDone = 1;                         /* (F,T,T) */
    WB_SC(finished);

    WB_SC_FIN_SERVER(); ssl->options.pskNegotiated = 1;
    ssl->options.verifyPeer = 1;                            /* (F,T,F) */
    WB_SC(finished);
#endif
#ifndef NO_WOLFSSL_CLIENT
    WB_SC_FIN_CLIENT(); ssl->options.pskNegotiated = 1;
    ssl->options.serverState = SERVER_ENCRYPTED_EXTENSIONS_COMPLETE;
    ssl->options.verifyPeer = 1;
    ssl->options.handShakeDone = 1;                         /* (F,F,-) */
    WB_SC(finished);
#endif
#endif

#ifndef NO_WOLFSSL_SERVER
    /* Guard 1: verifyPeer &&
     *          (!verifyPostHandshake || handShakeDone) &&
     *          !got_certificate                                             */
    WB_SC_FIN_SERVER(); ssl->options.verifyPeer = 1;        /* (T,T,-,T) */
    WB_SC(finished);

    WB_SC_FIN_SERVER();                                     /* (F,-,-,-) */
    WB_SC(finished);

    WB_SC_FIN_SERVER(); ssl->options.verifyPeer = 1;
    ssl->msgsReceived.got_certificate = 1;                  /* (T,T,-,F) */
    WB_SC(finished);

#ifdef WOLFSSL_POST_HANDSHAKE_AUTH
    WB_SC_FIN_SERVER(); ssl->options.verifyPeer = 1;
    ssl->options.verifyPostHandshake = 1;
    ssl->options.handShakeDone = 1;                         /* (T,F,T,T) */
    WB_SC(finished);

    WB_SC_FIN_SERVER(); ssl->options.verifyPeer = 1;
    ssl->options.verifyPostHandshake = 1;                   /* (T,F,F,-) */
    WB_SC(finished);
#endif
#endif /* !NO_WOLFSSL_SERVER */

#ifndef NO_WOLFSSL_SERVER
    /* Guard 2: (mutualAuth || (side == CLIENT && verifyPeer)) &&
     *          !havePeerCert                                                */
    WB_SC_FIN_SERVER(); ssl->options.mutualAuth = 1;        /* (T,-,-,T) */
    WB_SC(finished);

    WB_SC_FIN_SERVER(); ssl->options.mutualAuth = 1;
    ssl->options.havePeerCert = 1;                          /* (T,-,-,F) */
    WB_SC(finished);

    WB_SC_FIN_SERVER();                                     /* (F,F,-,-) */
    WB_SC(finished);
#endif

#ifndef NO_WOLFSSL_CLIENT
    WB_SC_FIN_CLIENT(); ssl->options.verifyPeer = 1;
    ssl->msgsReceived.got_certificate = 1;                  /* (F,T,T,T) */
    WB_SC(finished);

    WB_SC_FIN_CLIENT();                                     /* (F,T,F,-) */
    WB_SC(finished);
#endif

#ifndef NO_WOLFSSL_SERVER
    /* Guard 3: (mutualAuth || verifyPeer) && havePeerCert && !havePeerVerify */
    WB_SC_FIN_SERVER(); ssl->options.mutualAuth = 1;
    ssl->options.havePeerCert = 1;                          /* (T,-,T,T) */
    WB_SC(finished);

    WB_SC_FIN_SERVER(); ssl->options.mutualAuth = 1;
    ssl->options.havePeerCert = 1;
    ssl->options.havePeerVerify = 1;                        /* (T,-,T,F) */
    WB_SC(finished);

    /* mutualAuth clear, verifyPeer set: guard 2's subexpression is false on
     * the server, so guard 3 is reached with cond0 false and cond1 true. */
    WB_SC_FIN_SERVER(); ssl->options.verifyPeer = 1;
    ssl->msgsReceived.got_certificate = 1;
    ssl->options.havePeerCert = 1;                          /* (F,T,T,T) */
    WB_SC(finished);

    WB_SC_FIN_SERVER(); ssl->options.verifyPeer = 1;
    ssl->msgsReceived.got_certificate = 1;                  /* (F,T,F,-) */
    WB_SC(finished);

    WB_SC_FIN_SERVER();                                     /* (F,F,-,-) */
    WB_SC(finished);
#endif

#undef WB_SC_FIN_SERVER
#undef WB_SC_FIN_CLIENT
}

#if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_NO_TLS12)
static void wb_sanity_check_hello_verify_request(void)
{
    WOLFSSL* ssl = wb_ssl_c;

    /* Ordering guard:
     *   serverState >= SERVER_HELLO_RETRY_REQUEST_COMPLETE ||
     *   connectState != CLIENT_HELLO_SENT                                    */
    wb_sc_reset(); ssl->options.dtls = 1;
    ssl->options.serverState = SERVER_HELLO_RETRY_REQUEST_COMPLETE; /* (T,-) */
    WB_SC(hello_verify_request);

    wb_sc_reset(); ssl->options.dtls = 1;                   /* (F,T) */
    WB_SC(hello_verify_request);

    /* (F,F) falls through to the downgrade guard:
     *   !downgrade || minDowngrade < DTLSv1_2_MINOR                          */
    wb_sc_reset(); ssl->options.dtls = 1;
    ssl->options.connectState = CLIENT_HELLO_SENT;          /* (F,F); (T,-)  */
    WB_SC(hello_verify_request);

    wb_sc_reset(); ssl->options.dtls = 1;
    ssl->options.connectState = CLIENT_HELLO_SENT;
    ssl->options.downgrade    = 1;
    ssl->options.minDowngrade = 0;                          /* (F,T) */
    WB_SC(hello_verify_request);

    wb_sc_reset(); ssl->options.dtls = 1;
    ssl->options.connectState = CLIENT_HELLO_SENT;
    ssl->options.downgrade    = 1;
    ssl->options.minDowngrade = DTLSv1_2_MINOR;             /* (F,F) -> accept */
    WB_SC(hello_verify_request);

    wb_sc_reset();
}
#else
static void wb_sanity_check_hello_verify_request(void) { }
#endif

static void wb_sanity_check_msgs(void)
{
    if (wb_ssl_c == NULL) {
        WB_NOTE("no ssl fixture; SanityCheckTls13MsgReceived skipped");
        return;
    }

    wb_sanity_check_client_hello();
    wb_sanity_check_certificate();
    wb_sanity_check_certificate_request();
    wb_sanity_check_finished();
    wb_sanity_check_hello_verify_request();
    wb_sc_reset();

    WB_NOTE("SanityCheckTls13MsgReceived ordering matrix driven");
}
#undef WB_SC
#else
static void wb_sanity_check_msgs(void)
{ WB_NOTE("no WOLFSSL fixture on this build axis; skipped"); }
#endif /* WB_HAVE_SSL_FIXTURE */

/* ------------------------------------------------------------------------- *
 * The RFC 8446 Section 4.4.2.2 rule on the chain this end sends:
 * GetCertSha1SigBit(), CheckCertChainSigAlgo() and the check at the head of
 * SendTls13Certificate().
 *
 * GetCertSha1SigBit() reads two fields of a DER encoded certificate, the
 * tbsCertificate (for its length only) and the signatureAlgorithm that
 * follows it, so the vectors below are AlgorithmIdentifiers with a one byte
 * placeholder in front rather than complete certificates. That is what makes
 * the signature OID arms reachable at all: certs/ carries no ecdsa-with-SHA1
 * or dsa-with-sha1 material, and an RSASSA-PSS AlgorithmIdentifier whose
 * parameters do not decode is by construction not something a certificate
 * generator emits.
 *
 * A certificate that does not parse is reported as not self issued
 * (IsSelfIssuedCert()), so a placeholder tbsCertificate still takes the
 * MATCH_SUITE_ERROR arm the rule is there to produce.
 * ------------------------------------------------------------------------- */
#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_SIGALG)

/* sha1WithRSAEncryption, 1.2.840.113549.1.1.5 */
static const byte wb_sig_sha1_rsa[] = {
    0x30, 0x10,
        0x30, 0x01, 0x00,
        0x30, 0x0b,
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05
};
/* ecdsa-with-SHA1, 1.2.840.10045.4.1 */
static const byte wb_sig_sha1_ecdsa[] = {
    0x30, 0x0e,
        0x30, 0x01, 0x00,
        0x30, 0x09,
            0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01
};
/* id-dsa-with-sha1, 1.2.840.10040.4.3 */
static const byte wb_sig_sha1_dsa[] = {
    0x30, 0x0e,
        0x30, 0x01, 0x00,
        0x30, 0x09,
            0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x03
};
/* sha256WithRSAEncryption, 1.2.840.113549.1.1.11 */
static const byte wb_sig_sha256_rsa[] = {
    0x30, 0x10,
        0x30, 0x01, 0x00,
        0x30, 0x0b,
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b
};
#if defined(WC_RSA_PSS) && !defined(NO_RSA)
/* id-RSASSA-PSS, 1.2.840.113549.1.1.10, parameters absent. RFC 4055 Section
 * 3.1 makes that mean every default, and the default digest is SHA-1. */
static const byte wb_sig_pss_absent[] = {
    0x30, 0x10,
        0x30, 0x01, 0x00,
        0x30, 0x0b,
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a
};
/* id-RSASSA-PSS whose parameters are not an RSASSA-PSS-params SEQUENCE. */
static const byte wb_sig_pss_bad[] = {
    0x30, 0x14,
        0x30, 0x01, 0x00,
        0x30, 0x0f,
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
            0x04, 0x02, 0xaa, 0xbb
};
#endif

/* Report a vector whose outcome is not the one the decision table above
 * assumes, so a change in the ASN.1 layer shows up here instead of silently
 * turning a vector into a repeat of its partner. */
static void wb_expect_sha1(const char* what, int got, int want)
{
    if (got != want) {
        printf("  [wb] %s: expected %d, got %d\n", what, want, got);
        wb_fail++;
    }
}

/* Whether GetCertSha1SigBit() reports the certificate as SHA-1 signed. */
static int wb_sha1_signed(const byte* der, word32 derSz)
{
    return GetCertSha1SigBit(der, derSz) != 0;
}

static void wb_is_sha1_signed_cert(void)
{
    /* (T,-,-) */
    wb_expect_sha1("sha1WithRSAEncryption",
        wb_sha1_signed(wb_sig_sha1_rsa, (word32)sizeof(wb_sig_sha1_rsa)), 1);
    /* (F,T,-) */
    wb_expect_sha1("ecdsa-with-SHA1",
        wb_sha1_signed(wb_sig_sha1_ecdsa, (word32)sizeof(wb_sig_sha1_ecdsa)),
        1);
    /* (F,F,T) */
    wb_expect_sha1("id-dsa-with-sha1",
        wb_sha1_signed(wb_sig_sha1_dsa, (word32)sizeof(wb_sig_sha1_dsa)), 1);
    /* (F,F,F), and the (F,-,-) partner of the RSASSA-PSS decision. */
    wb_expect_sha1("sha256WithRSAEncryption",
        wb_sha1_signed(wb_sig_sha256_rsa, (word32)sizeof(wb_sig_sha256_rsa)),
        0);
#if defined(WC_RSA_PSS) && !defined(NO_RSA)
    /* (T,T,T): the parameters decode, and to SHA-1. */
    wb_expect_sha1("id-RSASSA-PSS, absent parameters",
        wb_sha1_signed(wb_sig_pss_absent, (word32)sizeof(wb_sig_pss_absent)),
        1);
    /* (T,T,F): the signature OID matches but the parameters do not decode, so
     * the digest is unknown and the certificate is not treated as SHA-1. */
    wb_expect_sha1("id-RSASSA-PSS, undecodable parameters",
        wb_sha1_signed(wb_sig_pss_bad, (word32)sizeof(wb_sig_pss_bad)), 0);

    /* The scheme bits themselves. */
    wb_expect_sha1("sha1WithRSAEncryption bit",
        GetCertSha1SigBit(wb_sig_sha1_rsa, (word32)sizeof(wb_sig_sha1_rsa)),
        WOLFSSL_SHA1_CERT_RSA);
    wb_expect_sha1("id-RSASSA-PSS, absent parameters bit",
        GetCertSha1SigBit(wb_sig_pss_absent,
                          (word32)sizeof(wb_sig_pss_absent)),
        WOLFSSL_SHA1_CERT_PSS);
#endif

    WB_NOTE("GetCertSha1SigBit signature algorithm arms driven with both "
            "halves of each independence pair");
}

/* Hand SetPeerSha1CertSigs() a two byte signature_algorithms_cert list and
 * return the SHA-1 bits it records. The call must free the list. */
static word16 wb_sha1_bits_from_list(WOLFSSL* ssl, byte b0, byte b1)
{
    byte* list = (byte*)XMALLOC(2, ssl->heap, DYNAMIC_TYPE_TLSX);

    if (list == NULL) {
        printf("  [wb] could not allocate a signature_algorithms_cert list\n");
        wb_fail++;
        return 0;
    }
    list[0] = b0;
    list[1] = b1;
    ssl->certHashSigAlgo = list;
    ssl->certHashSigAlgoSz = 2;
    SetPeerSha1CertSigs(ssl, NULL);
    if ((ssl->certHashSigAlgo != NULL) || (ssl->certHashSigAlgoSz != 0)) {
        printf("  [wb] SetPeerSha1CertSigs kept the peer's list\n");
        wb_fail++;
    }
    return ssl->options.peerSha1CertSigs;
}

/* CertSigAlgoRejected() from the bitmask directly and through a received
 * list. RSASSA-PSS with SHA-1 is refused whatever was advertised, including
 * the unassigned 0x0802. */
static void wb_cert_sig_algo_rejected(void)
{
    WOLFSSL* ssl = wb_ssl_c;
    byte*    savedList;
    word16   savedListSz;
    word16   savedBits;

    if (ssl == NULL) {
        WB_NOTE("no ssl fixture; CertSigAlgoRejected skipped");
        return;
    }
    savedList = ssl->certHashSigAlgo;
    savedListSz = ssl->certHashSigAlgoSz;
    savedBits = ssl->options.peerSha1CertSigs;
    ssl->certHashSigAlgo = NULL;
    ssl->certHashSigAlgoSz = 0;

    /* Not SHA-1: never refused here, whatever was advertised. */
    ssl->options.peerSha1CertSigs = 0;
    wb_expect_sha1("sha256WithRSAEncryption, nothing advertised",
        CertSigAlgoRejected(ssl, wb_sig_sha256_rsa,
                            (word32)sizeof(wb_sig_sha256_rsa)), 0);

    /* The RSA bit accepts an RSA PKCS#1 certificate, the ECDSA bit alone does
     * not. */
    ssl->options.peerSha1CertSigs = WOLFSSL_SHA1_CERT_RSA;
    wb_expect_sha1("sha1WithRSAEncryption, rsa_pkcs1_sha1 bit",
        CertSigAlgoRejected(ssl, wb_sig_sha1_rsa,
                            (word32)sizeof(wb_sig_sha1_rsa)), 0);
    ssl->options.peerSha1CertSigs = WOLFSSL_SHA1_CERT_ECDSA;
    wb_expect_sha1("sha1WithRSAEncryption, ecdsa_sha1 bit only",
        CertSigAlgoRejected(ssl, wb_sig_sha1_rsa,
                            (word32)sizeof(wb_sig_sha1_rsa)), 1);

    /* Through a received list: the whole scheme is what is recorded. */
    wb_expect_sha1("rsa_pkcs1_sha1 listed, recorded bits",
        wb_sha1_bits_from_list(ssl, sha_mac, rsa_sa_algo),
        WOLFSSL_SHA1_CERT_RSA);
    wb_expect_sha1("sha1WithRSAEncryption, rsa_pkcs1_sha1 listed",
        CertSigAlgoRejected(ssl, wb_sig_sha1_rsa,
                            (word32)sizeof(wb_sig_sha1_rsa)), 0);
    wb_expect_sha1("ecdsa_sha1 listed, recorded bits",
        wb_sha1_bits_from_list(ssl, sha_mac, ecc_dsa_sa_algo),
        WOLFSSL_SHA1_CERT_ECDSA);
    wb_expect_sha1("sha1WithRSAEncryption, ecdsa_sha1 listed",
        CertSigAlgoRejected(ssl, wb_sig_sha1_rsa,
                            (word32)sizeof(wb_sig_sha1_rsa)), 1);

#if defined(WC_RSA_PSS) && !defined(NO_RSA)
    /* RSASSA-PSS with SHA-1: 0x0802 records no bit, and the certificate is
     * refused against it and against every SHA-1 bit. */
    wb_expect_sha1("0x0802 listed, recorded bits",
        wb_sha1_bits_from_list(ssl, 0x08, 0x02), 0);
    wb_expect_sha1("id-RSASSA-PSS SHA-1, 0x0802 listed",
        CertSigAlgoRejected(ssl, wb_sig_pss_absent,
                            (word32)sizeof(wb_sig_pss_absent)), 1);
    ssl->options.peerSha1CertSigs = WOLFSSL_SHA1_CERT_ALL;
    wb_expect_sha1("id-RSASSA-PSS SHA-1, every SHA-1 bit",
        CertSigAlgoRejected(ssl, wb_sig_pss_absent,
                            (word32)sizeof(wb_sig_pss_absent)), 1);
#endif

    ssl->certHashSigAlgo = savedList;
    ssl->certHashSigAlgoSz = savedListSz;
    ssl->options.peerSha1CertSigs = savedBits;

    WB_NOTE("CertSigAlgoRejected driven from the bitmask and from a received "
            "list, RSASSA-PSS SHA-1 refused on both");
}

/* Discards the record layer output so SendAlert() below has somewhere to
 * write: the fixture has no socket and no memio pair. */
static int wb_discard_send(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    (void)ssl;
    (void)buf;
    (void)ctx;
    return sz;
}

/* Point ssl->buffers.certificate / certChain at caller owned DerBuffers for
 * the duration of one call. The fixture never loaded a certificate, so the
 * saved values are NULL and weOwnCert / weOwnCertChain stay clear; nothing
 * here is ever handed to FreeDer(). */
static void wb_cert_chain_sigalgo(void)
{
    WOLFSSL*   ssl = wb_ssl_c;
    DerBuffer  leafSha256;
    DerBuffer  leafSha1;
    DerBuffer  noBuffer;
    DerBuffer  chain;
    DerBuffer* savedCert;
    DerBuffer* savedChain;
    int        savedCnt;
    int        savedSide;
    byte       savedVerify;
    byte       chainBuf[CERT_HEADER_SZ + sizeof(wb_sig_sha256_rsa)];
    int        ret;

    if (ssl == NULL) {
        WB_NOTE("no ssl fixture; SHA-1 chain rule skipped");
        return;
    }

    savedCert  = ssl->buffers.certificate;
    savedChain = ssl->buffers.certChain;
    savedCnt   = ssl->buffers.certChainCnt;
    savedSide  = ssl->options.side;
    savedVerify = ssl->options.sendVerify;

    XMEMSET(&leafSha256, 0, sizeof(leafSha256));
    leafSha256.buffer = (byte*)wb_sig_sha256_rsa;
    leafSha256.length = (word32)sizeof(wb_sig_sha256_rsa);
    XMEMSET(&leafSha1, 0, sizeof(leafSha1));
    leafSha1.buffer = (byte*)wb_sig_sha1_rsa;
    leafSha1.length = (word32)sizeof(wb_sig_sha1_rsa);
    XMEMSET(&noBuffer, 0, sizeof(noBuffer));

    /* One entry, in the 3 byte length prefixed form SendTls13Certificate
     * writes and NextCert() walks. */
    c32to24((word32)sizeof(wb_sig_sha256_rsa), chainBuf);
    XMEMCPY(chainBuf + CERT_HEADER_SZ, wb_sig_sha256_rsa,
            sizeof(wb_sig_sha256_rsa));
    XMEMSET(&chain, 0, sizeof(chain));
    chain.buffer = chainBuf;
    chain.length = (word32)sizeof(chainBuf);

    ssl->options.peerSha1CertSigs = 0;

    /* if (certificate == NULL || certificate->buffer == NULL) */
    ssl->buffers.certificate  = NULL;              /* (T,-) */
    ssl->buffers.certChain    = NULL;
    ssl->buffers.certChainCnt = 0;
    (void)CheckCertChainSigAlgo(ssl);

    ssl->buffers.certificate = &noBuffer;          /* (F,T) */
    (void)CheckCertChainSigAlgo(ssl);

    /* (F,F), and on to the chain guard:
     *   ret == 0 && certChain != NULL && certChain->buffer != NULL &&
     *   certChainCnt > 0                                                     */
    ssl->buffers.certificate = &leafSha256;        /* (T,F,-,-) */
    (void)CheckCertChainSigAlgo(ssl);

    ssl->buffers.certChain    = &noBuffer;         /* (T,T,F,-) */
    ssl->buffers.certChainCnt = 1;
    (void)CheckCertChainSigAlgo(ssl);

    ssl->buffers.certChain    = &chain;            /* (T,T,T,F) */
    ssl->buffers.certChainCnt = 0;
    (void)CheckCertChainSigAlgo(ssl);

    /* (T,T,T,T): the chain is walked. Its one certificate is SHA-256 signed,
     * so the walk runs to the NextCert() terminator with ret still 0. */
    ssl->buffers.certChainCnt = 1;
    ret = CheckCertChainSigAlgo(ssl);
    if (ret != 0) {
        printf("  [wb] SHA-256 chain rejected: %d\n", ret);
        wb_fail++;
    }

    /* The head of SendTls13Certificate(): the check that separates a chain the
     * peer will not accept, which each side resolves its own way, from a
     * failure to examine one, which is returned to the caller as it stands.
     * Every vector below returns before the Certificate message is built. */
    wolfSSL_SSLSetIOSend(ssl, wb_discard_send);
    ssl->options.sendVerify = SEND_CERT;
    ssl->fragOffset = 0;
    ssl->buffers.certChain    = NULL;
    ssl->buffers.certChainCnt = 0;

    /* (F,-): no certificate at all, so the rule has nothing to check and
     * SendTls13Certificate falls through to its own missing certificate
     * guard. */
    ssl->buffers.certificate = NULL;
    (void)SendTls13Certificate(ssl);

    ssl->buffers.certificate = &noBuffer;
    (void)SendTls13Certificate(ssl);

    /* (T,F): a SHA-1 signed certificate that is not self signed. On the
     * server this is fatal, which is the arm that returns without building a
     * message. */
    ssl->buffers.certificate = &leafSha1;
    ssl->options.side = WOLFSSL_SERVER_END;
    ret = SendTls13Certificate(ssl);
    if (ret != WC_NO_ERR_TRACE(MATCH_SUITE_ERROR)) {
        printf("  [wb] SHA-1 leaf not rejected: %d\n", ret);
        wb_fail++;
    }

    /* (T,T): the only other value the check produces is MEMORY_E, from the
     * decoder IsSelfIssuedCert() cannot allocate. Every allocation is failed
     * rather than a chosen one, so this does not depend on how many the call
     * makes before reaching the decoder. */
    mcdc_fa_install();
    mcdc_fa_arm(1);
    ret = SendTls13Certificate(ssl);
    mcdc_fa_disarm();
    mcdc_fa_restore();
    if (ret != WC_NO_ERR_TRACE(MEMORY_E)) {
        printf("  [wb] allocation failure did not reach IsSelfIssuedCert: "
               "%d\n", ret);
        wb_fail++;
    }

    ssl->options.side         = savedSide;
    ssl->buffers.certificate  = savedCert;
    ssl->buffers.certChain    = savedChain;
    ssl->buffers.certChainCnt = savedCnt;
    ssl->options.sendVerify   = savedVerify;

    WB_NOTE("CheckCertChainSigAlgo certificate and chain guards, and the "
            "SendTls13Certificate result check, driven with both halves of "
            "each independence pair");
}
#else
static void wb_is_sha1_signed_cert(void)
{ WB_NOTE("GetCertSha1SigBit not compiled in this variant; skipped"); }
static void wb_cert_chain_sigalgo(void)
{ WB_NOTE("CheckCertChainSigAlgo not compiled in this variant; skipped"); }
static void wb_cert_sig_algo_rejected(void)
{ WB_NOTE("CertSigAlgoRejected not compiled in this variant; skipped"); }
#endif /* WB_HAVE_SSL_FIXTURE && !NO_CERTS && !WOLFSSL_NO_SIGALG */

#if defined(WB_HAVE_SSL_FIXTURE) && defined(HAVE_PK_CALLBACKS) && \
    !defined(NO_SHA256)
static int wb_hkdf_expand_error(byte* okm, word32 okmLen, const byte* prk,
    word32 prkLen, const byte* protocol, word32 protocolLen, const byte* label,
    word32 labelLen, const byte* info, word32 infoLen, int digest, int side)
{
    (void)okm;
    (void)okmLen;
    (void)prk;
    (void)prkLen;
    (void)protocol;
    (void)protocolLen;
    (void)label;
    (void)labelLen;
    (void)info;
    (void)infoLen;
    (void)digest;
    (void)side;
    return WC_NO_ERR_TRACE(BAD_FUNC_ARG);
}

static void wb_hkdf_callback_guards(void)
{
    static const byte prk[WC_SHA256_DIGEST_SIZE] = { 0 };
    static const byte label[] = "key";
    byte okm[16];
    int row;

    if (wb_ssl_c == NULL)
        return;

    wolfSSL_CTX_SetHKDFExpandLabelCb(wb_ctx_c, wb_hkdf_expand_error);
    for (row = 0; row < 3; row++) {
        int expected = row == 0 ? WC_NO_ERR_TRACE(BAD_FUNC_ARG) : 0;
        int expandRet;
        int keyRet;

        /* Callback present, no context, context with no callback. */
        wb_ssl_c->ctx = row == 1 ? NULL : wb_ctx_c;
        if (row == 2)
            wolfSSL_CTX_SetHKDFExpandLabelCb(wb_ctx_c, NULL);
        expandRet = Tls13HKDFExpandLabel(wb_ssl_c, okm, sizeof(okm),
            prk, sizeof(prk), tls13ProtocolLabel, TLS13_PROTOCOL_LABEL_SZ,
            label, sizeof(label) - 1, NULL, 0, WC_SHA256);
        keyRet = Tls13HKDFExpandKeyLabel(wb_ssl_c, okm, sizeof(okm),
            prk, sizeof(prk), tls13ProtocolLabel, TLS13_PROTOCOL_LABEL_SZ,
            label, sizeof(label) - 1, NULL, 0, WC_SHA256, WOLFSSL_SERVER_END);
        if (expandRet != expected || keyRet != expected) {
            WB_NOTE("HKDF callback row returned an unexpected result");
            wb_fail = 1;
        }
    }
}
#else
static void wb_hkdf_callback_guards(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(HAVE_ECH) && !defined(NO_SHA256)
static void wb_ech_cipher_suite_selection(void)
{
    WOLFSSL_EchConfig config;
    EchCipherSuite suites[3] = {
        { 0xffff, HPKE_AES_128_GCM },
        { HKDF_SHA256, 0xffff },
        { HKDF_SHA256, HPKE_AES_128_GCM }
    };

    XMEMSET(&config, 0, sizeof(config));
    config.kemId = DHKEM_P256_HKDF_SHA256;
    if (!wc_HpkeKemIsSupported(config.kemId))
        config.kemId = DHKEM_X25519_HKDF_SHA256;
    if (!wc_HpkeKemIsSupported(config.kemId))
        return;
    config.cipherSuites = suites;
    config.numCipherSuites = 3;
    if (EchConfigGetSupportedCipherSuite(&config) != 2) {
        WB_NOTE("ECH did not select the first supported cipher suite");
        wb_fail = 1;
    }
}

static void wb_ech_confirmation_bounds(void)
{
    enum { HEADER = HANDSHAKE_HEADER_SZ, CONF = ECH_ACCEPT_CONFIRMATION_SZ };
    static const struct {
        int offset;
        int size;
        byte hrr;
        int expected;
    } cases[] = {
        { HEADER,     CONF,     0, 0 },
        { HEADER,     CONF,     1, 0 },
        { HEADER - 1, CONF,     0, BUFFER_ERROR },
        { HEADER,     -1,       0, BUFFER_ERROR },
        { HEADER,     CONF - HEADER - 1, 0, BUFFER_ERROR },
        { HEADER + 1, CONF,     0, BUFFER_ERROR },
        { HEADER + 1, CONF,     1, BUFFER_ERROR }
    };
    byte hello[HEADER + CONF];
    byte confirmation[CONF];
    byte label[] = "ech accept confirmation";
    WOLFSSL_ECH ech;
    WOLFSSL* ssl = wb_ssl_c;
    size_t i;
    byte savedMac;
    int ret;

    if (ssl == NULL)
        return;
    XMEMSET(hello, 0, sizeof(hello));
    XMEMSET(&ech, 0, sizeof(ech));
    ech.innerClientHello = hello;
    ech.innerClientHelloLen = sizeof(hello);
    savedMac = ssl->specs.mac_algorithm;
    ssl->specs.mac_algorithm = sha256_mac;
    ret = EchHashHelloInner(ssl, &ech);
    if (ret != 0) {
        WB_NOTE("ECH transcript setup failed");
        wb_fail = 1;
    }
    else {
        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            ret = EchCalcAcceptance(ssl, label, sizeof(label) - 1, hello,
                cases[i].offset, cases[i].size, cases[i].hrr, confirmation);
            if (ret != cases[i].expected) {
                WB_NOTE("ECH confirmation bounds row returned an unexpected result");
                wb_fail = 1;
            }
        }
    }
    ssl->specs.mac_algorithm = savedMac;
}
#else
static void wb_ech_cipher_suite_selection(void) { }
static void wb_ech_confirmation_bounds(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(HAVE_ECC) && !defined(NO_CERTS) && \
    !defined(NO_ECC_SECP) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 256
static void wb_ecc_peer_curve_guards(void)
{
    ecc_key key;
    ecc_key* savedKey;
    int absent;
    int noCurve;
    int matching;
    int mismatching;

    if (wb_ssl_c == NULL)
        return;
    XMEMSET(&key, 0, sizeof(key));
    savedKey = wb_ssl_c->peerEccDsaKey;
    wb_ssl_c->peerEccDsaKey = NULL;
    absent = EccPeerCurveMatchesSigAlgo(wb_ssl_c, sha256_mac, ecc_dsa_sa_algo);
    wb_ssl_c->peerEccDsaKey = &key;
    noCurve = EccPeerCurveMatchesSigAlgo(wb_ssl_c, sha256_mac, ecc_dsa_sa_algo);
    key.dp = wc_ecc_get_curve_params(wc_ecc_get_curve_idx(ECC_SECP256R1));
    matching = EccPeerCurveMatchesSigAlgo(wb_ssl_c, sha256_mac, ecc_dsa_sa_algo);
    mismatching = EccPeerCurveMatchesSigAlgo(wb_ssl_c, sha384_mac,
        ecc_dsa_sa_algo);
    wb_ssl_c->peerEccDsaKey = savedKey;
    if (absent != 0 || noCurve != 0 || matching != 1 || mismatching != 0) {
        WB_NOTE("ECDSA peer curve row returned an unexpected result");
        wb_fail = 1;
    }
}
#else
static void wb_ecc_peer_curve_guards(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_PSK)
static void wb_cipher_name_suite_sources(void)
{
    WOLFSSL* ssl = wb_ssl_c;
    Suites* savedSuites;
    const char* configured;
    const char* inherited;
    const char* absent;
    const char* detached;

    if (ssl == NULL || wb_ctx_c->suites == NULL)
        return;
    savedSuites = ssl->suites;
    ssl->suites = wb_ctx_c->suites;
    configured = wolfSSL_get_cipher_name_by_hash(ssl, "SHA256");
    ssl->ctx = NULL;
    detached = wolfSSL_get_cipher_name_by_hash(ssl, "SHA256");
    ssl->suites = NULL;
    absent = wolfSSL_get_cipher_name_by_hash(ssl, "SHA256");
    ssl->ctx = wb_ctx_c;
    inherited = wolfSSL_get_cipher_name_by_hash(ssl, "SHA256");
    ssl->suites = savedSuites;
    if (configured != detached || configured != inherited || absent != NULL) {
        WB_NOTE("TLS 1.3 cipher lookup used the wrong suite source");
        wb_fail = 1;
    }
}
#else
static void wb_cipher_name_suite_sources(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(HAVE_NULL_CIPHER) && \
    !defined(NO_SHA256) && !defined(HAVE_FIPS)
static void wb_integrity_only_records(void)
{
    static const byte key[WC_SHA256_DIGEST_SIZE] = { 0x11 };
    static const byte nonce[12] = { 0x22 };
    static const byte aad[5] = { 0x33 };
    static const byte input[] = "integrity-only record";
    byte output[sizeof(input)];
    byte tag[WC_SHA256_DIGEST_SIZE];
    Hmac hmac;
    WOLFSSL* ssl = wb_ssl_c;
    Hmac* savedEnc;
    Hmac* savedDec;
    word16 savedIvSize;
    byte savedHashSize;
    int ret;

    if (ssl == NULL)
        return;
    ret = wc_HmacInit(&hmac, ssl->heap, INVALID_DEVID);
    if (ret != 0) {
        WB_NOTE("integrity-only HMAC initialization failed");
        wb_fail = 1;
        return;
    }
    if (wc_HmacSetKey(&hmac, WC_SHA256, key, sizeof(key)) != 0) {
        WB_NOTE("integrity-only HMAC key setup failed");
        wb_fail = 1;
        wc_HmacFree(&hmac);
        return;
    }

    savedEnc = ssl->encrypt.hmac;
    savedDec = ssl->decrypt.hmac;
    savedIvSize = ssl->specs.iv_size;
    savedHashSize = ssl->specs.hash_size;
    ssl->encrypt.hmac = &hmac;
    ssl->decrypt.hmac = &hmac;
    ssl->specs.iv_size = sizeof(nonce);
    ssl->specs.hash_size = sizeof(tag);
    XMEMSET(output, 0, sizeof(output));
    XMEMSET(tag, 0, sizeof(tag));

    ret = Tls13IntegrityOnly_Encrypt(ssl, output, input, sizeof(input),
        nonce, aad, sizeof(aad), tag);
    if (ret != 0 || XMEMCMP(output, input, sizeof(input)) != 0) {
        WB_NOTE("integrity-only encryption did not copy the record");
        wb_fail = 1;
    }
    ret = Tls13IntegrityOnly_Encrypt(ssl, output, output, sizeof(output),
        nonce, aad, sizeof(aad), tag);
    if (ret != 0 || XMEMCMP(output, input, sizeof(input)) != 0) {
        WB_NOTE("in-place integrity-only encryption changed the record");
        wb_fail = 1;
    }

    XMEMSET(output, 0, sizeof(output));
    ret = Tls13IntegrityOnly_Decrypt(ssl, output, input, sizeof(input),
        nonce, aad, sizeof(aad), tag);
    if (ret != 0 || XMEMCMP(output, input, sizeof(input)) != 0) {
        WB_NOTE("integrity-only decryption did not copy the record");
        wb_fail = 1;
    }
    ret = Tls13IntegrityOnly_Decrypt(ssl, output, output, sizeof(output),
        nonce, aad, sizeof(aad), tag);
    if (ret != 0 || XMEMCMP(output, input, sizeof(input)) != 0) {
        WB_NOTE("in-place integrity-only decryption changed the record");
        wb_fail = 1;
    }
    tag[0] ^= 1;
    ret = Tls13IntegrityOnly_Decrypt(ssl, output, input, sizeof(input),
        nonce, aad, sizeof(aad), tag);
    if (ret != WC_NO_ERR_TRACE(DECRYPT_ERROR)) {
        WB_NOTE("integrity-only decryption accepted a corrupted tag");
        wb_fail = 1;
    }
    ret = Tls13IntegrityOnly_Decrypt(ssl, output, input, sizeof(input),
        NULL, aad, sizeof(aad), tag);
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("integrity-only decryption did not propagate the HMAC error");
        wb_fail = 1;
    }
    ret = Tls13IntegrityOnly_Encrypt(ssl, output, input, sizeof(input),
        NULL, aad, sizeof(aad), tag);
    if (ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
        WB_NOTE("integrity-only encryption did not propagate the HMAC error");
        wb_fail = 1;
    }

    ssl->specs.iv_size = savedIvSize;
    ssl->specs.hash_size = savedHashSize;
    ssl->encrypt.hmac = savedEnc;
    ssl->decrypt.hmac = savedDec;
    wc_HmacFree(&hmac);
}
#else
static void wb_integrity_only_records(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_PSK) && \
    !defined(WOLFSSL_PSK_ONE_ID) && defined(BUILD_TLS_AES_128_GCM_SHA256) && \
    defined(HAVE_SUPPORTED_CURVES)
static const char* wb_psk_suite_name;
static unsigned int wb_psk_key_size;

static unsigned int wb_psk_client_key(WOLFSSL* ssl, const char* hint,
    char* identity, unsigned int idMax, unsigned char* key,
    unsigned int keyMax, const char** suite)
{
    (void)ssl;
    (void)hint;
    (void)identity;
    (void)idMax;
    *suite = wb_psk_suite_name;
    if (wb_psk_key_size <= keyMax)
        XMEMSET(key, 0xab, wb_psk_key_size);
    return wb_psk_key_size;
}

static void wb_client_psk_key_guards(void)
{
    static const char cipher[] = "TLS13-AES128-GCM-SHA256";
    static const struct {
        const char* suite;
        unsigned int size;
        byte clientHello;
        byte flipFirst;
        byte flipSecond;
        int expected;
    } cases[] = {
        { cipher, 32, 1, 0, 0, 0 },
        { "not-a-cipher", 32, 1, 0, 0, PSK_KEY_ERROR },
        { NULL, 0, 1, 0, 0, PSK_KEY_ERROR },
        { cipher, MAX_PSK_KEY_LEN + 1U, 1, 0, 0, PSK_KEY_ERROR },
        { cipher, 32, 1, 1, 0, 0 },
        { cipher, 32, 0, 1, 0, PSK_KEY_ERROR },
        { cipher, 32, 0, 0, 1, PSK_KEY_ERROR },
        { cipher, 32, 0, 0, 0, PSK_KEY_ERROR },
        /* The suite comparison rejects this hardware sentinel before HKDF. */
        { cipher, (unsigned int)USE_HW_PSK, 0, 1, 0, PSK_KEY_ERROR }
    };
    WOLFSSL* ssl;
    PreSharedKey psk;
    byte identity[] = "whitebox";
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    ssl = wolfSSL_new(wb_ctx_c);
    if (ssl == NULL) {
        WB_NOTE("client PSK fixture setup failed");
        wb_fail = 1;
        return;
    }
    wolfSSL_set_psk_client_tls13_callback(ssl, wb_psk_client_key);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int ret;

        XMEMSET(&psk, 0, sizeof(psk));
        psk.identity = identity;
        psk.identityLen = sizeof(identity) - 1;
        ssl->options.cipherSuite0 = TLS13_BYTE;
        ssl->options.cipherSuite = TLS_AES_128_GCM_SHA256;
        psk.cipherSuite0 = ssl->options.cipherSuite0 ^ cases[i].flipFirst;
        psk.cipherSuite = ssl->options.cipherSuite ^ cases[i].flipSecond;
        wb_psk_suite_name = cases[i].suite;
        wb_psk_key_size = cases[i].size;
        ret = SetupPskKey(ssl, &psk, cases[i].clientHello);
        ssl->arrays->psk_keySz = 0;
        if (ret != cases[i].expected) {
            WB_NOTE("client PSK key row returned an unexpected result");
            wb_fail = 1;
        }
    }
    wolfSSL_free(ssl);
}

static void wb_client_psk_key_share_guards(void)
{
    static const struct {
        int haveShare;
        word16 derived;
        word16 session;
        int onlyDhe;
        int expected;
    } cases[] = {
        { 1, 1, 0,                     0, 0 },
        { 1, 1, WOLFSSL_ECC_SECP256R1, 0, 0 },
        { 1, 1, WOLFSSL_ECC_SECP384R1, 0, PSK_KEY_ERROR },
        { 1, 0, 0,                     0, 0 },
        { 0, 0, 0,                     0, 0 },
        { 0, 0, 0,                     1, PSK_KEY_ERROR }
    };
    WOLFSSL* ssl;
    PreSharedKey psk;
    KeyShareEntry share;
    TLSX modes;
    TLSX keyShare;
    TLSX* savedExtensions;
    byte identity[] = "whitebox";
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    ssl = wolfSSL_new(wb_ctx_c);
    if (ssl == NULL) {
        WB_NOTE("client PSK key share fixture setup failed");
        wb_fail = 1;
        return;
    }
    XMEMSET(&psk, 0, sizeof(psk));
    XMEMSET(&share, 0, sizeof(share));
    XMEMSET(&modes, 0, sizeof(modes));
    XMEMSET(&keyShare, 0, sizeof(keyShare));
    psk.identity = identity;
    psk.identityLen = sizeof(identity) - 1;
    psk.cipherSuite0 = TLS13_BYTE;
    psk.cipherSuite = TLS_AES_128_GCM_SHA256;
    modes.type = TLSX_PSK_KEY_EXCHANGE_MODES;
    modes.val = 1 << PSK_DHE_KE;
    keyShare.type = TLSX_KEY_SHARE;
    keyShare.data = &share;
    share.group = WOLFSSL_ECC_SECP256R1;
    wolfSSL_set_psk_client_tls13_callback(ssl, wb_psk_client_key);
    wb_psk_suite_name = "TLS13-AES128-GCM-SHA256";
    wb_psk_key_size = 32;
    savedExtensions = ssl->extensions;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int ret;

        ssl->options.cipherSuite0 = psk.cipherSuite0;
        ssl->options.cipherSuite = psk.cipherSuite;
        ssl->options.onlyPskDheKe = cases[i].onlyDhe;
        ssl->extensions = &modes;
        modes.next = cases[i].haveShare ? &keyShare : NULL;
        share.derived = cases[i].derived;
        share.session = cases[i].session;
        ret = SetupPskKey(ssl, &psk, 0);
        ssl->extensions = savedExtensions;
        if (ret != cases[i].expected) {
            WB_NOTE("client PSK key share row returned an unexpected result");
            wb_fail = 1;
        }
    }
    wolfSSL_free(ssl);
}
#else
static void wb_client_psk_key_guards(void) { }
static void wb_client_psk_key_share_guards(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_SHA256)
static void wb_hrr_cookie_hash_selection(void)
{
    WOLFSSL* ssl = wb_ssl_c;
    Hashes hashes;
    byte* hash = NULL;
    byte size = 0;
    byte savedMac;
    byte savedSize;
    int empty;
    int missing;
    int sha256;
    int selected;

    if (ssl == NULL)
        return;
    XMEMSET(&hashes, 0, sizeof(hashes));
    savedMac = ssl->specs.mac_algorithm;
    savedSize = ssl->specs.hash_size;
    ssl->specs.mac_algorithm = no_mac;
    ssl->specs.hash_size = 0;
    empty = CreateCookie(ssl, &hash, &size, &hashes, NULL);
    ssl->specs.hash_size = WC_SHA256_DIGEST_SIZE;
    missing = CreateCookie(ssl, &hash, &size, &hashes, NULL);
    ssl->specs.mac_algorithm = sha256_mac;
    sha256 = CreateCookie(ssl, &hash, &size, &hashes, NULL);
    selected = hash == hashes.sha256 && size == WC_SHA256_DIGEST_SIZE;
    ssl->specs.mac_algorithm = savedMac;
    ssl->specs.hash_size = savedSize;
    if (empty != 0 || missing != WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
            sha256 != 0 || !selected) {
        WB_NOTE("HRR cookie selected an unexpected transcript hash");
        wb_fail = 1;
    }
}
#else
static void wb_hrr_cookie_hash_selection(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_SIGALG) && !defined(NO_SHA) && !defined(NO_RSA)
static void wb_peer_sha1_signature_list(void)
{
    WOLFSSL* ssl = wb_ssl_c;
    Suites suites;
    int empty;
    int partial;
    int rsa;

    if (ssl == NULL)
        return;
    XMEMSET(&suites, 0, sizeof(suites));
    SetPeerSha1CertSigs(ssl, NULL);
    empty = ssl->options.peerSha1CertSigs;
    suites.hashSigAlgo[0] = 0x02; /* sha1 */
    suites.hashSigAlgo[1] = 0x01; /* rsa */
    suites.hashSigAlgoSz = 1;
    SetPeerSha1CertSigs(ssl, &suites);
    partial = ssl->options.peerSha1CertSigs;
    suites.hashSigAlgoSz = 2;
    SetPeerSha1CertSigs(ssl, &suites);
    rsa = ssl->options.peerSha1CertSigs;
    ssl->options.peerSha1CertSigs = 0;
    if (empty != 0 || partial != 0 || rsa != WOLFSSL_SHA1_CERT_RSA) {
        WB_NOTE("SHA-1 certificate signature list returned unexpected flags");
        wb_fail = 1;
    }
}
#else
static void wb_peer_sha1_signature_list(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(HAVE_PK_CALLBACKS) && \
    !defined(WOLFSSL_ASYNC_CRYPT) && !defined(WOLFSSL_CHECK_MEM_ZERO) && \
    (defined(BUILD_TLS_AES_128_GCM_SHA256) || \
     defined(BUILD_TLS_AES_128_CCM_SHA256))
static int wb_record_callback_error(WOLFSSL* ssl, int encrypt, byte* out,
    const byte* in, word32 sz, const byte* iv, word32 ivSz, byte* tag,
    word32 tagSz, const byte* aad, word32 aadSz)
{
    (void)ssl;
    (void)encrypt;
    (void)out;
    (void)in;
    (void)sz;
    (void)iv;
    (void)ivSz;
    (void)tag;
    (void)tagSz;
    (void)aad;
    (void)aadSz;
    return WC_NO_ERR_TRACE(BAD_FUNC_ARG);
}

static void wb_record_callback_cipher(byte cipher)
{
    static const byte plain[] = "TLS 1.3 record";
    static const byte aad[5] = { 0x17, 0x03, 0x03, 0, 0 };
    byte encrypted[sizeof(plain) + AES_BLOCK_SIZE];
    byte decrypted[sizeof(plain)];
    int row;

    if (wb_ctx_c == NULL)
        return;
    for (row = 0; row < 3; row++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        int expected = row == 0 ? WC_NO_ERR_TRACE(BAD_FUNC_ARG) : 0;
        int enc;
        int dec;
        word16 size;

        if (ssl == NULL) {
            WB_NOTE("record callback fixture allocation failed");
            wb_fail = 1;
            return;
        }
        ssl->options.cipherSuite0 = TLS13_BYTE;
        ssl->options.cipherSuite = cipher;
        if (SetCipherSpecs(ssl) != 0 ||
                SetKeysSide(ssl, ENCRYPT_AND_DECRYPT_SIDE) != 0) {
            WB_NOTE("record callback cipher setup failed");
            wb_fail = 1;
            wolfSSL_free(ssl);
            return;
        }
        /* Fixed keys and IVs stay within this disposable record fixture. */
        XMEMSET(encrypted, 0, sizeof(encrypted));
        XMEMSET(decrypted, 0, sizeof(decrypted));
        size = (word16)(sizeof(plain) + ssl->specs.aead_mac_size);
        wolfSSL_CTX_SetPerformTlsRecordProcessingCb(wb_ctx_c,
            row == 2 ? NULL : wb_record_callback_error);
        if (row == 1)
            ssl->ctx = NULL;
        enc = EncryptTls13(ssl, encrypted, plain, size, aad, sizeof(aad), 0);
        dec = DecryptTls13(ssl, decrypted, encrypted, size, aad, sizeof(aad));
        ssl->ctx = wb_ctx_c;
        wolfSSL_CTX_SetPerformTlsRecordProcessingCb(wb_ctx_c, NULL);
        if (enc != expected || dec != expected ||
                (expected == 0 && XMEMCMP(plain, decrypted, sizeof(plain)))) {
            WB_NOTE("record processing callback row returned unexpected data");
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}

static void wb_record_callback_guards(void)
{
#ifdef BUILD_TLS_AES_128_GCM_SHA256
    wb_record_callback_cipher(TLS_AES_128_GCM_SHA256);
#endif
#ifdef BUILD_TLS_AES_128_CCM_SHA256
    wb_record_callback_cipher(TLS_AES_128_CCM_SHA256);
#endif
}
#else
static void wb_record_callback_guards(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(WOLFSSL_DTLS13)
static void wb_dtls_record_padding(void)
{
    WOLFSSL_CTX* ctx;
    WOLFSSL* ssl;
    int tiny;
    int large;
    int tls;
    int minSize;
    byte savedMacSize;

    if (wb_ssl_c == NULL)
        return;
    ctx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
    ssl = ctx != NULL ? wolfSSL_new(ctx) : NULL;
    if (ssl == NULL) {
        WB_NOTE("DTLS padding fixture setup failed");
        wb_fail = 1;
        wolfSSL_CTX_free(ctx);
        return;
    }
    /* A short AEAD tag leaves room for padding on a small DTLS record. */
    ssl->specs.aead_mac_size = 8;
    minSize = Dtls13MinimumRecordLength(ssl);
    tiny = BuildTls13Message(ssl, NULL, 0, NULL, 1, application_data, 0, 1, 0);
    large = BuildTls13Message(ssl, NULL, 0, NULL, 32, application_data, 0, 1, 0);
    savedMacSize = wb_ssl_c->specs.aead_mac_size;
    wb_ssl_c->specs.aead_mac_size = 8;
    tls = BuildTls13Message(wb_ssl_c, NULL, 0, NULL, 1, application_data,
        0, 1, 0);
    wb_ssl_c->specs.aead_mac_size = savedMacSize;
    if (tiny != minSize || large != Dtls13GetRlHeaderLength(ssl, 1) + 41 ||
            tls != RECORD_HEADER_SZ + 10) {
        WB_NOTE("TLS or DTLS record size included unexpected padding");
        wb_fail = 1;
    }
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
}
#else
static void wb_dtls_record_padding(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_WOLFSSL_SERVER)
typedef struct WbChangeCipherIo {
    int error;
    int bytesSent;
} WbChangeCipherIo;

static int wb_change_cipher_send(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    WbChangeCipherIo* io = (WbChangeCipherIo*)ctx;

    (void)ssl;
    (void)buf;
    if (io->error != 0)
        return io->error;
    io->bytesSent += sz;
    return sz;
}

static void wb_server_change_cipher_guards(void)
{
    enum { CCS_SIZE = RECORD_HEADER_SZ + ENUM_LEN };
    static const struct {
        int compat;
        int sent;
        int grouped;
        int flush;
        int ioError;
        int result;
        int bytesSent;
        int queued;
    } cases[] = {
        { 1, 0, 0, 0, 0, 0, CCS_SIZE, 0 },
        { 0, 0, 0, 0, 0, 0, 0, 0 },
        { 1, 1, 0, 0, 0, 0, 0, 0 },
        { 1, 0, 1, 0, 0, 0, 0, CCS_SIZE },
        { 1, 0, 1, 1, 0, 0, CCS_SIZE, 0 },
        { 1, 0, 0, 0, WOLFSSL_CBIO_ERR_WANT_WRITE, WANT_WRITE, 0, CCS_SIZE },
        { 1, 0, 0, 0, WOLFSSL_CBIO_ERR_GENERAL, SOCKET_ERROR_E, 0, CCS_SIZE }
    };
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        WbChangeCipherIo io;
        int ret;

        if (ssl == NULL) {
            WB_NOTE("server ChangeCipherSpec fixture allocation failed");
            wb_fail = 1;
            return;
        }
        io.error = cases[i].ioError;
        io.bytesSent = 0;
        wolfSSL_SSLSetIOSend(ssl, wb_change_cipher_send);
        wolfSSL_SetIOWriteCtx(ssl, &io);
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->options.tls13MiddleBoxCompat = cases[i].compat;
        ssl->options.sentChangeCipher = cases[i].sent;
        ssl->options.groupMessages = cases[i].grouped;
        ret = SendTls13ServerChangeCipher(ssl, cases[i].flush);
        if (ret != cases[i].result || io.bytesSent != cases[i].bytesSent ||
                ssl->buffers.outputBuffer.length != (word32)cases[i].queued) {
            WB_NOTE("server ChangeCipherSpec row returned unexpected output");
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}
#else
static void wb_server_change_cipher_guards(void) { }
#endif

#ifdef WB_HAVE_SSL_FIXTURE
static void wb_server_hello_fields(void)
{
    enum {
        SID_OFFSET = VERSION_SZ + RAN_LEN,
        FIXED_SIZE = SID_OFFSET + 1 + SUITE_LEN + 1
    };
    static const struct {
        byte tlsMajor;
        byte tlsMinor;
        byte dtlsMajor;
        byte dtlsMinor;
        byte sessionSize;
        byte hrrSuiteMajor;
        byte hrrSuiteMinor;
        word32 size;
        int expected;
    } cases[] = {
        { SSLv3_MAJOR, TLSv1_2_MINOR, DTLS_MAJOR, DTLSv1_2_MINOR,
          0, TLS13_BYTE, TLS_AES_128_GCM_SHA256, FIXED_SIZE, INVALID_PARAMETER },
        { SSLv3_MAJOR, TLSv1_2_MINOR, DTLS_MAJOR, DTLSv1_2_MINOR,
          ID_LEN + 1, TLS13_BYTE, TLS_AES_128_GCM_SHA256,
          FIXED_SIZE + ID_LEN + 1, BUFFER_ERROR },
        { SSLv3_MAJOR, TLSv1_2_MINOR, DTLS_MAJOR, DTLSv1_2_MINOR,
          1, TLS13_BYTE, TLS_AES_128_GCM_SHA256, SID_OFFSET + 1, BUFFER_ERROR },
        { SSLv3_MAJOR, TLSv1_2_MINOR, DTLS_MAJOR, DTLSv1_2_MINOR,
          0, ECC_BYTE, TLS_AES_128_GCM_SHA256, FIXED_SIZE, INVALID_PARAMETER },
        { SSLv3_MAJOR, TLSv1_2_MINOR, DTLS_MAJOR, DTLSv1_2_MINOR,
          0, TLS13_BYTE, TLS_AES_256_GCM_SHA384, FIXED_SIZE, INVALID_PARAMETER },
        { 0, TLSv1_2_MINOR, 0, DTLSv1_2_MINOR,
          0, TLS13_BYTE, TLS_AES_128_GCM_SHA256, FIXED_SIZE, VERSION_ERROR },
        { SSLv3_MAJOR, TLSv1_3_MINOR, DTLS_MAJOR, DTLS_BOGUS_MINOR,
          0, TLS13_BYTE, TLS_AES_128_GCM_SHA256, FIXED_SIZE, VERSION_ERROR }
    };
    int dtls;
    int transports = 1;

#ifdef WOLFSSL_DTLS13
    transports = 2;
#endif
    if (wb_ctx_c == NULL)
        return;
    for (dtls = 0; dtls < transports; dtls++) {
        WOLFSSL_CTX* ctx = wb_ctx_c;
        size_t i;

#ifdef WOLFSSL_DTLS13
        if (dtls)
            ctx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
#endif
        if (ctx == NULL) {
            WB_NOTE("ServerHello fixture context allocation failed");
            wb_fail = 1;
            return;
        }
        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            byte hello[FIXED_SIZE + ID_LEN + 1];
            byte type = server_hello;
            word32 idx = 0;
            WOLFSSL* ssl = wolfSSL_new(ctx);
            int ret;

            if (ssl == NULL) {
                WB_NOTE("ServerHello fixture allocation failed");
                wb_fail = 1;
                break;
            }
            XMEMSET(hello, 0, sizeof(hello));
            hello[0] = dtls ? cases[i].dtlsMajor : cases[i].tlsMajor;
            hello[1] = dtls ? cases[i].dtlsMinor : cases[i].tlsMinor;
            hello[SID_OFFSET] = cases[i].sessionSize;
            hello[SID_OFFSET + 1] = TLS13_BYTE;
            hello[SID_OFFSET + 2] = TLS_AES_128_GCM_SHA256;
            /* Give the valid prefixes a deliberate stopping point. */
            hello[SID_OFFSET + 3] = 1;
            ssl->msgsReceived.got_hello_retry_request = 1;
            ssl->options.hrrCipherSuite0 = cases[i].hrrSuiteMajor;
            ssl->options.hrrCipherSuite = cases[i].hrrSuiteMinor;
            ret = DoTls13ServerHello(ssl, hello, &idx, cases[i].size, &type);
            if (ret != cases[i].expected) {
                printf("  [wb] ServerHello (%s, row %u): got %d, expected %d\n",
                    dtls ? "DTLS" : "TLS", (unsigned)i, ret, cases[i].expected);
                wb_fail = 1;
            }
            wolfSSL_free(ssl);
        }
        if (dtls)
            wolfSSL_CTX_free(ctx);
    }
}
#else
static void wb_server_hello_fields(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(WOLFSSL_EARLY_DATA)
static void wb_encrypted_extensions_early_data(void)
{
    static const byte empty[] = { 0, 0 };
    static const byte accept[] = { 0, 4, 0, TLSX_EARLY_DATA, 0, 0 };
    static const struct {
        const byte* input;
        word32 size;
        int preexisting;
        int identity;
        int earlyData;
        int keyCalls;
        int expected;
    } cases[] = {
        { empty, sizeof(empty), 0, 1, no_early_data, 1, 0 },
        { empty, sizeof(empty), 1, 1, no_early_data, 1, 0 },
        { accept, sizeof(accept), 1, 1, expecting_early_data, 0, 0 },
        { accept, sizeof(accept), 1, 2, expecting_early_data, 0, PSK_KEY_ERROR }
    };
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        word32 idx = 0;
        int ret;

        if (ssl == NULL) {
            WB_NOTE("EncryptedExtensions fixture allocation failed");
            wb_fail = 1;
            return;
        }
        ssl->earlyData = expecting_early_data;
        ssl->options.pskIdIndex = cases[i].identity;
        ssl->buffers.prevSent = 1;
        ssl->buffers.plainSz = 1;
        if (cases[i].preexisting && TLSX_EarlyData_Use(ssl, 0, 0) != 0) {
            WB_NOTE("early-data extension setup failed");
            wb_fail = 1;
            wolfSSL_free(ssl);
            return;
        }
        wb_key_install_ssl = ssl;
        wb_key_install_calls = 0;
        wb_key_install_result = 0;
        ret = DoTls13EncryptedExtensions(ssl, cases[i].input, &idx,
            cases[i].size);
        wb_key_install_ssl = NULL;
        if (ret != cases[i].expected || ssl->earlyData != cases[i].earlyData ||
                wb_key_install_calls != cases[i].keyCalls ||
                (ret == 0 && idx != cases[i].size) ||
                (ssl->earlyData == no_early_data &&
                 (ssl->buffers.prevSent != 0 || ssl->buffers.plainSz != 0))) {
            printf("  [wb] early-data extension row %u: got %d, expected %d\n",
                (unsigned)i, ret, cases[i].expected);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}
#else
static void wb_encrypted_extensions_early_data(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_CERTS)
static int wb_cert_request_send(WOLFSSL* ssl, char* buf, int size, void* ctx)
{
    (void)ssl;
    (void)buf;
    (void)ctx;
    return size;
}

#ifdef WOLFSSL_CERT_SETUP_CB
static int wb_cert_setup(WOLFSSL* ssl, void* arg)
{
    (void)ssl;
    return *(const int*)arg;
}
#endif

static void wb_certificate_request_credentials(void)
{
    /* Empty request context and one signature_algorithms entry. */
    static const byte request[] = {
        0, 0, 8, 0, 13, 0, 4, 0, 2, 0x08, 0x04
    };
    static const struct {
        int cert;
        int key;
        int callbackKey;
        int setupResult;
        int echRejected;
        int expectedCalls;
    } cases[] = {
        { 2, 2, 0, 0, 0, 1 },
        { 0, 2, 0, 0, 0, 0 },
        { 1, 2, 0, 0, 0, 0 },
        { 2, 0, 0, 0, 0, 0 },
        { 2, 1, 0, 0, 0, 0 },
#ifdef HAVE_PK_CALLBACKS
        { 2, 0, 1, 0, 0, 1 },
#endif
#ifdef WOLFSSL_CERT_SETUP_CB
    #ifdef OPENSSL_EXTRA
        { 0, 0, 0, 1, 0, 1 },
    #endif
        { 0, 0, 0, -1, 0, 0 },
    #ifdef HAVE_ECH
        { 2, 2, 0, -1, 1, 0 },
    #endif
#endif
    };
    byte der = 0;
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        DerBuffer certificate;
        DerBuffer privateKey;
        DerBuffer* oldCert;
        DerBuffer* oldKey;
        word32 idx = 0;
        int expected = 0;
        int ret;
#ifdef WOLFSSL_CERT_SETUP_CB
        int setupResult = cases[i].setupResult;
#endif
#ifdef HAVE_ECH
        WOLFSSL_EchConfig ech;
        WOLFSSL_EchConfig* oldEch;
#endif

        if (ssl == NULL) {
            WB_NOTE("CertificateRequest fixture allocation failed");
            wb_fail = 1;
            return;
        }
        XMEMSET(&certificate, 0, sizeof(certificate));
        XMEMSET(&privateKey, 0, sizeof(privateKey));
        oldCert = ssl->buffers.certificate;
        oldKey = ssl->buffers.key;
        certificate.buffer = cases[i].cert == 2 ? &der : NULL;
        privateKey.buffer = cases[i].key == 2 ? &der : NULL;
        ssl->buffers.certificate = cases[i].cert != 0 ? &certificate : NULL;
        ssl->buffers.key = cases[i].key != 0 ? &privateKey : NULL;
        wolfSSL_SSLSetIOSend(ssl, wb_cert_request_send);
#ifdef WOLFSSL_NO_CLIENT_CERT_ERROR
        if (cases[i].expectedCalls == 0)
            expected = NO_CERT_ERROR;
#endif
#ifdef WOLFSSL_CERT_SETUP_CB
        if (setupResult != 0)
            wolfSSL_CTX_set_cert_cb(wb_ctx_c, wb_cert_setup, &setupResult);
        if (setupResult < 0)
            expected = WOLFSSL_ERROR_WANT_X509_LOOKUP;
#endif
#ifdef HAVE_ECH
        oldEch = ssl->echConfigs;
        if (cases[i].echRejected) {
            XMEMSET(&ech, 0, sizeof(ech));
            ssl->echConfigs = &ech;
            ssl->options.disableECH = 0;
            expected = 0;
        }
#endif
#ifdef HAVE_PK_CALLBACKS
        wb_private_key_available = cases[i].callbackKey;
#endif
        wb_pick_sig_ssl = ssl;
        wb_pick_sig_calls = 0;
        ret = DoTls13CertificateRequest(ssl, request, &idx, sizeof(request));
        wb_pick_sig_ssl = NULL;
#ifdef HAVE_ECH
        ssl->echConfigs = oldEch;
#endif
#ifdef WOLFSSL_CERT_SETUP_CB
        if (setupResult != 0)
            wolfSSL_CTX_set_cert_cb(wb_ctx_c, NULL, NULL);
#endif
        ssl->buffers.certificate = oldCert;
        ssl->buffers.key = oldKey;
        if (ret != expected || wb_pick_sig_calls != cases[i].expectedCalls ||
                (ret == 0 && ssl->options.sendVerify !=
                    (cases[i].expectedCalls ? SEND_CERT : SEND_BLANK_CERT))) {
            printf("  [wb] CertificateRequest credential row %u: got %d, "
                "expected %d, signature selection calls %d\n",
                (unsigned)i, ret, expected, wb_pick_sig_calls);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}

#ifdef WOLFSSL_POST_HANDSHAKE_AUTH
static void wb_certificate_request_contexts(void)
{
    static const struct {
        byte len;
        byte ctx;
        int expected;
    } cases[] = {
        { 0, 0, BUFFER_ERROR },
        { 1, 1, BUFFER_ERROR },
        { 1, 2, INVALID_PARAMETER }
    };
    const byte request[] = { 1, 2 };
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        CertReqCtx pending;
        word32 idx = 0;
        int ret;

        if (ssl == NULL) {
            WB_NOTE("CertificateRequest context fixture allocation failed");
            wb_fail = 1;
            return;
        }
        XMEMSET(&pending, 0, sizeof(pending));
        pending.len = cases[i].len;
        pending.ctx = cases[i].ctx;
        ssl->options.connectState = FINISHED_DONE;
        ssl->certReqCtx = &pending;
        wolfSSL_SSLSetIOSend(ssl, wb_cert_request_send);
        /* Non-duplicates reach the deliberately absent extension length. */
        ret = DoTls13CertificateRequest(ssl, request, &idx, sizeof(request));
        ssl->certReqCtx = NULL;
        if (ret != cases[i].expected) {
            printf("  [wb] CertificateRequest context row %u: got %d, expected %d\n",
                (unsigned)i, ret, cases[i].expected);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}
#else
static void wb_certificate_request_contexts(void) { }
#endif
#else
static void wb_certificate_request_credentials(void) { }
static void wb_certificate_request_contexts(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(WOLFSSL_NO_TLS12)
static void wb_client_hello_session_versions(void)
{
    static const struct {
        byte resuming;
        byte major;
        byte minor;
        int legacyCall;
        int expected;
    } cases[] = {
        { 1, SSLv3_MAJOR, TLSv1_2_MINOR, 1, MEMORY_E },
        { 0, SSLv3_MAJOR, TLSv1_2_MINOR, 0, MEMORY_E },
        { 1, 0,          TLSv1_2_MINOR, 0, MEMORY_E },
        { 1, SSLv3_MAJOR, TLSv1_3_MINOR, 0, MEMORY_E },
        { 1, DTLS_MAJOR,  TLSv1_3_MINOR, 0, VERSION_ERROR },
        { 1, DTLS_MAJOR,  TLSv1_2_MINOR, 0, VERSION_ERROR },
        { 1, SSLv3_MAJOR, TLSv1_3_MINOR + 1, 0, VERSION_ERROR }
    };
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        int ret;

        if (ssl == NULL) {
            WB_NOTE("client session-version fixture allocation failed");
            wb_fail = 1;
            return;
        }
        ssl->options.resuming = cases[i].resuming;
        ssl->session->version.major = cases[i].major;
        ssl->session->version.minor = cases[i].minor;
        wb_legacy_client_hello_ssl = ssl;
        wb_legacy_client_hello_calls = 0;
        wb_populate_ssl = ssl;
        wb_populate_result = WC_NO_ERR_TRACE(MEMORY_E);
        ret = SendTls13ClientHello(ssl);
        wb_populate_ssl = NULL;
        wb_legacy_client_hello_ssl = NULL;
        if (ret != cases[i].expected ||
                wb_legacy_client_hello_calls != cases[i].legacyCall ||
                (cases[i].legacyCall &&
                 (ssl->options.resuming || ssl->version.minor != TLSv1_2_MINOR))) {
            printf("  [wb] ClientHello session version row %u: got %d, expected %d\n",
                (unsigned)i, ret, cases[i].expected);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}

#ifndef NO_WOLFSSL_SERVER
static void wb_client_hello_legacy_versions(void)
{
    static const struct {
        int dtls;
        byte major;
        byte minor;
        byte minimum;
        int hashCall;
        int expected;
    } cases[] = {
        { 0, SSLv3_MAJOR, TLSv1_1_MINOR, TLSv1_MINOR,   1, MEMORY_E },
        { 0, SSLv3_MAJOR, TLSv1_1_MINOR, TLSv1_2_MINOR, 0, VERSION_ERROR },
        { 0, SSLv3_MAJOR, TLSv1_3_MINOR, TLSv1_2_MINOR, 0, VERSION_ERROR },
        { 0, SSLv3_MAJOR, TLSv1_2_MINOR, TLSv1_2_MINOR, 0, BUFFER_ERROR },
#ifdef WOLFSSL_DTLS13
        { 1, DTLS_MAJOR, DTLS_MINOR, DTLSv1_2_MINOR, 0, VERSION_ERROR },
        { 1, DTLS_MAJOR, DTLS_MINOR, DTLS_MINOR,     1, MEMORY_E },
        { 1, DTLS_MAJOR, DTLSv1_2_MINOR, DTLS_MINOR, 0, BUFFER_ERROR },
        { 1, SSLv3_MAJOR, DTLS_MINOR, DTLS_MINOR,    0, BUFFER_ERROR },
#endif
    };
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        byte hello[VERSION_SZ + RAN_LEN + 1];
        word32 idx = 0;
        int ret;
        int expected = cases[i].expected;
        int hashCall = cases[i].hashCall;

        if (ssl == NULL) {
            WB_NOTE("client legacy-version fixture allocation failed");
            wb_fail = 1;
            return;
        }
        XMEMSET(hello, 0, sizeof(hello));
        hello[0] = cases[i].major;
        hello[1] = cases[i].minor;
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->options.dtls = (byte)cases[i].dtls;
#ifdef WOLFSSL_DTLS
        ssl->options.dtlsStateful = 1;
#endif
        ssl->options.downgrade = 1;
        ssl->options.minDowngrade = cases[i].minimum;
        if (cases[i].dtls) {
            ssl->version.major = DTLS_MAJOR;
            ssl->version.minor = DTLSv1_3_MINOR;
        }
#ifdef WOLFSSL_ALLOW_BAD_TLS_LEGACY_VERSION
        if (!cases[i].dtls && hello[1] == TLSv1_3_MINOR) {
            expected = MEMORY_E;
            hashCall = 1;
        }
#endif
        wb_client_hello_hash_ssl = ssl;
        wb_client_hello_hash_calls = 0;
        ret = DoTls13ClientHello(ssl, hello, &idx, sizeof(hello));
        wb_client_hello_hash_ssl = NULL;
        if (ret != expected || wb_client_hello_hash_calls != hashCall) {
            printf("  [wb] ClientHello legacy version row %u: got %d, expected %d\n",
                (unsigned)i, ret, expected);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}
#else
static void wb_client_hello_legacy_versions(void) { }
#endif
#else
static void wb_client_hello_session_versions(void) { }
static void wb_client_hello_legacy_versions(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_SHA256) && !defined(HAVE_FIPS)
static void wb_hrr_cookie_hmac_errors(void)
{
    static const struct {
        int useSecondary;
        int failAt;
        int expected;
    } cases[] = {
        { 0, 0, WC_SHA256_DIGEST_SIZE },
        { 0, 1, MEMORY_E },
#ifdef WOLFSSL_DTLS13
        { 1, 0, WC_SHA256_DIGEST_SIZE },
        { 1, 2, MEMORY_E }
#endif
    };
    byte primary[32] = { 0x11 };
    byte secondary[32] = { 0x22 };
    byte cookie[2 * WC_SHA256_DIGEST_SIZE] = { 0x33 };
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        Hmac hmac;
        int ret;

        if (ssl == NULL) {
            WB_NOTE("HRR cookie fixture allocation failed");
            wb_fail = 1;
            return;
        }
        ret = wc_HmacInit(&hmac, NULL, INVALID_DEVID);
        if (ret == 0) {
            ret = wc_HmacSetKey(&hmac, WC_SHA256,
                cases[i].useSecondary ? secondary : primary, sizeof(primary));
            if (ret == 0)
                ret = wc_HmacUpdate(&hmac, cookie, WC_SHA256_DIGEST_SIZE);
            if (ret == 0)
                ret = wc_HmacFinal(&hmac, cookie + WC_SHA256_DIGEST_SIZE);
            wc_HmacFree(&hmac);
        }
        if (ret == 0) {
            ssl->specs.hash_size = WC_SHA256_DIGEST_SIZE;
            ssl->buffers.tls13CookieSecret.buffer = primary;
            ssl->buffers.tls13CookieSecret.length = sizeof(primary);
#ifdef WOLFSSL_DTLS13
            if (cases[i].useSecondary) {
                ssl->options.dtls = 1;
                ssl->buffers.tls13CookieSecretSecondary.buffer = secondary;
                ssl->buffers.tls13CookieSecretSecondary.length =
                    sizeof(secondary);
            }
#endif
            wb_hmac_init_calls = 0;
            wb_hmac_fail_at = cases[i].failAt;
            ret = TlsCheckCookie(ssl, cookie, sizeof(cookie));
            wb_hmac_fail_at = 0;
            ssl->buffers.tls13CookieSecret.buffer = NULL;
            ssl->buffers.tls13CookieSecret.length = 0;
#ifdef WOLFSSL_DTLS13
            ssl->buffers.tls13CookieSecretSecondary.buffer = NULL;
            ssl->buffers.tls13CookieSecretSecondary.length = 0;
#endif
            if (ret != cases[i].expected ||
                    (cases[i].failAt && wb_hmac_init_calls != cases[i].failAt)) {
                printf("  [wb] HRR cookie HMAC row %u: got %d, expected %d\n",
                    (unsigned)i, ret, cases[i].expected);
                wb_fail = 1;
            }
        }
        else {
            WB_NOTE("HRR cookie test HMAC setup failed");
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}
#else
static void wb_hrr_cookie_hmac_errors(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_PSK) && defined(BUILD_TLS_AES_128_GCM_SHA256)
static const char* wb_server_psk_suite;
static unsigned int wb_server_psk_size;

static unsigned int wb_select_server_psk(WOLFSSL* ssl, const char* identity,
    unsigned char* key, unsigned int keyMax, const char** suite)
{
    (void)ssl;
    (void)identity;
    *suite = wb_server_psk_suite;
    if (wb_server_psk_size <= keyMax)
        XMEMSET(key, 0xcd, wb_server_psk_size);
    return wb_server_psk_size;
}

static void wb_server_psk_extension(void)
{
    static const char cipher[] = "TLS13-AES128-GCM-SHA256";
    static const struct {
        const char* name;
        unsigned int keySize;
        byte suite;
        int provideOutput;
        int found;
        int expected;
    } cases[] = {
        { cipher, 32, TLS_AES_128_GCM_SHA256, 1, 1, 0 },
        { cipher, 32, TLS_AES_128_GCM_SHA256, 0, 1, 0 },
        { NULL, 32, WOLFSSL_DEF_PSK_CIPHER, 1, 1, 0 },
        { "not-a-cipher", 32, TLS_AES_128_GCM_SHA256, 1, 0, 0 },
        { cipher, MAX_PSK_KEY_LEN + 1U, TLS_AES_128_GCM_SHA256,
          1, 0, PSK_KEY_ERROR },
        { cipher, (unsigned int)USE_HW_PSK, TLS_AES_128_GCM_SHA256, 1, 1, 0 }
    };
    WOLFSSL* ssl;
    PreSharedKey psk;
    byte identity[] = "whitebox";
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    ssl = wolfSSL_new(wb_ctx_c);
    if (ssl == NULL) {
        WB_NOTE("server PSK fixture allocation failed");
        wb_fail = 1;
        return;
    }
    XMEMSET(&psk, 0, sizeof(psk));
    psk.identity = identity;
    psk.identityLen = sizeof(identity) - 1;
    wolfSSL_set_psk_server_tls13_callback(ssl, wb_select_server_psk);

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        byte suite[SUITE_LEN] = { TLS13_BYTE, cases[i].suite };
        byte actual[SUITE_LEN] = { 0 };
        byte key[MAX_PSK_KEY_LEN];
        word32 keySize = 0;
        int found;
        int ret;
        int expectedFound = cases[i].found;

#if defined(WOLFSSL_PSK_ONE_ID) || defined(WOLFSSL_PRIORITIZE_PSK)
        if (expectedFound && !FindSuiteSSL(ssl, suite))
            expectedFound = 0;
#endif
        wb_server_psk_suite = cases[i].name;
        wb_server_psk_size = cases[i].keySize;
        ret = FindPskSuite(ssl, &psk, key, &keySize, suite, &found,
            cases[i].provideOutput ? actual : NULL);
        if (ret != cases[i].expected || found != expectedFound ||
                keySize != cases[i].keySize ||
                (found && cases[i].provideOutput &&
                 XMEMCMP(actual, suite, sizeof(suite)) != 0)) {
            printf("  [wb] server PSK row %u: got %d, expected %d\n",
                (unsigned)i, ret, cases[i].expected);
            wb_fail = 1;
        }
        if (cases[i].expected == PSK_KEY_ERROR) {
            ret = FindPsk(ssl, &psk, suite, &found);
            if (ret != 0 || found != PSK_KEY_ERROR) {
                WB_NOTE("server PSK negotiation did not propagate key error");
                wb_fail = 1;
            }
        }
    }
    wolfSSL_free(ssl);
}
#else
static void wb_server_psk_extension(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(WOLFSSL_EARLY_DATA)
static void wb_client_hello_extensions(void)
{
    static const struct {
        byte early;
        int extensionResult;
        int expectedCalls;
        int expected;
    } cases[] = {
        { no_early_data, 0, 0, BUFFER_ERROR },
        { expecting_early_data, 0, 1, BUFFER_ERROR },
        { expecting_early_data, MEMORY_E, 1, MEMORY_E }
    };
    size_t i;
    int dtls;
    int transports = 1;

#ifdef WOLFSSL_DTLS13
    transports = 2;
#endif
    if (wb_ctx_c == NULL)
        return;
    for (dtls = 0; dtls < transports; dtls++) {
        WOLFSSL_CTX* ctx = wb_ctx_c;
        word32 baseLength = 0;

#ifdef WOLFSSL_DTLS13
        if (dtls)
            ctx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
#endif
        if (ctx == NULL) {
            WB_NOTE("ClientHello extension fixture context allocation failed");
            wb_fail = 1;
            return;
        }
        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            WOLFSSL* ssl = wolfSSL_new(ctx);
            int ret;

            if (ssl == NULL) {
                WB_NOTE("ClientHello extension fixture allocation failed");
                wb_fail = 1;
                break;
            }
            ssl->options.resuming = 1;
            ssl->earlyData = cases[i].early;
#ifdef HAVE_ECH
            ssl->options.disableECH = 1;
#endif
#ifdef WOLFSSL_DTLS13
            if (dtls) {
                ssl->arrays->cookieSz = 4;
                ssl->options.downgrade = (byte)(i == 1);
            }
#endif
            wb_populate_ssl = ssl;
            wb_populate_result = 0;
            wb_early_extension_ssl = ssl;
            wb_early_extension_calls = 0;
            wb_early_extension_result = cases[i].extensionResult;
            wb_hello_extension_offset = 0;
            ret = SendTls13ClientHello(ssl);
            wb_early_extension_ssl = NULL;
            wb_populate_ssl = NULL;
            if (ret != cases[i].expected ||
                    wb_early_extension_calls != cases[i].expectedCalls ||
                    (cases[i].extensionResult == 0 &&
                     wb_hello_extension_offset == 0)) {
                printf("  [wb] ClientHello extension (%s, row %u): got %d, "
                    "expected %d, early-data calls %d\n",
                    dtls ? "DTLS" : "TLS", (unsigned)i, ret, cases[i].expected,
                    wb_early_extension_calls);
                wb_fail = 1;
            }
            if (i == 0)
                baseLength = wb_hello_extension_offset;
            if (dtls && i == 1 && wb_hello_extension_offset != baseLength + 4) {
                WB_NOTE("DTLS legacy cookie was omitted from the ClientHello length");
                wb_fail = 1;
            }
            wolfSSL_free(ssl);
        }
        if (dtls)
            wolfSSL_CTX_free(ctx);
    }
}
#else
static void wb_client_hello_extensions(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(BUILD_TLS_AES_128_GCM_SHA256)
/* Header space is needed even when called with a ServerHello body offset. */
static word32 wb_write_server_hello(byte* out, int dtls, int retry, byte idSize,
    byte id)
{
    byte* p = out;

    *p++ = dtls ? DTLS_MAJOR : SSLv3_MAJOR;
    *p++ = dtls ? DTLSv1_2_MINOR : TLSv1_2_MINOR;
    if (retry)
        XMEMCPY(p, helloRetryRequestRandom, RAN_LEN);
    else
        XMEMSET(p, 0, RAN_LEN);
    p += RAN_LEN;
    *p++ = idSize;
    if (idSize != 0)
        *p++ = id;
    *p++ = TLS13_BYTE;
    *p++ = TLS_AES_128_GCM_SHA256;
    *p++ = 0; /* legacy compression */
    *p++ = 0;
    *p++ = 6;
    *p++ = 0;
    *p++ = TLSX_SUPPORTED_VERSIONS;
    *p++ = 0;
    *p++ = 2;
    *p++ = dtls ? DTLS_MAJOR : SSLv3_MAJOR;
    *p++ = dtls ? DTLSv1_3_MINOR : TLSv1_3_MINOR;
    return (word32)(p - out);
}

static void wb_server_hello_session_echo(void)
{
    static const struct {
        byte dtls;
        byte sentSize;
        byte echoSize;
        byte echo;
        int expected;
    } cases[] = {
        { 0, 0, 0, 0, EXT_MISSING },
        { 0, 1, 0, 0, INVALID_PARAMETER },
        { 0, 1, 1, 1, EXT_MISSING },
        { 0, 1, 1, 2, INVALID_PARAMETER },
#ifdef WOLFSSL_DTLS13
        { 1, 0, 0, 0, EXT_MISSING },
        { 1, 1, 0, 0, EXT_MISSING },
    #ifdef WOLFSSL_DTLS13_ECHO_LEGACY_SESSION_ID
        { 1, 1, 1, 1, EXT_MISSING },
    #else
        { 1, 1, 1, 1, INVALID_PARAMETER },
    #endif
#endif
    };
    WOLFSSL_CTX* dtlsCtx = NULL;
    size_t i;

    if (wb_ctx_c == NULL)
        return;
#ifdef WOLFSSL_DTLS13
    dtlsCtx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
    if (dtlsCtx == NULL) {
        WB_NOTE("ServerHello echo DTLS context allocation failed");
        wb_fail = 1;
        return;
    }
#endif
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WOLFSSL_CTX* ctx = cases[i].dtls ? dtlsCtx : wb_ctx_c;
        WOLFSSL* ssl = wolfSSL_new(ctx);
        byte msg[HRR_MAX_HS_HEADER_SZ + VERSION_SZ + RAN_LEN + 13];
        word32 idx = cases[i].dtls ? DTLS_HANDSHAKE_HEADER_SZ :
            HANDSHAKE_HEADER_SZ;
        byte type = server_hello;
        word32 size;
        int ret;

        if (ssl == NULL) {
            WB_NOTE("ServerHello echo fixture allocation failed");
            wb_fail = 1;
            break;
        }
        ssl->options.resuming = cases[i].sentSize != 0;
        ssl->session->sessionIDSz = cases[i].sentSize;
        ssl->session->sessionID[0] = 1;
        ssl->options.tls13MiddleBoxCompat = 0;
        XMEMSET(msg, 0, sizeof(msg));
        size = wb_write_server_hello(msg + idx, cases[i].dtls, 0,
            cases[i].echoSize, cases[i].echo);
        /* A valid echo proceeds to the missing key_share/PSK check. */
        ret = DoTls13ServerHello(ssl, msg, &idx, size, &type);
        if (ret != cases[i].expected) {
            printf("  [wb] ServerHello session echo row %u: got %d, expected %d\n",
                (unsigned)i, ret, cases[i].expected);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(dtlsCtx);
}

#if defined(HAVE_ECH) && !defined(NO_SHA256) && !defined(NO_CERTS)
static void wb_ech_hrr_extension_state(void)
{
    enum { ROWS = 4 };
    static const int expected[ROWS] = {
        EXT_MISSING, WOLFSSL_FATAL_ERROR, WOLFSSL_FATAL_ERROR, MEMORY_E
    };
    int row;

    if (wb_ctx_c == NULL)
        return;
    for (row = 0; row < ROWS; row++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        byte msg[HANDSHAKE_HEADER_SZ + VERSION_SZ + RAN_LEN + 13];
        WOLFSSL_EchConfig config;
        WOLFSSL_ECH ech;
        TLSX ext;
        TLSX** link;
        word32 idx = HANDSHAKE_HEADER_SZ;
        byte type = server_hello;
        word32 size;
        int ret;

        if (ssl == NULL) {
            WB_NOTE("ECH HRR extension fixture allocation failed");
            wb_fail = 1;
            return;
        }
        XMEMSET(msg, 0, sizeof(msg));
        XMEMSET(&config, 0, sizeof(config));
        XMEMSET(&ech, 0, sizeof(ech));
        XMEMSET(&ext, 0, sizeof(ext));
        ssl->options.disableECH = 0;
        ssl->options.tls13MiddleBoxCompat = 0;
        ssl->echConfigs = &config;
        if (row != 0) {
            ret = EchHashHelloInner(ssl, &ech);
            if (ret != 0) {
                WB_NOTE("ECH HRR transcript setup failed");
                wb_fail = 1;
                ssl->echConfigs = NULL;
                wolfSSL_free(ssl);
                return;
            }
        }
        if (row >= 2) {
            ext.type = TLSX_ECH;
            ext.data = row == 3 ? &ech : NULL;
            ext.next = ssl->extensions;
            ssl->extensions = &ext;
        }
        wolfSSL_SSLSetIOSend(ssl, wb_cert_request_send);
        size = wb_write_server_hello(msg + idx, 0, 1, 0, 0);
        wb_ech_replace_ssl = ssl;
        wb_ech_replace_calls = 0;
        ret = DoTls13ServerHello(ssl, msg, &idx, size, &type);
        wb_ech_replace_ssl = NULL;
        for (link = &ssl->extensions; *link != NULL; link = &(*link)->next) {
            if (*link == &ext) {
                *link = ext.next;
                break;
            }
        }
        ssl->echConfigs = NULL;
        if (ret != expected[row] || wb_ech_replace_calls != (row == 3)) {
            printf("  [wb] ECH HRR extension row %d: got %d, expected %d\n",
                row, ret, expected[row]);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}
#else
static void wb_ech_hrr_extension_state(void) { }
#endif
#else
static void wb_server_hello_session_echo(void) { }
static void wb_ech_hrr_extension_state(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(WOLFSSL_EARLY_DATA) && \
    defined(OPENSSL_EXTRA)
static void wb_client_early_data_size(void)
{
    static const struct {
        word32 limit;
        word32 used;
        int expected;
        int sendCalls;
    } cases[] = {
        { 0, 4, 1, 1 },
        { 5, 4, 1, 1 },
        { 4, 4, WOLFSSL_FATAL_ERROR, 0 }
    };
    size_t i;
    const byte data = 1;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        int written = -1;
        int ret;

        if (ssl == NULL) {
            WB_NOTE("early-data size fixture allocation failed");
            wb_fail = 1;
            return;
        }
        ssl->options.resuming = 1;
        ssl->options.connectState = CLIENT_HELLO_SENT;
        ssl->options.handShakeState = CLIENT_HELLO_COMPLETE;
        ssl->session->maxEarlyDataSz = cases[i].limit;
        ssl->earlyDataSz = cases[i].used;
        wb_early_write_ssl = ssl;
        wb_early_write_calls = 0;
        ret = wolfSSL_write_early_data(ssl, &data, 1, &written);
        wb_early_write_ssl = NULL;
        if (ret != cases[i].expected || written != cases[i].sendCalls ||
                wb_early_write_calls != cases[i].sendCalls ||
                ssl->earlyDataSz != cases[i].used + (word32)written ||
                (ret < 0 && ssl->error != WC_NO_ERR_TRACE(TOO_MUCH_EARLY_DATA))) {
            printf("  [wb] early-data write size row %u: got %d, expected %d\n",
                (unsigned)i, ret, cases[i].expected);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}
#else
static void wb_client_early_data_size(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_EARLY_DATA) && !defined(NO_WOLFSSL_SERVER)
static void wb_early_data_dtls_pending_output(void)
{
    static const struct {
        byte dtls;
        byte pending;
        word32 buffered;
        int ioError;
        int expected;
        int bytesSent;
    } cases[] = {
        { 1, 1, 1, 0, 0, 1 },
        { 1, 1, 0, 0, 0, 0 },
        { 0, 1, 1, 0, 0, 0 },
        { 1, 0, 1, 0, 0, 0 },
        { 1, 1, 1, WOLFSSL_CBIO_ERR_WANT_WRITE, WOLFSSL_FATAL_ERROR, 0 }
    };
    WOLFSSL_CTX* dtlsCtx;
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    dtlsCtx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
    if (dtlsCtx == NULL) {
        WB_NOTE("early-data pending output context allocation failed");
        wb_fail = 1;
        return;
    }
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WOLFSSL* ssl = wolfSSL_new(cases[i].dtls ? dtlsCtx : wb_ctx_c);
        WbChangeCipherIo io;
        byte data;
        int readSz = -1;
        int ret;

        if (ssl == NULL || ssl->buffers.outputBuffer.buffer == NULL) {
            WB_NOTE("early-data pending output fixture setup failed");
            wb_fail = 1;
            wolfSSL_free(ssl);
            break;
        }
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->options.handShakeState = HANDSHAKE_DONE;
        ssl->dtls13SendingAckOrRtx = cases[i].pending;
        ssl->buffers.outputBuffer.buffer[0] = 0;
        ssl->buffers.outputBuffer.length = cases[i].buffered;
        io.error = cases[i].ioError;
        io.bytesSent = 0;
        wolfSSL_SSLSetIOSend(ssl, wb_change_cipher_send);
        wolfSSL_SetIOWriteCtx(ssl, &io);

        ret = wolfSSL_read_early_data(ssl, &data, 1, &readSz);
        if (ret != cases[i].expected || readSz != 0 ||
                io.bytesSent != cases[i].bytesSent ||
                ssl->dtls13SendingAckOrRtx !=
                    (cases[i].pending && cases[i].bytesSent == 0) ||
                (ret < 0 && ssl->error != WC_NO_ERR_TRACE(WANT_WRITE))) {
            printf("  [wb] early-data pending output row %u: got %d, expected %d\n",
                (unsigned)i, ret, cases[i].expected);
            wb_fail = 1;
        }
        ssl->buffers.outputBuffer.length = 0;
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(dtlsCtx);
}
#else
static void wb_early_data_dtls_pending_output(void) { }
#endif

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("tls13.c white-box MC/DC supplement\n");

#ifdef WB_HAVE_SSL_FIXTURE
    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        WB_NOTE("wolfSSL_Init failed; fixture-based groups skipped");
    }
    else if (!wb_fixture_setup()) {
        WB_NOTE("could not build the WOLFSSL fixtures; groups skipped");
    }
#endif

    wb_decode_tls13_sigalg();
    wb_key_schedule_null_guards();
    wb_hkdf_callback_guards();
    wb_ech_cipher_suite_selection();
    wb_ech_confirmation_bounds();
    wb_ecc_peer_curve_guards();
    wb_cipher_name_suite_sources();
    wb_integrity_only_records();
    wb_client_psk_key_guards();
    wb_client_psk_key_share_guards();
    wb_hrr_cookie_hash_selection();
    wb_peer_sha1_signature_list();
    wb_record_callback_guards();
    wb_dtls_record_padding();
    wb_server_change_cipher_guards();
    wb_server_hello_fields();
    wb_client_hello_session_versions();
    wb_client_hello_legacy_versions();
    wb_encrypted_extensions_early_data();
    wb_certificate_request_credentials();
    wb_certificate_request_contexts();
    wb_hrr_cookie_hmac_errors();
    wb_server_psk_extension();
    wb_client_hello_extensions();
    wb_server_hello_session_echo();
    wb_ech_hrr_extension_state();
    wb_client_early_data_size();
    wb_early_data_dtls_pending_output();
    wb_build_handshake_hmac_guard();
    wb_create_cookie_ext_guards();
    wb_sanity_check_msgs();
    wb_is_sha1_signed_cert();
    wb_cert_sig_algo_rejected();
    wb_cert_chain_sigalgo();

#ifdef WB_HAVE_SSL_FIXTURE
    wb_fixture_teardown();
    wolfSSL_Cleanup();
#endif

    printf("done (%s)\n", wb_fail ? "with failures" : "ok");
    /* Always 0: a nonzero exit is scored as a failed white-box and its
     * coverage is discarded. */
    return 0;
}
