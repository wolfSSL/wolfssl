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
 * A failed check sets wb_fail and causes a nonzero exit so the harness
 * discards the profile. The closing line also reports failures to the
 * white-box smoke test.
 */

/* Pull tls13.c in verbatim so its file-static helpers are in scope and
 * instrumented in THIS binary. tls13.c includes settings.h, which picks up
 * user_settings.h via -DWOLFSSL_USER_SETTINGS. */
#include <wolfssl/wolfcrypt/libwolfssl_sources.h>
#include <wolfssl/internal.h>

#if !defined(NO_TLS) && defined(WOLFSSL_TLS13) && !defined(WOLFCRYPT_ONLY) && \
    !defined(NO_WOLFSSL_CLIENT)
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(NO_WOLFSSL_SERVER) && defined(HAVE_CURVE25519) && \
    defined(HAVE_SUPPORTED_CURVES) && defined(BUILD_TLS_AES_128_GCM_SHA256) && \
    !defined(NO_RSA) && !defined(NO_CERTS) && !defined(WOLFSSL_NO_SIGALG) && \
    !defined(NO_FILESYSTEM) && !defined(NO_PSK) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
#define WB_HELLO_EXTENSIONS
static WOLFSSL* wb_reorder_psk;

/* The wire parser enforces PSK-last. Simulate a later extension being
 * prepended before DoTls13ClientHello checks the parsed list itself. */
static int wb_parse_hello(WOLFSSL* ssl, const byte* input, word16 len,
    byte type, Suites* suites)
{
    int ret = wolfssl_local_TLSX_Parse(ssl, input, len, type, suites);
    if (ret == 0 && ssl == wb_reorder_psk && type == client_hello) {
        TLSX* first = ssl->extensions;
        if (first != NULL && first->type == TLSX_PRE_SHARED_KEY &&
                first->next != NULL) {
            TLSX* second = first->next;
            first->next = second->next;
            second->next = first;
            ssl->extensions = second;
            wb_reorder_psk = NULL;
        }
    }
    return ret;
}
#define wolfssl_local_TLSX_Parse wb_parse_hello

#ifdef HAVE_ECH
/* Only the next hello lookup sees this unlinked extension. */
static TLSX* wb_ech_entry;
#endif
#if defined(WOLFSSL_CERT_WITH_EXTERN_PSK) && !defined(WOLFSSL_PSK_ONE_ID)
#define WB_PSK_LOOKUP
static PreSharedKey* wb_selected_psk;
static TLSX* wb_psk_view;
#endif
#if defined(HAVE_ECH) || defined(WB_PSK_LOOKUP)
static TLSX* wb_find_extension(TLSX* list, TLSX_Type type)
{
#ifdef WB_PSK_LOOKUP
    /* Only the post-selection lookup sees the alternate view. The binder
     * and identity selection run against the original list. */
    if (type == TLSX_PRE_SHARED_KEY && wb_selected_psk != NULL &&
            wb_selected_psk->chosen) {
        wb_selected_psk = NULL;
        return wb_psk_view;
    }
#endif
#ifdef HAVE_ECH
    if (type == TLSX_ECH && wb_ech_entry != NULL) {
        TLSX* entry = wb_ech_entry;
        wb_ech_entry = NULL;
        return entry;
    }
#endif
    return TLSX_Find(list, type);
}
#define TLSX_Find wb_find_extension
#endif

#if !defined(NO_SHA256) && defined(WC_RSA_PSS) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && !defined(WOLFSSL_ASYNC_CRYPT)
#define WB_VERIFY_RESERVE
static WOLFSSL* wb_short_ssl;
static word32 wb_short_size;
static word32 wb_reserved;

static int wb_reserve_output(WOLFSSL* ssl, int size)
{
    int ret = CheckAvailableSize(ssl, size);
    if (ret == 0 && ssl == wb_short_ssl) {
        wb_short_ssl = NULL;
        wb_reserved = ssl->buffers.outputBuffer.bufferSize;
        if (wb_short_size != 0)
            ssl->buffers.outputBuffer.bufferSize = wb_short_size;
    }
    return ret;
}
#define CheckAvailableSize wb_reserve_output
/* Stop the full-size control at the transcript read, before signing. */
static wc_Sha256* wb_stop_hash;
#define wc_Sha256GetHash(hash, out) \
    ((hash) == wb_stop_hash ? WC_HW_E : wc_Sha256GetHash(hash, out))
#endif
#endif

/* Only the individual fixture under test bypasses these downstream steps. */
#ifndef NO_WOLFSSL_SERVER
static WOLFSSL* wb_retry_ssl;
static int wb_retry_error = WC_NO_ERR_TRACE(WANT_WRITE);

/* Pause immediately after the buffered flight, before the next handshake
 * state starts a new message or consumes the next datagram. */
static int wb_retry_send_alert(WOLFSSL* ssl)
{
    if (ssl == wb_retry_ssl)
        return wb_retry_error;
    return RetrySendAlert(ssl);
}
#define RetrySendAlert wb_retry_send_alert
#endif

#if !defined(NO_PSK) && !defined(WOLFSSL_PSK_ONE_ID) && \
    defined(HAVE_SUPPORTED_CURVES) && defined(BUILD_TLS_AES_128_GCM_SHA256)
static WOLFSSL* wb_reset_session_failure;

static int wb_reset_session(WOLFSSL* ssl)
{
    if (ssl == wb_reset_session_failure)
        return MEMORY_ERROR;
    return ResetSessionForFullHandshake(ssl);
}
#define ResetSessionForFullHandshake wb_reset_session
#endif

#if defined(HAVE_SESSION_TICKET) && !defined(NO_WOLFSSL_SERVER) && \
    defined(HAVE_SNI) && defined(HAVE_ALPN) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256)
#define WB_TICKET_BINDINGS
static WOLFSSL* wb_sni_hash_failure;
static WOLFSSL* wb_alpn_hash_failure;

static int wb_ticket_sni_hash(WOLFSSL* ssl, byte* hash)
{
    if (ssl == wb_sni_hash_failure)
        return MEMORY_E;
    return TicketSniHash(ssl, hash);
}

static int wb_ticket_alpn_hash(WOLFSSL* ssl, byte* hash)
{
    if (ssl == wb_alpn_hash_failure)
        return MEMORY_E;
    return TicketAlpnHash(ssl, hash);
}
#define TicketSniHash wb_ticket_sni_hash
#define TicketAlpnHash wb_ticket_alpn_hash
#if defined(WOLFSSL_EARLY_DATA) && !defined(NO_SESSION_CACHE) && \
    !defined(WOLFSSL_PSK_ONE_ID) && defined(HAVE_SUPPORTED_CURVES)
#define WB_TICKET_EARLY_DATA
static WOLFSSL_SESSION* wb_evict_session;
static int wb_evict_result;
static int wb_evict_calls;

static int wb_evict_ticket(WOLFSSL_CTX* ctx, WOLFSSL_SESSION* sess)
{
    if (sess != wb_evict_session)
        return wolfSSL_SSL_CTX_remove_session(ctx, sess);
    wb_evict_calls++;
    return wb_evict_result;
}
#define wolfSSL_SSL_CTX_remove_session wb_evict_ticket
#endif
#endif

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
static WOLFSSL* wb_legacy_server_hello_ssl;
static WOLFSSL* wb_client_hello_hash_ssl;
static int wb_client_hello_hash_calls;

#ifndef NO_WOLFSSL_SERVER
static WOLFSSL* wb_legacy_connect_ssl;
static int wb_legacy_connect_calls;

static int wb_legacy_connect(WOLFSSL* ssl)
{
    if (ssl != wb_legacy_connect_ssl)
        return wolfSSL_connect(ssl);
    ++wb_legacy_connect_calls;
    return WC_NO_ERR_TRACE(WANT_READ);
}
#define wolfSSL_connect wb_legacy_connect
#endif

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

static int wb_legacy_server_hello(WOLFSSL* ssl, const byte* input,
    word32* idx, word32 size)
{
    if (ssl == wb_legacy_server_hello_ssl)
        return WC_NO_ERR_TRACE(WANT_READ);
    return DoServerHello(ssl, input, idx, size);
}
#define DoServerHello wb_legacy_server_hello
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
        return wolfssl_local_TLSX_GetRequestSize(ssl, type, length);
    wb_hello_extension_offset = *length;
    return WC_NO_ERR_TRACE(BUFFER_ERROR);
}
#define TLSX_EarlyData_Use wb_add_early_extension
#undef wolfssl_local_TLSX_GetRequestSize
#define wolfssl_local_TLSX_GetRequestSize wb_get_request_size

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
static WOLFSSL_CTX* wb_private_key_ctx;

static int wb_ctx_has_private_key(WOLFSSL_CTX* ctx)
{
    if (ctx == wb_private_key_ctx && ctx != NULL)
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
#ifdef WB_HELLO_EXTENSIONS
#undef wolfssl_local_TLSX_Parse
#undef TLSX_Find
#undef CheckAvailableSize
#ifdef WB_VERIFY_RESERVE
#undef wc_Sha256GetHash
#endif
#endif
#undef TicketSniHash
#undef TicketAlpnHash
#undef wolfSSL_SSL_CTX_remove_session
#undef RetrySendAlert
#undef ResetSessionForFullHandshake
#undef SendData
#undef TLSX_EchReplaceExtensions
#undef wolfssl_local_TLSX_GetRequestSize
#undef TLSX_EarlyData_Use
#undef wc_HmacInit
#undef wolfSSL_connect
#undef SendClientHello
#undef DoServerHello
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

#ifdef HAVE_ECC_BRAINPOOL
    {
        static const struct {
            byte minor;
            byte hash;
        } brainpool[] = {
            { ECDSA_BRAINPOOLP256R1TLS13_SHA256_MINOR, sha256_mac },
            { ECDSA_BRAINPOOLP384R1TLS13_SHA384_MINOR, sha384_mac },
            { ECDSA_BRAINPOOLP512R1TLS13_SHA512_MINOR, sha512_mac }
        };
        input[0] = NEW_SA_MAJOR;
        for (i = 0; i < XELEM_CNT(brainpool); i++) {
            input[1] = brainpool[i].minor;
            if (DecodeTls13SigAlg(input, &hashAlgo, &hsType) != 0 ||
                    hashAlgo != brainpool[i].hash ||
                    hsType != ecc_dsa_sa_algo) {
                WB_NOTE("incorrect TLS 1.3 brainpool signature scheme");
                wb_fail = 1;
            }
        }
        input[1] = 0xff;
        if (DecodeTls13SigAlg(input, &hashAlgo, &hsType) !=
                WC_NO_ERR_TRACE(INVALID_PARAMETER)) {
            WB_NOTE("unassigned TLS 1.3 signature scheme accepted");
            wb_fail = 1;
        }
    }
#endif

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

/* Give alerts from socketless fixtures a successful transport. */
WC_MAYBE_UNUSED static int wb_discard_send(WOLFSSL* ssl, char* buf, int size,
    void* ctx)
{
    (void)ssl;
    (void)buf;
    (void)ctx;
    return size;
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
 * wolfssl_local_CreateCookieExt(): the two argument/state guards.
 *
 *   if (hash == NULL || hashSz == 0)                       -> BAD_FUNC_ARG
 *   if (cookieSecret.buffer == NULL || cookieSecret.length == 0)
 *                                                          -> COOKIE_ERROR
 *
 * Both callers (SendTls13ServerHello's HRR path and DoTls13ClientHello) reach
 * wolfssl_local_CreateCookieExt only after the server has a cookie secret and
 * a computed transcript hash, so from tests/api every operand of both
 * decisions is stuck false. Driven here directly:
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
        WB_NOTE("no ssl fixture; wolfssl_local_CreateCookieExt guards skipped");
        return;
    }

    XMEMSET(hash, 0x5a, sizeof(hash));

    /* hash guard, all three vectors. The third falls through to the cookie
     * secret guard, which on a fresh server is (T,-): no secret installed. */
    (void)wolfssl_local_CreateCookieExt(wb_ssl_c, NULL, (word16)sizeof(hash),
                                        &exts, TLS13_BYTE,
                                        TLS_AES_128_GCM_SHA256);
    (void)wolfssl_local_CreateCookieExt(wb_ssl_c, hash, 0, &exts,
                                        TLS13_BYTE, TLS_AES_128_GCM_SHA256);
    (void)wolfssl_local_CreateCookieExt(wb_ssl_c, hash, (word16)sizeof(hash),
                                        &exts, TLS13_BYTE,
                                        TLS_AES_128_GCM_SHA256);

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
    (void)wolfssl_local_CreateCookieExt(wb_ssl_c, hash, (word16)sizeof(hash),
                                        &exts, TLS13_BYTE,
                                        TLS_AES_128_GCM_SHA256);
    wb_ssl_c->buffers.tls13CookieSecret.length = savedLen;

    /* buffer non-NULL, length non-zero -> (F,F); runs the HMAC + cookie use */
    (void)wolfssl_local_CreateCookieExt(wb_ssl_c, hash, (word16)sizeof(hash),
                                        &exts, TLS13_BYTE,
                                        TLS_AES_128_GCM_SHA256);

    TLSX_FreeAll(exts, wb_ssl_c->heap);

    WB_NOTE("wolfssl_local_CreateCookieExt hash and cookie-secret guards "
            "driven with both halves of each independence pair");
}
#else
static void wb_create_cookie_ext_guards(void)
{ WB_NOTE("wolfssl_local_CreateCookieExt not compiled in this variant; "
          "skipped"); }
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

#if defined(HAVE_SESSION_TICKET) || !defined(NO_PSK)
    wb_sc_reset();
    ssl->options.serverState = SERVER_ENCRYPTED_EXTENSIONS_COMPLETE;
    ssl->options.pskNegotiated = 1;
    if (SanityCheckTls13MsgReceived(ssl, certificate) !=
            WC_NO_ERR_TRACE(SANITY_MSG_E) || ssl->msgsReceived.got_certificate) {
        WB_NOTE("client accepted Certificate during a plain PSK handshake");
        wb_fail = 1;
    }
#ifdef WOLFSSL_CERT_WITH_EXTERN_PSK
    ssl->options.certWithExternPsk = 1;
    if (SanityCheckTls13MsgReceived(ssl, certificate) != 0 ||
            !ssl->msgsReceived.got_certificate) {
        WB_NOTE("client rejected Certificate with external PSK authentication");
        wb_fail = 1;
    }
    ssl->options.certWithExternPsk = 0;
#endif
#endif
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
    /* After both Finished messages, the extension decides acceptance. */
    wb_sc_reset();
    ssl->options.serverState = SERVER_FINISHED_COMPLETE;
    ssl->options.clientState = CLIENT_FINISHED_COMPLETE;
    ssl->options.postHandshakeAuth = 1;
    WB_SC(certificate_request);

    wb_sc_reset();
    ssl->options.serverState = SERVER_FINISHED_COMPLETE;
    ssl->options.clientState = CLIENT_FINISHED_COMPLETE;
    ssl->options.postHandshakeAuth = 0;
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

#if defined(WOLFSSL_POST_HANDSHAKE_AUTH) && \
    (defined(HAVE_SESSION_TICKET) || !defined(NO_PSK))
    {
        static const struct {
            byte afterHandshake;
            byte psk;
            byte certWithPsk;
            int expected;
        } cases[] = {
            { 0, 0, 0, 0 },
            { 0, 1, 0, WC_NO_ERR_TRACE(SANITY_MSG_E) },
            { 1, 1, 0, 0 },
        #ifdef WOLFSSL_CERT_WITH_EXTERN_PSK
            { 0, 1, 1, 0 },
        #endif
        };
        size_t i;
        for (i = 0; i < XELEM_CNT(cases); i++) {
            int ret;

            wb_sc_reset();
            ssl->options.pskNegotiated = cases[i].psk;
            ssl->options.handShakeDone = cases[i].afterHandshake;
            ssl->options.postHandshakeAuth = 1;
            ssl->options.clientState = cases[i].afterHandshake ?
                CLIENT_FINISHED_COMPLETE : CLIENT_HELLO_COMPLETE;
            ssl->options.serverState = cases[i].afterHandshake ?
                SERVER_FINISHED_COMPLETE : SERVER_ENCRYPTED_EXTENSIONS_COMPLETE;
        #ifdef WOLFSSL_CERT_WITH_EXTERN_PSK
            ssl->options.certWithExternPsk = cases[i].certWithPsk;
        #endif
            ret = SanityCheckTls13MsgReceived(ssl, certificate_request);
            if (ret != cases[i].expected ||
                    ssl->msgsReceived.got_certificate_request != (ret == 0)) {
                WB_NOTE("CertificateRequest accepted in the wrong PSK phase");
                wb_fail = 1;
            }
        }
    #ifdef WOLFSSL_CERT_WITH_EXTERN_PSK
        ssl->options.certWithExternPsk = 0;
    #endif
    }
#endif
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

#if defined(WOLFSSL_QUIC) && defined(WOLFSSL_EARLY_DATA) && \
    !defined(NO_WOLFSSL_SERVER)
static void wb_quic_finished_and_key_update(void)
{
    static const WOLFSSL_QUIC_METHOD method = { 0 };
    static const struct {
        byte quic, early;
        int finishedResult, updateResult;
    } cases[] = {
        { 0, no_early_data, 0, 0 },
        { 0, process_early_data,
          WC_NO_ERR_TRACE(OUT_OF_ORDER_E),
          WC_NO_ERR_TRACE(OUT_OF_ORDER_E) },
        { 1, no_early_data, 0, WC_NO_ERR_TRACE(SANITY_MSG_E) },
        { 1, process_early_data, 0, WC_NO_ERR_TRACE(SANITY_MSG_E) }
    };
    WOLFSSL* ssl = wb_ssl_c;
    size_t i;

    for (i = 0; i < XELEM_CNT(cases); i++) {
        int finishRet, updateRet;

        wb_sc_reset();
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->options.serverState = SERVER_FINISHED_COMPLETE;
        ssl->options.clientState = CLIENT_HELLO_COMPLETE;
        ssl->earlyData = cases[i].early;
        ssl->quic.method = cases[i].quic ? &method : NULL;
        finishRet = SanityCheckTls13MsgReceived(ssl, finished);
        updateRet = SanityCheckTls13MsgReceived(ssl, key_update);
        ssl->quic.method = NULL;
        if (finishRet != cases[i].finishedResult ||
                updateRet != cases[i].updateResult ||
                ssl->msgsReceived.got_finished != (finishRet == 0)) {
            printf("  [wb] QUIC/stream row %u: Finished %d, KeyUpdate %d\n",
                (unsigned)i, finishRet, updateRet);
            wb_fail = 1;
        }
    }
}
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
#if defined(WOLFSSL_QUIC) && defined(WOLFSSL_EARLY_DATA) && \
    !defined(NO_WOLFSSL_SERVER)
    wb_quic_finished_and_key_update();
#endif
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
#ifndef NO_SHA256
/* id-RSASSA-PSS, with [0] hashAlgorithm explicitly set to SHA-256. */
static const byte wb_sig_pss_sha256[] = {
    0x30, 0x23,
        0x30, 0x01, 0x00,
        0x30, 0x1e,
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
            0x30, 0x11, 0xa0, 0x0f, 0x30, 0x0d,
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
                0x04, 0x02, 0x01, 0x05, 0x00
};
#endif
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
#ifndef NO_SHA256
    wb_expect_sha1("id-RSASSA-PSS, explicit SHA-256",
        wb_sha1_signed(wb_sig_pss_sha256, sizeof(wb_sig_pss_sha256)), 0);
#endif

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
    if (SendTls13Certificate(ssl) != WC_NO_ERR_TRACE(NO_CERT_ERROR)) {
        WB_NOTE("Certificate send accepted a missing leaf");
        wb_fail = 1;
    }

    ssl->buffers.certificate = &noBuffer;
    if (SendTls13Certificate(ssl) != WC_NO_ERR_TRACE(NO_CERT_ERROR)) {
        WB_NOTE("Certificate send accepted an empty leaf buffer");
        wb_fail = 1;
    }

    ssl->buffers.certificate = &leafSha256;
    ssl->buffers.certChainCnt = MAX_CHAIN_DEPTH + 1;
    if (SendTls13Certificate(ssl) != WC_NO_ERR_TRACE(MAX_CHAIN_ERROR)) {
        WB_NOTE("Certificate send accepted too many chain entries");
        wb_fail = 1;
    }
    ssl->buffers.certChainCnt = 0;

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
    if (!wc_HpkeAeadIsSupported(HPKE_AES_128_GCM)) {
        if (!wc_HpkeAeadIsSupported(HPKE_AES_256_GCM))
            return;
        suites[0].aeadId = suites[2].aeadId = HPKE_AES_256_GCM;
    }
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
        { HEADER - 1, CONF,     0, WC_NO_ERR_TRACE(BUFFER_ERROR) },
        { HEADER,     -1,       0, WC_NO_ERR_TRACE(BUFFER_ERROR) },
        { HEADER,     CONF - HEADER - 1, 0, WC_NO_ERR_TRACE(BUFFER_ERROR) },
        { HEADER + 1, CONF,     0, WC_NO_ERR_TRACE(BUFFER_ERROR) },
        { HEADER + 1, CONF,     1, WC_NO_ERR_TRACE(BUFFER_ERROR) }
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

static void wb_ech_confirmation_transcript(void)
{
    static const struct {
        byte type;
        byte match;
        byte acceptedHrr;
        int expected;
    } cases[] = {
        { hello_retry_request, 1, 0, 0 },
        { hello_retry_request, 0, 0, 0 },
        { server_hello,        1, 1, 0 },
        { server_hello,        0, 0, 0 },
        { server_hello,        0, 1, WC_NO_ERR_TRACE(INVALID_PARAMETER) }
    };
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < XELEM_CNT(cases); i++) {
        WOLFSSL* ref = wolfSSL_new(wb_ctx_c);
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        WOLFSSL_ECH ech;
        byte inner[] = { SSLv3_MAJOR, TLSv1_2_MINOR };
        byte hello[HANDSHAKE_HEADER_SZ + ECH_ACCEPT_CONFIRMATION_SZ] = {
            server_hello, 0, 0, ECH_ACCEPT_CONFIRMATION_SZ
        };
        int hrr = cases[i].type == hello_retry_request;
        byte* label = hrr ? (byte*)echHrrAcceptConfirmationLabel :
            (byte*)echAcceptConfirmationLabel;
        word16 labelSz = hrr ? ECH_HRR_ACCEPT_CONFIRMATION_LABEL_SZ :
            ECH_ACCEPT_CONFIRMATION_LABEL_SZ;
        int ret;

        XMEMSET(&ech, 0, sizeof(ech));
        ech.innerClientHello = inner;
        ech.innerClientHelloLen = sizeof(inner);
        if (ref == NULL || ssl == NULL || EchHashHelloInner(ref, &ech) != 0 ||
                EchHashHelloInner(ssl, &ech) != 0) {
            WB_NOTE("ECH confirmation transcript setup failed");
            wolfSSL_free(ref);
            wolfSSL_free(ssl);
            wb_fail = 1;
            return;
        }
        ref->specs.mac_algorithm = ssl->specs.mac_algorithm = sha256_mac;
        XMEMSET(ssl->arrays->clientRandomInner, 1, RAN_LEN);
        XMEMSET(ref->arrays->clientRandomInner, cases[i].match ? 1 : 2,
            RAN_LEN);
        ssl->options.echAccepted = cases[i].acceptedHrr;
        ret = EchCalcAcceptance(ref, label, labelSz, hello, HANDSHAKE_HEADER_SZ,
            ECH_ACCEPT_CONFIRMATION_SZ, (byte)hrr, hello + HANDSHAKE_HEADER_SZ);
        if (ret == 0) {
            ret = EchCheckAcceptance(ssl, label, labelSz, hello,
                HANDSHAKE_HEADER_SZ, ECH_ACCEPT_CONFIRMATION_SZ, cases[i].type);
        }
        /* Only an accepted HRR needs a separate inner transcript for CH2. */
        if (ret != cases[i].expected ||
                ssl->options.echAccepted != cases[i].match ||
                (ssl->hsHashesEch != NULL) != (hrr && cases[i].match)) {
            printf("  [wb] ECH confirmation row %u: result %d, accepted %d\n",
                (unsigned)i, ret, ssl->options.echAccepted);
            wb_fail = 1;
        }
        wolfSSL_free(ref);
        wolfSSL_free(ssl);
    }
}
#else
static void wb_ech_cipher_suite_selection(void) { }
static void wb_ech_confirmation_bounds(void) { }
static void wb_ech_confirmation_transcript(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(HAVE_ECC) && !defined(NO_CERTS) && \
    !defined(NO_ECC_SECP) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 256
#define WB_HAVE_P256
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
        { "not-a-cipher", 32, 1, 0, 0, WC_NO_ERR_TRACE(PSK_KEY_ERROR) },
        { NULL, 0, 1, 0, 0, WC_NO_ERR_TRACE(PSK_KEY_ERROR) },
        { cipher, MAX_PSK_KEY_LEN + 1U, 1, 0, 0,
          WC_NO_ERR_TRACE(PSK_KEY_ERROR) },
        { cipher, 32, 1, 1, 0, 0 },
        { cipher, 32, 0, 1, 0, WC_NO_ERR_TRACE(PSK_KEY_ERROR) },
        { cipher, 32, 0, 0, 1, WC_NO_ERR_TRACE(PSK_KEY_ERROR) },
        { cipher, 32, 0, 0, 0, WC_NO_ERR_TRACE(PSK_KEY_ERROR) },
        /* The suite comparison rejects this hardware sentinel before HKDF. */
        { cipher, (unsigned int)WC_NO_ERR_TRACE(USE_HW_PSK), 0, 1, 0,
          WC_NO_ERR_TRACE(PSK_KEY_ERROR) }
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
        { 1, 1, WOLFSSL_ECC_SECP384R1, 0, WC_NO_ERR_TRACE(PSK_KEY_ERROR) },
        { 1, 0, 0,                     0, 0 },
        { 0, 0, 0,                     0, 0 },
        { 0, 0, 0,                     1, WC_NO_ERR_TRACE(PSK_KEY_ERROR) }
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
#ifndef NO_CERTS
/* Stop at the DTLS send boundary by withholding the encryption epoch.
 * The largest buffer that fits must reach the sender (BAD_STATE_E).
 * Adding a single byte must instead fail before the word16 conversion. */
static void wb_dtls_certificate_size(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
    WOLFSSL* ssl = ctx != NULL ? wolfSSL_new(ctx) : NULL;
    DerBuffer* leaf = NULL;
    DerBuffer chain;
    byte issuer[CERT_HEADER_SZ + 16] = { 0, 0, 16 };
    Dtls13Epoch* epoch;
    word32 header, limit, listSz;
    int row;

    if (ssl == NULL) {
        WB_NOTE("DTLS certificate size fixture setup failed");
        wb_fail = 1;
        wolfSSL_CTX_free(ctx);
        return;
    }
    epoch = ssl->dtls13EncryptEpoch;
    ssl->dtls13EncryptEpoch = NULL;
    header = Dtls13GetRlHeaderLength(ssl, 1) + DTLS_HANDSHAKE_HEADER_SZ +
        OPAQUE8_LEN;
    limit = WOLFSSL_MAX_16BIT - header - 2 * CERT_HEADER_SZ - OPAQUE16_LEN -
        MAX_MSG_EXTRA;
    if (AllocDer(&leaf, limit + 1, CERT_TYPE, ssl->heap) != 0) {
        WB_NOTE("DTLS certificate allocation failed");
        wb_fail = 1;
    }
    else {
        XMEMSET(leaf->buffer, 0, limit + 1);
        XMEMSET(&chain, 0, sizeof(chain));
        chain.buffer = issuer;
        chain.length = sizeof(issuer);
        ssl->buffers.certificate = leaf;
        ssl->options.sendVerify = SEND_CERT;
        for (row = 0; row < 4; row++) {
            int ret;
            int expected = row == 1 ? BUFFER_E : BAD_STATE_E;

            /* Repeat with an issuer configured. A zero-length leaf must
             * suppress the issuer even though its buffer is still present. */
            if (row < 2)
                leaf->length = limit + (word32)row;
            else {
                ssl->buffers.certChain = &chain;
                ssl->buffers.certChainCnt = 1;
                leaf->length = row == 2 ? 16 : 0;
            }
            ret = SendTls13Certificate(ssl);
            if (ret != WC_NO_ERR_TRACE(expected) || ssl->options.buildingMsg ||
                    ssl->fragOffset != 0 ||
                    ssl->buffers.outputBuffer.length != 0) {
                printf("  [wb] DTLS certificate size row %d returned %d\n",
                    row, ret);
                wb_fail = 1;
                break;
            }
            if (row >= 2) {
                c24to32(GetOutputBuffer(ssl) + header, &listSz);
                if ((row == 2 && listSz != CERT_HEADER_SZ + leaf->length +
                        chain.length + 2 * OPAQUE16_LEN) ||
                        (row == 3 && listSz >= chain.length)) {
                    WB_NOTE("DTLS certificate list included the wrong chain");
                    wb_fail = 1;
                }
            }
        }
        ssl->buffers.certChain = NULL;
        ssl->buffers.certChainCnt = 0;
        ssl->buffers.certificate = NULL;
        FreeDer(&leaf);
    }
    ssl->dtls13EncryptEpoch = epoch;
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
}
#endif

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
    /* Without a transcript HashOutput stops the build before encryption.
     * Only a selected epoch at the limit should fail earlier. */
    {
        Dtls13Epoch* saved = ssl->dtls13EncryptEpoch;
        HS_Hashes* hashes = ssl->hsHashes;
        byte msg[DTLS_HANDSHAKE_HEADER_SZ] = { finished };
        byte record[128] = { 0 };
        int row;

        ssl->hsHashes = NULL;
        for (row = 0; row < 3; row++) {
            int expected = row == 2 ? SEQUENCE_NUMBER_E : BAD_FUNC_ARG;
            int ret;
            ssl->dtls13EncryptEpoch = row == 0 ? NULL : &ssl->dtls13Epochs[0];
            ssl->dtls13Epochs[0].nextSeqNumber = row == 1 ?
                w64From32(0, 0) : TLS13_SEQ_MAX;
            ret = BuildTls13Message(ssl, record, sizeof(record), msg,
                sizeof(msg), handshake, 1, 0, 0);
            if (ret != WC_NO_ERR_TRACE(expected)) {
                printf("  [wb] DTLS sequence row %d returned %d\n", row, ret);
                wb_fail = 1;
            }
        }
        ssl->hsHashes = hashes;
        ssl->dtls13EncryptEpoch = saved;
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
    enum { STREAM, DATAGRAM, QUIC };
#ifdef WOLFSSL_QUIC
    static const WOLFSSL_QUIC_METHOD quicMethod = { 0 };
#endif
    static const struct {
        int transport;
        int compat;
        int sent;
        int grouped;
        int flush;
        int ioError;
        int result;
        int bytesSent;
        int queued;
        int markedSent;
    } cases[] = {
        { STREAM, 1, 0, 0, 0, 0, 0, CCS_SIZE, 0, 1 },
        { STREAM, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        { STREAM, 1, 1, 0, 0, 0, 0, 0, 0, 1 },
        { STREAM, 1, 0, 1, 0, 0, 0, 0, CCS_SIZE, 1 },
        { STREAM, 1, 0, 1, 1, 0, 0, CCS_SIZE, 0, 1 },
        { STREAM, 1, 0, 0, 0,
          WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_WRITE),
          WC_NO_ERR_TRACE(WANT_WRITE),
            0, CCS_SIZE, 1 },
        { STREAM, 1, 0, 0, 0,
          WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL),
          WC_NO_ERR_TRACE(SOCKET_ERROR_E), 0,
            CCS_SIZE, 0 },
    #ifdef WOLFSSL_DTLS13
        { DATAGRAM, 1, 0, 0, 0, 0, 0, 0, 0, 0 },
    #endif
    #ifdef WOLFSSL_QUIC
        { QUIC, 1, 0, 0, 0, 0, 0, 0, 0, 0 },
    #endif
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
    #ifdef WOLFSSL_DTLS13
        ssl->options.dtls = cases[i].transport == DATAGRAM;
    #endif
    #ifdef WOLFSSL_QUIC
        if (cases[i].transport == QUIC)
            ssl->quic.method = &quicMethod;
    #endif
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->options.tls13MiddleBoxCompat = cases[i].compat;
        ssl->options.sentChangeCipher = cases[i].sent;
        ssl->options.groupMessages = cases[i].grouped;
        ret = SendTls13ServerChangeCipher(ssl, cases[i].flush);
        if (ret != cases[i].result || io.bytesSent != cases[i].bytesSent ||
                ssl->options.sentChangeCipher != cases[i].markedSent ||
                ssl->buffers.outputBuffer.length != (word32)cases[i].queued) {
            WB_NOTE("server ChangeCipherSpec row returned unexpected output");
            wb_fail = 1;
        }
    #ifdef WOLFSSL_QUIC
        ssl->quic.method = NULL;
    #endif
    #ifdef WOLFSSL_DTLS13
        ssl->options.dtls = 0;
    #endif
        wolfSSL_free(ssl);
    }
}
#else
static void wb_server_change_cipher_guards(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(HAVE_SESSION_TICKET) && \
    !defined(NO_WOLFSSL_SERVER) && defined(WOLFSSL_DTLS13) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256) && !defined(WOLFSSL_NO_MALLOC)
/* Check the last fitting ticket and the first oversized one. DTLS reserves
 * MAX_MSG_EXTRA in the same word16 allocation. TLS may exceed that limit
 * for its scratch space when fragmenting, but not for the message itself. */
static void wb_ticket_send_limits(void)
{
    WOLFSSL_CTX* dtls = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
    byte* data = (byte*)XMALLOC(WOLFSSL_MAX_16BIT, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    int row;

    if (dtls == NULL || data == NULL || wb_ctx_c == NULL) {
        WB_NOTE("ticket size fixture allocation failed");
        wb_fail = 1;
    }
    else {
        XMEMSET(data, 0x5a, WOLFSSL_MAX_16BIT);
        for (row = 0; row < 4; row++) {
            int datagram = row < 2;
            WOLFSSL* ssl = wolfSSL_new(datagram ? dtls : wb_ctx_c);
            WbChangeCipherIo io = { 0, 0 };
            word32 overhead, size;
            Dtls13Epoch* epoch;
            int ret;
            int expected = (row & 1) ? BAD_LENGTH_E :
                (datagram ? BAD_STATE_E : 0);

            if (ssl == NULL) {
                WB_NOTE("ticket size connection allocation failed");
                wb_fail = 1;
                break;
            }
            ssl->options.side = WOLFSSL_SERVER_END;
            ssl->options.noTicketTls13 = 1;
            ssl->options.mask &= ~WOLFSSL_OP_NO_TICKET;
            ssl->options.haveSessionId = 0;
            ssl->msgsReceived.got_finished = 1;
        #ifdef WOLFSSL_TLS13_TICKET_CHECK_PSK_MODES
            ssl->options.pskKeModesRecvd = 1;
            ssl->options.pskKeModes = 1 << PSK_DHE_KE;
        #endif
            ssl->options.cipherSuite0 = TLS13_BYTE;
            ssl->options.cipherSuite = TLS_AES_128_GCM_SHA256;
            wolfSSL_SSLSetIOSend(ssl, wb_change_cipher_send);
            wolfSSL_SetIOWriteCtx(ssl, &io);

            overhead = SESSION_HINT_SZ + SESSION_ADD_SZ + TICKET_NONCE_LEN_SZ +
                DEF_TICKET_NONCE_SZ + LENGTH_SZ + EXTS_SZ;
            overhead += datagram ? Dtls13GetRlHeaderLength(ssl, 1) +
                DTLS_HANDSHAKE_HEADER_SZ + MAX_MSG_EXTRA :
                RECORD_HEADER_SZ + HANDSHAKE_HEADER_SZ;
            size = WOLFSSL_MAX_16BIT - overhead + (row & 1);
            if (SetSessionTicket(ssl->session, data, (word16)size) != 0 ||
                    SetCipherSpecs(ssl) != 0 ||
                    (!datagram && SetKeysSide(ssl, ENCRYPT_SIDE_ONLY) != 0)) {
                WB_NOTE("ticket size setup failed");
                wb_fail = 1;
                wolfSSL_free(ssl);
                break;
            }
            /* Without an encryption epoch an in-range datagram reaches
             * Dtls13HandshakeSend and stops before any data is sent. */
            epoch = ssl->dtls13EncryptEpoch;
            ssl->dtls13EncryptEpoch = NULL;
            ret = SendTls13NewSessionTicket(ssl);
            ssl->dtls13EncryptEpoch = epoch;
            if (ret != WC_NO_ERR_TRACE(expected) ||
                    ssl->options.haveSessionId != !(row & 1) ||
                    (row == 2 ? io.bytesSent <= (int)WOLFSSL_MAX_16BIT :
                        io.bytesSent != 0)) {
                printf("  [wb] ticket size row %d returned %d, sent %d, id %d\n",
                    row, ret, io.bytesSent, ssl->options.haveSessionId);
                wb_fail = 1;
            }
            wolfSSL_free(ssl);
        }
    }
    XFREE(data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_CTX_free(dtls);
}
#else
static void wb_ticket_send_limits(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_WOLFSSL_SERVER) && \
    (defined(HAVE_SESSION_TICKET) || !defined(NO_PSK))
/* SSL writes are normally retried from the same state. A delivered flight
 * advances a send state once, except for partial messages and DTLS ACKs. */
static void wb_buffered_handshake_resume(void)
{
    enum { TLS_CLIENT, TLS_SERVER, DTLS_CLIENT, DTLS_SERVER };
    enum { FLIGHT, FRAGMENT, BUILDING, DTLS_FRAGMENTS, DTLS_ACK, SUSPENDED };
    static const struct {
        int peer;
        int state;
        int output;
        int next;
    } cases[] = {
        { TLS_SERVER, TLS13_ACCEPT_BEGIN, FLIGHT, TLS13_ACCEPT_BEGIN },
        { TLS_SERVER, TLS13_ACCEPT_CLIENT_HELLO_DONE, FLIGHT,
            TLS13_ACCEPT_HELLO_RETRY_REQUEST_DONE },
        { TLS_SERVER, TLS13_ACCEPT_HELLO_RETRY_REQUEST_DONE, FLIGHT,
            TLS13_ACCEPT_FIRST_REPLY_DONE },
        { TLS_SERVER, TLS13_ACCEPT_SECOND_REPLY_DONE, FLIGHT,
            TLS13_SERVER_HELLO_SENT },
        { TLS_SERVER, TLS13_SERVER_HELLO_SENT, FLIGHT,
            TLS13_ACCEPT_THIRD_REPLY_DONE },
        { TLS_SERVER, TLS13_ACCEPT_THIRD_REPLY_DONE, FLIGHT,
            TLS13_SERVER_EXTENSIONS_SENT },
        { TLS_SERVER, TLS13_SERVER_EXTENSIONS_SENT, FLIGHT,
            TLS13_CERT_REQ_SENT },
        { TLS_SERVER, TLS13_CERT_REQ_SENT, FLIGHT, TLS13_CERT_SENT },
        { TLS_SERVER, TLS13_CERT_SENT, FLIGHT, TLS13_CERT_VERIFY_SENT },
        { TLS_SERVER, TLS13_CERT_VERIFY_SENT, FLIGHT,
            TLS13_ACCEPT_FINISHED_SENT },
        { TLS_SERVER, TLS13_ACCEPT_FINISHED_SENT, FLIGHT,
            TLS13_PRE_TICKET_SENT },
        { TLS_SERVER, TLS13_ACCEPT_FINISHED_DONE, FLIGHT, TLS13_TICKET_SENT },
        { TLS_SERVER, TLS13_CERT_SENT, FRAGMENT, TLS13_CERT_SENT },
        { TLS_SERVER, TLS13_CERT_SENT, BUILDING, TLS13_CERT_SENT },
        { TLS_CLIENT, FIRST_REPLY_FOURTH, FLIGHT, FINISHED_DONE },
        { TLS_CLIENT, FIRST_REPLY_FOURTH, FRAGMENT, FIRST_REPLY_FOURTH },
        { TLS_CLIENT, FIRST_REPLY_FOURTH, BUILDING, FIRST_REPLY_FOURTH },
    #ifdef WOLFSSL_HAVE_HS_SUSPEND
        { TLS_SERVER, TLS13_CERT_SENT, SUSPENDED, TLS13_CERT_SENT },
        { TLS_CLIENT, FIRST_REPLY_FOURTH, SUSPENDED, FIRST_REPLY_FOURTH },
    #endif
    #ifdef WOLFSSL_DTLS13
        { DTLS_CLIENT, FIRST_REPLY_FOURTH, FLIGHT, WAIT_FINISHED_ACK },
        { DTLS_CLIENT, FIRST_REPLY_THIRD, FLIGHT, FIRST_REPLY_FOURTH },
        { DTLS_CLIENT, FIRST_REPLY_FOURTH, DTLS_FRAGMENTS, FIRST_REPLY_FOURTH },
        { DTLS_CLIENT, FIRST_REPLY_FOURTH, DTLS_ACK, FIRST_REPLY_FOURTH },
        { DTLS_SERVER, TLS13_CERT_SENT, FLIGHT, TLS13_CERT_VERIFY_SENT },
        { DTLS_SERVER, TLS13_CERT_SENT, DTLS_FRAGMENTS, TLS13_CERT_SENT },
        { DTLS_SERVER, TLS13_CERT_SENT, DTLS_ACK, TLS13_CERT_SENT },
    #endif
    };
    WOLFSSL_CTX* dtlsCtx = NULL;
    size_t i;

    if (wb_ctx_c == NULL)
        return;
#ifdef WOLFSSL_DTLS13
    dtlsCtx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
    if (dtlsCtx == NULL) {
        WB_NOTE("DTLS buffered flight context allocation failed");
        wb_fail = 1;
        return;
    }
#endif
    for (i = 0; i < XELEM_CNT(cases); i++) {
        int server = cases[i].peer == TLS_SERVER ||
            cases[i].peer == DTLS_SERVER;
        int suspended = cases[i].output == SUSPENDED;
        WOLFSSL* ssl = wolfSSL_new(cases[i].peer >= DTLS_CLIENT ?
            dtlsCtx : wb_ctx_c);
        WbChangeCipherIo io = { 0, 0 };
        int state;
        int ret;

        if (ssl == NULL || CheckAvailableSize(ssl, 1) != 0) {
            WB_NOTE("buffered flight allocation failed");
            wolfSSL_free(ssl);
            wb_fail = 1;
            break;
        }
        ssl->options.havePSK = 1;
        if (server) {
            ssl->options.side = WOLFSSL_SERVER_END;
            ssl->options.acceptState = (byte)cases[i].state;
        }
        else
            ssl->options.connectState = (byte)cases[i].state;
        ssl->fragOffset = (cases[i].output == FRAGMENT);
        ssl->options.buildingMsg = (cases[i].output == BUILDING);
#ifdef WOLFSSL_DTLS13
        ssl->dtls13SendingFragments = (cases[i].output == DTLS_FRAGMENTS);
        ssl->dtls13SendingAckOrRtx = (cases[i].output == DTLS_ACK);
#endif
#ifdef WOLFSSL_HAVE_HS_SUSPEND
        if (suspended) {
        #ifdef WOLFSSL_ASYNC_CRYPT
            ssl->error = WC_NO_ERR_TRACE(WC_PENDING_E);
        #elif defined(WOLFSSL_NONBLOCK_OCSP)
            ssl->error = WC_NO_ERR_TRACE(OCSP_WANT_READ);
        #else
            ssl->error = WC_NO_ERR_TRACE(CHAIN_VERIFY_WANT_E);
        #endif
        }
#endif
        *GetOutputBuffer(ssl) = 0;
        ssl->buffers.outputBuffer.length = 1;
        wolfSSL_SSLSetIOSend(ssl, wb_change_cipher_send);
        wolfSSL_SetIOWriteCtx(ssl, &io);
        wb_retry_ssl = ssl;
        ret = server ? wolfSSL_accept_TLSv13(ssl) : wolfSSL_connect_TLSv13(ssl);
        wb_retry_ssl = NULL;
        state = server ? ssl->options.acceptState : ssl->options.connectState;
        if (ret != WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) ||
                ssl->error != WC_NO_ERR_TRACE(WANT_WRITE) ||
                state != cases[i].next || io.bytesSent != !suspended ||
                ssl->buffers.outputBuffer.length != (word32)suspended) {
            printf("  [wb] buffered flight row %u: state %d (expected %d), "
                "error %d, bytes sent %d\n", (unsigned)i, state, cases[i].next,
                ssl->error, io.bytesSent);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(dtlsCtx);
}
#else
static void wb_buffered_handshake_resume(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_NO_TLS12)
static void wb_client_version_fallback(void)
{
    static const struct {
        byte major, minor, downgrade, legacy;
    } cases[] = {
        { SSLv3_MAJOR, TLSv1_2_MINOR, 0, 0 },
        { SSLv3_MAJOR, TLSv1_2_MINOR, 1, 1 },
        { SSLv3_MAJOR, TLSv1_3_MINOR, 0, 0 },
        { SSLv3_MAJOR, TLSv1_3_MINOR, 1, 0 },
    #ifdef WOLFSSL_DTLS13
        { DTLS_MAJOR, DTLSv1_2_MINOR, 0, 1 },
        { DTLS_MAJOR, DTLSv1_2_MINOR, 1, 1 },
        { DTLS_MAJOR, DTLSv1_3_MINOR, 0, 0 },
        { DTLS_MAJOR, DTLSv1_3_MINOR, 1, 0 },
    #endif
    };
    WOLFSSL_CTX* dtlsCtx = NULL;
    size_t i;

    if (wb_ctx_c == NULL)
        return;
#ifdef WOLFSSL_DTLS13
    dtlsCtx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
    if (dtlsCtx == NULL) {
        WB_NOTE("DTLS version fallback context allocation failed");
        wb_fail = 1;
        return;
    }
#endif
    for (i = 0; i < XELEM_CNT(cases); i++) {
        WOLFSSL* ssl = wolfSSL_new(cases[i].major == DTLS_MAJOR ?
            dtlsCtx : wb_ctx_c);
        int ret;

        if (ssl == NULL) {
            WB_NOTE("client version fallback fixture allocation failed");
            wb_fail = 1;
            break;
        }
        ssl->options.connectState = FIRST_REPLY_DONE;
        ssl->options.downgrade = cases[i].downgrade;
        ssl->options.tls1_3 = 1;
        ssl->version.major = cases[i].major;
        ssl->version.minor = cases[i].minor;
    #ifdef WOLFSSL_EARLY_DATA
        ssl->earlyData = expecting_early_data;
    #endif
        wb_legacy_connect_calls = 0;
        wb_legacy_connect_ssl = wb_retry_ssl = ssl;
        ret = wolfSSL_connect_TLSv13(ssl);
        wb_legacy_connect_ssl = wb_retry_ssl = NULL;
        if (wb_legacy_connect_calls != cases[i].legacy ||
                ssl->options.tls1_3 != !cases[i].legacy ||
                ret != (cases[i].legacy ? WC_NO_ERR_TRACE(WANT_READ) :
                    WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) ||
                (!cases[i].legacy && ssl->error != WC_NO_ERR_TRACE(WANT_WRITE))
            #ifdef WOLFSSL_EARLY_DATA
                || ssl->earlyData != (cases[i].legacy ? no_early_data :
                    expecting_early_data)
            #endif
                ) {
            printf("  [wb] client version fallback row %u: legacy calls %d, "
                "return %d, error %d\n", (unsigned)i, wb_legacy_connect_calls,
                ret, ssl->error);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(dtlsCtx);
}
#else
static void wb_client_version_fallback(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(WB_HAVE_DECODE_SIGALG) && \
    !defined(NO_SHA256) && \
    (!defined(NO_WOLFSSL_SERVER) || !defined(WOLFSSL_NO_CLIENT_AUTH))
static void wb_certificate_verify_context(void)
{
    static const byte transcript[] = { 'a', 'b', 'c' };
    static const byte digest[] = { /* SHA-256("abc") */
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,
        0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,
        0xff,0x61,0xf2,0x00,0x15,0xad
    };
    static const char labels[][34] = {
        "TLS 1.3, client CertificateVerify", "TLS 1.3, server CertificateVerify"
    };
    static const struct {
        int side, verify, label;
    } cases[] = {
        { WOLFSSL_CLIENT_END, 0, 0 }, { WOLFSSL_SERVER_END, 1, 0 },
        { WOLFSSL_SERVER_END, 0, 1 }, { WOLFSSL_CLIENT_END, 1, 1 },
        { WOLFSSL_NEITHER_END, 0, -1 }, { WOLFSSL_NEITHER_END, 1, -1 }
    };
    byte expected[64 + sizeof(labels[0]) + sizeof(digest)];
    WOLFSSL* ssl;
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    ssl = wolfSSL_new(wb_ctx_c);
    if (ssl == NULL || ssl->hsHashes == NULL ||
            wc_Sha256Update(&ssl->hsHashes->hashSha256, transcript,
                sizeof(transcript)) != 0) {
        WB_NOTE("CertificateVerify transcript setup failed");
        wb_fail = 1;
        wolfSSL_free(ssl);
        return;
    }
    XMEMSET(expected, 0x20, 64);
    XMEMCPY(expected + 64 + sizeof(labels[0]), digest, sizeof(digest));
    for (i = 0; i < XELEM_CNT(cases); i++) {
        byte data[MAX_SIG_DATA_SZ];
        word16 len = 0;
        int ret;

        ssl->options.side = cases[i].side;
        ssl->specs.mac_algorithm = cases[i].label < 0 ? no_mac : sha256_mac;
        ret = CreateSigData(ssl, data, &len, cases[i].verify);
        if (cases[i].label >= 0) {
            XMEMCPY(expected + 64, labels[cases[i].label], sizeof(labels[0]));
            if (ret == 0 && len == sizeof(expected) &&
                    XMEMCMP(data, expected, sizeof(expected)) == 0)
                continue;
        }
        else if (ret == WC_NO_ERR_TRACE(HASH_TYPE_E) && len == 0)
            continue;
        printf("  [wb] CertificateVerify context row %u: return %d, "
            "length %u\n", (unsigned)i, ret, (unsigned)len);
        wb_fail = 1;
    }
    ssl->options.side = WOLFSSL_CLIENT_END;
    wolfSSL_free(ssl);
}
#else
static void wb_certificate_verify_context(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(MCDC_FA_UNAVAILABLE)
static void wb_handshake_version_allocation(void)
{
    enum { CONNECT, ACCEPT, EARLY_WRITE, EARLY_READ };
    static const int entry[] = { CONNECT, ACCEPT,
    #ifdef WOLFSSL_EARLY_DATA
        EARLY_WRITE, EARLY_READ,
    #endif
    };
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < XELEM_CNT(entry); i++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        Suites* savedSuites;
        int ret;
        int transferred = 0;
    #ifdef WOLFSSL_EARLY_DATA
        byte data = 'x';
    #endif

        if (ssl == NULL) {
            WB_NOTE("version reconciliation fixture allocation failed");
            wb_fail = 1;
            return;
        }
        /* Reconcile a previously selected TLS 1.2 with a method that
         * allows TLS 1.3. Materializing the new suites can run out of
         * memory before the endpoint sends or consumes any bytes. */
        ssl->options.side = entry[i] == ACCEPT || entry[i] == EARLY_READ ?
            WOLFSSL_SERVER_END : WOLFSSL_CLIENT_END;
        ssl->options.downgrade = 1;
        ssl->version.minor = TLSv1_2_MINOR;
        savedSuites = ssl->suites;
        ssl->suites = NULL;
        mcdc_fa_install();
        mcdc_fa_arm(1);
    #ifdef WOLFSSL_EARLY_DATA
        if (entry[i] == EARLY_READ || entry[i] == EARLY_WRITE) {
            transferred = -1;
            ret = entry[i] == EARLY_READ ?
                wolfSSL_read_early_data(ssl, &data, 1, &transferred) :
                wolfSSL_write_early_data(ssl, &data, 1, &transferred);
        }
        else
    #endif
            ret = entry[i] == ACCEPT ? wolfSSL_accept_TLSv13(ssl) :
                                       wolfSSL_connect_TLSv13(ssl);
        mcdc_fa_disarm();
        mcdc_fa_restore();
        if (ret != WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) ||
                ssl->error != WC_NO_ERR_TRACE(MEMORY_E) ||
                ssl->suites != NULL || ssl->version.minor != TLSv1_3_MINOR ||
                ssl->options.connectState != CONNECT_BEGIN ||
                ssl->options.acceptState != ACCEPT_BEGIN ||
                ssl->buffers.outputBuffer.length != 0 || transferred != 0) {
            printf("  [wb] version reconciliation entry %d: result %d, "
                "error %d, transferred %d\n", entry[i], ret, ssl->error,
                transferred);
            wb_fail = 1;
        }
    #ifdef WOLFSSL_EARLY_DATA
        if (entry[i] == EARLY_READ || entry[i] == EARLY_WRITE) {
            transferred = -1;
            ret = entry[i] == EARLY_READ ?
                wolfSSL_write_early_data(ssl, &data, 1, &transferred) :
                wolfSSL_read_early_data(ssl, &data, 1, &transferred);
            if (ret != WC_NO_ERR_TRACE(SIDE_ERROR) || transferred != 0) {
                WB_NOTE("0-RTT accepted an operation for the opposite role");
                wb_fail = 1;
            }
        }
    #endif
        XFREE(ssl->suites, ssl->heap, DYNAMIC_TYPE_SUITES);
        ssl->suites = savedSuites;
        wolfSSL_free(ssl);
    }
}
#else
static void wb_handshake_version_allocation(void) { }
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
          0, TLS13_BYTE, TLS_AES_128_GCM_SHA256, FIXED_SIZE,
          WC_NO_ERR_TRACE(INVALID_PARAMETER) },
        { SSLv3_MAJOR, TLSv1_2_MINOR, DTLS_MAJOR, DTLSv1_2_MINOR,
          ID_LEN + 1, TLS13_BYTE, TLS_AES_128_GCM_SHA256,
          FIXED_SIZE + ID_LEN + 1, WC_NO_ERR_TRACE(BUFFER_ERROR) },
        { SSLv3_MAJOR, TLSv1_2_MINOR, DTLS_MAJOR, DTLSv1_2_MINOR,
          1, TLS13_BYTE, TLS_AES_128_GCM_SHA256, SID_OFFSET + 1,
          WC_NO_ERR_TRACE(BUFFER_ERROR) },
        { SSLv3_MAJOR, TLSv1_2_MINOR, DTLS_MAJOR, DTLSv1_2_MINOR,
          0, ECC_BYTE, TLS_AES_128_GCM_SHA256, FIXED_SIZE,
          WC_NO_ERR_TRACE(INVALID_PARAMETER) },
        { SSLv3_MAJOR, TLSv1_2_MINOR, DTLS_MAJOR, DTLSv1_2_MINOR,
          0, TLS13_BYTE, TLS_AES_256_GCM_SHA384, FIXED_SIZE,
          WC_NO_ERR_TRACE(INVALID_PARAMETER) },
        { 0, TLSv1_2_MINOR, 0, DTLSv1_2_MINOR,
          0, TLS13_BYTE, TLS_AES_128_GCM_SHA256, FIXED_SIZE,
          WC_NO_ERR_TRACE(VERSION_ERROR) },
        { SSLv3_MAJOR, TLSv1_3_MINOR, DTLS_MAJOR, DTLS_BOGUS_MINOR,
          0, TLS13_BYTE, TLS_AES_128_GCM_SHA256, FIXED_SIZE,
          WC_NO_ERR_TRACE(VERSION_ERROR) }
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
        EarlyDataState earlyData;
        int keyCalls;
        int expected;
    } cases[] = {
        { empty, sizeof(empty), 0, 1, no_early_data, 1, 0 },
        { empty, sizeof(empty), 1, 1, no_early_data, 1, 0 },
        { accept, sizeof(accept), 1, 1, expecting_early_data, 0, 0 },
        { accept, sizeof(accept), 1, 2, expecting_early_data, 0,
          WC_NO_ERR_TRACE(PSK_KEY_ERROR) }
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
        wolfSSL_SSLSetIOSend(ssl, wb_discard_send);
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
        wb_private_key_ctx = ssl->ctx;
#endif
        wb_pick_sig_ssl = ssl;
        wb_pick_sig_calls = 0;
        ret = DoTls13CertificateRequest(ssl, request, &idx, sizeof(request));
        wb_pick_sig_ssl = NULL;
#ifdef HAVE_PK_CALLBACKS
        wb_private_key_ctx = NULL;
#endif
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
        { 0, 0, WC_NO_ERR_TRACE(BUFFER_ERROR) },
        { 1, 1, WC_NO_ERR_TRACE(BUFFER_ERROR) },
        { 1, 2, WC_NO_ERR_TRACE(INVALID_PARAMETER) }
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
        wolfSSL_SSLSetIOSend(ssl, wb_discard_send);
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

#if defined(WB_HAVE_SSL_FIXTURE) && defined(WOLFSSL_POST_HANDSHAKE_AUTH) && \
    !defined(NO_CERTS) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && !defined(WOLFSSL_NO_CLIENT_CERT_ERROR)
static void wb_post_handshake_cert_response(void)
{
    enum { STREAM, DATAGRAM, DATAGRAM_ACKED };
    static const byte request[] = {
        1, 0x5a, 0, 8, 0, TLSX_SIGNATURE_ALGORITHMS, 0, 4, 0, 2,
        NEW_SA_MAJOR, RSA_PSS_RSAE_SHA256_MINOR
    };
    static const struct {
        byte transport, closed;
        int writeError, expected;
    } cases[] = {
        { STREAM, 0, WC_NO_ERR_TRACE(WANT_WRITE), WC_NO_ERR_TRACE(WANT_WRITE) },
        { STREAM, 0,
          WC_NO_ERR_TRACE(SOCKET_ERROR_E),
          WC_NO_ERR_TRACE(POST_HAND_AUTH_ERROR) },
    #ifdef WOLFSSL_ASYNC_CRYPT
        { STREAM, 0,
          WC_NO_ERR_TRACE(WC_PENDING_E),
          WC_NO_ERR_TRACE(WC_PENDING_E) },
    #endif
        { STREAM, 1, 0, 0 },
    #ifdef WOLFSSL_DTLS13
        { DATAGRAM, 0,
          WC_NO_ERR_TRACE(WANT_WRITE),
          WC_NO_ERR_TRACE(POST_HAND_AUTH_ERROR) },
        { DATAGRAM_ACKED, 0,
          WC_NO_ERR_TRACE(WANT_WRITE),
          WC_NO_ERR_TRACE(POST_HAND_AUTH_ERROR) },
        { DATAGRAM, 0,
          WC_NO_ERR_TRACE(SOCKET_ERROR_E),
          WC_NO_ERR_TRACE(POST_HAND_AUTH_ERROR) },
        { DATAGRAM, 1, 0, 0 },
    #ifdef WOLFSSL_ASYNC_CRYPT
        { DATAGRAM, 0,
          WC_NO_ERR_TRACE(WC_PENDING_E),
          WC_NO_ERR_TRACE(WC_PENDING_E) },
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
        WB_NOTE("post-handshake response context allocation failed");
        wb_fail = 1;
        return;
    }
#endif
    for (i = 0; i < XELEM_CNT(cases); i++) {
        int dtls = cases[i].transport != STREAM;
        WOLFSSL* ssl = wolfSSL_new(dtls ? dtlsCtx : wb_ctx_c);
        byte msg[DTLS_HANDSHAKE_HEADER_SZ + sizeof(request)] = { 0 };
        word32 idx = dtls ? DTLS_HANDSHAKE_HEADER_SZ :
            HANDSHAKE_HEADER_SZ;
        word32 totalSz = idx + sizeof(request);
        int ret;

        if (ssl == NULL) {
            WB_NOTE("post-handshake response fixture allocation failed");
            wb_fail = 1;
            break;
        }
        msg[0] = certificate_request;
        msg[3] = sizeof(request);
        if (dtls)
            msg[DTLS_HANDSHAKE_HEADER_SZ - 1] = sizeof(request);
        XMEMCPY(msg + idx, request, sizeof(request));
        ssl->options.tls1_3 = 1;
        ssl->options.handShakeDone = 1;
        ssl->options.handShakeState = HANDSHAKE_DONE;
        ssl->options.connectState = FINISHED_DONE;
        ssl->options.clientState = CLIENT_FINISHED_COMPLETE;
        ssl->options.serverState = SERVER_FINISHED_COMPLETE;
        ssl->options.postHandshakeAuth = 1;
        ssl->options.sentNotify = cases[i].closed;
    #ifdef WOLFSSL_DTLS13
        ssl->options.dtlsStateful = dtls;
        if (cases[i].transport == DATAGRAM_ACKED)
            ssl->options.serverState = SERVER_FINISHED_ACKED;
    #endif
        wb_retry_error = cases[i].writeError;
        wb_retry_ssl = ssl;
        ret = DoTls13HandShakeMsgType(ssl, msg, &idx, certificate_request,
            sizeof(request), totalSz);
        wb_retry_ssl = NULL;
        wb_retry_error = WC_NO_ERR_TRACE(WANT_WRITE);
        if (ret != cases[i].expected || idx != totalSz ||
                ssl->options.connectState != (cases[i].closed ?
                    FINISHED_DONE : FIRST_REPLY_DONE) ||
                (cases[i].closed && ssl->certReqCtx != NULL) ||
                (!cases[i].closed && (ssl->certReqCtx == NULL ||
                    ssl->certReqCtx->len != 1 || ssl->certReqCtx->ctx != 0x5a ||
                    ssl->options.sendVerify != SEND_BLANK_CERT))
            #ifdef WOLFSSL_DTLS13
                || (dtls && !cases[i].closed &&
                    ssl->options.serverState != SERVER_FINISHED_ACKED)
            #endif
                ) {
            printf("  [wb] post-handshake response row %u: result %d, "
                "index %u, state %d\n", (unsigned)i, ret, (unsigned)idx,
                ssl->options.connectState);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(dtlsCtx);
}
#else
static void wb_post_handshake_cert_response(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_SERVER)
static void wb_accept_credentials(void)
{
    enum { ABSENT, EMPTY, LOADED };
    static const struct {
        int cert;
        int key;
        int device;
        int callback;
        int expected;
    } cases[] = {
        { ABSENT, LOADED, 0, 0, WC_NO_ERR_TRACE(NO_PRIVATE_KEY) },
        { EMPTY,  LOADED, 0, 0, WC_NO_ERR_TRACE(NO_PRIVATE_KEY) },
        { LOADED, ABSENT, 0, 0, WC_NO_ERR_TRACE(NO_PRIVATE_KEY) },
        { LOADED, EMPTY,  0, 0, WC_NO_ERR_TRACE(NO_PRIVATE_KEY) },
        { LOADED, LOADED, 0, 0, WC_NO_ERR_TRACE(WANT_WRITE) },
    #ifdef WOLF_PRIVATE_KEY_ID
        { LOADED, ABSENT, 1, 0, WC_NO_ERR_TRACE(WANT_WRITE) },
        #ifdef HAVE_PK_CALLBACKS
        { LOADED, ABSENT, 0, 1, WC_NO_ERR_TRACE(WANT_WRITE) },
        #endif
    #endif
    };
    size_t i;
    byte der = 0;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < XELEM_CNT(cases); i++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        DerBuffer cert, key;
        DerBuffer *oldCert, *oldKey;
        int ret;

        if (ssl == NULL) {
            WB_NOTE("server credential fixture allocation failed");
            wb_fail = 1;
            return;
        }
        XMEMSET(&cert, 0, sizeof(cert));
        XMEMSET(&key, 0, sizeof(key));
        oldCert = ssl->buffers.certificate;
        oldKey = ssl->buffers.key;
        cert.buffer = cases[i].cert == LOADED ? &der : NULL;
        key.buffer = cases[i].key == LOADED ? &der : NULL;
        ssl->buffers.certificate = cases[i].cert == ABSENT ? NULL : &cert;
        ssl->buffers.key = cases[i].key == ABSENT ? NULL : &key;
        ssl->options.side = WOLFSSL_SERVER_END;
#if defined(HAVE_SESSION_TICKET) || !defined(NO_PSK)
        ssl->options.havePSK = 0;
#endif
#ifdef WOLF_PRIVATE_KEY_ID
        ssl->devId = cases[i].device ? 1 : INVALID_DEVID;
#endif
#ifdef HAVE_PK_CALLBACKS
        wb_private_key_ctx = ssl->ctx;
        wb_private_key_available = cases[i].callback;
#endif
        /* Stop after availability has been checked and before using the key. */
        wb_retry_ssl = ssl;
        ret = wolfSSL_accept_TLSv13(ssl);
        wb_retry_ssl = NULL;
#ifdef HAVE_PK_CALLBACKS
        wb_private_key_ctx = NULL;
#endif
        ssl->buffers.certificate = oldCert;
        ssl->buffers.key = oldKey;
        if (ret != WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) ||
                ssl->error != cases[i].expected) {
            printf("  [wb] server credentials row %u: got %d, expected %d\n",
                (unsigned)i, ssl->error, cases[i].expected);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}
#else
static void wb_accept_credentials(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_CERTS)
/* A remembered Finished cannot substitute for the peer's first Hello.
 * The empty KeyUpdate body distinguishes an ordering error from dispatch
 * to the KeyUpdate handler, without installing any traffic keys. */
static void wb_first_peer_message(void)
{
    static const struct {
        byte side;
        byte clientState;
        byte serverState;
        byte dtls;
        byte type;
        int expected;
    } cases[] = {
        { WOLFSSL_CLIENT_END, CLIENT_HELLO_COMPLETE, NULL_STATE,
          0, key_update, WC_NO_ERR_TRACE(OUT_OF_ORDER_E) },
        { WOLFSSL_CLIENT_END, CLIENT_HELLO_COMPLETE, SERVER_HELLO_COMPLETE,
          0, key_update, WC_NO_ERR_TRACE(BUFFER_E) },
        { WOLFSSL_SERVER_END, CLIENT_HELLO_COMPLETE, NULL_STATE,
          0, key_update, WC_NO_ERR_TRACE(BUFFER_E) },
        { WOLFSSL_SERVER_END, NULL_STATE, NULL_STATE,
          0, key_update, WC_NO_ERR_TRACE(OUT_OF_ORDER_E) },
        { WOLFSSL_SERVER_END, NULL_STATE, NULL_STATE,
          0, client_hello, WC_NO_ERR_TRACE(BUFFER_ERROR) },
        { WOLFSSL_CLIENT_END, CLIENT_HELLO_COMPLETE, NULL_STATE,
          0, server_hello, WC_NO_ERR_TRACE(BUFFER_ERROR) },
    #if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
        /* A retry is encoded as ServerHello. Its internal message type
         * cannot be dispatched as a separate wire message. */
        { WOLFSSL_CLIENT_END, CLIENT_HELLO_COMPLETE, NULL_STATE,
          0, hello_retry_request, WC_NO_ERR_TRACE(SANITY_MSG_E) },
    #endif
    #if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_NO_TLS12)
        { WOLFSSL_CLIENT_END, CLIENT_HELLO_COMPLETE, NULL_STATE,
          1, key_update, WC_NO_ERR_TRACE(OUT_OF_ORDER_E) },
        { WOLFSSL_CLIENT_END, CLIENT_HELLO_COMPLETE, NULL_STATE,
          1, hello_verify_request, 0 },
    #endif
    };
    WOLFSSL_CTX* dtlsCtx = NULL;
    size_t i;

    if (wb_ctx_c == NULL)
        return;
#if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_NO_TLS12)
    dtlsCtx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
    if (dtlsCtx == NULL) {
        WB_NOTE("DTLS first message context allocation failed");
        wb_fail = 1;
        return;
    }
#endif
    for (i = 0; i < XELEM_CNT(cases); i++) {
        WOLFSSL* ssl = wolfSSL_new(cases[i].dtls ? dtlsCtx : wb_ctx_c);
        byte msg[DTLS_HANDSHAKE_HEADER_SZ + VERSION_SZ + OPAQUE8_LEN + 1] = {
            0
        };
        word32 idx = cases[i].dtls ? DTLS_HANDSHAKE_HEADER_SZ :
            HANDSHAKE_HEADER_SZ;
        word32 size = 0;
        int ret;

        if (ssl == NULL) {
            WB_NOTE("first peer message allocation failed");
            wb_fail = 1;
            break;
        }
        ssl->options.side = cases[i].side;
        ssl->options.clientState = cases[i].clientState;
        ssl->options.serverState = cases[i].serverState;
        ssl->msgsReceived.got_finished = cases[i].type == key_update;
        wolfSSL_SSLSetIOSend(ssl, wb_discard_send);
        msg[0] = cases[i].type;
    #if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_NO_TLS12)
        if (cases[i].dtls) {
            ssl->options.dtlsStateful = 1;
            ssl->options.downgrade = 1;
            ssl->options.minDowngrade = DTLSv1_2_MINOR;
            ssl->options.connectState = CLIENT_HELLO_SENT;
        }
        if (cases[i].type == hello_verify_request) {
            static const byte cookie[] = { DTLS_MAJOR, DTLSv1_2_MINOR, 1, 42 };
            size = sizeof(cookie);
            c32to24(size, msg + 1);
            c32to24(size, msg + DTLS_HANDSHAKE_HEADER_SZ - OPAQUE24_LEN);
            XMEMCPY(msg + idx, cookie, size);
        }
    #endif
        ret = DoTls13HandShakeMsgType(ssl, msg, &idx, cases[i].type, size,
            idx + size);
        if (ret != cases[i].expected ||
                ((ret == WC_NO_ERR_TRACE(OUT_OF_ORDER_E) ||
                  ret == WC_NO_ERR_TRACE(SANITY_MSG_E)) &&
                (ssl->alert_history.last_tx.level != alert_fatal ||
                 ssl->alert_history.last_tx.code != unexpected_message))) {
            printf("  [wb] first peer message row %u: result %d, alert %d\n",
                (unsigned)i, ret, ssl->alert_history.last_tx.code);
            wb_fail = 1;
        }
    #if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_NO_TLS12)
        if (cases[i].type == hello_verify_request &&
                (ssl->options.serverState != SERVER_HELLOVERIFYREQUEST_COMPLETE
                 || ssl->options.tls1_3 || ssl->arrays->cookieSz != 1 ||
                 ssl->arrays->cookie[0] != 42)) {
            WB_NOTE("DTLS first message did not retain the legacy cookie");
            wb_fail = 1;
        }
    #endif
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(dtlsCtx);
#ifndef WOLFSSL_NO_CLIENT_AUTH
    /* A new ClientHello is out of order after the handshake. A Finished
     * in the same state is dispatched for post-handshake authentication,
     * where an empty client certificate fails mandatory authentication. */
    for (i = 0; i < 2; ++i) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        byte msg[HANDSHAKE_HEADER_SZ] = { 0 };
        word32 idx = sizeof(msg);
        int ret;

        if (ssl == NULL) {
            wb_fail = 1;
            return;
        }
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->options.handShakeState = HANDSHAKE_DONE;
        ssl->options.clientState = i == 0 ? NULL_STATE : CLIENT_HELLO_COMPLETE;
        ssl->options.serverState = SERVER_FINISHED_COMPLETE;
        ssl->options.handShakeDone = 1;
        ssl->options.verifyNone = 0;
        ssl->options.verifyPeer = 1;
        ssl->options.failNoCert = 1;
        ssl->msgsReceived.got_certificate = 1;
        wolfSSL_SSLSetIOSend(ssl, wb_discard_send);
        msg[0] = i == 0 ? client_hello : finished;
        ret = DoTls13HandShakeMsgType(ssl, msg, &idx, msg[0], 0, sizeof(msg));
        if (ret != (i == 0 ? WC_NO_ERR_TRACE(OUT_OF_ORDER_E) :
                              WC_NO_ERR_TRACE(NO_PEER_CERT))) {
            printf("  [wb] post-handshake row %u returned %d\n",
                   (unsigned)i, ret);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
#endif
}
#else
static void wb_first_peer_message(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_CERTS) && !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    ((defined(HAVE_ED25519) && !defined(NO_ED25519_CLIENT_AUTH)) || \
     (defined(HAVE_ED448) && !defined(NO_ED448_CLIENT_AUTH)))
/* The TLS 1.2 EdDSA client-auth path needs the original handshake bytes.
 * Check who still owns them when processing a Hello ends early. */
static void wb_hello_transcript_cache(void)
{
    enum { NO_HASHES, EMPTY, CACHED };
    static const struct {
        byte type;
        byte minor;
        byte resuming;
        byte verifyPeer;
        byte cache;
        byte keep;
    } cases[] = {
        { server_hello, TLSv1_3_MINOR, 0, 1, CACHED, 0 },
        { server_hello, TLSv1_3_MINOR, 0, 1, EMPTY, 0 },
        { server_hello, TLSv1_3_MINOR, 0, 1, NO_HASHES, 0 },
        { client_hello, TLSv1_3_MINOR, 0, 1, CACHED, 0 },
        { client_hello, TLSv1_3_MINOR, 0, 1, EMPTY, 0 },
        { client_hello, TLSv1_3_MINOR, 0, 1, NO_HASHES, 0 },
    #ifndef WOLFSSL_NO_TLS12
        { server_hello, TLSv1_2_MINOR, 0, 1, CACHED, 1 },
        { server_hello, TLSv1_2_MINOR, 1, 1, CACHED, 0 },
        { client_hello, TLSv1_2_MINOR, 0, 1, CACHED, 1 },
        { client_hello, TLSv1_2_MINOR, 1, 1, CACHED, 0 },
        { client_hello, TLSv1_2_MINOR, 0, 0, CACHED, 0 },
    #endif
    #ifndef NO_OLD_TLS
        { server_hello, TLSv1_1_MINOR, 0, 1, CACHED, 0 },
        { client_hello, TLSv1_1_MINOR, 0, 1, CACHED, 0 },
    #endif
    #ifdef WOLFSSL_DTLS13
        { client_hello, DTLSv1_3_MINOR, 0, 1, CACHED, 1 },
    #endif
    };
    static const byte transcript[] = { client_hello, 0, 0, 0 };
    WOLFSSL_CTX* dtlsCtx = NULL;
    size_t i;

    if (wb_ctx_c == NULL)
        return;
#ifdef WOLFSSL_DTLS13
    dtlsCtx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
    if (dtlsCtx == NULL) {
        WB_NOTE("DTLS transcript context allocation failed");
        wb_fail = 1;
        return;
    }
#endif
    for (i = 0; i < XELEM_CNT(cases); i++) {
        WOLFSSL* ssl = wolfSSL_new(cases[i].minor == DTLSv1_3_MINOR ?
            dtlsCtx : wb_ctx_c);
        byte hello[DTLS_HANDSHAKE_HEADER_SZ] = { 0 };
        word32 idx = cases[i].minor == DTLSv1_3_MINOR ?
            DTLS_HANDSHAKE_HEADER_SZ : HANDSHAKE_HEADER_SZ;
        int ret;

        if (ssl == NULL || ssl->hsHashes == NULL) {
            WB_NOTE("Hello transcript allocation failed");
            wolfSSL_free(ssl);
            wb_fail = 1;
            break;
        }
        ssl->options.cacheMessages = 1;
        if (cases[i].cache == NO_HASHES)
            FreeHandshakeHashes(ssl);
        if (cases[i].cache == CACHED &&
                (HashRaw(ssl, transcript, sizeof(transcript)) != 0 ||
                 ssl->hsHashes->messages == NULL)) {
            WB_NOTE("Hello transcript was not cached");
            wolfSSL_free(ssl);
            wb_fail = 1;
            break;
        }
        ssl->options.side = cases[i].type == client_hello ?
            WOLFSSL_SERVER_END : WOLFSSL_CLIENT_END;
        ssl->options.resuming = cases[i].resuming;
        ssl->options.verifyPeer = cases[i].verifyPeer;
        ssl->version.minor = cases[i].minor;
#ifdef WOLFSSL_DTLS13
        ssl->options.dtlsStateful = 1;
#endif
        wolfSSL_SSLSetIOSend(ssl, wb_discard_send);
        /* Stop before version negotiation so the selected version and the
         * pre-existing transcript are the only inputs to cache cleanup. */
        hello[0] = cases[i].type;
        ret = DoTls13HandShakeMsgType(ssl, hello, &idx, hello[0], 0, idx);
        if (ret != WC_NO_ERR_TRACE(BUFFER_ERROR) ||
                ssl->options.cacheMessages != cases[i].keep
                || (ssl->hsHashes == NULL) != (cases[i].cache == NO_HASHES) ||
                (ssl->hsHashes != NULL &&
                 (ssl->hsHashes->messages != NULL) != cases[i].keep) ||
                (cases[i].keep && (ssl->hsHashes->length != sizeof(transcript)
                 || XMEMCMP(ssl->hsHashes->messages, transcript,
                            sizeof(transcript)) != 0))) {
            printf("  [wb] Hello transcript row %u: result %d, caching %d\n",
                (unsigned)i, ret, ssl->options.cacheMessages);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(dtlsCtx);
}
#else
static void wb_hello_transcript_cache(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(HAVE_CERTIFICATE_STATUS_REQUEST) \
    && !defined(NO_WOLFSSL_SERVER) && !defined(NO_CERTS)
#if defined(HAVE_MAX_FRAGMENT) && defined(BUILD_TLS_AES_128_GCM_SHA256) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA) && MAX_CERT_EXTENSIONS >= 3 && \
    MAX_CHAIN_DEPTH >= 3
#define WB_HAVE_INTERMEDIATE_STAPLE
enum { WB_STAPLE_FRAGMENT = 512, WB_STAPLE_PREFIX = 4 };

/* The disposable record fixture uses the same key and IV in each direction. */
static int wb_queued_staple_bytes(WOLFSSL* ssl, word32 offset,
    const byte* expected, word32 size)
{
    const byte* record = ssl->buffers.outputBuffer.buffer +
        ssl->buffers.outputBuffer.idx;
    byte plain[WB_STAPLE_FRAGMENT + MAX_MSG_EXTRA];
    word16 payload;

    if (ssl->buffers.outputBuffer.length < RECORD_HEADER_SZ)
        return 0;
    ato16(record + RECORD_HEADER_SZ - OPAQUE16_LEN, &payload);
    if (payload != WB_STAPLE_FRAGMENT + ENUM_LEN + ssl->specs.aead_mac_size ||
            ssl->buffers.outputBuffer.length != RECORD_HEADER_SZ +
                (word32)payload || offset + size > WB_STAPLE_FRAGMENT)
        return 0;
    return DecryptTls13(ssl, plain, record + RECORD_HEADER_SZ, payload,
                record, RECORD_HEADER_SZ) == 0 &&
        plain[WB_STAPLE_FRAGMENT] == handshake &&
        XMEMCMP(plain + offset, expected, size) == 0;
}

static void wb_resume_intermediate_staple(WOLFSSL* ssl,
    CertificateStatusRequest* csr, const byte* encoded, word32 encodedSz,
    int leafBoundary)
{
    WbChangeCipherIo io = { WOLFSSL_CBIO_ERR_WANT_WRITE, 0 };
    word32 caLen, leafEnd, start, remaining, records;
    word32 responseSz = csr->responses[0].length;
    DerBuffer* cached;
    int ret;

    ssl->options.side = WOLFSSL_SERVER_END;
    ssl->options.sendVerify = SEND_CERT;
    ssl->options.groupMessages = 0;
    ssl->options.cipherSuite0 = TLS13_BYTE;
    ssl->options.cipherSuite = TLS_AES_128_GCM_SHA256;
    if (wolfSSL_use_certificate_chain_file_format(ssl,
            "certs/intermediate/server-chain.der", WOLFSSL_FILETYPE_ASN1) !=
            WOLFSSL_SUCCESS || ssl->buffers.certChainCnt != 2 ||
            SetCipherSpecs(ssl) != 0 ||
            SetKeysSide(ssl, ENCRYPT_AND_DECRYPT_SIDE) != 0) {
        WB_NOTE("stapled intermediate certificate fixture setup failed");
        wb_fail = 1;
        return;
    }
    ssl->max_fragment = WB_STAPLE_FRAGMENT;
    wolfSSL_SSLSetIOSend(ssl, wb_change_cipher_send);
    wolfSSL_SetIOWriteCtx(ssl, &io);
    csr->responses[1] = csr->responses[0];
    csr->responses[0].length = 0;
    leafEnd = ssl->buffers.certificate->length + OPAQUE16_LEN;
    c24to32(ssl->buffers.certChain->buffer, &caLen);
    if (caLen < WB_STAPLE_FRAGMENT || encodedSz <= WB_STAPLE_PREFIX) {
        WB_NOTE("intermediate certificate is too short to span the fragment");
        wb_fail = 1;
        return;
    }
    if (leafBoundary) {
        /* Stop exactly after the empty leaf extensions. The next record
         * must start with the first issuer's three-byte length. */
        static const byte emptyExt[] = { 0, 0 };

        if (leafEnd <= WB_STAPLE_FRAGMENT) {
            WB_NOTE("leaf is too short to resume before its extensions");
            wb_fail = 1;
            return;
        }
        ssl->fragOffset = leafEnd - WB_STAPLE_FRAGMENT;
        if (SendTls13Certificate(ssl) != WC_NO_ERR_TRACE(WANT_WRITE) ||
                ssl->fragOffset != leafEnd ||
                !wb_queued_staple_bytes(ssl, WB_STAPLE_FRAGMENT - OPAQUE16_LEN,
                    emptyExt, sizeof(emptyExt))) {
            WB_NOTE("certificate fragment did not end at the leaf boundary");
            wb_fail = 1;
            return;
        }
        io.error = 0;
        ret = SendBuffered(ssl);
        io.error = WOLFSSL_CBIO_ERR_WANT_WRITE;
        if (ret != 0 ||
                SendTls13Certificate(ssl) != WC_NO_ERR_TRACE(WANT_WRITE) ||
                ssl->fragOffset != leafEnd + WB_STAPLE_FRAGMENT ||
                !wb_queued_staple_bytes(ssl, 0,
                    ssl->buffers.certChain->buffer, WB_STAPLE_FRAGMENT)) {
            WB_NOTE("resumed Certificate did not begin with the first issuer");
            wb_fail = 1;
        }
        return;
    }
    /* The next record ends four bytes inside the first intermediate's
     * status_request. Its extension must survive until the next record. */
    start = leafEnd + OPAQUE24_LEN + caLen + WB_STAPLE_PREFIX -
        WB_STAPLE_FRAGMENT;
    ssl->fragOffset = start;
    ret = SendTls13Certificate(ssl);
    cached = ssl->buffers.certExts[1];
    if (ret != WC_NO_ERR_TRACE(WANT_WRITE) || io.bytesSent != 0 ||
            ssl->fragOffset != start + WB_STAPLE_FRAGMENT || cached == NULL ||
            cached->length != encodedSz ||
            XMEMCMP(cached->buffer, encoded, encodedSz) != 0 ||
            !wb_queued_staple_bytes(ssl, WB_STAPLE_FRAGMENT - WB_STAPLE_PREFIX,
                encoded, WB_STAPLE_PREFIX)) {
        WB_NOTE("blocked intermediate lost its stapled response");
        wb_fail = 1;
        return;
    }
    /* The last certificate has an empty extension vector. The resumed
     * sender must finish the cached staple even with no fresh OCSP result. */
    remaining = leafEnd + ssl->buffers.certChain->length + encodedSz +
        OPAQUE16_LEN - start;
    records = (remaining + WB_STAPLE_FRAGMENT - 1) / WB_STAPLE_FRAGMENT;
    csr->responses[1].length = 0;
    io.error = 0;
    ret = SendBuffered(ssl);
    io.error = WOLFSSL_CBIO_ERR_WANT_WRITE;
    if (ret != 0 || SendTls13Certificate(ssl) != WC_NO_ERR_TRACE(WANT_WRITE) ||
            ssl->buffers.certExts[1] != NULL ||
            !wb_queued_staple_bytes(ssl, 0, encoded + WB_STAPLE_PREFIX,
                encodedSz - WB_STAPLE_PREFIX)) {
        WB_NOTE("resumed Certificate omitted the rest of the staple");
        wb_fail = 1;
        return;
    }
    csr->responses[1].length = responseSz;
    io.error = 0;
    if (SendBuffered(ssl) != 0 || SendTls13Certificate(ssl) != 0 ||
            ssl->buffers.certExts[1] != NULL || ssl->fragOffset != 0 ||
            ssl->options.serverState != SERVER_CERT_COMPLETE ||
            (word32)io.bytesSent != remaining + records *
                (RECORD_HEADER_SZ + ENUM_LEN + ssl->specs.aead_mac_size)) {
        WB_NOTE("intermediate staple was lost or repeated on resume");
        wb_fail = 1;
    }
}
#endif

static void wb_stapled_certificate_fragments(int leafBoundary)
{
    /* A status_request CertificateEntry extension with a two-byte response. */
    static const byte encoded[] = {
        0, 10, 0, TLSX_STATUS_REQUEST, 0, 6, WOLFSSL_CSR_OCSP, 0, 0, 2,
        0x30, 0
    };
    byte response[] = { 0x30, 0 };
    CertificateStatusRequest csr;
    DerBuffer* cached = NULL;
    TLSX ext;
    WOLFSSL* ssl;
    word16 size;
    int step;

    if (wb_ctx_c == NULL)
        return;
    ssl = wolfSSL_new(wb_ctx_c);
    if (ssl == NULL) {
        WB_NOTE("stapling fixture allocation failed");
        wb_fail = 1;
        return;
    }
    XMEMSET(&csr, 0, sizeof(csr));
    XMEMSET(&ext, 0, sizeof(ext));
    csr.ssl = ssl;
    csr.status_type = WOLFSSL_CSR_OCSP;
    csr.responses[0].buffer = response;
    csr.responses[0].length = sizeof(response);
    ext.type = TLSX_STATUS_REQUEST;
    ext.data = &csr;
    ext.next = ssl->extensions;
    ssl->extensions = &ext;
    for (step = 0; step < 4; step++) {
        int ret;

        /* First write, resume with cached bytes, start a new message with
         * no response, then resume with a newly available response. */
        ssl->fragOffset = (word32)(step % 2);
        csr.responses[0].length = step == 1 || step == 2 ? 0 : sizeof(response);
        size = OPAQUE16_LEN;
        ret = WriteCSRToBuffer(ssl, &cached, &size, 1);
        if (step == 2) {
            if (ret == OPAQUE16_LEN && size == OPAQUE16_LEN && cached == NULL)
                continue;
        }
        else if (ret == sizeof(encoded) && size == sizeof(encoded) &&
                cached != NULL && cached->length == sizeof(encoded) &&
                XMEMCMP(cached->buffer, encoded, sizeof(encoded)) == 0) {
            continue;
        }
        printf("  [wb] stapled certificate fragment %d: unexpected length %d\n",
            step, ret);
        wb_fail = 1;
        break;
    }
    FreeDer(&cached);
#ifdef WB_HAVE_INTERMEDIATE_STAPLE
    csr.responses[0].length = sizeof(response);
    wb_resume_intermediate_staple(ssl, &csr, encoded, sizeof(encoded),
        leafBoundary);
#else
    (void)leafBoundary;
#endif
    ssl->extensions = ext.next;
    wolfSSL_free(ssl);
}
#else
static void wb_stapled_certificate_fragments(int b) { (void)b; }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(HAVE_CERTIFICATE_STATUS_REQUEST) \
    && defined(WOLFSSL_POST_HANDSHAKE_AUTH) && !defined(NO_WOLFSSL_SERVER) \
    && !defined(NO_FILESYSTEM) && !defined(NO_RSA) && !defined(NO_CERTS)
static int wb_ocsp_want_read(void* ctx, const char* url, int urlSz,
    unsigned char* req, int reqSz, unsigned char** resp)
{
    int* calls = (int*)ctx;

    if (url == NULL || urlSz <= 0 || req == NULL || reqSz <= 0) {
        WB_NOTE("OCSP callback received an empty request");
        wb_fail = 1;
    }
    ++*calls;
    *resp = NULL;
    return WOLFSSL_CBIO_ERR_WANT_READ;
}

static void wb_client_stapling_requests(void)
{
    const char* noUrl = "certs/client-cert.der";
    const char* withUrl = "certs/ocsp/server1-cert.der";
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    WOLFSSL* ssl = NULL;
    CertificateStatusRequest* csr;
    TLSX* ext;
    int calls = 0;
    int i;

    if (ctx == NULL || wolfSSL_CTX_use_certificate_file(ctx, noUrl,
            WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS ||
            (ssl = wolfSSL_new(ctx)) == NULL ||
            wolfSSL_EnableOCSPStapling(ssl) != WOLFSSL_SUCCESS ||
            wolfSSL_SetOCSP_Cb(ssl, wb_ocsp_want_read, NULL, &calls) !=
                WOLFSSL_SUCCESS ||
            wolfSSL_UseOCSPStapling(ssl, WOLFSSL_CSR_OCSP, 0) !=
                WOLFSSL_SUCCESS ||
            (ext = TLSX_Find(ssl->extensions, TLSX_STATUS_REQUEST)) == NULL ||
            ext->data == NULL) {
        WB_NOTE("client OCSP request setup failed");
        wb_fail = 1;
        goto out;
    }
    csr = (CertificateStatusRequest*)ext->data;
    for (i = 0; i < 5; i++) {
        int ret;

        /* The server appends requests for the chain. A PHA client reuses
         * its original leaf slot even after a responder blocks. */
        ssl->options.side = i == 4 ? WOLFSSL_SERVER_END : WOLFSSL_CLIENT_END;
        ssl->options.handShakeDone = (i != 0);
        if (i != 0 && wolfSSL_use_certificate_file(ssl,
                i == 2 ? withUrl : noUrl, WOLFSSL_FILETYPE_ASN1) !=
                WOLFSSL_SUCCESS) {
            WB_NOTE("selecting a certificate for OCSP failed");
            wb_fail = 1;
            break;
        }
        ret = SetupOcspResp(ssl);
        if (ret != (i == 2 ? OCSP_WANT_READ : 0) || calls != (i >= 2) ||
                csr->requests != (i == 4 ? 2 : 1) ||
                csr->request.ocsp[0].serial == NULL ||
                csr->responses[0].buffer != NULL) {
            printf("  [wb] client OCSP round %d: result %d, lookups %d, "
                "requests %d\n", i, ret, calls, (int)csr->requests);
            wb_fail = 1;
            break;
        }
    }
out:
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
}
#else
static void wb_client_stapling_requests(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_CERTS) && \
    (defined(WB_HAVE_P256) || defined(HAVE_ED25519) || defined(HAVE_ED448) || \
     (!defined(NO_RSA) && defined(WC_RSA_PSS) && !defined(NO_SHA256)))
static void wb_certificate_verify_peer_key(void)
{
    static const struct {
        int keyType;
        byte scheme[2];
    } schemes[] = {
    #ifdef WB_HAVE_P256
        { DYNAMIC_TYPE_ECC, { sha256_mac, ecc_dsa_sa_algo } },
    #ifdef WOLFSSL_SHA384
        { DYNAMIC_TYPE_ECC, { sha384_mac, ecc_dsa_sa_algo } },
    #endif
    #endif
    #ifdef HAVE_ED25519
        { DYNAMIC_TYPE_ED25519, { NEW_SA_MAJOR, ED25519_SA_MINOR } },
    #endif
    #ifdef HAVE_ED448
        { DYNAMIC_TYPE_ED448, { NEW_SA_MAJOR, ED448_SA_MINOR } },
    #endif
    #if !defined(NO_RSA) && defined(WC_RSA_PSS) && !defined(NO_SHA256)
        { DYNAMIC_TYPE_RSA, { NEW_SA_MAJOR, RSA_PSS_RSAE_SHA256_MINOR } },
        { DYNAMIC_TYPE_RSA, { NEW_SA_MAJOR, RSA_PSS_PSS_SHA256_MINOR } },
    #endif
    };
    enum { MISSING, ALLOCATED, SELECTED, EXTRA_RSA_ALLOCATED,
           EXTRA_RSA_PRESENT };
    size_t i;
    int state;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < XELEM_CNT(schemes); i++) {
        int last = SELECTED;
    #if !defined(NO_RSA) && defined(WC_RSA_PSS)
        if (schemes[i].keyType != DYNAMIC_TYPE_RSA)
            last = EXTRA_RSA_PRESENT;
    #endif
        for (state = MISSING; state <= last; state++) {
            WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
            Suites suites;
            Suites* savedSuites;
            byte verify[] = { 0, 0, 0, 1, 0 };
            word32 idx = 0;
            void* key = NULL;
            int present = (state != ALLOCATED);
            int expected = state >= SELECTED ? HASH_TYPE_E : SIG_VERIFY_E;
            int ret;

            if (ssl == NULL || (state != MISSING &&
                    AllocKey(ssl, schemes[i].keyType, &key) != 0)) {
                wolfSSL_free(ssl);
                WB_NOTE("CertificateVerify peer key allocation failed");
                wb_fail = 1;
                return;
            }
            switch (schemes[i].keyType) {
            #ifdef WB_HAVE_P256
                case DYNAMIC_TYPE_ECC:
                    ssl->peerEccDsaKey = (ecc_key*)key;
                    ssl->peerEccDsaKeyPresent = (byte)present;
                    if (key != NULL && wc_ecc_set_curve(ssl->peerEccDsaKey,
                            0, ECC_SECP256R1) != 0) {
                        wolfSSL_free(ssl);
                        WB_NOTE("CertificateVerify peer curve setup failed");
                        wb_fail = 1;
                        return;
                    }
                    /* A P-256 key cannot verify ecdsa_secp384r1_sha384. */
                    if (schemes[i].scheme[0] == sha384_mac)
                        expected = SIG_VERIFY_E;
                    break;
            #endif
            #ifdef HAVE_ED25519
                case DYNAMIC_TYPE_ED25519:
                    ssl->peerEd25519Key = (ed25519_key*)key;
                    ssl->peerEd25519KeyPresent = (byte)present;
                    break;
            #endif
            #ifdef HAVE_ED448
                case DYNAMIC_TYPE_ED448:
                    ssl->peerEd448Key = (ed448_key*)key;
                    ssl->peerEd448KeyPresent = (byte)present;
                    break;
            #endif
            #if !defined(NO_RSA) && defined(WC_RSA_PSS) && !defined(NO_SHA256)
                case DYNAMIC_TYPE_RSA:
                    ssl->peerRsaKey = (RsaKey*)key;
                    ssl->peerRsaKeyPresent = (byte)present;
                    ssl->peerRsaPss = schemes[i].scheme[1] ==
                        RSA_PSS_PSS_SHA256_MINOR;
                    break;
            #endif
            }
        #if !defined(NO_RSA) && defined(WC_RSA_PSS)
            /* An available RSA key does not change the selected scheme. */
            if (state >= EXTRA_RSA_ALLOCATED) {
                void* rsaKey = NULL;
                if (AllocKey(ssl, DYNAMIC_TYPE_RSA, &rsaKey) != 0) {
                    wolfSSL_free(ssl);
                    WB_NOTE("CertificateVerify extra RSA key allocation failed");
                    wb_fail = 1;
                    return;
                }
                ssl->peerRsaKey = (RsaKey*)rsaKey;
                ssl->peerRsaKeyPresent = (state == EXTRA_RSA_PRESENT);
            }
        #endif
            XMEMSET(&suites, 0, sizeof(suites));
            XMEMCPY(suites.hashSigAlgo, schemes[i].scheme, 2);
            suites.hashSigAlgoSz = 2;
            savedSuites = ssl->suites;
            ssl->suites = &suites;
            XMEMCPY(verify, schemes[i].scheme, 2);
            /* A fully selected key proceeds to the transcript step. Leave
             * its hash unset so that no test key signs or verifies data. */
            ssl->specs.mac_algorithm = no_mac;
            wolfSSL_SSLSetIOSend(ssl, wb_discard_send);
            ret = DoTls13CertificateVerify(ssl, verify, &idx, sizeof(verify));
            ssl->suites = savedSuites;
            if (ret != expected || idx != 0 || ssl->options.peerAuthGood) {
                printf("  [wb] CertificateVerify scheme %02x%02x, key state "
                    "%d: got %d, expected %d\n", verify[0], verify[1], state,
                    ret, expected);
                wb_fail = 1;
            }
            wolfSSL_free(ssl);
        }
    }
}
#else
static void wb_certificate_verify_peer_key(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    defined(WOLFSSL_POST_HANDSHAKE_AUTH)
static void wb_finished_client_auth(void)
{
    /* A short body reaches BUFFER_E only after the authentication checks. */
    static const struct {
        byte afterHandshake;
        byte deferred;
        byte resuming;
        byte peerCert;
        byte peerVerify;
        int expected;
    } cases[] = {
        { 0, 0, 0, 1, 1, WC_NO_ERR_TRACE(BUFFER_E) },
        { 0, 0, 0, 0, 1, WC_NO_ERR_TRACE(NO_PEER_CERT) },
        { 0, 0, 0, 1, 0, WC_NO_ERR_TRACE(NO_PEER_CERT) },
        { 0, 1, 0, 1, 0, WC_NO_ERR_TRACE(BUFFER_E) },
        { 1, 1, 0, 1, 0, WC_NO_ERR_TRACE(NO_PEER_CERT) },
        { 0, 0, 1, 0, 0, WC_NO_ERR_TRACE(BUFFER_E) },
        { 1, 0, 1, 0, 0, WC_NO_ERR_TRACE(NO_PEER_CERT) },
        { 1, 1, 1, 1, 1, WC_NO_ERR_TRACE(BUFFER_E) },
    };
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < XELEM_CNT(cases); i++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        byte input = 0;
        word32 idx = 0;
        int ret;

        if (ssl == NULL) {
            WB_NOTE("Finished client authentication fixture allocation failed");
            wb_fail = 1;
            return;
        }
        ssl->options.side = WOLFSSL_SERVER_END;
        wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER |
            WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        wolfSSL_SSLSetIOSend(ssl, wb_discard_send);
        ssl->options.handShakeDone = cases[i].afterHandshake;
        ssl->options.verifyPostHandshake = cases[i].deferred;
        ssl->options.resuming = cases[i].resuming;
        ssl->options.havePeerCert = cases[i].peerCert;
        ssl->options.havePeerVerify = cases[i].peerVerify;
        ret = DoTls13Finished(ssl, &input, &idx, sizeof(input), 0, 0);
        if (ret != cases[i].expected || idx != 0) {
            printf("  [wb] Finished client authentication row %u: got %d, "
                "expected %d\n", (unsigned)i, ret, cases[i].expected);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}
#else
static void wb_finished_client_auth(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(WOLFSSL_CERT_WITH_EXTERN_PSK) && \
    !defined(NO_PSK) && !defined(NO_CERTS)
static void wb_external_psk_server_auth(void)
{
    static const struct {
        byte psk;
        byte certWithPsk;
        byte requireCert;
        byte peerCert;
        byte peerVerify;
        int verifyResult;
        int finishedResult;
    } cases[] = {
        { 1, 1, 1, 1, 1, 0, WC_NO_ERR_TRACE(BUFFER_E) },
        { 1, 1, 1, 0, 1, 0, WC_NO_ERR_TRACE(NO_PEER_CERT) },
        { 1, 1, 1, 1, 0, 0, WC_NO_ERR_TRACE(NO_PEER_CERT) },
        { 1, 1, 0, 1, 0, 0, WC_NO_ERR_TRACE(BUFFER_E) },
        { 1, 0, 1, 1, 0,
          WC_NO_ERR_TRACE(SANITY_MSG_E),
          WC_NO_ERR_TRACE(BUFFER_E) },
        { 0, 0, 1, 1, 0, 0, WC_NO_ERR_TRACE(BUFFER_E) }
    };
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < XELEM_CNT(cases); i++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        byte input = 0;
        word32 idx = 0;
        int verify, fin;

        if (ssl == NULL || (cases[i].certWithPsk &&
                TLSX_CertWithExternPsk_Use(ssl) != 0)) {
            WB_NOTE("external PSK client allocation failed");
            wb_fail = 1;
            wolfSSL_free(ssl);
            return;
        }
        ssl->options.serverState = SERVER_CERT_COMPLETE;
        ssl->options.pskNegotiated = cases[i].psk;
        ssl->options.certWithExternPsk = cases[i].certWithPsk;
        ssl->options.failNoCert = cases[i].requireCert;
        wolfSSL_SSLSetIOSend(ssl, wb_discard_send);
        verify = SanityCheckTls13MsgReceived(ssl, certificate_verify);
        /* Finished checks the certificate and proof of possession before
         * checking the length of its verify_data. */
        ssl->options.havePeerCert = cases[i].peerCert;
        ssl->options.havePeerVerify = cases[i].peerVerify;
        fin = DoTls13Finished(ssl, &input, &idx, sizeof(input), 0, NO_SNIFF);
        if (verify != cases[i].verifyResult || fin != cases[i].finishedResult ||
                idx != 0) {
            printf("  [wb] external PSK authentication row %u: "
                "CertificateVerify %d, Finished %d\n",
                (unsigned)i, verify, fin);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}
#else
static void wb_external_psk_server_auth(void) { }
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
        { 1, SSLv3_MAJOR, TLSv1_2_MINOR, 1, WC_NO_ERR_TRACE(MEMORY_E) },
        { 0, SSLv3_MAJOR, TLSv1_2_MINOR, 0, WC_NO_ERR_TRACE(MEMORY_E) },
        { 1, 0,          TLSv1_2_MINOR, 0, WC_NO_ERR_TRACE(MEMORY_E) },
        { 1, SSLv3_MAJOR, TLSv1_3_MINOR, 0, WC_NO_ERR_TRACE(MEMORY_E) },
        { 1, DTLS_MAJOR,  TLSv1_3_MINOR, 0, WC_NO_ERR_TRACE(VERSION_ERROR) },
        { 1, DTLS_MAJOR,  TLSv1_2_MINOR, 0, WC_NO_ERR_TRACE(VERSION_ERROR) },
        { 1, SSLv3_MAJOR, TLSv1_3_MINOR + 1, 0, WC_NO_ERR_TRACE(VERSION_ERROR) }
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
        { 0, SSLv3_MAJOR, TLSv1_1_MINOR, TLSv1_MINOR,   1,
          WC_NO_ERR_TRACE(MEMORY_E) },
        { 0, SSLv3_MAJOR, TLSv1_1_MINOR, TLSv1_2_MINOR, 0,
          WC_NO_ERR_TRACE(VERSION_ERROR) },
        { 0, SSLv3_MAJOR, TLSv1_3_MINOR, TLSv1_2_MINOR, 0,
          WC_NO_ERR_TRACE(VERSION_ERROR) },
        { 0, SSLv3_MAJOR, TLSv1_2_MINOR, TLSv1_2_MINOR, 0,
          WC_NO_ERR_TRACE(BUFFER_ERROR) },
#ifdef WOLFSSL_DTLS13
        { 1, DTLS_MAJOR, DTLS_MINOR, DTLSv1_2_MINOR, 0,
          WC_NO_ERR_TRACE(VERSION_ERROR) },
        { 1, DTLS_MAJOR, DTLS_MINOR, DTLS_MINOR,     1,
          WC_NO_ERR_TRACE(MEMORY_E) },
        { 1, DTLS_MAJOR, DTLSv1_2_MINOR, DTLS_MINOR, 0,
          WC_NO_ERR_TRACE(BUFFER_ERROR) },
        { 1, SSLv3_MAJOR, DTLS_MINOR, DTLS_MINOR,    0,
          WC_NO_ERR_TRACE(VERSION_ERROR) },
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
/* Cookie data: the hash and the issue time */
#define WB_HRR_COOKIE_DATA_SZ (WC_SHA256_DIGEST_SIZE + OPAQUE32_LEN)

static void wb_hrr_cookie_hmac_errors(void)
{
    static const struct {
        int useSecondary;
        int failAt;
        int wrongMac;
        int expected;
    } cases[] = {
        { 0, 0, 0, WB_HRR_COOKIE_DATA_SZ },
        { 0, 0, 1, WC_NO_ERR_TRACE(HRR_COOKIE_ERROR) },
        { 0, 1, 0, WC_NO_ERR_TRACE(MEMORY_E) },
#ifdef WOLFSSL_DTLS13
        { 1, 0, 0, WB_HRR_COOKIE_DATA_SZ },
        { 1, 0, 1, WC_NO_ERR_TRACE(HRR_COOKIE_ERROR) },
        { 1, 2, 0, WC_NO_ERR_TRACE(MEMORY_E) }
#endif
    };
    byte primary[32] = { 0x11 };
    byte secondary[32] = { 0x22 };
    byte cookie[WB_HRR_COOKIE_DATA_SZ + WC_SHA256_DIGEST_SIZE] = { 0x33 };
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    c32toa(CookieTime(), cookie + WC_SHA256_DIGEST_SIZE);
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
                ret = wc_HmacUpdate(&hmac, cookie, WB_HRR_COOKIE_DATA_SZ);
            if (ret == 0)
                ret = wc_HmacFinal(&hmac, cookie + WB_HRR_COOKIE_DATA_SZ);
            wc_HmacFree(&hmac);
        }
        if (ret == 0) {
            if (cases[i].wrongMac)
                cookie[WB_HRR_COOKIE_DATA_SZ] ^= 1;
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
            ret = wolfssl_local_TlsCheckCookie(ssl, cookie, sizeof(cookie));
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
    if (identity == NULL || XSTRCMP(identity, "whitebox") != 0)
        return 0;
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
          1, 0, WC_NO_ERR_TRACE(PSK_KEY_ERROR) },
        { cipher, (unsigned int)WC_NO_ERR_TRACE(USE_HW_PSK),
          TLS_AES_128_GCM_SHA256, 1, 1, 0 }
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
        if (cases[i].expected == WC_NO_ERR_TRACE(PSK_KEY_ERROR)) {
            ret = FindPsk(ssl, &psk, suite, &found);
            if (ret != 0 || found != WC_NO_ERR_TRACE(PSK_KEY_ERROR)) {
                WB_NOTE("server PSK negotiation did not propagate key error");
                wb_fail = 1;
            }
        }
    }
    /* A callback accepting one suite must match both bytes. In the
     * prioritize-PSK modes the configured suite list decides the match. */
    if (wolfSSL_set_cipher_list(ssl, cipher) != WOLFSSL_SUCCESS) {
        WB_NOTE("server PSK cipher list setup failed");
        wb_fail = 1;
    }
    else {
        byte offers[][SUITE_LEN] = {
            { TLS13_BYTE, TLS_AES_128_GCM_SHA256 },
            { ECC_BYTE,   TLS_AES_128_GCM_SHA256 },
            { TLS13_BYTE, TLS_AES_256_GCM_SHA384 }
        };
        wb_server_psk_suite = cipher;
        wb_server_psk_size = 32;
        for (i = 0; i < XELEM_CNT(offers); i++) {
            int err = 0;
            int found = FindPsk(ssl, &psk, offers[i], &err);
            int expected = (i == 0);

            if (FindSuiteSSL(ssl, offers[i]) != expected) {
                WB_NOTE("server PSK cipher list matched the wrong suite");
                wb_fail = 1;
            }
#if defined(WOLFSSL_PSK_ONE_ID) || defined(WOLFSSL_PRIORITIZE_PSK)
            expected = 1;
#endif
            if (found != expected || err != 0) {
                WB_NOTE("server PSK callback matched the wrong suite");
                wb_fail = 1;
            }
        }
    }
    wolfSSL_free(ssl);
}
#else
static void wb_server_psk_extension(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_WOLFSSL_SERVER) && \
    defined(WOLFSSL_CERT_WITH_EXTERN_PSK) && !defined(NO_PSK) && \
    !defined(WOLFSSL_PSK_ONE_ID) && !defined(NO_CERTS) && \
    defined(HAVE_SUPPORTED_CURVES) && defined(WOLFSSL_EARLY_DATA) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256)
static void wb_external_psk_modes(void)
{
    /* SHA-256 external binder for 32 bytes of 0xcd and the truncated
     * transcript 01 00 00 00, independent of the selected identity's index. */
    static const byte binder[] = {
        0xac, 0x0f, 0xd9, 0xe5, 0x84, 0x02, 0x1e, 0xb6,
        0x8a, 0xfa, 0xdb, 0x17, 0x70, 0x18, 0x3a, 0xe2,
        0xd9, 0x9a, 0xa0, 0x5d, 0xcc, 0x4d, 0x26, 0x84,
        0xf5, 0x27, 0x68, 0x5f, 0xe7, 0xd0, 0x22, 0xca
    };
    static const byte id[] = "whitebox", other[] = "unknown";
    static const struct {
        byte second;
        byte mode;
        byte share;
        byte sigAlgsLen;
        int sigSelections;
        int result;
        byte alternate;
    } cases[] = {
        { 0, PSK_DHE_KE, 1, 2, 1, 0, 0 },
        { 1, PSK_DHE_KE, 1, 2, 1, 0, 0 },
        { 0, PSK_KE,     1, 2, 0, WC_NO_ERR_TRACE(PSK_KEY_ERROR), 0 },
        { 0, PSK_DHE_KE, 0, 2, 1, WC_NO_ERR_TRACE(EXT_MISSING), 0 },
        { 0, PSK_DHE_KE, 1, 0, 0, WC_NO_ERR_TRACE(MISSING_HANDSHAKE_DATA), 0 },
#ifdef WB_PSK_LOOKUP
        { 0, PSK_DHE_KE, 1, 2, 0, WC_NO_ERR_TRACE(PSK_KEY_ERROR), 1 },
        { 0, PSK_DHE_KE, 1, 2, 0, WC_NO_ERR_TRACE(PSK_KEY_ERROR), 2 }
#endif
    };
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < XELEM_CNT(cases); i++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        PreSharedKey *psk = NULL, *unknown = NULL;
#ifdef WB_PSK_LOOKUP
        TLSX view;
        PreSharedKey alternate;
#endif
        TLSX* early;
        Suites suites;
        byte hello[HANDSHAKE_HEADER_SZ + OPAQUE16_LEN +
                   2 * (OPAQUE8_LEN + sizeof(binder))] = { client_hello };
        word16 binderSz = 0;
        int used = 0;
        int ret;

        if (ssl == NULL || wolfSSL_set_cipher_list(ssl,
                "TLS13-AES128-GCM-SHA256") != WOLFSSL_SUCCESS ||
                (cases[i].second && TLSX_PreSharedKey_Use(&ssl->extensions,
                 other, sizeof(other) - 1, 0, sha256_mac, TLS13_BYTE,
                 TLS_AES_128_GCM_SHA256, 0, &unknown, ssl->heap) != 0) ||
                TLSX_PreSharedKey_Use(&ssl->extensions, id, sizeof(id) - 1, 0,
                    sha256_mac, TLS13_BYTE, TLS_AES_128_GCM_SHA256, 0, &psk,
                    ssl->heap) != 0 ||
                TLSX_PskKeyModes_Use(ssl, 1 << cases[i].mode) != 0 ||
                (cases[i].share && TLSX_KeyShare_Empty(ssl) != 0) ||
                TLSX_CertWithExternPsk_Use(ssl) != 0 ||
                TLSX_EarlyData_Use(ssl, 64, 0) != 0) {
            WB_NOTE("external PSK mode setup failed");
            wolfSSL_free(ssl);
            wb_fail = 1;
            return;
        }
        early = TLSX_Find(ssl->extensions, TLSX_EARLY_DATA);
        XMEMCPY(psk->binder, binder, sizeof(binder));
#ifdef HAVE_SESSION_TICKET
        psk->decryptRet = PSK_DECRYPT_FAIL;
        if (unknown != NULL)
            unknown->decryptRet = PSK_DECRYPT_FAIL;
#endif
        XMEMSET(&suites, 0, sizeof(suites));
        suites.suites[0] = TLS13_BYTE;
        suites.suites[1] = TLS_AES_128_GCM_SHA256;
        suites.suiteSz = SUITE_LEN;
        suites.hashSigAlgo[0] = NEW_SA_MAJOR;
        suites.hashSigAlgo[1] = RSA_PSS_RSAE_SHA256_MINOR;
        suites.hashSigAlgoSz = cases[i].sigAlgsLen;
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->earlyData = expecting_early_data;
        ssl->options.maxEarlyDataSz = 64;
        wb_server_psk_suite = "TLS13-AES128-GCM-SHA256";
        wb_server_psk_size = sizeof(binder);
        wolfSSL_set_psk_server_tls13_callback(ssl, wb_select_server_psk);
        wb_pick_sig_ssl = ssl;
        wb_pick_sig_calls = 0;
        ret = TLSX_PreSharedKey_WriteBinders(unknown != NULL ? unknown : psk,
            hello + HANDSHAKE_HEADER_SZ, client_hello, &binderSz);
#ifdef WB_PSK_LOOKUP
        if (cases[i].alternate) {
            /* The chosen entry disappeared or became a resumption ticket.
             * Neither is a valid certificate-backed external identity. */
            XMEMSET(&view, 0, sizeof(view));
            XMEMSET(&alternate, 0, sizeof(alternate));
            alternate.chosen = cases[i].alternate == 2;
            alternate.resumption = alternate.chosen;
            view.type = TLSX_PRE_SHARED_KEY;
            view.data = &alternate;
            wb_psk_view = &view;
            wb_selected_psk = psk;
        }
#endif
        if (ret == 0) {
            ret = CheckPreSharedKeys(ssl, hello + HANDSHAKE_HEADER_SZ,
                binderSz, &suites, &used);
        }
#ifdef WB_PSK_LOOKUP
        if (wb_selected_psk != NULL) {
            WB_NOTE("missing post-selection PSK lookup");
            wb_selected_psk = NULL;
            wb_fail = 1;
        }
        wb_psk_view = NULL;
#endif
        wb_pick_sig_ssl = NULL;
        if (ret != cases[i].result || used != (cases[i].result == 0 ? 2 : 1) ||
                !psk->chosen || (unknown != NULL && unknown->chosen) ||
                wb_pick_sig_calls != cases[i].sigSelections ||
                early == NULL || early->resp || ssl->keys.encryptionOn ||
                (cases[i].result == 0 && (ssl->earlyData != no_early_data ||
                 ssl->options.sendVerify != SEND_CERT))) {
            printf("  [wb] external PSK row %u: result %d, PSK %d, signature "
                "selections %d\n", (unsigned)i, ret, used, wb_pick_sig_calls);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}
#else
static void wb_external_psk_modes(void) { }
#endif

#ifdef WB_TICKET_BINDINGS
static void wb_init_ticket(InternalTicket* ticket, WOLFSSL* ssl)
{
#ifdef WOLFSSL_32BIT_MILLI_TIME
    word32 now = TimeNowInMilliseconds();
#else
    sword64 now = TimeNowInMilliseconds();
#endif

    XMEMSET(ticket, 0, sizeof(*ticket));
    ticket->pv = ssl->version;
    ticket->suite[0] = TLS13_BYTE;
    ticket->suite[1] = TLS_AES_128_GCM_SHA256;
    c16toa(WOLFSSL_ECC_SECP256R1, ticket->namedGroup);
#ifdef WOLFSSL_32BIT_MILLI_TIME
    c32toa(now, ticket->timestamp);
#else
    c32toa((word32)(now >> 32), ticket->timestamp);
    c32toa((word32)now, ticket->timestamp + OPAQUE32_LEN);
#endif
}

#ifdef WB_TICKET_EARLY_DATA
/* Only the first eligible PSK may supply 0-RTT keys. Losing the cache
 * entry at eviction also declines 0-RTT while allowing resumption. */
static void wb_ticket_early_data(const byte* binder)
{
    enum { ELIGIBLE, DISABLED, ZERO_LIMIT, SECOND_ID, CACHE_MISS, CACHE_LOST,
        DHE_SHARE, MISSING_SHARE, REQUIRE_DHE,
#ifdef WOLFSSL_CERT_WITH_EXTERN_PSK
        RESUME_WITH_CERT,
#endif
        CASE_COUNT };
    int state;

    for (state = ELIGIBLE; state < CASE_COUNT; state++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        WOLFSSL_SESSION* cached = wolfSSL_SESSION_new();
        InternalTicket ticket;
        PreSharedKey psk, unknown;
        TLSX keys, modes, early, share, *saved;
#ifdef WOLFSSL_CERT_WITH_EXTERN_PSK
        TLSX certWithPsk;
#endif
        KeyShareEntry keyShare;
        Suites suites;
        byte id[] = "ticket", otherId[] = "unknown";
        byte hello[HANDSHAKE_HEADER_SZ + OPAQUE16_LEN +
                   2 * (OPAQUE8_LEN + WC_SHA256_DIGEST_SIZE)] = {
            client_hello
        };
        word16 binderSz = 0;
        int acceptEarly = (state == ELIGIBLE || state == DHE_SHARE ||
                           state == MISSING_SHARE);
        int rejectTicket = 0;
        int used = 0;
        int ret;

        if (ssl == NULL || cached == NULL || wolfSSL_set_cipher_list(ssl,
                "TLS13-AES128-GCM-SHA256") != WOLFSSL_SUCCESS) {
            WB_NOTE("0-RTT ticket setup failed");
            wolfSSL_SESSION_free(cached);
            wolfSSL_free(ssl);
            wb_fail = 1;
            return;
        }
        wb_init_ticket(&ticket, ssl);
        c32toa(state == ZERO_LIMIT ? 0 : 64, ticket.maxEarlyDataSz);
        XMEMSET(&psk, 0, sizeof(psk));
        psk.identity = id;
        psk.identityLen = sizeof(id) - 1;
        psk.it = &ticket;
        psk.sess = state == CACHE_MISS ? NULL : cached;
        psk.resumption = 1;
        psk.decryptRet = PSK_DECRYPT_OK;
        psk.binderLen = WC_SHA256_DIGEST_SIZE;
        XMEMCPY(psk.binder, binder, psk.binderLen);
        XMEMSET(&unknown, 0, sizeof(unknown));
        unknown.identity = otherId;
        unknown.identityLen = sizeof(otherId) - 1;
        unknown.decryptRet = PSK_DECRYPT_FAIL;
        unknown.binderLen = WC_SHA256_DIGEST_SIZE;
        unknown.next = &psk;
        XMEMSET(&keys, 0, sizeof(keys));
        XMEMSET(&modes, 0, sizeof(modes));
        XMEMSET(&early, 0, sizeof(early));
        keys.type = TLSX_PRE_SHARED_KEY;
        keys.data = state == SECOND_ID ? &unknown : &psk;
        keys.next = &modes;
        modes.type = TLSX_PSK_KEY_EXCHANGE_MODES;
        modes.val = 1 << PSK_KE;
        modes.next = &early;
        early.type = TLSX_EARLY_DATA;
#ifdef WOLFSSL_CERT_WITH_EXTERN_PSK
        /* Certificate authentication with an external PSK cannot be
         * combined with a resumption identity, even with a valid binder. */
        if (state == RESUME_WITH_CERT) {
            XMEMSET(&certWithPsk, 0, sizeof(certWithPsk));
            certWithPsk.type = TLSX_CERT_WITH_EXTERN_PSK;
            early.next = &certWithPsk;
            rejectTicket = 1;
        }
#endif
        if (state >= DHE_SHARE)
            modes.val |= 1 << PSK_DHE_KE;
        if (state == DHE_SHARE) {
            XMEMSET(&share, 0, sizeof(share));
            XMEMSET(&keyShare, 0, sizeof(keyShare));
            keyShare.group = WOLFSSL_ECC_SECP256R1;
            share.type = TLSX_KEY_SHARE;
            share.data = &keyShare;
            early.next = &share;
        }
        XMEMSET(&suites, 0, sizeof(suites));
        XMEMCPY(suites.suites, ticket.suite, SUITE_LEN);
        suites.suiteSz = SUITE_LEN;
        saved = ssl->extensions;
        ssl->extensions = &keys;
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->earlyData = (state == DISABLED || state == REQUIRE_DHE) ?
            no_early_data : expecting_early_data;
        ssl->options.onlyPskDheKe = (state == REQUIRE_DHE);
        wb_evict_session = ssl->session;
        wb_evict_calls = 0;
        wb_evict_result = (state != CACHE_LOST);
        ret = TLSX_PreSharedKey_WriteBinders((PreSharedKey*)keys.data,
            hello + HANDSHAKE_HEADER_SZ, client_hello, &binderSz);
        if (ret == 0) {
            ret = CheckPreSharedKeys(ssl, hello + HANDSHAKE_HEADER_SZ,
                binderSz, &suites, &used);
        }
        wb_evict_session = NULL;
        ssl->extensions = saved;
        /* A resumption ticket with cert_with_extern_psk is rejected
         * before selection. REQUIRE_DHE fails after selection. */
        if (ret != (rejectTicket || state == REQUIRE_DHE ?
                    WC_NO_ERR_TRACE(PSK_KEY_ERROR) : 0) ||
                used != (rejectTicket ? 0 : (state == DHE_SHARE ? 2 : 1)) ||
                psk.chosen != !rejectTicket || unknown.chosen ||
                wb_evict_calls != (acceptEarly || state == CACHE_LOST) ||
                early.resp != acceptEarly ||
                ssl->keys.encryptionOn != acceptEarly ||
                (ssl->earlyData == process_early_data) != acceptEarly ||
                (state == DHE_SHARE && ssl->namedGroup != keyShare.group)) {
            printf("  [wb] ticket early data row %d: result %d, PSK %d, "
                "evictions %d, accepted %d\n", state, ret, used, wb_evict_calls,
                (int)early.resp);
            wb_fail = 1;
        }
        wolfSSL_SESSION_free(cached);
        wolfSSL_free(ssl);
    }
}
#endif

static int wb_ticket_releases;

static void wb_ticket_release(const WOLFSSL* ssl, const WOLFSSL_SESSION* sess,
    psk_sess_free_cb_ctx* ctx)
{
    if (sess != ssl->session || ctx->row != 1)
        wb_fail = 1;
    wb_ticket_releases++;
}

static void wb_ticket_bindings(void)
{
    enum { SHORT_BINDER, WRONG_BINDER, VALID_BINDER, SNI_MISMATCH,
        ALPN_MISMATCH, SNI_HASH_ERROR, ALPN_HASH_ERROR, DECRYPT_FAILED,
        CERT_WITH_TICKET };
    static const struct {
        int state;
        int cacheRef;
        int expected;
    } cases[] = {
        { SHORT_BINDER, 0, WC_NO_ERR_TRACE(BAD_BINDER) },
        { WRONG_BINDER, 0, WC_NO_ERR_TRACE(BAD_BINDER) },
        { VALID_BINDER, 0, 0 },
        { SNI_MISMATCH, 1, 0 },          { ALPN_MISMATCH, 1, 0 },
        { SNI_HASH_ERROR, 1, 0 },        { ALPN_HASH_ERROR, 1, 0 },
        { DECRYPT_FAILED, 1, 0 },        { DECRYPT_FAILED, 0, 0 },
    #if defined(WOLFSSL_CERT_WITH_EXTERN_PSK) && !defined(NO_PSK)
        { CERT_WITH_TICKET, 0, WC_NO_ERR_TRACE(PSK_KEY_ERROR) },
        { CERT_WITH_TICKET, 1, WC_NO_ERR_TRACE(PSK_KEY_ERROR) },
    #endif
    };
    byte binder[WC_SHA256_DIGEST_SIZE] = { 0 };
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < XELEM_CNT(cases); i++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        InternalTicket ticket;
        PreSharedKey psk;
        TLSX ext, *saved;
        byte identity[] = "ticket";
        const byte transcript[] = { client_hello, 0, 0, 0 };
        int used = 0, first = 0;
        int ret;

        if (ssl == NULL || wolfSSL_set_cipher_list(ssl,
                "TLS13-AES128-GCM-SHA256") != WOLFSSL_SUCCESS) {
            WB_NOTE("ticket binding setup failed");
            wolfSSL_free(ssl);
            wb_fail = 1;
            return;
        }
        wb_init_ticket(&ticket, ssl);
        XMEMSET(&psk, 0, sizeof(psk));
        XMEMSET(&ext, 0, sizeof(ext));
        ticket.sniHash[0] = (cases[i].state == SNI_MISMATCH);
        ticket.alpnHash[0] = (cases[i].state == ALPN_MISMATCH);
        psk.identity = identity;
        psk.identityLen = sizeof(identity) - 1;
        psk.it = &ticket;
        psk.decryptRet = cases[i].state == DECRYPT_FAILED ?
            PSK_DECRYPT_FAIL : PSK_DECRYPT_OK;
        if (cases[i].cacheRef) {
            psk.sess = ssl->session;
            psk.sess_free_cb = wb_ticket_release;
            psk.sess_free_cb_ctx.row = 1;
        }
        if (cases[i].state != SHORT_BINDER) {
            psk.binderLen = sizeof(binder);
            XMEMCPY(psk.binder, binder, sizeof(binder));
            if (cases[i].state == WRONG_BINDER)
                psk.binder[0] ^= 1;
        }
        ext.type = TLSX_PRE_SHARED_KEY;
        ext.data = &psk;
#if defined(WOLFSSL_CERT_WITH_EXTERN_PSK) && !defined(NO_PSK)
        /* A decrypted ticket must never become the external identity. */
        if (cases[i].state == CERT_WITH_TICKET) {
            if (TLSX_CertWithExternPsk_Use(ssl) != 0) {
                WB_NOTE("ticket certificate extension setup failed");
                wolfSSL_free(ssl);
                wb_fail = 1;
                return;
            }
        }
#endif
        saved = ssl->extensions;
        ext.next = saved;
        ssl->extensions = &ext;
        ssl->options.side = WOLFSSL_SERVER_END;
        wb_ticket_releases = 0;
        wb_sni_hash_failure = cases[i].state == SNI_HASH_ERROR ? ssl : NULL;
        wb_alpn_hash_failure = cases[i].state == ALPN_HASH_ERROR ? ssl : NULL;
        ret = DoPreSharedKeys(ssl, transcript + HANDSHAKE_HEADER_SZ, 0,
            ticket.suite, &used, &first);
        wb_sni_hash_failure = wb_alpn_hash_failure = NULL;
        ssl->extensions = saved;
        if (ret != cases[i].expected || used != (cases[i].state == VALID_BINDER)
                || first != used || psk.chosen != used || ext.resp != used ||
                wb_ticket_releases != cases[i].cacheRef || psk.sess != NULL ||
                psk.sess_free_cb != NULL || psk.sess_free_cb_ctx.row != 0 ||
                ssl->session->namedGroup != (cases[i].state <= VALID_BINDER ?
                    WOLFSSL_ECC_SECP256R1 : 0)) {
            printf("  [wb] ticket binding row %u: result %d, selected %d, "
                "releases %d\n", (unsigned)i, ret, used, wb_ticket_releases);
            wb_fail = 1;
        }
        if (cases[i].state == SHORT_BINDER) {
            /* The same transcript and secret give the full-size binder. */
            word32 len = 0;
            if (BuildTls13HandshakeHmac(ssl, ssl->keys.client_write_MAC_secret,
                    binder, &len) != 0 || len != sizeof(binder)) {
                WB_NOTE("ticket test binder calculation failed");
                wb_fail = 1;
            }
        }
        wolfSSL_free(ssl);
    }
#ifdef WB_TICKET_EARLY_DATA
    wb_ticket_early_data(binder);
#endif
}
#else
static void wb_ticket_bindings(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(HAVE_SESSION_TICKET) && \
    defined(WOLFSSL_EARLY_DATA) && !defined(MCDC_FA_UNAVAILABLE) && \
    !defined(WOLFSSL_NO_MALLOC)
/* Ignoring a ticket preserves the old ticket and early_data limit, including
 * when another session reference must be detached first. */
static void wb_ticket_nonce_capacity(void)
{
    enum { FITS, EXPIRED, COPY_FAILURE,
#if !defined(WOLFSSL_TICKET_NONCE_MALLOC) && TLS13_TICKET_NONCE_STATIC_SZ < 255
        TOO_LONG,
#endif
        CASE_COUNT
    };
    enum { EARLY_EXT_SZ = HELLO_EXT_TYPE_SZ + OPAQUE16_LEN + OPAQUE32_LEN };
    /* A one-byte ticket followed by a max_early_data_size extension. */
    static const byte tail[] = {
        0, 1, 'n', 0, EARLY_EXT_SZ, 0, TLSX_EARLY_DATA, 0, 4, 0, 0, 0, 96
    };
    static const byte older = 'o';
    int state;

    if (wb_ctx_c == NULL)
        return;
    for (state = FITS; state < CASE_COUNT; state++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        WOLFSSL_SESSION* held;
        byte msg[SESSION_HINT_SZ + SESSION_ADD_SZ + OPAQUE8_LEN +
                 MAX_TICKET_NONCE_STATIC_SZ + 1 + sizeof(tail)] = { 0 };
        byte nonceSz = MAX_TICKET_NONCE_STATIC_SZ;
        word32 pos = SESSION_HINT_SZ + SESSION_ADD_SZ;
        word32 idx = 0;
        int ret;

#if !defined(WOLFSSL_TICKET_NONCE_MALLOC) && TLS13_TICKET_NONCE_STATIC_SZ < 255
        if (state == TOO_LONG)
            nonceSz++;
#endif
        if (ssl == NULL || SetTicket(ssl, &older, 1) != 0 ||
                wolfSSL_SESSION_up_ref(ssl->session) != WOLFSSL_SUCCESS) {
            WB_NOTE("ticket nonce session setup failed");
            wolfSSL_free(ssl);
            wb_fail = 1;
            return;
        }
        held = ssl->session;
        held->maxEarlyDataSz = 64;
        c32toa(state == EXPIRED || state == COPY_FAILURE ? 0 : 60, msg);
        msg[pos++] = nonceSz;
        pos += nonceSz;
        XMEMCPY(msg + pos, tail, sizeof(tail));
        pos += (word32)sizeof(tail);
        if (state == COPY_FAILURE) {
            mcdc_fa_install();
            mcdc_fa_arm(1);
        }
        ret = DoTls13NewSessionTicket(ssl, msg, &idx, pos);
        if (state == COPY_FAILURE) {
            mcdc_fa_disarm();
            mcdc_fa_restore();
        }
        if (ret != (state == COPY_FAILURE ? MEMORY_ERROR : 0) ||
                idx != (state == COPY_FAILURE ? pos - EARLY_EXT_SZ : pos) ||
                (ssl->session == held) != (state == COPY_FAILURE) ||
                held->ticketLen != 1 || held->ticket[0] != older ||
                held->maxEarlyDataSz != 64 || ssl->session->ticketLen != 1 ||
                ssl->session->ticket[0] != (state == FITS ? 'n' : older) ||
                ssl->session->maxEarlyDataSz != (state == FITS ? 96U : 64U)) {
            printf("  [wb] ticket nonce row %d: result %d, consumed %u\n",
                state, ret, (unsigned)idx);
            wb_fail = 1;
        }
        wolfSSL_SESSION_free(held);
        wolfSSL_free(ssl);
    }
}
#else
static void wb_ticket_nonce_capacity(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_WOLFSSL_SERVER) && \
    defined(HAVE_SUPPORTED_CURVES) && \
    (defined(HAVE_SESSION_TICKET) || !defined(NO_PSK))
static void wb_psk_mode_fallback(void)
{
    enum { NO_SUITES, NO_SIGNATURES, WITH_SIGNATURES };
    static const struct {
        int suites;
        byte share;
        byte modes;
        byte onlyDhe;
        byte noDhe;
        byte certWithPsk;
        int expected;
    } cases[] = {
        { NO_SUITES,       1, 1 << PSK_KE,     1, 0, 0, 1 },
        { NO_SIGNATURES,   1, 1 << PSK_KE,     1, 0, 0, 1 },
        { WITH_SIGNATURES, 1, 1 << PSK_KE,     1, 0, 0, 0 },
        { WITH_SIGNATURES, 0, 1 << PSK_KE,     1, 0, 0, 1 },
        { WITH_SIGNATURES, 1, 1 << PSK_KE,     0, 0, 0, 1 },
        { WITH_SIGNATURES, 1, 1 << PSK_DHE_KE, 1, 0, 0, 1 },
        { WITH_SIGNATURES, 1, 1 << PSK_DHE_KE, 0, 1, 0, 0 },
    #ifdef WOLFSSL_CERT_WITH_EXTERN_PSK
        { WITH_SIGNATURES, 1, 1 << PSK_KE,     1, 0, 1, 1 },
    #endif
    };
    WOLFSSL* ssl;
    TLSX *saved, modes, share;
    Suites suites;
    size_t i;
#ifdef WOLFSSL_CERT_WITH_EXTERN_PSK
    TLSX certWithPsk;
    XMEMSET(&certWithPsk, 0, sizeof(certWithPsk));
    certWithPsk.type = TLSX_CERT_WITH_EXTERN_PSK;
#endif

    if (wb_ctx_c == NULL)
        return;
    ssl = wolfSSL_new(wb_ctx_c);
    if (ssl == NULL) {
        WB_NOTE("PSK mode fixture allocation failed");
        wb_fail = 1;
        return;
    }
    saved = ssl->extensions;
    XMEMSET(&modes, 0, sizeof(modes));
    XMEMSET(&share, 0, sizeof(share));
    XMEMSET(&suites, 0, sizeof(suites));
    modes.type = TLSX_PSK_KEY_EXCHANGE_MODES;
    share.type = TLSX_KEY_SHARE;
    ssl->extensions = &modes;
    for (i = 0; i < XELEM_CNT(cases); i++) {
        int ret;
        modes.val = cases[i].modes;
        modes.next = cases[i].share ? &share : NULL;
#ifdef WOLFSSL_CERT_WITH_EXTERN_PSK
        share.next = cases[i].certWithPsk ? &certWithPsk : NULL;
#endif
        ssl->options.onlyPskDheKe = cases[i].onlyDhe;
        ssl->options.noPskDheKePolicy = cases[i].noDhe;
        suites.hashSigAlgoSz = cases[i].suites == WITH_SIGNATURES ? 2 : 0;
        ret = PskModesUsable(ssl,
            cases[i].suites == NO_SUITES ? NULL : &suites);
        if (ret != cases[i].expected) {
            printf("  [wb] PSK mode fallback row %u: got %d, expected %d\n",
                (unsigned)i, ret, cases[i].expected);
            wb_fail = 1;
        }
    }
#if defined(WOLFSSL_CERT_SETUP_CB) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_PSK_ONE_ID)
    /* No usable PSK mode. With no certificate loaded, only a deferred
     * credential provider permits the ordinary certificate handshake. */
    {
        TLSX keys;
        PreSharedKey psk;
        byte hello[HANDSHAKE_HEADER_SZ + OPAQUE16_LEN + OPAQUE8_LEN +
                   WC_SHA256_DIGEST_SIZE] = { client_hello };
        word16 binderSz = 0;
        int setup = 1;
        int used = 0;
        int ret;
        XMEMSET(&keys, 0, sizeof(keys));
        XMEMSET(&psk, 0, sizeof(psk));
        psk.binderLen = WC_SHA256_DIGEST_SIZE;
        keys.type = TLSX_PRE_SHARED_KEY;
        keys.data = &psk;
        keys.next = &modes;
        modes.val = 1 << PSK_KE;
        modes.next = &share;
        share.next = NULL;
        suites.hashSigAlgoSz = 2;
        suites.suiteSz = SUITE_LEN;
        suites.suites[0] = TLS13_BYTE;
        suites.suites[1] = TLS_AES_128_GCM_SHA256;
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->options.onlyPskDheKe = 1;
        ssl->extensions = &keys;
        ret = TLSX_PreSharedKey_WriteBinders(&psk, hello + HANDSHAKE_HEADER_SZ,
            client_hello, &binderSz);
        for (i = 0; i < 2; i++) {
            wolfSSL_CTX_set_cert_cb(wb_ctx_c, i ? wb_cert_setup : NULL, &setup);
            if (ret != 0 || CheckPreSharedKeys(ssl, hello + HANDSHAKE_HEADER_SZ,
                    binderSz, &suites, &used) !=
                    (i ? 0 : WC_NO_ERR_TRACE(BAD_BINDER)) || used != 0) {
                WB_NOTE("PSK fallback with deferred credentials failed");
                wb_fail = 1;
            }
        }
        wolfSSL_CTX_set_cert_cb(wb_ctx_c, NULL, NULL);
    }
#endif
    ssl->extensions = saved;
    wolfSSL_free(ssl);
}
#else
static void wb_psk_mode_fallback(void) { }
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
        { no_early_data, 0, 0, WC_NO_ERR_TRACE(BUFFER_ERROR) },
        { expecting_early_data, 0, 1, WC_NO_ERR_TRACE(BUFFER_ERROR) },
        { expecting_early_data,
          WC_NO_ERR_TRACE(MEMORY_E), 1,
          WC_NO_ERR_TRACE(MEMORY_E) }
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
    byte id, int selectPsk)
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
    *p++ = selectPsk ? 12 : 6;
    *p++ = 0;
    *p++ = TLSX_SUPPORTED_VERSIONS;
    *p++ = 0;
    *p++ = 2;
    *p++ = dtls ? DTLS_MAJOR : SSLv3_MAJOR;
    *p++ = dtls ? DTLSv1_3_MINOR : TLSv1_3_MINOR;
    if (selectPsk) {
        *p++ = 0;
        *p++ = TLSXT_PRE_SHARED_KEY;
        *p++ = 0;
        *p++ = 2;
        *p++ = 0;
        *p++ = 0; /* selected_identity */
    }
    return (word32)(p - out);
}

static void wb_server_hello_session_echo(void)
{
    enum { STREAM, DATAGRAM, QUIC };
#ifdef WOLFSSL_QUIC
    static const WOLFSSL_QUIC_METHOD quicMethod = { 0 };
#endif
    static const struct {
        byte transport;
        byte sentSize;
        byte echoSize;
        byte echo;
        int expected;
    } cases[] = {
        { STREAM, 0, 0, 0, WC_NO_ERR_TRACE(EXT_MISSING) },
        { STREAM, 1, 0, 0, WC_NO_ERR_TRACE(INVALID_PARAMETER) },
        { STREAM, 1, 1, 1, WC_NO_ERR_TRACE(EXT_MISSING) },
        { STREAM, 1, 1, 2, WC_NO_ERR_TRACE(INVALID_PARAMETER) },
#ifdef WOLFSSL_DTLS13
        { DATAGRAM, 0, 0, 0, WC_NO_ERR_TRACE(EXT_MISSING) },
        { DATAGRAM, 1, 0, 0, WC_NO_ERR_TRACE(EXT_MISSING) },
    #ifdef WOLFSSL_DTLS13_ECHO_LEGACY_SESSION_ID
        { DATAGRAM, 1, 1, 1, WC_NO_ERR_TRACE(EXT_MISSING) },
    #else
        { DATAGRAM, 1, 1, 1, WC_NO_ERR_TRACE(INVALID_PARAMETER) },
    #endif
#endif
#ifdef WOLFSSL_QUIC
        { QUIC, 0, 0, 0, WC_NO_ERR_TRACE(EXT_MISSING) },
        { QUIC, 1, 0, 0, WC_NO_ERR_TRACE(EXT_MISSING) },
        { QUIC, 1, 1, 1, WC_NO_ERR_TRACE(INVALID_PARAMETER) },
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
        int dtls = cases[i].transport == DATAGRAM;
        WOLFSSL_CTX* ctx = dtls ? dtlsCtx : wb_ctx_c;
        WOLFSSL* ssl = wolfSSL_new(ctx);
        byte msg[HRR_MAX_HS_HEADER_SZ + VERSION_SZ + RAN_LEN + 13];
        word32 idx = dtls ? DTLS_HANDSHAKE_HEADER_SZ :
            HANDSHAKE_HEADER_SZ;
        byte type = server_hello;
        word32 size;
        int ret;

        if (ssl == NULL) {
            WB_NOTE("ServerHello echo fixture allocation failed");
            wb_fail = 1;
            break;
        }
    #ifdef WOLFSSL_QUIC
        if (cases[i].transport == QUIC)
            ssl->quic.method = &quicMethod;
    #endif
        ssl->options.resuming = cases[i].sentSize != 0;
        ssl->session->sessionIDSz = cases[i].sentSize;
        ssl->session->sessionID[0] = 1;
        ssl->options.tls13MiddleBoxCompat = 0;
        XMEMSET(msg, 0, sizeof(msg));
        size = wb_write_server_hello(msg + idx, dtls, 0,
            cases[i].echoSize, cases[i].echo, 0);
        /* A valid echo proceeds to the missing key_share/PSK check. */
        ret = DoTls13ServerHello(ssl, msg, &idx, size, &type);
        if (ret != cases[i].expected) {
            printf("  [wb] ServerHello session echo row %u: got %d, expected %d\n",
                (unsigned)i, ret, cases[i].expected);
            wb_fail = 1;
        }
    #ifdef WOLFSSL_QUIC
        ssl->quic.method = NULL;
    #endif
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(dtlsCtx);
}

#ifndef WOLFSSL_NO_TLS12
static void wb_server_hello_without_supported_versions(void)
{
    static const struct {
        int dtls;
        byte minimum;
        int disableTls12;
        int expected;
    } cases[] = {
        { 0, TLSv1_MINOR,   0, WC_NO_ERR_TRACE(WANT_READ) },
        { 0, TLSv1_2_MINOR, 0, WC_NO_ERR_TRACE(WANT_READ) },
        { 0, TLSv1_3_MINOR, 0, WC_NO_ERR_TRACE(VERSION_ERROR) },
    #if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
        defined(WOLFSSL_WPAS_SMALL)
        { 0, TLSv1_2_MINOR, 1, WC_NO_ERR_TRACE(VERSION_ERROR) },
    #endif
    #ifdef WOLFSSL_DTLS13
        /* A permitted downgrade requires the DTLS client to have retained
         * CH1 for the DTLS 1.2 transcript. The stream mask does not apply. */
        { 1, DTLS_MINOR,     0, WC_NO_ERR_TRACE(BAD_STATE_E) },
        { 1, DTLSv1_2_MINOR, 1, WC_NO_ERR_TRACE(BAD_STATE_E) },
        { 1, DTLSv1_3_MINOR, 0, WC_NO_ERR_TRACE(VERSION_ERROR) },
    #endif
    };
    WOLFSSL_CTX* dtlsCtx = NULL;
    size_t i;

    if (wb_ctx_c == NULL)
        return;
#ifdef WOLFSSL_DTLS13
    dtlsCtx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
    if (dtlsCtx == NULL) {
        WB_NOTE("DTLS downgrade context allocation failed");
        wb_fail = 1;
        return;
    }
#endif
    for (i = 0; i < XELEM_CNT(cases); i++) {
        WOLFSSL* ssl = wolfSSL_new(cases[i].dtls ? dtlsCtx : wb_ctx_c);
        /* Legacy version, random, empty ID, cipher, compression and an
         * explicitly empty extensions vector. */
        byte hello[VERSION_SZ + RAN_LEN + 1 + SUITE_LEN + 1 + EXTS_SZ] = { 0 };
        word32 idx = 0;
        byte type = server_hello;
        int ret;

        if (ssl == NULL) {
            WB_NOTE("ServerHello downgrade fixture allocation failed");
            wb_fail = 1;
            break;
        }
        hello[0] = cases[i].dtls ? DTLS_MAJOR : SSLv3_MAJOR;
        hello[1] = cases[i].dtls ? DTLSv1_2_MINOR : TLSv1_2_MINOR;
        hello[VERSION_SZ + RAN_LEN + 1] = ECC_BYTE;
        hello[VERSION_SZ + RAN_LEN + 2] = TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
        ssl->options.downgrade = 1;
        ssl->options.tls1_3 = 1;
        ssl->options.minDowngrade = cases[i].minimum;
        if (cases[i].disableTls12)
            ssl->options.mask |= WOLFSSL_OP_NO_TLSv1_2;
        wb_legacy_server_hello_ssl = ssl;
        ret = DoTls13ServerHello(ssl, hello, &idx, sizeof(hello), &type);
        wb_legacy_server_hello_ssl = NULL;
        if (ret != cases[i].expected ||
                ssl->options.tls1_3 !=
                    (cases[i].expected == WC_NO_ERR_TRACE(VERSION_ERROR))) {
            printf("  [wb] ServerHello downgrade row %u: got %d, expected %d\n",
                (unsigned)i, ret, cases[i].expected);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(dtlsCtx);
}
#else
static void wb_server_hello_without_supported_versions(void) { }
#endif

#if defined(HAVE_ECH) && !defined(NO_SHA256) && !defined(NO_CERTS)
static void wb_ech_hrr_extension_state(void)
{
    enum { ROWS = 4 };
    static const int expected[ROWS] = {
        WC_NO_ERR_TRACE(EXT_MISSING),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(MEMORY_E)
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
        wolfSSL_SSLSetIOSend(ssl, wb_discard_send);
        size = wb_write_server_hello(msg + idx, 0, 1, 0, 0, 0);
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
static void wb_server_hello_without_supported_versions(void) { }
static void wb_ech_hrr_extension_state(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(BUILD_TLS_AES_128_GCM_SHA256) && \
    defined(HAVE_SUPPORTED_CURVES) && !defined(NO_PSK) && \
    !defined(WOLFSSL_PSK_ONE_ID)
static void wb_server_hello_psk_selection(void)
{
    enum { UNSELECTED, EXTERNAL, TICKET };
    enum { GROUP = 1, KEY_SHARE = 2 };
    static const byte identity[] = "server-hello-psk";
    static const struct {
        int selection;
        byte failReset;
        byte certWithPsk;
        byte shareState;
        int expected;
        int keptId;
    } cases[] = {
        { UNSELECTED, 0, 0, 0, WC_NO_ERR_TRACE(EXT_MISSING), 0 },
        { UNSELECTED, 0, 0, GROUP, WC_NO_ERR_TRACE(EXT_MISSING), 0 },
        { UNSELECTED, 0, 0, KEY_SHARE, WC_NO_ERR_TRACE(EXT_MISSING), 0 },
        { UNSELECTED, 0, 0, GROUP | KEY_SHARE, 0, 0 },
        { EXTERNAL, 0, 0, 0, 0, 0 },
        { EXTERNAL, 1, 0, 0, WC_NO_ERR_TRACE(MEMORY_ERROR), 1 },
    #ifdef HAVE_SESSION_TICKET
        { TICKET, 0, 0, 0, 0, 1 },
        { TICKET, 1, 0, 0, 0, 1 },
    #endif
    #ifdef WOLFSSL_CERT_WITH_EXTERN_PSK
        { EXTERNAL, 0, 1, 0, WC_NO_ERR_TRACE(EXT_MISSING), 1 },
        { EXTERNAL, 0, 1, GROUP | KEY_SHARE, 0, 0 },
    #ifdef HAVE_SESSION_TICKET
        { TICKET, 0, 1, 0, WC_NO_ERR_TRACE(PSK_KEY_ERROR), 1 },
    #endif
    #endif
    };
    size_t i;

    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < XELEM_CNT(cases); i++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        byte msg[HANDSHAKE_HEADER_SZ + 64] = { 0 };
        word32 idx = HANDSHAKE_HEADER_SZ;
        word32 size;
        byte type = server_hello;
        int ret;

        if (ssl == NULL || TLSX_PreSharedKey_Use(&ssl->extensions, identity,
                sizeof(identity) - 1, 0, sha256_mac, TLS13_BYTE,
                TLS_AES_128_GCM_SHA256, cases[i].selection == TICKET,
                NULL, ssl->heap) != 0 ||
                TLSX_PskKeyModes_Use(ssl, 1 << PSK_KE) != 0) {
            WB_NOTE("ServerHello PSK fixture setup failed");
            wb_fail = 1;
            wolfSSL_free(ssl);
            return;
        }
        wb_psk_suite_name = "TLS13-AES128-GCM-SHA256";
        wb_psk_key_size = 32;
        wolfSSL_set_psk_client_tls13_callback(ssl, wb_psk_client_key);
        /* A ticket retains session identity. External PSK authentication
         * starts a fresh session even when the key was offered for reuse. */
        ssl->session->haveAltSessionID = 1;
        ssl->session->version = ssl->version;
        ssl->session->cipherSuite0 = TLS13_BYTE;
        ssl->session->cipherSuite = TLS_AES_128_GCM_SHA256;
        /* An HRR can leave a named group on the session. The parsed
         * ServerHello key_share flag is a separate prerequisite. */
        ssl->session->namedGroup = (cases[i].shareState & GROUP) ?
            WOLFSSL_ECC_SECP256R1 : 0;
        ssl->options.shSentKeyShare = (cases[i].shareState & KEY_SHARE) != 0;
    #ifdef WOLFSSL_CERT_WITH_EXTERN_PSK
        ssl->options.certWithExternPsk = cases[i].certWithPsk;
    #endif
        size = wb_write_server_hello(msg + idx, 0, 0, 0, 0,
            cases[i].selection != UNSELECTED);
        wb_reset_session_failure = cases[i].failReset ? ssl : NULL;
        ret = DoTls13ServerHello(ssl, msg, &idx, size, &type);
        wb_reset_session_failure = NULL;
        if (ret != cases[i].expected ||
                ssl->session->haveAltSessionID != cases[i].keptId ||
                (ret == 0 && (ssl->options.pskNegotiated !=
                                  (cases[i].selection != UNSELECTED) ||
                 !ssl->keys.encryptionOn ||
                 ssl->options.serverState != SERVER_HELLO_COMPLETE))) {
            printf("  [wb] ServerHello PSK row %u: result %d, retained ID %d\n",
                (unsigned)i, ret, ssl->session->haveAltSessionID);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}
#else
static void wb_server_hello_psk_selection(void) { }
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
        { 4, 4, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR), 0 }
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
        { 1, 1, 1,
          WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_WRITE),
          WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR), 0 }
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

#if defined(WB_HAVE_SSL_FIXTURE) && !defined(NO_WOLFSSL_SERVER) && \
    defined(HAVE_CURVE25519) && defined(HAVE_SUPPORTED_CURVES) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256) && !defined(NO_RSA) && \
    !defined(NO_CERTS) && !defined(WOLFSSL_NO_SIGALG) && \
    !defined(NO_FILESYSTEM) && !defined(NO_PSK) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
#ifdef HAVE_ECH
/* Start with the accepted outer hello and its decoded inner body. Exercise
 * the inner parser and the dispatcher's check for the required ECH marker. */
static void wb_inner_marker(WOLFSSL_CTX* ctx, byte* hello, word32 len,
    word32 extOffset)
{
    WOLFSSL_EchConfig config;
    int row;

    XMEMSET(&config, 0, sizeof(config));
    for (row = 0; row < 3; row++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        WOLFSSL_ECH* ech;
        byte* pos;
        word32 idx = HANDSHAKE_HEADER_SZ;
        word32 total = idx + len;
        int ret;

        if (ssl == NULL || wolfssl_local_TLSX_ServerECH_Use(&ssl->extensions,
                ssl->heap, &config) != 0) {
            WB_NOTE("inner hello fixture setup failed");
            wb_fail = 1;
            wolfSSL_free(ssl);
            return;
        }
        ech = (WOLFSSL_ECH*)TLSX_Find(ssl->extensions, TLSX_ECH)->data;
        ech->innerClientHello = (byte*)XMALLOC(total + 5, ssl->heap,
            DYNAMIC_TYPE_TMP_BUFFER);
        if (ech->innerClientHello == NULL) {
            WB_NOTE("inner hello allocation failed");
            wb_fail = 1;
            wolfSSL_free(ssl);
            return;
        }
        XMEMCPY(ech->innerClientHello, hello, total);
        ech->innerClientHelloLen = len;
        if (row != 0) {
            pos = ech->innerClientHello + total;
            c16toa(TLSX_ECH, pos);
            c16toa(1, pos + 2);
            pos[4] = row == 1 ? ECH_TYPE_INNER : ECH_TYPE_OUTER;
            ech->innerClientHelloLen += 5;
            c16toa((word16)(total - extOffset - OPAQUE16_LEN + 5),
                ech->innerClientHello + extOffset);
        }
        ssl->options.disableECH = 0;
        ssl->options.echAccepted = 1;
        wolfSSL_SSLSetIOSend(ssl, wb_discard_send);
        ret = DoTls13HandShakeMsgType(ssl, hello, &idx, client_hello, len,
            total);
        if (ret != (row == 1 ? 0 : WC_NO_ERR_TRACE(INVALID_PARAMETER)) ||
                (row == 1 && idx != total) || ssl->options.echProcessingInner ||
                ech->innerCount != (row != 2) ||
                (ech->state == ECH_PARSED_INTERNAL) != (row == 1)) {
            printf("  [wb] ECH marker row %d got %d at %u, state %d\n",
                row, ret, (unsigned)idx, ech->state);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}
#endif

static void wb_retry_key_shares(void)
{
    /* A TLS 1.3 ClientHello offering AES-128-GCM, RSA-PSS and X25519.
     * A retry must retain its cipher suite and supply the requested share. */
    static const byte extensions[] = {
        0, TLSX_SUPPORTED_VERSIONS, 0, 3, 2, SSLv3_MAJOR, TLSv1_3_MINOR,
        0, TLSX_SUPPORTED_GROUPS, 0, 6, 0, 4,
            0, WOLFSSL_ECC_X25519, 0, WOLFSSL_ECC_X448,
        0, TLSX_SIGNATURE_ALGORITHMS, 0, 4, 0, 2,
            NEW_SA_MAJOR, RSA_PSS_RSAE_SHA256_MINOR
    };
    /* One identity, age zero, and one SHA-256 binder. The HRR group
     * mismatch in these rows is detected before binder verification. */
    static const byte psk[48] = {
        0, TLSX_PRE_SHARED_KEY, 0, 44, 0, 7, 0, 1, 'a', 0, 0, 0, 0, 0, 33, 32
    };
    static const byte modes[] = { 0, TLSX_PSK_KEY_EXCHANGE_MODES, 0, 2, 1, 1 };
    enum { ABSENT, EMPTY, MATCHING, DIFFERENT, PSK_FIRST, PSK_LAST,
        SAME_SUITE, DIFFERENT_SUITE_FAMILY, DIFFERENT_SUITE,
#ifdef HAVE_CURVE448
        EXTRA,
#endif
#ifdef WB_HELLO_EXTENSIONS
        PSK_REORDERED,
#ifdef HAVE_ECH
        ECH_EMPTY, ECH_PRESENT,
#endif
#endif
        CASE_COUNT
    };
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    int state;

    if (ctx == NULL || wolfSSL_CTX_use_certificate_file(ctx,
            "certs/server-cert.der", WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS ||
            wolfSSL_CTX_use_PrivateKey_file(ctx, "certs/server-key.der",
                WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS) {
        WB_NOTE("retry server credential setup failed");
        wb_fail = 1;
        wolfSSL_CTX_free(ctx);
        return;
    }
    for (state = ABSENT; state < CASE_COUNT; state++) {
        byte hello[192] = { 0 };
        byte* pos = hello + HANDSHAKE_HEADER_SZ;
        byte* extLen;
        word32 idx = HANDSHAKE_HEADER_SZ;
        word32 len;
        WOLFSSL* ssl = wolfSSL_new(ctx);
        int ret;
        int expected = WC_NO_ERR_TRACE(BAD_KEY_SHARE_DATA);
        int pskLast = state == PSK_LAST;
#ifdef WB_HELLO_EXTENSIONS
    #ifdef HAVE_ECH
        TLSX ext;
        WOLFSSL_ECH ech;
    #endif
        if (state == PSK_REORDERED)
            pskLast = 1;
#endif

        if (ssl == NULL) {
            WB_NOTE("retry server allocation failed");
            wb_fail = 1;
            break;
        }
        *pos++ = SSLv3_MAJOR;
        *pos++ = TLSv1_2_MINOR;
        pos += RAN_LEN + OPAQUE8_LEN;
        *pos++ = 0;
        *pos++ = SUITE_LEN;
        *pos++ = TLS13_BYTE;
        *pos++ = TLS_AES_128_GCM_SHA256;
        *pos++ = 1;
        *pos++ = 0;
        extLen = pos;
        pos += OPAQUE16_LEN;
        XMEMCPY(pos, extensions, sizeof(extensions));
        pos += sizeof(extensions);
        if (state == PSK_FIRST || pskLast) {
            XMEMCPY(pos, modes, sizeof(modes));
            pos += sizeof(modes);
        }
        if (state == PSK_FIRST) {
            XMEMCPY(pos, psk, sizeof(psk));
            pos += sizeof(psk);
        }
        if (state != ABSENT) {
            word16 shareLen = state == EMPTY ? 0 : 36;
#ifdef HAVE_CURVE448
            if (state == EXTRA)
                shareLen += 4 + 56;
#endif
            c16toa(TLSX_KEY_SHARE, pos);
            c16toa((word16)(OPAQUE16_LEN + shareLen), pos + 2);
            c16toa(shareLen, pos + 4);
            pos += 6;
            if (shareLen) {
                c16toa(WOLFSSL_ECC_X25519, pos);
                c16toa(32, pos + 2);
                pos[4] = 9; /* X25519 base point, little endian. */
                pos += 4 + 32;
#ifdef HAVE_CURVE448
                if (state == EXTRA) {
                    c16toa(WOLFSSL_ECC_X448, pos);
                    c16toa(56, pos + 2);
                    pos[4] = 5; /* X448 base point. */
                    pos += 4 + 56;
                }
#endif
            }
        }
        if (pskLast) {
            XMEMCPY(pos, psk, sizeof(psk));
            pos += sizeof(psk);
        }
        c16toa((word16)(pos - extLen - OPAQUE16_LEN), extLen);
        len = (word32)(pos - hello - HANDSHAKE_HEADER_SZ);
        hello[0] = client_hello;
        c32to24(len, hello + 1);
#ifdef HAVE_ECH
        if (state == MATCHING)
            wb_inner_marker(ctx, hello, len, (word32)(extLen - hello));
#endif
        ssl->hrr_keyshare_group = (state == DIFFERENT || state == PSK_FIRST ||
            pskLast) ? WOLFSSL_ECC_X448 : WOLFSSL_ECC_X25519;
        if (state == ABSENT)
            expected = WC_NO_ERR_TRACE(INCOMPLETE_DATA);
        else if (state == MATCHING || state == SAME_SUITE)
            expected = 0;
        else if (state == PSK_FIRST)
            expected = WC_NO_ERR_TRACE(PSK_KEY_ERROR);
        if (state == SAME_SUITE || state == DIFFERENT_SUITE_FAMILY ||
                state == DIFFERENT_SUITE) {
            ssl->msgsReceived.got_client_hello = 2;
            ssl->options.hrrCipherSuite0 = state == DIFFERENT_SUITE_FAMILY ?
                ECC_BYTE : TLS13_BYTE;
            ssl->options.hrrCipherSuite = state == DIFFERENT_SUITE ?
                TLS_AES_256_GCM_SHA384 : TLS_AES_128_GCM_SHA256;
            if (state != SAME_SUITE)
                expected = WC_NO_ERR_TRACE(INVALID_PARAMETER);
        }
#ifdef WB_HELLO_EXTENSIONS
        if (state == PSK_REORDERED) {
            expected = WC_NO_ERR_TRACE(PSK_KEY_ERROR);
            wb_reorder_psk = ssl;
        }
    #ifdef HAVE_ECH
        if (state == ECH_EMPTY || state == ECH_PRESENT) {
            expected = 0;
            XMEMSET(&ext, 0, sizeof(ext));
            XMEMSET(&ech, 0, sizeof(ech));
            ext.type = TLSX_ECH;
            if (state == ECH_PRESENT)
                ext.data = &ech;
            ssl->options.disableECH = 0;
            wb_ech_entry = &ext;
        }
    #endif
#endif
        ret = DoTls13ClientHello(ssl, hello, &idx, len);
#ifdef WB_HELLO_EXTENSIONS
        if (wb_reorder_psk != NULL) {
            WB_NOTE("PSK list fixture missed the parsed extension");
            wb_reorder_psk = NULL;
            wb_fail = 1;
        }
    #ifdef HAVE_ECH
        if (wb_ech_entry != NULL || (state == ECH_PRESENT &&
                (ech.aad != hello + HANDSHAKE_HEADER_SZ ||
                 ech.aadLen != len))) {
            WB_NOTE("unexpected ECH ClientHello associated data");
            wb_ech_entry = NULL;
            wb_fail = 1;
        }
    #endif
#endif
        if (ret != expected || (ret == 0 && idx != len + HANDSHAKE_HEADER_SZ)) {
            printf("  [wb] retry key share case %d: result %d, index %u\n",
                state, ret, (unsigned)idx);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(ctx);
}
#else
static void wb_retry_key_shares(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(WOLFSSL_ASYNC_CRYPT) && \
    !defined(NO_WOLFSSL_SERVER) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && !defined(NO_PSK)
/* Resume a ClientHello after the key share step has completed. A verified
 * second hello clears the retry state only at the first-reply boundary.
 * Neither a verified cookie nor a DTLS listener permits a second retry. */
static void wb_resume_hello_retry(void)
{
    static const struct {
        byte dtls;
        byte verified;
        byte retry;
        byte firstReply;
        int expected;
    } cases[] = {
        { 0, 0, 1, 0, 0 },
        { 0, 1, 1, 0, INVALID_PARAMETER },
        { 0, 1, 1, 1, 0 },
        { 1, 0, 1, 0, BAD_HELLO },
        { 1, 1, 0, 0, 0 },
        /* A stale terminal state must fail before cookie or CID handling. */
        { 1, 1, 0, 0, INPUT_CASE_ERROR }
    };
    unsigned int i;
    if (wb_ctx_c == NULL)
        return;
    for (i = 0; i < XELEM_CNT(cases); i++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        byte msg[HANDSHAKE_HEADER_SZ] = { client_hello };
        word32 idx = 0;
        Dch13Args* args;
        WC_ASYNC_DEV dev;
        int ret;
        if (ssl != NULL && ssl->async == NULL)
            ssl->async = (struct WOLFSSL_ASYNC*)XMALLOC(sizeof(*ssl->async),
                ssl->heap, DYNAMIC_TYPE_ASYNC);
        if (ssl == NULL || ssl->async == NULL) {
            wolfSSL_free(ssl);
            wb_fail = 1;
            return;
        }
        XMEMSET(ssl->async, 0, sizeof(*ssl->async));
        args = (Dch13Args*)ssl->async->args;
        args->idx = sizeof(msg);
        args->usingPSK = 1;
        ssl->options.asyncState = TLS_ASYNC_FINALIZE;
        if (cases[i].expected == INPUT_CASE_ERROR) {
            /* A completed event without CALL_AGAIN advances past the
             * last valid ClientHello stage, unlike an ordinary replay. */
            XMEMSET(&dev, 0, sizeof(dev));
            dev.event.type = WOLF_EVENT_TYPE_ASYNC_WOLFSSL;
            dev.event.state = WOLF_EVENT_STATE_DONE;
            ssl->asyncDev = &dev;
        }
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->options.dtls = cases[i].dtls;
        ssl->options.sendCookie = 1;
        ssl->options.cookieGood = cases[i].verified;
        ssl->options.serverState = cases[i].retry ?
            SERVER_HELLO_RETRY_REQUEST_COMPLETE : NULL_STATE;
        ssl->options.acceptState = cases[i].firstReply ?
            TLS13_ACCEPT_FIRST_REPLY_DONE : TLS13_ACCEPT_BEGIN;
#ifdef WOLFSSL_DTLS_CID
        if (cases[i].dtls && wolfSSL_dtls_cid_use(ssl) != WOLFSSL_SUCCESS)
            wb_fail = 1;
#endif
        ret = DoTls13ClientHello(ssl, msg, &idx, 0);
#ifdef WOLFSSL_DTLS_CID
        if (cases[i].dtls && wolfSSL_dtls_cid_is_enabled(ssl) != (ret != 0))
            wb_fail = 1;
#endif
        if (ssl->asyncDev != NULL) {
            wb_fail = 1;
            ssl->asyncDev = NULL;
        }
        if (ret != cases[i].expected || idx !=
                (cases[i].expected == INPUT_CASE_ERROR ? 0 : sizeof(msg)) ||
                ssl->options.asyncState != TLS_ASYNC_BEGIN ||
                (cases[i].firstReply &&
                 ssl->options.serverState != NULL_STATE)) {
            printf("  [wb] resumed Hello row %u returned %d, index %u\n",
                i, ret, (unsigned)idx);
            wb_fail = 1;
        }
        ssl->options.dtls = 0;
        ssl->options.side = WOLFSSL_CLIENT_END;
        wolfSSL_free(ssl);
    }
}
#else
static void wb_resume_hello_retry(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(HAVE_PK_CALLBACKS) && \
    !defined(NO_CERTS) && !defined(NO_RSA) && defined(WC_RSA_PSS) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256) && !defined(WOLFSSL_NO_CLIENT_AUTH)
/* Report the requested capacity, then return a provider error before signing. */
static int wb_sign_capacity(WOLFSSL* ssl, const byte* in, unsigned int inSz,
    byte* out, unsigned int* outSz, int hash, int mgf, const byte* der,
    unsigned int derSz, void* ctx)
{
    (void)ssl;
    (void)in;
    (void)inSz;
    (void)out;
    (void)hash;
    (void)mgf;
    (void)der;
    (void)derSz;

    *(unsigned int*)ctx = *outSz;
    return WC_NO_ERR_TRACE(WC_HW_E);
}

static void wb_signature_capacity(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    int i;

    if (ctx == NULL) {
        wb_fail = 1;
        return;
    }
    wolfSSL_CTX_SetRsaPssSignCb(ctx, wb_sign_capacity);
    for (i = 0; i <= 1; i++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        unsigned int capacity = 0;
        int ret;

        if (ssl == NULL) {
            wb_fail = 1;
            break;
        }
        wolfSSL_SetRsaPssSignCtx(ssl, &capacity);
        ssl->options.sendVerify = SEND_CERT;
        ssl->options.hashAlgo = sha256_mac;
        ssl->options.cipherSuite0 = TLS13_BYTE;
        ssl->options.cipherSuite = TLS_AES_128_GCM_SHA256;
        ssl->buffers.keyType = rsa_sa_algo;
        ssl->buffers.keySz = MAX_SIG_DATA_SZ + i;
        ret = SetCipherSpecs(ssl);
        if (ret == 0)
            ret = SendTls13CertificateVerify(ssl);
        if (ret != WC_NO_ERR_TRACE(WC_HW_E) ||
                capacity != (unsigned int)(MAX_SIG_DATA_SZ + i) ||
                ssl->buffers.outputBuffer.length != 0) {
            printf("  [wb] signing capacity %u, result %d, row %d\n",
                capacity, ret, i);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(ctx);
}
#else
static void wb_signature_capacity(void) { }
#endif

#if defined(WB_HAVE_P256) && defined(HAVE_ECC_SIGN) && \
    defined(HAVE_ECC_VERIFY) && !defined(NO_SHA256) && !defined(NO_RSA) && \
    defined(WC_RSA_PSS) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_ASYNC_CRYPT) && \
    !defined(NO_ASN) && !defined(WC_NO_RNG) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && !defined(WOLFSSL_NO_SIGALG)
#ifndef USE_CERT_BUFFERS_2048
    #define USE_CERT_BUFFERS_2048
#endif
#include <wolfssl/certs_test.h>
/* An allocated RSA slot is not a selected RSA credential. Verify genuine
 * ECDSA signatures with and without that slot, then an RSA-PSS signature. */
static void wb_certificate_verify_rsa_slot(void)
{
    int row;

    if (wb_ctx_c == NULL)
        return;
    for (row = 0; row < 3; row++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        byte msg[4 + 256] = { sha256_mac, ecc_dsa_sa_algo };
        word32 sigSz = sizeof(msg) - 4;
        byte data[MAX_SIG_DATA_SZ];
        word16 dataSz = 0;
        word32 idx = 0;
        void* key = NULL;
        int ret = BAD_FUNC_ARG;

        if (ssl == NULL) {
            wb_fail = 1;
            return;
        }
        ssl->specs.mac_algorithm = sha256_mac;
        if (CreateSigData(ssl, data, &dataSz, 1) != 0 ||
                CreateECCEncodedSig(data, dataSz, sha256_mac) !=
                    WC_SHA256_DIGEST_SIZE)
            goto done;
        if (row != 0) {
            if (AllocKey(ssl, DYNAMIC_TYPE_RSA, &key) != 0)
                goto done;
            ssl->peerRsaKey = (RsaKey*)key;
            key = NULL;
        }
        if (row == 2) {
            word32 offset = 0;
            msg[0] = NEW_SA_MAJOR;
            msg[1] = RSA_PSS_RSAE_SHA256_MINOR;
            if (wc_RsaPrivateKeyDecode(client_key_der_2048, &offset,
                    ssl->peerRsaKey, sizeof_client_key_der_2048) != 0)
                goto done;
            ssl->peerRsaKeyPresent = 1;
            ret = wc_RsaPSS_Sign(data, WC_SHA256_DIGEST_SIZE, msg + 4, sigSz,
                WC_HASH_TYPE_SHA256, WC_MGF1SHA256, ssl->peerRsaKey, ssl->rng);
            if (ret <= 0)
                goto done;
            sigSz = (word32)ret;
        }
        else {
            if (AllocKey(ssl, DYNAMIC_TYPE_ECC, &key) != 0)
                goto done;
            ssl->peerEccDsaKey = (ecc_key*)key;
            ssl->peerEccDsaKeyPresent = 1;
            if (wc_ecc_make_key_ex(ssl->rng, 32, ssl->peerEccDsaKey,
                    ECC_SECP256R1) != 0 ||
                wc_ecc_sign_hash(data, WC_SHA256_DIGEST_SIZE, msg + 4, &sigSz,
                    ssl->rng, ssl->peerEccDsaKey) != 0)
                goto done;
        }
        c16toa((word16)sigSz, msg + 2);
        wolfSSL_SSLSetIOSend(ssl, wb_discard_send);
        ret = DoTls13CertificateVerify(ssl, msg, &idx, sigSz + 4);
    done:
        if (ret != 0 || !ssl->options.peerAuthGood ||
                !ssl->options.havePeerVerify || idx != sigSz + 4) {
            printf("  [wb] CertificateVerify row %d returned %d at %u\n",
                row, ret, (unsigned)idx);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
}
#else
static void wb_certificate_verify_rsa_slot(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && !defined(NO_WOLFSSL_SERVER) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
/* The stateless listener manages its own transcript. Only the stateful
 * sender should replace the running hash when emitting a cookie retry. */
static void wb_dtls_cookie_transcript(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfDTLSv1_3_server_method());
    static const byte secret[32] = { 5 };
    int stateful;

    if (ctx == NULL || wolfSSL_CTX_use_certificate_file(ctx,
            "certs/server-cert.der", WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS ||
            wolfSSL_CTX_use_PrivateKey_file(ctx, "certs/server-key.der",
                WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS) {
        WB_NOTE("DTLS retry server credential setup failed");
        wb_fail = 1;
        wolfSSL_CTX_free(ctx);
        return;
    }
    for (stateful = 0; stateful <= 1; stateful++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        byte before[WC_SHA256_DIGEST_SIZE];
        byte after[WC_SHA256_DIGEST_SIZE];
        byte empty[WC_SHA256_DIGEST_SIZE];
        Dtls13Epoch* saved;
        int ret;

        if (ssl == NULL) {
            wb_fail = 1;
            break;
        }
        ssl->options.dtlsStateful = 0;
        ssl->options.cipherSuite0 = TLS13_BYTE;
        ssl->options.cipherSuite = TLS_AES_128_GCM_SHA256;
        if (SetCipherSpecs(ssl) != 0 ||
                wolfSSL_send_hrr_cookie(ssl, secret, sizeof(secret)) !=
                    WOLFSSL_SUCCESS ||
                GetMsgHash(ssl, empty) != WC_SHA256_DIGEST_SIZE ||
                HashRaw(ssl, (const byte*)"abc", 3) != 0 ||
                GetMsgHash(ssl, before) != WC_SHA256_DIGEST_SIZE) {
            WB_NOTE("DTLS retry transcript setup failed");
            wb_fail = 1;
            wolfSSL_free(ssl);
            break;
        }
        /* Stop at Dtls13HandshakeSend, after the transcript decision. */
        ssl->options.dtlsStateful = (byte)stateful;
        saved = ssl->dtls13EncryptEpoch;
        ssl->dtls13EncryptEpoch = NULL;
        ret = SendTls13ServerHello(ssl, hello_retry_request);
        ssl->dtls13EncryptEpoch = saved;
        if (ret != WC_NO_ERR_TRACE(BAD_STATE_E) ||
                GetMsgHash(ssl, after) != WC_SHA256_DIGEST_SIZE ||
                XMEMCMP(before, empty, sizeof(before)) == 0 ||
                XMEMCMP(after, stateful ? empty : before, sizeof(after)) != 0) {
            printf("  [wb] DTLS retry stateful %d returned %d\n", stateful,
                ret);
            wb_fail = 1;
        }
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(ctx);
}
#else
static void wb_dtls_cookie_transcript(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(WB_HELLO_EXTENSIONS) && \
    defined(HAVE_ECH)
/* A lookup without an ECH object must leave the ordinary ServerHello
 * intact, just like an extension that carries no acceptance. */
static void wb_server_hello_ech_data(void)
{
    int row;

    if (wb_ctx_c == NULL)
        return;
    for (row = 0; row < 2; row++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        WOLFSSL_ECH ech;
        TLSX ext;
        int ret;

        if (ssl == NULL) {
            wb_fail = 1;
            return;
        }
        XMEMSET(&ext, 0, sizeof(ext));
        XMEMSET(&ech, 0, sizeof(ech));
        ech.state = ECH_WRITE_NONE;
        ext.type = TLSX_ECH;
        ext.data = row ? &ech : NULL;
        ssl->options.disableECH = 0;
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->options.groupMessages = 1;
        ssl->options.cipherSuite0 = TLS13_BYTE;
        ssl->options.cipherSuite = TLS_AES_128_GCM_SHA256;
        ret = SetCipherSpecs(ssl);
        wb_ech_entry = &ext;
        if (ret == 0)
            ret = SendTls13ServerHello(ssl, server_hello);
        if (wb_ech_entry != NULL || ret != 0 ||
                ssl->options.serverState != SERVER_HELLO_COMPLETE ||
                ssl->buffers.outputBuffer.length <= RECORD_HEADER_SZ ||
                ssl->buffers.outputBuffer.buffer[RECORD_HEADER_SZ] !=
                    server_hello) {
            printf("  [wb] ServerHello ECH row %d returned %d\n", row, ret);
            wb_fail = 1;
        }
        wb_ech_entry = NULL;
        ssl->options.side = WOLFSSL_CLIENT_END;
        wolfSSL_free(ssl);
    }
}
#else
static void wb_server_hello_ech_data(void) { }
#endif

#if defined(WB_HAVE_SSL_FIXTURE) && defined(WB_VERIFY_RESERVE)
/* Retain a real allocation while reporting a reservation short of the
 * handshake header, then one large enough only for the header. */
static void wb_short_verify_reservation(void)
{
    int row;

    if (wb_ctx_c == NULL)
        return;
    for (row = 0; row < 3; row++) {
        WOLFSSL* ssl = wolfSSL_new(wb_ctx_c);
        int ret;

        if (ssl == NULL || wolfSSL_use_PrivateKey_file(ssl,
                "certs/server-key.der", WOLFSSL_FILETYPE_ASN1) !=
                WOLFSSL_SUCCESS) {
            WB_NOTE("CertificateVerify key setup failed");
            wb_fail = 1;
            wolfSSL_free(ssl);
            return;
        }
        ssl->options.sendVerify = SEND_CERT;
        ssl->options.hashAlgo = sha256_mac;
        ssl->options.cipherSuite0 = TLS13_BYTE;
        ssl->options.cipherSuite = TLS_AES_128_GCM_SHA256;
        ret = SetCipherSpecs(ssl);
        wb_short_ssl = ssl;
        wb_short_size = row == 2 ? 0 :
            RECORD_HEADER_SZ + HANDSHAKE_HEADER_SZ - 1 + row;
        wb_stop_hash = &ssl->hsHashes->hashSha256;
        if (ret == 0)
            ret = SendTls13CertificateVerify(ssl);
        wb_stop_hash = NULL;
        if (wb_short_ssl == NULL)
            ssl->buffers.outputBuffer.bufferSize = wb_reserved;
        if (wb_short_ssl != NULL ||
                ret != (row == 2 ? WC_NO_ERR_TRACE(WC_HW_E) :
                                   WC_NO_ERR_TRACE(BUFFER_E)) ||
                ssl->buffers.outputBuffer.length != 0) {
            printf("  [wb] short reservation row %d returned %d\n", row, ret);
            wb_fail = 1;
        }
        wb_short_ssl = NULL;
        wolfSSL_free(ssl);
    }
}
#else
static void wb_short_verify_reservation(void) { }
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
    wb_ech_confirmation_transcript();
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
    wb_ticket_send_limits();
    wb_buffered_handshake_resume();
    wb_client_version_fallback();
    wb_certificate_verify_context();
    wb_handshake_version_allocation();
    wb_server_hello_fields();
    wb_client_hello_session_versions();
    wb_client_hello_legacy_versions();
    wb_encrypted_extensions_early_data();
    wb_certificate_request_credentials();
    wb_certificate_request_contexts();
    wb_post_handshake_cert_response();
    wb_accept_credentials();
    wb_first_peer_message();
    wb_hello_transcript_cache();
    wb_stapled_certificate_fragments(0);
#ifdef WB_HAVE_INTERMEDIATE_STAPLE
    wb_stapled_certificate_fragments(1);
#endif
#if defined(WB_HAVE_SSL_FIXTURE) && defined(WOLFSSL_DTLS13) && !defined(NO_CERTS)
    wb_dtls_certificate_size();
#endif
    wb_client_stapling_requests();
    wb_certificate_verify_peer_key();
    wb_signature_capacity();
    wb_short_verify_reservation();
    wb_server_hello_ech_data();
    wb_dtls_cookie_transcript();
    wb_certificate_verify_rsa_slot();
    wb_finished_client_auth();
    wb_external_psk_server_auth();
    wb_hrr_cookie_hmac_errors();
    wb_server_psk_extension();
    wb_external_psk_modes();
    wb_ticket_bindings();
    wb_ticket_nonce_capacity();
    wb_psk_mode_fallback();
    wb_client_hello_extensions();
    wb_retry_key_shares();
    wb_resume_hello_retry();
    wb_server_hello_session_echo();
    wb_server_hello_psk_selection();
    wb_server_hello_without_supported_versions();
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
    return wb_fail;
}
