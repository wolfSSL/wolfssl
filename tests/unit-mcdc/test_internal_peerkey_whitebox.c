/* test_internal_peerkey_whitebox.c -- MC/DC white-box driver for the
 * file-static peer-key and peer-certificate guards in src/internal.c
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
 * These are the "no peer key" and "nothing decoded" guards of internal.c.
 * Every one of them is file-static, and every one of them is a rejection that
 * only fires for a peer key or a decoded certificate that the handshake code
 * would already have refused upstream:
 *
 *   EcMakeKey        -- the three `!peerKey || !peerKeyPresent || !peerKey->dp`
 *                       guards, one per curve family. The caller only reaches
 *                       EcMakeKey after the peer's key has been imported, so
 *                       on every API-driven call all of these are false.
 *   SetCurveId       -- `key == NULL || key->dp == NULL` on a key the server
 *                       key-exchange builder just created itself.
 *   RpkIsTrusted     -- the spki/spkiSz operands, pinned by a caller that has
 *                       already length-checked the SubjectPublicKeyInfo.
 *   CopyDecodedPubKey / CopyDecodedSig -- `publicKey != NULL && pubKeySize`
 *                       and `signature != NULL && sigLength`, pinned true by
 *                       any certificate that parsed at all.
 *   ProcessPeerCertParse -- its argument guard, pinned false by its one caller.
 *   ProcessCSR_ex    -- `csr && !csr->ssl`, where the back-pointer is set on
 *                       the first pass and never seen unset again.
 *
 * SHORT-CIRCUIT IS THE WHOLE GAME: one call per uncovered operand, everything
 * else in that call valid, plus one all-valid call as the shared partner.
 *
 * WHERE THE ALL-VALID PARTNER IS BUILT RATHER THAN BORROWED. For the EcMakeKey
 * guards the false partner has to actually generate a key, so the fixture
 * carries a real WC_RNG and a real ECC/X25519 peer key and lets the function
 * run to completion, freeing the ephemeral key afterwards with FreeKey(). Two
 * of the three EcMakeKey arms (X25519 on TLS 1.2, and the static-ECDH arm) are
 * not exercised by any suite the campaign negotiates, so borrowing their
 * partner from the handshake runs would silently pair nothing.
 *
 * Rules, as for the sibling drivers:
 *   - options.h FIRST, or the smoke build compiles this with the feature
 *     macros undefined and it silently becomes a no-op that still exits 0.
 *   - Each target carries the SAME preprocessor guard that encloses it in
 *     internal.c.
 */

#include <wolfssl/options.h>

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(NO_CERTS) && \
    !defined(NO_ASN) && !defined(WOLFSSL_SMALL_CERT_VERIFY) && \
    !defined(IGNORE_KEY_EXTENSIONS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_RSA) && !defined(NO_SHA256)
    #define WB_PARSE_RESULTS
    #define ParseCertRelative wb_parse_relative
#endif
#include <src/internal.c>
#ifdef WB_PARSE_RESULTS
    #undef ParseCertRelative
#endif
#include "mcdc_fault_alloc.h"

#include <stdio.h>
#include <string.h>

#ifdef WB_PARSE_RESULTS
/* Only inject errors or restrict the decoded certificate attributes after a
 * successful decode. The trust lookup and signature checks still run. */
static int wb_cert_type = -1;
static int wb_cert_error;
static int wb_usage;
static int wb_cert_hits;
static int wb_v1_leaf;
WOLFSSL_LOCAL int ParseCertRelative(DecodedCert*, int, int,
    WOLFSSL_CERT_MANAGER*, Signer*);
int wb_parse_relative(DecodedCert* cert, int type, int verify,
    WOLFSSL_CERT_MANAGER* cm, Signer* extra)
{
    int ret = ParseCertRelative(cert, type, verify, cm, extra);

    if (ret == 0 && type == wb_cert_type && verify != NO_VERIFY) {
        wb_cert_hits++;
        if (wb_cert_error != 0)
            return wb_cert_error;
        if (type == CHAIN_CERT_TYPE)
            cert->isCA = 0;
        if (type == CERT_TYPE && wb_v1_leaf)
            cert->version = WOLFSSL_X509_V1;
        if (wb_usage != 0) {
            cert->extKeyUsageSet = 1;
            cert->extKeyUsage = (word16)wb_usage;
        }
    }
    return ret;
}
#endif


#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12)

static int g_calls;

typedef struct WbFix {
    WOLFSSL*              ssl;
    WOLFSSL_CTX*          ctx;
    WOLFSSL_CERT_MANAGER* cm;
    WC_RNG                rng;
    int                   rngOk;
} WbFix;

static void wb_reset(WbFix* f)
{
    XMEMSET(f->ssl, 0, sizeof(*f->ssl));
    XMEMSET(f->ctx, 0, sizeof(*f->ctx));
    XMEMSET(f->cm, 0, sizeof(*f->cm));
    f->ssl->ctx = f->ctx;
    f->ssl->ctx->cm = f->cm;
    f->ssl->heap = NULL;
    f->ssl->devId = INVALID_DEVID;
    f->ssl->version.major = SSLv3_MAJOR;
    f->ssl->version.minor = TLSv1_2_MINOR;
    if (f->rngOk)
        f->ssl->rng = &f->rng;
}

#if !defined(NO_WOLFSSL_SERVER) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_CERTS) && !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    !defined(NO_PSK) && defined(HAVE_ECC) && !defined(MCDC_FA_UNAVAILABLE) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
#define WB_PEER_IMPORT
/* Stop at allocation, immediately after the local key presence checks.
 * No private operation or peer point decoding is needed for these rows. */
static int wb_peer_import(WbFix* f)
{
    static const int curves[] = {
        ECC_SECP256R1_OID,
#ifdef HAVE_CURVE25519
        ECC_X25519_OID,
#endif
#ifdef HAVE_CURVE448
        ECC_X448_OID,
#endif
    };
    byte input[] = { 1, 0 };
    size_t i;
    int row, failed = 0;

    mcdc_fa_install();
    for (i = 0; i < XELEM_CNT(curves); i++) {
        for (row = 0; row < 4; row++) {
            byte cb = 1;
            DckeArgs args;
            int ret;
            int missing = row == 0 || (i == 0 && row == 3);

            wb_reset(f);
            XMEMSET(&args, 0, sizeof(args));
            f->ssl->ecdhCurveOID = curves[i];
            f->ssl->specs.kea = row < 2 ? ecdhe_psk_kea : ecc_diffie_hellman_kea;
            f->ssl->specs.static_ecdh = row != 3;
            f->ssl->eccTempKeyPresent = row == 1;
            mcdc_fa_arm_only(1);
            ret = ImportPeerECCKey(f->ssl, input, &args, sizeof(input),
                                    NULL, &cb);
            mcdc_fa_disarm();
            if (cb || ret != (missing ? WC_NO_ERR_TRACE(ECC_MAKEKEY_ERROR) :
                                        WC_NO_ERR_TRACE(MEMORY_E)))
                failed = 1;
        }
    }
    mcdc_fa_restore();
    return failed;
}

/* A missing certificate must stop a required-auth exchange before the
 * key reader. Otherwise an empty payload reaches its size check. */
static int wb_peer_certificate_required(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
    int row, failed = 0;
    if (ctx == NULL)
        return 1;
    for (row = 0; row < 6; row++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        byte input = 0;
        word32 idx = 0;
        int ret;

        if (ssl == NULL) {
            failed = 1;
            break;
        }
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->options.clientState = CLIENT_HELLO_COMPLETE;
        ssl->options.verifyNone = 0;
        ssl->options.failNoCert = row < 2;
        ssl->options.havePeerCert = row == 1;
        ssl->specs.kea = ecc_diffie_hellman_kea;
        ssl->specs.static_ecdh = row >= 3;
        ssl->ecdhCurveOID = row == 4 ? ECC_X25519_OID : row == 5 ?
            ECC_X448_OID : ECC_SECP256R1_OID;
        ret = DoClientKeyExchange(ssl, &input, &idx, 0);
        if (row == 0 ? ret != WC_NO_ERR_TRACE(NO_PEER_CERT) :
                row == 3 ? ret >= 0 : ret != WC_NO_ERR_TRACE(BUFFER_ERROR)) {
            printf("peer certificate row %d returned %d\n", row, ret);
            failed = 1;
        }
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

#if defined(HAVE_PK_CALLBACKS) && (defined(HAVE_CURVE25519) || \
    defined(HAVE_CURVE448))
static int wb_callback_key_selection(WbFix* f)
{
    WOLFSSL* ssl = f->ssl;
    int side, attached, present;
    int failed = 0;
#ifdef HAVE_CURVE25519
    curve25519_key x25519;
    curve25519_key* selected25519 = NULL;
#endif
#ifdef HAVE_CURVE448
    curve448_key x448;
    curve448_key* selected448 = NULL;
#endif
#ifdef HAVE_CURVE25519
    if (wc_curve25519_init(&x25519) != 0)
        return 1;
    failed |= X25519GetKey(NULL, &selected25519) != WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    failed |= X25519GetKey(ssl, NULL) != WC_NO_ERR_TRACE(BAD_FUNC_ARG);
#endif
#ifdef HAVE_CURVE448
    XMEMSET(&x448, 0, sizeof(x448));
    failed |= X448GetKey(NULL, &selected448) != WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    failed |= X448GetKey(ssl, NULL) != WC_NO_ERR_TRACE(BAD_FUNC_ARG);
#endif
    wb_reset(f);
    for (side = 0; side < 2; side++) {
        ssl->options.side = side ? WOLFSSL_SERVER_END : WOLFSSL_CLIENT_END;
        for (attached = 0; attached < 2; attached++) {
            for (present = 0; present < 2; present++) {
                int expected = 0;
                if (side && !present)
                    expected = WC_NO_ERR_TRACE(NO_PRIVATE_KEY);
                else if (!attached || !present)
                    expected = WC_NO_ERR_TRACE(NO_PEER_KEY);
                ssl->eccTempKeyPresent = (byte)present;
#ifdef HAVE_CURVE25519
                ssl->peerX25519Key = !side && attached ? &x25519 : NULL;
                ssl->peerX25519KeyPresent = (byte)present;
                ssl->eccTempKey = side && attached ? (ecc_key*)&x25519 : NULL;
                selected25519 = NULL;
                failed |= X25519GetKey(ssl, &selected25519) != expected;
                failed |= selected25519 != (expected == 0 ? &x25519 : NULL);
#endif
#ifdef HAVE_CURVE448
                ssl->peerX448Key = !side && attached ? &x448 : NULL;
                ssl->peerX448KeyPresent = (byte)present;
                ssl->eccTempKey = side && attached ? (ecc_key*)&x448 : NULL;
                selected448 = NULL;
                failed |= X448GetKey(ssl, &selected448) != expected;
                failed |= selected448 != (expected == 0 ? &x448 : NULL);
#endif
            }
        }
    }
#ifdef HAVE_CURVE25519
    {
        curve25519_key noParams;
        XMEMSET(&noParams, 0, sizeof(noParams));
        ssl->options.side = WOLFSSL_CLIENT_END;
        ssl->peerX25519Key = &noParams;
        ssl->peerX25519KeyPresent = 1;
        selected25519 = NULL;
        failed |= X25519GetKey(ssl, &selected25519) != WC_NO_ERR_TRACE(NO_PEER_KEY);
        failed |= selected25519 != NULL;
    }
    wc_curve25519_free(&x25519);
#endif
    wb_reset(f);
    return failed;
}
#endif

#if defined(HAVE_PK_CALLBACKS) && !defined(WOLFSSL_ASYNC_CRYPT) && \
    (defined(HAVE_ECC) || defined(HAVE_ED25519_VERIFY) || \
     defined(HAVE_ED448_VERIFY))
#define WB_PEER_VERIFY_CALLBACK
typedef struct WbVerifyResult {
    int status;
    int valid;
    const byte* key;
    word32 keySz;
    int calls;
} WbVerifyResult;

static int wb_verify_callback(WOLFSSL* ssl, const byte* sig, word32 sigSz,
    const byte* msg, word32 msgSz, const byte* key, word32 keySz, int* valid,
    void* ctx)
{
    WbVerifyResult* row = (WbVerifyResult*)ctx;
    (void)ssl;
    if (row == NULL || key != row->key || keySz != row->keySz ||
            sig == NULL || sigSz != 1 || msg == NULL || msgSz != 32)
        return WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    row->calls++;
    *valid = row->valid;
    return row->status;
}

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && !defined(NO_CERTS)
#ifndef NO_RSA
static int wb_rsa_device_error(WOLFSSL* ssl, byte* sig, word32 sigSz,
    byte** out, const byte* key, word32 keySz, void* ctx)
{
    if (ssl == NULL || sig == NULL || sigSz != 1 || out == NULL ||
            key != ctx || keySz != 3)
        return WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    return WC_NO_ERR_TRACE(WC_HW_E);
}
#endif
#endif

static int wb_signature_callbacks(WbFix* f)
{
    WbVerifyResult row;
    byte sig = 1, msg[32] = {0}, keyDer[] = {1, 2, 3};
    buffer keyInfo;
    int error, valid, withKey, failed = 0;
    wb_reset(f);
    keyInfo.buffer = keyDer;
    keyInfo.length = sizeof(keyDer);
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && !defined(NO_CERTS)
#ifndef NO_RSA
    {
        byte* out = NULL;
        if (SigPkCbRsaVerify(&sig, 1, &out, keyDer, sizeof(keyDer), NULL) !=
                WC_NO_ERR_TRACE(NOT_COMPILED_IN) ||
            SigPkCbRsaVerify(&sig, 1, &out, keyDer, sizeof(keyDer), f->ssl) !=
                WC_NO_ERR_TRACE(NOT_COMPILED_IN))
            failed = 1;
        wolfSSL_CTX_SetRsaVerifyCb(f->ctx, wb_rsa_device_error);
        wolfSSL_SetRsaVerifyCtx(f->ssl, keyDer);
        if (SigPkCbRsaVerify(&sig, 1, &out, keyDer, sizeof(keyDer), f->ssl) !=
                WC_NO_ERR_TRACE(WC_HW_E) || out != NULL)
            failed = 1;
    }
#endif
#ifdef HAVE_ECC
    if (SigPkCbEccVerify(&sig, 1, msg, sizeof(msg), keyDer, sizeof(keyDer),
            &valid, NULL) != WC_NO_ERR_TRACE(NOT_COMPILED_IN) ||
        SigPkCbEccVerify(&sig, 1, msg, sizeof(msg), keyDer, sizeof(keyDer),
            &valid, f->ssl) != WC_NO_ERR_TRACE(NOT_COMPILED_IN))
        failed = 1;
#endif
#endif
#ifdef HAVE_ECC
    wolfSSL_CTX_SetEccVerifyCb(f->ctx, wb_verify_callback);
    wolfSSL_SetEccVerifyCtx(f->ssl, &row);
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && !defined(NO_CERTS)
    XMEMSET(&row, 0, sizeof(row));
    row.key = keyDer;
    row.keySz = sizeof(keyDer);
    row.status = WC_NO_ERR_TRACE(WC_HW_E);
    if (SigPkCbEccVerify(&sig, 1, msg, sizeof(msg), keyDer, sizeof(keyDer),
            &valid, f->ssl) != WC_NO_ERR_TRACE(WC_HW_E) || row.calls != 1)
        failed = 1;
#endif
#endif
#ifdef HAVE_ED25519_VERIFY
    wolfSSL_CTX_SetEd25519VerifyCb(f->ctx, wb_verify_callback);
    wolfSSL_SetEd25519VerifyCtx(f->ssl, &row);
#endif
#ifdef HAVE_ED448_VERIFY
    wolfSSL_CTX_SetEd448VerifyCb(f->ctx, wb_verify_callback);
    wolfSSL_SetEd448VerifyCtx(f->ssl, &row);
#endif
    for (withKey = 0; withKey < 2; withKey++) {
        buffer* info = withKey ? &keyInfo : NULL;
        row.key = withKey ? keyDer : NULL;
        row.keySz = withKey ? sizeof(keyDer) : 0;
        for (error = 0; error < 2; error++) {
            for (valid = 0; valid < 2; valid++) {
                int expected = error || !valid ?
                    WC_NO_ERR_TRACE(VERIFY_SIGN_ERROR) : 0;
                row.status = error ? WC_NO_ERR_TRACE(WC_HW_E) : 0;
                row.valid = valid;
#ifdef HAVE_ECC
                row.calls = 0;
                failed |= EccVerify(f->ssl, &sig, 1, msg, sizeof(msg),
                    NULL, info) != (error ? row.status : expected);
                failed |= row.calls != 1;
#endif
#ifdef HAVE_ED25519_VERIFY
                row.calls = 0;
                failed |= Ed25519Verify(f->ssl, &sig, 1, msg, sizeof(msg),
                    NULL, info) != expected;
                failed |= row.calls != 1;
#endif
#ifdef HAVE_ED448_VERIFY
                row.calls = 0;
                failed |= Ed448Verify(f->ssl, &sig, 1, msg, sizeof(msg),
                    NULL, info) != expected;
                failed |= row.calls != 1;
#endif
            }
        }
    }
    wb_reset(f);
    return failed;
}
#endif

#if defined(HAVE_PK_CALLBACKS) && defined(HAVE_ECC) && \
    !defined(WOLFSSL_ASYNC_CRYPT) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
#define WB_ECC_KEYGEN_CALLBACK
typedef struct WbEccKeyGen {
    int reply;
    int returnParams;
    unsigned int size;
    int curve;
} WbEccKeyGen;

static int wb_keygen_callback(WOLFSSL* ssl, ecc_key* key, unsigned int keySz,
    int curve, void* ctx)
{
    WbEccKeyGen* row = (WbEccKeyGen*)ctx;
    (void)ssl;
    row->size = keySz;
    row->curve = curve;
    if (row->reply == 0 && row->returnParams)
        return wc_ecc_set_curve(key, 32, ECC_SECP256R1);
    return row->reply;
}

static int wb_keygen_parameters(WbFix* f)
{
    WbEccKeyGen row;
    ecc_key peer, emptyPeer;
    int peerState, error, supply, failed = 0;
    if (wc_ecc_get_curve_idx(ECC_SECP256R1) == ECC_CURVE_INVALID)
        return 0;
    if (wc_ecc_init(&peer) != 0)
        return 1;
    if (wc_ecc_set_curve(&peer, 32, ECC_SECP256R1) != 0) {
        wc_ecc_free(&peer);
        return 1;
    }
    XMEMSET(&emptyPeer, 0, sizeof(emptyPeer));
    wb_reset(f);
    wolfSSL_CTX_SetEccKeyGenCb(f->ctx, wb_keygen_callback);
    wolfSSL_SetEccKeyGenCtx(f->ssl, &row);
    for (peerState = 0; peerState < 3; peerState++) {
        ecc_key* selectedPeer = peerState == 2 ? &peer :
                                peerState == 1 ? &emptyPeer : NULL;
        for (error = 0; error < 2; error++) {
            for (supply = 0; supply < 2; supply++) {
                ecc_key key;
                if (wc_ecc_init(&key) != 0) {
                    failed = 1;
                    goto done;
                }
                f->ssl->ecdhCurveOID = 0;
                f->ssl->eccTempKeySz = 48;
                row.reply = error ? WC_NO_ERR_TRACE(WC_HW_E) : 0;
                row.returnParams = supply;
                row.size = 0;
                row.curve = -1;
                failed |= EccMakeKey(f->ssl, &key, selectedPeer) != row.reply;
                failed |= row.size != (peerState == 2 ? 32U : 48U);
                failed |= row.curve != (peerState == 2 ? ECC_SECP256R1 :
                                                         ECC_CURVE_DEF);
                failed |= f->ssl->ecdhCurveOID !=
                    (word32)(supply && !error ? peer.dp->oidSum : 0);
                wc_ecc_free(&key);
            }
        }
    }
done:
    wc_ecc_free(&peer);
    wb_reset(f);
    return failed;
}
#endif

/* ------------------------------------------------------------------ EcMakeKey
 *
 * Three guards, one per curve family, all of the same shape: reject when the
 * peer key is absent, not marked present, or carries no domain parameters.
 * Each arm is selected by a "present" flag or by ssl->specs, so the driver
 * enters exactly one arm per call and every rejecting vector returns
 * NO_PEER_KEY without allocating anything. */
#if !defined(NO_WOLFSSL_CLIENT) && \
    (defined(HAVE_ECC) || defined(HAVE_CURVE25519) || defined(HAVE_CURVE448))

#ifdef HAVE_CURVE25519
static void wb_ecmakekey_x25519(WbFix* f)
{
    curve25519_key blank;
    curve25519_key peer;
    int            peerInit = 0;

    XMEMSET(&blank, 0, sizeof(blank));   /* never inited: dp stays NULL */

    /* operand 0: the "present" flag is set but there is no key object */
    wb_reset(f);
    f->ssl->peerX25519KeyPresent = 1;
    f->ssl->peerX25519Key = NULL;
    (void)EcMakeKey(f->ssl);
    g_calls++;

    /* operand 1: a key object with no domain parameters */
    f->ssl->peerX25519Key = &blank;
    (void)EcMakeKey(f->ssl);
    g_calls++;

    /* the shared false partner: a real peer key, so the function allocates an
     * ephemeral key and generates it. Needs the fixture RNG. */
    if (f->rngOk && wc_curve25519_init(&peer) == 0) {
        peerInit = 1;
        if (wc_curve25519_make_key(&f->rng, CURVE25519_KEYSIZE, &peer) == 0) {
            f->ssl->peerX25519Key = &peer;
            (void)EcMakeKey(f->ssl);
            g_calls++;
            FreeKey(f->ssl, (int)f->ssl->hsType, (void**)&f->ssl->hsKey);
        }
    }

    f->ssl->peerX25519Key = NULL;
    f->ssl->peerX25519KeyPresent = 0;
    if (peerInit)
        wc_curve25519_free(&peer);
}
#endif /* HAVE_CURVE25519 */

#ifdef HAVE_ECC
static void wb_ecmakekey_ecc(WbFix* f)
{
    ecc_key blank;
    ecc_key peer;
    int     peerInit = 0;
    int     havePeer = 0;

    XMEMSET(&blank, 0, sizeof(blank));   /* never inited: dp stays NULL */

    if (f->rngOk && wc_ecc_init(&peer) == 0) {
        peerInit = 1;
        havePeer = (wc_ecc_make_key(&f->rng, 32, &peer) == 0);
    }

    /* ---- static-ECDH arm: `!peerEccDsaKey || !peerEccDsaKeyPresent` ---- */

    /* operand 0 */
    wb_reset(f);
    f->ssl->specs.kea = ecc_diffie_hellman_kea;
    f->ssl->specs.static_ecdh = 1;
    f->ssl->eccTempKeySz = 32;
    f->ssl->peerEccDsaKey = NULL;
    f->ssl->peerEccDsaKeyPresent = 1;
    (void)EcMakeKey(f->ssl);
    g_calls++;

    /* operand 1: a key object that is not marked present */
    f->ssl->peerEccDsaKey = &blank;
    f->ssl->peerEccDsaKeyPresent = 0;
    (void)EcMakeKey(f->ssl);
    g_calls++;

    /* false partner: a real fixed-ECDH peer key. EccMakeKey() sizes the
     * ephemeral key from ssl->peerEccKey, so that one is populated too. */
    if (havePeer) {
        f->ssl->peerEccDsaKey = &peer;
        f->ssl->peerEccDsaKeyPresent = 1;
        f->ssl->peerEccKey = &peer;
        f->ssl->peerEccKeyPresent = 1;
        (void)EcMakeKey(f->ssl);
        g_calls++;
        FreeKey(f->ssl, (int)f->ssl->hsType, (void**)&f->ssl->hsKey);
    }

    /* ---- ephemeral arm: `!peerEccKey || !peerEccKeyPresent || !dp` ---- */

    /* operand 0 */
    wb_reset(f);
    f->ssl->specs.kea = ecc_diffie_hellman_kea;
    f->ssl->specs.static_ecdh = 0;
    f->ssl->eccTempKeySz = 32;
    f->ssl->peerEccKey = NULL;
    f->ssl->peerEccKeyPresent = 1;
    (void)EcMakeKey(f->ssl);
    g_calls++;

    /* operand 1: present flag clear */
    f->ssl->peerEccKey = &blank;
    f->ssl->peerEccKeyPresent = 0;
    (void)EcMakeKey(f->ssl);
    g_calls++;

    /* operand 2: present, but no domain parameters on the key */
    f->ssl->peerEccKeyPresent = 1;
    (void)EcMakeKey(f->ssl);
    g_calls++;

    /* false partner for all three */
    if (havePeer) {
        f->ssl->peerEccKey = &peer;
        f->ssl->peerEccKeyPresent = 1;
        (void)EcMakeKey(f->ssl);
        g_calls++;
        FreeKey(f->ssl, (int)f->ssl->hsType, (void**)&f->ssl->hsKey);
    }

    f->ssl->peerEccKey = NULL;
    f->ssl->peerEccKeyPresent = 0;
    f->ssl->peerEccDsaKey = NULL;
    f->ssl->peerEccDsaKeyPresent = 0;
    if (peerInit)
        wc_ecc_free(&peer);
}
#endif /* HAVE_ECC */
#endif /* !NO_WOLFSSL_CLIENT && (HAVE_ECC || HAVE_CURVE25519 || HAVE_CURVE448) */

/* ----------------------------------------------------------------- SetCurveId
 *
 * `if (key == NULL || key->dp == NULL)`. The caller hands it a key it has just
 * generated, so neither operand ever flips. */
#if !defined(NO_WOLFSSL_SERVER) && defined(HAVE_ECC)
static void wb_set_curve_id(WbFix* f)
{
    ecc_key blank;
    ecc_key key;
    int     keyInit = 0;

    (void)f;
    XMEMSET(&blank, 0, sizeof(blank));

    /* operand 0 */
    (void)SetCurveId(NULL);
    g_calls++;

    /* operand 1: a key with no domain parameters */
    (void)SetCurveId(&blank);
    g_calls++;

    /* false partner: a key with a curve set, which reaches GetCurveByOID */
    if (f->rngOk && wc_ecc_init(&key) == 0) {
        keyInit = 1;
        if (wc_ecc_make_key(&f->rng, 32, &key) == 0) {
            (void)SetCurveId(&key);
            g_calls++;
        }
    }
    if (keyInit)
        wc_ecc_free(&key);
}
#endif /* !NO_WOLFSSL_SERVER && HAVE_ECC */

/* --------------------------------------------------------------- RpkIsTrusted
 *
 * `if ((cfg->expectedRpkCnt > 0) && (spki != NULL) && (spkiSz > 0))`. The
 * caller has already parsed a SubjectPublicKeyInfo, so operands 1 and 2 are
 * pinned true; only the pin count ever varies. */
#if defined(HAVE_RPK) && !defined(NO_SHA256) && !defined(NO_CERTS)
static void wb_rpk_is_trusted(WbFix* f)
{
    byte spki[64];

    XMEMSET(spki, 0x5A, sizeof(spki));

    wb_reset(f);
    f->ssl->options.rpkConfig.expectedRpkCnt = 1;
    XMEMSET(f->ssl->options.rpkConfig.expectedRpk[0], 0,
            WC_SHA256_DIGEST_SIZE);

    /* operand 1: pins configured, but nothing presented */
    (void)RpkIsTrusted(f->ssl, NULL, (word32)sizeof(spki));
    g_calls++;

    /* operand 2: something presented, but of zero length */
    (void)RpkIsTrusted(f->ssl, spki, 0);
    g_calls++;

    /* the shared true partner: all three operands true, so the SPKI is
     * hashed and compared against the pin (which will not match). */
    (void)RpkIsTrusted(f->ssl, spki, (word32)sizeof(spki));
    g_calls++;
}
#endif /* HAVE_RPK && !NO_SHA256 && !NO_CERTS */

/* -------------------------------------- CopyDecodedPubKey / CopyDecodedSig
 *
 * `dCert->publicKey != NULL && dCert->pubKeySize != 0` and
 * `dCert->signature != NULL && dCert->sigLength != 0`. A certificate that
 * parsed has both, so both decisions are pinned true and neither operand can
 * be shown independent. The DecodedCert here is a driver-owned shell: only the
 * four fields these two functions read are populated. */
#if !defined(NO_CERTS) && (defined(KEEP_PEER_CERT) || defined(SESSION_CERTS) || \
    defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL))
static void wb_copy_decoded(WbFix* f)
{
    WOLFSSL_X509* x509;
    DecodedCert*  dCert;
    byte          pub[32];
    byte          sig[32];

    (void)f;

    x509 = (WOLFSSL_X509*)XMALLOC(sizeof(*x509), NULL, DYNAMIC_TYPE_X509);
    dCert = (DecodedCert*)XMALLOC(sizeof(*dCert), NULL, DYNAMIC_TYPE_DCERT);
    if (x509 == NULL || dCert == NULL) {
        XFREE(x509, NULL, DYNAMIC_TYPE_X509);
        XFREE(dCert, NULL, DYNAMIC_TYPE_DCERT);
        return;
    }
    XMEMSET(pub, 0x11, sizeof(pub));
    XMEMSET(sig, 0x22, sizeof(sig));

    /* ---- CopyDecodedPubKey ---- */

    /* operand 0 false: no public key on the decoded cert */
    XMEMSET(x509, 0, sizeof(*x509));
    XMEMSET(dCert, 0, sizeof(*dCert));
    dCert->publicKey = NULL;
    dCert->pubKeySize = sizeof(pub);
    (void)CopyDecodedPubKey(x509, dCert, 0);
    g_calls++;

    /* operand 1 false: a public key pointer of zero length */
    XMEMSET(x509, 0, sizeof(*x509));
    XMEMSET(dCert, 0, sizeof(*dCert));
    dCert->publicKey = pub;
    dCert->pubKeySize = 0;
    (void)CopyDecodedPubKey(x509, dCert, 0);
    g_calls++;

    /* the shared true partner: both present, so the key is copied into the
     * X509. The copy is the only thing this driver has to give back. */
    XMEMSET(x509, 0, sizeof(*x509));
    XMEMSET(dCert, 0, sizeof(*dCert));
    dCert->publicKey = pub;
    dCert->pubKeySize = (word32)sizeof(pub);
    dCert->keyOID = ECDSAk;
    (void)CopyDecodedPubKey(x509, dCert, 0);
    g_calls++;
    XFREE(x509->pubKey.buffer, x509->heap, DYNAMIC_TYPE_PUBLIC_KEY);
    x509->pubKey.buffer = NULL;

    /* ---- CopyDecodedSig: only the length operand is open ---- */

    XMEMSET(x509, 0, sizeof(*x509));
    XMEMSET(dCert, 0, sizeof(*dCert));
    dCert->signature = sig;
    dCert->sigLength = 0;
    (void)CopyDecodedSig(x509, dCert);
    g_calls++;

    XMEMSET(x509, 0, sizeof(*x509));
    XMEMSET(dCert, 0, sizeof(*dCert));
    dCert->signature = sig;
    dCert->sigLength = (word32)sizeof(sig);
    dCert->signatureOID = CTC_SHA256wECDSA;
    (void)CopyDecodedSig(x509, dCert);
    g_calls++;
    XFREE(x509->sig.buffer, x509->heap, DYNAMIC_TYPE_SIGNATURE);
    x509->sig.buffer = NULL;

    XFREE(dCert, NULL, DYNAMIC_TYPE_DCERT);
    XFREE(x509, NULL, DYNAMIC_TYPE_X509);
}
#endif /* !NO_CERTS && (KEEP_PEER_CERT || SESSION_CERTS || OPENSSL_EXTRA...) */

/* ------------------------------------------------------- ProcessPeerCertParse
 *
 * `if (ssl == NULL || args == NULL || args->dCert == NULL)`. The one caller
 * owns all three, so no operand flips there. Each rejecting vector returns
 * BAD_FUNC_ARG before touching the certificate buffer.
 *
 * MC/DC's independence pair has to be demonstrated inside ONE binary's own
 * execution trace -- llvm-cov computes the covered/not-covered bit per
 * condition from a single profile, and the campaign's union is a logical OR
 * of those already-computed bits across binaries, not a merge of raw traces.
 * So an "accepting" vector recorded by the real handshake corpus can never
 * pair with a "rejecting" vector recorded by this driver; the false partner
 * has to be produced HERE. It is: a one-entry cert list carrying four
 * unparsable bytes, so ParseCertRelative() fails cleanly (ASN_PARSE_E) after
 * the guard instead of returning success -- the guard itself is all this
 * driver needs to exercise, not a real chain. */
#if !defined(NO_CERTS) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
static void wb_process_peer_cert_parse(WbFix* f)
{
    ProcPeerCertArgs args;
    DecodedCert      dCert;
    buffer           certs[1];
    byte             junk[4];
    byte*            subjectHash = NULL;
    int              alreadySigner = 0;

    wb_reset(f);
    XMEMSET(&args, 0, sizeof(args));
    XMEMSET(&dCert, 0, sizeof(dCert));
    args.dCert = &dCert;
    args.certIdx = 0;
    args.count = 0;

    /* operand 0 */
    (void)ProcessPeerCertParse(NULL, &args, CERT_TYPE, VERIFY, &subjectHash,
                               &alreadySigner);
    g_calls++;

    /* operand 1 */
    (void)ProcessPeerCertParse(f->ssl, NULL, CERT_TYPE, VERIFY, &subjectHash,
                               &alreadySigner);
    g_calls++;

#ifndef WOLFSSL_SMALL_CERT_VERIFY
    /* operand 2 -- compiled only when the decoded-cert operand is part of the
     * decision. Under WOLFSSL_SMALL_CERT_VERIFY it is not, and calling with a
     * NULL dCert would run on into the parser instead of being rejected. */
    args.dCert = NULL;
    (void)ProcessPeerCertParse(f->ssl, &args, CERT_TYPE, VERIFY, &subjectHash,
                               &alreadySigner);
    g_calls++;
    args.dCert = &dCert;
#endif

    /* the shared false partner: ssl, args and dCert all valid, so the guard
     * is false for every operand and the function runs on into the parser. */
    XMEMSET(junk, 0, sizeof(junk));
    certs[0].buffer = junk;
    certs[0].length = (word32)sizeof(junk);
    XMEMSET(&dCert, 0, sizeof(dCert));
    args.dCert = &dCert;
    args.dCertInit = 0;
    args.certs = certs;
    args.count = 1;
    args.certIdx = 0;
    /* The small verifier takes ownership of dCert during signature checks. */
    (void)ProcessPeerCertParse(f->ssl, &args, CERT_TYPE, NO_VERIFY, &subjectHash,
                               &alreadySigner);
    g_calls++;
    if (args.dCertInit)
        FreeDecodedCert(args.dCert);
}
#endif /* !NO_CERTS && (!NO_WOLFSSL_CLIENT || !WOLFSSL_NO_CLIENT_AUTH) */

/* --------------------------------------------------------------- ProcessCSR_ex
 *
 * `if (csr && !csr->ssl)`. The status-request extension is created with a NULL
 * back-pointer and filled in here on the first pass, so by the time any test
 * observes it the operand is pinned. All three vectors leave through the
 * BUFFER_ERROR exit below (neither status_request nor status_request_v2 is
 * set), so nothing is decoded and nothing is allocated. */
#if !defined(NO_CERTS) && defined(HAVE_CERTIFICATE_STATUS_REQUEST) && \
    !defined(WOLFSSL_NO_TLS12) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
static void wb_process_csr(WbFix* f)
{
    TLSX                      ext;
    CertificateStatusRequest* csr;
    byte                      input[32];
    word32                    idx;

    csr = (CertificateStatusRequest*)XMALLOC(sizeof(*csr), NULL,
                                             DYNAMIC_TYPE_TLSX);
    if (csr == NULL)
        return;
    XMEMSET(input, 0, sizeof(input));

    wb_reset(f);
    XMEMSET(&ext, 0, sizeof(ext));
    ext.type = TLSX_STATUS_REQUEST;
    ext.next = NULL;
    f->ssl->extensions = &ext;
    f->ssl->status_request = 0;
#ifdef HAVE_CERTIFICATE_STATUS_REQUEST_V2
    f->ssl->status_request_v2 = 0;
#endif

    /* operand 0 false: the extension carries no request object */
    ext.data = NULL;
    idx = 0;
    (void)ProcessCSR_ex(f->ssl, input, &idx, 0, 0);
    g_calls++;

    /* operands 0 and 1 true: a request whose back-pointer is not yet set */
    XMEMSET(csr, 0, sizeof(*csr));
    csr->ssl = NULL;
    ext.data = csr;
    idx = 0;
    (void)ProcessCSR_ex(f->ssl, input, &idx, 0, 0);
    g_calls++;

    /* operand 1 false: the back-pointer is already set */
    csr->ssl = f->ssl;
    idx = 0;
    (void)ProcessCSR_ex(f->ssl, input, &idx, 0, 0);
    g_calls++;

    f->ssl->extensions = NULL;
    XFREE(csr, NULL, DYNAMIC_TYPE_TLSX);
}
#endif /* !NO_CERTS && HAVE_CERTIFICATE_STATUS_REQUEST && !WOLFSSL_NO_TLS12 */

#if !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_STDIO_FILESYSTEM) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_RSA) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
#ifdef WOLFSSL_CHAIN_VERIFY_CB
static int wb_unexpected_chain_callback(WOLFSSL* ssl,
    const WOLFSSL_BUFFER_INFO* certs, int count, void* context)
{
    (void)ssl;
    (void)certs;
    (void)count;
    (void)context;
    return BAD_STATE_E;
}
#endif

static int wb_decode_again(WOLFSSL* ssl, ProcPeerCertArgs* args, int* ret)
{
#if defined(HAVE_PK_CALLBACKS) && !defined(HAVE_SECURE_RENEGOTIATION) && \
    !defined(WOLFSSL_POST_HANDSHAKE_AUTH)
    /* The fixture reuses the connection for independent decodes. */
    if (ssl->buffers.peerRsaKey.buffer != NULL) {
        XFREE(ssl->buffers.peerRsaKey.buffer, ssl->heap, DYNAMIC_TYPE_RSA);
        ssl->buffers.peerRsaKey.buffer = NULL;
        ssl->buffers.peerRsaKey.length = 0;
    }
#endif
    return ProcessPeerCertDecodeKey(ssl, args, ret);
}

static int wb_decode_peer_key(const char* path, int sizeError)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    WOLFSSL* ssl = ctx != NULL ? wolfSSL_new(ctx) : NULL;
    ProcPeerCertArgs args;
    DecodedCert* cert = NULL;
    byte der[2048];
    FILE* file;
    size_t length;
    word32 pubKeySize;
    int ret;
    int failed = 1;

    if (ssl == NULL)
        goto done;
    file = fopen(path, "rb");
    if (file == NULL)
        goto done;
    length = fread(der, 1, sizeof(der), file);
    fclose(file);
    if (length == 0 || length == sizeof(der))
        goto done;
    cert = (DecodedCert*)XMALLOC(sizeof(*cert), ssl->heap, DYNAMIC_TYPE_DCERT);
    if (cert == NULL)
        goto done;
    InitDecodedCert(cert, der, (word32)length, ssl->heap);
    if (DecodeToKey(cert, 0) < 0)
        goto done;
    XMEMSET(&args, 0, sizeof(args));
    args.dCert = cert;
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER, NULL);

    /* Accept the committed fixtures even under a stricter build default. */
    ssl->options.minRsaKeySz = 256;
#if defined(HAVE_ECC) || defined(HAVE_ED25519) || defined(HAVE_ED448)
    ssl->options.minEccKeySz = 32;
#endif

#ifndef MCDC_FA_UNAVAILABLE
    ret = 0;
    mcdc_fa_install();
    mcdc_fa_arm_only(1);
    if (wb_decode_again(ssl, &args, &ret) != 0)
        ret = WC_NO_ERR_TRACE(BAD_STATE_E);
    mcdc_fa_restore();
    if (ret != WC_NO_ERR_TRACE(PEER_KEY_ERROR))
        goto done;
#endif

    /* Leave the real fixture intact and simulate an absent key payload. */
    pubKeySize = cert->pubKeySize;
    cert->pubKeySize = 0;
    ret = 0;
    if (wb_decode_again(ssl, &args, &ret) != 0)
        ret = WC_NO_ERR_TRACE(BAD_STATE_E);
    cert->pubKeySize = pubKeySize;
    if (ret != WC_NO_ERR_TRACE(PEER_KEY_ERROR))
        goto done;

    ret = 0;
    if (wb_decode_again(ssl, &args, &ret) != 0 || ret != 0)
        goto done;

    ssl->options.minRsaKeySz = 512;
#if defined(HAVE_ECC) || defined(HAVE_ED25519) || defined(HAVE_ED448)
    ssl->options.minEccKeySz = 128;
#endif
    if (wb_decode_again(ssl, &args, &ret) != 0 || ret != sizeError)
        goto done;
    ret = WC_NO_ERR_TRACE(ASN_NO_SIGNER_E);
    if (wb_decode_again(ssl, &args, &ret) != 0 ||
        ret != WC_NO_ERR_TRACE(ASN_NO_SIGNER_E))
        goto done;
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_NONE, NULL);
    ret = 0;
    if (wb_decode_again(ssl, &args, &ret) != 0 || ret != 0)
        goto done;
#ifdef WOLFSSL_CHAIN_VERIFY_CB
    /* Delegating chain checks keeps the library's peer key policy active. */
    ssl->chainVerifyCb = wb_unexpected_chain_callback;
    if (wb_decode_again(ssl, &args, &ret) != 0 || ret != sizeError)
        goto done;
#endif
    failed = 0;

done:
    if (cert != NULL) {
        FreeDecodedCert(cert);
        XFREE(cert, ssl->heap, DYNAMIC_TYPE_DCERT);
    }
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return failed;
}

#ifdef HAVE_RPK
static int wb_peer_cert_format(WOLFSSL* ssl, const char* path, int raw)
{
    FILE* file;
    byte der[2048];
    buffer input;
    DecodedCert cert;
    ProcPeerCertArgs args;
    int side, negotiated, chain;
    int sides = 1;
#if !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_CLIENT_AUTH)
    sides++;
#endif

    file = fopen(path, "rb");
    if (file == NULL)
        return 1;
    input.buffer = der;
    input.length = (word32)fread(der, 1, sizeof(der), file);
    fclose(file);
    if (input.length == 0 || input.length == sizeof(der))
        return 1;

    for (side = 0; side < sides; side++) {
        ssl->options.side = side ? WOLFSSL_SERVER_END : WOLFSSL_CLIENT_END;
        for (negotiated = 0; negotiated < 2; negotiated++) {
            ssl->options.rpkState.received_ServerCertTypeCnt = (byte)negotiated;
            ssl->options.rpkState.received_ServerCertTypes[0] =
                WOLFSSL_CERT_TYPE_RPK;
            ssl->options.rpkState.sending_ClientCertTypeCnt = (byte)negotiated;
            ssl->options.rpkState.sending_ClientCertTypes[0] =
                WOLFSSL_CERT_TYPE_RPK;
            /* An RPK has no chain. Check the X.509 intermediate separately. */
            for (chain = 0; chain <= !raw; chain++) {
                int ret;
                int expected = raw == negotiated ? 0 :
                    WC_NO_ERR_TRACE(UNSUPPORTED_CERTIFICATE);

                XMEMSET(&args, 0, sizeof(args));
                args.count = 1;
                args.certs = &input;
                args.dCert = &cert;
                ret = ProcessPeerCertParse(ssl, &args, chain ?
                    CHAIN_CERT_TYPE : CERT_TYPE, NO_VERIFY, NULL, NULL);
                if (args.dCertInit)
                    FreeDecodedCert(args.dCert);
                if (ret != expected) {
                    printf("peer format (server=%d raw=%d negotiated=%d "
                           "chain=%d) returned %d, expected %d\n",
                           side, raw, negotiated, chain, ret, expected);
                    return 1;
                }
            }
        }
    }
    return 0;
}
#endif

#if !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    !defined(NO_SHA256) && !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(IGNORE_KEY_EXTENSIONS) && \
    MAX_CHAIN_DEPTH >= 4
#define WB_PEER_CERT_CHAIN
static int wb_chain_entry(byte* message, word32* used, word32 capacity,
                          const char* path)
{
    FILE* file;
    size_t n;
    word32 space;

    if (*used + OPAQUE24_LEN >= capacity)
        return 1;
    space = capacity - *used - OPAQUE24_LEN;
    file = fopen(path, "rb");
    if (file == NULL)
        return 1;
    n = fread(message + *used + OPAQUE24_LEN, 1, space, file);
    fclose(file);
    if (n == 0 || n >= space)
        return 1;
    c32to24((word32)n, message + *used);
    *used += OPAQUE24_LEN + (word32)n;
    return 0;
}

#ifdef WB_PARSE_RESULTS
/* A missing credential is different from a configured credential that
 * cannot sign with any of the peer's proposed algorithms. */
static int wb_cert_request(WOLFSSL_CTX* ctx)
{
    static const byte sizes[] = { 9, 6, 2 };
    byte req[] = { 1, 1, 0, 2, 4, 1, 0, 0 };
    byte stub = 1;
    DerBuffer cert, key;
    WOLFSSL* ssl = wolfSSL_new(ctx);
    word32 idx;
    int i, row;
    int failed = 0;

    if (ssl == NULL)
        return 1;
    ssl->version = MakeTLSv1_2();
    ssl->specs.sig_algo = rsa_sa_algo;
    for (i = 0; i < 3; i++) {
        idx = 0;
        req[3] = sizes[i];
        if (DoCertificateRequest(ssl, req, &idx, sizeof(req)) !=
                (i < 2 ? WC_NO_ERR_TRACE(BUFFER_ERROR) : 0))
            failed = 1;
    }

    XMEMSET(&cert, 0, sizeof(cert));
    XMEMSET(&key, 0, sizeof(key));
    for (i = 0; i < 2; i++) {
        /* Unknown signature type, then rsa_pkcs1_sha256. */
        req[5] = i == 0 ? 0xff : 1;
        for (row = 0; row < 5; row++) {
            int send = i && row == 4;
            int expected = !i && row == 4 ?
                WC_NO_ERR_TRACE(INVALID_PARAMETER) : 0;
            idx = 0;
            ssl->buffers.certificate = row ? &cert : NULL;
            cert.buffer = row >= 2 ? &stub : NULL;
            ssl->buffers.key = row >= 3 ? &key : NULL;
            key.buffer = row == 4 ? &stub : NULL;
            ssl->options.sendVerify = 0;
            if (DoCertificateRequest(ssl, req, &idx, sizeof(req)) != expected ||
                (!expected && idx != sizeof(req)) ||
                (ssl->options.sendVerify == SEND_CERT) != send)
                failed = 1;
        }
    }
    ssl->buffers.certificate = NULL;
    ssl->buffers.key = NULL;
    wolfSSL_free(ssl);
    return failed;
}

static int wb_empty_chain(WOLFSSL_CTX* ctx)
{
    int row;
    int failed = 0;
    int rowCount = 6;

#ifdef WOLFSSL_CHAIN_VERIFY_CB
    /* A complete list reaches the rejecting callback. An over-depth list
     * must fail before decoding or exposing any of its entries. */
    for (row = 0; row < 2; ++row) {
        byte msg[2048 + (MAX_CHAIN_DEPTH + 1) * (OPAQUE24_LEN + 1)];
        word32 used = OPAQUE24_LEN;
        WOLFSSL* ssl;
        word32 idx = 0;
        int ret;

        if (row == 0) {
            if (wb_chain_entry(msg, &used, sizeof(msg),
                               "./certs/server-cert.der"))
                return 1;
        }
        else {
            int i;
            for (i = 0; i <= MAX_CHAIN_DEPTH; ++i) {
                c32to24(1, msg + used);
                used += OPAQUE24_LEN;
                msg[used++] = 0;
            }
        }
        c32to24(used - OPAQUE24_LEN, msg);
        ssl = wolfSSL_new(ctx);
        if (ssl == NULL)
            return 1;
        ssl->version = MakeTLSv1_2();
#ifdef WOLFSSL_TLS13
        ssl->options.tls1_3 = 0;
#endif
        ssl->chainVerifyCb = wb_unexpected_chain_callback;
        ret = ProcessPeerCerts(ssl, msg, &idx, used);
        if (ret != (row == 0 ? WC_NO_ERR_TRACE(CHAIN_VERIFY_CB_E) :
                               WC_NO_ERR_TRACE(MAX_CHAIN_ERROR))) {
            printf("chain callback row %d returned %d\n", row, ret);
            failed = 1;
        }
        wolfSSL_free(ssl);
    }

    /* Both optional and required empty chains bypass the application
     * callback. A callback error would replace the expected result. */
    rowCount += 2;
#endif

    for (row = 0; row < rowCount; row++) {
        byte msg[4] = { 0 };
        word32 idx = 0;
        WOLFSSL* ssl = wolfSSL_new(ctx);
        int required = row == 1 || row == 3 || row == 4 || row == 6;
        int ret;

        if (ssl == NULL)
            return 1;
        ssl->version = MakeTLSv1_2();
        if (row == 0 || row == 2 || row == 3)
            ssl->version.minor = TLSv1_1_MINOR;
#ifdef WOLFSSL_TLS13
        ssl->options.tls1_3 = 0;
#endif
        ssl->options.side = row < 2 ? WOLFSSL_CLIENT_END : WOLFSSL_SERVER_END;
        ssl->options.verifyNone = 0;
        ssl->options.failNoCert = row < 5 || row == 6;
#ifdef WOLFSSL_CHAIN_VERIFY_CB
        if (row >= 6)
            ssl->chainVerifyCb = wb_unexpected_chain_callback;
#endif
        ssl->options.mutualAuth = row == 3;
        ret = ProcessPeerCerts(ssl, msg, &idx, OPAQUE24_LEN);
        if (ret != (required ? WC_NO_ERR_TRACE(NO_PEER_CERT) : 0) ||
                ssl->options.havePeerCert) {
            printf("empty chain row %d returned %d\n", row, ret);
            failed = 1;
        }
        ssl->options.side = WOLFSSL_CLIENT_END;
        wolfSSL_free(ssl);
    }
#ifdef HAVE_RPK
    /* TLS 1.2 has a single length for a raw public key. An incomplete
     * payload must fail the length check with either negotiated format. */
    for (row = 0; row < 7; row++) {
        byte msg[] = { 0, 0, 1 };
        word32 idx = 0;
        WOLFSSL* ssl = wolfSSL_new(ctx);
        byte type = row % 3 == 2 ? WOLFSSL_CERT_TYPE_X509 :
            WOLFSSL_CERT_TYPE_RPK;
        byte count = row % 3 != 0;

        if (ssl == NULL)
            return 1;
        ssl->options.side = row < 3 ? WOLFSSL_CLIENT_END : WOLFSSL_SERVER_END;
        /* An object with an unselected role must not assume either
         * endpoint's raw-key framing. */
        if (row == 6)
            ssl->options.side = WOLFSSL_NEITHER_END;
        if (row < 3) {
            ssl->options.rpkState.received_ServerCertTypeCnt = count;
            ssl->options.rpkState.received_ServerCertTypes[0] = type;
        }
        else {
            ssl->options.rpkState.received_ClientCertTypeCnt = count;
            ssl->options.rpkState.received_ClientCertTypes[0] = type;
        }
        if (ProcessPeerCerts(ssl, msg, &idx, sizeof(msg)) !=
                WC_NO_ERR_TRACE(BUFFER_ERROR))
            failed = 1;
        ssl->options.side = WOLFSSL_CLIENT_END;
        wolfSSL_free(ssl);
    }
#endif
    return failed;
}

#ifdef WOLFSSL_TLS13
/* A suspended TLS 1.3 Certificate handler may be re-entered without the
 * normal message-received bookkeeping. Only successful completion restores it. */
static int wb_cert_tls13(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    byte message[2048] = { 0 };
    byte root[2048];
    word32 rootSz = 0;
    word32 used = 1 + OPAQUE24_LEN;
    int failed = 0;
    int row;

    if (ctx == NULL || wb_chain_entry(root, &rootSz, sizeof(root),
            "./certs/ca-cert.der") ||
        wolfSSL_CTX_load_verify_buffer(ctx, root + OPAQUE24_LEN,
            rootSz - OPAQUE24_LEN, WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS ||
        wb_chain_entry(message, &used, sizeof(message) - OPAQUE16_LEN,
            "./certs/server-cert.der")) {
        wolfSSL_CTX_free(ctx);
        return 1;
    }
    used += OPAQUE16_LEN; /* Empty per-certificate extensions */
    c32to24(used - 1 - OPAQUE24_LEN, message + 1);
    for (row = 0; row < 7; row++) {
        WOLFSSL* ssl;
        word32 idx = 0;
        int ret;
        int expected = 0;
#ifdef HAVE_ECH
        WOLFSSL_EchConfig config;
        WOLFSSL_ECH ech;
        TLSX ext;
        TLSX* saved;
#else
        if (row > 1 && row < 6)
            continue;
#endif

        ssl = wolfSSL_new(ctx);
        if (ssl == NULL) {
            failed = 1;
            break;
        }
        wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER, NULL);
        ssl->options.tls1_3 = 1;
        ssl->msgsReceived.got_certificate = row == 0;
        ssl->specs.kea = diffie_hellman_kea;
        ssl->specs.sig_algo = anonymous_sa_algo;
#ifdef HAVE_ECH
        /* An ECH rejection uses the public name only when available. */
        saved = ssl->extensions;
        XMEMSET(&config, 0, sizeof(config));
        XMEMSET(&ech, 0, sizeof(ech));
        XMEMSET(&ext, 0, sizeof(ext));
        ssl->options.disableECH = 0;
        ssl->echConfigs = &config;
        ext.type = TLSX_ECH;
        ext.next = saved;
        if (row > 0)
            ssl->extensions = &ext;
        if (row > 1)
            ext.data = &ech;
        if (row > 2)
            ech.echConfig = &config;
        if (row > 3)
            config.publicName = (char*)"example.com";
        if (row == 5) {
            config.publicName = (char*)"other.example.test";
            expected = WC_NO_ERR_TRACE(DOMAIN_NAME_MISMATCH);
        }
#endif
        wb_cert_type = CERT_TYPE;
        wb_usage = row == 6 ? KEYUSE_KEY_ENCIPHER : KEYUSE_DIGITAL_SIG;
        if (row == 6)
            expected = WC_NO_ERR_TRACE(KEYUSE_SIGNATURE_E);
        ret = ProcessPeerCerts(ssl, message, &idx, used);
        wb_cert_type = -1;
        wb_usage = 0;
        if (ret != expected || (ret == 0 && idx != used)
#ifdef WOLFSSL_HAVE_HS_SUSPEND
            || ssl->msgsReceived.got_certificate != (ret == 0)
#endif
            ) {
            printf("TLS 1.3 certificate row %d returned %d expected %d\n",
                row, ret, expected);
            failed = 1;
        }
#ifdef HAVE_ECH
        ssl->extensions = saved;
        ssl->echConfigs = NULL;
#endif
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

static int wb_cert_results(void)
{
    enum { SERVER_V1_LEAF = 2 };
    static const struct {
        int type, error, usage, kea, sig, server, fixed, expected;
    } cases[] = {
        /* Simulate a decoded non-CA in the issuer list. The leaf chains
         * directly to the separately loaded trust anchor. */
        { CHAIN_CERT_TYPE, 0, 0, 0, 0, 0, 0, 0 },
        /* An unknown revocation status still allows the issuer key check. */
        { CHAIN_CERT_TYPE, WC_NO_ERR_TRACE(OCSP_CERT_UNKNOWN), 0, 0, 0, 0, 0,
            0 },
        { CHAIN_CERT_TYPE, WC_NO_ERR_TRACE(ASN_PARSE_E), 0, 0, 0, 0, 0,
            WC_NO_ERR_TRACE(ASN_PARSE_E) },
        { CHAIN_CERT_TYPE, WC_NO_ERR_TRACE(BUFFER_E), 0, 0, 0, 0, 0,
            WC_NO_ERR_TRACE(BUFFER_E) },
        { CHAIN_CERT_TYPE, WC_NO_ERR_TRACE(MEMORY_E), 0, 0, 0, 0, 0,
            WC_NO_ERR_TRACE(MEMORY_E) },
        { CHAIN_CERT_TYPE, WC_NO_ERR_TRACE(BAD_FUNC_ARG), 0, 0, 0, 0, 0,
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) },
        { CHAIN_CERT_TYPE, WC_NO_ERR_TRACE(ASN_AFTER_DATE_E), 0, 0, 0, 0, 0,
            WC_NO_ERR_TRACE(ASN_AFTER_DATE_E) },
        { CERT_TYPE, WC_NO_ERR_TRACE(BUFFER_E), 0, 0, 0, 0, 0,
            WC_NO_ERR_TRACE(BUFFER_E) },
        { CERT_TYPE, WC_NO_ERR_TRACE(BAD_FUNC_ARG), 0, 0, 0, 0, 0,
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) },
        { CERT_TYPE, 0, KEYUSE_KEY_ENCIPHER, rsa_kea, rsa_sa_algo, 0, 0, 0 },
        { CERT_TYPE, 0, KEYUSE_DIGITAL_SIG, rsa_kea, rsa_sa_algo, 0, 0,
            WC_NO_ERR_TRACE(KEYUSE_ENCIPHER_E) },
        { CERT_TYPE, 0, KEYUSE_DIGITAL_SIG, rsa_kea, rsa_sa_algo, 1, 0, 0 },
#if !defined(OPENSSL_COMPATIBLE_DEFAULTS) && !defined(NO_WOLFSSL_SERVER)
        /* A pending client certificate version error replaces success,
         * but must preserve a later key usage error. */
        { CERT_TYPE, 0, KEYUSE_DIGITAL_SIG, diffie_hellman_kea, rsa_sa_algo,
            SERVER_V1_LEAF, 0, WC_NO_ERR_TRACE(ASN_VERSION_E) },
        { CERT_TYPE, 0, KEYUSE_KEY_ENCIPHER, diffie_hellman_kea, rsa_sa_algo,
            SERVER_V1_LEAF, 0, WC_NO_ERR_TRACE(KEYUSE_SIGNATURE_E) },
#endif
        { CERT_TYPE, 0, KEYUSE_DIGITAL_SIG, diffie_hellman_kea, rsa_sa_algo,
            0, 0, 0 },
        { CERT_TYPE, 0, KEYUSE_KEY_ENCIPHER, diffie_hellman_kea, rsa_sa_algo,
            0, 0, WC_NO_ERR_TRACE(KEYUSE_SIGNATURE_E) },
#ifdef HAVE_ECC
        { CERT_TYPE, 0, KEYUSE_KEY_ENCIPHER, ecc_diffie_hellman_kea,
            ecc_dsa_sa_algo, 0, 0, WC_NO_ERR_TRACE(KEYUSE_SIGNATURE_E) },
        { CERT_TYPE, 0, KEYUSE_KEY_AGREE, ecc_diffie_hellman_kea,
            ecc_dsa_sa_algo, 0, 1, 0 },
        { CERT_TYPE, 0, KEYUSE_KEY_AGREE, ecc_diffie_hellman_kea,
            ecc_dsa_sa_algo, 1, 1, 0 },
#endif
    };
    byte message[8192];
    byte root[2048];
    word32 used = OPAQUE24_LEN;
    word32 rootSz = 0;
    size_t i;
    int failed = 0;

    if (wb_chain_entry(root, &rootSz, sizeof(root), "./certs/ca-cert.der") ||
        wb_chain_entry(message, &used, sizeof(message), "./certs/server-cert.der") ||
        wb_chain_entry(message, &used, sizeof(message), "./certs/ca-cert.der"))
        return 1;
    c32to24(used - OPAQUE24_LEN, message);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
        WOLFSSL* ssl = NULL;
        word32 idx = 0;
        int ret;

        if (ctx == NULL || wolfSSL_CTX_load_verify_buffer(ctx,
                root + OPAQUE24_LEN, rootSz - OPAQUE24_LEN,
                WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS ||
                (ssl = wolfSSL_new(ctx)) == NULL) {
            wolfSSL_CTX_free(ctx);
            return 1;
        }
        wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER, NULL);
        ssl->options.side = cases[i].server ? WOLFSSL_SERVER_END :
            WOLFSSL_CLIENT_END;
        ssl->specs.kea = (byte)cases[i].kea;
        ssl->specs.sig_algo = (byte)cases[i].sig;
#ifdef HAVE_ECC
        ssl->specs.static_ecdh = (byte)cases[i].fixed;
#endif
        wb_cert_type = cases[i].type;
        wb_cert_hits = 0;
        wb_cert_error = cases[i].error;
        wb_v1_leaf = cases[i].server == SERVER_V1_LEAF;
        wb_usage = cases[i].usage;
        ret = ProcessPeerCerts(ssl, message, &idx, used);
        wb_cert_type = -1;
        wb_v1_leaf = wb_usage = wb_cert_error = 0;
        if (ret != cases[i].expected || wb_cert_hits != 1 ||
            (ret == 0 && (idx != used || !ssl->options.havePeerCert))) {
            printf("peer result %u returned %d expected %d, hits %d\n",
                (unsigned)i, ret, cases[i].expected, wb_cert_hits);
            failed = 1;
        }
        ssl->options.side = WOLFSSL_CLIENT_END;
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
    }
    return failed;
}
#endif

static int wb_certificate_chain(void)
{
    static const char* const issuers[] = {
        "./certs/intermediate/ca-int2-cert.der",
        "./certs/intermediate/ca-int-cert.der",
        "./certs/ca-cert.der"
    };
    static const char* const leaves[] = {
        "./certs/intermediate/server-int-cert.der",
        "./certs/intermediate/client-int-cert.der"
    };
    byte message[8192];
    byte root[2048];
    word32 rootSz = 0;
    unsigned int leaf, count, scenario;
    unsigned int scenarios = 2;
    int failed = 0;

#if defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2) && \
    !defined(WOLFSSL_SMALL_CERT_VERIFY)
    /* The small verifier looks up signatures in the CM. Multi-stapling
     * instead holds these intermediate signers in the pending list. */
    scenarios++;
#endif
    if (wb_chain_entry(root, &rootSz, sizeof(root), issuers[2]))
        return 1;
    /* Both leaves use the same intermediates and have opposite TLS EKUs. */
    for (leaf = 0; leaf < 2; leaf++) {
        word32 used = OPAQUE24_LEN;
        if (wb_chain_entry(message, &used, sizeof(message), leaves[leaf]))
            return 1;
        for (count = 0; count <= 3; count++) {
            if (count && wb_chain_entry(message, &used, sizeof(message),
                    issuers[count - 1]))
                return 1;
            c32to24(used - OPAQUE24_LEN, message);
            for (scenario = 0; scenario < scenarios; scenario++) {
                const unsigned int role = scenario == 1;
                WOLFSSL_CTX* ctx = wolfSSL_CTX_new(role ?
                    wolfSSLv23_server_method() : wolfSSLv23_client_method());
                WOLFSSL* ssl = NULL;
                word32 idx = 0;
                int ret;
                if (ctx != NULL && wolfSSL_CTX_load_verify_buffer(ctx,
                        root + OPAQUE24_LEN, rootSz - OPAQUE24_LEN,
                        WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS &&
                    (!role || (wolfSSL_CTX_use_certificate_file(ctx,
                        "./certs/server-cert.der", WOLFSSL_FILETYPE_ASN1) ==
                        WOLFSSL_SUCCESS && wolfSSL_CTX_use_PrivateKey_file(ctx,
                        "./certs/server-key.der", WOLFSSL_FILETYPE_ASN1) ==
                        WOLFSSL_SUCCESS))) {
                    ssl = wolfSSL_new(ctx);
                }
                if (ssl == NULL) {
                    wolfSSL_CTX_free(ctx);
                    return 1;
                }
                ssl->version.minor = TLSv1_2_MINOR;
#ifdef WOLFSSL_TLS13
                ssl->options.tls1_3 = 0;
#endif
                wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER, NULL);
#ifdef HAVE_CERTIFICATE_STATUS_REQUEST_V2
                if (scenario == 2) {
                    if (wolfSSL_UseOCSPStaplingV2(ssl, WOLFSSL_CSR2_OCSP_MULTI,
                            0) != WOLFSSL_SUCCESS)
                        failed = 1;
                    ssl->status_request_v2 = WOLFSSL_CSR2_OCSP_MULTI;
                }
#endif
                ret = ProcessPeerCerts(ssl, message, &idx, used);
                if (count < 2)
                    failed |= ret != WC_NO_ERR_TRACE(ASN_NO_SIGNER_E);
                else if (role != leaf)
                    failed |= ret != WC_NO_ERR_TRACE(EXTKEYUSE_AUTH_E);
                else
                    failed |= ret != 0 || idx != used ||
                        !ssl->options.havePeerCert;
                wolfSSL_free(ssl);
                wolfSSL_CTX_free(ctx);
                if (failed) {
                    printf("peer chain (scenario=%u clientCert=%u issuers=%u) "
                           "returned %d, index %u\n", scenario, leaf, count,
                           ret, (unsigned int)idx);
                    return 1;
                }
            }
        }
    }
    return 0;
}
#endif

static int wb_peer_key_policy(void)
{
    int failed = wb_decode_peer_key("./certs/server-cert.der",
        WC_NO_ERR_TRACE(RSA_KEY_SIZE_E));
#ifdef HAVE_ECC
    if (wc_ecc_get_curve_idx(ECC_SECP256R1) != ECC_CURVE_INVALID) {
        failed |= wb_decode_peer_key("./certs/server-ecc.der",
            WC_NO_ERR_TRACE(ECC_KEY_SIZE_E));
    }
#endif
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_IMPORT)
    failed |= wb_decode_peer_key("./certs/ed25519/server-ed25519.der",
        WC_NO_ERR_TRACE(ECC_KEY_SIZE_E));
#endif
#if defined(HAVE_ED448) && defined(HAVE_ED448_KEY_IMPORT)
    failed |= wb_decode_peer_key("./certs/ed448/server-ed448.der",
        WC_NO_ERR_TRACE(ECC_KEY_SIZE_E));
#endif
#ifdef HAVE_RPK
    {
        WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
        WOLFSSL* ssl = ctx != NULL ? wolfSSL_new(ctx) : NULL;
        if (ssl == NULL)
            failed = 1;
        else {
            failed |= wb_peer_cert_format(ssl, "./certs/ca-cert.der", 0);
            failed |= wb_peer_cert_format(ssl,
                "./certs/rpk/server-cert-rpk.der", 1);
            ssl->options.side = WOLFSSL_CLIENT_END;
        }
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
    }
#endif
#ifdef WB_PEER_CERT_CHAIN
    failed |= wb_certificate_chain();
#ifdef WB_PARSE_RESULTS
    failed |= wb_cert_results();
#ifdef WOLFSSL_TLS13
    failed |= wb_cert_tls13();
#endif
    {
        WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
        if (ctx == NULL || wb_cert_request(ctx) || wb_empty_chain(ctx)) {
            puts("certificate request or empty chain failed");
            failed = 1;
        }
        wolfSSL_CTX_free(ctx);
    }
#endif
#endif
    return failed;
}
#endif

#if !defined(NO_CERTS) && defined(WOLFSSL_TLS13) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_CLIENT_AUTH)
static int wb_cert_request_context(WbFix* f)
{
    byte input[] = { 0xee, 1, 0x42 };
    int done, size;
    int failed = 0;

    wb_reset(f);
    f->ssl->options.side = WOLFSSL_SERVER_END;
    for (done = 0; done < 2; done++) {
        for (size = 0; size <= 1; size++) {
            ProcPeerCertArgs args;
            int expected = (done || size) ? WC_NO_ERR_TRACE(INVALID_CERT_CTX_E)
                                         : 0;
            int ret;
            XMEMSET(&args, 0, sizeof(args));
            args.idx = args.begin = 1;
            f->ssl->options.handShakeState =
                done ? HANDSHAKE_DONE : NULL_STATE;
            input[1] = (byte)size;
            ret = DoCertReqCtx(f->ssl, &args, input, 1U + (word32)size);
            failed |= ret != expected;
            if (ret == 0) {
                failed |= args.idx != 2U + (word32)size || args.exts == NULL;
                XFREE(args.exts, f->ssl->heap, DYNAMIC_TYPE_CERT_EXT);
            }
        }
    }
#ifdef WOLFSSL_POST_HANDSHAKE_AUTH
    {
        /* Equal length with different data, wrong length, and exact match. */
        static const byte lengths[] = { 1, 2, 1 };
        static const byte contents[] = { 0x24, 0x42, 0x42 };
        CertReqCtx** tail = &f->ssl->certReqCtx;
        ProcPeerCertArgs args;
        unsigned int i;
        int ret;
        for (i = 0; i < sizeof(lengths); i++) {
            *tail = (CertReqCtx*)XMALLOC(sizeof(CertReqCtx) + lengths[i],
                f->ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);
            if (*tail == NULL)
                break;
            (*tail)->len = lengths[i];
            (*tail)->ctx = contents[i];
            (*tail)->next = NULL;
            tail = &(*tail)->next;
        }
        XMEMSET(&args, 0, sizeof(args));
        args.idx = args.begin = 1;
        ret = DoCertReqCtx(f->ssl, &args, input, 2);
        failed |= ret != 0 || args.idx != 3;
        XFREE(args.exts, f->ssl->heap, DYNAMIC_TYPE_CERT_EXT);
        for (i = 0; f->ssl->certReqCtx != NULL; i++) {
            CertReqCtx* node = f->ssl->certReqCtx;
            f->ssl->certReqCtx = node->next;
            failed |= i >= 2 || node->len != lengths[i] ||
                node->ctx != contents[i];
            XFREE(node, f->ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);
        }
        failed |= i != 2;
    }
#endif
    return failed;
}
#endif

#if !defined(NO_CERTS) && defined(HAVE_CRL) && \
    (defined(HAVE_CERTIFICATE_STATUS_REQUEST) || \
     defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2)) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
static int wb_chain_crl_issuer(void)
{
    Signer ca;
    XMEMSET(&ca, 0, sizeof(ca));
    if (ChainCRLCheckPastIssuer(NULL) || ChainCRLCheckPastIssuer(&ca))
        return 1;
    ca.issuerNameHash[SIGNER_DIGEST_SIZE - 1] = 1;
    return !ChainCRLCheckPastIssuer(&ca);
}
#endif

#if !defined(NO_CERTS) && defined(HAVE_OCSP) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
static int wb_leaf_staple_policy(WbFix* f)
{
    /* RFC 6960 OCSPResponse with responseStatus unauthorized. */
    byte unauthorized[] = { 0x30, 3, 0x0a, 1, 6 };
    CertificateStatusRequest* csr;
    TLSX ext;
    unsigned int requests, hasResponse, required;
    int failed = 0;

    wb_reset(f);
    csr = (CertificateStatusRequest*)XMALLOC(sizeof(*csr), f->ssl->heap,
        DYNAMIC_TYPE_TLSX);
    if (csr == NULL)
        return 1;
    XMEMSET(csr, 0, sizeof(*csr));
    XMEMSET(&ext, 0, sizeof(ext));
    ext.type = TLSX_STATUS_REQUEST;
    ext.data = csr;
    f->ssl->extensions = &ext;
    csr->status_type = WOLFSSL_CSR_OCSP;
    csr->responses[0].buffer = unauthorized;
    for (requests = 0; requests <= 1; requests++) {
        for (hasResponse = 0; hasResponse <= 1; hasResponse++) {
            for (required = 0; required <= 1; required++) {
                int expected = (requests && hasResponse) || required ?
                    WC_NO_ERR_TRACE(BAD_CERTIFICATE_STATUS_ERROR) : 1;
                csr->requests = (byte)requests;
                csr->responses[0].length = hasResponse ?
                    (word32)sizeof(unauthorized) : 0;
                f->cm->ocspMustStaple = (byte)required;
                failed |= ProcessPeerCertsChainOCSPStatusCheck(f->ssl) !=
                    expected;
            }
        }
    }
    f->ssl->extensions = NULL;
    XFREE(csr, f->ssl->heap, DYNAMIC_TYPE_TLSX);
    return failed;
}
#endif

/* ---------------------------------------------------------------------- main */

int main(void)
{
    int failed = 0;
    WbFix f;

    XMEMSET(&f, 0, sizeof(f));

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        printf("internal peer-key white-box: wolfSSL_Init failed\n");
        return 0;
    }

    f.ssl = (WOLFSSL*)XMALLOC(sizeof(WOLFSSL), NULL, DYNAMIC_TYPE_SSL);
    f.ctx = (WOLFSSL_CTX*)XMALLOC(sizeof(WOLFSSL_CTX), NULL, DYNAMIC_TYPE_CTX);
    f.cm  = (WOLFSSL_CERT_MANAGER*)XMALLOC(sizeof(WOLFSSL_CERT_MANAGER), NULL,
                                           DYNAMIC_TYPE_CERT_MANAGER);
    if (f.ssl == NULL || f.ctx == NULL || f.cm == NULL) {
        printf("internal peer-key white-box: out of memory\n");
        goto done;
    }

#ifdef WB_PEER_IMPORT
    if (wb_peer_import(&f) || wb_peer_certificate_required()) {
        puts("unexpected key exchange prerequisite result");
        failed = 1;
    }
#endif

#if defined(HAVE_PK_CALLBACKS) && (defined(HAVE_CURVE25519) || \
    defined(HAVE_CURVE448))
    if (wb_callback_key_selection(&f)) {
        puts("unexpected X25519 or X448 callback key selection");
        failed = 1;
    }
#endif

#ifdef WB_PEER_VERIFY_CALLBACK
    if (wb_signature_callbacks(&f)) {
        puts("unexpected signature verification callback result");
        failed = 1;
    }
#endif

#ifdef WB_ECC_KEYGEN_CALLBACK
    if (wb_keygen_parameters(&f)) {
        puts("unexpected ECC key generation callback parameters");
        failed = 1;
    }
#endif

    /* A real RNG: the all-valid partner for the EcMakeKey guards has to
     * generate an ephemeral key, and there is no other way to reach the
     * false side of those decisions from inside this TU. */
    f.rngOk = (wc_InitRng(&f.rng) == 0);
    if (!f.rngOk)
        printf("internal peer-key white-box: no RNG, key-gen partners skipped\n");

#if !defined(NO_WOLFSSL_CLIENT) && \
    (defined(HAVE_ECC) || defined(HAVE_CURVE25519) || defined(HAVE_CURVE448))
#ifdef HAVE_CURVE25519
    wb_ecmakekey_x25519(&f);
#endif
#ifdef HAVE_ECC
    wb_ecmakekey_ecc(&f);
#endif
#endif
#if !defined(NO_WOLFSSL_SERVER) && defined(HAVE_ECC)
    wb_set_curve_id(&f);
#endif
#if defined(HAVE_RPK) && !defined(NO_SHA256) && !defined(NO_CERTS)
    wb_rpk_is_trusted(&f);
#endif
#if !defined(NO_CERTS) && (defined(KEEP_PEER_CERT) || defined(SESSION_CERTS) || \
    defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL))
    wb_copy_decoded(&f);
#endif
#if !defined(NO_CERTS) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
    wb_process_peer_cert_parse(&f);
#endif
#if !defined(NO_CERTS) && defined(HAVE_CERTIFICATE_STATUS_REQUEST) && \
    !defined(WOLFSSL_NO_TLS12) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
    wb_process_csr(&f);
#endif

#if !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_STDIO_FILESYSTEM) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_RSA) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_peer_key_policy()) {
        puts("internal peer-key white-box: unexpected peer key policy result");
        failed = 1;
    }
#endif

#if !defined(NO_CERTS) && defined(WOLFSSL_TLS13) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_CLIENT_AUTH)
    if (wb_cert_request_context(&f)) {
        puts("internal peer-key white-box: unexpected request context");
        failed = 1;
    }
#endif
#if !defined(NO_CERTS) && defined(HAVE_CRL) && \
    (defined(HAVE_CERTIFICATE_STATUS_REQUEST) || \
     defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2)) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
    if (wb_chain_crl_issuer()) {
        puts("internal peer-key white-box: unexpected CRL issuer decision");
        failed = 1;
    }
#endif

#if !defined(NO_CERTS) && defined(HAVE_OCSP) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
    if (wb_leaf_staple_policy(&f)) {
        puts("internal peer-key white-box: unexpected OCSP staple decision");
        failed = 1;
    }
#endif

    printf("internal peer-key white-box: %d static-guard calls\n", g_calls);

    if (f.rngOk)
        wc_FreeRng(&f.rng);

done:
    XFREE(f.cm, NULL, DYNAMIC_TYPE_CERT_MANAGER);
    XFREE(f.ctx, NULL, DYNAMIC_TYPE_CTX);
    XFREE(f.ssl, NULL, DYNAMIC_TYPE_SSL);
    wolfSSL_Cleanup();
    return failed;
}

#else

int main(void)
{
    printf("internal peer-key white-box: skipped (TLS 1.2 not built)\n");
    return 0;
}

#endif
