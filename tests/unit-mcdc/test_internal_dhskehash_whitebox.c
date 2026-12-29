/* test_internal_dhskehash_whitebox.c -- MC/DC white-box driver for the
 * file-static ServerKeyExchange hashing and DH-parameter guards in
 * src/internal.c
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
 *   HashSkeData     -- `if (ret == 0 && !SigAlgoCachesMsgs(sigAlgo))`,
 *                      appearing twice. A real handshake only ever runs this
 *                      with one fixed signature algorithm per connection, so
 *                      the caching/non-caching split of SigAlgoCachesMsgs()
 *                      never varies within a single call site's history the
 *                      way a from-scratch driver can force it to.
 *   GetDhPublicKey  -- the four-operand FFDHE-parameter-match guard. A real
 *                      handshake against a conforming DH server always uses
 *                      genuine, matching FFDHE parameters, so the decision is
 *                      always false there; the four ways it can be forced
 *                      true (unknown group, wrong g length, wrong g bytes,
 *                      wrong p bytes) never occur against a real peer.
 *
 * MC/DC's independence pair has to be demonstrated inside ONE binary's own
 * execution trace: llvm-cov computes the covered bit per condition from a
 * single profile, and the campaign's union is a logical OR of those
 * already-computed bits across binaries, not a merge of raw traces. So every
 * pair below -- including the "everything valid" partner -- is produced by
 * THIS driver; none of it is borrowed from the real handshake corpus.
 *
 * Rules, as for the sibling drivers:
 *   - options.h FIRST, or the smoke build compiles this with the feature
 *     macros undefined and it silently becomes a no-op that still exits 0.
 *   - The private-key source checks fail the variant on unexpected results.
 *   - Each target carries the SAME preprocessor guard that encloses it in
 *     internal.c.
 */

#include <wolfssl/options.h>

#include <src/internal.c>

#include <stdio.h>
#include <string.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12)

static int g_calls;

typedef struct WbFix {
    WOLFSSL*     ssl;
    WOLFSSL_CTX* ctx;
} WbFix;

static void wb_reset(WbFix* f)
{
    XMEMSET(f->ssl, 0, sizeof(*f->ssl));
    XMEMSET(f->ctx, 0, sizeof(*f->ctx));
    f->ssl->ctx = f->ctx;
    f->ssl->heap = NULL;
    f->ssl->devId = INVALID_DEVID;
    f->ssl->version.major = SSLv3_MAJOR;
    f->ssl->version.minor = TLSv1_2_MINOR;
}

/* Free whatever HashSkeData / GetDhPublicKey may have left allocated on the
 * fixture, so the next vector starts clean. Safe to call unconditionally --
 * XFREE(NULL, ...) is a no-op. */
static void wb_free_buffers(WbFix* f)
{
    XFREE(f->ssl->buffers.sig.buffer, f->ssl->heap, DYNAMIC_TYPE_SIGNATURE);
    f->ssl->buffers.sig.buffer = NULL;
    XFREE(f->ssl->buffers.digest.buffer, f->ssl->heap, DYNAMIC_TYPE_DIGEST);
    f->ssl->buffers.digest.buffer = NULL;
    XFREE(f->ssl->buffers.serverDH_P.buffer, f->ssl->heap,
          DYNAMIC_TYPE_PUBLIC_KEY);
    f->ssl->buffers.serverDH_P.buffer = NULL;
    XFREE(f->ssl->buffers.serverDH_G.buffer, f->ssl->heap,
          DYNAMIC_TYPE_PUBLIC_KEY);
    f->ssl->buffers.serverDH_G.buffer = NULL;
    XFREE(f->ssl->buffers.serverDH_Pub.buffer, f->ssl->heap,
          DYNAMIC_TYPE_PUBLIC_KEY);
    f->ssl->buffers.serverDH_Pub.buffer = NULL;
}

/* ----------------------------------------------------------- HashSkeData
 *
 * Two identical two-operand guards over the same `ret`/`sigAlgo`, evaluated
 * back to back with nothing in between that can change either. One sweep of
 * three calls pairs all four target conditions at once:
 *   - an early failure (unsupported hash type) drives `ret == 0` false at
 *     both sites, sharing one vector;
 *   - a non-caching signature algorithm (rsa_sa_algo) with a valid hash type
 *     drives both sites fully true -- the decision's other shared vector;
 *   - a caching signature algorithm (ed25519_sa_algo, when built) with the
 *     same valid hash type drives `!SigAlgoCachesMsgs()` false at both sites
 *     while `ret == 0` stays true, pairing the second operand. */
#if (!defined(NO_WOLFSSL_CLIENT) && (!defined(NO_DH) || defined(HAVE_ECC) || \
      defined(HAVE_CURVE25519) || defined(HAVE_CURVE448))) || \
    (!defined(NO_WOLFSSL_SERVER) && (defined(HAVE_ECC) || \
      ((defined(HAVE_CURVE25519) || defined(HAVE_CURVE448)) && \
       (defined(HAVE_ED25519) || defined(HAVE_ED448) || !defined(NO_RSA)))) || \
     (!defined(NO_DH) && (!defined(NO_RSA) || defined(HAVE_ANON))))
static void wb_hash_ske_data(WbFix* f)
{
    static const byte data[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    byte              clientRandom[RAN_LEN];
    byte              serverRandom[RAN_LEN];
    Arrays            arrays;

    XMEMSET(clientRandom, 0xAA, sizeof(clientRandom));
    XMEMSET(serverRandom, 0xBB, sizeof(serverRandom));
    XMEMSET(&arrays, 0, sizeof(arrays));
    XMEMCPY(arrays.clientRandom, clientRandom, RAN_LEN);
    XMEMCPY(arrays.serverRandom, serverRandom, RAN_LEN);

    /* shared false-operand-0 vector: an invalid hash type makes
     * wc_HashGetDigestSize() fail, so ret != 0 before either guard. */
    wb_reset(f);
    f->ssl->arrays = &arrays;
    (void)HashSkeData(f->ssl, (enum wc_HashType)9999, data,
                      (word32)sizeof(data), rsa_sa_algo);
    g_calls++;
    wb_free_buffers(f);

    /* the shared true vector: ret stays 0 through both guards, and
     * rsa_sa_algo does not cache messages -- SigAlgoCachesMsgs() is false. */
    wb_reset(f);
    f->ssl->arrays = &arrays;
    (void)HashSkeData(f->ssl, WC_HASH_TYPE_SHA256, data,
                      (word32)sizeof(data), rsa_sa_algo);
    g_calls++;
    wb_free_buffers(f);

#ifdef HAVE_ED25519
    /* operand 1's false pair: ret stays 0, but ed25519_sa_algo DOES cache
     * messages -- SigAlgoCachesMsgs() is true, so !SigAlgoCachesMsgs() is
     * false and the decision is false with operand 0 held true. */
    wb_reset(f);
    f->ssl->arrays = &arrays;
    (void)HashSkeData(f->ssl, WC_HASH_TYPE_SHA256, data,
                      (word32)sizeof(data), ed25519_sa_algo);
    g_calls++;
    wb_free_buffers(f);
#endif

    f->ssl->arrays = NULL;
}
#endif

/* --------------------------------------------------------- GetDhPublicKey
 *
 * The four-operand FFDHE match guard. All four vectors and the shared false
 * (accepting) partner are built from the SAME real ffdhe2048 parameter table
 * the library ships (wc_Dh_ffdhe2048_Get()), so "matches" and "does not
 * match" are both well-defined without needing a live peer. */
#ifndef NO_DH
#ifdef HAVE_FFDHE
#ifdef HAVE_FFDHE_2048
#ifdef HAVE_PUBLIC_FFDHE
/* Build a ServerKeyExchange DH-params wire fragment: 2-byte-length-prefixed
 * P, G, Pub. Returns the total length written to buf (which must be large
 * enough -- callers size it generously). */
static word32 wb_build_dh_wire(byte* buf, const byte* p, word16 pLen,
                               const byte* g, word16 gLen,
                               const byte* pub, word16 pubLen)
{
    word32 idx = 0;

    c16toa(pLen, buf + idx); idx += OPAQUE16_LEN;
    XMEMCPY(buf + idx, p, pLen); idx += pLen;
    c16toa(gLen, buf + idx); idx += OPAQUE16_LEN;
    XMEMCPY(buf + idx, g, gLen); idx += gLen;
    c16toa(pubLen, buf + idx); idx += OPAQUE16_LEN;
    XMEMCPY(buf + idx, pub, pubLen); idx += pubLen;

    return idx;
}

static void wb_get_dh_public_key_one(WbFix* f, const byte* p, word16 pLen,
                                     const byte* g, word16 gLen)
{
    byte      wire[600];
    byte      pub[8];
    DskeArgs  args;
    word32    wireLen;

    XMEMSET(pub, 0x01, sizeof(pub));
    wireLen = wb_build_dh_wire(wire, p, pLen, g, gLen, pub,
                               (word16)sizeof(pub));

    wb_reset(f);
    f->ssl->options.minDhKeySz = 0;
    f->ssl->options.maxDhKeySz = 4096;

    XMEMSET(&args, 0, sizeof(args));
    args.idx = 0;
    args.begin = 0;

    (void)GetDhPublicKey(f->ssl, wire, wireLen, &args);
    g_calls++;
    wb_free_buffers(f);
}

static void wb_get_dh_public_key(WbFix* f)
{
    const DhParams* real = wc_Dh_ffdhe2048_Get();
    byte            badP[256];
    byte            badG[1];
    byte            shortP[100];

    if (real == NULL || real->p_len != 256 || real->g_len != 1)
        return;   /* table shape changed; nothing safe to build against */

    XMEMCPY(badP, real->p, sizeof(badP));
    badP[0] ^= 0xFF;                 /* content differs, same length */
    badG[0] = (byte)(real->g[0] ^ 0xFF);
    XMEMSET(shortP, 0x03, sizeof(shortP));

    /* operand 0 true: P length matches no known FFDHE group -> params stays
     * NULL. G is irrelevant (any 1 byte). */
    wb_get_dh_public_key_one(f, shortP, (word16)sizeof(shortP),
                             real->g, (word16)real->g_len);

    /* operand 1 true: P length selects ffdhe2048 (so params != NULL), but G
     * is a different LENGTH than params->g_len -- short-circuits before
     * comparing G or P content. */
    wb_get_dh_public_key_one(f, real->p, (word16)real->p_len,
                             badG, (word16)0);

    /* operand 2 true: P length matches, G length matches, G content does
     * not -- short-circuits before comparing P content. */
    wb_get_dh_public_key_one(f, real->p, (word16)real->p_len,
                             badG, (word16)real->g_len);

    /* operand 3 true: P length matches, G matches exactly, P content does
     * not. */
    wb_get_dh_public_key_one(f, badP, (word16)real->p_len,
                             real->g, (word16)real->g_len);

    /* the shared false partner: everything matches the real table exactly */
    wb_get_dh_public_key_one(f, real->p, (word16)real->p_len,
                             real->g, (word16)real->g_len);
}
#endif /* HAVE_PUBLIC_FFDHE */
#endif /* HAVE_FFDHE_2048 */
#endif /* HAVE_FFDHE */
#endif /* !NO_DH */

#if !defined(NO_WOLFSSL_SERVER) && !defined(NO_DH) && !defined(NO_RSA) && \
    !defined(WOLFSSL_ASYNC_CRYPT)
static int wb_dh_parameter_sources(WbFix* f)
{
    byte p[] = { 0x01, 0x07 };
    byte g = 2;
    unsigned int mask;
    unsigned int retained;
    int failures = 0;

    /* With no RNG installed, a complete P/G pair reaches key setup but
     * cannot generate a key. An incomplete pair must stop at NO_DH_PARAMS. */
    for (mask = 0; mask < 16; mask++) {
        for (retained = 0; retained <= sizeof(p); retained++) {
            int complete = (mask & 3) == 3 || (mask & 12) == 12;
            int ret;

            wb_reset(f);
            f->ssl->specs.kea = diffie_hellman_kea;
            f->ssl->buffers.serverDH_P.buffer = (mask & 1) ? p : NULL;
            f->ssl->buffers.serverDH_P.length = sizeof(p);
            f->ssl->buffers.serverDH_G.buffer = (mask & 2) ? &g : NULL;
            f->ssl->buffers.serverDH_G.length = sizeof(g);
            f->ctx->serverDH_P.buffer = (mask & 4) ? p : NULL;
            f->ctx->serverDH_P.length = sizeof(p);
            f->ctx->serverDH_G.buffer = (mask & 8) ? &g : NULL;
            f->ctx->serverDH_G.length = sizeof(g);
            if (retained != 0) {
                f->ssl->buffers.serverDH_Priv.buffer = (byte*)XMALLOC(retained,
                    NULL, DYNAMIC_TYPE_PRIVATE_KEY);
                if (f->ssl->buffers.serverDH_Priv.buffer == NULL)
                    return failures + 1;
                f->ssl->buffers.serverDH_Priv.length = retained;
            }
            ret = SendServerKeyExchange(f->ssl);
#ifdef WOLFSSL_ASYNC_IO
            FreeAsyncCtx(f->ssl, 1);
#endif
            if (complete ? (ret >= 0 || ret == WC_NO_ERR_TRACE(NO_DH_PARAMS)
                    || f->ssl->options.dhKeySz != sizeof(p)) :
                    ret != WC_NO_ERR_TRACE(NO_DH_PARAMS))
                failures++;
            if (f->ssl->buffers.weOwnDH) {
                XFREE(f->ssl->buffers.serverDH_P.buffer, NULL,
                      DYNAMIC_TYPE_PUBLIC_KEY);
                XFREE(f->ssl->buffers.serverDH_G.buffer, NULL,
                      DYNAMIC_TYPE_PUBLIC_KEY);
            }
            XFREE(f->ssl->buffers.serverDH_Pub.buffer, NULL,
                  DYNAMIC_TYPE_PUBLIC_KEY);
            XFREE(f->ssl->buffers.serverDH_Priv.buffer, NULL,
                  DYNAMIC_TYPE_PRIVATE_KEY);
            g_calls++;
        }
    }
    return failures;
}
#endif

#if !defined(NO_WOLFSSL_CLIENT) && defined(HAVE_ECC) && defined(HAVE_PK_CALLBACKS)
static int wb_shared_secret(WOLFSSL* ssl, ecc_key* peer, byte* pub,
    word32* pubSz, byte* out, word32* outSz, int side, void* ctx)
{
    (void)ssl;
    (void)peer;
    (void)pub;
    (void)pubSz;
    (void)out;
    (void)outSz;
    (void)side;
    (void)ctx;
    return NOT_COMPILED_IN;
}

static int wb_static_peer_key(WbFix* f)
{
    ecc_key peer;
    unsigned int mask;
    int failures = 0;

    /* Only the certificate-side key exists. With a shared-secret callback
     * the static ECDH path can finish without generating an ephemeral key. */
    XMEMSET(&peer, 0, sizeof(peer));
    for (mask = 0; mask < 16; mask++) {
        int ret;
        wb_reset(f);
        f->ctx->EccSharedSecretCb = wb_shared_secret;
        f->ssl->specs.kea = (mask & 1) ? ecc_diffie_hellman_kea : ecdhe_psk_kea;
        f->ssl->specs.static_ecdh = (mask & 2) != 0;
        f->ssl->peerEccDsaKey = (mask & 4) ? &peer : NULL;
        f->ssl->peerEccDsaKeyPresent = (mask & 8) != 0;
        ret = EcMakeKey(f->ssl);
        if (ret != (mask == 15 ? 0 : WC_NO_ERR_TRACE(NO_PEER_KEY)))
            failures++;
        g_calls++;
    }
    return failures;
}
#endif

#if !defined(NO_CERTS) && defined(WOLF_PRIVATE_KEY_ID) && !defined(NO_RSA)
#ifdef HAVE_PK_CALLBACKS
static int wb_device_sign(WOLFSSL* ssl, const byte* in, unsigned int inSz,
    byte* out, word32* outSz, const byte* key, unsigned int keySz, void* ctx)
{
    (void)ssl;
    (void)in;
    (void)inSz;
    (void)out;
    (void)outSz;
    (void)key;
    (void)keySz;
    (void)ctx;
    return NOT_COMPILED_IN;
}
#endif

static int wb_private_key_sources(WbFix* f)
{
    static const byte algorithms[] = {
        0, rsa_sa_algo, ecc_dsa_sa_algo, ed25519_sa_algo, ed448_sa_algo
    };
    DerBuffer der;
    byte invalid[] = { 0x05, 0x00 }; /* DER NULL, a TLV of the wrong type. */
    unsigned int i;
    int mode;
    int failures = 0;
    int modes = 2;

#ifdef HAVE_PK_CALLBACKS
    modes++;
#endif
    for (mode = 0; mode < modes; mode++) {
        word32 sigLen = 0;
        int ret;

        wb_reset(f);
        f->ssl->devId = mode == 1 ? 17 : INVALID_DEVID;
#ifdef HAVE_PK_CALLBACKS
        if (mode == 2)
            f->ctx->RsaSignCb = wb_device_sign;
#endif
        f->ssl->buffers.keyType = rsa_sa_algo;
        f->ssl->buffers.keySz = 256;
        ret = DecodePrivateKey(f->ssl, &sigLen);
        if (mode == 0 ? ret != WC_NO_ERR_TRACE(NO_PRIVATE_KEY) :
                (ret != 0 || sigLen != 256))
            failures++;
        g_calls++;

        XMEMSET(&der, 0, sizeof(der));
        der.buffer = invalid;
        der.length = sizeof(invalid);
        f->ssl->buffers.key = &der;
        f->ssl->buffers.keyDevId = INVALID_DEVID;
        for (i = 0; i < sizeof(algorithms); i++) {
            f->ssl->buffers.keyType = algorithms[i];
            sigLen = 0;
            ret = DecodePrivateKey(f->ssl, &sigLen);
            if (ret >= 0 || sigLen != 0)
                failures++;
            FreeKey(f->ssl, f->ssl->hsType, &f->ssl->hsKey);
            g_calls++;
        }
    }
    return failures;
}

#ifndef NO_CHECK_PRIVATE_KEY
static int wb_device_key_names(WbFix* f)
{
    static const struct {
        byte algorithm;
        int type;
    } cases[] = {
        { rsa_sa_algo, DYNAMIC_TYPE_RSA },
        { ecc_dsa_sa_algo, DYNAMIC_TYPE_ECC },
        { ed25519_sa_algo, DYNAMIC_TYPE_ED25519 },
        { ed448_sa_algo, DYNAMIC_TYPE_ED448 },
#ifndef WOLFSSL_NO_FALCON_LEVEL1
        { falcon_level1_sa_algo, DYNAMIC_TYPE_FALCON },
#endif
#ifndef WOLFSSL_NO_FALCON_LEVEL5
        { falcon_level5_sa_algo, DYNAMIC_TYPE_FALCON },
#endif
        { mldsa_44_sa_algo, DYNAMIC_TYPE_MLDSA },
        { mldsa_65_sa_algo, DYNAMIC_TYPE_MLDSA },
        { mldsa_87_sa_algo, DYNAMIC_TYPE_MLDSA }
    };
    byte name[] = "test-key";
    DerBuffer der;
    unsigned int i;
    int label;
    int failures = 0;

    XMEMSET(&der, 0, sizeof(der));
    der.buffer = name;
    der.length = sizeof(name) - 1;
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    {
        word32 sigLen = 0;
        int ret;

        /* A device number alone does not turn a DER buffer into a key
         * identifier. No key type can be selected for an unknown scheme. */
        wb_reset(f);
        f->ssl->buffers.key = &der;
        f->ssl->buffers.keyDevId = 17;
        f->ssl->buffers.keyType = rsa_sa_algo;
        ret = DecodePrivateKey(f->ssl, &sigLen);
        if (ret >= 0 || sigLen != 0)
            failures++;
        FreeKey(f->ssl, f->ssl->hsType, &f->ssl->hsKey);
        wb_reset(f);
        f->ssl->buffers.key = &der;
        f->ssl->buffers.keyDevId = 17;
        f->ssl->buffers.keyId = 1;
        f->ssl->buffers.keyType = (byte)invalid_sa_algo;
        ret = DecodePrivateKey(f->ssl, &sigLen);
        if (ret != WC_NO_ERR_TRACE(NOT_COMPILED_IN) ||
                f->ssl->hsKey != NULL || sigLen != 0)
            failures++;
        FreeKey(f->ssl, f->ssl->hsType, &f->ssl->hsKey);
    }
#if defined(HAVE_ED448) && defined(HAVE_ED448_KEY_IMPORT) && \
    !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
    {
        size_t length = 0;
        word32 sigLen = 0;

        wb_reset(f);
        if (wc_FileLoad("certs/ed448/client-ed448-priv.der", &der.buffer,
                &length, NULL) != 0)
            return 1;
        der.length = (word32)length;
        f->ssl->devId = 17;
        f->ssl->buffers.key = &der;
        f->ssl->buffers.keyType = ed448_sa_algo;
        f->ssl->buffers.keyDevId = INVALID_DEVID;
        if (DecodePrivateKey(f->ssl, &sigLen) != 0 ||
                sigLen != ED448_SIG_SIZE || f->ssl->hsKey == NULL)
            failures++;
        FreeKey(f->ssl, f->ssl->hsType, &f->ssl->hsKey);
        XFREE(der.buffer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        der.buffer = name;
        der.length = sizeof(name) - 1;
    }
#endif
#endif
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        for (label = 0; label <= 1; label++) {
            word32 sigLen = 0;
            int ret;

            wb_reset(f);
            f->ssl->buffers.key = &der;
            f->ssl->buffers.keyType = cases[i].algorithm;
            f->ssl->buffers.keyDevId = 17;
            f->ssl->buffers.keyId = !label;
            f->ssl->buffers.keyLabel = label;
            f->ssl->buffers.keySz = 256;
            ret = DecodePrivateKey(f->ssl, &sigLen);
            if (f->ssl->hsType != (word32)cases[i].type ||
                    (ret == 0 && (sigLen == 0 || f->ssl->hsKey == NULL)) ||
                    (ret != 0 && ret != WC_NO_ERR_TRACE(NOT_COMPILED_IN)))
                failures++;
            FreeKey(f->ssl, f->ssl->hsType, &f->ssl->hsKey);
            g_calls++;
        }
    }
    return failures;
}
#endif
#endif

#if defined(HAVE_PK_CALLBACKS) && defined(HAVE_ECC) && defined(HAVE_CURVE25519) \
    && !defined(NO_RSA) && defined(WC_RSA_PSS) && !defined(NO_SHA256) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_ASYNC_CRYPT) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)
#define WB_VERIFY_MESSAGES

/* Drive both TLS 1.2 signature consumers with public key callbacks. The
 * callbacks model only the provider result. The message parser, transcript
 * hash selection, result checks and peer authentication flags are real. */
enum wb_provider_result {
    WB_VERIFIED, WB_NO_CERT, WB_INVALID, WB_SHORT, WB_NO_OUTPUT,
    WB_WRONG_TYPE, WB_NOT_PRESENT, WB_TRUNCATED, WB_TOO_LONG, WB_KEX_CB
};

static enum wb_provider_result wb_result;
static int wb_verify_calls;

static int wb_send_alert(WOLFSSL* ssl, char* data, int size, void* ctx)
{
    (void)ssl;
    (void)data;
    (void)ctx;
    return size;
}

static int wb_reject_kex(WOLFSSL* ssl, byte algo, const byte* sig,
    word32 sigSz, const byte* random, word32 randomSz, const byte* params,
    word32 paramsSz)
{
    (void)ssl;
    (void)sig;
    (void)random;
    (void)params;
    if (algo != ecc_dsa_sa_algo || sigSz != 1 || randomSz != SEED_LEN ||
            paramsSz != 36)
        return BAD_FUNC_ARG;
    wb_verify_calls++;
    return VERIFY_SIGN_ERROR;
}

static int wb_verify_cb(WOLFSSL* ssl, const byte* sig, unsigned int sigSz,
    const byte* msg, unsigned int msgSz, const byte* key, unsigned int keySz,
    int* result, void* ctx)
{
    (void)ssl;
    (void)sig;
    (void)sigSz;
    (void)msg;
    (void)msgSz;
    (void)key;
    (void)keySz;
    (void)ctx;
    wb_verify_calls++;
    *result = wb_result != WB_INVALID;
    return 0;
}

static int wb_verify_rsa_cb(WOLFSSL* ssl, byte* sig, unsigned int sigSz,
    byte** out, const byte* key, unsigned int keySz, void* ctx)
{
    static byte recovered[MAX_ENCODED_CLASSIC_SIG_SZ];
    int len;

    (void)sig;
    (void)sigSz;
    (void)key;
    (void)keySz;
    (void)ctx;
    wb_verify_calls++;
    if (IsAtLeastTLSv1_2(ssl)) {
        len = (int)wc_EncodeSignature(recovered, ssl->buffers.digest.buffer,
            ssl->buffers.digest.length, TypeHash(sha256_mac));
    }
    else {
        const void* hash = ssl->options.side == WOLFSSL_SERVER_END ?
            (const void*)&ssl->hsHashes->certHashes :
            (const void*)ssl->buffers.digest.buffer;
        len = FINISHED_SZ;
        XMEMCPY(recovered, hash, FINISHED_SZ);
    }
    if (wb_result == WB_INVALID)
        recovered[0] ^= 1;
    *out = wb_result == WB_NO_OUTPUT ? NULL : recovered;
    return wb_result == WB_SHORT ? len - 1 : len;
}

static int wb_verify_message(WOLFSSL_CTX* ctx, int client, byte algo,
    enum wb_provider_result result, int legacy, int expected)
{
    /* ServerKeyExchange adds a named X25519 group and public value.
     * CertificateVerify starts at the signature scheme. */
    byte frame[36 + 2 + 2 + 1] = {
        named_curve, 0, WOLFSSL_ECC_X25519, 32, 9
    };
    WOLFSSL* ssl = wolfSSL_new(ctx);
    Suites suites;
    Suites* saved;
    word32 len = client ? 36 : 0;
    word32 idx = 0;
    int ret;
    int failed = 1;

    if (ssl == NULL)
        return 1;
    saved = ssl->suites;
    XMEMSET(&suites, 0, sizeof(suites));
    ssl->suites = &suites;
    ssl->options.side = client ? WOLFSSL_CLIENT_END : WOLFSSL_SERVER_END;
    ssl->options.cipherSuite0 = ECC_BYTE;
    ssl->specs.kea = ecc_diffie_hellman_kea;
    ssl->specs.sig_algo = rsa_sa_algo;
    ssl->options.havePeerCert = result != WB_NO_CERT;
    if (ssl->hsHashes == NULL || ssl->arrays == NULL ||
        AllocKey(ssl, DYNAMIC_TYPE_RSA, (void**)&ssl->peerRsaKey) != 0)
        goto done;
    ssl->peerRsaKeyPresent = result != WB_NOT_PRESENT;
    if (algo != rsa_sa_algo && algo != rsa_pss_sa_algo &&
            algo != rsa_pss_pss_algo && result != WB_WRONG_TYPE) {
        ssl->peerRsaKeyPresent = 0;
        ssl->specs.sig_algo = ecc_dsa_sa_algo;
        if (algo == ecc_dsa_sa_algo)
            ssl->peerEccDsaKeyPresent = 1;
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_VERIFY) && \
    !defined(NO_ED25519_CLIENT_AUTH) && defined(WOLFSSL_SHA512)
        if (algo == ed25519_sa_algo)
            ssl->peerEd25519KeyPresent = 1;
#endif
#if defined(HAVE_ED448) && defined(HAVE_ED448_VERIFY) && \
    !defined(NO_ED448_CLIENT_AUTH) && defined(WOLFSSL_SHA512)
        if (algo == ed448_sa_algo)
            ssl->peerEd448KeyPresent = 1;
#endif
    }
    if (client && result == WB_WRONG_TYPE &&
            (algo == rsa_pss_sa_algo || algo == rsa_pss_pss_algo)) {
        ssl->peerRsaKeyPresent = 0;
        ssl->specs.sig_algo = ecc_dsa_sa_algo;
    }
    if (legacy)
        ssl->version.minor = TLSv1_1_MINOR;
    else {
        EncodeSigAlg(sha256_mac, algo, frame + len);
        XMEMCPY(suites.hashSigAlgo, frame + len, 2);
        EncodeSigAlg(sha256_mac, rsa_sa_algo, suites.hashSigAlgo + 2);
        EncodeSigAlg(sha256_mac, ecc_dsa_sa_algo, suites.hashSigAlgo + 4);
        suites.hashSigAlgoSz = 6;
        len += 2;
    }
    c16toa(1, frame + len);
    len += 2;
    frame[len++] = 1;
    wb_result = result;
    wb_verify_calls = 0;
    if (client)
        ret = DoServerKeyExchange(ssl, frame, &idx, len);
    else if (result == WB_TOO_LONG || result == WB_TRUNCATED) {
        byte* large = (byte*)XMALLOC(4 + ENCRYPT_LEN + 1, NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
        if (large == NULL)
            goto done;
        XMEMCPY(large, frame, 2);
        c16toa(ENCRYPT_LEN + 1, large + 2);
        XMEMSET(large + 4, 0, ENCRYPT_LEN + 1);
        ret = DoCertificateVerify(ssl, large, &idx,
            result == WB_TOO_LONG ? 4 + ENCRYPT_LEN + 1 : 4);
        XFREE(large, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    else
        ret = DoCertificateVerify(ssl, frame, &idx, len);
    g_calls++;
    failed = ret != expected ||
        ssl->options.peerAuthGood != (expected == 0 && result != WB_NO_CERT) ||
        wb_verify_calls != (result <= WB_NO_OUTPUT || result == WB_KEX_CB);
    if (failed)
        printf("signature client=%d legacy=%d algo=%d case=%d ret=%d "
               "expected=%d auth=%d calls=%d\n", client, legacy, algo, result,
               ret, expected, ssl->options.peerAuthGood, wb_verify_calls);
done:
    ssl->suites = saved;
    wolfSSL_free(ssl);
    return failed;
}

static int wb_verify_messages(void)
{
    static const byte algos[] = {
        ecc_dsa_sa_algo,
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_VERIFY) && \
    !defined(NO_ED25519_CLIENT_AUTH) && defined(WOLFSSL_SHA512)
        ed25519_sa_algo,
#endif
#if defined(HAVE_ED448) && defined(HAVE_ED448_VERIFY) && \
    !defined(NO_ED448_CLIENT_AUTH) && defined(WOLFSSL_SHA512)
        ed448_sa_algo,
#endif
    };
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
    int client;
    int failed = 0;
    unsigned i;

    if (ctx == NULL)
        return 1;
    wolfSSL_CTX_SetIOSend(ctx, wb_send_alert);
    wolfSSL_CTX_SetRsaVerifyCb(ctx, wb_verify_rsa_cb);
    wolfSSL_CTX_SetEccVerifyCb(ctx, wb_verify_cb);
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_VERIFY)
    wolfSSL_CTX_SetEd25519VerifyCb(ctx, wb_verify_cb);
#endif
#if defined(HAVE_ED448) && defined(HAVE_ED448_VERIFY)
    wolfSSL_CTX_SetEd448VerifyCb(ctx, wb_verify_cb);
#endif
    for (client = 0; client <= 1; client++) {
        int legacy;
        for (i = 0; i < sizeof(algos); i++) {
            byte algo = algos[i];
            failed += wb_verify_message(ctx, client, algo, WB_VERIFIED, 0, 0);
            failed += wb_verify_message(ctx, client, algo, WB_NO_CERT, 0, 0);
            failed += wb_verify_message(ctx, client, algo, WB_INVALID, 0,
                client ? WC_NO_ERR_TRACE(VERIFY_SIGN_ERROR) :
                         WC_NO_ERR_TRACE(SIG_VERIFY_E));
            failed += wb_verify_message(ctx, client, algo, WB_WRONG_TYPE, 0,
                client ? WC_NO_ERR_TRACE(ALGO_ID_E) :
                         WC_NO_ERR_TRACE(INVALID_PARAMETER));
        }
        for (legacy = 0; legacy <= 1; legacy++) {
            int error = client ? WC_NO_ERR_TRACE(VERIFY_SIGN_ERROR) :
                                 WC_NO_ERR_TRACE(VERIFY_CERT_ERROR);
#if defined(NO_OLD_TLS) || defined(NO_SHA) || defined(NO_MD5)
            if (legacy)
                break;
#endif
            failed += wb_verify_message(ctx, client, rsa_sa_algo,
                WB_VERIFIED, legacy, 0);
            failed += wb_verify_message(ctx, client, rsa_sa_algo,
                WB_NO_CERT, legacy, 0);
            failed += wb_verify_message(ctx, client, rsa_sa_algo,
                WB_SHORT, legacy, error);
            failed += wb_verify_message(ctx, client, rsa_sa_algo,
                WB_NO_OUTPUT, legacy, error);
            failed += wb_verify_message(ctx, client, rsa_sa_algo,
                WB_INVALID, legacy, error);
        }
    }
    /* Stop before RSA-PSS processing. Exercise the scheme checks against
     * both the suite family and the certificate key type. */
    for (i = 0; i < 2; i++) {
        byte algo = i ? rsa_pss_pss_algo : rsa_pss_sa_algo;
        failed += wb_verify_message(ctx, 1, algo, WB_WRONG_TYPE, 0,
            WC_NO_ERR_TRACE(ALGO_ID_E));
        failed += wb_verify_message(ctx, 1, algo, WB_NOT_PRESENT, 0,
            WC_NO_ERR_TRACE(NO_PEER_KEY));
        failed += wb_verify_message(ctx, 0, algo, WB_TRUNCATED, 0,
            i ? WC_NO_ERR_TRACE(INVALID_PARAMETER) :
                WC_NO_ERR_TRACE(BUFFER_ERROR));
    }
    wolfSSL_CTX_SetProcessServerSigKexCb(ctx, wb_reject_kex);
    failed += wb_verify_message(ctx, 1, ecc_dsa_sa_algo, WB_KEX_CB, 0,
        WC_NO_ERR_TRACE(VERIFY_SIGN_ERROR));
    wolfSSL_CTX_SetProcessServerSigKexCb(ctx, NULL);
    failed += wb_verify_message(ctx, 1, rsa_sa_algo, WB_NOT_PRESENT, 0,
        WC_NO_ERR_TRACE(NO_PEER_KEY));
    failed += wb_verify_message(ctx, 0, rsa_sa_algo, WB_TOO_LONG, 0,
        WC_NO_ERR_TRACE(BUFFER_ERROR));
    failed += wb_verify_message(ctx, 0, rsa_sa_algo, WB_TRUNCATED, 0,
        WC_NO_ERR_TRACE(BUFFER_ERROR));
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

/* ---------------------------------------------------------------------- main */

#if defined(HAVE_PK_CALLBACKS) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_PSK) && defined(HAVE_ECC) && \
    (defined(HAVE_CURVE25519) || defined(HAVE_CURVE448)) && \
    !defined(WOLFSSL_ASYNC_CRYPT) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
#define WB_SERVER_KEYGEN

/* A pending provider owns an unfinished key. A hard error must release it.
 * Leave the callback unset for the synchronous software success case. */
#ifdef HAVE_CURVE25519
static int wb_x25519_keygen(WOLFSSL* ssl, curve25519_key* key,
    unsigned int sz, void* ctx)
{
    (void)ssl;
    (void)key;
    (void)sz;
    return *(int*)ctx;
}
#endif
#ifdef HAVE_CURVE448
static int wb_x448_keygen(WOLFSSL* ssl, curve448_key* key,
    unsigned int sz, void* ctx)
{
    (void)ssl;
    (void)key;
    (void)sz;
    return *(int*)ctx;
}
#endif

#ifndef NO_ECC256
static int wb_ecc_keygen(WOLFSSL* ssl, ecc_key* key, unsigned int sz,
    int curve, void* ctx)
{
    (void)ssl;
    (void)key;
    (void)sz;
    (void)curve;
    return *(int*)ctx;
}
#endif

static int wb_server_keygen(void)
{
    static const int curves[] = {
#ifndef NO_ECC256
        ECC_SECP256R1_OID,
#endif
#ifdef HAVE_CURVE25519
        ECC_X25519_OID,
#endif
#ifdef HAVE_CURVE448
        ECC_X448_OID,
#endif
    };
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
    int failed = 0;
    unsigned int i;
    int row;

    if (ctx == NULL)
        return 1;
    for (i = 0; i < sizeof(curves) / sizeof(curves[0]); i++) {
        for (row = 0; row < 3; row++) {
            int result = row == 0 ? 0 : (row == 1 ?
                WC_NO_ERR_TRACE(WC_PENDING_E) : WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            WOLFSSL* ssl = wolfSSL_new(ctx);
            int ret;
            if (ssl == NULL) {
                wolfSSL_CTX_free(ctx);
                return 1;
            }
            ssl->options.side = WOLFSSL_SERVER_END;
            ssl->specs.kea = ecdhe_psk_kea;
            ssl->ecdhCurveOID = curves[i];
#ifndef NO_ECC256
            wolfSSL_CTX_SetEccKeyGenCb(ctx, row ? wb_ecc_keygen : NULL);
            wolfSSL_SetEccKeyGenCtx(ssl, &result);
#endif
            ssl->options.groupMessages = 1;
#ifdef HAVE_CURVE25519
            wolfSSL_CTX_SetX25519KeyGenCb(ctx, row ? wb_x25519_keygen : NULL);
            wolfSSL_SetX25519KeyGenCtx(ssl, &result);
#endif
#ifdef HAVE_CURVE448
            wolfSSL_CTX_SetX448KeyGenCb(ctx, row ? wb_x448_keygen : NULL);
            wolfSSL_SetX448KeyGenCtx(ssl, &result);
#endif
            ret = SendServerKeyExchange(ssl);
            /* The generic ECC path keeps the allocation for cleanup.
             * Only a successful or pending generation marks it present. */
            if (ret != result ||
                    (row != 2 && ssl->eccTempKey == NULL) ||
                    (row == 2 && curves[i] != ECC_SECP256R1_OID &&
                        ssl->eccTempKey != NULL) ||
                    (ssl->eccTempKeyPresent != 0) != (row != 2)) {
                printf("server keygen curve %d row %d returned %d, key %d/%d\n",
                    curves[i], row, ret, ssl->eccTempKey != NULL,
                    ssl->eccTempKeyPresent);
                failed = 1;
            }
            ssl->options.side = WOLFSSL_CLIENT_END;
            wolfSSL_free(ssl);
        }
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

#if !defined(NO_CERTS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA) && !defined(NO_SHA256) && !defined(WOLFSSL_ASYNC_CRYPT) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    (defined(HAVE_FALCON) || defined(WOLFSSL_HAVE_MLDSA) || \
     defined(WOLFSSL_HAVE_SLHDSA))
#define WB_LEGACY_VERIFY_KEYS
/* The TLS 1.2 sender must reject TLS 1.3-only credentials after decoding
 * them. Only the classic control may queue a CertificateVerify message. */
static int wb_legacy_verify_keys(void)
{
    static const struct {
        const char* file;
        int expected;
        byte legacy;
        byte pssKey;
        byte pssScheme;
    } cases[] = {
        { "certs/client-key.der", 0, 0, 0, 0 },
    #if defined(WC_RSA_PSS) && !defined(NO_OLD_TLS) && !defined(NO_SHA)
        /* Compare both PSS selection flags across the TLS 1.2 boundary.
         * Earlier versions omit the signature scheme from the message. */
        { "certs/client-key.der", 0, 0, 1, 0 },
        { "certs/client-key.der", 0, 0, 0, 1 },
        { "certs/client-key.der", 0, 1, 1, 0 },
        { "certs/client-key.der", 0, 1, 0, 1 },
    #endif
    #if defined(HAVE_FALCON) && !defined(WOLFSSL_NO_FALCON_LEVEL1)
        { "certs/falcon/bench_falcon_level1_key.der", SIG_TYPE_E, 0, 0, 0 },
    #endif
    #if defined(WOLFSSL_HAVE_MLDSA) && !defined(WOLFSSL_MLDSA_NO_SIGN) && \
        !defined(WOLFSSL_NO_ML_DSA_44) && !defined(WOLFSSL_MLDSA_NO_ASN1)
        { "certs/mldsa/mldsa44-key.der", SIG_TYPE_E, 0, 0, 0 },
    #endif
    #if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
        defined(WOLFSSL_SLHDSA_PARAM_128S) && !defined(WOLFSSL_SLHDSA_NO_SHAKE)
        { "certs/slhdsa/bench_slhdsa_shake128s_key.der", SIG_TYPE_E, 0, 0, 0 },
    #endif
    };
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
    unsigned i;
    int failed = 0;

    if (ctx == NULL)
        return 1;
    for (i = 0; i < XELEM_CNT(cases); i++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        int ret;
        if (ssl == NULL || wolfSSL_use_PrivateKey_file(ssl, cases[i].file,
                WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS) {
            printf("unable to load test credential %s\n", cases[i].file);
            failed = 1;
            wolfSSL_free(ssl);
            continue;
        }
        ssl->options.groupMessages = 1;
        ssl->options.sendVerify = SEND_CERT;
        ssl->options.hashAlgo = sha256_mac;
    #if defined(WC_RSA_PSS) && !defined(NO_OLD_TLS) && !defined(NO_SHA)
        if (cases[i].legacy)
            ssl->version.minor = TLSv1_1_MINOR;
        ssl->useRsaPss = cases[i].pssKey;
        ssl->pssAlgo = cases[i].pssScheme ? (1 << sha256_mac) : 0;
    #endif
        ret = SendCertificateVerify(ssl);
        if (ret != cases[i].expected ||
                (ssl->buffers.outputBuffer.length != 0) != (ret == 0)) {
            printf("CertificateVerify row %u (%s) returned %d, queued %u\n",
                i, cases[i].file, ret,
                (unsigned)ssl->buffers.outputBuffer.length);
            failed = 1;
        }
    #if defined(WC_RSA_PSS) && !defined(NO_OLD_TLS) && !defined(NO_SHA)
        else if (cases[i].pssKey || cases[i].pssScheme) {
            const byte* msg = ssl->buffers.outputBuffer.buffer;
            word32 len = ssl->buffers.outputBuffer.length;
            word32 off = RECORD_HEADER_SZ + HANDSHAKE_HEADER_SZ;
            word16 sigSz;

            if (!cases[i].legacy) {
                if (len < off + HASH_SIG_SIZE || msg[off] != rsa_pss_sa_algo ||
                        msg[off + 1] != (cases[i].pssKey ?
                            RSA_PSS_PSS_SHA256_MINOR : RSA_PSS_RSAE_SHA256_MINOR))
                    failed = 1;
                off += HASH_SIG_SIZE;
            }
            if (len < off + VERIFY_HEADER)
                failed = 1;
            else {
                ato16(msg + off, &sigSz);
                if (sigSz == 0 || off + VERIFY_HEADER + sigSz != len)
                    failed = 1;
            }
        }
    #endif
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

int main(void)
{
    WbFix f;
    int failures = 0;

    XMEMSET(&f, 0, sizeof(f));

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        printf("internal dh/ske-hash white-box: wolfSSL_Init failed\n");
        return 0;
    }

    f.ssl = (WOLFSSL*)XMALLOC(sizeof(WOLFSSL), NULL, DYNAMIC_TYPE_SSL);
    f.ctx = (WOLFSSL_CTX*)XMALLOC(sizeof(WOLFSSL_CTX), NULL, DYNAMIC_TYPE_CTX);
    if (f.ssl == NULL || f.ctx == NULL) {
        printf("internal dh/ske-hash white-box: out of memory\n");
        goto done;
    }

#if (!defined(NO_WOLFSSL_CLIENT) && (!defined(NO_DH) || defined(HAVE_ECC) || \
      defined(HAVE_CURVE25519) || defined(HAVE_CURVE448))) || \
    (!defined(NO_WOLFSSL_SERVER) && (defined(HAVE_ECC) || \
      ((defined(HAVE_CURVE25519) || defined(HAVE_CURVE448)) && \
       (defined(HAVE_ED25519) || defined(HAVE_ED448) || !defined(NO_RSA)))) || \
     (!defined(NO_DH) && (!defined(NO_RSA) || defined(HAVE_ANON))))
    wb_hash_ske_data(&f);
#endif
#if !defined(NO_DH) && defined(HAVE_FFDHE) && defined(HAVE_FFDHE_2048) && \
    defined(HAVE_PUBLIC_FFDHE)
    wb_get_dh_public_key(&f);
#endif

#if !defined(NO_WOLFSSL_SERVER) && !defined(NO_DH) && !defined(NO_RSA) && \
    !defined(WOLFSSL_ASYNC_CRYPT)
    failures += wb_dh_parameter_sources(&f);
#endif
#if !defined(NO_WOLFSSL_CLIENT) && defined(HAVE_ECC) && defined(HAVE_PK_CALLBACKS)
    failures += wb_static_peer_key(&f);
#endif
#if !defined(NO_CERTS) && defined(WOLF_PRIVATE_KEY_ID) && !defined(NO_RSA)
    failures += wb_private_key_sources(&f);
#ifndef NO_CHECK_PRIVATE_KEY
    failures += wb_device_key_names(&f);
#endif
#endif
#ifdef WB_LEGACY_VERIFY_KEYS
    failures += wb_legacy_verify_keys();
#endif
#ifdef WB_SERVER_KEYGEN
    failures += wb_server_keygen();
#endif
#ifdef WB_VERIFY_MESSAGES
    failures += wb_verify_messages();
#endif
    if (failures != 0)
        printf("internal key-exchange and private-key failures: %d\n", failures);

    printf("internal dh/ske-hash white-box: %d static-guard calls\n", g_calls);

done:
    XFREE(f.ctx, NULL, DYNAMIC_TYPE_CTX);
    XFREE(f.ssl, NULL, DYNAMIC_TYPE_SSL);
    wolfSSL_Cleanup();
    return failures != 0;
}

#else

int main(void)
{
    printf("internal dh/ske-hash white-box: skipped (TLS 1.2 not built)\n");
    return 0;
}

#endif
