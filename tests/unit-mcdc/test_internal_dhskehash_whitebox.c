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

/* ---------------------------------------------------------------------- main */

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
