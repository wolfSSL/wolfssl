/* test_async.c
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

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/des3.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/chacha20_poly1305.h>
#include <wolfssl/wolfcrypt/async.h>
#include <wolfssl/wolfcrypt/wolfevent.h>
#include <wolfssl/internal.h>
#include <tests/api/api.h>
#include <tests/api/test_async.h>
#include <tests/utils.h>
#ifdef WOLFSSL_SWDEV
    #include <tests/swdev/swdev_loader.h>
#endif

/*
 * Crypto callback async "poll to fill output" completion
 * (WOLF_CRYPTO_CB_ASYNC_POLL).
 *
 * A crypto callback that returns WC_PENDING_E for a TLS record cipher is
 * completed at poll time: wolfSSL keeps the async event queued and re-enters
 * the callback with WC_ALGO_TYPE_ASYNC_POLL so it can finish the job and fill
 * the output buffer. These tests exercise the completion mechanism directly
 * with a fake HSM that offloads the record ciphers (AES-GCM, AES-CBC,
 * AES-CCM, 3DES-CBC) and declines everything else.
 *
 * The tests only run when the feature is compiled in; otherwise they skip.
 */

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_ASYNC_POLL)

#define TEST_ASYNC_HSM_DEVID 0x00005150
#define TEST_ASYNC_HSM_DEVID2 0x00005151  /* second device, per-peer TLS test */
/* Crypto callback devices may use any ID except INVALID_DEVID (-2),
 * negative ones included. */
#define TEST_ASYNC_HSM_NEG_DEVID (-0x00005150)
#define TEST_ASYNC_MAX_POLLS 16

/* Offloading tests run at pend depths 0..TEST_ASYNC_MAX_PEND. Depth N returns
 * WC_PENDING_E on submit and N more times at poll before completing (N+1 polls
 * total). Must stay below TEST_ASYNC_MAX_POLLS. */
#define TEST_ASYNC_MAX_PEND 5

/* One in-flight offloaded job. */
typedef struct TestHsmJob {
    int         active;
    int         type;        /* wc_CipherType */
    int         dec;         /* 0 = encrypt, 1 = decrypt */
    int         pendRemaining; /* polls still returning WC_PENDING_E */
    void*       obj;         /* Aes* or Des3* */
    byte*       out;
    const byte* in;
    word32      sz;
    const byte* iv;
    word32      ivSz;
    byte*       authTag;     /* encrypt: output tag */
    const byte* authTagDec;  /* decrypt: input tag to verify */
    word32      authTagSz;
    const byte* authIn;
    word32      authInSz;
} TestHsmJob;

typedef struct TestHsm {
    TestHsmJob job;
    int        pendPolls;    /* polls to stay in-flight before completing */
    int        offloadDec;   /* also offload decrypt (single-op tests only) */
    int        invocations;  /* callback entered at all (any algo/type) */
    int        submits;      /* offloaded (pended) op count */
    int        decSubmits;   /* offloaded decrypt op count */
    int        polls;
    int        syncEnc;      /* encrypts left to run in software first */
    int        pendKdf;      /* key derivations to report pending, never done */
} TestHsm;

#ifdef WOLF_CRYPTO_CB_FIND
/* Device the test finder hands cipher work for an object with no device
 * (INVALID_DEVID) to, or INVALID_DEVID while disarmed. */
static int test_async_find_devId = INVALID_DEVID;
#endif

/* Run the software cipher into the saved output, with routing disabled so the
 * completion does not re-enter this callback. */
static int test_hsm_complete(TestHsmJob* j)
{
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
#ifdef WOLF_CRYPTO_CB_FIND
    /* The object's devId is cleared below, which the test finder would send
     * straight back to this device. */
    int findDevId = test_async_find_devId;

    test_async_find_devId = INVALID_DEVID;
#endif

    switch (j->type) {
#ifdef HAVE_AESGCM
    case WC_CIPHER_AES_GCM: {
        Aes* aes = (Aes*)j->obj;
        int save = aes->devId;
        aes->devId = INVALID_DEVID;
        if (j->dec)
            ret = wc_AesGcmDecrypt(aes, j->out, j->in, j->sz, j->iv, j->ivSz,
                                   j->authTagDec, j->authTagSz, j->authIn,
                                   j->authInSz);
        else
            ret = wc_AesGcmEncrypt(aes, j->out, j->in, j->sz, j->iv, j->ivSz,
                                   j->authTag, j->authTagSz, j->authIn,
                                   j->authInSz);
        aes->devId = save;
        break;
    }
#endif
#ifdef HAVE_AESCCM
    case WC_CIPHER_AES_CCM: {
        Aes* aes = (Aes*)j->obj;
        int save = aes->devId;
        aes->devId = INVALID_DEVID;
        if (j->dec)
            ret = wc_AesCcmDecrypt(aes, j->out, j->in, j->sz, j->iv, j->ivSz,
                                   j->authTagDec, j->authTagSz, j->authIn,
                                   j->authInSz);
        else
            ret = wc_AesCcmEncrypt(aes, j->out, j->in, j->sz, j->iv, j->ivSz,
                                   j->authTag, j->authTagSz, j->authIn,
                                   j->authInSz);
        aes->devId = save;
        break;
    }
#endif
#ifdef HAVE_AES_CBC
    case WC_CIPHER_AES_CBC: {
        Aes* aes = (Aes*)j->obj;
        int save = aes->devId;
        aes->devId = INVALID_DEVID;
        if (j->dec)
            ret = wc_AesCbcDecrypt(aes, j->out, j->in, j->sz);
        else
            ret = wc_AesCbcEncrypt(aes, j->out, j->in, j->sz);
        aes->devId = save;
        break;
    }
#endif
#ifndef NO_DES3
    case WC_CIPHER_DES3: {
        Des3* des = (Des3*)j->obj;
        int save = des->devId;
        des->devId = INVALID_DEVID;
        if (j->dec)
            ret = wc_Des3_CbcDecrypt(des, j->out, j->in, j->sz);
        else
            ret = wc_Des3_CbcEncrypt(des, j->out, j->in, j->sz);
        des->devId = save;
        break;
    }
#endif
    default:
        break;
    }
#ifdef WOLF_CRYPTO_CB_FIND
    test_async_find_devId = findDevId;
#endif
    return ret;
}

/* Fake HSM: pend and poll-complete the record ciphers, decline everything
 * else so it falls back to software. */
static int test_hsm_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    TestHsm* hsm = (TestHsm*)ctx;
    (void)devId;

    if (info == NULL)
        return WC_NO_ERR_TRACE(BAD_FUNC_ARG);

    hsm->invocations++;

    if ((info->algo_type == WC_ALGO_TYPE_KDF) && (hsm->pendKdf > 0)) {
        hsm->pendKdf--;
        return WC_NO_ERR_TRACE(WC_PENDING_E);
    }

    if (info->algo_type == WC_ALGO_TYPE_CIPHER) {
        TestHsmJob* j = &hsm->job;

        /* Offload decrypt only when asked. The single job slot cannot hold a
         * client decrypt and a server encrypt at once, which collides in the
         * TLS half-duplex flow; the direct single-op tests drive decrypt on
         * its own instead. */
        if (info->cipher.enc == 0 && !hsm->offloadDec)
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
        if (info->cipher.enc != 0 && hsm->syncEnc > 0) {
            hsm->syncEnc--;
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
        }

        XMEMSET(j, 0, sizeof(*j));
        j->dec = (info->cipher.enc == 0);

        switch (info->cipher.type) {
    #ifdef HAVE_AESGCM
        case WC_CIPHER_AES_GCM:
            if (j->dec) {
                wc_CryptoCb_AesAuthDec* e = &info->cipher.aesgcm_dec;
                j->obj = e->aes; j->out = e->out; j->in = e->in; j->sz = e->sz;
                j->iv = e->iv; j->ivSz = e->ivSz;
                j->authTagDec = e->authTag; j->authTagSz = e->authTagSz;
                j->authIn = e->authIn; j->authInSz = e->authInSz;
            }
            else {
                wc_CryptoCb_AesAuthEnc* e = &info->cipher.aesgcm_enc;
                j->obj = e->aes; j->out = e->out; j->in = e->in; j->sz = e->sz;
                j->iv = e->iv; j->ivSz = e->ivSz;
                j->authTag = e->authTag; j->authTagSz = e->authTagSz;
                j->authIn = e->authIn; j->authInSz = e->authInSz;
            }
            break;
    #endif
    #ifdef HAVE_AESCCM
        case WC_CIPHER_AES_CCM:  /* CCM uses the nonce field */
            if (j->dec) {
                wc_CryptoCb_AesAuthDec* e = &info->cipher.aesccm_dec;
                j->obj = e->aes; j->out = e->out; j->in = e->in; j->sz = e->sz;
                j->iv = e->nonce; j->ivSz = e->nonceSz;
                j->authTagDec = e->authTag; j->authTagSz = e->authTagSz;
                j->authIn = e->authIn; j->authInSz = e->authInSz;
            }
            else {
                wc_CryptoCb_AesAuthEnc* e = &info->cipher.aesccm_enc;
                j->obj = e->aes; j->out = e->out; j->in = e->in; j->sz = e->sz;
                j->iv = e->nonce; j->ivSz = e->nonceSz;
                j->authTag = e->authTag; j->authTagSz = e->authTagSz;
                j->authIn = e->authIn; j->authInSz = e->authInSz;
            }
            break;
    #endif
    #ifdef HAVE_AES_CBC
        case WC_CIPHER_AES_CBC:
            j->obj = info->cipher.aescbc.aes; j->out = info->cipher.aescbc.out;
            j->in = info->cipher.aescbc.in;   j->sz = info->cipher.aescbc.sz;
            break;
    #endif
    #ifndef NO_DES3
        case WC_CIPHER_DES3:
            j->obj = info->cipher.des3.des;   j->out = info->cipher.des3.out;
            j->in = info->cipher.des3.in;     j->sz = info->cipher.des3.sz;
            break;
    #endif
        default:
            /* not a record cipher this HSM offloads: run in software */
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
        }

        j->active = 1;
        j->type = info->cipher.type;
        j->pendRemaining = hsm->pendPolls;
        hsm->submits++;
        if (j->dec)
            hsm->decSubmits++;
        return WC_PENDING_E;
    }

    if (info->algo_type == WC_ALGO_TYPE_ASYNC_POLL) {
        TestHsmJob* j = &hsm->job;
        hsm->polls++;
        if (!j->active)
            return WC_NO_ERR_TRACE(WC_NO_PENDING_E);
        if (j->pendRemaining > 0) {
            j->pendRemaining--;      /* still in-flight this poll */
            return WC_PENDING_E;
        }
        j->active = 0;
        return test_hsm_complete(j);
    }

    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}

/* Reset the device counters and in-flight job for another run, and set how
 * many polls the next op stays in-flight (pendPolls) before completing. */
static void test_hsm_reset(TestHsm* hsm, int pendPolls)
{
    XMEMSET(&hsm->job, 0, sizeof(hsm->job));
    hsm->pendPolls = pendPolls;
    hsm->invocations = 0;
    hsm->submits = 0;
    hsm->decSubmits = 0;
    hsm->polls = 0;
}

/* Init the event and drive the poll to completion, bounded so a missing poll
 * path fails instead of hanging. Returns the event result. */
static int test_async_drive_poll(WC_ASYNC_DEV* dev, int ret)
{
    if (ret == WC_NO_ERR_TRACE(WC_PENDING_E)) {
        WOLF_EVENT* ev = &dev->event;
        int i;
        (void)wolfAsync_EventInit(ev, WOLF_EVENT_TYPE_ASYNC_WOLFCRYPT, dev,
                                  WC_ASYNC_FLAG_NONE);
        for (i = 0; i < TEST_ASYNC_MAX_POLLS &&
                    ev->ret == WC_NO_ERR_TRACE(WC_PENDING_E); i++) {
            (void)wolfAsync_EventPoll(ev, WOLF_POLL_FLAG_CHECK_HW);
        }
        ret = ev->ret;
    }
    return ret;
}

static WC_INLINE const byte* test_async_key32(void)
{
    static const byte k[32] = {
        0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,
        0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,
        0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,
        0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4
    };
    return k;
}
static WC_INLINE const byte* test_async_iv12(void)
{
    static const byte v[12] = {
        0xca,0xfe,0xba,0xbe,0xfa,0xce,0xdb,0xad,0xde,0xca,0xf8,0x88
    };
    return v;
}
static WC_INLINE const byte* test_async_iv16(void)
{
    static const byte v[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    return v;
}
static WC_INLINE const byte* test_async_plain32(void)
{
    static const byte p[32] = {
        0xd9,0x31,0x32,0x25,0xf8,0x84,0x06,0xe5,
        0xa5,0x59,0x09,0xc5,0xaf,0xf5,0x26,0x9a,
        0x86,0xa7,0xa9,0x53,0x15,0x34,0xf7,0xda,
        0x2e,0x4c,0x30,0x3d,0x8a,0x31,0x8a,0x72
    };
    return p;
}
static WC_INLINE const byte* test_async_aad12(void)
{
    static const byte a[12] = {
        0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef,0xfe,0xed,0xfa,0xce
    };
    return a;
}

#endif /* feature macros */

/*
 * AES-GCM record cipher: pends, poll-completes, and produces the same
 * ciphertext and tag as a pure software encrypt.
 */
int test_wc_CryptoCb_AsyncPollAesGcm(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_ASYNC_POLL) && defined(HAVE_AESGCM)
    TestHsm hsm;
    Aes hw, sw;
    byte out[32], ref[32], tag[16], rtag[16];
    int registered = 0;
    int pend;

    XMEMSET(&hsm, 0, sizeof(hsm));
    XMEMSET(&hw, 0, sizeof(hw));
    XMEMSET(&sw, 0, sizeof(sw));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
                                           &hsm), 0);
    if (EXPECT_SUCCESS())
        registered = 1;

    ExpectIntEQ(wc_AesInit(&hw, NULL, TEST_ASYNC_HSM_DEVID), 0);
    ExpectIntEQ(wc_AesInit(&sw, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetKey(&hw, test_async_key32(), 32), 0);
    ExpectIntEQ(wc_AesGcmSetKey(&sw, test_async_key32(), 32), 0);

    /* software reference */
    ExpectIntEQ(wc_AesGcmEncrypt(&sw, ref, test_async_plain32(), 32,
        test_async_iv12(), 12, rtag, 16, test_async_aad12(), 12), 0);

    /* pend depth 0..TEST_ASYNC_MAX_PEND: op completes on poll number pend+1 */
    for (pend = 0; pend <= TEST_ASYNC_MAX_PEND; pend++) {
        test_hsm_reset(&hsm, pend);
        ExpectIntEQ(test_async_drive_poll(&hw.asyncDev,
            wc_AesGcmEncrypt(&hw, out, test_async_plain32(), 32,
                test_async_iv12(), 12, tag, 16, test_async_aad12(), 12)), 0);
        ExpectIntEQ(hsm.submits, 1);
        ExpectIntEQ(hsm.polls, pend + 1);
        ExpectBufEQ(out, ref, 32);
        ExpectBufEQ(tag, rtag, 16);
    }

    /* decrypt side: poll-complete recovers the plaintext (same GCM key) */
    hsm.offloadDec = 1;
    for (pend = 0; pend <= TEST_ASYNC_MAX_PEND; pend++) {
        test_hsm_reset(&hsm, pend);
        ExpectIntEQ(test_async_drive_poll(&hw.asyncDev,
            wc_AesGcmDecrypt(&hw, out, ref, 32,
                test_async_iv12(), 12, rtag, 16, test_async_aad12(), 12)), 0);
        ExpectIntEQ(hsm.submits, 1);
        ExpectIntEQ(hsm.polls, pend + 1);
        ExpectBufEQ(out, test_async_plain32(), 32);
    }

    wc_AesFree(&hw);
    wc_AesFree(&sw);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
#endif
    return EXPECT_RESULT();
}

/*
 * A cipher op is routed to poll completion by the dispatch, to the device
 * that pended it, not ahead of time from the object's devId:
 *  - wc_AesInit() leaves the object unrouted, whatever its devId;
 *  - an op the device declines stays unrouted;
 *  - an op the device pends is routed to it, device ID 0 and negative IDs
 *    included, and the poll completes it and frees the device's job.
 */
int test_wc_CryptoCb_AsyncPollRoute(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_ASYNC_POLL) && !defined(WOLFSSL_ASYNC_CRYPT_SW) && \
    !defined(HAVE_INTEL_QA) && !defined(HAVE_CAVIUM) && defined(HAVE_AESGCM)
    static const int devIds[] = {
        TEST_ASYNC_HSM_DEVID, 0, TEST_ASYNC_HSM_NEG_DEVID
    };
    TestHsm hsm;
    Aes hw, sw;
    byte out[32], ref[32], tag[16], rtag[16];
    int i;

    XMEMSET(&sw, 0, sizeof(sw));
    ExpectIntEQ(wc_AesInit(&sw, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetKey(&sw, test_async_key32(), 32), 0);
    ExpectIntEQ(wc_AesGcmEncrypt(&sw, ref, test_async_plain32(), 32,
        test_async_iv12(), 12, rtag, 16, test_async_aad12(), 12), 0);
    ExpectIntEQ(sw.asyncDev.cryptocbDevId, INVALID_DEVID);

    for (i = 0; i < (int)(sizeof(devIds) / sizeof(devIds[0])); i++) {
        int registered = 0;

        XMEMSET(&hsm, 0, sizeof(hsm));
        XMEMSET(&hw, 0, sizeof(hw));
        ExpectIntEQ(wc_CryptoCb_RegisterDevice(devIds[i], test_hsm_cb, &hsm),
                    0);
        if (EXPECT_SUCCESS())
            registered = 1;

        ExpectIntEQ(wc_AesInit(&hw, NULL, devIds[i]), 0);
        ExpectIntEQ(hw.asyncDev.cryptocbDevId, INVALID_DEVID);
        ExpectIntEQ(wc_AesGcmSetKey(&hw, test_async_key32(), 32), 0);

        /* Declined (decrypt not offloaded): runs in software, not routed. */
        ExpectIntEQ(wc_AesGcmDecrypt(&hw, out, ref, 32, test_async_iv12(),
            12, rtag, 16, test_async_aad12(), 12), 0);
        ExpectBufEQ(out, test_async_plain32(), 32);
        ExpectIntEQ(hw.asyncDev.cryptocbDevId, INVALID_DEVID);

        /* Pended: routed to the device that took it, and poll-completed. */
        test_hsm_reset(&hsm, 1);
        ExpectIntEQ(wc_AesGcmEncrypt(&hw, out, test_async_plain32(), 32,
            test_async_iv12(), 12, tag, 16, test_async_aad12(), 12),
            WC_NO_ERR_TRACE(WC_PENDING_E));
        ExpectIntEQ(hw.asyncDev.cryptocbDevId, devIds[i]);
        ExpectIntEQ(test_async_drive_poll(&hw.asyncDev, WC_PENDING_E), 0);
        ExpectIntEQ(hsm.submits, 1);
        ExpectIntEQ(hsm.polls, 2);
        ExpectIntEQ(hsm.job.active, 0);
        ExpectBufEQ(out, ref, 32);
        ExpectBufEQ(tag, rtag, 16);

        wc_AesFree(&hw);
        if (registered)
            wc_CryptoCb_UnRegisterDevice(devIds[i]);
    }
    wc_AesFree(&sw);
#endif
    return EXPECT_RESULT();
}

/*
 * AES-CBC record cipher: pends, poll-completes, matches software.
 */
int test_wc_CryptoCb_AsyncPollAesCbc(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_ASYNC_POLL) && defined(HAVE_AES_CBC)
    TestHsm hsm;
    Aes hw, sw, hwd;
    byte out[32], ref[32];
    int registered = 0;
    int pend;

    XMEMSET(&hsm, 0, sizeof(hsm));
    XMEMSET(&hw, 0, sizeof(hw));
    XMEMSET(&sw, 0, sizeof(sw));
    XMEMSET(&hwd, 0, sizeof(hwd));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
                                           &hsm), 0);
    if (EXPECT_SUCCESS())
        registered = 1;

    ExpectIntEQ(wc_AesInit(&hw, NULL, TEST_ASYNC_HSM_DEVID), 0);
    ExpectIntEQ(wc_AesInit(&sw, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesInit(&hwd, NULL, TEST_ASYNC_HSM_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&hw, test_async_key32(), 32, test_async_iv16(),
                             AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesSetKey(&sw, test_async_key32(), 32, test_async_iv16(),
                             AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesSetKey(&hwd, test_async_key32(), 32, test_async_iv16(),
                             AES_DECRYPTION), 0);

    ExpectIntEQ(wc_AesCbcEncrypt(&sw, ref, test_async_plain32(), 32), 0);

    for (pend = 0; pend <= TEST_ASYNC_MAX_PEND; pend++) {
        test_hsm_reset(&hsm, pend);
        /* CBC chains, so re-set the IV before each encrypt */
        ExpectIntEQ(wc_AesSetIV(&hw, test_async_iv16()), 0);
        ExpectIntEQ(test_async_drive_poll(&hw.asyncDev,
            wc_AesCbcEncrypt(&hw, out, test_async_plain32(), 32)), 0);
        ExpectIntEQ(hsm.submits, 1);
        ExpectIntEQ(hsm.polls, pend + 1);
        ExpectBufEQ(out, ref, 32);
    }

    /* decrypt side: poll-complete recovers the plaintext from ref */
    hsm.offloadDec = 1;
    for (pend = 0; pend <= TEST_ASYNC_MAX_PEND; pend++) {
        test_hsm_reset(&hsm, pend);
        ExpectIntEQ(wc_AesSetIV(&hwd, test_async_iv16()), 0);
        ExpectIntEQ(test_async_drive_poll(&hwd.asyncDev,
            wc_AesCbcDecrypt(&hwd, out, ref, 32)), 0);
        ExpectIntEQ(hsm.submits, 1);
        ExpectIntEQ(hsm.polls, pend + 1);
        ExpectBufEQ(out, test_async_plain32(), 32);
    }

    wc_AesFree(&hw);
    wc_AesFree(&sw);
    wc_AesFree(&hwd);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
#endif
    return EXPECT_RESULT();
}

/*
 * AES-CCM record cipher: pends, poll-completes, matches software.
 */
int test_wc_CryptoCb_AsyncPollAesCcm(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_ASYNC_POLL) && defined(HAVE_AESCCM)
    TestHsm hsm;
    Aes hw, sw;
    byte out[32], ref[32], tag[16], rtag[16];
    int registered = 0;
    int pend;

    XMEMSET(&hsm, 0, sizeof(hsm));
    XMEMSET(&hw, 0, sizeof(hw));
    XMEMSET(&sw, 0, sizeof(sw));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
                                           &hsm), 0);
    if (EXPECT_SUCCESS())
        registered = 1;

    ExpectIntEQ(wc_AesInit(&hw, NULL, TEST_ASYNC_HSM_DEVID), 0);
    ExpectIntEQ(wc_AesInit(&sw, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesCcmSetKey(&hw, test_async_key32(), 16), 0);
    ExpectIntEQ(wc_AesCcmSetKey(&sw, test_async_key32(), 16), 0);

    ExpectIntEQ(wc_AesCcmEncrypt(&sw, ref, test_async_plain32(), 32,
        test_async_iv12(), 12, rtag, 16, test_async_aad12(), 12), 0);

    for (pend = 0; pend <= TEST_ASYNC_MAX_PEND; pend++) {
        test_hsm_reset(&hsm, pend);
        ExpectIntEQ(test_async_drive_poll(&hw.asyncDev,
            wc_AesCcmEncrypt(&hw, out, test_async_plain32(), 32,
                test_async_iv12(), 12, tag, 16, test_async_aad12(), 12)), 0);
        ExpectIntEQ(hsm.submits, 1);
        ExpectIntEQ(hsm.polls, pend + 1);
        ExpectBufEQ(out, ref, 32);
        ExpectBufEQ(tag, rtag, 16);
    }

    /* decrypt side: poll-complete recovers the plaintext (same CCM key) */
    hsm.offloadDec = 1;
    for (pend = 0; pend <= TEST_ASYNC_MAX_PEND; pend++) {
        test_hsm_reset(&hsm, pend);
        ExpectIntEQ(test_async_drive_poll(&hw.asyncDev,
            wc_AesCcmDecrypt(&hw, out, ref, 32,
                test_async_iv12(), 12, rtag, 16, test_async_aad12(), 12)), 0);
        ExpectIntEQ(hsm.submits, 1);
        ExpectIntEQ(hsm.polls, pend + 1);
        ExpectBufEQ(out, test_async_plain32(), 32);
    }

    wc_AesFree(&hw);
    wc_AesFree(&sw);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
#endif
    return EXPECT_RESULT();
}

/*
 * 3DES-CBC record cipher: pends, poll-completes, matches software. Covers the
 * WOLFSSL_ASYNC_MARKER_3DES routing (not just AES).
 */
int test_wc_CryptoCb_AsyncPollDes3(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_ASYNC_POLL) && !defined(NO_DES3)
    TestHsm hsm;
    Des3 hw, sw, hwd;
    byte out[32], ref[32];
    static const byte key24[24] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
        0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x01,
        0x45,0x67,0x89,0xab,0xcd,0xef,0x01,0x23
    };
    static const byte iv8[8] = {
        0x12,0x34,0x56,0x78,0x90,0xab,0xcd,0xef
    };
    int registered = 0;
    int pend;

    XMEMSET(&hsm, 0, sizeof(hsm));
    XMEMSET(&hw, 0, sizeof(hw));
    XMEMSET(&sw, 0, sizeof(sw));
    XMEMSET(&hwd, 0, sizeof(hwd));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
                                           &hsm), 0);
    if (EXPECT_SUCCESS())
        registered = 1;

    ExpectIntEQ(wc_Des3Init(&hw, NULL, TEST_ASYNC_HSM_DEVID), 0);
    ExpectIntEQ(wc_Des3Init(&sw, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_Des3Init(&hwd, NULL, TEST_ASYNC_HSM_DEVID), 0);
    ExpectIntEQ(wc_Des3_SetKey(&hw, key24, iv8, DES_ENCRYPTION), 0);
    ExpectIntEQ(wc_Des3_SetKey(&sw, key24, iv8, DES_ENCRYPTION), 0);
    ExpectIntEQ(wc_Des3_SetKey(&hwd, key24, iv8, DES_DECRYPTION), 0);

    ExpectIntEQ(wc_Des3_CbcEncrypt(&sw, ref, test_async_plain32(), 32), 0);

    for (pend = 0; pend <= TEST_ASYNC_MAX_PEND; pend++) {
        test_hsm_reset(&hsm, pend);
        /* CBC chains, so re-set the IV before each encrypt */
        ExpectIntEQ(wc_Des3_SetIV(&hw, iv8), 0);
        ExpectIntEQ(test_async_drive_poll(&hw.asyncDev,
            wc_Des3_CbcEncrypt(&hw, out, test_async_plain32(), 32)), 0);
        ExpectIntEQ(hsm.submits, 1);
        ExpectIntEQ(hsm.polls, pend + 1);
        ExpectBufEQ(out, ref, 32);
    }

    /* decrypt side: poll-complete recovers the plaintext from ref */
    hsm.offloadDec = 1;
    for (pend = 0; pend <= TEST_ASYNC_MAX_PEND; pend++) {
        test_hsm_reset(&hsm, pend);
        ExpectIntEQ(wc_Des3_SetIV(&hwd, iv8), 0);
        ExpectIntEQ(test_async_drive_poll(&hwd.asyncDev,
            wc_Des3_CbcDecrypt(&hwd, out, ref, 32)), 0);
        ExpectIntEQ(hsm.submits, 1);
        ExpectIntEQ(hsm.polls, pend + 1);
        ExpectBufEQ(out, test_async_plain32(), 32);
    }

    wc_Des3Free(&hw);
    wc_Des3Free(&sw);
    wc_Des3Free(&hwd);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
#endif
    return EXPECT_RESULT();
}

/*
 * A cipher with a crypto callback dispatch that the HSM declines (AES-CTR):
 * the callback IS entered (it has a dispatch) but returns unavailable, so the
 * op falls back to software with no pend and no poll. Contrast with the
 * unimplemented ciphers below, where the callback is never entered.
 */
int test_wc_CryptoCb_AsyncPollUnsupported(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_ASYNC_POLL) && defined(WOLFSSL_AES_COUNTER)
    TestHsm hsm;
    Aes hw, sw;
    byte out[32], ref[32];
    int registered = 0;

    XMEMSET(&hsm, 0, sizeof(hsm));
    XMEMSET(&hw, 0, sizeof(hw));
    XMEMSET(&sw, 0, sizeof(sw));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
                                           &hsm), 0);
    if (EXPECT_SUCCESS())
        registered = 1;

    ExpectIntEQ(wc_AesInit(&hw, NULL, TEST_ASYNC_HSM_DEVID), 0);
    ExpectIntEQ(wc_AesInit(&sw, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&hw, test_async_key32(), 32, test_async_iv16(),
                             AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesSetKey(&sw, test_async_key32(), 32, test_async_iv16(),
                             AES_ENCRYPTION), 0);

    /* declined by the HSM -> software fallback, completes synchronously */
    ExpectIntEQ(wc_AesCtrEncrypt(&hw, out, test_async_plain32(), 32), 0);
    ExpectIntGE(hsm.invocations, 1); /* dispatch exists: callback was entered */
    ExpectIntEQ(hsm.submits, 0);     /* but declined: not offloaded */
    ExpectIntEQ(hsm.polls, 0);

    ExpectIntEQ(wc_AesCtrEncrypt(&sw, ref, test_async_plain32(), 32), 0);
    ExpectBufEQ(out, ref, 32);

    wc_AesFree(&hw);
    wc_AesFree(&sw);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
#endif
    return EXPECT_RESULT();
}

/*
 * Negative test: ChaCha20-Poly1305 is named in the crypto callback cipher type
 * table (WC_CIPHER_CHACHA) but has no dispatch, so it is NOT offloadable. With
 * a device registered, a ChaCha20-Poly1305 encrypt must never enter the
 * callback and must run entirely in software. If crypto callback ChaCha
 * support is ever added, this test will fail and must be updated.
 */
int test_wc_CryptoCb_AsyncPollChachaUnimpl(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_ASYNC_POLL) && defined(HAVE_CHACHA) && \
    defined(HAVE_POLY1305)
    TestHsm hsm;
    byte out[32], tag[CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE];
    static const byte key[CHACHA20_POLY1305_AEAD_KEYSIZE] = {
        0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,
        0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
        0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,
        0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f
    };
    static const byte iv[CHACHA20_POLY1305_AEAD_IV_SIZE] = {
        0x07,0x00,0x00,0x00,0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47
    };
    int registered = 0;

    XMEMSET(&hsm, 0, sizeof(hsm));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
                                           &hsm), 0);
    if (EXPECT_SUCCESS())
        registered = 1;

    /* no crypto callback dispatch for ChaCha: runs in software, cb untouched */
    ExpectIntEQ(wc_ChaCha20Poly1305_Encrypt(key, iv,
        test_async_aad12(), 12, test_async_plain32(), 32, out, tag), 0);
    ExpectIntEQ(hsm.invocations, 0);
    ExpectIntEQ(hsm.submits, 0);
    ExpectIntEQ(hsm.polls, 0);

    if (registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
#endif
    return EXPECT_RESULT();
}

/*
 * Negative test: single DES is named in the crypto callback cipher type table
 * (WC_CIPHER_DES) but has no dispatch, so a DES-CBC encrypt with a device
 * registered must never enter the callback and run entirely in software.
 */
int test_wc_CryptoCb_AsyncPollDesUnimpl(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_ASYNC_POLL) && !defined(NO_DES3)
    TestHsm hsm;
    Des des;
    byte out[32];
    static const byte key8[8] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef
    };
    static const byte iv8[8] = {
        0x12,0x34,0x56,0x78,0x90,0xab,0xcd,0xef
    };
    int registered = 0;

    XMEMSET(&hsm, 0, sizeof(hsm));
    XMEMSET(&des, 0, sizeof(des));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
                                           &hsm), 0);
    if (EXPECT_SUCCESS())
        registered = 1;

    ExpectIntEQ(wc_Des_SetKey(&des, key8, iv8, DES_ENCRYPTION), 0);
    /* no crypto callback dispatch for single DES: cb untouched */
    ExpectIntEQ(wc_Des_CbcEncrypt(&des, out, test_async_plain32(), 32), 0);
    ExpectIntEQ(hsm.invocations, 0);
    ExpectIntEQ(hsm.submits, 0);
    ExpectIntEQ(hsm.polls, 0);

    if (registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
#endif
    return EXPECT_RESULT();
}

/*
 * Full-stack TLS tests. One generic harness drives an in-memory client/server
 * handshake and an application-data echo through the crypto callback record
 * cipher; only the callback implementation, the protocol version and the
 * pinned ciphersuite are swapped per test. The harness is built when either
 * TLS 1.3 (TEST_ASYNC_TLS13) or the pinned TLS 1.2 suite (TEST_ASYNC_TLS12) is
 * available, and each version's cases are gated on their own macro.
 */
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_ASYNC_POLL) && defined(HAVE_AESGCM) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)

#ifdef WOLFSSL_TLS13
    #define TEST_ASYNC_TLS13
    #define TEST_ASYNC_TLS13_CIPHERS \
        "TLS13-AES128-GCM-SHA256:TLS13-AES256-GCM-SHA384"
#endif
/* The pinned TLS 1.2 suite carries its own feature dependencies (ECC, RSA,
 * AES-128, SHA-256, GCM). */
#if !defined(WOLFSSL_NO_TLS12) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    #define TEST_ASYNC_TLS12
    #define TEST_ASYNC_TLS12_CIPHERS "ECDHE-RSA-AES128-GCM-SHA256"
#endif

#endif /* harness dependencies */

#if defined(TEST_ASYNC_TLS13) || defined(TEST_ASYNC_TLS12)

#define TEST_ASYNC_TLS
/* Record op pend tests (test_async_tls_find(), test_async_tls_reccb()) and
 * their helpers. */
#if defined(WOLF_CRYPTO_CB_FIND) || defined(HAVE_PK_CALLBACKS)
    #define TEST_ASYNC_TLS_PEND
#endif

#ifdef TEST_ASYNC_TLS13
/* A device that offloads the AES-GCM record cipher but does NOT implement the
 * poll completion (returns unavailable for WC_ALGO_TYPE_ASYNC_POLL). The op
 * pends and can never finish, so the record layer must fail rather than ship
 * an unencrypted record. */
static int test_hsm_nopoll_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    TestHsm* hsm = (TestHsm*)ctx;
    (void)devId;

    if (info == NULL)
        return WC_NO_ERR_TRACE(BAD_FUNC_ARG);

    hsm->invocations++;

    if (info->algo_type == WC_ALGO_TYPE_CIPHER && info->cipher.enc == 1 &&
            info->cipher.type == WC_CIPHER_AES_GCM) {
        hsm->submits++;
        return WC_PENDING_E;         /* pended, but no poll support */
    }
    if (info->algo_type == WC_ALGO_TYPE_ASYNC_POLL) {
        hsm->polls++;
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif /* TEST_ASYNC_TLS13 */

/* Drive one wolfSSL_write/read through, servicing async pends. Returns 1 if
 * the message round-trips, 0 on failure. */
static int test_async_tls_echo(WOLFSSL* ssl_c, WOLFSSL* ssl_s)
{
    const char msg[] = "hello async record layer";
    byte buf[64];
    int ret, err, i;

    for (i = 0, ret = -1; i < 40; i++) {
        ret = wolfSSL_write(ssl_c, msg, (int)sizeof(msg));
        if (ret == (int)sizeof(msg))
            break;
        err = wolfSSL_get_error(ssl_c, ret);
        if (err == WC_NO_ERR_TRACE(WC_PENDING_E))
            (void)wolfSSL_AsyncPoll(ssl_c, WOLF_POLL_FLAG_CHECK_HW);
        else if (err != WOLFSSL_ERROR_WANT_READ &&
                 err != WOLFSSL_ERROR_WANT_WRITE)
            return 0;
    }
    if (ret != (int)sizeof(msg))
        return 0;

    for (i = 0, ret = -1; i < 40; i++) {
        ret = wolfSSL_read(ssl_s, buf, (int)sizeof(buf));
        if (ret > 0)
            break;
        err = wolfSSL_get_error(ssl_s, ret);
        if (err == WC_NO_ERR_TRACE(WC_PENDING_E))
            (void)wolfSSL_AsyncPoll(ssl_s, WOLF_POLL_FLAG_CHECK_HW);
        else if (err != WOLFSSL_ERROR_WANT_READ &&
                 err != WOLFSSL_ERROR_WANT_WRITE)
            return 0;
    }
    return (ret == (int)sizeof(msg) && XMEMCMP(buf, msg, sizeof(msg)) == 0);
}

typedef struct TlsAsyncResult {
    int handshake;     /* 0 = handshake completed */
    int dataOk;        /* 1 = echo round-tripped */
    int cipherSubmits; /* record ciphers offloaded to the device */
} TlsAsyncResult;

/* Generic harness: register the given callback under devId, run a handshake
 * with the given methods and echo over memio with the given ciphersuite
 * pinned, and report the outcome plus how many record ciphers were
 * offloaded. */
static void test_async_tls_run_ex(CryptoDevCallbackFunc cb,
    const char* cipherList, int pendPolls, int devId,
    method_provider method_c, method_provider method_s, TlsAsyncResult* res)
{
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    TestHsm hsm;
    int registered = 0;

    res->handshake = -1;
    res->dataOk = 0;
    res->cipherSubmits = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&hsm, 0, sizeof(hsm));
    hsm.pendPolls = pendPolls;   /* polls each record cipher stays in-flight */

    if (wc_CryptoCb_RegisterDevice(devId, cb, &hsm) != 0)
        return;
    registered = 1;

    if (test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            method_c, method_s) != 0)
        goto cleanup;

    (void)wolfSSL_CTX_SetDevId(ctx_c, devId);
    (void)wolfSSL_CTX_SetDevId(ctx_s, devId);
    (void)wolfSSL_SetDevId(ssl_c, devId);
    (void)wolfSSL_SetDevId(ssl_s, devId);

    if (cipherList != NULL) {
        if (wolfSSL_set_cipher_list(ssl_c, cipherList) != WOLFSSL_SUCCESS ||
            wolfSSL_set_cipher_list(ssl_s, cipherList) != WOLFSSL_SUCCESS)
            goto cleanup;
    }

    res->handshake = test_memio_do_handshake(ssl_c, ssl_s, 10, NULL);
    if (res->handshake == 0)
        res->dataOk = test_async_tls_echo(ssl_c, ssl_s);
    res->cipherSubmits = hsm.submits;

cleanup:
    if (ssl_c != NULL)
        wolfSSL_free(ssl_c);
    if (ssl_s != NULL)
        wolfSSL_free(ssl_s);
    if (ctx_c != NULL)
        wolfSSL_CTX_free(ctx_c);
    if (ctx_s != NULL)
        wolfSSL_CTX_free(ctx_s);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(devId);
}

#ifdef TEST_ASYNC_TLS13
/* TLS 1.3 on TEST_ASYNC_HSM_DEVID. */
static void test_async_tls_run(CryptoDevCallbackFunc cb, const char* cipherList,
                               int pendPolls, TlsAsyncResult* res)
{
    test_async_tls_run_ex(cb, cipherList, pendPolls, TEST_ASYNC_HSM_DEVID,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, res);
}
#endif

#ifdef TEST_ASYNC_TLS_PEND
/* Write msg from ssl, servicing async pends. Returns the last write result
 * and stores the matching wolfSSL_get_error() value in err. */
static int test_async_tls_write(WOLFSSL* ssl, const char* msg, int sz,
                                int* err)
{
    int ret = -1;
    int i;

    *err = 0;
    for (i = 0; i < 40; i++) {
        ret = wolfSSL_write(ssl, msg, sz);
        if (ret == sz)
            break;
        *err = wolfSSL_get_error(ssl, ret);
        if (*err == WC_NO_ERR_TRACE(WC_PENDING_E))
            (void)wolfSSL_AsyncPoll(ssl, WOLF_POLL_FLAG_CHECK_HW);
        else if (*err != WOLFSSL_ERROR_WANT_READ &&
                 *err != WOLFSSL_ERROR_WANT_WRITE)
            break;
    }
    return ret;
}

/* Read into buf from ssl, servicing async pends. Returns the last read result
 * and stores the matching wolfSSL_get_error() value in err. */
static int test_async_tls_read(WOLFSSL* ssl, byte* buf, int sz, int* err)
{
    int ret = -1;
    int i;

    *err = 0;
    for (i = 0; i < 40; i++) {
        ret = wolfSSL_read(ssl, buf, sz);
        if (ret > 0)
            break;
        *err = wolfSSL_get_error(ssl, ret);
        if (*err == WC_NO_ERR_TRACE(WC_PENDING_E))
            (void)wolfSSL_AsyncPoll(ssl, WOLF_POLL_FLAG_CHECK_HW);
        else if (*err != WOLFSSL_ERROR_WANT_READ &&
                 *err != WOLFSSL_ERROR_WANT_WRITE)
            break;
    }
    return ret;
}

/* Which record op test_async_tls_find() and test_async_tls_reccb() pend. */
#define TEST_ASYNC_PEND_ENC   0  /* client encrypt, wolfSSL_write() */
#define TEST_ASYNC_PEND_DEC   1  /* server decrypt, wolfSSL_read() */
#define TEST_ASYNC_PEND_ALERT 2  /* client blocking encrypt, close_notify */

/* Returns 1 when event is linked into the CTX event queue, otherwise 0. */
static int test_async_event_queued(WOLFSSL_CTX* ctx, const WOLF_EVENT* event)
{
    const WOLF_EVENT* cur;

    for (cur = ctx->event_queue.head; cur != NULL; cur = cur->next) {
        if (cur == event)
            return 1;
    }
    return 0;
}

/* Once a pended record op is over, whether completed or failed, it must
 * leave nothing behind before the connection is freed: the op's event is off
 * the shared CTX queue and the connection no longer tracks an active async
 * device. Checked here rather than left to teardown, which also detaches. */
static int test_async_tls_settled(WOLFSSL* ssl, const WC_ASYNC_DEV* dev)
{
    EXPECT_DECLS;

    ExpectNull(ssl->asyncDev);
    ExpectIntEQ(test_async_event_queued(ssl->ctx, &dev->event), 0);
    ExpectIntEQ(wolfEventQueue_Count(&ssl->ctx->event_queue), 0);
    return EXPECT_RESULT();
}

/* A regression in the blocking record path can wait in wc_AsyncWait() for an
 * op that never completes. Bound that wait with an alarm so it fails the run
 * instead of stalling it. */
#if defined(__unix__) || defined(__APPLE__)
#include <signal.h>
#include <unistd.h>

#define TEST_ASYNC_WATCHDOG
#ifndef TEST_ASYNC_WATCHDOG_SEC
    #define TEST_ASYNC_WATCHDOG_SEC 60
#endif

static WC_NORETURN void test_async_watchdog_handler(int sig)
{
    static const char msg[] =
        "\nFAILED: blocking record cipher did not return "
        "(wc_AsyncWait() hung)\n";
    ssize_t wr;

    (void)sig;
    wr = write(2, msg, sizeof(msg) - 1);
    (void)wr;
    _exit(1);
}
#endif

/* Send close_notify from ssl, whose alert record is encrypted with
 * asyncOkay == 0 (waited on in place, not queued), under the watchdog.
 * Returns the wolfSSL_shutdown() result. */
static int test_async_tls_blocking_shutdown(WOLFSSL* ssl)
{
    int ret;
#ifdef TEST_ASYNC_WATCHDOG
    struct sigaction sa, oldSa;
    int armed = 0;

    XMEMSET(&sa, 0, sizeof(sa));
    sa.sa_handler = test_async_watchdog_handler;
    if (sigemptyset(&sa.sa_mask) == 0 &&
            sigaction(SIGALRM, &sa, &oldSa) == 0) {
        armed = 1;
        (void)alarm(TEST_ASYNC_WATCHDOG_SEC);
    }
#endif
    ret = wolfSSL_shutdown(ssl);
#ifdef TEST_ASYNC_WATCHDOG
    if (armed) {
        (void)alarm(0);
        (void)sigaction(SIGALRM, &oldSa, NULL);
    }
#endif
    return ret;
}

#ifdef WOLF_CRYPTO_CB_FIND
/* Test finder: hands cipher work for an object with no device to
 * test_async_find_devId while that is armed. Not idempotent: while armed, it
 * does not map the device it picks to itself, so the poll must not run it
 * again on the device the op went to. */
static int test_async_find_cb(int devId, int algoType)
{
    if (algoType != WC_ALGO_TYPE_CIPHER || test_async_find_devId ==
            INVALID_DEVID)
        return devId;
    if (devId == INVALID_DEVID)
        return test_async_find_devId;
    if (devId == test_async_find_devId)
        return INVALID_DEVID;
    return devId;
}

/* Put back the finder the rest of the unit test expects. */
static void test_async_find_restore(void)
{
    test_async_find_devId = INVALID_DEVID;
#ifdef WOLFSSL_SWDEV
    wc_CryptoCb_SetDeviceFindCb(wc_SwDev_FindCb);
#else
    wc_CryptoCb_SetDeviceFindCb(NULL);
#endif
}

/* WOLF_CRYPTO_CB_FIND: complete a handshake on connections with no device,
 * so their record ciphers are initialized with INVALID_DEVID and are not
 * routed to poll completion. Then have a finder hand the record op selected
 * by mode (TEST_ASYNC_PEND_*) to a device that pends it. The dispatch routes
 * the op to that device, so the poll completes it: the record round-trips
 * (or close_notify reaches the peer), and the device no longer holds the job
 * or its buffer pointers when the connection is freed. */
static int test_async_tls_find(method_provider method_c,
    method_provider method_s, const char* cipherList, int mode)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    TestHsm hsm;
    int registered = 0;
    const char msg[] = "routed by the finder";
    byte buf[64];
    int ret, err;
    WC_ASYNC_DEV* dev = NULL;
    WOLFSSL* sslPend = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&hsm, 0, sizeof(hsm));
    hsm.pendPolls = 1;
    /* One device serves both peers; only the op under test is offloaded. */
    hsm.offloadDec = (mode == TEST_ASYNC_PEND_DEC);

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
                                           &hsm), 0);
    if (EXPECT_SUCCESS())
        registered = 1;
    test_async_find_devId = INVALID_DEVID;
    wc_CryptoCb_SetDeviceFindCb(test_async_find_cb);

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, cipherList), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, cipherList), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 64, NULL), 0);
    ExpectNotNull(ssl_c != NULL ? ssl_c->encrypt.aes : NULL);
    ExpectNotNull(ssl_s != NULL ? ssl_s->decrypt.aes : NULL);

    if (EXPECT_SUCCESS()) {
        /* Never given a device, so not routed. */
        ExpectIntEQ(ssl_c->encrypt.aes->devId, INVALID_DEVID);
        ExpectIntEQ(ssl_c->encrypt.aes->asyncDev.cryptocbDevId,
                    INVALID_DEVID);
        ExpectIntEQ(ssl_s->decrypt.aes->devId, INVALID_DEVID);
        ExpectIntEQ(ssl_s->decrypt.aes->asyncDev.cryptocbDevId,
                    INVALID_DEVID);
    }

    if (EXPECT_SUCCESS() && mode == TEST_ASYNC_PEND_ENC) {
        dev = &ssl_c->encrypt.aes->asyncDev;
        sslPend = ssl_c;
        test_async_find_devId = TEST_ASYNC_HSM_DEVID;
        ret = test_async_tls_write(ssl_c, msg, (int)sizeof(msg), &err);
        test_async_find_devId = INVALID_DEVID;
        ExpectIntEQ(ret, (int)sizeof(msg));
        ExpectIntGT(hsm.submits, 0);

        XMEMSET(buf, 0, sizeof(buf));
        ExpectIntEQ(test_async_tls_read(ssl_s, buf, (int)sizeof(buf), &err),
                    (int)sizeof(msg));
        ExpectBufEQ(buf, msg, sizeof(msg));
    }
    else if (EXPECT_SUCCESS() && mode == TEST_ASYNC_PEND_DEC) {
        dev = &ssl_s->decrypt.aes->asyncDev;
        sslPend = ssl_s;
        ExpectIntEQ(test_async_tls_write(ssl_c, msg, (int)sizeof(msg), &err),
                    (int)sizeof(msg));

        test_async_find_devId = TEST_ASYNC_HSM_DEVID;
        XMEMSET(buf, 0, sizeof(buf));
        ret = test_async_tls_read(ssl_s, buf, (int)sizeof(buf), &err);
        test_async_find_devId = INVALID_DEVID;
        ExpectIntEQ(ret, (int)sizeof(msg));
        ExpectBufEQ(buf, msg, sizeof(msg));
        ExpectIntGT(hsm.decSubmits, 0);
    }
    else if (EXPECT_SUCCESS() && mode == TEST_ASYNC_PEND_ALERT) {
        dev = &ssl_c->encrypt.aes->asyncDev;
        sslPend = ssl_c;
        test_async_find_devId = TEST_ASYNC_HSM_DEVID;
        ret = test_async_tls_blocking_shutdown(ssl_c);
        test_async_find_devId = INVALID_DEVID;
        ExpectIntEQ(ret, WOLFSSL_SHUTDOWN_NOT_DONE);
        ExpectIntGT(hsm.submits, 0);

        /* The peer receives a valid close_notify. */
        ExpectIntLE(test_async_tls_read(ssl_s, buf, (int)sizeof(buf), &err),
                    0);
        ExpectIntEQ(err, WOLFSSL_ERROR_ZERO_RETURN);
    }

    if (EXPECT_SUCCESS() && dev != NULL) {
        /* Routed to the device that took the op... */
        ExpectIntEQ(dev->cryptocbDevId, TEST_ASYNC_HSM_DEVID);
        /* ...which the poll re-entered to finish it: it holds no job or
         * buffer pointers. */
        ExpectIntGT(hsm.polls, 0);
        ExpectIntEQ(hsm.job.active, 0);
        ExpectIntEQ(test_async_tls_settled(sslPend, dev), TEST_SUCCESS);
    }

    test_async_find_restore();
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
    return EXPECT_RESULT();
}
#endif /* WOLF_CRYPTO_CB_FIND */

#ifdef HAVE_PK_CALLBACKS
static int test_async_reccb_calls = 0;
static int test_async_reccb_pends = 0;

/* Record processing callback that pends the first test_async_reccb_pends
 * calls, then declines (NOT_COMPILED_IN) so the record cipher runs. It is
 * not a crypto callback device: only calling it again finishes a pend. */
static int test_async_reccb_pend(WOLFSSL* ssl, int is_encrypt, byte* out,
    const byte* in, word32 sz, const byte* iv, word32 ivSz, byte* authTag,
    word32 authTagSz, const byte* authIn, word32 authInSz)
{
    (void)ssl; (void)is_encrypt; (void)out; (void)in; (void)sz; (void)iv;
    (void)ivSz; (void)authTag; (void)authTagSz; (void)authIn; (void)authInSz;
    test_async_reccb_calls++;
    if (test_async_reccb_pends > 0) {
        test_async_reccb_pends--;
        return WC_PENDING_E;
    }
    return WC_NO_ERR_TRACE(NOT_COMPILED_IN);
}

/* Complete a handshake and an echo on poll-completing devices (one per peer,
 * encrypt and decrypt offloaded), whose pended record ciphers the poll
 * completes. Then install a record processing callback that pends the record
 * op selected by mode (TEST_ASYNC_PEND_*) once. The pend is not one the poll
 * completes: the record must not be sent unencrypted, handed to the
 * application undecrypted, or the alert sent in the clear, as it would be if
 * the poll re-entered the cipher's device, which was never given the job.
 * TLS 1.3 calls the callback again: on the next call for a record, in place
 * for a blocking alert. TLS 1.2 cannot call it again (the record's sequence
 * number is already consumed), so the op fails. */
static int test_async_tls_reccb(method_provider method_c,
    method_provider method_s, const char* cipherList, int mode)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    TestHsm hsm_c, hsm_s;
    int reg_c = 0, reg_s = 0;
    const char msg[] = "must not leave unencrypted";
    byte buf[64];
    int ret, err, len;
    WC_ASYNC_DEV* dev = NULL;
    WOLFSSL* sslPend = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&hsm_c, 0, sizeof(hsm_c));
    XMEMSET(&hsm_s, 0, sizeof(hsm_s));
    hsm_c.pendPolls = 1; hsm_c.offloadDec = 1;
    hsm_s.pendPolls = 1; hsm_s.offloadDec = 1;
    test_async_reccb_calls = 0;
    test_async_reccb_pends = 0;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
                                           &hsm_c), 0);
    if (EXPECT_SUCCESS())
        reg_c = 1;
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID2, test_hsm_cb,
                                           &hsm_s), 0);
    if (EXPECT_SUCCESS())
        reg_s = 1;

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_CTX_SetDevId(ctx_c, TEST_ASYNC_HSM_DEVID),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_SetDevId(ctx_s, TEST_ASYNC_HSM_DEVID2),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_c, TEST_ASYNC_HSM_DEVID),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_s, TEST_ASYNC_HSM_DEVID2),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, cipherList), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, cipherList), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 64, NULL), 0);
    ExpectNotNull(ssl_c != NULL ? ssl_c->encrypt.aes : NULL);
    ExpectNotNull(ssl_s != NULL ? ssl_s->decrypt.aes : NULL);
    hsm_c.polls = 0;
    hsm_s.polls = 0;
    ExpectIntEQ(test_async_tls_echo(ssl_c, ssl_s), 1);
    if (EXPECT_SUCCESS()) {
        /* The record ciphers pended on their devices, which the poll
         * re-entered to complete them... */
        ExpectIntGT(hsm_c.polls, 0);
        ExpectIntGT(hsm_s.polls, 0);
        /* ...and their objects still name those devices. A record op that
         * pends any other way must not be taken for one of theirs. */
        ExpectIntEQ(ssl_c->encrypt.aes->asyncDev.cryptocbDevId,
                    TEST_ASYNC_HSM_DEVID);
        ExpectIntEQ(ssl_s->decrypt.aes->asyncDev.cryptocbDevId,
                    TEST_ASYNC_HSM_DEVID2);
    }

    if (EXPECT_SUCCESS() && mode == TEST_ASYNC_PEND_ENC) {
        dev = &ssl_c->encrypt.aes->asyncDev;
        sslPend = ssl_c;
        wolfSSL_CTX_SetPerformTlsRecordProcessingCb(ctx_c,
            test_async_reccb_pend);
        test_async_reccb_pends = 1;
        hsm_c.polls = 0;
        len = test_ctx.s_len;

        ret = wolfSSL_write(ssl_c, msg, (int)sizeof(msg));
        ExpectIntLE(ret, 0);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, ret), ssl_c->options.tls1_3 ?
            WC_NO_ERR_TRACE(WC_PENDING_E) : WC_NO_ERR_TRACE(ASYNC_OP_E));
        /* Nothing, in particular not the plaintext, went on the wire, and
         * the poll did not re-enter the cipher's device. */
        ExpectIntEQ(test_ctx.s_len, len);
        (void)wolfSSL_AsyncPoll(ssl_c, WOLF_POLL_FLAG_CHECK_HW);
        ExpectIntEQ(hsm_c.polls, 0);
        ExpectIntEQ(test_ctx.s_len, len);

        if (ssl_c->options.tls1_3) {
            /* The retry calls the callback again and the record goes
             * out. */
            ExpectIntEQ(test_async_tls_write(ssl_c, msg, (int)sizeof(msg),
                        &err), (int)sizeof(msg));
            ExpectIntEQ(test_async_reccb_calls, 2);
            XMEMSET(buf, 0, sizeof(buf));
            ExpectIntEQ(test_async_tls_read(ssl_s, buf, (int)sizeof(buf),
                        &err), (int)sizeof(msg));
            ExpectBufEQ(buf, msg, sizeof(msg));
        }
    }
    else if (EXPECT_SUCCESS() && mode == TEST_ASYNC_PEND_DEC) {
        dev = &ssl_s->decrypt.aes->asyncDev;
        sslPend = ssl_s;
        ExpectIntEQ(test_async_tls_write(ssl_c, msg, (int)sizeof(msg), &err),
                    (int)sizeof(msg));

        wolfSSL_CTX_SetPerformTlsRecordProcessingCb(ctx_s,
            test_async_reccb_pend);
        test_async_reccb_pends = 1;
        hsm_s.decSubmits = 0;
        hsm_s.polls = 0;
        XMEMSET(buf, 0, sizeof(buf));
        ret = wolfSSL_read(ssl_s, buf, (int)sizeof(buf));
        ExpectIntLE(ret, 0);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, ret), ssl_s->options.tls1_3 ?
            WC_NO_ERR_TRACE(WC_PENDING_E) : WC_NO_ERR_TRACE(ASYNC_OP_E));
        (void)wolfSSL_AsyncPoll(ssl_s, WOLF_POLL_FLAG_CHECK_HW);
        ExpectIntEQ(hsm_s.decSubmits, 0);
        /* TLS 1.2 encrypts its fatal alert on the device. */
        if (ssl_s->options.tls1_3)
            ExpectIntEQ(hsm_s.polls, 0);
        /* Nothing, in particular not the undecrypted record, reached the
         * application. */
        {
            size_t i;
            for (i = 0; i < sizeof(buf); i++)
                ExpectIntEQ(buf[i], 0);
        }

        if (ssl_s->options.tls1_3) {
            /* The retry calls the callback again and decrypts the
             * record. */
            ExpectIntEQ(test_async_tls_read(ssl_s, buf, (int)sizeof(buf),
                        &err), (int)sizeof(msg));
            ExpectBufEQ(buf, msg, sizeof(msg));
            ExpectIntEQ(test_async_reccb_calls, 2);
        }
    }
    else if (EXPECT_SUCCESS() && mode == TEST_ASYNC_PEND_ALERT) {
        dev = &ssl_c->encrypt.aes->asyncDev;
        sslPend = ssl_c;
        wolfSSL_CTX_SetPerformTlsRecordProcessingCb(ctx_c,
            test_async_reccb_pend);
        test_async_reccb_pends = 1;
        hsm_c.polls = 0;
        len = test_ctx.s_len;

        /* Does not wait in wc_AsyncWait() for a pend the poll does not
         * complete. */
        ret = test_async_tls_blocking_shutdown(ssl_c);
        if (ssl_c->options.tls1_3) {
            /* The callback is called again in place and the peer receives
             * a valid close_notify. */
            ExpectIntEQ(ret, WOLFSSL_SHUTDOWN_NOT_DONE);
            ExpectIntEQ(test_async_reccb_calls, 2);
            ExpectIntLE(test_async_tls_read(ssl_s, buf, (int)sizeof(buf),
                        &err), 0);
            ExpectIntEQ(err, WOLFSSL_ERROR_ZERO_RETURN);
        }
        else {
            ExpectIntNE(ret, WOLFSSL_SUCCESS);
            /* SendAlert() reports any failure to build the alert record as
             * BUILD_MSG_ERROR. */
            ExpectIntEQ(wolfSSL_get_error(ssl_c, 0),
                WC_NO_ERR_TRACE(BUILD_MSG_ERROR));
            /* Nothing, in particular not the plaintext alert, went on the
             * wire. */
            ExpectIntEQ(test_ctx.s_len, len);
            ExpectIntEQ(test_async_reccb_calls, 1);
        }
    }

    if (EXPECT_SUCCESS() && dev != NULL) {
        ExpectIntEQ(hsm_c.job.active, 0);
        ExpectIntEQ(hsm_s.job.active, 0);
        ExpectIntEQ(test_async_tls_settled(sslPend, dev), TEST_SUCCESS);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    if (reg_c)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
    if (reg_s)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID2);
    return EXPECT_RESULT();
}
#endif /* HAVE_PK_CALLBACKS */

typedef int (*test_async_tls_pend_fn)(method_provider method_c,
    method_provider method_s, const char* cipherList, int mode);

/* Run fn for every pended record op (TEST_ASYNC_PEND_*) of TLS 1.3 and of
 * TLS 1.2, as built. */
static int test_async_tls_pend_all(test_async_tls_pend_fn fn)
{
    EXPECT_DECLS;
    int mode;

    for (mode = TEST_ASYNC_PEND_ENC; mode <= TEST_ASYNC_PEND_ALERT; mode++) {
    #ifdef TEST_ASYNC_TLS13
        ExpectIntEQ(fn(wolfTLSv1_3_client_method, wolfTLSv1_3_server_method,
            TEST_ASYNC_TLS13_CIPHERS, mode), TEST_SUCCESS);
    #endif
    #ifdef TEST_ASYNC_TLS12
        ExpectIntEQ(fn(wolfTLSv1_2_client_method, wolfTLSv1_2_server_method,
            TEST_ASYNC_TLS12_CIPHERS, mode), TEST_SUCCESS);
    #endif
    }
    return EXPECT_RESULT();
}
#endif /* TEST_ASYNC_TLS_PEND */

#endif /* TEST_ASYNC_TLS */

/*
 * Full TLS 1.3 with AES-GCM offloaded to a poll-completing device: the
 * handshake and an application-data echo both succeed, and the record cipher
 * is offloaded (poll completion drives the encrypted records).
 */
int test_wc_CryptoCb_AsyncPollTlsAesGcm(void)
{
    EXPECT_DECLS;
#ifdef TEST_ASYNC_TLS13
    TlsAsyncResult res;
    int pend;

    /* pend depth 0..TEST_ASYNC_MAX_PEND: each record cipher stays in-flight for
     * that many extra polls before completing. */
    for (pend = 0; pend <= TEST_ASYNC_MAX_PEND; pend++) {
        test_async_tls_run(test_hsm_cb, TEST_ASYNC_TLS13_CIPHERS, pend, &res);

        ExpectIntEQ(res.handshake, 0);
        ExpectIntEQ(res.dataOk, 1);
        ExpectIntGT(res.cipherSubmits, 0);
    }
#endif
    return EXPECT_RESULT();
}

/*
 * Full TLS 1.3 with ChaCha20-Poly1305: ChaCha has no crypto callback dispatch,
 * so the record cipher runs in software. The handshake and echo still succeed
 * and the device is never asked to offload a record cipher.
 */
int test_wc_CryptoCb_AsyncPollTlsChachaNotOffloaded(void)
{
    EXPECT_DECLS;
#if defined(TEST_ASYNC_TLS13) && defined(HAVE_CHACHA) && \
    defined(HAVE_POLY1305)
    TlsAsyncResult res;

    test_async_tls_run(test_hsm_cb, "TLS13-CHACHA20-POLY1305-SHA256", 1, &res);

    ExpectIntEQ(res.handshake, 0);
    ExpectIntEQ(res.dataOk, 1);
    ExpectIntEQ(res.cipherSubmits, 0); /* ChaCha not dispatched to the device */
#endif
    return EXPECT_RESULT();
}

/*
 * Full TLS 1.3 with AES-GCM offloaded to a device that pends the record cipher
 * but does NOT implement poll completion: the handshake must fail rather than
 * transmit an unencrypted record.
 */
int test_wc_CryptoCb_AsyncPollTlsNoPollFails(void)
{
    EXPECT_DECLS;
#ifdef TEST_ASYNC_TLS13
    TlsAsyncResult res;

    test_async_tls_run(test_hsm_nopoll_cb, TEST_ASYNC_TLS13_CIPHERS, 1, &res);

    ExpectIntNE(res.handshake, 0);     /* expected failure */
    ExpectIntEQ(res.dataOk, 0);
    ExpectIntGT(res.cipherSubmits, 0); /* it did pend a record cipher */
#endif
    return EXPECT_RESULT();
}

/*
 * Full TLS 1.3 with AES-GCM offloaded on BOTH the encrypt and decrypt record
 * paths. Each peer uses its own poll-completing device, so a client decrypt and
 * a server encrypt never share one job slot. The handshake and echo succeed and
 * both peers offload at least one decrypt through poll completion, confirming
 * the poll model drives the receive (decrypt) side, not just send.
 */
int test_wc_CryptoCb_AsyncPollTlsBothDirections(void)
{
    EXPECT_DECLS;
#ifdef TEST_ASYNC_TLS13
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    TestHsm hsm_c, hsm_s;
    int reg_c = 0, reg_s = 0;
    int hsRet = -1, dataOk = 0;
    const char* ciphers = TEST_ASYNC_TLS13_CIPHERS;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&hsm_c, 0, sizeof(hsm_c));
    XMEMSET(&hsm_s, 0, sizeof(hsm_s));
    hsm_c.pendPolls = 1; hsm_c.offloadDec = 1;
    hsm_s.pendPolls = 1; hsm_s.offloadDec = 1;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
                                           &hsm_c), 0);
    if (EXPECT_SUCCESS())
        reg_c = 1;
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID2, test_hsm_cb,
                                           &hsm_s), 0);
    if (EXPECT_SUCCESS())
        reg_s = 1;

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    if (ssl_c != NULL && ssl_s != NULL) {
        (void)wolfSSL_CTX_SetDevId(ctx_c, TEST_ASYNC_HSM_DEVID);
        (void)wolfSSL_CTX_SetDevId(ctx_s, TEST_ASYNC_HSM_DEVID2);
        (void)wolfSSL_SetDevId(ssl_c, TEST_ASYNC_HSM_DEVID);
        (void)wolfSSL_SetDevId(ssl_s, TEST_ASYNC_HSM_DEVID2);

        ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, ciphers), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, ciphers), WOLFSSL_SUCCESS);

        /* Both directions offloaded on both peers means many more poll cycles
         * than the encrypt-only tests, so allow more handshake rounds. */
        hsRet = test_memio_do_handshake(ssl_c, ssl_s, 64, NULL);
        ExpectIntEQ(hsRet, 0);
        if (hsRet == 0)
            dataOk = test_async_tls_echo(ssl_c, ssl_s);
        ExpectIntEQ(dataOk, 1);

        /* both peers offloaded record ciphers, including >=1 decrypt each */
        ExpectIntGT(hsm_c.submits, 0);
        ExpectIntGT(hsm_s.submits, 0);
        ExpectIntGT(hsm_c.decSubmits, 0);
        ExpectIntGT(hsm_s.decSubmits, 0);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    if (reg_c)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
    if (reg_s)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID2);
#endif
    return EXPECT_RESULT();
}

/*
 * Full TLS 1.3 and TLS 1.2 with AES-GCM offloaded to a poll-completing device
 * registered under device ID 0 and under a negative device ID. Any ID but
 * INVALID_DEVID is a valid crypto callback device and the AES code dispatches
 * to it, so its record ciphers must be routed to poll completion like those
 * of any other ID: otherwise a pended record would be sent unencrypted (or
 * accepted without decryption) and the handshake would break.
 */
int test_wc_CryptoCb_AsyncPollTlsDevIds(void)
{
    EXPECT_DECLS;
#ifdef TEST_ASYNC_TLS
    static const int devIds[] = { 0, TEST_ASYNC_HSM_NEG_DEVID };
    TlsAsyncResult res;
    int i;

    for (i = 0; i < (int)(sizeof(devIds) / sizeof(devIds[0])); i++) {
    #ifdef TEST_ASYNC_TLS13
        test_async_tls_run_ex(test_hsm_cb, TEST_ASYNC_TLS13_CIPHERS, 1,
            devIds[i], wolfTLSv1_3_client_method, wolfTLSv1_3_server_method,
            &res);
        ExpectIntEQ(res.handshake, 0);
        ExpectIntEQ(res.dataOk, 1);
        ExpectIntGT(res.cipherSubmits, 0);
    #endif
    #ifdef TEST_ASYNC_TLS12
        test_async_tls_run_ex(test_hsm_cb, TEST_ASYNC_TLS12_CIPHERS, 1,
            devIds[i], wolfTLSv1_2_client_method, wolfTLSv1_2_server_method,
            &res);
        ExpectIntEQ(res.handshake, 0);
        ExpectIntEQ(res.dataOk, 1);
        ExpectIntGT(res.cipherSubmits, 0);
    #endif
    }
#endif
    return EXPECT_RESULT();
}

/*
 * A record processing callback (HAVE_PK_CALLBACKS) that pends a record is not
 * completed by the poll, even with the record cipher on a poll-completing
 * device: the encrypt, decrypt and blocking (alert) encrypt paths never use
 * the record unprocessed. TLS 1.3 calls the callback again on retry; TLS 1.2
 * fails the op.
 */
int test_wc_CryptoCb_AsyncPollTlsRecordCbRetries(void)
{
    EXPECT_DECLS;
#if defined(TEST_ASYNC_TLS) && defined(HAVE_PK_CALLBACKS)
    ExpectIntEQ(test_async_tls_pend_all(test_async_tls_reccb), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/*
 * WOLF_CRYPTO_CB_FIND: a finder that hands the record cipher of a connection
 * with no device to a device that pends it gets that op routed to the device
 * at dispatch, so the poll completes it, on the encrypt, decrypt and blocking
 * (alert) encrypt paths of TLS 1.3 and TLS 1.2. The device has finished the
 * job, and holds no buffer pointers, before the connection is freed.
 */
int test_wc_CryptoCb_AsyncPollTlsFindRoutes(void)
{
    EXPECT_DECLS;
#if defined(TEST_ASYNC_TLS) && defined(WOLF_CRYPTO_CB_FIND)
    ExpectIntEQ(test_async_tls_pend_all(test_async_tls_find), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/*
 * Crypto callback async without WOLF_CRYPTO_CB_ASYNC_POLL: the poll never
 * completes a pended record cipher, so only calling the cipher again can.
 */
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WOLF_CRYPTO_CB) && \
    !defined(WOLF_CRYPTO_CB_ASYNC_POLL) && \
    !defined(WOLFSSL_ASYNC_CRYPT_SW) && !defined(HAVE_INTEL_QA) && \
    !defined(HAVE_CAVIUM) && defined(HAVE_AESGCM) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)

#ifdef WOLFSSL_TLS13
    #define TEST_ASYNC_NOPOLL_TLS13
#endif
#if !defined(WOLFSSL_NO_TLS12) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    #define TEST_ASYNC_NOPOLL_TLS12
#endif

#if defined(TEST_ASYNC_NOPOLL_TLS13) || defined(TEST_ASYNC_NOPOLL_TLS12)
#define TEST_ASYNC_NOPOLL_TLS

#define TEST_ASYNC_NOPOLL_DEVID_C 0x00005160
#define TEST_ASYNC_NOPOLL_DEVID_S 0x00005161

/* A device that pends the next encPends AES-GCM encrypts and decPends
 * AES-GCM decrypts, and declines everything else, so it runs in software.
 * It has no poll completion: only calling it again finishes a pend. */
typedef struct TestNoPollDev {
    int encPends;
    int decPends;
    int encCalls;
    int decCalls;
} TestNoPollDev;

static int test_nopoll_dev_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    TestNoPollDev* d = (TestNoPollDev*)ctx;
    (void)devId;

    if (info == NULL || d == NULL)
        return WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    if (info->algo_type == WC_ALGO_TYPE_CIPHER &&
            info->cipher.type == WC_CIPHER_AES_GCM) {
        if (info->cipher.enc) {
            d->encCalls++;
            if (d->encPends > 0) {
                d->encPends--;
                return WC_PENDING_E;
            }
        }
        else {
            d->decCalls++;
            if (d->decPends > 0) {
                d->decPends--;
                return WC_PENDING_E;
            }
        }
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}

/* A failed record op leaves nothing behind: no event on the CTX queue and no
 * active async device on the connection. */
static int test_async_nopoll_settled(WOLFSSL* ssl)
{
    EXPECT_DECLS;

    ExpectNull(ssl->asyncDev);
    ExpectIntEQ(wolfEventQueue_Count(&ssl->ctx->event_queue), 0);
    return EXPECT_RESULT();
}

/* Complete a handshake and then pend one application data record cipher on
 * the device: the client's encrypt (dec == 0) or the server's decrypt
 * (dec == 1). TLS 1.3 calls the cipher again on retry and the record gets
 * through. TLS 1.2 cannot (the record's sequence number is already
 * consumed), so the op fails with ASYNC_OP_E: the record is not sent
 * unencrypted or handed to the application undecrypted. */
static int test_async_nopoll_tls(method_provider method_c,
    method_provider method_s, const char* cipherList, int dec)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    TestNoPollDev dev_c, dev_s;
    int reg_c = 0, reg_s = 0;
    const char msg[] = "must not leave unencrypted";
    byte buf[64];
    int ret, len, tls13 = 0;
    size_t i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&dev_c, 0, sizeof(dev_c));
    XMEMSET(&dev_s, 0, sizeof(dev_s));
    XMEMSET(buf, 0, sizeof(buf));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_NOPOLL_DEVID_C,
                                           test_nopoll_dev_cb, &dev_c), 0);
    if (EXPECT_SUCCESS())
        reg_c = 1;
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_NOPOLL_DEVID_S,
                                           test_nopoll_dev_cb, &dev_s), 0);
    if (EXPECT_SUCCESS())
        reg_s = 1;

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_c, TEST_ASYNC_NOPOLL_DEVID_C),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_s, TEST_ASYNC_NOPOLL_DEVID_S),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, cipherList), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, cipherList), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 64, NULL), 0);
    if (EXPECT_SUCCESS())
        tls13 = ssl_c->options.tls1_3;

    if (EXPECT_SUCCESS() && !dec) {
        dev_c.encCalls = 0;
        dev_c.encPends = 1;
        len = test_ctx.s_len;

        ret = wolfSSL_write(ssl_c, msg, (int)sizeof(msg));
        ExpectIntLE(ret, 0);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, ret), tls13 ?
            WC_NO_ERR_TRACE(WC_PENDING_E) : WC_NO_ERR_TRACE(ASYNC_OP_E));
        /* Nothing, in particular not the plaintext, went on the wire. */
        ExpectIntEQ(test_ctx.s_len, len);
        ExpectIntEQ(dev_c.encCalls, 1);

        if (tls13) {
            /* The retry calls the cipher again and the record goes out. */
            ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
                        (int)sizeof(msg));
            ExpectIntEQ(dev_c.encCalls, 2);
            ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
                        (int)sizeof(msg));
            ExpectBufEQ(buf, msg, sizeof(msg));
        }
        else {
            ExpectIntEQ(test_async_nopoll_settled(ssl_c), TEST_SUCCESS);
        }
    }
    else if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
                    (int)sizeof(msg));
        dev_s.decCalls = 0;
        dev_s.decPends = 1;

        ret = wolfSSL_read(ssl_s, buf, (int)sizeof(buf));
        ExpectIntLE(ret, 0);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, ret), tls13 ?
            WC_NO_ERR_TRACE(WC_PENDING_E) : WC_NO_ERR_TRACE(ASYNC_OP_E));
        ExpectIntEQ(dev_s.decCalls, 1);
        /* Nothing, in particular not the undecrypted record, reached the
         * application. */
        for (i = 0; i < sizeof(buf); i++)
            ExpectIntEQ(buf[i], 0);

        if (tls13) {
            /* The retry calls the cipher again and decrypts the record. */
            ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
                        (int)sizeof(msg));
            ExpectBufEQ(buf, msg, sizeof(msg));
            ExpectIntEQ(dev_s.decCalls, 2);
        }
        else {
            ExpectIntEQ(test_async_nopoll_settled(ssl_s), TEST_SUCCESS);
        }
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    if (reg_c)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_NOPOLL_DEVID_C);
    if (reg_s)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_NOPOLL_DEVID_S);
    return EXPECT_RESULT();
}
#endif /* TEST_ASYNC_NOPOLL_TLS13 || TEST_ASYNC_NOPOLL_TLS12 */

#endif /* no-poll harness dependencies */

/*
 * Without WOLF_CRYPTO_CB_ASYNC_POLL, a device that pends an application data
 * record cipher (encrypt or decrypt) gets it called again on retry in
 * TLS 1.3. TLS 1.2 fails the op with ASYNC_OP_E and leaves no event queued:
 * the record is never sent unencrypted or accepted undecrypted.
 */
int test_wc_CryptoCb_AsyncNoPollTlsRecord(void)
{
    EXPECT_DECLS;
#ifdef TEST_ASYNC_NOPOLL_TLS
    int dec;

    for (dec = 0; dec <= 1; dec++) {
    #ifdef TEST_ASYNC_NOPOLL_TLS13
        ExpectIntEQ(test_async_nopoll_tls(wolfTLSv1_3_client_method,
            wolfTLSv1_3_server_method, "TLS13-AES128-GCM-SHA256", dec),
            TEST_SUCCESS);
    #endif
    #ifdef TEST_ASYNC_NOPOLL_TLS12
        ExpectIntEQ(test_async_nopoll_tls(wolfTLSv1_2_client_method,
            wolfTLSv1_2_server_method, "ECDHE-RSA-AES128-GCM-SHA256", dec),
            TEST_SUCCESS);
    #endif
    }
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_ASYNC_CRYPT) && \
    ((defined(WOLFSSL_ASYNC_CRYPT_SW) && defined(HAVE_ECC) && \
      defined(WC_ASYNC_ENABLE_ECC)) || \
     (!defined(WOLFSSL_ASYNC_CRYPT_SW) && !defined(HAVE_INTEL_QA) && \
      !defined(HAVE_CAVIUM) && defined(WOLF_CRYPTO_CB) && \
      defined(WOLF_CRYPTO_CB_ASYNC_POLL)))
#define TEST_ASYNC_EVENT_QUEUE

#define TEST_ASYNC_QUEUE_EVENTS 5
#define TEST_ASYNC_QUEUE_MAX    2
#define TEST_ASYNC_QUEUE_POLLS  16

/* Poll until empty, taking at most TEST_ASYNC_QUEUE_MAX events at a time. */
static int test_async_queue_drain(WOLF_EVENT_QUEUE* queue, WC_ASYNC_DEV** devs)
{
    EXPECT_DECLS;
    WOLF_EVENT* events[TEST_ASYNC_QUEUE_MAX];
    int returned[TEST_ASYNC_QUEUE_EVENTS];
    int count;
    int i, j, k;

    XMEMSET(returned, 0, sizeof(returned));

    for (i = 0; i < TEST_ASYNC_QUEUE_POLLS && wolfEventQueue_Count(queue) > 0;
                                                                        i++) {
        count = 0;
        ExpectIntEQ(wolfAsync_EventQueuePoll(queue, NULL, events,
            TEST_ASYNC_QUEUE_MAX, WOLF_POLL_FLAG_CHECK_HW, &count), 0);
        ExpectIntLE(count, TEST_ASYNC_QUEUE_MAX);
        for (j = 0; j < TEST_ASYNC_QUEUE_EVENTS; j++) {
            for (k = 0; k < count; k++) {
                if (events[k] == &devs[j]->event)
                    returned[j]++;
            }
            if (returned[j]) {
                ExpectIntEQ(devs[j]->event.state, WOLF_EVENT_STATE_DONE);
                ExpectIntEQ(devs[j]->event.ret, 0);
            }
            else {
                /* still queued, so not available to the owner */
                ExpectIntEQ(devs[j]->event.state, WOLF_EVENT_STATE_PENDING);
            }
        }
    }

    for (j = 0; j < TEST_ASYNC_QUEUE_EVENTS; j++) {
        ExpectIntEQ(returned[j], 1);
    }
    ExpectIntEQ(wolfEventQueue_Count(queue), 0);

    return EXPECT_RESULT();
}

#ifndef WOLFSSL_ASYNC_CRYPT_SW
static int test_async_queue_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)devId;
    (void)ctx;
    if (info->algo_type == WC_ALGO_TYPE_ASYNC_POLL)
        return 0;
    return CRYPTOCB_UNAVAILABLE;
}
#endif
#endif

/*
 * More completed events than the caller has room for: the rest stay queued and
 * pending, and later polls return each of them once.
 */
int test_wc_AsyncEventQueuePollMax(void)
{
    EXPECT_DECLS;
#ifdef TEST_ASYNC_EVENT_QUEUE
    WOLF_EVENT_QUEUE queue;
    WC_ASYNC_DEV* devs[TEST_ASYNC_QUEUE_EVENTS];
    int i;
#ifdef WOLFSSL_ASYNC_CRYPT_SW
    ecc_key key[TEST_ASYNC_QUEUE_EVENTS];
    WC_RNG rng;
    int devId = INVALID_DEVID;
#else
    WC_ASYNC_DEV dev[TEST_ASYNC_QUEUE_EVENTS];
#endif

    XMEMSET(&queue, 0, sizeof(queue));
    ExpectIntEQ(wolfEventQueue_Init(&queue), 0);

#ifdef WOLFSSL_ASYNC_CRYPT_SW
    XMEMSET(key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wolfAsync_DevOpen(&devId), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    for (i = 0; i < TEST_ASYNC_QUEUE_EVENTS; i++) {
        devs[i] = &key[i].asyncDev;
        ExpectIntEQ(wc_ecc_init_ex(&key[i], HEAP_HINT, devId), 0);
        ExpectIntEQ(wc_ecc_make_key(&rng, 32, &key[i]),
            WC_NO_ERR_TRACE(WC_PENDING_E));
        ExpectIntEQ(wc_AsyncHandle(devs[i], &queue, WC_ASYNC_FLAG_NONE), 0);
    }
#else
    XMEMSET(dev, 0, sizeof(dev));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID,
        test_async_queue_cb, NULL), 0);
    for (i = 0; i < TEST_ASYNC_QUEUE_EVENTS; i++) {
        devs[i] = &dev[i];
        devs[i]->cryptocbDevId = TEST_ASYNC_HSM_DEVID;
        ExpectIntEQ(wc_AsyncHandle(devs[i], &queue, WC_ASYNC_FLAG_NONE), 0);
    }
#endif

    ExpectIntEQ(wolfEventQueue_Count(&queue), TEST_ASYNC_QUEUE_EVENTS);
    EXPECT_TEST(test_async_queue_drain(&queue, devs));

    wolfEventQueue_Free(&queue);
#ifdef WOLFSSL_ASYNC_CRYPT_SW
    for (i = 0; i < TEST_ASYNC_QUEUE_EVENTS; i++) {
        wc_ecc_free(&key[i]);
    }
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wolfAsync_DevClose(&devId);
#else
    wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
#endif
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_ASYNC_TLS
/* Pend a write of firstSz on its record encrypt after syncRecords records went
 * out synchronously, optionally poll it to completion, refuse a retry of
 * shortSz, then retry with fullSz until it completes and read it back. */
static int test_async_tls_write_retry(method_provider method_c,
    method_provider method_s, const char* ciphers, int syncRecords,
    int firstSz, int shortSz, int fullSz, int pollFirst)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    TestHsm hsm;
    int registered = 0;
    byte* msg = NULL;
    byte* buf = NULL;
    int got = 0;
    int ret = -1;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&hsm, 0, sizeof(hsm));
    ExpectNotNull(msg = (byte*)XMALLOC((size_t)fullSz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(buf = (byte*)XMALLOC((size_t)fullSz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    for (i = 0; msg != NULL && i < fullSz; i++)
        msg[i] = (byte)i;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
        &hsm), 0);
    if (EXPECT_SUCCESS())
        registered = 1;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, ciphers), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_c, TEST_ASYNC_HSM_DEVID), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    hsm.syncEnc = syncRecords;
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, firstSz),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(WC_PENDING_E));
    ExpectIntEQ(hsm.job.active, 1);
    if (pollFirst) {
        for (i = 0; i < TEST_ASYNC_MAX_POLLS && hsm.job.active; i++)
            (void)wolfSSL_AsyncPoll(ssl_c, WOLF_POLL_FLAG_CHECK_HW);
        ExpectIntEQ(hsm.job.active, 0);
    }
    if (shortSz > 0) {
        ExpectIntEQ(wolfSSL_write(ssl_c, msg, shortSz),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_get_error(ssl_c,
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

    for (i = 0; EXPECT_SUCCESS() && i < 40; i++) {
        ret = wolfSSL_write(ssl_c, msg, fullSz);
        if (ret == fullSz)
            break;
        ExpectIntEQ(wolfSSL_get_error(ssl_c, ret),
            WC_NO_ERR_TRACE(WC_PENDING_E));
        (void)wolfSSL_AsyncPoll(ssl_c, WOLF_POLL_FLAG_CHECK_HW);
    }
    ExpectIntEQ(ret, fullSz);

    for (i = 0; EXPECT_SUCCESS() && got < fullSz && i < 20; i++) {
        ret = wolfSSL_read(ssl_s, buf + got, fullSz - got);
        ExpectIntGT(ret, 0);
        if (ret > 0)
            got += ret;
    }
    ExpectIntEQ(got, fullSz);
    if (EXPECT_SUCCESS())
        ExpectBufEQ(buf, msg, (size_t)fullSz);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
    XFREE(msg, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}

#define TEST_ASYNC_TLS13_GCM "TLS13-AES128-GCM-SHA256:TLS13-AES256-GCM-SHA384"
#define TEST_ASYNC_TLS12_GCM \
    "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:" \
    "DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384"

#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_DTLS_SIZE_CHECK)
/* Pend a DTLS write on its record encrypt: a retry of any other size is
 * refused, and the original size completes as a single datagram. */
static int test_async_dtls_write_retry(method_provider method_c,
    method_provider method_s, const char* ciphers, int pollFirst)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    TestHsm hsm;
    int registered = 0;
    byte msg[600];
    byte buf[600];
    int ret = -1;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&hsm, 0, sizeof(hsm));
    for (i = 0; i < (int)sizeof(msg); i++)
        msg[i] = (byte)i;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
        &hsm), 0);
    if (EXPECT_SUCCESS())
        registered = 1;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, ciphers), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_c, TEST_ASYNC_HSM_DEVID), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, 300),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(WC_PENDING_E));
    ExpectIntEQ(hsm.job.active, 1);
    if (pollFirst) {
        for (i = 0; i < TEST_ASYNC_MAX_POLLS && hsm.job.active; i++)
            (void)wolfSSL_AsyncPoll(ssl_c, WOLF_POLL_FLAG_CHECK_HW);
        ExpectIntEQ(hsm.job.active, 0);
    }
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, 600),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, 100),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    for (i = 0; EXPECT_SUCCESS() && i < 40; i++) {
        ret = wolfSSL_write(ssl_c, msg, 300);
        if (ret == 300)
            break;
        ExpectIntEQ(wolfSSL_get_error(ssl_c, ret),
            WC_NO_ERR_TRACE(WC_PENDING_E));
        (void)wolfSSL_AsyncPoll(ssl_c, WOLF_POLL_FLAG_CHECK_HW);
    }
    ExpectIntEQ(ret, 300);

    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), 300);
    ExpectBufEQ(buf, msg, 300);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
    return EXPECT_RESULT();
}
#endif /* WOLFSSL_DTLS && !WOLFSSL_NO_DTLS_SIZE_CHECK */

static int test_async_tls_write_retry_cases(method_provider method_c,
    method_provider method_s, const char* ciphers, int dtls)
{
    EXPECT_DECLS;
    const int rec = 16384; /* largest TLS record plaintext */
    WOLFSSL_CTX* ctx = NULL;
    int pollFirst;

    /* Only an AES-GCM suite has its record cipher offloaded to the device. */
    ctx = wolfSSL_CTX_new(method_c());
    if (ctx == NULL ||
            wolfSSL_CTX_set_cipher_list(ctx, ciphers) != WOLFSSL_SUCCESS) {
        wolfSSL_CTX_free(ctx);
        return TEST_SKIPPED;
    }
    wolfSSL_CTX_free(ctx);

    for (pollFirst = 0; pollFirst <= 1; pollFirst++) {
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_DTLS_SIZE_CHECK)
        if (dtls) {
            ExpectIntEQ(test_async_dtls_write_retry(method_c, method_s,
                ciphers, pollFirst), TEST_SUCCESS);
            continue;
        }
#else
        (void)dtls;
#endif
        /* The suspended record is the first one of the write. */
        ExpectIntEQ(test_async_tls_write_retry(method_c, method_s, ciphers,
            0, 300, 0, 600, pollFirst), TEST_SUCCESS);
        ExpectIntEQ(test_async_tls_write_retry(method_c, method_s, ciphers,
            0, 300, 100, 600, pollFirst), TEST_SUCCESS);
        /* A full record went out before the suspended one. */
        ExpectIntEQ(test_async_tls_write_retry(method_c, method_s, ciphers,
            1, rec + 300, 0, rec + 600, pollFirst), TEST_SUCCESS);
        ExpectIntEQ(test_async_tls_write_retry(method_c, method_s, ciphers,
            1, rec + 300, 100, rec + 600, pollFirst), TEST_SUCCESS);
        ExpectIntEQ(test_async_tls_write_retry(method_c, method_s, ciphers,
            1, rec + 300, rec, rec + 600, pollFirst), TEST_SUCCESS);
        ExpectIntEQ(test_async_tls_write_retry(method_c, method_s, ciphers,
            1, rec + 300, rec + 100, rec + 600, pollFirst), TEST_SUCCESS);
    }
    return EXPECT_RESULT();
}

#ifdef WOLFSSL_TLS13
static int test_async_tls13(WOLFSSL* ssl)
{
    return (wolfSSL_version(ssl) == TLS1_3_VERSION) ||
        (wolfSSL_version(ssl) == DTLS1_3_VERSION);
}
#endif

/* Suspend a write on its record encrypt and try to shut down, update keys or
 * read before resuming it, even once the encrypt is done: nothing may be built
 * over the record or free its buffer, and a read past the data decrypted
 * already waits for the write. */
static int test_async_tls_suspended_record(method_provider method_c,
    method_provider method_s, const char* ciphers)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    TestHsm hsm;
    int registered = 0;
    byte msg[300];
    byte buf[300];
    int sLen = 0;
    int ret = -1;
    int i;

    /* Only an AES-GCM suite has its record cipher offloaded to the device. */
    ctx_c = wolfSSL_CTX_new(method_c());
    if ((ctx_c == NULL) ||
            (wolfSSL_CTX_set_cipher_list(ctx_c, ciphers) != WOLFSSL_SUCCESS)) {
        wolfSSL_CTX_free(ctx_c);
        return TEST_SKIPPED;
    }
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&hsm, 0, sizeof(hsm));
    for (i = 0; i < (int)sizeof(msg); i++)
        msg[i] = (byte)i;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
        &hsm), 0);
    if (EXPECT_SUCCESS())
        registered = 1;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, ciphers), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_c, TEST_ASYNC_HSM_DEVID), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)), (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)), (int)sizeof(msg));
    /* Leave part of the first record behind. Any DTLS ACK is encrypted in
     * software. */
    hsm.syncEnc = 8;
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, 100), 100);
    hsm.syncEnc = 0;

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(WC_PENDING_E));
    ExpectIntEQ(hsm.job.active, 1);
    sLen = test_ctx.s_len;

    ExpectIntEQ(wolfSSL_pending(ssl_c), (int)sizeof(msg) - 100);
    ExpectIntEQ(wolfSSL_peek(ssl_c, buf + 100, (int)sizeof(buf) - 100),
        (int)sizeof(msg) - 100);
    XMEMSET(buf + 100, 0, sizeof(buf) - 100);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf + 100, (int)sizeof(buf) - 100),
        (int)sizeof(msg) - 100);
    ExpectBufEQ(buf, msg, sizeof(msg));

    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(WC_PENDING_E));
    for (i = 0; i < TEST_ASYNC_MAX_POLLS && hsm.job.active; i++)
        (void)wolfSSL_AsyncPoll(ssl_c, WOLF_POLL_FLAG_CHECK_HW);
    ExpectIntEQ(hsm.job.active, 0);

    /* The peer asks for a key update, which a read must not take before the
     * write resumes: its reply cannot be built yet. */
#ifdef WOLFSSL_TLS13
    if (test_async_tls13(ssl_s)) {
        ExpectIntEQ(wolfSSL_update_keys(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
            (int)sizeof(msg));
    }
#endif
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(WC_PENDING_E));

#ifdef WOLFSSL_TLS13
    if (test_async_tls13(ssl_c)) {
        ExpectIntEQ(wolfSSL_update_keys(ssl_c), WC_NO_ERR_TRACE(BAD_STATE_E));
    }
#endif
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(test_ctx.s_len, sLen);

    for (i = 0; EXPECT_SUCCESS() && i < 40; i++) {
        ret = wolfSSL_write(ssl_c, msg, (int)sizeof(msg));
        if (ret == (int)sizeof(msg))
            break;
        ExpectIntEQ(wolfSSL_get_error(ssl_c, ret),
            WC_NO_ERR_TRACE(WC_PENDING_E));
        (void)wolfSSL_AsyncPoll(ssl_c, WOLF_POLL_FLAG_CHECK_HW);
    }
    ExpectIntEQ(ret, (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), (int)sizeof(msg));
    ExpectBufEQ(buf, msg, sizeof(msg));

    /* The rest is encrypted in software: the key update reply, which goes out
     * ahead of the next record, that record and close_notify, and any DTLS
     * ACKs. */
    hsm.syncEnc = wolfSSL_dtls(ssl_c) ? 8 : 3;
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)), (int)sizeof(msg));
    ExpectBufEQ(buf, msg, sizeof(msg));
#ifdef WOLFSSL_TLS13
    if (test_async_tls13(ssl_s)) {
        ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
            (int)sizeof(msg));
        ExpectBufEQ(buf, msg, sizeof(msg));
        ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
            (int)sizeof(msg));
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
            (int)sizeof(msg));
        ExpectBufEQ(buf, msg, sizeof(msg));
    }
#endif

    ExpectIntEQ(wolfSSL_shutdown(ssl_c),
        WC_NO_ERR_TRACE(WOLFSSL_SHUTDOWN_NOT_DONE));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, 0), WOLFSSL_ERROR_ZERO_RETURN);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
    return EXPECT_RESULT();
}

#ifdef WOLFSSL_TLS13
/* A TLS 1.3 server may write once its Finished is out. While that record is
 * suspended, a read must not finish the handshake under it. */
static int test_async_tls13_server_suspended_read(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    TestHsm hsm;
    int registered = 0;
    byte msg[300];
    byte buf[300];
    int ret = -1;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&hsm, 0, sizeof(hsm));
    XMEMSET(msg, 0x5a, sizeof(msg));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
        &hsm), 0);
    if (EXPECT_SUCCESS())
        registered = 1;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, TEST_ASYNC_TLS13_GCM),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_s, TEST_ASYNC_HSM_DEVID), WOLFSSL_SUCCESS);

    hsm.syncEnc = 100;
    ExpectIntEQ(wolfSSL_connect(ssl_c), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);
    hsm.syncEnc = 0;

    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(WC_PENDING_E));
    ExpectIntEQ(hsm.job.active, 1);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(WC_PENDING_E));
    for (i = 0; i < TEST_ASYNC_MAX_POLLS && hsm.job.active; i++)
        (void)wolfSSL_AsyncPoll(ssl_s, WOLF_POLL_FLAG_CHECK_HW);
    ExpectIntEQ(hsm.job.active, 0);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(WC_PENDING_E));
    ExpectIntEQ(wolfSSL_is_init_finished(ssl_s), 0);

    hsm.syncEnc = 100;
    for (i = 0; EXPECT_SUCCESS() && i < 40; i++) {
        ret = wolfSSL_write(ssl_s, msg, (int)sizeof(msg));
        if (ret == (int)sizeof(msg))
            break;
        ExpectIntEQ(wolfSSL_get_error(ssl_s, ret),
            WC_NO_ERR_TRACE(WC_PENDING_E));
        (void)wolfSSL_AsyncPoll(ssl_s, WOLF_POLL_FLAG_CHECK_HW);
    }
    ExpectIntEQ(ret, (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)), (int)sizeof(msg));
    ExpectBufEQ(buf, msg, sizeof(msg));

    /* The handshake then finishes and data flows both ways. */
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), (int)sizeof(msg));
    ExpectBufEQ(buf, msg, sizeof(msg));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
    return EXPECT_RESULT();
}

/* A fatal alert met while a write record is suspended is not built over the
 * record, but still ends the connection. */
static int test_async_tls13_server_suspended_fatal(void)
{
    EXPECT_DECLS;
    /* A record of a content type no TLS version has. */
    static const byte bad[] = { 0x63, 0x03, 0x03, 0x00, 0x01, 0x00 };
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    TestHsm hsm;
    int registered = 0;
    byte msg[300];
    int cLen = 0;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&hsm, 0, sizeof(hsm));
    XMEMSET(msg, 0x5a, sizeof(msg));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
        &hsm), 0);
    if (EXPECT_SUCCESS())
        registered = 1;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, TEST_ASYNC_TLS13_GCM),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_s, TEST_ASYNC_HSM_DEVID), WOLFSSL_SUCCESS);

    hsm.syncEnc = 100;
    ExpectIntEQ(wolfSSL_connect(ssl_c), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);
    hsm.syncEnc = 0;

    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(WC_PENDING_E));
    ExpectIntEQ(hsm.job.active, 1);
    cLen = test_ctx.c_len;

    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)bad,
        (int)sizeof(bad)), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(test_ctx.c_len, cLen);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(ssl_s->options.fatalAlert, 1);
        ExpectIntEQ(ssl_s->options.isClosed, 1);
    }

    for (i = 0; i < TEST_ASYNC_MAX_POLLS && hsm.job.active; i++)
        (void)wolfSSL_AsyncPoll(ssl_s, WOLF_POLL_FLAG_CHECK_HW);
    ExpectIntEQ(hsm.job.active, 0);
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(test_ctx.c_len, cLen);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
    return EXPECT_RESULT();
}
#endif /* WOLFSSL_TLS13 */

#ifdef WOLFSSL_RW_THREADED
#ifdef WOLFSSL_TLS13
typedef struct TestKeyUpdateIo {
    struct test_memio_ctx* memio;
    int sends;
    int block; /* the send to block once, 0 for none */
} TestKeyUpdateIo;

/* Ask for a KeyUpdate response once the first record is out, as a reader in
 * another thread does, and block the send io->block. */
static int test_async_key_update_send_cb(WOLFSSL* ssl, char* data, int sz,
    void* ctx)
{
    TestKeyUpdateIo* io = (TestKeyUpdateIo*)ctx;

    io->sends++;
    if (io->sends == 1)
        ssl->options.sendKeyUpdate = 1;
    if (io->sends == io->block)
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    return test_memio_write_cb(ssl, data, sz, io->memio);
}

/* A KeyUpdate response asked for between two records of one write goes out
 * ahead of the second, once, though its send blocks and the second record's
 * encrypt then pends. */
static int test_async_tls13_write_key_update(void)
{
    EXPECT_DECLS;
    const int rec = 16384; /* largest TLS record plaintext */
    const int msgSz = rec + 300;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    TestKeyUpdateIo io;
    TestHsm hsm;
    int registered = 0;
    byte* msg = NULL;
    byte* buf = NULL;
    int first = 0;
    int got = 0;
    int ret = -1;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&hsm, 0, sizeof(hsm));
    io.memio = &test_ctx;
    io.sends = 0;
    io.block = 2;
    ExpectNotNull(msg = (byte*)XMALLOC((size_t)msgSz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(buf = (byte*)XMALLOC((size_t)msgSz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    for (i = 0; msg != NULL && i < msgSz; i++)
        msg[i] = (byte)(i ^ (i >> 8));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
        &hsm), 0);
    if (EXPECT_SUCCESS())
        registered = 1;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, TEST_ASYNC_TLS13_GCM),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_c, TEST_ASYNC_HSM_DEVID), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (ssl_c != NULL) {
        wolfSSL_SSLSetIOSend(ssl_c, test_async_key_update_send_cb);
        wolfSSL_SetIOWriteCtx(ssl_c, &io);
    }
    first = test_ctx.s_msg_count;

    /* The first record and the KeyUpdate are encrypted in software. */
    hsm.syncEnc = 2;
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgSz),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_WRITE);
    ExpectIntEQ(test_ctx.s_msg_count, first + 1);

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgSz),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(WC_PENDING_E));
    ExpectIntEQ(hsm.job.active, 1);
    ExpectIntEQ(test_ctx.s_msg_count, first + 2);
    for (i = 0; EXPECT_SUCCESS() && i < 40; i++) {
        (void)wolfSSL_AsyncPoll(ssl_c, WOLF_POLL_FLAG_CHECK_HW);
        ret = wolfSSL_write(ssl_c, msg, msgSz);
        if (ret == msgSz)
            break;
        ExpectIntEQ(wolfSSL_get_error(ssl_c, ret),
            WC_NO_ERR_TRACE(WC_PENDING_E));
    }
    ExpectIntEQ(ret, msgSz);

    ExpectIntEQ(test_ctx.s_msg_count, first + 3);
    if (EXPECT_SUCCESS()) {
        ExpectIntGT(test_ctx.s_msg_sizes[first], rec);
        ExpectIntLT(test_ctx.s_msg_sizes[first + 1], 100);
        ExpectIntGT(test_ctx.s_msg_sizes[first + 2], 300);
    }
    for (i = 0; EXPECT_SUCCESS() && got < msgSz && i < 20; i++) {
        ret = wolfSSL_read(ssl_s, buf + got, msgSz - got);
        ExpectIntGT(ret, 0);
        if (ret > 0)
            got += ret;
    }
    ExpectIntEQ(got, msgSz);
    if (EXPECT_SUCCESS())
        ExpectBufEQ(buf, msg, (size_t)msgSz);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
    XFREE(msg, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}

/* A KeyUpdate response whose key derivation pends between two records of one
 * write fails the write for good: WC_PENDING_E would have the caller retry and
 * send the first record again. */
static int test_async_tls13_write_key_update_kdf(void)
{
    EXPECT_DECLS;
    const int msgSz = 16384 + 300; /* two records */
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    TestKeyUpdateIo io;
    TestHsm hsm;
    int registered = 0;
    byte* msg = NULL;
    int first = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&hsm, 0, sizeof(hsm));
    io.memio = &test_ctx;
    io.sends = 0;
    io.block = 0;
    ExpectNotNull(msg = (byte*)XMALLOC((size_t)msgSz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (msg != NULL)
        XMEMSET(msg, 0x5a, (size_t)msgSz);

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
        &hsm), 0);
    if (EXPECT_SUCCESS())
        registered = 1;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, TEST_ASYNC_TLS13_GCM),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_c, TEST_ASYNC_HSM_DEVID), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (ssl_c != NULL) {
        wolfSSL_SSLSetIOSend(ssl_c, test_async_key_update_send_cb);
        wolfSSL_SetIOWriteCtx(ssl_c, &io);
    }
    first = test_ctx.s_msg_count;

    /* The first record and the KeyUpdate go out, then the new key pends. */
    hsm.syncEnc = 2;
    hsm.pendKdf = 1;
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgSz),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(hsm.pendKdf, 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(BUILD_MSG_ERROR));
    ExpectIntEQ(test_ctx.s_msg_count, first + 2);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
    XFREE(msg, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}
#endif /* WOLFSSL_TLS13 */

#ifdef WOLFSSL_DTLS13
/* An ACK a read queues while a write record is suspended is neither sent over
 * the record nor lost: the pump leaves it until the write completes. */
static int test_async_dtls13_suspended_pump(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    TestHsm hsm;
    int registered = 0;
    byte msg[300];
    byte buf[300];
    int sLen = 0;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&hsm, 0, sizeof(hsm));
    XMEMSET(msg, 0x5a, sizeof(msg));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
        &hsm), 0);
    if (EXPECT_SUCCESS())
        registered = 1;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, TEST_ASYNC_TLS13_GCM),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_c, TEST_ASYNC_HSM_DEVID), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(WC_PENDING_E));
    ExpectIntEQ(hsm.job.active, 1);
    sLen = test_ctx.s_len;

    ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 3), w64From32(0, 0)), 0);
    if (ssl_c != NULL)
        ssl_c->dtls13Rtx.sendAcks = 1;
    ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_c), 0);
    ExpectIntEQ(wolfSSL_dtls13_do_scheduled_work(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_ctx.s_len, sLen);

    for (i = 0; i < TEST_ASYNC_MAX_POLLS && hsm.job.active; i++)
        (void)wolfSSL_AsyncPoll(ssl_c, WOLF_POLL_FLAG_CHECK_HW);
    ExpectIntEQ(hsm.job.active, 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    sLen = test_ctx.s_len;

    /* The ACK then goes out, encrypted in software. */
    hsm.syncEnc = 1;
    ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_c), 1);
    ExpectIntEQ(wolfSSL_dtls13_do_scheduled_work(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_c), 0);
    ExpectIntGT(test_ctx.s_len, sLen);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), (int)sizeof(msg));
    ExpectBufEQ(buf, msg, sizeof(msg));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
    return EXPECT_RESULT();
}
#endif /* WOLFSSL_DTLS13 */
#endif /* WOLFSSL_RW_THREADED */

/* A client and server over memio, one side's record cipher on the test HSM. */
typedef struct TestAsyncPair {
    struct test_memio_ctx io;
    TestHsm               hsm;
    WOLFSSL_CTX*          ctx_c;
    WOLFSSL_CTX*          ctx_s;
    WOLFSSL*              ssl_c;
    WOLFSSL*              ssl_s;
    int                   registered;
} TestAsyncPair;

/* Connect p with the server's record cipher offloaded when onServer, else the
 * client's. TEST_SKIPPED when the suites cannot be offered. */
static int test_async_pair_new(TestAsyncPair* p, method_provider method_c,
    method_provider method_s, const char* ciphers, int onServer)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx;

    XMEMSET(p, 0, sizeof(*p));
    /* Only an AES-GCM suite has its record cipher offloaded to the device. */
    ctx = wolfSSL_CTX_new(method_c());
    if ((ctx == NULL) ||
            (wolfSSL_CTX_set_cipher_list(ctx, ciphers) != WOLFSSL_SUCCESS)) {
        wolfSSL_CTX_free(ctx);
        return TEST_SKIPPED;
    }
    wolfSSL_CTX_free(ctx);

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ASYNC_HSM_DEVID, test_hsm_cb,
        &p->hsm), 0);
    if (EXPECT_SUCCESS())
        p->registered = 1;
    ExpectIntEQ(test_memio_setup(&p->io, &p->ctx_c, &p->ctx_s, &p->ssl_c,
        &p->ssl_s, method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(p->ssl_c, ciphers), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(onServer ? p->ssl_s : p->ssl_c,
        TEST_ASYNC_HSM_DEVID), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(p->ssl_c, p->ssl_s, 10, NULL), 0);
    return EXPECT_RESULT();
}

static void test_async_pair_free(TestAsyncPair* p)
{
    wolfSSL_free(p->ssl_c);
    wolfSSL_free(p->ssl_s);
    wolfSSL_CTX_free(p->ctx_c);
    wolfSSL_CTX_free(p->ctx_s);
    if (p->registered)
        wc_CryptoCb_UnRegisterDevice(TEST_ASYNC_HSM_DEVID);
}

/* Retry a write of sz, polling each pending encrypt, until it is done. */
static int test_async_write_all(WOLFSSL* ssl, const byte* msg, int sz)
{
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR);
    int i;

    for (i = 0; i < 40; i++) {
        ret = wolfSSL_write(ssl, msg, sz);
        if ((ret == sz) || (wolfSSL_get_error(ssl, ret) !=
                WC_NO_ERR_TRACE(WC_PENDING_E))) {
            break;
        }
        (void)wolfSSL_AsyncPoll(ssl, WOLF_POLL_FLAG_CHECK_HW);
    }
    return ret;
}

/* A write while a read's decrypt is pending builds nothing and is not taken
 * for a suspended record: the read finishes, then the write goes out. */
static int test_async_tls_read_pending_write(method_provider method_c,
    method_provider method_s, const char* ciphers)
{
    EXPECT_DECLS;
    TestAsyncPair p;
    byte msg[300];
    byte buf[300];
    int submits = 0;
    int ret;
    int i;

    for (i = 0; i < (int)sizeof(msg); i++)
        msg[i] = (byte)i;
    ret = test_async_pair_new(&p, method_c, method_s, ciphers, 0);
    if (ret != TEST_SKIPPED) {
        ExpectIntEQ(ret, TEST_SUCCESS);
        ExpectIntEQ(wolfSSL_write(p.ssl_s, msg, (int)sizeof(msg)),
            (int)sizeof(msg));
        p.hsm.offloadDec = 1;
        ExpectIntEQ(wolfSSL_read(p.ssl_c, buf, (int)sizeof(buf)),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_get_error(p.ssl_c,
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
            WC_NO_ERR_TRACE(WC_PENDING_E));
        ExpectIntEQ(p.hsm.job.active, 1);
        ExpectIntEQ(p.hsm.job.dec, 1);
        submits = p.hsm.submits;

        ExpectIntEQ(wolfSSL_write(p.ssl_c, msg, (int)sizeof(msg)),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_get_error(p.ssl_c,
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
            WC_NO_ERR_TRACE(WC_PENDING_E));
        ExpectIntEQ(p.hsm.submits, submits);

        for (i = 0; (i < TEST_ASYNC_MAX_POLLS) && p.hsm.job.active; i++)
            (void)wolfSSL_AsyncPoll(p.ssl_c, WOLF_POLL_FLAG_CHECK_HW);
        ExpectIntEQ(p.hsm.job.active, 0);
        p.hsm.offloadDec = 0;
        ExpectIntEQ(wolfSSL_read(p.ssl_c, buf, (int)sizeof(buf)),
            (int)sizeof(msg));
        ExpectBufEQ(buf, msg, sizeof(msg));

        ExpectIntEQ(test_async_write_all(p.ssl_c, msg, (int)sizeof(msg)),
            (int)sizeof(msg));
        ExpectIntEQ(wolfSSL_read(p.ssl_s, buf, (int)sizeof(buf)),
            (int)sizeof(msg));
        ExpectBufEQ(buf, msg, sizeof(msg));
    }
    test_async_pair_free(&p);
    return EXPECT_RESULT();
}

/* A read's decrypt done but not yet taken holds the event: a write then
 * builds nothing and is not suspended, so a longer retry after the read is
 * sent whole and once. */
static int test_async_tls_read_done_write(method_provider method_c,
    method_provider method_s, const char* ciphers)
{
    EXPECT_DECLS;
    TestAsyncPair p;
    byte msg[600];
    byte buf[600];
    int submits = 0;
    int got = 0;
    int ret;
    int i;

    for (i = 0; i < (int)sizeof(msg); i++)
        msg[i] = (byte)i;
    ret = test_async_pair_new(&p, method_c, method_s, ciphers, 0);
    if (ret != TEST_SKIPPED) {
        ExpectIntEQ(ret, TEST_SUCCESS);
        ExpectIntEQ(wolfSSL_write(p.ssl_s, msg, 300), 300);
        p.hsm.offloadDec = 1;
        ExpectIntEQ(wolfSSL_read(p.ssl_c, buf, (int)sizeof(buf)),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_get_error(p.ssl_c,
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
            WC_NO_ERR_TRACE(WC_PENDING_E));
        for (i = 0; (i < TEST_ASYNC_MAX_POLLS) && p.hsm.job.active; i++)
            (void)wolfSSL_AsyncPoll(p.ssl_c, WOLF_POLL_FLAG_CHECK_HW);
        ExpectIntEQ(p.hsm.job.active, 0);
        p.hsm.offloadDec = 0;
        submits = p.hsm.submits;

        ExpectIntEQ(wolfSSL_write(p.ssl_c, msg, 300),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_get_error(p.ssl_c,
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
            WC_NO_ERR_TRACE(WC_PENDING_E));
        ExpectIntEQ(p.hsm.submits, submits);
        if (p.ssl_c != NULL)
            ExpectIntEQ(AsyncRecordSuspended(p.ssl_c), 0);
        ExpectIntEQ(wolfSSL_read(p.ssl_c, buf, (int)sizeof(buf)), 300);
        ExpectBufEQ(buf, msg, 300);
        ExpectIntEQ(test_async_write_all(p.ssl_c, msg, (int)sizeof(msg)),
            (int)sizeof(msg));

        for (i = 0; (i < 4) && (got < (int)sizeof(msg)); i++) {
            ret = wolfSSL_read(p.ssl_s, buf + got, (int)sizeof(buf) - got);
            if (ret > 0)
                got += ret;
        }
        ExpectIntEQ(got, (int)sizeof(msg));
        ExpectBufEQ(buf, msg, sizeof(msg));
        ExpectIntEQ(wolfSSL_read(p.ssl_s, buf, (int)sizeof(buf)),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_get_error(p.ssl_s,
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)), WOLFSSL_ERROR_WANT_READ);
    }
    test_async_pair_free(&p);
    return EXPECT_RESULT();
}

#ifdef OPENSSL_EXTRA
/* A record suspended on its encrypt resumes at the size it was built after the
 * send fragment limit is lowered: no part of the write goes out twice. */
static int test_async_tls_resume_lower_frag(method_provider method_c,
    method_provider method_s, const char* ciphers)
{
    EXPECT_DECLS;
    TestAsyncPair p;
    byte msg[1000];
    byte buf[1000];
    int ret;
    int i;

    for (i = 0; i < (int)sizeof(msg); i++)
        msg[i] = (byte)i;
    ret = test_async_pair_new(&p, method_c, method_s, ciphers, 0);
    if (ret != TEST_SKIPPED) {
        ExpectIntEQ(ret, TEST_SUCCESS);
        ExpectIntEQ(wolfSSL_write(p.ssl_c, msg, (int)sizeof(msg)),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_get_error(p.ssl_c,
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
            WC_NO_ERR_TRACE(WC_PENDING_E));
        ExpectIntEQ(wolfSSL_set_max_send_fragment(p.ssl_c, 512),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(test_async_write_all(p.ssl_c, msg, (int)sizeof(msg)),
            (int)sizeof(msg));

        ExpectIntEQ(wolfSSL_read(p.ssl_s, buf, (int)sizeof(buf)),
            (int)sizeof(msg));
        ExpectBufEQ(buf, msg, sizeof(msg));
        ExpectIntEQ(wolfSSL_read(p.ssl_s, buf, (int)sizeof(buf)),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_get_error(p.ssl_s,
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)), WOLFSSL_ERROR_WANT_READ);
    }
    test_async_pair_free(&p);
    return EXPECT_RESULT();
}
#endif /* OPENSSL_EXTRA */

#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12)
/* A DTLS 1.2 timeout while a write record is suspended is not an error and
 * sends nothing over the record: the flight waits for a later timeout. */
static int test_async_dtls12_suspended_timeout(void)
{
    EXPECT_DECLS;
    TestAsyncPair p;
    byte msg[300];
    byte buf[300];
    int cLen = 0;
    int ret;
    int i;

    for (i = 0; i < (int)sizeof(msg); i++)
        msg[i] = (byte)i;
    ret = test_async_pair_new(&p, wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method, TEST_ASYNC_TLS12_GCM, 1);
    if (ret != TEST_SKIPPED) {
        ExpectIntEQ(ret, TEST_SUCCESS);
        ExpectIntEQ(wolfSSL_write(p.ssl_s, msg, (int)sizeof(msg)),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_get_error(p.ssl_s,
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
            WC_NO_ERR_TRACE(WC_PENDING_E));
        cLen = p.io.c_len;
        ExpectIntEQ(wolfSSL_dtls_got_timeout(p.ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(p.io.c_len, cLen);
        /* Nor does one asked for while a handshake, as in a renegotiation,
         * is not done. */
        if (p.ssl_s != NULL)
            p.ssl_s->options.handShakeDone = 0;
        ExpectIntEQ(wolfSSL_dtls_retransmit(p.ssl_s), WOLFSSL_SUCCESS);
        if (p.ssl_s != NULL)
            p.ssl_s->options.handShakeDone = 1;
        ExpectIntEQ(p.io.c_len, cLen);

        ExpectIntEQ(test_async_write_all(p.ssl_s, msg, (int)sizeof(msg)),
            (int)sizeof(msg));
        ExpectIntEQ(wolfSSL_read(p.ssl_c, buf, (int)sizeof(buf)),
            (int)sizeof(msg));
        ExpectBufEQ(buf, msg, sizeof(msg));
    }
    test_async_pair_free(&p);
    return EXPECT_RESULT();
}
#endif /* WOLFSSL_DTLS && !WOLFSSL_NO_TLS12 */
#endif /* TEST_ASYNC_TLS */

/* A write suspended on a pending record encrypt resumes that record as built:
 * a longer TLS retry sends the rest after it, while a short retry, or a DTLS
 * retry of another size, is refused without losing data. */
int test_wc_CryptoCb_AsyncPollTlsWriteRetryLonger(void)
{
    EXPECT_DECLS;
#ifdef TEST_ASYNC_TLS
    ExpectIntNE(test_async_tls_write_retry_cases(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, TEST_ASYNC_TLS13_GCM, 0), TEST_FAIL);
#ifndef WOLFSSL_NO_TLS12
    ExpectIntNE(test_async_tls_write_retry_cases(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, TEST_ASYNC_TLS12_GCM, 0), TEST_FAIL);
#endif
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_DTLS_SIZE_CHECK) && \
    defined(WOLFSSL_DTLS13)
    ExpectIntNE(test_async_tls_write_retry_cases(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method, TEST_ASYNC_TLS13_GCM, 1), TEST_FAIL);
#endif
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_DTLS_SIZE_CHECK) && \
    !defined(WOLFSSL_NO_TLS12)
    ExpectIntNE(test_async_tls_write_retry_cases(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method, TEST_ASYNC_TLS12_GCM, 1), TEST_FAIL);
#endif
#endif
    return EXPECT_RESULT();
}

/* While a write record is suspended on its encrypt, nothing is sent over it,
 * a read waits for it, and it then completes intact; work queued meanwhile
 * goes out between records. */
int test_wc_CryptoCb_AsyncPollTlsSuspendedRecord(void)
{
    EXPECT_DECLS;
#if defined(TEST_ASYNC_TLS)
    ExpectIntNE(test_async_tls_suspended_record(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, TEST_ASYNC_TLS13_GCM), TEST_FAIL);
#ifndef WOLFSSL_NO_TLS12
    ExpectIntNE(test_async_tls_suspended_record(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, TEST_ASYNC_TLS12_GCM), TEST_FAIL);
#endif
#ifdef WOLFSSL_DTLS13
    ExpectIntNE(test_async_tls_suspended_record(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method, TEST_ASYNC_TLS13_GCM), TEST_FAIL);
#endif
#ifdef WOLFSSL_TLS13
    ExpectIntNE(test_async_tls13_server_suspended_read(), TEST_FAIL);
    ExpectIntNE(test_async_tls13_server_suspended_fatal(), TEST_FAIL);
#endif
#if defined(WOLFSSL_RW_THREADED) && defined(WOLFSSL_TLS13)
    ExpectIntNE(test_async_tls13_write_key_update(), TEST_FAIL);
    ExpectIntNE(test_async_tls13_write_key_update_kdf(), TEST_FAIL);
#endif
#if defined(WOLFSSL_RW_THREADED) && defined(WOLFSSL_DTLS13)
    ExpectIntNE(test_async_dtls13_suspended_pump(), TEST_FAIL);
#endif
    ExpectIntNE(test_async_tls_read_pending_write(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, TEST_ASYNC_TLS13_GCM), TEST_FAIL);
#ifndef WOLFSSL_NO_TLS12
    ExpectIntNE(test_async_tls_read_pending_write(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, TEST_ASYNC_TLS12_GCM), TEST_FAIL);
#endif
    ExpectIntNE(test_async_tls_read_done_write(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, TEST_ASYNC_TLS13_GCM), TEST_FAIL);
#ifndef WOLFSSL_NO_TLS12
    ExpectIntNE(test_async_tls_read_done_write(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, TEST_ASYNC_TLS12_GCM), TEST_FAIL);
#endif
#ifdef OPENSSL_EXTRA
    ExpectIntNE(test_async_tls_resume_lower_frag(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, TEST_ASYNC_TLS13_GCM), TEST_FAIL);
#ifndef WOLFSSL_NO_TLS12
    ExpectIntNE(test_async_tls_resume_lower_frag(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, TEST_ASYNC_TLS12_GCM), TEST_FAIL);
#endif
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12)
    ExpectIntNE(test_async_tls_resume_lower_frag(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method, TEST_ASYNC_TLS12_GCM), TEST_FAIL);
#endif
#ifdef WOLFSSL_DTLS13
    ExpectIntNE(test_async_tls_resume_lower_frag(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method, TEST_ASYNC_TLS13_GCM), TEST_FAIL);
#endif
#endif
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12)
    ExpectIntNE(test_async_dtls12_suspended_timeout(), TEST_FAIL);
#endif
#endif
    return EXPECT_RESULT();
}
