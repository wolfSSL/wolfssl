/* test.c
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

/* HMAC in a WOLFSSL_MAXQ108X build, run on the host. The port and the vendor
 * SDK are not built: the functions sha256.c needs from the port are here, and
 * a crypto callback stands in for the device. */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/port/maxim/maxq10xx.h>
#include <stdio.h>

#define TEST_LONG_KEY_SZ  131
#define TEST_VECTOR_CNT   4

typedef struct TestVector {
    const byte* key;
    const byte* msg;
    const byte* tag;
    word32      keySz;
    word32      msgSz;
    word32      tagSz;
    int         type;
} TestVector;

/* Set when the device takes SHA-256 calls. */
static int devActive = 0;
/* Set when the device takes the HMAC update and final calls. */
static int devHmac = 0;
/* Set when the device computes the digest of each SHA-256 it finalizes. */
static int devDigest = 0;
/* Device SHA-256 starts left before it reports busy, -1 for no limit. */
static int devStartsLeft = -1;
/* Device hashes started and not yet finalized or freed. */
static int devHashOpen = 0;
static int devHmacCalls = 0;
static wc_Sha256 devSha256;

void wc_MAXQ10XX_Sha256Copy(wc_Sha256* sha256)
{
    if (sha256->maxq_ctx.hash_running) {
        sha256->maxq_ctx.hash_running = 0;
        sha256->maxq_ctx.soft_hash = 1;
    }
}

void wc_MAXQ10XX_Sha256Free(wc_Sha256* sha256)
{
    if (sha256->maxq_ctx.hash_running) {
        sha256->maxq_ctx.hash_running = 0;
        sha256->maxq_ctx.soft_hash = 1;
        devHashOpen--;
    }
}

/* Like the device, keeps a SHA-256 open from its first update until it is
 * finalized or freed. A busy device moves the hash to software for good. */
static int test_dev_sha256(wc_Sha256* sha256, const byte* in, word32 inSz,
    byte* digest)
{
    int ret = 0;
    int done = 0;

    if (!sha256->maxq_ctx.soft_hash) {
        if ((in != NULL) && !sha256->maxq_ctx.hash_running) {
            if ((devHashOpen > 0) || (devStartsLeft == 0)) {
                sha256->maxq_ctx.soft_hash = 1;
            }
            else {
                sha256->maxq_ctx.hash_running = 1;
                devHashOpen++;
                if (devStartsLeft > 0) {
                    devStartsLeft--;
                }
                ret = wc_InitSha256(&devSha256);
            }
        }
        if ((ret == 0) && (in != NULL) && sha256->maxq_ctx.hash_running) {
            ret = wc_Sha256Update(&devSha256, in, inSz);
        }
        else if ((ret == 0) && (digest != NULL) &&
                sha256->maxq_ctx.hash_running) {
            sha256->maxq_ctx.hash_running = 0;
            devHashOpen--;
            if (devDigest) {
                ret = wc_Sha256Final(&devSha256, digest);
                done = 1;
            }
        }
    }
    if ((ret == 0) && !done) {
        ret = CRYPTOCB_UNAVAILABLE;
    }
    return ret;
}

static int test_dev_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    int tagSz;

    (void)devId;
    (void)ctx;

    if (!devActive) {
        ret = CRYPTOCB_UNAVAILABLE;
    }
    else if ((info->algo_type == WC_ALGO_TYPE_HASH) &&
            (info->hash.type == WC_HASH_TYPE_SHA256)) {
        ret = test_dev_sha256(info->hash.sha256, info->hash.in,
            info->hash.inSz, info->hash.digest);
    }
    else if (devHmac && (info->algo_type == WC_ALGO_TYPE_HMAC) &&
            !WC_CRYPTOCB_HMAC_IS_ONESHOT(info)) {
        devHmacCalls++;
        tagSz = wc_HmacSizeByType(info->hmac.macType);
        if ((info->hmac.digest != NULL) && (tagSz > 0)) {
            XMEMSET(info->hmac.digest, 0, (size_t)tagSz);
        }
        ret = 0;
    }

    return ret;
}

/* Returns 0 when the tag of the vector's message under key is its tag. */
static int test_tag(int devId, const TestVector* v, const byte* key)
{
    Hmac hmac;
    byte tag[WC_MAX_DIGEST_SIZE];
    int  ret;

    ret = wc_HmacInit(&hmac, NULL, devId);
    if (ret == 0) {
        ret = wc_HmacSetKey(&hmac, v->type, key, v->keySz);
        if (ret == 0) {
            ret = wc_HmacUpdate(&hmac, v->msg, v->msgSz);
        }
        if (ret == 0) {
            ret = wc_HmacFinal(&hmac, tag);
        }
        wc_HmacFree(&hmac);
    }
    if ((ret == 0) && (XMEMCMP(tag, v->tag, v->tagSz) != 0)) {
        ret = MAC_CMP_FAILED_E;
    }

    return ret;
}

/* Returns 0 when a key other than the vector's does not give its tag. */
static int test_wrong_key(const TestVector* v)
{
    byte key[TEST_LONG_KEY_SZ];
    int  ret;

    XMEMCPY(key, v->key, v->keySz);
    key[0] ^= 0x01;
    ret = test_tag(INVALID_DEVID, v, key);
    if (ret == WC_NO_ERR_TRACE(MAC_CMP_FAILED_E)) {
        ret = 0;
    }
    else if (ret == 0) {
        ret = BAD_STATE_E;
    }

    return ret;
}

/* Returns 0 when the device takes the HMAC and the key setup leaves no
 * device hash open. */
static int test_dev_hmac(const TestVector* v)
{
    Hmac hmac;
    byte tag[WC_MAX_DIGEST_SIZE];
    int  ret;

    devHmacCalls = 0;
    ret = wc_HmacInit(&hmac, NULL, MAXQ_DEVICE_ID);
    if (ret == 0) {
        ret = wc_HmacSetKey(&hmac, v->type, v->key, v->keySz);
        if ((ret == 0) && (devHashOpen != 0)) {
            ret = BAD_STATE_E;
        }
        if (ret == 0) {
            ret = wc_HmacUpdate(&hmac, v->msg, v->msgSz);
        }
        if (ret == 0) {
            ret = wc_HmacFinal(&hmac, tag);
        }
        if ((ret == 0) && ((devHmacCalls != 2) || (devHashOpen != 0))) {
            ret = BAD_STATE_E;
        }
        wc_HmacFree(&hmac);
    }

    return ret;
}

/* Returns 0 when two HMACs with one key give the vector's tag while the device
 * finalizes its first starts SHA-256 hashes and then is busy. */
static int test_dev_fallback(const TestVector* v, int starts)
{
    Hmac hmac;
    byte tag[WC_MAX_DIGEST_SIZE];
    int  ret;
    int  i;

    devDigest = 1;
    devStartsLeft = starts;
    ret = wc_HmacInit(&hmac, NULL, MAXQ_DEVICE_ID);
    if (ret == 0) {
        ret = wc_HmacSetKey(&hmac, v->type, v->key, v->keySz);
        for (i = 0; (ret == 0) && (i < 2); i++) {
            ret = wc_HmacUpdate(&hmac, v->msg, v->msgSz);
            if (ret == 0) {
                ret = wc_HmacFinal(&hmac, tag);
            }
            if ((ret == 0) && (XMEMCMP(tag, v->tag, v->tagSz) != 0)) {
                ret = MAC_CMP_FAILED_E;
            }
        }
        wc_HmacFree(&hmac);
    }
    devDigest = 0;
    devStartsLeft = -1;

    return ret;
}

int main(void)
{
    /* RFC 4231 test cases 2 and 6 */
    static const byte key[] = "Jefe";
    static const byte msg[] = "what do ya want for nothing?";
    static const byte longMsg[] =
        "Test Using Larger Than Block-Size Key - Hash Key First";
    static const byte tag256[WC_SHA256_DIGEST_SIZE] = {
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
        0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
        0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
        0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43
    };
    static const byte longTag256[WC_SHA256_DIGEST_SIZE] = {
        0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f,
        0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5, 0xb7, 0x7f,
        0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14,
        0x05, 0x46, 0x04, 0x0f, 0x0e, 0xe3, 0x7f, 0x54
    };
    static const byte tag384[WC_SHA384_DIGEST_SIZE] = {
        0xaf, 0x45, 0xd2, 0xe3, 0x76, 0x48, 0x40, 0x31,
        0x61, 0x7f, 0x78, 0xd2, 0xb5, 0x8a, 0x6b, 0x1b,
        0x9c, 0x7e, 0xf4, 0x64, 0xf5, 0xa0, 0x1b, 0x47,
        0xe4, 0x2e, 0xc3, 0x73, 0x63, 0x22, 0x44, 0x5e,
        0x8e, 0x22, 0x40, 0xca, 0x5e, 0x69, 0xe2, 0xc7,
        0x8b, 0x32, 0x39, 0xec, 0xfa, 0xb2, 0x16, 0x49
    };
    static const byte longTag384[WC_SHA384_DIGEST_SIZE] = {
        0x4e, 0xce, 0x08, 0x44, 0x85, 0x81, 0x3e, 0x90,
        0x88, 0xd2, 0xc6, 0x3a, 0x04, 0x1b, 0xc5, 0xb4,
        0x4f, 0x9e, 0xf1, 0x01, 0x2a, 0x2b, 0x58, 0x8f,
        0x3c, 0xd1, 0x1f, 0x05, 0x03, 0x3a, 0xc4, 0xc6,
        0x0c, 0x2e, 0xf6, 0xab, 0x40, 0x30, 0xfe, 0x82,
        0x96, 0x24, 0x8d, 0xf1, 0x63, 0xf4, 0x49, 0x52
    };
    static byte longKey[TEST_LONG_KEY_SZ];
    static const TestVector vectors[TEST_VECTOR_CNT] = {
        { key, msg, tag256, (word32)sizeof(key) - 1,
          (word32)sizeof(msg) - 1, (word32)sizeof(tag256), WC_SHA256 },
        { longKey, longMsg, longTag256, (word32)sizeof(longKey),
          (word32)sizeof(longMsg) - 1, (word32)sizeof(longTag256), WC_SHA256 },
        { key, msg, tag384, (word32)sizeof(key) - 1,
          (word32)sizeof(msg) - 1, (word32)sizeof(tag384), WC_SHA384 },
        { longKey, longMsg, longTag384, (word32)sizeof(longKey),
          (word32)sizeof(longMsg) - 1, (word32)sizeof(longTag384), WC_SHA384 }
    };
    int ret = 0;
    int i;
    int starts;

    XMEMSET(longKey, 0xaa, sizeof(longKey));
    /* wc_port.c is not built, so this stands in for wolfCrypt_Init(). */
    wc_CryptoCb_Init();

    /* No device. */
    for (i = 0; (ret == 0) && (i < TEST_VECTOR_CNT); i++) {
        ret = test_tag(INVALID_DEVID, &vectors[i], vectors[i].key);
        if (ret == 0) {
            ret = test_wrong_key(&vectors[i]);
        }
    }

    /* A device that leaves the work to software. */
    if (ret == 0) {
        ret = wc_CryptoCb_RegisterDevice(MAXQ_DEVICE_ID, test_dev_cb, NULL);
    }
    for (i = 0; (ret == 0) && (i < TEST_VECTOR_CNT); i++) {
        ret = test_tag(MAXQ_DEVICE_ID, &vectors[i], vectors[i].key);
    }

    /* A device that hashes, then is busy and leaves the rest to software. */
    devActive = 1;
    for (starts = 0; (ret == 0) && (starts <= 4); starts++) {
        for (i = 0; (ret == 0) && (i < TEST_VECTOR_CNT); i++) {
            ret = test_dev_fallback(&vectors[i], starts);
        }
    }

    /* A device that takes the HMAC. */
    devHmac = 1;
    for (i = 0; (ret == 0) && (i < TEST_VECTOR_CNT); i++) {
        ret = test_dev_hmac(&vectors[i]);
    }
    wc_CryptoCb_UnRegisterDevice(MAXQ_DEVICE_ID);

    if (ret != 0) {
        printf("MAXQ108x HMAC test failed: %d\n", ret);
    }
    return (ret == 0) ? 0 : 1;
}
