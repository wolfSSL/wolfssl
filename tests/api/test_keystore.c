/* test_keystore.c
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
#include <tests/api/test_keystore.h>

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_KEYSTORE)

#include <wolfssl/wolfcrypt/wc_keystore.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#define KS_TEST_DEVID 7654

/* What the last dispatch carried, so a test can assert the callback saw the
 * arguments the caller passed rather than only that the call returned 0. */
typedef struct KsSeen {
    int         op;
    int         calls;
    const void* ctx;
    const byte* outBuf;        /* the caller's output buffer, for exports */
    const byte* keyRef;
    word32      keyRefSz;
    const byte* otherRef;
    word32      otherRefSz;
    word32      format;
    word32      kdfType;
    int         hashType;
    const byte* salt;
    word32      saltSz;
    word32      attrs;
    word32      keyType;
    word32      keySz;
    word32      blobSz;
    word32      startOffset;
    const byte* deriv;
    word32      derivSz;
    int         retVal;
} KsSeen;

static int KsCb(int devIdArg, wc_CryptoInfo* info, void* ctx)
{
    KsSeen* seen = (KsSeen*)ctx;

    (void)devIdArg;

    if (info == NULL || info->algo_type != WC_ALGO_TYPE_KEYSTORE) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    /* Clear what this call does not set, so an assertion can never pass on a
     * value the previous call left behind. */
    {
        int calls  = seen->calls;
        int retVal = seen->retVal;
        XMEMSET(seen, 0, sizeof(*seen));
        seen->calls  = calls;
        seen->retVal = retVal;
    }

    seen->calls++;
    seen->op  = info->keystore.type;
    seen->ctx = info->keystore.ctx;

    switch (info->keystore.type) {
        case WC_KEYSTORE_IMPORT_PLAIN:
            seen->keyRef   = info->keystore.op.importPlain.keyRef;
            seen->keyRefSz = info->keystore.op.importPlain.keyRefSz;
            seen->keyType  = info->keystore.op.importPlain.keyType;
            seen->otherRef = info->keystore.op.importPlain.key;
            seen->keySz    = info->keystore.op.importPlain.keySz;
            seen->attrs    = info->keystore.op.importPlain.attrs;
            break;
        case WC_KEYSTORE_EXPORT_PLAIN:
            seen->keyRef   = info->keystore.op.exportPlain.keyRef;
            seen->keyRefSz = info->keystore.op.exportPlain.keyRefSz;
            seen->outBuf   = info->keystore.op.exportPlain.key;
            /* answer the size query so the caller can check it propagates */
            if (info->keystore.op.exportPlain.key == NULL) {
                *info->keystore.op.exportPlain.keySz = 32;
            }
            break;
        case WC_KEYSTORE_IMPORT_WRAPPED:
            seen->keyRef     = info->keystore.op.importWrapped.keyRef;
            seen->keyRefSz   = info->keystore.op.importWrapped.keyRefSz;
            seen->keyType    = info->keystore.op.importWrapped.keyType;
            seen->otherRef   = info->keystore.op.importWrapped.wrapKeyRef;
            seen->otherRefSz = info->keystore.op.importWrapped.wrapKeyRefSz;
            seen->format     = info->keystore.op.importWrapped.format;
            seen->blobSz   = info->keystore.op.importWrapped.blobSz;
            seen->attrs    = info->keystore.op.importWrapped.attrs;
            break;
        case WC_KEYSTORE_EXPORT_WRAPPED:
            seen->keyRef     = info->keystore.op.exportWrapped.keyRef;
            seen->keyRefSz   = info->keystore.op.exportWrapped.keyRefSz;
            seen->otherRef   = info->keystore.op.exportWrapped.wrapKeyRef;
            seen->otherRefSz = info->keystore.op.exportWrapped.wrapKeyRefSz;
            seen->format     = info->keystore.op.exportWrapped.format;
            seen->outBuf     = info->keystore.op.exportWrapped.blob;
            /* answer the size query so the caller can check it propagates */
            if (info->keystore.op.exportWrapped.blob == NULL) {
                *info->keystore.op.exportWrapped.blobSz = 40;
            }
            break;
        case WC_KEYSTORE_DERIVE:
        case WC_KEYSTORE_DERIVE_KDF:
            seen->keyRef     = info->keystore.op.derive.keyRef;
            seen->keyRefSz   = info->keystore.op.derive.keyRefSz;
            seen->otherRef   = info->keystore.op.derive.srcKeyRef;
            seen->otherRefSz = info->keystore.op.derive.srcKeyRefSz;
            seen->keyType    = info->keystore.op.derive.keyType;
            seen->keySz      = info->keystore.op.derive.keySz;
            seen->attrs    = info->keystore.op.derive.attrs;
            seen->kdfType  = info->keystore.op.derive.kdfType;
            seen->hashType = info->keystore.op.derive.hashType;
            seen->salt     = info->keystore.op.derive.salt;
            seen->saltSz   = info->keystore.op.derive.saltSz;
            seen->deriv    = info->keystore.op.derive.deriv;
            seen->derivSz  = info->keystore.op.derive.derivSz;
            break;
        case WC_KEYSTORE_COPY:
            seen->keyRef      = info->keystore.op.copy.keyRef;
            seen->keyRefSz    = info->keystore.op.copy.keyRefSz;
            seen->otherRef    = info->keystore.op.copy.srcKeyRef;
            seen->otherRefSz  = info->keystore.op.copy.srcKeyRefSz;
            seen->keyType     = info->keystore.op.copy.keyType;
            seen->keySz       = info->keystore.op.copy.keySz;
            seen->startOffset = info->keystore.op.copy.startOffset;
            seen->attrs       = info->keystore.op.copy.attrs;
            break;
        case WC_KEYSTORE_DELETE:
            seen->keyRef   = info->keystore.op.deleteKey.keyRef;
            seen->keyRefSz = info->keystore.op.deleteKey.keyRefSz;
            break;
        case WC_KEYSTORE_GET_INFO:
            seen->keyRef   = info->keystore.op.getInfo.keyRef;
            seen->keyRefSz = info->keystore.op.getInfo.keyRefSz;
            /* each output is optional; a device must not assume otherwise */
            if (info->keystore.op.getInfo.keyType != NULL) {
                *info->keystore.op.getInfo.keyType = WC_KEYSTORE_KEY_WRAP;
            }
            if (info->keystore.op.getInfo.keyBits != NULL) {
                *info->keystore.op.getInfo.keyBits = 256;
            }
            if (info->keystore.op.getInfo.attrs != NULL) {
                *info->keystore.op.getInfo.attrs = WC_KEYSTORE_ATTR_UNWRAP_ONLY;
            }
            break;
        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    return seen->retVal;
}

static const byte ksPlain[]    = { 0x30, 0x31, 0x32, 0x33, 0x34 };
static const byte ksKeyRef[]   = { 0x01, 0x02, 0x03, 0x04 };
static const byte ksOtherRef[] = { 0x11, 0x12 };
static const byte ksBlob[]     = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
static const byte ksDeriv[]    = { 0x21, 0x22, 0x23 };
static const byte ksSalt[]     = { 0x41, 0x42, 0x43, 0x44, 0x45 };
/* Sentinel for the caller context every entry point forwards untouched. */
static const byte ksCallerCtx[] = { 0x5a };

#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_KEYSTORE */

int test_wc_KeyStore_ImportPlain(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_KEYSTORE)
    KsSeen seen;

    XMEMSET(&seen, 0, sizeof(seen));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(KS_TEST_DEVID, KsCb, &seen), 0);

    /* WC_KEYSTORE_KEY_WRAP and WC_KEYSTORE_ATTR_EXPORTABLE are both 1, so a
     * swap would compile and run. Assert each landed in its own field. */
    ExpectIntEQ(wc_KeyStore_ImportPlain(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef),
        WC_KEYSTORE_KEY_HMAC, ksPlain, (word32)sizeof(ksPlain),
        WC_KEYSTORE_ATTR_EXPORTABLE, ksCallerCtx), 0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_IMPORT_PLAIN);
    ExpectPtrEq(seen.keyRef, ksKeyRef);
    ExpectIntEQ(seen.keyRefSz, (word32)sizeof(ksKeyRef));
    ExpectIntEQ(seen.keyType, WC_KEYSTORE_KEY_HMAC);
    ExpectPtrEq(seen.otherRef, ksPlain);
    ExpectIntEQ(seen.keySz, (word32)sizeof(ksPlain));
    ExpectIntEQ(seen.attrs, WC_KEYSTORE_ATTR_EXPORTABLE);
    ExpectPtrEq(seen.ctx, ksCallerCtx);

    /* arguments are validated before the device is consulted */
    seen.calls = 0;
    ExpectIntEQ(wc_KeyStore_ImportPlain(KS_TEST_DEVID, NULL, 0,
        WC_KEYSTORE_KEY_AES, ksPlain, (word32)sizeof(ksPlain), 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_KeyStore_ImportPlain(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef),
        WC_KEYSTORE_KEY_AES, NULL, 0, 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(seen.calls, 0);

    wc_CryptoCb_UnRegisterDevice(KS_TEST_DEVID);
#endif
    return EXPECT_RESULT();
}

int test_wc_KeyStore_ExportPlain(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_KEYSTORE)
    KsSeen seen;
    byte   out[64];
    word32 outSz = (word32)sizeof(out);

    XMEMSET(&seen, 0, sizeof(seen));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(KS_TEST_DEVID, KsCb, &seen), 0);

    ExpectIntEQ(wc_KeyStore_ExportPlain(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), out, &outSz, ksCallerCtx), 0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_EXPORT_PLAIN);
    ExpectPtrEq(seen.keyRef, ksKeyRef);
    ExpectIntEQ(seen.keyRefSz, (word32)sizeof(ksKeyRef));
    ExpectPtrEq(seen.ctx, ksCallerCtx);
    /* the device must be handed the caller's own buffer to write into */
    ExpectPtrEq(seen.outBuf, out);

    /* key == NULL is the size query and must still reach the device */
    outSz = 0;
    ExpectIntEQ(wc_KeyStore_ExportPlain(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), NULL, &outSz, NULL), 0);
    ExpectIntEQ(outSz, 32);
    ExpectPtrEq(seen.outBuf, NULL);

    /* a buffer with no size is not a size query, it is a mistake */
    seen.calls = 0;
    outSz = 0;
    ExpectIntEQ(wc_KeyStore_ExportPlain(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), out, &outSz, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_KeyStore_ExportPlain(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), out, NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(seen.calls, 0);

    wc_CryptoCb_UnRegisterDevice(KS_TEST_DEVID);
#endif
    return EXPECT_RESULT();
}

int test_wc_KeyStore_ImportWrapped(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_KEYSTORE)
    KsSeen seen;

    XMEMSET(&seen, 0, sizeof(seen));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(KS_TEST_DEVID, KsCb, &seen), 0);

    ExpectIntEQ(wc_KeyStore_ImportWrapped(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KEYWRAP_FORMAT_VENDOR, ksBlob, (word32)sizeof(ksBlob),
        WC_KEYSTORE_ATTR_PERSISTENT, ksCallerCtx), 0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_IMPORT_WRAPPED);
    ExpectIntEQ(seen.keyType, WC_KEYSTORE_KEY_AES);
    ExpectIntEQ(seen.attrs, WC_KEYSTORE_ATTR_PERSISTENT);
    ExpectPtrEq(seen.keyRef, ksKeyRef);
    ExpectIntEQ(seen.keyRefSz, (word32)sizeof(ksKeyRef));
    ExpectPtrEq(seen.otherRef, ksOtherRef);
    ExpectIntEQ(seen.otherRefSz, (word32)sizeof(ksOtherRef));
    ExpectIntEQ(seen.format, WC_KEYWRAP_FORMAT_VENDOR);
    ExpectIntEQ(seen.blobSz, (word32)sizeof(ksBlob));
    ExpectPtrEq(seen.ctx, ksCallerCtx);

    /* arguments are validated before the device is consulted */
    seen.calls = 0;
    ExpectIntEQ(wc_KeyStore_ImportWrapped(KS_TEST_DEVID, NULL, 0,
        WC_KEYSTORE_KEY_AES, ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KEYWRAP_FORMAT_VENDOR, ksBlob, (word32)sizeof(ksBlob), 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_KeyStore_ImportWrapped(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KEYWRAP_FORMAT_VENDOR, NULL, 0, 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* A NULL wrapping key means "use the device's own", so a length beside
     * it is a caller mistake rather than an implicit-key request. */
    ExpectIntEQ(wc_KeyStore_ImportWrapped(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        NULL, (word32)sizeof(ksOtherRef),
        WC_KEYWRAP_FORMAT_VENDOR, ksBlob, (word32)sizeof(ksBlob), 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(seen.calls, 0);

    /* The implicit wrapping key: NULL with no length reaches the device. */
    ExpectIntEQ(wc_KeyStore_ImportWrapped(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES, NULL, 0,
        WC_KEYWRAP_FORMAT_VENDOR, ksBlob, (word32)sizeof(ksBlob), 0, NULL),
        0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_IMPORT_WRAPPED);
    ExpectPtrEq(seen.otherRef, NULL);
    ExpectIntEQ(seen.otherRefSz, 0);

    wc_CryptoCb_UnRegisterDevice(KS_TEST_DEVID);
#endif
    return EXPECT_RESULT();
}

int test_wc_KeyStore_ExportWrapped(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_KEYSTORE)
    KsSeen seen;
    byte   out[64];
    word32 outSz = (word32)sizeof(out);

    XMEMSET(&seen, 0, sizeof(seen));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(KS_TEST_DEVID, KsCb, &seen), 0);

    ExpectIntEQ(wc_KeyStore_ExportWrapped(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef),
        ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KEYWRAP_FORMAT_AESKW, out, &outSz, ksCallerCtx), 0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_EXPORT_WRAPPED);
    /* Which reference is the key and which is the KEK: a transposition in the
     * dispatcher is invisible without this. */
    ExpectPtrEq(seen.keyRef, ksKeyRef);
    ExpectIntEQ(seen.keyRefSz, (word32)sizeof(ksKeyRef));
    ExpectPtrEq(seen.otherRef, ksOtherRef);
    ExpectIntEQ(seen.otherRefSz, (word32)sizeof(ksOtherRef));
    ExpectIntEQ(seen.format, WC_KEYWRAP_FORMAT_AESKW);
    ExpectPtrEq(seen.ctx, ksCallerCtx);
    /* the device must be handed the caller's own buffer to write into */
    ExpectPtrEq(seen.outBuf, out);

    /* blob == NULL is the size query and must still reach the device */
    outSz = 0;
    ExpectIntEQ(wc_KeyStore_ExportWrapped(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef),
        ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KEYWRAP_FORMAT_AESKW, NULL, &outSz, NULL), 0);
    ExpectIntEQ(outSz, 40);
    ExpectPtrEq(seen.outBuf, NULL);

    /* a buffer with no size is not a size query, it is a mistake */
    seen.calls = 0;
    outSz = 0;
    ExpectIntEQ(wc_KeyStore_ExportWrapped(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef),
        ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KEYWRAP_FORMAT_AESKW, out, &outSz, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_KeyStore_ExportWrapped(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef),
        ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KEYWRAP_FORMAT_AESKW, out, NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wc_KeyStore_ExportWrapped(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef),
        NULL, (word32)sizeof(ksOtherRef),
        WC_KEYWRAP_FORMAT_AESKW, out, &outSz, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(seen.calls, 0);

    /* The implicit wrapping key: NULL with no length reaches the device. */
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wc_KeyStore_ExportWrapped(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), NULL, 0,
        WC_KEYWRAP_FORMAT_AESKW, out, &outSz, NULL), 0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_EXPORT_WRAPPED);
    ExpectPtrEq(seen.otherRef, NULL);
    ExpectIntEQ(seen.otherRefSz, 0);

    wc_CryptoCb_UnRegisterDevice(KS_TEST_DEVID);
#endif
    return EXPECT_RESULT();
}

int test_wc_KeyStore_Derive(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_KEYSTORE)
    KsSeen seen;

    XMEMSET(&seen, 0, sizeof(seen));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(KS_TEST_DEVID, KsCb, &seen), 0);

    /* WC_KDF_TYPE_HKDF and WC_KEYSTORE_ATTR_EXPORTABLE are both 1, so keep
     * kdfType and attrs numerically apart or a transposition reads as equal. */
    ExpectIntEQ(wc_KeyStore_Derive(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_256_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_HKDF, ksDeriv, (word32)sizeof(ksDeriv),
        WC_KEYSTORE_ATTR_PERSISTENT, ksCallerCtx), 0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_DERIVE);
    ExpectIntEQ(seen.keyType, WC_KEYSTORE_KEY_AES);
    ExpectIntEQ(seen.keySz, AES_256_KEY_SIZE);
    ExpectPtrEq(seen.keyRef, ksKeyRef);
    ExpectIntEQ(seen.keyRefSz, (word32)sizeof(ksKeyRef));
    ExpectPtrEq(seen.otherRef, ksOtherRef);
    ExpectIntEQ(seen.otherRefSz, (word32)sizeof(ksOtherRef));
    ExpectIntEQ(seen.attrs, WC_KEYSTORE_ATTR_PERSISTENT);
    ExpectIntEQ(seen.kdfType, WC_KDF_TYPE_HKDF);
    ExpectIntEQ(seen.hashType, WC_HASH_TYPE_NONE);
    ExpectPtrEq(seen.salt, NULL);
    ExpectIntEQ(seen.saltSz, 0);
    ExpectPtrEq(seen.deriv, ksDeriv);
    ExpectIntEQ(seen.derivSz, (word32)sizeof(ksDeriv));
    ExpectPtrEq(seen.ctx, ksCallerCtx);

    /* WC_KDF_TYPE_NONE asks for the device's own derivation */
    ExpectIntEQ(wc_KeyStore_Derive(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_NONE, 0,
        ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_NONE, ksDeriv, (word32)sizeof(ksDeriv),
        WC_KEYSTORE_ATTR_EXPORTABLE, NULL), 0);
    ExpectIntEQ(seen.kdfType, WC_KDF_TYPE_NONE);
    ExpectIntEQ(seen.keySz, 0); /* 0 leaves the size to the device */
    ExpectIntEQ(seen.attrs, WC_KEYSTORE_ATTR_EXPORTABLE);

    /* Parameterized HKDF derivation with hashType, salt, info, DECRYPT attr */
    ExpectIntEQ(wc_KeyStore_DeriveKdf(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_256_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_HKDF, WC_HASH_TYPE_SHA256,
        ksSalt, (word32)sizeof(ksSalt), ksDeriv, (word32)sizeof(ksDeriv),
        WC_KEYSTORE_ATTR_DECRYPT, ksCallerCtx), 0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_DERIVE_KDF);
    ExpectPtrEq(seen.keyRef, ksKeyRef);
    ExpectIntEQ(seen.keyRefSz, (word32)sizeof(ksKeyRef));
    ExpectPtrEq(seen.otherRef, ksOtherRef);
    ExpectIntEQ(seen.otherRefSz, (word32)sizeof(ksOtherRef));
    ExpectIntEQ(seen.keyType, WC_KEYSTORE_KEY_AES);
    ExpectIntEQ(seen.keySz, AES_256_KEY_SIZE);
    ExpectIntEQ(seen.kdfType, WC_KDF_TYPE_HKDF);
    ExpectIntEQ(seen.hashType, WC_HASH_TYPE_SHA256);
    ExpectPtrEq(seen.salt, ksSalt);
    ExpectIntEQ(seen.saltSz, (word32)sizeof(ksSalt));
    ExpectPtrEq(seen.deriv, ksDeriv);
    ExpectIntEQ(seen.derivSz, (word32)sizeof(ksDeriv));
    ExpectIntEQ(seen.attrs, WC_KEYSTORE_ATTR_DECRYPT);
    ExpectPtrEq(seen.ctx, ksCallerCtx);

    /* ConcatKDF (SP800-56C One-Step) with NULL salt and NULL/0 info */
    ExpectIntEQ(wc_KeyStore_DeriveKdf(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_128_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_ONESTEP_HASH, WC_HASH_TYPE_SHA256,
        NULL, 0, NULL, 0, WC_KEYSTORE_ATTR_ENCRYPT, NULL), 0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_DERIVE_KDF);
    ExpectIntEQ(seen.kdfType, WC_KDF_TYPE_ONESTEP_HASH);
    ExpectIntEQ(seen.hashType, WC_HASH_TYPE_SHA256);
    ExpectNull(seen.salt);
    ExpectIntEQ(seen.saltSz, 0);
    ExpectNull(seen.deriv);
    ExpectIntEQ(seen.derivSz, 0);
    ExpectIntEQ(seen.attrs, WC_KEYSTORE_ATTR_ENCRYPT);

    /* ConcatKDF (SP800-56C One-Step) with NULL salt and fixedInfo */
    ExpectIntEQ(wc_KeyStore_DeriveKdf(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_128_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_ONESTEP_HASH, WC_HASH_TYPE_SHA256,
        NULL, 0, ksDeriv, (word32)sizeof(ksDeriv),
        WC_KEYSTORE_ATTR_DECRYPT, NULL), 0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_DERIVE_KDF);
    ExpectIntEQ(seen.kdfType, WC_KDF_TYPE_ONESTEP_HASH);
    ExpectIntEQ(seen.hashType, WC_HASH_TYPE_SHA256);
    ExpectNull(seen.salt);
    ExpectIntEQ(seen.saltSz, 0);
    ExpectPtrEq(seen.deriv, ksDeriv);
    ExpectIntEQ(seen.derivSz, (word32)sizeof(ksDeriv));
    ExpectIntEQ(seen.keySz, AES_128_KEY_SIZE);

    seen.calls = 0;
    /* MC/DC arg checks for Derive / DeriveKdf */
    ExpectIntEQ(wc_KeyStore_Derive(KS_TEST_DEVID,
        NULL, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES, 0,
        ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_NONE, ksDeriv, (word32)sizeof(ksDeriv), 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_KeyStore_Derive(KS_TEST_DEVID,
        ksKeyRef, 0, WC_KEYSTORE_KEY_AES, 0,
        ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_NONE, ksDeriv, (word32)sizeof(ksDeriv), 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_KeyStore_Derive(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES, 0, NULL, 0,
        WC_KDF_TYPE_NONE, ksDeriv, (word32)sizeof(ksDeriv), 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_KeyStore_Derive(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES, 0,
        ksOtherRef, 0,
        WC_KDF_TYPE_NONE, ksDeriv, (word32)sizeof(ksDeriv), 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* No derivation data means no length beside it. */
    ExpectIntEQ(wc_KeyStore_Derive(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES, 0,
        ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_NONE, NULL, (word32)sizeof(ksDeriv), 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* NULL salt with non-zero saltSz rejected. */
    ExpectIntEQ(wc_KeyStore_DeriveKdf(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_256_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_HKDF, WC_HASH_TYPE_SHA256, NULL, 4, ksDeriv,
        (word32)sizeof(ksDeriv), 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Remaining MC/DC conditions directly on wc_KeyStore_DeriveKdf */
    ExpectIntEQ(wc_KeyStore_DeriveKdf(KS_TEST_DEVID,
        NULL, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_256_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_HKDF, WC_HASH_TYPE_SHA256, ksSalt, (word32)sizeof(ksSalt),
        ksDeriv, (word32)sizeof(ksDeriv), 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_KeyStore_DeriveKdf(KS_TEST_DEVID,
        ksKeyRef, 0, WC_KEYSTORE_KEY_AES,
        AES_256_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_HKDF, WC_HASH_TYPE_SHA256, ksSalt, (word32)sizeof(ksSalt),
        ksDeriv, (word32)sizeof(ksDeriv), 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_KeyStore_DeriveKdf(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_256_KEY_SIZE, NULL, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_HKDF, WC_HASH_TYPE_SHA256, ksSalt, (word32)sizeof(ksSalt),
        ksDeriv, (word32)sizeof(ksDeriv), 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_KeyStore_DeriveKdf(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_256_KEY_SIZE, ksOtherRef, 0,
        WC_KDF_TYPE_HKDF, WC_HASH_TYPE_SHA256, ksSalt, (word32)sizeof(ksSalt),
        ksDeriv, (word32)sizeof(ksDeriv), 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_KeyStore_DeriveKdf(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_256_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_HKDF, WC_HASH_TYPE_SHA256, ksSalt, (word32)sizeof(ksSalt),
        NULL, (word32)sizeof(ksDeriv), 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(seen.calls, 0);

    /* Non-NULL salt/info with zero length are valid (MC/DC false arms). */
    ExpectIntEQ(wc_KeyStore_DeriveKdf(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_256_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_HKDF, WC_HASH_TYPE_SHA256, ksSalt, 0, ksDeriv, 0,
        0, NULL), 0);
    ExpectIntEQ(seen.calls, 1);

    /* Registered backend rejections propagate through TranslateErrorCode. */
    seen.calls = 0;
    seen.retVal = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    ExpectIntEQ(wc_KeyStore_DeriveKdf(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_256_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_HKDF, WC_HASH_TYPE_SHA256, ksSalt, (word32)sizeof(ksSalt),
        ksDeriv, (word32)sizeof(ksDeriv), WC_KEYSTORE_ATTR_DECRYPT, NULL),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    ExpectIntEQ(seen.calls, 1);

    seen.calls = 0;
    seen.retVal = WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    ExpectIntEQ(wc_KeyStore_DeriveKdf(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_256_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_HKDF, WC_HASH_TYPE_SHA256, ksSalt, (word32)sizeof(ksSalt),
        ksDeriv, (word32)sizeof(ksDeriv), WC_KEYSTORE_ATTR_DECRYPT, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(seen.calls, 1);
    seen.retVal = 0;

    /* HKDF-Extract with keySz == 0 and WC_HASH_TYPE_NONE (device defaults),
     * plus HKDF-Expand forwarding through WC_KEYSTORE_DERIVE_KDF. */
    ExpectIntEQ(wc_KeyStore_DeriveKdf(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_DERIVE, 0,
        ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_HKDF_EXTRACT, WC_HASH_TYPE_NONE,
        ksSalt, (word32)sizeof(ksSalt), NULL, 0, 0, NULL), 0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_DERIVE_KDF);
    ExpectIntEQ(seen.kdfType, WC_KDF_TYPE_HKDF_EXTRACT);
    ExpectIntEQ(seen.keySz, 0);
    ExpectIntEQ(seen.hashType, WC_HASH_TYPE_NONE);

    ExpectIntEQ(wc_KeyStore_DeriveKdf(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_128_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_HKDF_EXPAND, WC_HASH_TYPE_SHA256,
        NULL, 0, ksDeriv, (word32)sizeof(ksDeriv),
        WC_KEYSTORE_ATTR_ENCRYPT, NULL), 0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_DERIVE_KDF);
    ExpectIntEQ(seen.kdfType, WC_KDF_TYPE_HKDF_EXPAND);
    ExpectIntEQ(seen.keySz, AES_128_KEY_SIZE);

    wc_CryptoCb_UnRegisterDevice(KS_TEST_DEVID);
#endif
    return EXPECT_RESULT();
}

int test_wc_KeyStore_Copy(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_KEYSTORE)
    KsSeen seen;

    XMEMSET(&seen, 0, sizeof(seen));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(KS_TEST_DEVID, KsCb, &seen), 0);

    /* Keep keySz (32), startOffset (8), and attrs (16) numerically distinct. */
    ExpectIntEQ(wc_KeyStore_Copy(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_256_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        8, WC_KEYSTORE_ATTR_DECRYPT, ksCallerCtx), 0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_COPY);
    ExpectPtrEq(seen.keyRef, ksKeyRef);
    ExpectIntEQ(seen.keyRefSz, (word32)sizeof(ksKeyRef));
    ExpectPtrEq(seen.otherRef, ksOtherRef);
    ExpectIntEQ(seen.otherRefSz, (word32)sizeof(ksOtherRef));
    ExpectIntEQ(seen.keyType, WC_KEYSTORE_KEY_AES);
    ExpectIntEQ(seen.keySz, AES_256_KEY_SIZE);
    ExpectIntEQ(seen.startOffset, 8);
    ExpectIntEQ(seen.attrs, WC_KEYSTORE_ATTR_DECRYPT);
    ExpectPtrEq(seen.ctx, ksCallerCtx);

    /* keySz == 0 requests backend default size (even with large startOffset). */
    ExpectIntEQ(wc_KeyStore_Copy(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES, 0,
        ksOtherRef, (word32)sizeof(ksOtherRef), 0xFFFFFFFFU, 0, NULL), 0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_COPY);
    ExpectIntEQ(seen.keySz, 0);
    ExpectIntEQ(seen.startOffset, 0xFFFFFFFFU);

    /* Largest representable range end (startOffset + keySz == 0xFFFFFFFFU). */
    ExpectIntEQ(wc_KeyStore_Copy(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES, 16,
        ksOtherRef, (word32)sizeof(ksOtherRef), 0xFFFFFFFFU - 16U, 0, NULL), 0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_COPY);
    ExpectIntEQ(seen.keySz, 16);
    ExpectIntEQ(seen.startOffset, 0xFFFFFFFFU - 16U);

    seen.calls = 0;
    /* MC/DC arg checks for Copy (including 32-bit startOffset + keySz wrap) */
    ExpectIntEQ(wc_KeyStore_Copy(KS_TEST_DEVID, NULL, (word32)sizeof(ksKeyRef),
        WC_KEYSTORE_KEY_AES, AES_128_KEY_SIZE, ksOtherRef,
        (word32)sizeof(ksOtherRef), 0, 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_KeyStore_Copy(KS_TEST_DEVID, ksKeyRef, 0,
        WC_KEYSTORE_KEY_AES, AES_128_KEY_SIZE, ksOtherRef,
        (word32)sizeof(ksOtherRef), 0, 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_KeyStore_Copy(KS_TEST_DEVID, ksKeyRef,
        (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES, AES_128_KEY_SIZE,
        NULL, (word32)sizeof(ksOtherRef), 0, 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_KeyStore_Copy(KS_TEST_DEVID, ksKeyRef,
        (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES, AES_128_KEY_SIZE,
        ksOtherRef, 0, 0, 0, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_KeyStore_Copy(KS_TEST_DEVID, ksKeyRef,
        (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES, 16,
        ksOtherRef, (word32)sizeof(ksOtherRef), 0xFFFFFFFFU - 15U, 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(seen.calls, 0);

    /* Registered backend rejections propagate through TranslateErrorCode. */
    seen.retVal = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    ExpectIntEQ(wc_KeyStore_Copy(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_256_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        0, WC_KEYSTORE_ATTR_DECRYPT, NULL),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    ExpectIntEQ(seen.calls, 1);

    seen.calls = 0;
    seen.retVal = WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    ExpectIntEQ(wc_KeyStore_Copy(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_256_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        0, WC_KEYSTORE_ATTR_DECRYPT, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(seen.calls, 1);
    seen.retVal = 0;

    wc_CryptoCb_UnRegisterDevice(KS_TEST_DEVID);
#endif
    return EXPECT_RESULT();
}

int test_wc_KeyStore_Delete(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_KEYSTORE)
    KsSeen seen;

    XMEMSET(&seen, 0, sizeof(seen));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(KS_TEST_DEVID, KsCb, &seen), 0);

    ExpectIntEQ(wc_KeyStore_Delete(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), ksCallerCtx), 0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_DELETE);
    ExpectPtrEq(seen.keyRef, ksKeyRef);
    ExpectIntEQ(seen.keyRefSz, (word32)sizeof(ksKeyRef));
    ExpectPtrEq(seen.ctx, ksCallerCtx);

    seen.calls = 0;
    ExpectIntEQ(wc_KeyStore_Delete(KS_TEST_DEVID, ksKeyRef, 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(seen.calls, 0);

    wc_CryptoCb_UnRegisterDevice(KS_TEST_DEVID);
#endif
    return EXPECT_RESULT();
}

int test_wc_KeyStore_GetInfo(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_KEYSTORE)
    KsSeen seen;
    word32 keyType = 0xDEADBEEF;
    word32 keySz   = 0xDEADBEEF;
    word32 attrs   = 0xDEADBEEF;

    XMEMSET(&seen, 0, sizeof(seen));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(KS_TEST_DEVID, KsCb, &seen), 0);

    /* A wrapping key must be nameable: NONE here is indistinguishable from
     * an empty slot. */
    ExpectIntEQ(wc_KeyStore_GetInfo(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), &keyType, &keySz, &attrs,
        ksCallerCtx), 0);
    ExpectIntEQ(seen.op, WC_KEYSTORE_GET_INFO);
    ExpectPtrEq(seen.keyRef, ksKeyRef);
    ExpectIntEQ(seen.keyRefSz, (word32)sizeof(ksKeyRef));
    ExpectIntEQ(keyType, WC_KEYSTORE_KEY_WRAP);
    ExpectIntEQ(keySz, 256);
    ExpectIntEQ(attrs, WC_KEYSTORE_ATTR_UNWRAP_ONLY);
    ExpectPtrEq(seen.ctx, ksCallerCtx);

    /* Each output is optional and asked for on its own. */
    keyType = 0xDEADBEEF;
    ExpectIntEQ(wc_KeyStore_GetInfo(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), &keyType, NULL, NULL, NULL), 0);
    ExpectIntEQ(keyType, WC_KEYSTORE_KEY_WRAP);
    keySz = 0xDEADBEEF;
    ExpectIntEQ(wc_KeyStore_GetInfo(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), NULL, &keySz, NULL, NULL), 0);
    ExpectIntEQ(keySz, 256);
    attrs = 0xDEADBEEF;
    ExpectIntEQ(wc_KeyStore_GetInfo(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), NULL, NULL, &attrs, NULL), 0);
    ExpectIntEQ(attrs, WC_KEYSTORE_ATTR_UNWRAP_ONLY);

    /* Asking for nothing still reaches the device, and writes nowhere. */
    ExpectIntEQ(wc_KeyStore_GetInfo(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), NULL, NULL, NULL, NULL), 0);

    /* arguments are validated before the device is consulted */
    seen.calls = 0;
    ExpectIntEQ(wc_KeyStore_GetInfo(KS_TEST_DEVID, NULL, 0,
        &keyType, &keySz, &attrs, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_KeyStore_GetInfo(KS_TEST_DEVID, ksKeyRef, 0,
        &keyType, &keySz, &attrs, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(seen.calls, 0);

    wc_CryptoCb_UnRegisterDevice(KS_TEST_DEVID);
#endif
    return EXPECT_RESULT();
}

int test_wc_KeyStore_NoDevice(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_KEYSTORE)
    /* Poisoned, not zeroed: with nothing registered the dispatcher's own clear
     * is the only thing that can touch these, so this is where it is
     * observable at all. */
    word32 keyType = 0xDEADBEEF, keySz = 0xDEADBEEF, attrs = 0xDEADBEEF;

    /* Nothing registered: every entry point must decline. */
    ExpectIntEQ(wc_KeyStore_Delete(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), NULL),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    ExpectIntEQ(wc_KeyStore_GetInfo(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), &keyType, &keySz, &attrs, NULL),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    /* Cleared before dispatch, so a declined query cannot leave the caller
     * reading its own stack - attrs in particular gates an export. */
    ExpectIntEQ(keyType, 0);
    ExpectIntEQ(keySz, 0);
    ExpectIntEQ(attrs, 0);
    ExpectIntEQ(wc_KeyStore_Derive(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES, 0,
        ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_NONE, ksDeriv, (word32)sizeof(ksDeriv), 0, NULL),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    ExpectIntEQ(wc_KeyStore_DeriveKdf(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_256_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KDF_TYPE_HKDF, WC_HASH_TYPE_SHA256, ksSalt, (word32)sizeof(ksSalt),
        ksDeriv, (word32)sizeof(ksDeriv), WC_KEYSTORE_ATTR_DECRYPT, NULL),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    ExpectIntEQ(wc_KeyStore_Copy(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        AES_128_KEY_SIZE, ksOtherRef, (word32)sizeof(ksOtherRef),
        0, WC_KEYSTORE_ATTR_DECRYPT, NULL),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    ExpectIntEQ(wc_KeyStore_ImportPlain(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef),
        WC_KEYSTORE_KEY_AES, ksPlain, (word32)sizeof(ksPlain), 0, NULL),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    keySz = 0xDEADBEEF;
    ExpectIntEQ(wc_KeyStore_ExportPlain(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), NULL, &keySz, NULL),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    /* the size-query form clears it too */
    ExpectIntEQ(keySz, 0);
    ExpectIntEQ(wc_KeyStore_ImportWrapped(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef), WC_KEYSTORE_KEY_AES,
        ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KEYWRAP_FORMAT_AESKW, ksBlob, (word32)sizeof(ksBlob), 0, NULL),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    keySz = 0xDEADBEEF;
    ExpectIntEQ(wc_KeyStore_ExportWrapped(KS_TEST_DEVID,
        ksKeyRef, (word32)sizeof(ksKeyRef),
        ksOtherRef, (word32)sizeof(ksOtherRef),
        WC_KEYWRAP_FORMAT_AESKW, NULL, &keySz, NULL),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    ExpectIntEQ(keySz, 0);
#endif
    return EXPECT_RESULT();
}
