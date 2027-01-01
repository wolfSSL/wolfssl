/* hse_rsa.c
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

/* NXP S32K3 HSE RSA HAL engines (import/export/keygen, sign/verify, cipher)
 * and wolfCrypt CryptoCB helpers. Public HAL wrappers live in hse_rsa_api.c. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>
#include <wolfssl/wolfcrypt/memory.h>

#if !defined(NO_RSA) && defined(WOLFSSL_S32K3_RSA)

#ifndef WC_NO_RNG
    #include <wolfssl/wolfcrypt/random.h>
#endif

/* File-Scoped Macros & Types */
#define WC_HSE_RSA_MAX_BYTES    (RSA_MAX_SIZE / WC_HSE_BITS_PER_BYTE)
#define WC_HSE_RSA_RAW_KEY_BYTES \
    ((2U * WC_HSE_RSA_MAX_BYTES) + WC_HSE_RSA_MAX_EXP_BYTES)
#define WC_HSE_RSA_RAW_PUB_BYTES \
    (WC_HSE_RSA_MAX_BYTES + WC_HSE_RSA_MAX_EXP_BYTES)
#define WC_HSE_RSA_BITS_TO_BYTES(b) \
    (((uint32_t)(b) + (WC_HSE_BITS_PER_BYTE - 1U)) / WC_HSE_BITS_PER_BYTE)
#define WC_HSE_RSA_MIN_PUB_EXP  3L
#define WC_HSE_RSA_MIN_DEC_VAL  1U
#define WC_HSE_RSA_BYTE_MASK    0xFFUL
#define WC_HSE_RSA_LOW_BIT_MASK 1U
#define WC_HSE_RSA_INPUT_HASHED 1U
#define WC_HSE_RSA_SIG_IDX      0U
#define WC_HSE_ERASE_KEY_OPT_NONE 0U
#define WC_HSE_RSA_VALID_BITLEN(b) \
    ((uint32_t)(b) >= (uint32_t)RSA_MIN_SIZE && \
     (uint32_t)(b) <= (uint32_t)RSA_MAX_SIZE && \
     (((uint32_t)(b) % WC_HSE_BITS_PER_BYTE) == 0U))

enum {
    WC_HSE_RSA_SEG_EXP = 0, WC_HSE_RSA_SEG_MOD = 1,
    WC_HSE_RSA_SEGS_EXP = 1, WC_HSE_RSA_SEGS_MOD = 2
};

/* Helper Declarations */
static uint32_t wc_HSE_RsaSetPubMp(RsaKey* keyOut, const uint8_t* modPtr,
    word32 modLen, const uint8_t* expPtr, word32 expLen, int rsaType);
static void     wc_s32k3_rsa_clear_sw_priv(RsaKey* key);
static int      wc_s32k3_rsa_ensure_ctx(RsaKey* key, int reqValid);
#if defined(WOLF_CRYPTO_CB_SETKEY) || \
    (defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_RSA_PUBLIC_ONLY))
static int      wc_s32k3_rsa_fail(RsaKey* obj, int ret, uint32_t rsp, int erase,
    uint8_t mu, int8_t ch);
#endif
#ifdef WOLF_CRYPTO_CB_SETKEY
static WC_NO_INLINE int wc_s32k3_rsa_setkey_skip(RsaKey* obj,
    const RsaKey* tmpKey, int isPriv, uint8_t mu);
static WC_NO_INLINE int wc_s32k3_rsa_finish_setkey(RsaKey* obj,
    RsaKey* tmp, int isPriv, uint8_t mu, int8_t ch);
#endif
static int      wc_HSE_RsaSlotBytes(const RsaKey* key, uint8_t mu, int8_t ch,
    int reqPair, int expBits, int* nLenOut);
#if defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
static int wc_s32k3_rsa_keygen_skip(RsaKey* key, int size, long e, int8_t ch);
#ifdef WOLFSSL_S32K3_RSA_NATIVE_KEYGEN
static int wc_s32k3_rsa_keygen_native(RsaKey* k, int size, long e, int8_t ch);
#else
static int wc_s32k3_rsa_keygen_sw(WC_RNG* rng, RsaKey* k, int size, long e);
#endif
#endif

/* Level-2 HSE HAL Engines (Key Import/Export/Keygen, Sign/Verify, Cipher) */
uint32_t wc_HSE_RsaLoadKey_Run(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
    int8_t requestedCh, RsaKey* key, uint16_t keyFlags, int isPair, void* heap)
{
    WC_DECLARE_VAR(rawKey, uint8_t, WC_HSE_RSA_RAW_KEY_BYTES, NULL);
    wc_hseKeyInfo_t ki;
    const uint8_t*  parts[WC_HSE_IMPORT_KEY_PARTS];
    uint16_t        lens[WC_HSE_IMPORT_KEY_PARTS];
    uint32_t        rsp = WC_HSE_SRV_RSP_INVALID_PARAM;
    int             nSz, nBits, eSz, dSz = 0, encErr;

    if (hseCtx == NULL || key == NULL ||
        wc_HSE_BadMuCh(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#ifdef WOLFSSL_RSA_PUBLIC_ONLY
    if (isPair != 0) {
        return WC_HSE_SRV_RSP_NOT_SUPPORTED;
    }
#endif
    nBits = mp_count_bits(&key->n); nSz = mp_unsigned_bin_size(&key->n);
    eSz = mp_unsigned_bin_size(&key->e);
    if (mp_isneg(&key->n) || nSz <= 0 || nSz > (int)WC_HSE_RSA_MAX_BYTES ||
        !WC_HSE_RSA_VALID_BITLEN(nBits) || mp_isneg(&key->e) ||
        eSz <= 0 || eSz > (int)WC_HSE_RSA_MAX_EXP_BYTES ||
        mp_cmp_d(&key->e, (mp_digit)WC_HSE_RSA_MIN_PUB_EXP) == MP_LT ||
        mp_iseven(&key->e)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#ifndef WOLFSSL_RSA_PUBLIC_ONLY
    if (isPair != 0 && (mp_isneg(&key->d) || mp_iszero(&key->d) ||
        mp_cmp(&key->d, &key->n) == MP_GT ||
        (dSz = mp_unsigned_bin_size(&key->d)) <= 0 || dSz > nSz)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
#else
    (void)dSz;
#endif
    WC_ALLOC_VAR_EX(rawKey, uint8_t, WC_HSE_RSA_RAW_KEY_BYTES, heap,
        DYNAMIC_TYPE_TMP_BUFFER, return WC_HSE_SRV_RSP_GENERAL_ERROR);
    XMEMSET(rawKey, 0, WC_HSE_RSA_RAW_KEY_BYTES);
    wc_HSE_KeySetupInfo(&ki, parts, lens, WC_HSE_KEY_TYPE_RSA_PUB,
        (uint16_t)nBits, keyFlags, NULL, 0U);
    encErr = (mp_to_unsigned_bin(&key->n, rawKey) != MP_OKAY ||
              mp_to_unsigned_bin(&key->e, rawKey + nSz) != MP_OKAY);
#ifndef WOLFSSL_RSA_PUBLIC_ONLY
    if (isPair != 0) {
        parts[WC_HSE_IMPORT_KEY_PRIV_IDX] = rawKey + nSz + eSz;
        lens[WC_HSE_IMPORT_KEY_PRIV_IDX] = (uint16_t)nSz;
        ki.keyType = WC_HSE_KEY_TYPE_RSA_PAIR;
        encErr = (encErr != 0 || mp_to_unsigned_bin_len_ct(&key->d,
            rawKey + nSz + eSz, nSz) != MP_OKAY);
    }
#endif
    if (encErr == 0) {
        ki.specific.pubExponentSize = (uint8_t)eSz;
        parts[WC_HSE_IMPORT_KEY_PUB_IDX] = rawKey;
        parts[WC_HSE_IMPORT_KEY_EXP_IDX] = rawKey + nSz;
        lens[WC_HSE_IMPORT_KEY_PUB_IDX] = (uint16_t)nSz;
        lens[WC_HSE_IMPORT_KEY_EXP_IDX] = (uint16_t)eSz;
        rsp = wc_HSE_ImportKey_ex(muInstance, requestedCh,
            wc_hse_context_get_keyhandle(hseCtx), &ki, parts, lens,
            WC_HSE_DMA_MODE_BOUNCE, heap);
    }
    wc_ForceZero(rawKey, WC_HSE_RSA_RAW_KEY_BYTES);
    WC_FREE_VAR_EX(rawKey, heap, DYNAMIC_TYPE_TMP_BUFFER);
    return rsp;
}

uint32_t wc_HSE_ExportRsaPub_Run(uint8_t muInstance, int8_t requestedCh,
    uint32_t keyHandle, RsaKey* keyOut, uint8_t* keyTypeOut, void* heap)
{
    wc_HSE_PublicExport_t* data = NULL;
    const uint8_t* rawPub;
    uint32_t rsp;

    if (keyOut == NULL || WC_HSE_IS_INVALID_KEY_HANDLE(keyHandle)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    rsp = wc_HSE_ExportKey_ex(muInstance, requestedCh, keyHandle,
        (uint16_t)WC_HSE_RSA_MAX_BYTES, (uint16_t)WC_HSE_RSA_MAX_EXP_BYTES,
        NULL, &data, heap);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return rsp;
    }
    if ((data->info.keyType != WC_HSE_KEY_TYPE_RSA_PAIR &&
         data->info.keyType != WC_HSE_KEY_TYPE_RSA_PUB) ||
        !WC_HSE_RSA_VALID_BITLEN(data->info.keyBitLen)) {
        rsp = WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    else {
        rawPub = (const uint8_t*)(data + 1);
        rsp = wc_HSE_RsaSetPubMp(keyOut, rawPub, (word32)data->pubLen,
            rawPub + WC_HSE_RSA_MAX_BYTES, (word32)data->expLen, RSA_PUBLIC);
    }
    if (rsp == WC_HSE_SRV_RSP_OK && keyTypeOut != NULL) {
        *keyTypeOut = data->info.keyType;
    }
    WC_HSE_BUFFER_CLEANUP_EX(data,
        (uint32_t)sizeof(*data) + WC_HSE_RSA_RAW_PUB_BYTES, heap);
    return rsp;
}

uint32_t wc_HSE_GenerateRsaKeyPairPub_ex(wc_HSE_Context_t* hseCtx,
    uint8_t muInstance, int8_t requestedCh, uint32_t keyBitLen, long e,
    uint16_t keyFlags, RsaKey* keyOut, void* heap)
{
#ifndef WC_HSE_KEY_GEN_RSA_KEY_PAIR
    (void)hseCtx; (void)muInstance; (void)requestedCh; (void)keyBitLen;
    (void)e; (void)keyFlags; (void)keyOut; (void)heap;
    return WC_HSE_SRV_RSP_NOT_SUPPORTED;
#else
    volatile wc_hseSrvDescriptor_t* d;
    uint8_t*       hseBuf = NULL;
    uint8_t        expBuf[sizeof(unsigned long)];
    uint32_t       segSizes[WC_HSE_RSA_SEGS_MOD];
    const uint8_t* segSrcs[WC_HSE_RSA_SEGS_MOD];
    uint8_t*       sp[WC_HSE_RSA_SEGS_MOD];
    uint32_t       numSegs = WC_HSE_RSA_SEGS_EXP, modLen = 0U, expLen;
    uint32_t       totalSz, keyHandle, rsp;
    unsigned long  eTmp;
    int            sendRet;

    if (hseCtx == NULL || !WC_HSE_RSA_VALID_BITLEN(keyBitLen) ||
        e < WC_HSE_RSA_MIN_PUB_EXP ||
        ((unsigned long)e & WC_HSE_RSA_LOW_BIT_MASK) == 0UL ||
        wc_HSE_BadMuCh(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    for (expLen = 0U, eTmp = (unsigned long)e;
         eTmp > 0UL && expLen < (uint32_t)sizeof(expBuf); expLen++) {
        expBuf[(uint32_t)sizeof(expBuf) - 1U - expLen] =
            (uint8_t)(eTmp & WC_HSE_RSA_BYTE_MASK);
        eTmp >>= WC_HSE_BITS_PER_BYTE;
    }
    if (eTmp != 0UL || expLen == 0U ||
        expLen > (uint32_t)WC_HSE_RSA_MAX_EXP_BYTES) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    segSizes[WC_HSE_RSA_SEG_EXP] = expLen; segSizes[WC_HSE_RSA_SEG_MOD] = 0U;
    segSrcs[WC_HSE_RSA_SEG_EXP] = &expBuf[sizeof(expBuf) - expLen];
    segSrcs[WC_HSE_RSA_SEG_MOD] = NULL;
    if (keyOut != NULL) {
        modLen = WC_HSE_RSA_BITS_TO_BYTES(keyBitLen);
        segSizes[WC_HSE_RSA_SEG_MOD] = modLen; numSegs = WC_HSE_RSA_SEGS_MOD;
    }
    totalSz = expLen + modLen;
    rsp = wc_HSE_BufferSetup_ex(numSegs, segSizes, segSrcs, &hseBuf, sp, heap);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return rsp;
    }
    keyHandle = wc_hse_context_get_keyhandle(hseCtx);
    d = WC_HSE_PREPARE_DESC(WC_HSE_SRV_ID_ERASE_KEY, muInstance, requestedCh,
        heap);
    if (d == NULL) {
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    d->hseSrv.eraseKeyReq.keyHandle       = keyHandle;
    d->hseSrv.eraseKeyReq.eraseKeyOptions = WC_HSE_ERASE_KEY_OPT_NONE;
    (void)wc_HSE_SendServiceRequest(muInstance, requestedCh,
        (wc_hseSrvDescriptor_t*)d, &rsp);
    if (rsp == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannel_ex(muInstance, requestedCh, d, NULL, 0U, heap);
        WC_HSE_BUFFER_CLEANUP_EX(hseBuf, totalSz, heap);
        return rsp;
    }
    XMEMSET((void*)d, 0, sizeof(*d));
    d->srvId = WC_HSE_SRV_ID_KEY_GENERATE;
    d->hseSrv.keyGenReq.targetKeyHandle = keyHandle;
    d->hseSrv.keyGenReq.keyGenScheme    = WC_HSE_KEY_GEN_RSA_KEY_PAIR;
    d->hseSrv.keyGenReq.keyInfo.keyType = WC_HSE_KEY_TYPE_RSA_PAIR;
    d->hseSrv.keyGenReq.keyInfo.keyBitLen = (uint16_t)keyBitLen;
    d->hseSrv.keyGenReq.keyInfo.keyFlags  = keyFlags;
    d->hseSrv.keyGenReq.keyInfo.specific.pubExponentSize = (uint8_t)expLen;
    d->hseSrv.keyGenReq.sch.rsaKey.pubExpLength = expLen;
    d->hseSrv.keyGenReq.sch.rsaKey.pPubExp =
        WC_HSE_HOST_ADDR(sp[WC_HSE_RSA_SEG_EXP]);
    if (keyOut != NULL) {
        d->hseSrv.keyGenReq.sch.rsaKey.pModulus =
            WC_HSE_HOST_ADDR(sp[WC_HSE_RSA_SEG_MOD]);
    }
    sendRet = wc_HSE_SendServiceRequest(muInstance, requestedCh,
        (wc_hseSrvDescriptor_t*)d, &rsp);
    if (sendRet == 0 && keyOut != NULL) {
        WC_HSE_CACHE_INVALIDATE(hseBuf, WC_HSE_CACHE_ALIGN_UP(totalSz));
        rsp = wc_HSE_RsaSetPubMp(keyOut, sp[WC_HSE_RSA_SEG_MOD],
            (word32)modLen, sp[WC_HSE_RSA_SEG_EXP], (word32)expLen,
            RSA_PRIVATE);
    }
    wc_HSE_CleanupOrAbandon_ex(muInstance, requestedCh, d, hseBuf, totalSz,
        heap, rsp);
    if (sendRet == 0 && rsp != WC_HSE_SRV_RSP_OK &&
        WC_HSE_KEY_HANDLE_CATALOG(keyHandle) == WC_HSE_KEY_CATALOG_ID_RAM) {
        if (wc_HSE_EraseKey_ex(muInstance, requestedCh, keyHandle, heap) ==
            WC_HSE_SRV_RSP_TIMEOUT) {
            rsp = WC_HSE_SRV_RSP_TIMEOUT;
        }
    }
    return rsp;
#endif /* WC_HSE_KEY_GEN_RSA_KEY_PAIR */
}

/* Sign and raw cipher requests use the same two buffers and length.
 * Verification treats the second buffer as input only. */
uint32_t wc_HSE_RsaRun(const wc_HSE_Context_t* ctx, uint8_t mu, int8_t ch,
    const wc_HSE_RsaArgs_t* args, void* heap)
{
    volatile wc_hseSrvDescriptor_t* sd;
    uint32_t srvId;
    uint32_t size = (uint32_t)sizeof(uint32_t);
    uint32_t padded;
    uint32_t cap;
    uint32_t rsp;
    uint32_t* len;
    uint8_t* buf;
    const uint8_t* input;
    uint8_t* output;
    uint8_t algo = 0U;
    int verify;
    int native = 0;
    int ret;

    if (args == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    verify = args->sign && args->dir == WC_HSE_AUTH_DIR_VERIFY;
    if (args->pResult != NULL && (!args->sign || verify)) {
        *args->pResult = 0;
    }
    if (args->sign) {
        if ((!verify && args->dir != WC_HSE_AUTH_DIR_GENERATE) ||
            (verify && args->pResult == NULL) ||
            wc_HSE_HashLenToAlgo(args->inputLen, &algo) != 0 ||
            algo != args->hashAlgo) {
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
        srvId = WC_HSE_SRV_ID_SIGN;
    }
    else {
        if ((args->dir != WC_HSE_CIPHER_DIR_ENCRYPT &&
             args->dir != WC_HSE_CIPHER_DIR_DECRYPT) ||
            (args->dir == WC_HSE_CIPHER_DIR_ENCRYPT && args->pResult == NULL)) {
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
        srvId = WC_HSE_SRV_ID_RSA_CIPHER;
    }
    input = args->input;
    output = args->output;
    if (ctx == NULL || input == NULL || output == NULL ||
        args->outputLen == NULL || args->inputLen == 0U ||
        *args->outputLen == 0U || wc_HSE_BadMuCh(mu, ch) ||
        (args->dmaMode != WC_HSE_RSA_MODE_AUTO &&
         args->dmaMode != WC_HSE_RSA_MODE_BOUNCE &&
         args->dmaMode != WC_HSE_RSA_MODE_NATIVE)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    cap = *args->outputLen;
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (args->dmaMode != WC_HSE_RSA_MODE_BOUNCE) {
        native = wc_HSE_CanDmaIn(input, args->inputLen) &&
                 ((verify && wc_HSE_CanDmaIn(output, cap)) ||
                  (!verify && wc_HSE_CanDma(output, cap)));
        if (!native && args->dmaMode == WC_HSE_RSA_MODE_NATIVE) {
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
    }
#else
    if (args->dmaMode == WC_HSE_RSA_MODE_NATIVE) {
        return WC_HSE_SRV_RSP_NOT_SUPPORTED;
    }
#endif
    if (!native) {
        if (args->inputLen > UINT32_MAX - size ||
            cap > UINT32_MAX - size - args->inputLen) {
            return WC_HSE_SRV_RSP_INVALID_PARAM;
        }
        size += args->inputLen + cap;
    }
    sd = wc_HSE_PrepareDescriptor_ex(srvId, mu, ch, heap);
    if (sd == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    buf = (uint8_t*)wc_HSE_DmaAlloc(size, heap, &padded);
    if (buf == NULL) {
        wc_HSE_Cleanup_ex(sd, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    len = (uint32_t*)(void*)buf;
    *len = cap;
    if (native) {
        WC_HSE_CACHE_CLEAN(input, args->inputLen);
        WC_HSE_CACHE_CLEAN(output, cap);
    }
    else {
        uint8_t* data = buf + sizeof(*len);

        XMEMCPY(data, input, args->inputLen);
        input = data;
        data += args->inputLen;
        if (verify) {
            XMEMCPY(data, output, cap);
        }
        output = data;
    }
    WC_HSE_CACHE_CLEAN(buf, padded);
    if (args->sign) {
        sd->hseSrv.signReq.accessMode = WC_HSE_ACCESS_MODE_ONE_PASS;
        sd->hseSrv.signReq.streamId = WC_HSE_STREAM_ID_UNUSED;
        sd->hseSrv.signReq.authDir = args->dir;
        sd->hseSrv.signReq.bInputIsHashed = WC_HSE_RSA_INPUT_HASHED;
        sd->hseSrv.signReq.signScheme.signSch = WC_HSE_SIGN_RSASSA_PKCS1_V15;
        sd->hseSrv.signReq.signScheme.sch.rsaPkcs1v15.hashAlgo = algo;
        sd->hseSrv.signReq.keyHandle = wc_hse_context_get_keyhandle(ctx);
        sd->hseSrv.signReq.sgtOption = WC_HSE_SGT_OPTION_NONE;
        sd->hseSrv.signReq.inputLength = args->inputLen;
        sd->hseSrv.signReq.pInput = WC_HSE_HOST_ADDR(input);
        sd->hseSrv.signReq.pSignatureLength[WC_HSE_RSA_SIG_IDX] =
            WC_HSE_HOST_ADDR(len);
        sd->hseSrv.signReq.pSignature[WC_HSE_RSA_SIG_IDX] =
            WC_HSE_HOST_ADDR(output);
    }
    else {
        sd->hseSrv.rsaCipherReq.cipherDir = args->dir;
        sd->hseSrv.rsaCipherReq.rsaScheme.rsaAlgo = WC_HSE_RSA_ALGO_NO_PADDING;
        sd->hseSrv.rsaCipherReq.keyHandle = wc_hse_context_get_keyhandle(ctx);
        sd->hseSrv.rsaCipherReq.inputLength = args->inputLen;
        sd->hseSrv.rsaCipherReq.pInput = WC_HSE_HOST_ADDR(input);
        sd->hseSrv.rsaCipherReq.pOutputLength = WC_HSE_HOST_ADDR(len);
        sd->hseSrv.rsaCipherReq.pOutput = WC_HSE_HOST_ADDR(output);
    }
    ret = wc_HSE_SendServiceRequest(mu, ch, (wc_hseSrvDescriptor_t*)sd, &rsp);
    if (rsp == WC_HSE_SRV_RSP_TIMEOUT) {
        uint8_t* user = NULL;
        uint8_t* wipe = NULL;
        uint32_t wipeLen = 0U;

        if (native) {
            user = output;
            if (!verify) {
                wipe = output;
                wipeLen = cap;
            }
        }
        wc_HSE_AbandonChannelUser_ex(mu, ch, sd, buf, size, heap, user,
                                     wipe, wipeLen);
        return rsp;
    }
    if (verify) {
        if (ret == 0) {
            *args->pResult = 1;
        }
        else if (rsp == WC_HSE_SRV_RSP_VERIFY_FAILED) {
            rsp = WC_HSE_SRV_RSP_OK;
        }
    }
    else if (ret == 0) {
        WC_HSE_CACHE_INVALIDATE(buf, padded);
        if (native) {
            WC_HSE_CACHE_INVALIDATE(output, cap);
        }
        if (*len == 0U || *len > cap) {
            rsp = WC_HSE_SRV_RSP_INVALID_PARAM;
        }
        else {
            *args->outputLen = *len;
            if (!native) {
                XMEMCPY(args->output, output, *len);
            }
            if (args->pResult != NULL) {
                *args->pResult = 1;
            }
        }
    }
#ifdef WC_HSE_ZERO_COPY_ENABLED
    if (native && !verify && rsp != WC_HSE_SRV_RSP_OK) {
        wc_HSE_WipeDmaOutput(output, cap);
    }
#endif
    wc_HSE_Cleanup_ex(sd, heap);
    WC_HSE_BUFFER_CLEANUP_EX(buf, size, heap);
    return rsp;
}

/* Public Wrapper & CryptoCB Support Functions */
int wc_s32k3_rsa_verify_wrapper(const byte* sig, word32 sigLen,
    const byte* hash, word32 hashLen, RsaKey* key, int* result)
{
    wc_HSE_RsaArgs_t args;
    uint32_t             inLen, rsp;
    uint8_t              hashAlgo = 0U;
    int8_t               ch;
    int                  ret;

    if (result != NULL) {
        *result = 0;
    }
    if (key == NULL || sig == NULL || hash == NULL || result == NULL ||
        sigLen == 0U || hashLen == 0U) {
        return BAD_FUNC_ARG;
    }
    if (!wc_S32K3_IsOwnDevId(key->devId) || key->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (key->id[WC_HSE_ID_MU] >= WC_HSE_NUM_MU_INSTANCES ||
        wc_HSE_HashLenToAlgo(hashLen, &hashAlgo) != 0) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_rsa_ensure_ctx(key, 1);
    if (ret != 0) {
        return ret;
    }
    ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY, &ch);
    if (ret != 0) {
        return ret;
    }
    inLen = (uint32_t)sigLen; XMEMSET(&args, 0, sizeof(args));
    args.input = hash;
    args.inputLen = hashLen;
    args.output = (uint8_t*)sig;
    args.outputLen = &inLen;
    args.pResult = result;
    args.sign = 1;
    args.dir = WC_HSE_AUTH_DIR_VERIFY;
    args.hashAlgo = hashAlgo;
    args.dmaMode = WC_HSE_RSA_MODE_AUTO;
    rsp = wc_HSE_RsaRun((const wc_HSE_Context_t*)key->devCtx,
        key->id[WC_HSE_ID_MU], ch, &args, key->heap);
    wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], ch);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return wc_HSE_MapRsp(rsp);
    }
    if (*result != 0) {
        return 0;
    }
    return SIG_VERIFY_E;
}

#ifdef WOLF_CRYPTO_CB_SETKEY
int wc_s32k3_rsa_setkey(RsaKey* obj, RsaKey* tmpKey, unsigned int flags,
    uint8_t mu)
{
    int isPriv = (flags & WC_HSE_SETKEY_PRIVATE) != 0U;
    uint32_t rsp;
    int8_t   ch;
    int      ret;

    if (obj == NULL || mu >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    if ((flags & WC_HSE_SETKEY_FROM_ID) != 0U) {
        ret = wc_s32k3_pk_check_id(obj->id, (word32)obj->idLen, NULL, NULL);
        if (ret != 0) {
            return ret;
        }
        mu = obj->id[WC_HSE_ID_MU];
        if ((obj->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) != 0U) {
            flags |= WC_HSE_SETKEY_SKIP;
        }
    }
    ret = wc_s32k3_rsa_ensure_ctx(obj, 0);
    if (ret != 0) {
        return ret;
    }
    if ((flags & WC_HSE_SETKEY_SKIP) != 0U) {
        return wc_s32k3_rsa_setkey_skip(obj, tmpKey, isPriv, mu);
    }
    if (tmpKey == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &ch);
    if (ret != 0) {
        return ret;
    }
    obj->id[WC_HSE_ID_CTRL] &= (byte)~WC_HSE_CTRL_SW_KEY;
    wc_s32k3_rsa_clear_sw_priv(obj);
    rsp = wc_HSE_RsaLoadKey_Run((wc_HSE_Context_t*)obj->devCtx, mu, ch, tmpKey,
        wc_HSE_IdGetFlags(obj->id), isPriv, obj->heap);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        ret = wc_s32k3_rsa_fail(obj, wc_HSE_MapRsp(rsp), rsp, 0, mu, ch);
    }
    else {
        ret = wc_s32k3_rsa_finish_setkey(obj, tmpKey, isPriv, mu, ch);
    }
    wc_MU_ReleaseChannel(mu, ch);
    return ret;
}
#endif /* WOLF_CRYPTO_CB_SETKEY */

int wc_s32k3_rsa_check_in(const RsaKey* key, const byte* in, word32 inLen,
    int type, uint8_t mu, int8_t ch)
{
    WC_DECLARE_VAR(nBuf, byte, WC_HSE_RSA_MAX_BYTES, NULL);
    const byte*  p = in;
    word32       pLen = inLen;
    unsigned int carry;
    int          nLen = 0, isDec, zeroMod, gtOrEq = 1, ret = 0, i;

    if (key == NULL || in == NULL || inLen == 0U) {
        return BAD_FUNC_ARG;
    }
    isDec = (type == RSA_PRIVATE_DECRYPT || type == RSA_PUBLIC_DECRYPT);
    carry = (unsigned int)(isDec != 0);
    while (pLen > 0U && *p == 0U) {
        p++; pLen--;
    }
    if (isDec && (pLen == 0U ||
        (pLen == 1U && p[0] <= (byte)WC_HSE_RSA_MIN_DEC_VAL))) {
        return RSA_OUT_OF_RANGE_E;
    }
    zeroMod = mp_iszero(&key->n);
    if (zeroMod && type != RSA_PUBLIC_DECRYPT) {
        return 0;
    }
    if (zeroMod) {
        ret = wc_HSE_RsaSlotBytes(key, mu, ch, 0, 0, &nLen);
    }
    else {
        nLen = mp_unsigned_bin_size(&key->n);
    }
    if (ret != 0) {
        return ret;
    }
    if (type == RSA_PUBLIC_DECRYPT && inLen != (word32)nLen) {
        return BAD_FUNC_ARG;
    }
    if (zeroMod || nLen <= 0 || pLen < (word32)nLen) {
        return 0;
    }
    if (pLen > (word32)nLen) {
        return RSA_OUT_OF_RANGE_E;
    }
    if (nLen > (int)WC_HSE_RSA_MAX_BYTES) {
        return BAD_FUNC_ARG;
    }
    WC_ALLOC_VAR_EX(nBuf, byte, (word32)nLen, key->heap,
        DYNAMIC_TYPE_TMP_BUFFER, return MEMORY_E);
    ret = mp_to_unsigned_bin(&key->n, nBuf);
    if (ret == MP_OKAY) {
        for (i = nLen - 1; i >= 0; i--) {
            unsigned int pv = (unsigned int)p[i] + carry;
            carry = pv >> WC_HSE_BITS_PER_BYTE; pv &= WC_HSE_RSA_BYTE_MASK;
            if (pv != (unsigned int)nBuf[i]) {
                gtOrEq = (pv > (unsigned int)nBuf[i]);
            }
        }
        if (carry != 0U || gtOrEq != 0) {
            ret = RSA_OUT_OF_RANGE_E;
        }
    }
    wc_ForceZero(nBuf, (word32)nLen);
    WC_FREE_VAR_EX(nBuf, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}

#if defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
int wc_s32k3_rsa_keygen_ex(WC_RNG* rng, RsaKey* key, int size, long e)
{
    int8_t ch;
    int    ret, isSkip;

    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    if (key->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (key->id[WC_HSE_ID_MU] >= WC_HSE_NUM_MU_INSTANCES ||
        !WC_HSE_RSA_VALID_BITLEN(size) || e < WC_HSE_RSA_MIN_PUB_EXP ||
        ((unsigned long)e & WC_HSE_RSA_LOW_BIT_MASK) == 0UL) {
        return BAD_FUNC_ARG;
    }
    key->id[WC_HSE_ID_CTRL] &= (byte)~WC_HSE_CTRL_SW_KEY;
    wc_s32k3_rsa_clear_sw_priv(key);
    isSkip = ((key->id[WC_HSE_ID_CTRL] & WC_HSE_CTRL_SKIP_IMPORT) != 0U);
#ifndef WOLFSSL_S32K3_RSA_NATIVE_KEYGEN
    if (!isSkip) {
        return wc_s32k3_rsa_keygen_sw(rng, key, size, e);
    }
#else
    (void)rng;
#endif
    ret = wc_s32k3_rsa_ensure_ctx(key, 0);
    if (ret == 0) {
        ret = wc_MU_AcquireChannel(key->id[WC_HSE_ID_MU], WC_HSE_CHANNEL_ANY,
            &ch);
    }
    if (ret != 0) {
        return ret;
    }
#ifdef WOLFSSL_S32K3_RSA_NATIVE_KEYGEN
    if (!isSkip) {
        ret = wc_s32k3_rsa_keygen_native(key, size, e, ch);
    }
    else
#endif
    {
        ret = wc_s32k3_rsa_keygen_skip(key, size, e, ch);
    }
    wc_MU_ReleaseChannel(key->id[WC_HSE_ID_MU], ch);
    return ret;
}
#endif /* WOLFSSL_KEY_GEN && !WOLFSSL_RSA_PUBLIC_ONLY */

/* Helper Functions */
static uint32_t wc_HSE_RsaSetPubMp(RsaKey* keyOut, const uint8_t* modPtr,
    word32 modLen, const uint8_t* expPtr, word32 expLen, int rsaType)
{
    wc_s32k3_rsa_clear_sw_priv(keyOut);
    if (mp_read_unsigned_bin(&keyOut->n, modPtr, modLen) != MP_OKAY ||
        mp_read_unsigned_bin(&keyOut->e, expPtr, expLen) != MP_OKAY) {
        mp_clear(&keyOut->n); mp_clear(&keyOut->e);
        keyOut->type = RSA_TYPE_UNKNOWN;
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    keyOut->type = rsaType;
    return WC_HSE_SRV_RSP_OK;
}

static void wc_s32k3_rsa_clear_sw_priv(RsaKey* key)
{
#ifndef WOLFSSL_RSA_PUBLIC_ONLY
    mp_forcezero(&key->d); mp_forcezero(&key->p); mp_forcezero(&key->q);
#if defined(WOLFSSL_KEY_GEN) || defined(OPENSSL_EXTRA) || !defined(RSA_LOW_MEM)
    mp_forcezero(&key->dP); mp_forcezero(&key->dQ); mp_forcezero(&key->u);
#endif
#else
    (void)key;
#endif
    return;
}

static int wc_s32k3_rsa_ensure_ctx(RsaKey* key, int reqValid)
{
    wc_hseKeyHandle_t handle;
    int               ret = 0;

    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    if (key->devCtx == NULL && key->idLen != WC_HSE_ID_MIN_LEN) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    handle = WC_HSE_KEY_HANDLE(key->id[WC_HSE_ID_CATALOG],
        key->id[WC_HSE_ID_GROUP], key->id[WC_HSE_ID_SLOT]);
    if (key->devCtx == NULL && WC_HSE_IS_INVALID_KEY_HANDLE(handle)) {
        return BAD_FUNC_ARG;
    }
    if (key->devCtx == NULL) {
        ret = wc_HSE_KeyBindCtx(&key->devCtx, handle, key->heap);
    }
    if (ret == 0 && reqValid != 0 && ((const wc_HSE_Context_t*)key->devCtx)->
        hseContextValid == WC_HSE_RSA_CTX_FAILED) {
        return MISSING_KEY;
    }
    return ret;
}

#if defined(WOLF_CRYPTO_CB_SETKEY) || \
    (defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_RSA_PUBLIC_ONLY))
static int wc_s32k3_rsa_fail(RsaKey* obj, int ret, uint32_t rsp,
    int allowErase, uint8_t mu, int8_t ch)
{
    mp_clear(&obj->n); mp_clear(&obj->e);
    obj->id[WC_HSE_ID_CTRL] &= (byte)~WC_HSE_CTRL_SW_KEY;
    wc_s32k3_rsa_clear_sw_priv(obj); obj->type = RSA_TYPE_UNKNOWN;
    ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid = WC_HSE_RSA_CTX_FAILED;
    if (allowErase && rsp != WC_HSE_SRV_RSP_TIMEOUT &&
        obj->id[WC_HSE_ID_CATALOG] == WC_HSE_KEY_CATALOG_ID_RAM) {
        uint32_t eraseRsp = wc_HSE_EraseKey_ex(mu, ch,
            wc_hse_context_get_keyhandle((wc_HSE_Context_t*)obj->devCtx),
            obj->heap);
        if (eraseRsp == WC_HSE_SRV_RSP_TIMEOUT) {
            return WC_TIMEOUT_E;
        }
    }
    return ret;
}
#endif

#ifdef WOLF_CRYPTO_CB_SETKEY
static WC_NO_INLINE int wc_s32k3_rsa_finish_setkey(RsaKey* obj,
    RsaKey* tmpKey, int isPriv, uint8_t mu, int8_t ch)
{
    int ret = mp_copy(&tmpKey->n, &obj->n);

    if (ret == MP_OKAY) {
        ret = mp_copy(&tmpKey->e, &obj->e);
    }
#if defined(WC_HSE_RSA_KEEP_SW_PRIV) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
    if (isPriv && ret == MP_OKAY &&
        (mp_copy(&tmpKey->d, &obj->d) != MP_OKAY ||
         mp_copy(&tmpKey->p, &obj->p) != MP_OKAY ||
         mp_copy(&tmpKey->q, &obj->q) != MP_OKAY)) {
        ret = MEMORY_E;
    }
#if defined(WOLFSSL_KEY_GEN) || defined(OPENSSL_EXTRA) || !defined(RSA_LOW_MEM)
    if (isPriv && ret == MP_OKAY &&
        (mp_copy(&tmpKey->dP, &obj->dP) != MP_OKAY ||
         mp_copy(&tmpKey->dQ, &obj->dQ) != MP_OKAY ||
         mp_copy(&tmpKey->u,  &obj->u)  != MP_OKAY)) {
        ret = MEMORY_E;
    }
#endif
    if (isPriv && ret == MP_OKAY) {
        obj->id[WC_HSE_ID_CTRL] |= WC_HSE_CTRL_SW_KEY;
    }
#endif /* WC_HSE_RSA_KEEP_SW_PRIV && !WOLFSSL_RSA_PUBLIC_ONLY */
    if (ret != MP_OKAY) {
        return wc_s32k3_rsa_fail(obj, ret, WC_HSE_SRV_RSP_OK, 1, mu, ch);
    }
    obj->type = RSA_PUBLIC;
    if (isPriv) {
        obj->type = RSA_PRIVATE;
    }
    ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid = WC_HSE_RSA_CTX_NONE;
    return 0;
}

static WC_NO_INLINE int wc_s32k3_rsa_setkey_skip(RsaKey* obj,
    const RsaKey* tmpKey, int isPriv, uint8_t mu)
{
    int8_t ch;
    int    expBits = 0;
    int    ret;

    if (tmpKey != NULL && !mp_iszero(&tmpKey->n)) {
        expBits = mp_count_bits(&tmpKey->n);
    }
    ret = wc_MU_AcquireChannel(mu, WC_HSE_CHANNEL_ANY, &ch);
    if (ret != 0) {
        return ret;
    }
    ret = wc_HSE_RsaSlotBytes(obj, mu, ch, isPriv, expBits, NULL);
    wc_MU_ReleaseChannel(mu, ch);
    if (ret != 0) {
        return wc_s32k3_rsa_fail(obj, ret, WC_HSE_SRV_RSP_OK, 0, 0U, 0);
    }
    obj->id[WC_HSE_ID_CTRL] &= (byte)~WC_HSE_CTRL_SW_KEY;
    wc_s32k3_rsa_clear_sw_priv(obj);
    mp_clear(&obj->n);
    mp_clear(&obj->e);
    obj->type = isPriv ? RSA_PRIVATE : RSA_PUBLIC;
    ((wc_HSE_Context_t*)obj->devCtx)->hseContextValid = WC_HSE_RSA_CTX_NONE;
    return 0;
}
#endif /* WOLF_CRYPTO_CB_SETKEY */

static int wc_HSE_RsaSlotBytes(const RsaKey* key, uint8_t mu, int8_t ch,
    int reqPair, int expBits, int* nLenOut)
{
    wc_hseKeyInfo_t   ki;
    wc_hseKeyHandle_t handle;
    uint32_t          rsp;

    if (nLenOut != NULL && key->devCtx != NULL &&
        ((const wc_HSE_Context_t*)key->devCtx)->hseContextValid ==
        WC_HSE_RSA_CTX_FAILED) {
        return MISSING_KEY;
    }
    handle = WC_HSE_KEY_HANDLE(key->id[WC_HSE_ID_CATALOG],
        key->id[WC_HSE_ID_GROUP], key->id[WC_HSE_ID_SLOT]);
    if (key->devCtx != NULL) {
        handle = wc_hse_context_get_keyhandle(
            (const wc_HSE_Context_t*)key->devCtx);
    }
    XMEMSET(&ki, 0, sizeof(ki));
    rsp = wc_HSE_GetKeyInfo_ex(mu, ch, handle, &ki, key->heap);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return wc_HSE_MapRsp(rsp);
    }
    if ((reqPair != 0 && ki.keyType != WC_HSE_KEY_TYPE_RSA_PAIR) ||
        (ki.keyType != WC_HSE_KEY_TYPE_RSA_PAIR &&
         ki.keyType != WC_HSE_KEY_TYPE_RSA_PUB)) {
        return BAD_FUNC_ARG;
    }
    if (expBits > 0 && (int)ki.keyBitLen != expBits) {
        return WC_KEY_SIZE_E;
    }
    if (!WC_HSE_RSA_VALID_BITLEN(ki.keyBitLen)) {
        return BAD_FUNC_ARG;
    }
    if (nLenOut != NULL) {
        *nLenOut = (int)WC_HSE_RSA_BITS_TO_BYTES(ki.keyBitLen);
    }
    return 0;
}

#if defined(WC_S32_CRYPTOCB_RSA_VERIFY) || defined(WC_S32_CRYPTOCB_RSA_SIGN)
int wc_s32k3_rsa_cipher_op_ex(const wc_CryptoInfo* info, int8_t ch,
    uint8_t cipherDir)
{
    RsaKey*                key = info->pk.rsa.key;
    const byte*            in = info->pk.rsa.in;
    word32                 inLen = info->pk.rsa.inLen;
    byte*                  out = info->pk.rsa.out;
    word32*                outLen = info->pk.rsa.outLen;
    int                    pubDecRes = 0;
    wc_HSE_RsaArgs_t args;
    uint32_t               hseOutLen, rsp;
    int                    nLen = 0, ret;

    if (key == NULL || in == NULL || out == NULL || outLen == NULL ||
        (cipherDir == WC_HSE_CIPHER_DIR_DECRYPT && key->type == RSA_PUBLIC)) {
        return BAD_FUNC_ARG;
    }
    ret = wc_s32k3_rsa_ensure_ctx(key, 1);
    if (ret != 0) {
        return ret;
    }
    if (cipherDir == WC_HSE_CIPHER_DIR_DECRYPT) {
        nLen = mp_unsigned_bin_size(&key->n);
    }
    if (cipherDir == WC_HSE_CIPHER_DIR_DECRYPT && nLen <= 0) {
        ret = wc_HSE_RsaSlotBytes(key, key->id[WC_HSE_ID_MU], ch, 1, 0, &nLen);
    }
    if (ret != 0) {
        return ret;
    }
    if (cipherDir == WC_HSE_CIPHER_DIR_DECRYPT && inLen != (word32)nLen) {
        return BAD_FUNC_ARG;
    }
    /* Bounce CryptoCB output through the quarantined buffer so a late
     * completion after timeout cannot write into wolfCrypt's key->data. */
    hseOutLen = (uint32_t)(*outLen);
    XMEMSET(&args, 0, sizeof(args));
    args.input = in;
    args.inputLen = inLen;
    args.output = out;
    args.outputLen = &hseOutLen;
    args.pResult = NULL;
    if (cipherDir == WC_HSE_CIPHER_DIR_ENCRYPT) {
        args.pResult = &pubDecRes;
    }
    args.sign = 0;
    args.hashAlgo = 0U;
    args.dir = cipherDir;
    args.dmaMode = WC_HSE_RSA_MODE_BOUNCE;
    rsp = wc_HSE_RsaRun((const wc_HSE_Context_t*)key->devCtx,
        key->id[WC_HSE_ID_MU], ch, &args, key->heap);
    if (rsp != WC_HSE_SRV_RSP_OK) {
        return wc_HSE_MapRsp(rsp);
    }
    *outLen = (word32)hseOutLen;
    return 0;
}
#endif /* WC_S32_CRYPTOCB_RSA_VERIFY || WC_S32_CRYPTOCB_RSA_SIGN */

#if defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_RSA_PUBLIC_ONLY)
static int wc_s32k3_rsa_keygen_skip(RsaKey* key, int size, long e, int8_t ch)
{
    wc_hseKeyHandle_t handle;
    byte              eBytes[sizeof(unsigned long)];
    unsigned long     expVal = 0UL;
    uint32_t          rsp;
    int               failRet, eLen = 0, i;

    handle = wc_hse_context_get_keyhandle((wc_HSE_Context_t*)key->devCtx);
    failRet = wc_HSE_RsaSlotBytes(key, key->id[WC_HSE_ID_MU], ch, 1, size,
        NULL);
    if (failRet == 0) {
        rsp = wc_HSE_ExportRsaPub_Run(key->id[WC_HSE_ID_MU], ch, handle, key,
            NULL, key->heap);
        failRet = wc_HSE_MapRsp(rsp);
    }
    if (failRet == 0 && ((eLen = mp_unsigned_bin_size(&key->e)) <= 0 ||
        eLen > (int)sizeof(eBytes) ||
        mp_to_unsigned_bin(&key->e, eBytes) != MP_OKAY)) {
        failRet = BAD_FUNC_ARG;
    }
    for (i = 0; failRet == 0 && i < eLen; i++) {
        expVal = (expVal << WC_HSE_BITS_PER_BYTE) | (unsigned long)eBytes[i];
    }
    if (failRet == 0 && expVal != (unsigned long)e) { failRet = BAD_FUNC_ARG; }
    if (failRet != 0) {
        return wc_s32k3_rsa_fail(key, failRet, WC_HSE_SRV_RSP_OK, 0, 0U, 0);
    }
    key->type = RSA_PRIVATE;
    ((wc_HSE_Context_t*)key->devCtx)->hseContextValid = WC_HSE_RSA_CTX_NONE;
    return 0;
}

#ifdef WOLFSSL_S32K3_RSA_NATIVE_KEYGEN
static int wc_s32k3_rsa_keygen_native(RsaKey* key, int size, long e, int8_t ch)
{
    uint32_t attempts, rsp = WC_HSE_SRV_RSP_GENERAL_ERROR;

    for (attempts = 0U; attempts < (uint32_t)WC_HSE_RSA_KEYGEN_RETRIES;
         attempts++) {
        rsp = wc_HSE_GenerateRsaKeyPairPub_ex((wc_HSE_Context_t*)key->devCtx,
            key->id[WC_HSE_ID_MU], ch, (uint32_t)size, e,
            wc_HSE_IdGetFlags(key->id), key, key->heap);
        if (rsp == WC_HSE_SRV_RSP_OK) {
            ((wc_HSE_Context_t*)key->devCtx)->hseContextValid =
                WC_HSE_RSA_CTX_NONE;
            key->type = RSA_PRIVATE; return 0;
        }
        if (rsp != WC_HSE_SRV_RSP_GENERAL_ERROR) {
            return wc_s32k3_rsa_fail(key, wc_HSE_MapRsp(rsp), rsp, 0,
                key->id[WC_HSE_ID_MU], ch);
        }
        if (attempts + 1U < (uint32_t)WC_HSE_RSA_KEYGEN_RETRIES) {
#ifdef XYIELD
            WC_HSE_YIELD();
#else
            volatile uint32_t d;
            for (d = 0U; d < (uint32_t)WC_HSE_RSA_KEYGEN_RETRY_DELAY; d++) { }
#endif
        }
    }
    return wc_s32k3_rsa_fail(key, WC_HW_E, rsp, 0, key->id[WC_HSE_ID_MU], ch);
}
#else
static int wc_s32k3_rsa_keygen_sw(WC_RNG* rng, RsaKey* key, int size, long e)
{
#if defined(WC_NO_RNG) || !defined(WOLF_CRYPTO_CB_SETKEY)
    (void)rng; (void)key; (void)size; (void)e;
    return NOT_COMPILED_IN;
#else
    RsaKey* tmpKey;
    int     ret;

    if (rng == NULL) { return BAD_FUNC_ARG; }
    tmpKey = (RsaKey*)XMALLOC(sizeof(RsaKey), key->heap, DYNAMIC_TYPE_RSA);
    if (tmpKey == NULL) { return MEMORY_E; }
    XMEMSET(tmpKey, 0, sizeof(*tmpKey));
    ret = wc_InitRsaKey_ex(tmpKey, key->heap, INVALID_DEVID);
    if (ret == 0) { ret = wc_MakeRsaKey(tmpKey, size, e, rng); }
    if (ret == 0) {
        ret = wc_s32k3_rsa_setkey_ex(key, tmpKey, 1, 0, key->id[WC_HSE_ID_MU]);
    }
    wc_FreeRsaKey(tmpKey); wc_ForceZero(tmpKey, sizeof(*tmpKey));
    XFREE(tmpKey, key->heap, DYNAMIC_TYPE_RSA);
    return ret;
#endif /* WC_NO_RNG || !WOLF_CRYPTO_CB_SETKEY */
}
#endif /* WOLFSSL_S32K3_RSA_NATIVE_KEYGEN */
#endif /* WOLFSSL_KEY_GEN && !WOLFSSL_RSA_PUBLIC_ONLY */

#endif /* !NO_RSA && WOLFSSL_S32K3_RSA */
#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
