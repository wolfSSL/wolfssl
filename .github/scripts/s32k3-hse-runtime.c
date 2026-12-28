/* s32k3-hse-runtime.c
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

/* Host-compiled runtime test for the NXP S32K3 HSE-B port using a minimal
 * register-level mock HSE compiled against the public hal_nxp headers.
 * Exercises MU transport (IRQ and polling), provisioning, RNG, SHA-256,
 * AES-ECB/CBC/GCM, AES-CMAC (Fast/OnePass/Streaming), KeyStore, unregister
 * BUSY_E, and timeout quarantine end-to-end through wolfCrypt CryptoCB. */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_port.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/cmac.h>
#include <wolfssl/wolfcrypt/wc_keystore.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_provision.h>
#include <Cache_Ip.h>
#include <IntCtrl_Ip.h>

/* ============================================================================
 *  Static Low-4GB Allocator (keeps descriptors and DMA buffers in 32-bit range)
 * ==========================================================================*/
#define CI_ARENA_SZ     (2U * 1024U * 1024U)
#define CI_ALIGN_SZ     32U
#define CI_MAGIC_LIVE   0x53324B33UL
#define CI_MAGIC_FREE   0x46524545UL

typedef struct CiBlk {
    uint32_t      magic;
    uint32_t      size;
    struct CiBlk* next;
} CiBlk;

static uint8_t  g_arena[CI_ARENA_SZ] __attribute__((aligned(32)));
static CiBlk*   g_head = NULL;
static int      g_arenaInit = 0;

static void ci_alloc_init(void)
{
    if (!g_arenaInit) {
        g_head = (CiBlk*)(void*)g_arena;
        g_head->magic = CI_MAGIC_FREE;
        g_head->size  = CI_ARENA_SZ - CI_ALIGN_SZ;
        g_head->next  = NULL;
        g_arenaInit = 1;
    }
}

void* ci_hse_malloc(size_t n, void* heap, int type)
{
    CiBlk*   b;
    uint32_t need;

    (void)heap;
    (void)type;
    ci_alloc_init();
    if (n == 0U) {
        n = 1U;
    }
    need = (uint32_t)((n + (CI_ALIGN_SZ - 1U)) & ~(size_t)(CI_ALIGN_SZ - 1U));
    for (b = g_head; b != NULL; b = b->next) {
        if (b->magic == CI_MAGIC_FREE && b->size >= need) {
            if (b->size >= need + (2U * CI_ALIGN_SZ)) {
                CiBlk* split = (CiBlk*)(void*)((uint8_t*)b +
                                               CI_ALIGN_SZ + need);
                split->magic = CI_MAGIC_FREE;
                split->size  = b->size - need - CI_ALIGN_SZ;
                split->next  = b->next;
                b->size      = need;
                b->next      = split;
            }
            b->magic = CI_MAGIC_LIVE;
            return (uint8_t*)b + CI_ALIGN_SZ;
        }
    }
    return NULL;
}

void ci_hse_free(void* p, void* heap, int type)
{
    CiBlk* b;

    (void)heap;
    (void)type;
    if (p == NULL) {
        return;
    }
    b = (CiBlk*)(void*)((uint8_t*)p - CI_ALIGN_SZ);
    b->magic = CI_MAGIC_FREE;
    for (b = g_head; b != NULL; ) {
        if (b->magic == CI_MAGIC_FREE && b->next != NULL &&
            b->next->magic == CI_MAGIC_FREE) {
            b->size += CI_ALIGN_SZ + b->next->size;
            b->next = b->next->next;
        }
        else {
            b = b->next;
        }
    }
}

void* ci_hse_realloc(void* p, size_t n, void* heap, int type)
{
    void*  np;
    CiBlk* ob;
    size_t cp;

    if (p == NULL) {
        return ci_hse_malloc(n, heap, type);
    }
    ob = (CiBlk*)(void*)((uint8_t*)p - CI_ALIGN_SZ);
    np = ci_hse_malloc(n, heap, type);
    if (np != NULL) {
        cp = (ob->size < n) ? (size_t)ob->size : n;
        memcpy(np, p, cp);
        ci_hse_free(p, heap, type);
    }
    return np;
}

/* ============================================================================
 *  RTD Cache & Interrupt Stubs
 * ==========================================================================*/
static IntCtrl_Ip_IrqHandlerType g_irqHandler[2];

Std_ReturnType Cache_Ip_CleanByAddr(Cache_Ip_Type c, Cache_Ip_BusType b,
                                    boolean enInv, uint32 addr, uint32 len)
{
    (void)c;
    (void)b;
    (void)enInv;
    (void)addr;
    (void)len;
    return 0U;
}

Std_ReturnType Cache_Ip_InvalidateByAddr(Cache_Ip_Type c, Cache_Ip_BusType b,
                                         uint32 addr, uint32 len)
{
    (void)c;
    (void)b;
    (void)addr;
    (void)len;
    return 0U;
}

void IntCtrl_Ip_InstallHandler(IRQn_Type irq,
                               IntCtrl_Ip_IrqHandlerType handler,
                               IntCtrl_Ip_IrqHandlerType* oldHandler)
{
    int idx = (irq == HSE_MU1_RX_IRQn) ? 1 : 0;

    if (oldHandler != NULL) {
        *oldHandler = g_irqHandler[idx];
    }
    g_irqHandler[idx] = handler;
}

void IntCtrl_Ip_SetPriority(IRQn_Type irq, uint8 prio)
{
    (void)irq;
    (void)prio;
}

void IntCtrl_Ip_EnableIrq(IRQn_Type irq)
{
    (void)irq;
}

void IntCtrl_Ip_DisableIrq(IRQn_Type irq)
{
    (void)irq;
}

/* ============================================================================
 *  Minimal Register-Level Mock HSE Engine
 * ==========================================================================*/
#define MOCK_MAX_KEYS      32
#define MOCK_MAX_STREAMS   4
#define MOCK_MAX_SNAPS     32
#define MOCK_STREAM_MAGIC_SHA  0x53484132UL
#define MOCK_STREAM_MAGIC_CMAC 0x434D4143UL
#define MOCK_STREAM_MAGIC_GCM  0x47434D30UL

typedef struct {
    int            used;
    hseKeyHandle_t handle;
    hseKeyInfo_t   info;
    uint8_t        data[32];
    uint32_t       len;
} MockKey;

typedef struct {
    uint32_t  magic;
    wc_Sha256 sha;
    Cmac      cmac;
    Aes       aes;
    uint8_t   iv[16];
    uint32_t  ivLen;
    uint8_t   aad[512];
    uint32_t  aadLen;
    uint8_t   msg[2048];
    uint32_t  msgLen;
    uint8_t   cipherDir;
} MockStream;

typedef struct {
    uint32_t fsr;
    uint32_t tcr;
    uint32_t tsr;
    uint32_t rcr;
    uint32_t rsr;
    uint32_t tr[4];
    uint32_t rr[4];
    int      activated;
    int      holdCh;
    uint32_t holdRsp;
} MockMu;

static MockMu     g_mu[2];
static MockKey    g_keys[MOCK_MAX_KEYS];
static MockStream g_streams[2][MOCK_MAX_STREAMS];
static MockStream g_snaps[MOCK_MAX_SNAPS];
static uint32_t   g_snapNext = 0U;
static hseAttrMUConfig_t g_muAttr;

static int        g_rngBusyLeft = 0;
static int        g_failNextExport = 0;
static int        g_holdNextSend = 0;
static int        g_heldMu = -1;
static int        g_heldCh = -1;
static uint32_t   g_rngSeedCnt = 1U;

/* Counters proving real HSE dispatch (not SW fallback). */
static uint32_t   g_cntRng = 0U;
static uint32_t   g_cntHash = 0U;
static uint32_t   g_cntSym = 0U;
static uint32_t   g_cntAead = 0U;
static uint32_t   g_cntMac = 0U;
static uint32_t   g_cntFastCmac = 0U;
static uint32_t   g_cntImport = 0U;
static uint32_t   g_cntErase = 0U;
static uint32_t   g_cntGetInfo = 0U;
static uint32_t   g_cntFmtCat = 0U;

static void* host_to_ptr(HOST_ADDR a)
{
    return (void*)(uintptr_t)a;
}

static MockKey* mock_find_key(hseKeyHandle_t h)
{
    int i;

    for (i = 0; i < MOCK_MAX_KEYS; i++) {
        if (g_keys[i].used && g_keys[i].handle == h) {
            return &g_keys[i];
        }
    }
    return NULL;
}

static void mock_reset_all(void)
{
    int m;

    memset(g_mu, 0, sizeof(g_mu));
    memset(g_keys, 0, sizeof(g_keys));
    memset(g_streams, 0, sizeof(g_streams));
    memset(g_snaps, 0, sizeof(g_snaps));
    g_snapNext = 0U;
    memset(&g_muAttr, 0, sizeof(g_muAttr));
    for (m = 0; m < 2; m++) {
        g_mu[m].fsr = ((uint32_t)(HSE_STATUS_INIT_OK |
                                  HSE_STATUS_RNG_INIT_OK)) << 16U;
        g_mu[m].tsr = 0x0FU;
        g_mu[m].holdCh = -1;
    }
    g_mu[0].activated = 1;
    g_muAttr.muInstances[0].muConfig = HSE_MU_ACTIVATED;
    g_rngBusyLeft = 0;
    g_failNextExport = 0;
    g_holdNextSend = 0;
    g_heldMu = -1;
    g_heldCh = -1;
}

static void mock_install_rom_key0(const uint8_t* key, uint32_t keyLen)
{
    MockKey* k = &g_keys[MOCK_MAX_KEYS - 1];

    k->used = 1;
    k->handle = 0x00000000UL;
    memset(&k->info, 0, sizeof(k->info));
    k->info.keyType = HSE_KEY_TYPE_AES;
    k->info.keyBitLen = (uint16_t)(keyLen * 8U);
    k->info.keyFlags = HSE_KF_USAGE_ENCRYPT | HSE_KF_USAGE_DECRYPT;
    memcpy(k->data, key, keyLen);
    k->len = keyLen;
}

static uint32_t mock_exec_hash(uint8_t mu, hseHashSrv_t* r)
{
    MockStream* st;
    wc_Sha256   tmp;
    uint8_t     dig[WC_SHA256_DIGEST_SIZE];
    uint32_t*   pLen;

    g_cntHash++;
    if (r->accessMode == HSE_ACCESS_MODE_ONE_PASS) {
        if (r->hashAlgo != HSE_HASH_ALGO_SHA2_256) {
            return HSE_SRV_RSP_NOT_SUPPORTED;
        }
        wc_InitSha256_ex(&tmp, NULL, INVALID_DEVID);
        if (r->inputLength > 0U) {
            wc_Sha256Update(&tmp, (const byte*)host_to_ptr(r->pInput),
                            r->inputLength);
        }
        wc_Sha256Final(&tmp, dig);
        wc_Sha256Free(&tmp);
        pLen = (uint32_t*)host_to_ptr(r->pHashLength);
        if (pLen != NULL) {
            *pLen = WC_SHA256_DIGEST_SIZE;
        }
        memcpy(host_to_ptr(r->pHash), dig, WC_SHA256_DIGEST_SIZE);
        return HSE_SRV_RSP_OK;
    }
    if (r->streamId >= MOCK_MAX_STREAMS) {
        return HSE_SRV_RSP_INVALID_PARAM;
    }
    st = &g_streams[mu][r->streamId];
    if (r->accessMode == HSE_ACCESS_MODE_START) {
        if (r->hashAlgo != HSE_HASH_ALGO_SHA2_256) {
            return HSE_SRV_RSP_NOT_SUPPORTED;
        }
        memset(st, 0, sizeof(*st));
        st->magic = MOCK_STREAM_MAGIC_SHA;
        wc_InitSha256_ex(&st->sha, NULL, INVALID_DEVID);
        if (r->inputLength > 0U) {
            wc_Sha256Update(&st->sha, (const byte*)host_to_ptr(r->pInput),
                            r->inputLength);
        }
        return HSE_SRV_RSP_OK;
    }
    if (r->accessMode == HSE_ACCESS_MODE_UPDATE) {
        if (st->magic != MOCK_STREAM_MAGIC_SHA) {
            return HSE_SRV_RSP_INVALID_PARAM;
        }
        if (r->inputLength > 0U) {
            wc_Sha256Update(&st->sha, (const byte*)host_to_ptr(r->pInput),
                            r->inputLength);
        }
        return HSE_SRV_RSP_OK;
    }
    if (r->accessMode == HSE_ACCESS_MODE_FINISH) {
        if (st->magic != MOCK_STREAM_MAGIC_SHA) {
            return HSE_SRV_RSP_INVALID_PARAM;
        }
        if (r->inputLength > 0U) {
            wc_Sha256Update(&st->sha, (const byte*)host_to_ptr(r->pInput),
                            r->inputLength);
        }
        wc_Sha256Final(&st->sha, dig);
        wc_Sha256Free(&st->sha);
        st->magic = 0U;
        pLen = (uint32_t*)host_to_ptr(r->pHashLength);
        if (pLen != NULL) {
            *pLen = WC_SHA256_DIGEST_SIZE;
        }
        memcpy(host_to_ptr(r->pHash), dig, WC_SHA256_DIGEST_SIZE);
        return HSE_SRV_RSP_OK;
    }
    return HSE_SRV_RSP_INVALID_PARAM;
}

static uint32_t mock_exec_sym(hseSymCipherSrv_t* r)
{
    MockKey* k;
    Aes      aes;
    const uint8_t* in;
    uint8_t* out;
    const uint8_t* iv;
    int      dir;
    uint32_t i;

    g_cntSym++;
    k = mock_find_key(r->keyHandle);
    if (k == NULL) {
        return HSE_SRV_RSP_KEY_EMPTY;
    }
    in  = (const uint8_t*)host_to_ptr(r->pInput);
    out = (uint8_t*)host_to_ptr(r->pOutput);
    iv  = (r->pIV != 0U) ? (const uint8_t*)host_to_ptr(r->pIV) : NULL;
    dir = (r->cipherDir == HSE_CIPHER_DIR_ENCRYPT) ?
          AES_ENCRYPTION : AES_DECRYPTION;
    wc_AesInit(&aes, NULL, INVALID_DEVID);
    wc_AesSetKey(&aes, k->data, k->len, iv, dir);
    if (r->cipherBlockMode == HSE_CIPHER_BLOCK_MODE_CBC) {
        if (dir == AES_ENCRYPTION) {
            wc_AesCbcEncrypt(&aes, out, in, r->inputLength);
        }
        else {
            wc_AesCbcDecrypt(&aes, out, in, r->inputLength);
        }
    }
    else if (r->cipherBlockMode == HSE_CIPHER_BLOCK_MODE_ECB) {
        for (i = 0U; i < r->inputLength; i += 16U) {
            int er;
            if (dir == AES_ENCRYPTION) {
                er = wc_AesEncryptDirect(&aes, out + i, in + i);
            }
            else {
                er = wc_AesDecryptDirect(&aes, out + i, in + i);
            }
            if (er != 0) {
                wc_AesFree(&aes);
                return HSE_SRV_RSP_GENERAL_ERROR;
            }
        }
    }
    else {
        wc_AesFree(&aes);
        return HSE_SRV_RSP_NOT_SUPPORTED;
    }
    wc_AesFree(&aes);
    return HSE_SRV_RSP_OK;
}

static uint32_t mock_exec_aead(uint8_t mu, hseAeadSrv_t* r)
{
    MockKey* k;
    Aes      aes;
    MockStream* st;
    int      ret;

    g_cntAead++;
    if (r->accessMode == HSE_ACCESS_MODE_ONE_PASS) {
        k = mock_find_key(r->keyHandle);
        if (k == NULL) {
            return HSE_SRV_RSP_KEY_EMPTY;
        }
        wc_AesInit(&aes, NULL, INVALID_DEVID);
        wc_AesGcmSetKey(&aes, k->data, k->len);
        if (r->cipherDir == HSE_CIPHER_DIR_ENCRYPT) {
            ret = wc_AesGcmEncrypt(&aes, (byte*)host_to_ptr(r->pOutput),
                                   (const byte*)host_to_ptr(r->pInput),
                                   r->inputLength,
                                   (const byte*)host_to_ptr(r->pIV),
                                   r->ivLength,
                                   (byte*)host_to_ptr(r->pTag),
                                   r->tagLength,
                                   (const byte*)host_to_ptr(r->pAAD),
                                   r->aadLength);
        }
        else {
            ret = wc_AesGcmDecrypt(&aes, (byte*)host_to_ptr(r->pOutput),
                                   (const byte*)host_to_ptr(r->pInput),
                                   r->inputLength,
                                   (const byte*)host_to_ptr(r->pIV),
                                   r->ivLength,
                                   (const byte*)host_to_ptr(r->pTag),
                                   r->tagLength,
                                   (const byte*)host_to_ptr(r->pAAD),
                                   r->aadLength);
        }
        wc_AesFree(&aes);
        return (ret == 0) ? HSE_SRV_RSP_OK : HSE_SRV_RSP_VERIFY_FAILED;
    }
    if (r->streamId >= MOCK_MAX_STREAMS) {
        return HSE_SRV_RSP_INVALID_PARAM;
    }
    st = &g_streams[mu][r->streamId];
    if (r->accessMode == HSE_ACCESS_MODE_START) {
        k = mock_find_key(r->keyHandle);
        if (k == NULL) {
            return HSE_SRV_RSP_KEY_EMPTY;
        }
        memset(st, 0, sizeof(*st));
        st->magic = MOCK_STREAM_MAGIC_GCM;
        st->cipherDir = r->cipherDir;
        wc_AesInit(&st->aes, NULL, INVALID_DEVID);
        wc_AesGcmSetKey(&st->aes, k->data, k->len);
        st->ivLen = r->ivLength;
        if (r->ivLength > 0U && r->ivLength <= sizeof(st->iv)) {
            memcpy(st->iv, host_to_ptr(r->pIV), r->ivLength);
        }
        if (r->aadLength > 0U && r->aadLength <= sizeof(st->aad)) {
            memcpy(st->aad, host_to_ptr(r->pAAD), r->aadLength);
            st->aadLen = r->aadLength;
        }
        return HSE_SRV_RSP_OK;
    }
    if (st->magic != MOCK_STREAM_MAGIC_GCM) {
        return HSE_SRV_RSP_INVALID_PARAM;
    }
    if (r->accessMode == HSE_ACCESS_MODE_UPDATE) {
        if (r->inputLength > 0U) {
            if (st->msgLen + r->inputLength > sizeof(st->msg)) {
                return HSE_SRV_RSP_INVALID_PARAM;
            }
            memcpy(st->msg + st->msgLen, host_to_ptr(r->pInput),
                   r->inputLength);
            st->msgLen += r->inputLength;
        }
        return HSE_SRV_RSP_OK;
    }
    if (r->accessMode == HSE_ACCESS_MODE_FINISH) {
        uint8_t fullOut[2048];
        uint32_t prevLen = st->msgLen;

        if (r->inputLength > 0U) {
            if (st->msgLen + r->inputLength > sizeof(st->msg)) {
                return HSE_SRV_RSP_INVALID_PARAM;
            }
            memcpy(st->msg + st->msgLen, host_to_ptr(r->pInput),
                   r->inputLength);
            st->msgLen += r->inputLength;
        }
        if (st->cipherDir == HSE_CIPHER_DIR_ENCRYPT) {
            ret = wc_AesGcmEncrypt(&st->aes, fullOut, st->msg, st->msgLen,
                                   st->iv, st->ivLen,
                                   (byte*)host_to_ptr(r->pTag), r->tagLength,
                                   st->aad, st->aadLen);
        }
        else {
            ret = wc_AesGcmDecrypt(&st->aes, fullOut, st->msg, st->msgLen,
                                   st->iv, st->ivLen,
                                   (const byte*)host_to_ptr(r->pTag),
                                   r->tagLength, st->aad, st->aadLen);
        }
        if (ret == 0 && r->inputLength > 0U && r->pOutput != 0U) {
            memcpy(host_to_ptr(r->pOutput), fullOut + prevLen, r->inputLength);
        }
        wc_AesFree(&st->aes);
        st->magic = 0U;
        return (ret == 0) ? HSE_SRV_RSP_OK : HSE_SRV_RSP_VERIFY_FAILED;
    }
    return HSE_SRV_RSP_INVALID_PARAM;
}

static uint32_t mock_exec_mac(uint8_t mu, hseMacSrv_t* r)
{
    MockKey*    k;
    MockStream* st;
    Cmac        tmp;
    byte        tag[16];
    word32      tagSz = 16U;
    uint32_t*   pTagLen;
    uint32_t    wantLen;

    g_cntMac++;
    if (r->accessMode == HSE_ACCESS_MODE_ONE_PASS) {
        k = mock_find_key(r->keyHandle);
        if (k == NULL) {
            return HSE_SRV_RSP_KEY_EMPTY;
        }
        pTagLen = (uint32_t*)host_to_ptr(r->pTagLength);
        wantLen = (pTagLen != NULL) ? *pTagLen : 16U;
        wc_InitCmac_ex(&tmp, k->data, k->len, WC_CMAC_AES, NULL, NULL,
                       INVALID_DEVID);
        if (r->inputLength > 0U) {
            wc_CmacUpdate(&tmp, (const byte*)host_to_ptr(r->pInput),
                          r->inputLength);
        }
        wc_CmacFinal(&tmp, tag, &tagSz);
        if (pTagLen != NULL) {
            *pTagLen = wantLen;
        }
        memcpy(host_to_ptr(r->pTag), tag, wantLen);
        return HSE_SRV_RSP_OK;
    }
    if (r->streamId >= MOCK_MAX_STREAMS) {
        return HSE_SRV_RSP_INVALID_PARAM;
    }
    st = &g_streams[mu][r->streamId];
    if (r->accessMode == HSE_ACCESS_MODE_START) {
        k = mock_find_key(r->keyHandle);
        if (k == NULL) {
            return HSE_SRV_RSP_KEY_EMPTY;
        }
        memset(st, 0, sizeof(*st));
        st->magic = MOCK_STREAM_MAGIC_CMAC;
        wc_InitCmac_ex(&st->cmac, k->data, k->len, WC_CMAC_AES, NULL, NULL,
                       INVALID_DEVID);
        return HSE_SRV_RSP_OK;
    }
    if (st->magic != MOCK_STREAM_MAGIC_CMAC) {
        return HSE_SRV_RSP_INVALID_PARAM;
    }
    if (r->accessMode == HSE_ACCESS_MODE_UPDATE) {
        if (r->inputLength > 0U) {
            wc_CmacUpdate(&st->cmac, (const byte*)host_to_ptr(r->pInput),
                          r->inputLength);
        }
        return HSE_SRV_RSP_OK;
    }
    if (r->accessMode == HSE_ACCESS_MODE_FINISH) {
        pTagLen = (uint32_t*)host_to_ptr(r->pTagLength);
        wantLen = (pTagLen != NULL) ? *pTagLen : 16U;
        if (r->inputLength > 0U) {
            wc_CmacUpdate(&st->cmac, (const byte*)host_to_ptr(r->pInput),
                          r->inputLength);
        }
        wc_CmacFinal(&st->cmac, tag, &tagSz);
        st->magic = 0U;
        if (pTagLen != NULL) {
            *pTagLen = wantLen;
        }
        memcpy(host_to_ptr(r->pTag), tag, wantLen);
        return HSE_SRV_RSP_OK;
    }
    return HSE_SRV_RSP_INVALID_PARAM;
}

#ifdef HSE_SPT_FAST_CMAC
static uint32_t mock_exec_fast_cmac(hseFastCMACSrv_t* r)
{
    MockKey* k;
    Cmac     tmp;
    byte     tag[16];
    word32   tagSz = 16U;
    uint32_t inBytes = r->inputBitLength / 8U;
    uint32_t tagBytes = (uint32_t)r->tagBitLength / 8U;

    g_cntFastCmac++;
    k = mock_find_key(r->keyHandle);
    if (k == NULL) {
        return HSE_SRV_RSP_KEY_EMPTY;
    }
    wc_InitCmac_ex(&tmp, k->data, k->len, WC_CMAC_AES, NULL, NULL,
                   INVALID_DEVID);
    if (inBytes > 0U) {
        wc_CmacUpdate(&tmp, (const byte*)host_to_ptr(r->pInput), inBytes);
    }
    wc_CmacFinal(&tmp, tag, &tagSz);
    memcpy(host_to_ptr(r->pTag), tag, tagBytes);
    return HSE_SRV_RSP_OK;
}
#endif

static uint32_t mock_exec_stream_ctx(uint8_t mu,
                                     hseImportExportStreamCtxSrv_t* r)
{
    MockStream* st;
    uint8_t*    buf;
    uint32_t    hdr[2];

    if (r->streamId >= MOCK_MAX_STREAMS) {
        return HSE_SRV_RSP_INVALID_PARAM;
    }
    st  = &g_streams[mu][r->streamId];
    buf = (uint8_t*)host_to_ptr(r->pStreamContext);
    if (r->operation == HSE_EXPORT_STREAMING_CONTEXT) {
        uint32_t idx;

        if (g_failNextExport) {
            g_failNextExport = 0;
            return HSE_SRV_RSP_GENERAL_ERROR;
        }
        if (st->magic != MOCK_STREAM_MAGIC_SHA &&
            st->magic != MOCK_STREAM_MAGIC_CMAC) {
            return HSE_SRV_RSP_INVALID_PARAM;
        }
        idx = g_snapNext % MOCK_MAX_SNAPS;
        g_snapNext++;
        g_snaps[idx] = *st;
        hdr[0] = st->magic;
        hdr[1] = idx;
        memcpy(buf, hdr, sizeof(hdr));
        return HSE_SRV_RSP_OK;
    }
    if (r->operation == HSE_IMPORT_STREAMING_CONTEXT) {
        memcpy(hdr, buf, sizeof(hdr));
        if ((hdr[0] != MOCK_STREAM_MAGIC_SHA &&
             hdr[0] != MOCK_STREAM_MAGIC_CMAC) ||
            hdr[1] >= MOCK_MAX_SNAPS ||
            g_snaps[hdr[1]].magic != hdr[0]) {
            return HSE_SRV_RSP_INVALID_PARAM;
        }
        *st = g_snaps[hdr[1]];
        return HSE_SRV_RSP_OK;
    }
    return HSE_SRV_RSP_INVALID_PARAM;
}

static uint32_t mock_exec_import(hseImportKeySrv_t* r)
{
    hseKeyInfo_t* ki;
    MockKey*      slot;
    int           i;

    g_cntImport++;
    ki = (hseKeyInfo_t*)host_to_ptr(r->pKeyInfo);
    if (ki == NULL || r->pKey[2] == 0U || r->keyLen[2] > 32U) {
        return HSE_SRV_RSP_INVALID_PARAM;
    }
    slot = mock_find_key(r->targetKeyHandle);
    if (slot == NULL) {
        for (i = 0; i < MOCK_MAX_KEYS - 1; i++) {
            if (!g_keys[i].used) {
                slot = &g_keys[i];
                break;
            }
        }
    }
    if (slot == NULL) {
        return HSE_SRV_RSP_NOT_ENOUGH_SPACE;
    }
    slot->used   = 1;
    slot->handle = r->targetKeyHandle;
    slot->info   = *ki;
    slot->len    = r->keyLen[2];
    memcpy(slot->data, host_to_ptr(r->pKey[2]), slot->len);
    return HSE_SRV_RSP_OK;
}

static uint32_t mock_dispatch_srv(uint8_t mu, hseSrvDescriptor_t* d)
{
    switch (d->srvId) {
        case HSE_SRV_ID_GET_RANDOM_NUM: {
            uint8_t* out;
            uint32_t i;

            g_cntRng++;
            if (g_rngBusyLeft > 0) {
                g_rngBusyLeft--;
                return HSE_SRV_RSP_RNG_INIT_IN_PROGRESS;
            }
            out = (uint8_t*)host_to_ptr(d->hseSrv.getRandomNumReq.pRandomNum);
            for (i = 0U; i < d->hseSrv.getRandomNumReq.randomNumLength; i++) {
                g_rngSeedCnt = (g_rngSeedCnt * 1103515245U) + 12345U;
                out[i] = (uint8_t)((g_rngSeedCnt >> 16U) & 0xFFU);
            }
            return HSE_SRV_RSP_OK;
        }
        case HSE_SRV_ID_HASH:
            return mock_exec_hash(mu, &d->hseSrv.hashReq);
        case HSE_SRV_ID_SYM_CIPHER:
            return mock_exec_sym(&d->hseSrv.symCipherReq);
        case HSE_SRV_ID_AEAD:
            return mock_exec_aead(mu, &d->hseSrv.aeadReq);
        case HSE_SRV_ID_MAC:
            return mock_exec_mac(mu, &d->hseSrv.macReq);
#ifdef HSE_SPT_FAST_CMAC
        case HSE_SRV_ID_FAST_CMAC:
            return mock_exec_fast_cmac(&d->hseSrv.fastCmacReq);
#endif
        case HSE_SRV_ID_IMPORT_EXPORT_STREAM_CTX:
            return mock_exec_stream_ctx(mu, &d->hseSrv.importExportStreamCtx);
        case HSE_SRV_ID_IMPORT_KEY:
            return mock_exec_import(&d->hseSrv.importKeyReq);
        case HSE_SRV_ID_GET_KEY_INFO: {
            MockKey* k = mock_find_key(d->hseSrv.getKeyInfoReq.keyHandle);

            g_cntGetInfo++;
            if (k == NULL) {
                return HSE_SRV_RSP_KEY_EMPTY;
            }
            memcpy(host_to_ptr(d->hseSrv.getKeyInfoReq.pKeyInfo),
                   &k->info, sizeof(hseKeyInfo_t));
            return HSE_SRV_RSP_OK;
        }
        case HSE_SRV_ID_ERASE_KEY: {
            MockKey* k = mock_find_key(d->hseSrv.eraseKeyReq.keyHandle);

            g_cntErase++;
            if (k == NULL) {
                return HSE_SRV_RSP_KEY_EMPTY;
            }
            memset(k, 0, sizeof(*k));
            return HSE_SRV_RSP_OK;
        }
        case HSE_SRV_ID_FORMAT_KEY_CATALOGS:
            g_cntFmtCat++;
            return HSE_SRV_RSP_OK;
        case HSE_SRV_ID_GET_ATTR:
            if (d->hseSrv.getAttrReq.attrId == HSE_MU_CONFIG_ATTR_ID) {
                memcpy(host_to_ptr(d->hseSrv.getAttrReq.pAttr),
                       &g_muAttr, sizeof(g_muAttr));
                return HSE_SRV_RSP_OK;
            }
            return HSE_SRV_RSP_NOT_SUPPORTED;
        case HSE_SRV_ID_SET_ATTR:
            if (d->hseSrv.setAttrReq.attrId == HSE_MU_CONFIG_ATTR_ID) {
                memcpy(&g_muAttr, host_to_ptr(d->hseSrv.setAttrReq.pAttr),
                       sizeof(g_muAttr));
                if (g_muAttr.muInstances[1].muConfig == HSE_MU_ACTIVATED) {
                    g_mu[1].activated = 1;
                }
                return HSE_SRV_RSP_OK;
            }
            return HSE_SRV_RSP_NOT_SUPPORTED;
        default:
            return HSE_SRV_RSP_NOT_SUPPORTED;
    }
}

static int addr_to_mu(uint32_t addr, uint32_t* offOut)
{
    if (addr >= IP_MU_0__MUB_BASE && addr < IP_MU_0__MUB_BASE + 0x400U) {
        *offOut = addr - IP_MU_0__MUB_BASE;
        return 0;
    }
    if (addr >= IP_MU_1__MUB_BASE && addr < IP_MU_1__MUB_BASE + 0x400U) {
        *offOut = addr - IP_MU_1__MUB_BASE;
        return 1;
    }
    return -1;
}

static void mock_complete_ch(int muIdx, int ch, uint32_t rsp)
{
    g_mu[muIdx].rr[ch] = rsp;
    g_mu[muIdx].rsr |= (1UL << (uint32_t)ch);
    g_mu[muIdx].tsr |= (1UL << (uint32_t)ch);
    if ((g_mu[muIdx].rcr & (1UL << (uint32_t)ch)) != 0U &&
        g_irqHandler[muIdx] != NULL) {
        g_irqHandler[muIdx]();
    }
}

uint32_t ci_hse_mu_read32(uint32_t addr)
{
    uint32_t off = 0U;
    int      mu = addr_to_mu(addr, &off);

    if (mu < 0) {
        return 0U;
    }
    if (off == WC_MU_FSR_OFFSET) {
        return g_mu[mu].fsr;
    }
    if (off == WC_MU_TSR_OFFSET) {
        return g_mu[mu].tsr;
    }
    if (off == WC_MU_RSR_OFFSET) {
        return g_mu[mu].rsr;
    }
    if (off == WC_MU_TCR_OFFSET) {
        return g_mu[mu].tcr;
    }
    if (off == WC_MU_RCR_OFFSET) {
        return g_mu[mu].rcr;
    }
    if (off >= WC_MU_RR_OFFSET && off < WC_MU_RR_OFFSET + 16U) {
        int ch = (int)((off - WC_MU_RR_OFFSET) / 4U);
        g_mu[mu].rsr &= ~(1UL << (uint32_t)ch);
        return g_mu[mu].rr[ch];
    }
    return 0U;
}

void ci_hse_mu_write32(uint32_t addr, uint32_t val)
{
    uint32_t off = 0U;
    int      mu = addr_to_mu(addr, &off);

    if (mu < 0) {
        return;
    }
    if (off == WC_MU_TCR_OFFSET) {
        g_mu[mu].tcr = val;
    }
    else if (off == WC_MU_RCR_OFFSET) {
        g_mu[mu].rcr = val;
    }
    else if (off >= WC_MU_TR_OFFSET && off < WC_MU_TR_OFFSET + 16U) {
        int ch = (int)((off - WC_MU_TR_OFFSET) / 4U);
        hseSrvDescriptor_t* d = (hseSrvDescriptor_t*)(uintptr_t)val;
        uint32_t rsp;

        g_mu[mu].tr[ch] = val;
        g_mu[mu].tsr &= ~(1UL << (uint32_t)ch);
        if (!g_mu[mu].activated) {
            mock_complete_ch(mu, ch, HSE_SRV_RSP_GENERAL_ERROR);
            return;
        }
        rsp = mock_dispatch_srv((uint8_t)mu, d);
        if (g_holdNextSend) {
            g_holdNextSend = 0;
            g_mu[mu].holdCh = ch;
            g_mu[mu].holdRsp = rsp;
            g_heldMu = mu;
            g_heldCh = ch;
            return;
        }
        mock_complete_ch(mu, ch, rsp);
    }
}

/* ============================================================================
 *  Test Assertions & Helpers
 * ==========================================================================*/
static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_failures++; \
    } \
} while (0)

static void make_id(byte id[WC_HSE_ID_MIN_LEN], byte cat, byte grp, byte slot,
                    byte mu, word16 flags, byte ctrl)
{
    id[WC_HSE_ID_CATALOG] = cat;
    id[WC_HSE_ID_GROUP]   = grp;
    id[WC_HSE_ID_SLOT]    = slot;
    id[WC_HSE_ID_MU]      = mu;
    wc_HSE_IdSetFlags(id, flags);
    id[WC_HSE_ID_CTRL]    = ctrl;
}

static const wc_hseKeyGroupCfgEntry_t g_nvmCat[] = {
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_CUST, WC_HSE_KEY_TYPE_AES,
      4U, WC_HSE_KEY256_BITS, { 0U, 0U } },
    { 0U, 0U, 0U, 0U, 0U, { 0U, 0U } }
};

static const wc_hseKeyGroupCfgEntry_t g_ramCat[] = {
    { WC_HSE_ALL_MU_MASK, WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_AES,
      8U, WC_HSE_KEY256_BITS, { 0U, 0U } },
    { 0U, 0U, 0U, 0U, 0U, { 0U, 0U } }
};

static void test_provisioning_and_unregister(void)
{
    wc_Sha256 sha;
    int ret;

    CHECK(wc_HSE_TransportInit() == 0, "TransportInit");
    CHECK(wc_HSE_FormatKeyCatalogs(g_nvmCat, g_ramCat) == WC_HSE_SRV_RSP_OK,
          "FormatKeyCatalogs");
    CHECK(g_cntFmtCat > 0U, "FormatKeyCatalogs hit mock HSE");
    CHECK(wc_HSE_MuInit(1U) == WC_HSE_SRV_RSP_OK, "MuInit(1)");
    CHECK(g_mu[1].activated == 1, "MU1 activated");

    CHECK(wc_S32K3_CryptoCb_RegisterDevice(WOLFSSL_S32_DEVID) == 0,
          "RegisterDevice");

    ret = wc_InitSha256_ex(&sha, NULL, WOLFSSL_S32_DEVID);
    CHECK(ret == 0, "InitSha256 for unregister test");
    {
        byte blk[64];
        memset(blk, 0x42, sizeof(blk));
        CHECK(wc_Sha256Update(&sha, blk, sizeof(blk)) == 0,
              "Sha256Update creates live HSE context");
    }
    CHECK(wc_CryptoCb_UnRegisterDeviceEx(WOLFSSL_S32_DEVID) == BUSY_E,
          "UnRegister while SHA live must return BUSY_E");
    wc_Sha256Free(&sha);
    CHECK(wc_CryptoCb_UnRegisterDeviceEx(WOLFSSL_S32_DEVID) == 0,
          "UnRegister after SHA free must succeed");
    CHECK(wc_S32K3_CryptoCb_RegisterDevice(WOLFSSL_S32_DEVID) == 0,
          "Re-register device");
}

static void test_rng(void)
{
    WC_RNG rng;
    byte   b1[64];
    byte   b2[64];
    uint32_t before = g_cntRng;

    CHECK(wc_InitRng_ex(&rng, NULL, WOLFSSL_S32_DEVID) == 0, "InitRng");
    CHECK(wc_RNG_GenerateBlock(&rng, b1, sizeof(b1)) == 0, "RNG block 1");
    g_rngBusyLeft = 2;
    CHECK(wc_RNG_GenerateBlock(&rng, b2, sizeof(b2)) == 0,
          "RNG busy-retry succeeds");
    CHECK(memcmp(b1, b2, sizeof(b1)) != 0, "RNG outputs differ");
    wc_FreeRng(&rng);

    CHECK(wc_InitRng_ex(&rng, NULL, WOLFSSL_S32K3_DEVID_RNG_DRG3_MU1) == 0,
          "InitRng MU1 DRG3");
    CHECK(wc_RNG_GenerateBlock(&rng, b1, 32U) == 0, "RNG MU1 DRG3 block");
    wc_FreeRng(&rng);
    CHECK(g_cntRng > before + 2U, "RNG hit mock HSE");
}

static void test_sha256(void)
{
    static const byte abcDigest[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,
        0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,
        0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    wc_Sha256 hse, copy, sw;
    byte      big[4200];
    byte      d1[32], d2[32], dSw[32];
    uint32_t  i;
    uint32_t  before = g_cntHash;

    for (i = 0U; i < sizeof(big); i++) {
        big[i] = (byte)((i * 37U + 11U) & 0xFFU);
    }

    CHECK(wc_InitSha256_ex(&hse, NULL, WOLFSSL_S32_DEVID) == 0, "SHA init");
    CHECK(wc_Sha256Update(&hse, (const byte*)"abc", 3U) == 0, "SHA abc upd");
    CHECK(wc_Sha256Final(&hse, d1) == 0, "SHA abc fin");
    CHECK(memcmp(d1, abcDigest, 32U) == 0, "SHA abc NIST match");
    wc_Sha256Free(&hse);

    /* Multi-chunk streaming + mid-stream wc_Sha256Copy + MU1 child devId. */
    CHECK(wc_InitSha256_ex(&hse, NULL, WOLFSSL_S32K3_DEVID_SHA_MU1) == 0,
          "SHA MU1 init");
    CHECK(wc_InitSha256_ex(&copy, NULL, INVALID_DEVID) == 0, "SHA copy init");
    CHECK(wc_InitSha256_ex(&sw, NULL, INVALID_DEVID) == 0, "SHA SW init");
    CHECK(wc_Sha256Update(&hse, big, 2500U) == 0, "SHA chunk 1");
    CHECK(wc_Sha256Update(&sw, big, 2500U) == 0, "SHA SW chunk 1");
    CHECK(wc_Sha256Copy(&hse, &copy) == 0, "SHA copy mid-stream");
    CHECK(wc_Sha256Update(&hse, big + 2500U, sizeof(big) - 2500U) == 0,
          "SHA chunk 2");
    CHECK(wc_Sha256Update(&copy, big + 2500U, sizeof(big) - 2500U) == 0,
          "SHA copy chunk 2");
    CHECK(wc_Sha256Update(&sw, big + 2500U, sizeof(big) - 2500U) == 0,
          "SHA SW chunk 2");
    CHECK(wc_Sha256Final(&hse, d1) == 0, "SHA final");
    CHECK(wc_Sha256Final(&copy, d2) == 0, "SHA copy final");
    CHECK(wc_Sha256Final(&sw, dSw) == 0, "SHA SW final");
    CHECK(memcmp(d1, dSw, 32U) == 0, "SHA MU1 streaming matches SW");
    CHECK(memcmp(d2, dSw, 32U) == 0, "SHA copied context matches SW");

    /* C27 regression: copy with HASH_KEEP len == 0 must not fail MEMORY_E. */
#ifdef WOLFSSL_HASH_KEEP
    hse.msg = d1;
    hse.len = 0U;
    hse.used = 0U;
    CHECK(wc_Sha256Copy(&hse, &copy) == 0, "SHA copy len==0 succeeds");
    hse.msg = NULL;
    CHECK(copy.msg == NULL && copy.len == 0U, "SHA copy len==0 leaves NULL");
#endif
    wc_Sha256Free(&copy);
    wc_Sha256Free(&hse);
    wc_Sha256Free(&sw);
    CHECK(g_cntHash > before, "SHA hit mock HSE");
}

static void test_aes_and_gcm(void)
{
    static const byte key256[32] = {
        0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,
        0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,
        0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,
        0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4
    };
    static const byte iv16[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    static const byte gcmIv[12] = {
        0xca,0xfe,0xba,0xbe,0xfa,0xce,0xdb,0xad,0xde,0xca,0xf8,0x88
    };
    static const byte aad[20] = "s32k3-hse-ci-aad-20";
    byte     pt[2048];
    byte     ctHse[2048], ctSw[2048], dec[2048];
    byte     tagHse[16], tagSw[16];
    byte     id[WC_HSE_ID_MIN_LEN];
    Aes      aesHse, aesSw;
    uint32_t i;
    uint32_t symBefore = g_cntSym;
    uint32_t aeadBefore = g_cntAead;

    for (i = 0U; i < sizeof(pt); i++) {
        pt[i] = (byte)(i & 0xFFU);
    }

    /* Multi-chunk AES-256 CBC encrypt + SKIP_IMPORT decrypt. */
    make_id(id, WC_HSE_KEY_CATALOG_ID_RAM, 0U, 0U, 0U,
            WC_HSE_KF_USAGE_ENCRYPT | WC_HSE_KF_USAGE_DECRYPT,
            WC_HSE_CTRL_IMPORT);
    CHECK(wc_AesInit_Id(&aesHse, id, sizeof(id), NULL,
                        WOLFSSL_S32_DEVID) == 0, "AES CBC init");
    CHECK(wc_AesSetKey(&aesHse, key256, 32U, iv16, AES_ENCRYPTION) == 0,
          "AES CBC setkey");
    CHECK(wc_AesCbcEncrypt(&aesHse, ctHse, pt, sizeof(pt)) == 0,
          "AES CBC multi-chunk encrypt");
    wc_AesFree(&aesHse);

    wc_AesInit(&aesSw, NULL, INVALID_DEVID);
    wc_AesSetKey(&aesSw, key256, 32U, iv16, AES_ENCRYPTION);
    wc_AesCbcEncrypt(&aesSw, ctSw, pt, sizeof(pt));
    wc_AesFree(&aesSw);
    CHECK(memcmp(ctHse, ctSw, sizeof(pt)) == 0, "AES CBC matches SW");

    /* SKIP_IMPORT reuses already-imported RAM slot 0. */
    make_id(id, WC_HSE_KEY_CATALOG_ID_RAM, 0U, 0U, 0U,
            WC_HSE_KF_USAGE_ENCRYPT | WC_HSE_KF_USAGE_DECRYPT,
            WC_HSE_CTRL_SKIP_IMPORT);
    CHECK(wc_AesInit_Id(&aesHse, id, sizeof(id), NULL,
                        WOLFSSL_S32_DEVID) == 0, "AES SKIP_IMPORT init");
    CHECK(wc_AesSetKey(&aesHse, NULL, 32U, iv16, AES_DECRYPTION) == 0,
          "AES SKIP_IMPORT setkey");
    CHECK(wc_AesCbcDecrypt(&aesHse, dec, ctHse, sizeof(pt)) == 0,
          "AES SKIP_IMPORT CBC decrypt");
    CHECK(memcmp(dec, pt, sizeof(pt)) == 0, "AES CBC round-trip matches PT");
    wc_AesFree(&aesHse);

    /* ROM key handle 0x00000000 (HSE_ROM_KEY_AES256_KEY0) must be accepted. */
    mock_install_rom_key0(key256, 32U);
    make_id(id, WC_HSE_KEY_CATALOG_ID_ROM, 0U, 0U, 0U,
            WC_HSE_KF_USAGE_ENCRYPT | WC_HSE_KF_USAGE_DECRYPT,
            WC_HSE_CTRL_SKIP_IMPORT);
    CHECK(wc_AesInit_Id(&aesHse, id, sizeof(id), NULL,
                        WOLFSSL_S32_DEVID) == 0, "AES ROM key0 init");
    CHECK(wc_AesSetKey(&aesHse, NULL, 32U, iv16, AES_ENCRYPTION) == 0,
          "AES ROM key0 setkey");
    CHECK(wc_AesEcbEncrypt(&aesHse, ctHse, pt, 32U) == 0,
          "AES ECB with ROM key 0x00000000");
    wc_AesFree(&aesHse);

    /* AES-GCM encrypt + decrypt + tamper rejection. */
    make_id(id, WC_HSE_KEY_CATALOG_ID_RAM, 0U, 1U, 0U,
            WC_HSE_KF_USAGE_ENCRYPT | WC_HSE_KF_USAGE_DECRYPT,
            WC_HSE_CTRL_IMPORT);
    CHECK(wc_AesInit_Id(&aesHse, id, sizeof(id), NULL,
                        WOLFSSL_S32_DEVID) == 0, "AES GCM init");
    CHECK(wc_AesGcmSetKey(&aesHse, key256, 32U) == 0, "AES GCM setkey");
    CHECK(wc_AesGcmEncrypt(&aesHse, ctHse, pt, 96U, gcmIv, sizeof(gcmIv),
                           tagHse, sizeof(tagHse), aad, sizeof(aad)) == 0,
          "AES GCM encrypt");

    wc_AesInit(&aesSw, NULL, INVALID_DEVID);
    wc_AesGcmSetKey(&aesSw, key256, 32U);
    wc_AesGcmEncrypt(&aesSw, ctSw, pt, 96U, gcmIv, sizeof(gcmIv),
                     tagSw, sizeof(tagSw), aad, sizeof(aad));
    wc_AesFree(&aesSw);
    CHECK(memcmp(ctHse, ctSw, 96U) == 0 && memcmp(tagHse, tagSw, 16U) == 0,
          "AES GCM matches SW");

    CHECK(wc_AesGcmDecrypt(&aesHse, dec, ctHse, 96U, gcmIv, sizeof(gcmIv),
                           tagHse, sizeof(tagHse), aad, sizeof(aad)) == 0,
          "AES GCM decrypt");
    CHECK(memcmp(dec, pt, 96U) == 0, "AES GCM PT matches");

    tagHse[0] ^= 0x01U;
    CHECK(wc_AesGcmDecrypt(&aesHse, dec, ctHse, 96U, gcmIv, sizeof(gcmIv),
                           tagHse, sizeof(tagHse), aad, sizeof(aad)) ==
          AES_GCM_AUTH_E, "AES GCM tamper rejected");
    wc_AesFree(&aesHse);

    CHECK(g_cntSym > symBefore, "AES sym hit mock HSE");
    CHECK(g_cntAead > aeadBefore, "AES GCM hit mock HSE");
}

static void test_cmac(void)
{
    /* RFC 4493 AES-128 CMAC test key and 16-byte message expected tag. */
    static const byte rfcKey[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    static const byte rfcMsg16[16] = {
        0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
        0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
    };
    static const byte rfcTag16[16] = {
        0x07,0x0a,0x16,0xb4,0x6b,0x4d,0x41,0x44,
        0xf7,0x9b,0xdd,0x9d,0xd0,0x4a,0x28,0x7c
    };
    byte     big[400];
    byte     zeros[16];
    byte     tagHse[16], tagSw[16];
    word32   tagSz, swSz;
    byte     id[WC_HSE_ID_MIN_LEN];
    Cmac     cmac, cmacSw;
    uint32_t i;
    uint32_t fastBefore = g_cntFastCmac;
    uint32_t macBefore  = g_cntMac;

    memset(zeros, 0, sizeof(zeros));
    for (i = 0U; i < sizeof(big); i++) {
        big[i] = (byte)((i * 13U + 5U) & 0xFFU);
    }

    make_id(id, WC_HSE_KEY_CATALOG_ID_RAM, 0U, 2U, 0U,
            WC_HSE_KF_USAGE_SIGN | WC_HSE_KF_USAGE_VERIFY,
            WC_HSE_CTRL_IMPORT);
    CHECK(wc_InitCmac_Id(&cmac, rfcKey, sizeof(rfcKey), WC_CMAC_AES, NULL,
                         id, sizeof(id), NULL, WOLFSSL_S32_DEVID) == 0,
          "CMAC short init");
    CHECK(wc_CmacUpdate(&cmac, rfcMsg16, sizeof(rfcMsg16)) == 0,
          "CMAC short update");
    tagSz = sizeof(tagHse);
    CHECK(wc_CmacFinal(&cmac, tagHse, &tagSz) == 0, "CMAC short final");
    CHECK(tagSz == 16U && memcmp(tagHse, rfcTag16, 16U) == 0,
          "CMAC RFC 4493 16B matches");
#ifdef HSE_SPT_FAST_CMAC
    CHECK(g_cntFastCmac > fastBefore, "CMAC short used Fast CMAC");
#else
    (void)fastBefore;
    CHECK(g_cntMac > macBefore, "CMAC short fell back to OnePass MAC");
#endif
    wc_CmacFree(&cmac);

    /* Streaming CMAC (> 255B) + C18 cmac->buffer zeroize check. */
    CHECK(wc_InitCmac_Id(&cmac, rfcKey, sizeof(rfcKey), WC_CMAC_AES, NULL,
                         id, sizeof(id), NULL, WOLFSSL_S32_DEVID) == 0,
          "CMAC stream init");
    CHECK(wc_CmacUpdate(&cmac, big, 320U) == 0, "CMAC stream chunk 1");
    CHECK(wc_CmacUpdate(&cmac, big + 320U, 5U) == 0, "CMAC stream chunk 2");
    CHECK(cmac.bufferSz == 5U &&
          memcmp(cmac.buffer + 5U, zeros, 11U) == 0,
          "C18: cmac->buffer tail zeroed after block flush");
    CHECK(wc_CmacUpdate(&cmac, big + 325U, sizeof(big) - 325U) == 0,
          "CMAC stream chunk 3");
    tagSz = sizeof(tagHse);
    CHECK(wc_CmacFinal(&cmac, tagHse, &tagSz) == 0, "CMAC stream final");
    wc_CmacFree(&cmac);

    swSz = sizeof(tagSw);
    wc_InitCmac_ex(&cmacSw, rfcKey, sizeof(rfcKey), WC_CMAC_AES, NULL, NULL,
                   INVALID_DEVID);
    wc_CmacUpdate(&cmacSw, big, sizeof(big));
    wc_CmacFinal(&cmacSw, tagSw, &swSz);
    CHECK(memcmp(tagHse, tagSw, 16U) == 0, "CMAC streaming matches SW");
    CHECK(g_cntMac > macBefore, "CMAC streaming hit mock HSE");

    /* C24 regression: export failure must poison CMAC context. */
    CHECK(wc_InitCmac_Id(&cmac, rfcKey, sizeof(rfcKey), WC_CMAC_AES, NULL,
                         id, sizeof(id), NULL, WOLFSSL_S32_DEVID) == 0,
          "CMAC C24 init");
    g_failNextExport = 1;
    CHECK(wc_CmacUpdate(&cmac, big, 320U) != 0,
          "C24: CMAC update fails when export fails");
    tagSz = sizeof(tagHse);
    CHECK(wc_CmacFinal(&cmac, tagHse, &tagSz) == WC_HW_E,
          "C24: poisoned CMAC context fails closed");
    wc_CmacFree(&cmac);
}

static void test_keystore_usage_mask(void)
{
    static const byte k16[16] = {
        1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16
    };
    byte           id[WC_HSE_ID_MIN_LEN];
    word32         keyType = 0U;
    word32         keyBits = 0U;
    word32         attrs = 0U;
    MockKey*       mk;
    hseKeyHandle_t handle;

    /* Passing HSE_KF_USAGE_DERIVE must NOT have ENCRYPT|DECRYPT OR'd in. */
    make_id(id, WC_HSE_KEY_CATALOG_ID_RAM, 0U, 4U, 0U,
            HSE_KF_USAGE_DERIVE, WC_HSE_CTRL_IMPORT);
    CHECK(wc_KeyStore_ImportPlain(WOLFSSL_S32_DEVID, id, sizeof(id),
                                  WC_KEYSTORE_KEY_AES, k16, sizeof(k16),
                                  0U, NULL) == 0,
          "KeyStore ImportPlain with DERIVE flag");
    handle = WC_HSE_KEY_HANDLE(WC_HSE_KEY_CATALOG_ID_RAM, 0U, 4U);
    mk = mock_find_key(handle);
    CHECK(mk != NULL && mk->info.keyFlags == HSE_KF_USAGE_DERIVE,
          "HSE_KF_USAGE_MASK preserves DERIVE without adding ENCRYPT|DECRYPT");

    CHECK(wc_KeyStore_GetInfo(WOLFSSL_S32_DEVID, id, sizeof(id),
                              &keyType, &keyBits, &attrs, NULL) == 0,
          "KeyStore GetInfo");
    CHECK(keyType == WC_KEYSTORE_KEY_AES && keyBits == 128U,
          "KeyStore GetInfo keyType==AES && keyBits==128");
    CHECK(wc_KeyStore_Delete(WOLFSSL_S32_DEVID, id, sizeof(id), NULL) == 0,
          "KeyStore Delete");
    CHECK(wc_KeyStore_GetInfo(WOLFSSL_S32_DEVID, id, sizeof(id),
                              &keyType, &keyBits, &attrs, NULL) != 0,
          "KeyStore GetInfo fails after Delete");

    /* Zero usage flags must still default to ENCRYPT|DECRYPT. */
    make_id(id, WC_HSE_KEY_CATALOG_ID_RAM, 0U, 5U, 0U, 0U, WC_HSE_CTRL_IMPORT);
    CHECK(wc_KeyStore_ImportPlain(WOLFSSL_S32_DEVID, id, sizeof(id),
                                  WC_KEYSTORE_KEY_AES, k16, sizeof(k16),
                                  0U, NULL) == 0,
          "KeyStore ImportPlain default usage");
    handle = WC_HSE_KEY_HANDLE(WC_HSE_KEY_CATALOG_ID_RAM, 0U, 5U);
    mk = mock_find_key(handle);
    CHECK(mk != NULL &&
          mk->info.keyFlags == (HSE_KF_USAGE_ENCRYPT | HSE_KF_USAGE_DECRYPT),
          "KeyStore zero usage defaults to ENCRYPT|DECRYPT");
}

static void test_timeout_quarantine(void)
{
    WC_RNG rng;
    byte   buf[16];

    CHECK(wc_InitRng_ex(&rng, NULL, WOLFSSL_S32_DEVID) == 0,
          "Timeout RNG init");
    g_holdNextSend = 1;
    CHECK(wc_RNG_GenerateBlock(&rng, buf, sizeof(buf)) != 0,
          "Held MU channel times out");
    CHECK(g_heldMu >= 0 && g_heldCh >= 0, "Channel held by mock");

    /* Subsequent request must succeed using another healthy channel. */
    CHECK(wc_RNG_GenerateBlock(&rng, buf, sizeof(buf)) == 0,
          "Other MU channel succeeds while one is quarantined");

    /* Deliver late completion and reclaim quarantined channel. */
    mock_complete_ch(g_heldMu, g_heldCh, g_mu[g_heldMu].holdRsp);
    CHECK(wc_HSE_ReclaimAbandoned() == 0,
          "Quarantined channel reclaimed cleanly");
    wc_FreeRng(&rng);
}

int main(void)
{
    mock_reset_all();
    CHECK(wolfCrypt_Init() == 0, "wolfCrypt_Init");
    test_provisioning_and_unregister();
    test_rng();
    test_sha256();
    test_aes_and_gcm();
    test_cmac();
    test_keystore_usage_mask();
    test_timeout_quarantine();
    CHECK(wc_CryptoCb_UnRegisterDeviceEx(WOLFSSL_S32_DEVID) == 0,
          "Final UnRegisterDeviceEx");
    wolfCrypt_Cleanup();

    if (g_failures != 0) {
        fprintf(stderr, "S32K3 HSE runtime test FAILED (%d failures)\n",
                g_failures);
        return 1;
    }
    printf("S32K3 HSE runtime test PASSED "
           "(rng=%u hash=%u sym=%u aead=%u mac=%u fast_cmac=%u "
           "import=%u info=%u erase=%u)\n",
           g_cntRng, g_cntHash, g_cntSym, g_cntAead, g_cntMac, g_cntFastCmac,
           g_cntImport, g_cntGetInfo, g_cntErase);
    return 0;
}
