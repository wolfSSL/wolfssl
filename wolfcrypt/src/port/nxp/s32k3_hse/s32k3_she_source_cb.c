/* s32k3_she_source_cb.c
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

/* Pure-SW source-side SHE CryptoCB for off-device M1-M5 generation.
 * Packs NXP 6-bit FID headers and extended group (0-4) KDF constants. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_SHE) && defined(WOLFSSL_S32K3_SHE)

#ifndef WOLFSSL_SHE_EXTENDED
    #error "s32k3_she_source_cb.c needs WOLFSSL_SHE_EXTENDED"
#endif

#define WC_S32K3_SHE_INTERNAL
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_she_source_cb.h>

/* =============================================================================
 *  File-Scoped Macros, Types & Static Storage
 * ===========================================================================*/

#if (defined(WOLFSSL_S32_DEVID) && \
     (WOLFSSL_S32K3_SW_GEN_DEVID == WOLFSSL_S32_DEVID)) || \
    (defined(WOLFSSL_S32K3_DEVID_RNG_DRG3_MU0) && \
     (WOLFSSL_S32K3_SW_GEN_DEVID == WOLFSSL_S32K3_DEVID_RNG_DRG3_MU0)) || \
    (defined(WOLFSSL_S32K3_DEVID_RNG_DRG3_MU1) && \
     (WOLFSSL_S32K3_SW_GEN_DEVID == WOLFSSL_S32K3_DEVID_RNG_DRG3_MU1)) || \
    (defined(WOLFSSL_S32K3_DEVID_RNG_DRG4_MU0) && \
     (WOLFSSL_S32K3_SW_GEN_DEVID == WOLFSSL_S32K3_DEVID_RNG_DRG4_MU0)) || \
    (defined(WOLFSSL_S32K3_DEVID_RNG_DRG4_MU1) && \
     (WOLFSSL_S32K3_SW_GEN_DEVID == WOLFSSL_S32K3_DEVID_RNG_DRG4_MU1)) || \
    (defined(WOLFSSL_S32K3_DEVID_RNG_PTG3_MU0) && \
     (WOLFSSL_S32K3_SW_GEN_DEVID == WOLFSSL_S32K3_DEVID_RNG_PTG3_MU0)) || \
    (defined(WOLFSSL_S32K3_DEVID_RNG_PTG3_MU1) && \
     (WOLFSSL_S32K3_SW_GEN_DEVID == WOLFSSL_S32K3_DEVID_RNG_PTG3_MU1)) || \
    (defined(WOLFSSL_S32K3_DEVID_SHA_MU0) && \
     (WOLFSSL_S32K3_SW_GEN_DEVID == WOLFSSL_S32K3_DEVID_SHA_MU0)) || \
    (defined(WOLFSSL_S32K3_DEVID_SHA_MU1) && \
     (WOLFSSL_S32K3_SW_GEN_DEVID == WOLFSSL_S32K3_DEVID_SHA_MU1))
    #error "WOLFSSL_S32K3_SW_GEN_DEVID must not collide with HSE devIds"
#endif

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

#ifdef WOLF_CRYPTO_CB
static int wc_s32k3_she_auth_allowed(int targetSheId, int targetGrp,
                                     int authSheId, int authGrp);
static WC_NO_INLINE int s32k3_she_source_generate_m1m2m3(
    wc_SHE* she, wc_CryptoInfo* info);
#if defined(WC_S32K3_SHE_EXT_KDF_ENC_C) && defined(WC_S32K3_SHE_EXT_KDF_MAC_C)
static WC_NO_INLINE int s32k3_she_source_generate_m4m5_kdf(
    wc_SHE* she, wc_CryptoInfo* info, int sheId, int authSheId, int kdfGrp);
#endif
static WC_NO_INLINE int s32k3_she_source_generate_m4m5(
    wc_SHE* she, wc_CryptoInfo* info);
#endif

/* =============================================================================
 *  Callable Functions
 * ===========================================================================*/

int s32k3_she_source_set_group_kdf(wc_SHE* she, int grp)
{
    if (she == NULL || grp < 0 || grp >= (int)WC_S32K3_SHE_NUM_GROUPS) {
        return BAD_FUNC_ARG;
    }
    return wc_s32k3_she_apply_group_kdf(she, grp);
}

int s32k3_she_source_slot_to_keyid(int grp, int slt)
{
    return wc_s32k3_she_nvm_slot_to_keyid(grp, slt);
}

#ifdef WOLF_CRYPTO_CB
int s32k3_she_source_cryptocb(int devId, wc_CryptoInfo* info, void* ctx)
{
    wc_SHE* she;

    (void)devId;
    (void)ctx;

    if (info == NULL) {
        return BAD_FUNC_ARG;
    }
    if (info->algo_type != WC_ALGO_TYPE_SHE) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (info->she.she == NULL) {
        return BAD_FUNC_ARG;
    }

    she = (wc_SHE*)info->she.she;

    switch (info->she.type) {
        case WC_SHE_GENERATE_M1M2M3:
            return s32k3_she_source_generate_m1m2m3(she, info);

        case WC_SHE_GENERATE_M4M5:
            return s32k3_she_source_generate_m4m5(she, info);

        default:
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
}

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

/* Validate (targetSheId, targetGrp, authSheId, authGrp) against HIS-SHE / NXP
 * hse_srv_she_cmds.h SHE_LOAD_KEY authorization rules. Allows bare 4-bit
 * protocol self-auth (authGrp == 0) for KEY_11..50 when caller uses
 * s32k3_she_source_slot_to_keyid(). */
static int wc_s32k3_she_auth_allowed(int targetSheId, int targetGrp,
                                     int authSheId, int authGrp)
{
    if (targetSheId == WC_S32K3_SHE_MASTER_ECU_KEY_ID) {
        return (authSheId == WC_S32K3_SHE_MASTER_ECU_KEY_ID);
    }
    if (targetSheId == WC_S32K3_SHE_BOOT_MAC_KEY_ID ||
        targetSheId == WC_S32K3_SHE_BOOT_MAC_ID) {
        return (authSheId == WC_S32K3_SHE_MASTER_ECU_KEY_ID ||
                authSheId == WC_S32K3_SHE_BOOT_MAC_KEY_ID);
    }
    if (targetSheId == WC_S32K3_SHE_RAM_KEY_ID) {
        return (authSheId == WC_S32K3_SHE_SECRET_KEY_ID ||
                (authSheId >= WC_S32K3_SHE_KEY_1_ID &&
                 authSheId <= WC_S32K3_SHE_KEY_10_ID));
    }
    return (authSheId == WC_S32K3_SHE_MASTER_ECU_KEY_ID ||
            (authSheId == targetSheId &&
             (authGrp == targetGrp || authGrp == 0)));
}

static WC_NO_INLINE int s32k3_she_source_generate_m1m2m3(
    wc_SHE* she, wc_CryptoInfo* info)
{
    byte   keyId = info->she.op.generateM1M2M3.targetKeyId;
    byte   authKeyId = info->she.op.generateM1M2M3.authKeyId;
    byte   sheFlags = info->she.op.generateM1M2M3.flags;
    word32 counter = info->she.op.generateM1M2M3.counter;
    int    decTgt;
    int    decAuth;
    int    sheId;
    int    grp;
    int    authSheId;
    int    authGrp;
    int    kdfGrp;
    int    applyKdf;

    decTgt = wc_s32k3_she_decode_keyid(keyId);
    decAuth = wc_s32k3_she_decode_keyid(authKeyId);
    if (keyId == WC_S32K3_SHE_SECRET_KEY_ID || decTgt < 0 || decAuth < 0) {
        return BAD_FUNC_ARG;
    }
    sheId = WC_S32K3_SHE_DEC_ID(decTgt);
    grp = WC_S32K3_SHE_DEC_GRP(decTgt);
    authSheId = WC_S32K3_SHE_DEC_ID(decAuth);
    authGrp = WC_S32K3_SHE_DEC_GRP(decAuth);

    if (!wc_s32k3_she_auth_allowed(sheId, grp, authSheId, authGrp) ||
        counter > WC_SHE_COUNTER_MAX || sheFlags > WC_HSE_SHE_FLAGS_MAX) {
        return BAD_FUNC_ARG;
    }

    kdfGrp = grp;
    if (sheId == WC_S32K3_SHE_RAM_KEY_ID) {
        kdfGrp = authGrp;
    }
    applyKdf = (kdfGrp > 0);
    return wc_s32k3_she_gen_m1m2m3_sw(she, info, sheId, kdfGrp, authSheId,
                                      applyKdf);
}

#if defined(WC_S32K3_SHE_EXT_KDF_ENC_C) && defined(WC_S32K3_SHE_EXT_KDF_MAC_C)
static WC_NO_INLINE int s32k3_she_source_generate_m4m5_kdf(
    wc_SHE* she, wc_CryptoInfo* info, int sheId, int authSheId, int kdfGrp)
{
    byte savedEncC[WC_SHE_KEY_SZ];
    byte savedMacC[WC_SHE_KEY_SZ];
    byte savedEncOvr = she->kdfEncOverride;
    byte savedMacOvr = she->kdfMacOverride;
    int  savedDevId = she->devId;
    int  ret;

    XMEMCPY(savedEncC, she->kdfEncC, WC_SHE_KEY_SZ);
    XMEMCPY(savedMacC, she->kdfMacC, WC_SHE_KEY_SZ);
    (void)s32k3_she_source_set_group_kdf(she, kdfGrp);

    she->devId = INVALID_DEVID;
    ret = wc_SHE_GenerateM4M5(she,
              info->she.op.generateM4M5.uid,
              info->she.op.generateM4M5.uidSz,
              (byte)authSheId,
              (byte)sheId,
              info->she.op.generateM4M5.newKey,
              info->she.op.generateM4M5.newKeySz,
              info->she.op.generateM4M5.counter,
              info->she.op.generateM4M5.m4,
              info->she.op.generateM4M5.m4Sz,
              info->she.op.generateM4M5.m5,
              info->she.op.generateM4M5.m5Sz);

    she->devId = savedDevId;
    she->kdfEncOverride = savedEncOvr;
    she->kdfMacOverride = savedMacOvr;
    XMEMCPY(she->kdfEncC, savedEncC, WC_SHE_KEY_SZ);
    XMEMCPY(she->kdfMacC, savedMacC, WC_SHE_KEY_SZ);
    wc_ForceZero(savedEncC, sizeof(savedEncC));
    wc_ForceZero(savedMacC, sizeof(savedMacC));
    return ret;
}
#endif /* WC_S32K3_SHE_EXT_KDF_ENC_C && WC_S32K3_SHE_EXT_KDF_MAC_C */

static WC_NO_INLINE int s32k3_she_source_generate_m4m5(
    wc_SHE* she, wc_CryptoInfo* info)
{
    byte keyId = info->she.op.generateM4M5.targetKeyId;
    byte authKeyId = info->she.op.generateM4M5.authKeyId;
    int  savedDevId = she->devId;
    int  decTgt;
    int  decAuth;
    int  sheId;
    int  grp;
    int  authSheId;
    int  authGrp;
    int  kdfGrp;
    int  ret;

    decTgt = wc_s32k3_she_decode_keyid(keyId);
    decAuth = wc_s32k3_she_decode_keyid(authKeyId);
    if (keyId == WC_S32K3_SHE_SECRET_KEY_ID || decTgt < 0 || decAuth < 0) {
        return BAD_FUNC_ARG;
    }
    sheId = WC_S32K3_SHE_DEC_ID(decTgt);
    grp = WC_S32K3_SHE_DEC_GRP(decTgt);
    authSheId = WC_S32K3_SHE_DEC_ID(decAuth);
    authGrp = WC_S32K3_SHE_DEC_GRP(decAuth);

    if (!wc_s32k3_she_auth_allowed(sheId, grp, authSheId, authGrp)) {
        return BAD_FUNC_ARG;
    }

    kdfGrp = grp;
    if (sheId == WC_S32K3_SHE_RAM_KEY_ID) {
        kdfGrp = authGrp;
    }
    if (kdfGrp > 0) {
#if defined(WC_S32K3_SHE_EXT_KDF_ENC_C) && defined(WC_S32K3_SHE_EXT_KDF_MAC_C)
        return s32k3_she_source_generate_m4m5_kdf(she, info, sheId, authSheId,
                                                  kdfGrp);
#else
        return BAD_FUNC_ARG;
#endif
    }

    she->devId = INVALID_DEVID;
    ret = wc_SHE_GenerateM4M5(she,
              info->she.op.generateM4M5.uid,
              info->she.op.generateM4M5.uidSz,
              (byte)authSheId,
              (byte)sheId,
              info->she.op.generateM4M5.newKey,
              info->she.op.generateM4M5.newKeySz,
              info->she.op.generateM4M5.counter,
              info->she.op.generateM4M5.m4,
              info->she.op.generateM4M5.m4Sz,
              info->she.op.generateM4M5.m5,
              info->she.op.generateM4M5.m5Sz);
    she->devId = savedDevId;
    return ret;
}
#endif /* WOLF_CRYPTO_CB */

#endif /* WOLFSSL_SHE && WOLFSSL_S32K3_SHE */
