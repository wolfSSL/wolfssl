/* s32k3_she_source_cb.h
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

/* Pure-SW source-side SHE CryptoCB for off-device M1-M5 generation with
 * NXP 6-bit FID headers and extended group (0-4) KDF constants. */

#ifndef S32K3_SHE_SOURCE_CB_H
#define S32K3_SHE_SOURCE_CB_H

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>

/* NXP 6-bit SHE FID flags (bits 5..0: WRITE_PROTECT..VERIFY_ONLY; see public
 * NXP AN5401_sw CSEc_functions.c and AUTOSAR_FO_TR_SecureHardwareExtensions;
 * distinct from core wolfCrypt 4-bit WC_SHE_FLAG_* which place WRITE_PROTECT
 * at bit 0). Defined here with zero HSE/BSP header dependencies so both S32K3
 * target and off-device provisioning hosts can build flags consistently.
 * Each helper normalizes its boolean argument with !!(v) so truthy values
 * cannot bleed into adjacent FID bits; WC_HSE_SHE_FLAGS(f) evaluates f once
 * and saturates any out-of-range value (> 0x3F, including >= 0x100 or
 * negative) to 0xFF so callbacks fail closed with BAD_FUNC_ARG. */
#define WC_HSE_SHE_WRITABLE                 0
#define WC_HSE_SHE_WRITE_PROTECTED          1
#define WC_HSE_SHE_FLAG_WRITE_PROTECT(v)    ((byte)((!!(v)) << 5))
#define WC_HSE_SHE_BOOT_ANY                 0
#define WC_HSE_SHE_BOOT_PROTECTED           1
#define WC_HSE_SHE_FLAG_BOOT_PROTECT(v)     ((byte)((!!(v)) << 4))
#define WC_HSE_SHE_DEBUG_ANY                0
#define WC_HSE_SHE_DEBUG_PROTECTED          1
#define WC_HSE_SHE_FLAG_DEBUG_PROTECT(v)    ((byte)((!!(v)) << 3))
#define WC_HSE_SHE_KEY_USAGE_ENC            0
#define WC_HSE_SHE_KEY_USAGE_CMAC           1
#define WC_HSE_SHE_FLAG_KEY_USAGE(v)        ((byte)((!!(v)) << 2))
#define WC_HSE_SHE_WILDCARD_ALLOWED         0
#define WC_HSE_SHE_WILDCARD_REQUIRED        1
#define WC_HSE_SHE_FLAG_WILDCARD(v)         ((byte)((!!(v)) << 1))
#define WC_HSE_SHE_VERIFY_AND_GENERATE      0
#define WC_HSE_SHE_VERIFY_ONLY              1
#define WC_HSE_SHE_FLAG_VERIFY_ONLY(v)      ((byte)((!!(v)) << 0))
#define WC_HSE_SHE_FLAGS_MAX                0x3FU
#define WC_HSE_SHE_FLAGS_INVALID            0xFFU
#define WC_S32K3_SHE_FLAGS_MAX              WC_HSE_SHE_FLAGS_MAX
#ifdef WORD64_AVAILABLE
typedef word64 wc_hse_she_flags_in_t;
#else
typedef unsigned long wc_hse_she_flags_in_t;
#endif
static WC_INLINE byte wc_hse_she_flags_check(wc_hse_she_flags_in_t f)
{
    if (f > (wc_hse_she_flags_in_t)WC_HSE_SHE_FLAGS_MAX) {
        return (byte)WC_HSE_SHE_FLAGS_INVALID;
    }
    return (byte)f;
}
#define WC_HSE_SHE_FLAGS(f)  wc_hse_she_flags_check((wc_hse_she_flags_in_t)(f))

#if defined(WOLFSSL_SHE) && defined(WOLFSSL_S32K3_SHE)

#include <wolfssl/wolfcrypt/wc_she.h>
#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif

/* Extended SHE NVM groups 1-4 (KEY_11..KEY_50; see public hal_nxp and
 * nxp-mcuxpresso/ele_hseb hse_srv_she_cmds.h sheGroupIndex) require
 * opaque 16-byte KDF input constants (WC_S32K3_SHE_EXT_KDF_ENC_C and
 * WC_S32K3_SHE_EXT_KDF_MAC_C: brace-enclosed C initializers of 4x16-byte rows,
 * where row 0 maps to NVM group 1 through row 3 for NVM group 4) supplied
 * explicitly via WC_S32K3_HSE_EXT_HEADER or direct macro definitions. Without
 * them, standard HIS-SHE 1.1 group 0 (MASTER_ECU_KEY, BOOT_MAC, KEY_1..KEY_10,
 * RAM_KEY) works out of the box and extended groups 1-4 fail closed with
 * BAD_FUNC_ARG. */
#if !defined(WC_S32K3_SHE_EXT_KDF_ENC_C) || !defined(WC_S32K3_SHE_EXT_KDF_MAC_C)
    #if defined(WC_S32K3_HSE_EXT_HEADER)
        #include WC_S32K3_HSE_EXT_HEADER
    #endif
#endif
#if (defined(WC_S32K3_SHE_EXT_KDF_ENC_C) && \
     !defined(WC_S32K3_SHE_EXT_KDF_MAC_C)) || \
    (!defined(WC_S32K3_SHE_EXT_KDF_ENC_C) && \
     defined(WC_S32K3_SHE_EXT_KDF_MAC_C))
    #error "Define both WC_S32K3_SHE_EXT_KDF_ENC_C and _MAC_C"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* S32K3 SHE key IDs: KEY_1-10 and RAM_KEY use standard protocol IDs (0x04-0x0E)
 * while KEY_11-50 carry unique extended IDs encoding their NVM group (1-4). */
#define WC_S32K3_SHE_SECRET_KEY_ID       0x00
#define WC_S32K3_SHE_MASTER_ECU_KEY_ID   0x01
#define WC_S32K3_SHE_BOOT_MAC_KEY_ID     0x02
#define WC_S32K3_SHE_BOOT_MAC_ID         0x03
#define WC_S32K3_SHE_KEY_1_ID            0x04
#define WC_S32K3_SHE_KEY_2_ID            0x05
#define WC_S32K3_SHE_KEY_3_ID            0x06
#define WC_S32K3_SHE_KEY_4_ID            0x07
#define WC_S32K3_SHE_KEY_5_ID            0x08
#define WC_S32K3_SHE_KEY_6_ID            0x09
#define WC_S32K3_SHE_KEY_7_ID            0x0A
#define WC_S32K3_SHE_KEY_8_ID            0x0B
#define WC_S32K3_SHE_KEY_9_ID            0x0C
#define WC_S32K3_SHE_KEY_10_ID           0x0D
#define WC_S32K3_SHE_RAM_KEY_ID          0x0E
#define WC_S32K3_SHE_KEY_11_ID           (WC_S32K3_SHE_RAM_KEY_ID + 1)
#define WC_S32K3_SHE_KEY_12_ID           (WC_S32K3_SHE_KEY_11_ID + 1)
#define WC_S32K3_SHE_KEY_13_ID           (WC_S32K3_SHE_KEY_12_ID + 1)
#define WC_S32K3_SHE_KEY_14_ID           (WC_S32K3_SHE_KEY_13_ID + 1)
#define WC_S32K3_SHE_KEY_15_ID           (WC_S32K3_SHE_KEY_14_ID + 1)
#define WC_S32K3_SHE_KEY_16_ID           (WC_S32K3_SHE_KEY_15_ID + 1)
#define WC_S32K3_SHE_KEY_17_ID           (WC_S32K3_SHE_KEY_16_ID + 1)
#define WC_S32K3_SHE_KEY_18_ID           (WC_S32K3_SHE_KEY_17_ID + 1)
#define WC_S32K3_SHE_KEY_19_ID           (WC_S32K3_SHE_KEY_18_ID + 1)
#define WC_S32K3_SHE_KEY_20_ID           (WC_S32K3_SHE_KEY_19_ID + 1)
#define WC_S32K3_SHE_KEY_21_ID           (WC_S32K3_SHE_KEY_20_ID + 1)
#define WC_S32K3_SHE_KEY_22_ID           (WC_S32K3_SHE_KEY_21_ID + 1)
#define WC_S32K3_SHE_KEY_23_ID           (WC_S32K3_SHE_KEY_22_ID + 1)
#define WC_S32K3_SHE_KEY_24_ID           (WC_S32K3_SHE_KEY_23_ID + 1)
#define WC_S32K3_SHE_KEY_25_ID           (WC_S32K3_SHE_KEY_24_ID + 1)
#define WC_S32K3_SHE_KEY_26_ID           (WC_S32K3_SHE_KEY_25_ID + 1)
#define WC_S32K3_SHE_KEY_27_ID           (WC_S32K3_SHE_KEY_26_ID + 1)
#define WC_S32K3_SHE_KEY_28_ID           (WC_S32K3_SHE_KEY_27_ID + 1)
#define WC_S32K3_SHE_KEY_29_ID           (WC_S32K3_SHE_KEY_28_ID + 1)
#define WC_S32K3_SHE_KEY_30_ID           (WC_S32K3_SHE_KEY_29_ID + 1)
#define WC_S32K3_SHE_KEY_31_ID           (WC_S32K3_SHE_KEY_30_ID + 1)
#define WC_S32K3_SHE_KEY_32_ID           (WC_S32K3_SHE_KEY_31_ID + 1)
#define WC_S32K3_SHE_KEY_33_ID           (WC_S32K3_SHE_KEY_32_ID + 1)
#define WC_S32K3_SHE_KEY_34_ID           (WC_S32K3_SHE_KEY_33_ID + 1)
#define WC_S32K3_SHE_KEY_35_ID           (WC_S32K3_SHE_KEY_34_ID + 1)
#define WC_S32K3_SHE_KEY_36_ID           (WC_S32K3_SHE_KEY_35_ID + 1)
#define WC_S32K3_SHE_KEY_37_ID           (WC_S32K3_SHE_KEY_36_ID + 1)
#define WC_S32K3_SHE_KEY_38_ID           (WC_S32K3_SHE_KEY_37_ID + 1)
#define WC_S32K3_SHE_KEY_39_ID           (WC_S32K3_SHE_KEY_38_ID + 1)
#define WC_S32K3_SHE_KEY_40_ID           (WC_S32K3_SHE_KEY_39_ID + 1)
#define WC_S32K3_SHE_KEY_41_ID           (WC_S32K3_SHE_KEY_40_ID + 1)
#define WC_S32K3_SHE_KEY_42_ID           (WC_S32K3_SHE_KEY_41_ID + 1)
#define WC_S32K3_SHE_KEY_43_ID           (WC_S32K3_SHE_KEY_42_ID + 1)
#define WC_S32K3_SHE_KEY_44_ID           (WC_S32K3_SHE_KEY_43_ID + 1)
#define WC_S32K3_SHE_KEY_45_ID           (WC_S32K3_SHE_KEY_44_ID + 1)
#define WC_S32K3_SHE_KEY_46_ID           (WC_S32K3_SHE_KEY_45_ID + 1)
#define WC_S32K3_SHE_KEY_47_ID           (WC_S32K3_SHE_KEY_46_ID + 1)
#define WC_S32K3_SHE_KEY_48_ID           (WC_S32K3_SHE_KEY_47_ID + 1)
#define WC_S32K3_SHE_KEY_49_ID           (WC_S32K3_SHE_KEY_48_ID + 1)
#define WC_S32K3_SHE_KEY_50_ID           (WC_S32K3_SHE_KEY_49_ID + 1)

#define WC_S32K3_SHE_NUM_GROUPS          5U
/* Reserved NVM group-0 slot sentinel for BOOT_MAC (SHE key ID 0x03). */
#define WC_S32K3_SHE_BOOT_MAC_SLOT       0xFFU

/* Device ID for the optional source-side SHE callback. Collision checks against
 * HSE devIds are enforced in s32k3_she_source_cb.c so non-source builds
 * remain free to choose any WOLFSSL_S32_DEVID. */
#ifndef WOLFSSL_S32K3_SW_GEN_DEVID
    #ifdef WOLFSSL_S32_DEVID
        #define WOLFSSL_S32K3_SW_GEN_DEVID (WOLFSSL_S32_DEVID + 1)
    #else
        #define WOLFSSL_S32K3_SW_GEN_DEVID 10
    #endif
#endif

/* Set KDF constants on a SHE context for NVM group 0-4 (group 0 restores
 * standard constants). Used with plain 4-bit IDs from
 * s32k3_she_source_slot_to_keyid() or on plain SW (INVALID_DEVID) contexts;
 * extended IDs (KEY_11..KEY_50) scope their group KDF automatically.
 * Returns 0 or BAD_FUNC_ARG. */
WOLFSSL_API int s32k3_she_source_set_group_kdf(wc_SHE* she, int grp);

/* Map NVM (group, slot) to the 4-bit SHE protocol key ID (0x01, 0x02,
 * 0x04..0x0D, or 0x03 via WC_S32K3_SHE_BOOT_MAC_SLOT for group 0;
 * 0x04..0x0D for groups 1..4). Pair with s32k3_she_source_set_group_kdf()
 * for groups 1..4, or pass WC_S32K3_SHE_KEY_11_ID..KEY_50_ID directly.
 * Returns -1 on invalid input. */
WOLFSSL_API int s32k3_she_source_slot_to_keyid(int grp, int slt);

/* Pure-SW source-side SHE CryptoCB for GENERATE_M1M2M3 and GENERATE_M4M5.
 * - devId and ctx are unused.
 * - Requires explicit non-zero targetKeyId (0 / SECRET_KEY rejected with
 *   BAD_FUNC_ARG); both targetKeyId and authKeyId are decoded via
 *   WC_S32K3_SHE_*_ID and validated per NXP HSE SHE_LOAD_KEY rules.
 *   Extended IDs (KEY_11..KEY_50, or RAM_KEY with KEY_11..KEY_50 auth) scope
 *   their group KDF automatically; bare IDs (<= RAM_KEY) preserve caller's
 *   s32k3_she_source_set_group_kdf() setting.
 * - flags is NXP's 6-bit FID (WC_HSE_SHE_FLAG_*, NOT core 4-bit WC_SHE_FLAG_*).
 *   Callers must verify wc_CryptoCb_RegisterDevice(WOLFSSL_S32K3_SW_GEN_DEVID,
 *   ...) succeeds before generating; an unregistered devId falls back to core
 *   4-bit software SHE where NXP 6-bit flags 0x01..0x0F are misinterpreted.
 * - M2P header overrides are scoped to each call and restored on return.
 * - Returns 0 on success, BAD_FUNC_ARG on NULL info/she, invalid key IDs,
 *   disallowed authKeyId, counter > WC_SHE_COUNTER_MAX, or
 *   flags > WC_HSE_SHE_FLAGS_MAX, CRYPTOCB_UNAVAILABLE for other ops, or any
 *   error from software wc_SHE_GenerateM1M2M3() / wc_SHE_GenerateM4M5()
 *   (e.g. MEMORY_E or AES/CMAC errors). */
#ifdef WOLF_CRYPTO_CB
WOLFSSL_API int s32k3_she_source_cryptocb(int devId, wc_CryptoInfo* info,
                                          void* ctx);
#endif

#ifdef __cplusplus
}
#endif

#endif /* WOLFSSL_SHE && WOLFSSL_S32K3_SHE */

#endif /* S32K3_SHE_SOURCE_CB_H */

#if defined(WOLFSSL_SHE) && defined(WOLFSSL_S32K3_SHE) && \
    defined(WC_S32K3_SHE_INTERNAL) && !defined(S32K3_SHE_INTERNAL_DEFINED)
#define S32K3_SHE_INTERNAL_DEFINED

#define WC_S32K3_SHE_GRP_0               0U
#define WC_S32K3_SHE_MASTER_SLOT         0U
#define WC_S32K3_SHE_BOOT_MAC_KEY_SLOT   1U
#define WC_S32K3_SHE_KEYS_PER_GROUP      10
#define WC_S32K3_SHE_GRP0_KEY1_SLOT      2
#define WC_S32K3_SHE_GRP0_MAX_SLOT       11
#define WC_S32K3_SHE_EXT_MAX_SLOT        9
#define WC_S32K3_SHE_NIBBLE_MASK         0x0FU
#define WC_S32K3_SHE_LOW2_MASK           0x03U
#define WC_S32K3_SHE_CTR_SHIFT_B0        20U
#define WC_S32K3_SHE_CTR_SHIFT_B1        12U
#define WC_S32K3_SHE_CTR_SHIFT_B2        4U
#define WC_S32K3_SHE_CTR_LO_SHIFT        4U
#define WC_S32K3_SHE_FID_HI_SHIFT        2U
#define WC_S32K3_SHE_FID_LO_SHIFT        6U

/* Pack 16-byte NXP M2P header: counter(28b) | flags(6b FID) | zeros(94b). */
#define WC_S32K3_SHE_PACK_M2_HDR(m2h, ctr, flg) do { \
    XMEMSET((m2h), 0, WC_SHE_KEY_SZ); \
    (m2h)[0] = (byte)((ctr) >> WC_S32K3_SHE_CTR_SHIFT_B0); \
    (m2h)[1] = (byte)((ctr) >> WC_S32K3_SHE_CTR_SHIFT_B1); \
    (m2h)[2] = (byte)((ctr) >> WC_S32K3_SHE_CTR_SHIFT_B2); \
    (m2h)[3] = (byte)((((ctr) & WC_S32K3_SHE_NIBBLE_MASK) << \
                       WC_S32K3_SHE_CTR_LO_SHIFT) | \
                      (((flg) >> WC_S32K3_SHE_FID_HI_SHIFT) & \
                       WC_S32K3_SHE_NIBBLE_MASK)); \
    (m2h)[4] = (byte)(((flg) & WC_S32K3_SHE_LOW2_MASK) << \
                      WC_S32K3_SHE_FID_LO_SHIFT); \
} while (0)

/* Map NVM (group 0..4, slot) to 4-bit SHE protocol key ID, or -1 if invalid. */
static WC_INLINE int wc_s32k3_she_nvm_slot_to_keyid(int grp, int slt)
{
    unsigned int uGrp = (unsigned int)grp;
    unsigned int uSlt = (unsigned int)slt;

    if (uGrp >= WC_S32K3_SHE_NUM_GROUPS) {
        return -1;
    }
    if (uGrp == WC_S32K3_SHE_GRP_0 && uSlt == WC_S32K3_SHE_MASTER_SLOT) {
        return WC_S32K3_SHE_MASTER_ECU_KEY_ID;
    }
    if (uGrp == WC_S32K3_SHE_GRP_0 &&
        uSlt == WC_S32K3_SHE_BOOT_MAC_KEY_SLOT) {
        return WC_S32K3_SHE_BOOT_MAC_KEY_ID;
    }
    if (uGrp == WC_S32K3_SHE_GRP_0 && uSlt == WC_S32K3_SHE_BOOT_MAC_SLOT) {
        return WC_S32K3_SHE_BOOT_MAC_ID;
    }
    /* uSlt == 0 and uSlt == 1 already matched above, so uSlt >= 2 here. */
    if (uGrp == WC_S32K3_SHE_GRP_0 &&
        uSlt <= (unsigned int)WC_S32K3_SHE_GRP0_MAX_SLOT) {
        return WC_S32K3_SHE_KEY_1_ID + (slt - WC_S32K3_SHE_GRP0_KEY1_SLOT);
    }
    if (uGrp > WC_S32K3_SHE_GRP_0 &&
        uSlt <= (unsigned int)WC_S32K3_SHE_EXT_MAX_SLOT) {
        return WC_S32K3_SHE_KEY_1_ID + slt;
    }
    return -1;
}

/* Decode canonical WC_S32K3_SHE_*_ID into packed (grp << 8) | sheId, or -1 if
 * out of range. Returning by value avoids address-taken stack locals so callers
 * can tail-call into wc_s32k3_she_gen_m1m2m3_fast() with zero extra frame. */
#define WC_S32K3_SHE_DEC_ID(v)   ((v) & 0xFF)
#define WC_S32K3_SHE_DEC_GRP(v)  ((v) >> 8)
static WC_INLINE int wc_s32k3_she_decode_keyid(byte keyId)
{
    if (keyId <= WC_S32K3_SHE_RAM_KEY_ID) {
        return (int)keyId;
    }
    if (keyId <= WC_S32K3_SHE_KEY_50_ID) {
        int idx = (int)keyId - WC_S32K3_SHE_KEY_11_ID;
        int sheId = WC_S32K3_SHE_KEY_1_ID + (idx % WC_S32K3_SHE_KEYS_PER_GROUP);
        int grp = 1 + (idx / WC_S32K3_SHE_KEYS_PER_GROUP);
        return (grp << 8) | sheId;
    }
    return -1;
}

#ifdef WOLFSSL_SHE_EXTENDED
static WC_INLINE int wc_s32k3_she_apply_group_kdf(wc_SHE* she, int kdfGrp)
{
    static const byte baseEncC[WC_SHE_KEY_SZ] = WC_SHE_KEY_UPDATE_ENC_C;
    static const byte baseMacC[WC_SHE_KEY_SZ] = WC_SHE_KEY_UPDATE_MAC_C;
#if defined(WC_S32K3_SHE_EXT_KDF_ENC_C) && defined(WC_S32K3_SHE_EXT_KDF_MAC_C)
    static const byte extEncC[][WC_SHE_KEY_SZ] = WC_S32K3_SHE_EXT_KDF_ENC_C;
    static const byte extMacC[][WC_SHE_KEY_SZ] = WC_S32K3_SHE_EXT_KDF_MAC_C;
    wc_static_assert(sizeof(extEncC) ==
                     (WC_S32K3_SHE_NUM_GROUPS - 1U) * WC_SHE_KEY_SZ);
    wc_static_assert(sizeof(extMacC) ==
                     (WC_S32K3_SHE_NUM_GROUPS - 1U) * WC_SHE_KEY_SZ);
#endif

    if (kdfGrp > 0) {
#if defined(WC_S32K3_SHE_EXT_KDF_ENC_C) && defined(WC_S32K3_SHE_EXT_KDF_MAC_C)
        XMEMCPY(she->kdfEncC, extEncC[kdfGrp - 1], WC_SHE_KEY_SZ);
        XMEMCPY(she->kdfMacC, extMacC[kdfGrp - 1], WC_SHE_KEY_SZ);
#else
        return BAD_FUNC_ARG;
#endif
    }
    else {
        XMEMCPY(she->kdfEncC, baseEncC, WC_SHE_KEY_SZ);
        XMEMCPY(she->kdfMacC, baseMacC, WC_SHE_KEY_SZ);
    }
    she->kdfEncOverride = 1;
    she->kdfMacOverride = 1;
    return 0;
}

#ifdef WOLF_CRYPTO_CB
/* Single wc_SHE_GenerateM1M2M3() call site (4 args -> r0-r3 for zero-frame
 * tail-call from CryptoCB handlers). Packs 6-bit FID M2P header, invokes SW
 * path, and clears m2pHeader on return. */
static WC_NO_INLINE int wc_s32k3_she_gen_m1m2m3_fast(
    wc_SHE* she, wc_CryptoInfo* info, int targetSheId, int authSheId)
{
    byte   sheFlags = info->she.op.generateM1M2M3.flags;
    word32 counter = info->she.op.generateM1M2M3.counter;
    int    savedDevId = she->devId;
    int    ret;

    WC_S32K3_SHE_PACK_M2_HDR(she->m2pHeader, counter, sheFlags);
    she->m2pOverride = 1;
    she->devId = INVALID_DEVID;
    ret = wc_SHE_GenerateM1M2M3(she,
              info->she.op.generateM1M2M3.uid,
              info->she.op.generateM1M2M3.uidSz,
              (byte)authSheId,
              info->she.op.generateM1M2M3.authKey,
              info->she.op.generateM1M2M3.authKeySz,
              (byte)targetSheId,
              info->she.op.generateM1M2M3.newKey,
              info->she.op.generateM1M2M3.newKeySz,
              counter,
              /* Passed for core 4-bit range check; M2P override carries 6b. */
              (byte)((sheFlags >> WC_S32K3_SHE_FID_HI_SHIFT) &
                     WC_S32K3_SHE_NIBBLE_MASK),
              info->she.op.generateM1M2M3.m1,
              info->she.op.generateM1M2M3.m1Sz,
              info->she.op.generateM1M2M3.m2,
              info->she.op.generateM1M2M3.m2Sz,
              info->she.op.generateM1M2M3.m3,
              info->she.op.generateM1M2M3.m3Sz);
    she->devId = savedDevId;
    she->m2pOverride = 0;
    wc_ForceZero(she->m2pHeader, WC_SHE_KEY_SZ);
    return ret;
}

/* Cold save/restore wrapper kept out-of-line so the common fast path does not
 * reserve savedM2h/savedEncC/savedMacC (48B) in its stack frame, while reusing
 * wc_s32k3_she_gen_m1m2m3_fast() so the 17-arg call site is never duplicated. */
static WC_NO_INLINE int wc_s32k3_she_gen_m1m2m3_sw_saved(
    wc_SHE* she, wc_CryptoInfo* info, int targetSheId, int kdfGrp,
    int authSheId, int applyKdf)
{
    byte savedM2h[WC_SHE_KEY_SZ];
    byte savedEncC[WC_SHE_KEY_SZ];
    byte savedMacC[WC_SHE_KEY_SZ];
    byte savedM2Ovr = she->m2pOverride;
    byte savedEncOvr = she->kdfEncOverride;
    byte savedMacOvr = she->kdfMacOverride;
    int  ret = 0;

    if (savedM2Ovr != 0U) {
        XMEMCPY(savedM2h, she->m2pHeader, WC_SHE_KEY_SZ);
    }
    if (applyKdf) {
        XMEMCPY(savedEncC, she->kdfEncC, WC_SHE_KEY_SZ);
        XMEMCPY(savedMacC, she->kdfMacC, WC_SHE_KEY_SZ);
        ret = wc_s32k3_she_apply_group_kdf(she, kdfGrp);
    }

    if (ret == 0) {
        ret = wc_s32k3_she_gen_m1m2m3_fast(she, info, targetSheId, authSheId);
        if (savedM2Ovr != 0U) {
            she->m2pOverride = savedM2Ovr;
            XMEMCPY(she->m2pHeader, savedM2h, WC_SHE_KEY_SZ);
            wc_ForceZero(savedM2h, sizeof(savedM2h));
        }
    }

    if (applyKdf) {
        she->kdfEncOverride = savedEncOvr;
        she->kdfMacOverride = savedMacOvr;
        XMEMCPY(she->kdfEncC, savedEncC, WC_SHE_KEY_SZ);
        XMEMCPY(she->kdfMacC, savedMacC, WC_SHE_KEY_SZ);
        wc_ForceZero(savedEncC, sizeof(savedEncC));
        wc_ForceZero(savedMacC, sizeof(savedMacC));
    }
    return ret;
}

/* Shared M1/M2/M3 software generation helper for hse_she.c and
 * s32k3_she_source_cb.c. Tail-calls wc_s32k3_she_gen_m1m2m3_fast() on the
 * common path (0 save buffers, 1 frame) or wc_s32k3_she_gen_m1m2m3_sw_saved()
 * when caller M2P/KDF overrides must be preserved. */
static WC_INLINE int wc_s32k3_she_gen_m1m2m3_sw(
    wc_SHE* she, wc_CryptoInfo* info, int targetSheId, int kdfGrp,
    int authSheId, int applyKdf)
{
    if (applyKdf || she->m2pOverride != 0U) {
        return wc_s32k3_she_gen_m1m2m3_sw_saved(she, info, targetSheId, kdfGrp,
                                                authSheId, applyKdf);
    }
    return wc_s32k3_she_gen_m1m2m3_fast(she, info, targetSheId, authSheId);
}
#endif /* WOLF_CRYPTO_CB */
#endif /* WOLFSSL_SHE_EXTENDED */
#endif /* WOLFSSL_SHE && WOLFSSL_S32K3_SHE && WC_S32K3_SHE_INTERNAL */
