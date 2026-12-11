/* hse_provision.c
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

/* Optional S32K3 HSE manufacturing provisioning: key catalogs & MU init. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_provision.h>
#include <wolfssl/wolfcrypt/memory.h>

/* =============================================================================
 *  File-Scoped Macros, Types & Static Storage
 * ===========================================================================*/

#define WC_HSE_MU_ADMIN             0U
#define WC_HSE_MAX_CATALOG_GROUPS   255U
#define WC_HSE_MU_CFG_SLOTS \
    (sizeof(((wc_hseAttrMUConfig_t*)0)->muInstances) / \
     sizeof(((wc_hseAttrMUConfig_t*)0)->muInstances[0]))

#define WC_HSE_CAT_ROW(owner, type, slots, bits) \
    { WC_HSE_ALL_MU_MASK, (owner), (type), (slots), (bits), { 0U, 0U } }
#define WC_HSE_CAT_END { 0U, 0U, 0U, 0U, 0U, { 0U, 0U } }

#ifdef WC_TEST_FORMAT_KEY_CATALOGS
wc_static_assert(WC_HSE_TEST_CATALOG_NVM == WC_HSE_KEY_CATALOG_ID_NVM);
wc_static_assert(WC_HSE_TEST_CATALOG_RAM == WC_HSE_KEY_CATALOG_ID_RAM);
wc_static_assert(WC_HSE_TEST_FLAGS_ALL_OPS ==
    (WC_HSE_KF_USAGE_ENCRYPT | WC_HSE_KF_USAGE_DECRYPT |
     WC_HSE_KF_USAGE_SIGN | WC_HSE_KF_USAGE_VERIFY));
wc_static_assert(WC_HSE_TEST_FLAGS_SIGN_VFY ==
    (WC_HSE_KF_USAGE_SIGN | WC_HSE_KF_USAGE_VERIFY));
wc_static_assert(WC_HSE_TEST_FLAGS_VERIFY == WC_HSE_KF_USAGE_VERIFY);
wc_static_assert(WC_HSE_TEST_FLAGS_EXCHANGE == WC_HSE_KF_USAGE_EXCHANGE);
wc_static_assert(WC_HSE_TEST_FLAGS_HI_NONE == 0U);
wc_static_assert((((uint16_t)WC_HSE_TEST_FLAGS_HI_EXP) <<
                  WC_HSE_BITS_PER_BYTE) == WC_HSE_KF_ACCESS_EXPORTABLE);

#ifdef WC_HSE_CATALOG_SHE
    #define WC_HSE_NVM_SHE_ROWS \
        WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 12U, \
                       WC_HSE_KEY128_BITS), \
        WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 10U, \
                       WC_HSE_KEY128_BITS), \
        WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 10U, \
                       WC_HSE_KEY128_BITS), \
        WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 10U, \
                       WC_HSE_KEY128_BITS), \
        WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 10U, \
                       WC_HSE_KEY128_BITS),
    #define WC_HSE_RAM_SHE_ROW \
        WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHE, 1U, \
                       WC_HSE_KEY128_BITS),
#else
    #define WC_HSE_NVM_SHE_ROWS
    #define WC_HSE_RAM_SHE_ROW
#endif

/* Test catalog layouts (not for production); omit file if unused. */
#ifdef WC_HSE_TEST_CATALOG_COMPACT
const wc_hseKeyGroupCfgEntry_t NVM_Catalog[] = {
    WC_HSE_NVM_SHE_ROWS
    WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_CUST, WC_HSE_KEY_TYPE_RSA_PAIR, 6U,
                   WC_HSE_KEY2048_BITS),
    WC_HSE_CAT_END
};

const wc_hseKeyGroupCfgEntry_t RAM_Catalog[] = {
    WC_HSE_RAM_SHE_ROW
    WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_AES, 12U,
                   WC_HSE_KEY256_BITS),
    WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_ECC_PAIR, 12U,
                   WC_HSE_KEY256_BITS),
#ifdef WC_HSE_RAM_CATALOG_EXTRA_ENTRIES
    WC_HSE_RAM_CATALOG_EXTRA_ENTRIES
#endif
    WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_AES, 2U,
                   WC_HSE_KEY128_BITS),
    WC_HSE_CAT_END
};
#else
const wc_hseKeyGroupCfgEntry_t NVM_Catalog[] = {
    WC_HSE_NVM_SHE_ROWS
    WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_CUST, WC_HSE_KEY_TYPE_RSA_PAIR, 2U,
                   WC_HSE_KEY2048_BITS),
    WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_CUST, WC_HSE_KEY_TYPE_RSA_PAIR, 2U,
                   WC_HSE_KEY4096_BITS),
    WC_HSE_CAT_END
};

const wc_hseKeyGroupCfgEntry_t RAM_Catalog[] = {
    WC_HSE_RAM_SHE_ROW
    WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_AES, 4U,
                   WC_HSE_KEY256_BITS),
    WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_ECC_PAIR, 2U,
                   WC_HSE_KEY256_BITS),
    WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_ECC_PUB, 2U,
                   WC_HSE_KEY256_BITS),
    WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_ECC_PAIR, 2U,
                   WC_HSE_KEY521_BITS),
    WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_ECC_PUB, 2U,
                   WC_HSE_KEY521_BITS),
    WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_RSA_PUB, 2U,
                   WC_HSE_KEY2048_BITS),
    WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_RSA_PUB, 2U,
                   WC_HSE_KEY4096_BITS),
    WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHARED_SECRET, 2U,
                   WC_HSE_KEY256_BITS),
    WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_SHARED_SECRET, 2U,
                   WC_HSE_KEY521_BITS),
#ifdef WC_HSE_RAM_CATALOG_EXTRA_ENTRIES
    WC_HSE_RAM_CATALOG_EXTRA_ENTRIES
#endif
    WC_HSE_CAT_ROW(WC_HSE_KEY_OWNER_ANY, WC_HSE_KEY_TYPE_AES, 2U,
                   WC_HSE_KEY128_BITS),
    WC_HSE_CAT_END
};
#endif /* WC_HSE_TEST_CATALOG_COMPACT */
#endif /* WC_TEST_FORMAT_KEY_CATALOGS */

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

static uint32_t wc_HSE_CatalogByteLen(const wc_hseKeyGroupCfgEntry_t* cat);
static uint32_t wc_HSE_MuInitOnChannel(int8_t channel, uint8_t muToEnable,
                                       void* heap);

/* =============================================================================
 *  Callable Functions
 * ===========================================================================*/

uint32_t wc_HSE_FormatKeyCatalogs_ex(
    uint8_t muInstance, int8_t requestedCh,
    const wc_hseKeyGroupCfgEntry_t* pNvmCatalog,
    const wc_hseKeyGroupCfgEntry_t* pRamCatalog, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint32_t nvmLen;
    uint32_t ramLen;
    uint32_t response = WC_HSE_SRV_RSP_GENERAL_ERROR;

    if (pNvmCatalog == NULL || pRamCatalog == NULL ||
        wc_HSE_IsInitialized() == 0U ||
        WC_HSE_INVALID_MU_CH(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    nvmLen = wc_HSE_CatalogByteLen(pNvmCatalog);
    ramLen = wc_HSE_CatalogByteLen(pRamCatalog);
    if (nvmLen == 0U || ramLen == 0U) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = WC_HSE_PREPARE_DESC(WC_HSE_SRV_ID_FORMAT_KEY_CATALOGS,
                                 muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    wc_HSE_CleanRange(pNvmCatalog, nvmLen);
    wc_HSE_CleanRange(pRamCatalog, ramLen);
    srvDesc->hseSrv.formatKeyCatalogsReq.pNvmKeyCatalogCfg =
        WC_HSE_HOST_ADDR(pNvmCatalog);
    srvDesc->hseSrv.formatKeyCatalogsReq.pRamKeyCatalogCfg =
        WC_HSE_HOST_ADDR(pRamCatalog);
    (void)wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                    (wc_hseSrvDescriptor_t*)srvDesc,
                                    &response);
    if (response == WC_HSE_SRV_RSP_TIMEOUT) {
        wc_HSE_AbandonChannelUser_ex(muInstance, requestedCh, srvDesc,
                                     NULL, 0U, heap, (const void*)pNvmCatalog,
                                     NULL, 0U);
        wc_HSE_AbandonSetUser2(muInstance, requestedCh,
                               (const void*)pRamCatalog, NULL, 0U);
        return response;
    }
    wc_HSE_Cleanup_ex(srvDesc, heap);
    return response;
}

uint32_t wc_HSE_FormatKeyCatalogs_heap(
    const wc_hseKeyGroupCfgEntry_t* pNvmCatalog,
    const wc_hseKeyGroupCfgEntry_t* pRamCatalog, void* heap)
{
    int8_t   channel;
    int      acqRet;
    uint32_t ret;

    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_DEFAULT, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    ret = wc_HSE_FormatKeyCatalogs_ex(WC_HSE_MU_DEFAULT, channel,
                                      pNvmCatalog, pRamCatalog, heap);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}

uint32_t wc_HSE_FormatKeyCatalogs(const wc_hseKeyGroupCfgEntry_t* pNvmCatalog,
                                  const wc_hseKeyGroupCfgEntry_t* pRamCatalog)
{
    return wc_HSE_FormatKeyCatalogs_heap(pNvmCatalog, pRamCatalog, NULL);
}

#ifdef WC_TEST_FORMAT_KEY_CATALOGS
uint32_t wc_HSE_FormatNvmKeyCatalog(void)
{
    return wc_HSE_FormatKeyCatalogs_heap(NVM_Catalog, RAM_Catalog, NULL);
}
#endif

uint32_t wc_HSE_MuInit_heap(uint8_t muToEnable, void* heap)
{
    uint32_t response;
    int      acqRet;
    int8_t   channel;

    if (muToEnable == WC_HSE_MU_ADMIN || muToEnable >= WC_HSE_MU_CFG_SLOTS) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    acqRet = wc_MU_AcquireChannel(WC_HSE_MU_ADMIN, WC_HSE_CHANNEL_ANY,
                                  &channel);
    if (acqRet != 0) {
        return (uint32_t)acqRet;
    }
    response = wc_HSE_MuInitOnChannel(channel, muToEnable, heap);
    wc_MU_ReleaseChannel(WC_HSE_MU_ADMIN, channel);
    return response;
}

uint32_t wc_HSE_MuInit(uint8_t muToEnable)
{
    return wc_HSE_MuInit_heap(muToEnable, NULL);
}

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

static uint32_t wc_HSE_CatalogByteLen(const wc_hseKeyGroupCfgEntry_t* cat)
{
    uint32_t count = 0U;

    while (count < WC_HSE_MAX_CATALOG_GROUPS &&
           (cat[count].muMask | cat[count].groupOwner | cat[count].keyType |
            cat[count].numOfKeySlots | cat[count].maxKeyBitLen) != 0U) {
        count++;
    }
    if ((cat[count].muMask | cat[count].groupOwner | cat[count].keyType |
         cat[count].numOfKeySlots | cat[count].maxKeyBitLen) != 0U) {
        return 0U;
    }
    return (count + 1U) * (uint32_t)sizeof(wc_hseKeyGroupCfgEntry_t);
}

static uint32_t wc_HSE_MuInitOnChannel(int8_t channel, uint8_t muToEnable,
                                       void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    uint8_t* hseBuf;
    wc_hseAttrMUConfig_t* config;
    uint32_t paddedSize = 0U;
    uint32_t response = WC_HSE_SRV_RSP_GENERAL_ERROR;
    int      sendRet;

    srvDesc = WC_HSE_PREPARE_DESC(WC_HSE_SRV_ID_GET_ATTR,
                                 WC_HSE_MU_ADMIN, channel, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    hseBuf = (uint8_t*)wc_HSE_DmaAlloc((uint32_t)sizeof(*config), heap,
                                       &paddedSize);
    if (hseBuf == NULL) {
        wc_HSE_Cleanup_ex(srvDesc, heap);
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }
    wc_HSE_CleanRange(hseBuf, paddedSize);
    config = (wc_hseAttrMUConfig_t*)(void*)hseBuf;

    srvDesc->hseSrv.getAttrReq.attrId = WC_HSE_MU_CONFIG_ATTR_ID;
    srvDesc->hseSrv.getAttrReq.attrLen = (uint32_t)sizeof(*config);
    srvDesc->hseSrv.getAttrReq.pAttr = WC_HSE_HOST_ADDR(config);

    sendRet = wc_HSE_SendServiceRequest(WC_HSE_MU_ADMIN, channel,
                                        (wc_hseSrvDescriptor_t*)srvDesc,
                                        &response);
    if (sendRet != 0) {
        wc_HSE_CleanupOrAbandon_ex(WC_HSE_MU_ADMIN, channel, srvDesc, hseBuf,
                                   (uint32_t)sizeof(*config), heap, response);
        return response;
    }

    WC_HSE_CACHE_INVALIDATE(hseBuf, paddedSize);
    if (config->muInstances[muToEnable].muConfig == WC_HSE_MU_ACTIVATED) {
        wc_HSE_CleanupOrAbandon_ex(WC_HSE_MU_ADMIN, channel, srvDesc, hseBuf,
                                   (uint32_t)sizeof(*config), heap,
                                   WC_HSE_SRV_RSP_OK);
        return WC_HSE_SRV_RSP_OK;
    }

    config->muInstances[muToEnable].muConfig = WC_HSE_MU_ACTIVATED;
    wc_HSE_CleanRange(hseBuf, paddedSize);

    XMEMSET((void*)srvDesc, 0, sizeof(wc_hseSrvDescriptor_t));
    srvDesc->srvId = WC_HSE_SRV_ID_SET_ATTR;
    srvDesc->hseSrv.setAttrReq.attrId = WC_HSE_MU_CONFIG_ATTR_ID;
    srvDesc->hseSrv.setAttrReq.attrLen = (uint32_t)sizeof(*config);
    srvDesc->hseSrv.setAttrReq.pAttr = WC_HSE_HOST_ADDR(config);

    (void)wc_HSE_SendServiceRequest(WC_HSE_MU_ADMIN, channel,
                                    (wc_hseSrvDescriptor_t*)srvDesc,
                                    &response);
    wc_HSE_CleanupOrAbandon_ex(WC_HSE_MU_ADMIN, channel, srvDesc, hseBuf,
                               (uint32_t)sizeof(*config), heap, response);
    return response;
}

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
