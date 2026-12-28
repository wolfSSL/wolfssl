/* hse_provision.h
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

#ifndef WC_S32K3_HSE_PROVISION_H
#define WC_S32K3_HSE_PROVISION_H

#include <wolfssl/wolfcrypt/settings.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/hse_port.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(BUILDING_WOLFSSL) || defined(WC_HSE_PUBLIC)
#ifdef WC_TEST_FORMAT_KEY_CATALOGS
/* Built-in test catalog tables (not for production; zero-terminated).
 * Layout varies with WC_HSE_TEST_CATALOG_COMPACT, SHE, and extra entries. */
WC_HSE_API extern const wc_hseKeyGroupCfgEntry_t NVM_Catalog[];
WC_HSE_API extern const wc_hseKeyGroupCfgEntry_t RAM_Catalog[];
#define wc_HSE_TestNvmCatalog NVM_Catalog
#define wc_HSE_TestRamCatalog RAM_Catalog
#endif

/* Format HSE NVM & RAM catalogs (reformats keys; tables HSE-reachable, zero-
 * terminated, valid until completion/reclaim). Returns OK, INVALID_PARAM,
 * TIMEOUT, or HSE service response (e.g. NOT_ALLOWED/GENERAL_ERROR). */
WC_HSE_API uint32_t wc_HSE_FormatKeyCatalogs_ex(
    uint8_t muInstance, int8_t requestedCh,
    const wc_hseKeyGroupCfgEntry_t* pNvmCatalog,
    const wc_hseKeyGroupCfgEntry_t* pRamCatalog, void* heap);
/* Default-MU wrapper with heap hint (acquires on WC_HSE_MU_DEFAULT; returns
 * (uint32_t)WC_HW_E if HSE uninit, (uint32_t)acqRet on channel acquire error,
 * or WC_HSE_SRV_RSP_*). */
WC_HSE_API uint32_t wc_HSE_FormatKeyCatalogs_heap(
    const wc_hseKeyGroupCfgEntry_t* pNvmCatalog,
    const wc_hseKeyGroupCfgEntry_t* pRamCatalog, void* heap);
/* Default-MU wrapper with NULL heap hint. */
WC_HSE_API uint32_t wc_HSE_FormatKeyCatalogs(
    const wc_hseKeyGroupCfgEntry_t* pNvmCatalog,
    const wc_hseKeyGroupCfgEntry_t* pRamCatalog);

#ifdef WC_TEST_FORMAT_KEY_CATALOGS
/* Format both catalogs with NVM_Catalog/RAM_Catalog. */
WC_HSE_API uint32_t wc_HSE_FormatNvmKeyCatalog(void);
#define wc_HSE_FormatTestKeyCatalogs wc_HSE_FormatNvmKeyCatalog
#endif

/* Activate non-zero MU instance via MU0 GET_ATTR/SET_ATTR (persisted in NVM;
 * returns OK if already active, INVALID_PARAM on bad MU, (uint32_t)WC_HW_E if
 * HSE uninit, (uint32_t)acqRet on acquire failure, or WC_HSE_SRV_RSP_*). */
WC_HSE_API uint32_t wc_HSE_MuInit_heap(uint8_t muToEnable, void* heap);
WC_HSE_API uint32_t wc_HSE_MuInit(uint8_t muToEnable);
#endif /* BUILDING_WOLFSSL || WC_HSE_PUBLIC */

#ifdef __cplusplus
}
#endif

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
#endif /* WC_S32K3_HSE_PROVISION_H */
