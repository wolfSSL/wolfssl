/* hse_util.c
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

/* S32K3 HSE context and key-ID management helpers. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

/* =============================================================================
 *  File-Scoped Macros
 * ===========================================================================*/

#define WC_HSE_U16_LO_BYTE(v)          ((byte)((v) & 0xFFU))
#define WC_HSE_U16_HI_BYTE(v)          ((byte)(((v) >> 8) & 0xFFU))
#define WC_HSE_U16_FROM_BYTES(lo, hi) \
    ((word16)((word16)(lo) | ((word16)(hi) << 8)))

/* =============================================================================
 *  HSE Context & Key-ID Flag Management
 * ===========================================================================*/

/* Live allocated wc_HSE_Context_t count; guards CryptoCB unregister. */
static uint32_t s_hseLiveCtxCount = 0U;

uint32_t wc_hse_live_context_count(void)
{
    uint32_t primask = 0U;
    uint32_t count;

    WC_HSE_IRQ_SAVE_DISABLE(primask);
    count = s_hseLiveCtxCount;
    WC_HSE_IRQ_RESTORE(primask);
    return count;
}

int wc_hse_context_init_ext(wc_HSE_Context_t** hseCtx, uint32_t hseKeySlot,
                            uint32_t hseKeyGroup, uint32_t hseKeyCatalog,
                            void* heap)
{
    uint32_t primask = 0U;

    if (hseCtx == NULL) {
        return BAD_FUNC_ARG;
    }

    *hseCtx = (wc_HSE_Context_t*)XMALLOC(sizeof(wc_HSE_Context_t), heap,
                                         DYNAMIC_TYPE_TMP_BUFFER);
    if (*hseCtx == NULL) {
        return MEMORY_E;
    }

    XMEMSET(*hseCtx, 0, sizeof(wc_HSE_Context_t));

    (*hseCtx)->hseKeySlot    = hseKeySlot;
    (*hseCtx)->hseKeyGroup   = hseKeyGroup;
    (*hseCtx)->hseKeyCatalog = hseKeyCatalog;

    WC_HSE_IRQ_SAVE_DISABLE(primask);
    s_hseLiveCtxCount++;
    WC_HSE_IRQ_RESTORE(primask);

    return 0;
}

int wc_hse_context_free_ext(wc_HSE_Context_t* hseCtx, void* heap)
{
    uint32_t primask = 0U;

    if (hseCtx == NULL) {
        return 0;
    }

    if (hseCtx->hseInternalContext != NULL) {
        wc_ForceZero(hseCtx->hseInternalContext,
                     hseCtx->hseInternalContextSize);
        XFREE(hseCtx->hseInternalContext, heap, DYNAMIC_TYPE_TMP_BUFFER);
    }
    wc_ForceZero(hseCtx, sizeof(wc_HSE_Context_t));
    XFREE(hseCtx, heap, DYNAMIC_TYPE_TMP_BUFFER);

    WC_HSE_IRQ_SAVE_DISABLE(primask);
    if (s_hseLiveCtxCount > 0U) {
        s_hseLiveCtxCount--;
    }
    WC_HSE_IRQ_RESTORE(primask);

    return 0;
}

int wc_hse_context_set_stream_wait(wc_HSE_Context_t* hseCtx, int waitForStream)
{
    if (hseCtx == NULL) {
        return BAD_FUNC_ARG;
    }

    hseCtx->hseStreamWait = (waitForStream != 0);
    return 0;
}

int wc_HSE_IdSetFlags(byte* id, word16 flags)
{
    if (id == NULL) {
        return BAD_FUNC_ARG;
    }
    id[WC_HSE_ID_FLAGS_LO] = WC_HSE_U16_LO_BYTE(flags);
    id[WC_HSE_ID_FLAGS_HI] = WC_HSE_U16_HI_BYTE(flags);
    return 0;
}

word16 wc_HSE_IdGetFlags(const byte* id)
{
    if (id == NULL) {
        return 0;
    }
    return WC_HSE_U16_FROM_BYTES(id[WC_HSE_ID_FLAGS_LO],
                                 id[WC_HSE_ID_FLAGS_HI]);
}

int wc_hse_context_init(wc_HSE_Context_t** hseCtx, uint32_t hseKeySlot,
                        uint32_t hseKeyGroup, uint32_t hseKeyCatalog)
{
    return wc_hse_context_init_ext(hseCtx, hseKeySlot, hseKeyGroup,
                                   hseKeyCatalog, NULL);
}

int wc_hse_context_free(wc_HSE_Context_t* hseCtx)
{
    return wc_hse_context_free_ext(hseCtx, NULL);
}

int wc_HSE_MapRsp(uint32_t hseRsp)
{
    if (hseRsp == WC_HSE_SRV_RSP_OK) {
        return 0;
    }
    if (hseRsp == WC_HSE_SRV_RSP_TIMEOUT) {
        return WC_TIMEOUT_E;
    }
    return WC_HW_E;
}

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
