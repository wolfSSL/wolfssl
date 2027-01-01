/* hse_ecdh.c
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

/* S32K3 HSE ECDH HAL and CryptoCB key-handle shared secret computation. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

#if defined(HAVE_ECC) && defined(WOLFSSL_S32K3_ECC) && \
    defined(WC_RETURN_ECDH_HSE_KEY_HANDLE)

/* =============================================================================
 *  Helper Declarations
 * ===========================================================================*/

#if defined(HAVE_ECC_DHE) && defined(WOLFSSL_S32K3_ECDH)
static int wc_s32k3_ecdh_validate(const ecc_key* private_key,
                                  const ecc_key* public_key,
                                  const byte* out, const word32* outlen);
#endif

/* =============================================================================
 *  Callable Functions
 * ===========================================================================*/

uint32_t wc_HSE_EccSharedSecret_ex(wc_HSE_Context_t* hseCtxPriv,
                                   uint8_t muInstance, int8_t requestedCh,
                                   wc_HSE_Context_t* hseCtxPub,
                                   uint8_t *pSharedSecret,
                                   uint32_t *pSharedSecretLen, void* heap)
{
    volatile wc_hseSrvDescriptor_t* srvDesc;
    wc_hseKeyHandle_t targetKeyHandle;
    uint32_t          response = WC_HSE_SRV_RSP_GENERAL_ERROR;

    if (hseCtxPriv == NULL || hseCtxPub == NULL || pSharedSecret == NULL ||
        pSharedSecretLen == NULL ||
        *pSharedSecretLen != (uint32_t)sizeof(wc_hseKeyHandle_t) ||
        wc_HSE_IsInitialized() == 0U ||
        WC_HSE_INVALID_MU_CH(muInstance, requestedCh)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    XMEMCPY(&targetKeyHandle, pSharedSecret, sizeof(wc_hseKeyHandle_t));
    if (WC_HSE_IS_INVALID_KEY_HANDLE(targetKeyHandle)) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc = wc_HSE_PrepareDescriptor_ex(
        WC_HSE_SRV_ID_DH_COMPUTE_SHARED_SECRET, muInstance, requestedCh, heap);
    if (srvDesc == NULL) {
        return WC_HSE_SRV_RSP_INVALID_PARAM;
    }

    srvDesc->hseSrv.dhComputeSecretReq.privKeyHandle    =
        wc_hse_context_get_keyhandle(hseCtxPriv);
    srvDesc->hseSrv.dhComputeSecretReq.peerPubKeyHandle =
        wc_hse_context_get_keyhandle(hseCtxPub);
    srvDesc->hseSrv.dhComputeSecretReq.targetKeyHandle  = targetKeyHandle;

    (void)wc_HSE_SendServiceRequest(muInstance, requestedCh,
                                    (wc_hseSrvDescriptor_t*)srvDesc, &response);
    wc_HSE_CleanupOrAbandon_ex(muInstance, requestedCh, srvDesc, NULL, 0U,
                               heap, response);
    return response;
}

#ifdef WC_HSE_PUBLIC
uint32_t wc_HSE_EccSharedSecret(wc_HSE_Context_t* hseCtxPriv,
                                wc_HSE_Context_t* hseCtxPub,
                                uint8_t* pSharedSecret,
                                uint32_t* pSharedSecretLen)
{
    int8_t channel;
    uint32_t ret;

    ret = wc_HSE_AcquireDefChannel(&channel);
    if (ret != WC_HSE_SRV_RSP_OK) {
        return ret;
    }
    ret = wc_HSE_EccSharedSecret_ex(hseCtxPriv, WC_HSE_MU_DEFAULT, channel,
                                    hseCtxPub, pSharedSecret, pSharedSecretLen,
                                    NULL);
    wc_MU_ReleaseChannel(WC_HSE_MU_DEFAULT, channel);
    return ret;
}
#endif /* WC_HSE_PUBLIC */

#if defined(HAVE_ECC_DHE) && defined(WOLFSSL_S32K3_ECDH)

int wc_s32k3_ecc_shared_secret_ex(ecc_key* private_key, ecc_key* public_key,
                                  byte* out, word32* outlen, int8_t channel)
{
    int      ret;
    uint32_t hseRsp;
    uint32_t secretLen;

    ret = wc_s32k3_ecdh_validate(private_key, public_key, out, outlen);
    if (ret != 0) {
        return ret;
    }

    ret = wc_s32k3_ecc_ensure_ctx(private_key);
    if (ret != 0) {
        return ret;
    }
    ret = wc_s32k3_ecc_ensure_ctx(public_key);
    if (ret != 0) {
        return ret;
    }
    if (((wc_HSE_Context_t*)private_key->devCtx)->hseContextValid ==
            WC_HSE_ECC_CTX_FAILED ||
        ((wc_HSE_Context_t*)public_key->devCtx)->hseContextValid ==
            WC_HSE_ECC_CTX_FAILED) {
        return WC_HW_E;
    }

    secretLen = (uint32_t)(*outlen);
    hseRsp = wc_HSE_EccSharedSecret_ex((wc_HSE_Context_t*)private_key->devCtx,
                                       private_key->id[WC_HSE_ID_MU], channel,
                                       (wc_HSE_Context_t*)public_key->devCtx,
                                       out, &secretLen, private_key->heap);
    if (hseRsp != WC_HSE_SRV_RSP_OK) {
        return wc_HSE_MapRsp(hseRsp);
    }

    *outlen = (word32)secretLen;
    return 0;
}

int wc_s32k3_ecc_shared_secret(ecc_key* private_key, ecc_key* public_key,
                               byte* out, word32* outlen)
{
    int    ret;
    int8_t channel;

    ret = wc_s32k3_ecdh_validate(private_key, public_key, out, outlen);
    if (ret != 0) {
        return ret;
    }
    ret = wc_MU_AcquireChannel(private_key->id[WC_HSE_ID_MU],
                               WC_HSE_CHANNEL_ANY, &channel);
    if (ret != 0) {
        return ret;
    }
    ret = wc_s32k3_ecc_shared_secret_ex(private_key, public_key, out, outlen,
                                        channel);
    wc_MU_ReleaseChannel(private_key->id[WC_HSE_ID_MU], channel);
    return ret;
}

/* =============================================================================
 *  Helper Functions
 * ===========================================================================*/

static int wc_s32k3_ecdh_validate(const ecc_key* private_key,
                                  const ecc_key* public_key,
                                  const byte* out, const word32* outlen)
{
    if (private_key == NULL || public_key == NULL || out == NULL ||
        outlen == NULL) {
        return BAD_FUNC_ARG;
    }
    if (private_key->idLen == 0) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (!wc_S32K3_IsOwnDevId(private_key->devId)) {
        return wc_s32k3_ecc_sw_check(private_key);
    }
    if (private_key->idLen != WC_HSE_ID_MIN_LEN ||
        private_key->id[WC_HSE_ID_MU] >= WC_HSE_NUM_MU_INSTANCES) {
        return BAD_FUNC_ARG;
    }
    if (*outlen != (word32)sizeof(wc_hseKeyHandle_t) ||
        public_key->devId != private_key->devId ||
        public_key->idLen != WC_HSE_ID_MIN_LEN) {
        return wc_s32k3_ecc_sw_check(private_key);
    }
    if (private_key->dp != NULL && public_key->dp != NULL &&
        private_key->dp->id != public_key->dp->id) {
        return ECC_BAD_ARG_E;
    }
    return 0;
}

#endif /* HAVE_ECC_DHE && WOLFSSL_S32K3_ECDH */
#endif /* HAVE_ECC && WOLFSSL_S32K3_ECC && WC_RETURN_ECDH_HSE_KEY_HANDLE */
#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 */
