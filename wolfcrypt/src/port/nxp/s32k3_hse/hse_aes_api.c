/* hse_aes_api.c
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

/* Public/HAL convenience wrappers for NXP S32K3 HSE AES (explicit-channel _ex
 * and auto-channel CBC, ECB, GCM, and streaming AEAD wrappers). Core AES +
 * CryptoCB live in hse_aes.c; key import lives in hse_keystore.c. */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_S32) && defined(WOLFSSL_S32K3) && \
    defined(WOLFSSL_S32K3_AES) && defined(WC_HSE_PUBLIC)

#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_port.h>
#include <wolfssl/wolfcrypt/port/nxp/s32k3_hse/s32k3_hse_internal.h>

uint32_t wc_HSE_AES_CBC_Encrypt(wc_HSE_Context_t* hseCtx, const uint8_t* pIV,
                                const uint8_t* pPlaintext,
                                uint32_t plaintextLen, uint8_t* pCiphertext,
                                uint32_t* pCiphertextLen)
{
    return wc_HSE_Aes_AutoRun(hseCtx, WC_HSE_CIPHER_BLOCK_MODE_CBC,
                               WC_HSE_CIPHER_DIR_ENCRYPT, pIV, pPlaintext,
                               plaintextLen, pCiphertext, pCiphertextLen,
                               WC_HSE_AES_MODE_AUTO);
}

uint32_t wc_HSE_AES_CBC_Decrypt(wc_HSE_Context_t* hseCtx, const uint8_t* pIV,
                                const uint8_t* pCiphertext,
                                uint32_t ciphertextLen, uint8_t* pPlaintext,
                                uint32_t* pPlaintextLen)
{
    return wc_HSE_Aes_AutoRun(hseCtx, WC_HSE_CIPHER_BLOCK_MODE_CBC,
                               WC_HSE_CIPHER_DIR_DECRYPT, pIV, pCiphertext,
                               ciphertextLen, pPlaintext, pPlaintextLen,
                               WC_HSE_AES_MODE_AUTO);
}

#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
uint32_t wc_HSE_AES_ECB(wc_HSE_Context_t* hseCtx, uint8_t cipherDir,
                        const uint8_t* pInput, uint32_t inputLen,
                        uint8_t* pOutput, uint32_t* pOutputLen)
{
    return wc_HSE_Aes_AutoRun(hseCtx, WC_HSE_CIPHER_BLOCK_MODE_ECB,
                               cipherDir, NULL, pInput, inputLen, pOutput,
                               pOutputLen, WC_HSE_AES_MODE_AUTO);
}
#endif

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_AES_CBC_Encrypt_alloc(wc_HSE_Context_t* hseCtx,
                                      const uint8_t* pIV,
                                      const uint8_t* pPlaintext,
                                      uint32_t plaintextLen,
                                      uint8_t* pCiphertext,
                                      uint32_t* pCiphertextLen)
{
    return wc_HSE_Aes_AutoRun(hseCtx, WC_HSE_CIPHER_BLOCK_MODE_CBC,
                               WC_HSE_CIPHER_DIR_ENCRYPT, pIV, pPlaintext,
                               plaintextLen, pCiphertext, pCiphertextLen,
                               WC_HSE_AES_MODE_BOUNCE);
}

uint32_t wc_HSE_AES_CBC_Decrypt_alloc(wc_HSE_Context_t* hseCtx,
                                      const uint8_t* pIV,
                                      const uint8_t* pCiphertext,
                                      uint32_t ciphertextLen,
                                      uint8_t* pPlaintext,
                                      uint32_t* pPlaintextLen)
{
    return wc_HSE_Aes_AutoRun(hseCtx, WC_HSE_CIPHER_BLOCK_MODE_CBC,
                               WC_HSE_CIPHER_DIR_DECRYPT, pIV, pCiphertext,
                               ciphertextLen, pPlaintext, pPlaintextLen,
                               WC_HSE_AES_MODE_BOUNCE);
}

#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
uint32_t wc_HSE_AES_ECB_alloc(wc_HSE_Context_t* hseCtx, uint8_t cipherDir,
                              const uint8_t* pInput, uint32_t inputLen,
                              uint8_t* pOutput, uint32_t* pOutputLen)
{
    return wc_HSE_Aes_AutoRun(hseCtx, WC_HSE_CIPHER_BLOCK_MODE_ECB,
                               cipherDir, NULL, pInput, inputLen, pOutput,
                               pOutputLen, WC_HSE_AES_MODE_BOUNCE);
}
#endif
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_AES_CBC_Encrypt_native(wc_HSE_Context_t* hseCtx,
                                       const uint8_t* pIV,
                                       const uint8_t* pPlaintext,
                                       uint32_t plaintextLen,
                                       uint8_t* pCiphertext,
                                       uint32_t* pCiphertextLen)
{
    return wc_HSE_Aes_AutoRun(hseCtx, WC_HSE_CIPHER_BLOCK_MODE_CBC,
                               WC_HSE_CIPHER_DIR_ENCRYPT, pIV, pPlaintext,
                               plaintextLen, pCiphertext, pCiphertextLen,
                               WC_HSE_AES_MODE_NATIVE);
}

uint32_t wc_HSE_AES_CBC_Decrypt_native(wc_HSE_Context_t* hseCtx,
                                       const uint8_t* pIV,
                                       const uint8_t* pCiphertext,
                                       uint32_t ciphertextLen,
                                       uint8_t* pPlaintext,
                                       uint32_t* pPlaintextLen)
{
    return wc_HSE_Aes_AutoRun(hseCtx, WC_HSE_CIPHER_BLOCK_MODE_CBC,
                               WC_HSE_CIPHER_DIR_DECRYPT, pIV, pCiphertext,
                               ciphertextLen, pPlaintext, pPlaintextLen,
                               WC_HSE_AES_MODE_NATIVE);
}

#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
uint32_t wc_HSE_AES_ECB_native(wc_HSE_Context_t* hseCtx, uint8_t cipherDir,
                               const uint8_t* pInput, uint32_t inputLen,
                               uint8_t* pOutput, uint32_t* pOutputLen)
{
    return wc_HSE_Aes_AutoRun(hseCtx, WC_HSE_CIPHER_BLOCK_MODE_ECB,
                               cipherDir, NULL, pInput, inputLen, pOutput,
                               pOutputLen, WC_HSE_AES_MODE_NATIVE);
}
#endif
#endif /* WC_HSE_ZERO_COPY_ENABLED */

#ifdef HAVE_AESGCM
uint32_t wc_HSE_AES_GCM_Encrypt(wc_HSE_Context_t* hseCtx, const uint8_t* pIV,
                                uint32_t ivLen, const uint8_t* pAAD,
                                uint32_t aadLen, const uint8_t* pPlaintext,
                                uint32_t plaintextLen, uint8_t* pCiphertext,
                                uint8_t* pTag, uint32_t tagLen)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = pPlaintext;
    io.inputLen = plaintextLen;
    io.pOutput = pCiphertext;
    io.pTag = pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_ONE_PASS;
    io.streamId = WC_HSE_STREAM_ID_UNUSED;
    io.cipherDir = WC_HSE_CIPHER_DIR_ENCRYPT;
    io.dmaMode = WC_HSE_AES_MODE_AUTO;
    return wc_HSE_Aead_AutoRun(hseCtx, &io);
}

uint32_t wc_HSE_AES_GCM_Decrypt(wc_HSE_Context_t* hseCtx, const uint8_t* pIV,
                                uint32_t ivLen, const uint8_t* pAAD,
                                uint32_t aadLen, const uint8_t* pCiphertext,
                                uint32_t ciphertextLen, uint8_t* pPlaintext,
                                const uint8_t* pTag, uint32_t tagLen)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = pCiphertext;
    io.inputLen = ciphertextLen;
    io.pOutput = pPlaintext;
    io.pTag = (uint8_t*)pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_ONE_PASS;
    io.streamId = WC_HSE_STREAM_ID_UNUSED;
    io.cipherDir = WC_HSE_CIPHER_DIR_DECRYPT;
    io.dmaMode = WC_HSE_AES_MODE_AUTO;
    return wc_HSE_Aead_AutoRun(hseCtx, &io);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_AES_GCM_Encrypt_alloc(wc_HSE_Context_t* hseCtx,
                                      const uint8_t* pIV, uint32_t ivLen,
                                      const uint8_t* pAAD, uint32_t aadLen,
                                      const uint8_t* pPlaintext,
                                      uint32_t plaintextLen,
                                      uint8_t* pCiphertext, uint8_t* pTag,
                                      uint32_t tagLen)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = pPlaintext;
    io.inputLen = plaintextLen;
    io.pOutput = pCiphertext;
    io.pTag = pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_ONE_PASS;
    io.streamId = WC_HSE_STREAM_ID_UNUSED;
    io.cipherDir = WC_HSE_CIPHER_DIR_ENCRYPT;
    io.dmaMode = WC_HSE_AES_MODE_BOUNCE;
    return wc_HSE_Aead_AutoRun(hseCtx, &io);
}

uint32_t wc_HSE_AES_GCM_Decrypt_alloc(wc_HSE_Context_t* hseCtx,
                                      const uint8_t* pIV, uint32_t ivLen,
                                      const uint8_t* pAAD, uint32_t aadLen,
                                      const uint8_t* pCiphertext,
                                      uint32_t ciphertextLen,
                                      uint8_t* pPlaintext, const uint8_t* pTag,
                                      uint32_t tagLen)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = pCiphertext;
    io.inputLen = ciphertextLen;
    io.pOutput = pPlaintext;
    io.pTag = (uint8_t*)pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_ONE_PASS;
    io.streamId = WC_HSE_STREAM_ID_UNUSED;
    io.cipherDir = WC_HSE_CIPHER_DIR_DECRYPT;
    io.dmaMode = WC_HSE_AES_MODE_BOUNCE;
    return wc_HSE_Aead_AutoRun(hseCtx, &io);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_AES_GCM_Encrypt_native(wc_HSE_Context_t* hseCtx,
                                       const uint8_t* pIV, uint32_t ivLen,
                                       const uint8_t* pAAD, uint32_t aadLen,
                                       const uint8_t* pPlaintext,
                                       uint32_t plaintextLen,
                                       uint8_t* pCiphertext, uint8_t* pTag,
                                       uint32_t tagLen)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = pPlaintext;
    io.inputLen = plaintextLen;
    io.pOutput = pCiphertext;
    io.pTag = pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_ONE_PASS;
    io.streamId = WC_HSE_STREAM_ID_UNUSED;
    io.cipherDir = WC_HSE_CIPHER_DIR_ENCRYPT;
    io.dmaMode = WC_HSE_AES_MODE_NATIVE;
    return wc_HSE_Aead_AutoRun(hseCtx, &io);
}

uint32_t wc_HSE_AES_GCM_Decrypt_native(wc_HSE_Context_t* hseCtx,
                                       const uint8_t* pIV, uint32_t ivLen,
                                       const uint8_t* pAAD, uint32_t aadLen,
                                       const uint8_t* pCiphertext,
                                       uint32_t ciphertextLen,
                                       uint8_t* pPlaintext,
                                       const uint8_t* pTag, uint32_t tagLen)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = pCiphertext;
    io.inputLen = ciphertextLen;
    io.pOutput = pPlaintext;
    io.pTag = (uint8_t*)pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_ONE_PASS;
    io.streamId = WC_HSE_STREAM_ID_UNUSED;
    io.cipherDir = WC_HSE_CIPHER_DIR_DECRYPT;
    io.dmaMode = WC_HSE_AES_MODE_NATIVE;
    return wc_HSE_Aead_AutoRun(hseCtx, &io);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_AEAD_Start(wc_HSE_Context_t* hseCtx, uint8_t streamId,
                           uint8_t cipherDir, const uint8_t* pIV,
                           uint32_t ivLen, const uint8_t* pAAD,
                           uint32_t aadLen)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = NULL;
    io.inputLen = 0U;
    io.pOutput = NULL;
    io.pTag = NULL;
    io.tagLen = 0U;
    io.accessMode = WC_HSE_ACCESS_MODE_START;
    io.streamId = streamId;
    io.cipherDir = cipherDir;
    io.dmaMode = WC_HSE_AES_MODE_AUTO;
    return wc_HSE_Aead_AutoRun(hseCtx, &io);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_AEAD_Start_alloc(wc_HSE_Context_t* hseCtx, uint8_t streamId,
                                 uint8_t cipherDir, const uint8_t* pIV,
                                 uint32_t ivLen, const uint8_t* pAAD,
                                 uint32_t aadLen)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = NULL;
    io.inputLen = 0U;
    io.pOutput = NULL;
    io.pTag = NULL;
    io.tagLen = 0U;
    io.accessMode = WC_HSE_ACCESS_MODE_START;
    io.streamId = streamId;
    io.cipherDir = cipherDir;
    io.dmaMode = WC_HSE_AES_MODE_BOUNCE;
    return wc_HSE_Aead_AutoRun(hseCtx, &io);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_AEAD_Start_native(wc_HSE_Context_t* hseCtx, uint8_t streamId,
                                  uint8_t cipherDir, const uint8_t* pIV,
                                  uint32_t ivLen, const uint8_t* pAAD,
                                  uint32_t aadLen)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = NULL;
    io.inputLen = 0U;
    io.pOutput = NULL;
    io.pTag = NULL;
    io.tagLen = 0U;
    io.accessMode = WC_HSE_ACCESS_MODE_START;
    io.streamId = streamId;
    io.cipherDir = cipherDir;
    io.dmaMode = WC_HSE_AES_MODE_NATIVE;
    return wc_HSE_Aead_AutoRun(hseCtx, &io);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_AEAD_Update(uint8_t streamId, const uint8_t* pInput,
                            uint32_t inputLen, uint8_t* pOutput)
{
    wc_HSE_AeadIo io;

    io.pIV = NULL;
    io.ivLen = 0U;
    io.pAAD = NULL;
    io.aadLen = 0U;
    io.pInput = pInput;
    io.inputLen = inputLen;
    io.pOutput = pOutput;
    io.pTag = NULL;
    io.tagLen = 0U;
    io.accessMode = WC_HSE_ACCESS_MODE_UPDATE;
    io.streamId = streamId;
    io.cipherDir = 0U;
    io.dmaMode = WC_HSE_AES_MODE_AUTO;
    return wc_HSE_Aead_AutoRun(NULL, &io);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_AEAD_Update_alloc(uint8_t streamId, const uint8_t* pInput,
                                  uint32_t inputLen, uint8_t* pOutput)
{
    wc_HSE_AeadIo io;

    io.pIV = NULL;
    io.ivLen = 0U;
    io.pAAD = NULL;
    io.aadLen = 0U;
    io.pInput = pInput;
    io.inputLen = inputLen;
    io.pOutput = pOutput;
    io.pTag = NULL;
    io.tagLen = 0U;
    io.accessMode = WC_HSE_ACCESS_MODE_UPDATE;
    io.streamId = streamId;
    io.cipherDir = 0U;
    io.dmaMode = WC_HSE_AES_MODE_BOUNCE;
    return wc_HSE_Aead_AutoRun(NULL, &io);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_AEAD_Update_native(uint8_t streamId, const uint8_t* pInput,
                                   uint32_t inputLen, uint8_t* pOutput)
{
    wc_HSE_AeadIo io;

    io.pIV = NULL;
    io.ivLen = 0U;
    io.pAAD = NULL;
    io.aadLen = 0U;
    io.pInput = pInput;
    io.inputLen = inputLen;
    io.pOutput = pOutput;
    io.pTag = NULL;
    io.tagLen = 0U;
    io.accessMode = WC_HSE_ACCESS_MODE_UPDATE;
    io.streamId = streamId;
    io.cipherDir = 0U;
    io.dmaMode = WC_HSE_AES_MODE_NATIVE;
    return wc_HSE_Aead_AutoRun(NULL, &io);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_AEAD_Finish(uint8_t streamId, uint8_t cipherDir,
                            const uint8_t* pInput, uint32_t inputLen,
                            uint8_t* pOutput, uint8_t* pTag, uint32_t tagLen)
{
    wc_HSE_AeadIo io;

    io.pIV = NULL;
    io.ivLen = 0U;
    io.pAAD = NULL;
    io.aadLen = 0U;
    io.pInput = pInput;
    io.inputLen = inputLen;
    io.pOutput = pOutput;
    io.pTag = pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_FINISH;
    io.streamId = streamId;
    io.cipherDir = cipherDir;
    io.dmaMode = WC_HSE_AES_MODE_AUTO;
    return wc_HSE_Aead_AutoRun(NULL, &io);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_AEAD_Finish_alloc(uint8_t streamId, uint8_t cipherDir,
                                  const uint8_t* pInput, uint32_t inputLen,
                                  uint8_t* pOutput, uint8_t* pTag,
                                  uint32_t tagLen)
{
    wc_HSE_AeadIo io;

    io.pIV = NULL;
    io.ivLen = 0U;
    io.pAAD = NULL;
    io.aadLen = 0U;
    io.pInput = pInput;
    io.inputLen = inputLen;
    io.pOutput = pOutput;
    io.pTag = pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_FINISH;
    io.streamId = streamId;
    io.cipherDir = cipherDir;
    io.dmaMode = WC_HSE_AES_MODE_BOUNCE;
    return wc_HSE_Aead_AutoRun(NULL, &io);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_AEAD_Finish_native(uint8_t streamId, uint8_t cipherDir,
                                   const uint8_t* pInput, uint32_t inputLen,
                                   uint8_t* pOutput, uint8_t* pTag,
                                   uint32_t tagLen)
{
    wc_HSE_AeadIo io;

    io.pIV = NULL;
    io.ivLen = 0U;
    io.pAAD = NULL;
    io.aadLen = 0U;
    io.pInput = pInput;
    io.inputLen = inputLen;
    io.pOutput = pOutput;
    io.pTag = pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_FINISH;
    io.streamId = streamId;
    io.cipherDir = cipherDir;
    io.dmaMode = WC_HSE_AES_MODE_NATIVE;
    return wc_HSE_Aead_AutoRun(NULL, &io);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */
#endif /* HAVE_AESGCM */

/* =============================================================================
 *  Explicit-Channel (_ex) Public HAL Wrappers
 * ===========================================================================*/

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_AES_CBC_Encrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                         uint8_t muInstance,
                                         int8_t requestedCh,
                                         const uint8_t* pIV,
                                         const uint8_t* pPlaintext,
                                         uint32_t plaintextLen,
                                         uint8_t* pCiphertext,
                                         uint32_t* pCiphertextLen, void* heap)
{
    return wc_HSE_Aes_Run(hseCtx, muInstance, requestedCh,
                          WC_HSE_CIPHER_BLOCK_MODE_CBC,
                          WC_HSE_CIPHER_DIR_ENCRYPT, pIV, pPlaintext,
                          plaintextLen, pCiphertext, pCiphertextLen,
                          WC_HSE_AES_MODE_BOUNCE, heap);
}

uint32_t wc_HSE_AES_CBC_Decrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                         uint8_t muInstance,
                                         int8_t requestedCh,
                                         const uint8_t* pIV,
                                         const uint8_t* pCiphertext,
                                         uint32_t ciphertextLen,
                                         uint8_t* pPlaintext,
                                         uint32_t* pPlaintextLen, void* heap)
{
    return wc_HSE_Aes_Run(hseCtx, muInstance, requestedCh,
                          WC_HSE_CIPHER_BLOCK_MODE_CBC,
                          WC_HSE_CIPHER_DIR_DECRYPT, pIV, pCiphertext,
                          ciphertextLen, pPlaintext, pPlaintextLen,
                          WC_HSE_AES_MODE_BOUNCE, heap);
}

#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
uint32_t wc_HSE_AES_ECB_alloc_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                 int8_t requestedCh, uint8_t cipherDir,
                                 const uint8_t* pInput, uint32_t inputLen,
                                 uint8_t* pOutput, uint32_t* pOutputLen,
                                 void* heap)
{
    return wc_HSE_Aes_Run(hseCtx, muInstance, requestedCh,
                          WC_HSE_CIPHER_BLOCK_MODE_ECB, cipherDir, NULL,
                          pInput, inputLen, pOutput, pOutputLen,
                          WC_HSE_AES_MODE_BOUNCE, heap);
}
#endif
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_AES_CBC_Encrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                          uint8_t muInstance,
                                          int8_t requestedCh,
                                          const uint8_t* pIV,
                                          const uint8_t* pPlaintext,
                                          uint32_t plaintextLen,
                                          uint8_t* pCiphertext,
                                          uint32_t* pCiphertextLen, void* heap)
{
    return wc_HSE_Aes_Run(hseCtx, muInstance, requestedCh,
                          WC_HSE_CIPHER_BLOCK_MODE_CBC,
                          WC_HSE_CIPHER_DIR_ENCRYPT, pIV, pPlaintext,
                          plaintextLen, pCiphertext, pCiphertextLen,
                          WC_HSE_AES_MODE_NATIVE, heap);
}

uint32_t wc_HSE_AES_CBC_Decrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                          uint8_t muInstance,
                                          int8_t requestedCh,
                                          const uint8_t* pIV,
                                          const uint8_t* pCiphertext,
                                          uint32_t ciphertextLen,
                                          uint8_t* pPlaintext,
                                          uint32_t* pPlaintextLen, void* heap)
{
    return wc_HSE_Aes_Run(hseCtx, muInstance, requestedCh,
                          WC_HSE_CIPHER_BLOCK_MODE_CBC,
                          WC_HSE_CIPHER_DIR_DECRYPT, pIV, pCiphertext,
                          ciphertextLen, pPlaintext, pPlaintextLen,
                          WC_HSE_AES_MODE_NATIVE, heap);
}

#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
uint32_t wc_HSE_AES_ECB_native_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                                  int8_t requestedCh, uint8_t cipherDir,
                                  const uint8_t* pInput, uint32_t inputLen,
                                  uint8_t* pOutput, uint32_t* pOutputLen,
                                  void* heap)
{
    return wc_HSE_Aes_Run(hseCtx, muInstance, requestedCh,
                          WC_HSE_CIPHER_BLOCK_MODE_ECB, cipherDir, NULL,
                          pInput, inputLen, pOutput, pOutputLen,
                          WC_HSE_AES_MODE_NATIVE, heap);
}
#endif
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_AES_CBC_Encrypt_ex(wc_HSE_Context_t* hseCtx,
                                   uint8_t muInstance, int8_t requestedCh,
                                   const uint8_t* pIV,
                                   const uint8_t* pPlaintext,
                                   uint32_t plaintextLen,
                                   uint8_t* pCiphertext,
                                   uint32_t* pCiphertextLen, void* heap)
{
    return wc_HSE_Aes_Run(hseCtx, muInstance, requestedCh,
                          WC_HSE_CIPHER_BLOCK_MODE_CBC,
                          WC_HSE_CIPHER_DIR_ENCRYPT, pIV, pPlaintext,
                          plaintextLen, pCiphertext, pCiphertextLen,
                          WC_HSE_AES_MODE_AUTO, heap);
}

uint32_t wc_HSE_AES_CBC_Decrypt_ex(wc_HSE_Context_t* hseCtx,
                                   uint8_t muInstance, int8_t requestedCh,
                                   const uint8_t* pIV,
                                   const uint8_t* pCiphertext,
                                   uint32_t ciphertextLen, uint8_t* pPlaintext,
                                   uint32_t* pPlaintextLen, void* heap)
{
    return wc_HSE_Aes_Run(hseCtx, muInstance, requestedCh,
                          WC_HSE_CIPHER_BLOCK_MODE_CBC,
                          WC_HSE_CIPHER_DIR_DECRYPT, pIV, pCiphertext,
                          ciphertextLen, pPlaintext, pPlaintextLen,
                          WC_HSE_AES_MODE_AUTO, heap);
}

#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT)
uint32_t wc_HSE_AES_ECB_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                           int8_t requestedCh, uint8_t cipherDir,
                           const uint8_t* pInput, uint32_t inputLen,
                           uint8_t* pOutput, uint32_t* pOutputLen, void* heap)
{
    return wc_HSE_Aes_Run(hseCtx, muInstance, requestedCh,
                          WC_HSE_CIPHER_BLOCK_MODE_ECB, cipherDir, NULL,
                          pInput, inputLen, pOutput, pOutputLen,
                          WC_HSE_AES_MODE_AUTO, heap);
}
#endif

#ifdef HAVE_AESGCM
#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_AES_GCM_Encrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                         uint8_t muInstance,
                                         int8_t requestedCh,
                                         const uint8_t* pIV, uint32_t ivLen,
                                         const uint8_t* pAAD, uint32_t aadLen,
                                         const uint8_t* pPlaintext,
                                         uint32_t plaintextLen,
                                         uint8_t* pCiphertext, uint8_t* pTag,
                                         uint32_t tagLen, void* heap)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = pPlaintext;
    io.inputLen = plaintextLen;
    io.pOutput = pCiphertext;
    io.pTag = pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_ONE_PASS;
    io.streamId = WC_HSE_STREAM_ID_UNUSED;
    io.cipherDir = WC_HSE_CIPHER_DIR_ENCRYPT;
    io.dmaMode = WC_HSE_AES_MODE_BOUNCE;
    return wc_HSE_Aead_Run(hseCtx, muInstance, requestedCh, &io, heap);
}

uint32_t wc_HSE_AES_GCM_Decrypt_alloc_ex(wc_HSE_Context_t* hseCtx,
                                         uint8_t muInstance,
                                         int8_t requestedCh,
                                         const uint8_t* pIV, uint32_t ivLen,
                                         const uint8_t* pAAD, uint32_t aadLen,
                                         const uint8_t* pCiphertext,
                                         uint32_t ciphertextLen,
                                         uint8_t* pPlaintext,
                                         const uint8_t* pTag, uint32_t tagLen,
                                         void* heap)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = pCiphertext;
    io.inputLen = ciphertextLen;
    io.pOutput = pPlaintext;
    io.pTag = (uint8_t*)pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_ONE_PASS;
    io.streamId = WC_HSE_STREAM_ID_UNUSED;
    io.cipherDir = WC_HSE_CIPHER_DIR_DECRYPT;
    io.dmaMode = WC_HSE_AES_MODE_BOUNCE;
    return wc_HSE_Aead_Run(hseCtx, muInstance, requestedCh, &io, heap);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_AES_GCM_Encrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                          uint8_t muInstance,
                                          int8_t requestedCh,
                                          const uint8_t* pIV, uint32_t ivLen,
                                          const uint8_t* pAAD, uint32_t aadLen,
                                          const uint8_t* pPlaintext,
                                          uint32_t plaintextLen,
                                          uint8_t* pCiphertext, uint8_t* pTag,
                                          uint32_t tagLen, void* heap)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = pPlaintext;
    io.inputLen = plaintextLen;
    io.pOutput = pCiphertext;
    io.pTag = pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_ONE_PASS;
    io.streamId = WC_HSE_STREAM_ID_UNUSED;
    io.cipherDir = WC_HSE_CIPHER_DIR_ENCRYPT;
    io.dmaMode = WC_HSE_AES_MODE_NATIVE;
    return wc_HSE_Aead_Run(hseCtx, muInstance, requestedCh, &io, heap);
}

uint32_t wc_HSE_AES_GCM_Decrypt_native_ex(wc_HSE_Context_t* hseCtx,
                                          uint8_t muInstance,
                                          int8_t requestedCh,
                                          const uint8_t* pIV, uint32_t ivLen,
                                          const uint8_t* pAAD, uint32_t aadLen,
                                          const uint8_t* pCiphertext,
                                          uint32_t ciphertextLen,
                                          uint8_t* pPlaintext,
                                          const uint8_t* pTag, uint32_t tagLen,
                                          void* heap)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = pCiphertext;
    io.inputLen = ciphertextLen;
    io.pOutput = pPlaintext;
    io.pTag = (uint8_t*)pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_ONE_PASS;
    io.streamId = WC_HSE_STREAM_ID_UNUSED;
    io.cipherDir = WC_HSE_CIPHER_DIR_DECRYPT;
    io.dmaMode = WC_HSE_AES_MODE_NATIVE;
    return wc_HSE_Aead_Run(hseCtx, muInstance, requestedCh, &io, heap);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_AES_GCM_Encrypt_ex(wc_HSE_Context_t* hseCtx,
                                   uint8_t muInstance, int8_t requestedCh,
                                   const uint8_t* pIV, uint32_t ivLen,
                                   const uint8_t* pAAD, uint32_t aadLen,
                                   const uint8_t* pPlaintext,
                                   uint32_t plaintextLen,
                                   uint8_t* pCiphertext, uint8_t* pTag,
                                   uint32_t tagLen, void* heap)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = pPlaintext;
    io.inputLen = plaintextLen;
    io.pOutput = pCiphertext;
    io.pTag = pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_ONE_PASS;
    io.streamId = WC_HSE_STREAM_ID_UNUSED;
    io.cipherDir = WC_HSE_CIPHER_DIR_ENCRYPT;
    io.dmaMode = WC_HSE_AES_MODE_AUTO;
    return wc_HSE_Aead_Run(hseCtx, muInstance, requestedCh, &io, heap);
}

uint32_t wc_HSE_AES_GCM_Decrypt_ex(wc_HSE_Context_t* hseCtx,
                                   uint8_t muInstance, int8_t requestedCh,
                                   const uint8_t* pIV, uint32_t ivLen,
                                   const uint8_t* pAAD, uint32_t aadLen,
                                   const uint8_t* pCiphertext,
                                   uint32_t ciphertextLen, uint8_t* pPlaintext,
                                   const uint8_t* pTag, uint32_t tagLen,
                                   void* heap)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = pCiphertext;
    io.inputLen = ciphertextLen;
    io.pOutput = pPlaintext;
    io.pTag = (uint8_t*)pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_ONE_PASS;
    io.streamId = WC_HSE_STREAM_ID_UNUSED;
    io.cipherDir = WC_HSE_CIPHER_DIR_DECRYPT;
    io.dmaMode = WC_HSE_AES_MODE_AUTO;
    return wc_HSE_Aead_Run(hseCtx, muInstance, requestedCh, &io, heap);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_AEAD_Start_alloc_ex(wc_HSE_Context_t* hseCtx,
                                    uint8_t muInstance, int8_t requestedCh,
                                    uint8_t streamId, uint8_t cipherDir,
                                    const uint8_t* pIV, uint32_t ivLen,
                                    const uint8_t* pAAD, uint32_t aadLen,
                                    void* heap)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = NULL;
    io.inputLen = 0U;
    io.pOutput = NULL;
    io.pTag = NULL;
    io.tagLen = 0U;
    io.accessMode = WC_HSE_ACCESS_MODE_START;
    io.streamId = streamId;
    io.cipherDir = cipherDir;
    io.dmaMode = WC_HSE_AES_MODE_BOUNCE;
    return wc_HSE_Aead_Run(hseCtx, muInstance, requestedCh, &io, heap);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_AEAD_Start_native_ex(wc_HSE_Context_t* hseCtx,
                                     uint8_t muInstance, int8_t requestedCh,
                                     uint8_t streamId, uint8_t cipherDir,
                                     const uint8_t* pIV, uint32_t ivLen,
                                     const uint8_t* pAAD, uint32_t aadLen,
                                     void* heap)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = NULL;
    io.inputLen = 0U;
    io.pOutput = NULL;
    io.pTag = NULL;
    io.tagLen = 0U;
    io.accessMode = WC_HSE_ACCESS_MODE_START;
    io.streamId = streamId;
    io.cipherDir = cipherDir;
    io.dmaMode = WC_HSE_AES_MODE_NATIVE;
    return wc_HSE_Aead_Run(hseCtx, muInstance, requestedCh, &io, heap);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_AEAD_Start_ex(wc_HSE_Context_t* hseCtx, uint8_t muInstance,
                              int8_t requestedCh, uint8_t streamId,
                              uint8_t cipherDir, const uint8_t* pIV,
                              uint32_t ivLen, const uint8_t* pAAD,
                              uint32_t aadLen, void* heap)
{
    wc_HSE_AeadIo io;

    io.pIV = pIV;
    io.ivLen = ivLen;
    io.pAAD = pAAD;
    io.aadLen = aadLen;
    io.pInput = NULL;
    io.inputLen = 0U;
    io.pOutput = NULL;
    io.pTag = NULL;
    io.tagLen = 0U;
    io.accessMode = WC_HSE_ACCESS_MODE_START;
    io.streamId = streamId;
    io.cipherDir = cipherDir;
    io.dmaMode = WC_HSE_AES_MODE_AUTO;
    return wc_HSE_Aead_Run(hseCtx, muInstance, requestedCh, &io, heap);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_AEAD_Update_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                     uint8_t streamId, const uint8_t* pInput,
                                     uint32_t inputLen, uint8_t* pOutput,
                                     void* heap)
{
    wc_HSE_AeadIo io;

    io.pIV = NULL;
    io.ivLen = 0U;
    io.pAAD = NULL;
    io.aadLen = 0U;
    io.pInput = pInput;
    io.inputLen = inputLen;
    io.pOutput = pOutput;
    io.pTag = NULL;
    io.tagLen = 0U;
    io.accessMode = WC_HSE_ACCESS_MODE_UPDATE;
    io.streamId = streamId;
    io.cipherDir = 0U;
    io.dmaMode = WC_HSE_AES_MODE_BOUNCE;
    return wc_HSE_Aead_Run(NULL, muInstance, requestedCh, &io, heap);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_AEAD_Update_native_ex(uint8_t muInstance, int8_t requestedCh,
                                      uint8_t streamId, const uint8_t* pInput,
                                      uint32_t inputLen, uint8_t* pOutput,
                                      void* heap)
{
    wc_HSE_AeadIo io;

    io.pIV = NULL;
    io.ivLen = 0U;
    io.pAAD = NULL;
    io.aadLen = 0U;
    io.pInput = pInput;
    io.inputLen = inputLen;
    io.pOutput = pOutput;
    io.pTag = NULL;
    io.tagLen = 0U;
    io.accessMode = WC_HSE_ACCESS_MODE_UPDATE;
    io.streamId = streamId;
    io.cipherDir = 0U;
    io.dmaMode = WC_HSE_AES_MODE_NATIVE;
    return wc_HSE_Aead_Run(NULL, muInstance, requestedCh, &io, heap);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_AEAD_Update_ex(uint8_t muInstance, int8_t requestedCh,
                               uint8_t streamId, const uint8_t* pInput,
                               uint32_t inputLen, uint8_t* pOutput, void* heap)
{
    wc_HSE_AeadIo io;

    io.pIV = NULL;
    io.ivLen = 0U;
    io.pAAD = NULL;
    io.aadLen = 0U;
    io.pInput = pInput;
    io.inputLen = inputLen;
    io.pOutput = pOutput;
    io.pTag = NULL;
    io.tagLen = 0U;
    io.accessMode = WC_HSE_ACCESS_MODE_UPDATE;
    io.streamId = streamId;
    io.cipherDir = 0U;
    io.dmaMode = WC_HSE_AES_MODE_AUTO;
    return wc_HSE_Aead_Run(NULL, muInstance, requestedCh, &io, heap);
}

#ifndef WC_HSE_NO_ALLOC
uint32_t wc_HSE_AEAD_Finish_alloc_ex(uint8_t muInstance, int8_t requestedCh,
                                     uint8_t streamId, uint8_t cipherDir,
                                     const uint8_t* pInput, uint32_t inputLen,
                                     uint8_t* pOutput, uint8_t* pTag,
                                     uint32_t tagLen, void* heap)
{
    wc_HSE_AeadIo io;

    io.pIV = NULL;
    io.ivLen = 0U;
    io.pAAD = NULL;
    io.aadLen = 0U;
    io.pInput = pInput;
    io.inputLen = inputLen;
    io.pOutput = pOutput;
    io.pTag = pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_FINISH;
    io.streamId = streamId;
    io.cipherDir = cipherDir;
    io.dmaMode = WC_HSE_AES_MODE_BOUNCE;
    return wc_HSE_Aead_Run(NULL, muInstance, requestedCh, &io, heap);
}
#endif /* !WC_HSE_NO_ALLOC */

#ifdef WC_HSE_ZERO_COPY_ENABLED
uint32_t wc_HSE_AEAD_Finish_native_ex(uint8_t muInstance, int8_t requestedCh,
                                      uint8_t streamId, uint8_t cipherDir,
                                      const uint8_t* pInput, uint32_t inputLen,
                                      uint8_t* pOutput, uint8_t* pTag,
                                      uint32_t tagLen, void* heap)
{
    wc_HSE_AeadIo io;

    io.pIV = NULL;
    io.ivLen = 0U;
    io.pAAD = NULL;
    io.aadLen = 0U;
    io.pInput = pInput;
    io.inputLen = inputLen;
    io.pOutput = pOutput;
    io.pTag = pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_FINISH;
    io.streamId = streamId;
    io.cipherDir = cipherDir;
    io.dmaMode = WC_HSE_AES_MODE_NATIVE;
    return wc_HSE_Aead_Run(NULL, muInstance, requestedCh, &io, heap);
}
#endif /* WC_HSE_ZERO_COPY_ENABLED */

uint32_t wc_HSE_AEAD_Finish_ex(uint8_t muInstance, int8_t requestedCh,
                               uint8_t streamId, uint8_t cipherDir,
                               const uint8_t* pInput, uint32_t inputLen,
                               uint8_t* pOutput, uint8_t* pTag,
                               uint32_t tagLen, void* heap)
{
    wc_HSE_AeadIo io;

    io.pIV = NULL;
    io.ivLen = 0U;
    io.pAAD = NULL;
    io.aadLen = 0U;
    io.pInput = pInput;
    io.inputLen = inputLen;
    io.pOutput = pOutput;
    io.pTag = pTag;
    io.tagLen = tagLen;
    io.accessMode = WC_HSE_ACCESS_MODE_FINISH;
    io.streamId = streamId;
    io.cipherDir = cipherDir;
    io.dmaMode = WC_HSE_AES_MODE_AUTO;
    return wc_HSE_Aead_Run(NULL, muInstance, requestedCh, &io, heap);
}
#endif /* HAVE_AESGCM */

#endif /* WOLFSSL_S32 && WOLFSSL_S32K3 && WOLFSSL_S32K3_AES */
