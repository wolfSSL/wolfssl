/* test_aes.h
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

#ifndef WOLFCRYPT_TEST_AES_H
#define WOLFCRYPT_TEST_AES_H

#include <tests/api/api_decl.h>
#include <wolfssl/wolfcrypt/aes.h>

int test_wc_AesSetKey(void);
int test_wc_AesSetIV(void);
int test_wc_AesSetIV_RestartsStream(void);
int test_wc_AesEncryptDecryptDirect(void);
int test_wc_AesEcbEncryptDecrypt(void);
int test_wc_AesCbcEncryptDecrypt(void);
int test_wc_AesCbcEncryptDecrypt_UnalignedBuffers(void);
int test_wc_AesCbc_CrossCipher(void);
int test_wc_AesCfbEncryptDecrypt(void);
int test_wc_AesCfb_CrossCipher(void);
int test_wc_AesOfbEncryptDecrypt(void);
int test_wc_AesOfb_CrossCipher(void);
int test_wc_AesCtsEncryptDecrypt(void);
int test_wc_AesCtsEncryptDecrypt_InPlace(void);
int test_wc_AesCtsEncryptDecrypt_UnalignedBuffers(void);
int test_wc_AesCtrSetKey(void);
int test_wc_AesCtrEncryptDecrypt(void);
int test_wc_AesCtrEncryptDecrypt_UnalignedBuffers(void);
int test_wc_AesCtr_CrossCipher(void);
int test_wc_AesCtrCounterOverflow(void);
int test_wc_AesGcmSetKey(void);
int test_wc_AesGcmEncryptDecrypt_Sizes(void);
int test_wc_AesGcmEncryptDecrypt(void);
int test_wc_AesSetTagLen(void);
int test_wc_AesGcmStreamTagLen(void);
int test_wc_AesGcmEncryptDecrypt_InPlace(void);
int test_wc_AesGcmEncryptDecrypt_UnalignedBuffers(void);
int test_wc_AesGcm_CrossCipher(void);
int test_wc_AesGcmMixedEncDecLongIV(void);
int test_wc_AesGcmEncryptDecrypt_NonStdIv(void);
int test_wc_AesGcmEncryptDecrypt_AfalgIvSz(void);
int test_wc_AesGcmNonStdNonce(void);
int test_wc_AesGcmEncrypt_ex_NonceUnique(void);
int test_wc_AesCcmEncrypt_ex_NonceUnique(void);
int test_wc_AesGcmSivEncryptDecrypt(void);
int test_wc_AesGcmStream(void);
int test_wc_AesGcmStream_MidStreamState(void);
int test_wc_AesGcmStream_ReinitAfterFinal(void);
int test_wc_AesGcmStream_BadAuthTag(void);
int test_wc_AesGcmStream_DecryptKeepsManagedIv(void);
int test_wc_AesGcmStream_ManagedIvShortNonce(void);
int test_wc_AesGcm_NoStateCarryOver(void);
int test_wc_AesGcmDecrypt_WipeOnAuthFail(void);
int test_wc_AesGcmDecrypt_EmptyTag(void);
int test_wc_AesGcm_PrimitiveFailureCleanup(void);
int test_wc_AesKeyWrapVectors(void);
int test_wc_AesKeyWrapDecisionCoverage(void);
int test_wc_AesGcmDecisionCoverage(void);
int test_wc_AesFeatureCoverage(void);
int test_wc_AesSetKeyArgMcdc(void);
int test_wc_AesModesArgMcdc(void);
int test_wc_AesGcmArgMcdc(void);
int test_wc_AesGcmStreamMcdc(void);
int test_wc_AesGmacArgMcdc(void);
int test_wc_AesCcmArgMcdc(void);
int test_wc_AesXtsArgMcdc(void);
int test_wc_AesCmacArgMcdc(void);
int test_wc_AesKeyExportArgMcdc(void);
#if defined(WOLFSSL_AES_SIV) && defined(WOLFSSL_AES_128)
int test_wc_AesSivArgMcdc(void);
#endif
int test_wc_AesCcmSetKey(void);
int test_wc_AesCcmEncryptDecrypt(void);
int test_wc_AesCcmEncryptDecrypt_InPlace(void);
int test_wc_AesCcmEncryptDecrypt_UnalignedBuffers(void);
int test_wc_AesCcmAeadEdgeCases(void);
int test_wc_AesXtsSetKey(void);
int test_wc_AesXtsEncryptDecrypt_Sizes(void);
int test_wc_AesXtsEncryptDecrypt(void);
int test_wc_AesXtsEncryptDecrypt_InPlace(void);
int test_wc_AesXtsEncryptDecrypt_UnalignedBuffers(void);
int test_wc_AesXtsEncryptDecryptSector(void);
int test_wc_AesXtsStream(void);
int test_wc_AesXtsStream_MidStreamState(void);
int test_wc_AesXtsStream_ReinitAfterFinal(void);
int test_wc_AesXtsStream_CounterOverflow(void);
int test_wc_AesUnalignedBuffers(void);
int test_wc_AesXtsDataUnitLimit(void);
#if defined(WOLFSSL_AES_EAX) && defined(WOLFSSL_AES_256) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)
int test_wc_AesEaxVectors(void);
int test_wc_AesEaxEncryptAuth(void);
int test_wc_AesEaxDecryptAuth(void);
int test_wc_AesEaxStream(void);
int test_wc_AesEaxArgMcdc(void);
#endif /* WOLFSSL_AES_EAX && WOLFSSL_AES_256*/
#if defined(WOLFSSL_AES_SIV) && defined(WOLFSSL_AES_128)
int test_wc_AesSivEncryptDecrypt(void);
#endif
#if defined(HAVE_AES_KEYWRAP) && defined(WOLFSSL_AES_KEYWRAP_PADDING)
int test_wc_AesKeyWrap_Pad(void);
#endif

int test_wc_AesCbc_MonteCarlo(void);
int test_wc_AesCtr_MonteCarlo(void);
int test_wc_AesGcm_MonteCarlo(void);
int test_wc_AesCcm_MonteCarlo(void);
int test_wc_AesCfb_MonteCarlo(void);
int test_wc_AesOfb_MonteCarlo(void);
int test_wc_AesReworkDecisionCoverage(void);

int test_wc_GmacSetKey(void);
int test_wc_GmacUpdate(void);
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_AES_SETKEY) && \
    !defined(NO_AES) && defined(HAVE_AESGCM)
int test_wc_CryptoCb_AesSetKey(void);
int test_wc_CryptoCb_AesGcm_EncryptDecrypt(void);
#endif
#if defined(WOLF_CRYPTO_CB) && !defined(NO_AES) && defined(WOLFSSL_AES_CFB) && \
    !defined(WOLF_CRYPTO_CB_ONLY_AES)
int test_wc_CryptoCb_AesCfb_EncryptDecrypt(void);
#endif
#if defined(WOLF_CRYPTO_CB) && !defined(NO_AES) && defined(WOLFSSL_AES_OFB) && \
    !defined(WOLF_CRYPTO_CB_ONLY_AES)
int test_wc_CryptoCb_AesOfb_EncryptDecrypt(void);
#endif
int test_wc_AesEcb_RetCodeChecked(void);
int test_wc_CryptoCb_SetKey_NullKey(void);
int test_wc_CryptoCb_SetKey_Iv(void);
int test_wc_CryptoCb_AesSetKeyDirect(void);
int test_wc_CryptoCb_AesSetKeyDirect_DevKey(void);
int test_wc_CryptoCb_AesFree(void);

/* These test functions always have a (possibly empty) definition in
 * test_aes.c so that callers can reference them unconditionally.  Declare
 * the prototypes unconditionally to satisfy -Wmissing-prototypes.  The
 * TEST_CRYPTOCB_TLS13_KEY_ZERO_DECL macro below, however, only registers
 * them with the test harness when the real bodies are compiled in. */
int test_wc_CryptoCb_Tls13_Key_Zero_After_Offload(void);
int test_wc_CryptoCb_Tls13_Key_No_Zero_Without_Offload(void);
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_AES_SETKEY) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
#define TEST_CRYPTOCB_TLS13_KEY_ZERO_DECL \
    , TEST_DECL_GROUP("aes", test_wc_CryptoCb_Tls13_Key_Zero_After_Offload) \
    , TEST_DECL_GROUP("aes", test_wc_CryptoCb_Tls13_Key_No_Zero_Without_Offload)
#else
#define TEST_CRYPTOCB_TLS13_KEY_ZERO_DECL
#endif

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_AES_SETKEY) && \
    !defined(NO_AES) && defined(HAVE_AESGCM)
#define TEST_CRYPTOCB_AES_SETKEY_DECL , TEST_DECL_GROUP("aes", test_wc_CryptoCb_AesSetKey), \
                                        TEST_DECL_GROUP("aes", test_wc_CryptoCb_AesGcm_EncryptDecrypt)
#else
#define TEST_CRYPTOCB_AES_SETKEY_DECL
#endif

#if defined(WOLF_CRYPTO_CB) && !defined(NO_AES) && defined(WOLFSSL_AES_CFB) && \
    !defined(WOLF_CRYPTO_CB_ONLY_AES)
#define TEST_CRYPTOCB_AESCFB_DECL \
    , TEST_DECL_GROUP("aes", test_wc_CryptoCb_AesCfb_EncryptDecrypt)
#else
#define TEST_CRYPTOCB_AESCFB_DECL
#endif

#if defined(WOLF_CRYPTO_CB) && !defined(NO_AES) && defined(WOLFSSL_AES_OFB) && \
    !defined(WOLF_CRYPTO_CB_ONLY_AES)
#define TEST_CRYPTOCB_AESOFB_DECL \
    , TEST_DECL_GROUP("aes", test_wc_CryptoCb_AesOfb_EncryptDecrypt)
#else
#define TEST_CRYPTOCB_AESOFB_DECL
#endif

#if defined(WOLF_CRYPTO_CB) && !defined(NO_AES) && defined(WOLFSSL_AES_XTS) && \
    defined(WOLFSSL_AES_128) && !defined(WOLF_CRYPTO_CB_ONLY_AES)
int test_wc_CryptoCb_AesXts(void);
#define TEST_CRYPTOCB_AESXTS_DECL \
    , TEST_DECL_GROUP("aes", test_wc_CryptoCb_AesXts)
#else
#define TEST_CRYPTOCB_AESXTS_DECL
#endif

#if defined(WOLF_CRYPTO_CB) && defined(HAVE_AES_KEYWRAP) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128)
int test_wc_CryptoCb_AesKeyWrap(void);
#if defined(HAVE_AES_ECB) && !defined(WOLF_CRYPTO_CB_ONLY_AES)
int test_wc_CryptoCb_AesKeyWrapEcbCompose(void);
#define TEST_CRYPTOCB_AES_KEYWRAP_ECB_DECL \
    , TEST_DECL_GROUP("aes", test_wc_CryptoCb_AesKeyWrapEcbCompose)
#else
#define TEST_CRYPTOCB_AES_KEYWRAP_ECB_DECL
#endif
#define TEST_CRYPTOCB_AES_KEYWRAP_DECL \
    , TEST_DECL_GROUP("aes", test_wc_CryptoCb_AesKeyWrap) \
    TEST_CRYPTOCB_AES_KEYWRAP_ECB_DECL
#else
#define TEST_CRYPTOCB_AES_KEYWRAP_DECL
#endif

#if defined(WC_AES_DIRECT_CRYPTO_CB) && defined(WOLFSSL_AES_128) && \
    defined(HAVE_AES_DECRYPT)
int test_wc_CryptoCb_AesDirect(void);
#define TEST_CRYPTOCB_AES_DIRECT_DECL \
    , TEST_DECL_GROUP("aes", test_wc_CryptoCb_AesDirect)
#else
#define TEST_CRYPTOCB_AES_DIRECT_DECL
#endif

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SETKEY) && \
    !defined(NO_AES)
int test_wc_CryptoCb_SetKeyLocation(void);
#define TEST_CRYPTOCB_SETKEY_LOCATION_DECL \
    , TEST_DECL_GROUP("aes", test_wc_CryptoCb_SetKeyLocation)
#else
#define TEST_CRYPTOCB_SETKEY_LOCATION_DECL
#endif

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SETKEY) && \
    defined(HAVE_AES_CBC) && defined(HAVE_AES_DECRYPT) && \
    defined(WOLFSSL_AES_128) && defined(WOLFSSL_AES_REQUIRE_KEY_SET)
int test_wc_CryptoCb_AesNoSwKey(void);
#define TEST_CRYPTOCB_AES_NOSW_KEY_DECL \
    , TEST_DECL_GROUP("aes", test_wc_CryptoCb_AesNoSwKey)
#else
#define TEST_CRYPTOCB_AES_NOSW_KEY_DECL
#endif

#define TEST_AES_DECLS                                          \
    TEST_DECL_GROUP("aes", test_wc_AesSetKey),                  \
    TEST_DECL_GROUP("aes", test_wc_AesReworkDecisionCoverage),  \
    TEST_DECL_GROUP("aes", test_wc_AesSetIV),                   \
    TEST_DECL_GROUP("aes", test_wc_AesSetIV_RestartsStream),    \
    TEST_DECL_GROUP("aes", test_wc_AesEncryptDecryptDirect),    \
    TEST_DECL_GROUP("aes", test_wc_AesEcbEncryptDecrypt),       \
    TEST_DECL_GROUP("aes", test_wc_AesCbcEncryptDecrypt),                  \
    TEST_DECL_GROUP("aes", test_wc_AesCbcEncryptDecrypt_UnalignedBuffers), \
    TEST_DECL_GROUP("aes", test_wc_AesCbc_CrossCipher),                   \
    TEST_DECL_GROUP("aes", test_wc_AesCfbEncryptDecrypt),                  \
    TEST_DECL_GROUP("aes", test_wc_AesCfb_CrossCipher),                   \
    TEST_DECL_GROUP("aes", test_wc_AesOfbEncryptDecrypt),       \
    TEST_DECL_GROUP("aes", test_wc_AesOfb_CrossCipher),                    \
    TEST_DECL_GROUP("aes", test_wc_AesCtsEncryptDecrypt),        \
    TEST_DECL_GROUP("aes", test_wc_AesCtsEncryptDecrypt_InPlace),            \
    TEST_DECL_GROUP("aes", test_wc_AesCtsEncryptDecrypt_UnalignedBuffers),  \
    TEST_DECL_GROUP("aes", test_wc_AesCtrSetKey),                           \
    TEST_DECL_GROUP("aes", test_wc_AesCtrEncryptDecrypt),                   \
    TEST_DECL_GROUP("aes", test_wc_AesCtrEncryptDecrypt_UnalignedBuffers),  \
    TEST_DECL_GROUP("aes", test_wc_AesCtr_CrossCipher),                    \
    TEST_DECL_GROUP("aes", test_wc_AesCtrCounterOverflow),                  \
    TEST_DECL_GROUP("aes", test_wc_AesGcmSetKey),               \
    TEST_DECL_GROUP("aes", test_wc_AesGcmEncryptDecrypt_Sizes), \
    TEST_DECL_GROUP("aes", test_wc_AesGcmEncryptDecrypt),        \
    TEST_DECL_GROUP("aes", test_wc_AesSetTagLen),                \
    TEST_DECL_GROUP("aes", test_wc_AesGcmStreamTagLen),          \
    TEST_DECL_GROUP("aes", test_wc_AesGcmEncryptDecrypt_InPlace),            \
    TEST_DECL_GROUP("aes", test_wc_AesGcmEncryptDecrypt_UnalignedBuffers),  \
    TEST_DECL_GROUP("aes", test_wc_AesGcm_CrossCipher),                    \
    TEST_DECL_GROUP("aes", test_wc_AesGcmMixedEncDecLongIV),                \
    TEST_DECL_GROUP("aes", test_wc_AesGcmEncryptDecrypt_NonStdIv),          \
    TEST_DECL_GROUP("aes", test_wc_AesGcmEncryptDecrypt_AfalgIvSz),         \
    TEST_DECL_GROUP("aes", test_wc_AesGcmNonStdNonce),          \
    TEST_DECL_GROUP("aes", test_wc_AesGcmEncrypt_ex_NonceUnique), \
    TEST_DECL_GROUP("aes", test_wc_AesCcmEncrypt_ex_NonceUnique), \
    TEST_DECL_GROUP("aes", test_wc_AesGcmSivEncryptDecrypt),    \
    TEST_DECL_GROUP("aes", test_wc_AesGcmStream),               \
    TEST_DECL_GROUP("aes", test_wc_AesGcmStream_MidStreamState),  \
    TEST_DECL_GROUP("aes", test_wc_AesGcmStream_ReinitAfterFinal), \
    TEST_DECL_GROUP("aes", test_wc_AesGcmStream_BadAuthTag),       \
    TEST_DECL_GROUP("aes", test_wc_AesGcmStream_DecryptKeepsManagedIv), \
    TEST_DECL_GROUP("aes", test_wc_AesGcmStream_ManagedIvShortNonce), \
    TEST_DECL_GROUP("aes", test_wc_AesGcm_NoStateCarryOver),       \
    TEST_DECL_GROUP("aes", test_wc_AesGcmDecrypt_WipeOnAuthFail),    \
    TEST_DECL_GROUP("aes", test_wc_AesGcmDecrypt_EmptyTag),          \
    TEST_DECL_GROUP("aes", test_wc_AesGcm_PrimitiveFailureCleanup),  \
    TEST_DECL_GROUP("aes", test_wc_AesKeyWrapVectors),          \
    TEST_DECL_GROUP("aes", test_wc_AesKeyWrapDecisionCoverage), \
    TEST_DECL_GROUP("aes", test_wc_AesGcmDecisionCoverage),     \
    TEST_DECL_GROUP("aes", test_wc_AesFeatureCoverage),         \
    TEST_DECL_GROUP("aes", test_wc_AesSetKeyArgMcdc),           \
    TEST_DECL_GROUP("aes", test_wc_AesModesArgMcdc),            \
    TEST_DECL_GROUP("aes", test_wc_AesGcmArgMcdc),              \
    TEST_DECL_GROUP("aes", test_wc_AesGcmStreamMcdc),           \
    TEST_DECL_GROUP("aes", test_wc_AesGmacArgMcdc),             \
    TEST_DECL_GROUP("aes", test_wc_AesCcmArgMcdc),              \
    TEST_DECL_GROUP("aes", test_wc_AesXtsArgMcdc),              \
    TEST_DECL_GROUP("aes", test_wc_AesCmacArgMcdc),             \
    TEST_DECL_GROUP("aes", test_wc_AesKeyExportArgMcdc),        \
    TEST_DECL_GROUP("aes", test_wc_AesCcmSetKey),               \
    TEST_DECL_GROUP("aes", test_wc_AesCcmEncryptDecrypt),        \
    TEST_DECL_GROUP("aes", test_wc_AesCcmEncryptDecrypt_InPlace),            \
    TEST_DECL_GROUP("aes", test_wc_AesCcmEncryptDecrypt_UnalignedBuffers),  \
    TEST_DECL_GROUP("aes", test_wc_AesCcmAeadEdgeCases),                   \
    TEST_DECL_GROUP("aes", test_wc_AesXtsSetKey),                    \
    TEST_DECL_GROUP("aes", test_wc_AesXtsEncryptDecrypt_Sizes),     \
    TEST_DECL_GROUP("aes", test_wc_AesXtsEncryptDecrypt),            \
    TEST_DECL_GROUP("aes", test_wc_AesXtsEncryptDecrypt_InPlace),            \
    TEST_DECL_GROUP("aes", test_wc_AesXtsEncryptDecrypt_UnalignedBuffers),  \
    TEST_DECL_GROUP("aes", test_wc_AesXtsEncryptDecryptSector),             \
    TEST_DECL_GROUP("aes", test_wc_AesXtsStream),                   \
    TEST_DECL_GROUP("aes", test_wc_AesXtsStream_MidStreamState),     \
    TEST_DECL_GROUP("aes", test_wc_AesXtsStream_ReinitAfterFinal),  \
    TEST_DECL_GROUP("aes", test_wc_AesXtsStream_CounterOverflow),   \
    TEST_DECL_GROUP("aes", test_wc_AesUnalignedBuffers),           \
    TEST_DECL_GROUP("aes", test_wc_AesXtsDataUnitLimit),            \
    TEST_DECL_GROUP("aes", test_wc_AesCbc_MonteCarlo),    \
    TEST_DECL_GROUP("aes", test_wc_AesCtr_MonteCarlo),    \
    TEST_DECL_GROUP("aes", test_wc_AesGcm_MonteCarlo),    \
    TEST_DECL_GROUP("aes", test_wc_AesCcm_MonteCarlo),    \
    TEST_DECL_GROUP("aes", test_wc_AesCfb_MonteCarlo),    \
    TEST_DECL_GROUP("aes", test_wc_AesOfb_MonteCarlo),    \
    TEST_DECL_GROUP("aes", test_wc_AesEcb_RetCodeChecked), \
    TEST_DECL_GROUP("aes", test_wc_CryptoCb_SetKey_NullKey), \
    TEST_DECL_GROUP("aes", test_wc_CryptoCb_SetKey_Iv), \
    TEST_DECL_GROUP("aes", test_wc_CryptoCb_AesSetKeyDirect), \
    TEST_DECL_GROUP("aes", test_wc_CryptoCb_AesSetKeyDirect_DevKey), \
    TEST_DECL_GROUP("aes", test_wc_CryptoCb_AesFree)      \
    TEST_CRYPTOCB_AES_SETKEY_DECL                         \
    TEST_CRYPTOCB_AES_KEYWRAP_DECL                        \
    TEST_CRYPTOCB_AES_DIRECT_DECL                         \
    TEST_CRYPTOCB_SETKEY_LOCATION_DECL                    \
    TEST_CRYPTOCB_AES_NOSW_KEY_DECL                       \
    TEST_CRYPTOCB_TLS13_KEY_ZERO_DECL                     \
    TEST_CRYPTOCB_AESCFB_DECL                             \
    TEST_CRYPTOCB_AESOFB_DECL                             \
    TEST_CRYPTOCB_AESXTS_DECL

#if defined(WOLFSSL_AES_EAX) && defined(WOLFSSL_AES_256) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)
#define TEST_AES_EAX_DECLS                                  \
    TEST_DECL_GROUP("aes-eax", test_wc_AesEaxVectors),      \
    TEST_DECL_GROUP("aes-eax", test_wc_AesEaxEncryptAuth),  \
    TEST_DECL_GROUP("aes-eax", test_wc_AesEaxDecryptAuth),  \
    TEST_DECL_GROUP("aes-eax", test_wc_AesEaxStream),       \
    TEST_DECL_GROUP("aes-eax", test_wc_AesEaxArgMcdc)
#endif /* WOLFSSL_AES_EAX */

#if defined(WOLFSSL_AES_SIV) && defined(WOLFSSL_AES_128)
#define TEST_AES_SIV_DECLS \
    TEST_DECL_GROUP("aes-siv", test_wc_AesSivEncryptDecrypt), \
    TEST_DECL_GROUP("aes-siv", test_wc_AesSivArgMcdc)
#endif /* WOLFSSL_AES_SIV && WOLFSSL_AES_128 */

#if defined(HAVE_AES_KEYWRAP) && defined(WOLFSSL_AES_KEYWRAP_PADDING)
#define TEST_AES_KEYWRAP_DECLS \
    TEST_DECL_GROUP("aes-keywrap", test_wc_AesKeyWrap_Pad)
#endif /* HAVE_AES_KEYWRAP && WOLFSSL_AES_KEYWRAP_PADDING */

#define TEST_GMAC_DECLS                             \
    TEST_DECL_GROUP("gmac", test_wc_GmacSetKey),    \
    TEST_DECL_GROUP("gmac", test_wc_GmacUpdate)

#endif /* WOLFCRYPT_TEST_AES_H */
