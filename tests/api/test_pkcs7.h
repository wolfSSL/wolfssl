/* test_pkcs7.h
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

#ifndef WOLFCRYPT_TEST_PKCS7_H
#define WOLFCRYPT_TEST_PKCS7_H

#include <tests/api/api_decl.h>

int test_wc_PKCS7_New(void);
int test_wc_PKCS7_PadData(void);
int test_wc_PKCS7_Init(void);
int test_wc_PKCS7_InitWithCert(void);
int test_wc_PKCS7_InitWithCert_guardrails(void);
int test_wc_PKCS7_EncodeData(void);
int test_wc_PKCS7_EncodeSignedData(void);
int test_wc_PKCS7_EncodeSignedData_SKID(void);
int test_wc_PKCS7_EncodeSignedData_StreamOut(void);
int test_wc_PKCS7_EncodeSignedData_StreamSize(void);
int test_wc_PKCS7_EncodeSignedData_EccSize(void);
int test_wc_PKCS7_EncodeSignedData_EmptyContent(void);
int test_wc_PKCS7_EncodeSignedData_PureSignContent(void);
int test_wc_PKCS7_EncodeSignedData_GetContent(void);
int test_wc_PKCS7_EncodeSignedData_AttribOrderSkid(void);
int test_wc_PKCS7_EncodeEnvelopedData_CallbackError(void);
int test_wc_PKCS7_VerifySignedData_ExplicitSKID(void);
int test_wc_PKCS7_SkidParseDecisionCoverage(void);
int test_wc_PKCS7_CertFooterDecisionCoverage(void);
int test_wc_PKCS7_EncodeSignedData_AttribOverflow(void);
int test_wc_PKCS7_EncodeAuthEnvelopedData_AttribOverflow(void);
#if defined(HAVE_PKCS7) && defined(WC_RSA_PSS) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_SHA256) && defined(HAVE_PKCS8)
int test_wc_PKCS7_EncodeSignedData_RSA_PSS(void);
#endif
#if defined(HAVE_PKCS7) && defined(WC_RSA_PSS) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_SHA256) && \
    !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) && \
    defined(HAVE_PKCS8)
int test_wc_PKCS7_EnvelopedData_KTRI_RSA_PSS(void);
#endif
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && \
    !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128) && \
    defined(WOLFSSL_AES_256) && !defined(WOLFSSL_NO_MALLOC) && \
    (defined(USE_CERT_BUFFERS_2048) || defined(USE_CERT_BUFFERS_1024) || \
     !defined(NO_FILESYSTEM))
int test_wc_PKCS7_EnvelopedData_KTRI_BadRsaPad(void);
#endif
int test_wc_PKCS7_EncodeSignedData_ex(void);
int test_wc_PKCS7_VerifySignedData_RSA(void);
int test_wc_PKCS7_VerifySignedData_TamperedAttribs(void);
int test_wc_PKCS7_VerifySignedData_ECC(void);
int test_wc_PKCS7_VerifySignedData_ECC_TamperedAttribs(void);
int test_wc_PKCS7_DecodeEnvelopedData_stream(void);
int test_wc_PKCS7_EncodeDecodeEnvelopedData(void);
int test_wc_PKCS7_IndefiniteRecipientSet(void);
int test_wc_PKCS7_SetAESKeyWrapUnwrapCb(void);
int test_wc_PKCS7_MultipleRecipients(void);
int test_wc_PKCS7_stream_encode_chunk_boundary(void);
int test_wc_PKCS7_GetEnvelopedDataKariRid(void);
int test_wc_PKCS7_DecodePartialBlock(void);
int test_wc_PKCS7_DecryptCbPositive(void);
int test_wc_PKCS7_DecodeEncryptedData_Reset(void);
int test_wc_PKCS7_DecodeEncryptedData_NoOutputOnError(void);
int test_wc_PKCS7_DecodeEncryptedData_PausedEnveloped(void);
int test_wc_PKCS7_DecodeEncryptedData_PadOnly(void);
int test_wc_PKCS7_DecodeEnvelopedData_OriPastSet(void);
int test_wc_PKCS7_EncodeEncryptedData(void);
int test_wc_PKCS7_EncodeEncryptedData_AttribOverflow(void);
int test_wc_PKCS7_DecodeEncryptedKeyPackage(void);
int test_wc_PKCS7_DecodeSymmetricKeyPackage(void);
int test_wc_PKCS7_DecodeOneSymmetricKey(void);
int test_wc_PKCS7_Degenerate(void);
int test_wc_PKCS7_BER(void);
int test_wc_PKCS7_signed_enveloped(void);
int test_wc_PKCS7_NoDefaultSignedAttribs(void);
int test_wc_PKCS7_SetOriEncryptCtx(void);
int test_wc_PKCS7_SetOriDecryptCtx(void);
int test_wc_PKCS7_DecodeCompressedData(void);
int test_wc_PKCS7_DecodeEnvelopedData_multiple_recipients(void);
int test_wc_PKCS7_DecodeEnvelopedData_forgedRecipientSetLen(void);
int test_wc_PKCS7_DecodeEnvelopedData_KTRI_emptyEncryptedKey(void);
int test_wc_PKCS7_DecodeEnvelopedData_constructedDefiniteOctet(void);
int test_wc_PKCS7_DecodeEnvelopedData_version(void);
int test_wc_PKCS7_DecodeEnvelopedData_pwriShortCek(void);
int test_wc_PKCS7_DecodeEnvelopedData_fragmented(void);
int test_wc_PKCS7_DecodeAuthEnvelopedData_fragmented(void);
int test_wc_PKCS7_DecodeOpenSslStream(void);
int test_wc_PKCS7_DecodeEnvelopedData_split(void);
int test_wc_PKCS7_DecodeAuthEnvelopedData_truncated(void);
int test_wc_PKCS7_DecodeAuthEnvelopedData_ReuseAfterError(void);
int test_wc_PKCS7_DecodeAuthEnvelopedData_shortTag(void);
int test_wc_PKCS7_DecodeAuthEnvelopedData_shortTagCcm(void);
int test_wc_PKCS7_DecodeAuthEnvelopedData_shortTagChunked(void);
int test_wc_PKCS7_DecodeEnvelopedData_definiteFragments(void);
int test_wc_PKCS7_DecodeAuthEnvelopedData_fragmentsShortTag(void);
int test_wc_PKCS7_DecodeAuthEnvelopedData_ReuseAttribs(void);
int test_wc_PKCS7_AuthEnvelopedData_stream_leak(void);
int test_wc_PKCS7_VerifySignedData_PKCS7ContentSeq(void);
int test_wc_PKCS7_VerifySignedData_eContentAnySpan(void);
int test_wc_PKCS7_VerifySignedData_IndefLenOOB(void);
int test_wc_PKCS7_VerifySignedData_TruncEContentTag(void);
int test_wc_PKCS7_VerifySignedData_TruncCertSetTag(void);
int test_wc_PKCS7_VerifySignedData_DegenerateMinimal(void);
int test_wc_PKCS7_VerifySignedData_IndefCertSet(void);
int test_wc_PKCS7_VerifySignedData_ShortDegenerate(void);
int test_wc_PKCS7_VerifySignedData_Crls(void);
int test_wc_PKCS7_VerifySignedData_Truncated(void);
int test_wc_PKCS7_VerifySignedData_IndefEnd(void);
int test_wc_PKCS7_VerifySignedData_DetachedEdgeCase(void);
int test_wc_PKCS7_VerifySignedData_EmptyEContentCallerContent(void);
int test_wc_PKCS7_EncodeSignedData_Degenerate(void);
int test_wc_PKCS7_VerifySignedData_ReuseCertsOnly(void);
int test_wc_PKCS7_VerifySignedData_DegenerateEmptyEContent(void);
int test_wc_PKCS7_VerifySignedData_DegenerateIndefOmittedEContent(void);
int test_wc_PKCS7_VerifySignedData_DegenerateTaggedEContent(void);
int test_wc_PKCS7_VerifySignedData_ShortEncapContentInfo(void);
int test_wc_PKCS7_VerifySignedData_DegenerateEmptyCertsCrls(void);
int test_wc_PKCS7_VerifySignedData_TruncSignerInfosTag(void);
int test_wc_PKCS7_VerifySignedData_NoSignerInfosTag(void);
int test_wc_PKCS7_VerifySignedData_DegenerateNonEmptyDigestAlgos(void);
int test_wc_PKCS7_VerifySignedData_DegenerateWithCert(void);
int test_wc_PKCS7_VerifySignedData_NoDegenerateAcceptsRealSigner(void);
int test_wc_PKCS7_VerifySignedData_NoDigestParams(void);
int test_wc_PKCS7_VerifySignedData_NonSequence(void);
int test_wc_PKCS7_VerifySignedData_ReuseAfterContent(void);
int test_wc_PKCS7_VerifySignedData_ReuseEmbeddedContent(void);
int test_wc_PKCS7_VerifySignedData_ReusePausedVerify(void);
int test_wc_PKCS7_VerifySignedData_CertSetOverflow(void);
int test_wc_PKCS7_VerifySignedData_CertSetAttrCert(void);
int test_wc_PKCS7_VerifySignedData_ConstructedContent(void);
int test_wc_PKCS7_VerifySignedData_IndefSignerInfosTail(void);
int test_wc_PKCS7_VerifySignedData_EmptyContentPtr(void);
int test_wc_PKCS7_VerifySignedData_StreamOutDetached(void);
int test_wc_PKCS7_VerifySignedData_StreamOutWithCerts(void);
int test_wc_PKCS7_VerifySignedData_StreamOutCallbackReturn(void);
int test_wc_PKCS7_VerifySignedData_ReuseAfterBadCertSet(void);
int test_wc_PKCS7_VerifySignedData_DegenerateClearsVerifyCert(void);
int test_wc_PKCS7_VerifySignedData_CertSetOverrun(void);
int test_wc_PKCS7_VerifySignedData_ReuseAfterBer(void);
int test_wc_PKCS7_VerifySignedData_HashFromOwnedBuf(void);
int test_wc_PKCS7_VerifySignedData_NestedSameObject(void);
int test_wc_PKCS7_VerifySignedData_AttribLookup(void);
int test_wc_PKCS7_DecodedAttribAsInput(void);


#define TEST_PKCS7_DECLS                                        \
    TEST_DECL_GROUP("pkcs7", test_wc_PKCS7_New),                \
    TEST_DECL_GROUP("pkcs7", test_wc_PKCS7_PadData),            \
    TEST_DECL_GROUP("pkcs7", test_wc_PKCS7_Init)

#if defined(HAVE_PKCS7) && defined(WC_RSA_PSS) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_SHA256) && defined(HAVE_PKCS8)
#define TEST_PKCS7_RSA_PSS_SD_DECL \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_EncodeSignedData_RSA_PSS),
#else
#define TEST_PKCS7_RSA_PSS_SD_DECL
#endif

#if defined(HAVE_PKCS7) && defined(WC_RSA_PSS) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_SHA256) && \
    !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) && \
    defined(HAVE_PKCS8)
#define TEST_PKCS7_RSA_PSS_ED_DECL \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_EnvelopedData_KTRI_RSA_PSS),
#else
#define TEST_PKCS7_RSA_PSS_ED_DECL
#endif

#if defined(HAVE_PKCS7) && !defined(NO_RSA) && \
    !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128) && \
    defined(WOLFSSL_AES_256) && !defined(WOLFSSL_NO_MALLOC) && \
    (defined(USE_CERT_BUFFERS_2048) || defined(USE_CERT_BUFFERS_1024) || \
     !defined(NO_FILESYSTEM))
#define TEST_PKCS7_KTRI_BADRSAPAD_DECL \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_EnvelopedData_KTRI_BadRsaPad),
#else
#define TEST_PKCS7_KTRI_BADRSAPAD_DECL
#endif

#define TEST_PKCS7_SIGNED_DATA_DECLS                                    \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_InitWithCert),            \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_InitWithCert_guardrails), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_EncodeData),              \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_EncodeSignedData),        \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_EncodeSignedData_SKID),   \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_EncodeSignedData_StreamOut), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_EncodeSignedData_StreamSize), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_EncodeSignedData_EccSize), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_EncodeSignedData_EmptyContent), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_EncodeSignedData_PureSignContent), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_EncodeSignedData_GetContent), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_EncodeSignedData_AttribOrderSkid), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_ExplicitSKID), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_SkidParseDecisionCoverage), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_CertFooterDecisionCoverage), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_EncodeSignedData_AttribOverflow), \
    TEST_PKCS7_RSA_PSS_SD_DECL                                           \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_EncodeSignedData_ex),     \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_RSA),    \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_TamperedAttribs), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_ECC),    \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_ECC_TamperedAttribs), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_Degenerate),              \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_BER),                     \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_NoDefaultSignedAttribs),  \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_PKCS7ContentSeq), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_eContentAnySpan), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_IndefLenOOB), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_TruncEContentTag), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_TruncCertSetTag), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_DegenerateMinimal), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_IndefCertSet), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_ShortDegenerate), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_Crls), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_Truncated), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_IndefEnd), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_DetachedEdgeCase), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_EmptyEContentCallerContent), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_EncodeSignedData_Degenerate), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_ReuseCertsOnly), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_DegenerateEmptyEContent), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_DegenerateIndefOmittedEContent), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_DegenerateTaggedEContent), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_ShortEncapContentInfo), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_DegenerateEmptyCertsCrls), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_TruncSignerInfosTag), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_NoSignerInfosTag), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_DegenerateNonEmptyDigestAlgos), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_DegenerateWithCert), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_NoDegenerateAcceptsRealSigner), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_NoDigestParams), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_NonSequence), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_ReuseAfterContent), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_ReuseEmbeddedContent), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_ReusePausedVerify), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_CertSetOverflow), \
    TEST_DECL_GROUP("pkcs7_sd",                                             \
        test_wc_PKCS7_VerifySignedData_CertSetAttrCert),                    \
    TEST_DECL_GROUP("pkcs7_sd",                                             \
        test_wc_PKCS7_VerifySignedData_ConstructedContent),                 \
    TEST_DECL_GROUP("pkcs7_sd",                                             \
        test_wc_PKCS7_VerifySignedData_IndefSignerInfosTail),               \
    TEST_DECL_GROUP("pkcs7_sd",                                             \
        test_wc_PKCS7_VerifySignedData_EmptyContentPtr),                    \
    TEST_DECL_GROUP("pkcs7_sd",                                             \
        test_wc_PKCS7_VerifySignedData_StreamOutDetached),                  \
    TEST_DECL_GROUP("pkcs7_sd",                                             \
        test_wc_PKCS7_VerifySignedData_StreamOutWithCerts),                 \
    TEST_DECL_GROUP("pkcs7_sd",                                             \
        test_wc_PKCS7_VerifySignedData_StreamOutCallbackReturn),            \
    TEST_DECL_GROUP("pkcs7_sd",                                             \
        test_wc_PKCS7_VerifySignedData_ReuseAfterBadCertSet),               \
    TEST_DECL_GROUP("pkcs7_sd",                                             \
        test_wc_PKCS7_VerifySignedData_DegenerateClearsVerifyCert),         \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_CertSetOverrun), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_ReuseAfterBer), \
    TEST_DECL_GROUP("pkcs7_sd",                                             \
        test_wc_PKCS7_VerifySignedData_HashFromOwnedBuf),                   \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_NestedSameObject), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_VerifySignedData_AttribLookup), \
    TEST_DECL_GROUP("pkcs7_sd", test_wc_PKCS7_DecodedAttribAsInput)

#define TEST_PKCS7_ENCRYPTED_DATA_DECLS                                     \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeEnvelopedData_stream),  \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_EncodeDecodeEnvelopedData),   \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_IndefiniteRecipientSet),      \
    TEST_DECL_GROUP("pkcs7_ed",                                             \
        test_wc_PKCS7_stream_encode_chunk_boundary),                        \
    TEST_PKCS7_RSA_PSS_ED_DECL                                              \
    TEST_PKCS7_KTRI_BADRSAPAD_DECL                                          \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_SetAESKeyWrapUnwrapCb),       \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_MultipleRecipients),          \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_GetEnvelopedDataKariRid),     \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_EncodeEnvelopedData_CallbackError), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodePartialBlock),          \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecryptCbPositive),           \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeEncryptedData_Reset),   \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeEncryptedData_NoOutputOnError), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeEncryptedData_PausedEnveloped), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeEncryptedData_PadOnly), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeEnvelopedData_OriPastSet), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_EncodeEncryptedData),         \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_EncodeEncryptedData_AttribOverflow), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_EncodeAuthEnvelopedData_AttribOverflow), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeEncryptedKeyPackage),   \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeSymmetricKeyPackage),   \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeOneSymmetricKey),       \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_SetOriEncryptCtx),            \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_SetOriDecryptCtx),            \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeEnvelopedData_multiple_recipients), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeEnvelopedData_forgedRecipientSetLen), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeEnvelopedData_KTRI_emptyEncryptedKey), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeEnvelopedData_constructedDefiniteOctet), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeEnvelopedData_version), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeEnvelopedData_pwriShortCek), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeEnvelopedData_fragmented), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeAuthEnvelopedData_fragmented), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeOpenSslStream), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeEnvelopedData_split), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeAuthEnvelopedData_truncated), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeAuthEnvelopedData_ReuseAfterError), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeAuthEnvelopedData_shortTag), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeAuthEnvelopedData_shortTagCcm), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeAuthEnvelopedData_shortTagChunked), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeEnvelopedData_definiteFragments), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeAuthEnvelopedData_fragmentsShortTag), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_DecodeAuthEnvelopedData_ReuseAttribs), \
    TEST_DECL_GROUP("pkcs7_ed", test_wc_PKCS7_AuthEnvelopedData_stream_leak)

#define TEST_PKCS7_SIGNED_ENCRYPTED_DATA_DECLS                              \
    TEST_DECL_GROUP("pkcs7_sed", test_wc_PKCS7_signed_enveloped)

#define TEST_PKCS7_COMPRESSED_DATA_DECLS                                    \
    TEST_DECL_GROUP("pkcs7_cd", test_wc_PKCS7_DecodeCompressedData)

#endif /* WOLFCRYPT_TEST_PKCS7_H */
