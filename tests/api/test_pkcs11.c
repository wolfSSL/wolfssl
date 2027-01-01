/* test_pkcs11.c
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

#include <tests/unit.h>

#include <tests/api/api.h>
#include <tests/api/test_pkcs11.h>

/* The AES-CBC test needs wc_AesCbcEncrypt/Decrypt to dispatch through the
 * crypto callback. These ports implement AES-CBC themselves and never ask the
 * device, so the mock token would not be used. */
#if defined(HAVE_PKCS11) && !defined(NO_AES) && defined(HAVE_AES_CBC) && \
    defined(HAVE_AES_DECRYPT) && defined(WOLFSSL_AES_128) && \
    !defined(NO_PKCS11_AES) && !defined(NO_PKCS11_AESCBC) && \
    !defined(WOLF_CRYPTO_CB_ONLY_AES) && !defined(WOLFSSL_AFALG) && \
    !(defined(WOLFSSL_KCAPI_AES) && !defined(WOLFSSL_NO_KCAPI_AES_CBC)) && \
    !defined(WOLFSSL_DEVCRYPTO_CBC) && \
    !(defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_AES)) && \
    !(defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_AES) && \
      !defined(WOLFSSL_QNX_CAAM)) && \
    !defined(WOLFSSL_SILABS_SE_ACCEL) && !defined(WOLFSSL_NXP_HASHCRYPT_AES)
    #define TEST_PKCS11_AES_CBC
    #include <wolfssl/wolfcrypt/aes.h>
    #include <wolfssl/wolfcrypt/wc_pkcs11.h>
#endif

#if defined(HAVE_PKCS11) && !defined(WC_NO_RNG)

#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wc_pkcs11.h>

#if defined(HAVE_ECC) && !defined(NO_PKCS11_ECC) && \
    !defined(NO_ECC256) && !defined(NO_ECC_SECP)
    #ifdef HAVE_ECC_VERIFY
        #define TEST_PKCS11_ECDSA
    #endif
    #if defined(HAVE_ECC_DHE) && !defined(NO_PKCS11_ECDH)
        #define TEST_PKCS11_RD_ECDH
    #endif
    #if defined(HAVE_ECC_DHE) && !defined(NO_PKCS11_EC_KEYGEN)
        #define TEST_PKCS11_RD_ECGEN
    #endif
    #ifdef HAVE_ECC_SIGN
        #define TEST_PKCS11_RD_ECSIGN
    #endif
#endif
#if !defined(NO_RSA) && !defined(NO_PKCS11_RSA) && defined(WOLF_PRIVATE_KEY_ID)
    #define TEST_PKCS11_RD_RSA
#endif
#if defined(WOLFSSL_HAVE_MLDSA) && !defined(NO_PKCS11_MLDSA) && \
    !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && !defined(WOLFSSL_NO_ML_DSA_44)
    #define TEST_PKCS11_RD_MLDSA
#endif
#if defined(WOLFSSL_HAVE_MLKEM) && !defined(NO_PKCS11_MLKEM) && \
    !defined(WOLFSSL_NO_ML_KEM) && !defined(WOLFSSL_NO_ML_KEM_768)
    #ifndef WOLFSSL_MLKEM_NO_MAKE_KEY
        #define TEST_PKCS11_RD_MLKEM_GEN
    #endif
    #if !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) && defined(WOLF_PRIVATE_KEY_ID)
        #define TEST_PKCS11_RD_MLKEM_ENC
    #endif
    #ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
        #define TEST_PKCS11_RD_MLKEM_DEC
    #endif
#endif
#ifndef NO_CERTS
    #define TEST_PKCS11_RD_CERT
#endif

#if defined(TEST_PKCS11_RD_ECDH) || defined(TEST_PKCS11_RD_ECGEN) || \
    defined(TEST_PKCS11_RD_ECSIGN) || \
    defined(TEST_PKCS11_RD_RSA) || defined(TEST_PKCS11_RD_MLDSA) || \
    defined(TEST_PKCS11_RD_MLKEM_GEN) || defined(TEST_PKCS11_RD_MLKEM_ENC) || \
    defined(TEST_PKCS11_RD_MLKEM_DEC) || defined(TEST_PKCS11_RD_CERT)
    #define TEST_PKCS11_VALUE_READ
#endif
#if !defined(NO_AES) && !defined(NO_PKCS11_AES) && \
    defined(WOLFSSL_AES_COUNTER) && defined(WOLFSSL_AES_128) && \
    !defined(WOLF_CRYPTO_CB_ONLY_AES)
    #define TEST_PKCS11_AES_CTR
#endif

#define TEST_PKCS11_DEVID       0x7031
#define TEST_CKR_GENERAL_ERROR  ((CK_RV)0x00000005UL)
#define TEST_CKR_DATA_LEN_RANGE ((CK_RV)0x00000021UL)

#if defined(TEST_PKCS11_ECDSA) || \
    (defined(TEST_PKCS11_RD_ECSIGN) && defined(WOLF_PRIVATE_KEY_ID))
/* DER encoded OID of SECP256R1. */
static const byte test_pkcs11_p256[] = {
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
};
#endif

#ifdef TEST_PKCS11_ECDSA
static int         test_pkcs11_verify_init_calls = 0;
static int         test_pkcs11_verify_calls = 0;
static const byte* test_pkcs11_expected_sig = NULL;
static word32      test_pkcs11_expected_sig_len = 0;
static CK_OBJECT_HANDLE test_pkcs11_verify_key = 0;

static CK_RV test_pkcs11_get_mechanism_info(CK_SLOT_ID slotId,
    CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info)
{
    (void)slotId;

    if (type != CKM_ECDSA || info == NULL)
        return CKR_MECHANISM_INVALID;

    XMEMSET(info, 0, sizeof(*info));
    info->flags = CKF_VERIFY;
    return CKR_OK;
}
#endif

#if defined(TEST_PKCS11_ECDSA) || defined(TEST_PKCS11_VALUE_READ) || \
    defined(TEST_PKCS11_AES_CTR)
static CK_RV test_pkcs11_create_object(CK_SESSION_HANDLE session,
    CK_ATTRIBUTE_PTR template, CK_ULONG count, CK_OBJECT_HANDLE_PTR object)
{
    (void)session;
    (void)template;
    (void)count;

    if (object == NULL)
        return CKR_MECHANISM_INVALID;

    *object = 1;
    return CKR_OK;
}
#endif

#ifdef TEST_PKCS11_ECDSA
static CK_RV test_pkcs11_verify_init(CK_SESSION_HANDLE session,
    CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key)
{
    (void)session;
    (void)mechanism;

    test_pkcs11_verify_init_calls++;
    test_pkcs11_verify_key = key;
    return CKR_OK;
}

static CK_RV test_pkcs11_verify(CK_SESSION_HANDLE session, CK_BYTE_PTR data,
    CK_ULONG dataLen, CK_BYTE_PTR signature, CK_ULONG signatureLen)
{
    (void)session;
    (void)data;
    (void)dataLen;

    test_pkcs11_verify_calls++;
    if (test_pkcs11_expected_sig == NULL ||
        signatureLen != test_pkcs11_expected_sig_len ||
        XMEMCMP(signature, test_pkcs11_expected_sig, signatureLen) != 0) {
        return CKR_SIGNATURE_INVALID;
    }

    return CKR_OK;
}

#ifdef WOLF_PRIVATE_KEY_ID
#define TEST_PKCS11_PRIV_OBJ 3
#define TEST_PKCS11_PUB_OBJ  2

static CK_OBJECT_CLASS test_pkcs11_find_class;
static byte            test_pkcs11_params_tag = 0x06;
static byte            test_pkcs11_params_oid_len = 0x08;
static CK_ULONG        test_pkcs11_params_sz = 10;
static CK_ULONG        test_pkcs11_class_len = sizeof(CK_OBJECT_CLASS);
static int             test_pkcs11_find_class_set = 0;
static int             test_pkcs11_find_idx = 0;

static CK_RV test_pkcs11_find_objects_init(CK_SESSION_HANDLE session,
    CK_ATTRIBUTE_PTR template, CK_ULONG count)
{
    CK_ULONG i;

    (void)session;

    test_pkcs11_find_class_set = 0;
    test_pkcs11_find_idx = 0;
    for (i = 0; i < count; i++) {
        if (template[i].type == CKA_CLASS) {
            test_pkcs11_find_class = *(CK_OBJECT_CLASS*)template[i].pValue;
            test_pkcs11_find_class_set = 1;
        }
    }
    return CKR_OK;
}

static CK_RV test_pkcs11_find_objects(CK_SESSION_HANDLE session,
    CK_OBJECT_HANDLE_PTR objects, CK_ULONG maxCount, CK_ULONG_PTR count)
{
    static const CK_OBJECT_HANDLE handles[] = {
        TEST_PKCS11_PRIV_OBJ, TEST_PKCS11_PUB_OBJ
    };
    static const CK_OBJECT_CLASS classes[] = {
        CKO_PRIVATE_KEY, CKO_PUBLIC_KEY
    };

    (void)session;

    if (objects == NULL || maxCount == 0 || count == NULL)
        return CKR_MECHANISM_INVALID;

    *count = 0;
    while (test_pkcs11_find_idx < 2 && *count == 0) {
        if (!test_pkcs11_find_class_set ||
                classes[test_pkcs11_find_idx] == test_pkcs11_find_class) {
            objects[0] = handles[test_pkcs11_find_idx];
            *count = 1;
        }
        test_pkcs11_find_idx++;
    }
    return CKR_OK;
}

static CK_RV test_pkcs11_find_objects_final(CK_SESSION_HANDLE session)
{
    (void)session;

    return CKR_OK;
}

static CK_RV test_pkcs11_get_attribute_value(CK_SESSION_HANDLE session,
    CK_OBJECT_HANDLE object, CK_ATTRIBUTE_PTR template, CK_ULONG count)
{
    CK_ULONG i;

    (void)session;

    for (i = 0; i < count; i++) {
        if (template[i].type == CKA_EC_PARAMS &&
                template[i].ulValueLen >= sizeof(test_pkcs11_p256)) {
            XMEMCPY(template[i].pValue, test_pkcs11_p256,
                sizeof(test_pkcs11_p256));
            ((byte*)template[i].pValue)[0] = test_pkcs11_params_tag;
            ((byte*)template[i].pValue)[1] = test_pkcs11_params_oid_len;
            template[i].ulValueLen = test_pkcs11_params_sz;
        }
        else if (template[i].type == CKA_CLASS) {
            *(CK_OBJECT_CLASS*)template[i].pValue =
                (object == TEST_PKCS11_PUB_OBJ) ? CKO_PUBLIC_KEY :
                                                  CKO_PRIVATE_KEY;
            template[i].ulValueLen = test_pkcs11_class_len;
        }
        else {
            return CKR_MECHANISM_INVALID;
        }
    }
    return CKR_OK;
}
#endif
#endif /* TEST_PKCS11_ECDSA */

#ifdef TEST_PKCS11_VALUE_READ
#define TEST_PKCS11_RD_DEVID 0x7032

static CK_ULONG test_pkcs11_rd_len = 0;
static CK_ULONG test_pkcs11_rd_ret_len = 0;
static CK_ULONG test_pkcs11_rd_exp_short = 0;
static CK_ULONG test_pkcs11_rd_exp_len = 0;
static const byte* test_pkcs11_rd_data = NULL;
static CK_RV    test_pkcs11_rd_rv = CKR_OK;

static CK_RV test_pkcs11_rd_mech_info(CK_SLOT_ID slotId,
    CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info)
{
    (void)slotId;
    (void)type;

    XMEMSET(info, 0, sizeof(*info));
    info->ulMaxKeySize = 0xffff;
    info->flags = CKF_DERIVE | CKF_GENERATE_KEY_PAIR | CKF_ENCAPSULATE |
                  CKF_DECAPSULATE | CKF_SIGN;
    return CKR_OK;
}

static CK_RV test_pkcs11_rd_derive(CK_SESSION_HANDLE session,
    CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE baseKey,
    CK_ATTRIBUTE_PTR template, CK_ULONG count, CK_OBJECT_HANDLE_PTR key)
{
    (void)session;
    (void)mechanism;
    (void)baseKey;
    (void)template;
    (void)count;

    *key = 2;
    return CKR_OK;
}

static CK_RV test_pkcs11_rd_keygen(CK_SESSION_HANDLE session,
    CK_MECHANISM_PTR mechanism, CK_ATTRIBUTE_PTR pubTmpl, CK_ULONG pubCnt,
    CK_ATTRIBUTE_PTR privTmpl, CK_ULONG privCnt, CK_OBJECT_HANDLE_PTR pub,
    CK_OBJECT_HANDLE_PTR priv)
{
    (void)session;
    (void)mechanism;
    (void)pubTmpl;
    (void)pubCnt;
    (void)privTmpl;
    (void)privCnt;

    *pub = 3;
    *priv = 4;
    return CKR_OK;
}

#if defined(TEST_PKCS11_RD_RSA) || defined(TEST_PKCS11_RD_CERT) || \
    (defined(TEST_PKCS11_RD_ECDH) && defined(WOLF_PRIVATE_KEY_ID)) || \
    (defined(TEST_PKCS11_RD_ECSIGN) && defined(WOLF_PRIVATE_KEY_ID)) || \
    (defined(TEST_PKCS11_RD_MLDSA) && defined(WOLF_PRIVATE_KEY_ID)) || \
    defined(TEST_PKCS11_RD_MLKEM_ENC)
    #define TEST_PKCS11_RD_FIND
#endif
#if defined(TEST_PKCS11_RD_RSA) || defined(TEST_PKCS11_RD_ECSIGN) || \
    defined(TEST_PKCS11_RD_MLDSA)
    #define TEST_PKCS11_RD_SIGN
#endif

#ifdef TEST_PKCS11_RD_FIND
static int test_pkcs11_rd_found = 0;
static CK_RV test_pkcs11_rd_find_rv = CKR_OK;

static CK_RV test_pkcs11_rd_find_init(CK_SESSION_HANDLE session,
    CK_ATTRIBUTE_PTR template, CK_ULONG count)
{
    (void)session;
    (void)template;
    (void)count;

    test_pkcs11_rd_found = 0;
    return test_pkcs11_rd_find_rv;
}

static CK_RV test_pkcs11_rd_find(CK_SESSION_HANDLE session,
    CK_OBJECT_HANDLE_PTR objects, CK_ULONG maxCount, CK_ULONG_PTR count)
{
    (void)session;
    (void)maxCount;

    *count = 0;
    if (!test_pkcs11_rd_found) {
        objects[0] = 5;
        *count = 1;
        test_pkcs11_rd_found = 1;
    }
    return CKR_OK;
}

static CK_RV test_pkcs11_rd_find_final(CK_SESSION_HANDLE session)
{
    (void)session;

    return CKR_OK;
}
#endif

#ifdef TEST_PKCS11_RD_SIGN
static CK_ULONG test_pkcs11_rd_sig_len = 0;

static CK_RV test_pkcs11_rd_sign_init(CK_SESSION_HANDLE session,
    CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key)
{
    (void)session;
    (void)mechanism;
    (void)key;

    return (test_pkcs11_rd_sig_len == 0) ? CKR_MECHANISM_INVALID : CKR_OK;
}

static CK_RV test_pkcs11_rd_sign(CK_SESSION_HANDLE session, CK_BYTE_PTR data,
    CK_ULONG dataLen, CK_BYTE_PTR sig, CK_ULONG_PTR sigLen)
{
    (void)session;
    (void)data;
    (void)dataLen;

    XMEMSET(sig, 0xa5, (*sigLen < test_pkcs11_rd_sig_len) ? *sigLen :
        test_pkcs11_rd_sig_len);
    *sigLen = test_pkcs11_rd_sig_len;
    return CKR_OK;
}
#endif

#ifdef TEST_PKCS11_RD_MLKEM_ENC
static CK_ULONG test_pkcs11_rd_ct_extra = 0;

static CK_RV test_pkcs11_rd_encaps(CK_SESSION_HANDLE session,
    CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE pubKey,
    CK_ATTRIBUTE_PTR template, CK_ULONG count, CK_BYTE_PTR ct,
    CK_ULONG_PTR ctLen, CK_OBJECT_HANDLE_PTR key)
{
    (void)session;
    (void)mechanism;
    (void)pubKey;
    (void)template;
    (void)count;

    XMEMSET(ct, 0, *ctLen);
    *ctLen += test_pkcs11_rd_ct_extra;
    *key = 2;
    return CKR_OK;
}
#endif

#ifdef TEST_PKCS11_RD_MLKEM_DEC
static CK_OBJECT_HANDLE test_pkcs11_rd_decaps_key = 0;

static CK_RV test_pkcs11_rd_decaps(CK_SESSION_HANDLE session,
    CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE privKey,
    CK_ATTRIBUTE_PTR template, CK_ULONG count, CK_BYTE_PTR ct,
    CK_ULONG ctLen, CK_OBJECT_HANDLE_PTR key)
{
    (void)session;
    (void)mechanism;
    test_pkcs11_rd_decaps_key = privKey;
    (void)template;
    (void)count;
    (void)ct;
    (void)ctLen;

    *key = 2;
    return CKR_OK;
}
#endif

static CK_RV test_pkcs11_rd_get_attr(CK_SESSION_HANDLE session,
    CK_OBJECT_HANDLE object, CK_ATTRIBUTE_PTR template, CK_ULONG count)
{
    CK_RV rv = CKR_OK;
    CK_ULONG i;

    (void)session;
    (void)object;

    for (i = 0; i < count; i++) {
        if (template[i].type == CKA_VALUE || template[i].type == CKA_EC_POINT ||
                template[i].type == CKA_MODULUS ||
                template[i].type == CKA_PUBLIC_EXPONENT) {
            if (template[i].pValue == NULL) {
                template[i].ulValueLen = test_pkcs11_rd_len;
                if (template[i].type == CKA_PUBLIC_EXPONENT &&
                        test_pkcs11_rd_exp_len != 0) {
                    template[i].ulValueLen = test_pkcs11_rd_exp_len;
                }
            }
            else {
                if (template[i].ulValueLen < test_pkcs11_rd_len)
                    return CKR_MECHANISM_INVALID;
                if (test_pkcs11_rd_data != NULL) {
                    XMEMCPY(template[i].pValue, test_pkcs11_rd_data,
                        test_pkcs11_rd_len);
                }
                else {
                    XMEMSET(template[i].pValue, 0xa5, test_pkcs11_rd_len);
                }
                template[i].ulValueLen = test_pkcs11_rd_ret_len;
                if (template[i].type == CKA_PUBLIC_EXPONENT)
                    template[i].ulValueLen -= test_pkcs11_rd_exp_short;
                if (template[i].type == CKA_PUBLIC_EXPONENT &&
                        test_pkcs11_rd_exp_len != 0) {
                    template[i].ulValueLen = test_pkcs11_rd_exp_len;
                }
                rv = test_pkcs11_rd_rv;
            }
        }
    #if defined(TEST_PKCS11_RD_ECSIGN) && defined(WOLF_PRIVATE_KEY_ID)
        else if (template[i].type == CKA_EC_PARAMS &&
                template[i].ulValueLen >= sizeof(test_pkcs11_p256)) {
            XMEMCPY(template[i].pValue, test_pkcs11_p256,
                sizeof(test_pkcs11_p256));
            template[i].ulValueLen = sizeof(test_pkcs11_p256);
        }
    #endif
    #ifdef WOLFSSL_HAVE_MLKEM
        else if (template[i].type == CKA_PARAMETER_SET) {
            *(CK_ML_KEM_PARAMETER_SET_TYPE*)template[i].pValue =
                CKP_ML_KEM_768;
        }
    #endif
        else {
            return CKR_MECHANISM_INVALID;
        }
    }
    return rv;
}
#endif /* TEST_PKCS11_VALUE_READ */
#endif /* HAVE_PKCS11 && !WC_NO_RNG */

#if defined(TEST_PKCS11_ECDSA) || defined(TEST_PKCS11_VALUE_READ) || \
    defined(TEST_PKCS11_AES_CTR) || defined(TEST_PKCS11_AES_CBC)
static CK_RV test_pkcs11_destroy_object(CK_SESSION_HANDLE session,
    CK_OBJECT_HANDLE object)
{
    (void)session;
    (void)object;

    return CKR_OK;
}
#endif

int test_wc_Pkcs11_ValueRead(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_VALUE_READ
    Pkcs11Token token;
    CK_FUNCTION_LIST_3_2 func;
    WC_RNG rng;
#if defined(TEST_PKCS11_RD_ECDH) || defined(TEST_PKCS11_RD_RSA) || \
    defined(TEST_PKCS11_RD_CERT) || defined(TEST_PKCS11_RD_MLKEM_ENC) || \
    defined(TEST_PKCS11_RD_SIGN)
    wc_CryptoInfo info;
#endif
#ifdef TEST_PKCS11_RD_ECSIGN
    static const byte ecHash[32] = { 0 };
    ecc_key signKey;
    byte ecSig[80];
    word32 ecSigLen = sizeof(ecSig);
#ifdef WOLF_PRIVATE_KEY_ID
    ecc_key lblSignKey;
#endif
#endif
#ifdef TEST_PKCS11_RD_ECDH
    static const byte zero[32] = { 0 };
    ecc_key key;
    byte secret[32];
    word32 secretLen = sizeof(secret);
#ifdef WOLF_PRIVATE_KEY_ID
    ecc_key lblKey;
    byte lblSecret[64];
    word32 lblSecretLen = sizeof(lblSecret);
#endif
#endif
#ifdef TEST_PKCS11_RD_ECGEN
    ecc_key genKey;
#endif
#ifdef TEST_PKCS11_RD_RSA
    RsaKey rsa;
    byte in[256];
    byte out[256];
    word32 outLen = sizeof(out);
    int modSz = 0;
#endif
#ifdef TEST_PKCS11_RD_MLDSA
    wc_MlDsaKey dsa;
    static const byte dsaMsg[32] = { 0 };
    byte dsaSig[WC_MLDSA_44_SIG_SIZE];
    word32 dsaSigLen = sizeof(dsaSig);
#ifdef WOLF_PRIVATE_KEY_ID
    wc_MlDsaKey lblDsa;
#endif
#endif
#if defined(TEST_PKCS11_RD_MLKEM_GEN) || defined(TEST_PKCS11_RD_MLKEM_ENC) || \
    defined(TEST_PKCS11_RD_MLKEM_DEC)
    MlKemKey kem;
#endif
#if defined(TEST_PKCS11_RD_MLKEM_GEN) && defined(WC_MLKEM_HAVE_NATIVE)
    MlKemKey swKem;
    byte kemPub[WC_ML_KEM_768_PUBLIC_KEY_SIZE];
#ifdef TEST_PKCS11_RD_MLKEM_DEC
    byte kemPriv[WC_ML_KEM_768_PRIVATE_KEY_SIZE];
    int i;
#endif
#endif
#if defined(TEST_PKCS11_RD_MLKEM_ENC) || defined(TEST_PKCS11_RD_MLKEM_DEC)
    static const byte ssZero[WC_ML_KEM_SS_SZ] = { 0 };
    byte ss[WC_ML_KEM_SS_SZ];
#endif
#ifdef TEST_PKCS11_RD_MLKEM_ENC
    byte encCt[WC_ML_KEM_768_CIPHER_TEXT_SIZE];
#endif
#ifdef TEST_PKCS11_RD_MLKEM_DEC
    static const byte ct[WC_ML_KEM_768_CIPHER_TEXT_SIZE] = { 0 };
#endif
#ifdef TEST_PKCS11_RD_CERT
    static const byte certId[] = { 0x01 };
    byte* cert = NULL;
    word32 certSz = 0;
#endif

    XMEMSET(&token, 0, sizeof(token));
    XMEMSET(&func, 0, sizeof(func));
    XMEMSET(&rng, 0, sizeof(rng));
#ifdef TEST_PKCS11_RD_ECGEN
    XMEMSET(&genKey, 0, sizeof(genKey));
#endif
#ifdef TEST_PKCS11_RD_RSA
    XMEMSET(&rsa, 0, sizeof(rsa));
#endif
#ifdef TEST_PKCS11_RD_MLDSA
    XMEMSET(&dsa, 0, sizeof(dsa));
#endif
#if defined(TEST_PKCS11_RD_MLKEM_GEN) || defined(TEST_PKCS11_RD_MLKEM_ENC) || \
    defined(TEST_PKCS11_RD_MLKEM_DEC)
    XMEMSET(&kem, 0, sizeof(kem));
#endif
    func.C_GetMechanismInfo = test_pkcs11_rd_mech_info;
    func.C_CreateObject = test_pkcs11_create_object;
    func.C_DestroyObject = test_pkcs11_destroy_object;
    func.C_DeriveKey = test_pkcs11_rd_derive;
    func.C_GenerateKeyPair = test_pkcs11_rd_keygen;
    func.C_GetAttributeValue = test_pkcs11_rd_get_attr;
#ifdef TEST_PKCS11_RD_FIND
    func.C_FindObjectsInit = test_pkcs11_rd_find_init;
    func.C_FindObjects = test_pkcs11_rd_find;
    func.C_FindObjectsFinal = test_pkcs11_rd_find_final;
#endif
#ifdef TEST_PKCS11_RD_SIGN
    func.C_SignInit = test_pkcs11_rd_sign_init;
    func.C_Sign = test_pkcs11_rd_sign;
#endif
#ifdef TEST_PKCS11_RD_MLKEM_ENC
    func.C_EncapsulateKey = test_pkcs11_rd_encaps;
#endif
#ifdef TEST_PKCS11_RD_MLKEM_DEC
    func.C_DecapsulateKey = test_pkcs11_rd_decaps;
#endif
    token.func = (CK_FUNCTION_LIST*)&func;
    token.slotId = 1;
    token.handle = 1;
    token.version = WC_PCKS11VERSION_2_40;
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_PKCS11_RD_DEVID,
        wc_Pkcs11_CryptoDevCb, &token), 0);

#ifdef TEST_PKCS11_RD_ECDH
    XMEMSET(&info, 0, sizeof(info));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(secret, 0xff, sizeof(secret));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, 32, &key), 0);
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_ECDH;
    info.pk.ecdh.private_key = &key;
    info.pk.ecdh.public_key = &key;
    info.pk.ecdh.out = secret;
    info.pk.ecdh.outlen = &secretLen;
    test_pkcs11_rd_len = sizeof(secret);
    test_pkcs11_rd_ret_len = sizeof(secret);
    test_pkcs11_rd_rv = CKR_MECHANISM_INVALID;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(secretLen, sizeof(secret));
    ExpectBufEQ(secret, zero, sizeof(secret));

    XMEMSET(secret, 0xff, sizeof(secret));
    test_pkcs11_rd_ret_len = sizeof(secret) + 1;
    test_pkcs11_rd_rv = CKR_OK;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(secretLen, sizeof(secret));
    ExpectBufEQ(secret, zero, sizeof(secret));

    XMEMSET(secret, 0xff, sizeof(secret));
    test_pkcs11_rd_len = sizeof(secret) - 1;
    test_pkcs11_rd_ret_len = sizeof(secret) - 1;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(secretLen, sizeof(secret));
    ExpectBufEQ(secret, zero, sizeof(secret));

    XMEMSET(secret, 0xff, sizeof(secret));
    test_pkcs11_rd_ret_len = sizeof(secret);
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(secretLen, sizeof(secret));
    ExpectBufEQ(secret, zero, sizeof(secret));

    test_pkcs11_rd_len = CK_UNAVAILABLE_INFORMATION;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_rd_len = sizeof(secret) + 1;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(secretLen, sizeof(secret));
    test_pkcs11_rd_len = sizeof(secret) - 1;
    test_pkcs11_rd_ret_len = sizeof(secret) - 1;
    secretLen = sizeof(secret) - 1;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(secretLen, sizeof(secret) - 1);
    secretLen = sizeof(secret);

    test_pkcs11_rd_len = sizeof(secret);
    test_pkcs11_rd_ret_len = sizeof(secret);
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token), 0);
    ExpectIntEQ(secretLen, sizeof(secret));

#ifdef WOLF_PRIVATE_KEY_ID
    XMEMSET(&lblKey, 0, sizeof(lblKey));
    ExpectIntEQ(wc_ecc_init_label(&lblKey, "rd", NULL, INVALID_DEVID), 0);
    info.pk.ecdh.private_key = &lblKey;
    info.pk.ecdh.out = lblSecret;
    info.pk.ecdh.outlen = &lblSecretLen;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token), 0);
    ExpectIntEQ(lblSecretLen, sizeof(secret));
    wc_ecc_free(&lblKey);
#endif
    wc_ecc_free(&key);
#endif

#ifdef TEST_PKCS11_RD_ECGEN
    test_pkcs11_rd_len = 2 + 65;
    test_pkcs11_rd_ret_len = 2 + 64;
    test_pkcs11_rd_rv = CKR_OK;
    ExpectIntEQ(wc_ecc_init_ex(&genKey, NULL, TEST_PKCS11_RD_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, 32, &genKey, ECC_SECP256R1),
        WC_NO_ERR_TRACE(WC_HW_E));
    wc_ecc_free(&genKey);
#endif
#ifdef TEST_PKCS11_RD_ECSIGN
    XMEMSET(&signKey, 0, sizeof(signKey));
    ExpectIntEQ(wc_ecc_init(&signKey), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, 32, &signKey), 0);
    XMEMSET(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_ECDSA_SIGN;
    info.pk.eccsign.in = ecHash;
    info.pk.eccsign.inlen = sizeof(ecHash);
    info.pk.eccsign.out = ecSig;
    info.pk.eccsign.outlen = &ecSigLen;
    info.pk.eccsign.rng = &rng;
    info.pk.eccsign.key = &signKey;
    test_pkcs11_rd_sig_len = 2 * 32 - 1;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_rd_sig_len = 2 * 32 + 2;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_rd_sig_len = 2 * 32;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token), 0);
    ExpectIntEQ(ecSigLen, 72);
    ecSigLen = sizeof(ecSig);
    test_pkcs11_rd_sig_len = 2 * 31;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token), 0);
    ExpectIntEQ(ecSigLen, 70);
#ifdef WOLF_PRIVATE_KEY_ID
    XMEMSET(&lblSignKey, 0, sizeof(lblSignKey));
    ExpectIntEQ(wc_ecc_init_label(&lblSignKey, "rd", NULL, INVALID_DEVID), 0);
    info.pk.eccsign.key = &lblSignKey;
    ecSigLen = sizeof(ecSig);
    test_pkcs11_rd_sig_len = 2 * 32;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token), 0);
    ExpectIntEQ(ecSigLen, 72);
    wc_ecc_free(&lblSignKey);
#endif
    test_pkcs11_rd_sig_len = 0;
    wc_ecc_free(&signKey);
#endif
#ifdef TEST_PKCS11_RD_RSA
    test_pkcs11_rd_len = sizeof(in);
    test_pkcs11_rd_ret_len = sizeof(in) - 1;
    test_pkcs11_rd_rv = CKR_OK;
    XMEMSET(in, 0, sizeof(in));
    XMEMSET(&info, 0, sizeof(info));
    ExpectIntEQ(wc_InitRsaKey_Label(&rsa, "rd", NULL, TEST_PKCS11_RD_DEVID),
        0);
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_RSA;
    info.pk.rsa.in = in;
    info.pk.rsa.inLen = sizeof(in);
    info.pk.rsa.out = out;
    info.pk.rsa.outLen = &outLen;
    info.pk.rsa.type = RSA_PRIVATE_DECRYPT;
    info.pk.rsa.key = &rsa;
    info.pk.rsa.rng = &rng;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectTrue(mp_iszero(&rsa.n));

    test_pkcs11_rd_ret_len = sizeof(in);
    test_pkcs11_rd_exp_short = 1;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectTrue(mp_iszero(&rsa.n));
    test_pkcs11_rd_exp_short = 0;
    test_pkcs11_rd_len = RSA_MAX_SIZE / 8 + 1;
    test_pkcs11_rd_ret_len = RSA_MAX_SIZE / 8 + 1;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectTrue(mp_iszero(&rsa.n));
    test_pkcs11_rd_len = sizeof(in);
    test_pkcs11_rd_ret_len = sizeof(in);
    test_pkcs11_rd_exp_len = RSA_MAX_SIZE / 8 + 1;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectTrue(mp_iszero(&rsa.n));
    test_pkcs11_rd_exp_len = 0;

    test_pkcs11_rd_len = CK_UNAVAILABLE_INFORMATION;
    info.pk.type = WC_PK_TYPE_RSA_GET_SIZE;
    info.pk.rsa_get_size.key = &rsa;
    info.pk.rsa_get_size.keySize = &modSz;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(modSz, 0);
    test_pkcs11_rd_len = 0;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(modSz, 0);
    if (sizeof(CK_ULONG) > sizeof(word32)) {
        test_pkcs11_rd_len = (CK_ULONG)0xFFFFFFFFUL + 1 + sizeof(in);
        ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
            WC_NO_ERR_TRACE(WC_HW_E));
        ExpectIntEQ(modSz, 0);
    }
    test_pkcs11_rd_len = RSA_MAX_SIZE / 8 + 1;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token), 0);
    ExpectIntEQ(modSz, RSA_MAX_SIZE / 8 + 1);
    test_pkcs11_rd_len = sizeof(in);
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token), 0);
    ExpectIntEQ(modSz, sizeof(in));

    test_pkcs11_rd_ret_len = sizeof(in);
    XMEMSET(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_RSA;
    info.pk.rsa.in = in;
    info.pk.rsa.inLen = sizeof(in);
    info.pk.rsa.out = out;
    info.pk.rsa.outLen = &outLen;
    info.pk.rsa.type = RSA_PRIVATE_DECRYPT;
    info.pk.rsa.key = &rsa;
    info.pk.rsa.rng = &rng;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectFalse(mp_iszero(&rsa.n));
    wc_FreeRsaKey(&rsa);
#endif
#ifdef TEST_PKCS11_RD_MLDSA
    test_pkcs11_rd_len = WC_MLDSA_44_PUB_KEY_SIZE;
    test_pkcs11_rd_ret_len = WC_MLDSA_44_PUB_KEY_SIZE - 1;
    test_pkcs11_rd_rv = CKR_OK;
    ExpectIntEQ(wc_MlDsaKey_Init(&dsa, NULL, TEST_PKCS11_RD_DEVID), 0);
    ExpectIntEQ(wc_MlDsaKey_SetParams(&dsa, WC_ML_DSA_44), 0);
    ExpectIntEQ(wc_MlDsaKey_MakeKey(&dsa, &rng), WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_rd_len = CK_UNAVAILABLE_INFORMATION;
    ExpectIntEQ(wc_MlDsaKey_MakeKey(&dsa, &rng), WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_rd_len = MLDSA_MAX_PUB_KEY_SIZE + 1;
    test_pkcs11_rd_ret_len = MLDSA_MAX_PUB_KEY_SIZE + 1;
    ExpectIntEQ(wc_MlDsaKey_MakeKey(&dsa, &rng), WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_rd_len = WC_MLDSA_44_PUB_KEY_SIZE;
    test_pkcs11_rd_ret_len = WC_MLDSA_44_PUB_KEY_SIZE;
    ExpectIntEQ(wc_MlDsaKey_MakeKey(&dsa, &rng), 0);
    XMEMSET(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_PQC_SIG_SIGN;
    info.pk.pqc_sign.in = dsaMsg;
    info.pk.pqc_sign.inlen = sizeof(dsaMsg);
    info.pk.pqc_sign.out = dsaSig;
    info.pk.pqc_sign.outlen = &dsaSigLen;
    info.pk.pqc_sign.rng = &rng;
    info.pk.pqc_sign.key = &dsa;
    info.pk.pqc_sign.type = WC_PQC_SIG_TYPE_MLDSA;
    info.pk.pqc_sign.preHashType = WC_HASH_TYPE_NONE;
    test_pkcs11_rd_sig_len = sizeof(dsaSig) + 1;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(dsaSigLen, sizeof(dsaSig));
    test_pkcs11_rd_sig_len = sizeof(dsaSig);
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token), 0);
    ExpectIntEQ(dsaSigLen, sizeof(dsaSig));
#ifdef WOLF_PRIVATE_KEY_ID
    XMEMSET(&lblDsa, 0, sizeof(lblDsa));
    ExpectIntEQ(wc_MlDsaKey_InitLabel(&lblDsa, "rd", NULL, INVALID_DEVID), 0);
    info.pk.pqc_sign.key = &lblDsa;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token), 0);
    ExpectIntEQ(dsaSigLen, sizeof(dsaSig));
    wc_MlDsaKey_Free(&lblDsa);
#endif
    test_pkcs11_rd_sig_len = 0;
    wc_MlDsaKey_Free(&dsa);
#endif
#ifdef TEST_PKCS11_RD_MLKEM_GEN
    test_pkcs11_rd_len = WC_ML_KEM_768_PUBLIC_KEY_SIZE;
    test_pkcs11_rd_ret_len = WC_ML_KEM_768_PUBLIC_KEY_SIZE - 1;
    test_pkcs11_rd_rv = CKR_OK;
    ExpectIntEQ(wc_MlKemKey_Init(&kem, WC_ML_KEM_768, NULL,
        TEST_PKCS11_RD_DEVID), 0);
    ExpectIntEQ(wc_MlKemKey_MakeKey(&kem, &rng), WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_rd_len = CK_UNAVAILABLE_INFORMATION;
    ExpectIntEQ(wc_MlKemKey_MakeKey(&kem, &rng), WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_rd_len = WC_ML_KEM_768_PUBLIC_KEY_SIZE + 1;
    test_pkcs11_rd_ret_len = WC_ML_KEM_768_PUBLIC_KEY_SIZE + 1;
    ExpectIntEQ(wc_MlKemKey_MakeKey(&kem, &rng), WC_NO_ERR_TRACE(WC_HW_E));
#ifdef WC_MLKEM_HAVE_NATIVE
    XMEMSET(&swKem, 0, sizeof(swKem));
    ExpectIntEQ(wc_MlKemKey_Init(&swKem, WC_ML_KEM_768, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_MlKemKey_MakeKey(&swKem, &rng), 0);
    ExpectIntEQ(wc_MlKemKey_EncodePublicKey(&swKem, kemPub, sizeof(kemPub)),
        0);
#ifdef TEST_PKCS11_RD_MLKEM_DEC
    ExpectIntEQ(wc_MlKemKey_EncodePrivateKey(&swKem, kemPriv,
        sizeof(kemPriv)), 0);
#endif
    wc_MlKemKey_Free(&swKem);
    test_pkcs11_rd_len = sizeof(kemPub);
    test_pkcs11_rd_ret_len = sizeof(kemPub);
    test_pkcs11_rd_data = kemPub;
    ExpectIntEQ(wc_MlKemKey_MakeKey(&kem, &rng), 0);
#ifdef TEST_PKCS11_RD_MLKEM_DEC
    /* A token-held private key must not be decapsulated in software. */
    ExpectIntEQ(wc_MlKemKey_Decapsulate(&kem, ss, ct, sizeof(ct)),
        WC_NO_ERR_TRACE(BAD_STATE_E));
#endif
    test_pkcs11_rd_data = NULL;
#endif
    wc_MlKemKey_Free(&kem);
#endif

#ifdef TEST_PKCS11_RD_CERT
    test_pkcs11_rd_len = 100;
    test_pkcs11_rd_ret_len = 99;
    test_pkcs11_rd_rv = CKR_OK;
    XMEMSET(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_CERT;
    info.cert.id = certId;
    info.cert.idLen = sizeof(certId);
    info.cert.certDataOut = &cert;
    info.cert.certSz = &certSz;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectNull(cert);
    test_pkcs11_rd_ret_len = 100;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token), 0);
    ExpectNotNull(cert);
    ExpectIntEQ(certSz, 100);
    XFREE(cert, NULL, DYNAMIC_TYPE_CERT);
    cert = NULL;
    test_pkcs11_rd_find_rv = CKR_MECHANISM_INVALID;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectNull(cert);
    test_pkcs11_rd_find_rv = CKR_OK;
#endif

#ifdef TEST_PKCS11_RD_MLKEM_ENC
    token.version = WC_PCKS11VERSION_3_2;
    test_pkcs11_rd_len = WC_ML_KEM_SS_SZ - 1;
    test_pkcs11_rd_ret_len = WC_ML_KEM_SS_SZ - 1;
    test_pkcs11_rd_rv = CKR_OK;
    XMEMSET(ss, 0xff, sizeof(ss));
    ExpectIntEQ(wc_MlKemKey_Init_Label(&kem, WC_ML_KEM_768, "rd", NULL,
        TEST_PKCS11_RD_DEVID), 0);
    XMEMSET(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_PQC_KEM_ENCAPS;
    info.pk.pqc_encaps.ciphertext = encCt;
    info.pk.pqc_encaps.ciphertextLen = sizeof(encCt);
    info.pk.pqc_encaps.sharedSecret = ss;
    info.pk.pqc_encaps.sharedSecretLen = sizeof(ss);
    info.pk.pqc_encaps.rng = &rng;
    info.pk.pqc_encaps.key = &kem;
    info.pk.pqc_encaps.type = WC_PQC_KEM_TYPE_MLKEM;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectBufEQ(ss, ssZero, sizeof(ss));
    test_pkcs11_rd_len = WC_ML_KEM_SS_SZ;
    test_pkcs11_rd_ret_len = WC_ML_KEM_SS_SZ;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token), 0);
    ExpectIntEQ(ss[0], 0xa5);
    ExpectIntEQ(ss[WC_ML_KEM_SS_SZ - 1], 0xa5);
    if (sizeof(CK_ULONG) > sizeof(word32)) {
        test_pkcs11_rd_ct_extra = (CK_ULONG)0xFFFFFFFFUL + 1;
        ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
            WC_NO_ERR_TRACE(WC_HW_E));
        test_pkcs11_rd_ct_extra = 0;
    }
    wc_MlKemKey_Free(&kem);
#endif

#ifdef TEST_PKCS11_RD_MLKEM_DEC
    token.version = WC_PCKS11VERSION_3_2;
    test_pkcs11_rd_len = WC_ML_KEM_SS_SZ - 1;
    test_pkcs11_rd_ret_len = WC_ML_KEM_SS_SZ - 1;
    test_pkcs11_rd_rv = CKR_OK;
    XMEMSET(ss, 0xff, sizeof(ss));
    ExpectIntEQ(wc_MlKemKey_Init(&kem, WC_ML_KEM_768, NULL,
        TEST_PKCS11_RD_DEVID), 0);
    kem.devCtx = (void*)(wc_ptr_t)4;
    ExpectIntEQ(wc_MlKemKey_Decapsulate(&kem, ss, ct, sizeof(ct)),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectBufEQ(ss, ssZero, sizeof(ss));
    test_pkcs11_rd_len = WC_ML_KEM_SS_SZ;
    test_pkcs11_rd_ret_len = WC_ML_KEM_SS_SZ;
    ExpectIntEQ(wc_MlKemKey_Decapsulate(&kem, ss, ct, sizeof(ct)), 0);
    ExpectIntEQ(ss[0], 0xa5);
    ExpectIntEQ(ss[WC_ML_KEM_SS_SZ - 1], 0xa5);
    kem.devCtx = NULL;
    wc_MlKemKey_Free(&kem);

#if defined(TEST_PKCS11_RD_MLKEM_GEN) && defined(WC_MLKEM_HAVE_NATIVE)
    /* With a private key of its own, a key with neither id nor label
     * decapsulates with a session copy of it, a labelled key with devCtx. */
    for (i = 0; i < 2; i++) {
        if (i == 0) {
            ExpectIntEQ(wc_MlKemKey_Init(&kem, WC_ML_KEM_768, NULL,
                TEST_PKCS11_RD_DEVID), 0);
        }
        else {
            ExpectIntEQ(wc_MlKemKey_Init_Label(&kem, WC_ML_KEM_768, "rd",
                NULL, TEST_PKCS11_RD_DEVID), 0);
        }
        ExpectIntEQ(wc_MlKemKey_DecodePrivateKey(&kem, kemPriv,
            sizeof(kemPriv)), 0);
        kem.devCtx = (void*)(wc_ptr_t)4;
        test_pkcs11_rd_decaps_key = 0;
        ExpectIntEQ(wc_MlKemKey_Decapsulate(&kem, ss, ct, sizeof(ct)), 0);
        ExpectIntEQ(test_pkcs11_rd_decaps_key, (i == 0) ? 1 : 4);
        kem.devCtx = NULL;
        wc_MlKemKey_Free(&kem);
    }
#endif
#endif

    wc_CryptoCb_UnRegisterDevice(TEST_PKCS11_RD_DEVID);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

int test_wc_Pkcs11_EcdsaSigDecode(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_ECDSA
    static const byte emptyR[] = {
        0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01
    };
    static const byte emptyS[] = {
        0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x00
    };
    static const byte hash[] = { 0x00 };
    byte oversizedR[40];
    byte oversizedS[40];
    byte paddedSig[72];
    byte expectedSig[64];
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    wc_CryptoInfo info;
    ecc_key key;
#ifdef WOLF_PRIVATE_KEY_ID
    ecc_key idKey;
    ecc_key lblKey;
    unsigned char id[] = { 0x01 };
#endif
    WC_RNG rng;
    int ret;
    int res = 0;
    int haveKey = 0;
    int haveRng = 0;

    XMEMSET(&token, 0, sizeof(token));
    XMEMSET(&func, 0, sizeof(func));
    XMEMSET(&info, 0, sizeof(info));
    XMEMSET(&key, 0, sizeof(key));
#ifdef WOLF_PRIVATE_KEY_ID
    XMEMSET(&idKey, 0, sizeof(idKey));
    XMEMSET(&lblKey, 0, sizeof(lblKey));
#endif
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(oversizedR, 0, sizeof(oversizedR));
    oversizedR[0] = 0x30;
    oversizedR[1] = 0x26;
    oversizedR[2] = 0x02;
    oversizedR[3] = 0x21;
    oversizedR[4] = 0x01;
    oversizedR[37] = 0x02;
    oversizedR[38] = 0x01;
    oversizedR[39] = 0x01;
    XMEMSET(oversizedS, 0, sizeof(oversizedS));
    oversizedS[0] = 0x30;
    oversizedS[1] = 0x26;
    oversizedS[2] = 0x02;
    oversizedS[3] = 0x01;
    oversizedS[4] = 0x01;
    oversizedS[5] = 0x02;
    oversizedS[6] = 0x21;
    oversizedS[7] = 0x01;
    XMEMSET(paddedSig, 0, sizeof(paddedSig));
    paddedSig[0] = 0x30;
    paddedSig[1] = 0x46;
    paddedSig[2] = 0x02;
    paddedSig[3] = 0x21;
    paddedSig[5] = 0x80;
    paddedSig[37] = 0x02;
    paddedSig[38] = 0x21;
    paddedSig[40] = 0x81;
    XMEMSET(expectedSig, 0, sizeof(expectedSig));
    expectedSig[0] = 0x80;
    expectedSig[32] = 0x81;

    func.C_GetMechanismInfo = test_pkcs11_get_mechanism_info;
    func.C_CreateObject = test_pkcs11_create_object;
    func.C_DestroyObject = test_pkcs11_destroy_object;
    func.C_VerifyInit = test_pkcs11_verify_init;
    func.C_Verify = test_pkcs11_verify;
#ifdef WOLF_PRIVATE_KEY_ID
    func.C_FindObjectsInit = test_pkcs11_find_objects_init;
    func.C_FindObjects = test_pkcs11_find_objects;
    func.C_FindObjectsFinal = test_pkcs11_find_objects_final;
    func.C_GetAttributeValue = test_pkcs11_get_attribute_value;
#endif
    token.func = &func;
    token.slotId = 1;
    token.handle = 1;
    token.version = WC_PCKS11VERSION_2_40;

    ret = wc_InitRng(&rng);
    ExpectIntEQ(ret, 0);
    if (ret == 0)
        haveRng = 1;
    if (ret == 0)
        ret = wc_ecc_init(&key);
    ExpectIntEQ(ret, 0);
    if (ret == 0)
        haveKey = 1;
    if (ret == 0)
        ret = wc_ecc_make_key(&rng, 32, &key);
#ifdef WOLFSSL_ASYNC_CRYPT
    if (ret == WC_NO_ERR_TRACE(WC_PENDING_E))
        ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_ECDSA_VERIFY;
    info.pk.eccverify.hash = hash;
    info.pk.eccverify.hashlen = sizeof(hash);
    info.pk.eccverify.key = &key;
    info.pk.eccverify.res = &res;
    test_pkcs11_expected_sig = NULL;
    test_pkcs11_expected_sig_len = 0;

    if (ret == 0) {
        info.pk.eccverify.sig = emptyR;
        info.pk.eccverify.siglen = sizeof(emptyR);
        res = 0;
        test_pkcs11_verify_init_calls = 0;
        test_pkcs11_verify_calls = 0;
        ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
        ExpectIntEQ(test_pkcs11_verify_init_calls, 0);
        ExpectIntEQ(test_pkcs11_verify_calls, 0);
    }

    if (ret == 0) {
        info.pk.eccverify.sig = emptyS;
        info.pk.eccverify.siglen = sizeof(emptyS);
        res = 0;
        test_pkcs11_verify_init_calls = 0;
        test_pkcs11_verify_calls = 0;
        ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
        ExpectIntEQ(test_pkcs11_verify_init_calls, 0);
        ExpectIntEQ(test_pkcs11_verify_calls, 0);
    }

    if (ret == 0) {
        info.pk.eccverify.sig = oversizedR;
        info.pk.eccverify.siglen = sizeof(oversizedR);
        res = 0;
        test_pkcs11_verify_init_calls = 0;
        test_pkcs11_verify_calls = 0;
        ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
        ExpectIntEQ(test_pkcs11_verify_init_calls, 0);
        ExpectIntEQ(test_pkcs11_verify_calls, 0);
    }

    if (ret == 0) {
        info.pk.eccverify.sig = oversizedS;
        info.pk.eccverify.siglen = sizeof(oversizedS);
        res = 0;
        test_pkcs11_verify_init_calls = 0;
        test_pkcs11_verify_calls = 0;
        ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
        ExpectIntEQ(test_pkcs11_verify_init_calls, 0);
        ExpectIntEQ(test_pkcs11_verify_calls, 0);
    }

    if (ret == 0) {
        info.pk.eccverify.sig = paddedSig;
        info.pk.eccverify.siglen = sizeof(paddedSig);
        res = 0;
        test_pkcs11_verify_init_calls = 0;
        test_pkcs11_verify_calls = 0;
        test_pkcs11_expected_sig = expectedSig;
        test_pkcs11_expected_sig_len = sizeof(expectedSig);
        ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token), 0);
        ExpectIntEQ(res, 1);
        ExpectIntEQ(test_pkcs11_verify_init_calls, 1);
        ExpectIntEQ(test_pkcs11_verify_calls, 1);
    }

#ifdef WOLF_PRIVATE_KEY_ID
    if (ret == 0) {
        ExpectIntEQ(wc_ecc_init_id(&idKey, id, (int)sizeof(id), NULL,
            INVALID_DEVID), 0);
        info.pk.eccverify.key = &idKey;
        test_pkcs11_params_tag = 0x04;
        ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
            WC_NO_ERR_TRACE(WC_HW_E));
        test_pkcs11_params_tag = 0x06;
        test_pkcs11_params_oid_len = 0x07;
        ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
            WC_NO_ERR_TRACE(WC_HW_E));
        test_pkcs11_params_oid_len = 0x08;
        test_pkcs11_params_sz = 1;
        ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
            WC_NO_ERR_TRACE(WC_HW_E));
        test_pkcs11_params_sz = 17;
        ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
            WC_NO_ERR_TRACE(WC_HW_E));
        test_pkcs11_params_sz = 10;
        res = 0;
        ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token), 0);
        ExpectIntEQ(res, 1);
        ExpectIntEQ(test_pkcs11_verify_key, TEST_PKCS11_PUB_OBJ);
    #ifdef WC_PKCS11_FIND_WITH_ID_ONLY
        test_pkcs11_class_len = sizeof(CK_OBJECT_CLASS) - 1;
        ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token),
            WC_NO_ERR_TRACE(WC_HW_E));
        test_pkcs11_class_len = sizeof(CK_OBJECT_CLASS);
    #endif
        wc_ecc_free(&idKey);
    }

    if (ret == 0) {
        ExpectIntEQ(wc_ecc_init_label(&lblKey, "lbl", NULL, INVALID_DEVID),
            0);
        info.pk.eccverify.key = &lblKey;
        res = 0;
        test_pkcs11_verify_key = 0;
        ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token), 0);
        ExpectIntEQ(res, 1);
        ExpectIntEQ(test_pkcs11_verify_key, TEST_PKCS11_PUB_OBJ);
        wc_ecc_free(&lblKey);
    }
#endif

    test_pkcs11_expected_sig = NULL;
    test_pkcs11_expected_sig_len = 0;
    if (haveKey)
        wc_ecc_free(&key);
    if (haveRng)
        DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif

    return EXPECT_RESULT();
}

#ifdef TEST_PKCS11_ECDSA
#if !defined(NO_RSA) && !defined(NO_PKCS11_RSA) && defined(WOLFSSL_KEY_GEN)
    #define TEST_PKCS11_RSA_KEYGEN
#endif
#if defined(HAVE_ECC) && !defined(NO_PKCS11_ECC)
    #define TEST_PKCS11_ECC
#endif
#if defined(TEST_PKCS11_ECC) && !defined(NO_PKCS11_EC_KEYGEN) && \
    defined(HAVE_ECC_KEY_EXPORT) && defined(HAVE_ECC_DHE)
    #define TEST_PKCS11_EC_KEYGEN
#endif
#if defined(WOLFSSL_HAVE_MLDSA) && !defined(NO_PKCS11_MLDSA) && \
    !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && !defined(WOLFSSL_NO_ML_DSA_44)
    #define TEST_PKCS11_MLDSA_44
#endif
#if defined(WOLFSSL_HAVE_MLKEM) && !defined(NO_PKCS11_MLKEM) && \
    !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) && !defined(WOLFSSL_NO_ML_KEM) && \
    !defined(WOLFSSL_NO_ML_KEM_768)
    #define TEST_PKCS11_MLKEM_768
#endif
#if !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(NO_PKCS11_AES) && \
    !defined(NO_PKCS11_AESGCM)
    #define TEST_PKCS11_PERSIST_AES
#endif
#if !defined(NO_HMAC) && !defined(NO_SHA256) && !defined(NO_PKCS11_HMAC)
    #define TEST_PKCS11_PERSIST_HMAC
#endif
#if defined(WOLFSSL_HAVE_LMS) && !defined(NO_PKCS11_LMS)
    #define TEST_PKCS11_LMS_DELETE
#endif

#define TEST_PKCS11_MAX_OBJS    8
#define TEST_PKCS11_MAX_ID_LEN  32

typedef struct TestPkcs11Obj {
    int             used;
    CK_OBJECT_CLASS cls;
    CK_KEY_TYPE     keyType;
    CK_BBOOL        onToken;
    byte            id[TEST_PKCS11_MAX_ID_LEN];
    CK_ULONG        idLen;
    char            label[TEST_PKCS11_MAX_ID_LEN];
    CK_ULONG        labelLen;
    CK_BBOOL        sign;
    CK_BBOOL        derive;
    CK_BBOOL        decrypt;
    CK_BBOOL        isPrivate;
    CK_BBOOL        sensitive;
    CK_BBOOL        extractable;
} TestPkcs11Obj;

static const byte test_pkcs11_modulus[256] = { 0xc0, 0x01 };
static const byte test_pkcs11_exponent[3] = { 0x01, 0x00, 0x01 };
static byte       test_pkcs11_keygen_exp[8];
static CK_ULONG   test_pkcs11_keygen_exp_len = 0;

static TestPkcs11Obj test_pkcs11_objs[TEST_PKCS11_MAX_OBJS];
static TestPkcs11Obj test_pkcs11_find;
static CK_ULONG      test_pkcs11_find_mask;
static CK_ULONG      test_pkcs11_find_next;
static int           test_pkcs11_destroy_calls = 0;
static int           test_pkcs11_find_calls = 0;
static int           test_pkcs11_modulus_reads = 0;
static int           test_pkcs11_fail_pub_create = 0;
static int           test_pkcs11_no_ecdh = 0;
static int           test_pkcs11_no_ecdsa = 0;
static int           test_pkcs11_ecdsa_verify_only = 0;
static int           test_pkcs11_no_hmac_type = 0;
static CK_OBJECT_HANDLE test_pkcs11_sign_key = 0;
static int           test_pkcs11_fail_copy = 0;
static int           test_pkcs11_fail_destroy = 0;
static int           test_pkcs11_fail_destroy_at = 0;
static int           test_pkcs11_fail_session_info = 0;
static byte          test_pkcs11_pq_pub[2600];
static CK_ULONG      test_pkcs11_pq_pub_len = 0;
static CK_ULONG      test_pkcs11_pq_param = 0;
static int           test_pkcs11_fail_modulus = 0;
static int           test_pkcs11_fail_keygen = 0;
static int           test_pkcs11_session_no_point = 0;
static byte          test_pkcs11_ec_point[2 + 65];
static TestPkcs11Obj test_pkcs11_last_priv;
static const byte    test_pkcs11_secret[32] = { 0x5a, 0x5a };
static CK_STATE      test_pkcs11_session_state = CKS_RW_USER_FUNCTIONS;

#define TEST_PKCS11_FIND_CLASS  0x01
#define TEST_PKCS11_FIND_TYPE   0x02
#define TEST_PKCS11_FIND_TOKEN  0x04
#define TEST_PKCS11_FIND_ID     0x08
#define TEST_PKCS11_FIND_LABEL  0x10

static void test_pkcs11_reset(void)
{
    XMEMSET(test_pkcs11_objs, 0, sizeof(test_pkcs11_objs));
    test_pkcs11_destroy_calls = 0;
    test_pkcs11_fail_destroy_at = 0;
    test_pkcs11_fail_pub_create = 0;
    test_pkcs11_fail_modulus = 0;
    test_pkcs11_fail_keygen = 0;
    test_pkcs11_session_no_point = 0;
}

static TestPkcs11Obj* test_pkcs11_obj(CK_OBJECT_HANDLE h)
{
    if (h == 0 || h > TEST_PKCS11_MAX_OBJS || !test_pkcs11_objs[h - 1].used)
        return NULL;
    return &test_pkcs11_objs[h - 1];
}

#if defined(TEST_PKCS11_ECC) || defined(TEST_PKCS11_RSA_KEYGEN) || \
    defined(TEST_PKCS11_PERSIST_AES) || defined(TEST_PKCS11_PERSIST_HMAC) || \
    defined(TEST_PKCS11_MLDSA_44) || defined(TEST_PKCS11_MLKEM_768)
static int test_pkcs11_count(CK_BBOOL onToken)
{
    int i;
    int cnt = 0;

    for (i = 0; i < TEST_PKCS11_MAX_OBJS; i++) {
        if (test_pkcs11_objs[i].used && test_pkcs11_objs[i].onToken == onToken)
            cnt++;
    }
    return cnt;
}
#endif

/* 1 when every token private key carries the protecting attributes and no
 * public key does. */
static int test_pkcs11_token_keys_protected(void)
{
    int i;
    const TestPkcs11Obj* o;

    for (i = 0; i < TEST_PKCS11_MAX_OBJS; i++) {
        o = &test_pkcs11_objs[i];
        if (!o->used || !o->onToken)
            continue;
        if ((o->cls == CKO_PRIVATE_KEY || o->cls == CKO_SECRET_KEY) &&
                (!o->isPrivate || !o->sensitive || o->extractable))
            return 0;
        if (o->cls == CKO_PUBLIC_KEY && o->isPrivate)
            return 0;
    }
    return 1;
}

/* Applies the template to obj and returns a TEST_PKCS11_FIND_* mask. */
static CK_ULONG test_pkcs11_apply(TestPkcs11Obj* obj, CK_ATTRIBUTE_PTR tmpl,
    CK_ULONG cnt)
{
    CK_ULONG i;
    CK_ULONG mask = 0;

    for (i = 0; i < cnt; i++) {
        if (tmpl[i].type == CKA_CLASS) {
            obj->cls = *(CK_OBJECT_CLASS*)tmpl[i].pValue;
            mask |= TEST_PKCS11_FIND_CLASS;
        }
        else if (tmpl[i].type == CKA_KEY_TYPE) {
            obj->keyType = *(CK_KEY_TYPE*)tmpl[i].pValue;
            mask |= TEST_PKCS11_FIND_TYPE;
        }
        else if (tmpl[i].type == CKA_TOKEN) {
            obj->onToken = *(CK_BBOOL*)tmpl[i].pValue;
            mask |= TEST_PKCS11_FIND_TOKEN;
        }
        else if (tmpl[i].type == CKA_ID &&
                 tmpl[i].ulValueLen <= TEST_PKCS11_MAX_ID_LEN) {
            XMEMCPY(obj->id, tmpl[i].pValue, tmpl[i].ulValueLen);
            obj->idLen = tmpl[i].ulValueLen;
            mask |= TEST_PKCS11_FIND_ID;
        }
        else if (tmpl[i].type == CKA_SIGN) {
            obj->sign = *(CK_BBOOL*)tmpl[i].pValue;
        }
        else if (tmpl[i].type == CKA_DERIVE) {
            obj->derive = *(CK_BBOOL*)tmpl[i].pValue;
        }
        else if (tmpl[i].type == CKA_DECRYPT) {
            obj->decrypt = *(CK_BBOOL*)tmpl[i].pValue;
        }
        else if (tmpl[i].type == CKA_PRIVATE) {
            obj->isPrivate = *(CK_BBOOL*)tmpl[i].pValue;
        }
        else if (tmpl[i].type == CKA_SENSITIVE) {
            obj->sensitive = *(CK_BBOOL*)tmpl[i].pValue;
        }
        else if (tmpl[i].type == CKA_EXTRACTABLE) {
            obj->extractable = *(CK_BBOOL*)tmpl[i].pValue;
        }
        else if (tmpl[i].type == CKA_LABEL &&
                 tmpl[i].ulValueLen <= TEST_PKCS11_MAX_ID_LEN) {
            XMEMCPY(obj->label, tmpl[i].pValue, tmpl[i].ulValueLen);
            obj->labelLen = tmpl[i].ulValueLen;
            mask |= TEST_PKCS11_FIND_LABEL;
        }
    }
    return mask;
}

static CK_RV test_pkcs11_store_create(CK_SESSION_HANDLE session,
    CK_ATTRIBUTE_PTR tmpl, CK_ULONG cnt, CK_OBJECT_HANDLE_PTR object)
{
    CK_ULONG i;

    (void)session;

    for (i = 0; i < TEST_PKCS11_MAX_OBJS; i++) {
        if (!test_pkcs11_objs[i].used)
            break;
    }
    if (i == TEST_PKCS11_MAX_OBJS)
        return TEST_CKR_GENERAL_ERROR;

    XMEMSET(&test_pkcs11_objs[i], 0, sizeof(test_pkcs11_objs[i]));
    /* Defaults as in SoftHSM2. */
    test_pkcs11_objs[i].extractable = CK_TRUE;
    test_pkcs11_objs[i].isPrivate = CK_TRUE;
    (void)test_pkcs11_apply(&test_pkcs11_objs[i], tmpl, cnt);
    if (test_pkcs11_fail_pub_create &&
            test_pkcs11_objs[i].cls == CKO_PUBLIC_KEY)
        return TEST_CKR_GENERAL_ERROR;
    if (test_pkcs11_no_hmac_type &&
            test_pkcs11_objs[i].keyType == CKK_SHA256_HMAC)
        return TEST_CKR_GENERAL_ERROR;
    test_pkcs11_objs[i].used = 1;
    if (test_pkcs11_objs[i].cls == CKO_PRIVATE_KEY)
        test_pkcs11_last_priv = test_pkcs11_objs[i];
    *object = i + 1;
    return CKR_OK;
}

static CK_RV test_pkcs11_store_destroy(CK_SESSION_HANDLE session,
    CK_OBJECT_HANDLE object)
{
    TestPkcs11Obj* obj = test_pkcs11_obj(object);

    (void)session;

    test_pkcs11_destroy_calls++;
    if (obj == NULL || test_pkcs11_fail_destroy ||
            test_pkcs11_destroy_calls == test_pkcs11_fail_destroy_at)
        return TEST_CKR_GENERAL_ERROR;
    obj->used = 0;
    return CKR_OK;
}

static CK_RV test_pkcs11_store_get_attr(CK_SESSION_HANDLE session,
    CK_OBJECT_HANDLE object, CK_ATTRIBUTE_PTR tmpl, CK_ULONG cnt)
{
    TestPkcs11Obj* obj = test_pkcs11_obj(object);
    CK_ULONG i;

    (void)session;

    if (obj == NULL || (obj->isPrivate &&
            (test_pkcs11_session_state == CKS_RO_PUBLIC_SESSION ||
             test_pkcs11_session_state == CKS_RW_PUBLIC_SESSION))) {
        return TEST_CKR_GENERAL_ERROR;
    }
    for (i = 0; i < cnt; i++) {
        const byte* val = NULL;
        CK_ULONG    len = 0;

        if (tmpl[i].type == CKA_MODULUS)
            test_pkcs11_modulus_reads++;
        if (tmpl[i].type == CKA_TOKEN) {
            val = &obj->onToken;
            len = sizeof(obj->onToken);
        }
        else if (tmpl[i].type == CKA_CLASS) {
            val = (const byte*)&obj->cls;
            len = sizeof(obj->cls);
        }
        else if (tmpl[i].type == CKA_KEY_TYPE) {
            val = (const byte*)&obj->keyType;
            len = sizeof(obj->keyType);
        }
        else if (tmpl[i].type == CKA_SIGN) {
            val = &obj->sign;
            len = sizeof(obj->sign);
        }
        else if (tmpl[i].type == CKA_MODULUS && test_pkcs11_fail_modulus) {
            return TEST_CKR_GENERAL_ERROR;
        }
        else if (tmpl[i].type == CKA_MODULUS) {
            val = test_pkcs11_modulus;
            len = sizeof(test_pkcs11_modulus);
        }
        else if (tmpl[i].type == CKA_PUBLIC_EXPONENT) {
            val = test_pkcs11_exponent;
            len = sizeof(test_pkcs11_exponent);
        }
        else if (tmpl[i].type == CKA_EC_POINT) {
            val = test_pkcs11_ec_point;
            if (!test_pkcs11_session_no_point || obj->onToken)
                len = sizeof(test_pkcs11_ec_point);
        }
        else if (tmpl[i].type == CKA_EC_PARAMS && obj->keyType == CKK_EC) {
            val = test_pkcs11_p256;
            len = sizeof(test_pkcs11_p256);
        }
        else if (tmpl[i].type == CKA_VALUE && obj->cls == CKO_PUBLIC_KEY) {
            val = test_pkcs11_pq_pub;
            len = test_pkcs11_pq_pub_len;
        }
        else if (tmpl[i].type == CKA_PARAMETER_SET) {
            val = (const byte*)&test_pkcs11_pq_param;
            len = sizeof(test_pkcs11_pq_param);
        }
        else if (tmpl[i].type == CKA_VALUE) {
            val = test_pkcs11_secret;
            len = sizeof(test_pkcs11_secret);
        }
        else {
            return TEST_CKR_GENERAL_ERROR;
        }
        if (tmpl[i].pValue != NULL) {
            if (tmpl[i].ulValueLen < len)
                return TEST_CKR_GENERAL_ERROR;
            XMEMCPY(tmpl[i].pValue, val, len);
        }
        tmpl[i].ulValueLen = len;
    }
    return CKR_OK;
}

static int test_pkcs11_matches(const TestPkcs11Obj* obj)
{
    const TestPkcs11Obj* f = &test_pkcs11_find;
    CK_ULONG m = test_pkcs11_find_mask;

    return obj->used &&
        (!(m & TEST_PKCS11_FIND_CLASS) || obj->cls == f->cls) &&
        (!(m & TEST_PKCS11_FIND_TYPE) || obj->keyType == f->keyType) &&
        (!(m & TEST_PKCS11_FIND_TOKEN) || obj->onToken == f->onToken) &&
        (!(m & TEST_PKCS11_FIND_ID) || (obj->idLen == f->idLen &&
            XMEMCMP(obj->id, f->id, f->idLen) == 0)) &&
        (!(m & TEST_PKCS11_FIND_LABEL) || (obj->labelLen == f->labelLen &&
            XMEMCMP(obj->label, f->label, f->labelLen) == 0));
}

static CK_RV test_pkcs11_store_find_init(CK_SESSION_HANDLE session,
    CK_ATTRIBUTE_PTR tmpl, CK_ULONG cnt)
{
    (void)session;

    test_pkcs11_find_calls++;
    XMEMSET(&test_pkcs11_find, 0, sizeof(test_pkcs11_find));
    test_pkcs11_find_mask = test_pkcs11_apply(&test_pkcs11_find, tmpl, cnt);
    test_pkcs11_find_next = 0;
    return CKR_OK;
}

static CK_RV test_pkcs11_store_find(CK_SESSION_HANDLE session,
    CK_OBJECT_HANDLE_PTR objects, CK_ULONG max, CK_ULONG_PTR cnt)
{
    (void)session;

    *cnt = 0;
    while (*cnt < max && test_pkcs11_find_next < TEST_PKCS11_MAX_OBJS) {
        if (test_pkcs11_matches(&test_pkcs11_objs[test_pkcs11_find_next]))
            objects[(*cnt)++] = test_pkcs11_find_next + 1;
        test_pkcs11_find_next++;
    }
    return CKR_OK;
}

static CK_RV test_pkcs11_store_find_final(CK_SESSION_HANDLE session)
{
    (void)session;

    return CKR_OK;
}

static CK_RV test_pkcs11_store_copy(CK_SESSION_HANDLE session,
    CK_OBJECT_HANDLE object, CK_ATTRIBUTE_PTR tmpl, CK_ULONG cnt,
    CK_OBJECT_HANDLE_PTR newObject)
{
    TestPkcs11Obj* obj = test_pkcs11_obj(object);
    CK_RV rv;

    if (obj == NULL || test_pkcs11_fail_copy)
        return TEST_CKR_GENERAL_ERROR;
    rv = test_pkcs11_store_create(session, NULL, 0, newObject);
    if (rv == CKR_OK) {
        test_pkcs11_objs[*newObject - 1] = *obj;
        (void)test_pkcs11_apply(&test_pkcs11_objs[*newObject - 1], tmpl, cnt);
    }
    return rv;
}

static CK_RV test_pkcs11_store_mech_info(CK_SLOT_ID slotId,
    CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info)
{
    (void)slotId;

    if (info == NULL || (type != CKM_ECDSA && type != CKM_RSA_X_509 &&
            type != CKM_EC_KEY_PAIR_GEN && type != CKM_ECDH1_DERIVE &&
            type != CKM_RSA_PKCS_KEY_PAIR_GEN && type != CKM_AES_GCM &&
            type != CKM_AES_CBC && type != CKM_SHA256_HMAC &&
            type != CKM_ML_DSA && type != CKM_ML_KEM &&
            type != CKM_ML_DSA_KEY_PAIR_GEN &&
            type != CKM_ML_KEM_KEY_PAIR_GEN) ||
            (type == CKM_ECDH1_DERIVE && test_pkcs11_no_ecdh) ||
            (type == CKM_ECDSA && test_pkcs11_no_ecdsa))
        return CKR_MECHANISM_INVALID;

    XMEMSET(info, 0, sizeof(*info));
    info->flags = CKF_SIGN | CKF_VERIFY | CKF_DECRYPT;
    info->ulMaxKeySize = 0x10000;
    /* Some modules leave CKF_DERIVE out for CKM_ECDH1_DERIVE. */
    if (type == CKM_ECDH1_DERIVE)
        info->flags = 0;
    else if (type == CKM_ECDSA && test_pkcs11_ecdsa_verify_only)
        info->flags = CKF_VERIFY;
    return CKR_OK;
}

static CK_RV test_pkcs11_store_session_info(CK_SESSION_HANDLE session,
    CK_SESSION_INFO_PTR info)
{
    (void)session;

    if (test_pkcs11_fail_session_info)
        return TEST_CKR_GENERAL_ERROR;
    XMEMSET(info, 0, sizeof(*info));
    info->state = test_pkcs11_session_state;
    return CKR_OK;
}

static CK_RV test_pkcs11_store_sign_init(CK_SESSION_HANDLE session,
    CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key)
{
    (void)session;
    (void)mechanism;

    test_pkcs11_sign_key = key;
    return test_pkcs11_obj(key) != NULL ? CKR_OK : TEST_CKR_GENERAL_ERROR;
}

static CK_RV test_pkcs11_store_decrypt_init(CK_SESSION_HANDLE session,
    CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key)
{
    (void)session;
    (void)mechanism;

    return test_pkcs11_obj(key) != NULL ? CKR_OK : TEST_CKR_GENERAL_ERROR;
}

static CK_RV test_pkcs11_store_decrypt(CK_SESSION_HANDLE session,
    CK_BYTE_PTR in, CK_ULONG inLen, CK_BYTE_PTR out, CK_ULONG_PTR outLen)
{
    (void)session;
    (void)in;

    if (*outLen < inLen)
        return TEST_CKR_GENERAL_ERROR;
    XMEMSET(out, 0, inLen);
    *outLen = inLen;
    return CKR_OK;
}

static CK_RV test_pkcs11_store_sign(CK_SESSION_HANDLE session,
    CK_BYTE_PTR data, CK_ULONG dataLen, CK_BYTE_PTR sig, CK_ULONG_PTR sigLen)
{
    (void)session;
    (void)data;
    (void)dataLen;

    if (*sigLen < 64)
        return TEST_CKR_GENERAL_ERROR;
    XMEMSET(sig, 0x01, 64);
    *sigLen = 64;
    return CKR_OK;
}

static CK_RV test_pkcs11_store_derive(CK_SESSION_HANDLE session,
    CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE base, CK_ATTRIBUTE_PTR tmpl,
    CK_ULONG cnt, CK_OBJECT_HANDLE_PTR key)
{
    (void)mechanism;

    if (test_pkcs11_obj(base) == NULL)
        return TEST_CKR_GENERAL_ERROR;
    return test_pkcs11_store_create(session, tmpl, cnt, key);
}

static CK_RV test_pkcs11_store_keygen(CK_SESSION_HANDLE session,
    CK_MECHANISM_PTR mechanism, CK_ATTRIBUTE_PTR pubTmpl, CK_ULONG pubCnt,
    CK_ATTRIBUTE_PTR privTmpl, CK_ULONG privCnt, CK_OBJECT_HANDLE_PTR pub,
    CK_OBJECT_HANDLE_PTR priv)
{
    CK_RV rv;
    CK_KEY_TYPE keyType = CKK_EC;
    CK_ULONG i;

    if (test_pkcs11_fail_keygen)
        return TEST_CKR_GENERAL_ERROR;
    if (mechanism->mechanism == CKM_RSA_PKCS_KEY_PAIR_GEN)
        keyType = CKK_RSA;
    else if (mechanism->mechanism == CKM_ML_DSA_KEY_PAIR_GEN)
        keyType = CKK_ML_DSA;
    else if (mechanism->mechanism == CKM_ML_KEM_KEY_PAIR_GEN)
        keyType = CKK_ML_KEM;
    for (i = 0; i < pubCnt; i++) {
        if (pubTmpl[i].type == CKA_PUBLIC_EXPONENT &&
                pubTmpl[i].ulValueLen <= sizeof(test_pkcs11_keygen_exp)) {
            XMEMCPY(test_pkcs11_keygen_exp, pubTmpl[i].pValue,
                pubTmpl[i].ulValueLen);
            test_pkcs11_keygen_exp_len = pubTmpl[i].ulValueLen;
        }
    }
    rv = test_pkcs11_store_create(session, pubTmpl, pubCnt, pub);
    if (rv == CKR_OK) {
        test_pkcs11_objs[*pub - 1].cls = CKO_PUBLIC_KEY;
        test_pkcs11_objs[*pub - 1].keyType = keyType;
        rv = test_pkcs11_store_create(session, privTmpl, privCnt, priv);
    }
    if (rv == CKR_OK) {
        test_pkcs11_objs[*priv - 1].cls = CKO_PRIVATE_KEY;
        test_pkcs11_objs[*priv - 1].keyType = keyType;
    }
    return rv;
}

static void test_pkcs11_store_setup(Pkcs11Token* token, CK_FUNCTION_LIST* func)
{
    XMEMSET(token, 0, sizeof(*token));
    XMEMSET(func, 0, sizeof(*func));
    func->C_GetMechanismInfo = test_pkcs11_store_mech_info;
    func->C_CreateObject = test_pkcs11_store_create;
    func->C_CopyObject = test_pkcs11_store_copy;
    func->C_DestroyObject = test_pkcs11_store_destroy;
    func->C_GetAttributeValue = test_pkcs11_store_get_attr;
    func->C_FindObjectsInit = test_pkcs11_store_find_init;
    func->C_FindObjects = test_pkcs11_store_find;
    func->C_FindObjectsFinal = test_pkcs11_store_find_final;
    func->C_GenerateKeyPair = test_pkcs11_store_keygen;
    func->C_DecryptInit = test_pkcs11_store_decrypt_init;
    func->C_Decrypt = test_pkcs11_store_decrypt;
    func->C_GetSessionInfo = test_pkcs11_store_session_info;
    func->C_SignInit = test_pkcs11_store_sign_init;
    func->C_Sign = test_pkcs11_store_sign;
    func->C_DeriveKey = test_pkcs11_store_derive;
    token->func = func;
    token->slotId = 1;
    token->handle = 1;
    token->version = WC_PCKS11VERSION_2_40;
    test_pkcs11_no_ecdh = 0;
    test_pkcs11_no_ecdsa = 0;
    test_pkcs11_ecdsa_verify_only = 0;
    test_pkcs11_session_state = CKS_RW_USER_FUNCTIONS;
    test_pkcs11_no_hmac_type = 0;
    test_pkcs11_fail_copy = 0;
    test_pkcs11_fail_destroy = 0;
    test_pkcs11_fail_session_info = 0;
    test_pkcs11_sign_key = 0;
    test_pkcs11_pq_pub_len = 0;
    test_pkcs11_pq_param = 0;
    test_pkcs11_reset();
}

#ifdef TEST_PKCS11_ECC
static int test_pkcs11_free_ecc(Pkcs11Token* token, ecc_key* key)
{
    wc_CryptoInfo info;

    XMEMSET(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_FREE;
    info.free.algo = WC_ALGO_TYPE_PK;
    info.free.type = WC_PK_TYPE_EC_KEYGEN;
    info.free.obj = key;
    return wc_Pkcs11_CryptoDevCb(1, &info, token);
}

#ifdef HAVE_ECC_SIGN
static int test_pkcs11_sign_ecc(Pkcs11Token* token, ecc_key* key,
    WC_RNG* rng)
{
    wc_CryptoInfo info;
    byte hash[32];
    byte sig[ECC_MAX_SIG_SIZE];
    word32 sigLen = sizeof(sig);

    XMEMSET(hash, 0x11, sizeof(hash));
    XMEMSET(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_ECDSA_SIGN;
    info.pk.eccsign.in = hash;
    info.pk.eccsign.inlen = sizeof(hash);
    info.pk.eccsign.out = sig;
    info.pk.eccsign.outlen = &sigLen;
    info.pk.eccsign.rng = rng;
    info.pk.eccsign.key = key;
    return wc_Pkcs11_CryptoDevCb(1, &info, token);
}
#endif
#endif

int test_wc_Pkcs11_FreeKeepsTokenKey(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_ECC
    static CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    static CK_BBOOL        isToken = CK_TRUE;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &privClass, sizeof(privClass) },
        { CKA_TOKEN, &isToken,   sizeof(isToken)   }
    };
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    CK_OBJECT_HANDLE sessObj = 0;
    CK_OBJECT_HANDLE tokObj = 0;
    ecc_key key;

    test_pkcs11_store_setup(&token, &func);
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(test_pkcs11_store_create(0, tmpl, 1, &sessObj), CKR_OK);
    ExpectIntEQ(test_pkcs11_store_create(0, tmpl, 2, &tokObj), CKR_OK);

    key.devCtx = (void*)(wc_ptr_t)tokObj;
    ExpectIntEQ(test_pkcs11_free_ecc(&token, &key), 0);
    ExpectNull(key.devCtx);
    ExpectNotNull(test_pkcs11_obj(tokObj));

    key.devCtx = (void*)(wc_ptr_t)(TEST_PKCS11_MAX_OBJS + 1);
    ExpectIntEQ(test_pkcs11_free_ecc(&token, &key), 0);
    ExpectNull(key.devCtx);

    key.devCtx = (void*)(wc_ptr_t)sessObj;
    ExpectIntEQ(test_pkcs11_free_ecc(&token, &key), 0);
    ExpectNull(key.devCtx);
    ExpectNull(test_pkcs11_obj(sessObj));
    ExpectIntEQ(test_pkcs11_destroy_calls, 1);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);
#endif
    return EXPECT_RESULT();
}

static int test_pkcs11_make_ecc(ecc_key* key, WC_RNG* rng, const byte* id,
    int idLen)
{
    int ret = wc_ecc_init_id(key, (unsigned char*)id, idLen, NULL,
        INVALID_DEVID);
    if (ret == 0)
        ret = wc_ecc_make_key(rng, 32, key);
#ifdef WOLFSSL_ASYNC_CRYPT
    if (ret == WC_NO_ERR_TRACE(WC_PENDING_E))
        ret = wc_AsyncWait(ret, &key->asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    return ret;
}

int test_wc_Pkcs11_StoreKeyPersistent(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_ECC
    static const byte id[] = { 0x01, 0x02, 0x03, 0x04 };
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    ecc_key key;
    WC_RNG rng;
    int i;

    test_pkcs11_store_setup(&token, &func);
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_pkcs11_make_ecc(&key, &rng, id, (int)sizeof(id)), 0);

    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &key, 0),
        0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 2);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);

    test_pkcs11_reset();
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &key, 1),
        0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    for (i = 0; i < TEST_PKCS11_MAX_OBJS; i++) {
        if (test_pkcs11_objs[i].used) {
            ExpectIntEQ(test_pkcs11_objs[i].idLen, sizeof(id));
            ExpectBufEQ(test_pkcs11_objs[i].id, id, sizeof(id));
        }
    }

    test_pkcs11_reset();
    test_pkcs11_session_state = CKS_RW_PUBLIC_SESSION;
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &key, 1),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    test_pkcs11_session_state = CKS_RW_USER_FUNCTIONS;
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);

    test_pkcs11_reset();
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_EC, 0, &key), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);

    wc_ecc_free(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

static CK_OBJECT_HANDLE test_pkcs11_find_obj(CK_OBJECT_CLASS cls,
    CK_BBOOL onToken)
{
    int i;

    for (i = 0; i < TEST_PKCS11_MAX_OBJS; i++) {
        if (test_pkcs11_objs[i].used && test_pkcs11_objs[i].cls == cls &&
                test_pkcs11_objs[i].onToken == onToken)
            return (CK_OBJECT_HANDLE)(i + 1);
    }
    return 0;
}

int test_wc_Pkcs11_PersistKey(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_ECC
    static const byte id[] = { 0x0a, 0x0b, 0x0c };
    static CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    static CK_KEY_TYPE     ecType = CKK_EC;
    static CK_BBOOL        canSign = CK_TRUE;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &privClass,  sizeof(privClass) },
        { CKA_KEY_TYPE, &ecType,     sizeof(ecType)    },
        { CKA_ID,       (void*)id,   sizeof(id)        },
        { CKA_SIGN,     &canSign,    sizeof(canSign)   }
    };
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    CK_OBJECT_HANDLE sessObj = 0;
    CK_OBJECT_HANDLE tokObj = 0;
    TestPkcs11Obj* obj = NULL;
    ecc_key key;
    ecc_key noId;
    ecc_key ref;
    WC_RNG rng;

    test_pkcs11_store_setup(&token, &func);
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&noId, 0, sizeof(noId));
    XMEMSET(&ref, 0, sizeof(ref));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_pkcs11_make_ecc(&key, &rng, id, (int)sizeof(id)), 0);
    ExpectIntEQ(wc_ecc_init(&noId), 0);

    ExpectIntEQ(wc_Pkcs11PersistKey(NULL, PKCS11_KEY_TYPE_EC, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_EC, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_EC, &noId),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_EC, &key),
        WC_NO_ERR_TRACE(WC_HW_E));

    /* Session object found by id, as left by an import. */
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_EC, 0, &key), 0);
    sessObj = test_pkcs11_find_obj(CKO_PRIVATE_KEY, CK_FALSE);
    ExpectIntNE(sessObj, 0);
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_EC, &key), 0);
    tokObj = test_pkcs11_find_obj(CKO_PRIVATE_KEY, CK_TRUE);
    ExpectIntNE(tokObj, 0);
    ExpectNull(test_pkcs11_obj(sessObj));
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntNE(test_pkcs11_find_obj(CKO_PUBLIC_KEY, CK_TRUE), 0);
    ExpectPtrEq(key.devCtx, (void*)(wc_ptr_t)tokObj);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);

    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_EC, &key),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);

    DoExpectIntEQ(test_pkcs11_free_ecc(&token, &key), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);

    test_pkcs11_reset();
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_EC, 0, &key), 0);
    test_pkcs11_session_state = CKS_RW_PUBLIC_SESSION;
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_EC, &key),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    test_pkcs11_session_state = CKS_RW_USER_FUNCTIONS;
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 2);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);

    /* A reference without the public key keeps the session public key. */
    test_pkcs11_reset();
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_EC, 0, &key), 0);
    ExpectIntEQ(wc_ecc_init_id(&ref, (unsigned char*)id, (int)sizeof(id),
        NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_EC, &ref), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntNE(test_pkcs11_find_obj(CKO_PUBLIC_KEY, CK_TRUE), 0);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
#ifdef HAVE_ECC_SIGN
    /* The persisted reference signs and gets the curve of the token key. */
    ExpectIntEQ(test_pkcs11_sign_ecc(&token, &ref, &rng), 0);
    ExpectNotNull(ref.dp);
#endif
    wc_ecc_free(&ref);

    /* Session object in devCtx, as left by keygen; the public key fails. */
    test_pkcs11_reset();
    ExpectIntEQ(test_pkcs11_store_create(0, tmpl, 4, &sessObj), CKR_OK);
    key.devCtx = (void*)(wc_ptr_t)sessObj;
    test_pkcs11_fail_pub_create = 1;
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_EC, &key),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);
    ExpectNotNull(test_pkcs11_obj(sessObj));
    ExpectPtrEq(key.devCtx, (void*)(wc_ptr_t)sessObj);

    test_pkcs11_fail_pub_create = 0;
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_EC, &key), 0);
    ExpectNull(test_pkcs11_obj(sessObj));
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectPtrEq(key.devCtx,
        (void*)(wc_ptr_t)test_pkcs11_find_obj(CKO_PRIVATE_KEY, CK_TRUE));

    /* A key already on the token under other names is not copied again. */
    tokObj = (CK_OBJECT_HANDLE)(wc_ptr_t)key.devCtx;
    key.id[0] = 0x0f;
    key.idLen = 1;
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_EC, &key),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectNotNull(test_pkcs11_obj(tokObj));
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);

    /* A key that cannot sign does not need its public key on the token. */
    test_pkcs11_reset();
    XMEMCPY(key.id, id, sizeof(id));
    key.idLen = (int)sizeof(id);
    ExpectIntEQ(test_pkcs11_store_create(0, tmpl, 3, &sessObj), CKR_OK);
    key.devCtx = (void*)(wc_ptr_t)sessObj;
    test_pkcs11_fail_pub_create = 1;
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_EC, &key), 0);
    test_pkcs11_fail_pub_create = 0;
    ExpectIntEQ(test_pkcs11_find_obj(CKO_PUBLIC_KEY, CK_TRUE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);

    /* Without ECDSA no public key is stored, as in wc_Pkcs11StoreKey_ex. */
    test_pkcs11_reset();
    ExpectIntEQ(test_pkcs11_store_create(0, tmpl, 4, &sessObj), CKR_OK);
    key.devCtx = (void*)(wc_ptr_t)sessObj;
    test_pkcs11_no_ecdsa = 1;
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_EC, &key), 0);
    test_pkcs11_no_ecdsa = 0;
    ExpectIntEQ(test_pkcs11_find_obj(CKO_PUBLIC_KEY, CK_TRUE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);
    ExpectPtrEq(key.devCtx,
        (void*)(wc_ptr_t)test_pkcs11_find_obj(CKO_PRIVATE_KEY, CK_TRUE));

    /* A session object that cannot be destroyed is left to its session. */
    test_pkcs11_reset();
    XMEMCPY(key.id, id, sizeof(id));
    key.idLen = (int)sizeof(id);
    ExpectIntEQ(test_pkcs11_store_create(0, tmpl, 3, &sessObj), CKR_OK);
    key.devCtx = (void*)(wc_ptr_t)sessObj;
    test_pkcs11_fail_destroy = 1;
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_EC, &key), 0);
    test_pkcs11_fail_destroy = 0;
    ExpectNotNull(test_pkcs11_obj(sessObj));
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectPtrEq(key.devCtx,
        (void*)(wc_ptr_t)test_pkcs11_find_obj(CKO_PRIVATE_KEY, CK_TRUE));

    /* The token object gets the key's id and label. */
    test_pkcs11_reset();
    ExpectIntEQ(test_pkcs11_store_create(0, tmpl, 2, &sessObj), CKR_OK);
    key.devCtx = (void*)(wc_ptr_t)sessObj;
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_EC, &key), 0);
    ExpectNotNull(obj = test_pkcs11_obj(test_pkcs11_find_obj(CKO_PRIVATE_KEY,
        CK_TRUE)));
    if (obj != NULL) {
        ExpectIntEQ(obj->idLen, sizeof(id));
        ExpectBufEQ(obj->id, id, sizeof(id));
    }

    key.devCtx = NULL;
    wc_ecc_free(&key);
    wc_ecc_free(&noId);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

int test_wc_Pkcs11_DeleteKey(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_ECC
    static const byte id[] = { 0x0d, 0x0e };
    static const byte otherId[] = { 0x0f };
    static CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    static CK_KEY_TYPE     ecType = CKK_EC;
    static CK_BBOOL        isToken = CK_TRUE;
    CK_ATTRIBUTE other[] = {
        { CKA_CLASS,    &privClass,     sizeof(privClass) },
        { CKA_KEY_TYPE, &ecType,        sizeof(ecType)    },
        { CKA_ID,       (void*)otherId, sizeof(otherId)   },
        { CKA_TOKEN,    &isToken,       sizeof(isToken)   }
    };
    CK_ATTRIBUTE sess[] = {
        { CKA_CLASS,    &privClass,     sizeof(privClass) },
        { CKA_KEY_TYPE, &ecType,        sizeof(ecType)    },
        { CKA_ID,       (void*)id,      sizeof(id)        }
    };
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    CK_OBJECT_HANDLE otherObj = 0;
    CK_OBJECT_HANDLE sessObj = 0;
    ecc_key key;
    ecc_key noId;
    WC_RNG rng;

    test_pkcs11_store_setup(&token, &func);
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&noId, 0, sizeof(noId));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_pkcs11_make_ecc(&key, &rng, id, (int)sizeof(id)), 0);
    ExpectIntEQ(wc_ecc_init(&noId), 0);

    ExpectIntEQ(wc_Pkcs11DeleteKey(NULL, PKCS11_KEY_TYPE_EC, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_EC, &noId),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(test_pkcs11_store_create(0, other, 4, &otherObj), CKR_OK);
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &key, 1),
        0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 3);
    ExpectIntEQ(test_pkcs11_store_create(0, sess, 3, &sessObj), CKR_OK);
    key.devCtx = (void*)(wc_ptr_t)sessObj;

    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_EC, &key), 0);
    ExpectNull(key.devCtx);
    ExpectNull(test_pkcs11_obj(sessObj));
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);
    ExpectNotNull(test_pkcs11_obj(otherObj));

    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_EC, &key), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);

    /* Without a user login the private key is hidden from the search. */
    test_pkcs11_reset();
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &key, 1),
        0);
    key.devCtx = (void*)(wc_ptr_t)test_pkcs11_find_obj(CKO_PRIVATE_KEY,
        CK_TRUE);
    test_pkcs11_session_state = CKS_RW_PUBLIC_SESSION;
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_EC, &key),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectNotNull(key.devCtx);
    test_pkcs11_session_state = CKS_RW_USER_FUNCTIONS;

    /* A delete that fails part way drops the object it destroyed. */
    test_pkcs11_reset();
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &key, 1),
        0);
    key.devCtx = (void*)(wc_ptr_t)test_pkcs11_find_obj(CKO_PRIVATE_KEY,
        CK_TRUE);
    test_pkcs11_fail_destroy_at = 2;
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_EC, &key),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectNull(key.devCtx);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);

    wc_ecc_free(&key);
    wc_ecc_free(&noId);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_RSA) && !defined(NO_PKCS11_RSA) && \
    defined(HAVE_WOLF_BIGINT) && \
    defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY)
static wolfSSL_Malloc_cb  test_pkcs11_mf = NULL;
static wolfSSL_Free_cb    test_pkcs11_ff = NULL;
static wolfSSL_Realloc_cb test_pkcs11_rf = NULL;
static int                test_pkcs11_live = 0;

static void* test_pkcs11_malloc(size_t n)
{
    void* p = (test_pkcs11_mf != NULL) ? test_pkcs11_mf(n) : malloc(n);

    if (p != NULL)
        test_pkcs11_live++;
    return p;
}

static void test_pkcs11_free(void* p)
{
    if (p != NULL)
        test_pkcs11_live--;
    if (test_pkcs11_ff != NULL)
        test_pkcs11_ff(p);
    else
        free(p);
}

static void* test_pkcs11_realloc(void* p, size_t n)
{
    void* r = (test_pkcs11_rf != NULL) ? test_pkcs11_rf(p, n) : realloc(p, n);

    if (p == NULL && r != NULL)
        test_pkcs11_live++;
    return r;
}
#endif

#if defined(TEST_PKCS11_RSA_KEYGEN) || (!defined(NO_RSA) && \
    !defined(NO_PKCS11_RSA) && defined(HAVE_WOLF_BIGINT) && \
    defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY))
static int test_pkcs11_rsa_decrypt(Pkcs11Token* token, RsaKey* key)
{
    byte in[sizeof(test_pkcs11_modulus)];
    byte out[sizeof(test_pkcs11_modulus)];
    word32 outLen = sizeof(out);
    wc_CryptoInfo info;

    XMEMSET(in, 0, sizeof(in));
    XMEMSET(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_RSA;
    info.pk.rsa.in = in;
    info.pk.rsa.inLen = sizeof(in);
    info.pk.rsa.out = out;
    info.pk.rsa.outLen = &outLen;
    info.pk.rsa.type = RSA_PRIVATE_DECRYPT;
    info.pk.rsa.key = key;
    return wc_Pkcs11_CryptoDevCb(1, &info, token);
}
#endif

int test_wc_Pkcs11_RsaIdNoLeak(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && !defined(NO_PKCS11_RSA) && \
    defined(HAVE_WOLF_BIGINT) && \
    defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY)
    static unsigned char id[] = { 0x05 };
    static CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    static CK_KEY_TYPE     rsaType = CKK_RSA;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &privClass, sizeof(privClass) },
        { CKA_KEY_TYPE, &rsaType,   sizeof(rsaType)   },
        { CKA_ID,       id,         sizeof(id)        }
    };
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    CK_OBJECT_HANDLE obj = 0;
    RsaKey key;
    int haveAlloc = 0;

    test_pkcs11_store_setup(&token, &func);
    ExpectIntEQ(test_pkcs11_store_create(0, tmpl, 3, &obj), CKR_OK);
    ExpectIntEQ(wolfSSL_GetAllocators(&test_pkcs11_mf, &test_pkcs11_ff,
        &test_pkcs11_rf), 0);
    if (EXPECT_SUCCESS()) {
        test_pkcs11_live = 0;
        ExpectIntEQ(wolfSSL_SetAllocators(test_pkcs11_malloc,
            test_pkcs11_free, test_pkcs11_realloc), 0);
        haveAlloc = EXPECT_SUCCESS();
    }

    ExpectIntEQ(wc_InitRsaKey_Id(&key, id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    /* Without e the public key is read again, over the n the key holds. */
    ExpectIntEQ(wc_RsaPublicKeyDecodeRaw(test_pkcs11_modulus,
        sizeof(test_pkcs11_modulus), test_pkcs11_exponent, 0, &key), 0);
    ExpectIntEQ(test_pkcs11_rsa_decrypt(&token, &key), 0);
    test_pkcs11_modulus_reads = 0;
    ExpectIntEQ(test_pkcs11_rsa_decrypt(&token, &key), 0);
    ExpectIntEQ(test_pkcs11_modulus_reads, 0);
    ExpectIntEQ(wc_FreeRsaKey(&key), 0);
    ExpectIntEQ(test_pkcs11_live, 0);

    if (haveAlloc) {
        (void)wolfSSL_SetAllocators(test_pkcs11_mf, test_pkcs11_ff,
            test_pkcs11_rf);
    }
#endif
    return EXPECT_RESULT();
}

#ifndef NO_PKCS11_ECDH
    #define TEST_PKCS11_DFLT_DERIVE CK_TRUE
    #define TEST_PKCS11_NONAME_SIGN CK_FALSE
#else
    #define TEST_PKCS11_DFLT_DERIVE CK_FALSE
    #define TEST_PKCS11_NONAME_SIGN CK_TRUE
#endif

#if defined(TEST_PKCS11_EC_KEYGEN) && defined(HAVE_ECC_KEY_IMPORT)
static int test_pkcs11_ec_usage(Pkcs11Token* token, WC_RNG* rng,
    const char* label, int flags, CK_BBOOL sign, CK_BBOOL derive,
    CK_BBOOL decrypt)
{
    EXPECT_DECLS;
    ecc_key key;
    TestPkcs11Obj* obj = NULL;
    CK_OBJECT_HANDLE h = 0;

    test_pkcs11_reset();
    XMEMSET(&key, 0, sizeof(key));
    if (label == NULL)
        ExpectIntEQ(wc_ecc_init_ex(&key, NULL, TEST_PKCS11_DEVID), 0);
    else
        ExpectIntEQ(wc_ecc_init_label(&key, label, NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(rng, 32, &key, ECC_SECP256R1, flags), 0);
    if (EXPECT_SUCCESS())
        h = (CK_OBJECT_HANDLE)(wc_ptr_t)key.devCtx;
    ExpectNotNull(obj = test_pkcs11_obj(h));
    if (obj != NULL) {
        ExpectIntEQ(obj->cls, CKO_PRIVATE_KEY);
        ExpectIntEQ(obj->sign, sign);
        ExpectIntEQ(obj->derive, derive);
        ExpectIntEQ(obj->decrypt, decrypt);
    }
    wc_ecc_free(&key);
    (void)token;

    return EXPECT_RESULT();
}

static int test_pkcs11_store_private_only(Pkcs11Token* token, ecc_key* src)
{
    static unsigned char id[] = { 0x13 };
    byte priv[MAX_ECC_BYTES];
    word32 privSz = sizeof(priv);
    ecc_key key;
    int ret;

    ret = wc_ecc_export_private_only(src, priv, &privSz);
    if (ret == 0)
        ret = wc_ecc_init_id(&key, id, (int)sizeof(id), NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_ecc_import_private_key_ex(priv, privSz, NULL, 0, &key,
            ECC_SECP256R1);
        if (ret == 0)
            ret = wc_Pkcs11StoreKey(token, PKCS11_KEY_TYPE_EC, 0, &key);
        wc_ecc_free(&key);
    }
    wc_ForceZero(priv, sizeof(priv));
    return ret;
}
#endif

int test_wc_Pkcs11_EcKeyUsage(void)
{
    EXPECT_DECLS;
#if defined(TEST_PKCS11_EC_KEYGEN) && defined(HAVE_ECC_KEY_IMPORT)
    static const byte id[] = { 0x11 };
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    ecc_key soft;
    ecc_key gen;
    WC_RNG rng;
    word32 len = sizeof(test_pkcs11_ec_point) - 2;
    TestPkcs11Obj* priv = NULL;
#if defined(HAVE_ECC_SIGN) || !defined(NO_PKCS11_ECDH)
    wc_CryptoInfo info;
#endif
#ifdef HAVE_ECC_SIGN
    byte hash[32];
    byte sig[ECC_MAX_SIG_SIZE];
    word32 sigLen = sizeof(sig);
#endif
#ifndef NO_PKCS11_ECDH
    byte secret[sizeof(test_pkcs11_secret)];
    word32 secretLen = sizeof(secret);
#endif

    test_pkcs11_store_setup(&token, &func);
    XMEMSET(&soft, 0, sizeof(soft));
    XMEMSET(&gen, 0, sizeof(gen));
#ifdef HAVE_ECC_SIGN
    XMEMSET(hash, 0x11, sizeof(hash));
#endif
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_pkcs11_make_ecc(&soft, &rng, id, (int)sizeof(id)), 0);
    test_pkcs11_ec_point[0] = ASN_OCTET_STRING;
    test_pkcs11_ec_point[1] = (byte)len;
    ExpectIntEQ(wc_ecc_export_x963(&soft, test_pkcs11_ec_point + 2, &len), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_PKCS11_DEVID,
        wc_Pkcs11_CryptoDevCb, &token), 0);

    ExpectIntEQ(test_pkcs11_ec_usage(&token, &rng, NULL, WC_ECC_FLAG_NONE,
        TEST_PKCS11_NONAME_SIGN, TEST_PKCS11_DFLT_DERIVE, CK_FALSE),
        TEST_SUCCESS);
    ExpectIntEQ(test_pkcs11_ec_usage(&token, &rng, "usage", WC_ECC_FLAG_NONE,
        CK_TRUE, TEST_PKCS11_DFLT_DERIVE, CK_FALSE), TEST_SUCCESS);
    ExpectIntEQ(test_pkcs11_ec_usage(&token, &rng, NULL, WC_ECC_FLAG_DEC_SIGN,
        CK_TRUE, CK_FALSE, CK_TRUE), TEST_SUCCESS);
    ExpectIntEQ(test_pkcs11_ec_usage(&token, &rng, NULL, WC_ECC_FLAG_DERIVE,
        CK_FALSE, CK_TRUE, CK_FALSE), TEST_SUCCESS);
    ExpectIntEQ(test_pkcs11_ec_usage(&token, &rng, NULL,
        WC_ECC_FLAG_DEC_SIGN | WC_ECC_FLAG_DERIVE, CK_TRUE, CK_TRUE, CK_TRUE),
        TEST_SUCCESS);
    test_pkcs11_no_ecdh = 1;
    ExpectIntEQ(test_pkcs11_ec_usage(&token, &rng, "usage", WC_ECC_FLAG_NONE,
        CK_TRUE, CK_FALSE, CK_FALSE), TEST_SUCCESS);
#ifndef NO_PKCS11_ECDH
    ExpectIntEQ(wc_ecc_init_ex(&gen, NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &gen, ECC_SECP256R1,
        WC_ECC_FLAG_NONE), 0);
    ExpectNull(gen.devCtx);
    ExpectIntEQ(gen.type, ECC_PRIVATEKEY);
    wc_ecc_free(&gen);
#endif

    /* A usage needs a mechanism that can do it. */
    test_pkcs11_reset();
    soft.flags = WC_ECC_FLAG_DERIVE;
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_EC, 0, &soft),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    soft.flags = WC_ECC_FLAG_DEC_SIGN | WC_ECC_FLAG_DERIVE;
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_EC, 0, &soft),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(wc_ecc_init_id(&gen, (unsigned char*)id, (int)sizeof(id), NULL,
        TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &gen, ECC_SECP256R1,
        WC_ECC_FLAG_DEC_SIGN | WC_ECC_FLAG_DERIVE), WC_NO_ERR_TRACE(WC_HW_E));
    ExpectNull(gen.devCtx);
    wc_ecc_free(&gen);
    test_pkcs11_no_ecdh = 0;
    test_pkcs11_ecdsa_verify_only = 1;
#ifndef NO_PKCS11_ECDH
    ExpectIntEQ(test_pkcs11_ec_usage(&token, &rng, "usage", WC_ECC_FLAG_NONE,
        CK_FALSE, CK_TRUE, CK_FALSE), TEST_SUCCESS);
#endif
    ExpectIntEQ(wc_ecc_init_ex(&gen, NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &gen, ECC_SECP256R1,
        WC_ECC_FLAG_DEC_SIGN), 0);
    ExpectNull(gen.devCtx);
    ExpectIntEQ(gen.type, ECC_PRIVATEKEY);
    wc_ecc_free(&gen);
    ExpectIntEQ(wc_ecc_init_id(&gen, (unsigned char*)id, (int)sizeof(id), NULL,
        TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &gen, ECC_SECP256R1,
        WC_ECC_FLAG_DEC_SIGN), WC_NO_ERR_TRACE(WC_HW_E));
    ExpectNull(gen.devCtx);
    wc_ecc_free(&gen);
    ExpectIntEQ(wc_ecc_init_label(&gen, "usage", NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &gen, ECC_SECP256R1,
        WC_ECC_FLAG_DEC_SIGN), WC_NO_ERR_TRACE(WC_HW_E));
    ExpectNull(gen.devCtx);
    wc_ecc_free(&gen);
    soft.flags = WC_ECC_FLAG_DEC_SIGN;
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_EC, 0, &soft),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    test_pkcs11_ecdsa_verify_only = 0;
    soft.flags = 0;

    /* An import makes one private object and the public one. */
    test_pkcs11_no_ecdh = 0;
    test_pkcs11_reset();
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_EC, 0, &soft), 0);
    ExpectNotNull(priv = test_pkcs11_obj(test_pkcs11_find_obj(CKO_PRIVATE_KEY,
        CK_FALSE)));
    if (priv != NULL) {
        ExpectIntEQ(priv->sign, CK_TRUE);
        ExpectIntEQ(priv->derive, TEST_PKCS11_DFLT_DERIVE);
    }
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 2);

    /* A failed public object takes the private one with it. */
    test_pkcs11_reset();
    test_pkcs11_fail_pub_create = 1;
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_EC, 0, &soft),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    test_pkcs11_fail_pub_create = 0;

    test_pkcs11_reset();
    soft.flags = WC_ECC_FLAG_DERIVE;
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_EC, 0, &soft), 0);
    ExpectNotNull(priv = test_pkcs11_obj(test_pkcs11_find_obj(CKO_PRIVATE_KEY,
        CK_FALSE)));
    if (priv != NULL) {
        ExpectIntEQ(priv->sign, CK_FALSE);
        ExpectIntEQ(priv->derive, CK_TRUE);
    }
    ExpectIntNE(test_pkcs11_find_obj(CKO_PUBLIC_KEY, CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 2);
    test_pkcs11_reset();
    test_pkcs11_fail_pub_create = 1;
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_EC, 0, &soft), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 1);
    test_pkcs11_fail_pub_create = 0;

#ifndef NO_PKCS11_ECDH
    /* Without ECDSA on the token, a key gets derive and no public object. */
    test_pkcs11_reset();
    test_pkcs11_no_ecdsa = 1;
    soft.flags = 0;
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_EC, 0, &soft), 0);
    ExpectNotNull(priv = test_pkcs11_obj(test_pkcs11_find_obj(CKO_PRIVATE_KEY,
        CK_FALSE)));
    if (priv != NULL) {
        ExpectIntEQ(priv->sign, CK_FALSE);
        ExpectIntEQ(priv->derive, CK_TRUE);
    }
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 1);
    test_pkcs11_no_ecdsa = 0;
#endif

    /* A key with only its private half gets no public object. */
    test_pkcs11_reset();
    soft.flags = 0;
    ExpectIntEQ(test_pkcs11_store_private_only(&token, &soft), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 1);

    /* A software key gets only the usage of its operation on the token. */
#ifdef HAVE_ECC_SIGN
    test_pkcs11_reset();
    XMEMSET(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_ECDSA_SIGN;
    info.pk.eccsign.in = hash;
    info.pk.eccsign.inlen = sizeof(hash);
    info.pk.eccsign.out = sig;
    info.pk.eccsign.outlen = &sigLen;
    info.pk.eccsign.rng = &rng;
    info.pk.eccsign.key = &soft;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token), 0);
    ExpectIntEQ(test_pkcs11_last_priv.sign, CK_TRUE);
    ExpectIntEQ(test_pkcs11_last_priv.derive, CK_FALSE);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
#endif
#ifndef NO_PKCS11_ECDH
    test_pkcs11_reset();
    XMEMSET(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_ECDH;
    info.pk.ecdh.private_key = &soft;
    info.pk.ecdh.public_key = &soft;
    info.pk.ecdh.out = secret;
    info.pk.ecdh.outlen = &secretLen;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(1, &info, &token), 0);
    ExpectBufEQ(secret, test_pkcs11_secret, sizeof(test_pkcs11_secret));
    ExpectIntEQ(test_pkcs11_last_priv.sign, CK_FALSE);
    ExpectIntEQ(test_pkcs11_last_priv.derive, CK_TRUE);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
#endif

    wc_CryptoCb_UnRegisterDevice(TEST_PKCS11_DEVID);
    wc_ecc_free(&soft);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

static CK_RV    test_pkcs11_login_rv = CKR_OK;
static int      test_pkcs11_logins = 0;
static byte     test_pkcs11_login_pin[8];
static CK_ULONG test_pkcs11_login_pinLen = 0;
static int      test_pkcs11_logouts = 0;
static int      test_pkcs11_closes = 0;
static int      test_pkcs11_opens = 0;

static CK_RV test_pkcs11_open_session(CK_SLOT_ID slotId, CK_FLAGS flags,
    CK_VOID_PTR app, CK_NOTIFY notify, CK_SESSION_HANDLE_PTR session)
{
    (void)slotId;
    (void)flags;
    (void)app;
    (void)notify;

    test_pkcs11_opens++;
    *session = 5;
    return CKR_OK;
}

static CK_RV test_pkcs11_open_session_fail(CK_SLOT_ID slotId, CK_FLAGS flags,
    CK_VOID_PTR app, CK_NOTIFY notify, CK_SESSION_HANDLE_PTR session)
{
    (void)slotId;
    (void)flags;
    (void)app;
    (void)notify;

    *session = 7;
    return TEST_CKR_GENERAL_ERROR;
}

static CK_RV test_pkcs11_login(CK_SESSION_HANDLE session, CK_USER_TYPE type,
    CK_UTF8CHAR_PTR pin, CK_ULONG pinLen)
{
    (void)session;
    (void)type;

    test_pkcs11_login_pinLen = pinLen;
    if (pin != NULL && pinLen <= sizeof(test_pkcs11_login_pin))
        XMEMCPY(test_pkcs11_login_pin, pin, pinLen);
    test_pkcs11_logins++;
    return test_pkcs11_login_rv;
}

static CK_RV test_pkcs11_logout(CK_SESSION_HANDLE session)
{
    (void)session;

    test_pkcs11_logouts++;
    return CKR_OK;
}

static CK_RV test_pkcs11_close_session(CK_SESSION_HANDLE session)
{
    (void)session;

    test_pkcs11_closes++;
    return CKR_OK;
}

static CK_RV test_pkcs11_slot_info(CK_SLOT_ID slotId, CK_SLOT_INFO_PTR info)
{
    (void)slotId;

    XMEMSET(info, 0, sizeof(*info));
    return CKR_OK;
}

static CK_RV test_pkcs11_slot_list(CK_BBOOL present, CK_SLOT_ID_PTR list,
    CK_ULONG_PTR cnt)
{
    (void)present;

    if (list != NULL)
        list[0] = 1;
    *cnt = 1;
    return CKR_OK;
}

static CK_RV test_pkcs11_slot_list_empty(CK_BBOOL present,
    CK_SLOT_ID_PTR list, CK_ULONG_PTR cnt)
{
    (void)present;
    (void)list;

    *cnt = 0;
    return CKR_OK;
}

/* The only token is removed between counting and listing the slots. */
static CK_RV test_pkcs11_slot_list_removed(CK_BBOOL present,
    CK_SLOT_ID_PTR list, CK_ULONG_PTR cnt)
{
    (void)present;

    *cnt = (list == NULL) ? 1 : 0;
    return CKR_OK;
}

static int test_pkcs11_token_infos = 0;
static const char test_pkcs11_token_label[] = "token";

static CK_RV test_pkcs11_token_info(CK_SLOT_ID slotId, CK_TOKEN_INFO_PTR info)
{
    (void)slotId;

    test_pkcs11_token_infos++;
    XMEMSET(info, 0, sizeof(*info));
    XMEMSET(info->label, ' ', sizeof(info->label));
    XMEMCPY(info->label, test_pkcs11_token_label,
        sizeof(test_pkcs11_token_label) - 1);
    return CKR_OK;
}

/* The same label, but the last few bytes are NULs instead of spaces. */
static CK_RV test_pkcs11_token_info_nul(CK_SLOT_ID slotId,
    CK_TOKEN_INFO_PTR info)
{
    CK_RV rv = test_pkcs11_token_info(slotId, info);

    XMEMSET(info->label + sizeof(info->label) - 3, '\0', 3);
    return rv;
}

static CK_RV test_pkcs11_close_all(CK_SLOT_ID slotId)
{
    (void)slotId;

    return CKR_OK;
}

#ifdef HAVE_ECC_SIGN
static int test_pkcs11_sign_login(Pkcs11Token* token, ecc_key* key,
    WC_RNG* rng, CK_RV loginRv)
{
    test_pkcs11_reset();
    test_pkcs11_login_rv = loginRv;
    test_pkcs11_logouts = 0;
    test_pkcs11_closes = 0;
    return test_pkcs11_sign_ecc(token, key, rng);
}
#endif

int test_wc_Pkcs11_LoginShared(void)
{
    static const byte id[] = { 0x12 };
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    ecc_key key;
    WC_RNG rng;
    EXPECT_DECLS;

    test_pkcs11_store_setup(&token, &func);
    func.C_OpenSession = test_pkcs11_open_session;
    func.C_Login = test_pkcs11_login;
    func.C_Logout = test_pkcs11_logout;
    func.C_CloseSession = test_pkcs11_close_session;
    func.C_CloseAllSessions = test_pkcs11_close_all;
    token.handle = 0;
    ExpectNotNull(token.pinCopy = (CK_UTF8CHAR_PTR)XMALLOC(4, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (token.pinCopy != NULL)
        XMEMCPY(token.pinCopy, "1234", 4);
    token.pinCopySz = 4;
    token.userPin = token.pinCopy;
    token.userPinSz = 4;
    token.userPinLogin = 1;
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_pkcs11_make_ecc(&key, &rng, id, (int)sizeof(id)), 0);

#ifdef HAVE_ECC_SIGN
    ExpectIntEQ(test_pkcs11_sign_login(&token, &key, &rng,
        CKR_USER_ALREADY_LOGGED_IN), 0);
    ExpectIntEQ(test_pkcs11_logouts, 0);
    ExpectIntEQ(test_pkcs11_closes, 1);

    ExpectIntEQ(test_pkcs11_sign_login(&token, &key, &rng, CKR_OK), 0);
    ExpectIntEQ(test_pkcs11_logouts, 0);
    ExpectIntEQ(test_pkcs11_closes, 1);

    ExpectIntEQ(test_pkcs11_sign_login(&token, &key, &rng,
        TEST_CKR_GENERAL_ERROR), WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(test_pkcs11_closes, 1);
#endif

    test_pkcs11_login_rv = CKR_USER_ALREADY_LOGGED_IN;
    test_pkcs11_logouts = 0;
    ExpectIntEQ(wc_Pkcs11Token_Open(&token, 1), 0);
    wc_Pkcs11Token_Close(&token);
    ExpectIntEQ(test_pkcs11_logouts, 0);

#ifdef HAVE_ECC_SIGN
    test_pkcs11_logins = 0;
    ExpectIntEQ(test_pkcs11_sign_login(&token, &key, &rng, CKR_OK), 0);
    ExpectIntEQ(test_pkcs11_logins, 1);
#endif

    ExpectIntEQ(wc_Pkcs11Token_Open_ex(&token, 1, 1), 0);
    wc_Pkcs11Token_Close(&token);

#ifdef HAVE_ECC_SIGN
    /* Without the PIN an operation's session does not log in. */
    test_pkcs11_logins = 0;
    ExpectIntEQ(test_pkcs11_sign_login(&token, &key, &rng, CKR_OK), 0);
    ExpectIntEQ(test_pkcs11_logins, 0);
    ExpectIntEQ(test_pkcs11_closes, 1);
#endif

    wc_Pkcs11Token_Final(&token);
    wc_ecc_free(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);

    return EXPECT_RESULT();
}

#ifdef HAVE_ECC_SIGN
#define TEST_PKCS11_MAX_SESSIONS         8
#define TEST_CKR_SESSION_HANDLE_INVALID  ((CK_RV)0x000000B3UL)
#define TEST_CKR_USER_NOT_LOGGED_IN      ((CK_RV)0x00000101UL)

static byte              test_pkcs11_shared_open[TEST_PKCS11_MAX_SESSIONS];
static CK_SESSION_HANDLE test_pkcs11_shared_next = 1;
static int               test_pkcs11_shared_login = 0;

static void test_pkcs11_shared_reset(void)
{
    XMEMSET(test_pkcs11_shared_open, 0, sizeof(test_pkcs11_shared_open));
    test_pkcs11_shared_next = 1;
    test_pkcs11_shared_login = 0;
    test_pkcs11_logins = 0;
    test_pkcs11_logouts = 0;
    test_pkcs11_closes = 0;
}

static int test_pkcs11_shared_valid(CK_SESSION_HANDLE session)
{
    return session >= 1 && session <= TEST_PKCS11_MAX_SESSIONS &&
        test_pkcs11_shared_open[session - 1];
}

static CK_RV test_pkcs11_shared_open_session(CK_SLOT_ID slotId,
    CK_FLAGS flags, CK_VOID_PTR app, CK_NOTIFY notify,
    CK_SESSION_HANDLE_PTR session)
{
    (void)slotId;
    (void)flags;
    (void)app;
    (void)notify;

    if (test_pkcs11_shared_next > TEST_PKCS11_MAX_SESSIONS)
        return TEST_CKR_GENERAL_ERROR;
    test_pkcs11_shared_open[test_pkcs11_shared_next - 1] = 1;
    *session = test_pkcs11_shared_next++;
    return CKR_OK;
}

static CK_RV test_pkcs11_shared_login_user(CK_SESSION_HANDLE session,
    CK_USER_TYPE type, CK_UTF8CHAR_PTR pin, CK_ULONG pinLen)
{
    (void)type;
    (void)pin;
    (void)pinLen;

    if (!test_pkcs11_shared_valid(session))
        return TEST_CKR_SESSION_HANDLE_INVALID;
    test_pkcs11_logins++;
    if (test_pkcs11_shared_login)
        return CKR_USER_ALREADY_LOGGED_IN;
    test_pkcs11_shared_login = 1;
    return CKR_OK;
}

static CK_RV test_pkcs11_shared_logout(CK_SESSION_HANDLE session)
{
    if (!test_pkcs11_shared_valid(session))
        return TEST_CKR_SESSION_HANDLE_INVALID;
    test_pkcs11_logouts++;
    test_pkcs11_shared_login = 0;
    return CKR_OK;
}

static CK_RV test_pkcs11_shared_close(CK_SESSION_HANDLE session)
{
    int i;

    if (!test_pkcs11_shared_valid(session))
        return TEST_CKR_SESSION_HANDLE_INVALID;
    test_pkcs11_shared_open[session - 1] = 0;
    test_pkcs11_closes++;
    /* Closing the last session of the slot logs the application out. */
    for (i = 0; i < TEST_PKCS11_MAX_SESSIONS; i++) {
        if (test_pkcs11_shared_open[i])
            return CKR_OK;
    }
    test_pkcs11_shared_login = 0;
    return CKR_OK;
}

static CK_RV test_pkcs11_shared_close_all(CK_SLOT_ID slotId)
{
    (void)slotId;

    XMEMSET(test_pkcs11_shared_open, 0, sizeof(test_pkcs11_shared_open));
    test_pkcs11_shared_login = 0;
    return CKR_OK;
}

static CK_RV test_pkcs11_shared_sign_init(CK_SESSION_HANDLE session,
    CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key)
{
    if (!test_pkcs11_shared_valid(session))
        return TEST_CKR_SESSION_HANDLE_INVALID;
    if (!test_pkcs11_shared_login)
        return TEST_CKR_USER_NOT_LOGGED_IN;
    return test_pkcs11_store_decrypt_init(session, mechanism, key);
}
#endif

int test_wc_Pkcs11_LoginSharedTokens(void)
{
    EXPECT_DECLS;
#ifdef HAVE_ECC_SIGN
    static const unsigned char pin[] = "1234";
    static const byte id[] = { 0x13 };
    Pkcs11Dev dev;
    Pkcs11Token tokenA;
    Pkcs11Token tokenB;
    CK_FUNCTION_LIST func;
    ecc_key key;
    WC_RNG rng;
    int haveRng = 0;

    test_pkcs11_store_setup(&tokenA, &func);
    func.C_GetSlotInfo = test_pkcs11_slot_info;
    func.C_OpenSession = test_pkcs11_shared_open_session;
    func.C_Login = test_pkcs11_shared_login_user;
    func.C_Logout = test_pkcs11_shared_logout;
    func.C_CloseSession = test_pkcs11_shared_close;
    func.C_CloseAllSessions = test_pkcs11_shared_close_all;
    func.C_SignInit = test_pkcs11_shared_sign_init;
    test_pkcs11_shared_reset();
    XMEMSET(&dev, 0, sizeof(dev));
    dev.func = &func;
    dev.version = WC_PCKS11VERSION_2_40;
    XMEMSET(&tokenB, 0, sizeof(tokenB));
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS())
        haveRng = 1;
    ExpectIntEQ(test_pkcs11_make_ecc(&key, &rng, id, (int)sizeof(id)), 0);
    ExpectIntEQ(wc_Pkcs11Token_Init(&tokenA, &dev, 1, NULL, pin, 4), 0);
    ExpectIntEQ(wc_Pkcs11Token_Init(&tokenB, &dev, 1, NULL, pin, 4), 0);

    ExpectIntEQ(wc_Pkcs11Token_Open_ex(&tokenA, 1, 1), 0);
    ExpectNull(tokenA.userPin);
    ExpectIntEQ(wc_Pkcs11Token_Open(&tokenB, 1), 0);
    ExpectIntEQ(test_pkcs11_logins, 2);
    wc_Pkcs11Token_Close(&tokenB);
    ExpectIntEQ(test_pkcs11_shared_login, 1);
    ExpectIntEQ(test_pkcs11_sign_login(&tokenA, &key, &rng, CKR_OK), 0);

    ExpectIntEQ(test_pkcs11_sign_login(&tokenB, &key, &rng, CKR_OK), 0);
    ExpectIntEQ(test_pkcs11_logins, 3);
    ExpectIntEQ(test_pkcs11_closes, 1);
    ExpectIntEQ(test_pkcs11_logouts, 0);
    ExpectIntEQ(test_pkcs11_sign_login(&tokenA, &key, &rng, CKR_OK), 0);
    ExpectIntEQ(test_pkcs11_logins, 3);
    ExpectIntEQ(test_pkcs11_closes, 0);

    ExpectIntEQ(wc_Pkcs11Token_Open(&tokenB, 1), 0);
    wc_Pkcs11Token_Close(&tokenA);
    ExpectIntEQ(test_pkcs11_closes, 1);
    ExpectIntEQ(test_pkcs11_shared_login, 1);
    test_pkcs11_logins = 0;
    ExpectIntEQ(test_pkcs11_sign_login(&tokenA, &key, &rng, CKR_OK), 0);
    ExpectIntEQ(test_pkcs11_logins, 0);
    ExpectIntEQ(test_pkcs11_closes, 1);

    wc_Pkcs11Token_Close(&tokenB);
    ExpectIntEQ(test_pkcs11_closes, 2);
    ExpectIntEQ(test_pkcs11_shared_login, 0);
    ExpectIntEQ(test_pkcs11_sign_login(&tokenA, &key, &rng, CKR_OK),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(test_pkcs11_sign_login(&tokenB, &key, &rng, CKR_OK), 0);
    ExpectIntEQ(test_pkcs11_logins, 1);
    ExpectIntEQ(test_pkcs11_closes, 1);

    wc_Pkcs11Token_Final(&tokenB);
    wc_Pkcs11Token_Final(&tokenA);
    wc_ecc_free(&key);
    if (haveRng)
        DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

int test_wc_Pkcs11_FreeNoObject(void)
{
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
#ifdef TEST_PKCS11_ECC
    ecc_key key;
#endif
#ifdef TEST_PKCS11_RSA_KEYGEN
    RsaKey rsa;
#endif
    EXPECT_DECLS;

    test_pkcs11_store_setup(&token, &func);
    func.C_OpenSession = test_pkcs11_open_session;
    func.C_CloseSession = test_pkcs11_close_session;
    token.handle = 0;
    test_pkcs11_opens = 0;
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_PKCS11_DEVID,
        wc_Pkcs11_CryptoDevCb, &token), 0);

    /* A key with no object on the device is freed without a session. */
#ifdef TEST_PKCS11_ECC
    ExpectIntEQ(wc_ecc_init_ex(&key, NULL, TEST_PKCS11_DEVID), 0);
    wc_ecc_free(&key);
    ExpectIntEQ(test_pkcs11_free_ecc(&token, NULL), 0);
#endif
#ifdef TEST_PKCS11_RSA_KEYGEN
    ExpectIntEQ(wc_InitRsaKey_ex(&rsa, NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_FreeRsaKey(&rsa), 0);
#endif
    ExpectIntEQ(test_pkcs11_opens, 0);

    wc_CryptoCb_UnRegisterDevice(TEST_PKCS11_DEVID);

    return EXPECT_RESULT();
}

int test_wc_Pkcs11_KeyGenSessionClosed(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_EC_KEYGEN
    static const byte id[] = { 0x61 };
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    ecc_key soft;
    ecc_key key;
    WC_RNG rng;
    word32 len = sizeof(test_pkcs11_ec_point) - 2;
#ifdef HAVE_ECC_SIGN
    byte hash[32];
    byte sig[ECC_MAX_SIG_SIZE];
    word32 sigLen = sizeof(sig);
#endif
#ifdef TEST_PKCS11_RSA_KEYGEN
    RsaKey rsa;
    wc_CryptoInfo info;
#endif

    test_pkcs11_store_setup(&token, &func);
    func.C_OpenSession = test_pkcs11_open_session;
    func.C_CloseSession = test_pkcs11_close_session;
#ifdef HAVE_ECC_SIGN
    XMEMSET(hash, 0x5a, sizeof(hash));
#endif
    XMEMSET(&soft, 0, sizeof(soft));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_pkcs11_make_ecc(&soft, &rng, id, (int)sizeof(id)), 0);
    test_pkcs11_ec_point[0] = ASN_OCTET_STRING;
    test_pkcs11_ec_point[1] = (byte)len;
    ExpectIntEQ(wc_ecc_export_x963(&soft, test_pkcs11_ec_point + 2, &len), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_PKCS11_DEVID,
        wc_Pkcs11_CryptoDevCb, &token), 0);

    /* A named session key would go with a session that closes. */
    token.handle = 0;
    ExpectIntEQ(wc_ecc_init_id(&key, (unsigned char*)id, (int)sizeof(id),
        NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &key, ECC_SECP256R1,
        WC_ECC_FLAG_NONE), WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectNull(key.devCtx);
    wc_ecc_free(&key);
    ExpectIntEQ(wc_ecc_init_label(&key, "closes", NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &key, ECC_SECP256R1,
        WC_ECC_FLAG_NONE), WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectNull(key.devCtx);
    wc_ecc_free(&key);
    test_pkcs11_opens = 0;
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_EC, 0, &soft),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(test_pkcs11_opens, 0);
    /* A persistent store needs no open session. */
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &soft, 1),
        0);
    ExpectIntEQ(test_pkcs11_opens, 1);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    test_pkcs11_reset();
#ifdef TEST_PKCS11_RSA_KEYGEN
    ExpectIntEQ(wc_InitRsaKey_Id(&rsa, (unsigned char*)id, (int)sizeof(id),
        NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MakeRsaKey(&rsa, 2048, WC_RSA_EXPONENT, &rng),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectNull(rsa.devCtx);
    ExpectIntEQ(wc_FreeRsaKey(&rsa), 0);
#endif
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);

    /* A key without a name is generated in software. */
    ExpectIntEQ(wc_ecc_init_ex(&key, NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &key, ECC_SECP256R1,
        WC_ECC_FLAG_NONE), 0);
    ExpectNull(key.devCtx);
    ExpectIntEQ(key.type, ECC_PRIVATEKEY);
    wc_ecc_free(&key);
#ifdef TEST_PKCS11_RSA_KEYGEN
    ExpectIntEQ(wc_InitRsaKey_ex(&rsa, NULL, TEST_PKCS11_DEVID), 0);
    XMEMSET(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_RSA_KEYGEN;
    info.pk.rsakg.key = &rsa;
    info.pk.rsakg.size = 2048;
    info.pk.rsakg.e = WC_RSA_EXPONENT;
    info.pk.rsakg.rng = &rng;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(TEST_PKCS11_DEVID, &info, &token),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    ExpectNull(rsa.devCtx);
    ExpectIntEQ(wc_FreeRsaKey(&rsa), 0);
#endif
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);

    /* A token key outlives the session and is then found by its id. */
    test_pkcs11_reset();
    ExpectIntEQ(wc_Pkcs11Token_SetKeyGenPersistent(&token, 1), 0);
    ExpectIntEQ(wc_ecc_init_id(&key, (unsigned char*)id, (int)sizeof(id),
        NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &key, ECC_SECP256R1,
        WC_ECC_FLAG_NONE), 0);
    ExpectNull(key.devCtx);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
#ifdef HAVE_ECC_SIGN
    test_pkcs11_sign_key = 0;
    ExpectIntEQ(wc_ecc_sign_hash(hash, sizeof(hash), sig, &sigLen, &rng, &key),
        0);
    ExpectIntEQ(test_pkcs11_sign_key,
        test_pkcs11_find_obj(CKO_PRIVATE_KEY, CK_TRUE));
#endif
    wc_ecc_free(&key);

    /* So does a session key made in the open session. */
    test_pkcs11_reset();
    ExpectIntEQ(wc_Pkcs11Token_SetKeyGenPersistent(&token, 0), 0);
    token.handle = 1;
    ExpectIntEQ(wc_ecc_init_id(&key, (unsigned char*)id, (int)sizeof(id),
        NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &key, ECC_SECP256R1,
        WC_ECC_FLAG_NONE), 0);
    ExpectNotNull(key.devCtx);
    wc_ecc_free(&key);

    wc_CryptoCb_UnRegisterDevice(TEST_PKCS11_DEVID);
    wc_ecc_free(&soft);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

int test_wc_Pkcs11_RsaPersistDelete(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_RSA_KEYGEN
    static unsigned char id[] = { 0x81 };
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    CK_OBJECT_HANDLE sessObj = 0;
    RsaKey key;
    WC_RNG rng;

    test_pkcs11_store_setup(&token, &func);
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_PKCS11_DEVID,
        wc_Pkcs11_CryptoDevCb, &token), 0);
    ExpectIntEQ(wc_InitRsaKey_Id(&key, id, (int)sizeof(id), NULL,
        TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MakeRsaKey(&key, 2048, WC_RSA_EXPONENT, &rng), 0);
    if (EXPECT_SUCCESS())
        sessObj = (CK_OBJECT_HANDLE)(wc_ptr_t)key.devCtx;
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 1);

    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_RSA, &key), 0);
    ExpectNull(test_pkcs11_obj(sessObj));
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntNE(test_pkcs11_find_obj(CKO_PUBLIC_KEY, CK_TRUE), 0);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    ExpectPtrEq(key.devCtx,
        (void*)(wc_ptr_t)test_pkcs11_find_obj(CKO_PRIVATE_KEY, CK_TRUE));

    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_RSA, &key), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);
    ExpectNull(key.devCtx);
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);

    wc_CryptoCb_UnRegisterDevice(TEST_PKCS11_DEVID);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

int test_wc_Pkcs11_SecretKeyPersist(void)
{
    EXPECT_DECLS;
#if defined(TEST_PKCS11_PERSIST_AES) || defined(TEST_PKCS11_PERSIST_HMAC)
    static unsigned char id[] = { 0x71 };
    static const byte secret[16] = { 0x01 };
#if defined(TEST_PKCS11_PERSIST_AES) && defined(WC_PKCS11_FIND_WITH_ID_ONLY)
    static CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    static CK_KEY_TYPE     ecType = CKK_EC;
    static CK_BBOOL        onToken = CK_TRUE;
    CK_ATTRIBUTE ecc[] = {
        { CKA_CLASS,    &privClass, sizeof(privClass) },
        { CKA_KEY_TYPE, &ecType,    sizeof(ecType)    },
        { CKA_TOKEN,    &onToken,   sizeof(onToken)   },
        { CKA_ID,       id,         sizeof(id)        }
    };
    CK_OBJECT_HANDLE eccObj = 0;
#endif
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
#ifdef TEST_PKCS11_PERSIST_AES
    Aes aes;
#endif
#ifdef TEST_PKCS11_PERSIST_HMAC
    Hmac hmac;
    TestPkcs11Obj* secObj = NULL;
#endif

    test_pkcs11_store_setup(&token, &func);
#ifdef TEST_PKCS11_PERSIST_AES
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit_Id(&aes, id, (int)sizeof(id), NULL, INVALID_DEVID),
        0);
    if (EXPECT_SUCCESS()) {
        aes.keylen = sizeof(secret);
        XMEMCPY(aes.devKey, secret, sizeof(secret));
    }
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_AES_GCM, 0, &aes),
        0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 1);
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_AES_GCM, &aes), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_AES_GCM, &aes), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);

    /* A persistent import of a secret key goes to the token directly. */
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_AES_GCM, 0, &aes,
        1), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_AES_GCM, &aes), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);
#ifdef WC_PKCS11_FIND_WITH_ID_ONLY
    /* An ECC key with the id neither blocks nor is deleted with the AES key. */
    ExpectIntEQ(test_pkcs11_store_create(0, ecc, 4, &eccObj), CKR_OK);
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_AES_GCM, 0, &aes,
        1), 0);
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_AES_GCM, &aes), 0);
    ExpectNotNull(test_pkcs11_obj(eccObj));
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);
#endif
    wc_AesFree(&aes);
#endif

#ifdef TEST_PKCS11_PERSIST_HMAC
    /* A token without the HMAC key type holds a generic secret. */
    test_pkcs11_reset();
    test_pkcs11_no_hmac_type = 1;
    XMEMSET(&hmac, 0, sizeof(hmac));
    ExpectIntEQ(wc_HmacInit_Id(&hmac, id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    if (EXPECT_SUCCESS()) {
        hmac.macType = WC_SHA256;
        hmac.keyRaw = secret;
        hmac.keyLen = sizeof(secret);
    }
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_HMAC, 0, &hmac), 0);
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_HMAC, &hmac), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_HMAC, 0, &hmac,
        1), WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_HMAC, &hmac), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);

    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_HMAC, 0, &hmac,
        1), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    ExpectNotNull(secObj = test_pkcs11_obj(test_pkcs11_find_obj(
        CKO_SECRET_KEY, CK_TRUE)));
    if (secObj != NULL)
        ExpectIntEQ(secObj->keyType, CKK_GENERIC_SECRET);
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_HMAC, &hmac), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);
#ifdef WC_PKCS11_FIND_WITH_ID_ONLY
    /* A generic secret with a label as well as the id is deleted too. */
    if (EXPECT_SUCCESS()) {
        XMEMCPY(hmac.label, "mac", 3);
        hmac.labelLen = 3;
    }
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_HMAC, 0, &hmac,
        1), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_HMAC, &hmac), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);
    hmac.labelLen = 0;
#endif
    test_pkcs11_no_hmac_type = 0;

    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_HMAC, 0, &hmac,
        1), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    ExpectNotNull(secObj = test_pkcs11_obj(test_pkcs11_find_obj(
        CKO_SECRET_KEY, CK_TRUE)));
    if (secObj != NULL)
        ExpectIntEQ(secObj->keyType, CKK_SHA256_HMAC);
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_HMAC, &hmac), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);

    test_pkcs11_session_state = CKS_RW_PUBLIC_SESSION;
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_HMAC, 0, &hmac,
        1), WC_NO_ERR_TRACE(BAD_STATE_E));
    test_pkcs11_session_state = CKS_RW_USER_FUNCTIONS;
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_HMAC, 0, &hmac), 0);
    test_pkcs11_session_state = CKS_RW_PUBLIC_SESSION;
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_HMAC, &hmac),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    test_pkcs11_session_state = CKS_RW_USER_FUNCTIONS;
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 1);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);
    wc_HmacFree(&hmac);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wc_Pkcs11_PqcPersistDelete(void)
{
    EXPECT_DECLS;
#if defined(TEST_PKCS11_MLDSA_44) || defined(TEST_PKCS11_MLKEM_768)
    static const unsigned char id[] = { 0x91 };
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    WC_RNG rng;
#ifdef TEST_PKCS11_MLDSA_44
    wc_MlDsaKey dsa;
    wc_MlDsaKey ref;
    byte pub[WC_MLDSA_44_PUB_KEY_SIZE];
    word32 pubSz = (word32)sizeof(pub);
    word32 privOutSz = 0;
    byte dsaSeed[MLDSA_SEED_SZ];
    wc_CryptoInfo info;
    byte msg[4] = { 0x01, 0x02, 0x03, 0x04 };
    byte sig[64];
    word32 sigLen = 0;
#endif
#ifdef TEST_PKCS11_MLKEM_768
    MlKemKey kem;
    MlKemKey kemRef;
    byte kemSeed[WC_ML_KEM_MAKEKEY_RAND_SZ];
#endif
    byte privOut[1];
    word32 seedSz = 0;
    CK_OBJECT_HANDLE decoy = 0;
    void* stored = NULL;

    test_pkcs11_store_setup(&token, &func);
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);

#ifdef TEST_PKCS11_MLDSA_44
    XMEMSET(&dsa, 0, sizeof(dsa));
    ExpectIntEQ(wc_MlDsaKey_InitId(&dsa, id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_MlDsaKey_SetParams(&dsa, WC_ML_DSA_44), 0);
    ExpectIntEQ(wc_MlDsaKey_MakeKey(&dsa, &rng), 0);
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_MLDSA, 0, &dsa), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 2);
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_MLDSA, &dsa), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    ExpectPtrEq(dsa.devCtx,
        (void*)(wc_ptr_t)test_pkcs11_find_obj(CKO_PRIVATE_KEY, CK_TRUE));
    /* A persisted key that keeps its private key signs with the token
     * object. */
    XMEMSET(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_PQC_SIG_SIGN;
    info.pk.pqc_sign.in = msg;
    info.pk.pqc_sign.inlen = sizeof(msg);
    info.pk.pqc_sign.out = sig;
    info.pk.pqc_sign.outlen = &sigLen;
    info.pk.pqc_sign.rng = &rng;
    info.pk.pqc_sign.key = &dsa;
    info.pk.pqc_sign.type = WC_PQC_SIG_TYPE_MLDSA;
    info.pk.pqc_sign.preHashType = WC_HASH_TYPE_NONE;
    sigLen = (word32)sizeof(sig);
    test_pkcs11_sign_key = 0;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(TEST_PKCS11_DEVID, &info, &token), 0);
    ExpectIntEQ(test_pkcs11_sign_key,
        test_pkcs11_find_obj(CKO_PRIVATE_KEY, CK_TRUE));
    /* So does a key with only its id, which finds it. */
    XMEMSET(&ref, 0, sizeof(ref));
    ExpectIntEQ(wc_MlDsaKey_InitId(&ref, id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_MlDsaKey_SetParams(&ref, WC_ML_DSA_44), 0);
    info.pk.pqc_sign.key = &ref;
    sigLen = (word32)sizeof(sig);
    test_pkcs11_sign_key = 0;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(TEST_PKCS11_DEVID, &info, &token), 0);
    ExpectIntEQ(test_pkcs11_sign_key,
        test_pkcs11_find_obj(CKO_PRIVATE_KEY, CK_TRUE));
    info.pk.pqc_sign.key = &dsa;
    wc_MlDsaKey_Free(&ref);
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_MLDSA, &dsa), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);
    ExpectNull(dsa.devCtx);

    /* An import can go to the token directly. */
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_MLDSA, 0, &dsa,
        1), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_MLDSA, &dsa), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);

    /* A reference without the public key keeps the session public key. */
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_MLDSA, 0, &dsa), 0);
    XMEMSET(&ref, 0, sizeof(ref));
    ExpectIntEQ(wc_MlDsaKey_InitId(&ref, id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_MLDSA, &ref), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntNE(test_pkcs11_find_obj(CKO_PUBLIC_KEY, CK_TRUE), 0);
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_MLDSA, &ref), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);
    wc_MlDsaKey_Free(&ref);

    /* A public key on its own needs a login too. */
    ExpectIntEQ(wc_MlDsaKey_ExportPubRaw(&dsa, pub, &pubSz), 0);
    XMEMSET(&ref, 0, sizeof(ref));
    ExpectIntEQ(wc_MlDsaKey_InitId(&ref, id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_MlDsaKey_SetParams(&ref, WC_ML_DSA_44), 0);
    ExpectIntEQ(wc_MlDsaKey_ImportPubRaw(&ref, pub, pubSz), 0);
    test_pkcs11_session_state = CKS_RW_PUBLIC_SESSION;
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_MLDSA, 0, &ref,
        1), WC_NO_ERR_TRACE(BAD_STATE_E));
    test_pkcs11_session_state = CKS_RW_USER_FUNCTIONS;
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);
    wc_MlDsaKey_Free(&ref);

    /* Storing with clear leaves no private key or seed in the software key. */
    privOutSz = (word32)sizeof(privOut);
    ExpectIntEQ(wc_MlDsaKey_ExportPrivRaw(&dsa, privOut, &privOutSz),
        WC_NO_ERR_TRACE(BUFFER_E));
    seedSz = (word32)sizeof(dsaSeed);
    ExpectIntEQ(wc_MlDsaKey_ExportSeed(&dsa, dsaSeed, &seedSz), 0);
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_MLDSA, 1, &dsa), 0);
    privOutSz = (word32)sizeof(privOut);
    ExpectIntEQ(wc_MlDsaKey_ExportPrivRaw(&dsa, privOut, &privOutSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    seedSz = (word32)sizeof(dsaSeed);
    ExpectIntEQ(wc_MlDsaKey_ExportSeed(&dsa, dsaSeed, &seedSz),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectNull(dsa.devCtx);
    wc_MlDsaKey_Free(&dsa);

    /* A key with neither id nor label signs with the object stored with
     * clear, not with another session key of its parameter set. */
    test_pkcs11_reset();
    XMEMSET(&ref, 0, sizeof(ref));
    ExpectIntEQ(wc_MlDsaKey_Init(&ref, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_MlDsaKey_SetParams(&ref, WC_ML_DSA_44), 0);
    ExpectIntEQ(wc_MlDsaKey_MakeKey(&ref, &rng), 0);
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_MLDSA, 0, &ref), 0);
    ExpectNull(ref.devCtx);
    decoy = test_pkcs11_find_obj(CKO_PRIVATE_KEY, CK_FALSE);
    XMEMSET(&dsa, 0, sizeof(dsa));
    ExpectIntEQ(wc_MlDsaKey_Init(&dsa, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_MlDsaKey_SetParams(&dsa, WC_ML_DSA_44), 0);
    ExpectIntEQ(wc_MlDsaKey_MakeKey(&dsa, &rng), 0);
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_MLDSA, 1, &dsa), 0);
    sigLen = (word32)sizeof(sig);
    test_pkcs11_sign_key = 0;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(TEST_PKCS11_DEVID, &info, &token), 0);
    ExpectIntNE(test_pkcs11_sign_key, 0);
    ExpectIntNE(test_pkcs11_sign_key, decoy);

    /* Storing only the public key again keeps that object. */
    stored = dsa.devCtx;
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_MLDSA, 1, &dsa), 0);
    ExpectPtrEq(dsa.devCtx, stored);

    /* A private key loaded later signs in place of that object. */
    ExpectIntEQ(wc_MlDsaKey_MakeKey(&dsa, &rng), 0);
    sigLen = (word32)sizeof(sig);
    test_pkcs11_sign_key = 0;
    ExpectIntEQ(wc_Pkcs11_CryptoDevCb(TEST_PKCS11_DEVID, &info, &token), 0);
    ExpectIntNE(test_pkcs11_sign_key, 0);
    ExpectIntNE(test_pkcs11_sign_key, (CK_OBJECT_HANDLE)(wc_ptr_t)stored);
    wc_MlDsaKey_Free(&dsa);

    /* Storing a bound key with clear again destroys its earlier object. */
    ref.devCtx = (void*)(wc_ptr_t)decoy;
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_MLDSA, 1, &ref), 0);
    ExpectNull(test_pkcs11_obj(decoy));
    ExpectNotNull(ref.devCtx);
    ExpectPtrNE(ref.devCtx, (void*)(wc_ptr_t)decoy);

    /* A bound handle from a closed session that the new object reuses is
     * kept. */
    test_pkcs11_reset();
    ref.devCtx = (void*)(wc_ptr_t)1;
    ExpectIntEQ(wc_MlDsaKey_MakeKey(&ref, &rng), 0);
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_MLDSA, 1, &ref), 0);
    ExpectPtrEq(ref.devCtx, (void*)(wc_ptr_t)1);
    ExpectNotNull(test_pkcs11_obj(1));
    wc_MlDsaKey_Free(&ref);
#endif

#ifdef TEST_PKCS11_MLKEM_768
    test_pkcs11_reset();
    XMEMSET(&kem, 0, sizeof(kem));
    ExpectIntEQ(wc_MlKemKey_Init_Id(&kem, WC_ML_KEM_768, (unsigned char*)id,
        (int)sizeof(id), NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_MlKemKey_MakeKey(&kem, &rng), 0);
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_MLKEM, 0, &kem), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 2);
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_MLKEM, &kem), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    ExpectNotNull(test_pkcs11_obj(test_pkcs11_find_obj(CKO_PUBLIC_KEY,
        CK_TRUE)));
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_MLKEM, &kem), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);
    ExpectNull(kem.devCtx);

    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_MLKEM, 0, &kem,
        1), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_MLKEM, &kem), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);

    ExpectIntEQ(wc_MlKemKey_EncodePrivateKey(&kem, privOut, sizeof(privOut)),
        WC_NO_ERR_TRACE(BUFFER_E));
    seedSz = (word32)sizeof(kemSeed);
    ExpectIntEQ(wc_MlKemKey_ExportSeed(&kem, kemSeed, &seedSz), 0);
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_MLKEM, 1, &kem), 0);
    ExpectIntEQ(wc_MlKemKey_EncodePrivateKey(&kem, privOut, sizeof(privOut)),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectNull(kem.devCtx);
    seedSz = (word32)sizeof(kemSeed);
    ExpectIntEQ(wc_MlKemKey_ExportSeed(&kem, kemSeed, &seedSz),
        WC_NO_ERR_TRACE(MISSING_KEY));

    /* A key holding a seed without its private key drops the seed too. */
    ExpectIntEQ(wc_MlKemKey_MakeKey(&kem, &rng), 0);
    kem.flags &= ~MLKEM_FLAG_PRIV_SET;
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_MLKEM, 1, &kem), 0);
    seedSz = (word32)sizeof(kemSeed);
    ExpectIntEQ(wc_MlKemKey_ExportSeed(&kem, kemSeed, &seedSz),
        WC_NO_ERR_TRACE(MISSING_KEY));
    /* A public key alone stores with clear, and a failed store keeps the
     * private key. */
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_MLKEM, 1, &kem), 0);
    ExpectIntEQ(wc_MlKemKey_MakeKey(&kem, &rng), 0);
    test_pkcs11_fail_pub_create = 1;
    ExpectIntNE(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_MLKEM, 1, &kem), 0);
    test_pkcs11_fail_pub_create = 0;
    seedSz = (word32)sizeof(kemSeed);
    ExpectIntEQ(wc_MlKemKey_ExportSeed(&kem, kemSeed, &seedSz), 0);
    wc_MlKemKey_Free(&kem);

    /* A key with a label stays unbound, and one with neither id nor label is
     * bound to its own object, not to another session key. */
    test_pkcs11_reset();
    XMEMSET(&kemRef, 0, sizeof(kemRef));
    ExpectIntEQ(wc_MlKemKey_Init_Label(&kemRef, WC_ML_KEM_768, "kem", NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_MlKemKey_MakeKey(&kemRef, &rng), 0);
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_MLKEM, 1, &kemRef),
        0);
    ExpectNull(kemRef.devCtx);
    decoy = test_pkcs11_find_obj(CKO_PRIVATE_KEY, CK_FALSE);
    XMEMSET(&kem, 0, sizeof(kem));
    ExpectIntEQ(wc_MlKemKey_Init(&kem, WC_ML_KEM_768, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_MlKemKey_MakeKey(&kem, &rng), 0);
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_MLKEM, 1, &kem), 0);
    ExpectNotNull(kem.devCtx);
    ExpectPtrNE(kem.devCtx, (void*)(wc_ptr_t)decoy);
    ExpectNotNull(test_pkcs11_obj((CK_OBJECT_HANDLE)(wc_ptr_t)kem.devCtx));
    wc_MlKemKey_Free(&kem);
    wc_MlKemKey_Free(&kemRef);
#endif

    (void)decoy;
    (void)stored;
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

int test_wc_Pkcs11_PqcKeyGen(void)
{
    EXPECT_DECLS;
#if defined(TEST_PKCS11_MLDSA_44) || defined(TEST_PKCS11_MLKEM_768)
    static const unsigned char id[] = { 0xb1 };
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    WC_RNG rng;
#ifdef TEST_PKCS11_MLDSA_44
    wc_MlDsaKey soft;
    wc_MlDsaKey dsa;
    word32 dsaLen = sizeof(test_pkcs11_pq_pub);
#endif
#ifdef TEST_PKCS11_MLKEM_768
    MlKemKey softKem;
    MlKemKey kem;
    word32 kemLen = 0;
#endif

    test_pkcs11_store_setup(&token, &func);
    func.C_OpenSession = test_pkcs11_open_session;
    func.C_CloseSession = test_pkcs11_close_session;
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_PKCS11_DEVID,
        wc_Pkcs11_CryptoDevCb, &token), 0);

#ifdef TEST_PKCS11_MLDSA_44
    XMEMSET(&soft, 0, sizeof(soft));
    ExpectIntEQ(wc_MlDsaKey_Init(&soft, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_MlDsaKey_SetParams(&soft, WC_ML_DSA_44), 0);
    ExpectIntEQ(wc_MlDsaKey_MakeKey(&soft, &rng), 0);
    ExpectIntEQ(wc_MlDsaKey_ExportPubRaw(&soft, test_pkcs11_pq_pub, &dsaLen),
        0);
    test_pkcs11_pq_pub_len = dsaLen;
    test_pkcs11_pq_param = CKP_ML_DSA_44;
    wc_MlDsaKey_Free(&soft);

    /* A named key becomes a token key with its public key. */
    ExpectIntEQ(wc_Pkcs11Token_SetKeyGenPersistent(&token, 1), 0);
    XMEMSET(&dsa, 0, sizeof(dsa));
    ExpectIntEQ(wc_MlDsaKey_InitId(&dsa, id, (int)sizeof(id), NULL,
        TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MlDsaKey_SetParams(&dsa, WC_ML_DSA_44), 0);
    ExpectIntEQ(wc_MlDsaKey_MakeKey(&dsa, &rng), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    ExpectPtrEq(dsa.devCtx,
        (void*)(wc_ptr_t)test_pkcs11_find_obj(CKO_PRIVATE_KEY, CK_TRUE));
    ExpectIntEQ(wc_MlDsaKey_MakeKey(&dsa, &rng),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    dsa.devCtx = NULL;
    wc_MlDsaKey_Free(&dsa);

    /* A named session key in a session that closes is refused. */
    test_pkcs11_reset();
    token.handle = 0;
    ExpectIntEQ(wc_Pkcs11Token_SetKeyGenPersistent(&token, 0), 0);
    ExpectIntEQ(wc_MlDsaKey_InitId(&dsa, id, (int)sizeof(id), NULL,
        TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MlDsaKey_SetParams(&dsa, WC_ML_DSA_44), 0);
    ExpectIntEQ(wc_MlDsaKey_MakeKey(&dsa, &rng),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectNull(dsa.devCtx);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    wc_MlDsaKey_Free(&dsa);

    /* A named token key in a session that closes stays on the token. */
    ExpectIntEQ(wc_Pkcs11Token_SetKeyGenPersistent(&token, 1), 0);
    ExpectIntEQ(wc_MlDsaKey_InitId(&dsa, id, (int)sizeof(id), NULL,
        TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MlDsaKey_SetParams(&dsa, WC_ML_DSA_44), 0);
    ExpectIntEQ(wc_MlDsaKey_MakeKey(&dsa, &rng), 0);
    ExpectNull(dsa.devCtx);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    wc_MlDsaKey_Free(&dsa);
    test_pkcs11_reset();
    ExpectIntEQ(wc_Pkcs11Token_SetKeyGenPersistent(&token, 0), 0);

    /* A key without a name is generated in software. */
    ExpectIntEQ(wc_MlDsaKey_Init(&dsa, NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MlDsaKey_SetParams(&dsa, WC_ML_DSA_44), 0);
    ExpectIntEQ(wc_MlDsaKey_MakeKey(&dsa, &rng), 0);
    ExpectNull(dsa.devCtx);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    wc_MlDsaKey_Free(&dsa);
    token.handle = 1;
#endif

#ifdef TEST_PKCS11_MLKEM_768
    test_pkcs11_reset();
    XMEMSET(&softKem, 0, sizeof(softKem));
    ExpectIntEQ(wc_MlKemKey_Init(&softKem, WC_ML_KEM_768, NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_MlKemKey_MakeKey(&softKem, &rng), 0);
    ExpectIntEQ(wc_MlKemKey_PublicKeySize(&softKem, &kemLen), 0);
    ExpectIntEQ(wc_MlKemKey_EncodePublicKey(&softKem, test_pkcs11_pq_pub,
        kemLen), 0);
    test_pkcs11_pq_pub_len = kemLen;
    test_pkcs11_pq_param = CKP_ML_KEM_768;
    wc_MlKemKey_Free(&softKem);

    ExpectIntEQ(wc_Pkcs11Token_SetKeyGenPersistent(&token, 1), 0);
    XMEMSET(&kem, 0, sizeof(kem));
    ExpectIntEQ(wc_MlKemKey_Init_Id(&kem, WC_ML_KEM_768, (unsigned char*)id,
        (int)sizeof(id), NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MlKemKey_MakeKey(&kem, &rng), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    ExpectPtrEq(kem.devCtx,
        (void*)(wc_ptr_t)test_pkcs11_find_obj(CKO_PRIVATE_KEY, CK_TRUE));
    ExpectIntEQ(wc_MlKemKey_MakeKey(&kem, &rng),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    kem.devCtx = NULL;
    wc_MlKemKey_Free(&kem);

    test_pkcs11_reset();
    token.handle = 0;
    ExpectIntEQ(wc_Pkcs11Token_SetKeyGenPersistent(&token, 0), 0);
    ExpectIntEQ(wc_MlKemKey_Init_Id(&kem, WC_ML_KEM_768, (unsigned char*)id,
        (int)sizeof(id), NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MlKemKey_MakeKey(&kem, &rng),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectNull(kem.devCtx);
    ExpectIntEQ(kem.flags & MLKEM_FLAG_PRIV_SET, 0);
    wc_MlKemKey_Free(&kem);

    ExpectIntEQ(wc_Pkcs11Token_SetKeyGenPersistent(&token, 1), 0);
    ExpectIntEQ(wc_MlKemKey_Init_Id(&kem, WC_ML_KEM_768, (unsigned char*)id,
        (int)sizeof(id), NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MlKemKey_MakeKey(&kem, &rng), 0);
    ExpectNull(kem.devCtx);
    ExpectIntEQ(kem.flags & MLKEM_FLAG_PRIV_SET, 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    wc_MlKemKey_Free(&kem);
    test_pkcs11_reset();
    ExpectIntEQ(wc_Pkcs11Token_SetKeyGenPersistent(&token, 0), 0);

    ExpectIntEQ(wc_MlKemKey_Init(&kem, WC_ML_KEM_768, NULL,
        TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MlKemKey_MakeKey(&kem, &rng), 0);
    ExpectNull(kem.devCtx);
    ExpectIntNE(kem.flags & MLKEM_FLAG_PRIV_SET, 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    wc_MlKemKey_Free(&kem);
    token.handle = 1;
#endif

    wc_CryptoCb_UnRegisterDevice(TEST_PKCS11_DEVID);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

int test_wc_Pkcs11_LmsDelete(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_LMS_DELETE
    static const unsigned char id[] = { 0x81 };
    static const unsigned char otherId[] = { 0x82 };
    static const char label[] = "lms";
    static const char otherLabel[] = "lmx";
    static CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    static CK_OBJECT_CLASS pubClass = CKO_PUBLIC_KEY;
    static CK_KEY_TYPE     hssType = CKK_HSS;
    static CK_KEY_TYPE     ecType = CKK_EC;
    static CK_BBOOL        onToken = CK_TRUE;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &privClass, sizeof(privClass) },
        { CKA_KEY_TYPE, &hssType,   sizeof(hssType)   },
        { CKA_TOKEN,    &onToken,   sizeof(onToken)   },
        { CKA_ID,       (void*)id,  sizeof(id)        },
        { CKA_LABEL,    (void*)label, sizeof(label) - 1 }
    };
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    CK_OBJECT_HANDLE h = 0;
    CK_OBJECT_HANDLE ecKey = 0;
    CK_OBJECT_HANDLE labelKey = 0;
    CK_OBJECT_HANDLE idKey = 0;
    LmsKey key;

    test_pkcs11_store_setup(&token, &func);
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_LmsKey_InitId(&key, id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    key.labelLen = (int)sizeof(label) - 1;
    XMEMCPY(key.label, label, sizeof(label) - 1);

    /* Deleting removes the HSS key pair with the id and label, and keeps an
     * ECC key with both and HSS keys with only one of them. */
    ExpectIntEQ(test_pkcs11_store_create(0, tmpl, 5, &h), CKR_OK);
    tmpl[0].pValue = &pubClass;
    ExpectIntEQ(test_pkcs11_store_create(0, tmpl, 5, &h), CKR_OK);
    tmpl[0].pValue = &privClass;
    tmpl[1].pValue = &ecType;
    ExpectIntEQ(test_pkcs11_store_create(0, tmpl, 5, &ecKey), CKR_OK);
    tmpl[1].pValue = &hssType;
    tmpl[4].pValue = (void*)otherLabel;
    ExpectIntEQ(test_pkcs11_store_create(0, tmpl, 5, &labelKey), CKR_OK);
    tmpl[3].pValue = (void*)otherId;
    tmpl[4].pValue = (void*)label;
    ExpectIntEQ(test_pkcs11_store_create(0, tmpl, 5, &idKey), CKR_OK);
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_LMS, &key), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 3);
    ExpectNotNull(test_pkcs11_obj(ecKey));
    ExpectNotNull(test_pkcs11_obj(labelKey));
    ExpectNotNull(test_pkcs11_obj(idKey));

    /* Storing an LMS key returns NOT_COMPILED_IN. */
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_LMS, 0, &key, 1),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));

    wc_LmsKey_Free(&key);
#endif
    return EXPECT_RESULT();
}

int test_wc_Pkcs11_PersistPaths(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_ECC
    static const byte id[] = { 0xa1 };
    static const byte secret[16] = { 0x02 };
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    CK_OBJECT_HANDLE sessObj = 0;
    ecc_key key;
    WC_RNG rng;
#if !defined(NO_AES) && defined(HAVE_AES_CBC) && !defined(NO_PKCS11_AES) && \
    !defined(NO_PKCS11_AESCBC)
    Aes aes;
#endif
#if !defined(NO_HMAC) && !defined(NO_SHA256) && !defined(NO_PKCS11_HMAC)
    Hmac hmac;
    TestPkcs11Obj* secObj = NULL;
#endif
#ifdef TEST_PKCS11_RSA_KEYGEN
    RsaKey rsa;
#endif

    test_pkcs11_store_setup(&token, &func);
    XMEMSET(&key, 0, sizeof(key));
#ifdef TEST_PKCS11_RSA_KEYGEN
    XMEMSET(&rsa, 0, sizeof(rsa));
#endif
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_pkcs11_make_ecc(&key, &rng, id, (int)sizeof(id)), 0);

    /* A failed copy leaves the session key and nothing on the token. */
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_EC, 0, &key), 0);
    sessObj = test_pkcs11_find_obj(CKO_PRIVATE_KEY, CK_FALSE);
    test_pkcs11_fail_copy = 1;
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_EC, &key),
        WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_fail_copy = 0;
    ExpectNotNull(test_pkcs11_obj(sessObj));
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);

    /* Delete reports a session state or destroy it cannot complete. */
    test_pkcs11_reset();
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &key, 1),
        0);
    test_pkcs11_fail_session_info = 1;
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_EC, &key),
        WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_fail_session_info = 0;
    test_pkcs11_fail_destroy = 1;
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_EC, &key),
        WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_fail_destroy = 0;
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);

#ifdef TEST_PKCS11_RSA_KEYGEN
    test_pkcs11_reset();
    ExpectIntEQ(wc_InitRsaKey_Id(&rsa, (unsigned char*)id, (int)sizeof(id),
        NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_MakeRsaKey(&rsa, 2048, WC_RSA_EXPONENT, &rng), 0);
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_RSA, 0, &rsa, 1),
        0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntNE(test_pkcs11_find_obj(CKO_PUBLIC_KEY, CK_TRUE), 0);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_RSA, 0, &rsa, 1),
        WC_NO_ERR_TRACE(BAD_STATE_E));

    /* A persisted import with the private key kept uses the token copy. */
    test_pkcs11_reset();
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_RSA, 0, &rsa), 0);
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_RSA, &rsa), 0);
    test_pkcs11_destroy_calls = 0;
    ExpectIntEQ(test_pkcs11_rsa_decrypt(&token, &rsa), 0);
    ExpectIntEQ(test_pkcs11_destroy_calls, 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    DoExpectIntEQ(wc_FreeRsaKey(&rsa), 0);
#endif

#if !defined(NO_AES) && defined(HAVE_AES_CBC) && !defined(NO_PKCS11_AES) && \
    !defined(NO_PKCS11_AESCBC)
    test_pkcs11_reset();
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit_Id(&aes, (unsigned char*)id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    if (EXPECT_SUCCESS()) {
        aes.keylen = sizeof(secret);
        XMEMCPY(aes.devKey, secret, sizeof(secret));
    }
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_AES_CBC, 0, &aes,
        1), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_AES_CBC, &aes), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);
    wc_AesFree(&aes);
#endif

#if !defined(NO_HMAC) && !defined(NO_SHA256) && !defined(NO_PKCS11_HMAC)
    /* An HMAC key stored under its own key type. */
    test_pkcs11_reset();
    XMEMSET(&hmac, 0, sizeof(hmac));
    ExpectIntEQ(wc_HmacInit_Id(&hmac, (unsigned char*)id, (int)sizeof(id),
        NULL, INVALID_DEVID), 0);
    if (EXPECT_SUCCESS()) {
        hmac.macType = WC_SHA256;
        hmac.keyRaw = secret;
        hmac.keyLen = sizeof(secret);
    }
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_HMAC, 0, &hmac), 0);
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_HMAC, &hmac), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);
    ExpectNotNull(secObj = test_pkcs11_obj(test_pkcs11_find_obj(
        CKO_SECRET_KEY, CK_TRUE)));
    if (secObj != NULL)
        ExpectIntEQ(secObj->keyType, CKK_SHA256_HMAC);
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_HMAC, &hmac), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);
    wc_HmacFree(&hmac);

    /* A key named only by id has no hash type to find it by. */
    ExpectIntEQ(wc_HmacInit_Id(&hmac, (unsigned char*)id, (int)sizeof(id),
        NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_Pkcs11PersistKey(&token, PKCS11_KEY_TYPE_HMAC, &hmac),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_HMAC, &hmac),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_HmacFree(&hmac);
#endif

    wc_ecc_free(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    (void)secret;
#endif
    return EXPECT_RESULT();
}

int test_wc_Pkcs11_RsaKeyGenExponent(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_RSA_KEYGEN
    static const byte exp65539[] = { 0x01, 0x00, 0x03 };
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    RsaKey key;
    WC_RNG rng;

    test_pkcs11_store_setup(&token, &func);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_PKCS11_DEVID,
        wc_Pkcs11_CryptoDevCb, &token), 0);

    ExpectIntEQ(wc_InitRsaKey_ex(&key, NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MakeRsaKey(&key, 2048, 65539, &rng), 0);
    ExpectIntEQ(test_pkcs11_keygen_exp_len, sizeof(exp65539));
    ExpectBufEQ(test_pkcs11_keygen_exp, exp65539, sizeof(exp65539));
    ExpectIntEQ(wc_FreeRsaKey(&key), 0);

    /* The next key gets the default exponent again. */
    ExpectIntEQ(wc_InitRsaKey_ex(&key, NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MakeRsaKey(&key, 2048, WC_RSA_EXPONENT, &rng), 0);
    ExpectIntEQ(test_pkcs11_keygen_exp_len, sizeof(test_pkcs11_exponent));
    ExpectBufEQ(test_pkcs11_keygen_exp, test_pkcs11_exponent,
        sizeof(test_pkcs11_exponent));
    ExpectIntEQ(wc_FreeRsaKey(&key), 0);

    wc_CryptoCb_UnRegisterDevice(TEST_PKCS11_DEVID);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

int test_wc_Pkcs11_TokenPinCopy(void)
{
    static const unsigned char pin[] = "1234";
    unsigned char pin2[4] = { '5', '6', '7', '8' };
    Pkcs11Dev dev;
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    EXPECT_DECLS;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&func, 0, sizeof(func));
    func.C_GetSlotInfo = test_pkcs11_slot_info;
    func.C_CloseAllSessions = test_pkcs11_close_all;
    func.C_OpenSession = test_pkcs11_open_session;
    func.C_Login = test_pkcs11_login;
    func.C_CloseSession = test_pkcs11_close_session;
    dev.func = &func;

    /* A read-only PIN must not be written to on finalize. */
    ExpectIntEQ(wc_Pkcs11Token_Init(&token, &dev, 1, NULL, pin, 4), 0);
    ExpectPtrNE(token.userPin, pin);
    if (EXPECT_SUCCESS())
        ExpectBufEQ(token.userPin, pin, 4);
    wc_Pkcs11Token_Final(&token);
    ExpectNull(token.userPin);
    ExpectBufEQ(pin, "1234", 4);

    ExpectIntEQ(wc_Pkcs11Token_Init(&token, &dev, 1, NULL, pin2,
        (int)sizeof(pin2)), 0);
    XMEMSET(pin2, 0, sizeof(pin2));
    if (EXPECT_SUCCESS())
        ExpectBufEQ(token.userPin, "5678", 4);
    test_pkcs11_login_rv = CKR_OK;
    ExpectIntEQ(wc_Pkcs11Token_Open(&token, 1), 0);
    ExpectIntEQ(test_pkcs11_login_pinLen, 4);
    ExpectBufEQ(test_pkcs11_login_pin, "5678", 4);
    wc_Pkcs11Token_Close(&token);
    wc_Pkcs11Token_Final(&token);

    ExpectIntEQ(wc_Pkcs11Token_Init(&token, &dev, 1, NULL, pin, 0), 0);
    ExpectNotNull(token.userPin);
    ExpectIntEQ(token.userPinSz, 0);
    wc_Pkcs11Token_Final(&token);

    func.C_GetSlotList = test_pkcs11_slot_list;
    ExpectIntEQ(wc_Pkcs11Token_InitName(&token, &dev, NULL, 0, pin, 4), 0);
    ExpectPtrNE(token.userPin, pin);
    if (EXPECT_SUCCESS())
        ExpectBufEQ(token.userPin, pin, 4);
    wc_Pkcs11Token_Final(&token);
    ExpectNull(token.userPin);

    /* A negative length is rejected before the token is set up. */
    XMEMSET(&token, 0, sizeof(token));
    ExpectIntEQ(wc_Pkcs11Token_Init(&token, &dev, 1, NULL, pin, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectNull(token.func);
    ExpectIntEQ(wc_Pkcs11Token_InitName(&token, &dev, "t", 1, pin, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectNull(token.func);
    ExpectIntEQ(wc_Pkcs11Token_InitName(&token, &dev, NULL, 0, pin, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* A NULL PIN with a length is contradictory. */
    ExpectIntEQ(wc_Pkcs11Token_Init(&token, &dev, 1, NULL, NULL, 4),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Pkcs11Token_InitName(&token, &dev, NULL, 0, NULL, 4),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* No PIN and no length sets up the token without login. */
    ExpectIntEQ(wc_Pkcs11Token_Init(&token, &dev, 1, NULL, NULL, 0), 0);
    ExpectIntEQ(token.userPinLogin, 0);
    wc_Pkcs11Token_Final(&token);
    ExpectIntEQ(wc_Pkcs11Token_InitName(&token, &dev, NULL, 0, NULL, 0), 0);
    ExpectIntEQ(token.userPinLogin, 0);
    wc_Pkcs11Token_Final(&token);

    /* A PIN the application set itself is not freed. */
    ExpectIntEQ(wc_Pkcs11Token_Init_NoLogin(&token, &dev, 1, NULL), 0);
    token.userPin = (CK_UTF8CHAR_PTR)pin;
    token.userPinSz = 4;
    token.userPinLogin = 1;
    wc_Pkcs11Token_Final(&token);
    ExpectNull(token.userPin);
    ExpectBufEQ(pin, "1234", 4);

    /* Replacing the token's copy with the application's PIN frees the copy. */
    ExpectIntEQ(wc_Pkcs11Token_Init(&token, &dev, 1, NULL, pin, 4), 0);
    ExpectNotNull(token.pinCopy);
    token.userPin = (CK_UTF8CHAR_PTR)pin;
    wc_Pkcs11Token_Final(&token);
    ExpectNull(token.userPin);
    ExpectNull(token.pinCopy);
    ExpectBufEQ(pin, "1234", 4);

    return EXPECT_RESULT();
}

int test_wc_Pkcs11_TokenInit(void)
{
    static const unsigned char pin[] = "1234";
    Pkcs11Dev dev;
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    char padded[WC_SIZEOFMEMBER(CK_TOKEN_INFO, label) + 1];
    EXPECT_DECLS;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&token, 0, sizeof(token));
    XMEMSET(&func, 0, sizeof(func));
    func.C_GetSlotInfo = test_pkcs11_slot_info;
    func.C_GetSlotList = test_pkcs11_slot_list;
    func.C_GetTokenInfo = test_pkcs11_token_info;
    func.C_CloseAllSessions = test_pkcs11_close_all;
    dev.func = &func;

    /* A negative name length is rejected. */
    ExpectIntEQ(wc_Pkcs11Token_InitName(&token, &dev, NULL, -1, pin, 4),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Pkcs11Token_InitName_NoLogin(&token, &dev, NULL, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* A NULL name with a length is contradictory. */
    ExpectIntEQ(wc_Pkcs11Token_InitName_NoLogin(&token, &dev, NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* No name uses the first slot without looking at token labels. */
    test_pkcs11_token_infos = 0;
    ExpectIntEQ(wc_Pkcs11Token_InitName_NoLogin(&token, &dev, NULL, 0), 0);
    ExpectIntEQ(test_pkcs11_token_infos, 0);
    wc_Pkcs11Token_Final(&token);
    ExpectIntEQ(wc_Pkcs11Token_InitName_NoLogin(&token, &dev, "t", 0), 0);
    ExpectIntEQ(test_pkcs11_token_infos, 0);
    wc_Pkcs11Token_Final(&token);

    /* A name is looked up by token label. */
    ExpectIntEQ(wc_Pkcs11Token_InitName_NoLogin(&token, &dev,
        test_pkcs11_token_label, (int)sizeof(test_pkcs11_token_label) - 1), 0);
    ExpectIntEQ(test_pkcs11_token_infos, 1);
    ExpectIntEQ(token.slotId, 1);
    wc_Pkcs11Token_Final(&token);

    /* A name no token has is not found. */
    ExpectIntEQ(wc_Pkcs11Token_InitName_NoLogin(&token, &dev, "x", 1),
        WC_NO_ERR_TRACE(WC_INIT_E));
    ExpectIntEQ(test_pkcs11_token_infos, 2);

    /* A prefix of a label does not name that token. */
    ExpectIntEQ(wc_Pkcs11Token_InitName_NoLogin(&token, &dev,
        test_pkcs11_token_label, (int)sizeof(test_pkcs11_token_label) - 2),
        WC_NO_ERR_TRACE(WC_INIT_E));

    /* The label padded with spaces to its full length names the token. */
    XMEMSET(padded, ' ', sizeof(padded));
    XMEMCPY(padded, test_pkcs11_token_label,
        sizeof(test_pkcs11_token_label) - 1);
    padded[sizeof(padded) - 1] = '\0';
    ExpectIntEQ(wc_Pkcs11Token_InitName_NoLogin(&token, &dev, padded,
        (int)sizeof(padded) - 1), 0);
    ExpectIntEQ(token.slotId, 1);
    wc_Pkcs11Token_Final(&token);

    /* A name longer than a label names no token. */
    ExpectIntEQ(wc_Pkcs11Token_InitName_NoLogin(&token, &dev, padded,
        (int)sizeof(padded)), WC_NO_ERR_TRACE(WC_INIT_E));

    /* A label padded partly with NULs instead of spaces names no token. */
    func.C_GetTokenInfo = test_pkcs11_token_info_nul;
    ExpectIntEQ(wc_Pkcs11Token_InitName_NoLogin(&token, &dev,
        test_pkcs11_token_label, (int)sizeof(test_pkcs11_token_label) - 1),
        WC_NO_ERR_TRACE(WC_INIT_E));
    func.C_GetTokenInfo = test_pkcs11_token_info;

    /* Without a slot holding a token there is no first slot to use. */
    func.C_GetSlotList = test_pkcs11_slot_list_empty;
    ExpectIntEQ(wc_Pkcs11Token_InitName_NoLogin(&token, &dev, NULL, 0),
        WC_NO_ERR_TRACE(WC_INIT_E));
    func.C_GetSlotList = test_pkcs11_slot_list_removed;
    ExpectIntEQ(wc_Pkcs11Token_InitName_NoLogin(&token, &dev, NULL, 0),
        WC_NO_ERR_TRACE(WC_INIT_E));

    return EXPECT_RESULT();
}

int test_wc_Pkcs11_RsaKeyGenError(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_RSA_KEYGEN
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    RsaKey key;
#ifdef TEST_PKCS11_EC_KEYGEN
    ecc_key ecc;
#endif
    WC_RNG rng;
#if defined(HAVE_WOLF_BIGINT) && defined(USE_WOLFSSL_MEMORY) && \
    !defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_DEBUG_MEMORY)
    int haveAlloc = 0;
#endif

    test_pkcs11_store_setup(&token, &func);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_PKCS11_DEVID,
        wc_Pkcs11_CryptoDevCb, &token), 0);

#if defined(HAVE_WOLF_BIGINT) && defined(USE_WOLFSSL_MEMORY) && \
    !defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_DEBUG_MEMORY)
    /* Freeing the key on the device must still free its software parts. */
    ExpectIntEQ(wolfSSL_GetAllocators(&test_pkcs11_mf, &test_pkcs11_ff,
        &test_pkcs11_rf), 0);
    if (EXPECT_SUCCESS()) {
        test_pkcs11_live = 0;
        ExpectIntEQ(wolfSSL_SetAllocators(test_pkcs11_malloc,
            test_pkcs11_free, test_pkcs11_realloc), 0);
        haveAlloc = EXPECT_SUCCESS();
    }
#endif
    ExpectIntEQ(wc_InitRsaKey_ex(&key, NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MakeRsaKey(&key, 2048, WC_RSA_EXPONENT, &rng), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 1);
    ExpectNotNull(key.devCtx);
    test_pkcs11_find_calls = 0;
    test_pkcs11_modulus_reads = 0;
    ExpectIntEQ(test_pkcs11_rsa_decrypt(&token, &key), 0);
    ExpectIntEQ(test_pkcs11_find_calls, 0);
    ExpectIntEQ(test_pkcs11_modulus_reads, 0);
    ExpectIntEQ(wc_FreeRsaKey(&key), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
#if defined(HAVE_WOLF_BIGINT) && defined(USE_WOLFSSL_MEMORY) && \
    !defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_DEBUG_MEMORY)
    if (haveAlloc) {
        (void)wolfSSL_SetAllocators(test_pkcs11_mf, test_pkcs11_ff,
            test_pkcs11_rf);
        ExpectIntEQ(test_pkcs11_live, 0);
    }
#endif

    /* A failed read of the public key fails keygen and leaves no object. */
    test_pkcs11_reset();
    test_pkcs11_fail_modulus = 1;
    ExpectIntEQ(wc_InitRsaKey_ex(&key, NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MakeRsaKey(&key, 2048, WC_RSA_EXPONENT, &rng),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectIntEQ(wc_FreeRsaKey(&key), 0);

    test_pkcs11_reset();
    test_pkcs11_fail_keygen = 1;
    ExpectIntEQ(wc_InitRsaKey_ex(&key, NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MakeRsaKey(&key, 2048, WC_RSA_EXPONENT, &rng),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(wc_FreeRsaKey(&key), 0);
#ifdef TEST_PKCS11_EC_KEYGEN
    ExpectIntEQ(wc_ecc_init_ex(&ecc, NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &ecc, ECC_SECP256R1,
        WC_ECC_FLAG_NONE), WC_NO_ERR_TRACE(WC_HW_E));
    wc_ecc_free(&ecc);
#endif
    test_pkcs11_fail_keygen = 0;

    wc_CryptoCb_UnRegisterDevice(TEST_PKCS11_DEVID);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

int test_wc_Pkcs11_TokenOpenDropsPin(void)
{
    static const unsigned char pin[] = "1234";
    Pkcs11Dev dev;
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    EXPECT_DECLS;

    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&func, 0, sizeof(func));
    func.C_GetSlotInfo = test_pkcs11_slot_info;
    func.C_CloseAllSessions = test_pkcs11_close_all;
    func.C_OpenSession = test_pkcs11_open_session;
    func.C_Login = test_pkcs11_login;
    func.C_Logout = test_pkcs11_logout;
    func.C_CloseSession = test_pkcs11_close_session;
    dev.func = &func;
    ExpectIntEQ(wc_Pkcs11Token_Init(&token, &dev, 1, NULL, pin, 4), 0);

    /* wc_Pkcs11Token_Open keeps the PIN, so the token can be opened again. */
    test_pkcs11_login_rv = CKR_OK;
    test_pkcs11_logins = 0;
    ExpectIntEQ(wc_Pkcs11Token_Open(&token, 1), 0);
    ExpectNotNull(token.userPin);
    ExpectIntEQ(token.pinDropped, 0);
    wc_Pkcs11Token_Close(&token);
    ExpectIntEQ(wc_Pkcs11Token_Open(&token, 1), 0);
    ExpectIntEQ(test_pkcs11_logins, 2);
    /* A session that is already open keeps the PIN. */
    ExpectIntEQ(wc_Pkcs11Token_Open_ex(&token, 1, 1), 0);
    ExpectNotNull(token.userPin);
    ExpectIntEQ(token.pinDropped, 0);
    wc_Pkcs11Token_Close(&token);

    /* A login shared with another token also lasts while the session is
     * open. */
    test_pkcs11_login_rv = CKR_USER_ALREADY_LOGGED_IN;
    ExpectIntEQ(wc_Pkcs11Token_Open_ex(&token, 1, 1), 0);
    ExpectNull(token.userPin);
    ExpectIntEQ(token.pinDropped, 1);
    wc_Pkcs11Token_Close(&token);
    wc_Pkcs11Token_Final(&token);
    ExpectIntEQ(wc_Pkcs11Token_Init(&token, &dev, 1, NULL, pin, 4), 0);

    test_pkcs11_login_rv = CKR_OK;
    test_pkcs11_logins = 0;
    test_pkcs11_logouts = 0;
    ExpectIntEQ(wc_Pkcs11Token_Open_ex(&token, 1, 1), 0);
    ExpectIntEQ(test_pkcs11_logins, 1);
    ExpectNull(token.userPin);
    ExpectIntEQ(token.userPinSz, 0);
    ExpectIntEQ(token.userPinLogin, 0);
    wc_Pkcs11Token_Close(&token);
    ExpectIntEQ(test_pkcs11_logouts, 0);

    /* Without the PIN no session can be opened until the token is set up
     * again. */
    ExpectIntEQ(wc_Pkcs11Token_Open_ex(&token, 1, 1),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(test_pkcs11_logins, 1);
    ExpectIntEQ(token.handle, 0);
    wc_Pkcs11Token_Final(&token);
    ExpectIntEQ(token.pinDropped, 0);

    /* A failed login closes the session and keeps no handle. */
    ExpectIntEQ(wc_Pkcs11Token_Init(&token, &dev, 1, NULL, pin, 4), 0);
    test_pkcs11_login_rv = TEST_CKR_GENERAL_ERROR;
    test_pkcs11_closes = 0;
    ExpectIntEQ(wc_Pkcs11Token_Open_ex(&token, 1, 1),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(token.handle, 0);
    ExpectIntEQ(test_pkcs11_closes, 1);
    ExpectNotNull(token.userPin);

    /* A failed C_OpenSession keeps no handle and no login. */
    func.C_OpenSession = test_pkcs11_open_session_fail;
    test_pkcs11_logins = 0;
    ExpectIntEQ(wc_Pkcs11Token_Open_ex(&token, 1, 1),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(token.handle, 0);
    ExpectIntEQ(test_pkcs11_logins, 0);
    ExpectNotNull(token.userPin);
    ExpectIntEQ(token.pinDropped, 0);
    func.C_OpenSession = test_pkcs11_open_session;

    /* A second open keeps the first session and its login. */
    test_pkcs11_login_rv = CKR_OK;
    test_pkcs11_logins = 0;
    ExpectIntEQ(wc_Pkcs11Token_Open_ex(&token, 1, 1), 0);
    ExpectIntEQ(token.pinDropped, 1);
    ExpectIntEQ(wc_Pkcs11Token_Open_ex(&token, 1, 1), 0);
    ExpectIntEQ(test_pkcs11_logins, 1);
    wc_Pkcs11Token_Close(&token);
    wc_Pkcs11Token_Final(&token);

    /* A token without a PIN has nothing to discard and can be reopened. */
    ExpectIntEQ(wc_Pkcs11Token_Init_NoLogin(&token, &dev, 1, NULL), 0);
    test_pkcs11_logins = 0;
    ExpectIntEQ(wc_Pkcs11Token_Open_ex(&token, 1, 1), 0);
    ExpectIntEQ(token.pinDropped, 0);
    wc_Pkcs11Token_Close(&token);
    ExpectIntEQ(wc_Pkcs11Token_Open_ex(&token, 1, 1), 0);
    ExpectIntEQ(test_pkcs11_logins, 0);
    wc_Pkcs11Token_Close(&token);
    wc_Pkcs11Token_Final(&token);

    return EXPECT_RESULT();
}

int test_wc_Pkcs11_KeyGenPersistent(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_EC_KEYGEN
    static const byte id[] = { 0x21, 0x22 };
    static const byte id2[] = { 0x23 };
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    ecc_key soft;
    ecc_key key;
    WC_RNG rng;
    word32 len = sizeof(test_pkcs11_ec_point) - 2;
    TestPkcs11Obj* priv = NULL;
    TestPkcs11Obj* pub = NULL;
#ifdef TEST_PKCS11_RSA_KEYGEN
    RsaKey rsa;
#endif

    test_pkcs11_store_setup(&token, &func);
    XMEMSET(&soft, 0, sizeof(soft));
    XMEMSET(&key, 0, sizeof(key));
#ifdef TEST_PKCS11_RSA_KEYGEN
    XMEMSET(&rsa, 0, sizeof(rsa));
#endif
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_pkcs11_make_ecc(&soft, &rng, id, (int)sizeof(id)), 0);
    test_pkcs11_ec_point[0] = ASN_OCTET_STRING;
    test_pkcs11_ec_point[1] = (byte)len;
    ExpectIntEQ(wc_ecc_export_x963(&soft, test_pkcs11_ec_point + 2, &len), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_PKCS11_DEVID,
        wc_Pkcs11_CryptoDevCb, &token), 0);
    ExpectIntEQ(wc_Pkcs11Token_SetKeyGenPersistent(NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* A token that only reports the public point of token objects. */
    test_pkcs11_session_no_point = 1;
    ExpectIntEQ(wc_ecc_init_id(&key, (unsigned char*)id, (int)sizeof(id),
        NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &key, ECC_SECP256R1,
        WC_ECC_FLAG_DEC_SIGN), WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);

    ExpectIntEQ(wc_Pkcs11Token_SetKeyGenPersistent(&token, 1), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &key, ECC_SECP256R1,
        WC_ECC_FLAG_DEC_SIGN), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    ExpectNotNull(priv = test_pkcs11_obj((CK_OBJECT_HANDLE)(wc_ptr_t)
        key.devCtx));
    if (priv != NULL) {
        ExpectIntEQ(priv->cls, CKO_PRIVATE_KEY);
        ExpectIntEQ(priv->onToken, CK_TRUE);
        ExpectIntEQ(priv->idLen, sizeof(id));
    }
    ExpectNotNull(pub = test_pkcs11_obj(test_pkcs11_find_obj(CKO_PUBLIC_KEY,
        CK_TRUE)));
    if (pub != NULL)
        ExpectIntEQ(pub->idLen, sizeof(id));
    wc_ecc_free(&key);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);

    /* The id is taken now. */
    ExpectIntEQ(wc_ecc_init_id(&key, (unsigned char*)id, (int)sizeof(id),
        NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &key, ECC_SECP256R1,
        WC_ECC_FLAG_DEC_SIGN), WC_NO_ERR_TRACE(BAD_STATE_E));
    wc_ecc_free(&key);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);

    test_pkcs11_session_state = CKS_RW_PUBLIC_SESSION;
    ExpectIntEQ(wc_ecc_init_id(&key, (unsigned char*)id2, (int)sizeof(id2),
        NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &key, ECC_SECP256R1,
        WC_ECC_FLAG_DEC_SIGN), WC_NO_ERR_TRACE(BAD_STATE_E));
    wc_ecc_free(&key);
    test_pkcs11_session_state = CKS_RW_USER_FUNCTIONS;
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);

    /* A key without a name, like a TLS ephemeral key, is a session key. */
    test_pkcs11_session_no_point = 0;
    ExpectIntEQ(wc_ecc_init_ex(&key, NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &key, ECC_SECP256R1,
        WC_ECC_FLAG_DEC_SIGN), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 1);
    wc_ecc_free(&key);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);

#ifdef TEST_PKCS11_RSA_KEYGEN
    test_pkcs11_reset();
    ExpectIntEQ(wc_InitRsaKey_Id(&rsa, (unsigned char*)id, (int)sizeof(id),
        NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MakeRsaKey(&rsa, 2048, WC_RSA_EXPONENT, &rng), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectNotNull(pub = test_pkcs11_obj(test_pkcs11_find_obj(CKO_PUBLIC_KEY,
        CK_TRUE)));
    if (pub != NULL)
        ExpectIntEQ(pub->idLen, sizeof(id));
    ExpectIntEQ(test_pkcs11_token_keys_protected(), 1);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    DoExpectIntEQ(wc_FreeRsaKey(&rsa), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);

    /* A token key outlives a session that closes. */
    test_pkcs11_reset();
    func.C_OpenSession = test_pkcs11_open_session;
    func.C_CloseSession = test_pkcs11_close_session;
    token.handle = 0;
    ExpectIntEQ(wc_InitRsaKey_Id(&rsa, (unsigned char*)id, (int)sizeof(id),
        NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_MakeRsaKey(&rsa, 2048, WC_RSA_EXPONENT, &rng), 0);
    ExpectNull(rsa.devCtx);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 0);
    DoExpectIntEQ(wc_FreeRsaKey(&rsa), 0);
    token.handle = 1;
#endif

    test_pkcs11_reset();
    test_pkcs11_session_no_point = 0;
    ExpectIntEQ(wc_Pkcs11Token_SetKeyGenPersistent(&token, 0), 0);
    ExpectIntEQ(wc_ecc_init_id(&key, (unsigned char*)id, (int)sizeof(id),
        NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex2(&rng, 32, &key, ECC_SECP256R1,
        WC_ECC_FLAG_DEC_SIGN), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);
    ExpectIntEQ(test_pkcs11_count(CK_FALSE), 1);
    wc_ecc_free(&key);

    wc_CryptoCb_UnRegisterDevice(TEST_PKCS11_DEVID);
    wc_ecc_free(&soft);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_PKCS11_ECC
static int test_pkcs11_add_token_key(const char* label, byte idByte)
{
    static CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    static CK_KEY_TYPE     ecType = CKK_EC;
    static CK_BBOOL        isToken = CK_TRUE;
    byte id[1];
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &privClass,    sizeof(privClass) },
        { CKA_KEY_TYPE, &ecType,       sizeof(ecType)    },
        { CKA_TOKEN,    &isToken,      sizeof(isToken)   },
        { CKA_ID,       id,            sizeof(id)        },
        { CKA_LABEL,    (void*)label,  0                 }
    };
    CK_OBJECT_HANDLE h = 0;

    id[0] = idByte;
    tmpl[4].ulValueLen = (CK_ULONG)XSTRLEN(label);
    if (test_pkcs11_store_create(0, tmpl, 5, &h) != CKR_OK)
        return 0;
    return (int)h;
}
#endif

#ifdef TEST_PKCS11_ECC
static void test_pkcs11_name_key(ecc_key* key, byte idByte, const char* label)
{
    key->id[0] = idByte;
    key->idLen = 1;
    key->labelLen = (int)XSTRLEN(label);
    XMEMCPY(key->label, label, (size_t)key->labelLen);
}
#endif

int test_wc_Pkcs11_KeyNames(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_ECC
    static const byte id[] = { 0x31 };
    static byte            certId[] = { 0x61 };
    static CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    static CK_OBJECT_CLASS certClass = CKO_CERTIFICATE;
    static CK_KEY_TYPE     ecType = CKK_EC;
#ifdef WC_PKCS11_FIND_WITH_ID_ONLY
    static CK_KEY_TYPE     rsaType = CKK_RSA;
    static CK_KEY_TYPE     aesType = CKK_AES;
    static CK_OBJECT_CLASS secClass = CKO_SECRET_KEY;
    static CK_OBJECT_CLASS pubClass = CKO_PUBLIC_KEY;
    static byte            rsaId[] = { 0x71 };
#endif
    static CK_BBOOL        onToken = CK_TRUE;
    CK_ATTRIBUTE sess[] = {
        { CKA_CLASS,    &privClass, sizeof(privClass) },
        { CKA_KEY_TYPE, &ecType,    sizeof(ecType)    }
    };
    CK_ATTRIBUTE cert[] = {
        { CKA_CLASS, &certClass, sizeof(certClass) },
        { CKA_TOKEN, &onToken,   sizeof(onToken)   },
        { CKA_ID,    certId,     sizeof(certId)    }
    };
#ifdef WC_PKCS11_FIND_WITH_ID_ONLY
    CK_ATTRIBUTE rsa[] = {
        { CKA_CLASS,    &privClass, sizeof(privClass) },
        { CKA_KEY_TYPE, &rsaType,   sizeof(rsaType)   },
        { CKA_TOKEN,    &onToken,   sizeof(onToken)   },
        { CKA_ID,       rsaId,      sizeof(rsaId)     }
    };
    CK_ATTRIBUTE rsaPub[] = {
        { CKA_CLASS,    &pubClass,  sizeof(pubClass)  },
        { CKA_KEY_TYPE, &rsaType,   sizeof(rsaType)   },
        { CKA_TOKEN,    &onToken,   sizeof(onToken)   },
        { CKA_ID,       rsaId,      sizeof(rsaId)     }
    };
    CK_ATTRIBUTE aes[] = {
        { CKA_CLASS,    &secClass,  sizeof(secClass)  },
        { CKA_KEY_TYPE, &aesType,   sizeof(aesType)   },
        { CKA_TOKEN,    &onToken,   sizeof(onToken)   },
        { CKA_ID,       rsaId,      sizeof(rsaId)     }
    };
    CK_OBJECT_HANDLE rsaObj = 0;
    CK_OBJECT_HANDLE rsaPubObj = 0;
    CK_OBJECT_HANDLE aesObj = 0;
    int ecObj = 0;
#endif
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    CK_OBJECT_HANDLE sessObj = 0;
    CK_OBJECT_HANDLE certObj = 0;
    ecc_key key;
    ecc_key noName;
    WC_RNG rng;
    int other = 0;

    test_pkcs11_store_setup(&token, &func);
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&noName, 0, sizeof(noName));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_pkcs11_make_ecc(&key, &rng, id, (int)sizeof(id)), 0);
    ExpectIntEQ(wc_ecc_init(&noName), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, 32, &noName), 0);

    /* A persistent import needs a name that no key has. */
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &noName,
        1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &key, 1),
        0);
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &key, 1),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 2);

    /* Either name in use makes a duplicate. */
    test_pkcs11_reset();
    ExpectIntNE(test_pkcs11_add_token_key("old", 0x41), 0);
    test_pkcs11_name_key(&key, 0x41, "new");
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &key, 1),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    test_pkcs11_name_key(&key, 0x42, "old");
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &key, 1),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);

    /* A session key with the name makes a duplicate too. */
    test_pkcs11_reset();
    test_pkcs11_name_key(&key, 0x43, "sess");
    ExpectIntEQ(wc_Pkcs11StoreKey(&token, PKCS11_KEY_TYPE_EC, 0, &key), 0);
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &key, 1),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 0);

#ifdef WC_PKCS11_FIND_WITH_ID_ONLY
    /* With lookups by id only, an RSA key's id blocks an ECC key. */
    test_pkcs11_reset();
    ExpectIntEQ(test_pkcs11_store_create(0, rsa, 4, &rsaObj), CKR_OK);
    ExpectIntEQ(test_pkcs11_store_create(0, rsaPub, 4, &rsaPubObj), CKR_OK);
    ExpectIntEQ(test_pkcs11_store_create(0, aes, 4, &aesObj), CKR_OK);
    test_pkcs11_name_key(&key, 0x71, "");
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &key, 1),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    /* Deleting the id-only ECC key removes both RSA keys and keeps the AES
     * key with its id, which then does not block the ECC key. */
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_EC, &key), 0);
    ExpectNull(test_pkcs11_obj(rsaObj));
    ExpectNull(test_pkcs11_obj(rsaPubObj));
    ExpectNotNull(test_pkcs11_obj(aesObj));
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &key, 1),
        0);

    /* An RSA key with the id that fails to be destroyed fails the delete
     * after the ECC key is removed. */
    test_pkcs11_reset();
    ExpectIntEQ(test_pkcs11_store_create(0, rsa, 4, &rsaObj), CKR_OK);
    ExpectIntNE(ecObj = test_pkcs11_add_token_key("", 0x71), 0);
    test_pkcs11_fail_destroy_at = 2;
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_EC, &key),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectNull(test_pkcs11_obj((CK_OBJECT_HANDLE)ecObj));
    ExpectNotNull(test_pkcs11_obj(rsaObj));
#endif

    /* A certificate with the key's id does not block the key. */
    test_pkcs11_reset();
    ExpectIntEQ(test_pkcs11_store_create(0, cert, 3, &certObj), CKR_OK);
    test_pkcs11_name_key(&key, 0x61, "");
    ExpectIntEQ(wc_Pkcs11StoreKey_ex(&token, PKCS11_KEY_TYPE_EC, 0, &key, 1),
        0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 3);

    /* A delete only removes keys with both the id and the label. */
    test_pkcs11_reset();
    ExpectIntNE(test_pkcs11_add_token_key("shared", 0x51), 0);
    ExpectIntNE(other = test_pkcs11_add_token_key("shared", 0x52), 0);
    test_pkcs11_name_key(&key, 0x51, "shared");
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_EC, &key), 0);
    ExpectIntEQ(test_pkcs11_count(CK_TRUE), 1);
    ExpectNotNull(test_pkcs11_obj((CK_OBJECT_HANDLE)other));

    /* A key without a name is rejected before its session key is touched. */
    ExpectIntEQ(test_pkcs11_store_create(0, sess, 2, &sessObj), CKR_OK);
    noName.devCtx = (void*)(wc_ptr_t)sessObj;
    ExpectIntEQ(wc_Pkcs11DeleteKey(&token, PKCS11_KEY_TYPE_EC, &noName),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectPtrEq(noName.devCtx, (void*)(wc_ptr_t)sessObj);
    ExpectNotNull(test_pkcs11_obj(sessObj));
    noName.devCtx = NULL;

    wc_ecc_free(&key);
    wc_ecc_free(&noName);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

#endif /* TEST_PKCS11_ECDSA */

#ifdef TEST_PKCS11_AES_CTR
/* Same layout as CK_AES_CTR_PARAMS in wc_pkcs11.c. */
typedef struct TestPkcs11CtrParams {
    CK_ULONG ulCounterBits;
    CK_BYTE  cb[WC_AES_BLOCK_SIZE];
} TestPkcs11CtrParams;

static const byte test_pkcs11_ctr_key[16] = {
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
};
static byte test_pkcs11_ctr_cb[WC_AES_BLOCK_SIZE];
static int  test_pkcs11_ctr_inits = 0;
static int  test_pkcs11_ctr_encrypts = 0;
static int  test_pkcs11_ctr_fail_at = 0;
static int  test_pkcs11_ctr_no_mech = 0;

static CK_RV test_pkcs11_ctr_mech_info(CK_SLOT_ID slotId,
    CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info)
{
    (void)slotId;

    if (type != CKM_AES_CTR || info == NULL || test_pkcs11_ctr_no_mech)
        return CKR_MECHANISM_INVALID;

    XMEMSET(info, 0, sizeof(*info));
    info->flags = CKF_ENCRYPT;
    return CKR_OK;
}

static CK_RV test_pkcs11_ctr_encrypt_init(CK_SESSION_HANDLE session,
    CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE key)
{
    TestPkcs11CtrParams* params;

    (void)session;
    (void)key;

    if (mech == NULL || mech->mechanism != CKM_AES_CTR ||
            mech->pParameter == NULL ||
            mech->ulParameterLen != sizeof(TestPkcs11CtrParams))
        return CKR_MECHANISM_INVALID;

    params = (TestPkcs11CtrParams*)mech->pParameter;
    if (params->ulCounterBits != WC_AES_BLOCK_SIZE * 8)
        return CKR_MECHANISM_INVALID;

    XMEMCPY(test_pkcs11_ctr_cb, params->cb, WC_AES_BLOCK_SIZE);
    test_pkcs11_ctr_inits++;
    return CKR_OK;
}

/* Single-part AES-CTR from the counter given to the last C_EncryptInit.
 * Like wolfPKCS11, a 128-bit counter is not allowed to wrap. */
static CK_RV test_pkcs11_ctr_encrypt(CK_SESSION_HANDLE session,
    CK_BYTE_PTR in, CK_ULONG inLen, CK_BYTE_PTR out, CK_ULONG_PTR outLen)
{
    static const byte zeros[WC_AES_BLOCK_SIZE] = { 0 };
    CK_RV rv = CKR_OK;
    Aes   aes;

    (void)session;

    test_pkcs11_ctr_encrypts++;
    if (test_pkcs11_ctr_encrypts == test_pkcs11_ctr_fail_at)
        return TEST_CKR_GENERAL_ERROR;
    if (in == NULL || out == NULL || outLen == NULL || *outLen < inLen)
        return TEST_CKR_GENERAL_ERROR;

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0)
        return TEST_CKR_GENERAL_ERROR;
    if (wc_AesSetKey(&aes, test_pkcs11_ctr_key, sizeof(test_pkcs11_ctr_key),
            test_pkcs11_ctr_cb, AES_ENCRYPTION) != 0) {
        rv = TEST_CKR_GENERAL_ERROR;
    }
    if (rv == CKR_OK &&
            wc_AesCtrEncrypt(&aes, out, in, (word32)inLen) != 0) {
        rv = TEST_CKR_GENERAL_ERROR;
    }
    /* The next counter is below the start, and not zero, only after a wrap. */
    if (rv == CKR_OK &&
            XMEMCMP(aes.reg, test_pkcs11_ctr_cb, WC_AES_BLOCK_SIZE) < 0 &&
            XMEMCMP(aes.reg, zeros, WC_AES_BLOCK_SIZE) != 0) {
        rv = TEST_CKR_DATA_LEN_RANGE;
    }
    wc_AesFree(&aes);

    if (rv == CKR_OK)
        *outLen = inLen;
    return rv;
}

/* Encrypt in from the start of iv, in calls of the given sizes. */
static int test_pkcs11_ctr_split(Aes* aes, const byte* iv, const byte* in,
    byte* out, const word32* parts, int cnt)
{
    int    ret;
    int    i;
    word32 off = 0;

    ret = wc_AesSetIV(aes, iv);
    for (i = 0; ret == 0 && i < cnt; i++) {
        ret = wc_AesCtrEncrypt(aes, out + off, in + off, parts[i]);
        off += parts[i];
    }
    return ret;
}
#endif /* TEST_PKCS11_AES_CTR */

int test_wc_Pkcs11_AesCtrStream(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_AES_CTR
    static const word32 split1[] = { 64 };
    static const word32 split2[] = { 32, 32 };
    static const word32 split3[] = { 16, 16, 16, 16 };
    static const word32 split4[] = { 10, 22, 32 };
    static const word32 split5[] = { 10, 10, 3, 41 };
    static const word32 split6[] = { 3, 13, 48 };
    static const word32* splits[] = {
        split1, split2, split3, split4, split5, split6
    };
    static const int splitCnt[] = { 1, 2, 4, 3, 4, 3 };
    byte iv[WC_AES_BLOCK_SIZE];
    byte wrapIv[WC_AES_BLOCK_SIZE];
    byte reg[WC_AES_BLOCK_SIZE];
    byte tmp[WC_AES_BLOCK_SIZE];
    byte plain[64];
    byte ref[64];
    byte out[64];
    byte zeros[64];
    word32 left = 0;
    int inits = 0;
    int i;
    int j;
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    Aes sw;
    Aes dev;

    for (i = 0; i < (int)sizeof(plain); i++)
        plain[i] = (byte)i;
    for (i = 0; i < WC_AES_BLOCK_SIZE; i++)
        iv[i] = (byte)(0xf0 + i);
    XMEMSET(zeros, 0, sizeof(zeros));

    XMEMSET(&sw, 0, sizeof(sw));
    XMEMSET(&dev, 0, sizeof(dev));
    XMEMSET(&token, 0, sizeof(token));
    XMEMSET(&func, 0, sizeof(func));
    func.C_GetMechanismInfo = test_pkcs11_ctr_mech_info;
    func.C_CreateObject = test_pkcs11_create_object;
    func.C_DestroyObject = test_pkcs11_destroy_object;
    func.C_EncryptInit = test_pkcs11_ctr_encrypt_init;
    func.C_Encrypt = test_pkcs11_ctr_encrypt;
    token.func = &func;
    token.slotId = 1;
    token.handle = 1;
    token.version = WC_PCKS11VERSION_2_40;
    test_pkcs11_ctr_inits = 0;
    test_pkcs11_ctr_encrypts = 0;
    test_pkcs11_ctr_fail_at = 0;
    test_pkcs11_ctr_no_mech = 0;
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_PKCS11_DEVID,
        wc_Pkcs11_CryptoDevCb, &token), 0);

    ExpectIntEQ(wc_AesInit(&sw, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&sw, test_pkcs11_ctr_key,
        sizeof(test_pkcs11_ctr_key), iv, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&sw, ref, plain, sizeof(plain)), 0);

    ExpectIntEQ(wc_AesInit(&dev, NULL, TEST_PKCS11_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&dev, test_pkcs11_ctr_key,
        sizeof(test_pkcs11_ctr_key), iv, AES_ENCRYPTION), 0);

    /* Any split of the stream gives the software one-shot output. */
    for (i = 0; i < (int)(sizeof(splitCnt) / sizeof(splitCnt[0])); i++) {
        XMEMSET(out, 0, sizeof(out));
        ExpectIntEQ(test_pkcs11_ctr_split(&dev, iv, plain, out, splits[i],
            splitCnt[i]), 0);
        ExpectBufEQ(out, ref, sizeof(ref));
    }

    /* Setting the IV drops the unused keystream of the last call. */
    ExpectIntEQ(wc_AesCtrEncrypt(&dev, out, plain, 10), 0);
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(test_pkcs11_ctr_split(&dev, iv, plain, out, split1, 1), 0);
    ExpectBufEQ(out, ref, sizeof(ref));

    /* A call served from the unused keystream does not use the token. */
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesSetIV(&dev, iv), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&dev, out, plain, 10), 0);
    inits = test_pkcs11_ctr_inits;
    ExpectIntEQ(wc_AesCtrEncrypt(&dev, out + 10, plain + 10, 3), 0);
    ExpectIntEQ(test_pkcs11_ctr_inits, inits);
    ExpectIntEQ(wc_AesCtrEncrypt(&dev, out + 13, plain + 13, 51), 0);
    ExpectBufEQ(out, ref, sizeof(ref));

    /* A failed call after leftover keystream wipes the output and keeps the
     * state. i = 1: the whole-block call fails, i = 2: the tail call fails. */
    for (i = 1; i <= 2; i++) {
        XMEMSET(out, 0, sizeof(out));
        ExpectIntEQ(wc_AesSetIV(&dev, iv), 0);
        ExpectIntEQ(wc_AesCtrEncrypt(&dev, out, plain, 10), 0);
        XMEMCPY(reg, dev.reg, sizeof(reg));
        XMEMCPY(tmp, dev.tmp, sizeof(tmp));
        left = dev.left;
        XMEMSET(out + 10, 0xa5, 26);
        test_pkcs11_ctr_fail_at = test_pkcs11_ctr_encrypts + i;
        ExpectIntEQ(wc_AesCtrEncrypt(&dev, out + 10, plain + 10, 26),
            WC_NO_ERR_TRACE(WC_HW_E));
        test_pkcs11_ctr_fail_at = 0;
        ExpectBufEQ(dev.reg, reg, sizeof(reg));
        ExpectBufEQ(dev.tmp, tmp, sizeof(tmp));
        ExpectIntEQ(dev.left, left);
        ExpectBufEQ(out + 10, zeros, 26);
        ExpectIntEQ(wc_AesCtrEncrypt(&dev, out + 10, plain + 10, 54), 0);
        ExpectBufEQ(out, ref, sizeof(ref));
    }

    /* Software fallback in place continues the stream from the token. */
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesSetIV(&dev, iv), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&dev, out, plain, 10), 0);
    XMEMCPY(out + 10, plain + 10, sizeof(out) - 10);
    test_pkcs11_ctr_no_mech = 1;
    ExpectIntEQ(wc_AesCtrEncrypt(&dev, out + 10, out + 10, 54), 0);
    test_pkcs11_ctr_no_mech = 0;
    ExpectBufEQ(out, ref, sizeof(ref));

    /* The counter wraps from all ones to zero as in software, also when the
     * wrap falls inside one call. */
    for (j = 0; j < 2; j++) {
        XMEMSET(wrapIv, 0xff, sizeof(wrapIv));
        wrapIv[WC_AES_BLOCK_SIZE - 1] = (byte)(0xfe + j);
        ExpectIntEQ(wc_AesSetIV(&sw, wrapIv), 0);
        ExpectIntEQ(wc_AesCtrEncrypt(&sw, ref, plain, sizeof(plain)), 0);
        for (i = 0; i < (int)(sizeof(splitCnt) / sizeof(splitCnt[0])); i++) {
            XMEMSET(out, 0, sizeof(out));
            ExpectIntEQ(test_pkcs11_ctr_split(&dev, wrapIv, plain, out,
                splits[i], splitCnt[i]), 0);
            ExpectBufEQ(out, ref, sizeof(ref));
        }
    }

    wc_AesFree(&dev);
    wc_AesFree(&sw);
    wc_CryptoCb_UnRegisterDevice(TEST_PKCS11_DEVID);
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_PKCS11_AES_CBC

#define TEST_PKCS11_AES_DEVID 0x7033

/* Mock token: key captured from C_CreateObject, IV from C_*Init, and the
 * operation performed with software AES-CBC in one shot - as a real token
 * does for C_Encrypt/C_Decrypt. */
static byte   test_pkcs11_aes_key[AES_256_KEY_SIZE];
static word32 test_pkcs11_aes_keySz = 0;
static byte   test_pkcs11_aes_iv[WC_AES_BLOCK_SIZE];
/* Error injection: C_Encrypt/C_Decrypt report one block less output. */
static int    test_pkcs11_aes_short_out = 0;
/* Error injection: C_Encrypt/C_Decrypt write the output then fail. */
static int    test_pkcs11_aes_fail = 0;
/* Token reports CKM_AES_CBC as unsupported: wolfCrypt uses software. */
static int    test_pkcs11_aes_no_mech = 0;

static CK_RV test_pkcs11_aes_mech_info(CK_SLOT_ID slotId,
    CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info)
{
    (void)slotId;

    if (type != CKM_AES_CBC || info == NULL || test_pkcs11_aes_no_mech)
        return CKR_MECHANISM_INVALID;

    XMEMSET(info, 0, sizeof(*info));
    info->ulMinKeySize = AES_128_KEY_SIZE;
    info->ulMaxKeySize = AES_256_KEY_SIZE;
    info->flags = CKF_ENCRYPT | CKF_DECRYPT;
    return CKR_OK;
}

static CK_RV test_pkcs11_aes_create_object(CK_SESSION_HANDLE session,
    CK_ATTRIBUTE_PTR template, CK_ULONG count, CK_OBJECT_HANDLE_PTR object)
{
    CK_ULONG i;

    (void)session;

    if (template == NULL || object == NULL)
        return CKR_MECHANISM_INVALID;

    for (i = 0; i < count; i++) {
        if (template[i].type == CKA_VALUE) {
            if (template[i].ulValueLen > sizeof(test_pkcs11_aes_key))
                return CKR_MECHANISM_INVALID;
            XMEMCPY(test_pkcs11_aes_key, template[i].pValue,
                template[i].ulValueLen);
            test_pkcs11_aes_keySz = (word32)template[i].ulValueLen;
        }
    }

    *object = 1;
    return CKR_OK;
}

static CK_RV test_pkcs11_aes_op_init(CK_SESSION_HANDLE session,
    CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key)
{
    (void)session;
    (void)key;

    if (mechanism == NULL || mechanism->mechanism != CKM_AES_CBC ||
            mechanism->pParameter == NULL ||
            mechanism->ulParameterLen != WC_AES_BLOCK_SIZE) {
        return CKR_MECHANISM_INVALID;
    }
    XMEMCPY(test_pkcs11_aes_iv, mechanism->pParameter, WC_AES_BLOCK_SIZE);
    return CKR_OK;
}

static CK_RV test_pkcs11_aes_op(int enc, CK_BYTE_PTR in, CK_ULONG inLen,
    CK_BYTE_PTR out, CK_ULONG_PTR outLen)
{
    Aes aes;
    int ret;

    if (in == NULL || out == NULL || outLen == NULL || *outLen < inLen)
        return CKR_MECHANISM_INVALID;

    if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0)
        return CKR_MECHANISM_INVALID;
    ret = wc_AesSetKey(&aes, test_pkcs11_aes_key, test_pkcs11_aes_keySz,
        test_pkcs11_aes_iv, enc ? AES_ENCRYPTION : AES_DECRYPTION);
    if (ret == 0) {
        if (enc)
            ret = wc_AesCbcEncrypt(&aes, out, in, (word32)inLen);
        else
            ret = wc_AesCbcDecrypt(&aes, out, in, (word32)inLen);
    }
    wc_AesFree(&aes);
    if (ret != 0)
        return CKR_MECHANISM_INVALID;

    *outLen = inLen;
    return CKR_OK;
}

static CK_RV test_pkcs11_aes_encrypt(CK_SESSION_HANDLE session,
    CK_BYTE_PTR in, CK_ULONG inLen, CK_BYTE_PTR out, CK_ULONG_PTR outLen)
{
    CK_RV rv;

    (void)session;
    rv = test_pkcs11_aes_op(1, in, inLen, out, outLen);
    if (rv == CKR_OK && test_pkcs11_aes_short_out)
        *outLen -= WC_AES_BLOCK_SIZE;
    if (rv == CKR_OK && test_pkcs11_aes_fail)
        rv = CKR_MECHANISM_INVALID;
    return rv;
}

static CK_RV test_pkcs11_aes_decrypt(CK_SESSION_HANDLE session,
    CK_BYTE_PTR in, CK_ULONG inLen, CK_BYTE_PTR out, CK_ULONG_PTR outLen)
{
    CK_RV rv;

    (void)session;
    rv = test_pkcs11_aes_op(0, in, inLen, out, outLen);
    if (rv == CKR_OK && test_pkcs11_aes_short_out)
        *outLen -= WC_AES_BLOCK_SIZE;
    if (rv == CKR_OK && test_pkcs11_aes_fail)
        rv = CKR_MECHANISM_INVALID;
    return rv;
}
#endif /* TEST_PKCS11_AES_CBC */

/* AES-CBC through PKCS#11 must chain the IV across calls on the same Aes
 * object, as the software implementation does: encrypting/decrypting a
 * message in pieces must give the same result as doing it in one call. */
int test_wc_Pkcs11_AesCbcChain(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_AES_CBC
    static const byte key[AES_128_KEY_SIZE] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    static const byte iv[WC_AES_BLOCK_SIZE] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    /* Four blocks, processed as two calls of two blocks each. */
    byte msg[4 * WC_AES_BLOCK_SIZE];
    byte refCt[sizeof(msg)];
    byte ct[sizeof(msg)];
    byte pt[sizeof(msg)];
    byte zero[sizeof(msg)];
    const word32 half = sizeof(msg) / 2;
    Pkcs11Token token;
    CK_FUNCTION_LIST func;
    Aes sw;
    Aes hw;
    word32 i;

    for (i = 0; i < (word32)sizeof(msg); i++)
        msg[i] = (byte)i;

    XMEMSET(&token, 0, sizeof(token));
    XMEMSET(&func, 0, sizeof(func));
    func.C_GetMechanismInfo = test_pkcs11_aes_mech_info;
    func.C_CreateObject = test_pkcs11_aes_create_object;
    func.C_DestroyObject = test_pkcs11_destroy_object;
    func.C_EncryptInit = test_pkcs11_aes_op_init;
    func.C_Encrypt = test_pkcs11_aes_encrypt;
    func.C_DecryptInit = test_pkcs11_aes_op_init;
    func.C_Decrypt = test_pkcs11_aes_decrypt;
    token.func = &func;
    token.slotId = 1;
    token.handle = 1;
    token.version = WC_PCKS11VERSION_2_40;
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_PKCS11_AES_DEVID,
        wc_Pkcs11_CryptoDevCb, &token), 0);

    /* Reference: software, one shot. */
    XMEMSET(&sw, 0, sizeof(sw));
    ExpectIntEQ(wc_AesInit(&sw, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&sw, key, sizeof(key), iv, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCbcEncrypt(&sw, refCt, msg, sizeof(msg)), 0);
    wc_AesFree(&sw);

    /* PKCS#11, one shot: sanity check of the mock. */
    XMEMSET(ct, 0, sizeof(ct));
    XMEMSET(&hw, 0, sizeof(hw));
    ExpectIntEQ(wc_AesInit(&hw, NULL, TEST_PKCS11_AES_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&hw, key, sizeof(key), iv, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCbcEncrypt(&hw, ct, msg, sizeof(msg)), 0);
    ExpectBufEQ(ct, refCt, sizeof(refCt));
    wc_AesFree(&hw);

    /* PKCS#11 encrypt in two calls: the second call must use the last
     * ciphertext block of the first as its IV. */
    XMEMSET(ct, 0, sizeof(ct));
    XMEMSET(&hw, 0, sizeof(hw));
    ExpectIntEQ(wc_AesInit(&hw, NULL, TEST_PKCS11_AES_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&hw, key, sizeof(key), iv, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCbcEncrypt(&hw, ct, msg, half), 0);
    ExpectIntEQ(wc_AesCbcEncrypt(&hw, ct + half, msg + half, half), 0);
    ExpectBufEQ(ct, refCt, half);
    ExpectBufEQ(ct + half, refCt + half, half);
    wc_AesFree(&hw);

    /* PKCS#11 decrypt in two calls. */
    XMEMSET(pt, 0, sizeof(pt));
    XMEMSET(&hw, 0, sizeof(hw));
    ExpectIntEQ(wc_AesInit(&hw, NULL, TEST_PKCS11_AES_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&hw, key, sizeof(key), iv, AES_DECRYPTION), 0);
    ExpectIntEQ(wc_AesCbcDecrypt(&hw, pt, refCt, half), 0);
    ExpectIntEQ(wc_AesCbcDecrypt(&hw, pt + half, refCt + half, half), 0);
    ExpectBufEQ(pt, msg, half);
    ExpectBufEQ(pt + half, msg + half, half);
    wc_AesFree(&hw);

    /* PKCS#11 decrypt in two calls, in place: the chained IV is the last
     * ciphertext block, which the first call overwrites. */
    XMEMCPY(pt, refCt, sizeof(pt));
    XMEMSET(&hw, 0, sizeof(hw));
    ExpectIntEQ(wc_AesInit(&hw, NULL, TEST_PKCS11_AES_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&hw, key, sizeof(key), iv, AES_DECRYPTION), 0);
    ExpectIntEQ(wc_AesCbcDecrypt(&hw, pt, pt, half), 0);
    ExpectIntEQ(wc_AesCbcDecrypt(&hw, pt + half, pt + half, half), 0);
    ExpectBufEQ(pt, msg, half);
    ExpectBufEQ(pt + half, msg + half, half);
    wc_AesFree(&hw);

    /* Partial-block encrypt is rejected. */
    XMEMSET(&hw, 0, sizeof(hw));
    ExpectIntEQ(wc_AesInit(&hw, NULL, TEST_PKCS11_AES_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&hw, key, sizeof(key), iv, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCbcEncrypt(&hw, ct, msg, WC_AES_BLOCK_SIZE + 5),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));
    wc_AesFree(&hw);

    /* Token returning a short output length is a failure: the output is
     * wiped and the IV is left unchanged. */
    XMEMSET(zero, 0, sizeof(zero));
    test_pkcs11_aes_short_out = 1;
    XMEMSET(&hw, 0, sizeof(hw));
    ExpectIntEQ(wc_AesInit(&hw, NULL, TEST_PKCS11_AES_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&hw, key, sizeof(key), iv, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCbcEncrypt(&hw, ct, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectBufEQ(ct, zero, sizeof(ct));
    ExpectBufEQ((byte*)hw.reg, iv, WC_AES_BLOCK_SIZE);
    wc_AesFree(&hw);

    XMEMSET(&hw, 0, sizeof(hw));
    ExpectIntEQ(wc_AesInit(&hw, NULL, TEST_PKCS11_AES_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&hw, key, sizeof(key), iv, AES_DECRYPTION), 0);
    ExpectIntEQ(wc_AesCbcDecrypt(&hw, pt, refCt, sizeof(refCt)),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectBufEQ(pt, zero, sizeof(pt));
    ExpectBufEQ((byte*)hw.reg, iv, WC_AES_BLOCK_SIZE);
    wc_AesFree(&hw);
    test_pkcs11_aes_short_out = 0;

    /* Token failing after writing output: the output is wiped and the IV is
     * left unchanged. */
    test_pkcs11_aes_fail = 1;
    XMEMSET(&hw, 0, sizeof(hw));
    ExpectIntEQ(wc_AesInit(&hw, NULL, TEST_PKCS11_AES_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&hw, key, sizeof(key), iv, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCbcEncrypt(&hw, ct, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectBufEQ(ct, zero, sizeof(ct));
    ExpectBufEQ((byte*)hw.reg, iv, WC_AES_BLOCK_SIZE);
    wc_AesFree(&hw);

    XMEMSET(&hw, 0, sizeof(hw));
    ExpectIntEQ(wc_AesInit(&hw, NULL, TEST_PKCS11_AES_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&hw, key, sizeof(key), iv, AES_DECRYPTION), 0);
    ExpectIntEQ(wc_AesCbcDecrypt(&hw, pt, refCt, sizeof(refCt)),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectBufEQ(pt, zero, sizeof(pt));
    ExpectBufEQ((byte*)hw.reg, iv, WC_AES_BLOCK_SIZE);
    wc_AesFree(&hw);
    test_pkcs11_aes_fail = 0;

    /* First half through the token, second half with the token reporting
     * CKM_AES_CBC unsupported: software fallback continues the chain from
     * the IV the token call left in aes->reg. */
    XMEMSET(ct, 0, sizeof(ct));
    XMEMSET(&hw, 0, sizeof(hw));
    ExpectIntEQ(wc_AesInit(&hw, NULL, TEST_PKCS11_AES_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&hw, key, sizeof(key), iv, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCbcEncrypt(&hw, ct, msg, half), 0);
    test_pkcs11_aes_no_mech = 1;
    ExpectIntEQ(wc_AesCbcEncrypt(&hw, ct + half, msg + half, half), 0);
    test_pkcs11_aes_no_mech = 0;
    ExpectBufEQ(ct, refCt, sizeof(refCt));
    wc_AesFree(&hw);

    /* Same for decrypt, in place. */
    XMEMCPY(pt, refCt, sizeof(pt));
    XMEMSET(&hw, 0, sizeof(hw));
    ExpectIntEQ(wc_AesInit(&hw, NULL, TEST_PKCS11_AES_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&hw, key, sizeof(key), iv, AES_DECRYPTION), 0);
    ExpectIntEQ(wc_AesCbcDecrypt(&hw, pt, pt, half), 0);
    test_pkcs11_aes_no_mech = 1;
    ExpectIntEQ(wc_AesCbcDecrypt(&hw, pt + half, pt + half, half), 0);
    test_pkcs11_aes_no_mech = 0;
    ExpectBufEQ(pt, msg, sizeof(msg));
    wc_AesFree(&hw);

    wc_CryptoCb_UnRegisterDevice(TEST_PKCS11_AES_DEVID);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_PKCS11) && !defined(WC_NO_RNG) && \
    defined(WOLFSSL_HAVE_LMS) && !defined(NO_PKCS11_LMS) && \
    !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
    !defined(WOLFSSL_NO_LMS_SHA256_256) && \
    !defined(WOLF_CRYPTO_CB_ONLY_LMS) && defined(WOLF_PRIVATE_KEY_ID) && \
    (!defined(WOLFSSL_LMS_MAX_HEIGHT) || (WOLFSSL_LMS_MAX_HEIGHT >= 5))
#define TEST_PKCS11_LMS

#include <wolfssl/wolfcrypt/wc_lms.h>

#define TEST_CKR_LMS_FAILED        ((CK_RV)0x00000006UL)
#define TEST_CKR_LMS_DEVICE_ERROR  ((CK_RV)0x00000030UL)
#define TEST_PKCS11_LMS_DEVID  0x7033
#define TEST_PKCS11_LMS_PUB    1
#define TEST_PKCS11_LMS_PRIV   2
#define TEST_PKCS11_LMS_SESS   3

/* The token signs and verifies with software LMS keys. */
static LmsKey   test_pkcs11_lms_signer;
static LmsKey   test_pkcs11_lms_verifier;
#ifdef WOLFSSL_WC_LMS_SERIALIZE_STATE
    #define TEST_PKCS11_LMS_STATE_LEN  (64 * 1024 + HSS_MAX_PRIVATE_KEY_LEN)
#else
    #define TEST_PKCS11_LMS_STATE_LEN  HSS_MAX_PRIVATE_KEY_LEN
#endif
/* State of the token's key, and of a software key with the context set. */
static byte     test_pkcs11_lms_state[TEST_PKCS11_LMS_STATE_LEN];
static byte     test_pkcs11_lms_sw_state[TEST_PKCS11_LMS_STATE_LEN];
static byte     test_pkcs11_lms_pub[HSS_MAX_PUBLIC_KEY_LEN];
static word32   test_pkcs11_lms_pub_len = 0;
static word32   test_pkcs11_lms_pub_ret_len = 0;
static int      test_pkcs11_lms_pub_short = 0;
static CK_RV    test_pkcs11_lms_pub_rv = CKR_OK;
static int      test_pkcs11_lms_keygens = 0;
static int      test_pkcs11_lms_signs = 0;
static int      test_pkcs11_lms_verifies = 0;
static int      test_pkcs11_lms_creates = 0;
static int      test_pkcs11_lms_destroyed[4];
static CK_RV    test_pkcs11_lms_sign_rv = CKR_OK;
static CK_RV    test_pkcs11_lms_sign_init_rv = CKR_OK;
static CK_RV    test_pkcs11_lms_keygen_rv = CKR_OK;
static CK_RV    test_pkcs11_lms_create_rv = CKR_OK;
static int      test_pkcs11_lms_sig_short = 0;
static CK_RV    test_pkcs11_lms_remaining_rv = CKR_OK;
static CK_RV    test_pkcs11_lms_verify_init_rv = CKR_OK;
static CK_RV    test_pkcs11_lms_verify_rv = CKR_OK;
static CK_FLAGS test_pkcs11_lms_hss_flags = CKF_SIGN | CKF_VERIFY;
static CK_FLAGS test_pkcs11_lms_kpg_flags = CKF_GENERATE_KEY_PAIR;
static CK_RV    test_pkcs11_lms_params_rv = CKR_OK;
static CK_ULONG test_pkcs11_lms_types_short = 0;
static CK_RV    test_pkcs11_lms_find_rv = CKR_OK;
/* Parameters of the token's key pair. */
static CK_ULONG test_pkcs11_lms_levels = 0;
static CK_ULONG test_pkcs11_lms_type = 0;
static CK_ULONG test_pkcs11_lms_ots_type = 0;
/* 1: the key pair exists, 2: only an HSS session object has the name. */
static int      test_pkcs11_lms_exists = 0;
static int      test_pkcs11_lms_find_dup = 0;
static CK_ULONG test_pkcs11_lms_remaining = 32;
static CK_OBJECT_CLASS  test_pkcs11_lms_find_class = 0;
static int      test_pkcs11_lms_find_all = 0;
static CK_OBJECT_HANDLE test_pkcs11_lms_verify_key = 0;
/* Attributes seen in the last C_GenerateKeyPair. */
static CK_BBOOL test_pkcs11_lms_priv_token = CK_FALSE;
static CK_BBOOL test_pkcs11_lms_priv_extractable = CK_TRUE;
static CK_BBOOL test_pkcs11_lms_priv_copyable = CK_TRUE;
static CK_BBOOL test_pkcs11_lms_pub_token = CK_FALSE;
static CK_BBOOL test_pkcs11_lms_pub_private = CK_TRUE;
static int      test_pkcs11_lms_priv_id = 0;
static int      test_pkcs11_lms_priv_named = 0;
static int      test_pkcs11_lms_pub_id = 0;

static int      test_pkcs11_lms_opens = 0;
static CK_STATE test_pkcs11_lms_session_state = CKS_RW_USER_FUNCTIONS;

static const byte test_pkcs11_lms_id[] = { 0x4c, 0x4d, 0x53 };
static const char test_pkcs11_lms_label[] = "lms-label";

#if defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY) && \
    !defined(WOLF_CRYPTO_CB_ONLY_XMSS) && defined(WC_XMSS_SHA256) && \
    (WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 256) && \
    (WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 256) && \
    (WOLFSSL_XMSS_MIN_HEIGHT <= 10) && (WOLFSSL_XMSS_MAX_HEIGHT >= 10)
#define TEST_PKCS11_LMS_XMSS

#include <wolfssl/wolfcrypt/wc_xmss.h>

static enum wc_XmssRc test_pkcs11_xmss_write(const byte* priv, word32 privSz,
    void* ctx)
{
    XMEMCPY(ctx, priv, privSz);
    return WC_XMSS_RC_SAVED_TO_NV_MEMORY;
}

static enum wc_XmssRc test_pkcs11_xmss_read(byte* priv, word32 privSz,
    void* ctx)
{
    XMEMCPY(priv, ctx, privSz);
    return WC_XMSS_RC_READ_TO_MEMORY;
}
#endif

static CK_RV test_pkcs11_lms_open_fail(CK_SLOT_ID slotId, CK_FLAGS flags,
    CK_VOID_PTR app, CK_NOTIFY notify, CK_SESSION_HANDLE_PTR session)
{
    (void)slotId;
    (void)flags;
    (void)app;
    (void)notify;
    (void)session;

    test_pkcs11_lms_opens++;
    return TEST_CKR_LMS_DEVICE_ERROR;
}

static int test_pkcs11_lms_write(const byte* priv, word32 privSz, void* ctx)
{
    byte* state = (ctx != NULL) ? (byte*)ctx : test_pkcs11_lms_state;

    if (privSz > TEST_PKCS11_LMS_STATE_LEN)
        return WC_LMS_RC_WRITE_FAIL;
    XMEMCPY(state, priv, privSz);
    return WC_LMS_RC_SAVED_TO_NV_MEMORY;
}

static int test_pkcs11_lms_read(byte* priv, word32 privSz, void* ctx)
{
    byte* state = (ctx != NULL) ? (byte*)ctx : test_pkcs11_lms_state;

    if (privSz > TEST_PKCS11_LMS_STATE_LEN)
        return WC_LMS_RC_READ_FAIL;
    XMEMCPY(priv, state, privSz);
    return WC_LMS_RC_READ_TO_MEMORY;
}

static CK_ATTRIBUTE_PTR test_pkcs11_lms_attr(CK_ATTRIBUTE_PTR tmpl,
    CK_ULONG cnt, CK_ATTRIBUTE_TYPE type)
{
    CK_ULONG i;

    for (i = 0; i < cnt; i++) {
        if (tmpl[i].type == type)
            return &tmpl[i];
    }
    return NULL;
}

static CK_BBOOL test_pkcs11_lms_bool(CK_ATTRIBUTE_PTR tmpl, CK_ULONG cnt,
    CK_ATTRIBUTE_TYPE type, CK_BBOOL def)
{
    CK_ATTRIBUTE_PTR attr = test_pkcs11_lms_attr(tmpl, cnt, type);

    if (attr == NULL || attr->ulValueLen != sizeof(CK_BBOOL))
        return def;
    return *(CK_BBOOL*)attr->pValue;
}

static int test_pkcs11_lms_has_id(CK_ATTRIBUTE_PTR tmpl, CK_ULONG cnt)
{
    CK_ATTRIBUTE_PTR attr = test_pkcs11_lms_attr(tmpl, cnt, CKA_ID);

    return attr != NULL && attr->ulValueLen == sizeof(test_pkcs11_lms_id) &&
        XMEMCMP(attr->pValue, test_pkcs11_lms_id,
                sizeof(test_pkcs11_lms_id)) == 0;
}

static int test_pkcs11_lms_named(CK_ATTRIBUTE_PTR tmpl, CK_ULONG cnt)
{
    CK_ATTRIBUTE_PTR attr = test_pkcs11_lms_attr(tmpl, cnt, CKA_LABEL);

    if (attr != NULL && attr->ulValueLen == XSTRLEN(test_pkcs11_lms_label) &&
            XMEMCMP(attr->pValue, test_pkcs11_lms_label,
                    attr->ulValueLen) == 0)
        return 1;
    return test_pkcs11_lms_has_id(tmpl, cnt);
}

static CK_RV test_pkcs11_lms_mech_info(CK_SLOT_ID slotId,
    CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR info)
{
    (void)slotId;

    XMEMSET(info, 0, sizeof(*info));
    if (type == CKM_HSS_KEY_PAIR_GEN)
        info->flags = test_pkcs11_lms_kpg_flags;
    else if (type == CKM_HSS)
        info->flags = test_pkcs11_lms_hss_flags;
    else
        return CKR_MECHANISM_INVALID;
    return CKR_OK;
}

/* Generates a software key from the HSS attributes of the private template. */
static CK_RV test_pkcs11_lms_keygen(CK_SESSION_HANDLE session,
    CK_MECHANISM_PTR mech, CK_ATTRIBUTE_PTR pubTmpl, CK_ULONG pubCnt,
    CK_ATTRIBUTE_PTR privTmpl, CK_ULONG privCnt, CK_OBJECT_HANDLE_PTR pub,
    CK_OBJECT_HANDLE_PTR priv)
{
    CK_ATTRIBUTE_PTR levels;
    CK_ATTRIBUTE_PTR lmsType;
    CK_ATTRIBUTE_PTR lmotsType;
    CK_ULONG lms;
    CK_ULONG lmots;
    CK_ULONG lv;
    CK_ULONG i;
    WC_RNG rng;
    word32 len = sizeof(test_pkcs11_lms_pub);
    CK_RV rv = CKR_OK;

    (void)session;

    test_pkcs11_lms_keygens++;
    if (mech->mechanism != CKM_HSS_KEY_PAIR_GEN)
        return CKR_MECHANISM_INVALID;
    if (test_pkcs11_lms_keygen_rv != CKR_OK)
        return test_pkcs11_lms_keygen_rv;
    test_pkcs11_lms_priv_token = test_pkcs11_lms_bool(privTmpl, privCnt,
        CKA_TOKEN, CK_FALSE);
    test_pkcs11_lms_priv_extractable = test_pkcs11_lms_bool(privTmpl, privCnt,
        CKA_EXTRACTABLE, CK_TRUE);
    test_pkcs11_lms_priv_copyable = test_pkcs11_lms_bool(privTmpl, privCnt,
        CKA_COPYABLE, CK_TRUE);
    test_pkcs11_lms_pub_token = test_pkcs11_lms_bool(pubTmpl, pubCnt,
        CKA_TOKEN, CK_FALSE);
    test_pkcs11_lms_pub_private = test_pkcs11_lms_bool(pubTmpl, pubCnt,
        CKA_PRIVATE, CK_TRUE);
    test_pkcs11_lms_priv_id = test_pkcs11_lms_has_id(privTmpl, privCnt);
    test_pkcs11_lms_priv_named = test_pkcs11_lms_named(privTmpl, privCnt);
    test_pkcs11_lms_pub_id = test_pkcs11_lms_has_id(pubTmpl, pubCnt);

    /* PKCS#11 3.2 6.65.4: per-level lists on the private template only. */
    if (test_pkcs11_lms_attr(pubTmpl, pubCnt, CKA_HSS_LEVELS) != NULL ||
            test_pkcs11_lms_attr(pubTmpl, pubCnt, CKA_HSS_LMS_TYPE) != NULL ||
            test_pkcs11_lms_attr(privTmpl, privCnt, CKA_HSS_LMS_TYPE) != NULL ||
            test_pkcs11_lms_attr(privTmpl, privCnt,
                CKA_HSS_LMOTS_TYPE) != NULL) {
        return TEST_CKR_LMS_FAILED;
    }
    levels = test_pkcs11_lms_attr(privTmpl, privCnt, CKA_HSS_LEVELS);
    lmsType = test_pkcs11_lms_attr(privTmpl, privCnt, CKA_HSS_LMS_TYPES);
    lmotsType = test_pkcs11_lms_attr(privTmpl, privCnt, CKA_HSS_LMOTS_TYPES);
    if (levels == NULL || lmsType == NULL || lmotsType == NULL)
        return TEST_CKR_LMS_FAILED;
    lv = *(CK_ULONG*)levels->pValue;
    if (lv < 1 || lv > LMS_MAX_LEVELS ||
            lmsType->ulValueLen != lv * sizeof(CK_ULONG) ||
            lmotsType->ulValueLen != lv * sizeof(CK_ULONG))
        return TEST_CKR_LMS_FAILED;
    lms = ((CK_ULONG*)lmsType->pValue)[0];
    lmots = ((CK_ULONG*)lmotsType->pValue)[0];
    for (i = 1; i < lv; i++) {
        if (((CK_ULONG*)lmsType->pValue)[i] != lms ||
                ((CK_ULONG*)lmotsType->pValue)[i] != lmots)
            return TEST_CKR_LMS_FAILED;
    }
    /* RFC 8554 SHA-256/M32 typecodes only. */
    if (lms < LMS_SHA256_M32_H5 || lms > LMS_SHA256_M32_H25 ||
            lmots < LMOTS_SHA256_N32_W1 || lmots > LMOTS_SHA256_N32_W8)
        return TEST_CKR_LMS_FAILED;

    wc_LmsKey_Free(&test_pkcs11_lms_signer);
    wc_LmsKey_Free(&test_pkcs11_lms_verifier);
    if (wc_InitRng(&rng) != 0)
        return TEST_CKR_LMS_FAILED;
    if (wc_LmsKey_Init(&test_pkcs11_lms_signer, NULL, INVALID_DEVID) != 0 ||
        wc_LmsKey_SetParameters(&test_pkcs11_lms_signer, (int)lv,
            5 * (int)(lms - 4),
            1 << (lmots - 1)) != 0 ||
        wc_LmsKey_SetWriteCb(&test_pkcs11_lms_signer,
            test_pkcs11_lms_write) != 0 ||
        wc_LmsKey_SetReadCb(&test_pkcs11_lms_signer,
            test_pkcs11_lms_read) != 0 ||
        wc_LmsKey_SetContext(&test_pkcs11_lms_signer, NULL) != 0 ||
        wc_LmsKey_MakeKey(&test_pkcs11_lms_signer, &rng) != 0 ||
        wc_LmsKey_ExportPubRaw(&test_pkcs11_lms_signer, test_pkcs11_lms_pub,
            &len) != 0 ||
        wc_LmsKey_Init(&test_pkcs11_lms_verifier, NULL, INVALID_DEVID) != 0 ||
        wc_LmsKey_ImportPubRaw(&test_pkcs11_lms_verifier, test_pkcs11_lms_pub,
            len) != 0) {
        rv = TEST_CKR_LMS_FAILED;
    }
    wc_FreeRng(&rng);
    test_pkcs11_lms_levels = lv;
    test_pkcs11_lms_type = lms;
    test_pkcs11_lms_ots_type = lmots;
    test_pkcs11_lms_pub_len = len;
    test_pkcs11_lms_pub_ret_len = len - (word32)test_pkcs11_lms_pub_short;
    test_pkcs11_lms_exists = 1;
    *pub = TEST_PKCS11_LMS_PUB;
    *priv = TEST_PKCS11_LMS_PRIV;
    return rv;
}

static CK_RV test_pkcs11_lms_get_attr(CK_SESSION_HANDLE session,
    CK_OBJECT_HANDLE obj, CK_ATTRIBUTE_PTR tmpl, CK_ULONG cnt)
{
    CK_ULONG i;
    CK_RV rv = CKR_OK;

    (void)session;

    for (i = 0; i < cnt; i++) {
        if (obj == TEST_PKCS11_LMS_PUB && tmpl[i].type == CKA_VALUE) {
            if (test_pkcs11_lms_pub_rv != CKR_OK)
                return test_pkcs11_lms_pub_rv;
            if (tmpl[i].ulValueLen < test_pkcs11_lms_pub_ret_len)
                return TEST_CKR_LMS_FAILED;
            XMEMCPY(tmpl[i].pValue, test_pkcs11_lms_pub,
                    test_pkcs11_lms_pub_ret_len);
            tmpl[i].ulValueLen = test_pkcs11_lms_pub_ret_len;
        }
        else if (obj == TEST_PKCS11_LMS_PRIV &&
                 tmpl[i].type == CKA_KEYS_REMAINING) {
            if (test_pkcs11_lms_remaining_rv != CKR_OK)
                return test_pkcs11_lms_remaining_rv;
            *(CK_ULONG*)tmpl[i].pValue = test_pkcs11_lms_remaining;
            tmpl[i].ulValueLen = sizeof(CK_ULONG);
        }
        else if (obj == TEST_PKCS11_LMS_PRIV &&
                 tmpl[i].type == CKA_HSS_LEVELS) {
            if (test_pkcs11_lms_params_rv != CKR_OK)
                return test_pkcs11_lms_params_rv;
            *(CK_ULONG*)tmpl[i].pValue = test_pkcs11_lms_levels;
            tmpl[i].ulValueLen = sizeof(CK_ULONG);
        }
        else if (obj == TEST_PKCS11_LMS_PRIV &&
                 (tmpl[i].type == CKA_HSS_LMS_TYPES ||
                  tmpl[i].type == CKA_HSS_LMOTS_TYPES)) {
            CK_ULONG j;

            if (tmpl[i].ulValueLen <
                    test_pkcs11_lms_levels * sizeof(CK_ULONG)) {
                tmpl[i].ulValueLen = CK_UNAVAILABLE_INFORMATION;
                rv = CKR_BUFFER_TOO_SMALL;
                continue;
            }
            for (j = 0; j < test_pkcs11_lms_levels; j++) {
                ((CK_ULONG*)tmpl[i].pValue)[j] =
                    (tmpl[i].type == CKA_HSS_LMS_TYPES) ?
                    test_pkcs11_lms_type : test_pkcs11_lms_ots_type;
            }
            tmpl[i].ulValueLen = test_pkcs11_lms_levels * sizeof(CK_ULONG);
            if (tmpl[i].type == CKA_HSS_LMS_TYPES)
                tmpl[i].ulValueLen -= test_pkcs11_lms_types_short *
                                      sizeof(CK_ULONG);
        }
        else if (tmpl[i].type == CKA_CLASS) {
            *(CK_OBJECT_CLASS*)tmpl[i].pValue = (obj == TEST_PKCS11_LMS_PRIV) ?
                CKO_PRIVATE_KEY : CKO_PUBLIC_KEY;
            tmpl[i].ulValueLen = sizeof(CK_OBJECT_CLASS);
        }
        else if (tmpl[i].type == CKA_TOKEN) {
            *(CK_BBOOL*)tmpl[i].pValue =
                (obj == TEST_PKCS11_LMS_SESS) ? CK_FALSE : CK_TRUE;
            tmpl[i].ulValueLen = sizeof(CK_BBOOL);
        }
        else {
            return TEST_CKR_LMS_FAILED;
        }
    }
    return rv;
}

static CK_RV test_pkcs11_lms_create(CK_SESSION_HANDLE session,
    CK_ATTRIBUTE_PTR tmpl, CK_ULONG cnt, CK_OBJECT_HANDLE_PTR obj)
{
    CK_ATTRIBUTE_PTR value = test_pkcs11_lms_attr(tmpl, cnt, CKA_VALUE);

    (void)session;

    test_pkcs11_lms_creates++;
    if (test_pkcs11_lms_create_rv != CKR_OK)
        return test_pkcs11_lms_create_rv;
    if (value == NULL || value->ulValueLen != test_pkcs11_lms_pub_len ||
            XMEMCMP(value->pValue, test_pkcs11_lms_pub,
                    test_pkcs11_lms_pub_len) != 0)
        return TEST_CKR_LMS_FAILED;
    *obj = TEST_PKCS11_LMS_SESS;
    return CKR_OK;
}

static CK_RV test_pkcs11_lms_destroy(CK_SESSION_HANDLE session,
    CK_OBJECT_HANDLE obj)
{
    (void)session;

    if (obj < sizeof(test_pkcs11_lms_destroyed) /
              sizeof(*test_pkcs11_lms_destroyed))
        test_pkcs11_lms_destroyed[obj]++;
    return CKR_OK;
}

static CK_RV test_pkcs11_lms_session_info(CK_SESSION_HANDLE session,
    CK_SESSION_INFO_PTR info)
{
    (void)session;

    XMEMSET(info, 0, sizeof(*info));
    info->state = test_pkcs11_lms_session_state;
    return CKR_OK;
}

static CK_RV test_pkcs11_lms_find_init(CK_SESSION_HANDLE session,
    CK_ATTRIBUTE_PTR tmpl, CK_ULONG cnt)
{
    CK_ATTRIBUTE_PTR cls = test_pkcs11_lms_attr(tmpl, cnt, CKA_CLASS);
    CK_ATTRIBUTE_PTR type = test_pkcs11_lms_attr(tmpl, cnt, CKA_KEY_TYPE);

    (void)session;

    test_pkcs11_lms_find_class = 0;
    test_pkcs11_lms_find_all = 0;
    test_pkcs11_lms_find_dup = 0;
    if (!test_pkcs11_lms_named(tmpl, cnt))
        return CKR_OK;
    if (test_pkcs11_lms_find_rv != CKR_OK)
        return test_pkcs11_lms_find_rv;
    if (cls == NULL && type == NULL)
        test_pkcs11_lms_find_all = test_pkcs11_lms_exists ? 1 : 3;
    else if (cls == NULL && *(CK_KEY_TYPE*)type->pValue == CKK_HSS) {
        test_pkcs11_lms_find_dup = 1;
        if (test_pkcs11_lms_exists == 2 &&
                test_pkcs11_lms_bool(tmpl, cnt, CKA_TOKEN, CK_FALSE) == CK_TRUE)
            test_pkcs11_lms_find_dup = 0;
    }
    else if (cls != NULL && type != NULL &&
            *(CK_KEY_TYPE*)type->pValue == CKK_HSS)
        test_pkcs11_lms_find_class = *(CK_OBJECT_CLASS*)cls->pValue;
    else if (cls != NULL && type == NULL)
        test_pkcs11_lms_find_dup = 1;
    return CKR_OK;
}

static CK_RV test_pkcs11_lms_find(CK_SESSION_HANDLE session,
    CK_OBJECT_HANDLE_PTR obj, CK_ULONG max, CK_ULONG_PTR cnt)
{
    (void)session;
    (void)max;

    *cnt = 1;
    /* An id-only search returns both objects of the key pair. */
    if (test_pkcs11_lms_find_all > 0 && test_pkcs11_lms_find_all <= 2)
        *obj = (test_pkcs11_lms_find_all++ == 1) ? TEST_PKCS11_LMS_PUB :
            TEST_PKCS11_LMS_PRIV;
    else if (test_pkcs11_lms_find_all > 2)
        *cnt = 0;
    else if (test_pkcs11_lms_find_dup)
        *cnt = (test_pkcs11_lms_exists != 0) ? 1 : 0;
    else if (test_pkcs11_lms_find_class == CKO_PUBLIC_KEY)
        *obj = TEST_PKCS11_LMS_PUB;
    else if (test_pkcs11_lms_find_class == CKO_PRIVATE_KEY)
        *obj = TEST_PKCS11_LMS_PRIV;
    else
        *cnt = 0;
    return CKR_OK;
}

static CK_RV test_pkcs11_lms_find_final(CK_SESSION_HANDLE session)
{
    (void)session;
    return CKR_OK;
}

static CK_RV test_pkcs11_lms_sign_init(CK_SESSION_HANDLE session,
    CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE key)
{
    (void)session;

    if (mech->mechanism != CKM_HSS || key != TEST_PKCS11_LMS_PRIV)
        return TEST_CKR_LMS_FAILED;
    return test_pkcs11_lms_sign_init_rv;
}

static CK_RV test_pkcs11_lms_sign(CK_SESSION_HANDLE session, CK_BYTE_PTR data,
    CK_ULONG dataLen, CK_BYTE_PTR sig, CK_ULONG_PTR sigLen)
{
    word32 len = (word32)*sigLen;

    (void)session;

    test_pkcs11_lms_signs++;
    if (test_pkcs11_lms_sign_rv != CKR_OK)
        return test_pkcs11_lms_sign_rv;
    if (wc_LmsKey_Sign(&test_pkcs11_lms_signer, sig, &len, data,
            (int)dataLen) != 0)
        return TEST_CKR_LMS_FAILED;
    *sigLen = len - (word32)test_pkcs11_lms_sig_short;
    return CKR_OK;
}

static CK_RV test_pkcs11_lms_verify_init(CK_SESSION_HANDLE session,
    CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE key)
{
    (void)session;

    if (mech->mechanism != CKM_HSS)
        return CKR_MECHANISM_INVALID;
    test_pkcs11_lms_verify_key = key;
    return test_pkcs11_lms_verify_init_rv;
}

static CK_RV test_pkcs11_lms_verify(CK_SESSION_HANDLE session,
    CK_BYTE_PTR data, CK_ULONG dataLen, CK_BYTE_PTR sig, CK_ULONG sigLen)
{
    int ret;

    (void)session;

    test_pkcs11_lms_verifies++;
    if (test_pkcs11_lms_verify_rv != CKR_OK)
        return test_pkcs11_lms_verify_rv;
    ret = wc_LmsKey_Verify(&test_pkcs11_lms_verifier, sig, (word32)sigLen,
        data, (int)dataLen);
    if (ret == WC_NO_ERR_TRACE(SIG_VERIFY_E))
        return CKR_SIGNATURE_INVALID;
    return (ret == 0) ? CKR_OK : TEST_CKR_LMS_FAILED;
}
#endif

int test_wc_Pkcs11_Lms(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS11_LMS
    Pkcs11Token token;
    CK_FUNCTION_LIST_3_2 func;
    WC_RNG rng;
    LmsKey key;
    LmsKey swKey;
    LmsKey pubKey;
    static byte sig[4096];
    word32 sigSz = 0;
    word32 sigLen = 0;
    byte pub[HSS_MAX_PUBLIC_KEY_LEN];
    word32 pubSz = sizeof(pub);
    byte swPub[HSS_MAX_PUBLIC_KEY_LEN];
    word32 swPubSz = sizeof(swPub);
    int signs = 0;
    int verifies = 0;
    static const byte msg[] = "PKCS#11 LMS";
#ifdef TEST_PKCS11_LMS_XMSS
    XmssKey xmssKey;
    byte* xmssPriv = NULL;
    word32 xmssPrivSz = 0;
    word32 xmssSigSz = 0;
#endif

    XMEMSET(&token, 0, sizeof(token));
    XMEMSET(&func, 0, sizeof(func));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&swKey, 0, sizeof(swKey));
    XMEMSET(&pubKey, 0, sizeof(pubKey));
    ExpectIntEQ(wc_LmsKey_Init(&test_pkcs11_lms_signer, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_LmsKey_Init(&test_pkcs11_lms_verifier, NULL,
        INVALID_DEVID), 0);
    XMEMSET(test_pkcs11_lms_destroyed, 0, sizeof(test_pkcs11_lms_destroyed));
    test_pkcs11_lms_keygens = 0;
    test_pkcs11_lms_signs = 0;
    test_pkcs11_lms_verifies = 0;
    test_pkcs11_lms_creates = 0;
    test_pkcs11_lms_sign_rv = CKR_OK;
    test_pkcs11_lms_sign_init_rv = CKR_OK;
    test_pkcs11_lms_keygen_rv = CKR_OK;
    test_pkcs11_lms_create_rv = CKR_OK;
    test_pkcs11_lms_sig_short = 0;
    test_pkcs11_lms_remaining_rv = CKR_OK;
    test_pkcs11_lms_verify_init_rv = CKR_OK;
    test_pkcs11_lms_verify_rv = CKR_OK;
    test_pkcs11_lms_hss_flags = CKF_SIGN | CKF_VERIFY;
    test_pkcs11_lms_kpg_flags = CKF_GENERATE_KEY_PAIR;
    test_pkcs11_lms_params_rv = CKR_OK;
    test_pkcs11_lms_types_short = 0;
    test_pkcs11_lms_pub_rv = CKR_OK;
    test_pkcs11_lms_find_rv = CKR_OK;
    test_pkcs11_lms_exists = 0;
    test_pkcs11_lms_remaining = 32;
    test_pkcs11_lms_session_state = CKS_RW_USER_FUNCTIONS;

    func.C_GetMechanismInfo = test_pkcs11_lms_mech_info;
    func.C_GenerateKeyPair = test_pkcs11_lms_keygen;
    func.C_GetAttributeValue = test_pkcs11_lms_get_attr;
    func.C_CreateObject = test_pkcs11_lms_create;
    func.C_DestroyObject = test_pkcs11_lms_destroy;
    func.C_FindObjectsInit = test_pkcs11_lms_find_init;
    func.C_FindObjects = test_pkcs11_lms_find;
    func.C_FindObjectsFinal = test_pkcs11_lms_find_final;
    func.C_GetSessionInfo = test_pkcs11_lms_session_info;
    func.C_SignInit = test_pkcs11_lms_sign_init;
    func.C_Sign = test_pkcs11_lms_sign;
    func.C_VerifyInit = test_pkcs11_lms_verify_init;
    func.C_Verify = test_pkcs11_lms_verify;
    token.func = (CK_FUNCTION_LIST*)&func;
    token.slotId = 1;
    token.handle = 1;
    token.version = WC_PCKS11VERSION_2_40;
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_PKCS11_LMS_DEVID,
        wc_Pkcs11_CryptoDevCb, &token), 0);

    /* A key without an id or label stays a software key, with no session. */
    token.handle = NULL_PTR;
    func.C_OpenSession = test_pkcs11_lms_open_fail;
    test_pkcs11_lms_opens = 0;
    ExpectIntEQ(wc_LmsKey_Init(&swKey, NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&swKey, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_SetWriteCb(&swKey, test_pkcs11_lms_write), 0);
    ExpectIntEQ(wc_LmsKey_SetReadCb(&swKey, test_pkcs11_lms_read), 0);
    ExpectIntEQ(wc_LmsKey_SetContext(&swKey, test_pkcs11_lms_sw_state), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&swKey, &rng), 0);
    ExpectIntEQ(wc_LmsKey_ExportPubRaw(&swKey, swPub, &swPubSz), 0);
    ExpectIntEQ(wc_LmsKey_GetSigLen(&swKey, &sigLen), 0);
    ExpectIntLE(sigLen, sizeof(sig));
    sigSz = sigLen;
    ExpectIntEQ(wc_LmsKey_Sign(&swKey, sig, &sigSz, msg, sizeof(msg)), 0);
    ExpectIntEQ(wc_LmsKey_SigsLeft(&swKey), 1);
    ExpectIntEQ(test_pkcs11_lms_keygens, 0);
    ExpectIntEQ(test_pkcs11_lms_signs, 0);
    ExpectIntEQ(test_pkcs11_lms_opens, 0);
    wc_LmsKey_Free(&swKey);
    /* A public key falls back to software when no session opens. */
    XMEMSET(&pubKey, 0, sizeof(pubKey));
    ExpectIntEQ(wc_LmsKey_Init(&pubKey, NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_ImportPubRaw(&pubKey, swPub, swPubSz), 0);
    ExpectIntEQ(wc_LmsKey_Verify(&pubKey, sig, sigSz, msg, sizeof(msg)), 0);
    ExpectIntEQ(test_pkcs11_lms_opens, 1);
    wc_LmsKey_Free(&pubKey);
#ifdef TEST_PKCS11_LMS_XMSS
    /* XMSS keys are not sent to the token. */
    XMEMSET(&xmssKey, 0, sizeof(xmssKey));
    ExpectIntEQ(wc_XmssKey_Init(&xmssKey, NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&xmssKey, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_GetPrivLen(&xmssKey, &xmssPrivSz), 0);
    ExpectNotNull(xmssPriv = (byte*)XMALLOC(xmssPrivSz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_XmssKey_SetWriteCb(&xmssKey, test_pkcs11_xmss_write), 0);
    ExpectIntEQ(wc_XmssKey_SetReadCb(&xmssKey, test_pkcs11_xmss_read), 0);
    ExpectIntEQ(wc_XmssKey_SetContext(&xmssKey, xmssPriv), 0);
    ExpectIntEQ(wc_XmssKey_MakeKey(&xmssKey, &rng), 0);
    ExpectIntEQ(wc_XmssKey_GetSigLen(&xmssKey, &xmssSigSz), 0);
    ExpectIntLE(xmssSigSz, sizeof(sig));
    ExpectIntEQ(wc_XmssKey_Sign(&xmssKey, sig, &xmssSigSz, msg, sizeof(msg)),
        0);
    ExpectIntEQ(wc_XmssKey_SigsLeft(&xmssKey), 1);
    ExpectIntEQ(wc_XmssKey_Verify(&xmssKey, sig, xmssSigSz, msg, sizeof(msg)),
        0);
    ExpectIntEQ(test_pkcs11_lms_opens, 1);
    wc_XmssKey_Free(&xmssKey);
    XFREE(xmssPriv, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    func.C_OpenSession = NULL;
    token.handle = 1;

    /* Key generation without a login returns BAD_STATE_E. */
    ExpectIntEQ(wc_LmsKey_InitId(&key, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    test_pkcs11_lms_session_state = CKS_RW_PUBLIC_SESSION;
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), WC_NO_ERR_TRACE(BAD_STATE_E));
    test_pkcs11_lms_session_state = CKS_RW_USER_FUNCTIONS;
    ExpectIntEQ(test_pkcs11_lms_keygens, 0);
    wc_LmsKey_Free(&key);
    XMEMSET(&key, 0, sizeof(key));

    /* Key generation makes a named token key pair. */
    ExpectIntEQ(wc_LmsKey_InitId(&key, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), 0);
    ExpectIntEQ(test_pkcs11_lms_keygens, 1);
    ExpectIntEQ(test_pkcs11_lms_priv_token, CK_TRUE);
    ExpectIntEQ(test_pkcs11_lms_priv_extractable, CK_FALSE);
    ExpectIntEQ(test_pkcs11_lms_priv_copyable, CK_FALSE);
    ExpectIntEQ(test_pkcs11_lms_pub_token, CK_TRUE);
    ExpectIntEQ(test_pkcs11_lms_pub_private, CK_FALSE);
    ExpectIntEQ(test_pkcs11_lms_priv_id, 1);
    ExpectIntEQ(test_pkcs11_lms_pub_id, 1);
    ExpectIntEQ(test_pkcs11_lms_destroyed[TEST_PKCS11_LMS_PUB], 0);
    ExpectIntEQ(wc_LmsKey_ExportPubRaw(&key, pub, &pubSz), 0);
    ExpectIntEQ(pubSz, test_pkcs11_lms_pub_len);
    ExpectBufEQ(pub, test_pkcs11_lms_pub, pubSz);

    /* A second key pair may not take the same id. */
    XMEMSET(&pubKey, 0, sizeof(pubKey));
    ExpectIntEQ(wc_LmsKey_InitId(&pubKey, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&pubKey, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&pubKey, &rng),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(test_pkcs11_lms_keygens, 1);
    wc_LmsKey_Free(&pubKey);

    ExpectIntEQ(wc_LmsKey_SigsLeft(&key), 1);
    test_pkcs11_lms_remaining = 0;
    ExpectIntEQ(wc_LmsKey_SigsLeft(&key), 0);
    if (sizeof(CK_ULONG) > sizeof(word32)) {
        test_pkcs11_lms_remaining = (CK_ULONG)WOLFSSL_MAX_32BIT + 1;
        ExpectIntEQ(wc_LmsKey_SigsLeft(&key), 1);
    }
    test_pkcs11_lms_remaining = 31;
    test_pkcs11_lms_remaining_rv = TEST_CKR_LMS_FAILED;
    ExpectIntEQ(wc_LmsKey_SigsLeft(&key), 0);
    test_pkcs11_lms_remaining_rv = CKR_OK;

    /* Signing finds the key by id whatever devCtx holds. */
    key.devCtx = (void*)(wc_ptr_t)99;
    sigSz = sigLen;
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);
    ExpectIntEQ(sigSz, sigLen);
    ExpectIntEQ(test_pkcs11_lms_signs, 1);
    ExpectIntEQ(wc_LmsKey_Init(&pubKey, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_ImportPubRaw(&pubKey, pub, pubSz), 0);
    ExpectIntEQ(wc_LmsKey_Verify(&pubKey, sig, sigSz, msg, sizeof(msg)), 0);
    wc_LmsKey_Free(&pubKey);
    /* A key holding its public key verifies through a session object. */
    ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)), 0);
    ExpectIntEQ(test_pkcs11_lms_verifies, 1);
    ExpectIntEQ(test_pkcs11_lms_creates, 1);
    ExpectIntEQ(test_pkcs11_lms_verify_key, TEST_PKCS11_LMS_SESS);
    ExpectIntEQ(test_pkcs11_lms_destroyed[TEST_PKCS11_LMS_SESS], 1);
    if (sigSz > 0)
        sig[sigSz - 1] ^= 0x01;
    ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(SIG_VERIFY_E));
    if (sigSz > 0)
        sig[sigSz - 1] ^= 0x01;

    /* A key named by id or label without a public key uses the token's. */
    XMEMSET(&pubKey, 0, sizeof(pubKey));
    ExpectIntEQ(wc_LmsKey_InitId(&pubKey, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&pubKey, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_Verify(&pubKey, sig, sigSz, msg, sizeof(msg)), 0);
    ExpectIntEQ(test_pkcs11_lms_verify_key, TEST_PKCS11_LMS_PUB);
    test_pkcs11_lms_verify_init_rv = TEST_CKR_LMS_FAILED;
    ExpectIntEQ(wc_LmsKey_Verify(&pubKey, sig, sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_lms_verify_init_rv = CKR_OK;
    test_pkcs11_lms_verify_rv = CKR_SIGNATURE_LEN_RANGE;
    ExpectIntEQ(wc_LmsKey_Verify(&pubKey, sig, sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(SIG_VERIFY_E));
    test_pkcs11_lms_verify_rv = TEST_CKR_LMS_DEVICE_ERROR;
    ExpectIntEQ(wc_LmsKey_Verify(&pubKey, sig, sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_lms_verify_rv = CKR_OK;
    wc_LmsKey_Free(&pubKey);
    XMEMSET(&pubKey, 0, sizeof(pubKey));
    test_pkcs11_lms_verify_key = 0;
    ExpectIntEQ(wc_LmsKey_InitLabel(&pubKey, test_pkcs11_lms_label, NULL,
        TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&pubKey, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_Verify(&pubKey, sig, sigSz, msg, sizeof(msg)), 0);
    ExpectIntEQ(test_pkcs11_lms_verify_key, TEST_PKCS11_LMS_PUB);
    wc_LmsKey_Free(&pubKey);

    /* A public key without a name is verified through a session object. */
    ExpectIntEQ(wc_LmsKey_Init(&pubKey, NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_ImportPubRaw(&pubKey, pub, pubSz), 0);
    ExpectIntEQ(wc_LmsKey_Verify(&pubKey, sig, sigSz, msg, sizeof(msg)), 0);
    ExpectIntEQ(test_pkcs11_lms_creates, 3);
    ExpectIntEQ(test_pkcs11_lms_verify_key, TEST_PKCS11_LMS_SESS);
    ExpectIntEQ(test_pkcs11_lms_destroyed[TEST_PKCS11_LMS_SESS], 3);
    ExpectIntEQ(test_pkcs11_lms_verifies, 7);

    /* A public key the token does not take, fails with or has no mechanism
     * for is verified in software. */
    verifies = test_pkcs11_lms_verifies;
    test_pkcs11_lms_verify_init_rv = TEST_CKR_LMS_FAILED;
    ExpectIntEQ(wc_LmsKey_Verify(&pubKey, sig, sigSz, msg, sizeof(msg)), 0);
    test_pkcs11_lms_verify_init_rv = CKR_OK;
    test_pkcs11_lms_hss_flags = CKF_SIGN;
    ExpectIntEQ(wc_LmsKey_Verify(&pubKey, sig, sigSz, msg, sizeof(msg)), 0);
    test_pkcs11_lms_hss_flags = CKF_SIGN | CKF_VERIFY;
    ExpectIntEQ(test_pkcs11_lms_verifies, verifies);
    test_pkcs11_lms_verify_rv = TEST_CKR_LMS_DEVICE_ERROR;
    ExpectIntEQ(wc_LmsKey_Verify(&pubKey, sig, sigSz, msg, sizeof(msg)), 0);
    test_pkcs11_lms_verify_rv = CKR_OK;
    ExpectIntEQ(test_pkcs11_lms_verifies, verifies + 1);
    test_pkcs11_lms_create_rv = TEST_CKR_LMS_FAILED;
    ExpectIntEQ(wc_LmsKey_Verify(&pubKey, sig, sigSz, msg, sizeof(msg)), 0);
    ExpectIntEQ(wc_LmsKey_Verify(&pubKey, sig, sigSz - 1, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(BUFFER_E));
    test_pkcs11_lms_create_rv = CKR_OK;
    ExpectIntEQ(test_pkcs11_lms_verifies, 8);
    wc_LmsKey_Free(&pubKey);

    /* Freeing the key keeps the token objects. */
    wc_LmsKey_Free(&key);
    ExpectIntEQ(test_pkcs11_lms_destroyed[TEST_PKCS11_LMS_PRIV], 0);
    ExpectIntEQ(test_pkcs11_lms_destroyed[TEST_PKCS11_LMS_PUB], 0);

    /* A key reloaded by id signs on the token until it is exhausted. */
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_LmsKey_InitId(&key, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);
    sigSz = sigLen;
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);
    ExpectIntEQ(test_pkcs11_lms_signs, 2);
    test_pkcs11_lms_sign_rv = CKR_KEY_EXHAUSTED;
    sigSz = sigLen;
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(KEY_EXHAUSTED_E));
    ExpectIntEQ(key.state, WC_LMS_STATE_NOSIGS);
    test_pkcs11_lms_sign_rv = CKR_OK;
    wc_LmsKey_Free(&key);

    /* A key named by label signs; exhaustion at C_SignInit is reported. */
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_LmsKey_InitLabel(&key, test_pkcs11_lms_label, NULL,
        TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);
    sigSz = sigLen;
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);
    ExpectIntEQ(test_pkcs11_lms_signs, 4);
    test_pkcs11_lms_sign_init_rv = CKR_KEY_EXHAUSTED;
    sigSz = sigLen;
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(KEY_EXHAUSTED_E));
    ExpectIntEQ(key.state, WC_LMS_STATE_NOSIGS);
    ExpectIntEQ(test_pkcs11_lms_signs, 4);
    test_pkcs11_lms_sign_init_rv = CKR_OK;
    wc_LmsKey_Free(&key);

    /* Any other signing failure leaves the key unusable. */
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_LmsKey_InitId(&key, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);
    test_pkcs11_lms_sign_rv = TEST_CKR_LMS_DEVICE_ERROR;
    sigSz = sigLen;
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(key.state, WC_LMS_STATE_BAD);
    wc_LmsKey_Free(&key);
    test_pkcs11_lms_sign_rv = CKR_OK;

    /* A signature that does not fit the key's parameters is refused. */
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_LmsKey_InitId(&key, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);
    test_pkcs11_lms_sig_short = 1;
    sigSz = sigLen;
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_lms_sig_short = 0;
    ExpectIntEQ(key.state, WC_LMS_STATE_BAD);
    wc_LmsKey_Free(&key);

    /* A token key with other parameters is refused before it signs. */
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_LmsKey_InitId(&key, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 4), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);
    signs = test_pkcs11_lms_signs;
    ExpectIntEQ(wc_LmsKey_GetSigLen(&key, &sigSz), 0);
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(WC_KEY_MISMATCH_E));
    ExpectIntEQ(test_pkcs11_lms_signs, signs);
    wc_LmsKey_Free(&key);

    /* A named key with a read callback reloads as the token key under the
     * keygen id check, and otherwise signs with the read callback's state. */
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_LmsKey_InitId(&key, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_SetWriteCb(&key, test_pkcs11_lms_write), 0);
    ExpectIntEQ(wc_LmsKey_SetReadCb(&key, test_pkcs11_lms_read), 0);
    ExpectIntEQ(wc_LmsKey_SetContext(&key, test_pkcs11_lms_sw_state), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);
    signs = test_pkcs11_lms_signs;
    sigSz = sigLen;
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);
#ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
    ExpectIntEQ(test_pkcs11_lms_signs, signs + 1);
#else
    ExpectIntEQ(test_pkcs11_lms_signs, signs);
    XMEMSET(&pubKey, 0, sizeof(pubKey));
    ExpectIntEQ(wc_LmsKey_Init(&pubKey, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_ImportPubRaw(&pubKey, swPub, swPubSz), 0);
    ExpectIntEQ(wc_LmsKey_Verify(&pubKey, sig, sigSz, msg, sizeof(msg)), 0);
    wc_LmsKey_Free(&pubKey);
#endif
    wc_LmsKey_Free(&key);

    /* A failed key generation leaves no key; a label alone names a key. */
    XMEMSET(&key, 0, sizeof(key));
    test_pkcs11_lms_exists = 0;
    ExpectIntEQ(wc_LmsKey_InitLabel(&key, test_pkcs11_lms_label, NULL,
        TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    test_pkcs11_lms_keygen_rv = TEST_CKR_LMS_FAILED;
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_lms_keygen_rv = CKR_OK;
    ExpectNull(key.devCtx);
    ExpectIntEQ(test_pkcs11_lms_destroyed[TEST_PKCS11_LMS_PUB], 0);
    ExpectIntEQ(test_pkcs11_lms_destroyed[TEST_PKCS11_LMS_PRIV], 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), 0);
    ExpectIntEQ(test_pkcs11_lms_priv_named, 1);
    ExpectIntEQ(test_pkcs11_lms_priv_id, 0);
    wc_LmsKey_Free(&key);

    /* A public key that does not match the parameters or cannot be read
     * fails key generation and removes both new objects. */
    XMEMSET(&key, 0, sizeof(key));
    test_pkcs11_lms_keygens = 0;
    ExpectIntEQ(wc_LmsKey_InitId(&key, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    test_pkcs11_lms_exists = 0;
    test_pkcs11_lms_pub_short = 1;
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), WC_NO_ERR_TRACE(BUFFER_E));
    test_pkcs11_lms_pub_short = 0;
    ExpectIntEQ(test_pkcs11_lms_keygens, 1);
    ExpectIntEQ(test_pkcs11_lms_destroyed[TEST_PKCS11_LMS_PUB], 1);
    ExpectIntEQ(test_pkcs11_lms_destroyed[TEST_PKCS11_LMS_PRIV], 1);
    wc_LmsKey_Free(&key);
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_LmsKey_InitId(&key, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    test_pkcs11_lms_exists = 0;
    test_pkcs11_lms_pub_rv = TEST_CKR_LMS_DEVICE_ERROR;
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_lms_pub_rv = CKR_OK;
    ExpectIntEQ(test_pkcs11_lms_keygens, 2);
    ExpectIntEQ(test_pkcs11_lms_destroyed[TEST_PKCS11_LMS_PUB], 2);
    ExpectIntEQ(test_pkcs11_lms_destroyed[TEST_PKCS11_LMS_PRIV], 2);
    ExpectNull(key.devCtx);
    wc_LmsKey_Free(&key);

    /* A token without HSS key generation, or failing the name search,
     * generates no key; a label already in use is refused. */
    XMEMSET(&key, 0, sizeof(key));
    test_pkcs11_lms_keygens = 0;
    test_pkcs11_lms_exists = 0;
    ExpectIntEQ(wc_LmsKey_InitId(&key, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    test_pkcs11_lms_kpg_flags = 0;
#ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng),
        WC_NO_ERR_TRACE(NO_VALID_DEVID));
#else
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    test_pkcs11_lms_kpg_flags = CKF_GENERATE_KEY_PAIR;
    test_pkcs11_lms_find_rv = TEST_CKR_LMS_DEVICE_ERROR;
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_lms_find_rv = CKR_OK;
    wc_LmsKey_Free(&key);
    XMEMSET(&key, 0, sizeof(key));
    test_pkcs11_lms_exists = 1;
    ExpectIntEQ(wc_LmsKey_InitLabel(&key, test_pkcs11_lms_label, NULL,
        TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), WC_NO_ERR_TRACE(BAD_STATE_E));
    test_pkcs11_lms_exists = 2;
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), WC_NO_ERR_TRACE(BAD_STATE_E));
    test_pkcs11_lms_exists = 1;
    ExpectIntEQ(test_pkcs11_lms_keygens, 0);
    wc_LmsKey_Free(&key);

    /* A token that does not sign HSS, cannot read the key's parameters, or
     * holds a key with too many levels or a short type list uses no leaf. */
    signs = test_pkcs11_lms_signs;
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_LmsKey_InitId(&key, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);
    test_pkcs11_lms_hss_flags = CKF_VERIFY;
    sigSz = sigLen;
    ExpectIntNE(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);
    test_pkcs11_lms_hss_flags = CKF_SIGN | CKF_VERIFY;
    wc_LmsKey_Free(&key);
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_LmsKey_InitId(&key, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);
    test_pkcs11_lms_params_rv = TEST_CKR_LMS_DEVICE_ERROR;
    sigSz = sigLen;
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(WC_HW_E));
    test_pkcs11_lms_params_rv = CKR_OK;
    wc_LmsKey_Free(&key);
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_LmsKey_InitId(&key, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);
    test_pkcs11_lms_levels = LMS_MAX_LEVELS + 1;
    sigSz = sigLen;
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(WC_KEY_MISMATCH_E));
    test_pkcs11_lms_levels = 1;
    wc_LmsKey_Free(&key);
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_LmsKey_InitId(&key, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);
    test_pkcs11_lms_types_short = 1;
    ExpectIntEQ(wc_LmsKey_SigsLeft(&key), 0);
    sigSz = sigLen;
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(WC_KEY_MISMATCH_E));
    test_pkcs11_lms_types_short = 0;
    ExpectIntEQ(test_pkcs11_lms_signs, signs);
    wc_LmsKey_Free(&key);

#if LMS_MAX_LEVELS >= 2
    /* Each level of a two-level key pair gets the key's parameters. */
    XMEMSET(&key, 0, sizeof(key));
    test_pkcs11_lms_exists = 0;
    ExpectIntEQ(wc_LmsKey_InitId(&key, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 2, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), 0);
    ExpectIntEQ(test_pkcs11_lms_levels, 2);
    pubSz = sizeof(pub);
    ExpectIntEQ(wc_LmsKey_ExportPubRaw(&key, pub, &pubSz), 0);
    ExpectIntEQ(wc_LmsKey_GetSigLen(&key, &sigLen), 0);
    ExpectIntLE(sigLen, sizeof(sig));
    signs = test_pkcs11_lms_signs;
    sigSz = sigLen;
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);
    ExpectIntEQ(sigSz, sigLen);
    ExpectIntEQ(test_pkcs11_lms_signs, signs + 1);
    wc_LmsKey_Free(&key);
    XMEMSET(&pubKey, 0, sizeof(pubKey));
    ExpectIntEQ(wc_LmsKey_Init(&pubKey, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_ImportPubRaw(&pubKey, pub, pubSz), 0);
    ExpectIntEQ(wc_LmsKey_Verify(&pubKey, sig, sigSz, msg, sizeof(msg)), 0);
    wc_LmsKey_Free(&pubKey);

    /* A one-level key does not match the two-level token key. */
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_LmsKey_InitId(&key, test_pkcs11_lms_id,
        sizeof(test_pkcs11_lms_id), NULL, TEST_PKCS11_LMS_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);
    signs = test_pkcs11_lms_signs;
    ExpectIntEQ(wc_LmsKey_GetSigLen(&key, &sigSz), 0);
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(WC_KEY_MISMATCH_E));
    ExpectIntEQ(test_pkcs11_lms_signs, signs);
    wc_LmsKey_Free(&key);
#endif

    wc_LmsKey_Free(&test_pkcs11_lms_signer);
    wc_LmsKey_Free(&test_pkcs11_lms_verifier);
    wc_CryptoCb_UnRegisterDevice(TEST_PKCS11_LMS_DEVID);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}
