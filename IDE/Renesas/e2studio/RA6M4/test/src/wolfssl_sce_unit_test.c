/* wolfssl_sce_unit_test.c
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


#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include <wolfssl/wolfcrypt/settings.h>

#ifdef WOLFSSL_RENESAS_SCEPROTECT_CRYPTONLY

#include <wolfssl/wolfcrypt/sha.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/port/Renesas/renesas_cmn.h>
#include <wolfssl/wolfcrypt/port/Renesas/renesas-fspsm-crypt.h>

#include "FreeRTOS.h"

#ifndef NO_SHA
 int sha_test();
#endif

#ifndef NO_SHA256
 int sha256_test();
#endif

#define STACK_SIZE (1 * 1024)

#define RESULT_STR(ret)  if (ret == 0)\
                          printf(" passed \n");\
                         else \
                          printf(" failed \n");

static xSemaphoreHandle exit_semaph;
static byte exit_loop = 0;
static byte sha256_multTst_rslt1 = 0;
static byte sha256_multTst_rslt2 = 0;
static byte Aes128_Cbc_multTst_rslt = 0;
static byte Aes256_Cbc_multTst_rslt = 0;
static byte Aes128_Gcm_multTst_rslt = 0;
static byte Aes256_Gcm_multTst_rslt = 0;

int sce_crypt_AesCbc_multitest(int devId);
int sce_crypt_AesGcm_multitest(int devId);
int sce_crypt_Sha_AesCbcGcm_multitest(int devId);
int sce_crypt_test();
int sce_crypt_sha256_multitest();
void tskSha256_Test1(void *pvParam);

void Clr_CallbackCtx(FSPSM_ST *g);
void SCE_KeyGeneration(FSPSM_ST *g);

FSPSM_ST gCbInfo;
FSPSM_ST gCbInfo_a; /* for multi testing */

#if defined(HAVE_AES_CBC)

#if defined(WOLFSSL_AES_128)
    sce_aes_wrapped_key_t g_user_aes128_key_index1;
    sce_aes_wrapped_key_t g_user_aes128_key_index2;
#endif

#if defined(WOLFSSL_AES_256)
    sce_aes_wrapped_key_t g_user_aes256_key_index1;
    sce_aes_wrapped_key_t g_user_aes256_key_index2;
#endif

#endif

#if !defined(NO_RSA)
    sce_rsa1024_wrapped_pair_key_t    g_wrapped_pair_1024key;
    sce_rsa2048_wrapped_pair_key_t    g_wrapped_pair_2048key;
#endif
typedef struct tagInfo
{
    int devId;
    sce_aes_wrapped_key_t aes_key;
} Info;

#if defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128)

static int sce_aes_cbc_test(int prnt, FSPSM_AES_PWKEY aes_key, int devId)
{

    Aes  aes[1];

    byte cipher[WC_AES_BLOCK_SIZE];
    byte plain[WC_AES_BLOCK_SIZE];
    int  ret = 0;

    WOLFSSL_SMALL_STACK_STATIC const byte msg[] = {
       /* "Now is the time for all " w/o trailing 0 */
        0x6e,0x6f,0x77,0x20,0x69,0x73,0x20,0x74,
        0x68,0x65,0x20,0x74,0x69,0x6d,0x65,0x20,
        0x66,0x6f,0x72,0x20,0x61,0x6c,0x6c,0x20
    };
    byte iv[]  = "1234567890abcdef   ";  /* align */

    XMEMSET(cipher, 0, WC_AES_BLOCK_SIZE);
    XMEMSET(plain, 0, WC_AES_BLOCK_SIZE);

    if (prnt) {
        printf(" sce_aes_cbc_test() ");
    }

    ret = wc_AesInit(aes, NULL, devId);
    if (ret == 0) {
        ret = wc_AesSetKey(aes, (byte*)aes_key,
        		WC_AES_BLOCK_SIZE, iv, AES_ENCRYPTION);
        if (ret == 0) {
            ret = wc_AesCbcEncrypt(aes, cipher, msg, WC_AES_BLOCK_SIZE);
        }

        wc_AesFree(aes);
    }

    if (ret != 0)
        ret = -1;

#ifdef HAVE_AES_DECRYPT
    ret = wc_AesInit(aes, NULL, devId);
    if (ret == 0) {
        ret = wc_AesSetKey(aes, (byte*)aes_key,
        		WC_AES_BLOCK_SIZE, iv, AES_ENCRYPTION);
        if (ret == 0)
            ret = wc_AesCbcDecrypt(aes, plain, cipher, WC_AES_BLOCK_SIZE);

        wc_AesFree(aes);
    }
    if (ret != 0)
        ret = -2;
    if (XMEMCMP(plain, msg, WC_AES_BLOCK_SIZE) != 0)
        ret = -3;
#endif /* HAVE_AES_DECRYPT */

    (void)plain;

    if (prnt) {
        RESULT_STR(ret)
    }

    return ret;
}

static void tskAes128_Cbc_Test(void *pvParam)
{
    int ret = 0;
    Info *p = (Info*)pvParam;

    while (exit_loop == 0) {
        ret = sce_aes_cbc_test(0, &p->aes_key, p->devId);
        vTaskDelay(10/portTICK_PERIOD_MS);
        if (ret != 0) {
            printf(" result was not good(%d). sce_aes_cbc_test\n", ret);
            Aes128_Cbc_multTst_rslt = 1;
        }
    }

    xSemaphoreGive(exit_semaph);
    vTaskDelete(NULL);
}

#endif

#ifdef WOLFSSL_AES_256
static int sce_aes256_test(int prnt, FSPSM_AES_PWKEY aes_key, int devId)
{
    Aes enc[1];
    byte cipher[WC_AES_BLOCK_SIZE];
    byte plain[WC_AES_BLOCK_SIZE];
    Aes dec[1];
    int  ret = 0;

    /* Test vectors from NIST Special Publication 800-38A, 2001 Edition,
     * Appendix F.2.5  */
    WOLFSSL_SMALL_STACK_STATIC const byte msg[] = {
        0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
        0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
    };
    WOLFSSL_SMALL_STACK_STATIC byte iv[]  = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F
    };

    if (prnt)
        printf(" sce_aes256_test() ");

    if (wc_AesInit(enc, NULL, devId) != 0) {
        ret = -1;
        goto out;
    }

    if (wc_AesInit(dec, NULL, devId) != 0){
        ret = -2;
        goto out;
    }

    ret = wc_AesSetKey(enc, (byte*)aes_key,
    		WC_AES_BLOCK_SIZE*2, iv, AES_ENCRYPTION);
    if (ret != 0){
        ret = -3;
        goto out;
    }

    ret = wc_AesSetKey(dec, (byte*)aes_key,
    		WC_AES_BLOCK_SIZE*2, iv, AES_DECRYPTION);
    if (ret != 0) {
        ret = -4;
        goto out;
    }

    XMEMSET(cipher, 0, WC_AES_BLOCK_SIZE);
    ret = wc_AesCbcEncrypt(enc, cipher, msg, (int) sizeof(msg));

    if (ret != 0) {
        ret = -5;
        goto out;
    }

    XMEMSET(plain, 0, WC_AES_BLOCK_SIZE);
    ret = wc_AesCbcDecrypt(dec, plain, cipher, (int) sizeof(cipher));

    if (ret != 0){
        ret = -6;
        goto out;
    }
    if (XMEMCMP(plain, msg, (int) sizeof(plain))) {
        ret = -7;
        goto out;
    }

out:
    wc_AesFree(enc);
    wc_AesFree(dec);

    if (prnt) {
        RESULT_STR(ret)
    }

    return ret;
}

static void tskAes256_Cbc_Test(void *pvParam)
{
    int ret = 0;
    Info *p = (Info*)pvParam;

    while (exit_loop == 0) {
        ret = sce_aes256_test(0, &p->aes_key, p->devId);
        vTaskDelay(10/portTICK_PERIOD_MS);
        if (ret != 0) {
            printf(" result was not good(%d). sce_aes256_test\n", ret);
            Aes256_Cbc_multTst_rslt = 1;
        }
    }

    xSemaphoreGive(exit_semaph);
    vTaskDelete(NULL);
}

#endif /* WOLFSSL_AES_256 */

#if defined(WOLFSSL_AES_256)
static int sce_aesgcm256_test(int prnt, FSPSM_AES_PWKEY aes256_key, int devId)
{
    Aes enc[1];
    Aes dec[1];
    FSPSM_ST userContext;


    /*
     * This is Test Case 16 from the document Galois/
     * Counter Mode of Operation (GCM) by McGrew and
     * Viega.
     */
    WOLFSSL_SMALL_STACK_STATIC const byte p[] =
    {
        0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5,
        0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26, 0x9a,
        0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda,
        0x2e, 0x4c, 0x30, 0x3d, 0x8a, 0x31, 0x8a, 0x72,
        0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53,
        0x2f, 0xcf, 0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25,
        0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57,
        0xba, 0x63, 0x7b, 0x39
    };

    WOLFSSL_SMALL_STACK_STATIC const byte a[] =
    {
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
        0xab, 0xad, 0xda, 0xd2
    };

    WOLFSSL_SMALL_STACK_STATIC const byte iv1[] =
    {
        0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad,
        0xde, 0xca, 0xf8, 0x88
    };

    WOLFSSL_SMALL_STACK_STATIC const byte c1[] =
    {
        0x52, 0x2d, 0xc1, 0xf0, 0x99, 0x56, 0x7d, 0x07,
        0xf4, 0x7f, 0x37, 0xa3, 0x2a, 0x84, 0x42, 0x7d,
        0x64, 0x3a, 0x8c, 0xdc, 0xbf, 0xe5, 0xc0, 0xc9,
        0x75, 0x98, 0xa2, 0xbd, 0x25, 0x55, 0xd1, 0xaa,
        0x8c, 0xb0, 0x8e, 0x48, 0x59, 0x0d, 0xbb, 0x3d,
        0xa7, 0xb0, 0x8b, 0x10, 0x56, 0x82, 0x88, 0x38,
        0xc5, 0xf6, 0x1e, 0x63, 0x93, 0xba, 0x7a, 0x0a,
        0xbc, 0xc9, 0xf6, 0x62
    };

    WOLFSSL_SMALL_STACK_STATIC const byte t1[] =
    {
        0x76, 0xfc, 0x6e, 0xce, 0x0f, 0x4e, 0x17, 0x68,
        0xcd, 0xdf, 0x88, 0x53, 0xbb, 0x2d, 0x55, 0x1b
    };

    byte resultT[sizeof(t1)];
    byte resultP[sizeof(p) + WC_AES_BLOCK_SIZE];
    byte resultC[sizeof(p) + WC_AES_BLOCK_SIZE];
    int  result = 0;
    int  ret;

    (void) result;

    if (prnt) {
        printf(" sce_aes256_gcm_test() ");
    }

    XMEMSET(resultT, 0, sizeof(resultT));
    XMEMSET(resultC, 0, sizeof(resultC));
    XMEMSET(resultP, 0, sizeof(resultP));
    XMEMSET(&userContext, 0, sizeof(FSPSM_ST));

    if (wc_AesInit(enc, NULL, devId) != 0) {
        ret = -1;
        goto out;
    }
    if (wc_AesInit(dec, NULL, devId) != 0) {
        ret = -2;
        goto out;
    }

    result = wc_AesGcmSetKey(enc,
        (byte*)aes256_key, WC_AES_BLOCK_SIZE*2);
    if (result != 0) {
        ret = -3;
        goto out;
    }

    /* AES-GCM encrypt and decrypt both use AES encrypt internally */
    result = wc_AesGcmEncrypt(enc, resultC, p, sizeof(p),
                                (byte*)iv1, sizeof(iv1),
                                resultT, sizeof(resultT), a, sizeof(a));

    if (result != 0) {
        ret = -4;
        goto out;
    }

    result = wc_AesGcmSetKey(dec,
            (byte*)aes256_key, WC_AES_BLOCK_SIZE*2);
    if (result != 0) {
        ret = -7;
        goto out;
    } else {
        dec->ctx.keySize = (word32)enc->keylen;
    }

    result = wc_AesGcmDecrypt(dec, resultP, resultC, sizeof(c1),
                iv1, sizeof(iv1), resultT, sizeof(resultT),
                 a, sizeof(a));
    if (result != 0){
        ret = -8;
        goto out;
    }
    if (XMEMCMP(p, resultP, sizeof(p))) {
        ret = -9;
        goto out;
    }

    XMEMSET(resultT, 0, sizeof(resultT));
    XMEMSET(resultC, 0, sizeof(resultC));
    XMEMSET(resultP, 0, sizeof(resultP));

    wc_AesGcmSetKey(enc,
        (byte*)aes256_key, WC_AES_BLOCK_SIZE*2);
    /* AES-GCM encrypt and decrypt both use AES encrypt internally */
    result = wc_AesGcmEncrypt(enc, resultC, p, sizeof(p),
                                (byte*)iv1, sizeof(iv1),
                                resultT + 1, sizeof(resultT) - 1,
                                a, sizeof(a));
    if (result != 0) {
        ret = -10;
        goto out;
    }

    result = wc_AesGcmDecrypt(enc, resultP, resultC, sizeof(p),
              iv1, sizeof(iv1), resultT + 1, sizeof(resultT) - 1,
              a, sizeof(a));

    if (result != 0) {
        ret = -11;
        goto out;
    }
    if (XMEMCMP(p, resultP, sizeof(p))) {
        ret = -12;
        goto out;
    }

    ret = 0;

  out:
    wc_AesFree(enc);
    wc_AesFree(dec);

    if (prnt) {
        RESULT_STR(ret)
    }

    return ret;
}

static void tskAes256_Gcm_Test(void *pvParam)
{
    int ret = 0;
    Info *p = (Info*)pvParam;

    while (exit_loop == 0) {
        ret = sce_aesgcm256_test(0, &p->aes_key, p->devId);
        vTaskDelay(10/portTICK_PERIOD_MS);
        if (ret != 0) {
            printf(" result was not good(%d). sce_aesgcm256_test\n", ret);
            Aes256_Gcm_multTst_rslt = 1;
        }
    }

    xSemaphoreGive(exit_semaph);
    vTaskDelete(NULL);
}
#endif

#if defined(WOLFSSL_AES_128)

static int sce_aesgcm128_test(int prnt, FSPSM_AES_PWKEY aes128_key, int devId)
{
    Aes enc[1];
    Aes dec[1];
    FSPSM_ST userContext;

    /*
     * This is Test Case 16 from the document Galois/
     * Counter Mode of Operation (GCM) by McGrew and
     * Viega.
     */
    WOLFSSL_SMALL_STACK_STATIC const byte p[] =
    {
        0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5,
        0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26, 0x9a,
        0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda,
        0x2e, 0x4c, 0x30, 0x3d, 0x8a, 0x31, 0x8a, 0x72,
        0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53,
        0x2f, 0xcf, 0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25,
        0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57,
        0xba, 0x63, 0x7b, 0x39
    };

    WOLFSSL_SMALL_STACK_STATIC const byte t1[] =
    {
        0x76, 0xfc, 0x6e, 0xce, 0x0f, 0x4e, 0x17, 0x68,
        0xcd, 0xdf, 0x88, 0x53, 0xbb, 0x2d, 0x55, 0x1b
    };

    /* The following is an interesting test case from the example
     * FIPS test vectors for AES-GCM. IVlen = 1 byte */
    WOLFSSL_SMALL_STACK_STATIC const byte p3[] =
    {
        0x57, 0xce, 0x45, 0x1f, 0xa5, 0xe2, 0x35, 0xa5,
        0x8e, 0x1a, 0xa2, 0x3b, 0x77, 0xcb, 0xaf, 0xe2
    };

    WOLFSSL_SMALL_STACK_STATIC const byte iv3[] =
    {
        0xca
    };

    WOLFSSL_SMALL_STACK_STATIC const byte c3[] =
    {
        0x6b, 0x5f, 0xb3, 0x9d, 0xc1, 0xc5, 0x7a, 0x4f,
        0xf3, 0x51, 0x4d, 0xc2, 0xd5, 0xf0, 0xd0, 0x07
    };

    WOLFSSL_SMALL_STACK_STATIC const byte a3[] =
    {
        0x40, 0xfc, 0xdc, 0xd7, 0x4a, 0xd7, 0x8b, 0xf1,
        0x3e, 0x7c, 0x60, 0x55, 0x50, 0x51, 0xdd, 0x54
    };

    WOLFSSL_SMALL_STACK_STATIC const byte t3[] =
    {
        0x06, 0x90, 0xed, 0x01, 0x34, 0xdd, 0xc6, 0x95,
        0x31, 0x2e, 0x2a, 0xf9, 0x57, 0x7a, 0x1e, 0xa6
    };

    byte resultT[sizeof(t1)];
    byte resultP[sizeof(p) + WC_AES_BLOCK_SIZE];
    byte resultC[sizeof(p) + WC_AES_BLOCK_SIZE];
    int  result = 0;
    int ret;

    (void) result;

    if (prnt) {
        printf(" sce_aes128_gcm_test() ");
    }

    XMEMSET(resultT, 0, sizeof(resultT));
    XMEMSET(resultC, 0, sizeof(resultC));
    XMEMSET(resultP, 0, sizeof(resultP));
    XMEMSET(&userContext, 0, sizeof(FSPSM_ST));

    if (wc_AesInit(enc, NULL, devId) != 0) {
        ret = -1;
        goto out;
    }

    if (wc_AesInit(dec, NULL, devId) != 0) {
        ret = -2;
        goto out;
    }

    wc_AesGcmSetKey(enc, (byte*)aes128_key, WC_AES_BLOCK_SIZE);
    if (result != 0) {
        ret = -3;
        goto out;
    }
    /* AES-GCM encrypt and decrypt both use AES encrypt internally */
    result = wc_AesGcmEncrypt(enc, resultC, p3, sizeof(p3), iv3, sizeof(iv3),
                                        resultT, sizeof(t3), a3, sizeof(a3));
    if (result != 0) {
        ret = -4;
        goto out;
    }


    result = wc_AesGcmDecrypt(enc, resultP, resultC, sizeof(c3),
                      iv3, sizeof(iv3), resultT, sizeof(t3), a3, sizeof(a3));
    if (result != 0) {
        ret = -5;
        goto out;
    }
    if (XMEMCMP(p3, resultP, sizeof(p3))) {
        ret = -6;
        goto out;
    }

    ret = 0;

  out:
    wc_AesFree(enc);
    wc_AesFree(dec);

    if (prnt) {
        RESULT_STR(ret)
    }

    return ret;
}

static void tskAes128_Gcm_Test(void *pvParam)
{
    int ret = 0;
    Info *p = (Info*)pvParam;

    while (exit_loop == 0) {
        ret = sce_aesgcm128_test(0, &p->aes_key, p->devId);
        vTaskDelay(10/portTICK_PERIOD_MS);
        if (ret != 0) {
            printf(" result was not good(%d). sce_aesgcm128_test\n", ret);
            Aes128_Gcm_multTst_rslt = 1;
        }
    }

    xSemaphoreGive(exit_semaph);
    vTaskDelete(NULL);
}

#endif

#if defined(WOLFSSL_AES_128) || defined(WOLFSSL_AES_256)

#define SCE_AESGCM_MISALIGNED_SZ    32

/* AES-GCM over misaligned AAD/data buffers, using a real SCE wrapped key
 * (unlike the portable aesgcm_misaligned_test(), a plaintext key never
 * reaches the SCE hardware path). Regression test for the AAD-alignment
 * fix in wc_fspsm_AesGcmEncrypt()/wc_fspsm_AesGcmDecrypt(). */
static int sce_aesgcm_misaligned_test(int prnt, FSPSM_AES_PWKEY aes_key,
                                                    word32 keySz, int devId)
{
    Aes aes[1];
    WOLFSSL_SMALL_STACK_STATIC const byte iv[] =
    {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
        0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b
    };
    byte input[SCE_AESGCM_MISALIGNED_SZ + WC_AES_BLOCK_SIZE];
    byte aad[SCE_AESGCM_MISALIGNED_SZ + WC_AES_BLOCK_SIZE];
    byte cipher[SCE_AESGCM_MISALIGNED_SZ + WC_AES_BLOCK_SIZE];
    byte plain[SCE_AESGCM_MISALIGNED_SZ + WC_AES_BLOCK_SIZE];
    byte tag[WC_AES_BLOCK_SIZE];
    byte refCipher[SCE_AESGCM_MISALIGNED_SZ];
    byte refTag[WC_AES_BLOCK_SIZE];
    int off;
    int i;
    int ret;

    if (prnt) {
        printf(keySz == WC_AES_BLOCK_SIZE ?
            " sce_aesgcm128_misaligned_test() " :
            " sce_aesgcm256_misaligned_test() ");
    }

    if (wc_AesInit(aes, NULL, devId) != 0) {
        ret = -1;
        goto out;
    }

    for (off = 0; off < (int)WC_AES_BLOCK_SIZE; off++) {
        byte* p = input + off;
        byte* a = aad + off;
        byte* c = cipher + off;
        byte* d = plain + off;

        XMEMSET(input, 0, sizeof(input));
        XMEMSET(aad, 0, sizeof(aad));
        XMEMSET(cipher, 0, sizeof(cipher));
        XMEMSET(plain, 0, sizeof(plain));
        XMEMSET(tag, 0, sizeof(tag));

        for (i = 0; i < SCE_AESGCM_MISALIGNED_SZ; i++) {
            p[i] = (byte)i;
            a[i] = (byte)(0x80 + i);
        }

        if (wc_AesGcmSetKey(aes, (byte*)aes_key, keySz) != 0) {
            ret = -2;
            goto out;
        }
        if (wc_AesGcmEncrypt(aes, c, p, SCE_AESGCM_MISALIGNED_SZ, iv,
                (word32)sizeof(iv), tag, WC_AES_BLOCK_SIZE, a,
                SCE_AESGCM_MISALIGNED_SZ) != 0) {
            ret = -3;
            goto out;
        }

        /* The aligned pass sets the expected result for every other
         * offset. */
        if (off == 0) {
            XMEMCPY(refCipher, c, SCE_AESGCM_MISALIGNED_SZ);
            XMEMCPY(refTag, tag, WC_AES_BLOCK_SIZE);
        }
        else if ((XMEMCMP(refCipher, c, SCE_AESGCM_MISALIGNED_SZ) != 0) ||
                 (XMEMCMP(refTag, tag, WC_AES_BLOCK_SIZE) != 0)) {
            ret = -4;
            goto out;
        }

        if (wc_AesGcmSetKey(aes, (byte*)aes_key, keySz) != 0) {
            ret = -5;
            goto out;
        }
        if (wc_AesGcmDecrypt(aes, d, c, SCE_AESGCM_MISALIGNED_SZ, iv,
                (word32)sizeof(iv), tag, WC_AES_BLOCK_SIZE, a,
                SCE_AESGCM_MISALIGNED_SZ) != 0) {
            ret = -6;
            goto out;
        }
        if (XMEMCMP(p, d, SCE_AESGCM_MISALIGNED_SZ) != 0) {
            ret = -7;
            goto out;
        }
    }

    ret = 0;

  out:
    wc_AesFree(aes);

    if (prnt) {
        RESULT_STR(ret)
    }

    return ret;
}

#undef SCE_AESGCM_MISALIGNED_SZ

#endif /* WOLFSSL_AES_128 || WOLFSSL_AES_256 */

#if !defined(NO_RSA)

/* testing rsa sign/verify w/ rsa 2048 bit key */
#define TEST_STRING     "Everyone gets Friday off."
#define TEST_STRING2    "Everyone gets Friday ofv."
#define TEST_STRING_SZ   25
#define RSA_TEST_BYTES   256 /* up to 2048-bit key */

static int sce_rsa_test(int prnt, int keySize, int devId)
{
    int ret = 0;

    RsaKey *key = (RsaKey *)XMALLOC(sizeof *key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_RNG rng;
    const char inStr [] = TEST_STRING;
    const char inStr2[] = TEST_STRING2;
    const word32 inLen = (word32)TEST_STRING_SZ;
    const word32 outSz = RSA_TEST_BYTES;
    byte *in = NULL;
    byte *in2 = NULL;
    byte *out= NULL;
    byte *out2 = NULL;

    in = (byte*)XMALLOC(inLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    in2 = (byte*)XMALLOC(inLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    out= (byte*)XMALLOC(outSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    out2 = (byte*)XMALLOC(outSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    (void) prnt;

    if (key == NULL || in == NULL || out == NULL ||
        in2 == NULL || out2 == NULL) {
        ret = -1;
        goto out;
    }

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(key, 0, sizeof *key);
    XMEMCPY(in, inStr, inLen);
    XMEMCPY(in2, inStr2, inLen);
    XMEMSET(out,  0, outSz);
    XMEMSET(out2, 0, outSz);

    ret = wc_InitRsaKey_ex(key, NULL, devId);
    if (ret != 0) {
        goto out;
    }

    if ((ret = wc_InitRng(&rng)) != 0)
        goto out;

    if ((ret = wc_RsaSetRNG(key, &rng)) != 0)
        goto out;

    /* make rsa key by SCE */
    if ((ret = wc_MakeRsaKey(key, keySize, 65537, &rng)) != 0) {
        goto out;
    }

    ret = wc_RsaPublicEncrypt(in, inLen, out, outSz, key, &rng);
    if (ret < 0) {
        goto out;
    }

    ret = wc_RsaPrivateDecrypt(out, (word32)(keySize/8), out2, outSz, key);
    if (ret < 0) {
        ret = -1;
        goto out;
    }
    if (XMEMCMP(in, out2, inLen) != 0) {
        ret = -2;
        goto out;
    }

    ret = 0;
out:
    if (key != NULL) {
        wc_FreeRsaKey(key);
        XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    XFREE(in, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(in2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(out, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(out2, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

static int sce_rsa_SignVerify_test(int prnt, int keySize, int devId)
{
    int ret = 0;

    RsaKey *key = (RsaKey *)XMALLOC(sizeof *key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_RNG rng;
    const char inStr [] = TEST_STRING;
    const char inStr2[] = TEST_STRING2;
    const word32 inLen = (word32)TEST_STRING_SZ;
    const word32 outSz = RSA_TEST_BYTES;

    byte *in = NULL;
    byte *in2 = NULL;
    byte *out= NULL;

    in = (byte*)XMALLOC(inLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    in2 = (byte*)XMALLOC(inLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    out= (byte*)XMALLOC(outSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    (void) prnt;

    if (key == NULL || in == NULL || out == NULL) {
        ret = -1;
        goto out;
    }

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(key, 0, sizeof *key);
    XMEMCPY(in, inStr, inLen);
    XMEMCPY(in2, inStr2, inLen);

    ret = wc_InitRsaKey_ex(key, NULL, devId);
    if (ret != 0) {
        goto out;
    }

    if ((ret = wc_InitRng(&rng)) != 0)
        goto out;

    if ((ret = wc_RsaSetRNG(key, &rng)) != 0)
        goto out;

    /* make rsa key by SCE */
    if ((ret = wc_MakeRsaKey(key, keySize, 65537, &rng)) != 0) {
        goto out;
    }

    gCbInfo.keyflgs_crypt.bits.message_type = 0;
    ret = wc_RsaSSL_Sign(in, inLen, out, outSz, key, &rng);
    if (ret < 0) {
        goto out;
    }

    /* this should fail */
    ret = wc_RsaSSL_Verify(in2, inLen, out, (word32)(keySize/8), key);
    if (ret != FSP_ERR_CRYPTO_SCE_AUTHENTICATION) {
        ret = -1;
        goto out;
    }
    /* this should succeed */
    ret = wc_RsaSSL_Verify(in, inLen, out, (word32)(keySize/8), key);
    if (ret < 0) {
        ret = -1;
        goto out;
    }
    ret = 0;
  out:
    if (key != NULL) {
        wc_FreeRsaKey(key);
        XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    XFREE(in, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(in2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(out, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}
#endif

int sce_crypt_test()
{
    int ret = 0;
    int devId = INVALID_DEVID;
    fsp_err_t err;

    Clr_CallbackCtx(&gCbInfo);
    Clr_CallbackCtx(&gCbInfo_a);

    /* sets wrapped aes key */
    gCbInfo.wrapped_key_aes128 = &g_user_aes128_key_index1;
    gCbInfo.wrapped_key_aes256 = &g_user_aes256_key_index1;
    /* Aes Key Gen */
    SCE_KeyGeneration(&gCbInfo);

    /* Rsa Key Gen */
    err = R_SCE_RSA1024_WrappedKeyPairGenerate(&g_wrapped_pair_1024key);
    if (err == FSP_SUCCESS) {
        /* sets wrapped rsa 1024 bits key */
        gCbInfo.wrapped_key_rsapri1024 =
                &g_wrapped_pair_1024key.priv_key;
        gCbInfo.wrapped_key_rsapub1024 =
                &g_wrapped_pair_1024key.pub_key;
    }

    err = R_SCE_RSA2048_WrappedKeyPairGenerate(&g_wrapped_pair_2048key);
    if (err == FSP_SUCCESS) {
        /* sets wrapped rsa 1024 bits key */
        gCbInfo.wrapped_key_rsapri2048 =
                &g_wrapped_pair_2048key.priv_key;
        gCbInfo.wrapped_key_rsapub2048 =
                &g_wrapped_pair_2048key.pub_key;
    }

    /* Key generation for multi testing */
    gCbInfo_a.wrapped_key_aes128 = &g_user_aes128_key_index2;
    gCbInfo_a.wrapped_key_aes256 = &g_user_aes256_key_index2;
    SCE_KeyGeneration(&gCbInfo_a);

    ret = wc_CryptoCb_CryptInitRenesasCmn(NULL, &gCbInfo);
    if ( ret > 0) {
        devId = ret;
        ret = 0;
    }
    if (ret == 0) {
         printf(" sce_rsa_test(512)(this will be done"
              " by SW because SCE doesn't support 512 bits key size.)");
         ret = sce_rsa_test(1, 512, devId);
         RESULT_STR(ret)
    }

    if (ret == 0) {
        printf(" sce_rsa_test(1024)");
        gCbInfo.keyflgs_crypt.bits.rsapri1024_installedkey_set = 1;
        gCbInfo.keyflgs_crypt.bits.rsapub1024_installedkey_set = 1;
        gCbInfo.keyflgs_crypt.bits.rsapri2048_installedkey_set = 0;
        gCbInfo.keyflgs_crypt.bits.rsapub2048_installedkey_set = 0;
        ret = sce_rsa_test(1, 1024, devId);
        RESULT_STR(ret)
    }

    if (ret == 0) {
        printf(" sce_rsa_SignVerify_test(1024)");
        ret = sce_rsa_SignVerify_test(1, 1024, devId);
        RESULT_STR(ret)
    }

    if (ret == 0) {
        printf(" sce_rsa_test(2048)");
        gCbInfo.keyflgs_crypt.bits.rsapri1024_installedkey_set = 0;
        gCbInfo.keyflgs_crypt.bits.rsapub1024_installedkey_set = 0;
        gCbInfo.keyflgs_crypt.bits.rsapri2048_installedkey_set = 1;
        gCbInfo.keyflgs_crypt.bits.rsapub2048_installedkey_set = 1;
        ret = sce_rsa_test(1, 2048, devId);
        RESULT_STR(ret)
    }

    if (ret == 0 && err == FSP_SUCCESS) {
        printf(" sce_rsa_SignVerify_test(2048)");
        ret = sce_rsa_SignVerify_test(1, 2048, devId);
        RESULT_STR(ret)
    }

#ifndef NO_SHA256
    printf(" sha256_test()");
    ret = sha256_test();
    RESULT_STR(ret)
#endif
    ret = sce_aes_cbc_test(1, &g_user_aes128_key_index1, devId);
    if (ret == 0) {
        ret = sce_aes256_test(1, &g_user_aes256_key_index1, devId);
    }
    if (ret == 0) {
        ret = sce_aesgcm128_test(1, &g_user_aes128_key_index1, devId);
    }

    if (ret == 0) {
        ret = sce_aesgcm256_test(1, &g_user_aes256_key_index1, devId);
    }

#if defined(WOLFSSL_AES_128)
    if (ret == 0) {
        ret = sce_aesgcm_misaligned_test(1, &g_user_aes128_key_index1,
                WC_AES_BLOCK_SIZE, devId);
    }
#endif

#if defined(WOLFSSL_AES_256)
    if (ret == 0) {
        ret = sce_aesgcm_misaligned_test(1, &g_user_aes256_key_index1,
                WC_AES_BLOCK_SIZE*2, devId);
    }
#endif
    printf(" \n");
    if (ret == 0) {
        printf(" multi sha thread test\n");
        ret = sce_crypt_sha256_multitest();
    }
    if (ret == 0) {
        printf(" multi Aes cbc thread test\n");
        ret = sce_crypt_AesCbc_multitest(devId);
    }
    if (ret == 0) {
        printf(" multi Aes Gcm thread test\n");
        ret = sce_crypt_AesGcm_multitest(devId);
    }
    if (ret == 0) {
        printf(" multi sha aescbc aesgcm thread test\n");
        sce_crypt_Sha_AesCbcGcm_multitest(devId);
    } else
        ret = -1;

    wc_CryptoCb_CleanupRenesasCmn(&devId);
    Clr_CallbackCtx(&gCbInfo);
    Clr_CallbackCtx(&gCbInfo_a);

    return ret;
}

#ifndef NO_SHA256

void tskSha256_Test1(void *pvParam)
{
    int ret = 0;
    (void)pvParam;

    while (exit_loop == 0) {
        ret = sha256_test();
        vTaskDelay(10/portTICK_PERIOD_MS);
        if (ret != 0) {
            printf(" result was not good(%d). sha_test\n", ret);
            sha256_multTst_rslt1 = 1;
        }
    }

    xSemaphoreGive(exit_semaph);
    vTaskDelete(NULL);
}

static void tskSha256_Test2(void *pvParam)
{
    int ret = 0;
    (void)pvParam;

    while (exit_loop == 0) {
        ret = sha256_test();
        vTaskDelay(10/portTICK_PERIOD_MS);
        if (ret != 0) {
            printf(" result was not good(%d). sha256_test\n", ret);
            sha256_multTst_rslt2 = 1;
        }
    }

    xSemaphoreGive(exit_semaph);
    vTaskDelete(NULL);
}
#endif

int sce_crypt_sha256_multitest()
{
    int ret = 0;
    int num = 0;
    int i;
    BaseType_t xRet;

#ifndef NO_SHA256
    num+=2;
#endif
    exit_loop = 0;
    sha256_multTst_rslt1 = 0;
    sha256_multTst_rslt2 = 0;

    exit_semaph = xSemaphoreCreateCounting((UBaseType_t)num, 0);
    xRet = pdPASS;

#ifndef NO_SHA256
    xRet = xTaskCreate(tskSha256_Test1, "sha256_test1",
                                        STACK_SIZE, NULL, 2, NULL);
    if (xRet == pdPASS)
        xRet = xTaskCreate(tskSha256_Test2, "sha256_test2",
                                        STACK_SIZE, NULL, 3, NULL);
#endif

    if (xRet == pdPASS) {
        printf(" Waiting for completing tasks ...");
        vTaskDelay(10000/portTICK_PERIOD_MS);
        exit_loop = true;

        for (i = 0; i < num; i++) {
            if(!xSemaphoreTake(exit_semaph, 2000/portTICK_PERIOD_MS)) {
                printf("exit semaphore not released by test task");
                ret = -1;
                xRet = pdFAIL;
            }
        }
    }

    vSemaphoreDelete(exit_semaph);

    if ((xRet == pdPASS) &&
       (sha256_multTst_rslt1 == 0 && sha256_multTst_rslt2 == 0))
        ret = 0;
    else
        ret = -1;

    RESULT_STR(ret)

    return ret;
}


int sce_crypt_AesCbc_multitest(int devId)
{
    int ret = 0;
    int num = 0;
    int i;
    Info info_aes1;
    Info info_aes2;
    Info info_aes256_1;
    Info info_aes256_2;
    BaseType_t xRet;

#if defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128)
    num+=2;
#endif
#if defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256)
    num+=2;
#endif
    exit_loop = 0;
    Aes128_Cbc_multTst_rslt = 0;
    Aes256_Cbc_multTst_rslt = 0;

    exit_semaph = xSemaphoreCreateCounting((UBaseType_t)num, 0);
    xRet = pdPASS;
    info_aes1.devId = devId;
    info_aes2.devId = devId;
    info_aes256_1.devId = devId;
    info_aes256_2.devId = devId;

#if defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128)
    XMEMCPY(&info_aes1.aes_key, &g_user_aes128_key_index1,
                                            sizeof(sce_aes_wrapped_key_t));
    xRet = xTaskCreate(tskAes128_Cbc_Test, "aes_cbc_tes1t",
                                    STACK_SIZE, &info_aes1, 3, NULL);
#endif
#if defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128)
    XMEMCPY(&info_aes2.aes_key, &g_user_aes128_key_index2,
                                            sizeof(sce_aes_wrapped_key_t));
    if (xRet == pdPASS)
        xRet = xTaskCreate(tskAes128_Cbc_Test, "aes_cbc_test2",
                                    STACK_SIZE, &info_aes2, 3, NULL);
#endif

#if defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256)
    XMEMCPY(&info_aes256_1.aes_key, &g_user_aes256_key_index1,
                                            sizeof(sce_aes_wrapped_key_t));
    if (xRet == pdPASS)
        xRet = xTaskCreate(tskAes256_Cbc_Test, "aes256_cbc_test1",
                                    STACK_SIZE, &info_aes256_1, 3, NULL);
#endif
#if defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256)
    XMEMCPY(&info_aes256_2.aes_key, &g_user_aes256_key_index2,
                                            sizeof(sce_aes_wrapped_key_t));
    if (xRet == pdPASS)
        xRet = xTaskCreate(tskAes256_Cbc_Test, "aes256_cbc_test2",
                                    STACK_SIZE, &info_aes256_2, 3, NULL);
#endif

    if (xRet == pdPASS) {
    printf(" Waiting for completing tasks ...   ");
        vTaskDelay(10000/portTICK_PERIOD_MS);
        exit_loop = 1;

        for (i = 0; i < num; i++) {
            if(!xSemaphoreTake(exit_semaph, 2000/portTICK_PERIOD_MS)) {
                printf("exit semaphore not released by test task");
                ret = -1;
                xRet = pdFAIL;
            }
        }
    }

    vSemaphoreDelete(exit_semaph);

    if ((xRet == pdPASS) &&
       (Aes128_Cbc_multTst_rslt == 0 && Aes256_Cbc_multTst_rslt == 0))
        ret = 0;
    else
        ret = -1;

    RESULT_STR(ret)

    return ret;
}


int sce_crypt_AesGcm_multitest(int devId)
{
    int ret = 0;
    int num = 0;
    int i;
    Info info_aes1;
    Info info_aes2;
    Info info_aes256_1;
    Info info_aes256_2;
    BaseType_t xRet;

#if defined(WOLFSSL_AES_128)
    num+=2;
#endif
#if defined(WOLFSSL_AES_256)
    num+=2;
#endif

    exit_loop = 0;
    Aes128_Gcm_multTst_rslt = 0;
    Aes256_Gcm_multTst_rslt = 0;

    exit_semaph = xSemaphoreCreateCounting((UBaseType_t)num, 0);
    xRet = pdPASS;
    info_aes1.devId = devId;
    info_aes2.devId = devId;
    info_aes256_1.devId = devId;
    info_aes256_2.devId = devId;
#if defined(WOLFSSL_AES_128)
    XMEMCPY(&info_aes1.aes_key, &g_user_aes128_key_index1,
                                    sizeof(sce_aes_wrapped_key_t));
    xTaskCreate(tskAes128_Gcm_Test, "aes128_gcm_test1",
                                    STACK_SIZE, &info_aes1, 3, NULL);
#endif

#if defined(WOLFSSL_AES_128)
    XMEMCPY(&info_aes2.aes_key, &g_user_aes128_key_index2,
                                        sizeof(sce_aes_wrapped_key_t));
    if (xRet == pdPASS)
        xRet = xTaskCreate(tskAes128_Gcm_Test, "aes128_gcm_test2",
                                        STACK_SIZE, &info_aes2, 3, NULL);
#endif

#if defined(WOLFSSL_AES_256)
    XMEMCPY(&info_aes256_1.aes_key, &g_user_aes256_key_index1,
                                        sizeof(sce_aes_wrapped_key_t));
    if (xRet == pdPASS)
        xRet = xTaskCreate(tskAes256_Gcm_Test, "aes256_gcm_test1",
                                    STACK_SIZE, &info_aes256_1, 3, NULL);
#endif

#if defined(WOLFSSL_AES_256)
    XMEMCPY(&info_aes256_2.aes_key, &g_user_aes256_key_index2,
                                        sizeof(sce_aes_wrapped_key_t));
    if (xRet == pdPASS)
        xRet = xTaskCreate(tskAes256_Gcm_Test, "aes256_gcm_test2",
                                    STACK_SIZE, &info_aes256_2, 3, NULL);
#endif

    if (xRet == pdPASS) {
        printf(" Waiting for completing tasks ...   ");
        vTaskDelay(10000/portTICK_PERIOD_MS);
        exit_loop = 1;

        for (i = 0; i < num; i++) {
            if(!xSemaphoreTake(exit_semaph, 2000/portTICK_PERIOD_MS)) {
                printf("exit semaphore not released by test task");
                ret = -1;
                xRet = pdFAIL;
            }
        }
    }

    vSemaphoreDelete(exit_semaph);

    if ((xRet == pdPASS) &&
        (Aes128_Gcm_multTst_rslt == 0 && Aes256_Gcm_multTst_rslt == 0))
        ret = 0;
    else
        ret = -1;

    RESULT_STR(ret)

    return ret;
}

int sce_crypt_Sha_AesCbcGcm_multitest(int devId)
{
    int ret = 0;
    int num = 0;
    int i;
    Info info_aes128cbc;
    Info info_aes128gcm;
    Info info_aes256cbc;
    Info info_aes256gcm;
    BaseType_t xRet;

#ifndef NO_SHA256
    num+=2;
#endif

#if defined(WOLFSSL_AES_128)
    num+=2;
#endif
#if defined(WOLFSSL_AES_256)
    num+=2;
#endif

    exit_loop = 0;
    sha256_multTst_rslt1 = 0;
    sha256_multTst_rslt2 = 0;
    Aes128_Cbc_multTst_rslt = 0;
    Aes256_Cbc_multTst_rslt = 0;
    Aes128_Gcm_multTst_rslt = 0;
    Aes256_Gcm_multTst_rslt = 0;

    exit_semaph = xSemaphoreCreateCounting((UBaseType_t)num, 0);
    xRet = pdPASS;
    info_aes128cbc.devId = devId;
    info_aes128gcm.devId = devId;
    info_aes256cbc.devId = devId;
    info_aes256gcm.devId = devId;
#ifndef NO_SHA256
    xRet = xTaskCreate(tskSha256_Test1, "sha256_test1",
                                            STACK_SIZE, NULL, 3, NULL);

    if (xRet == pdPASS)
        xRet = xTaskCreate(tskSha256_Test2, "sha256_test2",
                                            STACK_SIZE, NULL, 3, NULL);
#endif

#if defined(WOLFSSL_AES_128)
    XMEMCPY(&info_aes128cbc.aes_key, &g_user_aes128_key_index1,
                                                sizeof(sce_aes_wrapped_key_t));
    if (xRet == pdPASS)
        xRet = xTaskCreate(tskAes128_Cbc_Test, "aes128_cbc_test1",
                                    STACK_SIZE, &info_aes128cbc, 3, NULL);
#endif

#if defined(WOLFSSL_AES_128)
    XMEMCPY(&info_aes128gcm.aes_key, &g_user_aes128_key_index2,
                                                sizeof(sce_aes_wrapped_key_t));
    if (xRet == pdPASS)
        xRet = xTaskCreate(tskAes128_Gcm_Test, "aes128_gcm_test2",
                                    STACK_SIZE, &info_aes128gcm, 3, NULL);
#endif

#if defined(WOLFSSL_AES_256)
    XMEMCPY(&info_aes256cbc.aes_key, &g_user_aes256_key_index1,
                                                sizeof(sce_aes_wrapped_key_t));
    if (xRet == pdPASS)
        xRet = xTaskCreate(tskAes256_Cbc_Test, "aes256_cbc_test1",
                                    STACK_SIZE, &info_aes256cbc, 3, NULL);
#endif

#if defined(WOLFSSL_AES_256)
    XMEMCPY(&info_aes256gcm.aes_key, &g_user_aes256_key_index2,
                                                sizeof(sce_aes_wrapped_key_t));
    if (xRet == pdPASS)
        xRet = xTaskCreate(tskAes256_Gcm_Test, "aes256_gcm_test2",
                                    STACK_SIZE, &info_aes256gcm, 3, NULL);
#endif

    if (xRet == pdPASS) {
        printf(" Waiting for completing tasks ...   ");
        vTaskDelay(10000/portTICK_PERIOD_MS);
        exit_loop = 1;

        for (i = 0; i < num; i++) {
            if(!xSemaphoreTake(exit_semaph, 2000/portTICK_PERIOD_MS)) {
                printf("exit semaphore not released by test task");
                ret = -1;
                xRet = pdFAIL;
            }
        }
    }

    vSemaphoreDelete(exit_semaph);

    if ((xRet == pdPASS) &&
        (Aes128_Gcm_multTst_rslt == 0 && Aes256_Gcm_multTst_rslt == 0) &&
        (sha256_multTst_rslt1 == 0 && sha256_multTst_rslt2 == 0)) {

        ret = 0;
    }
    else {
        ret = -1;
    }

    RESULT_STR(ret)

    return ret;
}
#endif /* WOLFSSL_RENESAS_SCEPROTECT_CRYPTONLY */

#if defined(WOLFSSL_RENESAS_FSPSM_TLS) && defined(WOLFSSL_RENESAS_FSPSM_ECC)

#include <wolfssl/ssl.h>
#include <wolfssl/internal.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/port/Renesas/renesas_fspsm_internal.h>

#define SCE_RS_SZ   (HW_SCE_ECDSA_DATA_BYTE_SIZE / 2)
#define SCE_DER_MAX (2 + 2 * (2 + SCE_RS_SZ + 1))

/* Write an INTEGER body: optional 0x00 sign pad, then valSz value bytes. */
static word32 sce_fill_int(byte* buf, byte* val, word32 valSz, int pad,
                           byte seed)
{
    word32 i;
    word32 idx = 0;

    for (i = 0; i < valSz; i++) {
        val[i] = (byte)(seed + i);
    }
    val[0] = pad ? (byte)(0x80 | seed) : (byte)(seed & 0x7F);
    if (pad) {
        buf[idx++] = 0x00;
    }
    XMEMCPY(&buf[idx], val, valSz);
    return idx + valSz;
}

/* Build DER SEQUENCE { INTEGER r, INTEGER s } */
static word32 sce_build_der_sig(byte* out, const byte* r, word32 rSz,
                                const byte* s, word32 sSz)
{
    word32 idx = 0;

    out[idx++] = 0x30;
    out[idx++] = (byte)(2 + rSz + 2 + sSz);
    out[idx++] = 0x02;
    out[idx++] = (byte)rSz;
    XMEMCPY(&out[idx], r, rSz);
    idx += rSz;
    out[idx++] = 0x02;
    out[idx++] = (byte)sSz;
    XMEMCPY(&out[idx], s, sSz);
    idx += sSz;
    return idx;
}

/* A signature the converter refuses must come back from both verify entry
 * points with the converter's error, before the SCE is used. */
static int sce_ecc_sig_entry_reject(WOLFSSL* ssl, const byte* sig,
                                    word32 sigSz)
{
    byte raw[HW_SCE_ECDSA_DATA_BYTE_SIZE];
    byte hash[WC_SHA256_DIGEST_SIZE];
    byte cert[16];
    byte encKeyIdx[16];
    int  expected;
    int  ret;
    int  result = 1;

    XMEMSET(hash, 0, sizeof(hash));
    XMEMSET(cert, 0, sizeof(cert));

    expected = fspsm_EccSigDerToRaw(sig, sigSz, raw);
    if (expected >= 0) {
        return -(int)__LINE__;
    }

    /* ctx NULL: the SCE is not reached even if the conversion were skipped */
    ret = wc_fspsm_EccVerifyTLS(ssl, sig, sigSz, hash, sizeof(hash), NULL, 0,
                                &result, NULL);
    if (ret != expected || result != 0) {
        return -(int)__LINE__;
    }

    /* SCE errors are positive FSP codes, so a match proves the early exit */
    ret = wc_fspsm_tls_CertVerify(cert, sizeof(cert), sig, sigSz, 0, 0, 0, 0,
                                  encKeyIdx);
    if (ret != expected) {
        return -(int)__LINE__;
    }

    return 0;
}

int sce_ecc_sig_der_to_raw_test(void)
{
    /* r value size, r sign pad, s value size, s sign pad */
    static const struct {
        word32 rSz; int rPad; word32 sSz; int sPad;
    } ok[] = {
        { SCE_RS_SZ,     0, SCE_RS_SZ,     0 },
        { SCE_RS_SZ,     1, SCE_RS_SZ,     1 },
        { SCE_RS_SZ - 1, 0, SCE_RS_SZ - 1, 0 },
        { SCE_RS_SZ - 1, 1, SCE_RS_SZ - 1, 1 },
        { SCE_RS_SZ - 1, 0, SCE_RS_SZ,     1 },
        { SCE_RS_SZ,     1, SCE_RS_SZ - 1, 0 },
    };
    byte   der[SCE_DER_MAX];
    byte   rBuf[SCE_RS_SZ + 1];
    byte   sBuf[SCE_RS_SZ + 1];
    byte   rVal[SCE_RS_SZ + 1];
    byte   sVal[SCE_RS_SZ + 1];
    byte   raw[HW_SCE_ECDSA_DATA_BYTE_SIZE];
    byte   expect[HW_SCE_ECDSA_DATA_BYTE_SIZE];
    byte   encKeyIdx[16];
    word32 rLen;
    word32 sLen;
    word32 derSz = 0;
    word32 i;
    WOLFSSL* ssl = NULL;
    int    ret = 0;

    /* valid inputs: exact raw r || s output */
    for (i = 0; ret == 0 && i < sizeof(ok) / sizeof(ok[0]); i++) {
        rLen = sce_fill_int(rBuf, rVal, ok[i].rSz, ok[i].rPad, 0x11);
        sLen = sce_fill_int(sBuf, sVal, ok[i].sSz, ok[i].sPad, 0x22);
        derSz = sce_build_der_sig(der, rBuf, rLen, sBuf, sLen);

        XMEMSET(expect, 0, sizeof(expect));
        XMEMCPY(&expect[SCE_RS_SZ - ok[i].rSz], rVal, ok[i].rSz);
        XMEMCPY(&expect[sizeof(expect) - ok[i].sSz], sVal, ok[i].sSz);

        XMEMSET(raw, 0xA5, sizeof(raw));
        if (fspsm_EccSigDerToRaw(der, derSz, raw) != 0 ||
            XMEMCMP(raw, expect, sizeof(raw)) != 0) {
            printf("(case %u) ", (unsigned)i);
            ret = -(int)__LINE__;
        }
    }

    if (ret == 0) {
        if (fspsm_EccSigDerToRaw(NULL, derSz, raw)
                != WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
            fspsm_EccSigDerToRaw(der, derSz, NULL)
                != WC_NO_ERR_TRACE(BAD_FUNC_ARG)) {
            ret = -(int)__LINE__;
        }
    }

    /* fixture that passes wc_fspsm_usable() for a TLS 1.2 ECDSA suite */
    if (ret == 0) {
        ssl = (WOLFSSL*)XMALLOC(sizeof(WOLFSSL), NULL,
                                DYNAMIC_TYPE_TMP_BUFFER);
        if (ssl == NULL) {
            ret = MEMORY_E;
        }
    }
    if (ret == 0) {
        XMEMSET(ssl, 0, sizeof(WOLFSSL));
        XMEMSET(encKeyIdx, 0, sizeof(encKeyIdx));
        ssl->options.side         = WOLFSSL_CLIENT_END;
        ssl->options.cipherSuite0 = ECC_BYTE;
        ssl->options.cipherSuite  = TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
        ssl->peerSceTsipEncRsaKeyIndex = encKeyIdx;

        /* route wc_fspsm_tls_CertVerify() to its ECDSA P-256 path */
        FSPSM_INFORM_FUNC(NULL, NULL, NULL,
                          SCE_TLS_PUBLIC_KEY_TYPE_ECDSA_P256);
    }

    /* every prefix of a valid signature is refused */
    if (ret == 0) {
        rLen = sce_fill_int(rBuf, rVal, SCE_RS_SZ, 0, 0x11);
        sLen = sce_fill_int(sBuf, sVal, SCE_RS_SZ, 0, 0x22);
        derSz = sce_build_der_sig(der, rBuf, rLen, sBuf, sLen);
        for (i = 0; ret == 0 && i < derSz; i++) {
            ret = sce_ecc_sig_entry_reject(ssl, der, i);
            if (ret != 0) {
                printf("(len %u) ", (unsigned)i);
            }
        }
    }

    /* r one byte wider than the raw half, with no sign pad to drop */
    if (ret == 0) {
        rLen = sce_fill_int(rBuf, rVal, SCE_RS_SZ + 1, 0, 0x01);
        sLen = sce_fill_int(sBuf, sVal, SCE_RS_SZ, 0, 0x22);
        derSz = sce_build_der_sig(der, rBuf, rLen, sBuf, sLen);
        ret = sce_ecc_sig_entry_reject(ssl, der, derSz);
    }

    /* s one byte wider than the raw half, with no sign pad to drop */
    if (ret == 0) {
        rLen = sce_fill_int(rBuf, rVal, SCE_RS_SZ, 0, 0x11);
        sLen = sce_fill_int(sBuf, sVal, SCE_RS_SZ + 1, 0, 0x01);
        derSz = sce_build_der_sig(der, rBuf, rLen, sBuf, sLen);
        ret = sce_ecc_sig_entry_reject(ssl, der, derSz);
    }

    if (ssl != NULL) {
        FSPSM_INFORM_FUNC(NULL, NULL, NULL, 0);
        XFREE(ssl, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    return ret;
}
#endif /* WOLFSSL_RENESAS_FSPSM_TLS && WOLFSSL_RENESAS_FSPSM_ECC */
