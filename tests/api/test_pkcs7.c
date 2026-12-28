/* test_pkcs7.c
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

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#include <wolfssl/wolfcrypt/pkcs7.h>
#include <wolfssl/wolfcrypt/asn.h>
#ifdef HAVE_LIBZ
    #include <wolfssl/wolfcrypt/compress.h>
#endif
#include <wolfssl/wolfcrypt/types.h>
#include <tests/api/api.h>
#include <tests/api/test_pkcs7.h>

/*******************************************************************************
 * PKCS#7
 ******************************************************************************/

#if defined(HAVE_PKCS7)
    typedef struct {
        const byte* content;
        word32      contentSz;
        int         contentOID;
        int         encryptOID;
        int         keyWrapOID;
        int         keyAgreeOID;
        byte*       cert;
        size_t      certSz;
        byte*       privateKey;
        word32      privateKeySz;
    } pkcs7EnvelopedVector;

    #ifndef NO_PKCS7_ENCRYPTED_DATA
        typedef struct {
            const byte*     content;
            word32          contentSz;
            int             contentOID;
            int             encryptOID;
            byte*           encryptionKey;
            word32          encryptionKeySz;
        } pkcs7EncryptedVector;
    #endif
#endif /* HAVE_PKCS7 */

/*
 * Testing wc_PKCS7_New()
 */
int test_wc_PKCS7_New(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    PKCS7* pkcs7 = NULL;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(NULL, testDevId));
    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test-wc_PKCS7_New */

int test_wc_PKCS7_PadData(void)
{
    EXPECT_DECLS;
#ifdef HAVE_PKCS7
    byte input[32], out[49], expected[sizeof(out)];
    word32 block, len, padded;

    for (len = 0; len < sizeof(input); len++)
        input[len] = (byte)len;

    for (block = 8; block <= 16; block *= 2) {
        for (len = 1; len <= sizeof(input); len++) {
            padded = (len / block + 1) * block;
            XMEMSET(expected, 0x5a, sizeof(expected));
            XMEMSET(out, 0x5a, sizeof(out));
            ExpectIntEQ(wc_PKCS7_GetPadSize(len, block), (int)(padded - len));
            ExpectIntEQ(wc_PKCS7_PadData(input, len, out, padded - 1, block),
                        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectBufEQ(out, expected, sizeof(out));
            XMEMCPY(expected, input, len);
            XMEMSET(expected + len, (int)(padded - len), padded - len);
            ExpectIntEQ(wc_PKCS7_PadData(input, len, out, padded, block),
                        (int)padded);
            ExpectBufEQ(out, expected, sizeof(out));
        }
    }
    ExpectIntEQ(wc_PKCS7_PadData(NULL, 1, out, sizeof(out), 16),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_PadData(input, 0, out, sizeof(out), 16),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_PadData(input, 1, NULL, sizeof(out), 16),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_PadData(input, 1, out, 0, 16),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_PadData(input, 1, out, sizeof(out), 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_PKCS7_Init()
 */
int test_wc_PKCS7_Init(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    PKCS7* pkcs7 = NULL;
    void*  heap = NULL;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(heap, testDevId));

    ExpectIntEQ(wc_PKCS7_Init(pkcs7, heap, testDevId), 0);
    /* Pass in bad args. */
    ExpectIntEQ(wc_PKCS7_Init(NULL, heap, testDevId), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test-wc_PKCS7_Init */


/*
 * Testing wc_PKCS7_InitWithCert()
 */
int test_wc_PKCS7_InitWithCert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    PKCS7* pkcs7 = NULL;

#ifndef NO_RSA
    #if defined(USE_CERT_BUFFERS_2048)
        unsigned char    cert[sizeof(client_cert_der_2048)];
        int              certSz = (int)sizeof(cert);

        XMEMSET(cert, 0, certSz);
        XMEMCPY(cert, client_cert_der_2048, sizeof(client_cert_der_2048));
    #elif defined(USE_CERT_BUFFERS_1024)
        unsigned char    cert[sizeof(client_cert_der_1024)];
        int              certSz = (int)sizeof(cert);

        XMEMSET(cert, 0, certSz);
        XMEMCPY(cert, client_cert_der_1024, sizeof_client_cert_der_1024);
    #else
        /* cert file is larger than ONEK_BUF */
        unsigned char   cert[TWOK_BUF];
        XFILE           fp = XBADFILE;
        int             certSz;

        ExpectTrue((fp = XFOPEN("./certs/1024/client-cert.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(certSz = (int)XFREAD(cert, 1, sizeof(cert), fp), 0);
        if (fp != XBADFILE)
            XFCLOSE(fp);
    #endif
#elif defined(HAVE_ECC)
    #if defined(USE_CERT_BUFFERS_256)
        unsigned char    cert[sizeof(cliecc_cert_der_256)];
        int              certSz = (int)sizeof(cert);

        XMEMSET(cert, 0, certSz);
        XMEMCPY(cert, cliecc_cert_der_256, sizeof(cliecc_cert_der_256));
    #else
        unsigned char   cert[ONEK_BUF];
        XFILE           fp = XBADFILE;
        int             certSz;

        ExpectTrue((fp = XFOPEN("./certs/client-ecc-cert.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(certSz = (int)XFREAD(cert, 1, sizeof(cliecc_cert_der_256),
            fp), 0);
        if (fp != XBADFILE)
            XFCLOSE(fp);
    #endif
#else
        #error PKCS7 requires ECC or RSA
#endif

#ifdef HAVE_ECC
    {
    /* bad test case from ZD 11011, malformed cert gives bad ECC key */
        static unsigned char certWithInvalidEccKey[] = {
        0x30, 0x82, 0x03, 0x5F, 0x30, 0x82, 0x03, 0x04, 0xA0, 0x03, 0x02, 0x01,
        0x02, 0x02, 0x14, 0x61, 0xB3, 0x1E, 0x59, 0xF3, 0x68, 0x6C, 0xA4, 0x79,
        0x42, 0x83, 0x2F, 0x1A, 0x50, 0x71, 0x03, 0xBE, 0x31, 0xAA, 0x2C, 0x30,
        0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x30,
        0x81, 0x8D, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13,
        0x02, 0x55, 0x53, 0x31, 0x0F, 0x30, 0x0D, 0x06, 0x03, 0x55, 0x04, 0x08,
        0x0C, 0x06, 0x4F, 0x72, 0x65, 0x67, 0x6F, 0x6E, 0x31, 0x0E, 0x30, 0x0C,
        0x06, 0x03, 0x55, 0x04, 0x07, 0x0C, 0x05, 0x53, 0x61, 0x6C, 0x65, 0x6D,
        0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x0A, 0x43,
        0x6C, 0x69, 0x65, 0x6E, 0x74, 0x20, 0x45, 0x43, 0x43, 0x31, 0x0D, 0x30,
        0x0B, 0x06, 0x03, 0x55, 0x04, 0x0B, 0x0C, 0x04, 0x46, 0x61, 0x73, 0x74,
        0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0F, 0x77,
        0x77, 0x77, 0x2E, 0x77, 0x6F, 0x6C, 0x66, 0x73, 0x73, 0x6C, 0x2E, 0x63,
        0x6F, 0x6D, 0x31, 0x1F, 0x30, 0x1D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
        0xF7, 0x0D, 0x01, 0x09, 0x01, 0x16, 0x10, 0x69, 0x6E, 0x66, 0x6F, 0x40,
        0x77, 0x6F, 0x6C, 0x66, 0x73, 0x73, 0x6C, 0x2E, 0x63, 0x6F, 0x6D, 0x30,
        0x1E, 0x17, 0x0D, 0x32, 0x30, 0x30, 0x36, 0x31, 0x39, 0x31, 0x33, 0x32,
        0x33, 0x34, 0x31, 0x5A, 0x17, 0x0D, 0x32, 0x33, 0x30, 0x33, 0x31, 0x36,
        0x31, 0x33, 0x32, 0x33, 0x34, 0x31, 0x5A, 0x30, 0x81, 0x8D, 0x31, 0x0B,
        0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31,
        0x0F, 0x30, 0x0D, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0C, 0x06, 0x4F, 0x72,
        0x65, 0x67, 0x6F, 0x6E, 0x31, 0x0E, 0x30, 0x0C, 0x06, 0x03, 0x55, 0x04,
        0x07, 0x0C, 0x05, 0x53, 0x61, 0x6C, 0x65, 0x6D, 0x31, 0x13, 0x30, 0x11,
        0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x0A, 0x43, 0x6C, 0x69, 0x65, 0x6E,
        0x74, 0x20, 0x45, 0x43, 0x43, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55,
        0x04, 0x0B, 0x0C, 0x04, 0x46, 0x61, 0x73, 0x74, 0x31, 0x18, 0x30, 0x26,
        0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0F, 0x77, 0x77, 0x77, 0x2E, 0x77,
        0x6F, 0x6C, 0x66, 0x73, 0x73, 0x6C, 0x2E, 0x63, 0x6F, 0x6D, 0x31, 0x1F,
        0x30, 0x1D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09,
        0x01, 0x16, 0x10, 0x69, 0x6E, 0x66, 0x6F, 0x40, 0x77, 0x6F, 0x6C, 0x66,
        0x73, 0x73, 0x6C, 0x2E, 0x63, 0x6F, 0x6D, 0x30, 0x59, 0x30, 0x13, 0x06,
        0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86,
        0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x02, 0x00, 0x04, 0x55, 0xBF,
        0xF4, 0x0F, 0x44, 0x50, 0x9A, 0x3D, 0xCE, 0x9B, 0xB7, 0xF0, 0xC5, 0x4D,
        0xF5, 0x70, 0x7B, 0xD4, 0xEC, 0x24, 0x8E, 0x19, 0x80, 0xEC, 0x5A, 0x4C,
        0xA2, 0x24, 0x03, 0x62, 0x2C, 0x9B, 0xDA, 0xEF, 0xA2, 0x35, 0x12, 0x43,
        0x84, 0x76, 0x16, 0xC6, 0x56, 0x95, 0x06, 0xCC, 0x01, 0xA9, 0xBD, 0xF6,
        0x75, 0x1A, 0x42, 0xF7, 0xBD, 0xA9, 0xB2, 0x36, 0x22, 0x5F, 0xC7, 0x5D,
        0x7F, 0xB4, 0xA3, 0x82, 0x01, 0x3E, 0x30, 0x82, 0x01, 0x3A, 0x30, 0x1D,
        0x06, 0x03, 0x55, 0x1D, 0x0E, 0x04, 0x16, 0x04, 0x14, 0xEB, 0xD4, 0x4B,
        0x59, 0x6B, 0x95, 0x61, 0x3F, 0x51, 0x57, 0xB6, 0x04, 0x4D, 0x89, 0x41,
        0x88, 0x44, 0x5C, 0xAB, 0xF2, 0x30, 0x81, 0xCD, 0x06, 0x03, 0x55, 0x1D,
        0x23, 0x04, 0x81, 0xC5, 0x30, 0x81, 0xC2, 0x80, 0x14, 0xEB, 0xD4, 0x4B,
        0x59, 0x72, 0x95, 0x61, 0x3F, 0x51, 0x57, 0xB6, 0x04, 0x4D, 0x89, 0x41,
        0x88, 0x44, 0x5C, 0xAB, 0xF2, 0xA1, 0x81, 0x93, 0xA4, 0x81, 0x90, 0x30,
        0x81, 0x8D, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13,
        0x02, 0x55, 0x53, 0x31, 0x0F, 0x30, 0x0D, 0x06, 0x03, 0x55, 0x08, 0x08,
        0x0C, 0x06, 0x4F, 0x72, 0x65, 0x67, 0x6F, 0x6E, 0x31, 0x0E, 0x30, 0x0C,
        0x06, 0x03, 0x55, 0x04, 0x07, 0x0C, 0x05, 0x53, 0x61, 0x6C, 0x65, 0x6D,
        0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x0A, 0x43,
        0x6C, 0x69, 0x65, 0x6E, 0x74, 0x20, 0x45, 0x43, 0x43, 0x31, 0x0D, 0x30,
        0x0B, 0x06, 0x03, 0x55, 0x04, 0x0B, 0x0C, 0x04, 0x46, 0x61, 0x73, 0x74,
        0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0F, 0x77,
        0x77, 0x77, 0x2E, 0x77, 0x6F, 0x6C, 0x66, 0x73, 0x73, 0x6C, 0x2E, 0x63,
        0x6F, 0x6D, 0x30, 0x1F, 0x30, 0x1D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
        0xF7, 0x0D, 0x01, 0x09, 0x01, 0x16, 0x10, 0x69, 0x6E, 0x66, 0x6F, 0x40,
        0x77, 0x6F, 0x6C, 0x66, 0x73, 0x73, 0x6C, 0x2E, 0x63, 0x6F, 0x6D, 0x82,
        0x14, 0x61, 0xB3, 0x1E, 0x59, 0xF3, 0x68, 0x6C, 0xA4, 0x79, 0x42, 0x83,
        0x2F, 0x1A, 0x50, 0x71, 0x03, 0xBE, 0x32, 0xAA, 0x2C, 0x30, 0x0C, 0x06,
        0x03, 0x55, 0x1D, 0x13, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF, 0x30,
        0x1C, 0x06, 0x03, 0x55, 0x1D, 0x11, 0x04, 0x15, 0x30, 0x13, 0x82, 0x0B,
        0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x63, 0x6F, 0x6D, 0x87,
        0x04, 0x23, 0x00, 0x00, 0x01, 0x30, 0x1D, 0x06, 0x03, 0x55, 0x1D, 0x25,
        0x04, 0x16, 0x30, 0x14, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07,
        0x03, 0x01, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02,
        0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02,
        0x03, 0x49, 0x00, 0x30, 0x46, 0x02, 0x21, 0x00, 0xE4, 0xA0, 0x23, 0x26,
        0x2B, 0x0B, 0x42, 0x0F, 0x97, 0x37, 0x6D, 0xCB, 0x14, 0x23, 0xC3, 0xC3,
        0xE6, 0x44, 0xCF, 0x5F, 0x4C, 0x26, 0xA3, 0x72, 0x64, 0x7A, 0x9C, 0xCB,
        0x64, 0xAB, 0xA6, 0xBE, 0x02, 0x21, 0x00, 0xAA, 0xC5, 0xA3, 0x50, 0xF6,
        0xF1, 0xA5, 0xDB, 0x05, 0xE0, 0x75, 0xD2, 0xF7, 0xBA, 0x49, 0x5F, 0x8F,
        0x7D, 0x1C, 0x44, 0xB1, 0x6E, 0xDF, 0xC8, 0xDA, 0x10, 0x48, 0x2D, 0x53,
        0x08, 0xA8, 0xB4
        };
#endif
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        /* If initialization is not successful, it's free'd in init func. */
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)cert, (word32)certSz),
            0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        /* Valid initialization usage. */
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);

        /* Pass in bad args. No need free for null checks, free at end.*/
        ExpectIntEQ(wc_PKCS7_InitWithCert(NULL, (byte*)cert, (word32)certSz),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, (word32)certSz),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#ifdef HAVE_ECC
        ExpectIntLT(wc_PKCS7_InitWithCert(pkcs7, certWithInvalidEccKey,
            sizeof(certWithInvalidEccKey)), 0);
    }
#endif

    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_InitWithCert */

int test_wc_PKCS7_InitWithCert_guardrails(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    PKCS7* pkcs7 = NULL;
    static byte malformedCert[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
#ifndef NO_RSA
    #if defined(USE_CERT_BUFFERS_2048)
        byte cert[sizeof(client_cert_der_2048)];
        word32 certSz = sizeof(cert);

        XMEMSET(cert, 0, sizeof(cert));
        XMEMCPY(cert, client_cert_der_2048, sizeof(client_cert_der_2048));
    #elif defined(USE_CERT_BUFFERS_1024)
        byte cert[sizeof_client_cert_der_1024];
        word32 certSz = sizeof(cert);

        XMEMSET(cert, 0, sizeof(cert));
        XMEMCPY(cert, client_cert_der_1024, sizeof_client_cert_der_1024);
    #else
        /* cert file is larger than ONEK_BUF */
        byte cert[TWOK_BUF];
        XFILE fp = XBADFILE;
        int tmpCertSz;
        word32 certSz = 0;

        ExpectTrue((fp = XFOPEN("./certs/1024/client-cert.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(tmpCertSz = (int)XFREAD(cert, 1, sizeof(cert), fp), 0);
        certSz = (word32)tmpCertSz;
        if (fp != XBADFILE)
            XFCLOSE(fp);
    #endif
#elif defined(HAVE_ECC)
    #if defined(USE_CERT_BUFFERS_256)
        byte cert[sizeof(cliecc_cert_der_256)];
        word32 certSz = sizeof(cert);

        XMEMSET(cert, 0, sizeof(cert));
        XMEMCPY(cert, cliecc_cert_der_256, sizeof_cliecc_cert_der_256);
    #else
        byte cert[ONEK_BUF];
        XFILE fp = XBADFILE;
        int tmpCertSz;
        word32 certSz = 0;

        ExpectTrue((fp = XFOPEN("./certs/client-ecc-cert.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(tmpCertSz = (int)XFREAD(cert, 1,
            sizeof_cliecc_cert_der_256, fp), 0);
        certSz = (word32)tmpCertSz;
        if (fp != XBADFILE)
            XFCLOSE(fp);
    #endif
#endif

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)cert, 0), 0);
    ExpectIntLT(wc_PKCS7_InitWithCert(pkcs7, malformedCert,
        (word32)sizeof(malformedCert)), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)cert, certSz), 0);
    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
}


/*
 * Testing wc_PKCS7_EncodeData()
 */
int test_wc_PKCS7_EncodeData(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    PKCS7* pkcs7 = NULL;
    byte   output[FOURK_BUF];
    byte   data[] = "My encoded DER cert.";

#ifndef NO_RSA
    #if defined(USE_CERT_BUFFERS_2048)
        unsigned char cert[sizeof(client_cert_der_2048)];
        unsigned char key[sizeof(client_key_der_2048)];
        int certSz = (int)sizeof(cert);
        int keySz = (int)sizeof(key);

        XMEMSET(cert, 0, certSz);
        XMEMSET(key, 0, keySz);
        XMEMCPY(cert, client_cert_der_2048, certSz);
        XMEMCPY(key, client_key_der_2048, keySz);
    #elif defined(USE_CERT_BUFFERS_1024)
        unsigned char cert[sizeof_client_cert_der_1024];
        unsigned char key[sizeof_client_key_der_1024];
        int certSz = (int)sizeof(cert);
        int keySz = (int)sizeof(key);

        XMEMSET(cert, 0, certSz);
        XMEMSET(key, 0, keySz);
        XMEMCPY(cert, client_cert_der_1024, certSz);
        XMEMCPY(key, client_key_der_1024, keySz);
    #else
        /* cert file is larger than ONEK_BUF */
        unsigned char cert[TWOK_BUF];
        unsigned char key[ONEK_BUF];
        XFILE         fp = XBADFILE;
        int           certSz;
        int           keySz;

        ExpectTrue((fp = XFOPEN("./certs/1024/client-cert.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(certSz = (int)XFREAD(cert, 1, sizeof(cert), fp), 0);
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }

        ExpectTrue((fp = XFOPEN("./certs/1024/client-key.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(keySz = (int)XFREAD(key, 1, sizeof(key), fp), 0);
        if (fp != XBADFILE)
            XFCLOSE(fp);
    #endif
#elif defined(HAVE_ECC)
    #if defined(USE_CERT_BUFFERS_256)
        unsigned char    cert[sizeof(cliecc_cert_der_256)];
        unsigned char    key[sizeof(ecc_clikey_der_256)];
        int              certSz = (int)sizeof(cert);
        int              keySz = (int)sizeof(key);
        XMEMSET(cert, 0, certSz);
        XMEMSET(key, 0, keySz);
        XMEMCPY(cert, cliecc_cert_der_256, sizeof_cliecc_cert_der_256);
        XMEMCPY(key, ecc_clikey_der_256, sizeof_ecc_clikey_der_256);
    #else
        unsigned char   cert[ONEK_BUF];
        unsigned char   key[ONEK_BUF];
        XFILE           fp = XBADFILE;
        int             certSz, keySz;

        ExpectTrue((fp = XFOPEN("./certs/client-ecc-cert.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(certSz = (int)XFREAD(cert, 1, sizeof_cliecc_cert_der_256,
            fp), 0);
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }

        ExpectTrue((fp = XFOPEN("./certs/client-ecc-key.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(keySz = (int)XFREAD(key, 1, sizeof_ecc_clikey_der_256, fp),
            0);
        if (fp != XBADFILE)
            XFCLOSE(fp);
    #endif
#endif

    XMEMSET(output, 0, sizeof(output));

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);

    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)cert, (word32)certSz), 0);

    if (pkcs7 != NULL) {
        pkcs7->content = data;
        pkcs7->contentSz = sizeof(data);
        pkcs7->privateKey = key;
        pkcs7->privateKeySz = (word32)keySz;
    }
    ExpectIntGT(wc_PKCS7_EncodeData(pkcs7, output, (word32)sizeof(output)), 0);

    /* Test bad args. */
    ExpectIntEQ(wc_PKCS7_EncodeData(NULL, output, (word32)sizeof(output)),
                                                            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_EncodeData(pkcs7, NULL, (word32)sizeof(output)),
                                                            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_EncodeData(pkcs7, output, 5), WC_NO_ERR_TRACE(BUFFER_E));

    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
}  /* END test_wc_PKCS7_EncodeData */


#if defined(HAVE_PKCS7) && defined(HAVE_PKCS7_RSA_RAW_SIGN_CALLBACK) && \
    !defined(NO_RSA) && !defined(NO_SHA256)
/* RSA sign raw digest callback
 * This callback demonstrates HSM/secure element use case where the private
 * key is not passed through PKCS7 structure but obtained independently.
 */
static int rsaSignRawDigestCb(PKCS7* pkcs7, byte* digest, word32 digestSz,
                              byte* out, word32 outSz, byte* privateKey,
                              word32 privateKeySz, int devid, int hashOID)
{
    /* specific DigestInfo ASN.1 encoding prefix for a SHA256 digest */
    byte digInfoEncoding[] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
        0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
        0x00, 0x04, 0x20
    };

    int ret;
    byte digestInfo[ONEK_BUF];
    byte sig[FOURK_BUF];
    word32 digestInfoSz = 0;
    word32 idx = 0;
    RsaKey rsa;

    /* privateKey may be NULL in HSM/secure element use case - we load it
     * independently in this callback to simulate that scenario */
    (void)privateKey;
    (void)privateKeySz;

    /* SHA-256 required only for this example callback due to above
     * digInfoEncoding[] */
    if (pkcs7 == NULL || digest == NULL || out == NULL ||
        (sizeof(digestInfo) < sizeof(digInfoEncoding) + digestSz) ||
        (hashOID != SHA256h)) {
        return -1;
    }

    /* build DigestInfo */
    XMEMCPY(digestInfo, digInfoEncoding, sizeof(digInfoEncoding));
    digestInfoSz += sizeof(digInfoEncoding);
    XMEMCPY(digestInfo + digestInfoSz, digest, digestSz);
    digestInfoSz += digestSz;

    /* set up RSA key */
    ret = wc_InitRsaKey_ex(&rsa, pkcs7->heap, devid);
    if (ret != 0) {
        return ret;
    }

    /* Load key from test buffer - simulates HSM/secure element access */
#if defined(USE_CERT_BUFFERS_2048)
    ret = wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &rsa,
                                 sizeof_client_key_der_2048);
#elif defined(USE_CERT_BUFFERS_1024)
    ret = wc_RsaPrivateKeyDecode(client_key_der_1024, &idx, &rsa,
                                 sizeof_client_key_der_1024);
#else
    {
        XFILE fp;
        /* key file is larger than ONEK_BUF */
        byte keyBuf[TWOK_BUF];
        int keySz;

        fp = XFOPEN("./certs/client-key.der", "rb");
        if (fp == XBADFILE) {
            wc_FreeRsaKey(&rsa);
            return -1;
        }
        keySz = (int)XFREAD(keyBuf, 1, sizeof(keyBuf), fp);
        XFCLOSE(fp);
        if (keySz <= 0) {
            wc_FreeRsaKey(&rsa);
            return -1;
        }
        ret = wc_RsaPrivateKeyDecode(keyBuf, &idx, &rsa, (word32)keySz);
    }
#endif

    /* sign DigestInfo */
    if (ret == 0) {
        ret = wc_RsaSSL_Sign(digestInfo, digestInfoSz, sig, sizeof(sig),
                             &rsa, pkcs7->rng);
        if (ret > 0) {
            if (ret > (int)outSz) {
                /* output buffer too small */
                ret = -1;
            }
            else {
                /* success, ret holds sig size */
                XMEMCPY(out, sig, ret);
            }
        }
    }

    wc_FreeRsaKey(&rsa);

    return ret;
}
#endif

#if defined(HAVE_PKCS7) && defined(HAVE_PKCS7_ECC_RAW_SIGN_CALLBACK) && \
    defined(HAVE_ECC) && !defined(NO_SHA256)
/* ECC sign raw digest callback
 * This callback demonstrates HSM/secure element use case where the private
 * key is not passed through PKCS7 structure but obtained independently.
 * Note: This example callback is hash-agnostic and will work with any
 * hash algorithm. The hashOID parameter can be used to validate or select
 * different signing behavior if needed.
 */
static int eccSignRawDigestCb(PKCS7* pkcs7, byte* digest, word32 digestSz,
                              byte* out, word32 outSz, byte* privateKey,
                              word32 privateKeySz, int devid, int hashOID)
{
    int ret;
    word32 idx = 0;
    word32 sigSz = outSz;
#ifdef WOLFSSL_SMALL_STACK
    ecc_key* ecc = NULL;
#else
    ecc_key ecc[1];
#endif

    /* privateKey may be NULL in HSM/secure element use case - we load it
     * independently in this callback to simulate that scenario */
    (void)privateKey;
    (void)privateKeySz;
    (void)hashOID;

    if (pkcs7 == NULL || digest == NULL || out == NULL) {
        return -1;
    }

#ifdef WOLFSSL_SMALL_STACK
    ecc = (ecc_key*)XMALLOC(sizeof(ecc_key), pkcs7->heap, DYNAMIC_TYPE_ECC);
    if (ecc == NULL) {
        return MEMORY_E;
    }
#endif

    /* set up ECC key */
    ret = wc_ecc_init_ex(ecc, pkcs7->heap, devid);
    if (ret != 0) {
    #ifdef WOLFSSL_SMALL_STACK
        XFREE(ecc, pkcs7->heap, DYNAMIC_TYPE_ECC);
    #endif
        return ret;
    }

    /* Load key from test buffer - simulates HSM/secure element access */
#if defined(USE_CERT_BUFFERS_256)
    ret = wc_EccPrivateKeyDecode(ecc_clikey_der_256, &idx, ecc,
                                 sizeof_ecc_clikey_der_256);
#else
    {
        XFILE fp;
        byte keyBuf[ONEK_BUF];
        int keySz;

        fp = XFOPEN("./certs/client-ecc-key.der", "rb");
        if (fp == XBADFILE) {
            wc_ecc_free(ecc);
        #ifdef WOLFSSL_SMALL_STACK
            XFREE(ecc, pkcs7->heap, DYNAMIC_TYPE_ECC);
        #endif
            return -1;
        }
        keySz = (int)XFREAD(keyBuf, 1, sizeof(keyBuf), fp);
        XFCLOSE(fp);
        if (keySz <= 0) {
            wc_ecc_free(ecc);
        #ifdef WOLFSSL_SMALL_STACK
            XFREE(ecc, pkcs7->heap, DYNAMIC_TYPE_ECC);
        #endif
            return -1;
        }
        ret = wc_EccPrivateKeyDecode(keyBuf, &idx, ecc, (word32)keySz);
    }
#endif

    /* sign digest */
    if (ret == 0) {
        ret = wc_ecc_sign_hash(digest, digestSz, out, &sigSz, pkcs7->rng, ecc);
        if (ret == 0) {
            ret = (int)sigSz;
        }
    }

    wc_ecc_free(ecc);
#ifdef WOLFSSL_SMALL_STACK
    XFREE(ecc, pkcs7->heap, DYNAMIC_TYPE_ECC);
#endif

    return ret;
}
#endif

#if defined(HAVE_PKCS7) && defined(ASN_BER_TO_DER)
typedef struct encodeSignedDataStream {
    byte out[FOURK_BUF*5];
    byte* in;
    word32 outSz;
    word32 outIdx;
    word32 chunkSz; /* max amount of data to be returned */
    int  outCalls;
    int  outFailAt; /* number of the write that fails, 0 for none */
    int  outRetSz;  /* return the size written instead of 0 */
    int  inRet[3];  /* what the calls for content return, in order */
    int  inCalls;
} encodeSignedDataStream;


/* hands out strm->in in pieces of at most chunkSz bytes */
static int GetContentCB(PKCS7* pkcs7, byte** content, void* ctx)
{
    int ret = 0;
    encodeSignedDataStream* strm = (encodeSignedDataStream*)ctx;

    if (strm->outIdx  < pkcs7->contentSz) {
        ret = (pkcs7->contentSz > strm->outIdx + strm->chunkSz)?
                strm->chunkSz : pkcs7->contentSz - strm->outIdx;
        *content = strm->in + strm->outIdx;
        strm->outIdx += ret;
    }

    (void)pkcs7;
    return ret;
}

static int StreamOutputCB(PKCS7* pkcs7, const byte* output, word32 outputSz,
    void* ctx)
{
    encodeSignedDataStream* strm = (encodeSignedDataStream*)ctx;

    (void)pkcs7;
    strm->outCalls++;
    if (strm->outCalls == strm->outFailAt ||
            outputSz > (word32)sizeof(strm->out) - strm->outSz) {
        return -1;
    }
    XMEMCPY(strm->out + strm->outSz, output, outputSz);
    strm->outSz += outputSz;
    return strm->outRetSz ? (int)outputSz : 0;
}
#endif

#if defined(HAVE_PKCS7) && !defined(NO_PKCS7_STREAM)
static int test_wc_PKCS7_VerifySignedData_ChunkSweep_once(const byte* der,
        word32 derSz, word32 minChunkSz, int expectRet, word32 expectContentSz);
#endif

/*
 * Testing wc_PKCS7_EncodeSignedData()
 */
int test_wc_PKCS7_EncodeSignedData(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte   output[FOURK_BUF];
    byte   badOut[1];
    word32 outputSz = (word32)sizeof(output);
    word32 badOutSz = 0;
    byte   data[] = "Test data to encode.";
#ifndef NO_RSA
    int    encryptOid = RSAk;
    #if defined(USE_CERT_BUFFERS_2048)
        byte        key[sizeof(client_key_der_2048)];
        byte        cert[sizeof(client_cert_der_2048)];
        word32      keySz = (word32)sizeof(key);
        word32      certSz = (word32)sizeof(cert);
        XMEMSET(key, 0, keySz);
        XMEMSET(cert, 0, certSz);
        XMEMCPY(key, client_key_der_2048, keySz);
        XMEMCPY(cert, client_cert_der_2048, certSz);
    #elif defined(USE_CERT_BUFFERS_1024)
        byte        key[sizeof_client_key_der_1024];
        byte        cert[sizeof_client_cert_der_1024];
        word32      keySz = (word32)sizeof(key);
        word32      certSz = (word32)sizeof(cert);
        XMEMSET(key, 0, keySz);
        XMEMSET(cert, 0, certSz);
        XMEMCPY(key, client_key_der_1024, keySz);
        XMEMCPY(cert, client_cert_der_1024, certSz);
    #else
        /* cert file is larger than ONEK_BUF */
        unsigned char   cert[TWOK_BUF];
        unsigned char   key[ONEK_BUF];
        XFILE           fp = XBADFILE;
        int             certSz;
        int             keySz;

        ExpectTrue((fp = XFOPEN("./certs/1024/client-cert.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(certSz = (int)XFREAD(cert, 1, sizeof(cert), fp), 0);
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }

        ExpectTrue((fp = XFOPEN("./certs/1024/client-key.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(keySz = (int)XFREAD(key, 1, sizeof(key), fp), 0);
        if (fp != XBADFILE)
            XFCLOSE(fp);
    #endif
#elif defined(HAVE_ECC)
    int    encryptOid = ECDSAk;
    #if defined(USE_CERT_BUFFERS_256)
        unsigned char    cert[sizeof(cliecc_cert_der_256)];
        unsigned char    key[sizeof(ecc_clikey_der_256)];
        int              certSz = (int)sizeof(cert);
        int              keySz = (int)sizeof(key);
        XMEMSET(cert, 0, certSz);
        XMEMSET(key, 0, keySz);
        XMEMCPY(cert, cliecc_cert_der_256, certSz);
        XMEMCPY(key, ecc_clikey_der_256, keySz);
    #else
        unsigned char   cert[ONEK_BUF];
        unsigned char   key[ONEK_BUF];
        XFILE           fp = XBADFILE;
        int             certSz;
        int             keySz;

        ExpectTrue((fp = XFOPEN("./certs/client-ecc-cert.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(certSz = (int)XFREAD(cert, 1, ONEK_BUF, fp), 0);
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }

        ExpectTrue((fp = XFOPEN("./certs/client-ecc-key.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(keySz = (int)XFREAD(key, 1, ONEK_BUF, fp), 0);
        if (fp != XBADFILE)
            XFCLOSE(fp);
    #endif
#endif

    XMEMSET(&rng, 0, sizeof(WC_RNG));

    XMEMSET(output, 0, outputSz);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);

    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);

    if (pkcs7 != NULL) {
        pkcs7->content = data;
        pkcs7->contentSz = (word32)sizeof(data);
        pkcs7->privateKey = key;
        pkcs7->privateKeySz = (word32)sizeof(key);
        pkcs7->encryptOID = encryptOid;
    #if defined(NO_SHA) || defined(WC_FIPS_186_5_PLUS)
        pkcs7->hashOID = SHA256h;
    #else
        pkcs7->hashOID = SHAh;
    #endif
        pkcs7->rng = &rng;
    }

    ExpectIntGT(wc_PKCS7_EncodeSignedData(pkcs7, output, outputSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, outputSz), 0);

#if defined(ASN_BER_TO_DER) && !defined(NO_RSA)
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* reinitialize and test setting stream mode */
    {
        int signedSz = 0, i;
        encodeSignedDataStream strm;
        byte* content = NULL;
        const word32 contentSz = FOURK_BUF * 4;
        static const int numberOfChunkSizes = 5;
        static const word32 chunkSizes[] = { 4080, 4096, 5000, 6500, 9999 };
        /* chunkSizes were chosen to test around the default 4096 octet string
         * size used in pkcs7.c */

        XMEMSET(&strm, 0, sizeof(strm));

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);

        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);

        if (pkcs7 != NULL) {
            pkcs7->content = data;
            pkcs7->contentSz = (word32)sizeof(data);
            pkcs7->privateKey = key;
            pkcs7->privateKeySz = (word32)sizeof(key);
            pkcs7->encryptOID = encryptOid;
        #ifdef NO_SHA
            pkcs7->hashOID = SHA256h;
        #else
            pkcs7->hashOID = SHAh;
        #endif
            pkcs7->rng = &rng;
        }
        ExpectIntEQ(wc_PKCS7_GetStreamMode(pkcs7), 0);
        ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL, NULL, NULL), 0);
        ExpectIntEQ(wc_PKCS7_SetStreamMode(NULL, 1, NULL, NULL, NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_PKCS7_GetStreamMode(pkcs7), 1);

        ExpectIntGT(signedSz = wc_PKCS7_EncodeSignedData(pkcs7, output,
            outputSz), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);

        /* use exact signed buffer size since BER encoded */
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output,
            (word32)signedSz), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    #ifndef NO_PKCS7_STREAM
        EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(output,
            (word32)signedSz, 1, 0, (word32)sizeof(data)));
    #endif

        /* now try with using callbacks for IO */
        ExpectNotNull(content = (byte*)XMALLOC(contentSz, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        for (i = 0; content != NULL && i < (int)contentSz; i++) {
            content[i] = (byte)(i % 251);
        }
        strm.in = content;

        for (i = 0; EXPECT_SUCCESS() && i < numberOfChunkSizes; i++) {
            strm.outSz  = 0;
            strm.outIdx = 0;
            strm.chunkSz = chunkSizes[i];

            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);

            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);

            if (pkcs7 != NULL) {
                pkcs7->contentSz  = contentSz;
                pkcs7->privateKey = key;
                pkcs7->privateKeySz = (word32)sizeof(key);
                pkcs7->encryptOID = encryptOid;
            #ifdef NO_SHA
                pkcs7->hashOID = SHA256h;
            #else
                pkcs7->hashOID = SHAh;
            #endif
                pkcs7->rng = &rng;
            }
            ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, GetContentCB,
                StreamOutputCB, (void*)&strm), 0);

            ExpectIntGT(signedSz = wc_PKCS7_EncodeSignedData(pkcs7, NULL, 0),
                0);
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;

            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);

            /* use exact signed buffer size since BER encoded */
            ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, strm.out,
                (word32)signedSz), 0);
            if (pkcs7 != NULL) {
                ExpectIntEQ(pkcs7->contentSz, contentSz);
                ExpectBufEQ(pkcs7->content, content, contentSz);
            }
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }
        XFREE(content, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif
#ifndef NO_PKCS7_STREAM
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    {
        word32 z;
        int ret;

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);

        /* test for streaming mode */
        ret = -1;
        for (z = 0; z < outputSz && ret != 0; z++) {
            ret = wc_PKCS7_VerifySignedData(pkcs7, output + z, 1);
            if (ret < 0){
                ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
            }
        }
        ExpectIntEQ(ret, 0);
        ExpectIntNE(pkcs7->contentSz, 0);
        ExpectNotNull(pkcs7->contentDynamic);
    }
#endif /* !NO_PKCS7_STREAM */


    /* Pass in bad args. */
    ExpectIntEQ(wc_PKCS7_EncodeSignedData(NULL, output, outputSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_EncodeSignedData(pkcs7, NULL, outputSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_EncodeSignedData(pkcs7, badOut,
                                badOutSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    if (pkcs7 != NULL) {
        pkcs7->hashOID = 0; /* bad hashOID */
    }
    ExpectIntEQ(wc_PKCS7_EncodeSignedData(pkcs7, output, outputSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#if defined(HAVE_PKCS7) && defined(HAVE_PKCS7_RSA_RAW_SIGN_CALLBACK) && \
    !defined(NO_RSA) && !defined(NO_SHA256)
    /* test RSA sign raw digest callback, if using RSA and compiled in.
     * Example callback assumes SHA-256, so only run test if compiled in. */
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);

    if (pkcs7 != NULL) {
        pkcs7->content = data;
        pkcs7->contentSz = (word32)sizeof(data);
        /* privateKey not set - callback simulates HSM/secure element access */
        pkcs7->encryptOID = RSAk;
        pkcs7->hashOID = SHA256h;
        pkcs7->rng = &rng;
    }

    ExpectIntEQ(wc_PKCS7_SetRsaSignRawDigestCb(pkcs7, rsaSignRawDigestCb), 0);

    ExpectIntGT(wc_PKCS7_EncodeSignedData(pkcs7, output, outputSz), 0);
#endif

#if defined(HAVE_PKCS7) && defined(HAVE_PKCS7_ECC_RAW_SIGN_CALLBACK) && \
    defined(HAVE_ECC) && !defined(NO_SHA256)
    /* test ECC sign raw digest callback, if using ECC and compiled in.
     * Example callback assumes SHA-256, so only run test if compiled in. */
    {
    #if defined(USE_CERT_BUFFERS_256)
        byte        eccCert[sizeof(cliecc_cert_der_256)];
        word32      eccCertSz = (word32)sizeof(eccCert);
        XMEMCPY(eccCert, cliecc_cert_der_256, eccCertSz);
    #else
        byte        eccCert[ONEK_BUF];
        int         eccCertSz;
        XFILE       eccFp = XBADFILE;

        ExpectTrue((eccFp = XFOPEN("./certs/client-ecc-cert.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(eccCertSz = (int)XFREAD(eccCert, 1, ONEK_BUF, eccFp), 0);
        if (eccFp != XBADFILE)
            XFCLOSE(eccFp);
    #endif

        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, eccCert, (word32)eccCertSz), 0);

        if (pkcs7 != NULL) {
            pkcs7->content = data;
            pkcs7->contentSz = (word32)sizeof(data);
            /* privateKey not set - callback simulates HSM/secure element access */
            pkcs7->encryptOID = ECDSAk;
            pkcs7->hashOID = SHA256h;
            pkcs7->rng = &rng;
        }

        ExpectIntEQ(wc_PKCS7_SetEccSignRawDigestCb(pkcs7, eccSignRawDigestCb), 0);

        ExpectIntGT(wc_PKCS7_EncodeSignedData(pkcs7, output, outputSz), 0);
    }
#endif

    wc_PKCS7_Free(pkcs7);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);

#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_EncodeSignedData */


#if defined(HAVE_PKCS7) && !defined(NO_RSA) && \
    (defined(USE_CERT_BUFFERS_2048) || defined(USE_CERT_BUFFERS_1024) || \
     !defined(NO_FILESYSTEM) || !defined(NO_SHA256))
/* Return the offset of needle within hay, or -1 if not present. */
static int test_PKCS7_findBytes(const byte* hay, int haySz, const byte* needle,
    int needleSz)
{
    int i, j;

    if (hay == NULL || needle == NULL || needleSz <= 0 || haySz < needleSz)
        return -1;

    for (i = 0; i <= haySz - needleSz; i++) {
        for (j = 0; j < needleSz; j++) {
            if (hay[i + j] != needle[j])
                break;
        }
        if (j == needleSz)
            return i;
    }
    return -1;
}
#endif

#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
#define PKCS7_ENCODE_TEST
#ifdef ASN_BER_TO_DER
#define PKCS7_ENCODE_CB_TEST
#if defined(WOLFSSL_HAVE_MLDSA) && !defined(WOLFSSL_MLDSA_NO_ASN1) && \
    !defined(WOLFSSL_MLDSA_NO_VERIFY) && !defined(WOLFSSL_NO_ML_DSA_44) && \
    !defined(WOLFSSL_NO_ML_DSA_65) && !defined(WOLFSSL_NO_ML_DSA_87) && \
    !defined(WOLFSSL_MLDSA_NO_SIGN) && defined(WOLFSSL_MLDSA_PRIVATE_KEY)
#define PKCS7_TEST_MLDSA_CERT
#endif
#if defined(WOLFSSL_HAVE_SLHDSA) && defined(WOLFSSL_SLHDSA_SHA2) && \
    !defined(WOLFSSL_SLHDSA_PARAM_NO_SHA2_128S) && \
    !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
#define PKCS7_TEST_SLHDSA_CERT
#endif

static int pkcs7_encode_in_cb(PKCS7* pkcs7, byte** content, void* ctx)
{
    encodeSignedDataStream* cb = (encodeSignedDataStream*)ctx;
    int ret = 0;

    (void)pkcs7;
    if (cb->inCalls < 3) {
        ret = cb->inRet[cb->inCalls++];
    }
    if (ret > 0) {
        *content = cb->in;
        if (cb->in != NULL) {
            cb->in += ret;
        }
    }
    return ret;
}
#endif

/* object set up to sign or encrypt data, for an RSA or an ECDSA signer */
static PKCS7* pkcs7_encode_new(int ecc, WC_RNG* rng, byte* data, word32 dataSz)
{
    PKCS7* pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId);
    int    ret = 0;

    if (pkcs7 == NULL) {
        return NULL;
    }
#if defined(HAVE_ECC) && defined(USE_CERT_BUFFERS_256)
    if (ecc) {
        ret = wc_PKCS7_InitWithCert(pkcs7, (byte*)cliecc_cert_der_256,
            sizeof_cliecc_cert_der_256);
        pkcs7->encryptOID   = ECDSAk;
        pkcs7->privateKey   = (byte*)ecc_clikey_der_256;
        pkcs7->privateKeySz = sizeof_ecc_clikey_der_256;
    }
    else
#endif
    {
        (void)ecc;
        ret = wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048);
        pkcs7->encryptOID   = RSAk;
        pkcs7->privateKey   = (byte*)client_key_der_2048;
        pkcs7->privateKeySz = sizeof_client_key_der_2048;
    }
    if (ret != 0) {
        wc_PKCS7_Free(pkcs7);
        return NULL;
    }
    pkcs7->content    = data;
    pkcs7->contentSz  = dataSz;
    pkcs7->contentOID = DATA;
    pkcs7->hashOID    = SHA256h;
    pkcs7->rng        = rng;
    return pkcs7;
}

/* verifies msg over data, which an attached bundle has to carry itself */
static int pkcs7_encode_verify(byte* msg, word32 msgSz, byte* data,
    word32 dataSz, int detached)
{
    PKCS7* pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId);
    int    ret;

    if (pkcs7 == NULL) {
        return MEMORY_E;
    }
    ret = wc_PKCS7_InitWithCert(pkcs7, NULL, 0);
    if (ret == 0) {
        wc_PKCS7_AllowDegenerate(pkcs7, 0);
        if (detached) {
            pkcs7->content   = data;
            pkcs7->contentSz = dataSz;
        }
        ret = wc_PKCS7_VerifySignedData(pkcs7, msg, msgSz);
    }
    if (ret == 0 && !detached && (pkcs7->contentSz != dataSz ||
            (dataSz > 0 && (pkcs7->content == NULL ||
                XMEMCMP(pkcs7->content, data, dataSz) != 0)))) {
        ret = -1;
    }
    wc_PKCS7_Free(pkcs7);
    return ret;
}
#endif

/*
 * A bundle written through the stream out callback has the content exactly when
 * it is not detached, and a failing write fails the encode.
 */
int test_wc_PKCS7_EncodeSignedData_StreamOut(void)
{
    EXPECT_DECLS;
#ifdef PKCS7_ENCODE_CB_TEST
    WC_RNG rng;
    PKCS7* pkcs7 = NULL;
    encodeSignedDataStream cb;
    byte   data[FOURK_BUF + 100]; /* more than one octet string */
    word32 dataSz = (word32)sizeof(data);
    int    mode, ecc, stream, detached, calls, i, ret;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    for (i = 0; i < (int)dataSz; i++) {
        data[i] = (byte)(i % 251);
    }

    for (mode = 0; EXPECT_SUCCESS() && mode < 8; mode++) {
        ecc      = mode & 1;
        stream   = (mode >> 1) & 1;
        detached = (mode >> 2) & 1;
        calls    = 0;

        /* the first pass counts the writes, then each one fails in turn */
        for (i = 0; EXPECT_SUCCESS() && i <= calls; i++) {
            XMEMSET(&cb, 0, sizeof(cb));
            cb.outFailAt = i;
            cb.outRetSz  = stream;

            ExpectNotNull(pkcs7 = pkcs7_encode_new(ecc, &rng, data, dataSz));
            ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, (byte)stream, NULL,
                StreamOutputCB, &cb), 0);
            ExpectIntEQ(wc_PKCS7_SetDetached(pkcs7, (word16)detached), 0);
            ret = wc_PKCS7_EncodeSignedData(pkcs7, NULL, 0);
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;

            if (i > 0) {
                ExpectIntEQ(ret, WC_NO_ERR_TRACE(BUFFER_E));
                ExpectIntEQ(cb.outCalls, i);
                continue;
            }
            calls = cb.outCalls;
            ExpectIntGT(calls, 0);
            ExpectIntEQ(ret, (int)cb.outSz);
            if (detached) {
                ExpectIntEQ(test_PKCS7_findBytes(cb.out, (int)cb.outSz,
                    data + FOURK_BUF, 100),
                    -1);
            }
            else {
                ExpectIntGT(test_PKCS7_findBytes(cb.out, (int)cb.outSz,
                    data + FOURK_BUF, 100),
                    0);
            }
            ExpectIntEQ(pkcs7_encode_verify(cb.out, cb.outSz, data, dataSz,
                detached), 0);
        }
    }

    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/*
 * A stream mode bundle fits a buffer of the queried size, and one without any
 * content is complete.
 */
int test_wc_PKCS7_EncodeSignedData_StreamSize(void)
{
    EXPECT_DECLS;
#ifdef PKCS7_ENCODE_CB_TEST
    WC_RNG rng;
    PKCS7* pkcs7 = NULL;
    encodeSignedDataStream cb;
    byte   data[FOURK_BUF + 100]; /* more than one octet string */
    byte   out[FOURK_BUF * 2];
    byte   hash[WC_SHA256_DIGEST_SIZE];
    byte   foot[FOURK_BUF];
    word32 headSz;
    word32 footSz = 0;
    word32 footQuerySz;
    int    i, ret = 0, querySz = 0;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    XMEMSET(data, 'A', sizeof(data));

    /* i is set for a detached one */
    for (i = 0; EXPECT_SUCCESS() && i < 2; i++) {
        ExpectNotNull(pkcs7 = pkcs7_encode_new(0, &rng, data,
            (word32)sizeof(data)));
        ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL, NULL, NULL), 0);
        ExpectIntEQ(wc_PKCS7_SetDetached(pkcs7, (word16)i), 0);
        ExpectIntGT(querySz = wc_PKCS7_EncodeSignedData(pkcs7, NULL, 0), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        ExpectNotNull(pkcs7 = pkcs7_encode_new(0, &rng, data,
            (word32)sizeof(data)));
        ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL, NULL, NULL), 0);
        ExpectIntEQ(wc_PKCS7_SetDetached(pkcs7, (word16)i), 0);
        ExpectIntGT(ret = wc_PKCS7_EncodeSignedData(pkcs7, out,
            (word32)querySz), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        /* the size leaves a few octets to spare, but no room for content */
        ExpectIntLE(ret, querySz);
        ExpectIntLT(querySz - ret, 32);
        ExpectIntEQ(pkcs7_encode_verify(out, (word32)ret, data,
            (word32)sizeof(data), i), 0);
    }

    /* no content, i is set to encode to a buffer */
    ExpectIntEQ(wc_Sha256Hash(data, 0, hash), 0);
    for (i = 0; EXPECT_SUCCESS() && i < 2; i++) {
        XMEMSET(&cb, 0, sizeof(cb));
        headSz = i ? (word32)sizeof(out) : 0;
        ExpectNotNull(pkcs7 = pkcs7_encode_new(0, &rng, NULL, 0));
        ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, pkcs7_encode_in_cb,
            i ? NULL : StreamOutputCB, &cb), 0);
        ExpectIntGT(ret = wc_PKCS7_EncodeSignedData_ex(pkcs7, hash,
            (word32)sizeof(hash), i ? out : NULL, &headSz, NULL, NULL), 0);
        ExpectIntEQ(cb.inCalls, 0);
        ExpectIntEQ(pkcs7_encode_verify(i ? out : cb.out, (word32)ret, data, 0,
            0), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        /* and the same size without a content callback */
        cb.outSz = 0;
        ExpectNotNull(pkcs7 = pkcs7_encode_new(0, &rng, NULL, 0));
        ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL,
            i ? NULL : StreamOutputCB, &cb), 0);
        querySz = 0;
        if (i) {
            ExpectIntGE(querySz = wc_PKCS7_EncodeSignedData(pkcs7, NULL, 0),
                ret);
        }
        ExpectIntEQ(wc_PKCS7_EncodeSignedData(pkcs7, i ? out : NULL,
            (word32)querySz), ret);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* header and footer, with a footer buffer of the size asked for */
    headSz = 0;
    XMEMSET(foot, 0xff, sizeof(foot));
    ExpectIntEQ(wc_Sha256Hash(data, 5, hash), 0);
    ExpectNotNull(pkcs7 = pkcs7_encode_new(0, &rng, data, 5));
    ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL, NULL, NULL), 0);
    ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(pkcs7, hash, (word32)sizeof(hash),
        out, &headSz, foot, &footSz), 0);
    ExpectIntGT(footSz, 0);
    ExpectIntLT(footSz, sizeof(foot));
    footQuerySz = footSz;
    ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(pkcs7, hash, (word32)sizeof(hash),
        out, &headSz, foot, &footSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    ExpectIntEQ(footSz, footQuerySz);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(foot[footSz], 0xff);
        /* content octet string and the end of its three wrappers */
        out[headSz++] = 0x04;
        out[headSz++] = 5;
        XMEMCPY(out + headSz, data, 5);
        headSz += 5;
        XMEMSET(out + headSz, 0, 6);
        headSz += 6;
        XMEMCPY(out + headSz, foot, footSz);
    }
    ExpectIntEQ(pkcs7_encode_verify(out, headSz + footSz, data, 5, 0), 0);

    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

int test_wc_PKCS7_EncodeSignedData_EccSize(void)
{
    EXPECT_DECLS;
#if defined(PKCS7_ENCODE_TEST) && defined(HAVE_ECC) && \
    defined(USE_CERT_BUFFERS_256)
    WC_RNG rng;
    PKCS7* pkcs7 = NULL;
    byte   data[] = "content";
    byte   out[FOURK_BUF];
    byte   foot[FOURK_BUF];
    byte   hash[WC_SHA256_DIGEST_SIZE];
    byte   skid[40];
    word32 headSz, footSz, headQuerySz = 0, footQuerySz = 0;
    int    i, skidSz, ret = 0, querySz = 0;
#ifdef PKCS7_ENCODE_CB_TEST
    encodeSignedDataStream cb;
#endif

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(skid, 0x5a, sizeof(skid));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_Sha256Hash(data, (word32)sizeof(data), hash), 0);
    ExpectNotNull(pkcs7 = pkcs7_encode_new(1, &rng, data,
        (word32)sizeof(data)));

    /* each call signs again, the size has to hold the largest signature */
    ExpectIntGT(querySz = wc_PKCS7_EncodeSignedData(pkcs7, NULL, 0), 0);
    ExpectIntLE(querySz, (int)sizeof(out));
    for (i = 0; EXPECT_SUCCESS() && i < 32; i++) {
        ExpectIntEQ(wc_PKCS7_EncodeSignedData(pkcs7, NULL, 0), querySz);
    }
    ExpectIntGT(ret = wc_PKCS7_EncodeSignedData(pkcs7, out, (word32)querySz),
        0);
    ExpectIntEQ(pkcs7_encode_verify(out, (word32)ret, data,
        (word32)sizeof(data), 0), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* header and footer, first with the certificate and then with key
     * identifiers that take the outer lengths past 255 */
    for (i = 0; EXPECT_SUCCESS() && i < 32 + 4 * (int)sizeof(skid); i++) {
        skidSz = (i < 32) ? 0 : 1 + (i - 32) / 4;
        headSz = 0;
        footSz = 0;
        /* an encode drops the certificates, use a new object each time */
        ExpectNotNull(pkcs7 = pkcs7_encode_new(1, &rng, data,
            (word32)sizeof(data)));
        ExpectIntEQ(wc_PKCS7_SetDetached(pkcs7, 1), 0);
    #ifdef HAVE_PKCS7_ECC_RAW_SIGN_CALLBACK
        if (pkcs7 != NULL && i >= 16 && i < 32) {
            /* a key identifier for the callback as private key */
            pkcs7->privateKey   = skid;
            pkcs7->privateKeySz = (word32)sizeof(skid);
            ExpectIntEQ(wc_PKCS7_SetEccSignRawDigestCb(pkcs7,
                eccSignRawDigestCb), 0);
        }
    #endif
        if (skidSz > 0) {
            ExpectIntEQ(wc_PKCS7_SetNoCerts(pkcs7, 1), 0);
            ExpectIntEQ(wc_PKCS7_SetSignerIdentifierType(pkcs7, CMS_SKID), 0);
            ExpectIntEQ(wc_PKCS7_SetCustomSKID(pkcs7, skid, (word16)skidSz),
                0);
        }
        ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(pkcs7, hash,
            (word32)sizeof(hash), out, &headSz, foot, &footSz), 0);
        if (i == 0 || (i >= 32 && i % 4 == 0)) {
            headQuerySz = headSz;
            footQuerySz = footSz;
        }
        ExpectIntEQ(headSz, headQuerySz);
        ExpectIntEQ(footSz, footQuerySz);
        ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(pkcs7, hash,
            (word32)sizeof(hash), out, &headSz, foot, &footSz), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
        ExpectIntLE(headSz + footSz, (word32)sizeof(out));
        if (skidSz == 0 && EXPECT_SUCCESS()) {
            XMEMCPY(out + headSz, foot, footSz);
            ExpectIntEQ(pkcs7_encode_verify(out, headSz + footSz, data,
                (word32)sizeof(data), 1), 0);
        }
    }

#ifdef PKCS7_ENCODE_CB_TEST
    /* no header size with a stream out callback is not a size query */
    for (i = 0; EXPECT_SUCCESS() && i < 16; i++) {
        XMEMSET(&cb, 0, sizeof(cb));
        headSz = 0;
        footSz = (word32)sizeof(foot);
        ExpectNotNull(pkcs7 = pkcs7_encode_new(1, &rng, data,
            (word32)sizeof(data)));
        ExpectIntEQ(wc_PKCS7_SetDetached(pkcs7, 1), 0);
        ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL, StreamOutputCB,
            &cb), 0);
        ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(pkcs7, hash,
            (word32)sizeof(hash), out, &headSz, foot, &footSz), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
        ExpectIntEQ(pkcs7_encode_verify(cb.out, cb.outSz, data,
            (word32)sizeof(data), 1), 0);
    }

    /* a footer without a size is not used, this asks for the whole size */
    XMEMSET(&cb, 0, sizeof(cb));
    headSz = 0;
    ExpectNotNull(pkcs7 = pkcs7_encode_new(1, &rng, data,
        (word32)sizeof(data)));
    ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, pkcs7_encode_in_cb, NULL,
        &cb), 0);
    ExpectIntGT(ret = wc_PKCS7_EncodeSignedData_ex(pkcs7, hash,
        (word32)sizeof(hash), out, &headSz, foot, NULL), 0);
    ExpectIntEQ(headSz, ret);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#endif

    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/*
 * A bundle over empty content verifies, attached or detached.
 */
int test_wc_PKCS7_EncodeSignedData_EmptyContent(void)
{
    EXPECT_DECLS;
#ifdef PKCS7_ENCODE_TEST
    WC_RNG rng;
    PKCS7* pkcs7 = NULL;
    byte   out[FOURK_BUF];
    byte   foot[FOURK_BUF];
    word32 outSz = (word32)sizeof(out);
    word32 footSz = (word32)sizeof(foot);
    int    mode, ret = 0;
#ifdef HAVE_PKCS7_RSA_RAW_SIGN_CALLBACK
    byte   keyId[] = { 0x01, 0x02, 0x03, 0x04 };
#endif
#if !defined(NO_FILESYSTEM) && \
    (defined(PKCS7_TEST_MLDSA_CERT) || defined(PKCS7_TEST_SLHDSA_CERT))
    static const char* files[][2] = {
    #ifdef PKCS7_TEST_MLDSA_CERT
        { "./certs/mldsa/mldsa44-cert.der", "./certs/mldsa/mldsa44-key.der" },
    #endif
    #ifdef PKCS7_TEST_SLHDSA_CERT
        { "./certs/slhdsa/root-slhdsa-sha2-128s.der",
          "./certs/slhdsa/root-slhdsa-sha2-128s-priv.der" },
    #endif
    };
    XFILE  fp = XBADFILE;
    byte*  cert = NULL;
    byte*  key = NULL;
    byte*  big = NULL;
    int    certSz = 0;
    int    keySz = 0;
    int    i;
#endif

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* bits of mode: ECDSA signer, detached, no signed attributes, stream */
    for (mode = 0; EXPECT_SUCCESS() && mode < 16; mode++) {
    #ifndef ASN_BER_TO_DER
        if (mode & 8) {
            break;
        }
    #endif
        ExpectNotNull(pkcs7 = pkcs7_encode_new(mode & 1, &rng, NULL, 0));
        ExpectIntEQ(wc_PKCS7_SetDetached(pkcs7, (word16)((mode >> 1) & 1)), 0);
        if (mode & 4) {
            ExpectIntEQ(wc_PKCS7_NoDefaultSignedAttribs(pkcs7), 0);
        }
    #ifdef ASN_BER_TO_DER
        ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, (byte)((mode >> 3) & 1),
            NULL, NULL, NULL), 0);
    #endif
        ExpectIntGT(ret = wc_PKCS7_EncodeSignedData(pkcs7, out,
            (word32)sizeof(out)), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
        ExpectIntEQ(pkcs7_encode_verify(out, (word32)ret, NULL, 0,
            (mode >> 1) & 1), 0);
    }

    /* header and footer without a hash from the caller */
    ExpectNotNull(pkcs7 = pkcs7_encode_new(0, &rng, NULL, 0));
    ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(pkcs7, NULL, 0, out, &outSz, foot,
        &footSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    ExpectIntLE(outSz + footSz, (word32)sizeof(out));
    if (EXPECT_SUCCESS()) {
        XMEMCPY(out + outSz, foot, footSz);
    }
    ExpectIntEQ(pkcs7_encode_verify(out, outSz + footSz, NULL, 0, 0), 0);

#ifdef HAVE_PKCS7_RSA_RAW_SIGN_CALLBACK
    /* detached, with a key identifier for the callback as private key */
    ExpectNotNull(pkcs7 = pkcs7_encode_new(0, &rng, NULL, 0));
    if (pkcs7 != NULL) {
        pkcs7->privateKey   = keyId;
        pkcs7->privateKeySz = (word32)sizeof(keyId);
    }
    ExpectIntEQ(wc_PKCS7_SetRsaSignRawDigestCb(pkcs7, rsaSignRawDigestCb), 0);
    ExpectIntEQ(wc_PKCS7_SetDetached(pkcs7, 1), 0);
    ExpectIntGT(ret = wc_PKCS7_EncodeSignedData(pkcs7, out,
        (word32)sizeof(out)), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    ExpectIntEQ(pkcs7_encode_verify(out, (word32)ret, NULL, 0, 1), 0);
#endif

#if !defined(NO_FILESYSTEM) && \
    (defined(PKCS7_TEST_MLDSA_CERT) || defined(PKCS7_TEST_SLHDSA_CERT))
    ExpectNotNull(cert = (byte*)XMALLOC(FOURK_BUF * 3, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(key = (byte*)XMALLOC(FOURK_BUF * 3, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(big = (byte*)XMALLOC(FOURK_BUF * 6, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    for (i = 0; EXPECT_SUCCESS() &&
            i < (int)(sizeof(files) / sizeof(files[0])); i++) {
        ExpectTrue((fp = XFOPEN(files[i][0], "rb")) != XBADFILE);
        ExpectIntGT(certSz = (int)XFREAD(cert, 1, FOURK_BUF * 3, fp), 0);
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }
        ExpectTrue((fp = XFOPEN(files[i][1], "rb")) != XBADFILE);
        ExpectIntGT(keySz = (int)XFREAD(key, 1, FOURK_BUF * 3, fp), 0);
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }

        /* bits of mode: detached, no signed attributes */
        for (mode = 0; EXPECT_SUCCESS() && mode < 4; mode++) {
            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, (word32)certSz), 0);
            if (pkcs7 != NULL) {
                pkcs7->contentOID   = DATA;
                pkcs7->hashOID      = SHA256h;
                pkcs7->privateKey   = key;
                pkcs7->privateKeySz = (word32)keySz;
                pkcs7->rng          = &rng;
            }
            ExpectIntEQ(wc_PKCS7_SetDetached(pkcs7, (word16)(mode & 1)), 0);
            if (mode & 2) {
                ExpectIntEQ(wc_PKCS7_NoDefaultSignedAttribs(pkcs7), 0);
            }
            ExpectIntGT(ret = wc_PKCS7_EncodeSignedData(pkcs7, big,
                FOURK_BUF * 6), 0);
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
            ExpectIntEQ(pkcs7_encode_verify(big, (word32)ret, NULL, 0,
                mode & 1), 0);
        }
    }

    XFREE(big, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/*
 * ML-DSA and SLH-DSA without signed attributes sign the content itself, so an
 * encode that only has it from a callback is refused before the first write.
 */
int test_wc_PKCS7_EncodeSignedData_PureSignContent(void)
{
    EXPECT_DECLS;
#if defined(PKCS7_ENCODE_CB_TEST) && !defined(NO_FILESYSTEM) && \
    (defined(PKCS7_TEST_MLDSA_CERT) || defined(PKCS7_TEST_SLHDSA_CERT))
    static const char* certs[] = {
    #ifdef PKCS7_TEST_MLDSA_CERT
        "./certs/mldsa/mldsa44-cert.der",
        "./certs/mldsa/mldsa65-cert.der",
        "./certs/mldsa/mldsa87-cert.der",
    #endif
    #ifdef PKCS7_TEST_SLHDSA_CERT
        "./certs/slhdsa/root-slhdsa-sha2-128s.der",
    #endif
    };
    static const byte oid[]   = { 0x06, 0x03, 0x2a, 0x03, 0x04 };
    static const byte value[] = { 0x13, 0x01, 'A' };
    WC_RNG rng;
    PKCS7* pkcs7 = NULL;
    PKCS7Attrib attrib;
    encodeSignedDataStream cb;
    XFILE  fp = XBADFILE;
    byte*  cert = NULL;
    byte   data[] = "Content";
    int    certSz = 0, i, j, ret;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    attrib.oid     = oid;
    attrib.oidSz   = (word32)sizeof(oid);
    attrib.value   = value;
    attrib.valueSz = (word32)sizeof(value);
    ExpectNotNull(cert = (byte*)XMALLOC(FOURK_BUF * 3, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));

    for (i = 0; EXPECT_SUCCESS() && i < (int)XELEM_CNT(certs); i++) {
        ExpectTrue((fp = XFOPEN(certs[i], "rb")) != XBADFILE);
        ExpectIntGT(certSz = (int)XFREAD(cert, 1, FOURK_BUF * 3, fp), 0);
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }

        /* only the first pass has no other way, the rest get to the writes and
         * then fail for want of a private key */
        for (j = 0; EXPECT_SUCCESS() && j < 5; j++) {
            XMEMSET(&cb, 0, sizeof(cb));
            cb.in       = data;
            cb.inRet[0] = (int)sizeof(data);

            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, (word32)certSz), 0);
            if (pkcs7 != NULL) {
                pkcs7->content    = (j == 1) ? data : NULL;
                pkcs7->contentSz  = (j == 2) ? 0 : (word32)sizeof(data);
                pkcs7->contentOID = DATA;
                pkcs7->hashOID    = SHA256h;
                pkcs7->rng        = &rng;
                if (j == 3) {
                    pkcs7->signedAttribs   = &attrib;
                    pkcs7->signedAttribsSz = 1;
                }
            }
            if (j != 4) {
                ExpectIntEQ(wc_PKCS7_SetDefaultSignedAttribs(pkcs7,
                    WOLFSSL_NO_ATTRIBUTES), 0);
            }
            ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, pkcs7_encode_in_cb,
                StreamOutputCB, &cb), 0);
            ExpectIntLT(ret = wc_PKCS7_EncodeSignedData(pkcs7, NULL, 0), 0);
            if (j == 0) {
                ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_FUNC_ARG));
                ExpectIntEQ(cb.outCalls, 0);
            }
            else {
                ExpectIntGT(cb.outCalls, 0);
            }
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }
    }

    XFREE(cert, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/*
 * What the get content callback returns is checked, and a key type that needs
 * the content hash first is refused unless the caller passes the hash in.
 */
int test_wc_PKCS7_EncodeSignedData_GetContent(void)
{
    EXPECT_DECLS;
#ifdef PKCS7_ENCODE_CB_TEST
    static const struct {
        int inRet[3];
        int noBuf;
        int toBuf;     /* encode to a buffer, not to the callback */
        int detached;
        int ret;       /* 0 for a bundle that verifies */
    } tests[] = {
        { { 20, 16,  0 }, 0, 0, 0, 0 },
        { { 20, 16,  0 }, 0, 1, 0, 0 },
        { { 20,  0,  0 }, 0, 0, 0, 0 },
        { { 20, 17,  0 }, 0, 0, 0, 0 },
        { { 20, 16, -5 }, 0, 0, 0, 0 }, /* not called again after contentSz */
        { { 20,  0,  0 }, 0, 1, 1, 0 },
        { { 20, 17,  0 }, 0, 1, 1, 0 },
        { { -5,  0,  0 }, 0, 0, 0, WC_NO_ERR_TRACE(BUFFER_E) },
        { { 20, -5,  0 }, 0, 0, 0, WC_NO_ERR_TRACE(BUFFER_E) },
        { { 20, -5,  0 }, 0, 1, 0, WC_NO_ERR_TRACE(BUFFER_E) },
        { { 20,  0,  0 }, 0, 1, 0, WC_NO_ERR_TRACE(BUFFER_E) },
        { {  0,  0,  0 }, 0, 1, 0, WC_NO_ERR_TRACE(BUFFER_E) },
        { { 20, 17,  0 }, 0, 1, 0, WC_NO_ERR_TRACE(BUFFER_E) },
        { { 36,  0,  0 }, 1, 0, 0, WC_NO_ERR_TRACE(BAD_FUNC_ARG) }
    };
    WC_RNG rng;
    PKCS7* pkcs7 = NULL;
    encodeSignedDataStream cb;
    byte   data[40] = "Content for the get content callback";
    byte   out[FOURK_BUF];
    word32 dataSz = 36;
    int    i, ret;
#if defined(HAVE_ECC) && defined(USE_CERT_BUFFERS_256)
    byte   hash[WC_SHA256_DIGEST_SIZE];
    word32 headSz = 0;
#endif

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; EXPECT_SUCCESS() && i < (int)XELEM_CNT(tests); i++) {
        XMEMSET(&cb, 0, sizeof(cb));
        XMEMCPY(cb.inRet, tests[i].inRet, sizeof(cb.inRet));
        cb.in = tests[i].noBuf ? NULL : data;

        ExpectNotNull(pkcs7 = pkcs7_encode_new(0, &rng, NULL, dataSz));
        ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, pkcs7_encode_in_cb,
            tests[i].toBuf ? NULL : StreamOutputCB, &cb), 0);
        ExpectIntEQ(wc_PKCS7_SetDetached(pkcs7, (word16)tests[i].detached), 0);
        ret = wc_PKCS7_EncodeSignedData(pkcs7, tests[i].toBuf ? out : NULL,
            tests[i].toBuf ? (word32)sizeof(out) : 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        if (tests[i].ret != 0) {
            ExpectIntEQ(ret, tests[i].ret);
        }
        else {
            ExpectIntGT(ret, 0);
            if (!tests[i].toBuf) {
                ExpectIntEQ(ret, (int)cb.outSz);
            }
            ExpectIntEQ(pkcs7_encode_verify(tests[i].toBuf ? out : cb.out,
                (word32)ret, data,
                (word32)(tests[i].inRet[0] + tests[i].inRet[1]),
                tests[i].detached), 0);
        }
    }

    /* the callback has no use without stream mode */
    XMEMSET(&cb, 0, sizeof(cb));
    cb.in       = data;
    cb.inRet[0] = (int)dataSz;
    ExpectNotNull(pkcs7 = pkcs7_encode_new(0, &rng, NULL, dataSz));
    ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 0, pkcs7_encode_in_cb,
        StreamOutputCB, &cb), 0);
    ExpectIntEQ(wc_PKCS7_EncodeSignedData(pkcs7, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#if defined(HAVE_ECC) && defined(USE_CERT_BUFFERS_256)
    ExpectIntEQ(wc_Sha256Hash(data, dataSz, hash), 0);
    for (i = 0; EXPECT_SUCCESS() && i < 2; i++) {
        XMEMSET(&cb, 0, sizeof(cb));
        cb.in       = data;
        cb.inRet[0] = (int)dataSz;
        ExpectNotNull(pkcs7 = pkcs7_encode_new(1, &rng, NULL, dataSz));
        ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, pkcs7_encode_in_cb,
            StreamOutputCB, &cb), 0);
        if (i == 0) {
            ExpectIntEQ(wc_PKCS7_EncodeSignedData(pkcs7, NULL, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(cb.outCalls, 0);
        }
        else {
            ExpectIntGT(ret = wc_PKCS7_EncodeSignedData_ex(pkcs7, hash,
                (word32)sizeof(hash), NULL, &headSz, NULL, NULL), 0);
            ExpectIntEQ(ret, (int)cb.outSz);
            ExpectIntEQ(pkcs7_encode_verify(cb.out, cb.outSz, data, dataSz, 0),
                0);
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }
#endif

    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/*
 * Signed attributes of the same size are ordered by their encoding, and setting
 * a custom SKID again replaces the first one.
 */
int test_wc_PKCS7_EncodeSignedData_AttribOrderSkid(void)
{
    EXPECT_DECLS;
#ifdef PKCS7_ENCODE_TEST
    static const byte oidHigh[] = { 0x06, 0x03, 0x2a, 0x03, 0x09 };
    static const byte oidLow[]  = { 0x06, 0x03, 0x2a, 0x03, 0x04 };
    static const byte value[]   = { 0x13, 0x01, 'A' };
    WC_RNG rng;
    PKCS7* pkcs7 = NULL;
    PKCS7Attrib attribs[2];
    byte   data[] = "Content";
    byte   skid[2][KEYID_SIZE];
    byte   out[FOURK_BUF];
    int    outSz = 0, high = 0, low = 0;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    XMEMSET(skid[0], 0xA1, sizeof(skid[0]));
    XMEMSET(skid[1], 0xB2, sizeof(skid[1]));
    attribs[0].oid     = oidHigh;
    attribs[0].oidSz   = (word32)sizeof(oidHigh);
    attribs[1].oid     = oidLow;
    attribs[1].oidSz   = (word32)sizeof(oidLow);
    attribs[0].value   = attribs[1].value   = value;
    attribs[0].valueSz = attribs[1].valueSz = (word32)sizeof(value);

    ExpectNotNull(pkcs7 = pkcs7_encode_new(0, &rng, data,
        (word32)sizeof(data)));
    if (pkcs7 != NULL) {
        pkcs7->signedAttribs   = attribs;
        pkcs7->signedAttribsSz = 2;
    }
    ExpectIntEQ(wc_PKCS7_SetSignerIdentifierType(pkcs7, CMS_SKID), 0);
    ExpectIntEQ(wc_PKCS7_SetCustomSKID(pkcs7, skid[0], KEYID_SIZE), 0);
    ExpectIntEQ(wc_PKCS7_SetCustomSKID(pkcs7, skid[1], KEYID_SIZE), 0);
    ExpectIntGT(outSz = wc_PKCS7_EncodeSignedData(pkcs7, out,
        (word32)sizeof(out)), 0);
    if (EXPECT_SUCCESS()) {
        high = test_PKCS7_findBytes(out, outSz, oidHigh, (int)sizeof(oidHigh));
        low  = test_PKCS7_findBytes(out, outSz, oidLow, (int)sizeof(oidLow));
        ExpectIntGT(low, 0);
        ExpectIntGT(high, low);
        ExpectIntEQ(test_PKCS7_findBytes(out, outSz, skid[0], KEYID_SIZE),
            -1);
        ExpectIntGT(test_PKCS7_findBytes(out, outSz, skid[1], KEYID_SIZE),
            0);
    }

    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* an empty SKID goes back to the one from the certificate */
    ExpectNotNull(pkcs7 = pkcs7_encode_new(0, &rng, data,
        (word32)sizeof(data)));
    ExpectIntEQ(wc_PKCS7_SetSignerIdentifierType(pkcs7, CMS_SKID), 0);
    ExpectIntEQ(wc_PKCS7_SetCustomSKID(pkcs7, skid[1], KEYID_SIZE), 0);
    ExpectIntEQ(wc_PKCS7_SetCustomSKID(pkcs7, skid[1], 0), 0);
    ExpectIntGT(outSz = wc_PKCS7_EncodeSignedData(pkcs7, out,
        (word32)sizeof(out)), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(test_PKCS7_findBytes(out, outSz, skid[1], KEYID_SIZE),
            -1);
        ExpectIntEQ(pkcs7_encode_verify(out, (word32)outSz, data,
            (word32)sizeof(data), 0), 0);
    }

    wc_PKCS7_Free(pkcs7);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/*
 * A failing write or a wrong amount of content fails an EnvelopedData encode
 * as well.
 */
int test_wc_PKCS7_EncodeEnvelopedData_CallbackError(void)
{
    EXPECT_DECLS;
#if defined(PKCS7_ENCODE_CB_TEST) && !defined(NO_AES) && \
    defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128)
    WC_RNG rng;
    PKCS7* pkcs7 = NULL;
    encodeSignedDataStream cb;
    byte   data[32] = "Content to encrypt";
    word32 dataSz = 18;
    int    calls = 0, i, ret;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; EXPECT_SUCCESS() && i <= calls; i++) {
        XMEMSET(&cb, 0, sizeof(cb));
        cb.outFailAt = i;

        ExpectNotNull(pkcs7 = pkcs7_encode_new(0, &rng, data,
            dataSz));
        if (pkcs7 != NULL) {
            pkcs7->encryptOID = AES128CBCb;
        }
        ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL, StreamOutputCB,
            &cb), 0);
        ret = wc_PKCS7_EncodeEnvelopedData(pkcs7, NULL, 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        if (i == 0) {
            calls = cb.outCalls;
            ExpectIntGT(calls, 0);
            ExpectIntEQ(ret, (int)cb.outSz);
        }
        else {
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(BUFFER_E));
            ExpectIntEQ(cb.outCalls, i);
        }
    }

    /* the padding depends on contentSz, so any other amount is an error */
    for (i = 0; EXPECT_SUCCESS() && i < 3; i++) {
        XMEMSET(&cb, 0, sizeof(cb));
        cb.in       = data;
        cb.inRet[0] = (int)dataSz - 1 + i;

        ExpectNotNull(pkcs7 = pkcs7_encode_new(0, &rng, NULL,
            dataSz));
        if (pkcs7 != NULL) {
            pkcs7->encryptOID = AES128CBCb;
        }
        ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, pkcs7_encode_in_cb,
            StreamOutputCB, &cb), 0);
        ret = wc_PKCS7_EncodeEnvelopedData(pkcs7, NULL, 0);
        ExpectIntEQ(ret, (i == 1) ? (int)cb.outSz : WC_NO_ERR_TRACE(BUFFER_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/*
 * Regression test for the SignerIdentifier subjectKeyIdentifier encoding.
 * RFC 5652 defines the CMS module with IMPLICIT TAGS, so the [0]
 * subjectKeyIdentifier CHOICE must be encoded with an implicit context
 * specific tag (0x80 length value), not an explicit [0] wrapper around an
 * OCTET STRING (0xA0 len 0x04 len value). Independent oracle: RFC 5652
 * section 5.3 with X.690 implicit tagging rules.
 */
int test_wc_PKCS7_EncodeSignedData_SKID(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && \
    (defined(USE_CERT_BUFFERS_2048) || defined(USE_CERT_BUFFERS_1024) || \
     !defined(NO_FILESYSTEM))
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte   output[FOURK_BUF];
    int    outputSz = 0;
    byte   data[] = "Test data to encode.";
    int    i;
    /* Distinctive SKID so its location in the encoding is unambiguous. */
    byte   customSKID[KEYID_SIZE];
    /* Correct implicit form: 0x80, length, value. */
    byte   implicitForm[2 + KEYID_SIZE];
    /* Old (incorrect) explicit form: 0xA0, len, 0x04, len, value. */
    byte   explicitForm[4 + KEYID_SIZE];
#if defined(USE_CERT_BUFFERS_2048)
    byte   key[sizeof(client_key_der_2048)];
    byte   cert[sizeof(client_cert_der_2048)];
    word32 keySz = (word32)sizeof(key);
    word32 certSz = (word32)sizeof(cert);
    XMEMCPY(key, client_key_der_2048, keySz);
    XMEMCPY(cert, client_cert_der_2048, certSz);
#elif defined(USE_CERT_BUFFERS_1024)
    byte   key[sizeof_client_key_der_1024];
    byte   cert[sizeof_client_cert_der_1024];
    word32 keySz = (word32)sizeof(key);
    word32 certSz = (word32)sizeof(cert);
    XMEMCPY(key, client_key_der_1024, keySz);
    XMEMCPY(cert, client_cert_der_1024, certSz);
#else
    /* cert file is larger than ONEK_BUF */
    byte   cert[TWOK_BUF];
    byte   key[ONEK_BUF];
    word32 certSz = 0;
    word32 keySz = 0;
    XFILE  fp = XBADFILE;

    ExpectTrue((fp = XFOPEN("./certs/1024/client-cert.der", "rb")) != XBADFILE);
    ExpectIntGT(certSz = (word32)XFREAD(cert, 1, sizeof(cert), fp), 0);
    if (fp != XBADFILE) {
        XFCLOSE(fp);
        fp = XBADFILE;
    }
    ExpectTrue((fp = XFOPEN("./certs/1024/client-key.der", "rb")) != XBADFILE);
    ExpectIntGT(keySz = (word32)XFREAD(key, 1, sizeof(key), fp), 0);
    if (fp != XBADFILE)
        XFCLOSE(fp);
#endif

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(output, 0, sizeof(output));
    for (i = 0; i < (int)sizeof(customSKID); i++)
        customSKID[i] = (byte)(0xA0 + (i * 7));

    /* Build the expected implicit and explicit encodings from the spec. */
    implicitForm[0] = ASN_CONTEXT_SPECIFIC;                  /* 0x80 */
    implicitForm[1] = (byte)KEYID_SIZE;
    XMEMCPY(implicitForm + 2, customSKID, KEYID_SIZE);

    explicitForm[0] = ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED; /* 0xA0 */
    explicitForm[1] = (byte)(2 + KEYID_SIZE);
    explicitForm[2] = ASN_OCTET_STRING;                      /* 0x04 */
    explicitForm[3] = (byte)KEYID_SIZE;
    XMEMCPY(explicitForm + 4, customSKID, KEYID_SIZE);

    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* Part A: custom SKID, confirm the wire encoding uses implicit tagging. */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);
    if (pkcs7 != NULL) {
        pkcs7->content      = data;
        pkcs7->contentSz    = (word32)sizeof(data);
        pkcs7->privateKey   = key;
        pkcs7->privateKeySz = keySz;
        pkcs7->encryptOID   = RSAk;
    #if defined(NO_SHA) || defined(WC_FIPS_186_5_PLUS)
        pkcs7->hashOID      = SHA256h;
    #else
        pkcs7->hashOID      = SHAh;
    #endif
        pkcs7->rng          = &rng;
    }
    ExpectIntEQ(wc_PKCS7_SetSignerIdentifierType(pkcs7, CMS_SKID), 0);
    ExpectIntEQ(wc_PKCS7_SetCustomSKID(pkcs7, customSKID,
        (word16)sizeof(customSKID)), 0);
    ExpectIntGT((outputSz = wc_PKCS7_EncodeSignedData(pkcs7, output,
        (word32)sizeof(output))), 0);

    /* implicit form must be present, explicit form must be absent */
    ExpectIntGE(test_PKCS7_findBytes(output, outputSz, implicitForm,
        (int)sizeof(implicitForm)), 0);
    ExpectIntEQ(test_PKCS7_findBytes(output, outputSz, explicitForm,
        (int)sizeof(explicitForm)), -1);

    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* Part B: default SKID matching the signer cert, confirm the encoding
     * still round-trips through the decoder after the tagging change. */
    XMEMSET(output, 0, sizeof(output));
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);
    if (pkcs7 != NULL) {
        pkcs7->content      = data;
        pkcs7->contentSz    = (word32)sizeof(data);
        pkcs7->privateKey   = key;
        pkcs7->privateKeySz = keySz;
        pkcs7->encryptOID   = RSAk;
    #if defined(NO_SHA) || defined(WC_FIPS_186_5_PLUS)
        pkcs7->hashOID      = SHA256h;
    #else
        pkcs7->hashOID      = SHAh;
    #endif
        pkcs7->rng          = &rng;
    }
    ExpectIntEQ(wc_PKCS7_SetSignerIdentifierType(pkcs7, CMS_SKID), 0);
    ExpectIntGT((outputSz = wc_PKCS7_EncodeSignedData(pkcs7, output,
        (word32)sizeof(output))), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, (word32)outputSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_EncodeSignedData_SKID */


#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256)
/* CMS SignedData produced by wolfSSL 5.9.x and earlier, which encoded the
 * SignerIdentifier subjectKeyIdentifier as an explicit [0] wrapper around an
 * OCTET STRING (0xA0 0x16 0x04 0x14 keyid) rather than the RFC 5652 implicit
 * form (0x80 0x14 keyid). Retained as a fixture so the decoder's
 * backward-compatible explicit-form parse path stays exercised now that the
 * encoder emits the implicit form. Signed with certs/client-cert.der (2048-bit
 * RSA) over the content "hello". */
static const byte explicitSKIDSignedData[] = {
    0x30, 0x82, 0x07, 0x16, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
    0x01, 0x07, 0x02, 0xA0, 0x82, 0x07, 0x07, 0x30, 0x82, 0x07, 0x03, 0x02,
    0x01, 0x01, 0x31, 0x0F, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x30, 0x15, 0x06, 0x09, 0x2A,
    0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, 0xA0, 0x08, 0x04, 0x06,
    0x68, 0x65, 0x6C, 0x6C, 0x6F, 0x00, 0xA0, 0x82, 0x05, 0x24, 0x30, 0x82,
    0x05, 0x20, 0x30, 0x82, 0x04, 0x08, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02,
    0x14, 0x75, 0x90, 0x2E, 0xA0, 0xC3, 0xE1, 0x96, 0xE1, 0x92, 0x48, 0xB7,
    0xA5, 0xC5, 0x83, 0xA1, 0xC9, 0xA7, 0x3E, 0xE9, 0x5F, 0x30, 0x0D, 0x06,
    0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
    0x30, 0x81, 0x9F, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06,
    0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04,
    0x08, 0x0C, 0x07, 0x4D, 0x6F, 0x6E, 0x74, 0x61, 0x6E, 0x61, 0x31, 0x10,
    0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0C, 0x07, 0x42, 0x6F, 0x7A,
    0x65, 0x6D, 0x61, 0x6E, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04,
    0x0A, 0x0C, 0x0C, 0x77, 0x6F, 0x6C, 0x66, 0x53, 0x53, 0x4C, 0x5F, 0x32,
    0x30, 0x34, 0x38, 0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x0B,
    0x0C, 0x10, 0x50, 0x72, 0x6F, 0x67, 0x72, 0x61, 0x6D, 0x6D, 0x69, 0x6E,
    0x67, 0x2D, 0x32, 0x30, 0x34, 0x38, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03,
    0x55, 0x04, 0x03, 0x0C, 0x0F, 0x77, 0x77, 0x77, 0x2E, 0x77, 0x6F, 0x6C,
    0x66, 0x73, 0x73, 0x6C, 0x2E, 0x63, 0x6F, 0x6D, 0x31, 0x20, 0x30, 0x1E,
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01, 0x16,
    0x11, 0x66, 0x61, 0x63, 0x74, 0x73, 0x40, 0x77, 0x6F, 0x6C, 0x66, 0x73,
    0x73, 0x6C, 0x2E, 0x63, 0x6F, 0x6D, 0x30, 0x1E, 0x17, 0x0D, 0x32, 0x36,
    0x30, 0x36, 0x31, 0x31, 0x32, 0x31, 0x34, 0x34, 0x32, 0x37, 0x5A, 0x17,
    0x0D, 0x32, 0x39, 0x30, 0x33, 0x30, 0x37, 0x32, 0x31, 0x34, 0x34, 0x32,
    0x37, 0x5A, 0x30, 0x81, 0x9F, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55,
    0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03,
    0x55, 0x04, 0x08, 0x0C, 0x07, 0x4D, 0x6F, 0x6E, 0x74, 0x61, 0x6E, 0x61,
    0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0C, 0x07, 0x42,
    0x6F, 0x7A, 0x65, 0x6D, 0x61, 0x6E, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03,
    0x55, 0x04, 0x0A, 0x0C, 0x0C, 0x77, 0x6F, 0x6C, 0x66, 0x53, 0x53, 0x4C,
    0x5F, 0x32, 0x30, 0x34, 0x38, 0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55,
    0x04, 0x0B, 0x0C, 0x10, 0x50, 0x72, 0x6F, 0x67, 0x72, 0x61, 0x6D, 0x6D,
    0x69, 0x6E, 0x67, 0x2D, 0x32, 0x30, 0x34, 0x38, 0x31, 0x18, 0x30, 0x16,
    0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0F, 0x77, 0x77, 0x77, 0x2E, 0x77,
    0x6F, 0x6C, 0x66, 0x73, 0x73, 0x6C, 0x2E, 0x63, 0x6F, 0x6D, 0x31, 0x20,
    0x30, 0x1E, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09,
    0x01, 0x16, 0x11, 0x66, 0x61, 0x63, 0x74, 0x73, 0x40, 0x77, 0x6F, 0x6C,
    0x66, 0x73, 0x73, 0x6C, 0x2E, 0x63, 0x6F, 0x6D, 0x30, 0x82, 0x01, 0x22,
    0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01,
    0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0F, 0x00, 0x30, 0x82, 0x01, 0x0A,
    0x02, 0x82, 0x01, 0x01, 0x00, 0xC3, 0x03, 0xD1, 0x2B, 0xFE, 0x39, 0xA4,
    0x32, 0x45, 0x3B, 0x53, 0xC8, 0x84, 0x2B, 0x2A, 0x7C, 0x74, 0x9A, 0xBD,
    0xAA, 0x2A, 0x52, 0x07, 0x47, 0xD6, 0xA6, 0x36, 0xB2, 0x07, 0x32, 0x8E,
    0xD0, 0xBA, 0x69, 0x7B, 0xC6, 0xC3, 0x44, 0x9E, 0xD4, 0x81, 0x48, 0xFD,
    0x2D, 0x68, 0xA2, 0x8B, 0x67, 0xBB, 0xA1, 0x75, 0xC8, 0x36, 0x2C, 0x4A,
    0xD2, 0x1B, 0xF7, 0x8B, 0xBA, 0xCF, 0x0D, 0xF9, 0xEF, 0xEC, 0xF1, 0x81,
    0x1E, 0x7B, 0x9B, 0x03, 0x47, 0x9A, 0xBF, 0x65, 0xCC, 0x7F, 0x65, 0x24,
    0x69, 0xA6, 0xE8, 0x14, 0x89, 0x5B, 0xE4, 0x34, 0xF7, 0xC5, 0xB0, 0x14,
    0x93, 0xF5, 0x67, 0x7B, 0x3A, 0x7A, 0x78, 0xE1, 0x01, 0x56, 0x56, 0x91,
    0xA6, 0x13, 0x42, 0x8D, 0xD2, 0x3C, 0x40, 0x9C, 0x4C, 0xEF, 0xD1, 0x86,
    0xDF, 0x37, 0x51, 0x1B, 0x0C, 0xA1, 0x3B, 0xF5, 0xF1, 0xA3, 0x4A, 0x35,
    0xE4, 0xE1, 0xCE, 0x96, 0xDF, 0x1B, 0x7E, 0xBF, 0x4E, 0x97, 0xD0, 0x10,
    0xE8, 0xA8, 0x08, 0x30, 0x81, 0xAF, 0x20, 0x0B, 0x43, 0x14, 0xC5, 0x74,
    0x67, 0xB4, 0x32, 0x82, 0x6F, 0x8D, 0x86, 0xC2, 0x88, 0x40, 0x99, 0x36,
    0x83, 0xBA, 0x1E, 0x40, 0x72, 0x22, 0x17, 0xD7, 0x52, 0x65, 0x24, 0x73,
    0xB0, 0xCE, 0xEF, 0x19, 0xCD, 0xAE, 0xFF, 0x78, 0x6C, 0x7B, 0xC0, 0x12,
    0x03, 0xD4, 0x4E, 0x72, 0x0D, 0x50, 0x6D, 0x3B, 0xA3, 0x3B, 0xA3, 0x99,
    0x5E, 0x9D, 0xC8, 0xD9, 0x0C, 0x85, 0xB3, 0xD9, 0x8A, 0xD9, 0x54, 0x26,
    0xDB, 0x6D, 0xFA, 0xAC, 0xBB, 0xFF, 0x25, 0x4C, 0xC4, 0xD1, 0x79, 0xF4,
    0x71, 0xD3, 0x86, 0x40, 0x18, 0x13, 0xB0, 0x63, 0xB5, 0x72, 0x4E, 0x30,
    0xC4, 0x97, 0x84, 0x86, 0x2D, 0x56, 0x2F, 0xD7, 0x15, 0xF7, 0x7F, 0xC0,
    0xAE, 0xF5, 0xFC, 0x5B, 0xE5, 0xFB, 0xA1, 0xBA, 0xD3, 0x02, 0x03, 0x01,
    0x00, 0x01, 0xA3, 0x82, 0x01, 0x50, 0x30, 0x82, 0x01, 0x4C, 0x30, 0x1D,
    0x06, 0x03, 0x55, 0x1D, 0x0E, 0x04, 0x16, 0x04, 0x14, 0x33, 0xD8, 0x45,
    0x66, 0xD7, 0x68, 0x87, 0x18, 0x7E, 0x54, 0x0D, 0x70, 0x27, 0x91, 0xC7,
    0x26, 0xD7, 0x85, 0x65, 0xC0, 0x30, 0x81, 0xDF, 0x06, 0x03, 0x55, 0x1D,
    0x23, 0x04, 0x81, 0xD7, 0x30, 0x81, 0xD4, 0x80, 0x14, 0x33, 0xD8, 0x45,
    0x66, 0xD7, 0x68, 0x87, 0x18, 0x7E, 0x54, 0x0D, 0x70, 0x27, 0x91, 0xC7,
    0x26, 0xD7, 0x85, 0x65, 0xC0, 0xA1, 0x81, 0xA5, 0xA4, 0x81, 0xA2, 0x30,
    0x81, 0x9F, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13,
    0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x08,
    0x0C, 0x07, 0x4D, 0x6F, 0x6E, 0x74, 0x61, 0x6E, 0x61, 0x31, 0x10, 0x30,
    0x0E, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0C, 0x07, 0x42, 0x6F, 0x7A, 0x65,
    0x6D, 0x61, 0x6E, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x0A,
    0x0C, 0x0C, 0x77, 0x6F, 0x6C, 0x66, 0x53, 0x53, 0x4C, 0x5F, 0x32, 0x30,
    0x34, 0x38, 0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x0B, 0x0C,
    0x10, 0x50, 0x72, 0x6F, 0x67, 0x72, 0x61, 0x6D, 0x6D, 0x69, 0x6E, 0x67,
    0x2D, 0x32, 0x30, 0x34, 0x38, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0C, 0x0F, 0x77, 0x77, 0x77, 0x2E, 0x77, 0x6F, 0x6C, 0x66,
    0x73, 0x73, 0x6C, 0x2E, 0x63, 0x6F, 0x6D, 0x31, 0x20, 0x30, 0x1E, 0x06,
    0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01, 0x16, 0x11,
    0x66, 0x61, 0x63, 0x74, 0x73, 0x40, 0x77, 0x6F, 0x6C, 0x66, 0x73, 0x73,
    0x6C, 0x2E, 0x63, 0x6F, 0x6D, 0x82, 0x14, 0x75, 0x90, 0x2E, 0xA0, 0xC3,
    0xE1, 0x96, 0xE1, 0x92, 0x48, 0xB7, 0xA5, 0xC5, 0x83, 0xA1, 0xC9, 0xA7,
    0x3E, 0xE9, 0x5F, 0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x04, 0x05,
    0x30, 0x03, 0x01, 0x01, 0xFF, 0x30, 0x1C, 0x06, 0x03, 0x55, 0x1D, 0x11,
    0x04, 0x15, 0x30, 0x13, 0x82, 0x0B, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C,
    0x65, 0x2E, 0x63, 0x6F, 0x6D, 0x87, 0x04, 0x7F, 0x00, 0x00, 0x01, 0x30,
    0x1D, 0x06, 0x03, 0x55, 0x1D, 0x25, 0x04, 0x16, 0x30, 0x14, 0x06, 0x08,
    0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x06, 0x08, 0x2B, 0x06,
    0x01, 0x05, 0x05, 0x07, 0x03, 0x02, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86,
    0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00, 0x03, 0x82, 0x01,
    0x01, 0x00, 0x4F, 0x7C, 0x37, 0xD9, 0xBF, 0xB6, 0xB7, 0x18, 0x12, 0x2E,
    0xFB, 0x6B, 0xA8, 0x0C, 0x9E, 0x24, 0x03, 0xF1, 0xC3, 0x7E, 0xA0, 0xC0,
    0x33, 0xDA, 0x13, 0x83, 0xEE, 0xA3, 0x52, 0x11, 0x0D, 0x66, 0x0C, 0x20,
    0x1B, 0x9D, 0x89, 0x91, 0x0F, 0x1C, 0xA6, 0xE0, 0x16, 0xE7, 0xF7, 0xD3,
    0xC5, 0xD7, 0xD7, 0x11, 0x31, 0xC5, 0x17, 0x90, 0x0F, 0x12, 0x96, 0x95,
    0xDC, 0xC5, 0xCA, 0x6C, 0x33, 0xFA, 0x35, 0xF0, 0xDF, 0x3B, 0x0B, 0xB4,
    0x10, 0x86, 0x31, 0xE6, 0xA5, 0x11, 0x90, 0xC2, 0xD1, 0x95, 0xF2, 0x3F,
    0x86, 0xFA, 0x29, 0x9E, 0xD1, 0x6C, 0xC0, 0x1F, 0x97, 0x76, 0x13, 0xE4,
    0xB0, 0x26, 0x65, 0x9C, 0xD6, 0x3E, 0x43, 0xD2, 0x2E, 0xAA, 0x0C, 0x14,
    0x95, 0xAA, 0x8E, 0x65, 0xD5, 0xF5, 0x61, 0x1C, 0xD6, 0xA3, 0xC0, 0x4C,
    0x2C, 0x90, 0x49, 0xAB, 0xEB, 0x3C, 0x13, 0x5F, 0x85, 0x8C, 0xF8, 0x22,
    0x20, 0xA9, 0x3A, 0x94, 0xEA, 0xFB, 0xFD, 0x40, 0xA4, 0x88, 0x20, 0x06,
    0x31, 0xE3, 0xEE, 0x6E, 0xC8, 0x6D, 0x77, 0xAD, 0xF6, 0xC4, 0x1E, 0xD8,
    0x7A, 0x8E, 0xA4, 0x64, 0x1A, 0x73, 0x6C, 0xE6, 0x7D, 0x79, 0xD9, 0x1E,
    0x44, 0x18, 0xD1, 0x31, 0xB0, 0x97, 0x85, 0xE9, 0xC9, 0xF0, 0x8E, 0xDF,
    0x0E, 0xF8, 0x78, 0xEC, 0x48, 0x9C, 0x70, 0xC8, 0x12, 0x38, 0xF0, 0x04,
    0x4F, 0x3E, 0xAD, 0xBD, 0x90, 0xDD, 0xD8, 0x5D, 0x66, 0x67, 0xB3, 0xE9,
    0xA7, 0x6B, 0x79, 0xAB, 0x9C, 0x04, 0x79, 0x91, 0xE0, 0xE6, 0x36, 0xE5,
    0x1F, 0x82, 0x81, 0x4C, 0x20, 0x71, 0xEA, 0x09, 0x83, 0x9F, 0xCE, 0xA7,
    0x42, 0x74, 0x00, 0xC2, 0x15, 0x77, 0x8A, 0xA2, 0xC6, 0x91, 0x47, 0x94,
    0x01, 0x2D, 0x0D, 0xD7, 0xDE, 0x78, 0x5F, 0xD4, 0x2A, 0x43, 0xF4, 0xFC,
    0x79, 0x53, 0x6D, 0xC4, 0x61, 0x8F, 0x31, 0x82, 0x01, 0xAC, 0x30, 0x82,
    0x01, 0xA8, 0x02, 0x01, 0x03, 0xA0, 0x16, 0x04, 0x14, 0x33, 0xD8, 0x45,
    0x66, 0xD7, 0x68, 0x87, 0x18, 0x7E, 0x54, 0x0D, 0x70, 0x27, 0x91, 0xC7,
    0x26, 0xD7, 0x85, 0x65, 0xC0, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48,
    0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0xA0, 0x69, 0x30, 0x18,
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03, 0x31,
    0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
    0x30, 0x1C, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09,
    0x05, 0x31, 0x0F, 0x17, 0x0D, 0x32, 0x36, 0x30, 0x37, 0x31, 0x36, 0x32,
    0x30, 0x35, 0x34, 0x32, 0x30, 0x5A, 0x30, 0x2F, 0x06, 0x09, 0x2A, 0x86,
    0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04, 0x31, 0x22, 0x04, 0x20, 0xF3,
    0xAE, 0xFE, 0x62, 0x96, 0x5A, 0x91, 0x90, 0x36, 0x10, 0xF0, 0xE2, 0x3C,
    0xC8, 0xA6, 0x9D, 0x5B, 0x87, 0xCE, 0xA6, 0xD2, 0x8E, 0x75, 0x48, 0x9B,
    0x0D, 0x2C, 0xA0, 0x2E, 0xD7, 0x99, 0x3C, 0x30, 0x0D, 0x06, 0x09, 0x2A,
    0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00, 0x04, 0x82,
    0x01, 0x00, 0x82, 0x0D, 0x82, 0x14, 0xA6, 0x1E, 0xDC, 0x74, 0xB2, 0x17,
    0xEB, 0x11, 0xF4, 0xD8, 0x84, 0x14, 0x2E, 0x70, 0x5B, 0xDF, 0xB4, 0x3A,
    0x21, 0x6F, 0x0A, 0x12, 0x58, 0x47, 0xEC, 0x35, 0x40, 0x45, 0x2D, 0x18,
    0x2A, 0xBC, 0x13, 0xC7, 0xE4, 0xA6, 0x39, 0xDC, 0xE2, 0x7D, 0x6C, 0x62,
    0xA9, 0xEF, 0x4F, 0x91, 0x60, 0x8C, 0x8F, 0xF9, 0x80, 0xE0, 0x46, 0x83,
    0xF6, 0xE2, 0x77, 0x8E, 0xE6, 0xE4, 0x45, 0x82, 0xC2, 0xF7, 0x67, 0x10,
    0x4F, 0x11, 0xE3, 0xB5, 0xCC, 0x3B, 0x6A, 0x1D, 0x2E, 0xB1, 0xA1, 0x88,
    0xB0, 0xBC, 0x95, 0x16, 0x83, 0x3D, 0xFC, 0x17, 0x27, 0x16, 0x4D, 0x5E,
    0x26, 0xD8, 0x3E, 0xF6, 0x06, 0x39, 0xAE, 0xDB, 0x68, 0xBC, 0x98, 0x0A,
    0x2E, 0x70, 0x0A, 0xED, 0x78, 0x90, 0xF2, 0xE3, 0xB1, 0x10, 0x83, 0xCB,
    0x1C, 0xDE, 0x11, 0x3D, 0x7B, 0x2C, 0x24, 0x03, 0x91, 0xEF, 0x8A, 0x42,
    0x44, 0x73, 0xC0, 0xF6, 0x8B, 0x69, 0x4E, 0x78, 0x9C, 0xB4, 0x0D, 0x01,
    0x0B, 0xB7, 0x5F, 0xB0, 0xA8, 0x04, 0x19, 0x60, 0x4A, 0x4B, 0xC2, 0xCF,
    0x9A, 0xD5, 0x38, 0xFA, 0xE9, 0x61, 0xE8, 0xF6, 0xCB, 0xB3, 0x75, 0xFE,
    0xC6, 0x53, 0xE0, 0x4C, 0x64, 0x6E, 0xF0, 0x86, 0x36, 0x42, 0x7F, 0x2E,
    0xF4, 0x07, 0x80, 0xFB, 0xB0, 0x8B, 0x0D, 0x40, 0x8A, 0xB8, 0x39, 0xE8,
    0x86, 0xD7, 0xD8, 0xAA, 0x1A, 0x1E, 0xAF, 0x29, 0xEF, 0xD2, 0x16, 0xF6,
    0x36, 0xF6, 0x93, 0x8F, 0xBC, 0xE0, 0x61, 0x9C, 0xE9, 0xCA, 0x95, 0x04,
    0x83, 0xC5, 0xF1, 0x74, 0x30, 0x33, 0x2F, 0x7B, 0x7C, 0xB8, 0x74, 0xB8,
    0xBC, 0x24, 0x81, 0x95, 0x38, 0x0D, 0x66, 0x7C, 0xDA, 0xE6, 0x35, 0x9E,
    0x16, 0xB9, 0xA7, 0x06, 0x5B, 0x9F, 0xC6, 0x44, 0xB4, 0x75, 0xB5, 0x3A,
    0xB7, 0x82, 0xA4, 0xE6, 0x5D, 0xB1
};
#endif

/*
 * Regression test for decoding the legacy explicit-form SignerIdentifier
 * subjectKeyIdentifier. wolfSSL now emits the RFC 5652 implicit form, but the
 * decoder must keep accepting the older explicit form for interoperability
 * with SignedData produced by earlier releases. Independent oracle: a byte
 * fixture captured from a prior wolfSSL release (not from the code under test),
 * which must still verify.
 */
int test_wc_PKCS7_VerifySignedData_ExplicitSKID(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256)
    PKCS7* pkcs7 = NULL;
    byte   msg[sizeof(explicitSKIDSignedData)];
    /* legacy explicit [0] SKID marker: 0xA0 len 0x04 len */
    static const byte explicitMarker[] = { 0xA0, 0x16, 0x04, 0x14 };

    /* Confirm the fixture really carries the explicit form, otherwise the
     * decode path under test would not be exercised. */
    ExpectIntGE(test_PKCS7_findBytes(explicitSKIDSignedData,
        (int)sizeof(explicitSKIDSignedData), explicitMarker,
        (int)sizeof(explicitMarker)), 0);

    /* wc_PKCS7_VerifySignedData takes a mutable buffer, copy the fixture. */
    XMEMCPY(msg, explicitSKIDSignedData, sizeof(explicitSKIDSignedData));

    /* The decoder must accept the legacy explicit form and verify. */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)sizeof(msg)), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_VerifySignedData_ExplicitSKID */


/*
 * Testing wc_PKCS7_EncodeSignedData() with RSA-PSS signer certificate.
 * Uses certs/rsapss/client-rsapss.der and client-rsapss-priv.der.
 * Requires both encode and round-trip verify to succeed.
 */
#if defined(HAVE_PKCS7) && defined(WC_RSA_PSS) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_SHA256) && defined(HAVE_PKCS8)
int test_wc_PKCS7_EncodeSignedData_RSA_PSS(void)
{
    EXPECT_DECLS;
    PKCS7*    pkcs7 = NULL;
    WC_RNG    rng;
    byte      output[FOURK_BUF];
    byte      cert[FOURK_BUF];
    byte      key[FOURK_BUF];
    word32    outputSz = (word32)sizeof(output);
    word32    certSz = 0;
    word32    keySz = 0;
    XFILE     fp = XBADFILE;
    byte      data[] = "Test data for RSA-PSS SignedData.";

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(output, 0, outputSz);
    XMEMSET(cert, 0, sizeof(cert));
    XMEMSET(key, 0, sizeof(key));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));

    ExpectTrue((fp = XFOPEN("./certs/rsapss/client-rsapss.der", "rb")) != XBADFILE);
    if (fp != XBADFILE) {
        ExpectIntGT(certSz = (word32)XFREAD(cert, 1, sizeof(cert), fp), 0);
        XFCLOSE(fp);
        fp = XBADFILE;
    }

    ExpectTrue((fp = XFOPEN("./certs/rsapss/client-rsapss-priv.der", "rb")) != XBADFILE);
    if (fp != XBADFILE) {
        ExpectIntGT(keySz = (word32)XFREAD(key, 1, sizeof(key), fp), 0);
        XFCLOSE(fp);
        fp = XBADFILE;
    }

    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);

    if (pkcs7 != NULL) {
        /* Force RSA-PSS so SignerInfo uses id-RSASSA-PSS (cert may use RSA
         * in subjectPublicKeyInfo).  WC_RSA_PSS is guaranteed by outer guard. */
        pkcs7->publicKeyOID = RSAPSSk;

        pkcs7->content       = data;
        pkcs7->contentSz     = (word32)sizeof(data);
        pkcs7->contentOID    = DATA;
        pkcs7->hashOID       = SHA256h;
        pkcs7->encryptOID    = RSAk;
        pkcs7->privateKey    = key;
        pkcs7->privateKeySz  = keySz;
        pkcs7->rng           = &rng;
        pkcs7->signedAttribs = NULL;
        pkcs7->signedAttribsSz = 0;
    }

    /* EncodeSignedData with RSA-PSS cert: require encode and verify success */
    {
        int outLen = wc_PKCS7_EncodeSignedData(pkcs7, output, outputSz);
        ExpectIntGT(outLen, 0);
        if (outLen > 0) {
            int verifyRet = wc_PKCS7_VerifySignedData(pkcs7, output,
                                                       (word32)outLen);
            ExpectIntEQ(verifyRet, 0);

            if (pkcs7 != NULL) {
                /* Verify decoded RSASSA-PSS parameters match what we
                 * encoded:
                 *   hashAlgorithm    = SHA-256
                 *   maskGenAlgorithm = MGF1-SHA-256
                 *   saltLength       = 32 (== SHA-256 digest length) */
                ExpectIntEQ(pkcs7->pssHashType, (int)WC_HASH_TYPE_SHA256);
                ExpectIntEQ(pkcs7->pssMgf, WC_MGF1SHA256);
                ExpectIntEQ(pkcs7->pssSaltLen, 32);
            }
        }
    }

    wc_PKCS7_Free(pkcs7);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);

    return EXPECT_RESULT();
} /* END test_wc_PKCS7_EncodeSignedData_RSA_PSS */
#endif


/*
 * Testing wc_PKCS7_EncodeEnvelopedData() with RSA-PSS signed certificate
 * for KTRI key transport. Uses certs/rsapss/client-rsapss.der.
 * Requires encode and round-trip decode to succeed.
 */
#if defined(HAVE_PKCS7) && defined(WC_RSA_PSS) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_SHA256) && \
    !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) && \
    defined(HAVE_PKCS8)
int test_wc_PKCS7_EnvelopedData_KTRI_RSA_PSS(void)
{
    EXPECT_DECLS;
    PKCS7*    pkcs7 = NULL;
    byte      encrypted[FOURK_BUF];
    byte      decrypted[FOURK_BUF];
    byte      cert[FOURK_BUF];
    byte      key[FOURK_BUF];
    word32    certSz = 0;
    word32    keySz = 0;
    XFILE     fp = XBADFILE;
    byte      data[] = "Test data for RSA-PSS EnvelopedData KTRI.";
    int       encryptedSz = 0, decryptedSz = 0;

    XMEMSET(cert, 0, sizeof(cert));
    XMEMSET(key, 0, sizeof(key));

    /* Load RSA-PSS client cert */
    ExpectTrue((fp = XFOPEN("./certs/rsapss/client-rsapss.der", "rb"))
               != XBADFILE);
    if (fp != XBADFILE) {
        ExpectIntGT(certSz = (word32)XFREAD(cert, 1, sizeof(cert), fp), 0);
        XFCLOSE(fp);
        fp = XBADFILE;
    }

    /* Load RSA-PSS client private key */
    ExpectTrue((fp = XFOPEN("./certs/rsapss/client-rsapss-priv.der", "rb"))
               != XBADFILE);
    if (fp != XBADFILE) {
        ExpectIntGT(keySz = (word32)XFREAD(key, 1, sizeof(key), fp), 0);
        XFCLOSE(fp);
        fp = XBADFILE;
    }

    /* Encode EnvelopedData with KTRI using RSA-PSS cert */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);
    if (pkcs7 != NULL) {
        pkcs7->content    = data;
        pkcs7->contentSz  = (word32)sizeof(data);
        pkcs7->contentOID = DATA;
        pkcs7->encryptOID = AES256CBCb;
    }

    ExpectIntGT(encryptedSz = wc_PKCS7_EncodeEnvelopedData(pkcs7,
                    encrypted, sizeof(encrypted)), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* Decode EnvelopedData */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);
    if (pkcs7 != NULL) {
        pkcs7->privateKey   = key;
        pkcs7->privateKeySz = keySz;
    }

    ExpectIntGT(decryptedSz = wc_PKCS7_DecodeEnvelopedData(pkcs7,
                    encrypted, (word32)encryptedSz,
                    decrypted, sizeof(decrypted)), 0);
    ExpectIntEQ(decryptedSz, (int)sizeof(data));
    ExpectIntEQ(XMEMCMP(decrypted, data, sizeof(data)), 0);

    wc_PKCS7_Free(pkcs7);

    return EXPECT_RESULT();
} /* END test_wc_PKCS7_EnvelopedData_KTRI_RSA_PSS */
#endif


/*
 * Bleichenbacher padding-oracle regression: wc_PKCS7_DecryptKtri must not
 * return a distinguishable error when RSA PKCS#1 v1.5 unwrap of the
 * encrypted CEK fails vs. when it succeeds with a wrong key. The
 * mitigation substitutes a random CEK on RSA failure
 * so content decryption fails indistinguishably. This test corrupts the
 * encryptedKey in a valid EnvelopedData and asserts the error matches
 * content corruption rather than surfacing an RSA/recipient-level code.
 * Runs for AES-128 and AES-256 because the fake CEK is a fixed 32 bytes:
 * AES-128 (key size 16) exercises the path where the fake size differs
 * from the real CEK size.
 */
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && \
    !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128) && \
    defined(WOLFSSL_AES_256) && !defined(WOLFSSL_NO_MALLOC) && \
    (defined(USE_CERT_BUFFERS_2048) || defined(USE_CERT_BUFFERS_1024) || \
     !defined(NO_FILESYSTEM))
static int pkcs7_ktri_bad_pad_case(int encryptOID, byte* rsaCert,
                                   word32 rsaCertSz, byte* rsaPrivKey,
                                   word32 rsaPrivKeySz, byte* encrypted,
                                   word32 encryptedCap, byte* decoded,
                                   word32 decodedCap)
{
    EXPECT_DECLS;
    PKCS7* pkcs7 = NULL;
    byte   data[] = "PKCS7 KTRI bad-RSA-padding regression payload.";
    int    encryptedSz = 0;
    int    badKeyRet = 0;
    int    badContentRet = 0;
    byte   savedKeyByte = 0;
    byte   savedContentByte = 0;
    word32 i;
    word32 encryptedKeyOff = 0;
    static const byte rsaEncOid[] = {
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
        0x01, 0x01, 0x01
    };

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, rsaCert, rsaCertSz), 0);
    if (pkcs7 != NULL) {
        pkcs7->content    = data;
        pkcs7->contentSz  = (word32)sizeof(data);
        pkcs7->contentOID = DATA;
        pkcs7->encryptOID = encryptOID;
    }
    ExpectIntGT(encryptedSz = wc_PKCS7_EncodeEnvelopedData(pkcs7,
                    encrypted, encryptedCap), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* Locate the KTRI encryptedKey OCTET STRING. After the rsaEncryption
     * OID there are NULL algorithm parameters (05 00), then a 256-byte
     * OCTET STRING (tag 04, long-form length 82 01 00 for RSA-2048). */
    for (i = 0; (int)(i + sizeof(rsaEncOid)) < encryptedSz; i++) {
        if (XMEMCMP(&encrypted[i], rsaEncOid, sizeof(rsaEncOid)) == 0) {
            word32 p = i + (word32)sizeof(rsaEncOid);
            if (p + 2 < (word32)encryptedSz &&
                encrypted[p] == 0x05 && encrypted[p + 1] == 0x00) {
                p += 2;
            }
            if (p + 4 < (word32)encryptedSz && encrypted[p] == 0x04) {
                if (encrypted[p + 1] == 0x82) {
                    encryptedKeyOff = p + 4;
                }
                else if (encrypted[p + 1] == 0x81) {
                    encryptedKeyOff = p + 3;
                }
                else {
                    encryptedKeyOff = p + 2;
                }
            }
            break;
        }
    }
    ExpectIntGT(encryptedKeyOff, 0);
    ExpectIntLT(encryptedKeyOff + 32, (word32)encryptedSz);

    /* Case 1: corrupt a byte inside the RSA ciphertext, decode, restore. */
    savedKeyByte = encrypted[encryptedKeyOff + 16];
    encrypted[encryptedKeyOff + 16] ^= 0xA5;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, rsaCert, rsaCertSz), 0);
    if (pkcs7 != NULL) {
        pkcs7->privateKey   = rsaPrivKey;
        pkcs7->privateKeySz = rsaPrivKeySz;
    }
    badKeyRet = wc_PKCS7_DecodeEnvelopedData(pkcs7, encrypted,
                    (word32)encryptedSz, decoded, decodedCap);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    encrypted[encryptedKeyOff + 16] = savedKeyByte;

    /* Case 2: corrupt a byte in the second-to-last AES ciphertext block.
     * In CBC mode this deterministically XOR-flips the corresponding byte
     * in the last plaintext block, invalidating the PKCS#7 padding
     * (original pad byte 0x01 becomes 0x01^0xA5 = 0xA4 > blockSz).
     * Corrupting the last ciphertext block directly would randomize the
     * entire last plaintext block, giving ~1/256 chance of accidentally
     * valid padding and intermittent test failures. */
    savedContentByte = encrypted[encryptedSz - 17];
    encrypted[encryptedSz - 17] ^= 0xA5;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, rsaCert, rsaCertSz), 0);
    if (pkcs7 != NULL) {
        pkcs7->privateKey   = rsaPrivKey;
        pkcs7->privateKeySz = rsaPrivKeySz;
    }
    badContentRet = wc_PKCS7_DecodeEnvelopedData(pkcs7, encrypted,
                    (word32)encryptedSz, decoded, decodedCap);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    encrypted[encryptedSz - 17] = savedContentByte;

    /* Case 2 must always fail: the CBC-chain corruption deterministically
     * invalidates the PKCS#7 padding. */
    ExpectIntLT(badContentRet, 0);
    /* Bad-key must NOT leak as an RSA- or recipient-level error. */
    ExpectIntNE(badKeyRet, WC_NO_ERR_TRACE(PKCS7_RECIP_E));
    ExpectIntNE(badKeyRet, WC_NO_ERR_TRACE(RSA_PAD_E));
    ExpectIntNE(badKeyRet, WC_NO_ERR_TRACE(RSA_BUFFER_E));
    ExpectIntNE(badKeyRet, WC_NO_ERR_TRACE(BAD_PADDING_E));
    /* Case 1 (bad RSA key) decrypts content with a random fake CEK,
     * producing fully random plaintext.  With ~1/256 probability the
     * PKCS#7 padding accidentally looks valid, causing a positive
     * garbage-length return instead of an error.  This does not leak
     * RSA key information, so it is acceptable.  When both cases do
     * fail, verify they fail at the same content-decryption layer. */
    if (badKeyRet < 0) {
        ExpectIntEQ(badKeyRet, badContentRet);
    }

    return EXPECT_RESULT();
}

int test_wc_PKCS7_EnvelopedData_KTRI_BadRsaPad(void)
{
    EXPECT_DECLS;
    byte   encrypted[FOURK_BUF];
    byte   decoded[FOURK_BUF];
    byte*  rsaCert = NULL;
    byte*  rsaPrivKey = NULL;
    word32 rsaCertSz = 0;
    word32 rsaPrivKeySz = 0;
#if !defined(USE_CERT_BUFFERS_1024) && !defined(USE_CERT_BUFFERS_2048) && \
    !defined(NO_FILESYSTEM)
    XFILE f = XBADFILE;
#endif

    /* Load RSA cert and key */
#if defined(USE_CERT_BUFFERS_1024)
    rsaCertSz = (word32)sizeof_client_cert_der_1024;
    ExpectNotNull(rsaCert = (byte*)XMALLOC(rsaCertSz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (rsaCert != NULL)
        XMEMCPY(rsaCert, client_cert_der_1024, rsaCertSz);
    rsaPrivKeySz = (word32)sizeof_client_key_der_1024;
    ExpectNotNull(rsaPrivKey = (byte*)XMALLOC(rsaPrivKeySz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (rsaPrivKey != NULL)
        XMEMCPY(rsaPrivKey, client_key_der_1024, rsaPrivKeySz);
#elif defined(USE_CERT_BUFFERS_2048)
    rsaCertSz = (word32)sizeof_client_cert_der_2048;
    ExpectNotNull(rsaCert = (byte*)XMALLOC(rsaCertSz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (rsaCert != NULL)
        XMEMCPY(rsaCert, client_cert_der_2048, rsaCertSz);
    rsaPrivKeySz = (word32)sizeof_client_key_der_2048;
    ExpectNotNull(rsaPrivKey = (byte*)XMALLOC(rsaPrivKeySz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (rsaPrivKey != NULL)
        XMEMCPY(rsaPrivKey, client_key_der_2048, rsaPrivKeySz);
#elif !defined(NO_FILESYSTEM)
    rsaCertSz = FOURK_BUF;
    ExpectNotNull(rsaCert = (byte*)XMALLOC(rsaCertSz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectTrue((f = XFOPEN("./certs/client-cert.der", "rb")) != XBADFILE);
    ExpectTrue((rsaCertSz = (word32)XFREAD(rsaCert, 1, rsaCertSz, f)) > 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }
    rsaPrivKeySz = FOURK_BUF;
    ExpectNotNull(rsaPrivKey = (byte*)XMALLOC(rsaPrivKeySz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectTrue((f = XFOPEN("./certs/client-key.der", "rb")) != XBADFILE);
    ExpectTrue((rsaPrivKeySz = (word32)XFREAD(rsaPrivKey, 1,
        rsaPrivKeySz, f)) > 0);
    if (f != XBADFILE)
        XFCLOSE(f);
#endif

    if (rsaCert == NULL || rsaPrivKey == NULL) {
        XFREE(rsaCert, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(rsaPrivKey, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        return TEST_SKIPPED;
    }

    /* AES-128: 32-byte fake CEK larger than real CEK size (16 bytes). */
    ExpectIntEQ(pkcs7_ktri_bad_pad_case(AES128CBCb, rsaCert, rsaCertSz,
                rsaPrivKey, rsaPrivKeySz, encrypted, sizeof(encrypted),
                decoded, sizeof(decoded)), TEST_SUCCESS);
#ifdef WOLFSSL_AES_192
    /* AES-192: fake CEK (32) vs real CEK (24) - another size mismatch. */
    ExpectIntEQ(pkcs7_ktri_bad_pad_case(AES192CBCb, rsaCert, rsaCertSz,
                rsaPrivKey, rsaPrivKeySz, encrypted, sizeof(encrypted),
                decoded, sizeof(decoded)), TEST_SUCCESS);
#endif
    /* AES-256: fake CEK size matches real CEK size (32 bytes). */
    ExpectIntEQ(pkcs7_ktri_bad_pad_case(AES256CBCb, rsaCert, rsaCertSz,
                rsaPrivKey, rsaPrivKeySz, encrypted, sizeof(encrypted),
                decoded, sizeof(decoded)), TEST_SUCCESS);

    XFREE(rsaCert, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(rsaPrivKey, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_EnvelopedData_KTRI_BadRsaPad */
#endif


/*
 * Testing wc_PKCS7_EncodeSignedData_ex() and wc_PKCS7_VerifySignedData_ex()
 */
int test_wc_PKCS7_EncodeSignedData_ex(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    int        i;
    PKCS7*     pkcs7 = NULL;
    WC_RNG     rng;
    byte       outputHead[FOURK_BUF/2];
    byte       outputFoot[FOURK_BUF/2];
    word32     outputHeadSz = (word32)sizeof(outputHead);
    word32     outputFootSz = (word32)sizeof(outputFoot);
    byte*      head = NULL;
    byte       data[FOURK_BUF];
    wc_HashAlg hash;
#ifdef NO_SHA
    enum wc_HashType hashType = WC_HASH_TYPE_SHA256;
#else
    enum wc_HashType hashType = WC_HASH_TYPE_SHA;
#endif
    byte        hashBuf[WC_MAX_DIGEST_SIZE];
    word32      hashSz = (word32)wc_HashGetDigestSize(hashType);

#ifndef NO_RSA
    #if defined(USE_CERT_BUFFERS_2048)
        byte        key[sizeof(client_key_der_2048)];
        byte        cert[sizeof(client_cert_der_2048)];
        word32      keySz = (word32)sizeof(key);
        word32      certSz = (word32)sizeof(cert);
        XMEMSET(key, 0, keySz);
        XMEMSET(cert, 0, certSz);
        XMEMCPY(key, client_key_der_2048, keySz);
        XMEMCPY(cert, client_cert_der_2048, certSz);
    #elif defined(USE_CERT_BUFFERS_1024)
        byte        key[sizeof_client_key_der_1024];
        byte        cert[sizeof_client_cert_der_1024];
        word32      keySz = (word32)sizeof(key);
        word32      certSz = (word32)sizeof(cert);
        XMEMSET(key, 0, keySz);
        XMEMSET(cert, 0, certSz);
        XMEMCPY(key, client_key_der_1024, keySz);
        XMEMCPY(cert, client_cert_der_1024, certSz);
    #else
        /* cert file is larger than ONEK_BUF */
        unsigned char  cert[TWOK_BUF];
        unsigned char  key[ONEK_BUF];
        XFILE          fp = XBADFILE;
        int            certSz;
        int            keySz;

        ExpectTrue((fp = XFOPEN("./certs/1024/client-cert.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(certSz = (int)XFREAD(cert, 1, sizeof(cert), fp), 0);
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }

        ExpectTrue((fp = XFOPEN("./certs/1024/client-key.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(keySz = (int)XFREAD(key, 1, sizeof(key), fp), 0);
        if (fp != XBADFILE)
            XFCLOSE(fp);
    #endif
#elif defined(HAVE_ECC)
    #if defined(USE_CERT_BUFFERS_256)
        unsigned char   cert[sizeof(cliecc_cert_der_256)];
        unsigned char   key[sizeof(ecc_clikey_der_256)];
        int             certSz = (int)sizeof(cert);
        int             keySz = (int)sizeof(key);

        XMEMSET(cert, 0, certSz);
        XMEMSET(key, 0, keySz);
        XMEMCPY(cert, cliecc_cert_der_256, sizeof_cliecc_cert_der_256);
        XMEMCPY(key, ecc_clikey_der_256, sizeof_ecc_clikey_der_256);
    #else
        unsigned char cert[ONEK_BUF];
        unsigned char key[ONEK_BUF];
        XFILE         fp = XBADFILE;
        int           certSz;
        int           keySz;

        ExpectTrue((fp = XFOPEN("./certs/client-ecc-cert.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(certSz = (int)XFREAD(cert, 1, sizeof_cliecc_cert_der_256,
            fp), 0);
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }

        ExpectTrue((fp = XFOPEN("./certs/client-ecc-key.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(keySz = (int)XFREAD(key, 1, sizeof_ecc_clikey_der_256, fp),
            0);
        if (fp != XBADFILE)
            XFCLOSE(fp);
    #endif
#endif

    XMEMSET(&rng, 0, sizeof(WC_RNG));

    /* initialize large data with sequence */
    for (i=0; i<(int)sizeof(data); i++)
        data[i] = i & 0xff;

    XMEMSET(outputHead, 0, outputHeadSz);
    XMEMSET(outputFoot, 0, outputFootSz);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);

    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);

    if (pkcs7 != NULL) {
        pkcs7->content = NULL; /* not used for ex */
        pkcs7->contentSz = (word32)sizeof(data);
        pkcs7->privateKey = key;
        pkcs7->privateKeySz = (word32)sizeof(key);
        pkcs7->encryptOID = RSAk;
    #ifdef NO_SHA
        pkcs7->hashOID = SHA256h;
    #else
        pkcs7->hashOID = SHAh;
    #endif
        pkcs7->rng = &rng;
    }

    /* calculate hash for content */
    XMEMSET(&hash, 0, sizeof(wc_HashAlg));
    ExpectIntEQ(wc_HashInit(&hash, hashType), 0);
    ExpectIntEQ(wc_HashUpdate(&hash, hashType, data, sizeof(data)), 0);
    ExpectIntEQ(wc_HashFinal(&hash, hashType, hashBuf), 0);
    DoExpectIntEQ(wc_HashFree(&hash, hashType), 0);

    /* Perform PKCS7 sign using hash directly */
    ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(pkcs7, hashBuf, hashSz,
        outputHead, &outputHeadSz, outputFoot, &outputFootSz), 0);
    ExpectIntGT(outputHeadSz, 0);
    ExpectIntGT(outputFootSz, 0);

    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);

    /* required parameter even on verify when using _ex, if using outputHead
     * and outputFoot */
    if (pkcs7 != NULL) {
        pkcs7->contentSz = (word32)sizeof(data);
    }
    /* an exact-size header, so a read past its end is caught */
    ExpectNotNull(head = (byte*)XMALLOC(outputHeadSz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (head != NULL) {
        XMEMCPY(head, outputHead, outputHeadSz);
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hashBuf, hashSz,
        head, outputHeadSz, outputFoot, outputFootSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* a footer shorter than the header read fails without reading past head */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    if (pkcs7 != NULL) {
        pkcs7->contentSz = (word32)sizeof(data);
    }
#ifndef NO_PKCS7_STREAM
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hashBuf, hashSz,
        head, outputHeadSz, outputFoot, 10),
        WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
#else
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hashBuf, hashSz,
        head, outputHeadSz, outputFoot, 10), WC_NO_ERR_TRACE(BUFFER_E));
#endif
    XFREE(head, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);

    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* assembly complete PKCS7 sign and use normal verify */
    {
        byte* output = NULL;
        word32 outputSz = 0;
    #ifndef NO_PKCS7_STREAM
        word32 z;
        int ret;
    #endif /* !NO_PKCS7_STREAM */

        ExpectNotNull(output = (byte*)XMALLOC(
            outputHeadSz + sizeof(data) + outputFootSz, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        if (output != NULL) {
            XMEMCPY(&output[outputSz], outputHead, outputHeadSz);
            outputSz += outputHeadSz;
            XMEMCPY(&output[outputSz], data, sizeof(data));
            outputSz += sizeof(data);
            XMEMCPY(&output[outputSz], outputFoot, outputFootSz);
            outputSz += outputFootSz;
        }

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, outputSz), 0);

    #ifndef NO_PKCS7_STREAM
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);

        /* test for streaming mode */
        ret = -1;
        for (z = 0; z < outputSz && ret != 0; z++) {
            ret = wc_PKCS7_VerifySignedData(pkcs7, output + z, 1);
            if (ret < 0){
                ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
            }
        }
        ExpectIntEQ(ret, 0);
        ExpectIntNE(pkcs7->contentSz, 0);
        ExpectNotNull(pkcs7->contentDynamic);

        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    #endif /* !NO_PKCS7_STREAM */

        XFREE(output, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    }

    /* Pass in bad args. */
    ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(NULL, hashBuf, hashSz, outputHead,
        &outputHeadSz, outputFoot, &outputFootSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(pkcs7, NULL, hashSz, outputHead,
        &outputHeadSz, outputFoot, &outputFootSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(pkcs7, hashBuf, 0, outputHead,
        &outputHeadSz, outputFoot, &outputFootSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(pkcs7, hashBuf, hashSz, NULL,
        &outputHeadSz, outputFoot, &outputFootSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(pkcs7, hashBuf, hashSz,
        outputHead, NULL, outputFoot, &outputFootSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(pkcs7, hashBuf, hashSz,
        outputHead, &outputHeadSz, NULL, &outputFootSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(pkcs7, hashBuf, hashSz,
        outputHead, &outputHeadSz, outputFoot, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    if (pkcs7 != NULL) {
        pkcs7->hashOID = 0; /* bad hashOID */
    }
    ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(pkcs7, hashBuf, hashSz,
        outputHead, &outputHeadSz, outputFoot, &outputFootSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(NULL, hashBuf, hashSz, outputHead,
        outputHeadSz, outputFoot, outputFootSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, NULL, hashSz, outputHead,
        outputHeadSz, outputFoot, outputFootSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifndef NO_PKCS7_STREAM
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hashBuf, 0, outputHead,
        outputHeadSz, outputFoot, outputFootSz), WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
#else
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hashBuf, 0, outputHead,
        outputHeadSz, outputFoot, outputFootSz), WC_NO_ERR_TRACE(BUFFER_E));
#endif
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hashBuf, hashSz, NULL,
        outputHeadSz, outputFoot, outputFootSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifndef NO_PKCS7_STREAM
    /* can pass in 0 buffer length with streaming API */
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hashBuf, hashSz,
        outputHead, 0, outputFoot, outputFootSz), WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
#else
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hashBuf, hashSz,
        outputHead, 0, outputFoot, outputFootSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hashBuf, hashSz,
        outputHead, outputHeadSz, NULL, outputFootSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifndef NO_PKCS7_STREAM
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hashBuf, hashSz,
        outputHead, outputHeadSz, outputFoot, 0), WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
#else
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hashBuf, hashSz,
        outputHead, outputHeadSz, outputFoot, 0), WC_NO_ERR_TRACE(BUFFER_E));
#endif

    wc_PKCS7_Free(pkcs7);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_EncodeSignedData_ex */


#if defined(HAVE_PKCS7) && !defined(NO_FILESYSTEM)

/**
 * Loads certs/keys from files or buffers into the argument buffers,
 * helper function called by CreatePKCS7SignedData().
 *
 * Returns 0 on success, negative on error.
 */
static int LoadPKCS7SignedDataCerts(
        int useIntermediateCertChain, int pkAlgoType,
        byte* intCARoot, word32* intCARootSz,
        byte* intCA1, word32* intCA1Sz,
        byte* intCA2, word32* intCA2Sz,
        byte* cert, word32* certSz,
        byte* key, word32* keySz)
{
    EXPECT_DECLS;
    int ret = 0;
    XFILE fp = XBADFILE;

#ifndef NO_RSA
    const char* intCARootRSA   = "./certs/ca-cert.der";
    const char* intCA1RSA      = "./certs/intermediate/ca-int-cert.der";
    const char* intCA2RSA      = "./certs/intermediate/ca-int2-cert.der";
    const char* intServCertRSA = "./certs/intermediate/server-int-cert.der";
    const char* intServKeyRSA  = "./certs/server-key.der";

    #if !defined(USE_CERT_BUFFERS_2048) && !defined(USE_CERT_BUFFERS_1024)
        const char* cli1024Cert    = "./certs/1024/client-cert.der";
        const char* cli1024Key     = "./certs/1024/client-key.der";
    #endif
#endif
#ifdef HAVE_ECC
    const char* intCARootECC   = "./certs/ca-ecc-cert.der";
    const char* intCA1ECC      = "./certs/intermediate/ca-int-ecc-cert.der";
    const char* intCA2ECC      = "./certs/intermediate/ca-int2-ecc-cert.der";
    const char* intServCertECC = "./certs/intermediate/server-int-ecc-cert.der";
    const char* intServKeyECC  = "./certs/ecc-key.der";

    #ifndef USE_CERT_BUFFERS_256
        const char* cliEccCert     = "./certs/client-ecc-cert.der";
        const char* cliEccKey      = "./certs/client-ecc-key.der";
    #endif
#endif

    if (cert == NULL || certSz == NULL || key == NULL || keySz == NULL ||
        ((useIntermediateCertChain == 1) &&
        (intCARoot == NULL || intCARootSz == NULL || intCA1 == NULL ||
         intCA1Sz == NULL || intCA2 == NULL || intCA2Sz == NULL))) {
        return BAD_FUNC_ARG;
    }

    /* Read/load certs and keys to use for signing based on PK type and chain */
    switch (pkAlgoType) {
#ifndef NO_RSA
        case RSA_TYPE:
            if (useIntermediateCertChain == 1) {
                ExpectTrue((fp = XFOPEN(intCARootRSA, "rb")) != XBADFILE);
                *intCARootSz = (word32)XFREAD(intCARoot, 1, *intCARootSz, fp);
                if (fp != XBADFILE) {
                    XFCLOSE(fp);
                    fp = XBADFILE;
                }
                ExpectIntGT(*intCARootSz, 0);

                ExpectTrue((fp = XFOPEN(intCA1RSA, "rb")) != XBADFILE);
                if (fp != XBADFILE) {
                    *intCA1Sz = (word32)XFREAD(intCA1, 1, *intCA1Sz, fp);
                    XFCLOSE(fp);
                    fp = XBADFILE;
                }
                ExpectIntGT(*intCA1Sz, 0);

                ExpectTrue((fp = XFOPEN(intCA2RSA, "rb")) != XBADFILE);
                if (fp != XBADFILE) {
                    *intCA2Sz = (word32)XFREAD(intCA2, 1, *intCA2Sz, fp);
                    XFCLOSE(fp);
                    fp = XBADFILE;
                }
                ExpectIntGT(*intCA2Sz, 0);

                ExpectTrue((fp = XFOPEN(intServCertRSA, "rb")) != XBADFILE);
                if (fp != XBADFILE) {
                    *certSz = (word32)XFREAD(cert, 1, *certSz, fp);
                    XFCLOSE(fp);
                    fp = XBADFILE;
                }
                ExpectIntGT(*certSz, 0);

                ExpectTrue((fp = XFOPEN(intServKeyRSA, "rb")) != XBADFILE);
                if (fp != XBADFILE) {
                    *keySz = (word32)XFREAD(key, 1, *keySz, fp);
                    XFCLOSE(fp);
                    fp = XBADFILE;
                }
                ExpectIntGT(*keySz, 0);
            }
            else {
            #if defined(USE_CERT_BUFFERS_2048)
                *keySz  = sizeof_client_key_der_2048;
                *certSz = sizeof_client_cert_der_2048;
                XMEMCPY(key, client_key_der_2048, *keySz);
                XMEMCPY(cert, client_cert_der_2048, *certSz);
            #elif defined(USE_CERT_BUFFERS_1024)
                *keySz  = sizeof_client_key_der_1024;
                *certSz = sizeof_client_cert_der_1024;
                XMEMCPY(key, client_key_der_1024, *keySz);
                XMEMCPY(cert, client_cert_der_1024, *certSz);
            #else
                ExpectTrue((fp = XFOPEN(cli1024Key, "rb")) != XBADFILE);
                if (fp != XBADFILE) {
                    *keySz = (word32)XFREAD(key, 1, *keySz, fp);
                    XFCLOSE(fp);
                    fp = XBADFILE;
                }
                ExpectIntGT(*keySz, 0);

                ExpectTrue((fp = XFOPEN(cli1024Cert, "rb")) != XBADFILE);
                if (fp != XBADFILE) {
                    *certSz = (word32)XFREAD(cert, 1, *certSz, fp);
                    XFCLOSE(fp);
                    fp = XBADFILE;
                }
                ExpectIntGT(*certSz, 0);
            #endif /* USE_CERT_BUFFERS_2048 */
            }
            break;
#endif /* !NO_RSA */
#ifdef HAVE_ECC
        case ECC_TYPE:
            if (useIntermediateCertChain == 1) {
                ExpectTrue((fp = XFOPEN(intCARootECC, "rb")) != XBADFILE);
                if (fp != XBADFILE) {
                    *intCARootSz = (word32)XFREAD(intCARoot, 1, *intCARootSz,
                                                  fp);
                    XFCLOSE(fp);
                    fp = XBADFILE;
                }
                ExpectIntGT(*intCARootSz, 0);

                ExpectTrue((fp = XFOPEN(intCA1ECC, "rb")) != XBADFILE);
                if (fp != XBADFILE) {
                    *intCA1Sz = (word32)XFREAD(intCA1, 1, *intCA1Sz, fp);
                    XFCLOSE(fp);
                    fp = XBADFILE;
                }
                ExpectIntGT(*intCA1Sz, 0);

                ExpectTrue((fp = XFOPEN(intCA2ECC, "rb")) != XBADFILE);
                if (fp != XBADFILE) {
                    *intCA2Sz = (word32)XFREAD(intCA2, 1, *intCA2Sz, fp);
                    XFCLOSE(fp);
                    fp = XBADFILE;
                }
                ExpectIntGT(*intCA2Sz, 0);

                ExpectTrue((fp = XFOPEN(intServCertECC, "rb")) != XBADFILE);
                if (fp != XBADFILE) {
                    *certSz = (word32)XFREAD(cert, 1, *certSz, fp);
                    XFCLOSE(fp);
                    fp = XBADFILE;
                }
                ExpectIntGT(*certSz, 0);

                ExpectTrue((fp = XFOPEN(intServKeyECC, "rb")) != XBADFILE);
                if (fp != XBADFILE) {
                    *keySz = (word32)XFREAD(key, 1, *keySz, fp);
                    XFCLOSE(fp);
                    fp = XBADFILE;
                }
                ExpectIntGT(*keySz, 0);
            }
            else {
            #if defined(USE_CERT_BUFFERS_256)
                *keySz  = sizeof_ecc_clikey_der_256;
                *certSz = sizeof_cliecc_cert_der_256;
                XMEMCPY(key, ecc_clikey_der_256, *keySz);
                XMEMCPY(cert, cliecc_cert_der_256, *certSz);
            #else
                ExpectTrue((fp = XFOPEN(cliEccKey, "rb")) != XBADFILE);
                if (fp != XBADFILE) {
                    *keySz = (word32)XFREAD(key, 1, *keySz, fp);
                    XFCLOSE(fp);
                    fp = XBADFILE;
                }
                ExpectIntGT(*keySz, 0);

                ExpectTrue((fp = XFOPEN(cliEccCert, "rb")) != XBADFILE);
                if (fp != XBADFILE) {
                    *certSz = (word32)XFREAD(cert, 1, *certSz, fp);
                    XFCLOSE(fp);
                    fp = XBADFILE;
                }
                ExpectIntGT(*certSz, 0);
            #endif /* USE_CERT_BUFFERS_256 */
            }
            break;
#endif /* HAVE_ECC */
        default:
            WOLFSSL_MSG("Unsupported SignedData PK type");
            ret = BAD_FUNC_ARG;
            break;
    }

    if (EXPECT_FAIL() && (ret == 0)) {
        ret = BAD_FUNC_ARG;
    }
    return ret;
}

/**
 * Creates a PKCS7/CMS SignedData bundle to use for testing.
 *
 * output          output buffer to place SignedData
 * outputSz        size of output buffer
 * data            data buffer to be signed
 * dataSz          size of data buffer
 * withAttribs     [1/0] include attributes in SignedData message
 * detachedSig     [1/0] create detached signature, no content
 * useIntCertChain [1/0] use certificate chain and include intermediate and
 *                 root CAs in bundle
 * pkAlgoType      RSA_TYPE or ECC_TYPE, choose what key/cert type to use
 *
 * Return size of bundle created on success, negative on error */
int CreatePKCS7SignedData(unsigned char* output, int outputSz,
                          byte* data, word32 dataSz,
                          int withAttribs, int detachedSig,
                          int useIntermediateCertChain,
                          int pkAlgoType)
{
    EXPECT_DECLS;
    int ret = 0;
    WC_RNG rng;
    PKCS7* pkcs7 = NULL;

    static byte messageTypeOid[] =
               { 0x06, 0x0a, 0x60, 0x86, 0x48, 0x01, 0x86, 0xF8, 0x45, 0x01,
                 0x09, 0x02 };
    static byte messageType[] = { 0x13, 2, '1', '9' };

    PKCS7Attrib attribs[] =
    {
        { messageTypeOid, sizeof(messageTypeOid), messageType,
                                       sizeof(messageType) }
    };

    byte intCARoot[TWOK_BUF];
    byte intCA1[TWOK_BUF];
    byte intCA2[TWOK_BUF];
    byte cert[TWOK_BUF];
    byte key[TWOK_BUF];

    word32 intCARootSz = sizeof(intCARoot);
    word32 intCA1Sz    = sizeof(intCA1);
    word32 intCA2Sz    = sizeof(intCA2);
    word32 certSz      = sizeof(cert);
    word32 keySz       = sizeof(key);

    XMEMSET(intCARoot, 0, intCARootSz);
    XMEMSET(intCA1, 0, intCA1Sz);
    XMEMSET(intCA2, 0, intCA2Sz);
    XMEMSET(cert, 0, certSz);
    XMEMSET(key, 0, keySz);

    ret = LoadPKCS7SignedDataCerts(useIntermediateCertChain, pkAlgoType,
                intCARoot, &intCARootSz, intCA1, &intCA1Sz, intCA2, &intCA2Sz,
                cert, &certSz, key, &keySz);
    ExpectIntEQ(ret, 0);

    XMEMSET(output, 0, outputSz);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);

    if (useIntermediateCertChain == 1) {
        /* Add intermediate and root CA certs into SignedData Certs SET */
        ExpectIntEQ(wc_PKCS7_AddCertificate(pkcs7, intCA2, intCA2Sz), 0);
        ExpectIntEQ(wc_PKCS7_AddCertificate(pkcs7, intCA1, intCA1Sz), 0);
        ExpectIntEQ(wc_PKCS7_AddCertificate(pkcs7, intCARoot, intCARootSz), 0);
    }

    if (pkcs7 != NULL) {
        pkcs7->content = data;
        pkcs7->contentSz = dataSz;
        pkcs7->privateKey = key;
        pkcs7->privateKeySz = (word32)sizeof(key);
        if (pkAlgoType == RSA_TYPE) {
            pkcs7->encryptOID = RSAk;
        }
        else {
            pkcs7->encryptOID = ECDSAk;
        }
    #if defined(NO_SHA) || defined(WC_FIPS_186_5_PLUS)
        pkcs7->hashOID = SHA256h;
    #else
        pkcs7->hashOID = SHAh;
    #endif
        pkcs7->rng = &rng;
        if (withAttribs) {
            /* include a signed attribute */
            pkcs7->signedAttribs   = attribs;
            pkcs7->signedAttribsSz = (sizeof(attribs)/sizeof(PKCS7Attrib));
        }
    }

    if (detachedSig) {
        ExpectIntEQ(wc_PKCS7_SetDetached(pkcs7, 1), 0);
    }

    outputSz = wc_PKCS7_EncodeSignedData(pkcs7, output, (word32)outputSz);
    ExpectIntGT(outputSz, 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    if (detachedSig && (pkcs7 != NULL)) {
        pkcs7->content = data;
        pkcs7->contentSz = dataSz;
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, (word32)outputSz), 0);

    wc_PKCS7_Free(pkcs7);
    wc_FreeRng(&rng);

    if (EXPECT_FAIL()) {
        outputSz = 0;
    }
    return outputSz;
}
#endif

/*
 * Testing wc_PKCS_VerifySignedData()
 */
int test_wc_PKCS7_VerifySignedData_RSA(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    PKCS7* pkcs7 = NULL;
    byte   output[6000]; /* Large size needed for bundles with int CA certs */
    word32 outputSz = sizeof(output);
    byte   data[] = "Test data to encode.";
    byte   badOut[1];
    word32 badOutSz = 0;
    byte   badContent[] = "This is different content than was signed";
    wc_HashAlg hash;
#if defined(NO_SHA) || defined(WC_FIPS_186_5_PLUS)
    enum wc_HashType hashType = WC_HASH_TYPE_SHA256;
#else
    enum wc_HashType hashType = WC_HASH_TYPE_SHA;
#endif
    byte        hashBuf[WC_MAX_DIGEST_SIZE];
    word32      hashSz = (word32)wc_HashGetDigestSize(hashType);
#ifndef NO_RSA
    PKCS7DecodedAttrib* decodedAttrib = NULL;
    /* contentType OID (1.2.840.113549.1.9.3) */
    static const byte contentTypeOid[] =
        { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xF7, 0x0d, 0x01, 0x09, 0x03 };

    /* PKCS#7 DATA content type (contentType defaults to DATA) */
    static const byte dataType[] =
        { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01 };

    /* messageDigest OID (1.2.840.113549.1.9.4) */
    static const byte messageDigestOid[] =
        { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04 };
#ifndef NO_ASN_TIME
    /* signingTime OID () */
    static const byte signingTimeOid[] =
        { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05};
#endif
#if !defined(NO_ASN) && !defined(NO_ASN_TIME)
    int dateLength = 0;
    byte dateFormat;
    const byte* datePart = NULL;
    struct tm timearg;
    time_t now;
    struct tm* nowTm = NULL;
#ifdef NEED_TMP_TIME
    struct tm tmpTimeStorage;
    struct tm* tmpTime = &tmpTimeStorage;
#endif
#endif /* !NO_ASN && !NO_ASN_TIME */
#ifndef NO_PKCS7_STREAM
    word32 z;
    int ret;
#endif /* !NO_PKCS7_STREAM */

    XMEMSET(&hash, 0, sizeof(wc_HashAlg));

    /* Success test with RSA certs/key */
    ExpectIntGT((outputSz = (word32)CreatePKCS7SignedData(output, (int)outputSz, data,
        (word32)sizeof(data), 0, 0, 0, RSA_TYPE)), 0);

    /* calculate hash for content, used later */
    ExpectIntEQ(wc_HashInit(&hash, hashType), 0);
    ExpectIntEQ(wc_HashUpdate(&hash, hashType, data, sizeof(data)), 0);
    ExpectIntEQ(wc_HashFinal(&hash, hashType, hashBuf), 0);
    DoExpectIntEQ(wc_HashFree(&hash, hashType), 0);

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, outputSz), 0);

#ifndef NO_PKCS7_STREAM
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);

    /* test for streaming */
    ret = -1;
    for (z = 0; z < outputSz && ret != 0; z++) {
        ret = wc_PKCS7_VerifySignedData(pkcs7, output + z, 1);
        if (ret < 0){
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
        }
    }
    ExpectIntEQ(ret, 0);
    ExpectIntNE(pkcs7->contentSz, 0);
    ExpectNotNull(pkcs7->contentDynamic);
#endif /* !NO_PKCS7_STREAM */

    /* Check that decoded signed attributes are correct */

    /* messageDigest should be first */
    if (pkcs7 != NULL) {
        decodedAttrib = pkcs7->decodedAttrib;
    }
    ExpectNotNull(decodedAttrib);
    ExpectIntEQ(decodedAttrib->oidSz, (word32)sizeof(messageDigestOid));
    ExpectIntEQ(XMEMCMP(decodedAttrib->oid, messageDigestOid,
        decodedAttrib->oidSz), 0);
    /* + 2 for OCTET STRING and length bytes */
    ExpectIntEQ(decodedAttrib->valueSz, hashSz + 2);
    ExpectNotNull(decodedAttrib->value);
    ExpectIntEQ(XMEMCMP(decodedAttrib->value + 2, hashBuf, hashSz), 0);

#ifndef NO_ASN_TIME
    /* signingTime should be second */
    if (decodedAttrib != NULL) {
        decodedAttrib = decodedAttrib->next;
    }
    ExpectNotNull(decodedAttrib);
    ExpectIntEQ(decodedAttrib->oidSz, (word32)sizeof(signingTimeOid));
    ExpectIntEQ(XMEMCMP(decodedAttrib->oid, signingTimeOid,
        decodedAttrib->oidSz), 0);

    ExpectIntGT(decodedAttrib->valueSz, 0);
    ExpectNotNull(decodedAttrib->value);
#endif

    /* Verify signingTime if ASN and time are available */
#if !defined(NO_ASN) && !defined(NO_ASN_TIME)
    ExpectIntEQ(wc_GetDateInfo(decodedAttrib->value, decodedAttrib->valueSz,
        &datePart, &dateFormat, &dateLength), 0);
    ExpectNotNull(datePart);
    ExpectIntGT(dateLength, 0);
    XMEMSET(&timearg, 0, sizeof(timearg));
    ExpectIntEQ(wc_GetDateAsCalendarTime(datePart, dateLength, dateFormat,
         &timearg), 0);

    /* Get current time and compare year/month/day against attribute value */
    ExpectIntEQ(wc_GetTime(&now, sizeof(now)), 0);
    nowTm = (struct tm*)XGMTIME((time_t*)&now, tmpTime);
    ExpectNotNull(nowTm);

    ExpectIntEQ(timearg.tm_year, nowTm->tm_year);
    ExpectIntEQ(timearg.tm_mon, nowTm->tm_mon);
    ExpectIntEQ(timearg.tm_mday, nowTm->tm_mday);
#endif /* !NO_ASN && !NO_ASN_TIME */

    /* contentType should be third */
    if (decodedAttrib != NULL) {
        decodedAttrib = decodedAttrib->next;
    }
    ExpectNotNull(decodedAttrib);
    ExpectIntEQ(decodedAttrib->oidSz, (word32)sizeof(contentTypeOid));
    ExpectIntEQ(XMEMCMP(decodedAttrib->oid, contentTypeOid,
        decodedAttrib->oidSz), 0);
    ExpectIntEQ(decodedAttrib->valueSz, (int)sizeof(dataType) + 2);
    ExpectNotNull(decodedAttrib->value);
    ExpectIntEQ(XMEMCMP(decodedAttrib->value + 2, dataType, sizeof(dataType)),
        0);
#endif /* !NO_RSA */

    /* Test bad args. */
    ExpectIntEQ(wc_PKCS7_VerifySignedData(NULL, output, outputSz),
                                          WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, NULL, outputSz),
                                          WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    #ifndef NO_PKCS7_STREAM
        /* can pass in 0 buffer length with streaming API */
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, badOut,
                                    badOutSz), WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
    #else
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, badOut,
                                    badOutSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    #endif
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#ifndef NO_RSA
    /* Try RSA certs/key/sig first */
    outputSz = sizeof(output);
    XMEMSET(output, 0, outputSz);
    ExpectIntGT((outputSz = (word32)CreatePKCS7SignedData(output, (int)outputSz, data,
                                                  (word32)sizeof(data),
                                                  1, 1, 0, RSA_TYPE)), 0);
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    if (pkcs7 != NULL) {
        pkcs7->content = badContent;
        pkcs7->contentSz = sizeof(badContent);
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, outputSz),
                WC_NO_ERR_TRACE(SIG_VERIFY_E));

    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#ifndef NO_PKCS7_STREAM
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    if (pkcs7 != NULL) {
        pkcs7->content = badContent;
        pkcs7->contentSz = sizeof(badContent);
    }
    /* test for streaming */
    ret = -1;
    for (z = 0; z < outputSz && ret != 0; z++) {
        ret = wc_PKCS7_VerifySignedData(pkcs7, output + z, 1);
        if (ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E)){
            continue;
        }
        else if (ret < 0) {
            break;
        }
    }
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(SIG_VERIFY_E));
    ExpectIntNE(pkcs7->contentSz, 0);
    ExpectNotNull(pkcs7->contentDynamic);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#endif /* !NO_PKCS7_STREAM */


    /* Test success case with detached signature and valid content */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    if (pkcs7 != NULL) {
        pkcs7->content = data;
        pkcs7->contentSz = sizeof(data);
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, outputSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#ifndef NO_PKCS7_STREAM
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    if (pkcs7 != NULL) {
        pkcs7->content = data;
        pkcs7->contentSz = sizeof(data);
    }

    /* test for streaming */
    ret = -1;
    for (z = 0; z < outputSz && ret != 0; z++) {
        ret = wc_PKCS7_VerifySignedData(pkcs7, output + z, 1);
        if (ret < 0){
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
        }
    }
    ExpectIntEQ(ret, 0);
    ExpectIntNE(pkcs7->contentSz, 0);
    ExpectNotNull(pkcs7->contentDynamic);

    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#endif /* !NO_PKCS7_STREAM */

    /* verify using pre-computed content digest only (no content) */
    {
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_Init(pkcs7, NULL, testDevId), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hashBuf, hashSz,
            output, outputSz, NULL, 0), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }
#endif /* !NO_RSA */

    /* Test verify on signedData containing intermediate/root CA certs */
#ifndef NO_RSA
    outputSz = sizeof(output);
    XMEMSET(output, 0, outputSz);
    ExpectIntGT((outputSz = (word32)CreatePKCS7SignedData(output, (int)outputSz, data,
                                                  (word32)sizeof(data),
                                                  0, 0, 1, RSA_TYPE)), 0);
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, outputSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#ifndef NO_PKCS7_STREAM
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);

    /* test for streaming */
    ret = -1;
    for (z = 0; z < outputSz && ret != 0; z++) {
        ret = wc_PKCS7_VerifySignedData(pkcs7, output + z, 1);
        if (ret < 0){
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
        }
    }
    ExpectIntEQ(ret, 0);
    ExpectIntNE(pkcs7->contentSz, 0);
    ExpectNotNull(pkcs7->contentDynamic);

    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#endif /* !NO_PKCS7_STREAM */

#endif /* !NO_RSA */
#if defined(ASN_BER_TO_DER) && !defined(NO_PKCS7_STREAM) && \
        !defined(NO_FILESYSTEM)
    {
        XFILE signedBundle = XBADFILE;
        int   signedBundleSz = 0;
        int   chunkSz = 1;
        int   i, rc = 0;
        byte* buf = NULL;

        ExpectTrue((signedBundle = XFOPEN("./certs/test-stream-sign.p7b",
            "rb")) != XBADFILE);
        ExpectTrue(XFSEEK(signedBundle, 0, XSEEK_END) == 0);
        ExpectIntGT(signedBundleSz = (int)XFTELL(signedBundle), 0);
        ExpectTrue(XFSEEK(signedBundle, 0, XSEEK_SET) == 0);
        ExpectNotNull(buf = (byte*)XMALLOC(signedBundleSz, HEAP_HINT,
            DYNAMIC_TYPE_FILE));
        if (buf != NULL) {
            ExpectIntEQ(XFREAD(buf, 1, (size_t)signedBundleSz, signedBundle),
                signedBundleSz);
        }
        if (signedBundle != XBADFILE) {
            XFCLOSE(signedBundle);
            signedBundle = XBADFILE;
        }

        if (buf != NULL) {
            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
            for (i = 0; i < signedBundleSz;) {
                int sz = (i + chunkSz > signedBundleSz)? signedBundleSz - i :
                    chunkSz;
                rc = wc_PKCS7_VerifySignedData(pkcs7, buf + i, (word32)sz);
                if (rc < 0 ) {
                    if (rc == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E)) {
                        i += sz;
                        continue;
                    }
                    break;
                }
                else {
                    break;
                }
            }
            ExpectIntEQ(rc, WC_NO_ERR_TRACE(PKCS7_SIGNEEDS_CHECK));
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }

        /* now try with malformed bundle */
        if (buf != NULL) {
            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
            buf[signedBundleSz - 2] = buf[signedBundleSz - 2] + 1;
            for (i = 0; i < signedBundleSz;) {
                int sz = (i + chunkSz > signedBundleSz)? signedBundleSz - i :
                    chunkSz;
                rc = wc_PKCS7_VerifySignedData(pkcs7, buf + i, (word32)sz);
                if (rc < 0 ) {
                    if (rc == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E)) {
                        i += sz;
                        continue;
                    }
                    break;
                }
                else {
                    break;
                }
            }
            ExpectIntEQ(rc, WC_NO_ERR_TRACE(ASN_PARSE_E));
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }

        if (buf != NULL)
            XFREE(buf, HEAP_HINT, DYNAMIC_TYPE_FILE);
    }
#endif /* BER and stream */
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_VerifySignedData()_RSA */

int test_wc_PKCS7_VerifySignedData_TamperedAttribs(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    PKCS7* pkcs7 = NULL;
    byte   output[6000];
    word32 outputSz = sizeof(output);
    byte   data[] = "Test data to encode.";
    /* SCEP messageType OID + SET { PrintableString "19" } */
    const byte pattern[] = {
        0x06, 0x0a, 0x60, 0x86, 0x48, 0x01, 0x86, 0xF8,
        0x45, 0x01, 0x09, 0x02,
        0x31, 0x04, 0x13, 0x02, 0x31, 0x39
    };
    word32 i;
    int    found = -1;
    int    matches = 0;

    XMEMSET(output, 0, outputSz);
    ExpectIntGT((outputSz = (word32)CreatePKCS7SignedData(output, (int)outputSz,
        data, (word32)sizeof(data),
        1 /* withAttribs */, 0 /* detached */, 0, RSA_TYPE)), 0);

    if (outputSz > 0 && outputSz <= sizeof(output)) {
        for (i = 0; i + sizeof(pattern) <= outputSz; i++) {
            if (XMEMCMP(output + i, pattern, sizeof(pattern)) == 0) {
                if (matches == 0)
                    found = (int)i;
                matches++;
            }
        }
        ExpectIntEQ(matches, 1);
    }

    if (matches == 1 && found >= 0) {
        output[found + (int)sizeof(pattern) - 1] ^= 0x01;

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, outputSz),
            WC_NO_ERR_TRACE(SIG_VERIFY_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_PKCS_VerifySignedData()
 */
int test_wc_PKCS7_VerifySignedData_ECC(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_FILESYSTEM) && defined(HAVE_ECC)
    PKCS7* pkcs7 = NULL;
    byte   output[6000]; /* Large size needed for bundles with int CA certs */
    word32 outputSz = sizeof(output);
    byte   data[] = "Test data to encode.";
    byte   badContent[] = "This is different content than was signed";
    wc_HashAlg hash;
#ifndef NO_PKCS7_STREAM
    word32 z;
    int ret;
#endif /* !NO_PKCS7_STREAM */
#if defined(NO_SHA) || defined(WC_FIPS_186_5_PLUS)
    enum wc_HashType hashType = WC_HASH_TYPE_SHA256;
#else
    enum wc_HashType hashType = WC_HASH_TYPE_SHA;
#endif
    byte        hashBuf[WC_MAX_DIGEST_SIZE];
    word32      hashSz = (word32)wc_HashGetDigestSize(hashType);

    XMEMSET(&hash, 0, sizeof(wc_HashAlg));

    /* Success test with ECC certs/key */
    outputSz = sizeof(output);
    XMEMSET(output, 0, outputSz);
    ExpectIntGT((outputSz = (word32)CreatePKCS7SignedData(output, (int)outputSz, data,
        (word32)sizeof(data), 0, 0, 0, ECC_TYPE)), 0);

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, outputSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#ifndef NO_PKCS7_STREAM
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);

    /* test for streaming */
    ret = -1;
    for (z = 0; z < outputSz && ret != 0; z++) {
        ret = wc_PKCS7_VerifySignedData(pkcs7, output + z, 1);
        if (ret < 0){
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
        }
    }
    ExpectIntEQ(ret, 0);
    ExpectIntNE(pkcs7->contentSz, 0);
    ExpectNotNull(pkcs7->contentDynamic);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#endif /* !NO_PKCS7_STREAM */

    /* Invalid content should error, use detached signature so we can
     * easily change content */
    outputSz = sizeof(output);
    XMEMSET(output, 0, outputSz);
    ExpectIntGT((outputSz = (word32)CreatePKCS7SignedData(output, (int)outputSz, data,
        (word32)sizeof(data), 1, 1, 0, ECC_TYPE)), 0);
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    if (pkcs7 != NULL) {
        pkcs7->content = badContent;
        pkcs7->contentSz = sizeof(badContent);
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, outputSz),
        WC_NO_ERR_TRACE(SIG_VERIFY_E));
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#ifndef NO_PKCS7_STREAM
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    if (pkcs7 != NULL) {
        pkcs7->content = badContent;
        pkcs7->contentSz = sizeof(badContent);
    }

    /* test for streaming */
    ret = -1;
    for (z = 0; z < outputSz && ret != 0; z++) {
        ret = wc_PKCS7_VerifySignedData(pkcs7, output + z, 1);
        if (ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E)){
            continue;
        }
        else if (ret < 0) {
            break;
        }
    }
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(SIG_VERIFY_E));
    ExpectIntNE(pkcs7->contentSz, 0);
    ExpectNotNull(pkcs7->contentDynamic);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#endif /* !NO_PKCS7_STREAM */


    /* Test success case with detached signature and valid content */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    if (pkcs7 != NULL) {
        pkcs7->content = data;
        pkcs7->contentSz = sizeof(data);
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, outputSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#ifndef NO_PKCS7_STREAM
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    if (pkcs7 != NULL) {
        pkcs7->content = data;
        pkcs7->contentSz = sizeof(data);
    }

    /* test for streaming */
    ret = -1;
    for (z = 0; z < outputSz && ret != 0; z++) {
        ret = wc_PKCS7_VerifySignedData(pkcs7, output + z, 1);
        if (ret < 0){
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
        }
    }
    ExpectIntEQ(ret, 0);
    ExpectIntNE(pkcs7->contentSz, 0);
    ExpectNotNull(pkcs7->contentDynamic);

    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#endif /* !NO_PKCS7_STREAM */

    /* verify using pre-computed content digest only (no content) */
    {
        /* calculate hash for content */
        ExpectIntEQ(wc_HashInit(&hash, hashType), 0);
        ExpectIntEQ(wc_HashUpdate(&hash, hashType, data, sizeof(data)), 0);
        ExpectIntEQ(wc_HashFinal(&hash, hashType, hashBuf), 0);
        ExpectIntEQ(wc_HashFree(&hash, hashType), 0);

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_Init(pkcs7, NULL, testDevId), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hashBuf, hashSz,
            output, outputSz, NULL, 0), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* Test verify on signedData containing intermediate/root CA certs */
    outputSz = sizeof(output);
    XMEMSET(output, 0, outputSz);
    ExpectIntGT((outputSz = (word32)CreatePKCS7SignedData(output, (int)outputSz, data,
        (word32)sizeof(data), 0, 0, 1, ECC_TYPE)), 0);
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, outputSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#ifndef NO_PKCS7_STREAM
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);

    /* test for streaming */
    ret = -1;
    for (z = 0; z < outputSz && ret != 0; z++) {
        ret = wc_PKCS7_VerifySignedData(pkcs7, output + z, 1);
        if (ret < 0){
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
        }
    }
    ExpectIntEQ(ret, 0);
    ExpectIntNE(pkcs7->contentSz, 0);
    ExpectNotNull(pkcs7->contentDynamic);

    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#endif /* !NO_PKCS7_STREAM */

#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_VerifySignedData_ECC() */

int test_wc_PKCS7_VerifySignedData_ECC_TamperedAttribs(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_FILESYSTEM) && defined(HAVE_ECC)
    PKCS7* pkcs7 = NULL;
    byte   output[6000];
    word32 outputSz = sizeof(output);
    byte   data[] = "Test data to encode.";
    /* SCEP messageType OID + SET { PrintableString "19" } */
    const byte pattern[] = {
        0x06, 0x0a, 0x60, 0x86, 0x48, 0x01, 0x86, 0xF8,
        0x45, 0x01, 0x09, 0x02,
        0x31, 0x04, 0x13, 0x02, 0x31, 0x39
    };
    word32 i;
    int    found = -1;
    int    matches = 0;

    XMEMSET(output, 0, outputSz);
    ExpectIntGT((outputSz = (word32)CreatePKCS7SignedData(output, (int)outputSz,
        data, (word32)sizeof(data),
        1 /* withAttribs */, 0 /* detached */, 0, ECC_TYPE)), 0);

    if (outputSz > 0 && outputSz <= sizeof(output)) {
        for (i = 0; i + sizeof(pattern) <= outputSz; i++) {
            if (XMEMCMP(output + i, pattern, sizeof(pattern)) == 0) {
                if (matches == 0)
                    found = (int)i;
                matches++;
            }
        }
        ExpectIntEQ(matches, 1);
    }

    if (matches == 1 && found >= 0) {
        output[found + (int)sizeof(pattern) - 1] ^= 0x01;

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, outputSz),
            WC_NO_ERR_TRACE(SIG_VERIFY_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }
#endif
    return EXPECT_RESULT();
}


#if defined(HAVE_PKCS7) && !defined(NO_AES) && defined(HAVE_AES_CBC) && \
    defined(WOLFSSL_AES_256) && defined(HAVE_AES_KEYWRAP)
static const byte defKey[] = {
    0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
    0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
    0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
    0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08
};
static byte aesHandle[32]; /* simulated hardware key handle */


/* return 0 on success */
static int myDecryptionFunc(PKCS7* pkcs7, int encryptOID, byte* iv, int ivSz,
        byte* aad, word32 aadSz, byte* authTag, word32 authTagSz,
        byte* in, int inSz, byte* out, void* usrCtx)
{
    int ret;
    Aes aes;

    if (usrCtx == NULL) {
        /* no simulated handle passed in */
        return -1;
    }

    switch (encryptOID) {
        case AES256CBCb:
            if (ivSz  != AES_BLOCK_SIZE)
                return BAD_FUNC_ARG;
            break;

        default:
            WOLFSSL_MSG("Unsupported content cipher type for test");
            return ALGO_ID_E;
    };

    /* simulate using handle to get key */
    ret = wc_AesInit(&aes, HEAP_HINT, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_AesSetKey(&aes, (byte*)usrCtx, 32, iv, AES_DECRYPTION);
        if (ret == 0)
            ret = wc_AesCbcDecrypt(&aes, out, in, (word32)inSz);
        wc_AesFree(&aes);
    }

    (void)aad;
    (void)aadSz;
    (void)authTag;
    (void)authTagSz;
    (void)pkcs7;
    return ret;
}


/* returns key size on success */
static int myCEKwrapFunc(PKCS7* pkcs7, byte* cek, word32 cekSz, byte* keyId,
        word32 keyIdSz, byte* orginKey, word32 orginKeySz,
        byte* out, word32 outSz, int keyWrapAlgo, int type, int direction)
{
    int ret = -1;

    (void)cekSz;
    (void)cek;
    (void)outSz;
    (void)keyIdSz;
    (void)direction;
    (void)orginKey; /* used with KAKRI */
    (void)orginKeySz;

    if (out == NULL)
        return BAD_FUNC_ARG;

    if (keyId[0] != 0x00) {
        return -1;
    }

    if (type != (int)PKCS7_KEKRI) {
        return -1;
    }

    switch (keyWrapAlgo) {
        case AES256_WRAP:
            /* simulate setting a handle for later decryption but use key
             * as handle in the test case here */
            ret = wc_AesKeyUnWrap(defKey, sizeof(defKey), cek, cekSz,
                                      aesHandle, sizeof(aesHandle), NULL);
            if (ret < 0)
                return ret;

            ret = wc_PKCS7_SetDecodeEncryptedCtx(pkcs7, (void*)aesHandle);
            if (ret < 0)
                return ret;

            /* return key size on success */
            return sizeof(defKey);

        default:
            WOLFSSL_MSG("Unsupported key wrap algorithm in example");
            return BAD_KEYWRAP_ALG_E;
    };
}
#endif /* HAVE_PKCS7 && !NO_AES && HAVE_AES_CBC && WOLFSSL_AES_256 &&
          HAVE_AES_KEYWRAP */


#if defined(HAVE_PKCS7) && defined(ASN_BER_TO_DER) && !defined(NO_RSA) && \
    !defined(NO_PKCS7_STREAM)
#define MAX_TEST_DECODE_SIZE 6000
static int test_wc_PKCS7_DecodeEnvelopedData_stream_decrypt_cb(wc_PKCS7* pkcs7,
    const byte* output, word32 outputSz, void* ctx) {
     WOLFSSL_BUFFER_INFO* out = (WOLFSSL_BUFFER_INFO*)ctx;

    if (out == NULL) {
        return -1;
    }

    if (outputSz + out->length > MAX_TEST_DECODE_SIZE) {
        printf("Example buffer size needs increased");
    }

    /* printf("Decoded in %d bytes\n", outputSz);
     * for (word32 z = 0; z < outputSz; z++) printf("%02X", output[z]);
     * printf("\n");
    */

    XMEMCPY(out->buffer + out->length, output, outputSz);
    out->length += outputSz;

    (void)pkcs7;
    return 0;
}
#endif /* HAVE_PKCS7 && ASN_BER_TO_DER */

/*
 * Testing wc_PKCS7_DecodeEnvelopedData with streaming
 */
int test_wc_PKCS7_DecodeEnvelopedData_stream(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(ASN_BER_TO_DER) && !defined(NO_RSA) && \
    !defined(NO_PKCS7_STREAM)
    PKCS7*      pkcs7 = NULL;
    int ret = 0;
    XFILE f = XBADFILE;
    const char* testStream = "./certs/test-stream-dec.p7b";
    byte testStreamBuffer[100];
    size_t testStreamBufferSz = 0;
    byte decodedData[MAX_TEST_DECODE_SIZE]; /* large enough to hold result of decode, which is ca-cert.pem */
    WOLFSSL_BUFFER_INFO out;

    out.length = 0;
    out.buffer = decodedData;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);

    ExpectIntEQ(wc_PKCS7_SetKey(pkcs7, (byte*)client_key_der_2048,
        sizeof_client_key_der_2048), 0);
    ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL,
        test_wc_PKCS7_DecodeEnvelopedData_stream_decrypt_cb, (void*)&out), 0);

    ExpectTrue((f = XFOPEN(testStream, "rb")) != XBADFILE);
    if (EXPECT_SUCCESS()) {
        do {
            testStreamBufferSz = XFREAD(testStreamBuffer, 1,
                sizeof(testStreamBuffer), f);
            if (testStreamBufferSz == 0) {
                break;
            }

            ret = wc_PKCS7_DecodeEnvelopedData(pkcs7, testStreamBuffer,
                (word32)testStreamBufferSz, NULL, 0);
            if (testStreamBufferSz < sizeof(testStreamBuffer)) {
                break;
            }
        } while (ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
    #ifdef NO_DES3
        ExpectIntEQ(ret, ALGO_ID_E);
    #else
        /* expecting the size of ca-cert.pem */
        ExpectIntEQ(ret, 5519);
    #endif
    }

    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeEnvelopedData_stream() */


/*
 * Regression test: a PKCS#7 EnvelopedData with a forged RecipientInfo SET
 * length (parsed via GetSet_ex with NO_USER_CHECK) must not drive an
 * uncapped heap allocation through wc_PKCS7_GrowStream(). The decoder
 * must reject the oversized allocation rather than attempting it.
 */
int test_wc_PKCS7_DecodeEnvelopedData_forgedRecipientSetLen(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_PKCS7_STREAM)
    /* Crafted ContentInfo/EnvelopedData header. All lengths use the
     * 4-byte long form for clarity. The RecipientInfo SET length is
     * forged to 0x01000001 (16 MB + 1), which exceeds the default
     * WOLFSSL_PKCS7_MAX_STREAM_ALLOC cap and should be rejected before
     * any allocation succeeds. The body after the SET header is never
     * consumed because the decoder fails at the GrowStream() cap. */
    static const byte forged[] = {
        /* ContentInfo SEQUENCE, body length 0x01000021 */
        0x30, 0x84, 0x01, 0x00, 0x00, 0x21,
        /* OID 1.2.840.113549.1.7.3 (id-envelopedData) */
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
        0x01, 0x07, 0x03,
        /* [0] EXPLICIT content, body length 0x01000016 */
        0xA0, 0x84, 0x01, 0x00, 0x00, 0x16,
        /* EnvelopedData SEQUENCE, body length 0x01000010 */
        0x30, 0x84, 0x01, 0x00, 0x00, 0x10,
        /* version INTEGER 0 */
        0x02, 0x01, 0x00,
        /* Forged RecipientInfo SET header: length = 0x01000001 */
        0x31, 0x84, 0x01, 0x00, 0x00, 0x01,
        /* Padding so that header-parsing states can buffer their
         * required lookahead without returning WC_PKCS7_WANT_READ_E.
         * These bytes are never interpreted. */
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    };
    PKCS7* pkcs7 = NULL;
    byte   out[32];
    int    ret;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    ExpectIntEQ(wc_PKCS7_SetKey(pkcs7, (byte*)client_key_der_2048,
        sizeof_client_key_der_2048), 0);

    ret = wc_PKCS7_DecodeEnvelopedData(pkcs7, (byte*)forged,
        (word32)sizeof(forged), out, (word32)sizeof(out));
    /* Must NOT return WC_PKCS7_WANT_READ_E (which would imply the
     * oversized allocation succeeded and the decoder is waiting for
     * the around 16 MB of SET body). Must NOT return 0 / positive length.
     * Expected: BUFFER_E from the GrowStream cap. */
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(BUFFER_E));

    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeEnvelopedData_forgedRecipientSetLen() */

/*
 * Test with malformed input made from a valid EnvelopedData by changing the
 * keyEncryptionAlgorithm NULL parameters (05 00) into an empty OCTET STRING
 * (04 00).
 */
int test_wc_PKCS7_DecodeEnvelopedData_KTRI_emptyEncryptedKey(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_AES) && \
    defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) && \
    defined(USE_CERT_BUFFERS_2048)
    static const byte rsaEncOid[] = {
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
        0x01, 0x01, 0x01
    };
    PKCS7* pkcs7 = NULL;
    byte   data[] = "hello";
    byte   encrypted[FOURK_BUF];
    byte   decoded[FOURK_BUF];
    int    encryptedSz = 0;
    int    found = 0;
    int    i;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    if (pkcs7 != NULL) {
        pkcs7->content    = data;
        pkcs7->contentSz  = (word32)sizeof(data);
        pkcs7->contentOID = DATA;
        pkcs7->encryptOID = AES256CBCb;
    }
    ExpectIntGT(encryptedSz = wc_PKCS7_EncodeEnvelopedData(pkcs7,
        encrypted, (word32)sizeof(encrypted)), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* Turn the rsaEncryption NULL parameters into an empty OCTET STRING. */
    for (i = 0; i + (int)sizeof(rsaEncOid) + 2 <= encryptedSz; i++) {
        if (XMEMCMP(&encrypted[i], rsaEncOid, sizeof(rsaEncOid)) == 0) {
            int p = i + (int)sizeof(rsaEncOid);
            if (encrypted[p] == 0x05 && encrypted[p + 1] == 0x00) {
                encrypted[p] = 0x04;
                found = 1;
            }
            break;
        }
    }
    ExpectIntEQ(found, 1);

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    if (pkcs7 != NULL) {
        pkcs7->privateKey   = (byte*)client_key_der_2048;
        pkcs7->privateKeySz = sizeof_client_key_der_2048;
    }
    ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, encrypted,
        (word32)encryptedSz, decoded, (word32)sizeof(decoded)),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeEnvelopedData_KTRI_emptyEncryptedKey() */


#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_AES) && \
    defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256)
/* Read one definite-length ASN.1 header at in[*idx]. On success advances
 * *idx to the first content byte and returns the tag, content length, and
 * the offset/width of the length-VALUE bytes (so callers can grow an
 * enclosing length in place). Rejects indefinite length and out-of-bounds
 * encodings. Returns 0 on success, -1 otherwise. Self-contained on purpose:
 * the library's Get* parsers are WOLFSSL_LOCAL and may be hidden in a shared
 * library build. */
static int pkcs7_der_readHdr(const byte* in, word32 inSz, word32* idx,
        byte* tag, word32* contentLen, word32* lenValOff, word32* lenValWidth)
{
    word32 i = *idx;
    word32 l = 0;
    int nbytes;

    if (i + 2U > inSz) {
        return -1;
    }
    *tag = in[i++];

    if (in[i] < ASN_LONG_LENGTH) {
        /* short form: single length byte holds the value */
        *lenValOff = i;
        *lenValWidth = 1;
        l = in[i++];
    }
    else if (in[i] == ASN_INDEF_LENGTH) {
        /* indefinite length is not produced by the definite-DER encoder */
        return -1;
    }
    else {
        nbytes = (int)(in[i++] & 0x7F);
        if (nbytes < 1 || nbytes > 4 || i + (word32)nbytes > inSz) {
            return -1;
        }
        *lenValOff = i;
        *lenValWidth = (word32)nbytes;
        while (nbytes-- > 0) {
            l = (l << 8) | in[i++];
        }
    }

    if (l > inSz - i) {
        return -1;
    }
    *contentLen = l;
    *idx = i;
    return 0;
}

/* encryptedContent rewrite variants for pkcs7_wrapDefiniteOctet() */
#define PKCS7_WRAP_SINGLE_OS   0  /* A0 <len> 04 <len> <ct>          (valid) */
#define PKCS7_WRAP_TWO_OS      1  /* A0 <len> 04 .. <ct1> 04 .. <ct2>       */
#define PKCS7_WRAP_NON_OS      2  /* A0 <len> 30 <len> <ct> (inner not OS)  */
#define PKCS7_WRAP_OS_TRAILING 3  /* A0 <len> 04 <len> <ct> 05 00 (len > OS)*/

/* number of bytes needed to DER-encode the definite length v (full word32
 * range: short form, then 1..4-byte long form) */
static word32 pkcs7_derLenSize(word32 v)
{
    if (v < ASN_LONG_LENGTH) {
        return 1;
    }
    if (v < 0x100) {
        return 2;
    }
    if (v < 0x10000) {
        return 3;
    }
    if (v < 0x1000000) {
        return 4;
    }
    return 5;
}

/* write the definite length v into out; returns the number of bytes written */
static word32 pkcs7_derWriteLen(byte* out, word32 v)
{
    if (v < ASN_LONG_LENGTH) {
        out[0] = (byte)v;
        return 1;
    }
    if (v < 0x100) {
        out[0] = (byte)(ASN_LONG_LENGTH | 1);
        out[1] = (byte)v;
        return 2;
    }
    if (v < 0x10000) {
        out[0] = (byte)(ASN_LONG_LENGTH | 2);
        out[1] = (byte)(v >> 8);
        out[2] = (byte)(v & 0xFF);
        return 3;
    }
    if (v < 0x1000000) {
        out[0] = (byte)(ASN_LONG_LENGTH | 3);
        out[1] = (byte)(v >> 16);
        out[2] = (byte)(v >> 8);
        out[3] = (byte)(v & 0xFF);
        return 4;
    }
    out[0] = (byte)(ASN_LONG_LENGTH | 4);
    out[1] = (byte)(v >> 24);
    out[2] = (byte)(v >> 16);
    out[3] = (byte)(v >> 8);
    out[4] = (byte)(v & 0xFF);
    return 5;
}

/* Transcode a wolfSSL-encoded (definite-DER) EnvelopedData whose
 * encryptedContent is the primitive [0] IMPLICIT form (80 <len> <ct>) into a
 * constructed definite-length [0], per the requested variant:
 *   PKCS7_WRAP_SINGLE_OS: A0 <len> 04 <len> <ct>          the Go/crypto/pkcs7
 *                         form the decoder fix must accept (guard fires).
 *   PKCS7_WRAP_TWO_OS:    A0 <len> 04 <l1> <ct1> 04 <l2> <ct2>   fragmented;
 *                         the size-equality guard must decline so the decoder
 *                         joins both on the fragmented loop.
 *   PKCS7_WRAP_NON_OS:    A0 <len> 30 <len> <ct>          inner is not an
 *                         OCTET STRING; the innerTag guard must decline.
 * The four containers that enclose encryptedContent (ContentInfo SEQUENCE,
 * [0] EXPLICIT, EnvelopedData SEQUENCE, EncryptedContentInfo SEQUENCE) grow
 * by the header bytes added, so their length fields are bumped in place.
 * Returns 0 on success, -1 on any structural surprise. */
static int pkcs7_wrapDefiniteOctet(const byte* in, word32 inSz,
        byte* out, word32 outCap, word32* outSz, int variant)
{
    word32 enclLenOff[4];   /* length-value offset of each enclosing len   */
    word32 enclLenWidth[4]; /* width of each enclosing length value        */
    int    enclCnt = 0;
    word32 idx = 0;
    word32 ecTagOff = 0;    /* offset of encryptedContent [0] tag          */
    word32 ecHdrLen = 0;    /* tag + length bytes of encryptedContent      */
    word32 ecContentSz = 0; /* ciphertext length                           */
    word32 innerContentSz;  /* size of the [0] content (inner TLV bytes)   */
    word32 outerHdrSz;      /* size of the outer A0 header                 */
    word32 newEcSz;         /* size of the rewritten encryptedContent TLV  */
    word32 oldEcSz;         /* size of the original 80 <len> <ct> TLV      */
    word32 trailingSz;      /* bytes after encryptedContent (normally 0)   */
    word32 aSz = 0;         /* first OCTET STRING size (TWO_OS)            */
    word32 bSz = 0;         /* second OCTET STRING size (TWO_OS)           */
    byte   innerTag = 0;    /* inner element tag                           */
    word32 delta;           /* bytes added to the message                  */
    word32 o = 0;
    word32 lenValOff = 0;
    word32 lenValWidth = 0;
    byte   tag = 0;
    word32 len = 0;
    int    i;
    int    k;

    /* ContentInfo SEQUENCE (encloses encryptedContent) */
    if (pkcs7_der_readHdr(in, inSz, &idx, &tag, &len, &lenValOff,
            &lenValWidth) != 0 || tag != (ASN_SEQUENCE | ASN_CONSTRUCTED)) {
        return -1;
    }
    enclLenOff[enclCnt] = lenValOff;
    enclLenWidth[enclCnt++] = lenValWidth;

    /* contentType OID (sibling, skip content) */
    if (pkcs7_der_readHdr(in, inSz, &idx, &tag, &len, &lenValOff,
            &lenValWidth) != 0 || tag != ASN_OBJECT_ID) {
        return -1;
    }
    idx += len;

    /* content [0] EXPLICIT (encloses encryptedContent) */
    if (pkcs7_der_readHdr(in, inSz, &idx, &tag, &len, &lenValOff,
            &lenValWidth) != 0 ||
            tag != (ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 0)) {
        return -1;
    }
    enclLenOff[enclCnt] = lenValOff;
    enclLenWidth[enclCnt++] = lenValWidth;

    /* EnvelopedData SEQUENCE (encloses encryptedContent) */
    if (pkcs7_der_readHdr(in, inSz, &idx, &tag, &len, &lenValOff,
            &lenValWidth) != 0 || tag != (ASN_SEQUENCE | ASN_CONSTRUCTED)) {
        return -1;
    }
    enclLenOff[enclCnt] = lenValOff;
    enclLenWidth[enclCnt++] = lenValWidth;

    /* version INTEGER (skip) */
    if (pkcs7_der_readHdr(in, inSz, &idx, &tag, &len, &lenValOff,
            &lenValWidth) != 0 || tag != ASN_INTEGER) {
        return -1;
    }
    idx += len;

    /* RecipientInfos SET (skip whole) */
    if (pkcs7_der_readHdr(in, inSz, &idx, &tag, &len, &lenValOff,
            &lenValWidth) != 0 || tag != (ASN_SET | ASN_CONSTRUCTED)) {
        return -1;
    }
    idx += len;

    /* EncryptedContentInfo SEQUENCE (encloses encryptedContent) */
    if (pkcs7_der_readHdr(in, inSz, &idx, &tag, &len, &lenValOff,
            &lenValWidth) != 0 || tag != (ASN_SEQUENCE | ASN_CONSTRUCTED)) {
        return -1;
    }
    enclLenOff[enclCnt] = lenValOff;
    enclLenWidth[enclCnt++] = lenValWidth;

    /* contentType OID (skip) */
    if (pkcs7_der_readHdr(in, inSz, &idx, &tag, &len, &lenValOff,
            &lenValWidth) != 0 || tag != ASN_OBJECT_ID) {
        return -1;
    }
    idx += len;

    /* contentEncryptionAlgorithm SEQUENCE (skip whole) */
    if (pkcs7_der_readHdr(in, inSz, &idx, &tag, &len, &lenValOff,
            &lenValWidth) != 0 || tag != (ASN_SEQUENCE | ASN_CONSTRUCTED)) {
        return -1;
    }
    idx += len;

    /* encryptedContent [0] IMPLICIT primitive OCTET STRING (80 <len> <ct>) */
    ecTagOff = idx;
    if (pkcs7_der_readHdr(in, inSz, &idx, &tag, &ecContentSz, &lenValOff,
            &lenValWidth) != 0 || tag != (ASN_CONTEXT_SPECIFIC | 0)) {
        return -1;
    }
    ecHdrLen = idx - ecTagOff;

    /* Size the replacement [0] content for the requested variant. The single
     * inner variants reuse the original length bytes, so their inner header
     * matches the original primitive header (only the tag differs). */
    if (variant == PKCS7_WRAP_TWO_OS) {
        aSz = ecContentSz / 2;
        bSz = ecContentSz - aSz;
        if (aSz == 0) {
            return -1;          /* need at least 2 bytes to split */
        }
        innerContentSz = (1 + pkcs7_derLenSize(aSz) + aSz) +
                         (1 + pkcs7_derLenSize(bSz) + bSz);
    }
    else if (variant == PKCS7_WRAP_OS_TRAILING) {
        /* full OCTET STRING plus a 2-byte non-EOC filler, so the [0] length
         * is larger than the inner TLV (exercises the size-equality guard) */
        innerContentSz = ecHdrLen + ecContentSz + 2;
    }
    else {
        innerContentSz = ecHdrLen + ecContentSz;
    }
    outerHdrSz = 1 + pkcs7_derLenSize(innerContentSz);
    newEcSz = outerHdrSz + innerContentSz;
    oldEcSz = ecHdrLen + ecContentSz;
    delta = newEcSz - oldEcSz;
    trailingSz = inSz - (ecTagOff + oldEcSz);

    if ((word32)(ecTagOff + newEcSz + trailingSz) > outCap) {
        return -1;
    }

    /* copy everything up to the encryptedContent tag unchanged */
    XMEMCPY(out, in, ecTagOff);
    o = ecTagOff;

    /* write outer constructed [0] header: A0 <len(innerContentSz)> */
    out[o++] = (byte)(ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 0);
    o += pkcs7_derWriteLen(out + o, innerContentSz);

    if (variant == PKCS7_WRAP_TWO_OS) {
        /* first OCTET STRING: ct[0 .. aSz) */
        out[o++] = ASN_OCTET_STRING;
        o += pkcs7_derWriteLen(out + o, aSz);
        XMEMCPY(out + o, in + ecTagOff + ecHdrLen, aSz);
        o += aSz;
        /* second OCTET STRING: ct[aSz .. ecContentSz) */
        out[o++] = ASN_OCTET_STRING;
        o += pkcs7_derWriteLen(out + o, bSz);
        XMEMCPY(out + o, in + ecTagOff + ecHdrLen + aSz, bSz);
        o += bSz;
    }
    else {
        /* single inner element, reusing the original length bytes */
        if (variant == PKCS7_WRAP_NON_OS) {
            innerTag = (byte)(ASN_SEQUENCE | ASN_CONSTRUCTED);
        }
        else {
            innerTag = ASN_OCTET_STRING;
        }
        out[o++] = innerTag;
        XMEMCPY(out + o, in + ecTagOff + 1, ecHdrLen - 1);
        o += ecHdrLen - 1;
        XMEMCPY(out + o, in + ecTagOff + ecHdrLen, ecContentSz);
        o += ecContentSz;
        if (variant == PKCS7_WRAP_OS_TRAILING) {
            /* trailing ASN.1 NULL: a non-EOC, non-OCTET-STRING filler that
             * makes the outer [0] longer than the single inner OCTET STRING */
            out[o++] = 0x05;
            out[o++] = 0x00;
        }
    }

    /* copy any bytes after the original encryptedContent (normally none) */
    if (trailingSz > 0) {
        XMEMCPY(out + o, in + ecTagOff + oldEcSz, trailingSz);
        o += trailingSz;
    }

    *outSz = o;

    /* Grow the enclosing length fields (all within the copied prefix) in
     * place, keeping each field's original width. This assumes every
     * enclosing length has headroom to absorb "delta" without widening -
     * which holds here because the RSA-2048 RecipientInfo makes the outer
     * three lengths multi-byte and the small "delta" (a few bytes) never
     * pushes the one short-form field (EncryptedContentInfo) past 0x7F. If a
     * future encoder emitted a length sitting exactly at a width boundary,
     * the widen-needed guards below return -1 and the caller's ExpectIntEQ(.,
     * 0) fails loudly rather than producing a corrupt message. */
    for (i = 0; i < enclCnt; i++) {
        word32 v = 0;
        word32 off = enclLenOff[i];
        word32 w = enclLenWidth[i];

        for (k = 0; k < (int)w; k++) {
            v = (v << 8) | out[off + (word32)k];
        }
        v += delta;
        /* a short-form value must stay below the long-form threshold, or the
         * decoder would read it as a length-of-length indicator */
        if (w == 1 && v >= ASN_LONG_LENGTH) {
            return -1;
        }
        if (w < 4 && (v >> (w * 8)) != 0) {
            return -1;          /* would need a wider length field */
        }
        for (k = (int)w - 1; k >= 0; k--) {
            out[off + (word32)k] = (byte)(v & 0xFF);
            v >>= 8;
        }
    }

    return 0;
}

/* Fresh decode of a (transcoded) EnvelopedData with the 2048 client key.
 * Returns the wc_PKCS7_DecodeEnvelopedData result (or an init error). */
static int pkcs7_decodeWrapped(const byte* msg, word32 msgSz,
        byte* out, word32 outSz)
{
    PKCS7* pkcs7;
    int    ret;

    pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId);
    if (pkcs7 == NULL) {
        return MEMORY_E;
    }
    ret = wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048);
    if (ret == 0) {
        ret = wc_PKCS7_SetKey(pkcs7, (byte*)client_key_der_2048,
            sizeof_client_key_der_2048);
    }
    if (ret == 0) {
        ret = wc_PKCS7_DecodeEnvelopedData(pkcs7, (byte*)msg, msgSz,
            out, outSz);
    }
    wc_PKCS7_Free(pkcs7);
    return ret;
}
#endif /* HAVE_PKCS7 && !NO_RSA && !NO_AES && HAVE_AES_CBC && WOLFSSL_AES_256 */

/*
 * Regression test: a CMS/SCEP EnvelopedData whose encryptedContent is a
 * definite-length constructed [0]. wolfSSL's own encoder never produces this
 * form, so the message is transcoded from a normal encode. Variants:
 *
 *  - Positive (single OCTET STRING, A0 82 .. 04 82 .. <ct>): the form emitted
 *    by Go's crypto/pkcs7 (e.g. micromdm/scep). Before the fix the decoder
 *    entered the BER-fragmented loop looking for an indefinite EOC that never
 *    comes and returned WC_PKCS7_WANT_READ_E (streaming) instead of
 *    decrypting. It must now decrypt and round-trip.
 *  - Positive (two OCTET STRINGs): the size-equality guard must decline so the
 *    decoder is not tricked onto the single-shot path; the fragments are joined
 *    up to the end of the [0].
 *  - Negative (second OCTET STRING longer than what is left of the [0]): must
 *    fail rather than read on past the end of the [0].
 *  - Negative ([0] longer than the inner OCTET STRING): the size-equality
 *    guard must decline; without it the decoder would accept a message with
 *    trailing junk after the ciphertext.
 *  - Negative (non-OCTET-STRING inner): the innerTag guard must decline; the
 *    fragmented loop then rejects the unexpected tag.
 *
 * The negative cases keep the unwrap detection honest: they cover the
 * guard conditions that stop it from misfiring on non-Go [0] shapes.
 */
int test_wc_PKCS7_DecodeEnvelopedData_constructedDefiniteOctet(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_AES) && \
    defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256)
    PKCS7* pkcs7 = NULL;
    byte   enveloped[FOURK_BUF];
    byte   wrapped[FOURK_BUF];
    byte   decoded[FOURK_BUF];
    byte   data[] = "definite [0] octet string enveloped data test";
    int    envelopedSz = 0;
    int    decodedSz = 0;
    word32 wrappedSz = 0;

    /* encode a normal (primitive [0] encryptedContent) EnvelopedData once */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    if (pkcs7 != NULL) {
        pkcs7->content    = data;
        pkcs7->contentSz  = (word32)sizeof(data);
        pkcs7->contentOID = DATA;
        pkcs7->encryptOID = AES256CBCb;
    }
    ExpectIntGT(envelopedSz = wc_PKCS7_EncodeEnvelopedData(pkcs7, enveloped,
        (word32)sizeof(enveloped)), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* positive: single definite OCTET STRING must decrypt and round-trip */
    ExpectIntEQ(pkcs7_wrapDefiniteOctet(enveloped, (word32)envelopedSz,
        wrapped, (word32)sizeof(wrapped), &wrappedSz, PKCS7_WRAP_SINGLE_OS), 0);
    /* the wrapper adds at least the outer A0 header */
    ExpectIntGT((int)wrappedSz, envelopedSz);
    ExpectIntGT(decodedSz = pkcs7_decodeWrapped(wrapped, wrappedSz, decoded,
        (word32)sizeof(decoded)), 0);
    ExpectIntEQ(decodedSz, (int)sizeof(data));
    ExpectIntEQ(XMEMCMP(decoded, data, sizeof(data)), 0);

    /* positive: two OCTET STRINGs are joined, the [0] length ends them */
    ExpectIntEQ(pkcs7_wrapDefiniteOctet(enveloped, (word32)envelopedSz,
        wrapped, (word32)sizeof(wrapped), &wrappedSz, PKCS7_WRAP_TWO_OS), 0);
    XMEMSET(decoded, 0, sizeof(decoded));
    ExpectIntEQ(pkcs7_decodeWrapped(wrapped, wrappedSz, decoded,
        (word32)sizeof(decoded)), (int)sizeof(data));
    ExpectIntEQ(XMEMCMP(decoded, data, sizeof(data)), 0);

    /* negative: the second OCTET STRING, of half the 48 byte ciphertext, runs
     * past the end of the [0] */
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wrapped[wrappedSz - 25], 24);
        wrapped[wrappedSz - 25] = 25;
    }
    ExpectIntEQ(pkcs7_decodeWrapped(wrapped, wrappedSz, decoded,
        (word32)sizeof(decoded)), WC_NO_ERR_TRACE(ASN_PARSE_E));

    /* negative: [0] length exceeds the inner OCTET STRING -> the size-equality
     * guard must decline rather than unwrap and ignore the trailing bytes */
    ExpectIntEQ(pkcs7_wrapDefiniteOctet(enveloped, (word32)envelopedSz,
        wrapped, (word32)sizeof(wrapped), &wrappedSz, PKCS7_WRAP_OS_TRAILING),
        0);
    ExpectIntLT(pkcs7_decodeWrapped(wrapped, wrappedSz, decoded,
        (word32)sizeof(decoded)), 0);

    /* negative: inner element is not an OCTET STRING -> innerTag guard must
     * decline, and the fragmented loop rejects the unexpected tag */
    ExpectIntEQ(pkcs7_wrapDefiniteOctet(enveloped, (word32)envelopedSz,
        wrapped, (word32)sizeof(wrapped), &wrappedSz, PKCS7_WRAP_NON_OS), 0);
    ExpectIntLT(pkcs7_decodeWrapped(wrapped, wrappedSz, decoded,
        (word32)sizeof(decoded)), 0);

    (void)pkcs7;
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeEnvelopedData_constructedDefiniteOctet() */


/* RFC 5652 6.1 sets the EnvelopedData version from every RecipientInfo in the
 * set, so a KTRI reader must open a message that also carries a PWRI. */
int test_wc_PKCS7_DecodeEnvelopedData_version(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_AES) && \
    defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) && \
    !defined(NO_PWDBASED) && !defined(NO_SHA)
    PKCS7* pkcs7 = NULL;
    byte   enveloped[FOURK_BUF];
    byte   decoded[FOURK_BUF];
    byte   data[] = "EnvelopedData version test";
#ifndef HAVE_FIPS
    byte   password[] = "password";
#else
    byte   password[] = "passwordFIPS_MODE";
#endif
    byte   salt[] = { 0x12, 0x34, 0x56, 0x78, 0x78, 0x56, 0x34, 0x12 };
    int    envelopedSz = 0;
    word32 idx = 0;
    word32 len = 0;
    word32 lenValOff = 0;
    word32 lenValWidth = 0;
    byte   tag = 0;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    if (pkcs7 != NULL) {
        pkcs7->content    = data;
        pkcs7->contentSz  = (word32)sizeof(data);
        pkcs7->contentOID = DATA;
        pkcs7->encryptOID = AES256CBCb;
    }
    ExpectIntGT(wc_PKCS7_AddRecipient_KTRI(pkcs7, client_cert_der_2048,
        sizeof_client_cert_der_2048, 0), 0);
    ExpectIntGT(wc_PKCS7_AddRecipient_PWRI(pkcs7, password,
        (word32)XSTRLEN((char*)password), salt, (word32)sizeof(salt),
        PBKDF2_OID, WC_SHA, 5, AES256CBCb, 0), 0);
    ExpectIntGT(envelopedSz = wc_PKCS7_EncodeEnvelopedData(pkcs7, enveloped,
        (word32)sizeof(enveloped)), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* ContentInfo, contentType, [0], EnvelopedData, then the version */
    ExpectIntEQ(pkcs7_der_readHdr(enveloped, (word32)envelopedSz, &idx, &tag,
        &len, &lenValOff, &lenValWidth), 0);
    ExpectIntEQ(pkcs7_der_readHdr(enveloped, (word32)envelopedSz, &idx, &tag,
        &len, &lenValOff, &lenValWidth), 0);
    idx += len;
    ExpectIntEQ(pkcs7_der_readHdr(enveloped, (word32)envelopedSz, &idx, &tag,
        &len, &lenValOff, &lenValWidth), 0);
    ExpectIntEQ(pkcs7_der_readHdr(enveloped, (word32)envelopedSz, &idx, &tag,
        &len, &lenValOff, &lenValWidth), 0);
    ExpectIntEQ(pkcs7_der_readHdr(enveloped, (word32)envelopedSz, &idx, &tag,
        &len, &lenValOff, &lenValWidth), 0);
    ExpectIntEQ(tag, ASN_INTEGER);
    ExpectIntEQ(len, 1);
    ExpectIntEQ(enveloped[idx], 3);

    ExpectIntEQ(pkcs7_decodeWrapped(enveloped, (word32)envelopedSz, decoded,
        (word32)sizeof(decoded)), (int)sizeof(data));
    ExpectIntEQ(XMEMCMP(decoded, data, sizeof(data)), 0);

    if (EXPECT_SUCCESS()) {
        enveloped[idx] = 4;
    }
    ExpectIntEQ(pkcs7_decodeWrapped(enveloped, (word32)envelopedSz, decoded,
        (word32)sizeof(decoded)), (int)sizeof(data));

    /* 1 is not a CMSVersion EnvelopedData can carry */
    if (EXPECT_SUCCESS()) {
        enveloped[idx] = 1;
    }
    ExpectIntEQ(pkcs7_decodeWrapped(enveloped, (word32)envelopedSz, decoded,
        (word32)sizeof(decoded)), WC_NO_ERR_TRACE(ASN_VERSION_E));
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeEnvelopedData_version() */

/* The PWRI CEK length byte decrypts under the IV carried in the message, so
 * flipping the first IV byte shortens the CEK. A short CEK must not be padded
 * with zeros up to the content cipher's key size. */
int test_wc_PKCS7_DecodeEnvelopedData_pwriShortCek(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_AES) && defined(HAVE_AES_CBC) && \
    defined(WOLFSSL_AES_256) && !defined(NO_PWDBASED) && !defined(NO_SHA)
    /* id-alg-PWRI-KEK, then aes256-CBC with its IV OCTET STRING header */
    static const byte kekOid[] = {
        0x06, 0x0B, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10,
        0x03, 0x09
    };
    static const byte cbcIv[] = {
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A,
        0x04, 0x10
    };
    PKCS7* pkcs7 = NULL;
    byte   out[FOURK_BUF];
    byte   decoded[FOURK_BUF];
    byte   data[] = "PWRI short CEK test";
#ifndef HAVE_FIPS
    byte   password[] = "password";
#else
    byte   password[] = "passwordFIPS_MODE";
#endif
    byte   salt[] = { 0x12, 0x34, 0x56, 0x78, 0x78, 0x56, 0x34, 0x12 };
    int    outSz = 0;
    int    i;
    int    j;
    int    k;
    word32 idx;
    word32 ivIdx;

    /* i == 0: EnvelopedData, i == 1: AuthEnvelopedData */
    for (i = 0; i < 2; i++) {
    #ifndef HAVE_AESGCM
        if (i == 1)
            continue;
    #endif
        /* j == 0: CEK cut to 16 bytes, j == 1: CEK cut to 0 bytes */
        for (j = 0; j < 2; j++) {
            if (EXPECT_FAIL())
                break;

            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            if (pkcs7 != NULL) {
                pkcs7->content    = data;
                pkcs7->contentSz  = (word32)sizeof(data);
                pkcs7->contentOID = DATA;
            #ifdef HAVE_AESGCM
                pkcs7->encryptOID = (i == 1) ? AES256GCMb : AES256CBCb;
            #else
                pkcs7->encryptOID = AES256CBCb;
            #endif
                /* zero past the cut, so the short CEK still decrypts */
                pkcs7->cek = (byte*)XMALLOC(32, HEAP_HINT, DYNAMIC_TYPE_PKCS7);
                ExpectNotNull(pkcs7->cek);
                if (pkcs7->cek != NULL) {
                    XMEMSET(pkcs7->cek, 0, 32);
                    if (j == 0) {
                        XMEMSET(pkcs7->cek, 0xA5, 16);
                    }
                    pkcs7->cekSz = 32;
                }
            }
            ExpectIntGT(wc_PKCS7_AddRecipient_PWRI(pkcs7, password,
                (word32)XSTRLEN((char*)password), salt, (word32)sizeof(salt),
                PBKDF2_OID, WC_SHA, 5, AES256CBCb, 0), 0);
        #ifdef HAVE_AESGCM
            if (i == 1) {
                ExpectIntGT(outSz = wc_PKCS7_EncodeAuthEnvelopedData(pkcs7,
                    out, (word32)sizeof(out)), 0);
            }
            else
        #endif
            {
                ExpectIntGT(outSz = wc_PKCS7_EncodeEnvelopedData(pkcs7, out,
                    (word32)sizeof(out)), 0);
            }
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;

            ivIdx = 0;
            for (idx = 0; (ivIdx == 0) && (outSz > 0) &&
                    (idx + sizeof(kekOid) < (word32)outSz); idx++) {
                if (XMEMCMP(out + idx, kekOid, sizeof(kekOid)) != 0) {
                    continue;
                }
                for (; idx + sizeof(cbcIv) < (word32)outSz; idx++) {
                    if (XMEMCMP(out + idx, cbcIv, sizeof(cbcIv)) == 0) {
                        ivIdx = idx + (word32)sizeof(cbcIv);
                        break;
                    }
                }
            }
            ExpectIntGT(ivIdx, 0);

            /* k == 0: as encoded, k == 1: CEK length byte flipped from 32 */
            for (k = 0; k < 2; k++) {
                int decSz = 0;

                if (EXPECT_FAIL())
                    break;
                if (k == 1) {
                    out[ivIdx] ^= (byte)(32 ^ ((j == 0) ? 16 : 0));
                }
                ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
                ExpectIntEQ(wc_PKCS7_SetPassword(pkcs7, password,
                    (word32)XSTRLEN((char*)password)), 0);
            #ifdef HAVE_AESGCM
                if (i == 1) {
                    decSz = wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, out,
                        (word32)outSz, decoded, (word32)sizeof(decoded));
                }
                else
            #endif
                {
                    decSz = wc_PKCS7_DecodeEnvelopedData(pkcs7, out,
                        (word32)outSz, decoded, (word32)sizeof(decoded));
                }
                if (k == 0) {
                    ExpectIntEQ(decSz, (int)sizeof(data));
                }
                else {
                    ExpectIntLT(decSz, 0);
                }
                wc_PKCS7_Free(pkcs7);
                pkcs7 = NULL;
            }
        }
    }
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeEnvelopedData_pwriShortCek() */


#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_AES) && \
    defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256)
/* Re-encode (Auth)EnvelopedData as openssl -stream does: indefinite lengths,
 * encryptedContent in fragSz-byte pieces less trim bytes. def gives the
 * encryptedContent [0] a definite length instead. 0 on success */
static int pkcs7_berFragmentEx(const byte* in, word32 inSz, byte* out,
        word32 outCap, word32* outSz, word32 fragSz, word32 trim, int def)
{
    word32 idx = 0;
    word32 o = 0;
    word32 len = 0;
    word32 lenValOff = 0;
    word32 lenValWidth = 0;
    word32 oidStart, oidEnd, headEnd, eciStart, algEnd, envEnd, ctStart, ctSz;
    word32 n;
    byte   tag = 0;

    if (fragSz == 0 ||
            pkcs7_der_readHdr(in, inSz, &idx, &tag, &len, &lenValOff,
                &lenValWidth) != 0 || tag != (ASN_SEQUENCE | ASN_CONSTRUCTED)) {
        return -1;
    }
    oidStart = idx;
    if (pkcs7_der_readHdr(in, inSz, &idx, &tag, &len, &lenValOff,
            &lenValWidth) != 0 || tag != ASN_OBJECT_ID) {
        return -1;
    }
    idx += len;
    oidEnd = idx;
    if (pkcs7_der_readHdr(in, inSz, &idx, &tag, &len, &lenValOff,
            &lenValWidth) != 0 ||
            pkcs7_der_readHdr(in, inSz, &idx, &tag, &len, &lenValOff,
            &lenValWidth) != 0) {
        return -1;
    }
    envEnd = idx + len;
    headEnd = idx;
    /* version and RecipientInfos */
    if (pkcs7_der_readHdr(in, inSz, &idx, &tag, &len, &lenValOff,
            &lenValWidth) != 0) {
        return -1;
    }
    idx += len;
    if (pkcs7_der_readHdr(in, inSz, &idx, &tag, &len, &lenValOff,
            &lenValWidth) != 0) {
        return -1;
    }
    idx += len;
    /* EncryptedContentInfo: contentType and contentEncryptionAlgorithm */
    eciStart = idx;
    if (pkcs7_der_readHdr(in, inSz, &idx, &tag, &len, &lenValOff,
            &lenValWidth) != 0 || tag != (ASN_SEQUENCE | ASN_CONSTRUCTED)) {
        return -1;
    }
    algEnd = idx;
    if (pkcs7_der_readHdr(in, inSz, &algEnd, &tag, &len, &lenValOff,
            &lenValWidth) != 0) {
        return -1;
    }
    algEnd += len;
    if (pkcs7_der_readHdr(in, inSz, &algEnd, &tag, &len, &lenValOff,
            &lenValWidth) != 0) {
        return -1;
    }
    algEnd += len;
    ctStart = algEnd;
    if (pkcs7_der_readHdr(in, inSz, &ctStart, &tag, &ctSz, &lenValOff,
            &lenValWidth) != 0 || tag != (ASN_CONTEXT_SPECIFIC | 0) ||
            trim > ctSz || envEnd > inSz) {
        return -1;
    }
    if (inSz + 32 + (ctSz / fragSz + 1) * 6 > outCap) {
        return -1;
    }

    out[o++] = ASN_SEQUENCE | ASN_CONSTRUCTED;
    out[o++] = ASN_INDEF_LENGTH;
    XMEMCPY(out + o, in + oidStart, oidEnd - oidStart);
    o += oidEnd - oidStart;
    out[o++] = ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 0;
    out[o++] = ASN_INDEF_LENGTH;
    out[o++] = ASN_SEQUENCE | ASN_CONSTRUCTED;
    out[o++] = ASN_INDEF_LENGTH;
    XMEMCPY(out + o, in + headEnd, eciStart - headEnd);
    o += eciStart - headEnd;
    out[o++] = ASN_SEQUENCE | ASN_CONSTRUCTED;
    out[o++] = ASN_INDEF_LENGTH;
    XMEMCPY(out + o, in + idx, algEnd - idx);
    o += algEnd - idx;
    out[o++] = ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 0;
    if (def) {
        len = 0;
        for (idx = 0; idx < ctSz - trim; idx += n) {
            n = ctSz - trim - idx;
            if (n > fragSz) {
                n = fragSz;
            }
            len += 1 + pkcs7_derLenSize(n) + n;
        }
        o += pkcs7_derWriteLen(out + o, len);
    }
    else {
        out[o++] = ASN_INDEF_LENGTH;
    }
    for (idx = 0; idx < ctSz - trim; idx += n) {
        n = ctSz - trim - idx;
        if (n > fragSz) {
            n = fragSz;
        }
        out[o++] = ASN_OCTET_STRING;
        o += pkcs7_derWriteLen(out + o, n);
        XMEMCPY(out + o, in + ctStart + idx, n);
        o += n;
    }
    XMEMSET(out + o, 0, 4);
    o += def ? 2 : 4;
    /* authAttrs, mac and unauthAttrs of an AuthEnvelopedData */
    idx = ctStart + ctSz;
    XMEMCPY(out + o, in + idx, envEnd - idx);
    o += envEnd - idx;
    XMEMSET(out + o, 0, 6);
    o += 6;

    *outSz = o;
    return 0;
}

static int pkcs7_berFragment(const byte* in, word32 inSz, byte* out,
        word32 outCap, word32* outSz, word32 fragSz, word32 trim)
{
    return pkcs7_berFragmentEx(in, inSz, out, outCap, outSz, fragSz, trim, 0);
}

#ifdef ASN_BER_TO_DER
/* Feed msg to a fresh decoder chunk bytes at a time, reporting in fed how
 * much went in. With cbCtx the plaintext goes to the stream callback. */
static int pkcs7_decodeFeed(const byte* msg, word32 msgSz, word32 chunk,
        int auth, byte* out, word32 outSz, void* cbCtx, word32* fed)
{
    PKCS7* pkcs7;
    word32 off = 0;
    word32 n;
    int    ret;

    pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId);
    if (pkcs7 == NULL) {
        return MEMORY_E;
    }
    ret = wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048);
    if (ret == 0) {
        ret = wc_PKCS7_SetKey(pkcs7, (byte*)client_key_der_2048,
            sizeof_client_key_der_2048);
    }
#ifndef NO_PKCS7_STREAM
    if (ret == 0 && cbCtx != NULL) {
        ret = wc_PKCS7_SetStreamMode(pkcs7, 1, NULL,
            test_wc_PKCS7_DecodeEnvelopedData_stream_decrypt_cb, cbCtx);
        out = NULL;
        outSz = 0;
    }
#else
    (void)cbCtx;
#endif
    if (ret == 0) {
        ret = WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);
    }
    while (off < msgSz && ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E)) {
        n = (msgSz - off < chunk) ? msgSz - off : chunk;
        if (auth) {
            ret = wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, (byte*)msg + off, n,
                out, outSz);
        }
        else {
            ret = wc_PKCS7_DecodeEnvelopedData(pkcs7, (byte*)msg + off, n,
                out, outSz);
        }
        off += n;
    }
    wc_PKCS7_Free(pkcs7);
    if (fed != NULL) {
        *fed = off;
    }
    return ret;
}

static int pkcs7_decodeChunked(const byte* msg, word32 msgSz, word32 chunk,
        int auth, byte* out, word32 outSz, void* cbCtx)
{
    return pkcs7_decodeFeed(msg, msgSz, chunk, auth, out, outSz, cbCtx, NULL);
}

#endif /* ASN_BER_TO_DER */
#endif /* HAVE_PKCS7 && !NO_RSA && !NO_AES && HAVE_AES_CBC && WOLFSSL_AES_256 */

/* Indefinite-length EnvelopedData whose encryptedContent is split into several
 * OCTET STRINGs, of sizes that need not be whole cipher blocks. */
int test_wc_PKCS7_DecodeEnvelopedData_fragmented(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_AES) && \
    defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256)
    PKCS7* pkcs7 = NULL;
    byte   enveloped[FOURK_BUF];
    byte   ber[FOURK_BUF];
    byte   decoded[FOURK_BUF];
    byte   data[200];
    word32 fragSz[] = { 16, 7, 1, 33, 4096 };
    int    envelopedSz = 0;
    word32 berSz = 0;
    size_t i;
#if !defined(NO_PKCS7_STREAM) && defined(ASN_BER_TO_DER)
    word32 chunkSz[] = { 1, 13 };
    size_t j;
    WOLFSSL_BUFFER_INFO cbOut;
    encodeSignedDataStream strm;
    word32 fed = 0;
#endif

    for (i = 0; i < sizeof(data); i++) {
        data[i] = (byte)i;
    }
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    if (pkcs7 != NULL) {
        pkcs7->content    = data;
        pkcs7->contentSz  = (word32)sizeof(data);
        pkcs7->contentOID = DATA;
        pkcs7->encryptOID = AES256CBCb;
    }
    ExpectIntGT(envelopedSz = wc_PKCS7_EncodeEnvelopedData(pkcs7, enveloped,
        (word32)sizeof(enveloped)), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    for (i = 0; i < sizeof(fragSz) / sizeof(fragSz[0]); i++) {
        ExpectIntEQ(pkcs7_berFragment(enveloped, (word32)envelopedSz, ber,
            (word32)sizeof(ber), &berSz, fragSz[i], 0), 0);
    #ifndef ASN_BER_TO_DER
        ExpectIntEQ(pkcs7_decodeWrapped(ber, berSz, decoded,
            (word32)sizeof(decoded)), WC_NO_ERR_TRACE(BER_INDEF_E));
    #else
        /* stale bytes in the caller's buffer must not pass for plaintext */
        XMEMSET(decoded, 0xAA, sizeof(decoded));
        ExpectIntEQ(pkcs7_decodeChunked(ber, berSz, berSz, 0, decoded,
            (word32)sizeof(decoded), NULL), (int)sizeof(data));
        ExpectIntEQ(XMEMCMP(decoded, data, sizeof(data)), 0);

        ExpectIntEQ(pkcs7_decodeWrapped(ber, berSz, decoded,
            (word32)sizeof(data) - 1), WC_NO_ERR_TRACE(BUFFER_E));

    #ifndef NO_PKCS7_STREAM
        for (j = 0; j < sizeof(chunkSz) / sizeof(chunkSz[0]); j++) {
            XMEMSET(decoded, 0xAA, sizeof(decoded));
            ExpectIntEQ(pkcs7_decodeChunked(ber, berSz, chunkSz[j], 0,
                decoded, (word32)sizeof(decoded), NULL), (int)sizeof(data));
            ExpectIntEQ(XMEMCMP(decoded, data, sizeof(data)), 0);

            cbOut.buffer = decoded;
            cbOut.length = 0;
            ExpectIntEQ(pkcs7_decodeChunked(ber, berSz, chunkSz[j], 0, NULL,
                0, &cbOut), (int)sizeof(data));
            ExpectIntEQ(cbOut.length, (word32)sizeof(data));
            ExpectIntEQ(XMEMCMP(decoded, data, sizeof(data)), 0);
        }
        /* first call ends right after the last fragment, before its EOC */
        XMEMSET(decoded, 0xAA, sizeof(decoded));
        ExpectIntEQ(pkcs7_decodeChunked(ber, berSz, berSz - 10, 0, decoded,
            (word32)sizeof(decoded), NULL), (int)sizeof(data));
        ExpectIntEQ(XMEMCMP(decoded, data, sizeof(data)), 0);
    #endif
    #endif /* ASN_BER_TO_DER */
    }

#if defined(ASN_BER_TO_DER) && !defined(NO_PKCS7_STREAM)
    /* a callback may return a byte count, but one that fails part way must
     * fail the decode */
    ExpectIntEQ(pkcs7_berFragment(enveloped, (word32)envelopedSz, ber,
        (word32)sizeof(ber), &berSz, 16, 0), 0);
    for (i = 0; i < 2; i++) {
        XMEMSET(&strm, 0, sizeof(strm));
        strm.outRetSz  = 1;
        strm.outFailAt = (i == 0) ? 0 : 2;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048), 0);
        ExpectIntEQ(wc_PKCS7_SetKey(pkcs7, (byte*)client_key_der_2048,
            sizeof_client_key_der_2048), 0);
        ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL, StreamOutputCB,
            &strm), 0);
        ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, ber, berSz, NULL, 0),
            (i == 0) ? (int)sizeof(data) : WC_NO_ERR_TRACE(BUFFER_E));
        if (i == 0) {
            ExpectIntEQ(strm.outSz, sizeof(data));
            ExpectBufEQ(strm.out, data, sizeof(data));
        }
        else {
            ExpectIntEQ(strm.outCalls, 2);
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* too small an output stops the decode once the content outgrows it */
    ExpectIntEQ(pkcs7_decodeFeed(ber, berSz, 13, 0, decoded, 16, NULL, &fed),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntLT(fed, berSz - 64);

#ifndef NO_PKCS7_ENCRYPTED_DATA
    /* paused between fragments with the cipher keyed and plaintext held, a
     * failed EncryptedData decode leaves it alone. The second time it is freed
     * without being completed */
    for (i = 0; i < 2; i++) {
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048), 0);
        ExpectIntEQ(wc_PKCS7_SetKey(pkcs7, (byte*)client_key_der_2048,
            sizeof_client_key_der_2048), 0);
        if (pkcs7 != NULL) {
            pkcs7->encryptionKey   = data;
            pkcs7->encryptionKeySz = AES_256_KEY_SIZE;
        }
        for (fed = 0; EXPECT_SUCCESS() && fed < berSz &&
                pkcs7->cachedEncryptedContentSz == 0; fed++) {
            ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, ber + fed, 1,
                decoded, (word32)sizeof(decoded)),
                WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
        }
        ExpectIntLT(fed, berSz);
        ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, ber, berSz, decoded,
            (word32)sizeof(decoded)), WC_NO_ERR_TRACE(BAD_STATE_E));
        if (i == 0) {
            ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, ber + fed,
                berSz - fed, decoded, (word32)sizeof(decoded)),
                (int)sizeof(data));
            ExpectIntEQ(XMEMCMP(decoded, data, sizeof(data)), 0);
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }
#endif
#endif

#ifdef ASN_BER_TO_DER
    /* a ciphertext that stops short of a whole block */
    ExpectIntEQ(pkcs7_berFragment(enveloped, (word32)envelopedSz, ber,
        (word32)sizeof(ber), &berSz, 7, 1), 0);
    ExpectIntEQ(pkcs7_decodeWrapped(ber, berSz, decoded,
        (word32)sizeof(decoded)), WC_NO_ERR_TRACE(BUFFER_E));
#endif
#if defined(ASN_BER_TO_DER) && !defined(NO_DES3)
    /* short enough to end before the worst-case EncryptedContentInfo header
     * that an indefinite length is sized by */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    if (pkcs7 != NULL) {
        pkcs7->content    = data;
        pkcs7->contentSz  = 1;
        pkcs7->contentOID = DATA;
        pkcs7->encryptOID = DES3b;
    }
    ExpectIntGT(envelopedSz = wc_PKCS7_EncodeEnvelopedData(pkcs7, enveloped,
        (word32)sizeof(enveloped)), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    ExpectIntEQ(pkcs7_berFragment(enveloped, (word32)envelopedSz, ber,
        (word32)sizeof(ber), &berSz, 16, 0), 0);
    XMEMSET(decoded, 0xAA, sizeof(decoded));
    ExpectIntEQ(pkcs7_decodeWrapped(ber, berSz, decoded,
        (word32)sizeof(decoded)), 1);
    ExpectIntEQ(decoded[0], data[0]);
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeEnvelopedData_fragmented() */


/* Indefinite-length AuthEnvelopedData with fragmented encryptedContent, with
 * and without authenticated attributes after it. */
int test_wc_PKCS7_DecodeAuthEnvelopedData_fragmented(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(HAVE_AESGCM) && !defined(NO_RSA) && \
    !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) && \
    defined(ASN_BER_TO_DER)
    PKCS7*      pkcs7 = NULL;
    byte        enveloped[FOURK_BUF];
    byte        ber[FOURK_BUF];
    byte        decoded[FOURK_BUF];
    byte        data[200];
    word32      fragSz[] = { 16, 7, 1, 33, 4096 };
    int         envelopedSz = 0;
    word32      berSz = 0;
    int         withAttr;
    size_t      i;
#ifndef NO_PKCS7_STREAM
    word32      chunkSz[] = { 1, 13 };
    size_t      j;
    word32      fed = 0;
#endif
    PKCS7Attrib attrib;
    static const byte oid[]   = { 0x06, 0x03, 0x55, 0x04, 0x03 };
    static const byte value[] = { 0x04, 0x01, 0x00 };

    XMEMSET(&attrib, 0, sizeof(attrib));
    attrib.oid     = oid;
    attrib.oidSz   = (word32)sizeof(oid);
    attrib.value   = value;
    attrib.valueSz = (word32)sizeof(value);
    for (i = 0; i < sizeof(data); i++) {
        data[i] = (byte)i;
    }

    for (withAttr = 0; withAttr < 2; withAttr++) {
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048), 0);
        if (pkcs7 != NULL) {
            pkcs7->content    = data;
            pkcs7->contentSz  = (word32)sizeof(data);
            pkcs7->contentOID = DATA;
            pkcs7->encryptOID = AES256GCMb;
            if (withAttr) {
                pkcs7->authAttribs   = &attrib;
                pkcs7->authAttribsSz = 1;
            }
        }
        ExpectIntGT(envelopedSz = wc_PKCS7_EncodeAuthEnvelopedData(pkcs7,
            enveloped, (word32)sizeof(enveloped)), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        for (i = 0; i < sizeof(fragSz) / sizeof(fragSz[0]); i++) {
            ExpectIntEQ(pkcs7_berFragment(enveloped, (word32)envelopedSz, ber,
                (word32)sizeof(ber), &berSz, fragSz[i], 0), 0);

            XMEMSET(decoded, 0xAA, sizeof(decoded));
            ExpectIntEQ(pkcs7_decodeChunked(ber, berSz, berSz, 1, decoded,
                (word32)sizeof(decoded), NULL), (int)sizeof(data));
            ExpectIntEQ(XMEMCMP(decoded, data, sizeof(data)), 0);
        #ifndef NO_PKCS7_STREAM
            for (j = 0; j < sizeof(chunkSz) / sizeof(chunkSz[0]); j++) {
                XMEMSET(decoded, 0xAA, sizeof(decoded));
                ExpectIntEQ(pkcs7_decodeChunked(ber, berSz, chunkSz[j], 1,
                    decoded, (word32)sizeof(decoded), NULL),
                    (int)sizeof(data));
                ExpectIntEQ(XMEMCMP(decoded, data, sizeof(data)), 0);
            }
        #endif

            /* the tag sits just before the three closing end-of-contents */
            if (EXPECT_SUCCESS()) {
                ber[berSz - 7] ^= 0x01;
            }
            ExpectIntLT(pkcs7_decodeChunked(ber, berSz, berSz, 1, decoded,
                (word32)sizeof(decoded), NULL), 0);
        }

        /* an indefinite [0] with no content at all */
        ExpectIntEQ(pkcs7_berFragment(enveloped, (word32)envelopedSz, ber,
            (word32)sizeof(ber), &berSz, 16, (word32)sizeof(data)), 0);
        ExpectIntEQ(pkcs7_decodeChunked(ber, berSz, berSz, 1, decoded,
            (word32)sizeof(decoded), NULL), WC_NO_ERR_TRACE(ASN_PARSE_E));

    #ifndef NO_PKCS7_STREAM
        /* too small an output stops the join once the content outgrows it */
        ExpectIntEQ(pkcs7_berFragment(enveloped, (word32)envelopedSz, ber,
            (word32)sizeof(ber), &berSz, 16, 0), 0);
        ExpectIntEQ(pkcs7_decodeFeed(ber, berSz, 13, 1, decoded, 16, NULL,
            &fed), WC_NO_ERR_TRACE(BUFFER_E));
        ExpectIntLT(fed, berSz - 64);
    #endif
    }
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeAuthEnvelopedData_fragmented() */


/* Messages written by openssl cms -encrypt -stream, see certs/renewcerts.sh */
int test_wc_PKCS7_DecodeOpenSslStream(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_AES) && \
    defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) && \
    !defined(NO_FILESYSTEM) && defined(ASN_BER_TO_DER)
    static const struct {
        const char* file;
        int         auth;
    } vectors[] = {
        { "./certs/test-stream-dec-aes256.p7b", 0 },
    #ifdef HAVE_AESGCM
        { "./certs/test-stream-dec-aes256gcm.p7b", 1 },
    #endif
    };
    XFILE  f = XBADFILE;
    byte*  msg = NULL;
    byte*  expect = NULL;
    byte*  decoded = NULL;
    word32 msgSz = 0;
    word32 expectSz = 0;
    word32 bufSz = 8192;
    size_t i;

    ExpectNotNull(msg = (byte*)XMALLOC(bufSz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(expect = (byte*)XMALLOC(bufSz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(decoded = (byte*)XMALLOC(bufSz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));

    ExpectTrue((f = XFOPEN("./certs/ca-cert.pem", "rb")) != XBADFILE);
    if (EXPECT_SUCCESS()) {
        expectSz = (word32)XFREAD(expect, 1, bufSz, f);
    }
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }
    ExpectIntGT(expectSz, 0);

    for (i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        msgSz = 0;
        ExpectTrue((f = XFOPEN(vectors[i].file, "rb")) != XBADFILE);
        if (EXPECT_SUCCESS()) {
            msgSz = (word32)XFREAD(msg, 1, bufSz, f);
        }
        if (f != XBADFILE) {
            XFCLOSE(f);
            f = XBADFILE;
        }
        ExpectIntGT(msgSz, 0);
        ExpectIntLT(msgSz, bufSz);

        if (EXPECT_SUCCESS()) {
            XMEMSET(decoded, 0xAA, bufSz);
        }
        ExpectIntEQ(pkcs7_decodeChunked(msg, msgSz, msgSz, vectors[i].auth,
            decoded, bufSz, NULL), (int)expectSz);
        ExpectIntEQ(XMEMCMP(decoded, expect, expectSz), 0);
    #ifndef NO_PKCS7_STREAM
        if (EXPECT_SUCCESS()) {
            XMEMSET(decoded, 0xAA, bufSz);
        }
        ExpectIntEQ(pkcs7_decodeChunked(msg, msgSz, 100, vectors[i].auth,
            decoded, bufSz, NULL), (int)expectSz);
        ExpectIntEQ(XMEMCMP(decoded, expect, expectSz), 0);
    #endif
    }

    XFREE(msg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(expect, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(decoded, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeOpenSslStream() */


/* (Auth)EnvelopedData fed in two calls, so the second call can start inside
 * the EncryptedContentInfo header. */
int test_wc_PKCS7_DecodeEnvelopedData_split(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_AES) && \
    defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) && \
    !defined(NO_PKCS7_STREAM)
    PKCS7* pkcs7 = NULL;
    byte   enveloped[FOURK_BUF];
    byte   decoded[64];
    byte   data[20];
    int    envelopedSz = 0;
    int    ret = 0;
    int    auth;
    word32 first;
    word32 split;
    size_t i;

    for (i = 0; i < sizeof(data); i++) {
        data[i] = (byte)i;
    }

    for (auth = 0; auth < 2; auth++) {
    #ifndef HAVE_AESGCM
        if (auth)
            break;
    #endif
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048), 0);
        if (pkcs7 != NULL) {
            pkcs7->content    = data;
            pkcs7->contentSz  = (word32)sizeof(data);
            pkcs7->contentOID = DATA;
            pkcs7->encryptOID = AES256CBCb;
        }
    #ifdef HAVE_AESGCM
        if (auth) {
            if (pkcs7 != NULL) {
                pkcs7->encryptOID = AES256GCMb;
            }
            ExpectIntGT(envelopedSz = wc_PKCS7_EncodeAuthEnvelopedData(pkcs7,
                enveloped, (word32)sizeof(enveloped)), 0);
        }
        else
    #endif
        {
            ExpectIntGT(envelopedSz = wc_PKCS7_EncodeEnvelopedData(pkcs7,
                enveloped, (word32)sizeof(enveloped)), 0);
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        /* the second call carries the last split bytes */
        for (split = 1; split <= 128 && split < (word32)envelopedSz; split++) {
            if (EXPECT_FAIL())
                break;
            first = (word32)envelopedSz - split;

            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7,
                (byte*)client_cert_der_2048, sizeof_client_cert_der_2048), 0);
            ExpectIntEQ(wc_PKCS7_SetKey(pkcs7, (byte*)client_key_der_2048,
                sizeof_client_key_der_2048), 0);
            if (EXPECT_SUCCESS()) {
                XMEMSET(decoded, 0xAA, sizeof(decoded));
                ret = auth ? wc_PKCS7_DecodeAuthEnvelopedData(pkcs7,
                                 enveloped, first, decoded, sizeof(decoded))
                           : wc_PKCS7_DecodeEnvelopedData(pkcs7, enveloped,
                                 first, decoded, sizeof(decoded));
            }
            if (EXPECT_SUCCESS() &&
                    ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E)) {
                ret = auth ? wc_PKCS7_DecodeAuthEnvelopedData(pkcs7,
                                 enveloped + first, split, decoded,
                                 sizeof(decoded))
                           : wc_PKCS7_DecodeEnvelopedData(pkcs7,
                                 enveloped + first, split, decoded,
                                 sizeof(decoded));
            }
            ExpectIntEQ(ret, (int)sizeof(data));
            ExpectIntEQ(XMEMCMP(decoded, data, sizeof(data)), 0);
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }
    }
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeEnvelopedData_split() */


/* Decoding an AuthEnvelopedData blob whose encryptedContent or authTag is
 * truncated must reject it rather than reading past pkiMsg. */
int test_wc_PKCS7_DecodeAuthEnvelopedData_truncated(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(HAVE_AESGCM) && !defined(NO_RSA) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128)
    PKCS7* pkcs7 = NULL;
    byte   enveloped[2048];
    byte   decoded[256];
    byte   data[] = "truncated authEnvelopedData test";
    byte*  exact = NULL;
    word32 inSz = 0;
    int    encSz = 0;
    int    i;
    /* 32 stops inside encryptedContent, which starves the stream before the
     * tag; 1, 5 and 11 cut into the 16 byte tag itself */
    static const int truncBy[] = { 32, 1, 5, 11 };
#ifdef NO_PKCS7_STREAM
    int    truncErr = WC_NO_ERR_TRACE(BUFFER_E);
#else
    int    truncErr = WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);
#endif

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    if (pkcs7 != NULL) {
        pkcs7->content    = data;
        pkcs7->contentSz  = (word32)sizeof(data);
        pkcs7->contentOID = DATA;
        pkcs7->encryptOID = AES128GCMb;
    }
    /* >32 so the truncations below can't underflow */
    ExpectIntGT(encSz = wc_PKCS7_EncodeAuthEnvelopedData(pkcs7, enveloped,
        sizeof(enveloped)), 32);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* the untruncated message still decodes */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    if (pkcs7 != NULL) {
        pkcs7->privateKey   = (byte*)client_key_der_2048;
        pkcs7->privateKeySz = sizeof_client_key_der_2048;
    }
    ExpectIntEQ(wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, enveloped,
        (word32)encSz, decoded, sizeof(decoded)), (int)sizeof(data));
    ExpectIntEQ(XMEMCMP(decoded, data, sizeof(data)), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* exact sized copies, so that an over-read leaves the allocation */
    for (i = 0; i < (int)(sizeof(truncBy) / sizeof(truncBy[0])); i++) {
        inSz = (word32)(encSz - truncBy[i]);

        ExpectNotNull(exact = (byte*)XMALLOC(inSz, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        if (exact != NULL) {
            XMEMCPY(exact, enveloped, inSz);
        }
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048), 0);
        if (pkcs7 != NULL) {
            pkcs7->privateKey   = (byte*)client_key_der_2048;
            pkcs7->privateKeySz = sizeof_client_key_der_2048;
        }
        ExpectIntEQ(wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, exact, inSz,
            decoded, sizeof(decoded)), truncErr);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
        XFREE(exact, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        exact = NULL;
    }

#ifndef NO_PKCS7_STREAM
    /* a read boundary inside the tag must ask for the rest, then decode */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    if (pkcs7 != NULL) {
        pkcs7->privateKey   = (byte*)client_key_der_2048;
        pkcs7->privateKeySz = sizeof_client_key_der_2048;
    }
    ExpectIntEQ(wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, enveloped,
        (word32)encSz - 11, decoded, sizeof(decoded)),
        WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
    ExpectIntEQ(wc_PKCS7_DecodeAuthEnvelopedData(pkcs7,
        enveloped + encSz - 11, 11, decoded, sizeof(decoded)),
        (int)sizeof(data));
    ExpectIntEQ(XMEMCMP(decoded, data, sizeof(data)), 0);
#endif

    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeAuthEnvelopedData_truncated() */


#if defined(HAVE_PKCS7) && defined(HAVE_AESGCM) && !defined(NO_RSA) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(NO_PKCS7_ENCRYPTED_DATA)
/* Returns the content size instead of 0. */
static int pkcs7_size_decrypt(wc_PKCS7* pkcs7, int encryptOID, byte* iv,
    int ivSz, byte* aad, word32 aadSz, byte* authTag, word32 authTagSz,
    byte* in, int inSz, byte* out, void* usrCtx)
{
    (void)pkcs7;
    (void)encryptOID;
    (void)iv;
    (void)ivSz;
    (void)aad;
    (void)aadSz;
    (void)authTag;
    (void)authTagSz;
    (void)in;
    (void)out;
    (void)usrCtx;
    return inSz;
}
#endif

/* A failed AuthEnvelopedData decode leaves the object ready for the next
 * operation. */
int test_wc_PKCS7_DecodeAuthEnvelopedData_ReuseAfterError(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(HAVE_AESGCM) && !defined(NO_RSA) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    defined(USE_CERT_BUFFERS_2048)
    PKCS7* pkcs7 = NULL;
    byte   enveloped[2048];
    byte   badTag[2048];
    byte   decoded[256];
    byte   data[] = "authEnvelopedData reuse test";
    int    encSz = 0;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    if (pkcs7 != NULL) {
        pkcs7->content    = data;
        pkcs7->contentSz  = (word32)sizeof(data);
        pkcs7->contentOID = DATA;
        pkcs7->encryptOID = AES128GCMb;
    }
    ExpectIntGT(encSz = wc_PKCS7_EncodeAuthEnvelopedData(pkcs7, enveloped,
        sizeof(enveloped)), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    if (encSz > 0) {
        XMEMCPY(badTag, enveloped, (size_t)encSz);
        badTag[encSz - 1] ^= 0x01;
    }

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    if (pkcs7 != NULL) {
        pkcs7->privateKey   = (byte*)client_key_der_2048;
        pkcs7->privateKeySz = sizeof_client_key_der_2048;
    }
    ExpectIntLT(wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, badTag,
        (word32)encSz, decoded, sizeof(decoded)), 0);
#ifndef NO_PKCS7_ENCRYPTED_DATA
    /* a positive return from the decrypt callback is an error */
    ExpectIntEQ(wc_PKCS7_SetDecodeEncryptedCb(pkcs7, pkcs7_size_decrypt), 0);
    ExpectIntEQ(wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, enveloped,
        (word32)encSz, decoded, sizeof(decoded)),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_PKCS7_SetDecodeEncryptedCb(pkcs7, NULL), 0);
#endif
    /* Resuming at the tag stage after the stream was reset finds no saved
     * nonce, tag or attributes. */
    if (pkcs7 != NULL) {
        pkcs7->state = WC_PKCS7_AUTHENV_6;
    }
    ExpectIntLT(wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, enveloped,
        (word32)encSz, decoded, sizeof(decoded)), 0);
    ExpectIntEQ(wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, enveloped,
        (word32)encSz, decoded, sizeof(decoded)), (int)sizeof(data));
    ExpectIntEQ(XMEMCMP(decoded, data, sizeof(data)), 0);
    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeAuthEnvelopedData_ReuseAfterError() */


#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_AES) && \
    defined(WOLFSSL_AES_128) && (defined(HAVE_AESGCM) || defined(HAVE_AESCCM))
/* Encode an AuthEnvelopedData bundle, then cut its tag down to tagSz bytes
 * and fix up the stated tag size and the outer lengths. Returns the new size. */
static int pkcs7_shortTagBundle(byte* out, word32 outSz, int encryptOID,
    word32 tagSz, int contentOID)
{
    PKCS7* pkcs7 = NULL;
    byte   data[] = "short authTag authEnvelopedData test";
    int    encSz;
    word32 cut;
    word32 lenIdx[3];
    word32 found = 0;
    word32 i;
    word32 n;
    word32 len;

    if (tagSz == 0 || tagSz > (word32)WC_AES_BLOCK_SIZE)
        return -1;
    cut = (word32)WC_AES_BLOCK_SIZE - tagSz;

    pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId);
    if (pkcs7 == NULL)
        return -1;
    if (wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048) != 0) {
        wc_PKCS7_Free(pkcs7);
        return -1;
    }
    pkcs7->content    = data;
    pkcs7->contentSz  = (word32)sizeof(data);
    /* a contentOID other than DATA makes the encoder add authenticated
     * attributes, which the decoder walks in its own state */
    pkcs7->contentOID = contentOID;
    pkcs7->encryptOID = encryptOID;
    encSz = wc_PKCS7_EncodeAuthEnvelopedData(pkcs7, out, outSz);
    wc_PKCS7_Free(pkcs7);
    if (encSz <= 32)
        return -1;

    /* Tag is last: 04 10 <16 bytes>. Keep only its first tagSz bytes. */
    if (out[encSz - (WC_AES_BLOCK_SIZE + 2)] != ASN_OCTET_STRING ||
            out[encSz - (WC_AES_BLOCK_SIZE + 1)] != WC_AES_BLOCK_SIZE)
        return -1;
    out[encSz - (WC_AES_BLOCK_SIZE + 1)] = (byte)tagSz;
    encSz -= (int)cut;

    /* Tag size field follows the nonce: 04 <n> <nonce> 02 01 10 */
    for (i = 0; i + 20 < (word32)encSz; i++) {
        n = out[i + 1];
        /* 04 <n> <nonce> 02 01 10, then the encryptedContent [0] tag */
        if (out[i] == 0x04 && n >= 7 && n <= 13 &&
                out[i + n + 2] == 0x02 && out[i + n + 3] == 0x01 &&
                out[i + n + 4] == 0x10 &&
                (out[i + n + 5] == 0x80 || out[i + n + 5] == 0xA0)) {
            out[i + n + 4] = (byte)tagSz;
            found = 1;
            break;
        }
    }
    if (!found)
        return -1;

    /* Outer SEQUENCE, [0] and inner SEQUENCE lengths are 82 hi lo. */
    lenIdx[0] = 1;
    lenIdx[1] = 6 + (word32)out[5] + 1;
    lenIdx[2] = lenIdx[1] + 4;
    for (i = 0; i < 3; i++) {
        if (out[lenIdx[i]] != 0x82)
            return -1;
        len = ((word32)out[lenIdx[i] + 1] << 8) | out[lenIdx[i] + 2];
        len -= cut;
        out[lenIdx[i] + 1] = (byte)(len >> 8);
        out[lenIdx[i] + 2] = (byte)len;
    }

    return encSz;
}

/* Decode a bundle whose tag was cut short, expecting it to be refused. */
static int pkcs7_decodeShortTag(byte* enveloped, int encSz)
{
    PKCS7* pkcs7 = NULL;
    byte   decoded[256];
    int    ret;

    pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId);
    if (pkcs7 == NULL)
        return -1;
    if (wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048) != 0) {
        wc_PKCS7_Free(pkcs7);
        return -1;
    }
    pkcs7->privateKey   = (byte*)client_key_der_2048;
    pkcs7->privateKeySz = sizeof_client_key_der_2048;
    ret = wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, enveloped, (word32)encSz,
        decoded, sizeof(decoded));
    wc_PKCS7_Free(pkcs7);

    return ret;
}
#endif


/* A GCM tag under 12 bytes must be refused, even when the build allows
 * short tags for plain AES-GCM calls. */
int test_wc_PKCS7_DecodeAuthEnvelopedData_shortTag(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(HAVE_AESGCM) && !defined(NO_RSA) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128)
    byte enveloped[2048];
    int  encSz = 0;

    ExpectIntGT(encSz = pkcs7_shortTagBundle(enveloped, sizeof(enveloped),
        AES128GCMb, 8, DATA), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(pkcs7_decodeShortTag(enveloped, encSz),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
    }

/* These accept a truncated tag, which needs the in-tree AES-GCM. A v5, v6 or
 * selftest build pins an older aes.c, so they are left out there. */
#if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && !defined(HAVE_SELFTEST)
#if WOLFSSL_MIN_AUTH_TAG_SZ <= 12
    /* a tag at the floor still decodes, a GCM tag being the leading bytes
     * of the full one */
    ExpectIntGT(encSz = pkcs7_shortTagBundle(enveloped, sizeof(enveloped),
        AES128GCMb, 12, DATA), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntGT(pkcs7_decodeShortTag(enveloped, encSz), 0);
    }
#endif
#if WOLFSSL_MIN_AUTH_TAG_SZ <= 13
    /* SP 800-38D section 5.2.1.2 approves 104 bits, so an odd GCM ICV is
     * allowed here where the CCM list has none */
    ExpectIntGT(encSz = pkcs7_shortTagBundle(enveloped, sizeof(enveloped),
        AES128GCMb, 13, DATA), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntGT(pkcs7_decodeShortTag(enveloped, encSz), 0);
    }
#endif
#endif /* in-tree AES-GCM */
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeAuthEnvelopedData_shortTag() */


/* A CCM tag under 8 bytes must be refused, even when the build allows
 * short tags for plain AES-CCM calls. */
int test_wc_PKCS7_DecodeAuthEnvelopedData_shortTagCcm(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(HAVE_AESCCM) && !defined(NO_RSA) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128)
    byte enveloped[2048];
    int  encSz = 0;

    ExpectIntGT(encSz = pkcs7_shortTagBundle(enveloped, sizeof(enveloped),
        AES128CCMb, 6, DATA), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(pkcs7_decodeShortTag(enveloped, encSz),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
    }

/* Odd sizes are the only way to reach the parity rule, and RFC 5084 section
 * 3.1 stops at 16, so 13 and 15 are the only candidates. */
#if WOLFSSL_MIN_AUTH_TAG_SZ <= 13
    #define PKCS7_TEST_CCM_ODD_SZ 13
#elif WOLFSSL_MIN_AUTH_TAG_SZ <= 15
    #define PKCS7_TEST_CCM_ODD_SZ 15
#endif

#ifdef PKCS7_TEST_CCM_ODD_SZ
    /* RFC 5084 section 3.1 has no odd ICV size, so this is refused while
     * parsing rather than later by the cipher */
    ExpectIntGT(encSz = pkcs7_shortTagBundle(enveloped, sizeof(enveloped),
        AES128CCMb, PKCS7_TEST_CCM_ODD_SZ, DATA), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(pkcs7_decodeShortTag(enveloped, encSz),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
    }
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeAuthEnvelopedData_shortTagCcm() */


/* Feeding the bundle in chunks makes the decoder come back in at the tag
 * state, where it must still refuse a short tag. */
int test_wc_PKCS7_DecodeAuthEnvelopedData_shortTagChunked(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(HAVE_AESGCM) && !defined(NO_RSA) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128) && !defined(NO_PKCS7_STREAM)
    PKCS7* pkcs7 = NULL;
    byte   enveloped[2048];
    byte   decoded[256];
    int    encSz = 0;
    int    ret = 0;
    int    idx;
    int    chunk = 1;

    /* authenticated attributes plus one byte at a time make the decoder stop
     * in its own state, so it comes back in at the tag state instead of
     * falling through to it with the cipher still in hand */
    ExpectIntGT(encSz = pkcs7_shortTagBundle(enveloped, sizeof(enveloped),
        AES128GCMb, 8, FIRMWARE_PKG_DATA), 0);

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    if (pkcs7 != NULL) {
        pkcs7->privateKey   = (byte*)client_key_der_2048;
        pkcs7->privateKeySz = sizeof_client_key_der_2048;
    }

    if (EXPECT_SUCCESS()) {
        for (idx = 0; idx < encSz; idx += chunk) {
            int sz = (encSz - idx < chunk) ? encSz - idx : chunk;

            ret = wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, enveloped + idx,
                (word32)sz, decoded, sizeof(decoded));
            if (ret != WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E))
                break;
        }
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(ASN_PARSE_E));
    }

    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeAuthEnvelopedData_shortTagChunked() */


/* encryptedContent as a definite-length [0] around several OCTET STRINGs ends
 * where its length does, with no end-of-contents octets to look for. */
int test_wc_PKCS7_DecodeEnvelopedData_definiteFragments(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_AES) && \
    defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) && \
    defined(ASN_BER_TO_DER)
    PKCS7*      pkcs7 = NULL;
    byte        enveloped[FOURK_BUF];
    byte        ber[FOURK_BUF];
    byte        decoded[FOURK_BUF];
    byte        data[200];
    word32      fragSz[] = { 16, 7, 1, 33, 4096 };
#ifndef NO_PKCS7_STREAM
    word32      chunkSz[] = { 4096, 13, 1 };
    WOLFSSL_BUFFER_INFO out;
#else
    word32      chunkSz[] = { 4096 };
#endif
    /* a size whose ciphertext keeps the short-form lengths */
    word32      dataSz[] = { (word32)sizeof(data), 40 };
    int         envelopedSz = 0;
    word32      berSz = 0;
    int         auth;
    int         authCnt = 1;
    size_t      i;
    size_t      j;
    size_t      k;

#ifdef HAVE_AESGCM
    static const byte oid[]   = { 0x06, 0x03, 0x55, 0x04, 0x03 };
    static const byte value[] = { 0x04, 0x01, 0x00 };
    PKCS7Attrib attrib;

    XMEMSET(&attrib, 0, sizeof(attrib));
    attrib.oid     = oid;
    attrib.oidSz   = (word32)sizeof(oid);
    attrib.value   = value;
    attrib.valueSz = (word32)sizeof(value);
    authCnt = 2;
#endif
    for (i = 0; i < sizeof(data); i++) {
        data[i] = (byte)i;
    }

    for (auth = 0; auth < authCnt; auth++) {
        for (k = 0; k < sizeof(dataSz) / sizeof(dataSz[0]); k++) {
            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7,
                (byte*)client_cert_der_2048, sizeof_client_cert_der_2048), 0);
            if (pkcs7 != NULL) {
                pkcs7->content    = data;
                pkcs7->contentSz  = dataSz[k];
                pkcs7->contentOID = DATA;
            }
        #ifdef HAVE_AESGCM
            if (auth) {
                if (pkcs7 != NULL) {
                    pkcs7->encryptOID = AES256GCMb;
                    if (k == 0) {
                        pkcs7->authAttribs   = &attrib;
                        pkcs7->authAttribsSz = 1;
                    }
                }
                ExpectIntGT(envelopedSz = wc_PKCS7_EncodeAuthEnvelopedData(
                    pkcs7, enveloped, (word32)sizeof(enveloped)), 0);
            }
            else
        #endif
            {
                if (pkcs7 != NULL) {
                    pkcs7->encryptOID = AES256CBCb;
                }
                ExpectIntGT(envelopedSz = wc_PKCS7_EncodeEnvelopedData(pkcs7,
                    enveloped, (word32)sizeof(enveloped)), 0);
            }
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;

            for (i = 0; i < sizeof(fragSz) / sizeof(fragSz[0]); i++) {
                ExpectIntEQ(pkcs7_berFragmentEx(enveloped, (word32)envelopedSz,
                    ber, (word32)sizeof(ber), &berSz, fragSz[i], 0, 1), 0);
                for (j = 0; j < sizeof(chunkSz) / sizeof(chunkSz[0]); j++) {
                    XMEMSET(decoded, 0xAA, sizeof(decoded));
                    ExpectIntEQ(pkcs7_decodeChunked(ber, berSz, chunkSz[j],
                        auth, decoded, (word32)sizeof(decoded), NULL),
                        (int)dataSz[k]);
                    ExpectIntEQ(XMEMCMP(decoded, data, dataSz[k]), 0);
                #ifndef NO_PKCS7_STREAM
                    if (!auth) {
                        XMEMSET(decoded, 0xAA, sizeof(decoded));
                        out.buffer = decoded;
                        out.length = 0;
                        ExpectIntGE(pkcs7_decodeChunked(ber, berSz, chunkSz[j],
                            0, NULL, 0, &out), 0);
                        ExpectIntEQ(out.length, dataSz[k]);
                        ExpectIntEQ(XMEMCMP(decoded, data, dataSz[k]), 0);
                    }
                #endif
                }
            }
        }

        /* every enclosing length definite too, so nothing pads the end */
        ExpectIntEQ(pkcs7_wrapDefiniteOctet(enveloped, (word32)envelopedSz,
            ber, (word32)sizeof(ber), &berSz, PKCS7_WRAP_TWO_OS), 0);
        /* EnvelopedData in one piece is covered by the
         * constructedDefiniteOctet test */
        for (j = auth ? 0 : 1; j < sizeof(chunkSz) / sizeof(chunkSz[0]); j++) {
            XMEMSET(decoded, 0xAA, sizeof(decoded));
            ExpectIntEQ(pkcs7_decodeChunked(ber, berSz, chunkSz[j], auth,
                decoded, (word32)sizeof(decoded), NULL), 40);
            ExpectIntEQ(XMEMCMP(decoded, data, 40), 0);
        }
        if (auth) {
            /* second OCTET STRING one byte past the end of the [0] */
            if (EXPECT_SUCCESS()) {
                ExpectIntEQ(ber[berSz - 18 - 21], 20);
                ber[berSz - 18 - 21]++;
            }
            ExpectIntEQ(pkcs7_decodeChunked(ber, berSz, berSz, auth, decoded,
                (word32)sizeof(decoded), NULL), WC_NO_ERR_TRACE(ASN_PARSE_E));
            /* something other than an OCTET STRING */
            ExpectIntEQ(pkcs7_wrapDefiniteOctet(enveloped, (word32)envelopedSz,
                ber, (word32)sizeof(ber), &berSz, PKCS7_WRAP_NON_OS), 0);
            ExpectIntEQ(pkcs7_decodeChunked(ber, berSz, berSz, auth, decoded,
                (word32)sizeof(decoded), NULL), WC_NO_ERR_TRACE(ASN_PARSE_E));
        }
        ExpectIntEQ(pkcs7_wrapDefiniteOctet(enveloped, (word32)envelopedSz,
            ber, (word32)sizeof(ber), &berSz, PKCS7_WRAP_OS_TRAILING), 0);
        if (auth) {
            ExpectIntEQ(pkcs7_decodeChunked(ber, berSz, berSz, auth, decoded,
                (word32)sizeof(decoded), NULL), WC_NO_ERR_TRACE(ASN_PARSE_E));
        }
        /* end-of-contents octets inside the definite length */
        if (EXPECT_SUCCESS()) {
            word32 eocIdx = berSz - 2 - (auth ? 18 : 0);

            ExpectIntEQ(ber[eocIdx], 0x05);
            ber[eocIdx] = 0;
        }
        ExpectIntEQ(pkcs7_decodeChunked(ber, berSz, berSz, auth, decoded,
            (word32)sizeof(decoded), NULL), WC_NO_ERR_TRACE(ASN_PARSE_E));
    }
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeEnvelopedData_definiteFragments() */


/* An 8 byte tag leaves few bytes after the last fragment, the decoder must not
 * wait for more than those. The cut tag is then refused. */
int test_wc_PKCS7_DecodeAuthEnvelopedData_fragmentsShortTag(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(HAVE_AESCCM) && !defined(NO_RSA) && \
    !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) && \
    defined(WOLFSSL_AES_128) && defined(ASN_BER_TO_DER)
    byte   enveloped[2048];
    byte   wrapped[2048];
    byte   decoded[256];
    word32 wrappedSz = 0;
    int    encSz = 0;
#if WOLFSSL_MIN_AUTH_TAG_SZ <= 8
    int    expected = WC_NO_ERR_TRACE(AES_CCM_AUTH_E);
#else
    int    expected = WC_NO_ERR_TRACE(ASN_PARSE_E);
#endif

    ExpectIntGT(encSz = pkcs7_shortTagBundle(enveloped, sizeof(enveloped),
        AES128CCMb, 8, DATA), 0);
    ExpectIntEQ(pkcs7_wrapDefiniteOctet(enveloped, (word32)encSz, wrapped,
        (word32)sizeof(wrapped), &wrappedSz, PKCS7_WRAP_TWO_OS), 0);
    ExpectIntEQ(pkcs7_decodeChunked(wrapped, wrappedSz, wrappedSz, 1, decoded,
        (word32)sizeof(decoded), NULL), expected);
    /* 6 byte tag */
    ExpectIntGT(encSz = pkcs7_shortTagBundle(enveloped, sizeof(enveloped),
        AES128CCMb, 6, DATA), 0);
    ExpectIntEQ(pkcs7_wrapDefiniteOctet(enveloped, (word32)encSz, wrapped,
        (word32)sizeof(wrapped), &wrappedSz, PKCS7_WRAP_TWO_OS), 0);
    ExpectIntEQ(pkcs7_decodeChunked(wrapped, wrappedSz, wrappedSz, 1, decoded,
        (word32)sizeof(decoded), NULL), WC_NO_ERR_TRACE(ASN_PARSE_E));
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeAuthEnvelopedData_fragmentsShortTag() */


#if defined(HAVE_PKCS7) && defined(HAVE_AESGCM) && !defined(NO_RSA) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    defined(USE_CERT_BUFFERS_2048)
static const byte pkcs7_reuseOid[] = { 0x06, 0x03, 0x55, 0x04, 0x03 };

#ifndef NO_PKCS7_ENCRYPTED_DATA
/* decryption callback that looks up an attribute of the previous message */
static int pkcs7_attribDecryptCb(wc_PKCS7* pkcs7, int encryptOID, byte* iv,
    int ivSz, byte* aad, word32 aadSz, byte* authTag, word32 authTagSz,
    byte* in, int inSz, byte* out, void* ctx)
{
    byte   value[8];
    word32 valueSz = (word32)sizeof(value);

    (void)encryptOID;
    (void)iv;
    (void)ivSz;
    (void)aad;
    (void)aadSz;
    (void)authTag;
    (void)authTagSz;
    *(int*)ctx = wc_PKCS7_GetAttributeValue(pkcs7, pkcs7_reuseOid + 2,
        (word32)sizeof(pkcs7_reuseOid) - 2, value, &valueSz);
    XMEMMOVE(out, in, (size_t)inSz);
    return 0;
}
#endif
#endif

/* A message without attributes must not answer with those of the message the
 * same object decoded before it, once it is decoded. */
int test_wc_PKCS7_DecodeAuthEnvelopedData_ReuseAttribs(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(HAVE_AESGCM) && !defined(NO_RSA) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    defined(USE_CERT_BUFFERS_2048)
    PKCS7* pkcs7 = NULL;
    byte   msg[3][2048];
    int    msgSz[3] = { 0, 0, 0 };
    byte   decoded[256];
    byte   data[] = "authEnvelopedData attribute reuse";
    byte   out[8];
    word32 outSz = (word32)sizeof(out);
    int    i;
#ifndef NO_PKCS7_ENCRYPTED_DATA
    int    found = 0;
#endif
#ifndef NO_PKCS7_STREAM
    int    ret;
#endif
    static const byte value[] = { 0x04, 0x01, 0x00 };
    static const byte valueBad[] = { 0x04, 0x01, 0x01 };
    PKCS7Attrib attrib;

    XMEMSET(&attrib, 0, sizeof(attrib));
    attrib.oid     = pkcs7_reuseOid;
    attrib.oidSz   = (word32)sizeof(pkcs7_reuseOid);
    attrib.value   = value;
    attrib.valueSz = (word32)sizeof(value);

    for (i = 0; i < 3; i++) {
        if (i == 2)
            attrib.value = valueBad;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048), 0);
        if (pkcs7 != NULL) {
            pkcs7->content    = data;
            pkcs7->contentSz  = (word32)sizeof(data);
            pkcs7->contentOID = DATA;
            pkcs7->encryptOID = AES128GCMb;
            if (i != 1) {
                pkcs7->authAttribs   = &attrib;
                pkcs7->authAttribsSz = 1;
            }
        }
        ExpectIntGT(msgSz[i] = wc_PKCS7_EncodeAuthEnvelopedData(pkcs7, msg[i],
            (word32)sizeof(msg[i])), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }
    if (EXPECT_SUCCESS())
        msg[2][msgSz[2] - 1] ^= 1;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    ExpectIntEQ(wc_PKCS7_SetKey(pkcs7, (byte*)client_key_der_2048,
        sizeof_client_key_der_2048), 0);
    ExpectIntEQ(wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, msg[0],
        (word32)msgSz[0], decoded, (word32)sizeof(decoded)),
        (int)sizeof(data));
    ExpectIntEQ(wc_PKCS7_GetAttributeValue(pkcs7, pkcs7_reuseOid + 2,
        (word32)sizeof(pkcs7_reuseOid) - 2, out, &outSz), (int)sizeof(value));
#ifndef NO_PKCS7_STREAM
    /* second message in chunks */
    ret = WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);
    for (i = 0; EXPECT_SUCCESS() && i < msgSz[1] &&
            ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E); i++) {
        ret = wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, msg[1] + i, 1, decoded,
            (word32)sizeof(decoded));
    }
    ExpectIntEQ(ret, (int)sizeof(data));
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wc_PKCS7_GetAttributeValue(pkcs7, pkcs7_reuseOid + 2,
        (word32)sizeof(pkcs7_reuseOid) - 2, out, &outSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
#endif
    /* a message with a bad tag leaves the attributes as they were */
    ExpectIntEQ(wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, msg[0],
        (word32)msgSz[0], decoded, (word32)sizeof(decoded)),
        (int)sizeof(data));
    ExpectIntEQ(wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, msg[2],
        (word32)msgSz[2], decoded, (word32)sizeof(decoded)),
        WC_NO_ERR_TRACE(AES_GCM_AUTH_E));
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wc_PKCS7_GetAttributeValue(pkcs7, pkcs7_reuseOid + 2,
        (word32)sizeof(pkcs7_reuseOid) - 2, out, &outSz), (int)sizeof(value));
    ExpectIntEQ(out[2], 0x00);
#ifndef NO_PKCS7_ENCRYPTED_DATA
    /* readable by the decryption callback of the next message, then gone */
    ExpectIntEQ(wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, msg[0],
        (word32)msgSz[0], decoded, (word32)sizeof(decoded)),
        (int)sizeof(data));
    ExpectIntEQ(wc_PKCS7_SetDecodeEncryptedCb(pkcs7, pkcs7_attribDecryptCb), 0);
    ExpectIntEQ(wc_PKCS7_SetDecodeEncryptedCtx(pkcs7, &found), 0);
    ExpectIntEQ(wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, msg[1],
        (word32)msgSz[1], decoded, (word32)sizeof(decoded)),
        (int)sizeof(data));
    ExpectIntEQ(found, (int)sizeof(value));
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wc_PKCS7_GetAttributeValue(pkcs7, pkcs7_reuseOid + 2,
        (word32)sizeof(pkcs7_reuseOid) - 2, out, &outSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
#endif
    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeAuthEnvelopedData_ReuseAttribs() */


/* Tearing down a PKCS7 whose AuthEnvelopedData decode stopped part-way must
 * not leak the encryptedContent buffer.
 *
 * wc_PKCS7_ResetStream()/wc_PKCS7_FreeStream() release aad, tag, nonce, buffer
 * and key, but stream->bufferPt holds the AuthEnvelopedData encryptedContent
 * across WANT_READ re-entries (two sites return rather than break precisely to
 * keep it), and nothing frees it. Any teardown while a decode is pending
 * therefore orphans it; a malformed outer length is just the cheapest way to
 * reach that state.
 *
 * Counting allocators wrap the whole New/InitWithCert/Decode/Free cycle, so a
 * balanced count is the assertion. Pass 0 runs an untouched blob as a control:
 * it establishes that the cycle is balanced to begin with, so an imbalance in
 * pass 1 is attributable to the aborted decode and not to ambient allocation.
 */
#if defined(HAVE_PKCS7) && defined(HAVE_AESGCM) && !defined(NO_RSA) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128) && !defined(NO_PKCS7_STREAM) \
    && defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_DEBUG_MEMORY)
#define TEST_PKCS7_AUTHENV_LEAK

static long pkcs7_leak_live;    /* outstanding allocations */

/* These callback types take (func, line) too under WOLFSSL_DEBUG_MEMORY. */
#ifdef WOLFSSL_DEBUG_MEMORY
    #define PKCS7_LEAK_CB_TAIL   , const char* func, unsigned int line
    #define PKCS7_LEAK_CB_UNUSED (void)func; (void)line;
#else
    #define PKCS7_LEAK_CB_TAIL
    #define PKCS7_LEAK_CB_UNUSED
#endif

static void* pkcs7_leak_malloc_cb(size_t size PKCS7_LEAK_CB_TAIL)
{
    void* p;
    PKCS7_LEAK_CB_UNUSED
    p = malloc(size);
    if (p != NULL)
        pkcs7_leak_live++;
    return p;
}

static void pkcs7_leak_free_cb(void* ptr PKCS7_LEAK_CB_TAIL)
{
    PKCS7_LEAK_CB_UNUSED
    if (ptr != NULL)
        pkcs7_leak_live--;
    free(ptr);
}

static void* pkcs7_leak_realloc_cb(void* ptr, size_t size PKCS7_LEAK_CB_TAIL)
{
    void* p;
    PKCS7_LEAK_CB_UNUSED
    p = realloc(ptr, size);
    /* realloc(NULL, n) is an allocation; realloc(p, n) replaces one. */
    if (ptr == NULL && p != NULL)
        pkcs7_leak_live++;
    return p;
}
#endif

int test_wc_PKCS7_AuthEnvelopedData_stream_leak(void)
{
    EXPECT_DECLS;
#ifdef TEST_PKCS7_AUTHENV_LEAK
    PKCS7* pkcs7 = NULL;
    byte   enveloped[2048];
    byte   decoded[256];
    byte   data[] = "authEnvelopedData stream teardown leak";
    int    encSz = 0;
    int    pass;
    wolfSSL_Malloc_cb  prev_mc = NULL;
    wolfSSL_Free_cb    prev_fc = NULL;
    wolfSSL_Realloc_cb prev_rc = NULL;

    /* Build a valid blob first, with the default allocators still in place so
     * none of the setup lands in the count. */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    if (pkcs7 != NULL) {
        pkcs7->content    = data;
        pkcs7->contentSz  = (word32)sizeof(data);
        pkcs7->contentOID = DATA;
        pkcs7->encryptOID = AES128GCMb;
    }
    ExpectIntGT(encSz = wc_PKCS7_EncodeAuthEnvelopedData(pkcs7, enveloped,
        sizeof(enveloped)), 32);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    for (pass = 0; pass < 2 && EXPECT_SUCCESS(); pass++) {
        byte blob[2048];

        XMEMCPY(blob, enveloped, (size_t)encSz);
        if (pass == 1) {
            /* Corrupt the outer ContentInfo length so the decode abandons the
             * stream with encryptedContent already attached to bufferPt. */
            blob[2] ^= 0xFF;
        }

        pkcs7_leak_live = 0;
        ExpectIntEQ(wolfSSL_GetAllocators(&prev_mc, &prev_fc, &prev_rc), 0);
        ExpectIntEQ(wolfSSL_SetAllocators(pkcs7_leak_malloc_cb,
            pkcs7_leak_free_cb, pkcs7_leak_realloc_cb), 0);

        pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId);
        if (pkcs7 != NULL) {
            if (wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
                    sizeof_client_cert_der_2048) == 0) {
                pkcs7->privateKey   = (byte*)client_key_der_2048;
                pkcs7->privateKeySz = sizeof_client_key_der_2048;
                /* Return value is deliberately not asserted: pass 1 may fail
                 * with any parse error. The teardown is what is under test. */
                (void)wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, blob,
                    (word32)encSz, decoded, sizeof(decoded));
            }
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }

        (void)wolfSSL_SetAllocators(prev_mc, prev_fc, prev_rc);

        /* Balanced teardown: everything the cycle allocated was freed. */
        ExpectIntEQ((int)pkcs7_leak_live, 0);
    }
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_AuthEnvelopedData_stream_leak() */


/*
 * Testing wc_PKCS7_DecodeEnvelopedData with streaming
 */
int test_wc_PKCS7_DecodeEnvelopedData_multiple_recipients(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA)
    PKCS7*      pkcs7 = NULL;
    int ret = 0;
    XFILE f = XBADFILE;
    const char* testFile = "./certs/test-multiple-recipients.p7b";
    byte testDerBuffer[8192]; /* test-multiple-recipients is currently 6433
                                 bytes */
    size_t testDerBufferSz = 0;
    byte decodedData[8192];
    byte serverDecodedData[8192];
    int  serverRet = 0;

    ExpectTrue((f = XFOPEN(testFile, "rb")) != XBADFILE);
    if (f != XBADFILE) {
        testDerBufferSz = XFREAD(testDerBuffer, 1,
                    sizeof(testDerBuffer), f);
        ExpectIntGT(testDerBufferSz, 0);
        XFCLOSE(f);
        f = XBADFILE;
    }

    /* test with server cert recipient */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    if (pkcs7) {
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)server_cert_der_2048,
            sizeof_server_cert_der_2048), 0);

        ExpectIntEQ(wc_PKCS7_SetKey(pkcs7, (byte*)server_key_der_2048,
            sizeof_server_key_der_2048), 0);

        serverRet = wc_PKCS7_DecodeEnvelopedData(pkcs7, testDerBuffer,
            (word32)testDerBufferSz, serverDecodedData,
            sizeof(serverDecodedData));
    #if defined(NO_AES) || defined(NO_AES_256) || !defined(HAVE_AES_CBC)
        ExpectIntEQ(serverRet, ALGO_ID_E);
    #else
        ExpectIntGT(serverRet, 0);
    #endif
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* test with client cert recipient */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    if (pkcs7) {
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048), 0);

        ExpectIntEQ(wc_PKCS7_SetKey(pkcs7, (byte*)client_key_der_2048,
            sizeof_client_key_der_2048), 0);

        ret = wc_PKCS7_DecodeEnvelopedData(pkcs7, testDerBuffer,
            (word32)testDerBufferSz, decodedData, sizeof(decodedData));
    #if defined(NO_AES) || defined(NO_AES_256) || !defined(HAVE_AES_CBC)
        ExpectIntEQ(ret, ALGO_ID_E);
    #else
        ExpectIntGT(ret, 0);
    #endif
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* Test with ca cert recipient. The ca cert is not a listed recipient,
     * so RSA unwrap fails. The Bleichenbacher mitigation substitutes a
     * pseudo-random fake CEK on unwrap failure, so the call normally
     * returns a negative error when content decryption rejects the
     * resulting garbage padding - but around 1/256 of the time the random
     * CEK yields plaintext with accidentally-valid PKCS#7 padding and the
     * call returns a non-negative "decrypted" size. That case must not
     * produce the real plaintext. */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    if (pkcs7) {
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)ca_cert_der_2048,
            sizeof_ca_cert_der_2048), 0);

        ExpectIntEQ(wc_PKCS7_SetKey(pkcs7, (byte*)ca_key_der_2048,
            sizeof_ca_key_der_2048), 0);

        XMEMSET(decodedData, 0, sizeof(decodedData));
        ret = wc_PKCS7_DecodeEnvelopedData(pkcs7, testDerBuffer,
            (word32)testDerBufferSz, decodedData, sizeof(decodedData));
    #if defined(NO_AES) || defined(NO_AES_256) || !defined(HAVE_AES_CBC)
        ExpectIntEQ(ret, ALGO_ID_E);
    #else
        ExpectTrue(ret < 0 || ret != serverRet ||
                   XMEMCMP(decodedData, serverDecodedData, (size_t)ret) != 0);
    #endif
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeEnvelopedData_multiple_recipients() */

/*
 * Testing wc_PKCS7_EncodeEnvelopedData(), wc_PKCS7_DecodeEnvelopedData()
 */
int test_wc_PKCS7_EncodeDecodeEnvelopedData(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    PKCS7*      pkcs7 = NULL;
#if defined(ASN_BER_TO_DER) && !defined(NO_PKCS7_STREAM)
    int encodedSz = 0;
#endif
#ifdef ECC_TIMING_RESISTANT
    WC_RNG      rng;
#endif
#ifdef HAVE_AES_KEYWRAP
    word32      tempWrd32   = 0;
    byte*       tmpBytePtr = NULL;
#endif
    const char  input[] = "Test data to encode.";
    int         i;
    int         testSz = 0;
    #if !defined(NO_RSA) && (!defined(NO_AES) || (!defined(NO_SHA) || \
        !defined(NO_SHA256) || defined(WOLFSSL_SHA512)))
        byte*   rsaCert     = NULL;
        byte*   rsaPrivKey  = NULL;
        word32  rsaCertSz;
        word32  rsaPrivKeySz;
        #if !defined(NO_FILESYSTEM) && (!defined(USE_CERT_BUFFERS_1024) && \
                                           !defined(USE_CERT_BUFFERS_2048) )
            static const char* rsaClientCert = "./certs/client-cert.der";
            static const char* rsaClientKey = "./certs/client-key.der";
            rsaCertSz = (word32)sizeof(rsaClientCert);
            rsaPrivKeySz = (word32)sizeof(rsaClientKey);
        #endif
    #endif
    #if defined(HAVE_ECC) && defined(HAVE_X963_KDF) && (!defined(NO_AES) || \
            !defined(NO_SHA) || !defined(NO_SHA256) || defined(WOLFSSL_SHA512))
        byte*   eccCert     = NULL;
        byte*   eccPrivKey  = NULL;
        word32  eccCertSz;
        word32  eccPrivKeySz;
        #if !defined(NO_FILESYSTEM) && !defined(USE_CERT_BUFFERS_256)
            static const char* eccClientCert = "./certs/client-ecc-cert.der";
            static const char* eccClientKey = "./certs/ecc-client-key.der";
        #endif
    #endif
    /* Generic buffer size. */
    byte    output[ONEK_BUF];
    byte    decoded[sizeof(input)/sizeof(char)];
    int     decodedSz = 0;
#ifndef NO_FILESYSTEM
    XFILE certFile = XBADFILE;
    XFILE keyFile = XBADFILE;
#endif

#ifdef ECC_TIMING_RESISTANT
    XMEMSET(&rng, 0, sizeof(WC_RNG));
#endif

#if !defined(NO_RSA) && (!defined(NO_AES) || (!defined(NO_SHA) ||\
    !defined(NO_SHA256) || defined(WOLFSSL_SHA512)))
    /* RSA certs and keys. */
    #if defined(USE_CERT_BUFFERS_1024)
        rsaCertSz = (word32)sizeof_client_cert_der_1024;
        /* Allocate buffer space. */
        ExpectNotNull(rsaCert = (byte*)XMALLOC(rsaCertSz, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        /* Init buffer. */
        if (rsaCert != NULL) {
            XMEMCPY(rsaCert, client_cert_der_1024, rsaCertSz);
        }
        rsaPrivKeySz = (word32)sizeof_client_key_der_1024;
        ExpectNotNull(rsaPrivKey = (byte*)XMALLOC(rsaPrivKeySz, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        if (rsaPrivKey != NULL) {
            XMEMCPY(rsaPrivKey, client_key_der_1024, rsaPrivKeySz);
        }
    #elif defined(USE_CERT_BUFFERS_2048)
        rsaCertSz = (word32)sizeof_client_cert_der_2048;
        /* Allocate buffer */
        ExpectNotNull(rsaCert = (byte*)XMALLOC(rsaCertSz, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        /* Init buffer. */
        if (rsaCert != NULL) {
            XMEMCPY(rsaCert, client_cert_der_2048, rsaCertSz);
        }
        rsaPrivKeySz = (word32)sizeof_client_key_der_2048;
        ExpectNotNull(rsaPrivKey = (byte*)XMALLOC(rsaPrivKeySz, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        if (rsaPrivKey != NULL) {
            XMEMCPY(rsaPrivKey, client_key_der_2048, rsaPrivKeySz);
        }
    #else
        /* File system. */
        ExpectTrue((certFile = XFOPEN(rsaClientCert, "rb")) != XBADFILE);
        rsaCertSz = (word32)FOURK_BUF;
        ExpectNotNull(rsaCert = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectTrue((rsaCertSz = (word32)XFREAD(rsaCert, 1, rsaCertSz,
            certFile)) > 0);
        if (certFile != XBADFILE)
            XFCLOSE(certFile);
        ExpectTrue((keyFile = XFOPEN(rsaClientKey, "rb")) != XBADFILE);
        ExpectNotNull(rsaPrivKey = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        rsaPrivKeySz = (word32)FOURK_BUF;
        ExpectTrue((rsaPrivKeySz = (word32)XFREAD(rsaPrivKey, 1, rsaPrivKeySz,
            keyFile)) > 0);
        if (keyFile != XBADFILE)
            XFCLOSE(keyFile);
    #endif /* USE_CERT_BUFFERS */
#endif /* NO_RSA */

/* ECC */
#if defined(HAVE_ECC) && defined(HAVE_X963_KDF) && (!defined(NO_AES) || \
        !defined(NO_SHA) || !defined(NO_SHA256) || defined(WOLFSSL_SHA512))

    #ifdef USE_CERT_BUFFERS_256
        ExpectNotNull(eccCert = (byte*)XMALLOC(TWOK_BUF, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        /* Init buffer. */
        eccCertSz = (word32)sizeof_cliecc_cert_der_256;
        if (eccCert != NULL) {
            XMEMCPY(eccCert, cliecc_cert_der_256, eccCertSz);
        }
        ExpectNotNull(eccPrivKey = (byte*)XMALLOC(TWOK_BUF, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        eccPrivKeySz = (word32)sizeof_ecc_clikey_der_256;
        if (eccPrivKey != NULL) {
            XMEMCPY(eccPrivKey, ecc_clikey_der_256, eccPrivKeySz);
        }
    #else /* File system. */
        ExpectTrue((certFile = XFOPEN(eccClientCert, "rb")) != XBADFILE);
        eccCertSz = (word32)FOURK_BUF;
        ExpectNotNull(eccCert = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectTrue((eccCertSz = (word32)XFREAD(eccCert, 1, eccCertSz,
            certFile)) > 0);
        if (certFile != XBADFILE) {
            XFCLOSE(certFile);
        }
        ExpectTrue((keyFile = XFOPEN(eccClientKey, "rb")) != XBADFILE);
        eccPrivKeySz = (word32)FOURK_BUF;
        ExpectNotNull(eccPrivKey = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectTrue((eccPrivKeySz = (word32)XFREAD(eccPrivKey, 1, eccPrivKeySz,
            keyFile)) > 0);
        if (keyFile != XBADFILE) {
            XFCLOSE(keyFile);
        }
    #endif /* USE_CERT_BUFFERS_256 */
#endif /* END HAVE_ECC */

#ifndef NO_FILESYSTEM
    /* Silence. */
    (void)keyFile;
    (void)certFile;
#endif

    {
    const pkcs7EnvelopedVector testVectors[] = {
    /* DATA is a global variable defined in the makefile. */
#if !defined(NO_RSA)
    #ifndef NO_DES3
        {(byte*)input, (word32)(sizeof(input)/sizeof(char)), DATA, DES3b, 0, 0,
            rsaCert, rsaCertSz, rsaPrivKey, rsaPrivKeySz},
    #endif /* NO_DES3 */
    #if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(HAVE_AES_KEYWRAP)
        #ifdef WOLFSSL_AES_128
        {(byte*)input, (word32)(sizeof(input)/sizeof(char)), DATA, AES128CBCb,
            0, 0, rsaCert, rsaCertSz, rsaPrivKey, rsaPrivKeySz},
        #endif
        #ifdef WOLFSSL_AES_192
        {(byte*)input, (word32)(sizeof(input)/sizeof(char)), DATA, AES192CBCb,
            0, 0, rsaCert, rsaCertSz, rsaPrivKey, rsaPrivKeySz},
        #endif
        #ifdef WOLFSSL_AES_256
        {(byte*)input, (word32)(sizeof(input)/sizeof(char)), DATA, AES256CBCb,
            0, 0, rsaCert, rsaCertSz, rsaPrivKey, rsaPrivKeySz},
        #endif
    #endif /* NO_AES && HAVE_AES_CBC */

#endif /* NO_RSA */
#if defined(HAVE_ECC) && defined(HAVE_X963_KDF)
    #if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(HAVE_AES_KEYWRAP)
        #if !defined(NO_SHA) && defined(WOLFSSL_AES_128)
            {(byte*)input, (word32)(sizeof(input)/sizeof(char)), DATA,
                AES128CBCb, AES128_WRAP, dhSinglePass_stdDH_sha1kdf_scheme,
                eccCert, eccCertSz, eccPrivKey, eccPrivKeySz},
        #endif
        #if defined(WOLFSSL_SHA224) && defined(WOLFSSL_AES_128)
            {(byte*)input, (word32)(sizeof(input)/sizeof(char)), DATA,
                AES128CBCb, AES128_WRAP, dhSinglePass_stdDH_sha224kdf_scheme,
                eccCert, eccCertSz, eccPrivKey, eccPrivKeySz},
        #endif
        #if !defined(NO_SHA256) && defined(WOLFSSL_AES_256)
            {(byte*)input, (word32)(sizeof(input)/sizeof(char)), DATA,
                AES256CBCb, AES256_WRAP, dhSinglePass_stdDH_sha256kdf_scheme,
                eccCert, eccCertSz, eccPrivKey, eccPrivKeySz},
        #endif
        #if defined(WOLFSSL_SHA512) && defined(WOLFSSL_AES_256)
            {(byte*)input, (word32)(sizeof(input)/sizeof(char)), DATA,
                AES256CBCb, AES256_WRAP, dhSinglePass_stdDH_sha512kdf_scheme,
                eccCert, eccCertSz, eccPrivKey, eccPrivKeySz},
        #endif
    #endif /* NO_AES && HAVE_AES_CBC && HAVE_AES_KEYWRAP */
#endif /* END HAVE_ECC */
    }; /* END pkcs7EnvelopedVector */

#ifdef ECC_TIMING_RESISTANT
    ExpectIntEQ(wc_InitRng(&rng), 0);
#endif

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, testDevId), 0);

    testSz = (int)sizeof(testVectors)/(int)sizeof(pkcs7EnvelopedVector);
    for (i = 0; i < testSz; i++) {
    #if defined(ASN_BER_TO_DER) && !defined(NO_PKCS7_STREAM)
        encodeSignedDataStream strm;

        /* test setting stream mode, the first one using IO callbacks */
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (testVectors + i)->cert,
                                    (word32)(testVectors + i)->certSz), 0);
        if (pkcs7 != NULL) {
        #ifdef ECC_TIMING_RESISTANT
            pkcs7->rng = &rng;
        #endif

            if (i != 0)
                pkcs7->content       = (byte*)(testVectors + i)->content;
            pkcs7->contentSz     = (testVectors + i)->contentSz;
            pkcs7->contentOID    = (testVectors + i)->contentOID;
            pkcs7->encryptOID    = (testVectors + i)->encryptOID;
            pkcs7->keyWrapOID    = (testVectors + i)->keyWrapOID;
            pkcs7->keyAgreeOID   = (testVectors + i)->keyAgreeOID;
            pkcs7->privateKey    = (testVectors + i)->privateKey;
            pkcs7->privateKeySz  = (testVectors + i)->privateKeySz;
        }

        if (i == 0) {
            XMEMSET(&strm, 0, sizeof(strm));
            strm.in = (byte*)(testVectors + i)->content;
            strm.chunkSz = FOURK_BUF;
            ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, GetContentCB,
                StreamOutputCB, (void*)&strm), 0);
            encodedSz = wc_PKCS7_EncodeEnvelopedData(pkcs7, NULL, 0);
        }
        else {
            ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL, NULL, NULL), 0);
            encodedSz = wc_PKCS7_EncodeEnvelopedData(pkcs7, output,
                (word32)sizeof(output));
        }

        switch ((testVectors + i)->encryptOID) {
        #ifndef NO_DES3
            case DES3b:
            case DESb:
                ExpectIntEQ(encodedSz, WC_NO_ERR_TRACE(BAD_FUNC_ARG));
                break;
        #endif
        #ifdef HAVE_AESCCM
        #ifdef WOLFSSL_AES_128
            case AES128CCMb:
                ExpectIntEQ(encodedSz, WC_NO_ERR_TRACE(BAD_FUNC_ARG));
                break;
        #endif
        #ifdef WOLFSSL_AES_192
            case AES192CCMb:
                ExpectIntEQ(encodedSz, WC_NO_ERR_TRACE(BAD_FUNC_ARG));
                break;
        #endif
        #ifdef WOLFSSL_AES_256
            case AES256CCMb:
                ExpectIntEQ(encodedSz, WC_NO_ERR_TRACE(BAD_FUNC_ARG));
                break;
        #endif
        #endif
            default:
                ExpectIntGE(encodedSz, 0);
        }

        if (encodedSz > 0) {
            if (i == 0) {
                decodedSz = wc_PKCS7_DecodeEnvelopedData(pkcs7,
                    strm.out, (word32)encodedSz, decoded,
                    (word32)sizeof(decoded));
            }
            else {
                decodedSz = wc_PKCS7_DecodeEnvelopedData(pkcs7, output,
                    (word32)encodedSz, decoded, (word32)sizeof(decoded));
            }
            ExpectIntGE(decodedSz, 0);
            /* Verify the size of each buffer. */
            ExpectIntEQ((word32)sizeof(input)/sizeof(char), decodedSz);
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    #endif

        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (testVectors + i)->cert,
                                    (word32)(testVectors + i)->certSz), 0);
        if (pkcs7 != NULL) {
#ifdef ECC_TIMING_RESISTANT
            pkcs7->rng = &rng;
#endif

            pkcs7->content       = (byte*)(testVectors + i)->content;
            pkcs7->contentSz     = (testVectors + i)->contentSz;
            pkcs7->contentOID    = (testVectors + i)->contentOID;
            pkcs7->encryptOID    = (testVectors + i)->encryptOID;
            pkcs7->keyWrapOID    = (testVectors + i)->keyWrapOID;
            pkcs7->keyAgreeOID   = (testVectors + i)->keyAgreeOID;
            pkcs7->privateKey    = (testVectors + i)->privateKey;
            pkcs7->privateKeySz  = (testVectors + i)->privateKeySz;
        }

    #ifdef ASN_BER_TO_DER
        /* test without setting stream mode */
        ExpectIntEQ(wc_PKCS7_GetStreamMode(pkcs7), 0);
    #endif

        ExpectIntGE(wc_PKCS7_EncodeEnvelopedData(pkcs7, output,
            (word32)sizeof(output)), 0);

        decodedSz = wc_PKCS7_DecodeEnvelopedData(pkcs7, output,
            (word32)sizeof(output), decoded, (word32)sizeof(decoded));
        ExpectIntGE(decodedSz, 0);
        /* Verify the size of each buffer. */
        ExpectIntEQ((word32)sizeof(input)/sizeof(char), decodedSz);

        /* Don't free the last time through the loop. */
        if (i < testSz - 1) {
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        }
    }  /* END test loop. */
    }

    /* Test bad args. */
    ExpectIntEQ(wc_PKCS7_EncodeEnvelopedData(NULL, output,
                    (word32)sizeof(output)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_EncodeEnvelopedData(pkcs7, NULL,
                    (word32)sizeof(output)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_EncodeEnvelopedData(pkcs7, output, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Decode.  */
    ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(NULL, output,
        (word32)sizeof(output), decoded, (word32)sizeof(decoded)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, output,
        (word32)sizeof(output), NULL, (word32)sizeof(decoded)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, output,
        (word32)sizeof(output), decoded, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, NULL,
        (word32)sizeof(output), decoded, (word32)sizeof(decoded)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, output, 0, decoded,
        (word32)sizeof(decoded)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Should get a return of BAD_FUNC_ARG with structure data. Order matters.*/
#if defined(HAVE_ECC) && !defined(NO_AES) && defined(HAVE_AES_CBC) && \
    defined(HAVE_AES_KEYWRAP) && defined(HAVE_X963_KDF)
    /* only a failure for KARI test cases */
    if (pkcs7 != NULL) {
        tempWrd32 = pkcs7->singleCertSz;
        pkcs7->singleCertSz = 0;
    }
    #if defined(WOLFSSL_ASN_TEMPLATE)
    ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, output,
        (word32)sizeof(output), decoded, (word32)sizeof(decoded)),
        WC_NO_ERR_TRACE(BUFFER_E));
    #else
    ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, output,
        (word32)sizeof(output), decoded, (word32)sizeof(decoded)),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    #endif
    if (pkcs7 != NULL) {
        pkcs7->singleCertSz = tempWrd32;

        tmpBytePtr = pkcs7->singleCert;
        pkcs7->singleCert = NULL;
    }
  #ifndef NO_RSA
    /* With singleCert cleared no KeyTransRecipientInfo can match, so the
     * decode says so. Was ASN_PARSE_E before the search was bounded by the
     * RecipientInfo set. State resets, so re-decode starts from scratch. */
    ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, output,
        (word32)sizeof(output), decoded, (word32)sizeof(decoded)),
        WC_NO_ERR_TRACE(PKCS7_RECIP_E));
  #endif /* !NO_RSA */
    if (pkcs7 != NULL) {
        pkcs7->singleCert = tmpBytePtr;
    }
#endif
#ifdef HAVE_AES_KEYWRAP
    /* output only holds an encoding if a test vector was compiled in. */
    if (pkcs7 != NULL && testSz > 0) {
        tempWrd32 = pkcs7->privateKeySz;
        pkcs7->privateKeySz = 0;
        ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, output,
            (word32)sizeof(output), decoded, (word32)sizeof(decoded)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        pkcs7->privateKeySz = tempWrd32;

        tmpBytePtr = pkcs7->privateKey;
        pkcs7->privateKey = NULL;
        ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, output,
            (word32)sizeof(output), decoded, (word32)sizeof(decoded)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        pkcs7->privateKey = tmpBytePtr;
    }
#endif

    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) && \
    defined(HAVE_AES_KEYWRAP)
    /* test of decrypt callback with KEKRI enveloped data */
    {
        int envelopedSz = 0;
        const byte keyId[] = { 0x00 };

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        if (pkcs7 != NULL) {
            pkcs7->content      = (byte*)input;
            pkcs7->contentSz    = (word32)(sizeof(input)/sizeof(char));
            pkcs7->contentOID   = DATA;
            pkcs7->encryptOID   = AES256CBCb;
        }
        ExpectIntGT(wc_PKCS7_AddRecipient_KEKRI(pkcs7, AES256_WRAP,
                    (byte*)defKey, sizeof(defKey), (byte*)keyId,
                    sizeof(keyId), NULL, NULL, 0, NULL, 0, 0), 0);
        ExpectIntEQ(wc_PKCS7_SetSignerIdentifierType(pkcs7, CMS_SKID), 0);
        ExpectIntGT((envelopedSz = wc_PKCS7_EncodeEnvelopedData(pkcs7, output,
                        (word32)sizeof(output))), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        /* decode envelopedData */
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_SetWrapCEKCb(pkcs7, myCEKwrapFunc), 0);
        ExpectIntEQ(wc_PKCS7_SetDecodeEncryptedCb(pkcs7, myDecryptionFunc), 0);
        ExpectIntGT((decodedSz = wc_PKCS7_DecodeEnvelopedData(pkcs7, output,
                        (word32)envelopedSz, decoded, sizeof(decoded))), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }
#endif /* !NO_AES && HAVE_AES_CBC && WOLFSSL_AES_256 && HAVE_AES_KEYWRAP */

#ifndef NO_RSA
    XFREE(rsaCert, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(rsaPrivKey, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif /* NO_RSA */
#if defined(HAVE_ECC) && defined(HAVE_X963_KDF)
    XFREE(eccCert, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(eccPrivKey, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif /* HAVE_ECC */

#ifdef ECC_TIMING_RESISTANT
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif

#if defined(USE_CERT_BUFFERS_2048) && !defined(NO_DES3) && \
    !defined(NO_RSA) && !defined(NO_SHA)
    {
        byte   out[7];
        byte   *cms = NULL;
        word32 cmsSz;
        XFILE  cmsFile = XBADFILE;

        XMEMSET(out, 0, sizeof(out));
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectTrue((cmsFile = XFOPEN("./certs/test/ktri-keyid-cms.msg", "rb"))
            != XBADFILE);
        cmsSz = (word32)FOURK_BUF;
        ExpectNotNull(cms = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectTrue((cmsSz = (word32)XFREAD(cms, 1, cmsSz, cmsFile)) > 0);
        if (cmsFile != XBADFILE)
            XFCLOSE(cmsFile);

        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048), 0);
        if (pkcs7 != NULL) {
            pkcs7->privateKey   = (byte*)client_key_der_2048;
            pkcs7->privateKeySz = sizeof_client_key_der_2048;
        }
        ExpectIntLT(wc_PKCS7_DecodeEnvelopedData(pkcs7, cms, cmsSz, out,
            2), 0);
        ExpectIntGT(wc_PKCS7_DecodeEnvelopedData(pkcs7, cms, cmsSz, out,
            sizeof(out)), 0);
        XFREE(cms, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        ExpectIntEQ(XMEMCMP(out, "test", 4), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }
#endif /* USE_CERT_BUFFERS_2048 && !NO_DES3 && !NO_RSA && !NO_SHA */
#endif /* HAVE_PKCS7 */
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_EncodeDecodeEnvelopedData() */

/*
 * The BER streaming encoder encrypts the content one 4096-byte octet chunk at a
 * time into a working buffer, and the final chunk additionally carries the
 * block cipher pad. Content that is an exact multiple of the chunk length makes
 * that last chunk the largest one the buffer has to hold. Round-trip such sizes.
 */
int test_wc_PKCS7_stream_encode_chunk_boundary(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_AES) && \
    defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) && \
    defined(ASN_BER_TO_DER) && !defined(NO_PKCS7_STREAM)
    /* multiples of the encoder's private BER_OCTET_LENGTH (4096) */
    static const word32 contentSizes[] = { 4096, 8192 };
    word32 i;
    #if defined(USE_CERT_BUFFERS_2048)
        byte   cert[sizeof(client_cert_der_2048)];
        byte   key[sizeof(client_key_der_2048)];
        word32 certSz = (word32)sizeof(cert);
        word32 keySz  = (word32)sizeof(key);

        XMEMCPY(cert, client_cert_der_2048, certSz);
        XMEMCPY(key, client_key_der_2048, keySz);
    #elif defined(USE_CERT_BUFFERS_1024)
        byte   cert[sizeof(client_cert_der_1024)];
        byte   key[sizeof(client_key_der_1024)];
        word32 certSz = (word32)sizeof(cert);
        word32 keySz  = (word32)sizeof(key);

        XMEMCPY(cert, client_cert_der_1024, certSz);
        XMEMCPY(key, client_key_der_1024, keySz);
    #else
        /* cert file is larger than ONEK_BUF */
        byte   cert[TWOK_BUF];
        byte   key[ONEK_BUF];
        word32 certSz = 0;
        word32 keySz  = 0;
        XFILE  fp = XBADFILE;

        ExpectTrue((fp = XFOPEN("./certs/1024/client-cert.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(certSz = (word32)XFREAD(cert, 1, sizeof(cert), fp), 0);
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }
        ExpectTrue((fp = XFOPEN("./certs/1024/client-key.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(keySz = (word32)XFREAD(key, 1, sizeof(key), fp), 0);
        if (fp != XBADFILE)
            XFCLOSE(fp);
    #endif

    for (i = 0; i < (word32)XELEM_CNT(contentSizes); i++) {
        PKCS7* pkcs7 = NULL;
        byte*  content = NULL;
        byte*  ber = NULL;
        byte*  plain = NULL;
        word32 contentSz = contentSizes[i];
        word32 berBufSz = contentSz + FOURK_BUF;
        int    encSz = 0;
        word32 j;

        ExpectNotNull(content = (byte*)XMALLOC(contentSz, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectNotNull(ber = (byte*)XMALLOC(berBufSz, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectNotNull(plain = (byte*)XMALLOC(contentSz, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        if (content != NULL) {
            for (j = 0; j < contentSz; j++)
                content[j] = (byte)j;
        }

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);
        if (pkcs7 != NULL) {
            pkcs7->content      = content;
            pkcs7->contentSz    = contentSz;
            pkcs7->contentOID   = DATA;
            pkcs7->encryptOID   = AES256CBCb;
            pkcs7->privateKey   = key;
            pkcs7->privateKeySz = keySz;
        }
        ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL, NULL, NULL), 0);
        ExpectIntGT((encSz = wc_PKCS7_EncodeEnvelopedData(pkcs7, ber,
            berBufSz)), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        /* decode back: a mis-sized or mis-split chunk shows up as corrupt
         * plaintext or a parse failure */
        if (encSz > 0) {
            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);
            if (pkcs7 != NULL) {
                pkcs7->privateKey   = key;
                pkcs7->privateKeySz = keySz;
            }
            ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, ber, (word32)encSz,
                plain, contentSz), (int)contentSz);
            ExpectIntEQ(XMEMCMP(plain, content, contentSz), 0);
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }

        XFREE(content, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(ber, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(plain, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_stream_encode_chunk_boundary() */


#if defined(HAVE_PKCS7) && defined(HAVE_ECC) && defined(HAVE_X963_KDF) && \
    !defined(NO_SHA256) && defined(WOLFSSL_AES_256) && defined(HAVE_AES_CBC)
static int wasAESKeyWrapCbCalled = 0;
static int wasAESKeyUnwrapCbCalled = 0;

static int testAESKeyWrapUnwrapCb(const byte* key, word32 keySz,
        const byte* in, word32 inSz, int wrap, byte* out, word32 outSz)
{
    (void)key;
    (void)keySz;
    (void)wrap;
    if (wrap)
        wasAESKeyWrapCbCalled = 1;
    else
        wasAESKeyUnwrapCbCalled = 1;
    XMEMSET(out, 0xEE, outSz);
    if (inSz <= outSz) {
        XMEMCPY(out, in, inSz);
    }
    return inSz;
}
#endif


/*
 * Test custom AES key wrap/unwrap callback
 */
int test_wc_PKCS7_SetAESKeyWrapUnwrapCb(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(HAVE_ECC) && defined(HAVE_X963_KDF) && \
    !defined(NO_SHA256) && defined(WOLFSSL_AES_256) && defined(HAVE_AES_CBC)
    static const char input[] = "Test input for AES key wrapping";
    PKCS7 * pkcs7 = NULL;
    byte * eccCert = NULL;
    byte * eccPrivKey = NULL;
    word32 eccCertSz = 0;
    word32 eccPrivKeySz = 0;
    byte output[ONEK_BUF];
    byte decoded[sizeof(input)/sizeof(char)];
    int decodedSz = 0;
#ifdef ECC_TIMING_RESISTANT
    WC_RNG rng;
#endif

#ifdef ECC_TIMING_RESISTANT
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);
#endif

/* Load test certs */
#ifdef USE_CERT_BUFFERS_256
    ExpectNotNull(eccCert = (byte*)XMALLOC(TWOK_BUF, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    /* Init buffer. */
    eccCertSz = (word32)sizeof_cliecc_cert_der_256;
    if (eccCert != NULL) {
        XMEMCPY(eccCert, cliecc_cert_der_256, eccCertSz);
    }
    ExpectNotNull(eccPrivKey = (byte*)XMALLOC(TWOK_BUF, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    eccPrivKeySz = (word32)sizeof_ecc_clikey_der_256;
    if (eccPrivKey != NULL) {
        XMEMCPY(eccPrivKey, ecc_clikey_der_256, eccPrivKeySz);
    }
#else /* File system. */
    ExpectTrue((certFile = XFOPEN(eccClientCert, "rb")) != XBADFILE);
    eccCertSz = (word32)FOURK_BUF;
    ExpectNotNull(eccCert = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectTrue((eccCertSz = (word32)XFREAD(eccCert, 1, eccCertSz,
        certFile)) > 0);
    if (certFile != XBADFILE) {
        XFCLOSE(certFile);
    }
    ExpectTrue((keyFile = XFOPEN(eccClientKey, "rb")) != XBADFILE);
    eccPrivKeySz = (word32)FOURK_BUF;
    ExpectNotNull(eccPrivKey = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectTrue((eccPrivKeySz = (word32)XFREAD(eccPrivKey, 1, eccPrivKeySz,
        keyFile)) > 0);
    if (keyFile != XBADFILE) {
        XFCLOSE(keyFile);
    }
#endif /* USE_CERT_BUFFERS_256 */

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, eccCert, eccCertSz), 0);
    if (pkcs7 != NULL) {
        pkcs7->content = (byte*)input;
        pkcs7->contentSz = sizeof(input);
        pkcs7->contentOID = DATA;
        pkcs7->encryptOID = AES256CBCb;
        pkcs7->keyWrapOID = AES256_WRAP;
        pkcs7->keyAgreeOID = dhSinglePass_stdDH_sha256kdf_scheme;
        pkcs7->privateKey = eccPrivKey;
        pkcs7->privateKeySz = eccPrivKeySz;
        pkcs7->singleCert = eccCert;
        pkcs7->singleCertSz = (word32)eccCertSz;
#ifdef ECC_TIMING_RESISTANT
        pkcs7->rng = &rng;
#endif
    }

    /* Test custom AES key wrap/unwrap callback */
    ExpectIntEQ(wc_PKCS7_SetAESKeyWrapUnwrapCb(pkcs7, testAESKeyWrapUnwrapCb), 0);

    ExpectIntGE(wc_PKCS7_EncodeEnvelopedData(pkcs7, output,
        (word32)sizeof(output)), 0);

    decodedSz = wc_PKCS7_DecodeEnvelopedData(pkcs7, output,
        (word32)sizeof(output), decoded, (word32)sizeof(decoded));
    ExpectIntGE(decodedSz, 0);
    /* Verify the size of each buffer. */
    ExpectIntEQ((word32)sizeof(input)/sizeof(char), decodedSz);

    ExpectIntEQ(wasAESKeyWrapCbCalled, 1);
    ExpectIntEQ(wasAESKeyUnwrapCbCalled, 1);

    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    XFREE(eccCert, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(eccPrivKey, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#ifdef ECC_TIMING_RESISTANT
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
#endif
    return EXPECT_RESULT();
}

/* Open one message as each of its two recipients. Decoding as the second is
 * what exercises the walk past a RecipientInfo that is not the reader's;
 * decoding as the first passes even with the search unbounded. */
int test_wc_PKCS7_MultipleRecipients(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_AES) && \
    defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) && \
    !defined(NO_FILESYSTEM) && !defined(NO_SHA256)
    byte* cert1 = NULL;
    byte* key1  = NULL;
    byte* cert2 = NULL;
    byte* key2  = NULL;
    byte* cert3 = NULL;
    byte* key3  = NULL;
    byte* out   = NULL;
    byte* out3  = NULL;
    byte decoded[128];
    word32 cert1Sz = 0, key1Sz = 0, cert2Sz = 0, key2Sz = 0;
    word32 cert3Sz = 0, key3Sz = 0;
    XFILE f = XBADFILE;
    int outSz = 4096;
    int encodedSz = 0;
    int encoded3Sz = 0;
    int b, i, j, k;
#ifndef NO_PKCS7_STREAM
    const int chunks[] = { 1, 13, 32 };
#endif
    WOLFSSL_SMALL_STACK_STATIC const byte content[] = {
        0x74,0x77,0x6F,0x20,0x6F,0x66,0x20,0x75,0x73   /* "two of us" */
    };

    cert1Sz = key1Sz = cert2Sz = key2Sz = FOURK_BUF;
    cert3Sz = key3Sz = FOURK_BUF;
    ExpectNotNull(cert1 = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(key1 = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(cert2 = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(key2 = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(cert3 = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(key3 = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(out = (byte*)XMALLOC((size_t)outSz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(out3 = (byte*)XMALLOC((size_t)outSz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));

    ExpectTrue((f = XFOPEN("./certs/client-cert.der", "rb")) != XBADFILE);
    ExpectTrue((cert1Sz = (word32)XFREAD(cert1, 1, cert1Sz, f)) > 0);
    if (f != XBADFILE) { XFCLOSE(f); f = XBADFILE; }
    ExpectTrue((f = XFOPEN("./certs/client-key.der", "rb")) != XBADFILE);
    ExpectTrue((key1Sz = (word32)XFREAD(key1, 1, key1Sz, f)) > 0);
    if (f != XBADFILE) { XFCLOSE(f); f = XBADFILE; }
    ExpectTrue((f = XFOPEN("./certs/ca-cert.der", "rb")) != XBADFILE);
    ExpectTrue((cert2Sz = (word32)XFREAD(cert2, 1, cert2Sz, f)) > 0);
    if (f != XBADFILE) { XFCLOSE(f); f = XBADFILE; }
    ExpectTrue((f = XFOPEN("./certs/ca-key.der", "rb")) != XBADFILE);
    ExpectTrue((key2Sz = (word32)XFREAD(key2, 1, key2Sz, f)) > 0);
    if (f != XBADFILE) { XFCLOSE(f); f = XBADFILE; }
    /* a stranger to the message: issued by a different CA, so it matches
     * neither recipient identifier */
    ExpectTrue((f = XFOPEN("./certs/1024/client-cert.der", "rb")) != XBADFILE);
    ExpectTrue((cert3Sz = (word32)XFREAD(cert3, 1, cert3Sz, f)) > 0);
    if (f != XBADFILE) { XFCLOSE(f); f = XBADFILE; }
    ExpectTrue((f = XFOPEN("./certs/1024/client-key.der", "rb")) != XBADFILE);
    ExpectTrue((key3Sz = (word32)XFREAD(key3, 1, key3Sz, f)) > 0);
    if (f != XBADFILE) { XFCLOSE(f); f = XBADFILE; }

    /* j == 0: EnvelopedData, j == 1: AuthEnvelopedData */
    for (j = 0; j < 2; j++) {
    #ifndef HAVE_AESGCM
        if (j == 1)
            continue;
    #endif
        if (EXPECT_FAIL())
            break;
        /* build the bundles; b == 1 repeats cert1 so cert2 is in the middle */
        for (b = 0; b < 2; b++) {
            wc_PKCS7* pkcs7 = NULL;
            byte* enc = (b == 0) ? out : out3;
            int encSz = 0;

            if (EXPECT_FAIL())
                break;

            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
            if (pkcs7 != NULL) {
                pkcs7->content    = (byte*)content;
                pkcs7->contentSz  = (word32)sizeof(content);
                pkcs7->contentOID = DATA;
            #ifdef HAVE_AESGCM
                pkcs7->encryptOID = (j == 1) ? AES256GCMb : AES256CBCb;
            #else
                pkcs7->encryptOID = AES256CBCb;
            #endif
            }
            ExpectIntGT(wc_PKCS7_AddRecipient_KTRI(pkcs7, cert1, cert1Sz, 0),
                0);
            ExpectIntGT(wc_PKCS7_AddRecipient_KTRI(pkcs7, cert2, cert2Sz, 0),
                0);
            if (b == 1) {
                ExpectIntGT(wc_PKCS7_AddRecipient_KTRI(pkcs7, cert1, cert1Sz,
                    0), 0);
            }
        #ifdef HAVE_AESGCM
            if (j == 1) {
                ExpectIntGT(encSz = wc_PKCS7_EncodeAuthEnvelopedData(pkcs7,
                    enc, (word32)outSz), 0);
            }
            else
        #endif
            {
                ExpectIntGT(encSz = wc_PKCS7_EncodeEnvelopedData(pkcs7, enc,
                    (word32)outSz), 0);
            }
            if (b == 0)
                encodedSz = encSz;
            else
                encoded3Sz = encSz;
            wc_PKCS7_Free(pkcs7);
        }

        /* each recipient, then cert2 as the middle one of three */
        for (i = 0; i < 3; i++) {
            wc_PKCS7* pkcs7 = NULL;
            byte* msg = (i == 2) ? out3 : out;
            int msgSz = (i == 2) ? encoded3Sz : encodedSz;
            byte* useCert = (i == 0) ? cert1 : cert2;
            byte* useKey  = (i == 0) ? key1  : key2;
            word32 useCertSz = (i == 0) ? cert1Sz : cert2Sz;
            word32 useKeySz  = (i == 0) ? key1Sz  : key2Sz;
            int decSz = 0;

            if (EXPECT_FAIL())
                break;

            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            /* the recipient identifier is matched against this certificate */
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, useCert, useCertSz), 0);
            if (pkcs7 != NULL) {
                pkcs7->privateKey   = useKey;
                pkcs7->privateKeySz = useKeySz;
            }
            XMEMSET(decoded, 0, sizeof(decoded));
        #ifdef HAVE_AESGCM
            if (j == 1) {
                ExpectIntGT(decSz = wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, msg,
                    (word32)msgSz, decoded, sizeof(decoded)), 0);
            }
            else
        #endif
            {
                ExpectIntGT(decSz = wc_PKCS7_DecodeEnvelopedData(pkcs7, msg,
                    (word32)msgSz, decoded, sizeof(decoded)), 0);
            }
            ExpectIntEQ(decSz, (int)sizeof(content));
            ExpectIntEQ(XMEMCMP(decoded, content, sizeof(content)), 0);
            if (pkcs7 != NULL) {
                pkcs7->privateKey = NULL;
                pkcs7->privateKeySz = 0;
            }
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;

        #ifndef NO_PKCS7_STREAM
            /* again in chunks, so the walk and the step over the rest of
             * the set run on a shifting stream buffer */
            for (k = 0; k < (int)(sizeof(chunks) / sizeof(chunks[0])); k++) {
                int fed = 0;
                int chunk = chunks[k];
                int streamSz = -1;

                if (EXPECT_FAIL())
                    break;

                ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
                ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, useCert, useCertSz),
                    0);
                if (pkcs7 != NULL) {
                    pkcs7->privateKey   = useKey;
                    pkcs7->privateKeySz = useKeySz;
                }
                XMEMSET(decoded, 0, sizeof(decoded));

                while ((pkcs7 != NULL) && (fed < msgSz)) {
                    int n = ((msgSz - fed) < chunk) ? (msgSz - fed) : chunk;
                #ifdef HAVE_AESGCM
                    if (j == 1) {
                        streamSz = wc_PKCS7_DecodeAuthEnvelopedData(pkcs7,
                            msg + fed, (word32)n, decoded, sizeof(decoded));
                    }
                    else
                #endif
                    {
                        streamSz = wc_PKCS7_DecodeEnvelopedData(pkcs7,
                            msg + fed, (word32)n, decoded, sizeof(decoded));
                    }
                    fed += n;
                    if (streamSz != WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E))
                        break;
                }

                ExpectIntEQ(streamSz, (int)sizeof(content));
                ExpectIntEQ(XMEMCMP(decoded, content, sizeof(content)), 0);
                if (pkcs7 != NULL) {
                    pkcs7->privateKey = NULL;
                    pkcs7->privateKeySz = 0;
                }
                wc_PKCS7_Free(pkcs7);
            }
        #endif /* !NO_PKCS7_STREAM */
        }

        /* A reader who is none of the recipients must be told so, whole or
         * in chunks. */
        if (!EXPECT_FAIL()) {
            wc_PKCS7* pkcs7 = NULL;
            int wholeSz = 0;

            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert3, cert3Sz), 0);
            if (pkcs7 != NULL) {
                pkcs7->privateKey   = key3;
                pkcs7->privateKeySz = key3Sz;
            }
        #ifdef HAVE_AESGCM
            if (j == 1) {
                wholeSz = wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, out,
                    (word32)encodedSz, decoded, sizeof(decoded));
            }
            else
        #endif
            {
                wholeSz = wc_PKCS7_DecodeEnvelopedData(pkcs7, out,
                    (word32)encodedSz, decoded, sizeof(decoded));
            }
            ExpectIntEQ(wholeSz, WC_NO_ERR_TRACE(PKCS7_RECIP_E));
            if (pkcs7 != NULL) {
                pkcs7->privateKey = NULL;
                pkcs7->privateKeySz = 0;
            }
            wc_PKCS7_Free(pkcs7);
        }

    #ifndef NO_PKCS7_STREAM
        /* Fed in chunks the walk has to keep its bound across the buffer
         * shifts each rejected recipient makes, or it runs on into the
         * EncryptedContentInfo and answers ASN_PARSE_E instead. */
        if (!EXPECT_FAIL()) {
            wc_PKCS7* pkcs7 = NULL;
            int fed = 0;
            int chunk = 128;
            int streamSz = -1;

            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert3, cert3Sz), 0);
            if (pkcs7 != NULL) {
                pkcs7->privateKey   = key3;
                pkcs7->privateKeySz = key3Sz;
            }

            while ((pkcs7 != NULL) && (fed < encodedSz)) {
                int n = ((encodedSz - fed) < chunk) ? (encodedSz - fed)
                                                    : chunk;
            #ifdef HAVE_AESGCM
                if (j == 1) {
                    streamSz = wc_PKCS7_DecodeAuthEnvelopedData(pkcs7,
                        out + fed, (word32)n, decoded, sizeof(decoded));
                }
                else
            #endif
                {
                    streamSz = wc_PKCS7_DecodeEnvelopedData(pkcs7, out + fed,
                        (word32)n, decoded, sizeof(decoded));
                }
                fed += n;
                if (streamSz != WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E))
                    break;
            }

            ExpectIntEQ(streamSz, WC_NO_ERR_TRACE(PKCS7_RECIP_E));
            if (pkcs7 != NULL) {
                pkcs7->privateKey = NULL;
                pkcs7->privateKeySz = 0;
            }
            wc_PKCS7_Free(pkcs7);
        }
    #endif /* !NO_PKCS7_STREAM */

        /* A set one byte short leaves the last RecipientInfo running into
         * the EncryptedContentInfo; whole and in chunks. */
        for (k = 0; k < 2; k++) {
            wc_PKCS7* pkcs7 = NULL;
            int setOff = 0;
            int setLen;
            int fed = 0;
            int chunk = (k == 0) ? encodedSz : 128;
            int shortSz = -1;

            if (EXPECT_FAIL())
                break;

            /* version 0, then the SET with a two-byte length */
            for (i = 0; i + 7 <= encodedSz; i++) {
                if ((out[i] == 0x02) && (out[i + 1] == 0x01) &&
                        (out[i + 2] == 0x00) && (out[i + 3] == 0x31) &&
                        (out[i + 4] == 0x82)) {
                    setOff = i + 5;
                    break;
                }
            }
            ExpectIntGT(setOff, 0);
            XMEMCPY(out3, out, (size_t)encodedSz);
            setLen = ((int)out3[setOff] << 8) | out3[setOff + 1];
            setLen--;
            out3[setOff]     = (byte)(setLen >> 8);
            out3[setOff + 1] = (byte)setLen;

            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert3, cert3Sz), 0);
            if (pkcs7 != NULL) {
                pkcs7->privateKey   = key3;
                pkcs7->privateKeySz = key3Sz;
            }
            while ((pkcs7 != NULL) && (fed < encodedSz)) {
                int n = ((encodedSz - fed) < chunk) ? (encodedSz - fed)
                                                    : chunk;
            #ifdef HAVE_AESGCM
                if (j == 1) {
                    shortSz = wc_PKCS7_DecodeAuthEnvelopedData(pkcs7,
                        out3 + fed, (word32)n, decoded, sizeof(decoded));
                }
                else
            #endif
                {
                    shortSz = wc_PKCS7_DecodeEnvelopedData(pkcs7, out3 + fed,
                        (word32)n, decoded, sizeof(decoded));
                }
                fed += n;
                if (shortSz != WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E))
                    break;
            }
            ExpectIntEQ(shortSz, WC_NO_ERR_TRACE(ASN_PARSE_E));
            if (pkcs7 != NULL) {
                pkcs7->privateKey = NULL;
                pkcs7->privateKeySz = 0;
            }
            wc_PKCS7_Free(pkcs7);
        }
    }

#if defined(ASN_BER_TO_DER) && !defined(NO_PKCS7_STREAM)
    /* Indefinite length gives the decoder only an estimate of where the
     * message ends; reading as cert2 walks past cert1 beyond that estimate. */
    if (!EXPECT_FAIL()) {
        wc_PKCS7* pkcs7 = NULL;
        int first;
        int eciOff = 0;
        /* id-data, the EncryptedContentInfo's contentType */
        WOLFSSL_SMALL_STACK_STATIC const byte dataOid[] = {
            0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x07,0x01
        };

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
        if (pkcs7 != NULL) {
            pkcs7->content    = (byte*)content;
            pkcs7->contentSz  = (word32)sizeof(content);
            pkcs7->contentOID = DATA;
            pkcs7->encryptOID = AES256CBCb;
        }
        ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL, NULL, NULL), 0);
        ExpectIntGT(wc_PKCS7_AddRecipient_KTRI(pkcs7, cert1, cert1Sz, 0), 0);
        ExpectIntGT(wc_PKCS7_AddRecipient_KTRI(pkcs7, cert2, cert2Sz, 0), 0);
        ExpectIntGT(encodedSz = wc_PKCS7_EncodeEnvelopedData(pkcs7, out,
            (word32)outSz), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        /* the last id-data is the EncryptedContentInfo's; splitting its
         * header is a different case */
        for (i = 0; i + (int)sizeof(dataOid) <= encodedSz; i++) {
            if (XMEMCMP(out + i, dataOid, sizeof(dataOid)) == 0)
                eciOff = i;
        }
        ExpectIntGT(eciOff, 0);

        /* two calls, the first ending inside the RecipientInfo set */
        for (first = 1; first < eciOff; first += 11) {
            int decSz;

            if (EXPECT_FAIL())
                break;

            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert2, cert2Sz), 0);
            if (pkcs7 != NULL) {
                pkcs7->privateKey   = key2;
                pkcs7->privateKeySz = key2Sz;
            }
            XMEMSET(decoded, 0, sizeof(decoded));
            decSz = wc_PKCS7_DecodeEnvelopedData(pkcs7, out, (word32)first,
                decoded, sizeof(decoded));
            if (decSz == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E)) {
                decSz = wc_PKCS7_DecodeEnvelopedData(pkcs7, out + first,
                    (word32)(encodedSz - first), decoded, sizeof(decoded));
            }
            ExpectIntEQ(decSz, (int)sizeof(content));
            ExpectIntEQ(XMEMCMP(decoded, content, sizeof(content)), 0);
            if (pkcs7 != NULL) {
                pkcs7->privateKey = NULL;
                pkcs7->privateKeySz = 0;
            }
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }
    }
#endif

    XFREE(out, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(out3, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert1, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key1, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert2, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key2, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert3, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key3, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_PKCS7_GetEnvelopedDataKariRid().
 */
int test_wc_PKCS7_GetEnvelopedDataKariRid(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
#if defined(HAVE_ECC) && defined(HAVE_X963_KDF) && (!defined(NO_AES) || \
        !defined(NO_SHA) || !defined(NO_SHA256) || defined(WOLFSSL_SHA512))
    /* The kari-keyid-cms.msg generated by openssl has a 68 byte RID structure.
     * Reserve a bit more than that in case it might grow. */
    byte rid[256];
    byte output[sizeof(rid) + 1];
    word32 capacity;
    byte cms[1024];
    XFILE cmsFile = XBADFILE;
    int ret = -1;
    word32 ridSz = sizeof(rid);
    XFILE skiHexFile = XBADFILE;
    byte skiHex[256];
    word32 cmsSz = 0;
    word32 skiHexSz = 0;
    size_t i = 0;
    const word32 ridKeyIdentifierOffset = 4;

    ExpectTrue((cmsFile = XFOPEN("./certs/test/kari-keyid-cms.msg", "rb"))
            != XBADFILE);
    ExpectTrue((cmsSz = (word32)XFREAD(cms, 1, sizeof(cms), cmsFile)) > 0);
    if (cmsFile != XBADFILE)
        XFCLOSE(cmsFile);

    ExpectTrue((skiHexFile = XFOPEN("./certs/test/client-ecc-cert-ski.hex",
                    "rb")) != XBADFILE);
    ExpectTrue((skiHexSz = (word32)XFREAD(skiHex, 1, sizeof(skiHex),
                    skiHexFile)) > 0);
    if (skiHexFile != XBADFILE)
        XFCLOSE(skiHexFile);

    if (EXPECT_SUCCESS()) {
        ret = wc_PKCS7_GetEnvelopedDataKariRid(cms, cmsSz, rid, &ridSz);
    }
    ExpectIntEQ(ret, 0);
    ExpectIntLT(ridSz, sizeof(rid));
    ExpectIntGT(ridSz, ridKeyIdentifierOffset);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wc_PKCS7_GetEnvelopedDataKariRid(NULL, cmsSz, output,
                    &ridSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_PKCS7_GetEnvelopedDataKariRid(cms, 0, output,
                    &ridSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_PKCS7_GetEnvelopedDataKariRid(cms, cmsSz, NULL,
                    &ridSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_PKCS7_GetEnvelopedDataKariRid(cms, cmsSz, output,
                    NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        for (capacity = 0; capacity <= ridSz + 1; capacity++) {
            word32 written = capacity;
            XMEMSET(output, 0xa5, sizeof(output));
            ret = wc_PKCS7_GetEnvelopedDataKariRid(cms, cmsSz, output,
                                                   &written);
            if (capacity < ridSz) {
                ExpectIntEQ(ret, WC_NO_ERR_TRACE(BUFFER_E));
                ExpectIntEQ(written, capacity);
                ExpectIntEQ(output[0], 0xa5);
            }
            else {
                ExpectIntEQ(ret, 0);
                ExpectIntEQ(written, ridSz);
                ExpectIntEQ(XMEMCMP(output, rid, ridSz), 0);
            }
            ExpectIntEQ(output[ridSz], 0xa5);
        }
    }
    /* The Subject Key Identifier hex file should have 2 hex characters for each
     * byte of the key identifier in the returned recipient ID (rid), plus a
     * terminating new line character. */
    ExpectIntGE(skiHexSz, ((ridSz - ridKeyIdentifierOffset) * 2) + 1);
    if (EXPECT_SUCCESS()) {
        for (i = 0; i < (ridSz - ridKeyIdentifierOffset); i++)
        {
            size_t j;
            byte ridKeyIdByte = rid[ridKeyIdentifierOffset + i];
            byte skiByte = 0;
            for (j = 0; j <= 1; j++)
            {
                byte hexChar = skiHex[i * 2 + j];
                skiByte = skiByte << 4;
                if ('0' <= hexChar && hexChar <= '9')
                    skiByte |= (hexChar - '0');
                else if ('A' <= hexChar && hexChar <= 'F')
                    skiByte |= (hexChar - 'A' + 10);
                else
                    ExpectTrue(0);
            }
            ExpectIntEQ(ridKeyIdByte, skiByte);
        }
    }
#endif
#endif /* HAVE_PKCS7 */
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_GetEnvelopedDataKariRid() */


#if defined(HAVE_PKCS7) && !defined(NO_PKCS7_ENCRYPTED_DATA) && \
    !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128)
/* ORI recipient, AES-128-CBC */
static const byte pkcs7_env32[] = {
    0x30, 0x6c, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07,
    0x03, 0xa0, 0x5f, 0x30, 0x5d, 0x02, 0x01, 0x03, 0x31, 0x0a, 0xa4, 0x08,
    0x06, 0x03, 0x2a, 0x03, 0x04, 0x04, 0x01, 0x01, 0x30, 0x4c, 0x06, 0x09,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0x30, 0x1d, 0x06,
    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02, 0x04, 0x10,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x80, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00
};
static const byte pkcs7_env17[] = {
    0x30, 0x5d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07,
    0x03, 0xa0, 0x50, 0x30, 0x4e, 0x02, 0x01, 0x03, 0x31, 0x0a, 0xa4, 0x08,
    0x06, 0x03, 0x2a, 0x03, 0x04, 0x04, 0x01, 0x01, 0x30, 0x3d, 0x06, 0x09,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0x30, 0x1d, 0x06,
    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02, 0x04, 0x10,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x80, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};
static const byte pkcs7_enc32[] = {
    0x30, 0x60, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07,
    0x06, 0xa0, 0x53, 0x30, 0x51, 0x02, 0x01, 0x00, 0x30, 0x4c, 0x06, 0x09,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0x30, 0x1d, 0x06,
    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02, 0x04, 0x10,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x80, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00
};
static const byte pkcs7_enc17[] = {
    0x30, 0x51, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07,
    0x06, 0xa0, 0x44, 0x30, 0x42, 0x02, 0x01, 0x00, 0x30, 0x3d, 0x06, 0x09,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0x30, 0x1d, 0x06,
    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02, 0x04, 0x10,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x80, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* Acts like a cipher that ignores a trailing partial block. */
static int pkcs7_ignore_tail_decrypt(wc_PKCS7* pkcs7, int encryptOID,
    byte* iv, int ivSz, byte* aad, word32 aadSz, byte* authTag,
    word32 authTagSz, byte* in, int inSz, byte* out, void* usrCtx)
{
    (void)pkcs7;
    (void)encryptOID;
    (void)iv;
    (void)ivSz;
    (void)aad;
    (void)aadSz;
    (void)authTag;
    (void)authTagSz;
    (void)in;

    /* stale bytes that look like valid padding */
    XMEMSET(out, (usrCtx != NULL) ? *(int*)usrCtx : 1, (size_t)inSz);
    return 0;
}

static int pkcs7_fixed_key_ori(wc_PKCS7* pkcs7, byte* oriType,
    word32 oriTypeSz, byte* oriValue, word32 oriValueSz, byte* decryptedKey,
    word32* decryptedKeySz, void* ctx)
{
    (void)pkcs7;
    (void)oriType;
    (void)oriTypeSz;
    (void)oriValue;
    (void)oriValueSz;

    if (ctx != NULL)
        (*(int*)ctx)++;
    XMEMSET(decryptedKey, 0, AES_128_KEY_SIZE);
    *decryptedKeySz = AES_128_KEY_SIZE;
    return 0;
}

/* Asks for more input once, then acts like pkcs7_ignore_tail_decrypt(). */
static int pkcs7_want_read_decrypt(wc_PKCS7* pkcs7, int encryptOID,
    byte* iv, int ivSz, byte* aad, word32 aadSz, byte* authTag,
    word32 authTagSz, byte* in, int inSz, byte* out, void* usrCtx)
{
    int* asked = (int*)usrCtx;

    if (*asked == 0) {
        *asked = 1;
        return WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);
    }
    return pkcs7_ignore_tail_decrypt(pkcs7, encryptOID, iv, ivSz, aad, aadSz,
        authTag, authTagSz, in, inSz, out, NULL);
}

/* Returns the size it decrypted instead of 0. */
static int pkcs7_positive_decrypt(wc_PKCS7* pkcs7, int encryptOID,
    byte* iv, int ivSz, byte* aad, word32 aadSz, byte* authTag,
    word32 authTagSz, byte* in, int inSz, byte* out, void* usrCtx)
{
    (void)pkcs7_ignore_tail_decrypt(pkcs7, encryptOID, iv, ivSz, aad, aadSz,
        authTag, authTagSz, in, inSz, out, usrCtx);
    return inSz;
}

static wc_PKCS7* pkcs7_ignore_tail_new(void)
{
    wc_PKCS7* pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId);

    if (pkcs7 != NULL) {
        (void)wc_PKCS7_SetDecodeEncryptedCb(pkcs7, pkcs7_ignore_tail_decrypt);
        (void)wc_PKCS7_SetOriDecryptCb(pkcs7, pkcs7_fixed_key_ori);
    }
    return pkcs7;
}
#endif

/*
 * Encrypted content that is not a whole number of cipher blocks is rejected
 * whatever the cipher does with it.
 */
int test_wc_PKCS7_DecodePartialBlock(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_PKCS7_ENCRYPTED_DATA) && \
    !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128)
    wc_PKCS7* pkcs7 = NULL;
    byte in[sizeof(pkcs7_env32)];
    byte out[32];

    ExpectNotNull(pkcs7 = pkcs7_ignore_tail_new());
    XMEMCPY(in, pkcs7_env32, sizeof(pkcs7_env32));
    ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, in,
        (word32)sizeof(pkcs7_env32), out, (word32)sizeof(out)), 31);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    ExpectNotNull(pkcs7 = pkcs7_ignore_tail_new());
    XMEMCPY(in, pkcs7_env17, sizeof(pkcs7_env17));
    ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, in,
        (word32)sizeof(pkcs7_env17), out, (word32)sizeof(out)),
        WC_NO_ERR_TRACE(BUFFER_E));
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    ExpectNotNull(pkcs7 = pkcs7_ignore_tail_new());
    XMEMCPY(in, pkcs7_enc32, sizeof(pkcs7_enc32));
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in,
        (word32)sizeof(pkcs7_enc32), out, (word32)sizeof(out)), 31);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    ExpectNotNull(pkcs7 = pkcs7_ignore_tail_new());
    XMEMCPY(in, pkcs7_enc17, sizeof(pkcs7_enc17));
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in,
        (word32)sizeof(pkcs7_enc17), out, (word32)sizeof(out)),
        WC_NO_ERR_TRACE(BUFFER_E));
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodePartialBlock() */


/*
 * A decrypt callback that returns a positive value fails the decode, and the
 * object can be used again.
 */
int test_wc_PKCS7_DecryptCbPositive(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_PKCS7_ENCRYPTED_DATA) && \
    !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128)
    wc_PKCS7* pkcs7 = NULL;
    byte in[sizeof(pkcs7_env32)];
    byte out[32];

    ExpectNotNull(pkcs7 = pkcs7_ignore_tail_new());
    ExpectIntEQ(wc_PKCS7_SetDecodeEncryptedCb(pkcs7, pkcs7_positive_decrypt),
        0);
    XMEMCPY(in, pkcs7_env32, sizeof(pkcs7_env32));
    ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, in,
        (word32)sizeof(pkcs7_env32), out, (word32)sizeof(out)),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_PKCS7_SetDecodeEncryptedCb(pkcs7,
        pkcs7_ignore_tail_decrypt), 0);
    XMEMCPY(in, pkcs7_env32, sizeof(pkcs7_env32));
    ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, in,
        (word32)sizeof(pkcs7_env32), out, (word32)sizeof(out)), 31);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    ExpectNotNull(pkcs7 = pkcs7_ignore_tail_new());
    ExpectIntEQ(wc_PKCS7_SetDecodeEncryptedCb(pkcs7, pkcs7_positive_decrypt),
        0);
    XMEMCPY(in, pkcs7_enc32, sizeof(pkcs7_enc32));
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in,
        (word32)sizeof(pkcs7_enc32), out, (word32)sizeof(out)),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_PKCS7_SetDecodeEncryptedCb(pkcs7,
        pkcs7_ignore_tail_decrypt), 0);
    XMEMCPY(in, pkcs7_enc32, sizeof(pkcs7_enc32));
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in,
        (word32)sizeof(pkcs7_enc32), out, (word32)sizeof(out)), 31);
    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecryptCbPositive() */


/*
 * A rejected EncryptedData does not affect the next one decoded.
 */
int test_wc_PKCS7_DecodeEncryptedData_Reset(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_PKCS7_ENCRYPTED_DATA) && \
    !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128)
    wc_PKCS7* pkcs7 = NULL;
    byte in[sizeof(pkcs7_enc32) + 4];
    byte out[32];
    int asked = 0;

    ExpectNotNull(pkcs7 = pkcs7_ignore_tail_new());

    /* version 1 is found to be wrong only after decrypting */
    XMEMCPY(in, pkcs7_enc32, sizeof(pkcs7_enc32));
    in[19] = 1;
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in,
        (word32)sizeof(pkcs7_enc32), out, (word32)sizeof(out)),
        WC_NO_ERR_TRACE(ASN_VERSION_E));
    in[19] = 0;
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in,
        (word32)sizeof(pkcs7_enc32), out, (word32)sizeof(out)), 31);

    /* firmware bundles have no ContentInfo */
    if (pkcs7 != NULL)
        pkcs7->version = 3;
    in[19] = 1;
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in + 15,
        (word32)sizeof(pkcs7_enc32) - 15, out, (word32)sizeof(out)),
        WC_NO_ERR_TRACE(ASN_VERSION_E));
    in[19] = 0;
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in + 15,
        (word32)sizeof(pkcs7_enc32) - 15, out, (word32)sizeof(out)), 31);
    if (pkcs7 != NULL)
        pkcs7->version = 0;

    /* decrypt callback that asks for more input */
    ExpectIntEQ(wc_PKCS7_SetDecodeEncryptedCb(pkcs7, pkcs7_want_read_decrypt),
        0);
    ExpectIntEQ(wc_PKCS7_SetDecodeEncryptedCtx(pkcs7, &asked), 0);
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in,
        (word32)sizeof(pkcs7_enc32), out, (word32)sizeof(out)),
        WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in,
        (word32)sizeof(pkcs7_enc32), out, (word32)sizeof(out)), 31);

    /* and a different message after it, one block shorter */
    asked = 0;
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in,
        (word32)sizeof(pkcs7_enc32), out, (word32)sizeof(out)),
        WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
    in[1]  -= WC_AES_BLOCK_SIZE;
    in[14] -= WC_AES_BLOCK_SIZE;
    in[16] -= WC_AES_BLOCK_SIZE;
    in[21] -= WC_AES_BLOCK_SIZE;
    in[65] -= WC_AES_BLOCK_SIZE;
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in,
        (word32)sizeof(pkcs7_enc32) - WC_AES_BLOCK_SIZE, out,
        (word32)sizeof(out)), 15);
    ExpectIntEQ(wc_PKCS7_SetDecodeEncryptedCb(pkcs7,
        pkcs7_ignore_tail_decrypt), 0);
    ExpectIntEQ(wc_PKCS7_SetDecodeEncryptedCtx(pkcs7, NULL), 0);

#ifndef NO_PKCS7_STREAM
    /* outer SEQUENCE length larger than the stream buffer may grow to */
    in[0] = 0x30;
    in[1] = 0x84;
    in[2] = 0x7f;
    in[3] = 0xff;
    in[4] = 0xf0;
    in[5] = 0x00;
    XMEMCPY(in + 6, pkcs7_enc32 + 2, sizeof(pkcs7_enc32) - 2);
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in, (word32)sizeof(in),
        out, (word32)sizeof(out)), WC_NO_ERR_TRACE(BUFFER_E));
    XMEMCPY(in, pkcs7_enc32, sizeof(pkcs7_enc32));
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in,
        (word32)sizeof(pkcs7_enc32), out, (word32)sizeof(out)), 31);

    {
        word32 i;
        int ret = WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);

        /* not a SEQUENCE, found once enough input is buffered */
        in[0] = 0x31;
        for (i = 0; i < (word32)sizeof(pkcs7_enc32) &&
                ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E) &&
                EXPECT_SUCCESS(); i++) {
            ret = wc_PKCS7_DecodeEncryptedData(pkcs7, in + i, 1, out,
                (word32)sizeof(out));
        }
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(ASN_PARSE_E));
        in[0] = 0x30;

        /* input arriving a byte at a time still decodes */
        ret = WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);
        for (i = 0; i < (word32)sizeof(pkcs7_enc32) &&
                ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E) &&
                EXPECT_SUCCESS(); i++) {
            ret = wc_PKCS7_DecodeEncryptedData(pkcs7, in + i, 1, out,
                (word32)sizeof(out));
        }
        ExpectIntEQ(ret, 31);
    }
#endif
    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeEncryptedData_Reset() */


/*
 * A rejected EncryptedData leaves no plaintext in the output buffer, and its
 * attributes are not kept.
 */
int test_wc_PKCS7_DecodeEncryptedData_NoOutputOnError(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_PKCS7_ENCRYPTED_DATA) && \
    !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128)
    wc_PKCS7* pkcs7 = NULL;
    byte in[sizeof(pkcs7_enc32)];
    byte enc[256];
    byte msg[sizeof(enc)];
    byte out[64];
    byte unset[sizeof(out)];
    byte data[] = "Plaintext that must not leak";
    byte key[] = {
        0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
        0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08
    };
    static const byte oid[]   = { 0x06, 0x03, 0x55, 0x04, 0x03 };
    static const byte value[] = { 0x04, 0x01, 0x00 };
    PKCS7Attrib attrib[2];
    byte attribOut[sizeof(value)];
    word32 attribOutSz = (word32)sizeof(attribOut);
    int encSz = 0;
    /* A1 0C 30 0A <oid> 31 03 <value> */
    const int attribSz = 14;

    XMEMSET(unset, 0xA5, sizeof(unset));

    /* wrong version, found after decrypting */
    ExpectNotNull(pkcs7 = pkcs7_ignore_tail_new());
    XMEMCPY(in, pkcs7_enc32, sizeof(pkcs7_enc32));
    in[19] = 1;
    XMEMCPY(out, unset, sizeof(out));
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in,
        (word32)sizeof(pkcs7_enc32), out, (word32)sizeof(out)),
        WC_NO_ERR_TRACE(ASN_VERSION_E));
    ExpectIntEQ(XMEMCMP(out, unset, sizeof(out)), 0);
    if (pkcs7 != NULL)
        pkcs7->version = 3;
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in + 15,
        (word32)sizeof(pkcs7_enc32) - 15, out, (word32)sizeof(out)),
        WC_NO_ERR_TRACE(ASN_VERSION_E));
    ExpectIntEQ(XMEMCMP(out, unset, sizeof(out)), 0);
    if (pkcs7 != NULL)
        pkcs7->version = 0;
    in[19] = 0;
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in,
        (word32)sizeof(pkcs7_enc32), out, (word32)sizeof(out)), 31);
    ExpectIntNE(XMEMCMP(out, unset, 31), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* EncryptedData version 2 with one unprotected attribute */
    XMEMSET(attrib, 0, sizeof(attrib));
    attrib[0].oid     = oid;
    attrib[0].oidSz   = (word32)sizeof(oid);
    attrib[0].value   = value;
    attrib[0].valueSz = (word32)sizeof(value);
    attrib[1] = attrib[0];
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    if (pkcs7 != NULL) {
        pkcs7->content              = data;
        pkcs7->contentSz            = (word32)sizeof(data);
        pkcs7->contentOID           = DATA;
        pkcs7->encryptOID           = AES128CBCb;
        pkcs7->encryptionKey        = key;
        pkcs7->encryptionKeySz      = (word32)sizeof(key);
        pkcs7->unprotectedAttribs   = attrib;
        pkcs7->unprotectedAttribsSz = 1;
    }
    ExpectIntGT(encSz = wc_PKCS7_EncodeEncryptedData(pkcs7, enc,
        (word32)sizeof(enc)), 0);
    /* and with two */
    if (pkcs7 != NULL)
        pkcs7->unprotectedAttribsSz = 2;
    ExpectIntEQ(wc_PKCS7_EncodeEncryptedData(pkcs7, msg, (word32)sizeof(msg)),
        encSz + 12);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    ExpectIntLT(encSz, 128);
    ExpectIntEQ(enc[19], 2);
    ExpectIntEQ(enc[encSz - attribSz], 0xA1);

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    if (pkcs7 != NULL) {
        pkcs7->encryptionKey   = key;
        pkcs7->encryptionKeySz = (word32)sizeof(key);
    }

    /* the second attribute does not decode, the first is not kept */
    ExpectIntEQ(msg[encSz], 0x30);
    if (EXPECT_SUCCESS())
        msg[encSz] = 0x31;
    XMEMCPY(out, unset, sizeof(out));
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, msg, (word32)encSz + 12,
        out, (word32)sizeof(out)), WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(XMEMCMP(out, unset, sizeof(out)), 0);
    ExpectIntEQ(wc_PKCS7_GetAttributeValue(pkcs7, oid + 2,
        (word32)sizeof(oid) - 2, attribOut, &attribOutSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));

    /* attributes that do not decode */
    if (EXPECT_SUCCESS()) {
        XMEMCPY(msg, enc, (size_t)encSz);
        msg[encSz - attribSz] = 0xA2;
    }
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, msg, (word32)encSz, out,
        (word32)sizeof(out)), WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(XMEMCMP(out, unset, sizeof(out)), 0);

    /* version 0 with attributes */
    if (EXPECT_SUCCESS()) {
        XMEMCPY(msg, enc, (size_t)encSz);
        msg[19] = 0;
    }
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, msg, (word32)encSz, out,
        (word32)sizeof(out)), WC_NO_ERR_TRACE(ASN_VERSION_E));
    ExpectIntEQ(XMEMCMP(out, unset, sizeof(out)), 0);
    ExpectIntEQ(wc_PKCS7_GetAttributeValue(pkcs7, oid + 2,
        (word32)sizeof(oid) - 2, attribOut, &attribOutSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));

    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, enc, (word32)encSz, out,
        (word32)sizeof(out)), (int)sizeof(data));
    ExpectIntEQ(XMEMCMP(out, data, sizeof(data)), 0);

    /* rejected with another attribute value, the decoded one is kept */
    if (EXPECT_SUCCESS())
        msg[encSz - 1] = 0x01;
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, msg, (word32)encSz, out,
        (word32)sizeof(out)), WC_NO_ERR_TRACE(ASN_VERSION_E));
    attribOutSz = (word32)sizeof(attribOut);
    ExpectIntEQ(wc_PKCS7_GetAttributeValue(pkcs7, oid + 2,
        (word32)sizeof(oid) - 2, attribOut, &attribOutSz), (int)sizeof(value));
    ExpectBufEQ(attribOut, value, sizeof(value));

    /* decoded without attributes, none are left */
    if (pkcs7 != NULL)
        (void)wc_PKCS7_SetDecodeEncryptedCb(pkcs7, pkcs7_ignore_tail_decrypt);
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in,
        (word32)sizeof(pkcs7_enc32), out, (word32)sizeof(out)), 31);
    attribOutSz = (word32)sizeof(attribOut);
    ExpectIntEQ(wc_PKCS7_GetAttributeValue(pkcs7, oid + 2,
        (word32)sizeof(oid) - 2, attribOut, &attribOutSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeEncryptedData_NoOutputOnError() */


/*
 * Decoding EncryptedData fails while an EnvelopedData is paused on the same
 * object, and the EnvelopedData still completes.
 */
int test_wc_PKCS7_DecodeEncryptedData_PausedEnveloped(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_PKCS7_ENCRYPTED_DATA) && \
    !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128) && \
    !defined(NO_PKCS7_STREAM)
    /* 31 octets of 'A' and the padding, encrypted with an all zero key */
    static const byte content[] = {
        0xa0, 0x80, 0x04, 0x20,
        0xb4, 0x9c, 0xbf, 0x19, 0xd3, 0x57, 0xe6, 0xe1,
        0xf6, 0x84, 0x5c, 0x30, 0xfd, 0x5b, 0x63, 0xe3,
        0xba, 0x07, 0x05, 0xcf, 0x06, 0x16, 0x1d, 0x32,
        0xaa, 0xa0, 0xaf, 0x3f, 0x73, 0xb7, 0x2c, 0x78,
        0x00, 0x00
    };
    wc_PKCS7* pkcs7 = NULL;
    byte key[AES_128_KEY_SIZE];
    byte env[sizeof(pkcs7_env32) + 4];
    byte enc[sizeof(pkcs7_enc32)];
    byte out[32];
    byte expected[31];
    word32 hdrSz = (word32)(sizeof(env) - sizeof(content));
    word32 firstSz = (word32)sizeof(env) - 10;
    int i;

    XMEMSET(key, 0, sizeof(key));
    XMEMSET(expected, 'A', sizeof(expected));
    XMEMCPY(enc, pkcs7_enc32, sizeof(pkcs7_enc32));

    /* constructed content, so every enclosing length is 4 more */
    XMEMCPY(env, pkcs7_env32, hdrSz);
    XMEMCPY(env + hdrSz, content, sizeof(content));
    env[1]  += 4;
    env[14] += 4;
    env[16] += 4;
    env[33] += 4;

    /* the second time it is freed without being completed */
    for (i = 0; i < 2; i++) {
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_SetOriDecryptCb(pkcs7, pkcs7_fixed_key_ori), 0);
        if (pkcs7 != NULL) {
            pkcs7->encryptionKey = key;
            pkcs7->encryptionKeySz = (word32)sizeof(key);
        }

        ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, env, firstSz, out,
            (word32)sizeof(out)), WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
        ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, enc,
            (word32)sizeof(enc), out, (word32)sizeof(out)),
            WC_NO_ERR_TRACE(BAD_STATE_E));
        if (i == 0) {
            ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, env + firstSz,
                (word32)sizeof(env) - firstSz, out, (word32)sizeof(out)),
                (int)sizeof(expected));
            ExpectBufEQ(out, expected, sizeof(expected));
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeEncryptedData_PausedEnveloped() */


/*
 * EncryptedData holding only padding decodes to no content, and the next one
 * still decodes.
 */
int test_wc_PKCS7_DecodeEncryptedData_PadOnly(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_PKCS7_ENCRYPTED_DATA) && \
    !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128)
    wc_PKCS7* pkcs7 = NULL;
    byte in[sizeof(pkcs7_enc32)];
    byte out[32];
    int pad = WC_AES_BLOCK_SIZE;
    int i;

    ExpectNotNull(pkcs7 = pkcs7_ignore_tail_new());
    ExpectIntEQ(wc_PKCS7_SetDecodeEncryptedCtx(pkcs7, &pad), 0);

    for (i = 0; i < 2; i++) {
        /* one block of content, so every enclosing length is a block less */
        XMEMCPY(in, pkcs7_enc32, sizeof(pkcs7_enc32));
        in[1]  -= WC_AES_BLOCK_SIZE;
        in[14] -= WC_AES_BLOCK_SIZE;
        in[16] -= WC_AES_BLOCK_SIZE;
        in[21] -= WC_AES_BLOCK_SIZE;
        in[65] -= WC_AES_BLOCK_SIZE;
        ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in,
            (word32)sizeof(pkcs7_enc32) - WC_AES_BLOCK_SIZE, out,
            (word32)sizeof(out)), 0);
    }

    pad = 1;
    XMEMCPY(in, pkcs7_enc32, sizeof(pkcs7_enc32));
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, in,
        (word32)sizeof(pkcs7_enc32), out, (word32)sizeof(out)), 31);
    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeEncryptedData_PadOnly() */


/*
 * An OtherRecipientInfo longer than the RecipientInfos SET is rejected before
 * the callback sees it.
 */
int test_wc_PKCS7_DecodeEnvelopedData_OriPastSet(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_PKCS7_ENCRYPTED_DATA) && \
    !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128)
    wc_PKCS7* pkcs7 = NULL;
    byte in[sizeof(pkcs7_env32)];
    byte out[32];
    int called = 0;

    ExpectNotNull(pkcs7 = pkcs7_ignore_tail_new());
    ExpectIntEQ(wc_PKCS7_SetOriDecryptCtx(pkcs7, &called), 0);
    XMEMCPY(in, pkcs7_env32, sizeof(pkcs7_env32));
    in[23]++;
    ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, in,
        (word32)sizeof(pkcs7_env32), out, (word32)sizeof(out)),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(called, 0);
    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeEnvelopedData_OriPastSet() */


/*
 * Testing wc_PKCS7_EncodeEncryptedData()
 */
int test_wc_PKCS7_EncodeEncryptedData(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_PKCS7_ENCRYPTED_DATA)
    PKCS7*      pkcs7 = NULL;
    byte*       tmpBytePtr = NULL;
    byte        encrypted[TWOK_BUF];
    byte        decoded[TWOK_BUF];
    word32      tmpWrd32 = 0;
    int         tmpInt = 0;
    int         decodedSz = 0;
    int         encryptedSz = 0;
    int         testSz = 0;
    int         i = 0;
    const byte data[] = { /* Hello World */
        0x48,0x65,0x6c,0x6c,0x6f,0x20,0x57,0x6f,
        0x72,0x6c,0x64
    };
    #ifndef NO_DES3
        byte desKey[] = {
            0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef
        };
        byte des3Key[] = {
            0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
            0xfe,0xde,0xba,0x98,0x76,0x54,0x32,0x10,
            0x89,0xab,0xcd,0xef,0x01,0x23,0x45,0x67
        };
    #endif
    #if !defined(NO_AES) && defined(HAVE_AES_CBC)
        #ifdef WOLFSSL_AES_128
        byte aes128Key[] = {
            0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
            0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08
        };
        #endif
        #ifdef WOLFSSL_AES_192
        byte aes192Key[] = {
            0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
            0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
            0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08
        };
        #endif
        #ifdef WOLFSSL_AES_256
        byte aes256Key[] = {
            0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
            0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
            0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
            0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08
        };
        #endif
    #endif /* !NO_AES && HAVE_AES_CBC */
    const pkcs7EncryptedVector testVectors[] =
    {
    #ifndef NO_DES3
        {data, (word32)sizeof(data), DATA, DES3b, des3Key, sizeof(des3Key)},

        {data, (word32)sizeof(data), DATA, DESb, desKey, sizeof(desKey)},
    #endif /* !NO_DES3 */
    #if !defined(NO_AES) && defined(HAVE_AES_CBC)
        #ifdef WOLFSSL_AES_128
        {data, (word32)sizeof(data), DATA, AES128CBCb, aes128Key,
         sizeof(aes128Key)},
        #endif

        #ifdef WOLFSSL_AES_192
        {data, (word32)sizeof(data), DATA, AES192CBCb, aes192Key,
         sizeof(aes192Key)},
        #endif

        #ifdef WOLFSSL_AES_256
        {data, (word32)sizeof(data), DATA, AES256CBCb, aes256Key,
         sizeof(aes256Key)},
        #endif

    #endif /* !NO_AES && HAVE_AES_CBC */
    };

    testSz = sizeof(testVectors) / sizeof(pkcs7EncryptedVector);

    for (i = 0; i < testSz; i++) {
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, testDevId), 0);
        if (pkcs7 != NULL) {
            pkcs7->content              = (byte*)testVectors[i].content;
            pkcs7->contentSz            = testVectors[i].contentSz;
            pkcs7->contentOID           = testVectors[i].contentOID;
            pkcs7->encryptOID           = testVectors[i].encryptOID;
            pkcs7->encryptionKey        = testVectors[i].encryptionKey;
            pkcs7->encryptionKeySz      = testVectors[i].encryptionKeySz;
            pkcs7->heap                 = HEAP_HINT;
        }

        /* encode encryptedData */
        ExpectIntGT(encryptedSz = wc_PKCS7_EncodeEncryptedData(pkcs7, encrypted,
            sizeof(encrypted)), 0);

        /* Decode encryptedData */
        ExpectIntGT(decodedSz = wc_PKCS7_DecodeEncryptedData(pkcs7, encrypted,
            (word32)encryptedSz, decoded, sizeof(decoded)), 0);

        ExpectIntEQ(XMEMCMP(decoded, data, decodedSz), 0);
#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
        if (EXPECT_SUCCESS() && testVectors[i].encryptOID == AES128CBCb) {
            static const byte oid[] = {
                ASN_OBJECT_ID, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
                0x01, 0x09, 0x07
            };
            static const byte value[] = { 0x0c, 0x03, 'c', 'm', 's' };
            PKCS7Attrib attrib = { oid, sizeof(oid), value, sizeof(value) };
            byte recovered[sizeof(value)];
            word32 recoveredSz = sizeof(recovered);

            /* Keep the algorithm and key bytes, but supply a shorter key. */
            pkcs7->encryptionKeySz = (word32)sizeof(aes128Key) - 1;
            ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, encrypted,
                (word32)encryptedSz, decoded, sizeof(decoded)),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_PKCS7_EncodeEncryptedData(pkcs7, encrypted,
                sizeof(encrypted)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            pkcs7->encryptionKeySz = (word32)sizeof(aes128Key);

            /* Unprotected attributes select EncryptedData version 2. */
            pkcs7->unprotectedAttribs = &attrib;
            pkcs7->unprotectedAttribsSz = 1;
            ExpectIntGT(encryptedSz = wc_PKCS7_EncodeEncryptedData(pkcs7,
                encrypted, sizeof(encrypted)), 0);
            pkcs7->unprotectedAttribs = NULL;
            pkcs7->unprotectedAttribsSz = 0;
            ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, encrypted,
                (word32)encryptedSz, decoded, sizeof(decoded)), sizeof(data));
            ExpectBufEQ(decoded, data, sizeof(data));
            ExpectIntEQ(wc_PKCS7_GetAttributeValue(pkcs7, oid + 2,
                sizeof(oid) - 2, recovered, &recoveredSz), sizeof(value));
            ExpectBufEQ(recovered, value, sizeof(value));
        }
#endif
        /* Keep values for last itr. */
        if (i < testSz - 1) {
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }
    }
    if (pkcs7 == NULL || testSz == 0) {
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, testDevId), 0);
    }

    ExpectIntEQ(wc_PKCS7_EncodeEncryptedData(NULL, encrypted,
        sizeof(encrypted)),WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_EncodeEncryptedData(pkcs7, NULL,
        sizeof(encrypted)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_EncodeEncryptedData(pkcs7, encrypted,
        0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Testing the struct. */
    if (pkcs7 != NULL) {
        tmpBytePtr = pkcs7->content;
        pkcs7->content = NULL;
    }
    ExpectIntEQ(wc_PKCS7_EncodeEncryptedData(pkcs7, encrypted,
        sizeof(encrypted)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    if (pkcs7 != NULL) {
        pkcs7->content = tmpBytePtr;
        tmpWrd32 = pkcs7->contentSz;
        pkcs7->contentSz = 0;
    }
    ExpectIntEQ(wc_PKCS7_EncodeEncryptedData(pkcs7, encrypted,
        sizeof(encrypted)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    if (pkcs7 != NULL) {
        pkcs7->contentSz = tmpWrd32;
        tmpInt = pkcs7->encryptOID;
        pkcs7->encryptOID = 0;
    }
    ExpectIntEQ(wc_PKCS7_EncodeEncryptedData(pkcs7, encrypted,
        sizeof(encrypted)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    if (pkcs7 != NULL) {
        pkcs7->encryptOID = tmpInt;
        tmpBytePtr = pkcs7->encryptionKey;
        pkcs7->encryptionKey = NULL;
    }
    ExpectIntEQ(wc_PKCS7_EncodeEncryptedData(pkcs7, encrypted,
        sizeof(encrypted)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    if (pkcs7 != NULL) {
        pkcs7->encryptionKey = tmpBytePtr;
        tmpWrd32 = pkcs7->encryptionKeySz;
        pkcs7->encryptionKeySz = 0;
    }
    ExpectIntEQ(wc_PKCS7_EncodeEncryptedData(pkcs7, encrypted,
        sizeof(encrypted)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    if (pkcs7 != NULL) {
        pkcs7->encryptionKeySz = tmpWrd32;
    }

    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(NULL, encrypted, (word32)encryptedSz,
        decoded, sizeof(decoded)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, NULL, (word32)encryptedSz,
        decoded, sizeof(decoded)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, encrypted, 0,
        decoded, sizeof(decoded)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, encrypted, (word32)encryptedSz,
        NULL, sizeof(decoded)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, encrypted, (word32)encryptedSz,
        decoded, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Test struct fields */

    if (pkcs7 != NULL) {
        tmpBytePtr = pkcs7->encryptionKey;
        pkcs7->encryptionKey = NULL;
    }
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, encrypted, (word32)encryptedSz,
        decoded, sizeof(decoded)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    if (pkcs7 != NULL) {
        pkcs7->encryptionKey = tmpBytePtr;
        pkcs7->encryptionKeySz = 0;
    }
    ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, encrypted, (word32)encryptedSz,
        decoded, sizeof(decoded)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_EncodeEncryptedData() */


/*
 * Regression test for an integer overflow in the PKCS#7 attribute encode
 * path. An application-supplied PKCS7Attrib.valueSz close to UINT32_MAX used
 * to wrap the word32 size accumulation in EncodeAttributes() /
 * FlattenEncodedAttribs(), yielding an undersized allocation followed by a
 * multi-gigabyte XMEMCPY (heap buffer overflow). The encode call must now
 * reject the oversized attribute with an error rather than overflow.
 */
int test_wc_PKCS7_EncodeEncryptedData_AttribOverflow(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_PKCS7_ENCRYPTED_DATA) && (            \
        (!defined(NO_AES) && defined(HAVE_AES_CBC) &&                        \
            (defined(WOLFSSL_AES_256) || defined(WOLFSSL_AES_128))) ||       \
        !defined(NO_DES3))
    PKCS7*      pkcs7 = NULL;
    byte        output[TWOK_BUF];
    PKCS7Attrib attrib;
    int         i;
    /* Two values that each overflow the size arithmetic in EncodeAttributes()
     * but trip a different guard:
     *   0xFFFFFFF4 - wraps the word32 component sum (first guard), and
     *   0x7FFFFFF0 - stays within word32 but pushes the per-attribute total
     *                past the signed int maximum (second guard). */
    static const word32 overflowSz[] = { 0xFFFFFFF4U, 0x7FFFFFF0U };
    /* Small, valid attribute buffers. The encode path must reject the
     * oversized valueSz before ever dereferencing attrib.value. */
    static const byte oid[]   = { 0x06, 0x03, 0x55, 0x04, 0x03 };
    static const byte value[] = { 0x04, 0x01, 0x00 };
    const byte data[] = { /* Hello World */
        0x48,0x65,0x6c,0x6c,0x6f,0x20,0x57,0x6f,0x72,0x6c,0x64
    };
#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256)
    byte key[] = {
        0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
        0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
        0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
        0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08
    };
    int encryptOID = AES256CBCb;
#elif !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128)
    byte key[] = {
        0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
        0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08
    };
    int encryptOID = AES128CBCb;
#else
    byte key[] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
        0xfe,0xde,0xba,0x98,0x76,0x54,0x32,0x10,
        0x89,0xab,0xcd,0xef,0x01,0x23,0x45,0x67
    };
    int encryptOID = DES3b;
#endif

    XMEMSET(&attrib, 0, sizeof(attrib));
    attrib.oid   = oid;
    attrib.oidSz = (word32)sizeof(oid);
    attrib.value = value;

    for (i = 0; i < (int)(sizeof(overflowSz) / sizeof(overflowSz[0])); i++) {
        attrib.valueSz = overflowSz[i];

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, testDevId), 0);
        if (pkcs7 != NULL) {
            pkcs7->content              = (byte*)data;
            pkcs7->contentSz            = (word32)sizeof(data);
            pkcs7->contentOID           = DATA;
            pkcs7->encryptOID           = encryptOID;
            pkcs7->encryptionKey        = key;
            pkcs7->encryptionKeySz      = (word32)sizeof(key);
            pkcs7->unprotectedAttribs   = &attrib;
            pkcs7->unprotectedAttribsSz = 1;
        }

        ExpectIntEQ(wc_PKCS7_EncodeEncryptedData(pkcs7, output, sizeof(output)),
            WC_NO_ERR_TRACE(BUFFER_E));

        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_EncodeEncryptedData_AttribOverflow() */


/*
 * Same overflow guard, exercised through the SignedData attribute path
 * (pkcs7->signedAttribs -> wc_PKCS7_BuildSignedAttributes -> EncodeAttributes).
 * The encode must reject the oversized attribute instead of overflowing.
 */
int test_wc_PKCS7_EncodeSignedData_AttribOverflow(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA)
    PKCS7*      pkcs7 = NULL;
    WC_RNG      rng;
    byte        output[FOURK_BUF];
    byte        data[] = "Test data to encode.";
    PKCS7Attrib attrib;
    static const byte oid[]   = { 0x06, 0x03, 0x55, 0x04, 0x03 };
    static const byte value[] = { 0x04, 0x01, 0x00 };

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(&attrib, 0, sizeof(attrib));
    attrib.oid     = oid;
    attrib.oidSz   = (word32)sizeof(oid);
    attrib.value   = value;
    /* word32 wraparound trigger */
    attrib.valueSz = 0xFFFFFFF4U;

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        (word32)sizeof(client_cert_der_2048)), 0);
    if (pkcs7 != NULL) {
        pkcs7->content         = data;
        pkcs7->contentSz       = (word32)sizeof(data);
        pkcs7->privateKey      = (byte*)client_key_der_2048;
        pkcs7->privateKeySz    = (word32)sizeof(client_key_der_2048);
        pkcs7->encryptOID      = RSAk;
    #if defined(NO_SHA) || defined(WC_FIPS_186_5_PLUS)
        pkcs7->hashOID         = SHA256h;
    #else
        pkcs7->hashOID         = SHAh;
    #endif
        pkcs7->rng             = &rng;
        pkcs7->signedAttribs   = &attrib;
        pkcs7->signedAttribsSz = 1;
    }

    ExpectIntEQ(wc_PKCS7_EncodeSignedData(pkcs7, output, sizeof(output)),
        WC_NO_ERR_TRACE(BUFFER_E));

    wc_PKCS7_Free(pkcs7);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_EncodeSignedData_AttribOverflow() */


/*
 * Same overflow guard, exercised through the AuthEnvelopedData attribute
 * paths. Case 1 covers a malicious authenticated attribute; case 2 supplies a
 * valid authenticated attribute (which forces allocation of the auth attrib
 * and AAD buffers) together with a malicious unauthenticated attribute, so the
 * more complex unauth cleanup path (FreeEncodedRecipientSet + XFREE(aadBuffer)
 * + XFREE(flatAuthAttribs)) is exercised. Both must return an error.
 */
int test_wc_PKCS7_EncodeAuthEnvelopedData_AttribOverflow(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA) && \
    defined(HAVE_AESGCM) && !defined(NO_AES) && defined(WOLFSSL_AES_256)
    PKCS7*      pkcs7 = NULL;
    byte        output[FOURK_BUF];
    byte        data[] = "Test data to encode.";
    PKCS7Attrib bad;
    PKCS7Attrib good;
    static const byte oid[]   = { 0x06, 0x03, 0x55, 0x04, 0x03 };
    static const byte value[] = { 0x04, 0x01, 0x00 };

    XMEMSET(&bad, 0, sizeof(bad));
    bad.oid     = oid;
    bad.oidSz   = (word32)sizeof(oid);
    bad.value   = value;
    /* word32 wraparound trigger */
    bad.valueSz = 0xFFFFFFF4U;

    XMEMSET(&good, 0, sizeof(good));
    good.oid     = oid;
    good.oidSz   = (word32)sizeof(oid);
    good.value   = value;
    good.valueSz = (word32)sizeof(value);

    /* Case 1: malicious authenticated attribute. */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        (word32)sizeof(client_cert_der_2048)), 0);
    if (pkcs7 != NULL) {
        pkcs7->content       = data;
        pkcs7->contentSz     = (word32)sizeof(data);
        pkcs7->contentOID    = DATA;
        pkcs7->encryptOID    = AES256GCMb;
        pkcs7->authAttribs   = &bad;
        pkcs7->authAttribsSz = 1;
    }
    ExpectIntEQ(wc_PKCS7_EncodeAuthEnvelopedData(pkcs7, output, sizeof(output)),
        WC_NO_ERR_TRACE(BUFFER_E));
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* Case 2: valid authenticated attribute + malicious unauthenticated one. */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        (word32)sizeof(client_cert_der_2048)), 0);
    if (pkcs7 != NULL) {
        pkcs7->content         = data;
        pkcs7->contentSz       = (word32)sizeof(data);
        pkcs7->contentOID      = DATA;
        pkcs7->encryptOID      = AES256GCMb;
        pkcs7->authAttribs     = &good;
        pkcs7->authAttribsSz   = 1;
        pkcs7->unauthAttribs   = &bad;
        pkcs7->unauthAttribsSz = 1;
    }
    ExpectIntEQ(wc_PKCS7_EncodeAuthEnvelopedData(pkcs7, output, sizeof(output)),
        WC_NO_ERR_TRACE(BUFFER_E));
    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_EncodeAuthEnvelopedData_AttribOverflow() */


#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_DES3) && !defined(NO_RSA) && !defined(NO_SHA)
static void build_test_EncryptedKeyPackage(byte * out, word32 * out_size, byte * in_data, word32 in_size, size_t in_content_type, size_t test_vector)
{
    /* EncryptedKeyPackage ContentType TLV DER */
    static const byte ekp_oid_tlv[] = {0x06U, 10U,
        0X60U, 0X86U, 0X48U, 0X01U, 0X65U, 0X02U, 0X01U, 0X02U, 0X4EU, 0X02U};
    if (in_content_type == ENCRYPTED_DATA) {
        /* EncryptedData subtype */
        size_t ekp_content_der_size = 2U + in_size;
        size_t ekp_content_info_size = sizeof(ekp_oid_tlv) + ekp_content_der_size;
        /* EncryptedKeyPackage ContentType */
        out[0] = 0x30U;
        out[1] = ekp_content_info_size & 0x7FU;
        /* EncryptedKeyPackage ContentInfo */
        XMEMCPY(&out[2], ekp_oid_tlv, sizeof(ekp_oid_tlv));
        /* EncryptedKeyPackage content [0] */
        out[14] = 0xA0U;
        out[15] = in_size & 0x7FU;
        XMEMCPY(&out[16], in_data, in_size);
        *out_size = 16U + in_size;
        switch (test_vector)
        {
        case 1: out[0] = 0x20U; break;
        case 2: out[2] = 0x01U; break;
        case 3: out[7] = 0x42U; break;
        case 4: out[14] = 0xA2U; break;
        }
    }
    else if (in_content_type == ENVELOPED_DATA) {
        /* EnvelopedData subtype */
        size_t ekp_choice_der_size = 4U + in_size;
        size_t ekp_content_der_size = 4U + ekp_choice_der_size;
        size_t ekp_content_info_size = sizeof(ekp_oid_tlv) + ekp_content_der_size;
        /* EncryptedKeyPackage ContentType */
        out[0] = 0x30U;
        out[1] = 0x82U;
        out[2] = ekp_content_info_size >> 8U;
        out[3] = ekp_content_info_size & 0xFFU;
        /* EncryptedKeyPackage ContentInfo */
        XMEMCPY(&out[4], ekp_oid_tlv, sizeof(ekp_oid_tlv));
        /* EncryptedKeyPackage content [0] */
        out[16] = 0xA0U;
        out[17] = 0x82U;
        out[18] = ekp_choice_der_size >> 8U;
        out[19] = ekp_choice_der_size & 0xFFU;
        /* EncryptedKeyPackage CHOICE [0] EnvelopedData */
        out[20] = 0xA0U;
        out[21] = 0x82U;
        out[22] = in_size >> 8U;
        out[23] = in_size & 0xFFU;
        XMEMCPY(&out[24], in_data, in_size);
        *out_size = 24U + in_size;
        switch (test_vector)
        {
        case 1: out[0] = 0x20U; break;
        case 2: out[4] = 0x01U; break;
        case 3: out[9] = 0x42U; break;
        case 4: out[16] = 0xA2U; break;
        }
    }
}
#endif /* HAVE_PKCS7 && USE_CERT_BUFFERS_2048 && !NO_DES3 && !NO_RSA && !NO_SHA */

/*
 * Test wc_PKCS7_DecodeEncryptedKeyPackage().
 */
int test_wc_PKCS7_DecodeEncryptedKeyPackage(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_DES3) && !defined(NO_RSA) && !defined(NO_SHA)
    static const struct {
        const char * msg_file_name;
        word32 msg_content_type;
    } test_messages[] = {
        {"./certs/test/ktri-keyid-cms.msg", ENVELOPED_DATA},
        {"./certs/test/encrypteddata.msg", ENCRYPTED_DATA},
    };
    static const int test_vectors[] = {
        0,
        WC_NO_ERR_TRACE(ASN_PARSE_E),
        WC_NO_ERR_TRACE(ASN_PARSE_E),
        WC_NO_ERR_TRACE(PKCS7_OID_E),
        WC_NO_ERR_TRACE(ASN_PARSE_E),
    };
    static const byte key[] = {
        0x01U, 0x23U, 0x45U, 0x67U, 0x89U, 0xABU, 0xCDU, 0xEFU,
        0x00U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U, 0x77U,
    };
    size_t test_msg = 0U;
    size_t test_vector = 0U;

    for (test_msg = 0U; test_msg < (sizeof(test_messages)/sizeof(test_messages[0])); test_msg++)
    {
        for (test_vector = 0U; test_vector < (sizeof(test_vectors)/sizeof(test_vectors[0])); test_vector++)
        {
            byte * ekp_cms_der = NULL;
            word32 ekp_cms_der_size = 0U;
            byte * inner_cms_der = NULL;
            word32 inner_cms_der_size = (word32)FOURK_BUF;
            XFILE inner_cms_file = XBADFILE;
            PKCS7 * pkcs7 = NULL;
            byte out[15] = {0};
            int result = 0;

            ExpectNotNull(ekp_cms_der = (byte *)XMALLOC(FOURK_BUF, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER));
            /* Check for possible previous test failure. */
            if (ekp_cms_der == NULL) {
                break;
            }

            ExpectNotNull(inner_cms_der = (byte *)XMALLOC(FOURK_BUF, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER));
            ExpectTrue((inner_cms_file = XFOPEN(test_messages[test_msg].msg_file_name, "rb")) != XBADFILE);
            ExpectTrue((inner_cms_der_size = (word32)XFREAD(inner_cms_der, 1, inner_cms_der_size, inner_cms_file)) > 0);
            if (inner_cms_file != XBADFILE) {
                XFCLOSE(inner_cms_file);
            }
            if (test_messages[test_msg].msg_content_type == ENVELOPED_DATA) {
                /* Verify that the build_test_EncryptedKeyPackage can format as expected. */
                ExpectIntGT(inner_cms_der_size, 127);
            }
            if (test_messages[test_msg].msg_content_type == ENCRYPTED_DATA) {
                /* Verify that the build_test_EncryptedKeyPackage can format as expected. */
                ExpectIntLT(inner_cms_der_size, 124);
            }
            if (EXPECT_SUCCESS()) {
                build_test_EncryptedKeyPackage(ekp_cms_der, &ekp_cms_der_size, inner_cms_der, inner_cms_der_size, test_messages[test_msg].msg_content_type, test_vector);
            }
            XFREE(inner_cms_der, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);

            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte *)client_cert_der_2048, sizeof_client_cert_der_2048), 0);
            if (pkcs7 != NULL) {
                if (test_messages[test_msg].msg_content_type == ENVELOPED_DATA) {
                    /* To test EnvelopedData, set private key. */
                    pkcs7->privateKey = (byte *)client_key_der_2048;
                    pkcs7->privateKeySz = sizeof_client_key_der_2048;
                }
                if (test_messages[test_msg].msg_content_type == ENCRYPTED_DATA) {
                    /* To test EncryptedData, set symmetric encryption key. */
                    pkcs7->encryptionKey = (byte *)key;
                    pkcs7->encryptionKeySz = sizeof(key);
                }
            }
            ExpectIntEQ(wc_PKCS7_DecodeEncryptedKeyPackage(pkcs7, NULL, ekp_cms_der_size, out, sizeof(out)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            result = wc_PKCS7_DecodeEncryptedKeyPackage(pkcs7, ekp_cms_der, ekp_cms_der_size, out, sizeof(out));
            if (result == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E)) {
                result = wc_PKCS7_DecodeEncryptedKeyPackage(pkcs7, ekp_cms_der, ekp_cms_der_size, out, sizeof(out));
            }
            if (test_vectors[test_vector] == 0U) {
                if (test_messages[test_msg].msg_content_type == ENVELOPED_DATA) {
                    ExpectIntGT(result, 0);
                    ExpectIntEQ(XMEMCMP(out, "test", 4), 0);
                }
                if (test_messages[test_msg].msg_content_type == ENCRYPTED_DATA) {
#if defined(NO_PKCS7_ENCRYPTED_DATA)
                    ExpectIntEQ(result, WC_NO_ERR_TRACE(ASN_PARSE_E));
#elif !defined(HAVE_AES_CBC)
                    ExpectIntEQ(result, WC_NO_ERR_TRACE(ALGO_ID_E));
#else
                    ExpectIntGT(result, 0);
                    ExpectIntEQ(XMEMCMP(out, "testencrypt", 11), 0);
#endif
                }
            }
            else {
                ExpectIntEQ(result, test_vectors[test_vector]);
            }
            XFREE(ekp_cms_der, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
            wc_PKCS7_Free(pkcs7);
        }
    }
#endif /* HAVE_PKCS7 && USE_CERT_BUFFERS_2048 && !NO_DES3 && !NO_RSA && !NO_SHA */
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeEncryptedKeyPackage() */


/*
 * Test wc_PKCS7_DecodeSymmetricKeyPackage().
 */
int test_wc_PKCS7_DecodeSymmetricKeyPackage(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    const byte * item;
    word32 itemSz;
    int ret;

    {
        const byte one_key[] = {
            0x30, 0x08,             /* SymmetricKeyPackage SEQUENCE header  */
              0x02, 0x01, 0x01,     /* version v1 */
              0x30, 0x03,           /* sKeys SEQUENCE OF */
                0x02, 0x01, 0x01,   /* INTEGER standin for OneSymmetricKey */
        };
        /* NULL input data pointer */
        ret = wc_PKCS7_DecodeSymmetricKeyPackageKey(
                NULL, sizeof(one_key), 0, &item, &itemSz);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* NULL output item pointer */
        ret = wc_PKCS7_DecodeSymmetricKeyPackageKey(
                one_key, sizeof(one_key), 0, NULL, &itemSz);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* NULL output size pointer */
        ret = wc_PKCS7_DecodeSymmetricKeyPackageKey(
                one_key, sizeof(one_key), 0, &item, NULL);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* Valid key index 0 extraction */
        ret = wc_PKCS7_DecodeSymmetricKeyPackageKey(
                one_key, sizeof(one_key), 0, &item, &itemSz);
        ExpectIntEQ(ret, 0);
        ExpectPtrEq(item, &one_key[7]);
        ExpectIntEQ(itemSz, 3);

        /* Key index 1 out of range */
        ret = wc_PKCS7_DecodeSymmetricKeyPackageKey(
                one_key, sizeof(one_key), 1, &item, &itemSz);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_INDEX_E));

        /* Attribute index 0 out of range */
        ret = wc_PKCS7_DecodeSymmetricKeyPackageAttribute(
                one_key, sizeof(one_key), 0, &item, &itemSz);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_INDEX_E));

        /* Attribute index 1 out of range */
        ret = wc_PKCS7_DecodeSymmetricKeyPackageAttribute(
                one_key, sizeof(one_key), 1, &item, &itemSz);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_INDEX_E));
    }

    /* Invalid SKP SEQUENCE header. */
    {
        const byte bad_seq_header[] = {
            0x02, 0x01, 0x42, /* Invalid SymmetricKeyPackage SEQUENCE header */
        };
        ret = wc_PKCS7_DecodeSymmetricKeyPackageKey(
                bad_seq_header, sizeof(bad_seq_header), 0, &item, &itemSz);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(ASN_PARSE_E));
    }

    /* Missing version object */
    {
        const byte missing_version[] = {
            0x30, 0x05, /* SymmetricKeyPackage SEQUENCE header */
              0x30, 0x03, /* sKeys SEQUENCE OF */
                0x02, 0x01, 0x01, /* INTEGER standin for OneSymmetricKey */
        };
        ret = wc_PKCS7_DecodeSymmetricKeyPackageKey(
                missing_version, sizeof(missing_version), 0, &item, &itemSz);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(ASN_PARSE_E));
    }

    /* Invalid version number */
    {
        const byte bad_version[] = {
            0x30, 0x08, /* SymmetricKeyPackage SEQUENCE header */
              0x02, 0x01, 0x00, /* version 0 (invalid) */
              0x30, 0x03, /* sKeys SEQUENCE OF */
                0x02, 0x01, 0x01, /* INTEGER standin for OneSymmetricKey */
        };
        ret = wc_PKCS7_DecodeSymmetricKeyPackageKey(
                bad_version, sizeof(bad_version), 0, &item, &itemSz);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(ASN_PARSE_E));
    }

    {
        const byte key3_attr2[] = {
            0x30, 0x18, /* SymmetricKeyPackage SEQUENCE header */
              0x02, 0x01, 0x01, /* version v1 */
              0xA0, 0x08, /* sKeyPkgAttrs EXPLICIT [0] header */
                0x30, 0x06, /* sKeyPkgAttrs SEQUENCE OF header */
                  0x02, 0x01, 0x40, /* INTEGER standin for Attribute 0 */
                  0x02, 0x01, 0x41, /* INTEGER standin for Attribute 1 */
              0x30, 0x09, /* sKeys SEQUENCE OF header */
                0x02, 0x01, 0x0A, /* INTEGER standin for OneSymmetricKey 0 */
                0x02, 0x01, 0x0B, /* INTEGER standin for OneSymmetricKey 1 */
                0x02, 0x01, 0x0C, /* INTEGER standin for OneSymmetricKey 2 */
        };

        /* Valid attribute index 0 extraction */
        ret = wc_PKCS7_DecodeSymmetricKeyPackageAttribute(
                key3_attr2, sizeof(key3_attr2), 0, &item, &itemSz);
        ExpectIntEQ(ret, 0);
        ExpectPtrEq(item, &key3_attr2[9]);
        ExpectIntEQ(itemSz, 3);

        /* Valid attribute index 1 extraction */
        ret = wc_PKCS7_DecodeSymmetricKeyPackageAttribute(
                key3_attr2, sizeof(key3_attr2), 1, &item, &itemSz);
        ExpectIntEQ(ret, 0);
        ExpectPtrEq(item, &key3_attr2[12]);
        ExpectIntEQ(itemSz, 3);

        /* Attribute index 2 out of range */
        ret = wc_PKCS7_DecodeSymmetricKeyPackageAttribute(
                key3_attr2, sizeof(key3_attr2), 2, &item, &itemSz);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_INDEX_E));

        /* Valid key index 0 extraction */
        ret = wc_PKCS7_DecodeSymmetricKeyPackageKey(
                key3_attr2, sizeof(key3_attr2), 0, &item, &itemSz);
        ExpectIntEQ(ret, 0);
        ExpectPtrEq(item, &key3_attr2[17]);
        ExpectIntEQ(itemSz, 3);

        /* Valid key index 1 extraction */
        ret = wc_PKCS7_DecodeSymmetricKeyPackageKey(
                key3_attr2, sizeof(key3_attr2), 1, &item, &itemSz);
        ExpectIntEQ(ret, 0);
        ExpectPtrEq(item, &key3_attr2[20]);
        ExpectIntEQ(itemSz, 3);

        /* Valid key index 2 extraction */
        ret = wc_PKCS7_DecodeSymmetricKeyPackageKey(
                key3_attr2, sizeof(key3_attr2), 2, &item, &itemSz);
        ExpectIntEQ(ret, 0);
        ExpectPtrEq(item, &key3_attr2[23]);
        ExpectIntEQ(itemSz, 3);

        /* Key index 3 out of range */
        ret = wc_PKCS7_DecodeSymmetricKeyPackageKey(
                key3_attr2, sizeof(key3_attr2), 3, &item, &itemSz);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_INDEX_E));
    }
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeSymmetricKeyPackage() */


/*
 * Test wc_PKCS7_DecodeOneSymmetricKey().
 */
int test_wc_PKCS7_DecodeOneSymmetricKey(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    const byte * item;
    word32 itemSz;
    int ret;

    {
        const byte key1_attr2[] = {
            0x30, 0x0E, /* OneSymmetricKey SEQUENCE header */
              0x30, 0x06, /* sKeyAttrs SEQUENCE OF header */
                0x02, 0x01, 0x0A, /* INTEGER standin for Attribute 0 */
                0x02, 0x01, 0x0B, /* INTEGER standin for Attribute 1 */
              0x04, 0x04, 0xAA, 0xBB, 0xCC, 0xDD /* sKey OCTET STRING */
        };

        /* NULL input data pointer */
        ret = wc_PKCS7_DecodeOneSymmetricKeyAttribute(
                NULL, sizeof(key1_attr2), 0, &item, &itemSz);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* NULL output pointer */
        ret = wc_PKCS7_DecodeOneSymmetricKeyAttribute(
                key1_attr2, sizeof(key1_attr2), 0, NULL, &itemSz);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* NULL output size pointer */
        ret = wc_PKCS7_DecodeOneSymmetricKeyAttribute(
                key1_attr2, sizeof(key1_attr2), 0, &item, NULL);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* Valid attribute 0 access */
        ret = wc_PKCS7_DecodeOneSymmetricKeyAttribute(
                key1_attr2, sizeof(key1_attr2), 0, &item, &itemSz);
        ExpectIntEQ(ret, 0);
        ExpectPtrEq(item, &key1_attr2[4]);
        ExpectIntEQ(itemSz, 3);

        /* Valid attribute 1 access */
        ret = wc_PKCS7_DecodeOneSymmetricKeyAttribute(
                key1_attr2, sizeof(key1_attr2), 1, &item, &itemSz);
        ExpectIntEQ(ret, 0);
        ExpectPtrEq(item, &key1_attr2[7]);
        ExpectIntEQ(itemSz, 3);

        /* Attribute index 2 out of range */
        ret = wc_PKCS7_DecodeOneSymmetricKeyAttribute(
                key1_attr2, sizeof(key1_attr2), 2, &item, &itemSz);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_INDEX_E));

        /* Valid key access */
        ret = wc_PKCS7_DecodeOneSymmetricKeyKey(
                key1_attr2, sizeof(key1_attr2), &item, &itemSz);
        ExpectIntEQ(ret, 0);
        ExpectPtrEq(item, &key1_attr2[12]);
        ExpectIntEQ(itemSz, 4);
    }

    {
        const byte no_attrs[] = {
            0x30, 0x06, /* OneSymmetricKey SEQUENCE header */
              0x04, 0x04, 0xAA, 0xBB, 0xCC, 0xDD /* sKey OCTET STRING */
        };

        /* Attribute index 0 out of range */
        ret = wc_PKCS7_DecodeOneSymmetricKeyAttribute(
                no_attrs, sizeof(no_attrs), 0, &item, &itemSz);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_INDEX_E));

        /* Valid key access */
        ret = wc_PKCS7_DecodeOneSymmetricKeyKey(
                no_attrs, sizeof(no_attrs), &item, &itemSz);
        ExpectIntEQ(ret, 0);
        ExpectPtrEq(item, &no_attrs[4]);
        ExpectIntEQ(itemSz, 4);
    }

    {
        const byte key0_attr2[] = {
            0x30, 0x08, /* OneSymmetricKey SEQUENCE header */
              0x30, 0x06, /* sKeyAttrs SEQUENCE OF header */
                0x02, 0x01, 0x0A, /* INTEGER standin for Attribute 0 */
                0x02, 0x01, 0x0B, /* INTEGER standin for Attribute 1 */
        };

        /* Valid attribute 0 access */
        ret = wc_PKCS7_DecodeOneSymmetricKeyAttribute(
                key0_attr2, sizeof(key0_attr2), 0, &item, &itemSz);
        ExpectIntEQ(ret, 0);
        ExpectPtrEq(item, &key0_attr2[4]);
        ExpectIntEQ(itemSz, 3);

        /* Invalid key access */
        ret = wc_PKCS7_DecodeOneSymmetricKeyKey(
                key0_attr2, sizeof(key0_attr2), &item, &itemSz);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(ASN_PARSE_E));
    }

#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_DecodeOneSymmetricKey() */


/*
 * Testing wc_PKCS7_Degenerate()
 */
int test_wc_PKCS7_Degenerate(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_FILESYSTEM)
    PKCS7* pkcs7 = NULL;
    char   fName[] = "./certs/test-degenerate.p7b";
    XFILE  f = XBADFILE;
    byte   der[4096];
    word32 derSz = 0;
#ifndef NO_PKCS7_STREAM
    word32 z;
    int ret;
#endif /* !NO_PKCS7_STREAM */
    ExpectTrue((f = XFOPEN(fName, "rb")) != XBADFILE);
    ExpectTrue((derSz = (word32)XFREAD(der, 1, sizeof(der), f)) > 0);
    if (f != XBADFILE)
        XFCLOSE(f);

    /* test degenerate success */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
#ifndef NO_RSA
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, derSz), 0);

    #ifndef NO_PKCS7_STREAM
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);

    /* test for streaming */
    ret = -1;
    for (z = 0; z < derSz && ret != 0; z++) {
        ret = wc_PKCS7_VerifySignedData(pkcs7, der + z, 1);
        if (ret < 0){
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
        }
    }
    ExpectIntEQ(ret, 0);
    #endif /* !NO_PKCS7_STREAM */
#else
    ExpectIntNE(wc_PKCS7_VerifySignedData(pkcs7, der, derSz), 0);
#endif /* NO_RSA */
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* test with turning off degenerate cases */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    wc_PKCS7_AllowDegenerate(pkcs7, 0); /* override allowing degenerate case */
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, derSz),
        WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E));

    #ifndef NO_PKCS7_STREAM
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    wc_PKCS7_AllowDegenerate(pkcs7, 0); /* override allowing degenerate case */

    /* test for streaming */
    ret = -1;
    for (z = 0; z < derSz && ret != 0; z++) {
        ret = wc_PKCS7_VerifySignedData(pkcs7, der + z, 1);
        if (ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E)){
            continue;
        }
        else
            break;
    }
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E));
    #endif /* !NO_PKCS7_STREAM */

    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_Degenerate() */

#if defined(HAVE_PKCS7) && !defined(NO_FILESYSTEM) && \
    defined(ASN_BER_TO_DER) && !defined(NO_DES3) && !defined(NO_SHA) && \
    !defined(NO_PKCS7_STREAM)
static byte berContent[] = {
    0x30, 0x80, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
    0xF7, 0x0D, 0x01, 0x07, 0x03, 0xA0, 0x80, 0x30,
    0x80, 0x02, 0x01, 0x00, 0x31, 0x82, 0x01, 0x54,
    0x30, 0x82, 0x01, 0x50, 0x02, 0x01, 0x00, 0x30,
    0x81, 0xB8, 0x30, 0x81, 0x9F, 0x31, 0x0B, 0x30,
    0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02,
    0x55, 0x53, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03,
    0x55, 0x04, 0x08, 0x0C, 0x07, 0x4D, 0x6F, 0x6E,
    0x74, 0x61, 0x6E, 0x61, 0x31, 0x10, 0x30, 0x0E,
    0x06, 0x03, 0x55, 0x04, 0x07, 0x0C, 0x07, 0x42,
    0x6F, 0x7A, 0x65, 0x6D, 0x61, 0x6E, 0x31, 0x15,
    0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C,
    0x0C, 0x77, 0x6F, 0x6C, 0x66, 0x53, 0x53, 0x4C,
    0x5F, 0x31, 0x30, 0x32, 0x34, 0x31, 0x19, 0x30,
    0x17, 0x06, 0x03, 0x55, 0x04, 0x0B, 0x0C, 0x10,
    0x50, 0x72, 0x6F, 0x67, 0x72, 0x61, 0x6D, 0x6D,
    0x69, 0x6E, 0x67, 0x2D, 0x31, 0x30, 0x32, 0x34,
    0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04,
    0x03, 0x0C, 0x0F, 0x77, 0x77, 0x77, 0x2E, 0x77,
    0x6F, 0x6C, 0x66, 0x73, 0x73, 0x6C, 0x2E, 0x63,
    0x6F, 0x6D, 0x31, 0x20, 0x30, 0x1E, 0x06, 0x09,
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09,
    0x01, 0x16, 0x11, 0x66, 0x61, 0x63, 0x74, 0x73,
    0x40, 0x77, 0x6F, 0x6C, 0x66, 0x73, 0x73, 0x6C,
    0x2E, 0x63, 0x6F, 0x6D, 0x02, 0x14, 0x7A, 0x26,
    0x08, 0x99, 0xAC, 0xD2, 0xEF, 0xF4, 0xDF, 0xF9,
    0x4C, 0xF6, 0x71, 0xDB, 0x5D, 0x7D, 0x26, 0x5D,
    0x9D, 0xA8, 0x30, 0x0D,
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
    0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x81, 0x80,
    0x2F, 0xF9, 0x77, 0x4F, 0x04, 0x5C, 0x16, 0x62,
    0xF0, 0x77, 0x8D, 0x95, 0x4C, 0xB1, 0x44, 0x9A,
    0x8C, 0x3C, 0x8C, 0xE4, 0xD1, 0xC1, 0x14, 0x72,
    0xD0, 0x4A, 0x1A, 0x94, 0x27, 0x0F, 0xAA, 0xE8,
    0xD0, 0xA2, 0xE7, 0xED, 0x4C, 0x7F, 0x0F, 0xC7,
    0x1B, 0xFB, 0x81, 0x0E, 0x76, 0x8F, 0xDD, 0x32,
    0x11, 0x68, 0xA0, 0x13, 0xD2, 0x8D, 0x95, 0xEF,
    0x80, 0x53, 0x81, 0x0E, 0x1F, 0xC8, 0xD6, 0x76,
    0x5C, 0x31, 0xD3, 0x77, 0x33, 0x29, 0xA6, 0x1A,
    0xD3, 0xC6, 0x14, 0x36, 0xCA, 0x8E, 0x7D, 0x72,
    0xA0, 0x29, 0x4C, 0xC7, 0x3A, 0xAF, 0xFE, 0xF7,
    0xFC, 0xD7, 0xE2, 0x8F, 0x6A, 0x20, 0x46, 0x09,
    0x40, 0x22, 0x2D, 0x79, 0x38, 0x11, 0xB1, 0x4A,
    0xE3, 0x48, 0xE8, 0x10, 0x37, 0xA0, 0x22, 0xF7,
    0xB4, 0x79, 0xD1, 0xA9, 0x3D, 0xC2, 0xAB, 0x37,
    0xAE, 0x82, 0x68, 0x1A, 0x16, 0xEF, 0x33, 0x0C,
    0x30, 0x80, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
    0xF7, 0x0D, 0x01, 0x07, 0x01, 0x30, 0x14, 0x06,
    0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x03,
    0x07, 0x04, 0x08, 0xAD, 0xD0, 0x38, 0x9B, 0x16,
    0x4B, 0x7F, 0x99, 0xA0, 0x80, 0x04, 0x82, 0x03,
    0xE8, 0x6D, 0x48, 0xFB, 0x8A, 0xBD, 0xED, 0x6C,
    0xCD, 0xC6, 0x48, 0xFD, 0xB7, 0xB0, 0x7C, 0x86,
    0x2C, 0x8D, 0xF0, 0x23, 0x12, 0xD8, 0xA3, 0x2A,
    0x21, 0x6F, 0x8B, 0x75, 0xBB, 0x47, 0x7F, 0xC9,
    0xBA, 0xBA, 0xFF, 0x91, 0x09, 0x01, 0x7A, 0x5C,
    0x96, 0x02, 0xB8, 0x8E, 0xF8, 0x67, 0x7E, 0x8F,
    0xF9, 0x51, 0x0E, 0xFF, 0x8E, 0xE2, 0x61, 0xC0,
    0xDF, 0xFA, 0xE2, 0x4C, 0x50, 0x90, 0xAE, 0xA1,
    0x15, 0x38, 0x3D, 0xBE, 0x88, 0xD7, 0x57, 0xC0,
    0x11, 0x44, 0xA2, 0x61, 0x05, 0x49, 0x6A, 0x94,
    0x04, 0x10, 0xD9, 0xC2, 0x2D, 0x15, 0x20, 0x0D,
    0xBD, 0xA2, 0xEF, 0xE4, 0x68, 0xFA, 0x39, 0x75,
    0x7E, 0xD8, 0x64, 0x44, 0xCB, 0xE0, 0x00, 0x6D,
    0x57, 0x4E, 0x8A, 0x17, 0xA9, 0x83, 0x6C, 0x7F,
    0xFE, 0x01, 0xEE, 0xDE, 0x99, 0x3A, 0xB2, 0xFF,
    0xD3, 0x72, 0x78, 0xBA, 0xF1, 0x23, 0x54, 0x48,
    0x02, 0xD8, 0x38, 0xA9, 0x54, 0xE5, 0x4A, 0x81,
    0xB9, 0xC0, 0x67, 0xB2, 0x7D, 0x3C, 0x6F, 0xCE,
    0xA4, 0xDD, 0x34, 0x5F, 0x60, 0xB1, 0xA3, 0x7A,
    0xE4, 0x43, 0xF2, 0x89, 0x64, 0x35, 0x09, 0x32,
    0x51, 0xFB, 0x5C, 0x67, 0x0C, 0x3B, 0xFC, 0x36,
    0x6B, 0x37, 0x43, 0x6C, 0x03, 0xCD, 0x44, 0xC7,
    0x2B, 0x62, 0xD6, 0xD1, 0xF4, 0x07, 0x7B, 0x19,
    0x91, 0xF0, 0xD7, 0xF5, 0x54, 0xBC, 0x0F, 0x42,
    0x6B, 0x69, 0xF7, 0xA3, 0xC8, 0xEE, 0xB9, 0x7A,
    0x9E, 0x3D, 0xDF, 0x53, 0x47, 0xF7, 0x50, 0x67,
    0x00, 0xCF, 0x2B, 0x3B, 0xE9, 0x85, 0xEE, 0xBD,
    0x4C, 0x64, 0x66, 0x0B, 0x77, 0x80, 0x9D, 0xEF,
    0x11, 0x32, 0x77, 0xA8, 0xA4, 0x5F, 0xEE, 0x2D,
    0xE0, 0x43, 0x87, 0x76, 0x87, 0x53, 0x4E, 0xD7,
    0x1A, 0x04, 0x7B, 0xE1, 0xD1, 0xE1, 0xF5, 0x87,
    0x51, 0x13, 0xE0, 0xC2, 0xAA, 0xA3, 0x4B, 0xAA,
    0x9E, 0xB4, 0xA6, 0x1D, 0x4E, 0x28, 0x57, 0x0B,
    0x80, 0x90, 0x81, 0x4E, 0x04, 0xF5, 0x30, 0x8D,
    0x51, 0xCE, 0x57, 0x2F, 0x88, 0xC5, 0x70, 0xC4,
    0x06, 0x8F, 0xDD, 0x37, 0xC1, 0x34, 0x1E, 0x0E,
    0x15, 0x32, 0x23, 0x92, 0xAB, 0x40, 0xEA, 0xF7,
    0x43, 0xE2, 0x1D, 0xE2, 0x4B, 0xC9, 0x91, 0xF4,
    0x63, 0x21, 0x34, 0xDB, 0xE9, 0x86, 0x83, 0x1A,
    0xD2, 0x52, 0xEF, 0x7A, 0xA2, 0xEE, 0xA4, 0x11,
    0x56, 0xD3, 0x6C, 0xF5, 0x6D, 0xE4, 0xA5, 0x2D,
    0x99, 0x02, 0x10, 0xDF, 0x29, 0xC5, 0xE3, 0x0B,
    0xC4, 0xA1, 0xEE, 0x5F, 0x4A, 0x10, 0xEE, 0x85,
    0x73, 0x2A, 0x92, 0x15, 0x2C, 0xC8, 0xF4, 0x8C,
    0xD7, 0x3D, 0xBC, 0xAD, 0x18, 0xE0, 0x59, 0xD3,
    0xEE, 0x75, 0x90, 0x1C, 0xCC, 0x76, 0xC6, 0x64,
    0x17, 0xD2, 0xD0, 0x91, 0xA6, 0xD0, 0xC1, 0x4A,
    0xAA, 0x58, 0x22, 0xEC, 0x45, 0x98, 0xF2, 0xCC,
    0x4C, 0xE4, 0xBF, 0xED, 0xF6, 0x44, 0x72, 0x36,
    0x65, 0x3F, 0xE3, 0xB5, 0x8B, 0x3E, 0x54, 0x9C,
    0x82, 0x86, 0x5E, 0xB0, 0xF2, 0x12, 0xE5, 0x69,
    0xFA, 0x46, 0xA2, 0x54, 0xFC, 0xF5, 0x4B, 0xE0,
    0x24, 0x3B, 0x99, 0x04, 0x1A, 0x7A, 0xF7, 0xD1,
    0xFF, 0x68, 0x97, 0xB2, 0x85, 0x82, 0x95, 0x27,
    0x2B, 0xF4, 0xE7, 0x1A, 0x74, 0x19, 0xEC, 0x8C,
    0x4E, 0xA7, 0x0F, 0xAD, 0x4F, 0x5A, 0x02, 0x80,
    0xC1, 0x6A, 0x9E, 0x54, 0xE4, 0x8E, 0xA3, 0x41,
    0x3F, 0x6F, 0x9C, 0x82, 0x9F, 0x83, 0xB0, 0x44,
    0x01, 0x5F, 0x10, 0x9D, 0xD3, 0xB6, 0x33, 0x5B,
    0xAF, 0xAC, 0x6B, 0x57, 0x2A, 0x01, 0xED, 0x0E,
    0x17, 0xB9, 0x80, 0x76, 0x12, 0x1C, 0x51, 0x56,
    0xDD, 0x6D, 0x94, 0xAB, 0xD2, 0xE5, 0x15, 0x2D,
    0x3C, 0xC5, 0xE8, 0x62, 0x05, 0x8B, 0x40, 0xB1,
    0xC2, 0x83, 0xCA, 0xAC, 0x4B, 0x8B, 0x39, 0xF7,
    0xA0, 0x08, 0x43, 0x5C, 0xF7, 0xE8, 0xED, 0x40,
    0x72, 0x73, 0xE3, 0x6B, 0x18, 0x67, 0xA0, 0xB6,
    0x0F, 0xED, 0x8F, 0x9A, 0xE4, 0x27, 0x62, 0x23,
    0xAA, 0x6D, 0x6C, 0x31, 0xC9, 0x9D, 0x6B, 0xE0,
    0xBF, 0x9D, 0x7D, 0x2E, 0x76, 0x71, 0x06, 0x39,
    0xAC, 0x96, 0x1C, 0xAF, 0x30, 0xF2, 0x62, 0x9C,
    0x84, 0x3F, 0x43, 0x5E, 0x19, 0xA8, 0xE5, 0x3C,
    0x9D, 0x43, 0x3C, 0x43, 0x41, 0xE8, 0x82, 0xE7,
    0x5B, 0xF3, 0xE2, 0x15, 0xE3, 0x52, 0x20, 0xFD,
    0x0D, 0xB2, 0x4D, 0x48, 0xAD, 0x53, 0x7E, 0x0C,
    0xF0, 0xB9, 0xBE, 0xC9, 0x58, 0x4B, 0xC8, 0xA8,
    0xA3, 0x36, 0xF1, 0x2C, 0xD2, 0xE1, 0xC8, 0xC4,
    0x3C, 0x48, 0x70, 0xC2, 0x6D, 0x6C, 0x3D, 0x99,
    0xAC, 0x43, 0x19, 0x69, 0xCA, 0x67, 0x1A, 0xC9,
    0xE1, 0x47, 0xFA, 0x0A, 0xE6, 0x5B, 0x6F, 0x61,
    0xD0, 0x03, 0xE4, 0x03, 0x4B, 0xFD, 0xE2, 0xA5,
    0x8D, 0x83, 0x01, 0x7E, 0xC0, 0x7B, 0x2E, 0x0B,
    0x29, 0xDD, 0xD6, 0xDC, 0x71, 0x46, 0xBD, 0x9A,
    0x40, 0x46, 0x1E, 0x0A, 0xB1, 0x00, 0xE7, 0x71,
    0x29, 0x77, 0xFC, 0x9A, 0x76, 0x8A, 0x5F, 0x66,
    0x9B, 0x63, 0x91, 0x12, 0x78, 0xBF, 0x67, 0xAD,
    0xA1, 0x72, 0x9E, 0xC5, 0x3E, 0xE5, 0xCB, 0xAF,
    0xD6, 0x5A, 0x0D, 0xB6, 0x9B, 0xA3, 0x78, 0xE8,
    0xB0, 0x8F, 0x69, 0xED, 0xC1, 0x73, 0xD5, 0xE5,
    0x1C, 0x18, 0xA0, 0x58, 0x4C, 0x49, 0xBD, 0x91,
    0xCE, 0x15, 0x0D, 0xAA, 0x5A, 0x07, 0xEA, 0x1C,
    0xA7, 0x4B, 0x11, 0x31, 0x80, 0xAF, 0xA1, 0x0A,
    0xED, 0x6C, 0x70, 0xE4, 0xDB, 0x75, 0x86, 0xAE,
    0xBF, 0x4A, 0x05, 0x72, 0xDE, 0x84, 0x8C, 0x7B,
    0x59, 0x81, 0x58, 0xE0, 0xC0, 0x15, 0xB5, 0xF3,
    0xD5, 0x73, 0x78, 0x83, 0x53, 0xDA, 0x92, 0xC1,
    0xE6, 0x71, 0x74, 0xC7, 0x7E, 0xAA, 0x36, 0x06,
    0xF0, 0xDF, 0xBA, 0xFB, 0xEF, 0x54, 0xE8, 0x11,
    0xB2, 0x33, 0xA3, 0x0B, 0x9E, 0x0C, 0x59, 0x75,
    0x13, 0xFA, 0x7F, 0x88, 0xB9, 0x86, 0xBD, 0x1A,
    0xDB, 0x52, 0x12, 0xFB, 0x6D, 0x1A, 0xCB, 0x49,
    0x94, 0x94, 0xC4, 0xA9, 0x99, 0xC0, 0xA4, 0xB6,
    0x60, 0x36, 0x09, 0x94, 0x2A, 0xD5, 0xC4, 0x26,
    0xF4, 0xA3, 0x6A, 0x0E, 0x57, 0x8B, 0x7C, 0xA4,
    0x1D, 0x75, 0xE8, 0x2A, 0xF3, 0xC4, 0x3C, 0x7D,
    0x45, 0x6D, 0xD8, 0x24, 0xD1, 0x3B, 0xF7, 0xCF,
    0xE4, 0x45, 0x2A, 0x55, 0xE5, 0xA9, 0x1F, 0x1C,
    0x8F, 0x55, 0x8D, 0xC1, 0xF7, 0x74, 0xCC, 0x26,
    0xC7, 0xBA, 0x2E, 0x5C, 0xC1, 0x71, 0x0A, 0xAA,
    0xD9, 0x6D, 0x76, 0xA7, 0xF9, 0xD1, 0x18, 0xCB,
    0x5A, 0x52, 0x98, 0xA8, 0x0D, 0x3F, 0x06, 0xFC,
    0x49, 0x11, 0x21, 0x5F, 0x86, 0x19, 0x33, 0x81,
    0xB5, 0x7A, 0xDA, 0xA1, 0x47, 0xBF, 0x7C, 0xD7,
    0x05, 0x96, 0xC7, 0xF5, 0xC1, 0x61, 0xE5, 0x18,
    0xA5, 0x38, 0x68, 0xED, 0xB4, 0x17, 0x62, 0x0D,
    0x01, 0x5E, 0xC3, 0x04, 0xA6, 0xBA, 0xB1, 0x01,
    0x60, 0x5C, 0xC1, 0x3A, 0x34, 0x97, 0xD6, 0xDB,
    0x67, 0x73, 0x4D, 0x33, 0x96, 0x01, 0x67, 0x44,
    0xEA, 0x47, 0x5E, 0x44, 0xB5, 0xE5, 0xD1, 0x6C,
    0x20, 0xA9, 0x6D, 0x4D, 0xBC, 0x02, 0xF0, 0x70,
    0xE4, 0xDD, 0xE9, 0xD5, 0x5C, 0x28, 0x29, 0x0B,
    0xB4, 0x60, 0x2A, 0xF1, 0xF7, 0x1A, 0xF0, 0x36,
    0xAE, 0x51, 0x3A, 0xAE, 0x6E, 0x48, 0x7D, 0xC7,
    0x5C, 0xF3, 0xDC, 0xF6, 0xED, 0x27, 0x4E, 0x8E,
    0x48, 0x18, 0x3E, 0x08, 0xF1, 0xD8, 0x3D, 0x0D,
    0xE7, 0x2F, 0x65, 0x8A, 0x6F, 0xE2, 0x1E, 0x06,
    0xC1, 0x04, 0x58, 0x7B, 0x4A, 0x75, 0x60, 0x92,
    0x13, 0xC6, 0x40, 0x2D, 0x3A, 0x8A, 0xD1, 0x03,
    0x05, 0x1F, 0x28, 0x66, 0xC2, 0x57, 0x2A, 0x4C,
    0xE1, 0xA3, 0xCB, 0xA1, 0x95, 0x30, 0x10, 0xED,
    0xDF, 0xAE, 0x70, 0x49, 0x4E, 0xF6, 0xB4, 0x5A,
    0xB6, 0x22, 0x56, 0x37, 0x05, 0xE7, 0x3E, 0xB2,
    0xE3, 0x96, 0x62, 0xEC, 0x09, 0x53, 0xC0, 0x50,
    0x3D, 0xA7, 0xBC, 0x9B, 0x39, 0x02, 0x26, 0x16,
    0xB5, 0x34, 0x17, 0xD4, 0xCA, 0xFE, 0x1D, 0xE4,
    0x5A, 0xDA, 0x4C, 0xC2, 0xCA, 0x8E, 0x79, 0xBF,
    0xD8, 0x4C, 0xBB, 0xFA, 0x30, 0x7B, 0xA9, 0x3E,
    0x52, 0x19, 0xB1, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00
};
#endif /* HAVE_PKCS7 && !NO_FILESYSTEM && ASN_BER_TO_DER &&
        * !NO_DES3 && !NO_SHA && !NO_PKCS7_STREAM
        */

/*
 * Testing wc_PKCS7_BER()
 */
int test_wc_PKCS7_BER(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_FILESYSTEM) && \
    !defined(NO_SHA) && defined(ASN_BER_TO_DER)
    PKCS7* pkcs7 = NULL;
    char   fName[] = "./certs/test-ber-exp02-05-2022.p7b";
    XFILE  f = XBADFILE;
    byte   der[4096];
#if !defined(NO_DES3) && !defined(NO_PKCS7_STREAM)
    byte   decoded[2048];
#endif
    word32 derSz = 0;
#if !defined(NO_PKCS7_STREAM) && !defined(NO_RSA)
    word32 z;
    int ret;
#endif /* !NO_PKCS7_STREAM && !NO_RSA */

    ExpectTrue((f = XFOPEN(fName, "rb")) != XBADFILE);
    ExpectTrue((derSz = (word32)XFREAD(der, 1, sizeof(der), f)) > 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
#ifndef NO_RSA
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, derSz), 0);

    #ifndef NO_PKCS7_STREAM
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);

    /* test for streaming */
    ret = -1;
    for (z = 0; z < derSz && ret != 0; z++) {
        ret = wc_PKCS7_VerifySignedData(pkcs7, der + z, 1);
        if (ret < 0){
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
        }
    }
    ExpectIntEQ(ret, 0);
    #endif /* !NO_PKCS7_STREAM */
#else
    ExpectIntNE(wc_PKCS7_VerifySignedData(pkcs7, der, derSz), 0);
#endif
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#if !defined(NO_DES3) && !defined(NO_PKCS7_STREAM)
    /* decode BER content - requires PKCS7 streaming to handle indefinite
     * length encoding in the EnvelopedData structure */
    ExpectTrue((f = XFOPEN("./certs/1024/client-cert.der", "rb")) != XBADFILE);
    ExpectTrue((derSz = (word32)XFREAD(der, 1, sizeof(der), f)) > 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
#ifndef NO_RSA
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, der, derSz), 0);
#else
    ExpectIntNE(wc_PKCS7_InitWithCert(pkcs7, der, derSz), 0);
#endif

    ExpectTrue((f = XFOPEN("./certs/1024/client-key.der", "rb")) != XBADFILE);
    ExpectTrue((derSz = (word32)XFREAD(der, 1, sizeof(der), f)) > 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }
    if (pkcs7 != NULL) {
        pkcs7->privateKey   = der;
        pkcs7->privateKeySz = derSz;
    }
#ifndef NO_RSA
#ifdef WOLFSSL_SP_MATH
    if (EXPECT_SUCCESS()) {
        ret = wc_PKCS7_DecodeEnvelopedData(
            pkcs7, berContent, sizeof(berContent), decoded, sizeof(decoded));
        /* The 1024-bit RSA key is not supported by SP math, so the internal
         * KTRI key unwrap fails with WC_KEY_SIZE_E. When the Bleichenbacher
         * padding-oracle mitigation is compiled in (needs HMAC + SHA-256), that
         * failure is deliberately hidden: wc_PKCS7_DecryptKtri() substitutes a
         * randomly-seeded fake CEK and lets content decryption proceed so the
         * RSA error is not observable to the caller. The outcome is therefore
         * non-deterministic - the DES3 content decrypts to random data that
         * almost always trips a later length/padding check (BUFFER_E), but on
         * rare seeds forms a valid-looking structure and the decode "succeeds"
         * (ret >= 0). Without the mitigation the raw WC_KEY_SIZE_E is returned.
         * Accept any of these; only an unexpected negative error fails. */
        ExpectTrue((ret >= 0) ||
                   (ret == WC_NO_ERR_TRACE(WC_KEY_SIZE_E)) ||
                   (ret == WC_NO_ERR_TRACE(BUFFER_E)));
    }
#else
    ExpectIntGT(wc_PKCS7_DecodeEnvelopedData(pkcs7, berContent,
        sizeof(berContent), decoded, sizeof(decoded)), 0);
#endif
#else
    ExpectIntEQ(wc_PKCS7_DecodeEnvelopedData(pkcs7, berContent,
        sizeof(berContent), decoded, sizeof(decoded)), WC_NO_ERR_TRACE(NOT_COMPILED_IN));
#endif
    wc_PKCS7_Free(pkcs7);
#endif /* !NO_DES3 && !NO_PKCS7_STREAM */
#endif
    return EXPECT_RESULT();
} /* END test_wc_PKCS7_BER() */

/* A BER RecipientInfo SET may carry an indefinite length, which
 * wc_PKCS7_ParseToRecipientInfoSet reports as a set size of 0. A search bound
 * computed from that lands on the start of the set and stops the walk before
 * the first recipient, so such a message decodes to PKCS7_RECIP_E.
 *
 * berContent has indefinite outer structures but a definite RecipientInfo SET,
 * so the vector is rewritten here: 31 82 01 54 becomes 31 80, the content
 * shifts down two bytes and an end-of-contents pair closes the set. Every
 * enclosing structure is already indefinite, so no other length moves and the
 * message stays the same size.
 *
 * The decode then unwraps the recipient key and stops at the end-of-contents
 * pair, which nothing steps over, so EncryptedContentInfo is read from the two
 * zero bytes: ASN_PARSE_E, as on the merge base. Decoding an indefinite set
 * through to the plaintext needs that step-over and is not part of this change.
 * The assertion is exact so that both a walk that stops early (PKCS7_RECIP_E)
 * and a later step-over fail here rather than pass quietly.
 *
 * SP math is excluded: it cannot do the vector's 1024-bit RSA key, and the fake
 * CEK substituted for that failure makes the outcome non-deterministic. */
int test_wc_PKCS7_IndefiniteRecipientSet(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    defined(ASN_BER_TO_DER) && !defined(NO_DES3) && !defined(NO_SHA) && \
    !defined(NO_PKCS7_STREAM) && !defined(WOLFSSL_SP_MATH)
    wc_PKCS7* pkcs7 = NULL;
    byte* ber = NULL;
    byte  decoded[2048];
    byte  cert[2048];
    byte  key[2048];
    word32 certSz = 0;
    word32 keySz = 0;
    XFILE f = XBADFILE;
    int ret = 0;
    word32 setOff = 20;   /* 31 82 01 54, the RecipientInfo SET header */
    word32 setLen = 340;  /* 0x0154 */

    ExpectTrue((f = XFOPEN("./certs/1024/client-cert.der", "rb")) != XBADFILE);
    ExpectTrue((certSz = (word32)XFREAD(cert, 1, sizeof(cert), f)) > 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }
    ExpectTrue((f = XFOPEN("./certs/1024/client-key.der", "rb")) != XBADFILE);
    ExpectTrue((keySz = (word32)XFREAD(key, 1, sizeof(key), f)) > 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    /* Confirm the vector still has the header this rewrite expects, so the
     * test fails loudly rather than silently checking nothing. */
    ExpectIntEQ(berContent[setOff], 0x31);
    ExpectIntEQ(berContent[setOff + 1], 0x82);
    ExpectIntEQ(berContent[setOff + 2], 0x01);
    ExpectIntEQ(berContent[setOff + 3], 0x54);
    ExpectIntGE((int)sizeof(berContent), (int)(setOff + setLen + 4));

    ExpectNotNull(ber = (byte*)XMALLOC(sizeof(berContent), NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (ber != NULL) {
        XMEMCPY(ber, berContent, sizeof(berContent));
        ber[setOff + 1] = 0x80;
        XMEMMOVE(ber + setOff + 2, ber + setOff + 4, setLen);
        ber[setOff + 2 + setLen]     = 0x00;
        ber[setOff + 2 + setLen + 1] = 0x00;
    }

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);
    if (pkcs7 != NULL) {
        pkcs7->privateKey   = key;
        pkcs7->privateKeySz = keySz;
    }
    if (EXPECT_SUCCESS()) {
        ret = wc_PKCS7_DecodeEnvelopedData(pkcs7, ber, sizeof(berContent),
            decoded, sizeof(decoded));
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(ASN_PARSE_E));
    }

    wc_PKCS7_Free(pkcs7);
    XFREE(ber, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

int test_wc_PKCS7_signed_enveloped(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_AES) && \
    defined(WOLFSSL_AES_256) && !defined(NO_FILESYSTEM)
    XFILE  f = XBADFILE;
    PKCS7* pkcs7 = NULL;
#ifdef HAVE_AES_CBC
    PKCS7* inner = NULL;
#endif
    WC_RNG rng;
    unsigned char key[FOURK_BUF/2];
    unsigned char cert[FOURK_BUF/2];
    unsigned char env[FOURK_BUF];
    int envSz  = FOURK_BUF;
    int keySz = 0;
    int certSz = 0;
    unsigned char sig[FOURK_BUF * 2];
    int sigSz = FOURK_BUF * 2;
#ifdef HAVE_AES_CBC
    unsigned char decoded[FOURK_BUF];
    int decodedSz = FOURK_BUF;
#endif
#ifndef NO_PKCS7_STREAM
    int z;
    int ret;
#endif /* !NO_PKCS7_STREAM */

    XMEMSET(&rng, 0, sizeof(WC_RNG));

    /* load cert */
    ExpectTrue((f = XFOPEN(cliCertDerFile, "rb")) != XBADFILE);
    ExpectIntGT((certSz = (int)XFREAD(cert, 1, sizeof(cert), f)), 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }

    /* load key */
    ExpectTrue((f = XFOPEN(cliKeyFile, "rb")) != XBADFILE);
    ExpectIntGT((keySz = (int)XFREAD(key, 1, sizeof(key), f)), 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }
    ExpectIntGT(keySz = wolfSSL_KeyPemToDer(key, keySz, key, keySz, NULL), 0);

    /* sign cert for envelope */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(NULL, testDevId));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, (word32)certSz), 0);
    if (pkcs7 != NULL) {
        pkcs7->content    = cert;
        pkcs7->contentSz  = (word32)certSz;
        pkcs7->contentOID = DATA;
        pkcs7->privateKey   = key;
        pkcs7->privateKeySz = (word32)keySz;
        pkcs7->encryptOID   = RSAk;
        pkcs7->hashOID      = SHA256h;
        pkcs7->rng          = &rng;
    }
    ExpectIntGT((sigSz = wc_PKCS7_EncodeSignedData(pkcs7, sig, (word32)sigSz)), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    DoExpectIntEQ(wc_FreeRng(&rng), 0);

#if defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256)
    /* create envelope */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(NULL, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, (word32)certSz), 0);
    if (pkcs7 != NULL) {
        pkcs7->content   = sig;
        pkcs7->contentSz = (word32)sigSz;
        pkcs7->contentOID = DATA;
        pkcs7->encryptOID = AES256CBCb;
        pkcs7->privateKey   = key;
        pkcs7->privateKeySz = (word32)keySz;
    }
    ExpectIntGT((envSz = wc_PKCS7_EncodeEnvelopedData(pkcs7, env, (word32)envSz)), 0);
    ExpectIntLT(wc_PKCS7_EncodeEnvelopedData(pkcs7, env, 2), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#endif

    /* create bad signed enveloped data */
    sigSz = FOURK_BUF * 2;
    ExpectNotNull(pkcs7 = wc_PKCS7_New(NULL, testDevId));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, (word32)certSz), 0);
    if (pkcs7 != NULL) {
        pkcs7->content    = env;
        pkcs7->contentSz  = (word32)envSz;
        pkcs7->contentOID = DATA;
        pkcs7->privateKey   = key;
        pkcs7->privateKeySz = (word32)keySz;
        pkcs7->encryptOID   = RSAk;
        pkcs7->hashOID      = SHA256h;
        pkcs7->rng = &rng;
    }

    /* Set no certs in bundle for this test. */
    if (pkcs7 != NULL) {
        ExpectIntEQ(wc_PKCS7_SetNoCerts(pkcs7, 1), 0);
        ExpectIntEQ(wc_PKCS7_SetNoCerts(NULL, 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_PKCS7_GetNoCerts(pkcs7), 1);
    }
    ExpectIntGT((sigSz = wc_PKCS7_EncodeSignedData(pkcs7, sig, (word32)sigSz)), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    DoExpectIntEQ(wc_FreeRng(&rng), 0);

    /* check verify fails */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(NULL, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, sig, (word32)sigSz),
            WC_NO_ERR_TRACE(PKCS7_SIGNEEDS_CHECK));

    /* try verifying the signature manually */
    {
        RsaKey rKey;
        word32 idx = 0;
        byte digest[MAX_SEQ_SZ + MAX_ALGO_SZ + MAX_OCTET_STR_SZ +
            WC_MAX_DIGEST_SIZE];
        int  digestSz = 0;

        ExpectIntEQ(wc_InitRsaKey(&rKey, HEAP_HINT), 0);
        ExpectIntEQ(wc_RsaPrivateKeyDecode(key, &idx, &rKey, (word32)keySz), 0);
        ExpectIntGT(digestSz = wc_RsaSSL_Verify(pkcs7->signature,
            pkcs7->signatureSz, digest, sizeof(digest), &rKey), 0);
        ExpectIntEQ(digestSz, pkcs7->pkcs7DigestSz);
        ExpectIntEQ(XMEMCMP(digest, pkcs7->pkcs7Digest, digestSz), 0);
        ExpectIntEQ(wc_FreeRsaKey(&rKey), 0);
        /* verify was success */
    }

    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* initializing the PKCS7 struct with the signing certificate should pass */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(NULL, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, (word32)certSz), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, sig, (word32)sigSz), 0);

#ifndef NO_PKCS7_STREAM
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, (word32)certSz), 0);

    /* test for streaming */
    ret = -1;
    for (z = 0; z < sigSz && ret != 0; z++) {
        ret = wc_PKCS7_VerifySignedData(pkcs7, sig + z, 1);
        if (ret < 0){
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
        }
    }
    ExpectIntEQ(ret, 0);
#endif /* !NO_PKCS7_STREAM */

#ifdef HAVE_AES_CBC
    /* check decode */
    ExpectNotNull(inner = wc_PKCS7_New(NULL, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(inner, cert, (word32)certSz), 0);
    if (inner != NULL) {
        inner->privateKey   = key;
        inner->privateKeySz = (word32)keySz;
    }
    ExpectIntGT((decodedSz = wc_PKCS7_DecodeEnvelopedData(inner, pkcs7->content,
                   pkcs7->contentSz, decoded, (word32)decodedSz)), 0);
    wc_PKCS7_Free(inner);
    inner = NULL;
#endif
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#ifdef HAVE_AES_CBC
    /* check cert set */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(NULL, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, decoded, (word32)decodedSz), 0);
    ExpectNotNull(pkcs7->singleCert);
    ExpectIntNE(pkcs7->singleCertSz, 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#ifndef NO_PKCS7_STREAM
    ExpectNotNull(pkcs7 = wc_PKCS7_New(NULL, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    /* test for streaming */
    ret = -1;
    for (z = 0; z < decodedSz && ret != 0; z++) {
        ret = wc_PKCS7_VerifySignedData(pkcs7, decoded + z, 1);
        if (ret < 0){
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
        }
    }
    ExpectIntEQ(ret, 0);
    ExpectNotNull(pkcs7->singleCert);
    ExpectIntNE(pkcs7->singleCertSz, 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#endif /* !NO_PKCS7_STREAM */
#endif

    {
        /* arbitrary custom SKID */
        const byte customSKID[] = {
            0x40, 0x25, 0x77, 0x56
        };

        ExpectIntEQ(wc_InitRng(&rng), 0);
        sigSz = FOURK_BUF * 2;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        if (pkcs7 != NULL) {
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, (word32)certSz), 0);
            pkcs7->content    = cert;
            pkcs7->contentSz  = (word32)certSz;
            pkcs7->contentOID = DATA;
            pkcs7->privateKey   = key;
            pkcs7->privateKeySz = (word32)keySz;
            pkcs7->encryptOID   = RSAk;
            pkcs7->hashOID      = SHA256h;
            pkcs7->rng          = &rng;
            ExpectIntEQ(wc_PKCS7_SetSignerIdentifierType(pkcs7, CMS_SKID), 0);
            ExpectIntEQ(wc_PKCS7_SetCustomSKID(pkcs7, customSKID,
                        sizeof(customSKID)), 0);
            ExpectIntGT((sigSz = wc_PKCS7_EncodeSignedData(pkcs7, sig,
                (word32)sigSz)), 0);
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
        wc_FreeRng(&rng);
    }
#endif /* HAVE_PKCS7 && !NO_RSA && !NO_AES */
    return EXPECT_RESULT();
}

int test_wc_PKCS7_NoDefaultSignedAttribs(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_FILESYSTEM) && !defined(NO_RSA) \
    && !defined(NO_AES)
    PKCS7* pkcs7 = NULL;
    void*  heap = NULL;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(heap, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, heap, testDevId), 0);

    ExpectIntEQ(wc_PKCS7_NoDefaultSignedAttribs(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_NoDefaultSignedAttribs(pkcs7), 0);

    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
}

int test_wc_PKCS7_SetOriEncryptCtx(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_FILESYSTEM) && !defined(NO_RSA) \
    && !defined(NO_AES)
    PKCS7*       pkcs7 = NULL;
    void*        heap = NULL;
    WOLFSSL_CTX* ctx = NULL;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(heap, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, heap, testDevId), 0);

    ExpectIntEQ(wc_PKCS7_SetOriEncryptCtx(NULL, ctx), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_SetOriEncryptCtx(pkcs7, ctx), 0);

    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
}

int test_wc_PKCS7_SetOriDecryptCtx(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_FILESYSTEM) && !defined(NO_RSA) \
    && !defined(NO_AES)
    PKCS7*       pkcs7 = NULL;
    void*        heap = NULL;
    WOLFSSL_CTX* ctx = NULL;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(heap, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, heap, testDevId), 0);

    ExpectIntEQ(wc_PKCS7_SetOriDecryptCtx(NULL, ctx), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_PKCS7_SetOriDecryptCtx(pkcs7, ctx), 0);

    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
}

int test_wc_PKCS7_DecodeCompressedData(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_FILESYSTEM) && !defined(NO_RSA) \
    && !defined(NO_AES) && defined(HAVE_LIBZ)
    PKCS7* pkcs7 = NULL;
    void*  heap = NULL;
    byte   out[4096];
    byte*  decompressed = NULL;
    int    outSz;
    int    decompressedSz;
    const char* cert = "./certs/client-cert.pem";
    byte*  cert_buf = NULL;
    size_t cert_sz = 0;

    ExpectIntEQ(load_file(cert, &cert_buf, &cert_sz), 0);
    ExpectNotNull((decompressed = (byte*)XMALLOC(cert_sz, heap,
        DYNAMIC_TYPE_TMP_BUFFER)));
    decompressedSz = (int)cert_sz;
    ExpectNotNull((pkcs7 = wc_PKCS7_New(heap, testDevId)));

    if (pkcs7 != NULL) {
        pkcs7->content    = (byte*)cert_buf;
        pkcs7->contentSz  = (word32)cert_sz;
        pkcs7->contentOID = DATA;
    }

    ExpectIntGT((outSz = wc_PKCS7_EncodeCompressedData(pkcs7, out,
        sizeof(out))), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* compressed key should be smaller than when started */
    ExpectIntLT(outSz, cert_sz);

    /* test decompression */
    ExpectNotNull((pkcs7 = wc_PKCS7_New(heap, testDevId)));
    ExpectIntEQ(pkcs7->contentOID, 0);

    /* fail case with out buffer too small */
    ExpectIntLT(wc_PKCS7_DecodeCompressedData(pkcs7, out, outSz,
        decompressed, outSz), 0);

    /* success case */
    ExpectIntEQ(wc_PKCS7_DecodeCompressedData(pkcs7, out, outSz,
        decompressed, decompressedSz), cert_sz);
    ExpectIntEQ(pkcs7->contentOID, DATA);
    ExpectIntEQ(XMEMCMP(decompressed, cert_buf, cert_sz), 0);
    XFREE(decompressed, heap, DYNAMIC_TYPE_TMP_BUFFER);
    decompressed = NULL;

    /* test decompression function with different 'max' inputs */
    outSz = sizeof(out);
    ExpectIntGT((outSz = wc_Compress(out, outSz, cert_buf, (word32)cert_sz, 0)),
        0);
    ExpectIntLT(wc_DeCompressDynamic(&decompressed, 1, DYNAMIC_TYPE_TMP_BUFFER,
        out, outSz, 0, heap), 0);
    ExpectNull(decompressed);
    ExpectIntGT(wc_DeCompressDynamic(&decompressed, -1, DYNAMIC_TYPE_TMP_BUFFER,
        out, outSz, 0, heap), 0);
    ExpectNotNull(decompressed);
    ExpectIntEQ(XMEMCMP(decompressed, cert_buf, cert_sz), 0);
    XFREE(decompressed, heap, DYNAMIC_TYPE_TMP_BUFFER);
    decompressed = NULL;

    ExpectIntGT(wc_DeCompressDynamic(&decompressed, DYNAMIC_TYPE_TMP_BUFFER, 5,
        out, outSz, 0, heap), 0);
    ExpectNotNull(decompressed);
    ExpectIntEQ(XMEMCMP(decompressed, cert_buf, cert_sz), 0);
    XFREE(decompressed, heap, DYNAMIC_TYPE_TMP_BUFFER);
    decompressed = NULL;

    /* inSz that would overflow on the initial 'tmpSz = inSz * 2' must be
     * rejected up front rather than handed to XMALLOC. */
    ExpectIntEQ(wc_DeCompressDynamic(&decompressed, -1, DYNAMIC_TYPE_TMP_BUFFER,
        out, ((word32)INT_MAX / 2) + 1, 0, heap),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectNull(decompressed);

    if (cert_buf != NULL)
        XFREE(cert_buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_PKCS7_Free(pkcs7);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_PKCS7) && !defined(NO_PKCS7_STREAM)
/* Expected result for ChunkSweep_once(): any error but WC_PKCS7_WANT_READ_E */
#define PKCS7_SWEEP_ANY_ERR 1

/* Feeds der at every chunk size from minChunkSz to derSz and checks the final
 * result against expectRet, and when certs is set, the certificates kept. */
static int test_wc_PKCS7_VerifySignedData_ChunkSweep_ex(const byte* der,
        word32 derSz, word32 minChunkSz, int expectRet, word32 expectContentSz,
        const byte* certs, word32 certsSz)
{
    EXPECT_DECLS;
    PKCS7* pkcs7 = NULL;
    int ret;
    int i;
    word32 chunkSz;
    word32 off;
    word32 thisSz;
    word32 fed;

    for (chunkSz = minChunkSz; chunkSz <= derSz; chunkSz++) {
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);

        fed = 0;
        ret = WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);
        for (off = 0; off < derSz && ret != 0; off += chunkSz) {
            thisSz = min(chunkSz, derSz - off);
            ret = wc_PKCS7_VerifySignedData(pkcs7, (byte*)der + off, thisSz);
            fed = off + thisSz;
            if (ret < 0 && ret != WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E)) {
                break;
            }
        }

        if (expectRet == PKCS7_SWEEP_ANY_ERR) {
            ExpectIntNE(ret, 0);
            ExpectIntNE(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
        }
        else {
            ExpectIntEQ(ret, expectRet);
            /* a full parse before the last byte means a truncated prefix
             * was accepted */
            if (expectRet == 0 ||
                    expectRet == WC_NO_ERR_TRACE(PKCS7_SIGNEEDS_CHECK)) {
                ExpectIntEQ(fed, derSz);
            }
            if (expectContentSz > 0 && pkcs7 != NULL) {
                ExpectIntEQ(pkcs7->contentSz, expectContentSz);
                ExpectNotNull(pkcs7->content);
            }
            for (i = 0, off = 0; certs != NULL && pkcs7 != NULL &&
                    i < MAX_PKCS7_CERTS && pkcs7->certSz[i] > 0; i++) {
                ExpectIntLE(off + pkcs7->certSz[i], certsSz);
                if (EXPECT_SUCCESS()) {
                    ExpectIntEQ(XMEMCMP(pkcs7->cert[i], certs + off,
                            pkcs7->certSz[i]), 0);
                }
                off += pkcs7->certSz[i];
            }
            if (certs != NULL)
                ExpectIntEQ(off, certsSz);
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    return EXPECT_RESULT();
}

static int test_wc_PKCS7_VerifySignedData_ChunkSweep_once(const byte* der,
        word32 derSz, word32 minChunkSz, int expectRet, word32 expectContentSz)
{
    return test_wc_PKCS7_VerifySignedData_ChunkSweep_ex(der, derSz,
            minChunkSz, expectRet, expectContentSz, NULL, 0);
}
#endif /* HAVE_PKCS7 && !NO_PKCS7_STREAM */

/*
 * Test for PKCS#7 SignedData with non-OCTET_STRING content
 * (PKCS#7 style vs CMS)
 *
 * Tests parsing PKCS#7 SignedData where the encapsulated content
 * is a SEQUENCE (as allowed by original PKCS#7 spec "ANY DEFINED BY
 * contentType") rather than an OCTET STRING (as mandated by CMS). This showed
 * up in use case of Authenticode signatures.
 */
int test_wc_PKCS7_VerifySignedData_PKCS7ContentSeq(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256)
    PKCS7* pkcs7 = NULL;
#ifndef NO_PKCS7_STREAM
    word32 idx;
    int ret;
#endif

    /*
     * Hand-crafted PKCS#7 SignedData with:
     * - Content type OID (1.3.6.1.4.1.311.2.1.4 = SPC_INDIRECT_DATA)
     * - Content is a SEQUENCE, NOT an OCTET STRING
     * - eContent is encoded as "ANY" type per original PKCS#7 spec.
     * - One SignerInfo with a dummy signature and no certificates, so
     *   verification stops at PKCS7_SIGNEEDS_CHECK after parsing content.
     *
     * This test ensures wolfSSL's PKCS7 streaming code can correctly
     * parse SignedData types when the encapsulated content is not an OCTET
     * STRING (as CMS requires) but rather a SEQUENCE or other type
     * (as PKCS#7's "ANY" type allows). Microsoft Authenticode signatures
     * use this format with SPC_INDIRECT_DATA content.
     *
     * Structure:
     *   ContentInfo SEQUENCE
     *     contentType OID signedData
     *     [0] SignedData SEQUENCE
     *       version INTEGER 1
     *       digestAlgorithms SET { sha256 }
     *       encapContentInfo SEQUENCE
     *         eContentType OID 1.3.6.1.4.1.311.2.1.4
     *         [0] eContent
     *           SEQUENCE { OID, OCTET STRING } - SEQUENCE not OCTET STRING
     *       signerInfos SET { SignerInfo }
     */
    static const byte pkcs7Content[] = {
        /* ContentInfo SEQUENCE (134 bytes content) */
        0x30, 0x81, 0x86,
        /* contentType OID: 1.2.840.113549.1.7.2 (signedData) */
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
        /* [0] EXPLICIT - content */
        0xA0, 0x79,
        /* SignedData SEQUENCE */
        0x30, 0x77,
        /* version INTEGER 1 */
        0x02, 0x01, 0x01,
        /* digestAlgorithms SET */
        0x31, 0x0F,
        /* AlgorithmIdentifier SEQUENCE */
        0x30, 0x0D,
        /* OID sha256: 2.16.840.1.101.3.4.2.1 */
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x02, 0x01,
        /* NULL */
        0x05, 0x00,
        /* encapContentInfo SEQUENCE */
        0x30, 0x2F,
        /* eContentType OID: 1.3.6.1.4.1.311.2.1.4 (SPC_INDIRECT_DATA) */
        0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82,
        0x37, 0x02, 0x01, 0x04,
        /* [0] EXPLICIT - eContent */
        0xA0, 0x21,
        /* Content SEQUENCE (0x30), not OCTET STRING (0x04)
         * Following PKCS#7 "ANY" type, not CMS OCTET STRING */
        0x30, 0x1F,
        /* Content: SEQUENCE { OID, OCTET STRING with 24 bytes } */
        0x06, 0x03, 0x55, 0x04, 0x03,  /* OID 2.5.4.3 (5 bytes) */
        0x04, 0x18,                    /* OCTET STRING length 24 */
        0x54, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20,  /* "This is " */
        0x74, 0x65, 0x73, 0x74, 0x20, 0x63, 0x6F, 0x6E,  /* "test con" */
        0x74, 0x65, 0x6E, 0x74, 0x20, 0x64, 0x61, 0x74,  /* "tent dat" */
        /* signerInfos SET */
        0x31, 0x30,
        /* SignerInfo SEQUENCE */
        0x30, 0x2E,
        /* version INTEGER 1 */
        0x02, 0x01, 0x01,
        /* issuerAndSerialNumber { empty Name, serial 1 } */
        0x30, 0x05, 0x30, 0x00, 0x02, 0x01, 0x01,
        /* digestAlgorithm sha256 */
        0x30, 0x0D,
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00,
        /* signatureAlgorithm sha256WithRSAEncryption */
        0x30, 0x0D,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B,
        0x05, 0x00,
        /* signature OCTET STRING (dummy) */
        0x04, 0x04, 0xDE, 0xAD, 0xBE, 0xEF
    };

    /* Test non-streaming verification */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, (byte*)pkcs7Content,
                (word32)sizeof(pkcs7Content)),
                WC_NO_ERR_TRACE(PKCS7_SIGNEEDS_CHECK));

    /* Verify content was parsed correctly */
    if (pkcs7 != NULL) {
        /* contentIsPkcs7Type should be set */
        ExpectIntEQ(pkcs7->contentIsPkcs7Type, 1);
        /* Content should have been parsed (33 bytes) */
        ExpectIntEQ(pkcs7->contentSz, 33);
        ExpectNotNull(pkcs7->content);
    }
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#ifndef NO_PKCS7_STREAM
    EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(pkcs7Content,
            (word32)sizeof(pkcs7Content), 1,
            WC_NO_ERR_TRACE(PKCS7_SIGNEEDS_CHECK), 33));

    /* streaming also takes the PKCS#7 ANY content path */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ret = WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);
    for (idx = 0; idx < (word32)sizeof(pkcs7Content) &&
            ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E); idx++) {
        ret = wc_PKCS7_VerifySignedData(pkcs7, (byte*)pkcs7Content + idx, 1);
    }
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(PKCS7_SIGNEEDS_CHECK));
    if (pkcs7 != NULL) {
        ExpectIntEQ(pkcs7->contentIsPkcs7Type, 1);
    }
    wc_PKCS7_Free(pkcs7);
#endif /* !NO_PKCS7_STREAM */
#endif /* HAVE_PKCS7 && !NO_RSA && !NO_SHA256 */
    return EXPECT_RESULT();
}

/*
 * Legacy PKCS#7 "ANY" eContent form: eContent begins with a SEQUENCE rather
 * than an OCTET STRING (as RFC 2315 allows and Authenticode uses). The ANY
 * eContent is a single element that must span the whole content. A message
 * whose first element spans the content verifies, and the whole element
 * (tag, length and value) is reported to the caller as the content; one whose
 * first element stops short of the content (leaving trailing, undigested
 * bytes) is rejected during content verification.
 *
 * The message is produced at run time: a normal CMS SignedData (OCTET STRING
 * eContent) is signed with the test RSA credentials, then its eContent inner
 * tag is changed from OCTET STRING (0x04) to SEQUENCE (0x30) in place to reach
 * the ANY path. For the negative case that element's length is also shortened
 * so it no longer spans the content.
 */
int test_wc_PKCS7_VerifySignedData_eContentAnySpan(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    (defined(USE_CERT_BUFFERS_2048) || defined(USE_CERT_BUFFERS_1024))
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte   output[FOURK_BUF];
    word32 outputSz = (word32)sizeof(output);
    byte   any[FOURK_BUF];
    int    anySz = 0;
    int    i;
    int    octetOff = -1;
    const char contentStr[] = "pkcs7 econtent test";
    word32 contentSz = (word32)XSTRLEN(contentStr);

    /* Crafted PKCS#7 SignedData with signed attributes whose ANY-typed
     * eContent is a single malformed element; the span check rejects it
     * before any signature or digest work, so the signature need not be
     * valid. onebyteEContent: a one-octet [0] value (no length octet).
     * indefEContent: a SEQUENCE using the indefinite-length form (0x80). */
    static const byte onebyteEContent[] = {
        0x30, 0x82, 0x02, 0x86, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x07, 0x02, 0xa0, 0x82, 0x02, 0x77, 0x30, 0x82, 0x02, 0x73, 0x02,
        0x01, 0x01, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x30, 0x0e, 0x06, 0x09, 0x2a, 0x86, 0x48,
        0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x01, 0x00, 0x31, 0x82, 0x02,
        0x4d, 0x30, 0x82, 0x02, 0x49, 0x02, 0x01, 0x01, 0x30, 0x81, 0xb8, 0x30,
        0x81, 0x9f, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13,
        0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x08,
        0x0c, 0x07, 0x4d, 0x6f, 0x6e, 0x74, 0x61, 0x6e, 0x61, 0x31, 0x10, 0x30,
        0x0e, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0c, 0x07, 0x42, 0x6f, 0x7a, 0x65,
        0x6d, 0x61, 0x6e, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x0a,
        0x0c, 0x0c, 0x77, 0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x5f, 0x32, 0x30,
        0x34, 0x38, 0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x0b, 0x0c,
        0x10, 0x50, 0x72, 0x6f, 0x67, 0x72, 0x61, 0x6d, 0x6d, 0x69, 0x6e, 0x67,
        0x2d, 0x32, 0x30, 0x34, 0x38, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55,
        0x04, 0x03, 0x0c, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x77, 0x6f, 0x6c, 0x66,
        0x73, 0x73, 0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x31, 0x20, 0x30, 0x1e, 0x06,
        0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01, 0x16, 0x11,
        0x66, 0x61, 0x63, 0x74, 0x73, 0x40, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73,
        0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x02, 0x14, 0x75, 0x90, 0x2e, 0xa0, 0xc3,
        0xe1, 0x96, 0xe1, 0x92, 0x48, 0xb7, 0xa5, 0xc5, 0x83, 0xa1, 0xc9, 0xa7,
        0x3e, 0xe9, 0x5f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
        0x03, 0x04, 0x02, 0x01, 0xa0, 0x69, 0x30, 0x18, 0x06, 0x09, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03, 0x31, 0x0b, 0x06, 0x09, 0x2a,
        0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0x30, 0x1c, 0x06, 0x09,
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05, 0x31, 0x0f, 0x17,
        0x0d, 0x32, 0x36, 0x31, 0x31, 0x30, 0x33, 0x30, 0x31, 0x30, 0x34, 0x31,
        0x38, 0x5a, 0x30, 0x2f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x09, 0x04, 0x31, 0x22, 0x04, 0x20, 0x14, 0x75, 0x34, 0x9f, 0x89,
        0xdc, 0xdf, 0x00, 0x02, 0x20, 0xbe, 0xea, 0xfa, 0x17, 0xde, 0x82, 0x4d,
        0x0f, 0x79, 0x20, 0xe9, 0x6e, 0x35, 0x41, 0x2b, 0x6f, 0xf1, 0x15, 0x93,
        0xa9, 0x86, 0xd9, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
        0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x82, 0x01, 0x00, 0x3d, 0x13,
        0x76, 0x29, 0xa1, 0xd7, 0xf7, 0xb4, 0xad, 0x5e, 0xf6, 0xad, 0x6a, 0xbb,
        0x0a, 0x47, 0x84, 0xd7, 0x9c, 0x8e, 0xb3, 0xf1, 0x61, 0xe5, 0xaf, 0x6b,
        0x26, 0x9a, 0xb2, 0x40, 0x8f, 0xf2, 0xe6, 0x81, 0x01, 0xe3, 0x58, 0xbc,
        0xe1, 0x1d, 0xeb, 0xf6, 0x2d, 0x95, 0xf9, 0x4a, 0xe3, 0x57, 0x43, 0xba,
        0x86, 0xa1, 0x13, 0xef, 0xa7, 0xad, 0x7e, 0xfe, 0x6f, 0xb9, 0xde, 0x04,
        0x05, 0xe1, 0x57, 0x59, 0x8a, 0x72, 0x73, 0x2f, 0x14, 0xbb, 0x59, 0xe3,
        0xc1, 0xb6, 0xe2, 0x7c, 0x20, 0xb6, 0x4a, 0x92, 0xad, 0x27, 0xa3, 0x7f,
        0xcb, 0x53, 0x02, 0xc5, 0x24, 0x77, 0x49, 0x86, 0xfa, 0xf4, 0x69, 0xb3,
        0x21, 0x3c, 0x1e, 0x11, 0xfd, 0x6a, 0x58, 0x3b, 0xb6, 0x50, 0xf2, 0xbe,
        0x94, 0x25, 0x9a, 0x56, 0x43, 0x28, 0x7f, 0xc9, 0xb7, 0xdc, 0x58, 0xde,
        0xd2, 0xed, 0xc6, 0xe2, 0x14, 0xa8, 0x68, 0xe2, 0x59, 0xdb, 0x02, 0x57,
        0xe1, 0x96, 0xcb, 0x1e, 0x7f, 0x71, 0x61, 0xd3, 0xa3, 0xc5, 0x5b, 0x71,
        0xc0, 0x5f, 0xc6, 0x69, 0x4d, 0x3b, 0x0d, 0xe0, 0xde, 0xbb, 0xe0, 0xee,
        0xa5, 0xf1, 0xed, 0x20, 0xfc, 0x5d, 0x98, 0x85, 0xa1, 0xb9, 0x0b, 0x93,
        0x6d, 0xe1, 0x14, 0x61, 0x6a, 0x11, 0x37, 0x27, 0x65, 0xcb, 0xd2, 0x13,
        0x91, 0x35, 0x7c, 0x8f, 0x98, 0xe4, 0x0b, 0xf7, 0x5b, 0xfb, 0x1b, 0x48,
        0x94, 0x53, 0x97, 0x24, 0x6a, 0xf6, 0x8e, 0x77, 0xf3, 0xe7, 0x71, 0x54,
        0xae, 0x0f, 0xfe, 0xfb, 0x78, 0x6f, 0x12, 0x31, 0x56, 0xeb, 0x47, 0x90,
        0x45, 0x34, 0xfb, 0xab, 0x4a, 0x0f, 0xf9, 0x03, 0x49, 0x3c, 0x1b, 0x0d,
        0x94, 0x9c, 0x24, 0x84, 0x7c, 0xd9, 0x34, 0x67, 0xee, 0xad, 0x72, 0xea,
        0x65, 0xdf, 0xde, 0x10, 0x44, 0xbc, 0x5b, 0x76, 0xeb, 0x89, 0xa7, 0xba,
        0x19, 0x2e,
    };

    static const byte indefEContent[] = {
        0x30, 0x82, 0x02, 0x87, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x07, 0x02, 0xa0, 0x82, 0x02, 0x78, 0x30, 0x82, 0x02, 0x74, 0x02,
        0x01, 0x01, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x30, 0x0f, 0x06, 0x09, 0x2a, 0x86, 0x48,
        0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x02, 0x30, 0x80, 0x31, 0x82,
        0x02, 0x4d, 0x30, 0x82, 0x02, 0x49, 0x02, 0x01, 0x01, 0x30, 0x81, 0xb8,
        0x30, 0x81, 0x9f, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06,
        0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04,
        0x08, 0x0c, 0x07, 0x4d, 0x6f, 0x6e, 0x74, 0x61, 0x6e, 0x61, 0x31, 0x10,
        0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0c, 0x07, 0x42, 0x6f, 0x7a,
        0x65, 0x6d, 0x61, 0x6e, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04,
        0x0a, 0x0c, 0x0c, 0x77, 0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x5f, 0x32,
        0x30, 0x34, 0x38, 0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x0b,
        0x0c, 0x10, 0x50, 0x72, 0x6f, 0x67, 0x72, 0x61, 0x6d, 0x6d, 0x69, 0x6e,
        0x67, 0x2d, 0x32, 0x30, 0x34, 0x38, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03,
        0x55, 0x04, 0x03, 0x0c, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x77, 0x6f, 0x6c,
        0x66, 0x73, 0x73, 0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x31, 0x20, 0x30, 0x1e,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01, 0x16,
        0x11, 0x66, 0x61, 0x63, 0x74, 0x73, 0x40, 0x77, 0x6f, 0x6c, 0x66, 0x73,
        0x73, 0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x02, 0x14, 0x75, 0x90, 0x2e, 0xa0,
        0xc3, 0xe1, 0x96, 0xe1, 0x92, 0x48, 0xb7, 0xa5, 0xc5, 0x83, 0xa1, 0xc9,
        0xa7, 0x3e, 0xe9, 0x5f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0xa0, 0x69, 0x30, 0x18, 0x06, 0x09, 0x2a,
        0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03, 0x31, 0x0b, 0x06, 0x09,
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0x30, 0x1c, 0x06,
        0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05, 0x31, 0x0f,
        0x17, 0x0d, 0x32, 0x36, 0x31, 0x31, 0x30, 0x33, 0x30, 0x31, 0x30, 0x34,
        0x31, 0x38, 0x5a, 0x30, 0x2f, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
        0x0d, 0x01, 0x09, 0x04, 0x31, 0x22, 0x04, 0x20, 0x14, 0x75, 0x34, 0x9f,
        0x89, 0xdc, 0xdf, 0x00, 0x02, 0x20, 0xbe, 0xea, 0xfa, 0x17, 0xde, 0x82,
        0x4d, 0x0f, 0x79, 0x20, 0xe9, 0x6e, 0x35, 0x41, 0x2b, 0x6f, 0xf1, 0x15,
        0x93, 0xa9, 0x86, 0xd9, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
        0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x82, 0x01, 0x00, 0x3d,
        0x13, 0x76, 0x29, 0xa1, 0xd7, 0xf7, 0xb4, 0xad, 0x5e, 0xf6, 0xad, 0x6a,
        0xbb, 0x0a, 0x47, 0x84, 0xd7, 0x9c, 0x8e, 0xb3, 0xf1, 0x61, 0xe5, 0xaf,
        0x6b, 0x26, 0x9a, 0xb2, 0x40, 0x8f, 0xf2, 0xe6, 0x81, 0x01, 0xe3, 0x58,
        0xbc, 0xe1, 0x1d, 0xeb, 0xf6, 0x2d, 0x95, 0xf9, 0x4a, 0xe3, 0x57, 0x43,
        0xba, 0x86, 0xa1, 0x13, 0xef, 0xa7, 0xad, 0x7e, 0xfe, 0x6f, 0xb9, 0xde,
        0x04, 0x05, 0xe1, 0x57, 0x59, 0x8a, 0x72, 0x73, 0x2f, 0x14, 0xbb, 0x59,
        0xe3, 0xc1, 0xb6, 0xe2, 0x7c, 0x20, 0xb6, 0x4a, 0x92, 0xad, 0x27, 0xa3,
        0x7f, 0xcb, 0x53, 0x02, 0xc5, 0x24, 0x77, 0x49, 0x86, 0xfa, 0xf4, 0x69,
        0xb3, 0x21, 0x3c, 0x1e, 0x11, 0xfd, 0x6a, 0x58, 0x3b, 0xb6, 0x50, 0xf2,
        0xbe, 0x94, 0x25, 0x9a, 0x56, 0x43, 0x28, 0x7f, 0xc9, 0xb7, 0xdc, 0x58,
        0xde, 0xd2, 0xed, 0xc6, 0xe2, 0x14, 0xa8, 0x68, 0xe2, 0x59, 0xdb, 0x02,
        0x57, 0xe1, 0x96, 0xcb, 0x1e, 0x7f, 0x71, 0x61, 0xd3, 0xa3, 0xc5, 0x5b,
        0x71, 0xc0, 0x5f, 0xc6, 0x69, 0x4d, 0x3b, 0x0d, 0xe0, 0xde, 0xbb, 0xe0,
        0xee, 0xa5, 0xf1, 0xed, 0x20, 0xfc, 0x5d, 0x98, 0x85, 0xa1, 0xb9, 0x0b,
        0x93, 0x6d, 0xe1, 0x14, 0x61, 0x6a, 0x11, 0x37, 0x27, 0x65, 0xcb, 0xd2,
        0x13, 0x91, 0x35, 0x7c, 0x8f, 0x98, 0xe4, 0x0b, 0xf7, 0x5b, 0xfb, 0x1b,
        0x48, 0x94, 0x53, 0x97, 0x24, 0x6a, 0xf6, 0x8e, 0x77, 0xf3, 0xe7, 0x71,
        0x54, 0xae, 0x0f, 0xfe, 0xfb, 0x78, 0x6f, 0x12, 0x31, 0x56, 0xeb, 0x47,
        0x90, 0x45, 0x34, 0xfb, 0xab, 0x4a, 0x0f, 0xf9, 0x03, 0x49, 0x3c, 0x1b,
        0x0d, 0x94, 0x9c, 0x24, 0x84, 0x7c, 0xd9, 0x34, 0x67, 0xee, 0xad, 0x72,
        0xea, 0x65, 0xdf, 0xde, 0x10, 0x44, 0xbc, 0x5b, 0x76, 0xeb, 0x89, 0xa7,
        0xba, 0x19, 0x2e,
    };
#if defined(USE_CERT_BUFFERS_2048)
    byte   key[sizeof(client_key_der_2048)];
    byte   cert[sizeof(client_cert_der_2048)];
    word32 keySz = (word32)sizeof(key);
    word32 certSz = (word32)sizeof(cert);
    XMEMCPY(key, client_key_der_2048, keySz);
    XMEMCPY(cert, client_cert_der_2048, certSz);
#else
    byte   key[sizeof_client_key_der_1024];
    byte   cert[sizeof_client_cert_der_1024];
    word32 keySz = (word32)sizeof(key);
    word32 certSz = (word32)sizeof(cert);
    XMEMCPY(key, client_key_der_1024, keySz);
    XMEMCPY(cert, client_cert_der_1024, certSz);
#endif

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(output, 0, outputSz);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* Sign a normal CMS SignedData (OCTET STRING eContent) over contentStr. */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);
    if (pkcs7 != NULL) {
        pkcs7->content = (byte*)contentStr;
        pkcs7->contentSz = contentSz;
        pkcs7->privateKey = key;
        pkcs7->privateKeySz = keySz;
        pkcs7->encryptOID = RSAk;
        pkcs7->hashOID = SHA256h;
        pkcs7->rng = &rng;
    }
    ExpectIntGT(anySz = wc_PKCS7_EncodeSignedData(pkcs7, output, outputSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* Locate the eContent OCTET STRING: the two bytes 0x04,len precede the
     * signed content inside the eContent [0] wrapper. */
    if (anySz > 0) {
        for (i = 0; i + 2 + (int)contentSz <= anySz; i++) {
            if (output[i] == 0x04 &&
                    output[i + 1] == (byte)contentSz &&
                    XMEMCMP(output + i + 2, contentStr, contentSz) == 0) {
                octetOff = i;
                break;
            }
        }
    }
    ExpectIntGE(octetOff, 0);

    /* Positive: retag the element to SEQUENCE so it spans the whole content. */
    if (octetOff >= 0) {
        XMEMCPY(any, output, (word32)anySz);
        any[octetOff] = 0x30;   /* OCTET STRING (0x04) -> SEQUENCE (0x30) */
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, any, (word32)anySz), 0);
        if (pkcs7 != NULL) {
            ExpectIntEQ(pkcs7->contentIsPkcs7Type, 1);
            /* the whole ANY element is reported: tag (0x30), length, value. */
            ExpectIntEQ((int)pkcs7->contentSz, (int)contentSz + 2);
            ExpectNotNull(pkcs7->content);
            if (pkcs7->content != NULL) {
                ExpectIntEQ(pkcs7->content[0], 0x30);
                ExpectIntEQ(pkcs7->content[1], (int)contentSz);
                ExpectIntEQ(XMEMCMP(pkcs7->content + 2, contentStr,
                            contentSz), 0);
            }
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* Negative: retag, and shorten the element's length so it stops before the
     * end of the content, leaving trailing bytes the digest never covered. */
    if (octetOff >= 0) {
        XMEMCPY(any, output, (word32)anySz);
        any[octetOff] = 0x30;
        any[octetOff + 1] = (byte)(contentSz - 4);        /* short-form length */
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, any, (word32)anySz),
                    WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* Negative: a high-tag-number identifier (multi-byte tag, low five bits
     * all set) is not a supported eContent element form and is rejected. */
    if (octetOff >= 0) {
        XMEMCPY(any, output, (word32)anySz);
        any[octetOff] = 0x9f;   /* high-tag-number identifier */
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, any, (word32)anySz),
                    WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* Negative: the end-of-contents identifier (0x00) is not a valid element
     * tag. The length octet is left unchanged so the element still spans the
     * whole content; only the tag rule can reject it. */
    if (octetOff >= 0) {
        XMEMCPY(any, output, (word32)anySz);
        any[octetOff] = 0x00;   /* end-of-contents identifier */
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, any, (word32)anySz),
                    WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* Same two cases through the precomputed-hash entry point
     * (wc_PKCS7_VerifySignedData_ex, hashBuf != NULL): the value is still
     * reported, and trailing data is still rejected, on that path too. */
    if (octetOff >= 0) {
        byte   hash[WC_SHA256_DIGEST_SIZE];
        word32 hashSz = (word32)sizeof(hash);
        ExpectIntEQ(wc_Hash(WC_HASH_TYPE_SHA256, (const byte*)contentStr,
                    contentSz, hash, hashSz), 0);

        XMEMCPY(any, output, (word32)anySz);
        any[octetOff] = 0x30;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hash, hashSz,
                    any, (word32)anySz, NULL, 0), 0);
        if (pkcs7 != NULL) {
            ExpectIntEQ((int)pkcs7->contentSz, (int)contentSz + 2);
            ExpectNotNull(pkcs7->content);
            if (pkcs7->content != NULL) {
                ExpectIntEQ(pkcs7->content[0], 0x30);
                ExpectIntEQ(XMEMCMP(pkcs7->content + 2, contentStr,
                            contentSz), 0);
            }
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        XMEMCPY(any, output, (word32)anySz);
        any[octetOff] = 0x30;
        any[octetOff + 1] = (byte)(contentSz - 4);
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hash, hashSz,
                    any, (word32)anySz, NULL, 0), WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* Reuse: after an ANY message, a CMS message verifies on the same object
     * with no re-init, via both entry points, and reports the CMS content. */
    if (octetOff >= 0) {
        byte   hash[WC_SHA256_DIGEST_SIZE];
        word32 hashSz = (word32)sizeof(hash);
        ExpectIntEQ(wc_Hash(WC_HASH_TYPE_SHA256, (const byte*)contentStr,
                    contentSz, hash, hashSz), 0);

        XMEMCPY(any, output, (word32)anySz);
        any[octetOff] = 0x30;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, any, (word32)anySz), 0);
        if (pkcs7 != NULL) {
            ExpectIntEQ(pkcs7->contentIsPkcs7Type, 1);
            /* Content lifetime: this verify's content is valid until the next
             * verify on the object. Read it here, before the second verify
             * below, to pin that the first verify's content is still intact. */
            ExpectIntEQ((int)pkcs7->contentSz, (int)contentSz + 2);
            ExpectNotNull(pkcs7->content);
            if (pkcs7->content != NULL) {
                ExpectIntEQ(pkcs7->content[0], 0x30);
                ExpectIntEQ(XMEMCMP(pkcs7->content + 2, contentStr,
                            contentSz), 0);
            }
        }
        /* drop the last verify's content so it is not taken as
         * caller-supplied content by the next verify */
        if (pkcs7 != NULL) {
            pkcs7->content = NULL;
            pkcs7->contentSz = 0;
        }
        /* same object, CMS message, ordinary entry point */
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, (word32)anySz),
                    0);
        if (pkcs7 != NULL) {
            ExpectIntEQ(pkcs7->contentIsPkcs7Type, 0);
            ExpectIntEQ((int)pkcs7->contentSz, (int)contentSz);
            ExpectIntEQ(XMEMCMP(pkcs7->content, contentStr, contentSz), 0);
        }
        if (pkcs7 != NULL) {
            pkcs7->content = NULL;
            pkcs7->contentSz = 0;
        }
        /* ANY again, then CMS through the precomputed-hash entry point */
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, any, (word32)anySz), 0);
        if (pkcs7 != NULL) {
            pkcs7->content = NULL;
            pkcs7->contentSz = 0;
        }
        ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hash, hashSz,
                    output, (word32)anySz, NULL, 0), 0);
        if (pkcs7 != NULL) {
            ExpectIntEQ(pkcs7->contentIsPkcs7Type, 0);
            ExpectIntEQ((int)pkcs7->contentSz, (int)contentSz);
            ExpectIntEQ(XMEMCMP(pkcs7->content, contentStr, contentSz), 0);
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* Reuse after a FAILED ANY verify: a malformed ANY (trailing bytes) is
     * rejected with ASN_PARSE_E, during parsing of which contentIsPkcs7Type
     * is set; the next verify on the same object must clear it. A following
     * CMS verify parses fresh and reports flag 0, pinning the per-verify
     * reset on the failure path. */
    if (octetOff >= 0) {
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        XMEMCPY(any, output, (word32)anySz);
        any[octetOff] = 0x30;
        any[octetOff + 1] = (byte)(contentSz - 4);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, any, (word32)anySz),
                    WC_NO_ERR_TRACE(ASN_PARSE_E));
        if (pkcs7 != NULL) {
            pkcs7->content = NULL;
            pkcs7->contentSz = 0;
        }
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, (word32)anySz), 0);
        if (pkcs7 != NULL) {
            ExpectIntEQ(pkcs7->contentIsPkcs7Type, 0);
            ExpectIntEQ((int)pkcs7->contentSz, (int)contentSz);
            ExpectIntEQ(XMEMCMP(pkcs7->content, contentStr, contentSz), 0);
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

#ifndef NO_PKCS7_STREAM
    /* Trailing data is also rejected when the message is fed one byte at a
     * time, exercising the streaming parse path. */
    if (octetOff >= 0) {
        word32 idx;
        int    ret = WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);
        XMEMCPY(any, output, (word32)anySz);
        any[octetOff] = 0x30;
        any[octetOff + 1] = (byte)(contentSz - 4);
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        for (idx = 0; idx < (word32)anySz && ret != 0; idx++) {
            ret = wc_PKCS7_VerifySignedData(pkcs7, any + idx, 1);
            if (ret < 0 && ret != WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E))
                break;
        }
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }
#endif /* !NO_PKCS7_STREAM */

    /* No-certificate bundle: verification returns PKCS7_SIGNEEDS_CHECK (the
     * caller verifies the signature itself), and the reported content is still
     * narrowed to the signed value. */
    if (octetOff >= 0) {
        byte nc[FOURK_BUF];
        int  ncSz = 0;
        int  o2 = -1;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);
        ExpectIntEQ(wc_PKCS7_SetNoCerts(pkcs7, 1), 0);
        if (pkcs7 != NULL) {
            pkcs7->content = (byte*)contentStr;
            pkcs7->contentSz = contentSz;
            pkcs7->privateKey = key;
            pkcs7->privateKeySz = keySz;
            pkcs7->encryptOID = RSAk;
            pkcs7->hashOID = SHA256h;
            pkcs7->rng = &rng;
        }
        ExpectIntGT(ncSz = wc_PKCS7_EncodeSignedData(pkcs7, nc, sizeof(nc)), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        for (i = 0; ncSz > 0 && i + 2 + (int)contentSz <= ncSz; i++) {
            if (nc[i] == 0x04 && nc[i + 1] == (byte)contentSz &&
                    XMEMCMP(nc + i + 2, contentStr, contentSz) == 0) {
                o2 = i;
                break;
            }
        }
        ExpectIntGE(o2, 0);
        if (o2 >= 0) {
            nc[o2] = 0x30;      /* retag to a spanning SEQUENCE */
            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
            ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, nc, (word32)ncSz),
                        WC_NO_ERR_TRACE(PKCS7_SIGNEEDS_CHECK));
            if (pkcs7 != NULL) {
                ExpectIntEQ((int)pkcs7->contentSz, (int)contentSz + 2);
                ExpectNotNull(pkcs7->content);
                if (pkcs7->content != NULL) {
                    ExpectIntEQ(pkcs7->content[0], 0x30);
                    ExpectIntEQ(XMEMCMP(pkcs7->content + 2, contentStr,
                                contentSz), 0);
                }
            }
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }
    }


    /* Negative (crafted vectors): the span check rejects a one-octet element
     * (no length octet) and the indefinite-length form, before any signature
     * or digest work. */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, (byte*)onebyteEContent,
                (word32)sizeof(onebyteEContent)), WC_NO_ERR_TRACE(ASN_PARSE_E));
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, (byte*)indefEContent,
                (word32)sizeof(indefEContent)), WC_NO_ERR_TRACE(ASN_PARSE_E));
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* Negative: a declared length past the content is rejected on both the
     * one-shot and precomputed-hash entry points. */
    if (octetOff >= 0) {
        byte   hash[WC_SHA256_DIGEST_SIZE];
        word32 hashSz = (word32)sizeof(hash);
        ExpectIntEQ(wc_Hash(WC_HASH_TYPE_SHA256, (const byte*)contentStr,
                    contentSz, hash, hashSz), 0);
        XMEMCPY(any, output, (word32)anySz);
        any[octetOff] = 0x30;
        any[octetOff + 1] = 0x7f;   /* length past the element's bytes */
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, any, (word32)anySz),
                    WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hash, hashSz,
                    any, (word32)anySz, NULL, 0), WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        /* Non-minimal long-form length (long form for a value that fits short
         * form) is rejected on both entry points. The element still spans the
         * whole content, so only the minimal-length rule can reject it. */
        XMEMCPY(any, output, (word32)anySz);
        any[octetOff] = 0x30;
        any[octetOff + 1] = 0x81;               /* long form, one length octet */
        any[octetOff + 2] = (byte)(contentSz - 1); /* 0x30 0x81 L + (len-1) value */
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, any, (word32)anySz),
                    WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hash, hashSz,
                    any, (word32)anySz, NULL, 0), WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* Negative: multi-octet long-form lengths rejected by GetLength_ex before
     * the span comparison. Each overwrites only the length octets, so the tag
     * stays a SEQUENCE and only the length rule can reject it:
     *   0x82 0x00 0x13  non-minimal two-octet length (value fits one octet)
     *   0x84 0x80 ...    four-octet length with the high bit set (out of range)
     *   0x85 ...         overlong length (more than four octets). */
    if (octetOff >= 0) {
        XMEMCPY(any, output, (word32)anySz);
        any[octetOff] = 0x30;
        any[octetOff + 1] = 0x82;
        any[octetOff + 2] = 0x00;
        any[octetOff + 3] = 0x13;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, any, (word32)anySz),
                    WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        XMEMCPY(any, output, (word32)anySz);
        any[octetOff] = 0x30;
        any[octetOff + 1] = 0x84;
        any[octetOff + 2] = 0x80;
        any[octetOff + 3] = 0x00;
        any[octetOff + 4] = 0x00;
        any[octetOff + 5] = 0x00;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, any, (word32)anySz),
                    WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        XMEMCPY(any, output, (word32)anySz);
        any[octetOff] = 0x30;
        any[octetOff + 1] = 0x85;
        any[octetOff + 2] = 0x00;
        any[octetOff + 3] = 0x00;
        any[octetOff + 4] = 0x00;
        any[octetOff + 5] = 0x00;
        any[octetOff + 6] = 0x13;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, any, (word32)anySz),
                    WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

#ifndef NO_PKCS7_STREAM
    /* Positive: a spanning element also verifies fed one byte at a time. */
    if (octetOff >= 0) {
        word32 idx;
        int    ret = WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);
        XMEMCPY(any, output, (word32)anySz);
        any[octetOff] = 0x30;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        for (idx = 0; idx < (word32)anySz && ret != 0; idx++) {
            ret = wc_PKCS7_VerifySignedData(pkcs7, any + idx, 1);
            if (ret < 0 && ret != WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E))
                break;
        }
        ExpectIntEQ(ret, 0);
        if (pkcs7 != NULL) {
            ExpectIntEQ((int)pkcs7->contentSz, (int)contentSz + 2);
            ExpectNotNull(pkcs7->content);
            if (pkcs7->content != NULL)
                ExpectIntEQ(XMEMCMP(pkcs7->content + 2, contentStr,
                            contentSz), 0);
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }
#endif /* !NO_PKCS7_STREAM */

    /* Positive: a long-form (>=128-byte) element length spans the content. */
    if (octetOff >= 0) {
        byte   lcont[200];
        int    lanySz = 0;
        int    loff = -1;
        int    j;
        for (j = 0; j < (int)sizeof(lcont); j++)
            lcont[j] = (byte)('A' + (j % 26));
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);
        if (pkcs7 != NULL) {
            pkcs7->content = lcont;
            pkcs7->contentSz = (word32)sizeof(lcont);
            pkcs7->privateKey = key;
            pkcs7->privateKeySz = keySz;
            pkcs7->encryptOID = RSAk;
            pkcs7->hashOID = SHA256h;
            pkcs7->rng = &rng;
        }
        ExpectIntGT(lanySz = wc_PKCS7_EncodeSignedData(pkcs7, output, outputSz),
                    0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
        /* eContent OCTET STRING is long-form (04 81 c8) for a 200-byte value */
        for (i = 0; lanySz > 0 && i + 3 + (int)sizeof(lcont) <= lanySz; i++) {
            if (output[i] == 0x04 && output[i + 1] == 0x81 &&
                    output[i + 2] == (byte)sizeof(lcont) &&
                    XMEMCMP(output + i + 3, lcont, sizeof(lcont)) == 0) {
                loff = i;
                break;
            }
        }
        ExpectIntGE(loff, 0);
        if (loff >= 0) {
            XMEMCPY(any, output, (word32)lanySz);
            any[loff] = 0x30;   /* OCTET STRING -> spanning SEQUENCE */
            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
            ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, any, (word32)lanySz),
                        0);
            if (pkcs7 != NULL) {
                ExpectIntEQ((int)pkcs7->contentSz, (int)sizeof(lcont) + 3);
                ExpectNotNull(pkcs7->content);
                if (pkcs7->content != NULL)
                    ExpectIntEQ(XMEMCMP(pkcs7->content + 3, lcont,
                                sizeof(lcont)), 0);
            }
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }
    }

    /* Positive: a two-length-octet (>=256-byte) element length spans the
     * content, exercising the 0x82 long-form length in the span check and in
     * the value-skip digest (a slip here would reject every large real token
     * while the short-length tests still pass). */
    if (octetOff >= 0) {
        byte   bcont[300];
        int    banySz = 0;
        int    boff = -1;
        int    j;
        for (j = 0; j < (int)sizeof(bcont); j++)
            bcont[j] = (byte)('A' + (j % 26));
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);
        if (pkcs7 != NULL) {
            pkcs7->content = bcont;
            pkcs7->contentSz = (word32)sizeof(bcont);
            pkcs7->privateKey = key;
            pkcs7->privateKeySz = keySz;
            pkcs7->encryptOID = RSAk;
            pkcs7->hashOID = SHA256h;
            pkcs7->rng = &rng;
        }
        ExpectIntGT(banySz = wc_PKCS7_EncodeSignedData(pkcs7, output, outputSz),
                    0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
        /* eContent OCTET STRING is two-length-octet form (04 82 01 2c) */
        for (i = 0; banySz > 0 && i + 4 + (int)sizeof(bcont) <= banySz; i++) {
            if (output[i] == 0x04 && output[i + 1] == 0x82 &&
                    output[i + 2] == (byte)(sizeof(bcont) >> 8) &&
                    output[i + 3] == (byte)(sizeof(bcont) & 0xff) &&
                    XMEMCMP(output + i + 4, bcont, sizeof(bcont)) == 0) {
                boff = i;
                break;
            }
        }
        ExpectIntGE(boff, 0);
        if (boff >= 0) {
            XMEMCPY(any, output, (word32)banySz);
            any[boff] = 0x30;   /* OCTET STRING -> spanning SEQUENCE */
            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
            ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, any, (word32)banySz),
                        0);
            if (pkcs7 != NULL) {
                ExpectIntEQ((int)pkcs7->contentSz, (int)sizeof(bcont) + 4);
                ExpectNotNull(pkcs7->content);
                if (pkcs7->content != NULL)
                    ExpectIntEQ(XMEMCMP(pkcs7->content + 4, bcont,
                                sizeof(bcont)), 0);
            }
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }
    }

    /* Accept side of the contentSz<2 boundary: a 2-byte element (30 00) passes
     * the span check and the digest of its empty value. No-cert bundle (no
     * signature needed); patch messageDigest to the SHA-256 of the empty
     * value, which the encoder leaves zero. */
    if (octetOff >= 0) {
        static const byte emptyHash[WC_SHA256_DIGEST_SIZE] = {
            0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,
            0x99,0x6f,0xb9,0x24,0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,
            0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55 };
        static const byte mdOid[] = {
            0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x09,0x04 };
        byte eb[FOURK_BUF];
        int  ebSz = 0, eoff = -1, moff = -1;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);
        ExpectIntEQ(wc_PKCS7_SetNoCerts(pkcs7, 1), 0);
        if (pkcs7 != NULL) {
            pkcs7->content = (byte*)contentStr;
            pkcs7->contentSz = 0;
            pkcs7->privateKey = key;
            pkcs7->privateKeySz = keySz;
            pkcs7->encryptOID = RSAk;
            pkcs7->hashOID = SHA256h;
            pkcs7->rng = &rng;
        }
        ExpectIntGT(ebSz = wc_PKCS7_EncodeSignedData(pkcs7, eb, sizeof(eb)), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
        /* eContent [0] wraps an empty OCTET STRING (a0 02 04 00) */
        for (i = 0; ebSz > 3 && i + 4 <= ebSz; i++) {
            if (eb[i] == 0xa0 && eb[i + 1] == 0x02 && eb[i + 2] == 0x04 &&
                    eb[i + 3] == 0x00) {
                eoff = i + 2;
                break;
            }
        }
        /* messageDigest value follows its OID, then 31 22 04 20 */
        for (i = 0; i + (int)sizeof(mdOid) + 4 + WC_SHA256_DIGEST_SIZE <= ebSz;
                i++) {
            if (XMEMCMP(eb + i, mdOid, sizeof(mdOid)) == 0) {
                moff = i + (int)sizeof(mdOid) + 4;
                break;
            }
        }
        ExpectIntGE(eoff, 0);
        ExpectIntGE(moff, 0);
        if (eoff >= 0 && moff >= 0) {
            eb[eoff] = 0x30;        /* 04 00 -> 30 00 */
            XMEMCPY(eb + moff, emptyHash, WC_SHA256_DIGEST_SIZE);
            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
            ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, eb, (word32)ebSz),
                        WC_NO_ERR_TRACE(PKCS7_SIGNEEDS_CHECK));
            if (pkcs7 != NULL) {
                ExpectIntEQ((int)pkcs7->contentSz, 2);
                ExpectNotNull(pkcs7->content);
                if (pkcs7->content != NULL)
                    ExpectIntEQ(pkcs7->content[0], 0x30);
            }
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }
    }

    /* No signed attributes: the span check is gated on the signed-attributes
     * path, so it never runs here. The identical malformed ANY element that the
     * signed-attributes path rejects with ASN_PARSE_E is accepted, and the
     * whole eContent region (trailing bytes included) is reported as content.
     * No certificates, so verification returns PKCS7_SIGNEEDS_CHECK without a
     * signature check; the signature covers the region as received, so the
     * shape is the signer's choice, not the verifier's guarantee. */
    if (octetOff >= 0) {
        byte na[FOURK_BUF];
        int  naSz = 0;
        int  o3 = -1;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, certSz), 0);
        ExpectIntEQ(wc_PKCS7_NoDefaultSignedAttribs(pkcs7), 0);
        ExpectIntEQ(wc_PKCS7_SetNoCerts(pkcs7, 1), 0);
        if (pkcs7 != NULL) {
            pkcs7->content = (byte*)contentStr;
            pkcs7->contentSz = contentSz;
            pkcs7->privateKey = key;
            pkcs7->privateKeySz = keySz;
            pkcs7->encryptOID = RSAk;
            pkcs7->hashOID = SHA256h;
            pkcs7->rng = &rng;
        }
        ExpectIntGT(naSz = wc_PKCS7_EncodeSignedData(pkcs7, na, sizeof(na)), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        for (i = 0; naSz > 0 && i + 2 + (int)contentSz <= naSz; i++) {
            if (na[i] == 0x04 && na[i + 1] == (byte)contentSz &&
                    XMEMCMP(na + i + 2, contentStr, contentSz) == 0) {
                o3 = i;
                break;
            }
        }
        ExpectIntGE(o3, 0);
        if (o3 >= 0) {
            na[o3] = 0x30;                      /* retag to a SEQUENCE */
            na[o3 + 1] = (byte)(contentSz - 4); /* shorten: 4 trailing bytes */
            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
            ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, na, (word32)naSz),
                        WC_NO_ERR_TRACE(PKCS7_SIGNEEDS_CHECK));
            if (pkcs7 != NULL) {
                ExpectIntEQ(pkcs7->contentIsPkcs7Type, 1);
                ExpectIntEQ((int)pkcs7->contentSz, (int)contentSz + 2);
                ExpectNotNull(pkcs7->content);
                if (pkcs7->content != NULL) {
                    ExpectIntEQ(pkcs7->content[0], 0x30);
                    ExpectIntEQ(pkcs7->content[1], (int)contentSz - 4);
                }
            }
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }
    }

    ForceZero(key, sizeof(key));
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}



/*
 * Test PKCS7 VerifySignedData with indefinite-length BER-encoded SignedData
 * containing mismatched nesting depth. Verifies bounds checking in the
 * end-of-content octet verification loop in streaming mode.
 */
int test_wc_PKCS7_VerifySignedData_IndefLenOOB(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_PKCS7_STREAM)
    PKCS7* pkcs7 = NULL;

    /* PKCS#7 SignedData with indefinite-length BER encoding where the
     * nesting depth exceeds the available end-of-content octets. */
    WOLFSSL_SMALL_STACK_STATIC byte der[] = {
        0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, 0xa0, 0x80, 0x30,
        0x80, 0x02, 0x01, 0x01, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05,
        0x00, 0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x80,
        0x24, 0x80, 0x04, 0x82, 0x03, 0xba, 0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x07, 0x03, 0xa0, 0x80, 0x30, 0x80, 0x02, 0x01, 0x00, 0x31, 0x81, 0xc0, 0x30, 0x81, 0xbd,
        0x02, 0x01, 0x00, 0x30, 0x26, 0x30, 0x12, 0x32, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x0c, 0x07, 0x45, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x02, 0x10, 0x00, 0xa1, 0xe4, 0x1e, 0x56,
        0xff, 0x4d, 0x65, 0xe1, 0x1b, 0x00, 0x3a, 0xc5, 0xc2, 0x6e, 0x6d, 0x30, 0x0d, 0x06, 0x09, 0x2a,
        0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x81, 0x80, 0x80, 0x06, 0xfd,
        0xe1, 0x4e, 0xa8, 0x69, 0x67, 0x1a, 0xee, 0x50, 0xe5, 0x51, 0xbb, 0x5d, 0xde, 0x51, 0xe7, 0x9b,
        0xef, 0xa5, 0x34, 0x5b, 0x74, 0x6a, 0xad, 0x8b, 0xf1, 0xd5, 0x99, 0x05, 0x3b, 0xb6, 0x78, 0xb6,
        0x51, 0x5b, 0x49, 0xa2, 0x0c, 0x8c, 0x79, 0x99, 0x77, 0x85, 0x0f, 0xa9, 0x91, 0x2a, 0x1a, 0xb5,
        0xdb, 0x9d, 0x7e, 0x16, 0x94, 0x8f, 0x56, 0x87, 0x69, 0xdd, 0x8f, 0x9d, 0x83, 0xf5, 0x05, 0xf2,
        0x58, 0x78, 0x80, 0x74, 0xd9, 0x17, 0x90, 0xcd, 0xcf, 0xcd, 0xac, 0x81, 0x71, 0x5d, 0x80, 0xbb,
        0x72, 0x33, 0x9d, 0x93, 0x00, 0xdb, 0x09, 0x04, 0xe2, 0x00, 0x8d, 0x2f, 0xad, 0x38, 0x6f, 0xfa,
        0x00, 0x7b, 0xee, 0x79, 0xee, 0xdf, 0x50, 0x4c, 0xfb, 0x98, 0xa9, 0x34, 0x54, 0x49, 0x0e, 0x4b,
        0xbe, 0x63, 0xb7, 0xa7, 0x77, 0xc2, 0x15, 0x35, 0x54, 0x0b, 0x33, 0x8d, 0xc7, 0x30, 0x80, 0x06,
        0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0x30, 0x14, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07, 0x04, 0x08, 0x0b, 0x1a, 0x1f, 0x4d, 0xbe, 0x2d, 0x9a, 0xf2,
        0xa0, 0x80, 0x04, 0x82, 0x02, 0xb0, 0x94, 0x92, 0x38, 0x98, 0x6a, 0x96, 0x52, 0x1f, 0x50, 0xd9,
        0xc5, 0x89, 0x10, 0x3d, 0xa4, 0xa8, 0xf0, 0xe7, 0x4b, 0xe8, 0x40, 0x7a, 0x3e, 0xdb, 0xf0, 0x91,
        0x31, 0x57, 0x1e, 0xae, 0x0f, 0x68, 0x24, 0x54, 0xfe, 0xe9, 0x34, 0xf4, 0xaf, 0x52, 0x07, 0xe6,
        0xaa, 0x7e, 0x38, 0x3c, 0xc3, 0x9a, 0x7a, 0x88, 0x25, 0xce, 0x10, 0x5d, 0xcf, 0x8e, 0x30, 0x22,
        0xde, 0xb1, 0x48, 0x18, 0xf3, 0x10, 0x1e, 0xf2, 0x78, 0x1e, 0x9e, 0xf7, 0x92, 0x4d, 0xec, 0xd0,
        0xdd, 0x3e, 0x2e, 0x34, 0x65, 0x5c, 0xc4, 0x2f, 0x0b, 0xfc, 0xc5, 0x30, 0xc8, 0x36, 0xe3, 0x52,
        0x11, 0xd8, 0xfa, 0x89, 0x27, 0x02, 0xce, 0x28, 0x68, 0x1e, 0x73, 0x5c, 0xc7, 0xc2, 0x92, 0x9e,
        0xa2, 0xa5, 0xe9, 0x73, 0xb5, 0xe7, 0x13, 0xe3, 0x77, 0x11, 0xfa, 0x05, 0xf0, 0xa1, 0x69, 0x1f,
        0x7d, 0x3d, 0xad, 0x30, 0xe4, 0xef, 0x59, 0xa1, 0xfa, 0xc6, 0xb0, 0xff, 0x14, 0x47, 0x8f, 0xab,
        0xcf, 0x9d, 0x7c, 0xe8, 0x58, 0xed, 0xa3, 0xdb, 0x14, 0xea, 0xda, 0x7c, 0xcc, 0x18, 0x11, 0xcd,
        0x0b, 0xff, 0xb7, 0x36, 0x88, 0xa9, 0x2f, 0xc0, 0x02, 0xb3, 0xe8, 0x5f, 0xa2, 0xe9, 0xbd, 0x3b,
        0x6e, 0xb5, 0x14, 0x7d, 0xea, 0x53, 0x2b, 0x84, 0xce, 0x6a, 0x81, 0x4d, 0x96, 0xb4, 0x05, 0x82,
        0xd7, 0xef, 0x1a, 0x54, 0xf2, 0x12, 0xef, 0x4d, 0x7d, 0x1f, 0x1a, 0xec, 0xd4, 0x36, 0x34, 0x3e,
        0xa0, 0x2e, 0x1d, 0x23, 0xa3, 0x37, 0x7f, 0x83, 0xe1, 0x60, 0x77, 0xb5, 0x31, 0x0d, 0xeb, 0x47,
        0xdc, 0x2a, 0x3d, 0xf2, 0x7b, 0x30, 0x47, 0xfd, 0x6a, 0x81, 0x20, 0x9a, 0x0b, 0x2c, 0x3b, 0x9a,
        0x0e, 0x5e, 0xee, 0x33, 0xde, 0x80, 0x35, 0x9d, 0xd3, 0xc0, 0x6e, 0xe0, 0x3a, 0x02, 0x9c, 0x01,
        0x05, 0xeb, 0x25, 0x29, 0x68, 0xdd, 0x4b, 0x49, 0xc8, 0x58, 0xab, 0x13, 0x51, 0x1d, 0xf3, 0x95,
        0xe0, 0xc8, 0x88, 0x59, 0x6a, 0xa6, 0x5d, 0xb2, 0x18, 0xe4, 0xfd, 0x95, 0x8e, 0x20, 0x34, 0xd7,
        0x06, 0x82, 0x3b, 0x1e, 0xfb, 0xcb, 0xaf, 0x53, 0x37, 0xbf, 0x82, 0xe6, 0xab, 0xf6, 0x38, 0xe0,
        0x9b, 0x66, 0xd4, 0x65, 0xc8, 0x45, 0x3d, 0xb7, 0xb6, 0x17, 0x2b, 0xed, 0x4f, 0xe7, 0xe4, 0x45,
        0x0d, 0xa2, 0xc7, 0x17, 0x2a, 0x6d, 0xc5, 0x8a, 0x3d, 0xc6, 0x38, 0xa0, 0x0c, 0xa9, 0x2e, 0xdc,
        0xd8, 0x9d, 0x1f, 0x9b, 0x03, 0xc8, 0x51, 0x3f, 0xa6, 0x66, 0x5b, 0x76, 0x32, 0xa5, 0x65, 0x17,
        0xaf, 0xfb, 0x34, 0x53, 0x77, 0x0b, 0x67, 0x2b, 0x7c, 0x77, 0x53, 0x93, 0xac, 0xeb, 0x0b, 0xf1,
        0xf5, 0x40, 0x1f, 0x40, 0x2f, 0x7b, 0x01, 0x53, 0x95, 0x1f, 0xca, 0xfd, 0x98, 0x18, 0xbd, 0xa6,
        0xf0, 0x13, 0x1c, 0x6d, 0x8d, 0x67, 0x83, 0xbc, 0x13, 0x86, 0xdd, 0xb4, 0xe2, 0x6a, 0xd6, 0x9e,
        0x79, 0x50, 0xde, 0xa0, 0x03, 0x7e, 0xe6, 0x7f, 0xe6, 0xc9, 0x8c, 0x03, 0x1c, 0x5b, 0xc1, 0x3e,
        0xe6, 0x8c, 0x2e, 0x09, 0xbd, 0x43, 0xdd, 0x66, 0xde, 0xcf, 0xc4, 0xcd, 0xe4, 0xa0, 0x37, 0xa8,
        0x3a, 0x8d, 0x63, 0x0c, 0x13, 0x0e, 0xd7, 0x03, 0x8d, 0xa1, 0x59, 0x81, 0xe5, 0x5d, 0x73, 0xb3,
        0xe6, 0x8f, 0x06, 0x2a, 0x3f, 0x1d, 0xd7, 0x0b, 0xc4, 0x21, 0xcc, 0x6f, 0x0e, 0x43, 0x34, 0xc0,
        0x9f, 0x8d, 0x70, 0x64, 0x24, 0x5e, 0xcf, 0x14, 0x98, 0x22, 0xa4, 0xf4, 0x2e, 0x8b, 0x95, 0x6c,
        0xf7, 0x68, 0xee, 0x60, 0xee, 0xba, 0x8a, 0x0c, 0x60, 0x18, 0x2b, 0x5c, 0x6f, 0x77, 0x48, 0x95,
        0xb2, 0xb5, 0xcb, 0xb0, 0xf7, 0xd3, 0x5b, 0xc8, 0xea, 0x52, 0x09, 0x30, 0x61, 0x1c, 0x6e, 0xbb,
        0x57, 0xa1, 0x48, 0x52, 0x3d, 0xd6, 0x67, 0xa3, 0x6d, 0x1b, 0x92, 0x31, 0xea, 0x56, 0xfb, 0x24,
        0x5e, 0x99, 0x92, 0xff, 0x3e, 0x22, 0xba, 0x06, 0x56, 0x1e, 0xed, 0x98, 0xb0, 0x4a, 0x52, 0x49,
        0x61, 0xf9, 0x48, 0x7d, 0xb4, 0xb6, 0xb3, 0xb5, 0xed, 0x01, 0x27, 0xc0, 0xcc, 0xde, 0x06, 0x19,
        0x6b, 0x3b, 0x0b, 0xf6, 0x2a, 0x18, 0xe9, 0xdc, 0x52, 0xa6, 0xb6, 0xd4, 0xbe, 0x52, 0x95, 0x05,
        0x2e, 0x88, 0x0e, 0x88, 0x11, 0x6e, 0x52, 0x86, 0x63, 0x38, 0x0c, 0xcc, 0x19, 0x2d, 0x88, 0x0b,
        0xd1, 0x05, 0x4b, 0xe3, 0xfe, 0x3b, 0xf1, 0xc6, 0x82, 0x22, 0x7f, 0x4a, 0xe2, 0x30, 0x84, 0x06,
        0x00, 0x37, 0x0a, 0x6f, 0xa0, 0x2b, 0xe1, 0xf0, 0x21, 0xdc, 0x97, 0x31, 0xda, 0x8a, 0x6c, 0xab,
        0xfd, 0x60, 0xcd, 0x1b, 0xdb, 0x81, 0x18, 0x3d, 0x63, 0x43, 0x77, 0xe5, 0x52, 0x92, 0x8e, 0xcf,
        0x8b, 0xf2, 0x1d, 0x02, 0x90, 0x85, 0xbf, 0x83, 0xbd, 0x07, 0xb4, 0x0f, 0x27, 0x1c, 0x72, 0x04,
        0xb8, 0x14, 0x7e, 0x06, 0x6d, 0xab, 0x44, 0xd7, 0x1c, 0x2c, 0x47, 0x53, 0x09, 0xd5, 0x64, 0x92,
        0xb8, 0xac, 0xd1, 0x78, 0xe2, 0xbb, 0xc9, 0x59, 0xc8, 0xc9, 0x0a, 0x93, 0x31, 0xd2, 0x1e, 0xc0,
        0xe6, 0x31, 0xb8, 0x5a, 0xfa, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x80, 0x30, 0x82, 0x03, 0x4d, 0x30, 0x82, 0x02, 0x35,
        0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x0a, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
        0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00, 0x30, 0x6a, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55,
        0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0c,
        0x07, 0x4d, 0x6f, 0x6e, 0x74, 0x61, 0x6e, 0x61, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04,
        0x07, 0x0c, 0x07, 0x42, 0x6f, 0x7a, 0x65, 0x6d, 0x61, 0x6e, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03,
        0x55, 0x04, 0x0a, 0x0c, 0x0c, 0x77, 0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x5f, 0x53, 0x43, 0x45,
        0x50, 0x31, 0x20, 0x30, 0x1e, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x17, 0x43, 0x65, 0x72, 0x74,
        0x69, 0x66, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x20, 0x41, 0x75, 0x74, 0x68, 0x6f, 0x72,
        0x69, 0x74, 0x79, 0x30, 0x1e, 0x17, 0x0d, 0x31, 0x38, 0x30, 0x32, 0x30, 0x35, 0x32, 0x32, 0x34,
        0x30, 0x30, 0x37, 0x5a, 0x17, 0x0d, 0x32, 0x32, 0x30, 0x32, 0x30, 0x35, 0x32, 0x32, 0x34, 0x30,
        0x30, 0x37, 0x5a, 0x30, 0x6a, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02,
        0x55, 0x53, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0c, 0x07, 0x4d, 0x6f, 0x6e,
        0x74, 0x61, 0x6e, 0x61, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0c, 0x07, 0x42,
        0x6f, 0x7a, 0x65, 0x6d, 0x61, 0x6e, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c,
        0x0c, 0x77, 0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x5f, 0x53, 0x43, 0x45, 0x50, 0x31, 0x20, 0x30,
        0x1e, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x17, 0x43, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69, 0x63,
        0x61, 0x74, 0x69, 0x6f, 0x6e, 0x20, 0x41, 0x75, 0x74, 0x68, 0x6f, 0x72, 0x69, 0x74, 0x79, 0x30,
        0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
        0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00,
        0xc9, 0x94, 0x88, 0x48, 0x59, 0xe8, 0x0f, 0x34, 0x83, 0xf0, 0xf2, 0x42, 0x2c, 0x58, 0x6c, 0xb9,
        0xa1, 0x60, 0xed, 0xa9, 0xcd, 0x5e, 0xb9, 0x33, 0x74, 0x2a, 0x94, 0x30, 0xa2, 0x18, 0x82, 0x90,
        0xa3, 0xf5, 0x64, 0x40, 0xee, 0x6d, 0x64, 0xbc, 0x15, 0x18, 0x65, 0x48, 0xfe, 0xe4, 0x19, 0xa7,
        0xd4, 0x5d, 0x67, 0x2f, 0xf5, 0x5b, 0x75, 0x65, 0xda, 0x30, 0x01, 0x33, 0x79, 0x80, 0xd8, 0x84,
        0xc9, 0xa3, 0x49, 0xf4, 0xab, 0x1b, 0x54, 0xa1, 0x87, 0x38, 0x0a, 0x5f, 0xd5, 0x7c, 0xd5, 0x73,
        0xe3, 0xaa, 0x43, 0xe9, 0x1c, 0x32, 0x52, 0xdd, 0x05, 0x5f, 0x75, 0xf8, 0x61, 0x15, 0x6d, 0xc7,
        0x19, 0xb3, 0x52, 0xb3, 0xa3, 0xba, 0x6c, 0x5c, 0xfe, 0xd2, 0xb9, 0x72, 0x71, 0xc5, 0xac, 0xd2,
        0x9e, 0x47, 0x37, 0x2c, 0x84, 0xf8, 0x17, 0x55, 0xb3, 0x35, 0x55, 0x5a, 0x35, 0xcb, 0x92, 0x35,
        0xee, 0xca, 0xca, 0xb2, 0xf1, 0xc9, 0x0a, 0xee, 0xc9, 0xfe, 0xec, 0x48, 0x02, 0x57, 0x24, 0xbe,
        0x99, 0xe1, 0x80, 0x60, 0x68, 0xf1, 0x92, 0xc3, 0x51, 0x2e, 0x33, 0x7f, 0xd0, 0x54, 0x8f, 0x19,
        0x6f, 0x24, 0xd7, 0xb4, 0xce, 0xd8, 0xa8, 0xec, 0xe3, 0xf1, 0xb3, 0x8e, 0x35, 0xcf, 0x97, 0x0d,
        0x29, 0x26, 0xdf, 0x6e, 0xc3, 0x33, 0x4f, 0x55, 0x52, 0x73, 0x65, 0x94, 0xf4, 0x88, 0xca, 0xa6,
        0xd7, 0x04, 0xc0, 0xf2, 0xad, 0x8e, 0x73, 0x27, 0xc6, 0xce, 0xb1, 0x72, 0x83, 0xfa, 0x4a, 0x92,
        0x4c, 0x8a, 0x58, 0x4c, 0xf6, 0xf8, 0xd2, 0xcb, 0x12, 0xda, 0xad, 0x73, 0x40, 0x50, 0xef, 0x07,
        0x59, 0x5d, 0x46, 0x39, 0xea, 0x40, 0x9d, 0x10, 0xed, 0x00, 0x09, 0xd0, 0x01, 0x02, 0x39, 0xc5,
        0x73, 0xf3, 0x34, 0xf9, 0x6b, 0x42, 0x5d, 0x00, 0x54, 0xc7, 0x53, 0x0f, 0x80, 0xfa, 0x2b, 0x27,
        0x02, 0x03, 0x01, 0x00, 0x01, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x01, 0x05, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x3e, 0x83, 0xab, 0x3d, 0x75, 0xe1, 0xcd,
        0x50, 0x02, 0x49, 0xf2, 0x71, 0x7c, 0xfe, 0x66, 0x92, 0x10, 0xdb, 0x02, 0xd1, 0x8b, 0xd6, 0xa8,
        0xd2, 0x16, 0xfb, 0xa3, 0xdd, 0xc6, 0x74, 0xf8, 0x70, 0x48, 0xd9, 0x57, 0x9e, 0x81, 0x2a, 0x0c,
        0x2c, 0x56, 0xfd, 0x61, 0x96, 0xd0, 0x05, 0x84, 0xd0, 0xeb, 0x47, 0xe6, 0xcd, 0x70, 0xba, 0xab,
        0x1a, 0x37, 0xba, 0xed, 0x6a, 0x0a, 0xa0, 0x07, 0xb6, 0x57, 0xfd, 0xe3, 0xd5, 0x58, 0x4c, 0x2c,
        0xac, 0xa6, 0x1b, 0x2e, 0x32, 0xd9, 0x31, 0x45, 0x3c, 0x17, 0xa7, 0x6c, 0xda, 0xe3, 0xb6, 0xc1,
        0x8d, 0xd7, 0xc5, 0xda, 0x24, 0xbb, 0x49, 0x35, 0x60, 0xf2, 0x01, 0x8f, 0x95, 0xa7, 0xea, 0x2d,
        0xdc, 0x3f, 0x69, 0xe5, 0x36, 0x03, 0x2f, 0x7a, 0xdd, 0xeb, 0x82, 0x59, 0xdf, 0x9a, 0xd8, 0x21,
        0x38, 0x14, 0x56, 0x07, 0xa2, 0x45, 0x76, 0x11, 0xa0, 0x84, 0xdc, 0x2f, 0xee, 0x95, 0x35, 0x82,
        0x1b, 0xfa, 0xc4, 0xbc, 0xc4, 0x50, 0xa6, 0x0e, 0x4d, 0x1a, 0x5b, 0xd4, 0x71, 0xb3, 0x66, 0x9b,
        0x4e, 0x70, 0x90, 0x18, 0xa7, 0x21, 0xa6, 0x57, 0xfe, 0x88, 0x69, 0x05, 0x6c, 0x23, 0x30, 0x35,
        0x0f, 0xb9, 0x0f, 0x07, 0xe1, 0x78, 0xc3, 0xa3, 0x67, 0x80, 0x83, 0xb8, 0x3a, 0x74, 0x80, 0x1b,
        0xee, 0xc5, 0x2d, 0xa5, 0x79, 0xa8, 0xb3, 0x58, 0x03, 0x2a, 0x19, 0x42, 0x15, 0x0a, 0x97, 0x82,
        0xf8, 0x22, 0xb0, 0x89, 0xc3, 0x58, 0x8a, 0xa1, 0xc8, 0x16, 0x2d, 0x8e, 0x4d, 0x7f, 0xa4, 0x70,
        0xb7, 0x5b, 0x40, 0x8b, 0x81, 0xc1, 0x5a, 0x81, 0x56, 0xf8, 0x0e, 0x2c, 0x4c, 0x50, 0xc6, 0x5d,
        0x93, 0x6c, 0x7a, 0xde, 0x21, 0x31, 0xf6, 0x14, 0x4e, 0x44, 0xb5, 0xdc, 0xaf, 0x66, 0xb1, 0xab,
        0x1c, 0x3b, 0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    word32 derSz = (word32)sizeof(der);

    /* Should return a parse error for malformed input */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntNE(wc_PKCS7_VerifySignedData(pkcs7, der, derSz), 0);
    wc_PKCS7_Free(pkcs7);

#endif /* HAVE_PKCS7 && !NO_PKCS7_STREAM */
    return EXPECT_RESULT();
}

/*
 * SignedData bundle truncated at the eContent [0] EXPLICIT tag in
 * encapContentInfo. Verifies that the parser rejects the malformed
 * input rather than dereferencing past the end of the buffer.
 */
int test_wc_PKCS7_VerifySignedData_TruncEContentTag(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    PKCS7* pkcs7 = NULL;

    WOLFSSL_SMALL_STACK_STATIC byte der[] = {
        /* outer ContentInfo SEQUENCE (75 bytes content) */
        0x30, 0x4B,
        /* contentType OID 1.2.840.113549.1.7.2 (signedData) */
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
        /* [0] EXPLICIT (62 bytes content) */
        0xA0, 0x3E,
        /* SignedData SEQUENCE (60 bytes content) */
        0x30, 0x3C,
        /* version INTEGER 1 */
        0x02, 0x01, 0x01,
        /* digestAlgorithms SET (empty - degenerate) */
        0x31, 0x00,
        /* encapContentInfo SEQUENCE (53 bytes content) */
        0x30, 0x35,
        /* eContentType OID with 50 bytes of arbitrary payload */
        0x06, 0x32,
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        /* eContent [0] EXPLICIT - buffer ends here, no length, no content */
        0xA0
    };
    word32 derSz = (word32)sizeof(der);

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntNE(wc_PKCS7_VerifySignedData(pkcs7, der, derSz), 0);
    wc_PKCS7_Free(pkcs7);

#ifndef NO_PKCS7_STREAM
    EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(der, derSz,
            1, PKCS7_SWEEP_ANY_ERR, 0));
#endif

#endif /* HAVE_PKCS7 */
    return EXPECT_RESULT();
}

/*
 * SignedData bundle truncated at the certificates [0] IMPLICIT tag.
 * Verifies that the parser rejects the malformed input rather than
 * dereferencing past the end of the buffer. Runs in both streaming and
 * NO_PKCS7_STREAM builds: the streaming parser's stage 3 early-exit check
 * used to accept any bundle whose remaining footer was < 6 bytes as a
 * successful degenerate end, silently accepting this truncated input.
 */
int test_wc_PKCS7_VerifySignedData_TruncCertSetTag(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    PKCS7* pkcs7 = NULL;

    WOLFSSL_SMALL_STACK_STATIC byte der[] = {
        /* outer ContentInfo SEQUENCE (78 bytes content) */
        0x30, 0x4E,
        /* contentType OID signedData */
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
        /* [0] EXPLICIT (65 bytes content) */
        0xA0, 0x41,
        /* SignedData SEQUENCE (63 bytes content) */
        0x30, 0x3F,
        /* version INTEGER 1 */
        0x02, 0x01, 0x01,
        /* digestAlgorithms SET (empty) */
        0x31, 0x00,
        /* encapContentInfo SEQUENCE (55 bytes content) */
        0x30, 0x37,
        /* eContentType OID 1.2.840.113549.1.7.1 (data) */
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
        /* eContent [0] EXPLICIT (42 bytes content) */
        0xA0, 0x2A,
        /* OCTET STRING (40 bytes content) */
        0x04, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        /* certificates [0] IMPLICIT - buffer ends here, no length */
        0xA0
    };
    word32 derSz = (word32)sizeof(der);

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntNE(wc_PKCS7_VerifySignedData(pkcs7, der, derSz), 0);
    wc_PKCS7_Free(pkcs7);

#ifndef NO_PKCS7_STREAM
    EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(der, derSz,
            1, PKCS7_SWEEP_ANY_ERR, 0));
#endif

#endif /* HAVE_PKCS7 */
    return EXPECT_RESULT();
}

/* Complete counterpart of the Trunc* tests: content, then an empty signerInfos
 * SET. It must fail with PKCS7_NO_SIGNER_E. */
int test_wc_PKCS7_VerifySignedData_DegenerateMinimal(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    PKCS7* pkcs7 = NULL;

    WOLFSSL_SMALL_STACK_STATIC byte der[] = {
        /* outer ContentInfo SEQUENCE (99 bytes content) */
        0x30, 0x63,
        /* contentType OID signedData */
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
        /* [0] EXPLICIT (86 bytes content) */
        0xA0, 0x56,
        /* SignedData SEQUENCE (84 bytes content) */
        0x30, 0x54,
        /* version INTEGER 1 */
        0x02, 0x01, 0x01,
        /* digestAlgorithms SET (empty - degenerate) */
        0x31, 0x00,
        /* encapContentInfo SEQUENCE (75 bytes content) */
        0x30, 0x4B,
        /* eContentType OID 1.2.840.113549.1.7.1 (data) */
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
        /* eContent [0] EXPLICIT (62 bytes content) */
        0xA0, 0x3E,
        /* OCTET STRING (60 bytes content) */
        0x04, 0x3C,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3A, 0x3B,
        /* signerInfos SET (empty - degenerate end) */
        0x31, 0x00
    };
    word32 derSz = (word32)sizeof(der);

    WOLFSSL_SMALL_STACK_STATIC byte derAppended[] = {
        /* outer ContentInfo SEQUENCE (97 bytes content) */
        0x30, 0x61,
        /* contentType OID signedData */
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
        /* [0] EXPLICIT (84 bytes content) */
        0xA0, 0x54,
        /* SignedData SEQUENCE (82 bytes content) */
        0x30, 0x52,
        /* version INTEGER 1 */
        0x02, 0x01, 0x01,
        /* digestAlgorithms SET (empty - degenerate) */
        0x31, 0x00,
        /* encapContentInfo SEQUENCE (75 bytes content) */
        0x30, 0x4B,
        /* eContentType OID 1.2.840.113549.1.7.1 (data) */
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
        /* eContent [0] EXPLICIT (62 bytes content) */
        0xA0, 0x3E,
        /* OCTET STRING (60 bytes content) */
        0x04, 0x3C,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3A, 0x3B,
        /* signerInfos SET appended */
        0x31, 0x00
    };
    word32 derAppendedSz = (word32)sizeof(derAppended);

    /* single-shot call */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, derSz),
            WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E));
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* Reject malformed bundle */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
#ifndef NO_PKCS7_STREAM
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, derAppended, derAppendedSz),
            WC_NO_ERR_TRACE(BUFFER_E));
#else
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, derAppended, derAppendedSz),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
#endif
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#ifndef NO_PKCS7_STREAM
    /* same bundle fed at every chunk size, including one byte at a time:
     * chunk boundaries that land mid-octet-string used to leave the
     * stream's totalRd tracking out of sync, capping stage 4's expected
     * read to less than the signerInfos SET tag/length needs and
     * stalling on WC_PKCS7_WANT_READ_E forever. */
    EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(der, derSz,
            1, WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E), 0));

    /* the appended signerInfos SET is rejected at every chunk size too */
    EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(derAppended,
            derAppendedSz, 1, PKCS7_SWEEP_ANY_ERR, 0));
#endif /* !NO_PKCS7_STREAM */

#endif /* HAVE_PKCS7 */
    return EXPECT_RESULT();
}

#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA)
/* Modify tag with a two-byte length. */
static word32 test_pkcs7_hdr82(byte* out, byte tag, word32 len);

static word32 test_pkcs7_build_detached_bundle(byte* out, const byte* siSet,
        word32 siSetSz)
{
    static const byte sdOid[] = {
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02
    };
    static const byte sdHead[] = { 0x02, 0x01, 0x01, 0x31, 0x00 };
    static const byte eci[] = {
        0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
        0x07, 0x01
    };
    word32 certSz  = (word32)sizeof(client_cert_der_2048);
    word32 innerSz = (word32)sizeof(sdHead) + (word32)sizeof(eci) +
                     4 + certSz + siSetSz;
    word32 derSz = 4 + (word32)sizeof(sdOid) + 4 + 4 + innerSz;
    word32 idx   = 0;

    idx += test_pkcs7_hdr82(out + idx, 0x30, derSz - 4);
    XMEMCPY(out + idx, sdOid, sizeof(sdOid));
    idx += (word32)sizeof(sdOid);
    idx += test_pkcs7_hdr82(out + idx, 0xA0, 4 + innerSz);
    idx += test_pkcs7_hdr82(out + idx, 0x30, innerSz);
    XMEMCPY(out + idx, sdHead, sizeof(sdHead));
    idx += (word32)sizeof(sdHead);
    XMEMCPY(out + idx, eci, sizeof(eci));
    idx += (word32)sizeof(eci);
    idx += test_pkcs7_hdr82(out + idx, 0xA0, certSz);
    XMEMCPY(out + idx, client_cert_der_2048, certSz);
    idx += certSz;
    XMEMCPY(out + idx, siSet, siSetSz);
    idx += siSetSz;
    return idx;
}
#endif

#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA)
/* Adds to the two-byte length of a header from test_pkcs7_hdr82(). */
static void test_pkcs7_hdr82_add(byte* hdr, word32 add)
{
    word32 len = (((word32)hdr[2] << 8) | hdr[3]) + add;

    hdr[2] = (byte)(len >> 8);
    hdr[3] = (byte)len;
}
#endif

/* Testing of some edge cases with eContent. */
int test_wc_PKCS7_VerifySignedData_DetachedEdgeCase(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA)
    /* caller-supplied detached content and a stand-in content hash */
    static const byte content[] = { 0x01, 0x02, 0x03, 0x04 };
    byte   hash[WC_MAX_DIGEST_SIZE];
    static const byte emptySet[]   = { 0x31, 0x00 };
    static const byte indefEmpty[] = { 0x31, 0x80, 0x00, 0x00 };
    static const byte indefFull[]  = { 0x31, 0x80, 0x30, 0x03, 0x02, 0x01,
                                       0x01, 0x00, 0x00 };
    /* only the first of the two end of contents octets is zero */
    static const byte indefHalf[]  = { 0x31, 0x80, 0x00, 0x01 };
    static const byte crlIndefEmpty[] = {
        0xA1, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x31, 0x80, 0x00, 0x00
    };
    static const byte crlIndefFull[] = {
        0xA1, 0x28,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x31, 0x80, 0x30, 0x03, 0x02, 0x01, 0x01, 0x00, 0x00
    };
    byte*  der = NULL;
    word32 derSz;
    PKCS7* pkcs7 = NULL;
    int    i;
    struct {
        const byte* set;
        word32      setSz;
        int         noContentRet;
        int         contentRet;
    } cases[] = {
        { crlIndefEmpty, (word32)sizeof(crlIndefEmpty),
            0, WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E) },
        { crlIndefFull,  (word32)sizeof(crlIndefFull),
            WC_NO_ERR_TRACE(BER_INDEF_E), WC_NO_ERR_TRACE(BER_INDEF_E) },
        { emptySet,   (word32)sizeof(emptySet),
            0, WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E) },
        { indefEmpty, (word32)sizeof(indefEmpty),
            0, WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E) },
        /* message ends before both, then before the last, of the signerInfos
         * end of contents octets */
        { indefEmpty, (word32)sizeof(indefEmpty) - 2,
            WC_NO_ERR_TRACE(BER_INDEF_E), WC_NO_ERR_TRACE(BER_INDEF_E) },
        { indefEmpty, (word32)sizeof(indefEmpty) - 1,
            WC_NO_ERR_TRACE(BER_INDEF_E), WC_NO_ERR_TRACE(BER_INDEF_E) },
        { indefFull,  (word32)sizeof(indefFull),
            WC_NO_ERR_TRACE(BER_INDEF_E), WC_NO_ERR_TRACE(BER_INDEF_E) },
        { indefHalf,  (word32)sizeof(indefHalf),
            WC_NO_ERR_TRACE(BER_INDEF_E), WC_NO_ERR_TRACE(BER_INDEF_E) },
    };

    XMEMSET(hash, 0, sizeof(hash));
    ExpectNotNull(der = (byte*)XMALLOC(sizeof(client_cert_der_2048) + 128,
        HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER));

    for (i = 0; der != NULL &&
            i < (int)(sizeof(cases) / sizeof(cases[0])); i++) {
        derSz = test_pkcs7_build_detached_bundle(der, cases[i].set,
                cases[i].setSz);
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, derSz),
                cases[i].noContentRet);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

    #ifndef NO_PKCS7_STREAM
        /* same result however the input is split up */
        EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(der, derSz,
                1, cases[i].noContentRet, 0));
    #endif

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        if (pkcs7 != NULL) {
            pkcs7->content   = (byte*)content;
            pkcs7->contentSz = (word32)sizeof(content);
        }
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, derSz),
                cases[i].contentRet);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        /* Caller supplies a content hash instead (the _ex detached path). */
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hash,
                    (word32)sizeof(hash), der, derSz, NULL, 0),
                cases[i].contentRet);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* Caller content of size 0 must be a NULL pointer. */
    if (der != NULL) {
        derSz = test_pkcs7_build_detached_bundle(der, emptySet,
                (word32)sizeof(emptySet));
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        if (pkcs7 != NULL) {
            pkcs7->content   = (byte*)content;
            pkcs7->contentSz = 0;
        }
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, derSz),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        if (pkcs7 != NULL) {
            pkcs7->content = NULL;
        }
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, derSz), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* Zero octets following the message must not be taken as the end of
     * contents octets of a signerInfos that the message cuts short. */
    if (der != NULL) {
        derSz = test_pkcs7_build_detached_bundle(der, indefEmpty,
                (word32)sizeof(indefEmpty) - 2);
        der[derSz]     = 0x00;
        der[derSz + 1] = 0x00;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, derSz + 2),
                WC_NO_ERR_TRACE(BER_INDEF_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    #ifndef NO_PKCS7_STREAM
        EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(der,
                derSz + 2, 1, WC_NO_ERR_TRACE(BER_INDEF_E), 0));
    #endif
    }

    /* The signerInfos end of contents octets must be inside of the SignedData
     * and the [0] around it, not only inside of the ContentInfo. */
    for (i = 0; der != NULL && i < 2; i++) {
        derSz = test_pkcs7_build_detached_bundle(der, indefEmpty,
                (word32)sizeof(indefEmpty) - 2);
        der[derSz]     = 0x00;
        der[derSz + 1] = 0x00;
        /* ContentInfo takes in the two octets, then the [0] as well */
        test_pkcs7_hdr82_add(der, 2);
        if (i == 1) {
            test_pkcs7_hdr82_add(der + 15, 2);
        }
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, derSz + 2),
                WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    #ifndef NO_PKCS7_STREAM
        EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(der,
                derSz + 2, 1, WC_NO_ERR_TRACE(ASN_PARSE_E), 0));
    #endif
    }

    /* Definite-length ContentInfo around an indefinite-length [0]. */
    {
        /* SignedData ends at the indefinite-length signerInfos header, the
         * end of contents octets after it are those of the [0] */
        static const byte sdCut[] = {
            0x30, 0x25,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
            0xA0, 0x80,
            0x30, 0x14,
            0x02, 0x01, 0x01,
            0x31, 0x00,
            0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
            0x07, 0x01,
            0x31, 0x80,
            0x00, 0x00
        };
        /* SignedData holds the signerInfos end of contents octets */
        static const byte sdFull[] = {
            0x30, 0x27,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
            0xA0, 0x80,
            0x30, 0x16,
            0x02, 0x01, 0x01,
            0x31, 0x00,
            0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
            0x07, 0x01,
            0x31, 0x80, 0x00, 0x00,
            0x00, 0x00
        };
        /* ContentInfo ends before the end of contents octets of the [0] */
        static const byte wrapCut[] = {
            0x30, 0x0D,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
            0xA0, 0x80
        };
        /* [0] without a SignedData in it */
        static const byte wrapEmpty[] = {
            0x30, 0x0D,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
            0xA0, 0x00
        };
        /* Definite-length ContentInfo and SignedData wrap an indefinite-length
         * [0], and the signerInfos SET is an empty definite-length SET. The
         * [0] end of contents octets are still required and must be zero, even
         * though the outer encoding is definite (indefLen is not set). */
        static const byte defEmpty[] = {
            0x30, 0x25,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
            0xA0, 0x80,
            0x30, 0x14,
            0x02, 0x01, 0x01,
            0x31, 0x00,
            0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
            0x07, 0x01,
            0x31, 0x00,
            0x00, 0x00
        };
        static const byte defEmptyBad[] = {
            0x30, 0x25,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
            0xA0, 0x80,
            0x30, 0x14,
            0x02, 0x01, 0x01,
            0x31, 0x00,
            0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
            0x07, 0x01,
            0x31, 0x00,
            0x00, 0x01
        };
        struct {
            const byte* msg;
            word32      msgSz;
            int         ret;
        } wrapCases[] = {
            { sdCut,     (word32)sizeof(sdCut),
                WC_NO_ERR_TRACE(BER_INDEF_E) },
            { sdFull,    (word32)sizeof(sdFull),     0 },
            { wrapCut,   (word32)sizeof(wrapCut),
                WC_NO_ERR_TRACE(ASN_PARSE_E) },
            { wrapEmpty, (word32)sizeof(wrapEmpty),
                WC_NO_ERR_TRACE(ASN_PARSE_E) },
            { defEmpty,  (word32)sizeof(defEmpty),     0 },
            { defEmptyBad, (word32)sizeof(defEmptyBad),
                WC_NO_ERR_TRACE(ASN_PARSE_E) },
        };
        /* zero octets after the message are not part of it */
        byte padded[sizeof(sdFull) + 64];

        for (i = 0; i < (int)(sizeof(wrapCases) / sizeof(wrapCases[0])); i++) {
            XMEMSET(padded, 0, sizeof(padded));
            XMEMCPY(padded, wrapCases[i].msg, wrapCases[i].msgSz);
            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
            ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, padded,
                        (word32)sizeof(padded)), wrapCases[i].ret);
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }
    }

#ifndef NO_PKCS7_STREAM
    /* Same without a certificate set, where split input buffers look ahead
     * past the end of the message. The buffered zero octets that follow the
     * message must not be taken as the signerInfos end of contents octets. */
    {
        /* message ends at the indefinite-length signerInfos header */
        static const byte noCertCut[] = {
            0x30, 0x23,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
            0xA0, 0x16,
            0x30, 0x14,
            0x02, 0x01, 0x01,
            0x31, 0x00,
            0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
            0x07, 0x01,
            0x31, 0x80
        };
        /* message holds the signerInfos end of contents octets */
        static const byte noCertFull[] = {
            0x30, 0x25,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
            0xA0, 0x18,
            0x30, 0x16,
            0x02, 0x01, 0x01,
            0x31, 0x00,
            0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
            0x07, 0x01,
            0x31, 0x80, 0x00, 0x00
        };
        byte   padded[sizeof(noCertFull) + 64];
        word32 paddedSz;
        word32 off;
        int    ret;

        XMEMSET(padded, 0, sizeof(padded));
        XMEMCPY(padded, noCertCut, sizeof(noCertCut));
        paddedSz = (word32)sizeof(noCertCut) + 64;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, padded, paddedSz),
                WC_NO_ERR_TRACE(BER_INDEF_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
        EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(padded,
                paddedSz, 1, WC_NO_ERR_TRACE(BER_INDEF_E), 0));

        /* the look ahead still finds end of contents octets that are inside
         * of the message */
        XMEMSET(padded, 0, sizeof(padded));
        XMEMCPY(padded, noCertFull, sizeof(noCertFull));
        paddedSz = (word32)sizeof(padded);
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ret = WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);
        for (off = 0; pkcs7 != NULL && off < paddedSz &&
                ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E); off++) {
            ret = wc_PKCS7_VerifySignedData(pkcs7, padded + off, 1);
        }
        ExpectIntEQ(ret, 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* Indefinite-length ContentInfo, [0] and SignedData around an empty
     * indefinite-length signerInfos. The signerInfos end of contents octets
     * must not stand in for one of the three enclosing terminators. */
    if (der != NULL) {
        static const byte indefHead[] = {
            0x30, 0x80,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
            0xA0, 0x80,
            0x30, 0x80,
            0x02, 0x01, 0x01,
            0x31, 0x00,
            0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
            0x07, 0x01
        };
        word32 certSz = (word32)sizeof(client_cert_der_2048);

        derSz = 0;
        XMEMCPY(der, indefHead, sizeof(indefHead));
        derSz += (word32)sizeof(indefHead);
        derSz += test_pkcs7_hdr82(der + derSz, 0xA0, certSz);
        XMEMCPY(der + derSz, client_cert_der_2048, certSz);
        derSz += certSz;
        XMEMCPY(der + derSz, indefEmpty, sizeof(indefEmpty));
        derSz += (word32)sizeof(indefEmpty);
        XMEMSET(der + derSz, 0, 3 * 2);
        derSz += 3 * 2;

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, derSz), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        /* without the ContentInfo terminator the bundle is not complete */
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, derSz - 2),
                WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* Indefinite-length ContentInfo around a definite-length [0] and
     * SignedData. The SignedData fields still end with the SignedData, and
     * the ContentInfo end of contents octets are not those of signerInfos. */
    {
        /* SignedData ends at the indefinite-length signerInfos header */
        static const byte mixedCut[] = {
            0x30, 0x80,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
            0xA0, 0x16,
            0x30, 0x14,
            0x02, 0x01, 0x01,
            0x31, 0x00,
            0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
            0x07, 0x01,
            0x31, 0x80,
            0x00, 0x00,
            0x00, 0x00
        };
        /* SignedData holds the signerInfos end of contents octets */
        static const byte mixedFull[] = {
            0x30, 0x80,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
            0xA0, 0x18,
            0x30, 0x16,
            0x02, 0x01, 0x01,
            0x31, 0x00,
            0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
            0x07, 0x01,
            0x31, 0x80, 0x00, 0x00,
            0x00, 0x00
        };
        /* signerInfos is longer than what is left of the SignedData */
        static const byte mixedOver[] = {
            0x30, 0x80,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
            0xA0, 0x16,
            0x30, 0x14,
            0x02, 0x01, 0x01,
            0x31, 0x00,
            0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
            0x07, 0x01,
            0x31, 0x02,
            0x00, 0x00,
            0x00, 0x00
        };
        /* a definite length of zero has no end of contents octets */
        static const byte mixedZeroCtx[] = {
            0x30, 0x80,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
            0xA0, 0x00,
            0x00, 0x00
        };
        static const byte mixedZeroSeq[] = {
            0x30, 0x80,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
            0xA0, 0x80,
            0x30, 0x00,
            0x00, 0x00,
            0x00, 0x00
        };
        struct {
            const byte* msg;
            word32      msgSz;
            int         ret;
        } mixedCases[] = {
            { mixedCut,  (word32)sizeof(mixedCut),
                WC_NO_ERR_TRACE(BER_INDEF_E) },
            { mixedFull, (word32)sizeof(mixedFull), 0 },
            { mixedOver, (word32)sizeof(mixedOver),
                WC_NO_ERR_TRACE(ASN_PARSE_E) },
            { mixedZeroCtx, (word32)sizeof(mixedZeroCtx),
                WC_NO_ERR_TRACE(ASN_PARSE_E) },
            { mixedZeroSeq, (word32)sizeof(mixedZeroSeq),
                WC_NO_ERR_TRACE(ASN_PARSE_E) },
        };
        byte padded[sizeof(mixedCut) + 64];

        for (i = 0; i < (int)(sizeof(mixedCases) / sizeof(mixedCases[0]));
                i++) {
            XMEMSET(padded, 0, sizeof(padded));
            XMEMCPY(padded, mixedCases[i].msg, mixedCases[i].msgSz);
            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
            ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, padded,
                        (word32)sizeof(padded)), mixedCases[i].ret);
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
            if (mixedCases[i].ret != 0) {
                EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(
                        padded, (word32)sizeof(padded), 1, mixedCases[i].ret,
                        0));
            }
            else {
                /* done with the message, before the octets that follow it */
                word32 off;
                int    ret = WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);

                ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
                ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
                for (off = 0; pkcs7 != NULL && off < (word32)sizeof(padded) &&
                        ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E); off++) {
                    ret = wc_PKCS7_VerifySignedData(pkcs7, padded + off, 1);
                }
                ExpectIntEQ(ret, 0);
                wc_PKCS7_Free(pkcs7);
                pkcs7 = NULL;
            }
        }
    }
#endif /* !NO_PKCS7_STREAM */

    XFREE(der, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* A signature over an empty eContent that is in the bundle must not verify
 * content from the caller that is not empty. */
int test_wc_PKCS7_VerifySignedData_EmptyEContentCallerContent(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && \
    !defined(NO_RSA) && !defined(NO_SHA256)
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte   cert[sizeof(client_cert_der_2048)];
    byte   key[sizeof(client_key_der_2048)];
    byte   data[] = { 0x01, 0x02, 0x03, 0x04 };
    byte*  out = NULL;
    int    outSz = 0;
    word32 eciIdx = 0;
    word32 i;
    int    attribs;
    /* encapContentInfo holding only eContentType id-data */
    static const byte eci[] = {
        0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
        0x07, 0x01
    };
    /* eContent with an empty OCTET STRING */
    static const byte emptyEContent[] = { 0xA0, 0x02, 0x04, 0x00 };
    /* the SHA-256 AlgorithmIdentifier in digestAlgorithms */
    static const byte digestAlgs[] = {
        0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x02, 0x01, 0x05, 0x00
    };
#ifndef NO_PKCS7_STREAM
    byte*  alt = NULL;
    word32 altSz = 0;
#endif

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMCPY(cert, client_cert_der_2048, sizeof(cert));
    XMEMCPY(key, client_key_der_2048, sizeof(key));
    ExpectNotNull(out = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
#ifndef NO_PKCS7_STREAM
    ExpectNotNull(alt = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
#endif
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* without, then with, signed attributes */
    for (attribs = 0; attribs < 2; attribs++) {
        /* Sign empty content without eContent, then put an empty eContent
         * into the bundle. */
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, (word32)sizeof(cert)),
            0);
        if (pkcs7 != NULL) {
            pkcs7->contentOID   = DATA;
            pkcs7->privateKey   = key;
            pkcs7->privateKeySz = (word32)sizeof(key);
            pkcs7->encryptOID   = RSAk;
            pkcs7->hashOID      = SHA256h;
            pkcs7->rng          = &rng;
        }
        if (attribs == 0) {
            ExpectIntEQ(wc_PKCS7_NoDefaultSignedAttribs(pkcs7), 0);
        }
        ExpectIntEQ(wc_PKCS7_SetDetached(pkcs7, 1), 0);
        ExpectIntGT(outSz = wc_PKCS7_EncodeSignedData(pkcs7, out, FOURK_BUF),
            0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        eciIdx = 0;
        for (i = 0; out != NULL && outSz > 0 &&
                i + sizeof(eci) <= (word32)outSz; i++) {
            if (XMEMCMP(out + i, eci, sizeof(eci)) == 0) {
                eciIdx = i;
                break;
            }
        }
        ExpectIntGT(eciIdx, 0);
        ExpectIntLE(outSz + (int)sizeof(emptyEContent), FOURK_BUF);
        if (EXPECT_SUCCESS()) {
            word32 at = eciIdx + (word32)sizeof(eci);

            XMEMMOVE(out + at + sizeof(emptyEContent), out + at,
                (word32)outSz - at);
            XMEMCPY(out + at, emptyEContent, sizeof(emptyEContent));
            outSz += (int)sizeof(emptyEContent);
            out[eciIdx + 1] += (byte)sizeof(emptyEContent);
            /* ContentInfo, [0] and SignedData lengths */
            test_pkcs7_hdr82_add(out, (word32)sizeof(emptyEContent));
            test_pkcs7_hdr82_add(out + 15, (word32)sizeof(emptyEContent));
            test_pkcs7_hdr82_add(out + 19, (word32)sizeof(emptyEContent));
        }

        /* the signature is over the empty content */
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, out, (word32)outSz), 0);
        if (pkcs7 != NULL) {
            ExpectIntEQ(pkcs7->contentSz, 0);
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        /* and not over content from the caller */
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        if (pkcs7 != NULL) {
            pkcs7->content   = data;
            pkcs7->contentSz = (word32)sizeof(data);
        }
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, out, (word32)outSz),
            WC_NO_ERR_TRACE(SIG_VERIFY_E));
        if (pkcs7 != NULL) {
            ExpectPtrEq(pkcs7->content, data);
            ExpectIntEQ(pkcs7->contentSz, sizeof(data));
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

    #ifndef NO_PKCS7_STREAM
        /* same result however the input is split up */
        EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(out,
                (word32)outSz, 1, 0, 0));
        if (EXPECT_SUCCESS()) {
            int ret = WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);

            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
            if (pkcs7 != NULL) {
                pkcs7->content   = data;
                pkcs7->contentSz = (word32)sizeof(data);
            }
            for (i = 0; pkcs7 != NULL && i < (word32)outSz &&
                    ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E); i++) {
                ret = wc_PKCS7_VerifySignedData(pkcs7, out + i, 1);
            }
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(SIG_VERIFY_E));
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }
    #endif

    #ifndef NO_PKCS7_STREAM
        /* The same bundle in an indefinite-length ContentInfo, with the [0]
         * and SignedData left as definite length. */
        ExpectIntLE(outSz, FOURK_BUF);
        if (EXPECT_SUCCESS()) {
            alt[0] = out[0];
            alt[1] = ASN_INDEF_LENGTH;
            XMEMCPY(alt + 2, out + 4, (word32)outSz - 4);
            altSz = (word32)outSz - 2;
            alt[altSz++] = 0x00;
            alt[altSz++] = 0x00;
        }
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, alt, altSz), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
        EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(alt, altSz,
                1, 0, 0));
        /* the ContentInfo end of contents octets are still needed */
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, alt, altSz - 2),
            WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    #endif

        /* An empty digestAlgorithms does not make the bundle one without a
         * signer: the content from the caller is still checked. */
        ExpectIntGT(outSz, 28 + (int)sizeof(digestAlgs));
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(out[26], 0x31);
            ExpectIntEQ(out[27], (byte)sizeof(digestAlgs));
            ExpectBufEQ(out + 28, digestAlgs, sizeof(digestAlgs));
        }
        if (EXPECT_SUCCESS()) {
            XMEMMOVE(out + 28, out + 28 + sizeof(digestAlgs),
                (word32)outSz - 28 - (word32)sizeof(digestAlgs));
            out[27] = 0x00;
            outSz -= (int)sizeof(digestAlgs);
            /* ContentInfo, [0] and SignedData lengths */
            test_pkcs7_hdr82_add(out, 0 - (word32)sizeof(digestAlgs));
            test_pkcs7_hdr82_add(out + 15, 0 - (word32)sizeof(digestAlgs));
            test_pkcs7_hdr82_add(out + 19, 0 - (word32)sizeof(digestAlgs));
        }

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, out, (word32)outSz), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        if (pkcs7 != NULL) {
            pkcs7->content   = data;
            pkcs7->contentSz = (word32)sizeof(data);
        }
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, out, (word32)outSz),
            WC_NO_ERR_TRACE(SIG_VERIFY_E));
        if (pkcs7 != NULL) {
            ExpectPtrEq(pkcs7->content, data);
            ExpectIntEQ(pkcs7->contentSz, sizeof(data));
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

    #ifndef NO_PKCS7_STREAM
        EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(out,
                (word32)outSz, 1, 0, 0));
        if (EXPECT_SUCCESS()) {
            int ret = WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);

            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
            if (pkcs7 != NULL) {
                pkcs7->content   = data;
                pkcs7->contentSz = (word32)sizeof(data);
            }
            for (i = 0; pkcs7 != NULL && i < (word32)outSz &&
                    ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E); i++) {
                ret = wc_PKCS7_VerifySignedData(pkcs7, out + i, 1);
            }
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(SIG_VERIFY_E));
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }
    #endif

        /* The same without eContent: the signature is over empty content,
         * not over the content from the caller. */
        if (EXPECT_SUCCESS()) {
            word32 at = eciIdx - (word32)sizeof(digestAlgs) +
                (word32)sizeof(eci);

            ExpectBufEQ(out + at, emptyEContent, sizeof(emptyEContent));
            if (EXPECT_SUCCESS()) {
                XMEMMOVE(out + at, out + at + sizeof(emptyEContent),
                    (word32)outSz - at - (word32)sizeof(emptyEContent));
                outSz -= (int)sizeof(emptyEContent);
                out[at - sizeof(eci) + 1] -= (byte)sizeof(emptyEContent);
                test_pkcs7_hdr82_add(out, 0 - (word32)sizeof(emptyEContent));
                test_pkcs7_hdr82_add(out + 15,
                    0 - (word32)sizeof(emptyEContent));
                test_pkcs7_hdr82_add(out + 19,
                    0 - (word32)sizeof(emptyEContent));
            }
        }

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, out, (word32)outSz), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        if (pkcs7 != NULL) {
            pkcs7->content   = data;
            pkcs7->contentSz = (word32)sizeof(data);
        }
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, out, (word32)outSz),
            WC_NO_ERR_TRACE(SIG_VERIFY_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

    #ifndef NO_PKCS7_STREAM
        if (EXPECT_SUCCESS()) {
            int ret = WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);

            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
            if (pkcs7 != NULL) {
                pkcs7->content   = data;
                pkcs7->contentSz = (word32)sizeof(data);
            }
            for (i = 0; pkcs7 != NULL && i < (word32)outSz &&
                    ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E); i++) {
                ret = wc_PKCS7_VerifySignedData(pkcs7, out + i, 1);
            }
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(SIG_VERIFY_E));
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }
    #endif
    }

    /* The same with eContent that is not empty: an empty digestAlgorithms
     * does not let it differ from the content of the caller. */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, (word32)sizeof(cert)), 0);
    if (pkcs7 != NULL) {
        pkcs7->content      = data;
        pkcs7->contentSz    = (word32)sizeof(data);
        pkcs7->contentOID   = DATA;
        pkcs7->privateKey   = key;
        pkcs7->privateKeySz = (word32)sizeof(key);
        pkcs7->encryptOID   = RSAk;
        pkcs7->hashOID      = SHA256h;
        pkcs7->rng          = &rng;
    }
    ExpectIntGT(outSz = wc_PKCS7_EncodeSignedData(pkcs7, out, FOURK_BUF), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    ExpectIntGT(outSz, 28 + (int)sizeof(digestAlgs));
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(out[26], 0x31);
        ExpectIntEQ(out[27], (byte)sizeof(digestAlgs));
        ExpectBufEQ(out + 28, digestAlgs, sizeof(digestAlgs));
    }
    if (EXPECT_SUCCESS()) {
        XMEMMOVE(out + 28, out + 28 + sizeof(digestAlgs),
            (word32)outSz - 28 - (word32)sizeof(digestAlgs));
        out[27] = 0x00;
        outSz -= (int)sizeof(digestAlgs);
        test_pkcs7_hdr82_add(out, 0 - (word32)sizeof(digestAlgs));
        test_pkcs7_hdr82_add(out + 15, 0 - (word32)sizeof(digestAlgs));
        test_pkcs7_hdr82_add(out + 19, 0 - (word32)sizeof(digestAlgs));
    }
    /* same content, a changed octet, then a different size */
    for (attribs = 0; attribs < 3; attribs++) {
        byte   other[sizeof(data) + 1];
        word32 otherSz = (word32)sizeof(data);

        XMEMSET(other, 0, sizeof(other));
        XMEMCPY(other, data, sizeof(data));
        if (attribs == 1) {
            other[0] ^= 0x01;
        }
        if (attribs == 2) {
            otherSz++;
        }
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        if (pkcs7 != NULL) {
            pkcs7->content   = other;
            pkcs7->contentSz = otherSz;
        }
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, out, (word32)outSz),
            (attribs == 0) ? 0 : WC_NO_ERR_TRACE(SIG_VERIFY_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#ifndef NO_PKCS7_STREAM
    XFREE(alt, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    XFREE(out, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* wc_PKCS7_EncodeSignedData() with DEGENERATE_SID rejects content and
 * otherwise omits eContent. */
int test_wc_PKCS7_EncodeSignedData_Degenerate(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA)
    PKCS7* pkcs7 = NULL;
    byte   cert[sizeof(client_cert_der_2048)];
    byte   content[] = { 0x01, 0x02, 0x03 };
    byte*  out = NULL;
    int    outSz = 0;
    int    found = 0;
    word32 i;
    /* encapContentInfo holding only eContentType id-data */
    static const byte certsOnlyEci[] = {
        0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
        0x07, 0x01
    };

    XMEMCPY(cert, client_cert_der_2048, sizeof(client_cert_der_2048));
    ExpectNotNull(out = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, (word32)sizeof(cert)), 0);
    ExpectIntEQ(wc_PKCS7_SetSignerIdentifierType(pkcs7, DEGENERATE_SID), 0);
    if (pkcs7 != NULL) {
        pkcs7->contentOID = DATA;
        pkcs7->content    = content;
        pkcs7->contentSz  = (word32)sizeof(content);
    }
    ExpectIntEQ(wc_PKCS7_EncodeSignedData(pkcs7, out, FOURK_BUF),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    if (pkcs7 != NULL) {
        pkcs7->content   = NULL;
        pkcs7->contentSz = 0;
    }
    ExpectIntGT(outSz = wc_PKCS7_EncodeSignedData(pkcs7, out, FOURK_BUF), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    for (i = 0; out != NULL && outSz > 0 &&
            i + sizeof(certsOnlyEci) <= (word32)outSz; i++) {
        if (XMEMCMP(out + i, certsOnlyEci, sizeof(certsOnlyEci)) == 0) {
            found = 1;
            break;
        }
    }
    ExpectIntEQ(found, 1);

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, out, (word32)outSz), 0);
    if (pkcs7 != NULL) {
        ExpectIntEQ(pkcs7->certSz[0], sizeof(cert));
    }
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#ifdef ASN_BER_TO_DER
    /* stream mode: no end octets for the eContent that is not there */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, (word32)sizeof(cert)), 0);
    ExpectIntEQ(wc_PKCS7_SetSignerIdentifierType(pkcs7, DEGENERATE_SID), 0);
    ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL, NULL, NULL), 0);
    if (pkcs7 != NULL) {
        pkcs7->contentOID = DATA;
    }
    ExpectIntGT(outSz = wc_PKCS7_EncodeSignedData(pkcs7, out, FOURK_BUF), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    found = 0;
    for (i = 0; out != NULL && outSz > 0 &&
            i + sizeof(certsOnlyEci) <= (word32)outSz; i++) {
        if (XMEMCMP(out + i, certsOnlyEci, sizeof(certsOnlyEci)) == 0) {
            found = 1;
            break;
        }
    }
    ExpectIntEQ(found, 1);
    /* the certificates [0] follows the encapContentInfo */
    ExpectIntLT((int)(i + sizeof(certsOnlyEci)), outSz);
    if (out != NULL && i + sizeof(certsOnlyEci) < (word32)outSz) {
        ExpectIntEQ(out[i + sizeof(certsOnlyEci)],
            ASN_CONSTRUCTED | ASN_CONTEXT_SPECIFIC | 0);
    }

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, out, (word32)outSz), 0);
    if (pkcs7 != NULL) {
        ExpectIntEQ(pkcs7->certSz[0], sizeof(cert));
        ExpectIntEQ(pkcs7->contentSz, 0);
    }
    wc_PKCS7_Free(pkcs7);
#endif
    XFREE(out, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* A wc_PKCS7 that verified signed content, then verifies a certs-only bundle
 * without eContent, must report no content. */
int test_wc_PKCS7_VerifySignedData_ReuseCertsOnly(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && \
    !defined(NO_RSA) && !defined(NO_SHA256)
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte   cert[sizeof(client_cert_der_2048)];
    byte   key[sizeof(client_key_der_2048)];
    byte   data[] = "content of the first bundle";
    byte*  signedDer = NULL;
    byte*  certsOnly = NULL;
    int    signedSz = 0;
    int    certsOnlySz = 0;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMCPY(cert, client_cert_der_2048, sizeof(cert));
    XMEMCPY(key, client_key_der_2048, sizeof(key));
    ExpectNotNull(signedDer = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(certsOnly = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, (word32)sizeof(cert)), 0);
    if (pkcs7 != NULL) {
        pkcs7->content      = data;
        pkcs7->contentSz    = (word32)sizeof(data);
        pkcs7->privateKey   = key;
        pkcs7->privateKeySz = (word32)sizeof(key);
        pkcs7->encryptOID   = RSAk;
        pkcs7->hashOID      = SHA256h;
        pkcs7->rng          = &rng;
    }
    ExpectIntGT(signedSz = wc_PKCS7_EncodeSignedData(pkcs7, signedDer,
        FOURK_BUF), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, cert, (word32)sizeof(cert)), 0);
    ExpectIntEQ(wc_PKCS7_SetSignerIdentifierType(pkcs7, DEGENERATE_SID), 0);
    ExpectIntGT(certsOnlySz = wc_PKCS7_EncodeSignedData(pkcs7, certsOnly,
        FOURK_BUF), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, signedDer,
        (word32)signedSz), 0);
    if (pkcs7 != NULL) {
        ExpectIntEQ(pkcs7->contentSz, sizeof(data));
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, certsOnly,
        (word32)certsOnlySz), 0);
    if (pkcs7 != NULL) {
        ExpectNull(pkcs7->content);
        ExpectIntEQ(pkcs7->contentSz, 0);
    }

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (EXPECT_SUCCESS()) {
        byte different[sizeof(data)];

        /* Reverify after the decoder has retained its own content. */
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, signedDer,
            (word32)signedSz), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, signedDer,
            (word32)signedSz), 0);
        ExpectIntEQ(pkcs7->contentSz, sizeof(data));
        ExpectBufEQ(pkcs7->content, data, sizeof(data));

        /* A caller can also supply its own copy of the embedded content. */
        pkcs7->content = data;
        pkcs7->contentSz = sizeof(data);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, signedDer,
            (word32)signedSz), 0);
        ExpectIntEQ(pkcs7->contentSz, sizeof(data));
        ExpectBufEQ(pkcs7->content, data, sizeof(data));

        XMEMCPY(different, data, sizeof(different));
        different[0] ^= 1;
        pkcs7->content = different;
        pkcs7->contentSz = sizeof(different);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, signedDer,
            (word32)signedSz), WC_NO_ERR_TRACE(SIG_VERIFY_E));
        pkcs7->content = NULL;
        pkcs7->contentSz = 0;
    }
#endif
    wc_PKCS7_Free(pkcs7);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    XFREE(certsOnly, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(signedDer, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA)
/* Writes tag, 0x82 and a two-byte length; len must be 256..65535. */
static word32 test_pkcs7_hdr82(byte* out, byte tag, word32 len)
{
    out[0] = tag;
    out[1] = 0x82;
    out[2] = (byte)(len >> 8);
    out[3] = (byte)len;
    return 4;
}
#endif

#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA)
/* Verifies a certs-only SignedData built around eci, with
 * client_cert_der_2048 as its only certificate, in one call and at every
 * chunk size. */
static int test_pkcs7_certs_only_verify(const byte* eci, word32 eciSz,
        int expectRet)
{
    EXPECT_DECLS;
    PKCS7* pkcs7 = NULL;
    byte*  der = NULL;
    word32 derSz;
    word32 innerSz;
    word32 idx = 0;
    word32 certSz = (word32)sizeof(client_cert_der_2048);
    static const byte sdOid[] = {
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02
    };
    /* version 1, empty digestAlgorithms */
    static const byte sdHead[] = { 0x02, 0x01, 0x01, 0x31, 0x00 };
    /* signerInfos SET (empty) */
    static const byte sdTail[] = { 0x31, 0x00 };

    ExpectIntGE(certSz, 256);
    innerSz = (word32)sizeof(sdHead) + eciSz + 4 + certSz +
              (word32)sizeof(sdTail);
    derSz = 4 + (word32)sizeof(sdOid) + 4 + 4 + innerSz;
    ExpectNotNull(der = (byte*)XMALLOC(derSz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (der != NULL) {
        idx += test_pkcs7_hdr82(der + idx, 0x30, derSz - 4);
        XMEMCPY(der + idx, sdOid, sizeof(sdOid));
        idx += (word32)sizeof(sdOid);
        idx += test_pkcs7_hdr82(der + idx, 0xA0, 4 + innerSz);
        idx += test_pkcs7_hdr82(der + idx, 0x30, innerSz);
        XMEMCPY(der + idx, sdHead, sizeof(sdHead));
        idx += (word32)sizeof(sdHead);
        XMEMCPY(der + idx, eci, eciSz);
        idx += eciSz;
        idx += test_pkcs7_hdr82(der + idx, 0xA0, certSz);
        XMEMCPY(der + idx, client_cert_der_2048, certSz);
        idx += certSz;
        XMEMCPY(der + idx, sdTail, sizeof(sdTail));
        idx += (word32)sizeof(sdTail);
    }
    ExpectIntEQ(idx, derSz);

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, derSz), expectRet);
    if (pkcs7 != NULL && expectRet == 0) {
        ExpectIntEQ(pkcs7->certSz[0], certSz);
    }
    wc_PKCS7_Free(pkcs7);

#ifndef NO_PKCS7_STREAM
    if (der != NULL) {
        EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(der, derSz,
                1, expectRet, 0));
    }
#endif /* !NO_PKCS7_STREAM */
    XFREE(der, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && \
    !defined(NO_RSA) && !defined(NO_SHA256) && MAX_PKCS7_CERTS > 1
static int pkcs7_encode_raw_cert_set(byte* out, word32 outSz, int count,
    int digestAlg, int eContent, const byte* attr, word32 attrSz, int attrPos,
    int indef);
#endif

/* Both certs of an indefinite-length set are kept, whole and chunked. An
 * element of tag 0 or of indefinite or bad length, or no end, is rejected. */
int test_wc_PKCS7_VerifySignedData_IndefCertSet(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && \
    !defined(NO_RSA) && !defined(NO_SHA256) && MAX_PKCS7_CERTS > 1
    PKCS7* pkcs7 = NULL;
    byte* certs = NULL;
    byte* der = NULL;
    word32 caSz = (word32)sizeof_ca_cert_der_2048;
    word32 certsSz = caSz + (word32)sizeof_server_cert_der_2048;
    word32 derMax = certsSz + 64;
    word32 sdMax = caSz + (word32)sizeof_client_cert_der_2048 + FOURK_BUF;
    word32 setIdx = 0;
    word32 setSz;
    byte setHdr[4];
    int found = 0;
    int derSz = 0;
    int definite;
    WC_RNG rng;
    byte data[] = { 0x01, 0x02, 0x03 };
    static const byte indefElem[] = { 0x30, 0x80, 0x00, 0x00 };
    static const byte shortLenElem[] = {
        0xA2, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00
    };
    static const byte zeroTagElem[] = { 0x00, 0x01, 0x00 };
    static const byte badLenElem[] = {
        0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01
    };
    static const byte nonMinLenElem[] = { 0x30, 0x81, 0x05 };
    /* takes in the end-of-contents octets and the signerInfos after it */
    static const byte noEndElem[] = { 0x04, 0x04 };
    static const struct {
        const byte* elem;
        word32 elemSz;
        int ret;
    } oddSet[] = {
        { indefElem, sizeof(indefElem), WC_NO_ERR_TRACE(ASN_PARSE_E) },
        { shortLenElem, sizeof(shortLenElem), 0 },
        { zeroTagElem, sizeof(zeroTagElem), WC_NO_ERR_TRACE(ASN_PARSE_E) },
        { badLenElem, sizeof(badLenElem), WC_NO_ERR_TRACE(ASN_PARSE_E) },
        { nonMinLenElem, sizeof(nonMinLenElem), WC_NO_ERR_TRACE(ASN_PARSE_E) },
    #ifdef NO_PKCS7_STREAM
        { noEndElem, sizeof(noEndElem), WC_NO_ERR_TRACE(BUFFER_E) }
    #else
        { noEndElem, sizeof(noEndElem), WC_NO_ERR_TRACE(ASN_PARSE_E) }
    #endif
    };
    word32 i;

    ExpectNotNull(certs = (byte*)XMALLOC(certsSz, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(der = (byte*)XMALLOC(derMax, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
    if (certs != NULL) {
        XMEMCPY(certs, ca_cert_der_2048, caSz);
        XMEMCPY(certs + caSz, server_cert_der_2048, certsSz - caSz);
    }

    for (definite = 0; definite <= 1 && der != NULL && certs != NULL;
            definite++) {
    #if defined(NO_PKCS7_STREAM) && !defined(ASN_BER_TO_DER)
        if (!definite)
            continue;
    #endif
        /* indef 2 is the Bouncy Castle form, the enclosures indefinite too */
        ExpectIntGT(derSz = pkcs7_encode_raw_cert_set(der, derMax, 0, 0, 0,
                certs, certsSz, 0, definite ? 1 : 2), 0);
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, (word32)derSz), 0);
        if (pkcs7 != NULL) {
            ExpectIntEQ(pkcs7->certSz[0], caSz);
            ExpectIntEQ(XMEMCMP(pkcs7->cert[0], certs, caSz), 0);
            ExpectIntEQ(pkcs7->certSz[1], certsSz - caSz);
            ExpectIntEQ(XMEMCMP(pkcs7->cert[1], certs + caSz,
                    certsSz - caSz), 0);
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    #ifndef NO_PKCS7_STREAM
        EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_ex(der,
                (word32)derSz, 1, 0, 0, certs, certsSz));
    #endif
    }

    /* the CA certificate, then an element of each odd shape */
    for (i = 0; i < sizeof(oddSet) / sizeof(oddSet[0]); i++) {
        if (der != NULL && certs != NULL) {
            XMEMCPY(certs + caSz, oddSet[i].elem, oddSet[i].elemSz);
            ExpectIntGT(derSz = pkcs7_encode_raw_cert_set(der, derMax, 0, 0,
                    0, certs, caSz + oddSet[i].elemSz, 0, 1), 0);
        }
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, (word32)derSz),
                oddSet[i].ret);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }
    XFREE(der, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    der = NULL;

    /* a signed message, its two-cert set rewritten as A0 80 ... 00 00 */
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(der = (byte*)XMALLOC(sdMax, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048), 0);
    ExpectIntEQ(wc_PKCS7_AddCertificate(pkcs7, (byte*)ca_cert_der_2048,
            caSz), 0);
    if (pkcs7 != NULL) {
        pkcs7->content      = data;
        pkcs7->contentSz    = (word32)sizeof(data);
        pkcs7->contentOID   = DATA;
        pkcs7->hashOID      = SHA256h;
        pkcs7->encryptOID   = RSAk;
        pkcs7->privateKey   = (byte*)client_key_der_2048;
        pkcs7->privateKeySz = sizeof_client_key_der_2048;
        pkcs7->rng          = &rng;
    }
    ExpectIntGT(derSz = wc_PKCS7_EncodeSignedData(pkcs7, der, sdMax), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    setSz = caSz + (word32)sizeof_client_cert_der_2048;
    setHdr[0] = ASN_CONSTRUCTED | ASN_CONTEXT_SPECIFIC;
    setHdr[1] = ASN_LONG_LENGTH | 2;
    setHdr[2] = (byte)(setSz >> 8);
    setHdr[3] = (byte)setSz;
    ExpectIntGT(found = test_PKCS7_findBytes(der, derSz, setHdr,
            (int)sizeof(setHdr)), 0);
    if (EXPECT_SUCCESS()) {
        setIdx = (word32)found;
        XMEMMOVE(der + setIdx + 2, der + setIdx + 4, setSz);
        der[setIdx + 1] = ASN_INDEF_LENGTH;
        der[setIdx + 2 + setSz] = 0;
        der[setIdx + 3 + setSz] = 0;
    }
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, (word32)derSz), 0);
    if (pkcs7 != NULL) {
        ExpectIntEQ(pkcs7->certSz[0] + pkcs7->certSz[1], setSz);
        ExpectIntEQ(pkcs7->contentSz, sizeof(data));
    }
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#ifndef NO_PKCS7_STREAM
    if (EXPECT_SUCCESS()) {
        EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_ex(der,
                (word32)derSz, 1, 0, (word32)sizeof(data), der + setIdx + 2,
                setSz));
    }
#endif
    DoExpectIntEQ(wc_FreeRng(&rng), 0);

    XFREE(der, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(certs, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* A certs-only SignedData without certificates, shorter than the stage reads,
 * verifies whole and in chunks, in definite and indefinite-length form. */
int test_wc_PKCS7_VerifySignedData_ShortDegenerate(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    PKCS7* pkcs7 = NULL;
    /* as written by openssl crl2pkcs7 -nocrl */
    WOLFSSL_SMALL_STACK_STATIC byte def[] = {
        0x30, 0x23, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
        0x07, 0x02, 0xA0, 0x16, 0x30, 0x14, 0x02, 0x01, 0x01, 0x31, 0x00,
        0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
        0x07, 0x01, 0x31, 0x00
    };
#if !defined(NO_PKCS7_STREAM) || defined(ASN_BER_TO_DER)
    WOLFSSL_SMALL_STACK_STATIC byte indef[] = {
        0x30, 0x80, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
        0x07, 0x02, 0xA0, 0x80, 0x30, 0x80, 0x02, 0x01, 0x01, 0x31, 0x00,
        0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
        0x07, 0x01, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
#endif

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, def,
            (word32)sizeof(def)), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#if !defined(NO_PKCS7_STREAM) || defined(ASN_BER_TO_DER)
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, indef,
            (word32)sizeof(indef)), 0);
    wc_PKCS7_Free(pkcs7);
#endif
#ifndef NO_PKCS7_STREAM
    EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(def,
            (word32)sizeof(def), 1, 0, 0));
    EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(indef,
            (word32)sizeof(indef), 1, 0, 0));
#endif
#endif /* HAVE_PKCS7 */
    return EXPECT_RESULT();
}

#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
static int pkcs7_sign_data(byte* out, word32 outSz, byte* data, word32 dataSz,
    int flags, WC_RNG* rng);
static int pkcs7_grow_outer(byte* msg, int delta);
static int pkcs7_grow_der_len(byte* msg, word32 idx, int delta);
#endif

/* A SignedData with a 200-byte crls field verifies whole and fed in chunks,
 * in definite form and with indefinite-length wrappers and certificate set. */
int test_wc_PKCS7_VerifySignedData_Crls(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    /* ContentInfo, [0] and SignedData headers, each 30/A0 82 xx xx */
    static const word32 hdrIdx[] = { 0, 15, 19 };
    static byte data[] = { 0x01, 0x02, 0x03 };
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte   crl[3 + 200];
    byte*  der[2] = { NULL, NULL };
    word32 derMax = sizeof_client_cert_der_2048 + FOURK_BUF;
    word32 certSz = (word32)sizeof_client_cert_der_2048;
    word32 setIdx = 0;
    word32 certsEnd = 0;
    word32 len;
    word32 i;
    int    found = 0;
    int    derSz = 0;

    XMEMSET(crl, 0x55, sizeof(crl));
    crl[0] = ASN_CONSTRUCTED | ASN_CONTEXT_SPECIFIC | 1;
    crl[1] = 0x81;
    crl[2] = 200;
    crl[3] = ASN_CONSTRUCTED | ASN_SEQUENCE;
    crl[4] = 0x81;
    crl[5] = 197;
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(der[0] = (byte*)XMALLOC(derMax, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(der[1] = (byte*)XMALLOC(derMax, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
    if (der[0] != NULL) {
        ExpectIntGT(derSz = pkcs7_sign_data(der[0], derMax - sizeof(crl),
                data, (word32)sizeof(data), 0, &rng), 0);
    }

    /* insert the crls field after the certificates */
    ExpectIntGT(found = test_PKCS7_findBytes(der[0], derSz,
            client_cert_der_2048, (int)certSz), 4);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(pkcs7_grow_outer(der[0], (int)sizeof(crl)), 0);
    }
    if (EXPECT_SUCCESS()) {
        setIdx = (word32)found - 4;
        certsEnd = (word32)found + certSz;
        XMEMMOVE(der[0] + certsEnd + sizeof(crl), der[0] + certsEnd,
                (word32)derSz - certsEnd);
        XMEMCPY(der[0] + certsEnd, crl, sizeof(crl));
        derSz += (int)sizeof(crl);

        /* the same with 30 80, A0 80, 30 80 and an A0 80 certificate set */
        len = 0;
        der[1][len++] = ASN_CONSTRUCTED | ASN_SEQUENCE;
        der[1][len++] = ASN_INDEF_LENGTH;
        XMEMCPY(der[1] + len, der[0] + 4, hdrIdx[1] - 4);
        len += hdrIdx[1] - 4;
        der[1][len++] = ASN_CONSTRUCTED | ASN_CONTEXT_SPECIFIC;
        der[1][len++] = ASN_INDEF_LENGTH;
        der[1][len++] = ASN_CONSTRUCTED | ASN_SEQUENCE;
        der[1][len++] = ASN_INDEF_LENGTH;
        XMEMCPY(der[1] + len, der[0] + hdrIdx[2] + 4, setIdx - hdrIdx[2] - 4);
        len += setIdx - hdrIdx[2] - 4;
        der[1][len++] = ASN_CONSTRUCTED | ASN_CONTEXT_SPECIFIC;
        der[1][len++] = ASN_INDEF_LENGTH;
        XMEMCPY(der[1] + len, der[0] + setIdx + 4, certSz);
        len += certSz;
        der[1][len++] = 0;
        der[1][len++] = 0;
        XMEMCPY(der[1] + len, der[0] + certsEnd, (word32)derSz - certsEnd);
        len += (word32)derSz - certsEnd;
        XMEMSET(der[1] + len, 0, 3 * ASN_INDEF_END_SZ);
    }

    for (i = 0; i < 2; i++) {
    #if defined(NO_PKCS7_STREAM) && !defined(ASN_BER_TO_DER)
        if (i == 1)
            break;
    #endif
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der[i], (word32)derSz),
                0);
        if (pkcs7 != NULL) {
            ExpectIntEQ(pkcs7->contentSz, sizeof(data));
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    #ifndef NO_PKCS7_STREAM
        if (EXPECT_SUCCESS()) {
            EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(der[i],
                    (word32)derSz, 1, 0, (word32)sizeof(data)));
        }
    #endif
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    XFREE(der[0], HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(der[1], HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* A signed message one byte short of its definite length wants more input,
 * whole and fed in chunks, or fails with BUFFER_E without streaming. */
int test_wc_PKCS7_VerifySignedData_Truncated(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    static byte data[] = { 0x01, 0x02, 0x03 };
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte*  der = NULL;
    word32 derMax = sizeof_client_cert_der_2048 + FOURK_BUF;
    int    derSz = 0;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(der = (byte*)XMALLOC(derMax, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
    if (der != NULL) {
        ExpectIntGT(derSz = pkcs7_sign_data(der, derMax, data,
                (word32)sizeof(data), 0, &rng), 0);
        ExpectIntEQ(pkcs7_grow_outer(der, 1), 0);
    }

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
#ifndef NO_PKCS7_STREAM
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, (word32)derSz),
            WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
#else
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, (word32)derSz),
            WC_NO_ERR_TRACE(BUFFER_E));
#endif
    wc_PKCS7_Free(pkcs7);
#ifndef NO_PKCS7_STREAM
    if (EXPECT_SUCCESS()) {
        EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(der,
                (word32)derSz, 1, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E), 0));
    }
#endif

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    XFREE(der, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* An indefinite-length SignedData in definite wrappers verifies, also as
 * header and footer. With wrappers one byte too long it is rejected. */
int test_wc_PKCS7_VerifySignedData_IndefEnd(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    static byte data[] = { 0x01, 0x02, 0x03 };
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte   hash[WC_SHA256_DIGEST_SIZE];
    byte   head[128];
    byte*  der = NULL;
    word32 derMax = sizeof_client_cert_der_2048 + FOURK_BUF;
    word32 headSz = (word32)sizeof(head);
    word32 footSz = derMax - ASN_INDEF_END_SZ;
    int    derSz = 0;
    int    i;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(der = (byte*)XMALLOC(derMax, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
    if (der != NULL) {
        ExpectIntGT(derSz = pkcs7_sign_data(der, derMax, data,
                (word32)sizeof(data), 0, &rng), 23);
        ExpectIntEQ(der[20], ASN_LONG_LENGTH | 2);
    }
    /* SignedData 30 82 xx xx to 30 80 ... 00 00 */
    if (EXPECT_SUCCESS()) {
        der[20] = ASN_INDEF_LENGTH;
        XMEMMOVE(der + 21, der + 23, (word32)derSz - 23);
        XMEMSET(der + derSz - ASN_INDEF_END_SZ, 0, ASN_INDEF_END_SZ);
    }

    for (i = 0; i < 2 && EXPECT_SUCCESS(); i++) {
        int expectRet = (i == 0) ? 0 : WC_NO_ERR_TRACE(ASN_PARSE_E);

        if (i == 1) {
            ExpectIntEQ(pkcs7_grow_der_len(der, 0, 1), 0);
            ExpectIntEQ(pkcs7_grow_der_len(der, 15, 1), 0);
        }
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, (word32)derSz),
                expectRet);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    #ifndef NO_PKCS7_STREAM
        EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(der,
                (word32)derSz, 1, expectRet,
                (i == 0) ? (word32)sizeof(data) : 0));
    #endif
    }

    /* the same form as header and footer */
    ExpectIntEQ(wc_Sha256Hash(data, (word32)sizeof(data), hash), 0);
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048), 0);
    if (pkcs7 != NULL) {
        pkcs7->contentSz    = (word32)sizeof(data);
        pkcs7->contentOID   = DATA;
        pkcs7->hashOID      = SHA256h;
        pkcs7->encryptOID   = RSAk;
        pkcs7->privateKey   = (byte*)client_key_der_2048;
        pkcs7->privateKeySz = sizeof_client_key_der_2048;
        pkcs7->rng          = &rng;
    }
    ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(pkcs7, hash, (word32)sizeof(hash),
            head, &headSz, der, &footSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
    ExpectIntGT(headSz, 23);
    ExpectIntEQ(head[20], ASN_LONG_LENGTH | 2);
    if (EXPECT_SUCCESS()) {
        head[20] = ASN_INDEF_LENGTH;
        XMEMMOVE(head + 21, head + 23, headSz - 23);
        headSz -= 2;
        XMEMSET(der + footSz, 0, ASN_INDEF_END_SZ);
        footSz += ASN_INDEF_END_SZ;
    }
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    if (pkcs7 != NULL) {
        pkcs7->contentSz = (word32)sizeof(data);
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hash, (word32)sizeof(hash),
            head, headSz, der, footSz), 0);
    wc_PKCS7_Free(pkcs7);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    XFREE(der, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* A certs-only bundle with an empty eContent, the form wolfSSL encoded before
 * omitting it, must still verify. */
int test_wc_PKCS7_VerifySignedData_DegenerateEmptyEContent(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA)
    /* id-data with an empty eContent */
    static const byte eci[] = {
        0x30, 0x0F, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
        0x07, 0x01, 0xA0, 0x02, 0x04, 0x00
    };

    EXPECT_TEST(test_pkcs7_certs_only_verify(eci, (word32)sizeof(eci), 0));

    /* With content from the caller there is content but no signer. */
    {
        static const byte head[] = {
            0x30, 0x23,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
            0xA0, 0x16,
            0x30, 0x14,
            0x02, 0x01, 0x01,
            0x31, 0x00
        };
        static const byte signerInfos[] = { 0x31, 0x00 };
        byte   content[] = { 0x01, 0x02, 0x03, 0x04 };
        /* zero octets after the message are not part of it */
        byte   der[sizeof(head) + sizeof(eci) + sizeof(signerInfos) + 64];
        PKCS7* pkcs7 = NULL;

        XMEMSET(der, 0, sizeof(der));
        XMEMCPY(der, head, sizeof(head));
        XMEMCPY(der + sizeof(head), eci, sizeof(eci));
        XMEMCPY(der + sizeof(head) + sizeof(eci), signerInfos,
            sizeof(signerInfos));
        /* lengths in head are for an encapContentInfo without eContent */
        der[1]  += 4;
        der[14] += 4;
        der[16] += 4;

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der,
            (word32)sizeof(der)), 0);
        if (pkcs7 != NULL) {
            pkcs7->content   = content;
            pkcs7->contentSz = (word32)sizeof(content);
        }
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der,
            (word32)sizeof(der)), WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E));
        wc_PKCS7_Free(pkcs7);
    }
#endif
    return EXPECT_RESULT();
}

/* A certs-only bundle whose indefinite-length encapContentInfo omits eContent
 * must verify. */
int test_wc_PKCS7_VerifySignedData_DegenerateIndefOmittedEContent(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA)
    /* id-data, then end-of-contents */
    static const byte eci[] = {
        0x30, 0x80, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
        0x07, 0x01, 0x00, 0x00
    };

    EXPECT_TEST(test_pkcs7_certs_only_verify(eci, (word32)sizeof(eci), 0));
#endif
    return EXPECT_RESULT();
}

/* A signer-less bundle whose eContent holds a [0] instead of an OCTET STRING
 * must fail with PKCS7_NO_SIGNER_E. The content ends in an empty SET, so a
 * reader that stops 2 bytes short of the eContent end sees empty
 * signerInfos. */
int test_wc_PKCS7_VerifySignedData_DegenerateTaggedEContent(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA)
    static const byte eci[] = {
        0x30, 0x20, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
        0x07, 0x01,
        0xA0, 0x13, 0xA0, 0x11, 0x04, 0x0F,
        'u', 'n', 's', 'i', 'g', 'n', 'e', 'd', ' ', 'd', 'a', 't', 'a',
        0x31, 0x00
    };
#ifndef NO_PKCS7_STREAM
    int expectRet = WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E);
#else
    /* without streaming, the [0] eContent is parsed as the certificate set */
    int expectRet = WC_NO_ERR_TRACE(ASN_PARSE_E);
#endif

    EXPECT_TEST(test_pkcs7_certs_only_verify(eci, (word32)sizeof(eci),
        expectRet));
#endif
    return EXPECT_RESULT();
}

/* An encapContentInfo whose definite length is shorter than its eContentType
 * OID must fail to parse. */
int test_wc_PKCS7_VerifySignedData_ShortEncapContentInfo(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(USE_CERT_BUFFERS_2048) && !defined(NO_RSA)
    /* length 5 around an 11-byte id-data OID */
    static const byte eciShort[] = {
        0x30, 0x05, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
        0x07, 0x01
    };
    /* length 0 followed by an id-data OID */
    static const byte eciZero[] = {
        0x30, 0x00, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
        0x07, 0x01
    };

    EXPECT_TEST(test_pkcs7_certs_only_verify(eciShort,
        (word32)sizeof(eciShort), WC_NO_ERR_TRACE(ASN_PARSE_E)));
    EXPECT_TEST(test_pkcs7_certs_only_verify(eciZero,
        (word32)sizeof(eciZero), WC_NO_ERR_TRACE(ASN_PARSE_E)));
#endif
    return EXPECT_RESULT();
}

/* test_wc_PKCS7_VerifySignedData_DegenerateMinimal with an "A0 00 A1 00 31 00"
 * tail, which chunking can leave partly in the stream buffer. Must fail with
 * PKCS7_NO_SIGNER_E at every chunk size. */
int test_wc_PKCS7_VerifySignedData_DegenerateEmptyCertsCrls(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    PKCS7* pkcs7 = NULL;

    WOLFSSL_SMALL_STACK_STATIC byte der[] = {
        /* outer ContentInfo SEQUENCE (103 bytes content) */
        0x30, 0x67,
        /* contentType OID signedData */
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
        /* [0] EXPLICIT (90 bytes content) */
        0xA0, 0x5A,
        /* SignedData SEQUENCE (88 bytes content) */
        0x30, 0x58,
        /* version INTEGER 1 */
        0x02, 0x01, 0x01,
        /* digestAlgorithms SET (empty - degenerate) */
        0x31, 0x00,
        /* encapContentInfo SEQUENCE (75 bytes content) */
        0x30, 0x4B,
        /* eContentType OID 1.2.840.113549.1.7.1 (data) */
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
        /* eContent [0] EXPLICIT (62 bytes content) */
        0xA0, 0x3E,
        /* OCTET STRING (60 bytes content) */
        0x04, 0x3C,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3A, 0x3B,
        /* certificates [0] (empty) */
        0xA0, 0x00,
        /* crls [1] (empty) */
        0xA1, 0x00,
        /* signerInfos SET (empty - degenerate end) */
        0x31, 0x00
    };
    word32 derSz = (word32)sizeof(der);

    /* single-shot call */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, derSz),
            WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E));
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#ifndef NO_PKCS7_STREAM
    /* same bundle fed at every chunk size: chunk boundaries that leave the
     * "A0 00 A1 00 31 00" footer partly in the stream's internal buffer
     * used to make stage 3 undercount the bytes still available (its cap
     * dropped the buffered-but-unparsed count instead of adding it in),
     * and separately left HandleOctetStrings' totalRd baseline stale
     * across a buffered-to-direct read transition, double-counting the
     * last content byte and starving stage 6 of the final length byte. */
    EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(der, derSz,
            1, WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E), 0));
#endif /* !NO_PKCS7_STREAM */

#endif /* HAVE_PKCS7 */
    return EXPECT_RESULT();
}

/*
 * Same shape as test_wc_PKCS7_VerifySignedData_DegenerateMinimal, but the
 * final 2 bytes are "31 01" instead of "31 00": a signerInfos SET claiming
 * one byte of content that the buffer never supplies. Must be rejected,
 * not treated as a successful degenerate end.
 */
int test_wc_PKCS7_VerifySignedData_TruncSignerInfosTag(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    PKCS7* pkcs7 = NULL;
    int ret;

    WOLFSSL_SMALL_STACK_STATIC byte der[] = {
        0x30, 0x63,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
        0xA0, 0x56,
        0x30, 0x54,
        0x02, 0x01, 0x01,
        0x31, 0x00,
        0x30, 0x4B,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
        0xA0, 0x3E,
        0x04, 0x3C,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3A, 0x3B,
        /* signerInfos SET claims 1 byte of content, buffer ends here */
        0x31, 0x01
    };
    word32 derSz = (word32)sizeof(der);

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ret = wc_PKCS7_VerifySignedData(pkcs7, der, derSz);
    ExpectIntNE(ret, 0);
    ExpectIntNE(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
    wc_PKCS7_Free(pkcs7);

#ifndef NO_PKCS7_STREAM
    EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(der, derSz,
            1, PKCS7_SWEEP_ANY_ERR, 0));
#endif

#endif /* HAVE_PKCS7 */
    return EXPECT_RESULT();
}

/*
 * Same shape again, but the signerInfos SET is missing entirely: the
 * buffer ends right after the content, with nothing following. signerInfos
 * is a mandatory field, so this must be rejected rather than accepted as
 * a bundle with no more elements.
 */
int test_wc_PKCS7_VerifySignedData_NoSignerInfosTag(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    PKCS7* pkcs7 = NULL;
    int ret;

    WOLFSSL_SMALL_STACK_STATIC byte der[] = {
        0x30, 0x61,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
        0xA0, 0x54,
        0x30, 0x52,
        0x02, 0x01, 0x01,
        0x31, 0x00,
        0x30, 0x4B,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
        0xA0, 0x3E,
        0x04, 0x3C,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3A, 0x3B
        /* buffer ends here -- no signerInfos SET at all */
    };
    word32 derSz = (word32)sizeof(der);

    /* single-shot: must fail with a real parse error, not WANT_READ_E
     * (no more bytes will ever arrive per the outer length) */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ret = wc_PKCS7_VerifySignedData(pkcs7, der, derSz);
    ExpectIntNE(ret, 0);
    ExpectIntNE(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

#ifndef NO_PKCS7_STREAM
    /* same bundle fed at every chunk size, including one byte at a time:
     * must not end stuck on WANT_READ_E once all available bytes are
     * consumed */
    EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(der, derSz,
            1, PKCS7_SWEEP_ANY_ERR, 0));
#endif /* !NO_PKCS7_STREAM */

#endif /* HAVE_PKCS7 */
    return EXPECT_RESULT();
}

/*
 * SignedData bundle that is well-formed and NOT truncated: digestAlgorithms
 * SET contains one real AlgorithmIdentifier (so the early heuristic that
 * flags a bundle as degenerate from an empty digestAlgorithms SET does not
 * fire), while signerInfos SET is genuinely empty (degenerate, no signer).
 * With wc_PKCS7_AllowDegenerate(pkcs7, 0) set, this must be rejected once
 * the accurate signerInfos-based degenerate determination runs, not
 * silently accepted because the early heuristic missed it.
 */
int test_wc_PKCS7_VerifySignedData_DegenerateNonEmptyDigestAlgos(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    PKCS7* pkcs7 = NULL;

    WOLFSSL_SMALL_STACK_STATIC byte der[] = {
        /* outer ContentInfo SEQUENCE (114 bytes content) */
        0x30, 0x72,
        /* contentType OID signedData */
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
        /* [0] EXPLICIT (101 bytes content) */
        0xA0, 0x65,
        /* SignedData SEQUENCE (99 bytes content) */
        0x30, 0x63,
        /* version INTEGER 1 */
        0x02, 0x01, 0x01,
        /* digestAlgorithms SET (15 bytes content) -- one real
         * AlgorithmIdentifier (sha256), not empty */
        0x31, 0x0F,
        0x30, 0x0D,
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00,
        /* encapContentInfo SEQUENCE (75 bytes content) */
        0x30, 0x4B,
        /* eContentType OID 1.2.840.113549.1.7.1 (data) */
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
        /* eContent [0] EXPLICIT (62 bytes content) */
        0xA0, 0x3E,
        /* OCTET STRING (60 bytes content) */
        0x04, 0x3C,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3A, 0x3B,
        /* signerInfos SET (empty -- genuinely degenerate) */
        0x31, 0x00
    };
    word32 derSz = (word32)sizeof(der);

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    wc_PKCS7_AllowDegenerate(pkcs7, 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, derSz),
        WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E));
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* rejected by default too, since it carries eContent */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, derSz),
        WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E));
    wc_PKCS7_Free(pkcs7);

#ifndef NO_PKCS7_STREAM
    EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(der, derSz,
            1, WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E), 0));
#endif /* !NO_PKCS7_STREAM */
#endif /* HAVE_PKCS7 */
    return EXPECT_RESULT();
}

/*
 * Same bundle as test_wc_PKCS7_VerifySignedData_DegenerateNonEmptyDigestAlgos
 * but carrying one certificate in the SignedData certificates field. Finding
 * a certificate makes the verify state machine re-initialise the PKCS7
 * structure around it, which must not drop the wc_PKCS7_AllowDegenerate(pkcs7,
 * 0) setting before the signerInfos SET is checked. An unsigned bundle must
 * be rejected whether or not it carries a certificate.
 */
int test_wc_PKCS7_VerifySignedData_DegenerateWithCert(void)
{
    EXPECT_DECLS;
/* the bundle below names sha256 in digestAlgorithms */
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    PKCS7* pkcs7 = NULL;
    /* version, digestAlgorithms { sha256 } and encapContentInfo with an
     * attached 60 byte id-data eContent, as in the test above */
    WOLFSSL_SMALL_STACK_STATIC const byte sdBody[] = {
        /* version INTEGER 1 */
        0x02, 0x01, 0x01,
        /* digestAlgorithms SET (15 bytes content) -- one real
         * AlgorithmIdentifier (sha256), not empty */
        0x31, 0x0F,
        0x30, 0x0D,
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00,
        /* encapContentInfo SEQUENCE (75 bytes content) */
        0x30, 0x4B,
        /* eContentType OID 1.2.840.113549.1.7.1 (data) */
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
        /* eContent [0] EXPLICIT (62 bytes content) */
        0xA0, 0x3E,
        /* OCTET STRING (60 bytes content) */
        0x04, 0x3C,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3A, 0x3B
    };
    /* contentType OID signedData */
    WOLFSSL_SMALL_STACK_STATIC const byte sdOid[] = {
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02
    };
    /* signerInfos SET (empty -- genuinely degenerate) */
    WOLFSSL_SMALL_STACK_STATIC const byte signerInfos[] = { 0x31, 0x00 };
    /* tag + 2 byte long form length, 4 bytes per enclosing header */
    byte   der[4 + sizeof(sdOid) + 4 + 4 + sizeof(sdBody) + 4 +
               sizeof(client_cert_der_2048) + sizeof(signerInfos)];
    word32 certSz = (word32)sizeof(client_cert_der_2048);
    word32 sdSz = (word32)sizeof(sdBody) + 4 + certSz +
                  (word32)sizeof(signerInfos);
    word32 idx = 0;
    int    i;
    /* Enclosing headers, outermost first: ContentInfo SEQUENCE,
     * [0] EXPLICIT, SignedData SEQUENCE. Each wraps a certificate so the
     * lengths are all above 255 and the 2 byte long form is the DER form. */
    struct {
        byte   tag;
        word32 len;
    } hdr[3];

    hdr[0].tag = ASN_SEQUENCE | ASN_CONSTRUCTED;
    hdr[0].len = (word32)sizeof(sdOid) + 4 + 4 + sdSz;
    hdr[1].tag = ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED;
    hdr[1].len = 4 + sdSz;
    hdr[2].tag = ASN_SEQUENCE | ASN_CONSTRUCTED;
    hdr[2].len = sdSz;

    for (i = 0; i < 3; i++) {
        if (i == 1) {
            XMEMCPY(der + idx, sdOid, sizeof(sdOid));
            idx += (word32)sizeof(sdOid);
        }
        der[idx++] = hdr[i].tag;
        der[idx++] = 0x82;
        der[idx++] = (byte)(hdr[i].len >> 8);
        der[idx++] = (byte)(hdr[i].len);
    }
    XMEMCPY(der + idx, sdBody, sizeof(sdBody));
    idx += (word32)sizeof(sdBody);
    /* certificates [0] IMPLICIT, one certificate */
    der[idx++] = ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED;
    der[idx++] = 0x82;
    der[idx++] = (byte)(certSz >> 8);
    der[idx++] = (byte)(certSz);
    XMEMCPY(der + idx, client_cert_der_2048, certSz);
    idx += certSz;
    XMEMCPY(der + idx, signerInfos, sizeof(signerInfos));
    idx += (word32)sizeof(signerInfos);
    ExpectIntEQ(idx, (word32)sizeof(der));

    /* rejected by default too, across the reset the certificate triggers */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, idx),
        WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E));
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    wc_PKCS7_AllowDegenerate(pkcs7, 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, der, idx),
        WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E));
    wc_PKCS7_Free(pkcs7);

#endif /* HAVE_PKCS7 && !NO_RSA && USE_CERT_BUFFERS_2048 */
    return EXPECT_RESULT();
}

/*
 * A genuine, non-degenerate SignedData bundle with a real RSA signerInfos
 * entry must still verify successfully when the caller has called
 * wc_PKCS7_AllowDegenerate(pkcs7, 0). The degenerate flag computed from
 * the signerInfos SET length is also used to reject degenerate bundles
 * under that setting, so this confirms a real signer does not get
 * misclassified as degenerate and rejected along with them.
 */
int test_wc_PKCS7_VerifySignedData_NoDegenerateAcceptsRealSigner(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    PKCS7* pkcs7 = NULL;
    byte   output[6000];
    word32 outputSz = sizeof(output);
    byte   data[] = "Test data to encode.";

    ExpectIntGT((outputSz = (word32)CreatePKCS7SignedData(output,
        (int)outputSz, data, (word32)sizeof(data), 0, 0, 0, RSA_TYPE)), 0);

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    wc_PKCS7_AllowDegenerate(pkcs7, 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, output, outputSz), 0);
    wc_PKCS7_Free(pkcs7);

#endif /* HAVE_PKCS7 && !NO_FILESYSTEM && !NO_RSA */
    return EXPECT_RESULT();
}

#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
/*
 * Encode a minimal RSA SignedData (SHA-256) with the requested DigestInfo
 * AlgorithmIdentifier parameter encoding. When signedAttribs is zero the
 * signature covers the content DigestInfo directly; when non-zero it covers
 * the signed-attributes DigestInfo with a deterministic attribute set
 * (contentType + messageDigest, no signingTime). Either way the signed data is
 * deterministic, so two encodes that differ only in hashParamsAbsent sign the
 * same hash - only the DigestInfo NULL parameters differ. Returns the encoded
 * size (> 0) on success, negative on failure.
 */
static int pkcs7_sign_digest_params(byte* cert, word32 certSz,
                                    byte* key, word32 keySz,
                                    byte hashParamsAbsent, byte signedAttribs,
                                    byte* out, word32 outSz)
{
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte   data[] = "wolfSSL PKCS#7 DigestInfo params regression content";
    int    ret;

    XMEMSET(&rng, 0, sizeof(rng));
    ret = wc_InitRng(&rng);
    if (ret != 0)
        return ret;

    pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId);
    if (pkcs7 == NULL) {
        wc_FreeRng(&rng);
        return MEMORY_E;
    }

    ret = wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID);
    if (ret == 0)
        ret = wc_PKCS7_InitWithCert(pkcs7, cert, certSz);
    if (ret == 0) {
        if (signedAttribs) {
            /* Deterministic attributes only (no signingTime) so two encodes
             * stay byte-identical and the cross-signature splice stays valid. */
            pkcs7->defaultSignedAttribs = WOLFSSL_CONTENT_TYPE_ATTRIBUTE |
                                          WOLFSSL_MESSAGE_DIGEST_ATTRIBUTE;
        }
        else {
            ret = wc_PKCS7_NoDefaultSignedAttribs(pkcs7);
        }
    }
    if (ret == 0) {
        pkcs7->content          = data;
        pkcs7->contentSz        = (word32)sizeof(data) - 1;
        pkcs7->privateKey       = key;
        pkcs7->privateKeySz     = keySz;
        pkcs7->encryptOID       = RSAk;
        pkcs7->hashOID          = SHA256h;
        pkcs7->rng              = &rng;
        pkcs7->hashParamsAbsent = (hashParamsAbsent != 0) ? 1 : 0;

        ret = wc_PKCS7_EncodeSignedData(pkcs7, out, outSz);
    }

    wc_PKCS7_Free(pkcs7);
    wc_FreeRng(&rng);
    return ret;
}

/*
 * Build a SignedData whose SignerInfo digestAlgorithm parameter encoding does
 * NOT match the encoding of the DigestInfo covered by the RSA signature. The
 * same content is signed twice - once NULL-absent, once NULL-present - and the
 * signature from one encode is spliced over the other message. RSA signatures
 * are fixed length, so this is a same-length byte substitution needing no
 * re-encoding. signerInfoAbsent selects the produced message's SignerInfo
 * digestAlgorithm encoding; the spliced signature then carries the opposite
 * encoding. Returns the message size (> 0) on success, negative on failure.
 */
static int pkcs7_build_digestparam_mismatch(byte* cert, word32 certSz,
                                            byte* key, word32 keySz,
                                            byte signedAttribs,
                                            byte signerInfoAbsent,
                                            byte* out, word32 outSz)
{
    byte   other[FOURK_BUF];
    int    keepSz, otherSz;
    /* RSA-2048 signature is 256 bytes, wrapped as OCTET STRING 04 82 01 00. */
    const int rsaSigSz = 256;

    /* message that keeps the requested SignerInfo digestAlgorithm encoding */
    keepSz = pkcs7_sign_digest_params(cert, certSz, key, keySz, signerInfoAbsent,
                                      signedAttribs, out, outSz);
    if (keepSz <= 0)
        return keepSz;

    /* message whose signature covers the opposite DigestInfo encoding */
    XMEMSET(other, 0, sizeof(other));
    otherSz = pkcs7_sign_digest_params(cert, certSz, key, keySz,
                                       (byte)!signerInfoAbsent, signedAttribs,
                                       other, (word32)sizeof(other));
    if (otherSz <= 0)
        return otherSz;

    /* both messages must end with the 256-byte signature OCTET STRING */
    if (keepSz <= rsaSigSz + 4 || otherSz <= rsaSigSz + 4)
        return -1;
    if (out[keepSz - rsaSigSz - 4] != 0x04 ||
            other[otherSz - rsaSigSz - 4] != 0x04) {
        return -1;
    }

    /* splice the opposite-encoding signature over the kept message */
    XMEMCPY(out + keepSz - rsaSigSz, other + otherSz - rsaSigSz,
            (size_t)rsaSigSz);
    return keepSz;
}
#endif

/*
 * Regression test for the DigestInfo AlgorithmIdentifier parameter mismatch.
 *
 * The parameter encoding (NULL present vs absent) of the SignerInfo
 * digestAlgorithm - a CMS field, RFC 5652/5754 - is independent of the
 * parameter encoding of the AlgorithmIdentifier inside the PKCS#1 v1.5
 * DigestInfo that the RSA signature actually covers (RFC 8017). wolfSSL must
 * not couple them. Go's crypto/rsa (micromdm/scep and other Go CMS/SCEP
 * stacks) omits the NULL in the SignerInfo digestAlgorithm while signing a
 * NULL-present DigestInfo; before the fix wc_PKCS7_VerifySignedData() returned
 * SIG_VERIFY_E on such a (cryptographically valid) message.
 *
 * The mismatch is produced here entirely from wolfSSL's own signer, so no
 * externally captured message is embedded (see pkcs7_build_digestparam_
 * mismatch). The fix is symmetric, so both directions are exercised, over both
 * the attribute-free and signed-attribute signing paths.
 */
int test_wc_PKCS7_VerifySignedData_NoDigestParams(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    PKCS7* pkcs7 = NULL;
    byte   cert[sizeof(client_cert_der_2048)];
    byte   key[sizeof(client_key_der_2048)];
    word32 certSz = (word32)sizeof(cert);
    word32 keySz  = (word32)sizeof(key);
    byte   msg[FOURK_BUF];
    int    msgSz = 0;

    XMEMCPY(cert, client_cert_der_2048, certSz);
    XMEMCPY(key, client_key_der_2048, keySz);

    /* Direction A (Go/micromdm), no signed attributes: SignerInfo
     * digestAlgorithm NULL-absent, signature over a NULL-present DigestInfo. */
    XMEMSET(msg, 0, sizeof(msg));
    ExpectIntGT(msgSz = pkcs7_build_digestparam_mismatch(cert, certSz, key,
                keySz, 0, 1, msg, (word32)sizeof(msg)), 0);
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* Direction B (reverse), no signed attributes: SignerInfo digestAlgorithm
     * NULL-present, signature over a NULL-absent DigestInfo. Exercises the
     * other branch of the symmetric (!hashParamsAbsent) retry. */
    XMEMSET(msg, 0, sizeof(msg));
    ExpectIntGT(msgSz = pkcs7_build_digestparam_mismatch(cert, certSz, key,
                keySz, 0, 0, msg, (word32)sizeof(msg)), 0);
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* Direction A with signed attributes: same mismatch over the signed-
     * attributes path, exercising the flipped rebuild's attribute-hashing
     * branch. */
    XMEMSET(msg, 0, sizeof(msg));
    ExpectIntGT(msgSz = pkcs7_build_digestparam_mismatch(cert, certSz, key,
                keySz, 1, 1, msg, (word32)sizeof(msg)), 0);
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* Direction B with signed attributes: completes the 2x2 matrix (both flip
     * directions over both the attribute-free and signed-attribute paths). */
    XMEMSET(msg, 0, sizeof(msg));
    ExpectIntGT(msgSz = pkcs7_build_digestparam_mismatch(cert, certSz, key,
                keySz, 1, 0, msg, (word32)sizeof(msg)), 0);
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* Negative control: a corrupted signature must still fail. The fix adds a
     * third acceptance attempt (the flipped DigestInfo parameter encoding), so
     * assert the added leniency did not become over-broad - a signature that
     * matches under neither encoding must return non-zero. Reuse the last
     * built message and flip the final signature byte. Guarded on msgSz > 0 so
     * a failed build above is never passed to the (word32) size cast. */
    if (msgSz > 0) {
        msg[msgSz - 1] ^= 0xFF;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_Init(pkcs7, HEAP_HINT, INVALID_DEVID), 0);
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntNE(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
        wc_PKCS7_Free(pkcs7);
    }
#endif /* HAVE_PKCS7 && !NO_RSA && !NO_SHA256 && USE_CERT_BUFFERS_2048 */
    return EXPECT_RESULT();
}

/*
 * MC/DC decision coverage for the explicit-SKID parse in the SignedData
 * signerInfo decode (wolfcrypt/src/pkcs7.c): the [0] constructed SKID
 * marker is driven with truncations and one corruption of the explicit
 * fixture. The (ret == 0) operands of the idx+1/inSz and GetASNTag checks
 * take their false side from the first truncation; the inSz check's true
 * side from the second; the inner GetLength's false side from the tag
 * corruption.
 */
int test_wc_PKCS7_SkidParseDecisionCoverage(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256)
    PKCS7* pkcs7 = NULL;
    byte   msg[sizeof(explicitSKIDSignedData)];
    word32 sz = (word32)sizeof(explicitSKIDSignedData);
    /* legacy explicit [0] SKID marker: 0xA0 len 0x04 len */
    static const byte explicitMarker[] = { 0xA0, 0x16, 0x04, 0x14 };
    int marker = -1;

    marker = test_PKCS7_findBytes(explicitSKIDSignedData, (int)sz,
        explicitMarker, (int)sizeof(explicitMarker));
    ExpectIntGE(marker, 0);
    ExpectIntLE(marker, (int)(sz - sizeof(explicitMarker)));
    if (marker < 0 || (word32)marker > sz - sizeof(explicitMarker))
        return EXPECT_RESULT();

    /* Truncate after the [0] tag: the [0] length read fails, so the
     * (ret == 0) operands of the inSz and GetASNTag checks are false. */
    XMEMCPY(msg, explicitSKIDSignedData, (size_t)marker + 1);
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntNE(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)marker + 1),
        0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* Truncate after the [0] length: idx+1 > inSz fires BUFFER_E. */
    XMEMCPY(msg, explicitSKIDSignedData, (size_t)marker + 2);
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntNE(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)marker + 2),
        0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* Corrupt the inner OCTET STRING tag: the tag check fails first, so
     * the inner GetLength check's (ret == 0) operand is false. */
    XMEMCPY(msg, explicitSKIDSignedData, sz);
    msg[marker + 2] = 0x02;
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntNE(wc_PKCS7_VerifySignedData(pkcs7, msg, sz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#endif /* HAVE_PKCS7 && !NO_RSA && !NO_SHA256 */
    return EXPECT_RESULT();
}

/*
 * MC/DC decision coverage for the SignedData certificates-footer decode
 * (wolfcrypt/src/pkcs7.c): a non-NULL footer pointer with a zero footer
 * size drives the (pkiMsg2Sz == 0) operand's true side, which falls back
 * to the whole message and verifies normally.
 */
int test_wc_PKCS7_CertFooterDecisionCoverage(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256)
    PKCS7* pkcs7 = NULL;
    word32 sz = (word32)sizeof(explicitSKIDSignedData);

    /* Footer supplied with size 0: the (pkiMsg2Sz == 0) operand's true
     * side falls back to the whole message, which verifies normally. */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, NULL, 0,
        (byte*)explicitSKIDSignedData, sz,
        (byte*)explicitSKIDSignedData, 0), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#endif /* HAVE_PKCS7 && !NO_RSA && !NO_SHA256 */
    return EXPECT_RESULT();
}

/*
 * Test on state of PKCS7 when failing to parse input buffer.
 */
int test_wc_PKCS7_VerifySignedData_NonSequence(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7)
    PKCS7* pkcs7 = NULL;
    byte   buf[128];
    word32 sz;

    XMEMSET(buf, 'A', sizeof(buf));

    for (sz = 1; sz <= (word32)sizeof(buf) && EXPECT_SUCCESS(); sz++) {
        int ret;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        if (pkcs7 != NULL)
            wc_PKCS7_AllowDegenerate(pkcs7, 0);
        ret = wc_PKCS7_VerifySignedData(pkcs7, buf, sz);
        ExpectIntNE(ret, 0);
        if (ret != WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E)) {
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(ASN_PARSE_E));
        }
        if (pkcs7 != NULL)
            ExpectNull(pkcs7->verifyCert);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, buf, sizeof(buf)),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, buf, sizeof(buf)),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#endif /* HAVE_PKCS7 */
    return EXPECT_RESULT();
}

#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
/* Encode a SignedData carrying count copies of the client certificate, either
 * certificates-only or signed with the client key. */
static int pkcs7_encode_cert_set(byte* out, word32 outSz, int count,
    int certsOnly, WC_RNG* rng)
{
    static const byte data[] = { 0x01, 0x02, 0x03 };
    PKCS7* pkcs7;
    int    ret = 0;
    int    i;

    pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId);
    if (pkcs7 == NULL)
        return MEMORY_E;

    if (!certsOnly) {
        ret = wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048);
    }
    for (i = 0; ret == 0 && i < count; i++) {
        ret = wc_PKCS7_AddCertificate(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048);
    }
    if (ret == 0 && certsOnly) {
        ret = wc_PKCS7_SetSignerIdentifierType(pkcs7, DEGENERATE_SID);
        pkcs7->detached = 1;
    }
    if (ret == 0 && !certsOnly) {
        pkcs7->content      = (byte*)data;
        pkcs7->contentSz    = (word32)sizeof(data);
        pkcs7->hashOID      = SHA256h;
        pkcs7->encryptOID   = RSAk;
        pkcs7->privateKey   = (byte*)client_key_der_2048;
        pkcs7->privateKeySz = sizeof_client_key_der_2048;
        pkcs7->rng          = rng;
    }
    if (ret == 0) {
        pkcs7->contentOID = DATA;
        ret = wc_PKCS7_EncodeSignedData(pkcs7, out, outSz);
    }

    wc_PKCS7_Free(pkcs7);
    return ret;
}
#endif

/* Verifying again with an object whose last message carried content must not
 * read that content after it is freed. */
int test_wc_PKCS7_VerifySignedData_ReuseAfterContent(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    static const byte data[] = { 0x01, 0x02, 0x03 };
    PKCS7* pkcs7 = NULL;
    PKCS7* other = NULL;
    WC_RNG rng;
    byte*  signedMsg = NULL;
    byte*  certsOnly = NULL;
    byte*  detached = NULL;
    byte*  badMsg = NULL;
    byte*  msgCopy = NULL;
    byte*  head = NULL;
    byte*  foot = NULL;
    byte*  full = NULL;
    word32 headSz = 0;
    word32 footSz = 0;
    byte   hash[WC_SHA256_DIGEST_SIZE];
    byte   bigData[64];
    word32 msgMax = 2 * sizeof_client_cert_der_2048 + FOURK_BUF;
    int    signedSz = 0;
    int    certsOnlySz = 0;
    int    detachedSz = 0;
    int    noContentRet = 0;
    int    i;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(bigData, 0x5a, sizeof(bigData));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(signedMsg = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(certsOnly = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(detached = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(badMsg = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntGT((signedSz = pkcs7_encode_cert_set(signedMsg, msgMax, 0, 0,
        &rng)), 0);
    ExpectIntGT((certsOnlySz = pkcs7_encode_cert_set(certsOnly, msgMax, 1, 1,
        &rng)), 0);

    ExpectNotNull(other = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(other, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    if (other != NULL) {
        other->content      = (byte*)data;
        other->contentSz    = (word32)sizeof(data);
        other->contentOID   = DATA;
        other->hashOID      = SHA256h;
        other->encryptOID   = RSAk;
        other->privateKey   = (byte*)client_key_der_2048;
        other->privateKeySz = sizeof_client_key_der_2048;
        other->rng          = &rng;
        other->detached     = 1;
    }
    ExpectIntGT((detachedSz = wc_PKCS7_EncodeSignedData(other, detached,
        msgMax)), 0);
    wc_PKCS7_Free(other);
    other = NULL;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, signedMsg,
        (word32)signedSz), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, certsOnly,
        (word32)certsOnlySz), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, signedMsg,
        (word32)signedSz), 0);
    if (pkcs7 != NULL) {
        ExpectIntEQ(pkcs7->contentSz, 3);
    }

    /* Detached content set by the caller is kept for the next call. */
    if (pkcs7 != NULL) {
        pkcs7->content   = (byte*)data;
        pkcs7->contentSz = (word32)sizeof(data);
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, detached,
        (word32)detachedSz), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, detached,
        (word32)detachedSz), 0);
    if (pkcs7 != NULL) {
        ExpectPtrEq(pkcs7->content, data);
    }
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* Content left by a verify that failed part way is not used either. */
    if (EXPECT_SUCCESS()) {
        XMEMCPY(badMsg, signedMsg, (size_t)signedSz);
        for (i = 0; i + 16 < signedSz; i++) {
            if (XMEMCMP(badMsg + i, client_cert_der_2048, 16) == 0) {
                badMsg[i + 2]++;
                break;
            }
        }
        ExpectIntLT(i + 16, signedSz);
    }
    ExpectNotNull(other = wc_PKCS7_New(HEAP_HINT, testDevId));
    if (other != NULL) {
        noContentRet = wc_PKCS7_VerifySignedData(other, detached,
            (word32)detachedSz);
    }
    ExpectIntLT(noContentRet, 0);
    wc_PKCS7_Free(other);
    other = NULL;
    ExpectNotNull(other = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntLT(wc_PKCS7_VerifySignedData(other, badMsg, (word32)signedSz), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(other, detached,
        (word32)detachedSz), noContentRet);
    wc_PKCS7_Free(other);
    other = NULL;

    /* A failed verify leaves the caller's content in place. */
    ExpectNotNull(other = wc_PKCS7_New(HEAP_HINT, testDevId));
    if (other != NULL) {
        other->content   = (byte*)data;
        other->contentSz = (word32)sizeof(data);
    }
    ExpectIntLT(wc_PKCS7_VerifySignedData(other, badMsg, (word32)signedSz), 0);
    if (other != NULL) {
        ExpectPtrEq(other->content, data);
        ExpectIntEQ(other->contentSz, sizeof(data));
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(other, detached,
        (word32)detachedSz), 0);
    wc_PKCS7_Free(other);
    other = NULL;

    /* Content a verify handed back is not used by the next verify, even when
     * it points into a message buffer the caller has freed since. */
    ExpectNotNull(msgCopy = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (msgCopy != NULL) {
        XMEMCPY(msgCopy, signedMsg, (size_t)signedSz);
    }
    ExpectNotNull(other = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_VerifySignedData(other, msgCopy, (word32)signedSz),
        0);
    if (msgCopy != NULL) {
        XMEMSET(msgCopy, 0, (size_t)signedSz);
    }
    XFREE(msgCopy, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(other, detached,
        (word32)detachedSz), noContentRet);
    wc_PKCS7_Free(other);
    other = NULL;

    /* A message without certificates hands its content back for the caller
     * to check, and the next verify drops it like any other. */
    ExpectNotNull(other = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(other, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    ExpectIntEQ(wc_PKCS7_SetNoCerts(other, 1), 0);
    if (other != NULL) {
        other->content      = (byte*)data;
        other->contentSz    = (word32)sizeof(data);
        other->contentOID   = DATA;
        other->hashOID      = SHA256h;
        other->encryptOID   = RSAk;
        other->privateKey   = (byte*)client_key_der_2048;
        other->privateKeySz = sizeof_client_key_der_2048;
        other->rng          = &rng;
    }
    ExpectIntGT((signedSz = wc_PKCS7_EncodeSignedData(other, signedMsg,
        msgMax)), 0);
    wc_PKCS7_Free(other);
    other = NULL;
    ExpectNotNull(other = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(other, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(other, signedMsg, (word32)signedSz),
        WC_NO_ERR_TRACE(PKCS7_SIGNEEDS_CHECK));
    if (other != NULL) {
        ExpectIntEQ(other->contentSz, sizeof(data));
        ExpectNotNull(other->content);
        if (other->content != NULL) {
            ExpectBufEQ(other->content, data, sizeof(data));
        }
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(other, detached,
        (word32)detachedSz), noContentRet);
    wc_PKCS7_Free(other);
    other = NULL;

    /* A header/footer verify after a full one keeps the contentSz the caller
     * set even though the old content pointer is still in place. */
    ExpectNotNull(head = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(foot = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_Sha256Hash(bigData, (word32)sizeof(bigData), hash), 0);
    headSz = msgMax;
    footSz = msgMax;
    ExpectNotNull(other = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(other, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    if (other != NULL) {
        other->contentSz    = (word32)sizeof(bigData);
        other->hashOID      = SHA256h;
        other->encryptOID   = RSAk;
        other->privateKey   = (byte*)client_key_der_2048;
        other->privateKeySz = sizeof_client_key_der_2048;
        other->rng          = &rng;
    }
    ExpectIntEQ(wc_PKCS7_EncodeSignedData_ex(other, hash, sizeof(hash), head,
        &headSz, foot, &footSz), 0);
    wc_PKCS7_Free(other);
    other = NULL;
    ExpectIntGT((signedSz = pkcs7_encode_cert_set(signedMsg, msgMax, 0, 0,
        &rng)), 0);
    ExpectNotNull(other = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_VerifySignedData(other, signedMsg, (word32)signedSz),
        0);
    if (other != NULL) {
        other->contentSz = (word32)sizeof(bigData);
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(other, hash, sizeof(hash), head,
        headSz, foot, footSz), 0);
    wc_PKCS7_Free(other);
    other = NULL;

    /* A footer without a hash gives the same result after a full verify as on
     * a fresh object. */
    ExpectNotNull(full = (byte*)XMALLOC(headSz + sizeof(bigData) + footSz,
        HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER));
    if (full != NULL) {
        XMEMCPY(full, head, headSz);
        XMEMCPY(full + headSz, bigData, sizeof(bigData));
        XMEMCPY(full + headSz + sizeof(bigData), foot, footSz);
    }
    for (i = 0; i < 2; i++) {
        byte*  in2 = (i == 0) ? foot : bigData;
        word32 in2Sz = (i == 0) ? footSz : (word32)sizeof(bigData);
        int    freshRet = 0;

        ExpectNotNull(other = wc_PKCS7_New(HEAP_HINT, testDevId));
        if (other != NULL) {
            freshRet = wc_PKCS7_VerifySignedData_ex(other, NULL, 0, full,
                headSz + (word32)sizeof(bigData) + footSz, in2, in2Sz);
        }
        wc_PKCS7_Free(other);
        other = NULL;
        ExpectNotNull(other = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_VerifySignedData(other, signedMsg,
            (word32)signedSz), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(other, NULL, 0, full,
            headSz + (word32)sizeof(bigData) + footSz, in2, in2Sz), freshRet);
        wc_PKCS7_Free(other);
        other = NULL;
    }

    /* A verify called in another operation's state leaves the content the
     * last verify handed back. */
    ExpectNotNull(other = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_VerifySignedData(other, signedMsg, (word32)signedSz),
        0);
    if (other != NULL) {
        other->state = WC_PKCS7_AUTHENV_7;
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(other, signedMsg, (word32)signedSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    if (other != NULL) {
        ExpectIntEQ(other->contentSz, sizeof(data));
        ExpectNotNull(other->content);
        if (other->content != NULL) {
            ExpectBufEQ(other->content, data, sizeof(data));
        }
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(other, signedMsg, (word32)signedSz),
        0);
    wc_PKCS7_Free(other);
    other = NULL;

    /* Larger detached content than the previous verify left behind. */
    ExpectNotNull(other = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(other, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    if (other != NULL) {
        other->content      = bigData;
        other->contentSz    = (word32)sizeof(bigData);
        other->contentOID   = DATA;
        other->hashOID      = SHA256h;
        other->encryptOID   = RSAk;
        other->privateKey   = (byte*)client_key_der_2048;
        other->privateKeySz = sizeof_client_key_der_2048;
        other->rng          = &rng;
        other->detached     = 1;
    }
    ExpectIntGT((detachedSz = wc_PKCS7_EncodeSignedData(other, detached,
        msgMax)), 0);
    wc_PKCS7_Free(other);
    other = NULL;
    ExpectNotNull(other = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_VerifySignedData(other, signedMsg, (word32)signedSz),
        0);
    if (other != NULL) {
        other->content   = bigData;
        other->contentSz = (word32)sizeof(bigData);
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(other, detached,
        (word32)detachedSz), 0);
    wc_PKCS7_Free(other);

    XFREE(full, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(foot, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(head, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(badMsg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(detached, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(certsOnly, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(signedMsg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* One object verifies messages with different embedded content in turn, the
 * first one from a buffer freed before the next verify. */
int test_wc_PKCS7_VerifySignedData_ReuseEmbeddedContent(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    static const byte data0[] = { 0x01, 0x02, 0x03 };
    static const byte data1[] = { 0x04, 0x05, 0x06 };
    static const byte data2[] = { 0x07, 0x08, 0x09, 0x0a };
    const byte* data[3] = { data0, data1, data2 };
    word32 dataSz[3] = { sizeof(data0), sizeof(data1), sizeof(data2) };
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte*  msg[3] = { NULL, NULL, NULL };
    int    msgSz[3] = { 0, 0, 0 };
    word32 msgMax = sizeof_client_cert_der_2048 + FOURK_BUF;
    int    i;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    for (i = 0; i < 3; i++) {
        ExpectNotNull(msg[i] = (byte*)XMALLOC(msgMax, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048), 0);
        if (pkcs7 != NULL) {
            pkcs7->content      = (byte*)data[i];
            pkcs7->contentSz    = dataSz[i];
            pkcs7->contentOID   = DATA;
            pkcs7->hashOID      = SHA256h;
            pkcs7->encryptOID   = RSAk;
            pkcs7->privateKey   = (byte*)client_key_der_2048;
            pkcs7->privateKeySz = sizeof_client_key_der_2048;
            pkcs7->rng          = &rng;
        }
        ExpectIntGT((msgSz[i] = wc_PKCS7_EncodeSignedData(pkcs7, msg[i],
            msgMax)), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    for (i = 0; i < 3; i++) {
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg[i], (word32)msgSz[i]),
            0);
        if (pkcs7 != NULL) {
            ExpectIntEQ(pkcs7->contentSz, dataSz[i]);
            ExpectNotNull(pkcs7->content);
            if (pkcs7->content != NULL) {
                ExpectBufEQ(pkcs7->content, data[i], dataSz[i]);
            }
        }
        if (i == 0 && msg[0] != NULL) {
            XMEMSET(msg[0], 0, (size_t)msgSz[0]);
            XFREE(msg[0], HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
            msg[0] = NULL;
        }
    }
    wc_PKCS7_Free(pkcs7);

    for (i = 0; i < 3; i++) {
        XFREE(msg[i], HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    }
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* A streaming verify paused near the end and abandoned through another
 * decoder's error path does not leave its content to the next verify. */
int test_wc_PKCS7_VerifySignedData_ReusePausedVerify(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(NO_PKCS7_STREAM)
    static const byte data[] = { 0x01, 0x02, 0x03 };
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte*  msg = NULL;
    int    msgSz = 0;
    word32 msgMax = sizeof_client_cert_der_2048 + FOURK_BUF;
    byte   junk[64];
    byte   out[256];
    int    ret = 0;
    int    z;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(junk, 0x30, sizeof(junk));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(msg = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    if (pkcs7 != NULL) {
        pkcs7->content      = (byte*)data;
        pkcs7->contentSz    = sizeof(data);
        pkcs7->contentOID   = DATA;
        pkcs7->hashOID      = SHA256h;
        pkcs7->encryptOID   = RSAk;
        pkcs7->privateKey   = (byte*)client_key_der_2048;
        pkcs7->privateKeySz = sizeof_client_key_der_2048;
        pkcs7->rng          = &rng;
    }
    ExpectIntGT((msgSz = wc_PKCS7_EncodeSignedData(pkcs7, msg, msgMax)), 20);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    /* stop in the signerInfos, after the certificates stage */
    for (z = 0; EXPECT_SUCCESS() && z < msgSz - 20; z++) {
        ret = wc_PKCS7_VerifySignedData(pkcs7, msg + z, 1);
        if (ret != WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E))
            break;
    }
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E));
    ExpectIntLT(wc_PKCS7_DecodeEnvelopedData(pkcs7, junk, sizeof(junk), out,
        sizeof(out)), 0);

    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    if (pkcs7 != NULL) {
        ExpectIntEQ(pkcs7->contentSz, sizeof(data));
        ExpectNotNull(pkcs7->content);
        if (pkcs7->content != NULL) {
            ExpectBufEQ(pkcs7->content, data, sizeof(data));
        }
    }

    wc_PKCS7_Free(pkcs7);
    XFREE(msg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(NO_PKCS7_STREAM)
/* Feed a message to wc_PKCS7_VerifySignedData() one byte per call. */
static int pkcs7_verify_bytewise(PKCS7* pkcs7, byte* in, int inSz)
{
    int ret = WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);
    int z;

    for (z = 0; z < inSz && ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);
            z++) {
        ret = wc_PKCS7_VerifySignedData(pkcs7, in + z, 1);
    }
    return ret;
}
#endif

#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
/* Write a DER tag and definite length, or only size them when out is NULL. */
static word32 pkcs7_der_hdr(byte* out, byte tag, word32 len)
{
    word32 lenBytes = 0;
    word32 n;
    word32 i;

    if (len >= 0x80) {
        for (n = len; n > 0; n >>= 8)
            lenBytes++;
    }
    if (out != NULL) {
        out[0] = tag;
        if (lenBytes == 0) {
            out[1] = (byte)len;
        }
        else {
            out[1] = (byte)(ASN_LONG_LENGTH | lenBytes);
            for (i = 0; i < lenBytes; i++)
                out[2 + i] = (byte)(len >> (8 * (lenBytes - 1 - i)));
        }
    }
    return 2 + lenBytes;
}

/* Write a BER tag and indefinite length when indef is set, else as
 * pkcs7_der_hdr(). */
static word32 pkcs7_ber_hdr(byte* out, byte tag, word32 len, int indef)
{
    if (!indef)
        return pkcs7_der_hdr(out, tag, len);
    if (out != NULL) {
        out[0] = tag;
        out[1] = ASN_INDEF_LENGTH;
    }
    return 2;
}

/* Encode a certs-only SignedData of count client certs, optionally with a
 * SHA-256 digestAlg, a one-byte eContent and attr before copy attrPos. indef
 * 1 makes the set indefinite-length, 2 its enclosures as well. */
static int pkcs7_encode_raw_cert_set(byte* out, word32 outSz, int count,
    int digestAlg, int eContent, const byte* attr, word32 attrSz, int attrPos,
    int indef)
{
    static const byte signedDataOid[] = {
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02
    };
    static const byte version[] = { 0x02, 0x01, 0x01 };
    static const byte noDigestAlgs[] = { 0x31, 0x00 };
    static const byte sha256DigestAlgs[] = {
        0x31, 0x0F, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
        0x03, 0x04, 0x02, 0x01, 0x05, 0x00
    };
    static const byte dataContentInfo[] = {
        0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
        0x07, 0x01
    };
    static const byte dataEContentInfo[] = {
        0x30, 0x10, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
        0x07, 0x01, 0xA0, 0x03, 0x04, 0x01, 0x78
    };
    static const byte noSigners[] = { 0x31, 0x00 };
    const byte* digestAlgs = digestAlg ? sha256DigestAlgs : noDigestAlgs;
    word32 digestAlgsSz = digestAlg ? (word32)sizeof(sha256DigestAlgs) :
                                      (word32)sizeof(noDigestAlgs);
    const byte* contentInfo = eContent ? dataEContentInfo : dataContentInfo;
    word32 contentInfoSz = eContent ? (word32)sizeof(dataEContentInfo) :
                                      (word32)sizeof(dataContentInfo);
    word32 setSz;
    word32 sdSz;
    word32 expSz;
    word32 ciSz;
    word32 setEndSz = (indef > 0) ? ASN_INDEF_END_SZ : 0;
    word32 endSz = (indef > 1) ? 3 * ASN_INDEF_END_SZ : 0;
    word32 idx = 0;
    int    i;

    setSz = attrSz + (word32)count * (word32)sizeof_client_cert_der_2048;
    sdSz  = (word32)sizeof(version) + digestAlgsSz +
            contentInfoSz + pkcs7_ber_hdr(NULL, 0, setSz, indef > 0) +
            setSz + setEndSz + (word32)sizeof(noSigners);
    expSz = pkcs7_ber_hdr(NULL, 0, sdSz, indef > 1) + sdSz;
    ciSz  = (word32)sizeof(signedDataOid) +
            pkcs7_ber_hdr(NULL, 0, expSz, indef > 1) + expSz;
    if (out == NULL)
        return BAD_FUNC_ARG;
    if (pkcs7_ber_hdr(NULL, 0, ciSz, indef > 1) + ciSz + endSz > outSz)
        return BUFFER_E;

    idx += pkcs7_ber_hdr(out + idx, ASN_CONSTRUCTED | ASN_SEQUENCE, ciSz,
        indef > 1);
    XMEMCPY(out + idx, signedDataOid, sizeof(signedDataOid));
    idx += (word32)sizeof(signedDataOid);
    idx += pkcs7_ber_hdr(out + idx, ASN_CONSTRUCTED | ASN_CONTEXT_SPECIFIC,
        expSz, indef > 1);
    idx += pkcs7_ber_hdr(out + idx, ASN_CONSTRUCTED | ASN_SEQUENCE, sdSz,
        indef > 1);
    XMEMCPY(out + idx, version, sizeof(version));
    idx += (word32)sizeof(version);
    XMEMCPY(out + idx, digestAlgs, digestAlgsSz);
    idx += digestAlgsSz;
    XMEMCPY(out + idx, contentInfo, contentInfoSz);
    idx += contentInfoSz;
    idx += pkcs7_ber_hdr(out + idx, ASN_CONSTRUCTED | ASN_CONTEXT_SPECIFIC,
        setSz, indef > 0);
    for (i = 0; i <= count; i++) {
        if (i == attrPos) {
            XMEMCPY(out + idx, attr, attrSz);
            idx += attrSz;
        }
        if (i < count) {
            XMEMCPY(out + idx, client_cert_der_2048,
                sizeof_client_cert_der_2048);
            idx += (word32)sizeof_client_cert_der_2048;
        }
    }
    XMEMSET(out + idx, 0, setEndSz);
    idx += setEndSz;
    XMEMCPY(out + idx, noSigners, sizeof(noSigners));
    idx += (word32)sizeof(noSigners);
    XMEMSET(out + idx, 0, endSz);
    idx += endSz;

    return (int)idx;
}
#endif

/* A certificates-only bundle with more certificates than cert[] holds is
 * refused instead of being truncated; a signed message still verifies. */
int test_wc_PKCS7_VerifySignedData_CertSetOverflow(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte*  bundle = NULL;
    byte*  fit = NULL;
    word32 bundleMax = (MAX_PKCS7_CERTS + 2) * sizeof_client_cert_der_2048 +
                       FOURK_BUF;
    int    bundleSz = 0;
    int    fitSz = 0;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(bundle = (byte*)XMALLOC(bundleMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(fit = (byte*)XMALLOC(bundleMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));

    ExpectIntGT((fitSz = pkcs7_encode_cert_set(fit, bundleMax,
        MAX_PKCS7_CERTS, 1, &rng)), 0);
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, fit, (word32)fitSz), 0);
    if (pkcs7 != NULL) {
        ExpectNotNull(pkcs7->cert[MAX_PKCS7_CERTS - 1]);
    }

    /* The same object accepts a bundle that fits after each refusal. */
    ExpectIntGT((bundleSz = pkcs7_encode_cert_set(bundle, bundleMax,
        MAX_PKCS7_CERTS + 1, 1, &rng)), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, bundle, (word32)bundleSz),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, fit, (word32)fitSz), 0);

    /* With degenerate bundles disallowed, the policy error is reported. */
    ExpectIntGT((bundleSz = pkcs7_encode_raw_cert_set(bundle, bundleMax,
        MAX_PKCS7_CERTS + 1, 1, 0, NULL, 0, -1, 0)), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, bundle, (word32)bundleSz),
        WC_NO_ERR_TRACE(BUFFER_E));
    wc_PKCS7_AllowDegenerate(pkcs7, 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, bundle, (word32)bundleSz),
        WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E));
    wc_PKCS7_AllowDegenerate(pkcs7, 1);

    /* Content without a signer is reported ahead of the overflow. */
    ExpectIntGT((bundleSz = pkcs7_encode_raw_cert_set(bundle, bundleMax,
        MAX_PKCS7_CERTS + 1, 1, 1, NULL, 0, -1, 0)), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, bundle, (word32)bundleSz),
        WC_NO_ERR_TRACE(PKCS7_NO_SIGNER_E));
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, fit, (word32)fitSz), 0);
    ExpectIntGT((bundleSz = pkcs7_encode_cert_set(bundle, bundleMax,
        MAX_PKCS7_CERTS + 1, 1, &rng)), 0);

#ifndef NO_PKCS7_STREAM
    ExpectIntEQ(pkcs7_verify_bytewise(pkcs7, bundle, bundleSz),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(pkcs7_verify_bytewise(pkcs7, fit, fitSz), 0);
#endif

    ExpectIntGT((bundleSz = pkcs7_encode_cert_set(bundle, bundleMax,
        MAX_PKCS7_CERTS + 1, 0, &rng)), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, bundle, (word32)bundleSz), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, fit, (word32)fitSz), 0);
    wc_PKCS7_Free(pkcs7);

    XFREE(fit, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(bundle, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* A certificate set may hold other CertificateChoices; they are stepped over
 * and only X.509 certificates are stored and counted. */
int test_wc_PKCS7_VerifySignedData_CertSetAttrCert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    static const byte attrCert[] = { 0xA2, 0x03, 0x30, 0x01, 0x00 };
    static const byte badAttrCert[] = { 0xA2, 0x7F };
    static const byte longAttrCert[] = { 0xA2, 0x03, 0x30, 0x01 };
    static const byte strayTag[] = { 0xA2 };
    static const byte indefCert[] = { 0x30, 0x80, 0x30, 0x00, 0x00, 0x00 };
    const byte* bad[] = { badAttrCert, longAttrCert, strayTag, indefCert };
    const word32 badSz[] = { sizeof(badAttrCert), sizeof(longAttrCert),
                             sizeof(strayTag), sizeof(indefCert) };
    PKCS7* pkcs7 = NULL;
    byte*  bundle = NULL;
    word32 bundleMax = (MAX_PKCS7_CERTS + 2) * sizeof_client_cert_der_2048 +
                       FOURK_BUF;
    int    bundleSz = 0;
    int    pos;
    int    p;

    ExpectNotNull(bundle = (byte*)XMALLOC(bundleMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));

    /* Attribute certificate first, second and last. */
    for (p = 0; p < 3; p++) {
        pos = (p < 2) ? p : MAX_PKCS7_CERTS;
        ExpectIntGT((bundleSz = pkcs7_encode_raw_cert_set(bundle, bundleMax,
            MAX_PKCS7_CERTS, 0, 0, attrCert, sizeof(attrCert), pos, 0)), 0);
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, bundle,
            (word32)bundleSz), 0);
        if (pkcs7 != NULL) {
            ExpectIntEQ(pkcs7->certSz[0], sizeof_client_cert_der_2048);
            ExpectIntEQ(pkcs7->certSz[MAX_PKCS7_CERTS - 1],
                sizeof_client_cert_der_2048);
        }
    #ifndef NO_PKCS7_STREAM
        ExpectIntEQ(pkcs7_verify_bytewise(pkcs7, bundle, bundleSz), 0);
    #endif
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;

        pos = (p < 2) ? p : MAX_PKCS7_CERTS + 1;
        ExpectIntGT((bundleSz = pkcs7_encode_raw_cert_set(bundle, bundleMax,
            MAX_PKCS7_CERTS + 1, 0, 0, attrCert, sizeof(attrCert), pos,
            0)), 0);
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, bundle,
            (word32)bundleSz), WC_NO_ERR_TRACE(BUFFER_E));
    #ifndef NO_PKCS7_STREAM
        ExpectIntEQ(pkcs7_verify_bytewise(pkcs7, bundle, bundleSz),
            WC_NO_ERR_TRACE(BUFFER_E));
    #endif
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* Truncated, overlong and indefinite-length elements are parse errors. */
    for (p = 0; p < (int)(sizeof(badSz) / sizeof(badSz[0])); p++) {
        ExpectIntGT((bundleSz = pkcs7_encode_raw_cert_set(bundle, bundleMax,
            1, 0, 0, bad[p], badSz[p], 1, 0)), 0);
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, bundle,
            (word32)bundleSz), WC_NO_ERR_TRACE(ASN_PARSE_E));
    #ifndef NO_PKCS7_STREAM
        ExpectIntEQ(pkcs7_verify_bytewise(pkcs7, bundle, bundleSz),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
    #endif
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    XFREE(bundle, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
#define PKCS7_SIGN_NO_CERTS 0x01
#define PKCS7_SIGN_DETACHED 0x02
#define PKCS7_SIGN_SERVER   0x04

static const byte pkcs7DataOid[] = {
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01
};

/* Sign data with the 2048-bit client key, or the server key with
 * PKCS7_SIGN_SERVER, and return the encoded size. dfltAttribs selects the
 * default signed attributes, 0 for all of them. */
static int pkcs7_sign_data_attribs(byte* out, word32 outSz, byte* data,
    word32 dataSz, int flags, PKCS7Attrib* attribs, word32 attribsSz,
    int dfltAttribs, WC_RNG* rng)
{
    const byte* cert = client_cert_der_2048;
    const byte* key = client_key_der_2048;
    word32 certSz = sizeof_client_cert_der_2048;
    word32 keySz = sizeof_client_key_der_2048;
    PKCS7* pkcs7;
    int    ret;

    if (flags & PKCS7_SIGN_SERVER) {
        cert   = server_cert_der_2048;
        certSz = sizeof_server_cert_der_2048;
        key    = server_key_der_2048;
        keySz  = sizeof_server_key_der_2048;
    }
    XMEMSET(out, 0, outSz);
    pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId);
    if (pkcs7 == NULL)
        return MEMORY_E;
    ret = wc_PKCS7_InitWithCert(pkcs7, (byte*)cert, certSz);
    if (ret == 0 && (flags & PKCS7_SIGN_NO_CERTS))
        ret = wc_PKCS7_SetNoCerts(pkcs7, 1);
    if (ret == 0 && (flags & PKCS7_SIGN_DETACHED))
        ret = wc_PKCS7_SetDetached(pkcs7, 1);
    if (ret == 0)
        ret = wc_PKCS7_SetDefaultSignedAttribs(pkcs7, (word16)dfltAttribs);
    if (ret == 0) {
        pkcs7->content         = data;
        pkcs7->contentSz       = dataSz;
        pkcs7->contentOID      = DATA;
        pkcs7->hashOID         = SHA256h;
        pkcs7->encryptOID      = RSAk;
        pkcs7->privateKey      = (byte*)key;
        pkcs7->privateKeySz    = keySz;
        pkcs7->signedAttribs   = attribs;
        pkcs7->signedAttribsSz = attribsSz;
        pkcs7->rng             = rng;
        ret = wc_PKCS7_EncodeSignedData(pkcs7, out, outSz);
    }
    wc_PKCS7_Free(pkcs7);
    return ret;
}

/* pkcs7_sign_data_attribs() with the default signed attributes only */
static int pkcs7_sign_data(byte* out, word32 outSz, byte* data, word32 dataSz,
    int flags, WC_RNG* rng)
{
    return pkcs7_sign_data_attribs(out, outSz, data, dataSz, flags, NULL, 0, 0,
        rng);
}

/* Encode the header and footer of a SignedData over contentSz bytes with
 * SHA-256 digest hash, signed with the 2048-bit client key. */
static WC_MAYBE_UNUSED int pkcs7_sign_hdr_ftr(const byte* hash,
    word32 contentSz, byte* head, word32* headSz, byte* foot, word32* footSz,
    WC_RNG* rng)
{
    PKCS7* pkcs7;
    int    ret;

    pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId);
    if (pkcs7 == NULL)
        return MEMORY_E;
    ret = wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048);
    if (ret == 0) {
        pkcs7->contentSz    = contentSz;
        pkcs7->contentOID   = DATA;
        pkcs7->hashOID      = SHA256h;
        pkcs7->encryptOID   = RSAk;
        pkcs7->privateKey   = (byte*)client_key_der_2048;
        pkcs7->privateKeySz = sizeof_client_key_der_2048;
        pkcs7->rng          = rng;
        ret = wc_PKCS7_EncodeSignedData_ex(pkcs7, hash, WC_SHA256_DIGEST_SIZE,
            head, headSz, foot, footSz);
    }
    wc_PKCS7_Free(pkcs7);
    return ret;
}

/* Add delta to the length of the DER element at msg[hdrIdx] in place,
 * keeping the size of its length field. */
static int pkcs7_grow_der_len(byte* msg, word32 hdrIdx, int delta)
{
    word32 len = 0;
    word32 n = 0;
    word32 i;

    if (msg[hdrIdx + 1] < ASN_LONG_LENGTH) {
        len = msg[hdrIdx + 1];
    }
    else {
        n = msg[hdrIdx + 1] & 0x7F;
        if (n == 0 || n > 2)
            return -1;
        for (i = 0; i < n; i++)
            len = (len << 8) | msg[hdrIdx + 2 + i];
    }
    if (delta < 0 && len < (word32)-delta)
        return -1;
    len = (word32)((int)len + delta);
    if (n == 0) {
        if (len >= ASN_LONG_LENGTH)
            return -1;
        msg[hdrIdx + 1] = (byte)len;
        return 0;
    }
    if (len >> (8 * n) != 0 || (n == 2 && len < 0x100))
        return -1;
    for (i = n; i > 0; i--) {
        msg[hdrIdx + 1 + i] = (byte)len;
        len >>= 8;
    }
    return 0;
}

/* Add delta to the ContentInfo, [0] and SignedData lengths of msg, which
 * must all use a two-byte length. */
static int pkcs7_grow_outer(byte* msg, int delta)
{
    static const word32 hdr[] = { 0, 15, 19 };
    int i;

    for (i = 0; i < 3; i++) {
        if (msg[hdr[i] + 1] != (ASN_LONG_LENGTH | 2) ||
                pkcs7_grow_der_len(msg, hdr[i], delta) != 0)
            return -1;
    }
    return 0;
}

/* Rewrite the eContent OCTET STRING of msg, contentSz bytes with a two-byte
 * length, as a constructed OCTET STRING of one or two parts. */
static int pkcs7_split_content(byte* out, const byte* msg, int msgSz,
    word32 contentSz, int parts)
{
    word32 partSz[2];
    word32 grow = 4 * (word32)parts;
    word32 done = 0;
    word32 oct;
    word32 o;
    int    idx;
    int    i;

    if (parts != 1 && parts != 2)
        return -1;
    partSz[0] = (parts == 1) ? contentSz : contentSz / 2;
    partSz[1] = contentSz - partSz[0];
    idx = test_PKCS7_findBytes(msg, msgSz, pkcs7DataOid,
        (int)sizeof(pkcs7DataOid));
    if (idx < 4)
        return -1;
    oct = (word32)idx + (word32)sizeof(pkcs7DataOid) + 4;
    if (partSz[parts - 1] < 0x100 || contentSz + grow > 0xFFFF ||
            oct + 4 + contentSz > (word32)msgSz ||
            msg[idx - 3] != (ASN_LONG_LENGTH | 2) ||
            msg[oct - 4] != (ASN_CONSTRUCTED | ASN_CONTEXT_SPECIFIC | 0) ||
            msg[oct - 3] != (ASN_LONG_LENGTH | 2) ||
            msg[oct] != ASN_OCTET_STRING ||
            msg[oct + 1] != (ASN_LONG_LENGTH | 2) ||
            (((word32)msg[oct + 2] << 8) | msg[oct + 3]) != contentSz)
        return -1;

    XMEMCPY(out, msg, oct);
    if (pkcs7_grow_outer(out, (int)grow) != 0 ||
            pkcs7_grow_der_len(out, (word32)idx - 4, (int)grow) != 0 ||
            pkcs7_grow_der_len(out, oct - 4, (int)grow) != 0)
        return -1;
    o = oct;
    o += test_pkcs7_hdr82(out + o, ASN_OCTET_STRING | ASN_CONSTRUCTED,
        contentSz + grow);
    for (i = 0; i < parts; i++) {
        o += test_pkcs7_hdr82(out + o, ASN_OCTET_STRING, partSz[i]);
        XMEMCPY(out + o, msg + oct + 4 + done, partSz[i]);
        o += partSz[i];
        done += partSz[i];
    }
    XMEMCPY(out + o, msg + oct + 4 + contentSz,
        (word32)msgSz - oct - 4 - contentSz);
    o += (word32)msgSz - oct - 4 - contentSz;
    return (int)o;
}
#endif

/* eContent may be a definite-length constructed OCTET STRING. */
int test_wc_PKCS7_VerifySignedData_ConstructedContent(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    byte   data[600];
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte*  msg = NULL;
    byte*  split = NULL;
    int    msgSz = 0;
    int    splitSz = 0;
    int    parts;
    word32 msgMax = sizeof_client_cert_der_2048 + FOURK_BUF;
    word32 i;

    for (i = 0; i < (word32)sizeof(data); i++)
        data[i] = (byte)i;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(msg = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(split = (byte*)XMALLOC(msgMax + 8, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax, data, sizeof(data),
            0, &rng)), 0);
    }

    for (parts = 1; EXPECT_SUCCESS() && parts <= 2; parts++) {
        ExpectIntGT((splitSz = pkcs7_split_content(split, msg, msgSz,
            sizeof(data), parts)), 0);
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, split, (word32)splitSz),
            0);
        if (pkcs7 != NULL) {
            ExpectIntEQ(pkcs7->contentSz, sizeof(data));
            ExpectNotNull(pkcs7->content);
            if (pkcs7->content != NULL) {
                ExpectBufEQ(pkcs7->content, data, sizeof(data));
            }
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    #ifndef NO_PKCS7_STREAM
        EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(split,
            (word32)splitSz, 1, 0, sizeof(data)));
    #endif
    }

    XFREE(split, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(msg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
/* Return the offset of the signerInfos SET in msg, or -1 */
static int pkcs7_find_signer_infos(const byte* msg, int msgSz)
{
    word32 i = 23;
    word32 hdrSz;
    word32 len;

    while (i + 4 <= (word32)msgSz) {
        if (msg[i + 1] < ASN_LONG_LENGTH) {
            hdrSz = 2;
            len   = msg[i + 1];
        }
        else if (msg[i + 1] == (ASN_LONG_LENGTH | 2)) {
            hdrSz = 4;
            len   = ((word32)msg[i + 2] << 8) | msg[i + 3];
        }
        else {
            return -1;
        }
        if (i + hdrSz + len == (word32)msgSz) {
            if (msg[i] != (ASN_SET | ASN_CONSTRUCTED) || hdrSz != 4)
                return -1;
            return (int)i;
        }
        i += hdrSz + len;
    }
    return -1;
}

/* Rewrite msg with an indefinite-length [0] and tailSz bytes appended */
static int pkcs7_indef_signer_tail(byte* out, const byte* msg, int msgSz,
    const byte* tail, word32 tailSz, int inSigner, int setAdj)
{
    int    set = pkcs7_find_signer_infos(msg, msgSz);
    word32 o;

    if (set < 0 || msg[15] != (ASN_CONSTRUCTED | ASN_CONTEXT_SPECIFIC | 0) ||
            msg[16] != (ASN_LONG_LENGTH | 2))
        return -1;
    XMEMCPY(out, msg, (word32)msgSz);
    if (pkcs7_grow_der_len(out, 0, (int)tailSz) != 0 ||
            pkcs7_grow_der_len(out, 19, (int)tailSz) != 0 ||
            pkcs7_grow_der_len(out, (word32)set, (int)tailSz + setAdj) != 0)
        return -1;
    if (inSigner &&
            pkcs7_grow_der_len(out, (word32)set + 4, (int)tailSz) != 0)
        return -1;
    /* two-byte length replaced by indefinite form, plus closing octets */
    out[16] = ASN_INDEF_LENGTH;
    XMEMMOVE(out + 17, out + 19, (word32)msgSz - 19);
    o = (word32)msgSz - 2;
    if (tailSz > 0) {
        XMEMCPY(out + o, tail, tailSz);
        o += tailSz;
    }
    out[o++] = 0x00;
    out[o++] = 0x00;
    return (int)o;
}
#endif

/* Indefinite-length wrapper closed after the whole signerInfos SET */
int test_wc_PKCS7_VerifySignedData_IndefSignerInfosTail(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    /* unsignedAttrs with one attribute */
    static const byte unsignedAttrs[] = {
        0xA1, 0x0E, 0x30, 0x0C, 0x06, 0x03, 0x55, 0x04, 0x03, 0x31, 0x05,
        0x0C, 0x03, 0x61, 0x62, 0x63
    };
    byte   data[600];
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte*  msg = NULL;
    byte*  ber = NULL;
    const byte* tail = NULL;
    word32 tailSz = 0;
    int    msgSz = 0;
    int    berSz = 0;
    int    set = 0;
    int    inSigner = 0;
    int    setAdj = 0;
    int    badEnd = 0;
    int    expect = 0;
    int    c;
    word32 msgMax = sizeof_client_cert_der_2048 + FOURK_BUF;
    word32 i;

    for (i = 0; i < (word32)sizeof(data); i++)
        data[i] = (byte)i;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(msg = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(ber = (byte*)XMALLOC(msgMax * 2, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax, data, sizeof(data),
            0, &rng)), 0);
        ExpectIntGT((set = pkcs7_find_signer_infos(msg, msgSz)), 0);
    }

    for (c = 0; EXPECT_SUCCESS() && c < 7; c++) {
        tail = NULL;
        tailSz = 0;
        inSigner = 0;
        setAdj = 0;
        badEnd = 0;
        expect = 0;
        switch (c) {
            case 0:
                break;
            case 1:
                badEnd = 1;
                break;
            case 2:
            case 3:
                /* tail inside the SignerInfo */
                tail = unsignedAttrs;
                tailSz = (word32)sizeof(unsignedAttrs);
                inSigner = 1;
                badEnd = (c == 3);
                break;
            case 4:
            case 5:
                /* a second SignerInfo */
                tail = msg + set + 4;
                tailSz = (word32)(msgSz - set - 4);
                badEnd = (c == 5);
                break;
            default:
                /* short signerInfos length */
                setAdj = -1;
                expect = WC_NO_ERR_TRACE(ASN_PARSE_E);
                break;
        }
        ExpectIntGT((berSz = pkcs7_indef_signer_tail(ber, msg, msgSz, tail,
            tailSz, inSigner, setAdj)), 0);
        if (EXPECT_SUCCESS() && badEnd) {
            ber[berSz - 1] = 0x01;
            expect = WC_NO_ERR_TRACE(ASN_PARSE_E);
        }
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, ber, (word32)berSz),
            expect);
        if (expect == 0 && pkcs7 != NULL) {
            ExpectIntEQ(pkcs7->contentSz, sizeof(data));
            ExpectNotNull(pkcs7->content);
            if (pkcs7->content != NULL) {
                ExpectBufEQ(pkcs7->content, data, sizeof(data));
            }
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    #ifndef NO_PKCS7_STREAM
        EXPECT_TEST(test_wc_PKCS7_VerifySignedData_ChunkSweep_once(ber,
            (word32)berSz, 64, expect, (expect == 0) ? sizeof(data) : 0));
    #endif
    }

    XFREE(ber, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(msg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* Empty content is a NULL content pointer */
int test_wc_PKCS7_VerifySignedData_EmptyContentPtr(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    byte   data[600];
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte*  msg = NULL;
    int    msgSz = 0;
    word32 msgMax = sizeof_client_cert_der_2048 + FOURK_BUF;
    word32 i;

    for (i = 0; i < (word32)sizeof(data); i++)
        data[i] = (byte)i;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(msg = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax, data, sizeof(data),
            0, &rng)), 0);
    }

    /* non-NULL content of size 0 is rejected */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    if (pkcs7 != NULL) {
        ExpectNotNull(pkcs7->verifyCert);
        pkcs7->content   = data;
        pkcs7->contentSz = 0;
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    if (pkcs7 != NULL) {
        ExpectNotNull(pkcs7->verifyCert);
        ExpectPtrEq(pkcs7->content, data);
        pkcs7->content = NULL;
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    XFREE(msg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif

#if defined(HAVE_PKCS7) && defined(WOLFSSL_HAVE_MLDSA) && \
    !defined(WOLFSSL_MLDSA_NO_ASN1) && !defined(WOLFSSL_MLDSA_NO_SIGN) && \
    !defined(WOLFSSL_MLDSA_NO_VERIFY) && !defined(WOLFSSL_NO_ML_DSA_44) && \
    !defined(NO_SHA256) && !defined(NO_FILESYSTEM)
    /* ML-DSA with no signed attributes and empty content */
    {
        PKCS7* p7 = NULL;
        WC_RNG mlRng;
        XFILE  fp = XBADFILE;
        byte*  cert = NULL;
        byte*  key = NULL;
        byte*  out = NULL;
        byte   empty[1] = { 0 };
        int    certSz = 0;
        int    keySz = 0;
        int    outSz = 0;

        XMEMSET(&mlRng, 0, sizeof(WC_RNG));
        ExpectIntEQ(wc_InitRng(&mlRng), 0);
        ExpectNotNull(cert = (byte*)XMALLOC(FOURK_BUF * 2, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectNotNull(key = (byte*)XMALLOC(FOURK_BUF * 2, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectNotNull(out = (byte*)XMALLOC(FOURK_BUF * 5, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectTrue((fp = XFOPEN("./certs/mldsa/mldsa44-cert.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(certSz = (int)XFREAD(cert, 1, FOURK_BUF * 2, fp), 0);
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }
        ExpectTrue((fp = XFOPEN("./certs/mldsa/mldsa44-key.der", "rb")) !=
            XBADFILE);
        ExpectIntGT(keySz = (int)XFREAD(key, 1, FOURK_BUF * 2, fp), 0);
        if (fp != XBADFILE) {
            XFCLOSE(fp);
            fp = XBADFILE;
        }

        ExpectNotNull(p7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(p7, cert, (word32)certSz), 0);
        if (p7 != NULL) {
            p7->rng          = &mlRng;
            p7->content      = empty;
            p7->contentSz    = 0;
            p7->contentOID   = DATA;
            p7->hashOID      = SHA256h;
            p7->privateKey   = key;
            p7->privateKeySz = (word32)keySz;
        }
        ExpectIntEQ(wc_PKCS7_SetDefaultSignedAttribs(p7,
            WOLFSSL_NO_ATTRIBUTES), 0);
        ExpectIntGT(outSz = wc_PKCS7_EncodeSignedData(p7, out, FOURK_BUF * 5),
            0);
        wc_PKCS7_Free(p7);
        p7 = NULL;

        ExpectNotNull(p7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(p7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(p7, out, (word32)outSz), 0);
        if (p7 != NULL) {
            ExpectNotNull(p7->verifyCert);
            ExpectIntEQ(p7->contentSz, 0);
        }
        wc_PKCS7_Free(p7);

        XFREE(out, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(key, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(cert, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        wc_FreeRng(&mlRng);
    }
#endif
    return EXPECT_RESULT();
}

/* A detached or header/footer verify in stream-out mode streams nothing and
 * checks the content or hash the caller supplied. */
int test_wc_PKCS7_VerifySignedData_StreamOutDetached(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(ASN_BER_TO_DER) && \
    !defined(NO_PKCS7_STREAM) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    word32 oidSz = (word32)sizeof(pkcs7DataOid);
    byte   data[100];
    byte   other[100];
    byte   hash[WC_SHA256_DIGEST_SIZE];
    byte   otherHash[WC_SHA256_DIGEST_SIZE];
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte*  msg = NULL;
    byte*  bare = NULL;
    int    msgSz = 0;
    int    oid = 0;
    word32 msgMax = sizeof_client_cert_der_2048 + FOURK_BUF;
    word32 headSz = 0;
    word32 footSz = 0;
    word32 i;
    encodeSignedDataStream out;

    XMEMSET(data, 'A', sizeof(data));
    XMEMSET(other, 'B', sizeof(other));
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(msg = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(bare = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_Sha256Hash(data, sizeof(data), hash), 0);
    ExpectIntEQ(wc_Sha256Hash(other, sizeof(other), otherHash), 0);

    /* detached content data verifies and other fails with SIG_VERIFY_E */
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax, data, sizeof(data),
            PKCS7_SIGN_NO_CERTS | PKCS7_SIGN_DETACHED, &rng)), 0);
    }
    for (i = 0; i < 2; i++) {
        XMEMSET(&out, 0, sizeof(out));
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048), 0);
        ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL,
            StreamOutputCB, &out), 0);
        if (pkcs7 != NULL) {
            pkcs7->content   = (i == 0) ? data : other;
            pkcs7->contentSz = sizeof(data);
        }
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz),
            (i == 0) ? 0 : WC_NO_ERR_TRACE(SIG_VERIFY_E));
        ExpectIntEQ(out.outSz, 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    /* eContent without its [0] wrapper and a caller hash fail SIG_VERIFY_E */
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax, data, sizeof(data),
            0, &rng)), 0);
    }
    ExpectIntGT((oid = test_PKCS7_findBytes(msg, msgSz, pkcs7DataOid,
        (int)oidSz)), 2);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(msg[oid + oidSz],
            ASN_CONSTRUCTED | ASN_CONTEXT_SPECIFIC | 0);
        ExpectIntEQ(msg[oid + oidSz + 2], ASN_OCTET_STRING);
    }
    if (EXPECT_SUCCESS()) {
        XMEMCPY(bare, msg, (word32)oid + oidSz);
        XMEMCPY(bare + oid + oidSz, msg + oid + oidSz + 2,
            (word32)msgSz - oid - oidSz - 2);
        ExpectIntEQ(pkcs7_grow_der_len(bare, (word32)oid - 2, -2), 0);
        ExpectIntEQ(pkcs7_grow_outer(bare, -2), 0);
    }
    XMEMSET(&out, 0, sizeof(out));
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL, StreamOutputCB,
        &out), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hash, sizeof(hash), bare,
        (word32)msgSz - 2, NULL, 0), WC_NO_ERR_TRACE(SIG_VERIFY_E));
    ExpectIntEQ(out.outSz, 0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* header/footer with the hash of data verifies and of other fails with
     * SIG_VERIFY_E */
    headSz = msgMax;
    footSz = msgMax;
    ExpectIntEQ(pkcs7_sign_hdr_ftr(hash, sizeof(data), msg, &headSz, bare,
        &footSz, &rng), 0);
    for (i = 0; i < 2; i++) {
        XMEMSET(&out, 0, sizeof(out));
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048), 0);
        ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL,
            StreamOutputCB, &out), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7,
            (i == 0) ? hash : otherHash, sizeof(hash), msg, headSz, bare,
            footSz), (i == 0) ? 0 : WC_NO_ERR_TRACE(SIG_VERIFY_E));
        ExpectIntEQ(out.outSz, 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    XFREE(bare, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(msg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* Stream-out verify of a SignedData that carries its signer certificate. */
int test_wc_PKCS7_VerifySignedData_StreamOutWithCerts(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(ASN_BER_TO_DER) && \
    !defined(NO_PKCS7_STREAM) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    byte   data[100];
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte*  msg = NULL;
    int    msgSz = 0;
    word32 msgMax = sizeof_client_cert_der_2048 + FOURK_BUF;
    encodeSignedDataStream out;

    XMEMSET(data, 'A', sizeof(data));
    XMEMSET(&out, 0, sizeof(out));
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(msg = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax, data, sizeof(data),
            0, &rng)), 0);
    }

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL, StreamOutputCB,
        &out), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    ExpectIntEQ(out.outSz, sizeof(data));
    ExpectBufEQ(out.out, data, sizeof(data));
    if (pkcs7 != NULL) {
        ExpectTrue(pkcs7->streamOutCb == StreamOutputCB);
        ExpectPtrEq(pkcs7->streamCtx, &out);
        ExpectIntEQ(wc_PKCS7_GetStreamMode(pkcs7), 1);
    }

    wc_PKCS7_Free(pkcs7);
    XFREE(msg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* A negative stream-out callback return fails the verify, and a byte count
 * goes on to the signature check. */
int test_wc_PKCS7_VerifySignedData_StreamOutCallbackReturn(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(ASN_BER_TO_DER) && \
    !defined(NO_PKCS7_STREAM) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    byte   data[100];
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte*  msg = NULL;
    byte*  bad = NULL;
    int    msgSz = 0;
    word32 msgMax = sizeof_client_cert_der_2048 + FOURK_BUF;
    encodeSignedDataStream out;

    XMEMSET(data, 'A', sizeof(data));
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(msg = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(bad = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax, data, sizeof(data),
            0, &rng)), 0);
    }

    /* a failing callback */
    XMEMSET(&out, 0, sizeof(out));
    out.outFailAt = 1;
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL, StreamOutputCB,
        &out), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz),
        WC_NO_ERR_TRACE(BUFFER_E));
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* a callback returning the byte count verifies the message and fails a
     * tampered signature with SIG_VERIFY_E */
    if (EXPECT_SUCCESS()) {
        XMEMCPY(bad, msg, (word32)msgSz);
        bad[msgSz - 1] ^= 0x01;
    }
    XMEMSET(&out, 0, sizeof(out));
    out.outRetSz = 1;
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL,
        StreamOutputCB, &out), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    ExpectIntEQ(out.outSz, sizeof(data));
    ExpectBufEQ(out.out, data, sizeof(data));
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    XMEMSET(&out, 0, sizeof(out));
    out.outRetSz = 1;
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_SetStreamMode(pkcs7, 1, NULL,
        StreamOutputCB, &out), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, bad, (word32)msgSz),
        WC_NO_ERR_TRACE(SIG_VERIFY_E));

    wc_PKCS7_Free(pkcs7);
    XFREE(bad, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(msg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* A certificate set rejected in the certificates stage does not leave the
 * previous message's certificate pointers behind. */
int test_wc_PKCS7_VerifySignedData_ReuseAfterBadCertSet(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(NO_PKCS7_STREAM)
    byte   data[] = { 0x01, 0x02, 0x03 };
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte*  good = NULL;
    byte*  bad = NULL;
    byte*  noCerts = NULL;
    int    goodSz = 0;
    int    noCertsSz = 0;
    int    c = 0;
    word32 msgMax = sizeof_client_cert_der_2048 + FOURK_BUF;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(good = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(bad = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(noCerts = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((goodSz = pkcs7_sign_data(good, msgMax, data,
            sizeof(data), 0, &rng)), 0);
        ExpectIntGT((noCertsSz = pkcs7_sign_data(noCerts, msgMax, data,
            sizeof(data), PKCS7_SIGN_NO_CERTS, &rng)), 0);
    }

    /* make the first certificate claim more than the set holds */
    ExpectIntGT((c = test_PKCS7_findBytes(good, goodSz, client_cert_der_2048,
        sizeof_client_cert_der_2048)), 0);
    ExpectIntEQ(good[c + 1], ASN_LONG_LENGTH | 2);
    if (EXPECT_SUCCESS()) {
        XMEMCPY(bad, good, (word32)goodSz);
        bad[c + 2] = (byte)(bad[c + 2] + 1);
    }

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, good, (word32)goodSz), 0);
    ExpectIntNE(wc_PKCS7_VerifySignedData(pkcs7, bad, (word32)goodSz), 0);
    if (pkcs7 != NULL) {
        ExpectNull(pkcs7->singleCert);
        ExpectNull(pkcs7->cert[0]);
        ExpectNull(pkcs7->verifyCert);
    }
    /* no signer certificate left to verify with */
    ExpectIntNE(wc_PKCS7_VerifySignedData(pkcs7, noCerts, (word32)noCertsSz),
        0);
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* rejected sets keep the certificate the caller loaded */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    ExpectIntNE(wc_PKCS7_VerifySignedData(pkcs7, bad, (word32)goodSz), 0);
    ExpectIntNE(wc_PKCS7_VerifySignedData(pkcs7, bad, (word32)goodSz), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, noCerts, (word32)noCertsSz),
        0);

    wc_PKCS7_Free(pkcs7);
    XFREE(noCerts, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(bad, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(good, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* A certificates-only bundle without a certificate set does not report the
 * previous message's signer. */
int test_wc_PKCS7_VerifySignedData_DegenerateClearsVerifyCert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    static const byte degen[] = {
        0x30, 0x32,
          0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
          0xA0, 0x25,
            0x30, 0x23,
              0x02, 0x01, 0x01,
              0x31, 0x0F,
                0x30, 0x0D,
                  0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                  0x01,
                  0x05, 0x00,
              0x30, 0x0B,
                0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07,
                0x01,
              0x31, 0x00
    };
    byte   data[] = { 0x01, 0x02, 0x03 };
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte*  msg = NULL;
    byte*  other = NULL;
    int    msgSz = 0;
    int    otherSz = 0;
    word32 msgMax = sizeof_client_cert_der_2048 + FOURK_BUF;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(msg = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(other = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax, data,
            sizeof(data), 0, &rng)), 0);
        /* signed by the server key, without its certificate */
        ExpectIntGT((otherSz = pkcs7_sign_data(other, msgMax, data,
            sizeof(data), PKCS7_SIGN_NO_CERTS | PKCS7_SIGN_SERVER, &rng)), 0);
    }

    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    if (pkcs7 != NULL) {
        ExpectNotNull(pkcs7->verifyCert);
        pkcs7->content   = NULL;
        pkcs7->contentSz = 0;
    }
    ExpectIntNE(wc_PKCS7_VerifySignedData(pkcs7, other, (word32)otherSz), 0);
    if (pkcs7 != NULL) {
        ExpectNull(pkcs7->verifyCert);
        ExpectIntEQ(pkcs7->verifyCertSz, 0);
    }

    if (pkcs7 != NULL) {
        pkcs7->content   = NULL;
        pkcs7->contentSz = 0;
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    if (pkcs7 != NULL) {
        ExpectNotNull(pkcs7->verifyCert);
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, (byte*)degen,
        sizeof(degen)), 0);
    if (pkcs7 != NULL) {
        ExpectNull(pkcs7->verifyCert);
        ExpectIntEQ(pkcs7->verifyCertSz, 0);
    }

    wc_PKCS7_Free(pkcs7);
    XFREE(other, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(msg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* A certificate set longer than the message must not be read past its end. */
int test_wc_PKCS7_VerifySignedData_CertSetOverrun(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256)
    static const byte hdr[] = {
        0x30, 0x58,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
        0xa0, 0x4b, 0x30, 0x49, 0x02, 0x01, 0x01,
        0x31, 0x0d, 0x30, 0x0b,
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x30, 0x11,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
        0xa0, 0x04, 0x04, 0x02, 0x68, 0x69
    };
    /* message ends 32 bytes into the certificate */
    const word32 msgSz = (word32)sizeof(hdr) + 4 + 32;
    const word32 certSz = (word32)sizeof_client_cert_der_2048;
    wc_PKCS7* pkcs7 = NULL;
    byte* msg = NULL;

    ExpectIntEQ(msgSz, 2 + hdr[1]);
    ExpectNotNull(msg = (byte*)XMALLOC(sizeof(hdr) + 4 + certSz, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    if (msg != NULL) {
        XMEMCPY(msg, hdr, sizeof(hdr));
        msg[sizeof(hdr)]     = 0xa0;
        msg[sizeof(hdr) + 1] = 0x82;
        msg[sizeof(hdr) + 2] = (byte)(certSz >> 8);
        msg[sizeof(hdr) + 3] = (byte)certSz;
        XMEMCPY(msg + sizeof(hdr) + 4, client_cert_der_2048, certSz);
    }
    ExpectIntLT(wc_PKCS7_VerifySignedData(pkcs7, msg, msgSz), 0);
    if (pkcs7 != NULL) {
        ExpectIntEQ(pkcs7->singleCertSz, 0);
    }

    wc_PKCS7_Free(pkcs7);
    XFREE(msg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_PKCS7) && defined(ASN_BER_TO_DER) && !defined(NO_RSA) && \
    !defined(NO_SHA256) && defined(USE_CERT_BUFFERS_2048) && \
    defined(NO_PKCS7_STREAM)
/* Re-encode the outer ContentInfo SEQUENCE with an indefinite length. */
static int pkcs7_make_indef(byte* msg, int msgSz)
{
    if (msgSz < 4 || msg[0] != (ASN_SEQUENCE | ASN_CONSTRUCTED) ||
            msg[1] != (ASN_LONG_LENGTH | 2))
        return -1;
    XMEMMOVE(msg + 2, msg + 4, (word32)msgSz - 4);
    msg[1] = ASN_INDEF_LENGTH;
    msg[msgSz - 2] = 0;
    msg[msgSz - 1] = 0;
    return 0;
}
#endif

/* A verify drops the DER copy of a previous BER message and the references
 * into it. */
int test_wc_PKCS7_VerifySignedData_ReuseAfterBer(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && defined(ASN_BER_TO_DER) && !defined(NO_RSA) && \
    !defined(NO_SHA256) && defined(USE_CERT_BUFFERS_2048) && \
    defined(NO_PKCS7_STREAM)
    byte   data1[] = { 0x01, 0x02, 0x03 };
    byte   data2[] = { 0x04, 0x05, 0x06, 0x07 };
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte*  msg = NULL;
    byte*  inner = NULL;
    byte*  in = NULL;
    byte   hash[WC_SHA256_DIGEST_SIZE];
    int    msgSz = 0;
    int    innerSz = 0;
    word32 inSz = 0;
    word32 headSz = 0;
    word32 footSz = 0;
    word32 msgMax = sizeof_client_cert_der_2048 + FOURK_BUF;
#if MAX_PKCS7_CERTS > 3
    int    found = 0;
    int    c = 0;
    word32 i;
#endif

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(msg = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(inner = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);

    /* BER message without certificates, then a DER message */
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax, data1,
            sizeof(data1), PKCS7_SIGN_NO_CERTS, &rng)), 0);
        ExpectIntEQ(pkcs7_make_indef(msg, msgSz), 0);
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax, data2,
            sizeof(data2), 0, &rng)), 0);
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    if (pkcs7 != NULL) {
        ExpectIntEQ(pkcs7->contentSz, sizeof(data2));
        ExpectNotNull(pkcs7->content);
        if (pkcs7->content != NULL) {
            ExpectBufEQ(pkcs7->content, data2, sizeof(data2));
        }
    }

    /* msg is reused, so drop the content the last verify pointed into it */
    if (pkcs7 != NULL) {
        pkcs7->content   = NULL;
        pkcs7->contentSz = 0;
    }
    /* the certificates of a BER message go with its DER copy */
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax, data1,
            sizeof(data1), 0, &rng)), 0);
        ExpectIntEQ(pkcs7_make_indef(msg, msgSz), 0);
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax, data2,
            sizeof(data2), PKCS7_SIGN_NO_CERTS, &rng)), 0);
    }
    ExpectIntNE(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    if (pkcs7 != NULL) {
        ExpectNull(pkcs7->singleCert);
    }

#if MAX_PKCS7_CERTS > 3
    /* a certificate set that does not start with a certificate */
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax - 2, data1,
            sizeof(data1), 0, &rng)), 0);
    }
    ExpectIntGT((c = test_PKCS7_findBytes(msg, msgSz, client_cert_der_2048,
        sizeof_client_cert_der_2048)), 4);
    ExpectIntEQ(msg[c - 4], ASN_CONSTRUCTED | ASN_CONTEXT_SPECIFIC | 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(pkcs7_grow_outer(msg, 2), 0);
        ExpectIntEQ(pkcs7_grow_der_len(msg, (word32)c - 4, 2), 0);
    }
    if (EXPECT_SUCCESS()) {
        XMEMMOVE(msg + c + 2, msg + c, (word32)(msgSz - c));
        msg[c] = ASN_TAG_NULL;
        msg[c + 1] = 0;
        msgSz += 2;
        ExpectIntEQ(pkcs7_make_indef(msg, msgSz), 0);
    }
    if (pkcs7 != NULL) {
        pkcs7->content   = NULL;
        pkcs7->contentSz = 0;
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz),
        0);
    for (i = 0; pkcs7 != NULL && i < MAX_PKCS7_CERTS; i++) {
        if (pkcs7->cert[i] != NULL)
            found = 1;
    }
    ExpectIntEQ(found, 1);
    if (pkcs7 != NULL) {
        ExpectNull(pkcs7->singleCert);
    }
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax, data2,
            sizeof(data2), PKCS7_SIGN_NO_CERTS, &rng)), 0);
    }
    ExpectIntNE(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    for (i = 0; pkcs7 != NULL && i < MAX_PKCS7_CERTS; i++) {
        ExpectNull(pkcs7->cert[i]);
    }
#endif

    /* an input inside the DER copy of the previous message */
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((innerSz = pkcs7_sign_data(inner, msgMax, data2,
            sizeof(data2), 0, &rng)), 0);
    }
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax, inner,
            (word32)innerSz, 0, &rng)), 0);
        ExpectIntEQ(pkcs7_make_indef(msg, msgSz), 0);
    }
    if (pkcs7 != NULL) {
        pkcs7->content   = NULL;
        pkcs7->contentSz = 0;
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    if (pkcs7 != NULL) {
        in = pkcs7->content;
        inSz = pkcs7->contentSz;
    }
    ExpectIntEQ(inSz, (word32)innerSz);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, in, inSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* header and footer verify, with contentSz set by the caller */
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax, data1,
            sizeof(data1), 0, &rng)), 0);
        ExpectIntEQ(pkcs7_make_indef(msg, msgSz), 0);
    }
    if (pkcs7 != NULL) {
        pkcs7->content   = NULL;
        pkcs7->contentSz = 0;
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    ExpectIntEQ(wc_Sha256Hash(data2, sizeof(data2), hash), 0);
    headSz = msgMax;
    footSz = msgMax;
    ExpectIntEQ(pkcs7_sign_hdr_ftr(hash, sizeof(data2), msg, &headSz, inner,
        &footSz, &rng), 0);
    if (pkcs7 != NULL) {
        pkcs7->contentSz = sizeof(data2);
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hash, sizeof(hash), msg,
        headSz, inner, footSz), 0);

    /* a footer inside the DER copy of the previous message */
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((msgSz = pkcs7_sign_data(msg, msgMax, data1,
            sizeof(data1), 0, &rng)), 0);
        ExpectIntEQ(pkcs7_make_indef(msg, msgSz), 0);
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    if (pkcs7 != NULL) {
        in = pkcs7->content;
        inSz = pkcs7->contentSz;
        pkcs7->contentSz = sizeof(data2);
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, hash, sizeof(hash), inner,
        headSz, in, inSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* DER copy ends before the BER message */
    {
        byte berShort[] = {
            0x30, 0x80,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
            0x00, 0x00
        };

        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, berShort,
            (word32)sizeof(berShort)), WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    XFREE(inner, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(msg, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
/* return the SHA-256 messageDigest attribute value of the last verify */
static const byte* pkcs7_message_digest(const PKCS7* pkcs7)
{
    PKCS7DecodedAttrib* attrib;

    for (attrib = pkcs7->decodedAttrib; attrib != NULL; attrib = attrib->next) {
        if (attrib->valueSz == 2 + WC_SHA256_DIGEST_SIZE &&
                attrib->value[0] == ASN_OCTET_STRING &&
                attrib->value[1] == WC_SHA256_DIGEST_SIZE) {
            return attrib->value + 2;
        }
    }
    return NULL;
}
#endif

/* A caller hash inside memory that the verify frees is used as it was when
 * the verify started. */
int test_wc_PKCS7_VerifySignedData_HashFromOwnedBuf(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    byte   data[] = { 0x01, 0x02, 0x03, 0x04 };
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte*  inner = NULL;
    byte*  outer = NULL;
    const byte* md = NULL;
    word32 mdSz = 0;
    int    mdRet = 0;
    int    i;
#ifndef NO_PKCS7_STREAM
    int    ret = 0;
    word32 chunkSz;
    word32 off;
#endif
#if defined(ASN_BER_TO_DER) || !defined(NO_PKCS7_STREAM)
    byte   hash[WC_SHA256_DIGEST_SIZE];
#endif
    int    innerSz = 0;
    int    outerSz = 0;
    word32 msgMax = sizeof_client_cert_der_2048 + FOURK_BUF;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(inner = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(outer = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));

    /* hash from the messageDigest attribute of a no-certs verify verifies;
     * from its plainDigest, signature or content it fails SIG_VERIFY_E */
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((innerSz = pkcs7_sign_data(inner, msgMax, data,
            sizeof(data), PKCS7_SIGN_NO_CERTS, &rng)), 0);
        ExpectIntGT((outerSz = pkcs7_sign_data(outer, msgMax, data,
            sizeof(data), 0, &rng)), 0);
    }
    for (i = 0; i < 4; i++) {
        md = NULL;
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, inner, (word32)innerSz),
            WC_NO_ERR_TRACE(PKCS7_SIGNEEDS_CHECK));
        if (pkcs7 != NULL && i == 0) {
            md = pkcs7_message_digest(pkcs7);
            mdSz = WC_SHA256_DIGEST_SIZE;
            mdRet = 0;
        }
        else if (pkcs7 != NULL && i == 1) {
            md = pkcs7->plainDigest;
            mdSz = pkcs7->plainDigestSz;
            mdRet = WC_NO_ERR_TRACE(SIG_VERIFY_E);
        }
        else if (pkcs7 != NULL && i == 2) {
            md = pkcs7->signature;
            mdSz = WC_SHA256_DIGEST_SIZE;
            mdRet = WC_NO_ERR_TRACE(SIG_VERIFY_E);
        }
        else if (pkcs7 != NULL) {
            md = pkcs7->content;
            mdSz = pkcs7->contentSz;
            mdRet = WC_NO_ERR_TRACE(SIG_VERIFY_E);
        }
        ExpectNotNull(md);
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, md, mdSz, outer,
                (word32)outerSz, NULL, 0), mdRet);
        }
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

#ifndef NO_PKCS7_STREAM
    /* a chunked verify with the hash from the messageDigest attribute or from
     * the contentDynamic copy of the previous verify returns 0 */
    for (i = 0; i < 3; i++) {
        chunkSz = (i == 1) ? 64 : 1;
        md = NULL;
        mdSz = 0;
        if (i == 2) {
            ExpectIntEQ(wc_Sha256Hash(data, sizeof(data), hash), 0);
            if (EXPECT_SUCCESS()) {
                ExpectIntGT((innerSz = pkcs7_sign_data(inner, msgMax, hash,
                    sizeof(hash), PKCS7_SIGN_NO_CERTS, &rng)), 0);
            }
        }
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, inner, (word32)innerSz),
            WC_NO_ERR_TRACE(PKCS7_SIGNEEDS_CHECK));
        if (pkcs7 != NULL && i < 2) {
            md = pkcs7_message_digest(pkcs7);
            mdSz = WC_SHA256_DIGEST_SIZE;
        }
        else if (pkcs7 != NULL) {
            md = pkcs7->contentDynamic;
            mdSz = pkcs7->contentSz;
        }
        ExpectNotNull(md);
        ExpectIntEQ(mdSz, WC_SHA256_DIGEST_SIZE);
        ret = WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E);
        for (off = 0; EXPECT_SUCCESS() && off < (word32)outerSz &&
                ret == WC_NO_ERR_TRACE(WC_PKCS7_WANT_READ_E); off += chunkSz) {
            ret = wc_PKCS7_VerifySignedData_ex(pkcs7, md, mdSz, outer + off,
                min(chunkSz, (word32)outerSz - off), NULL, 0);
        }
        ExpectIntEQ(ret, 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }
#endif

#if defined(ASN_BER_TO_DER) && defined(NO_PKCS7_STREAM)
    /* hash from the content of a BER message, inside its DER copy, returns 0 */
    md = NULL;
    mdSz = 0;
    ExpectIntEQ(wc_Sha256Hash(data, sizeof(data), hash), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((innerSz = pkcs7_sign_data(inner, msgMax, hash,
            sizeof(hash), PKCS7_SIGN_NO_CERTS, &rng)), 0);
        ExpectIntEQ(pkcs7_make_indef(inner, innerSz), 0);
    }
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, inner, (word32)innerSz),
        WC_NO_ERR_TRACE(PKCS7_SIGNEEDS_CHECK));
    if (pkcs7 != NULL) {
        ExpectNotNull(pkcs7->der);
        md = pkcs7->content;
        mdSz = pkcs7->contentSz;
    }
    ExpectIntEQ(mdSz, sizeof(hash));
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, md, mdSz, outer,
            (word32)outerSz, NULL, 0), 0);
    }
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;
#endif

    /* a hash longer than any digest fails BAD_FUNC_ARG */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData_ex(pkcs7, inner,
        WC_MAX_DIGEST_SIZE + 1, outer, (word32)outerSz, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wc_PKCS7_Free(pkcs7);
    XFREE(outer, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(inner, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* An input inside a buffer the object owns is refused, and a content pointer
 * left inside one is dropped. */
int test_wc_PKCS7_VerifySignedData_NestedSameObject(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    byte   data[] = { 0x01, 0x02, 0x03, 0x04 };
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte*  inner = NULL;
    byte*  outer = NULL;
    byte*  split = NULL;
    byte*  in = NULL;
    int    innerSz = 0;
    int    outerSz = 0;
    int    splitSz = 0;
    word32 inSz = 0;
    word32 msgMax = 2 * sizeof_client_cert_der_2048 + FOURK_BUF;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(inner = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(outer = (byte*)XMALLOC(msgMax, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(split = (byte*)XMALLOC(msgMax + 8, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((innerSz = pkcs7_sign_data(inner, msgMax, data,
            sizeof(data), 0, &rng)), 0);
    }
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((outerSz = pkcs7_sign_data(outer, msgMax, inner,
            (word32)innerSz, 0, &rng)), 0);
    }
    if (EXPECT_SUCCESS()) {
        ExpectIntGT((splitSz = pkcs7_split_content(split, outer, outerSz,
            (word32)innerSz, 2)), 0);
    }

    /* a nested verify of the content returns 0 from the caller's buffer
     * without streaming and BAD_FUNC_ARG from the stream copy */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, outer, (word32)outerSz), 0);
    if (pkcs7 != NULL) {
        in = pkcs7->content;
        inSz = pkcs7->contentSz;
        pkcs7->content   = NULL;
        pkcs7->contentSz = 0;
    }
    ExpectIntEQ(inSz, (word32)innerSz);
#ifdef NO_PKCS7_STREAM
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, in, inSz), 0);
    if (pkcs7 != NULL) {
        ExpectIntEQ(pkcs7->contentSz, sizeof(data));
    }
#else
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, in + 1, inSz - 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    if (pkcs7 != NULL) {
        pkcs7->content   = in + 1;
        pkcs7->contentSz = 1;
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, outer, (word32)outerSz), 0);
    if (pkcs7 != NULL) {
        ExpectIntEQ(pkcs7->contentSz, (word32)innerSz);
    }
#endif
    wc_PKCS7_Free(pkcs7);
    pkcs7 = NULL;

    /* a nested verify of content joined from two parts fails BAD_FUNC_ARG */
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, NULL, 0), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, split, (word32)splitSz), 0);
    if (pkcs7 != NULL) {
        in = pkcs7->content;
        inSz = pkcs7->contentSz;
        pkcs7->content   = NULL;
        pkcs7->contentSz = 0;
    }
    ExpectIntEQ(inSz, (word32)innerSz);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, in + 1, inSz - 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    if (pkcs7 != NULL) {
        pkcs7->content   = in + 1;
        pkcs7->contentSz = 1;
    }
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, split, (word32)splitSz), 0);
    if (pkcs7 != NULL) {
        ExpectIntEQ(pkcs7->contentSz, (word32)innerSz);
    }

    wc_PKCS7_Free(pkcs7);
    XFREE(split, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(outer, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(inner, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}


/* An attribute is found by its whole OID, not by a prefix, and only in the
 * message verified last. */
int test_wc_PKCS7_VerifySignedData_AttribLookup(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte   msg[FOURK_BUF];
    int    msgSz = 0;
    byte   data[] = "signed attribute lookup";
    byte   out[8];
    word32 outSz;
    byte   digest[WC_SHA256_DIGEST_SIZE + 2];
    byte   filler[60];
    int    dfltAttribs = WOLFSSL_CONTENT_TYPE_ATTRIBUTE |
                         WOLFSSL_MESSAGE_DIGEST_ATTRIBUTE;
    static const byte oid[]     = { 0x06, 0x03, 0x2a, 0x03, 0x04 };
    static const byte oidExt[]  = { 0x06, 0x04, 0x2a, 0x03, 0x04, 0x01 };
    static const byte mdExt[]   = { 0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7,
                                    0x0d, 0x01, 0x09, 0x04, 0x01 };
    static const byte value[]    = { 0x04, 0x01, 0x0a };
    static const byte valueExt[] = { 0x04, 0x01, 0x0b };
    PKCS7Attrib attribs[2];

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(attribs, 0, sizeof(attribs));
    attribs[0].oid     = oid;
    attribs[0].oidSz   = (word32)sizeof(oid);
    attribs[0].value   = value;
    attribs[0].valueSz = (word32)sizeof(value);
    attribs[1].oid     = oidExt;
    attribs[1].oidSz   = (word32)sizeof(oidExt);
    attribs[1].value   = valueExt;
    attribs[1].valueSz = (word32)sizeof(valueExt);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* both present, each gives its own value */
    ExpectIntGT(msgSz = pkcs7_sign_data_attribs(msg, (word32)sizeof(msg), data,
        (word32)sizeof(data), PKCS7_SIGN_NO_CERTS, attribs, 2, dfltAttribs,
        &rng), 0);
    ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
    ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
        sizeof_client_cert_der_2048), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wc_PKCS7_GetAttributeValue(pkcs7, oid + 2,
        (word32)sizeof(oid) - 2, out, &outSz), (int)sizeof(value));
    ExpectBufEQ(out, value, sizeof(value));
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wc_PKCS7_GetAttributeValue(pkcs7, oidExt + 2,
        (word32)sizeof(oidExt) - 2, out, &outSz), (int)sizeof(valueExt));
    ExpectBufEQ(out, valueExt, sizeof(valueExt));
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wc_PKCS7_GetAttributeValue(pkcs7, oid + 2, 0, out, &outSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));

    /* same object, a message with the shorter OID only */
    ExpectIntGT(msgSz = pkcs7_sign_data_attribs(msg, (word32)sizeof(msg), data,
        (word32)sizeof(data), PKCS7_SIGN_NO_CERTS, attribs, 1, dfltAttribs,
        &rng), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wc_PKCS7_GetAttributeValue(pkcs7, oid + 2,
        (word32)sizeof(oid) - 2, out, &outSz), (int)sizeof(value));
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wc_PKCS7_GetAttributeValue(pkcs7, oidExt + 2,
        (word32)sizeof(oidExt) - 2, out, &outSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));

    /* an OID that extends messageDigest is not the messageDigest */
    filler[0] = ASN_OCTET_STRING;
    filler[1] = (byte)(sizeof(filler) - 2);
    XMEMSET(filler + 2, 0, sizeof(filler) - 2);
    attribs[0].oid     = mdExt;
    attribs[0].oidSz   = (word32)sizeof(mdExt);
    attribs[0].value   = filler;
    attribs[0].valueSz = (word32)sizeof(filler);
    ExpectIntGT(msgSz = pkcs7_sign_data_attribs(msg, (word32)sizeof(msg), data,
        (word32)sizeof(data), PKCS7_SIGN_NO_CERTS, attribs, 1, dfltAttribs,
        &rng), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);

    /* nor does it stand in for one, or the one of the last message */
    digest[0] = ASN_OCTET_STRING;
    digest[1] = WC_SHA256_DIGEST_SIZE;
    ExpectIntEQ(wc_Sha256Hash(data, (word32)sizeof(data), digest + 2), 0);
    attribs[0].value   = digest;
    attribs[0].valueSz = (word32)sizeof(digest);
    ExpectIntGT(msgSz = pkcs7_sign_data_attribs(msg, (word32)sizeof(msg), data,
        (word32)sizeof(data), PKCS7_SIGN_NO_CERTS, attribs, 1,
        WOLFSSL_CONTENT_TYPE_ATTRIBUTE, &rng), 0);
    ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));

    wc_PKCS7_Free(pkcs7);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* A message held in an attribute of the last one is refused by the object that
 * owns the attribute, as decoding it would free it. */
int test_wc_PKCS7_DecodedAttribAsInput(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PKCS7) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048)
    PKCS7* pkcs7 = NULL;
    WC_RNG rng;
    byte   inner[2048];
    byte   msg[FOURK_BUF];
    byte   data[] = "message in an attribute";
    byte   out[256];
    int    innerSz = 0;
    int    msgSz = 0;
    int    type;
    int    expected = WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    static const byte oid[]   = { 0x06, 0x03, 0x2a, 0x03, 0x04 };
#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256) && \
    !defined(NO_PKCS7_ENCRYPTED_DATA)
    static const byte value[] = { 0x04, 0x01, 0x0a };
    byte   key[32];
#endif
    PKCS7Attrib attrib;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&attrib, 0, sizeof(attrib));
    attrib.oid   = oid;
    attrib.oidSz = (word32)sizeof(oid);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* SignedData, AuthEnvelopedData and EncryptedData in the attribute, or with
     * the attribute as output, then the attribute as detached content */
    for (type = 0; type < 4; type++) {
        innerSz = 0;
        if (type == 0 || type == 3) {
            ExpectIntGT(innerSz = pkcs7_sign_data_attribs(inner,
                (word32)sizeof(inner), data, (word32)sizeof(data),
                PKCS7_SIGN_NO_CERTS, NULL, 0, WOLFSSL_NO_ATTRIBUTES, &rng), 0);
        }
    #if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128)
        if (type == 1) {
            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7,
                (byte*)client_cert_der_2048, sizeof_client_cert_der_2048), 0);
            if (pkcs7 != NULL) {
                pkcs7->content    = data;
                pkcs7->contentSz  = (word32)sizeof(data);
                pkcs7->contentOID = DATA;
                pkcs7->encryptOID = AES128GCMb;
            }
            ExpectIntGT(innerSz = wc_PKCS7_EncodeAuthEnvelopedData(pkcs7,
                inner, (word32)sizeof(inner)), 0);
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }
    #endif
    #if !defined(NO_AES) && defined(HAVE_AES_CBC) && \
        defined(WOLFSSL_AES_256) && !defined(NO_PKCS7_ENCRYPTED_DATA)
        if (type == 2) {
            PKCS7Attrib unprot;

            XMEMSET(key, 0x5a, sizeof(key));
            unprot         = attrib;
            unprot.value   = value;
            unprot.valueSz = (word32)sizeof(value);
            ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
            if (pkcs7 != NULL) {
                pkcs7->rng                  = &rng;
                pkcs7->content              = data;
                pkcs7->contentSz            = (word32)sizeof(data);
                pkcs7->contentOID           = DATA;
                pkcs7->encryptOID           = AES256CBCb;
                pkcs7->encryptionKey        = key;
                pkcs7->encryptionKeySz      = (word32)sizeof(key);
                pkcs7->unprotectedAttribs   = &unprot;
                pkcs7->unprotectedAttribsSz = 1;
            }
            ExpectIntGT(innerSz = wc_PKCS7_EncodeEncryptedData(pkcs7, inner,
                (word32)sizeof(inner)), 0);
            wc_PKCS7_Free(pkcs7);
            pkcs7 = NULL;
        }
    #endif
        if (EXPECT_FAIL() || innerSz == 0) {
            continue;
        }

        attrib.value   = inner;
        attrib.valueSz = (word32)innerSz;
        ExpectIntGT(msgSz = pkcs7_sign_data_attribs(msg, (word32)sizeof(msg),
            data, (word32)sizeof(data), PKCS7_SIGN_NO_CERTS, &attrib, 1,
            WOLFSSL_CONTENT_TYPE_ATTRIBUTE | WOLFSSL_MESSAGE_DIGEST_ATTRIBUTE,
            &rng), 0);
        ExpectNotNull(pkcs7 = wc_PKCS7_New(HEAP_HINT, testDevId));
        ExpectIntEQ(wc_PKCS7_InitWithCert(pkcs7, (byte*)client_cert_der_2048,
            sizeof_client_cert_der_2048), 0);
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
        if (pkcs7 != NULL) {
            PKCS7DecodedAttrib* held = pkcs7->decodedAttrib;

            while (held != NULL && held->valueSz != (word32)innerSz) {
                held = held->next;
            }
            ExpectNotNull(held);
            if (held != NULL && type == 0) {
                ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, held->value,
                    held->valueSz), expected);
                ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, held->oid,
                    held->oidSz), expected);
            }
        #ifdef HAVE_AESGCM
            if (held != NULL && type == 1) {
                ExpectIntEQ(wc_PKCS7_SetKey(pkcs7, (byte*)client_key_der_2048,
                    sizeof_client_key_der_2048), 0);
                ExpectIntEQ(wc_PKCS7_DecodeAuthEnvelopedData(pkcs7,
                    held->value, held->valueSz, out, (word32)sizeof(out)),
                    expected);
                ExpectIntEQ(wc_PKCS7_DecodeAuthEnvelopedData(pkcs7, inner,
                    (word32)innerSz, held->value, held->valueSz), expected);
            }
        #endif
        #if !defined(NO_AES) && defined(HAVE_AES_CBC) && \
            defined(WOLFSSL_AES_256) && !defined(NO_PKCS7_ENCRYPTED_DATA)
            if (held != NULL && type == 2) {
                pkcs7->encryptionKey   = key;
                pkcs7->encryptionKeySz = (word32)sizeof(key);
                ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, held->value,
                    held->valueSz, out, (word32)sizeof(out)), expected);
                ExpectIntEQ(wc_PKCS7_DecodeEncryptedData(pkcs7, inner,
                    (word32)innerSz, held->value, held->valueSz), expected);
            }
        #endif
            if (held != NULL && type == 3) {
                pkcs7->content   = held->value;
                pkcs7->contentSz = held->valueSz;
                ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg,
                    (word32)msgSz), expected);
                pkcs7->content   = NULL;
                pkcs7->contentSz = 0;
            }
        }
        /* the object is still usable */
        ExpectIntEQ(wc_PKCS7_VerifySignedData(pkcs7, msg, (word32)msgSz), 0);
        wc_PKCS7_Free(pkcs7);
        pkcs7 = NULL;
    }

    (void)out;
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}
