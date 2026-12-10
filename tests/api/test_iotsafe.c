/* test_iotsafe.c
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

#ifdef WOLFSSL_IOTSAFE
    #include <wolfssl/wolfcrypt/asn.h>
    #include <wolfssl/wolfcrypt/port/iotsafe/iotsafe.h>
#endif
#include <tests/api/api.h>
#include <tests/api/test_iotsafe.h>

#ifdef WOLFSSL_IOTSAFE

#define TEST_CSIM_LINE_SZ 1024   /* parser line buffer in iotsafe.c */

/* Replies to the AT+CSIM commands, in order. Others get OK, or nothing. */
static const char* test_csim_replies[3];
static int test_csim_reply_sz[3];
static int test_csim_idx;
static const char* test_csim_rx;
static int test_csim_rx_sz;
static int test_csim_no_nul;

static int test_csim_write(const char* buf, int len)
{
    if (XSTRNCMP(buf, "AT+CSIM=", 8) != 0) {
        test_csim_rx = "OK\r\n";
        test_csim_rx_sz = 4;
    }
    else if (test_csim_idx < (int)XELEM_CNT(test_csim_replies) &&
             test_csim_replies[test_csim_idx] != NULL) {
        test_csim_rx = test_csim_replies[test_csim_idx];
        test_csim_rx_sz = test_csim_reply_sz[test_csim_idx];
        test_csim_idx++;
    }
    else {
        test_csim_rx = "ERROR\r\n";
        test_csim_rx_sz = 7;
    }
    return len;
}

static int test_csim_read(char* buf, int len)
{
    int sz = 0;

    if (test_csim_rx != NULL) {
        sz = (int)min((word32)len, (word32)test_csim_rx_sz);
        XMEMCPY(buf, test_csim_rx, (size_t)sz);
        if (!test_csim_no_nul && (sz < len))
            buf[sz] = '\0';
        test_csim_rx = NULL;
    }
    return sz;
}

static void test_csim_set(int idx, const char* reply, int sz)
{
    if (idx == 0)
        XMEMSET(test_csim_replies, 0, sizeof(test_csim_replies));
    test_csim_replies[idx] = reply;
    test_csim_reply_sz[idx] = sz;
    test_csim_idx = 0;
}

#define TEST_CSIM_SET(idx, str) \
    test_csim_set((idx), (str), (int)XSTRLEN(str))

/* Response of exactly len characters after "+CSIM:" with no closing quote. */
static void test_csim_unterminated(char* buf, int len)
{
    XMEMSET(buf, 'A', (size_t)len);
    XMEMCPY(buf, "+CSIM: 9,\"", 10);
    buf[len] = '\0';
}
#endif /* WOLFSSL_IOTSAFE */

int test_wolfIoTSafe_CsimResponse(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_IOTSAFE
    static char big[4096];
    byte out[8];
    byte expected[8] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
#ifdef HAVE_ECC
    ecc_key key;
    byte sig[6 + 2 * IOTSAFE_ECC_KSIZE];
    byte hash[IOTSAFE_ECC_KSIZE];
    byte keyId = 1;
    int res;
#endif

    wolfIoTSafe_SetCSIM_write_cb(test_csim_write);
    wolfIoTSafe_SetCSIM_read_cb(test_csim_read);

    /* first use loads the applet */
    TEST_CSIM_SET(0, "+CSIM: 4,\"9000\"\r\n\r\nOK\r\n");
    TEST_CSIM_SET(1, "+CSIM: 20,\"01020304050607089000\"\r\n\r\nOK\r\n");
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wolfIoTSafe_GetRandom(out, sizeof(out)), 0);
    ExpectBufEQ(out, expected, sizeof(out));

    /* response read back with GET RESPONSE */
    TEST_CSIM_SET(0, "+CSIM: 4,\"610A\"\r\n\r\nOK\r\n");
    TEST_CSIM_SET(1, "+CSIM: 20,\"01020304050607089000\"\r\n\r\nOK\r\n");
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wolfIoTSafe_GetRandom(out, sizeof(out)), 0);
    ExpectBufEQ(out, expected, sizeof(out));

    /* status word only */
    TEST_CSIM_SET(0, "+CSIM: 4,\"9000\"\r\n\r\nOK\r\n");
    ExpectIntEQ(wolfIoTSafe_GetRandom(out, sizeof(out)),
        WC_NO_ERR_TRACE(WC_HW_E));
    TEST_CSIM_SET(0, "+CSIM: 4,\"6A88\"\r\n\r\nOK\r\n");
    ExpectIntEQ(wolfIoTSafe_GetRandom(out, sizeof(out)),
        WC_NO_ERR_TRACE(WC_HW_E));

    /* no closing quote */
    TEST_CSIM_SET(0, "+CSIM:\"");
    ExpectIntEQ(wolfIoTSafe_GetRandom(out, sizeof(out)),
        WC_NO_ERR_TRACE(WC_HW_E));
    TEST_CSIM_SET(0, "+CSIM: 20,\"0102030405060708");
    ExpectIntEQ(wolfIoTSafe_GetRandom(out, sizeof(out)),
        WC_NO_ERR_TRACE(WC_HW_E));

    /* opening quote only at the end of a full parser line */
    XMEMSET(big, ' ', sizeof(big));
    XMEMCPY(big, "+CSIM:", 6);
    big[TEST_CSIM_LINE_SZ - 2] = '"';
    test_csim_set(0, big, TEST_CSIM_LINE_SZ + 16);
    ExpectIntEQ(wolfIoTSafe_GetRandom(out, sizeof(out)),
        WC_NO_ERR_TRACE(WC_HW_E));

    /* "61" as the last characters of a full parser line */
    XMEMSET(big, ' ', sizeof(big));
    XMEMCPY(big, "+CSIM:", 6);
    XMEMCPY(big + TEST_CSIM_LINE_SZ - 4, "\"61", 3);
    test_csim_set(0, big, TEST_CSIM_LINE_SZ + 16);
    ExpectIntEQ(wolfIoTSafe_GetRandom(out, sizeof(out)),
        WC_NO_ERR_TRACE(WC_HW_E));

    /* shorter read must not see the tail of the previous response */
    test_csim_no_nul = 1;
    TEST_CSIM_SET(0, "+CSIM: 20,\"01020304050607089000\"\r\n\r\nOK\r\n");
    ExpectIntEQ(wolfIoTSafe_GetRandom(out, sizeof(out)), 0);
    TEST_CSIM_SET(0, "+CSIM: 20,\"0102030405060708");
    ExpectIntEQ(wolfIoTSafe_GetRandom(out, sizeof(out)),
        WC_NO_ERR_TRACE(WC_HW_E));
    test_csim_no_nul = 0;

    /* longer than the parser line and than the read buffer */
    test_csim_unterminated(big, TEST_CSIM_LINE_SZ + 16);
    test_csim_set(0, big, TEST_CSIM_LINE_SZ + 16);
    ExpectIntEQ(wolfIoTSafe_GetRandom(out, sizeof(out)),
        WC_NO_ERR_TRACE(WC_HW_E));
    test_csim_unterminated(big, (int)sizeof(big) - 1);
    test_csim_set(0, big, (int)sizeof(big) - 1);
    ExpectIntEQ(wolfIoTSafe_GetRandom(out, sizeof(out)),
        WC_NO_ERR_TRACE(WC_HW_E));

#ifdef HAVE_ECC
    /* TLV at the end of the response claiming more data */
    XMEMSET(big, '0', sizeof(big));
    XMEMCPY(big, "+CSIM:\"", 7);
    XMEMCPY(big + 1011, "34450010\"", 10);
    test_csim_set(0, big, 1020);
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntLT(wc_iotsafe_ecc_import_public(&key, keyId), 0);

    /* signature good, signature bad, response cut short */
    XMEMSET(sig, 1, sizeof(sig));
    sig[0] = ASN_SEQUENCE | ASN_CONSTRUCTED;
    sig[1] = 4 + 2 * IOTSAFE_ECC_KSIZE;
    sig[2] = ASN_INTEGER;
    sig[3] = IOTSAFE_ECC_KSIZE;
    sig[4 + IOTSAFE_ECC_KSIZE] = ASN_INTEGER;
    sig[5 + IOTSAFE_ECC_KSIZE] = IOTSAFE_ECC_KSIZE;
    XMEMSET(hash, 2, sizeof(hash));
    TEST_CSIM_SET(0, "OK\r\n");
    TEST_CSIM_SET(1, "+CSIM: 4,\"9000\"\r\n");
    TEST_CSIM_SET(2, "OK\r\n");
    res = 0;
    ExpectIntEQ(wc_iotsafe_ecc_verify_hash(sig, sizeof(sig), hash,
        sizeof(hash), &res, keyId), 0);
    ExpectIntEQ(res, 1);
    TEST_CSIM_SET(1, "+CSIM: 4,\"6D01\"\r\n");
    res = 1;
    ExpectIntEQ(wc_iotsafe_ecc_verify_hash(sig, sizeof(sig), hash,
        sizeof(hash), &res, keyId), 0);
    ExpectIntEQ(res, 0);
    TEST_CSIM_SET(1, "+CSIM: \"");
    res = 1;
    (void)wc_iotsafe_ecc_verify_hash(sig, sizeof(sig), hash, sizeof(hash),
        &res, keyId);
    ExpectIntEQ(res, 0);
#endif

    wolfIoTSafe_SetCSIM_write_cb(NULL);
    wolfIoTSafe_SetCSIM_read_cb(NULL);
#endif
    return EXPECT_RESULT();
}
