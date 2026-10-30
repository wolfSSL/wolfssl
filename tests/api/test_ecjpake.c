/* test_ecjpake.c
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

#include <wolfssl/wolfcrypt/ecjpake.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/types.h>
#include <tests/api/api.h>
#include <tests/api/test_ecjpake.h>

#ifdef WOLFCRYPT_HAVE_ECJPAKE
static const byte ecjpakePw[] = { 'p', 'a', 's', 's' };
#endif

int test_wc_EcJpake_LongSecret(void)
{
    EXPECT_DECLS;
#ifdef WOLFCRYPT_HAVE_ECJPAKE
    static const word32 sizes[] = { 33, 62, 63, 1100 };
    /* First sizes[i] octets of secret modulo the order of P-256. */
    static const byte reduced[][WC_ECJPAKE_FIELD_SZ] = {
        {
            0x08, 0x0f, 0x16, 0x1e, 0x24, 0x2b, 0x32, 0x38,
            0x40, 0x47, 0x4e, 0x55, 0x5c, 0x63, 0x6a, 0x71,
            0xbb, 0x98, 0x8b, 0xdf, 0xed, 0x84, 0x04, 0x24,
            0xbc, 0xfd, 0xf4, 0x02, 0xd0, 0x70, 0xb5, 0x90
        },
        {
            0xaf, 0x7f, 0xf6, 0xca, 0x39, 0xfc, 0xbf, 0x00,
            0x80, 0x90, 0x6b, 0x23, 0x12, 0x56, 0x00, 0x2c,
            0x9b, 0xdb, 0x2a, 0x81, 0x5c, 0xf8, 0x7b, 0xf2,
            0x28, 0xba, 0x0a, 0x57, 0x93, 0x68, 0x79, 0x74
        },
        {
            0x7f, 0xf6, 0xca, 0xe8, 0xfc, 0xbe, 0xff, 0xd1,
            0x90, 0x6b, 0x23, 0x12, 0x56, 0x00, 0x2c, 0xc9,
            0xb9, 0x45, 0x24, 0xa7, 0xbf, 0x56, 0x95, 0x46,
            0x1e, 0x08, 0xbc, 0x48, 0xe0, 0xb2, 0xf2, 0x54
        },
        {
            0x9a, 0x9d, 0x92, 0xfc, 0xdd, 0x9d, 0x50, 0x7e,
            0xb0, 0x9a, 0xa4, 0xec, 0x61, 0xb3, 0xff, 0x62,
            0xd7, 0x03, 0xab, 0x09, 0x33, 0xcd, 0x6a, 0x9e,
            0x5f, 0xa3, 0xe3, 0xef, 0xda, 0x56, 0x56, 0xc1
        }
    };
    EcJpake cli;
    EcJpake srv;
    WC_RNG rng;
    byte secret[1100];
    byte msg[WC_ECJPAKE_ROUND1_SZ];
    byte cliSecret[WC_ECJPAKE_SECRET_SZ];
    byte srvSecret[WC_ECJPAKE_SECRET_SZ];
    word32 sz;
    word32 i;

    for (i = 0; i < (word32)sizeof(secret); i++) {
        secret[i] = (byte)(i * 7 + 1);
    }
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; i < (word32)XELEM_CNT(sizes); i++) {
        XMEMSET(&cli, 0, sizeof(cli));
        XMEMSET(&srv, 0, sizeof(srv));
        XMEMSET(cliSecret, 0, sizeof(cliSecret));
        XMEMSET(srvSecret, 1, sizeof(srvSecret));

        ExpectIntEQ(wc_EcJpakeInit(&cli, WC_ECJPAKE_CLIENT, ECC_SECP256R1,
            secret, sizes[i], HEAP_HINT, INVALID_DEVID), 0);
        ExpectIntEQ(wc_EcJpakeInit(&srv, WC_ECJPAKE_SERVER, ECC_SECP256R1,
            reduced[i], sizeof(reduced[i]), HEAP_HINT, INVALID_DEVID), 0);

        sz = sizeof(msg);
        ExpectIntEQ(wc_EcJpakeWriteRound1(&cli, &rng, msg, &sz), 0);
        ExpectIntEQ(wc_EcJpakeReadRound1(&srv, msg, sz), 0);
        sz = sizeof(msg);
        ExpectIntEQ(wc_EcJpakeWriteRound1(&srv, &rng, msg, &sz), 0);
        ExpectIntEQ(wc_EcJpakeReadRound1(&cli, msg, sz), 0);
        sz = sizeof(msg);
        ExpectIntEQ(wc_EcJpakeWriteRound2(&srv, &rng, msg, &sz), 0);
        ExpectIntEQ(wc_EcJpakeReadRound2(&cli, msg, sz), 0);
        sz = sizeof(msg);
        ExpectIntEQ(wc_EcJpakeWriteRound2(&cli, &rng, msg, &sz), 0);
        ExpectIntEQ(wc_EcJpakeReadRound2(&srv, msg, sz), 0);

        sz = sizeof(cliSecret);
        ExpectIntEQ(wc_EcJpakeDeriveSecret(&cli, &rng, cliSecret, &sz), 0);
        sz = sizeof(srvSecret);
        ExpectIntEQ(wc_EcJpakeDeriveSecret(&srv, &rng, srvSecret, &sz), 0);
        ExpectBufEQ(cliSecret, srvSecret, WC_ECJPAKE_SECRET_SZ);

        wc_EcJpakeFree(&cli);
        wc_EcJpakeFree(&srv);
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

int test_wc_EcJpake_SetRound1Keys(void)
{
    EXPECT_DECLS;
#ifdef WOLFCRYPT_HAVE_ECJPAKE
    EcJpake jp;
    WC_RNG rng;
    static const byte x1[] = { 0x05 };
    static const byte x2[] = { 0x07 };
    static const byte zero[] = { 0x00 };
    /* Order of the P-256 base point. */
    static const byte order[WC_ECJPAKE_FIELD_SZ] = {
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
        0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51
    };

    XMEMSET(&jp, 0, sizeof(jp));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_EcJpakeInit(&jp, WC_ECJPAKE_CLIENT, ECC_SECP256R1,
        ecjpakePw, sizeof(ecjpakePw), HEAP_HINT, INVALID_DEVID), 0);

    ExpectIntEQ(wc_EcJpakeSetRound1Keys(NULL, &rng, x1, sizeof(x1), x2,
        sizeof(x2)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeSetRound1Keys(&jp, &rng, x1, sizeof(x1), NULL,
        sizeof(x2)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeSetRound1Keys(&jp, &rng, x1, 0, x2, sizeof(x2)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeSetRound1Keys(&jp, &rng, x1, sizeof(x1), x2, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeSetRound1Keys(&jp, &rng, x1, sizeof(x1), zero,
        sizeof(zero)), WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    ExpectIntEQ(wc_EcJpakeSetRound1Keys(&jp, &rng, order, sizeof(order), x2,
        sizeof(x2)), WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));

    ExpectIntEQ(wc_EcJpakeSetRound1Keys(&jp, &rng, x1, sizeof(x1), x2,
        sizeof(x2)), 0);

    wc_EcJpakeFree(&jp);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

int test_wc_EcJpake_BadArgs(void)
{
    EXPECT_DECLS;
#ifdef WOLFCRYPT_HAVE_ECJPAKE
    EcJpake cli;
    EcJpake srv;
    WC_RNG rng;
    byte msg[WC_ECJPAKE_ROUND1_SZ];
    byte cliSecret[WC_ECJPAKE_SECRET_SZ];
    byte srvSecret[WC_ECJPAKE_SECRET_SZ];
    word32 sz = sizeof(msg);

    XMEMSET(&cli, 0, sizeof(cli));
    XMEMSET(&srv, 0, sizeof(srv));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(msg, 0, sizeof(msg));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_EcJpakeInit(&cli, WC_ECJPAKE_CLIENT, ECC_SECP256R1,
        ecjpakePw, sizeof(ecjpakePw), HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_EcJpakeInit(&srv, WC_ECJPAKE_SERVER, ECC_SECP256R1,
        ecjpakePw, sizeof(ecjpakePw), HEAP_HINT, INVALID_DEVID), 0);

    ExpectIntEQ(wc_EcJpakeWriteRound1(NULL, &rng, msg, &sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeWriteRound1(&cli, &rng, msg, &sz), 0);
    ExpectIntEQ(wc_EcJpakeReadRound1(NULL, msg, sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeReadRound1(&srv, msg, sz), 0);
    sz = sizeof(msg);
    ExpectIntEQ(wc_EcJpakeWriteRound1(&srv, &rng, msg, &sz), 0);
    ExpectIntEQ(wc_EcJpakeReadRound1(&cli, msg, sz), 0);

    sz = sizeof(msg);
    ExpectIntEQ(wc_EcJpakeWriteRound2(NULL, &rng, msg, &sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeWriteRound2(&srv, &rng, NULL, &sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeWriteRound2(&srv, &rng, msg, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeWriteRound2(&srv, &rng, msg, &sz), 0);
    ExpectIntEQ(wc_EcJpakeReadRound2(NULL, msg, sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeReadRound2(&cli, msg, sz), 0);
    sz = sizeof(msg);
    ExpectIntEQ(wc_EcJpakeWriteRound2(&cli, &rng, msg, &sz), 0);
    ExpectIntEQ(wc_EcJpakeReadRound2(&srv, msg, sz), 0);

    sz = sizeof(cliSecret);
    ExpectIntEQ(wc_EcJpakeDeriveSecret(NULL, &rng, cliSecret, &sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeDeriveSecret(&cli, &rng, NULL, &sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeDeriveSecret(&cli, &rng, cliSecret, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeDeriveSecret(&cli, &rng, cliSecret, &sz), 0);
    sz = sizeof(srvSecret);
    ExpectIntEQ(wc_EcJpakeDeriveSecret(&srv, &rng, srvSecret, &sz), 0);
    ExpectBufEQ(cliSecret, srvSecret, WC_ECJPAKE_SECRET_SZ);

    wc_EcJpakeFree(&cli);
    wc_EcJpakeFree(&srv);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}
