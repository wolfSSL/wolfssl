/* test_eccsi.c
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

#include <wolfssl/wolfcrypt/eccsi.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/types.h>
#include <tests/api/api.h>
#include <tests/api/test_eccsi.h>

/*
 * MC/DC: argument/bounds/state-validation decisions in
 * wolfcrypt/src/eccsi.c's public (WOLFSSL_API) functions.  All curve
 * work uses NIST P-256 (key size 32 bytes), matching wolfcrypt/test's
 * eccsi_test().
 *
 * Two persistent EccsiKey objects are used through most of this test to
 * reach the "ECC_PRIVATEKEY" and "ECC_PUBLICKEY" halves of the repeated
 *     (key->ecc.type != ECC_PRIVATEKEY) && (key->ecc.type != ECC_PUBLICKEY)
 * state-validation pattern:
 *   keyPriv - wc_InitEccsiKey() + wc_MakeEccsiKey() -> type ECC_PRIVATEKEY
 *   keyPub  - wc_InitEccsiKey() + wc_ImportEccsiPublicKey() -> ECC_PUBLICKEY
 * A third, keyState0, is only wc_InitEccsiKey()'d (type left at 0 by the
 * XMEMSET in Init) so it is neither, isolating the state check's true
 * (BAD_STATE_E) leg.
 *
 * Two decisions are structurally unreachable through the public API and
 * are not exercised here (see the closing notes in the assistant's
 * report rather than forced/whiteboxed):
 *   - wc_HashEccsiId()'s "curveSz < 0" leg (eccsi.c ~line 1645): dp->id
 *     is always a curve that wc_ecc_get_curve_size_from_id() accepts
 *     once wc_ecc_set_curve() has succeeded.
 *   - wc_ValidateEccsiPair()'s and wc_VerifyEccsiHash()'s trailing
 *     "if (valid/verified != NULL)" (eccsi.c ~lines 1547, 2303): both
 *     functions already return early via a prior "== NULL" check on the
 *     same out-param, so by the time these lines run the pointer is
 *     always non-NULL.
 */
int test_wc_Eccsi_DecisionCoverage(void)
{
    EXPECT_DECLS;
#ifdef WOLFCRYPT_HAVE_ECCSI
    EccsiKey keyPriv;
    EccsiKey keyPub;
    EccsiKey keyState0;
    EccsiKey keyScratch;
    WC_RNG rng;
    mp_int ssk;
    mp_int decSsk;
    ecc_point* pvt = NULL;
    ecc_point* badPvt = NULL;
    ecc_point* decPvt = NULL;
    char mail[] = "test@wolfssl.com";
    byte* id = (byte*)mail;
    word32 idSz;
    byte data[256];
    word32 sz;
    byte keyBuf[32 * 3];
    word32 keyBufSz;
    byte privBuf[32];
    word32 privBufSz;
    byte pubKeyData[32 * 2];
    word32 pubKeySz;
    byte dataRaw[32 * 2];
    word32 szRaw;
    byte dataDesc[32 * 2 + 1];
    word32 szDesc;
    byte sigLike[32 * 4 + 1];
    byte hashBuf[WC_MAX_DIGEST_SIZE];
    byte hBSz;
    byte msg[1] = { 0x00 };
    word32 msgSz = (word32)sizeof(msg);
    byte sigBuf[32 * 4 + 1];
    word32 realSigSz;
    int valid = 0;
    int verified = 0;

    XMEMSET(&keyPriv, 0, sizeof(keyPriv));
    XMEMSET(&keyPub, 0, sizeof(keyPub));
    XMEMSET(&keyState0, 0, sizeof(keyState0));
    XMEMSET(&keyScratch, 0, sizeof(keyScratch));
    XMEMSET(data, 0, sizeof(data));
    XMEMSET(keyBuf, 0, sizeof(keyBuf));
    XMEMSET(privBuf, 0, sizeof(privBuf));
    XMEMSET(pubKeyData, 0, sizeof(pubKeyData));
    XMEMSET(dataRaw, 0, sizeof(dataRaw));
    XMEMSET(dataDesc, 0, sizeof(dataDesc));
    XMEMSET(sigLike, 0, sizeof(sigLike));
    XMEMSET(hashBuf, 0, sizeof(hashBuf));
    XMEMSET(sigBuf, 0, sizeof(sigBuf));

    idSz = (word32)XSTRLEN(mail);

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(pvt = wc_ecc_new_point());
    ExpectNotNull(badPvt = wc_ecc_new_point());
    ExpectNotNull(decPvt = wc_ecc_new_point());
    ExpectIntEQ(mp_init(&ssk), MP_OKAY);
    ExpectIntEQ(mp_init(&decSsk), MP_OKAY);

    /* --- wc_InitEccsiKey_ex() / wc_InitEccsiKey() / wc_FreeEccsiKey() ---
     * eccsi.c ~line 65:  if (key == NULL) err = BAD_FUNC_ARG;
     * eccsi.c ~line 137: if (key != NULL) { ...free... }
     */
    ExpectIntEQ(wc_InitEccsiKey_ex(NULL, 32, ECC_SECP256R1, HEAP_HINT,
        INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_InitEccsiKey(NULL, HEAP_HINT, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_InitEccsiKey_ex(&keyScratch, 32, ECC_SECP256R1, HEAP_HINT,
        INVALID_DEVID), 0);
    wc_FreeEccsiKey(NULL);          /* key == NULL: false branch, no-op   */
    wc_FreeEccsiKey(&keyScratch);   /* key != NULL: true branch, frees it */

    ExpectIntEQ(wc_InitEccsiKey(&keyPriv, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_InitEccsiKey(&keyState0, HEAP_HINT, INVALID_DEVID), 0);
    /* keyPub must be initialized (sets the ECC curve, so key->ecc.dp is
     * non-NULL) before wc_ImportEccsiPublicKey() reads key->ecc.dp->size. */
    ExpectIntEQ(wc_InitEccsiKey(&keyPub, HEAP_HINT, INVALID_DEVID), 0);

    /* --- wc_MakeEccsiKey() (KMS): (key==NULL) || (rng==NULL) --- */
    ExpectIntEQ(wc_MakeEccsiKey(NULL, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MakeEccsiKey(&keyPriv, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Baseline: all valid -- keyPriv becomes type ECC_PRIVATEKEY. */
    ExpectIntEQ(wc_MakeEccsiKey(&keyPriv, &rng), 0);

    /* --- wc_ExportEccsiKey() / wc_ImportEccsiKey() (KMS) ---
     * eccsi.c ~line 627: (key==NULL) || (sz==NULL)
     * eccsi.c ~line 631: (err==0) && (key->ecc.type != ECC_PRIVATEKEY)
     * eccsi.c ~line 636: data==NULL -> LENGTH_ONLY_E; else *sz < needed
     *                    -> BUFFER_E; else success.
     * eccsi.c ~line 706 (Import): (key==NULL) || (data==NULL)
     * eccsi.c ~line 709 (Import): sz != key->ecc.dp->size * 3
     */
    ExpectIntEQ(wc_ExportEccsiKey(NULL, data, &sz), WC_NO_ERR_TRACE(
        BAD_FUNC_ARG));
    ExpectIntEQ(wc_ExportEccsiKey(&keyPriv, data, NULL), WC_NO_ERR_TRACE(
        BAD_FUNC_ARG));
    /* State check: keyState0 has not been wc_MakeEccsiKey()'d. */
    sz = sizeof(data);
    ExpectIntEQ(wc_ExportEccsiKey(&keyState0, data, &sz),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    /* data == NULL -> LENGTH_ONLY_E, size query. */
    ExpectIntEQ(wc_ExportEccsiKey(&keyPriv, NULL, &sz),
        WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    ExpectIntEQ(sz, (word32)(32 * 3));
    /* *sz too small -> BUFFER_E. */
    sz = 32 * 3 - 1;
    ExpectIntEQ(wc_ExportEccsiKey(&keyPriv, keyBuf, &sz),
        WC_NO_ERR_TRACE(BUFFER_E));
    /* Success. */
    keyBufSz = sizeof(keyBuf);
    ExpectIntEQ(wc_ExportEccsiKey(&keyPriv, keyBuf, &keyBufSz), 0);
    ExpectIntEQ(keyBufSz, (word32)(32 * 3));

    ExpectIntEQ(wc_ImportEccsiKey(NULL, keyBuf, keyBufSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ImportEccsiKey(&keyPriv, NULL, keyBufSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ImportEccsiKey(&keyPriv, keyBuf, keyBufSz - 1),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_ImportEccsiKey(&keyPriv, keyBuf, keyBufSz), 0);

    /* --- wc_ExportEccsiPrivateKey() / wc_ImportEccsiPrivateKey() (KMS) ---
     * Same shape as wc_Export/ImportEccsiKey() above, size == key size.
     */
    ExpectIntEQ(wc_ExportEccsiPrivateKey(NULL, data, &sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ExportEccsiPrivateKey(&keyPriv, data, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    sz = sizeof(data);
    ExpectIntEQ(wc_ExportEccsiPrivateKey(&keyState0, data, &sz),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(wc_ExportEccsiPrivateKey(&keyPriv, NULL, &sz),
        WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    ExpectIntEQ(sz, (word32)32);
    sz = 31;
    ExpectIntEQ(wc_ExportEccsiPrivateKey(&keyPriv, privBuf, &sz),
        WC_NO_ERR_TRACE(BUFFER_E));
    privBufSz = sizeof(privBuf);
    ExpectIntEQ(wc_ExportEccsiPrivateKey(&keyPriv, privBuf, &privBufSz), 0);
    ExpectIntEQ(privBufSz, (word32)32);

    ExpectIntEQ(wc_ImportEccsiPrivateKey(NULL, privBuf, privBufSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ImportEccsiPrivateKey(&keyPriv, NULL, privBufSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ImportEccsiPrivateKey(&keyPriv, privBuf, privBufSz - 1),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_ImportEccsiPrivateKey(&keyPriv, privBuf, privBufSz), 0);

    /* --- wc_ExportEccsiPublicKey() (KMS) ---
     * eccsi.c ~line 835: (key==NULL) || (sz==NULL)
     * eccsi.c ~line 838: (err==0) && (type!=PRIVATEKEY) && (type!=PUBLICKEY)
     * eccsi.c ~line 843: (err==0) && (data != NULL)
     * (delegates to eccsi_encode_point(): data==NULL -> LENGTH_ONLY_E;
     *  *sz < needed -> BUFFER_E)
     */
    ExpectIntEQ(wc_ExportEccsiPublicKey(NULL, data, &sz, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ExportEccsiPublicKey(&keyPriv, data, NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* State: keyState0 is neither PRIVATEKEY nor PUBLICKEY -> BAD_STATE_E */
    sz = sizeof(data);
    ExpectIntEQ(wc_ExportEccsiPublicKey(&keyState0, data, &sz, 1),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    /* State: keyPriv is PRIVATEKEY (first term false) -> valid. */
    ExpectIntEQ(wc_ExportEccsiPublicKey(&keyPriv, NULL, &sz, 1),
        WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    ExpectIntEQ(sz, (word32)(32 * 2));
    /* data != NULL branch + *sz too small -> BUFFER_E. */
    sz = 32 * 2 - 1;
    ExpectIntEQ(wc_ExportEccsiPublicKey(&keyPriv, pubKeyData, &sz, 1),
        WC_NO_ERR_TRACE(BUFFER_E));
    /* Success (raw == 1, no descriptor byte). */
    pubKeySz = sizeof(pubKeyData);
    ExpectIntEQ(wc_ExportEccsiPublicKey(&keyPriv, pubKeyData, &pubKeySz, 1),
        0);
    ExpectIntEQ(pubKeySz, (word32)(32 * 2));

    /* --- wc_ImportEccsiPublicKey() (CLIENT) ---
     * eccsi.c ~line 1301: (key==NULL) || (data==NULL)
     * eccsi.c ~line 1315: (err==0) && (!trusted)
     */
    ExpectIntEQ(wc_ImportEccsiPublicKey(NULL, pubKeyData, pubKeySz, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ImportEccsiPublicKey(&keyPub, NULL, pubKeySz, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* trusted == 1: !trusted false, wc_ecc_check_key() skipped. */
    ExpectIntEQ(wc_ImportEccsiPublicKey(&keyPub, pubKeyData, pubKeySz, 1),
        0);
    /* trusted == 0: !trusted true, wc_ecc_check_key() run (valid point). */
    ExpectIntEQ(wc_ImportEccsiPublicKey(&keyPub, pubKeyData, pubKeySz, 0),
        0);
    /* keyPub is now type ECC_PUBLICKEY: complete the state-check triple
     * deferred from wc_ExportEccsiPublicKey() above (second term false). */
    sz = sizeof(data);
    ExpectIntEQ(wc_ExportEccsiPublicKey(&keyPub, data, &sz, 1), 0);

    /* --- wc_MakeEccsiPair() (KMS) ---
     * eccsi.c ~line 954: (key==NULL)||(rng==NULL)||(id==NULL)||(ssk==NULL)
     *                    ||(pvt==NULL)  [5-operand OR]
     * eccsi.c ~line 958: (err==0) && (key->ecc.type != ECC_PRIVATEKEY)
     */
    ExpectIntEQ(wc_MakeEccsiPair(NULL, &rng, WC_HASH_TYPE_SHA256, id, idSz,
        &ssk, pvt), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MakeEccsiPair(&keyPriv, NULL, WC_HASH_TYPE_SHA256, id,
        idSz, &ssk, pvt), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MakeEccsiPair(&keyPriv, &rng, WC_HASH_TYPE_SHA256, NULL,
        idSz, &ssk, pvt), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MakeEccsiPair(&keyPriv, &rng, WC_HASH_TYPE_SHA256, id,
        idSz, NULL, pvt), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MakeEccsiPair(&keyPriv, &rng, WC_HASH_TYPE_SHA256, id,
        idSz, &ssk, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* State: keyState0 not wc_MakeEccsiKey()'d -> BAD_STATE_E. */
    ExpectIntEQ(wc_MakeEccsiPair(&keyState0, &rng, WC_HASH_TYPE_SHA256, id,
        idSz, &ssk, pvt), WC_NO_ERR_TRACE(BAD_STATE_E));
    /* Baseline: all valid, state PRIVATEKEY -> success; generates the
     * real (ssk, pvt) pair reused for the rest of this test. */
    ExpectIntEQ(wc_MakeEccsiPair(&keyPriv, &rng, WC_HASH_TYPE_SHA256, id,
        idSz, &ssk, pvt), 0);

    /* --- wc_EncodeEccsiPair() (KMS) ---
     * eccsi.c ~line 993: (key==NULL)||(ssk==NULL)||(pvt==NULL)||(sz==NULL)
     * eccsi.c ~line 997: (err==0) && (data==NULL) -> LENGTH_ONLY_E
     * eccsi.c ~line 1001: (err==0) && (*sz < needed) -> BUFFER_E
     */
    sz = sizeof(data);
    ExpectIntEQ(wc_EncodeEccsiPair(NULL, &ssk, pvt, data, &sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EncodeEccsiPair(&keyPriv, NULL, pvt, data, &sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EncodeEccsiPair(&keyPriv, &ssk, NULL, data, &sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EncodeEccsiPair(&keyPriv, &ssk, pvt, data, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EncodeEccsiPair(&keyPriv, &ssk, pvt, NULL, &sz),
        WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    ExpectIntEQ(sz, (word32)(32 * 3));
    sz = 32 * 3 - 1;
    ExpectIntEQ(wc_EncodeEccsiPair(&keyPriv, &ssk, pvt, keyBuf, &sz),
        WC_NO_ERR_TRACE(BUFFER_E));
    keyBufSz = sizeof(keyBuf);
    ExpectIntEQ(wc_EncodeEccsiPair(&keyPriv, &ssk, pvt, keyBuf, &keyBufSz),
        0);
    ExpectIntEQ(keyBufSz, (word32)(32 * 3));

    /* --- wc_DecodeEccsiPair() (CLIENT) ---
     * eccsi.c ~line 1173: (key==NULL)||(data==NULL)||(ssk==NULL)||(pvt==NULL)
     * eccsi.c ~line 1176: (err==0) && (sz != key size * 3)
     */
    ExpectIntEQ(wc_DecodeEccsiPair(NULL, keyBuf, keyBufSz, &decSsk, decPvt),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DecodeEccsiPair(&keyPriv, NULL, keyBufSz, &decSsk, decPvt),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DecodeEccsiPair(&keyPriv, keyBuf, keyBufSz, NULL, decPvt),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DecodeEccsiPair(&keyPriv, keyBuf, keyBufSz, &decSsk, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DecodeEccsiPair(&keyPriv, keyBuf, keyBufSz - 1, &decSsk,
        decPvt), WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_DecodeEccsiPair(&keyPriv, keyBuf, keyBufSz, &decSsk,
        decPvt), 0);
    ExpectIntEQ(mp_cmp(&ssk, &decSsk), MP_EQ);
    ExpectIntEQ(wc_ecc_cmp_point(pvt, decPvt), MP_EQ);

    /* --- wc_EncodeEccsiSsk() (KMS) ---
     * eccsi.c ~line 1049: (key==NULL)||(ssk==NULL)||(sz==NULL)
     * eccsi.c ~line 1053: (err==0) && (type != ECC_PRIVATEKEY)
     * eccsi.c ~line 1057: data==NULL -> LENGTH_ONLY_E; *sz<needed -> BUFFER_E
     */
    sz = sizeof(data);
    ExpectIntEQ(wc_EncodeEccsiSsk(NULL, &ssk, data, &sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EncodeEccsiSsk(&keyPriv, NULL, data, &sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EncodeEccsiSsk(&keyPriv, &ssk, data, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EncodeEccsiSsk(&keyState0, &ssk, data, &sz),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(wc_EncodeEccsiSsk(&keyPriv, &ssk, NULL, &sz),
        WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    ExpectIntEQ(sz, (word32)32);
    sz = 31;
    ExpectIntEQ(wc_EncodeEccsiSsk(&keyPriv, &ssk, privBuf, &sz),
        WC_NO_ERR_TRACE(BUFFER_E));
    privBufSz = sizeof(privBuf);
    ExpectIntEQ(wc_EncodeEccsiSsk(&keyPriv, &ssk, privBuf, &privBufSz), 0);
    ExpectIntEQ(privBufSz, (word32)32);

    /* --- wc_DecodeEccsiSsk() (KMS) ---
     * eccsi.c ~line 1097: (key==NULL)||(data==NULL)||(ssk==NULL)
     * eccsi.c ~line 1100: (err==0) && (sz != key size)
     */
    ExpectIntEQ(wc_DecodeEccsiSsk(NULL, privBuf, privBufSz, &decSsk),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DecodeEccsiSsk(&keyPriv, NULL, privBufSz, &decSsk),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DecodeEccsiSsk(&keyPriv, privBuf, privBufSz, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DecodeEccsiSsk(&keyPriv, privBuf, privBufSz - 1, &decSsk),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_DecodeEccsiSsk(&keyPriv, privBuf, privBufSz, &decSsk), 0);
    ExpectIntEQ(mp_cmp(&ssk, &decSsk), MP_EQ);

    /* --- wc_EncodeEccsiPvt() (KMS) ---
     * eccsi.c ~line 1138: (key==NULL)||(pvt==NULL)||(sz==NULL)
     * (delegates to eccsi_encode_point(): data==NULL -> LENGTH_ONLY_E;
     *  *sz<needed -> BUFFER_E; raw selects the descriptor byte)
     */
    sz = sizeof(data);
    ExpectIntEQ(wc_EncodeEccsiPvt(NULL, pvt, data, &sz, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EncodeEccsiPvt(&keyPriv, NULL, data, &sz, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EncodeEccsiPvt(&keyPriv, pvt, data, NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EncodeEccsiPvt(&keyPriv, pvt, NULL, &sz, 1),
        WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    ExpectIntEQ(sz, (word32)(32 * 2));
    sz = 32 * 2 - 1;
    ExpectIntEQ(wc_EncodeEccsiPvt(&keyPriv, pvt, dataRaw, &sz, 1),
        WC_NO_ERR_TRACE(BUFFER_E));
    /* raw == 1: success, no descriptor byte. */
    szRaw = sizeof(dataRaw);
    ExpectIntEQ(wc_EncodeEccsiPvt(&keyPriv, pvt, dataRaw, &szRaw, 1), 0);
    ExpectIntEQ(szRaw, (word32)(32 * 2));
    /* raw == 0: success, descriptor byte 0x04 prepended. */
    szDesc = sizeof(dataDesc);
    ExpectIntEQ(wc_EncodeEccsiPvt(&keyPriv, pvt, dataDesc, &szDesc, 0), 0);
    ExpectIntEQ(szDesc, (word32)(32 * 2 + 1));
    ExpectIntEQ(dataDesc[0], 0x04);

    /* --- wc_DecodeEccsiPvt() (CLIENT) ---
     * eccsi.c ~line 1225: (key==NULL)||(data==NULL)||(pvt==NULL)
     * (delegates to eccsi_decode_point():
     *   ~line 547: (sz != size*2) && (sz != size*2+1)     -> BUFFER_E
     *   ~line 551: (err==0) && (sz & 1)                   -> descriptor byte
     *   ~line 552: data[0] != 0x04                         -> ASN_PARSE_E)
     */
    ExpectIntEQ(wc_DecodeEccsiPvt(NULL, dataRaw, szRaw, decPvt),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DecodeEccsiPvt(&keyPriv, NULL, szRaw, decPvt),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DecodeEccsiPvt(&keyPriv, dataRaw, szRaw, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* sz == size*2 (even, no descriptor): first term false -> success. */
    ExpectIntEQ(wc_DecodeEccsiPvt(&keyPriv, dataRaw, szRaw, decPvt), 0);
    ExpectIntEQ(wc_ecc_cmp_point(pvt, decPvt), MP_EQ);
    /* sz == size*2+1 (odd, valid 0x04 descriptor): both terms false for
     * the BUFFER_E check; sz&1 true -> descriptor path; data[0]==0x04. */
    ExpectIntEQ(wc_DecodeEccsiPvt(&keyPriv, dataDesc, szDesc, decPvt), 0);
    ExpectIntEQ(wc_ecc_cmp_point(pvt, decPvt), MP_EQ);
    /* sz neither size*2 nor size*2+1: both terms true -> BUFFER_E. */
    ExpectIntEQ(wc_DecodeEccsiPvt(&keyPriv, dataDesc, szDesc + 4, decPvt),
        WC_NO_ERR_TRACE(BUFFER_E));
    /* sz == size*2+1 but bad descriptor byte -> ASN_PARSE_E. */
    dataDesc[0] = 0xFF;
    ExpectIntEQ(wc_DecodeEccsiPvt(&keyPriv, dataDesc, szDesc, decPvt),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    dataDesc[0] = 0x04; /* restore for later reuse below */

    /* --- wc_DecodeEccsiPvtFromSig() (CLIENT) ---
     * eccsi.c ~line 1261: (key==NULL)||(sig==NULL)||(pvt==NULL)
     */
    XMEMSET(sigLike, 0, sizeof(sigLike));
    XMEMCPY(sigLike + 32 * 2, dataDesc, sizeof(dataDesc));
    ExpectIntEQ(wc_DecodeEccsiPvtFromSig(NULL, sigLike, sizeof(sigLike),
        decPvt), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DecodeEccsiPvtFromSig(&keyPriv, NULL, sizeof(sigLike),
        decPvt), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DecodeEccsiPvtFromSig(&keyPriv, sigLike, sizeof(sigLike),
        NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DecodeEccsiPvtFromSig(&keyPriv, sigLike, sizeof(sigLike),
        decPvt), 0);
    ExpectIntEQ(wc_ecc_cmp_point(pvt, decPvt), MP_EQ);

    /* --- wc_ValidateEccsiPair() (CLIENT) ---
     * eccsi.c ~line 1489: (key==NULL)||(id==NULL)||(ssk==NULL)||(pvt==NULL)
     *                     ||(valid==NULL)  [5-operand OR]
     * eccsi.c ~line 1494: (err==0) && (type!=PRIVATEKEY) && (type!=PUBLICKEY)
     * eccsi.c ~line 1518: err == -1 (from wc_ecc_is_point()) -> IS_POINT_E
     */
    ExpectIntEQ(wc_ValidateEccsiPair(NULL, WC_HASH_TYPE_SHA256, id, idSz,
        &ssk, pvt, &valid), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ValidateEccsiPair(&keyPub, WC_HASH_TYPE_SHA256, NULL, idSz,
        &ssk, pvt, &valid), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ValidateEccsiPair(&keyPub, WC_HASH_TYPE_SHA256, id, idSz,
        NULL, pvt, &valid), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ValidateEccsiPair(&keyPub, WC_HASH_TYPE_SHA256, id, idSz,
        &ssk, NULL, &valid), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ValidateEccsiPair(&keyPub, WC_HASH_TYPE_SHA256, id, idSz,
        &ssk, pvt, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* State: keyState0 is neither -> BAD_STATE_E. */
    ExpectIntEQ(wc_ValidateEccsiPair(&keyState0, WC_HASH_TYPE_SHA256, id,
        idSz, &ssk, pvt, &valid), WC_NO_ERR_TRACE(BAD_STATE_E));
    /* State: keyPub is PUBLICKEY (second term false) -> success. */
    ExpectIntEQ(wc_ValidateEccsiPair(&keyPub, WC_HASH_TYPE_SHA256, id, idSz,
        &ssk, pvt, &valid), 0);
    ExpectIntEQ(valid, 1);
    /* State: keyPriv is PRIVATEKEY (first term false) -> success. */
    ExpectIntEQ(wc_ValidateEccsiPair(&keyPriv, WC_HASH_TYPE_SHA256, id, idSz,
        &ssk, pvt, &valid), 0);
    ExpectIntEQ(valid, 1);
    /* PVT not on the curve -> wc_ecc_is_point() fails. The error code is
     * backend-dependent: the mp-based check (classic / WOLFSSL_SP_MATH_ALL /
     * fast-math) returns IS_POINT_E, while the minimal WOLFSSL_SP_MATH backend
     * routes through sp_ecc_is_point_*(), which reports MP_VAL for a point not
     * on the curve. */
    ExpectIntEQ(mp_set(badPvt->x, 1), MP_OKAY);
    ExpectIntEQ(mp_set(badPvt->y, 1), MP_OKAY);
    ExpectIntEQ(mp_set(badPvt->z, 1), MP_OKAY);
#if defined(WOLFSSL_SP_MATH) && !defined(WOLFSSL_SP_MATH_ALL)
    ExpectIntEQ(wc_ValidateEccsiPair(&keyPub, WC_HASH_TYPE_SHA256, id, idSz,
        &ssk, badPvt, &valid), WC_NO_ERR_TRACE(MP_VAL));
#else
    ExpectIntEQ(wc_ValidateEccsiPair(&keyPub, WC_HASH_TYPE_SHA256, id, idSz,
        &ssk, badPvt, &valid), WC_NO_ERR_TRACE(IS_POINT_E));
#endif

    /* --- wc_ValidateEccsiPvt() (CLIENT) ---
     * eccsi.c: (key==NULL) || (pvt==NULL) || (valid==NULL) */
    ExpectIntEQ(wc_ValidateEccsiPvt(NULL, pvt, &valid),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ValidateEccsiPvt(&keyPub, NULL, &valid),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ValidateEccsiPvt(&keyPub, pvt, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ValidateEccsiPvt(&keyPub, pvt, &valid), 0);
    ExpectIntEQ(valid, 1);

    /* --- wc_HashEccsiId() (CLIENT) ---
     * eccsi.c ~line 1628: (key==NULL)||(id==NULL)||(pvt==NULL)||(hash==NULL)
     *                     ||(hashSz==NULL)  [5-operand OR]
     * eccsi.c ~line 1632: (err==0) && (type!=PRIVATEKEY) && (type!=PUBLICKEY)
     * eccsi.c ~line 1639: dgstSz < 0 (invalid hashType)
     * eccsi.c ~line 1649: (err==0) && (dgstSz != curveSz)
     * (the "curveSz < 0" leg at ~line 1645 is not reachable via the public
     *  API once wc_ecc_set_curve() has succeeded -- see file header note)
     */
    ExpectIntEQ(wc_HashEccsiId(NULL, WC_HASH_TYPE_SHA256, id, idSz, pvt,
        hashBuf, &hBSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HashEccsiId(&keyPriv, WC_HASH_TYPE_SHA256, NULL, idSz, pvt,
        hashBuf, &hBSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HashEccsiId(&keyPriv, WC_HASH_TYPE_SHA256, id, idSz, NULL,
        hashBuf, &hBSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HashEccsiId(&keyPriv, WC_HASH_TYPE_SHA256, id, idSz, pvt,
        NULL, &hBSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HashEccsiId(&keyPriv, WC_HASH_TYPE_SHA256, id, idSz, pvt,
        hashBuf, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* State: keyState0 is neither -> BAD_STATE_E. */
    ExpectIntEQ(wc_HashEccsiId(&keyState0, WC_HASH_TYPE_SHA256, id, idSz, pvt,
        hashBuf, &hBSz), WC_NO_ERR_TRACE(BAD_STATE_E));
    /* Invalid hashType: wc_HashGetDigestSize() returns BAD_FUNC_ARG < 0. */
    ExpectIntEQ(wc_HashEccsiId(&keyPriv, WC_HASH_TYPE_NONE, id, idSz, pvt,
        hashBuf, &hBSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef WOLFSSL_SHA384
    /* Digest size (48, SHA-384) != curve size (32, P-256) -> BAD_FUNC_ARG. */
    ExpectIntEQ(wc_HashEccsiId(&keyPriv, WC_HASH_TYPE_SHA384, id, idSz, pvt,
        hashBuf, &hBSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    /* State: keyPub is PUBLICKEY (second term false) + matching digest
     * size (32 == 32) -> success. */
    ExpectIntEQ(wc_HashEccsiId(&keyPub, WC_HASH_TYPE_SHA256, id, idSz, pvt,
        hashBuf, &hBSz), 0);
    ExpectIntEQ(hBSz, (byte)32);
    /* State: keyPriv is PRIVATEKEY (first term false) -> success; this is
     * the hash reused below for signing/verifying. */
    ExpectIntEQ(wc_HashEccsiId(&keyPriv, WC_HASH_TYPE_SHA256, id, idSz, pvt,
        hashBuf, &hBSz), 0);
    ExpectIntEQ(hBSz, (byte)32);

    /* --- wc_SetEccsiHash() (CLIENT) ---
     * eccsi.c ~line 1681: (key==NULL)||(hash==NULL)||(hashSz>WC_MAX_DIGEST_SIZE)
     */
    ExpectIntEQ(wc_SetEccsiHash(NULL, hashBuf, hBSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SetEccsiHash(&keyPriv, NULL, hBSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SetEccsiHash(&keyPriv, hashBuf,
        (byte)(WC_MAX_DIGEST_SIZE + 1)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Baseline: all valid, hashSz well within bound -> success. Leaves
     * keyPriv's idHash set for wc_SignEccsiHash() below. */
    ExpectIntEQ(wc_SetEccsiHash(&keyPriv, hashBuf, hBSz), 0);

    /* --- wc_SetEccsiPair() (CLIENT) ---
     * eccsi.c ~line 1706: (key==NULL)||(ssk==NULL)||(pvt==NULL)
     */
    ExpectIntEQ(wc_SetEccsiPair(NULL, &ssk, pvt),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SetEccsiPair(&keyPriv, NULL, pvt),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SetEccsiPair(&keyPriv, &ssk, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SetEccsiPair(&keyPriv, &ssk, pvt), 0);

    /* --- wc_SignEccsiHash() (CLIENT) ---
     * eccsi.c ~line 1964: (key==NULL)||(rng==NULL)||(msg==NULL)||(sigSz==NULL)
     * eccsi.c ~line 1967: (err==0) && (type!=PUBLICKEY) && (type!=PRIVATEKEY)
     * eccsi.c ~line 1971: (err==0) && (sig!=NULL) && (idHashSz==0)
     * eccsi.c ~line 1977: sig==NULL -> LENGTH_ONLY_E
     * eccsi.c ~line 1982: (err==0) && (*sigSz < needed)
     */
    ExpectIntEQ(wc_SignEccsiHash(NULL, &rng, WC_HASH_TYPE_SHA256, msg, msgSz,
        sigBuf, &realSigSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SignEccsiHash(&keyPriv, NULL, WC_HASH_TYPE_SHA256, msg,
        msgSz, sigBuf, &realSigSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SignEccsiHash(&keyPriv, &rng, WC_HASH_TYPE_SHA256, NULL,
        msgSz, sigBuf, &realSigSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SignEccsiHash(&keyPriv, &rng, WC_HASH_TYPE_SHA256, msg,
        msgSz, sigBuf, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* State: keyState0 is neither -> BAD_STATE_E (sig==NULL here too, but
     * the state check runs first and short-circuits before it matters). */
    realSigSz = sizeof(sigBuf);
    ExpectIntEQ(wc_SignEccsiHash(&keyState0, &rng, WC_HASH_TYPE_SHA256, msg,
        msgSz, NULL, &realSigSz), WC_NO_ERR_TRACE(BAD_STATE_E));
    /* State: keyPub is PUBLICKEY (first term false); sig==NULL keeps the
     * idHashSz-check's "sig!=NULL" term false -> LENGTH_ONLY_E. */
    ExpectIntEQ(wc_SignEccsiHash(&keyPub, &rng, WC_HASH_TYPE_SHA256, msg,
        msgSz, NULL, &realSigSz), WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    ExpectIntEQ(realSigSz, (word32)(32 * 4 + 1));
    /* keyPub's idHash was already set by wc_HashEccsiId() above, so it
     * cannot isolate the idHashSz==0 leg here. Use a freshly made scratch
     * key (valid PRIVATEKEY type, idHash never set) instead: sig != NULL,
     * idHashSz == 0 -> (sig!=NULL) && (idHashSz==0) both true ->
     * BAD_STATE_E. (If keyPub were used here, its idHashSz != 0 would
     * make this decision false and fall through into real signing, which
     * fails since keyPub has no SSK set -- an easy trap to fall into.) */
    ExpectIntEQ(wc_InitEccsiKey(&keyScratch, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_MakeEccsiKey(&keyScratch, &rng), 0);
    realSigSz = sizeof(sigBuf);
    ExpectIntEQ(wc_SignEccsiHash(&keyScratch, &rng, WC_HASH_TYPE_SHA256, msg,
        msgSz, sigBuf, &realSigSz), WC_NO_ERR_TRACE(BAD_STATE_E));
    wc_FreeEccsiKey(&keyScratch);
    /* sig != NULL, idHashSz != 0 (keyPriv, set above): (sig!=NULL) true,
     * (idHashSz==0) false -> AND false; *sigSz too small -> BAD_FUNC_ARG. */
    realSigSz = 4;
    ExpectIntEQ(wc_SignEccsiHash(&keyPriv, &rng, WC_HASH_TYPE_SHA256, msg,
        msgSz, sigBuf, &realSigSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Success: full valid call, also used for wc_VerifyEccsiHash() below. */
    realSigSz = sizeof(sigBuf);
    ExpectIntEQ(wc_SignEccsiHash(&keyPriv, &rng, WC_HASH_TYPE_SHA256, msg,
        msgSz, sigBuf, &realSigSz), 0);
    ExpectIntEQ(realSigSz, (word32)(32 * 4 + 1));

    /* Set keyPub's idHash (same value as keyPriv's) so it can verify. */
    ExpectIntEQ(wc_SetEccsiHash(&keyPub, hashBuf, hBSz), 0);

    /* --- wc_VerifyEccsiHash() (CLIENT) ---
     * eccsi.c ~line 2208: (key==NULL)||(msg==NULL)||(sig==NULL)
     *                     ||(verified==NULL)  [4-operand OR]
     * eccsi.c ~line 2211: (err==0) && (type!=PRIVATEKEY) && (type!=PUBLICKEY)
     * eccsi.c ~line 2215: (err==0) && (idHashSz==0)
     * eccsi_decode_sig_r_pvt() ~line 2067: sigSz != key size * 4 + 1
     * eccsi.c ~line 2244/2247 (r range): mp_iszero(r); mp_cmp(r,order)
     * eccsi_calc_j() ~line 2155/2158 (s range): mp_iszero(s); mp_cmp(s,order)
     */
    ExpectIntEQ(wc_VerifyEccsiHash(NULL, WC_HASH_TYPE_SHA256, msg, msgSz,
        sigBuf, realSigSz, &verified), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_VerifyEccsiHash(&keyPub, WC_HASH_TYPE_SHA256, NULL, msgSz,
        sigBuf, realSigSz, &verified), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_VerifyEccsiHash(&keyPub, WC_HASH_TYPE_SHA256, msg, msgSz,
        NULL, realSigSz, &verified), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_VerifyEccsiHash(&keyPub, WC_HASH_TYPE_SHA256, msg, msgSz,
        sigBuf, realSigSz, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* State: keyState0 is neither -> BAD_STATE_E. */
    ExpectIntEQ(wc_VerifyEccsiHash(&keyState0, WC_HASH_TYPE_SHA256, msg,
        msgSz, sigBuf, realSigSz, &verified), WC_NO_ERR_TRACE(BAD_STATE_E));
    /* keyScratch: valid type but never had wc_SetEccsiHash()/wc_HashEccsiId()
     * called -> idHashSz == 0 -> BAD_STATE_E. Re-init and make it a real
     * PRIVATEKEY so the type check's "false" leg is taken and the idHashSz
     * check is isolated. */
    ExpectIntEQ(wc_InitEccsiKey(&keyScratch, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_MakeEccsiKey(&keyScratch, &rng), 0);
    ExpectIntEQ(wc_VerifyEccsiHash(&keyScratch, WC_HASH_TYPE_SHA256, msg,
        msgSz, sigBuf, realSigSz, &verified), WC_NO_ERR_TRACE(BAD_STATE_E));
    wc_FreeEccsiKey(&keyScratch);
    /* eccsi_decode_sig_r_pvt(): sigSz mismatch -> BAD_FUNC_ARG. */
    ExpectIntEQ(wc_VerifyEccsiHash(&keyPub, WC_HASH_TYPE_SHA256, msg, msgSz,
        sigBuf, realSigSz - 1, &verified), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* State: keyPub is PUBLICKEY (second term false), idHashSz != 0
     * (set above) -> success, genuine signature verifies. */
    ExpectIntEQ(wc_VerifyEccsiHash(&keyPub, WC_HASH_TYPE_SHA256, msg, msgSz,
        sigBuf, realSigSz, &verified), 0);
    ExpectIntEQ(verified, 1);
    /* State: keyPriv is PRIVATEKEY (first term false) -> success too. */
    ExpectIntEQ(wc_VerifyEccsiHash(&keyPriv, WC_HASH_TYPE_SHA256, msg, msgSz,
        sigBuf, realSigSz, &verified), 0);
    ExpectIntEQ(verified, 1);
    /* r == 0 -> MP_ZERO_E (checked before pvt/HE/Y are ever touched). */
    {
        byte badSig[32 * 4 + 1];
        XMEMCPY(badSig, sigBuf, sizeof(badSig));
        XMEMSET(badSig, 0x00, 32);
        ExpectIntEQ(wc_VerifyEccsiHash(&keyPub, WC_HASH_TYPE_SHA256, msg,
            msgSz, badSig, sizeof(badSig), &verified),
            WC_NO_ERR_TRACE(MP_ZERO_E));
    }
    /* r >= order -> ECC_OUT_OF_RANGE_E. */
    {
        byte badSig[32 * 4 + 1];
        XMEMCPY(badSig, sigBuf, sizeof(badSig));
        XMEMSET(badSig, 0xFF, 32);
        ExpectIntEQ(wc_VerifyEccsiHash(&keyPub, WC_HASH_TYPE_SHA256, msg,
            msgSz, badSig, sizeof(badSig), &verified),
            WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    }
    /* s == 0 (r/pvt left valid) -> MP_ZERO_E from eccsi_calc_j(). */
    {
        byte badSig[32 * 4 + 1];
        XMEMCPY(badSig, sigBuf, sizeof(badSig));
        XMEMSET(badSig + 32, 0x00, 32);
        ExpectIntEQ(wc_VerifyEccsiHash(&keyPub, WC_HASH_TYPE_SHA256, msg,
            msgSz, badSig, sizeof(badSig), &verified),
            WC_NO_ERR_TRACE(MP_ZERO_E));
    }
    /* s >= order -> ECC_OUT_OF_RANGE_E from eccsi_calc_j(). */
    {
        byte badSig[32 * 4 + 1];
        XMEMCPY(badSig, sigBuf, sizeof(badSig));
        XMEMSET(badSig + 32, 0xFF, 32);
        ExpectIntEQ(wc_VerifyEccsiHash(&keyPub, WC_HASH_TYPE_SHA256, msg,
            msgSz, badSig, sizeof(badSig), &verified),
            WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    }

    if (decPvt != NULL) {
        wc_ecc_del_point(decPvt);
    }
    if (badPvt != NULL) {
        wc_ecc_del_point(badPvt);
    }
    if (pvt != NULL) {
        wc_ecc_del_point(pvt);
    }
    mp_free(&decSsk);
    mp_free(&ssk);
    wc_FreeRng(&rng);
    wc_FreeEccsiKey(&keyState0);
    wc_FreeEccsiKey(&keyPub);
    wc_FreeEccsiKey(&keyPriv);
#endif
    return EXPECT_RESULT();
}

/*
 * Positive ECCSI flow, modeled on wolfcrypt/test/test.c's eccsi_test():
 * wc_InitEccsiKey() -> wc_MakeEccsiKey() -> wc_MakeEccsiPair() ->
 * wc_ValidateEccsiPair() / wc_ValidateEccsiPvt() ->
 * wc_EncodeEccsiPair()/Ssk()/Pvt() + wc_DecodeEccsiPair()/Ssk()/Pvt()
 * round-trips -> wc_HashEccsiId() -> wc_SetEccsiHash()/wc_SetEccsiPair() ->
 * wc_SignEccsiHash() -> wc_VerifyEccsiHash() -> wc_FreeEccsiKey().
 * Uses NIST P-256, WC_HASH_TYPE_SHA256 and the "test@wolfssl.com" identity,
 * matching the KAT helper's conventions.
 */
int test_wc_Eccsi_FeatureCoverage(void)
{
    EXPECT_DECLS;
#ifdef WOLFCRYPT_HAVE_ECCSI
    EccsiKey priv;
    EccsiKey pub;
    WC_RNG rng;
    mp_int ssk;
    mp_int decSsk;
    ecc_point* pvt = NULL;
    ecc_point* decPvt = NULL;
    char mail[] = "test@wolfssl.com";
    byte* id = (byte*)mail;
    word32 idSz;
    int valid = 0;
    int verified = 0;
    byte pairData[32 * 3];
    word32 pairSz;
    byte sskData[32];
    word32 sskSz;
    byte pvtData[32 * 2];
    word32 pvtSz;
    byte hashPriv[WC_MAX_DIGEST_SIZE];
    byte hashPub[WC_MAX_DIGEST_SIZE];
    byte hashSz;
    byte sig[32 * 4 + 1];
    word32 sigSz;
    byte msg[1] = { 0x00 };
    word32 msgSz = (word32)sizeof(msg);

    XMEMSET(&priv, 0, sizeof(priv));
    XMEMSET(&pub, 0, sizeof(pub));
    XMEMSET(pairData, 0, sizeof(pairData));
    XMEMSET(sskData, 0, sizeof(sskData));
    XMEMSET(pvtData, 0, sizeof(pvtData));
    XMEMSET(hashPriv, 0, sizeof(hashPriv));
    XMEMSET(hashPub, 0, sizeof(hashPub));
    XMEMSET(sig, 0, sizeof(sig));

    idSz = (word32)XSTRLEN(mail);

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(pvt = wc_ecc_new_point());
    ExpectNotNull(decPvt = wc_ecc_new_point());
    ExpectIntEQ(mp_init(&ssk), MP_OKAY);
    ExpectIntEQ(mp_init(&decSsk), MP_OKAY);

    /* KMS key: generates the (KSAK, KPAK) pair and the client's (SSK,PVT). */
    ExpectIntEQ(wc_InitEccsiKey(&priv, HEAP_HINT, INVALID_DEVID), 0);
    /* Client/verifier key: only ever holds the public KPAK. */
    ExpectIntEQ(wc_InitEccsiKey(&pub, HEAP_HINT, INVALID_DEVID), 0);

    ExpectIntEQ(wc_MakeEccsiKey(&priv, &rng), 0);
    ExpectIntEQ(wc_MakeEccsiPair(&priv, &rng, WC_HASH_TYPE_SHA256, id, idSz,
        &ssk, pvt), 0);

    /* Import the KPAK into the client's key (as a trusted value) so it can
     * validate/verify independently of the KMS key. */
    {
        byte pubKeyData[32 * 2];
        word32 pubKeySz = sizeof(pubKeyData);

        ExpectIntEQ(wc_ExportEccsiPublicKey(&priv, pubKeyData, &pubKeySz,
            1), 0);
        ExpectIntEQ(wc_ImportEccsiPublicKey(&pub, pubKeyData, pubKeySz, 1),
            0);
    }

    /* Client validates the (SSK, PVT) pair and PVT it received. */
    ExpectIntEQ(wc_ValidateEccsiPair(&pub, WC_HASH_TYPE_SHA256, id, idSz,
        &ssk, pvt, &valid), 0);
    ExpectIntEQ(valid, 1);
    ExpectIntEQ(wc_ValidateEccsiPvt(&pub, pvt, &valid), 0);
    ExpectIntEQ(valid, 1);

    /* Encode/decode (SSK, PVT) pair, SSK alone, and PVT alone; verify each
     * round-trips back to the original values. */
    pairSz = sizeof(pairData);
    ExpectIntEQ(wc_EncodeEccsiPair(&priv, &ssk, pvt, pairData, &pairSz), 0);
    ExpectIntEQ(wc_DecodeEccsiPair(&priv, pairData, pairSz, &decSsk, decPvt),
        0);
    ExpectIntEQ(mp_cmp(&ssk, &decSsk), MP_EQ);
    ExpectIntEQ(wc_ecc_cmp_point(pvt, decPvt), MP_EQ);

    sskSz = sizeof(sskData);
    ExpectIntEQ(wc_EncodeEccsiSsk(&priv, &ssk, sskData, &sskSz), 0);
    ExpectIntEQ(wc_DecodeEccsiSsk(&priv, sskData, sskSz, &decSsk), 0);
    ExpectIntEQ(mp_cmp(&ssk, &decSsk), MP_EQ);

    pvtSz = sizeof(pvtData);
    ExpectIntEQ(wc_EncodeEccsiPvt(&priv, pvt, pvtData, &pvtSz, 1), 0);
    ExpectIntEQ(wc_DecodeEccsiPvt(&priv, pvtData, pvtSz, decPvt), 0);
    ExpectIntEQ(wc_ecc_cmp_point(pvt, decPvt), MP_EQ);

    /* Both the signer and verifier compute the same identity hash. */
    ExpectIntEQ(wc_HashEccsiId(&priv, WC_HASH_TYPE_SHA256, id, idSz, pvt,
        hashPriv, &hashSz), 0);
    ExpectIntEQ(hashSz, (byte)32);
    ExpectIntEQ(wc_HashEccsiId(&pub, WC_HASH_TYPE_SHA256, id, idSz, pvt,
        hashPub, &hashSz), 0);
    ExpectIntEQ(hashSz, (byte)32);
    ExpectBufEQ(hashPriv, hashPub, hashSz);

    ExpectIntEQ(wc_SetEccsiHash(&priv, hashPriv, hashSz), 0);
    ExpectIntEQ(wc_SetEccsiPair(&priv, &ssk, pvt), 0);

    /* Length-query then real sign. */
    sigSz = sizeof(sig);
    ExpectIntEQ(wc_SignEccsiHash(&priv, &rng, WC_HASH_TYPE_SHA256, msg,
        msgSz, NULL, &sigSz), WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    ExpectIntEQ(sigSz, (word32)(32 * 4 + 1));
    ExpectIntEQ(wc_SignEccsiHash(&priv, &rng, WC_HASH_TYPE_SHA256, msg,
        msgSz, sig, &sigSz), 0);

    ExpectIntEQ(wc_SetEccsiHash(&pub, hashPub, hashSz), 0);
    ExpectIntEQ(wc_VerifyEccsiHash(&pub, WC_HASH_TYPE_SHA256, msg, msgSz,
        sig, sigSz, &verified), 0);
    ExpectIntEQ(verified, 1);
    /* Verifying with the KMS key itself also works. */
    ExpectIntEQ(wc_VerifyEccsiHash(&priv, WC_HASH_TYPE_SHA256, msg, msgSz,
        sig, sigSz, &verified), 0);
    ExpectIntEQ(verified, 1);

    if (decPvt != NULL) {
        wc_ecc_del_point(decPvt);
    }
    if (pvt != NULL) {
        wc_ecc_del_point(pvt);
    }
    mp_free(&decSsk);
    mp_free(&ssk);
    wc_FreeRng(&rng);
    wc_FreeEccsiKey(&pub);
    wc_FreeEccsiKey(&priv);
#endif
    return EXPECT_RESULT();
}

int test_wc_Eccsi_DecodeSskRange(void)
{
    EXPECT_DECLS;
#ifdef WOLFCRYPT_HAVE_ECCSI
    EccsiKey key;
    mp_int ssk;
    ecc_point* pvt = NULL;
    /* P-256 order q */
    static const byte q[32] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
        0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51
    };
    byte buf[32 * 3];

    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_InitEccsiKey(&key, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(mp_init(&ssk), MP_OKAY);
    ExpectNotNull(pvt = wc_ecc_new_point());

    XMEMSET(buf, 0, sizeof(buf));
    buf[31] = 1;
    ExpectIntEQ(wc_DecodeEccsiSsk(&key, buf, 32, &ssk), 0);
    ExpectIntEQ(mp_cmp_d(&ssk, 1), MP_EQ);
    ExpectIntEQ(wc_DecodeEccsiPair(&key, buf, sizeof(buf), &ssk, pvt), 0);
    ExpectIntEQ(wc_SetEccsiPair(&key, &ssk, pvt), 0);

    XMEMCPY(buf, q, sizeof(q));
    buf[31]--;
    ExpectIntEQ(wc_DecodeEccsiSsk(&key, buf, 32, &ssk), 0);

    buf[31]++;
    ExpectIntEQ(wc_DecodeEccsiSsk(&key, buf, 32, &ssk),
        WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));
    ExpectIntEQ(wc_DecodeEccsiPair(&key, buf, sizeof(buf), &ssk, pvt),
        WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));
    ExpectIntEQ(mp_read_unsigned_bin(&ssk, q, sizeof(q)), MP_OKAY);
    ExpectIntEQ(wc_SetEccsiPair(&key, &ssk, pvt),
        WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));

    XMEMSET(buf, 0xFF, 32);
    ExpectIntEQ(wc_DecodeEccsiSsk(&key, buf, 32, &ssk),
        WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));

    XMEMSET(buf, 0, 32);
    ExpectIntEQ(wc_DecodeEccsiSsk(&key, buf, 32, &ssk),
        WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));
    ExpectIntEQ(wc_DecodeEccsiPair(&key, buf, sizeof(buf), &ssk, pvt),
        WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));
    mp_zero(&ssk);
    ExpectIntEQ(wc_SetEccsiPair(&key, &ssk, pvt),
        WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));
#if !defined(WOLFSSL_SP_MATH) && (!defined(WOLFSSL_SP_MATH_ALL) || \
                                               defined(WOLFSSL_SP_INT_NEGATIVE))
    ExpectIntEQ(mp_read_radix(&ssk, "-1", MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_isneg(&ssk), MP_YES);
    ExpectIntEQ(wc_SetEccsiPair(&key, &ssk, pvt),
        WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));
#endif

    wc_ecc_del_point(pvt);
    mp_free(&ssk);
    wc_FreeEccsiKey(&key);
#endif
    return EXPECT_RESULT();
}

/* Reuse one KMS key object across key generations and signatures. */
int test_wc_Eccsi_KeyReuse(void)
{
    EXPECT_DECLS;
#ifdef WOLFCRYPT_HAVE_ECCSI
    EccsiKey key;
    WC_RNG rng;
    mp_int ssk;
    ecc_point* pvt = NULL;
    ecc_point* badPvt = NULL;
    char mail[] = "test@wolfssl.com";
    byte* id = (byte*)mail;
    word32 idSz;
    int valid;
    int verified;
    int round;
    byte hash[WC_MAX_DIGEST_SIZE];
    byte hashSz = 0;
    byte sig[32 * 4 + 1];
    word32 sigSz;
    byte msg[1] = { 0x00 };

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&ssk, 0, sizeof(ssk));
    idSz = (word32)XSTRLEN(mail);

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(pvt = wc_ecc_new_point());
    ExpectNotNull(badPvt = wc_ecc_new_point());
    ExpectIntEQ(mp_init(&ssk), MP_OKAY);
    ExpectIntEQ(wc_InitEccsiKey(&key, HEAP_HINT, INVALID_DEVID), 0);

    /* The second round regenerates the KPAK after a verify used it. */
    for (round = 0; round < 2; round++) {
        verified = 0;
        ExpectIntEQ(wc_MakeEccsiKey(&key, &rng), 0);
        if (round > 0) {
            /* The identity hash set in the first round is for the old KPAK. */
            sigSz = sizeof(sig);
            ExpectIntEQ(wc_SignEccsiHash(&key, &rng, WC_HASH_TYPE_SHA256, msg,
                (word32)sizeof(msg), sig, &sigSz),
                WC_NO_ERR_TRACE(BAD_STATE_E));
        }
        ExpectIntEQ(wc_MakeEccsiPair(&key, &rng, WC_HASH_TYPE_SHA256, id,
            idSz, &ssk, pvt), 0);
        valid = 0;
        ExpectIntEQ(wc_ValidateEccsiPvt(&key, pvt, &valid), 0);
        ExpectIntEQ(valid, 1);
        ExpectIntEQ(wc_HashEccsiId(&key, WC_HASH_TYPE_SHA256, id, idSz, pvt,
            hash, &hashSz), 0);
        ExpectIntEQ(wc_SetEccsiHash(&key, hash, hashSz), 0);
        ExpectIntEQ(wc_SetEccsiPair(&key, &ssk, pvt), 0);
        sigSz = sizeof(sig);
        ExpectIntEQ(wc_SignEccsiHash(&key, &rng, WC_HASH_TYPE_SHA256, msg,
            (word32)sizeof(msg), sig, &sigSz), 0);
        valid = 0;
        ExpectIntEQ(wc_ValidateEccsiPvt(&key, pvt, &valid), 0);
        ExpectIntEQ(valid, 1);
        ExpectIntEQ(wc_VerifyEccsiHash(&key, WC_HASH_TYPE_SHA256, msg,
            (word32)sizeof(msg), sig, sigSz, &verified), 0);
        ExpectIntEQ(verified, 1);
        valid = 0;
        ExpectIntEQ(wc_ValidateEccsiPvt(&key, pvt, &valid), 0);
        ExpectIntEQ(valid, 1);
    }

    /* A PVT off the curve or at infinity is rejected. */
    ExpectIntEQ(wc_ecc_copy_point(pvt, badPvt), 0);
    ExpectIntEQ(mp_add_d(badPvt->y, 1, badPvt->y), MP_OKAY);
    valid = 1;
    ExpectIntEQ(wc_ValidateEccsiPvt(&key, badPvt, &valid), 0);
    ExpectIntEQ(valid, 0);
    ExpectIntEQ(mp_set(badPvt->x, 0), MP_OKAY);
    ExpectIntEQ(mp_set(badPvt->y, 0), MP_OKAY);
    valid = 1;
    ExpectIntEQ(wc_ValidateEccsiPvt(&key, badPvt, &valid), 0);
    ExpectIntEQ(valid, 0);

    if (badPvt != NULL) {
        wc_ecc_del_point(badPvt);
    }
    if (pvt != NULL) {
        wc_ecc_del_point(pvt);
    }
    mp_free(&ssk);
    wc_FreeRng(&rng);
    wc_FreeEccsiKey(&key);
#endif
    return EXPECT_RESULT();
}

/* Sign and verify on each 256-bit curve compiled in. */
int test_wc_Eccsi_Curves(void)
{
    EXPECT_DECLS;
#ifdef WOLFCRYPT_HAVE_ECCSI
    static const int curves[] = {
        ECC_SECP256R1,
    #ifdef HAVE_ECC_BRAINPOOL
        ECC_BRAINPOOLP256R1,
    #endif
    #ifdef HAVE_ECC_KOBLITZ
        ECC_SECP256K1,
    #endif
    };
    EccsiKey key;
    WC_RNG rng;
    mp_int ssk;
    ecc_point* pvt = NULL;
    char mail[] = "test@wolfssl.com";
    byte* id = (byte*)mail;
    word32 idSz;
    int valid;
    int verified;
    int i;
    byte hash[WC_MAX_DIGEST_SIZE];
    byte hashSz = 0;
    byte sig[32 * 4 + 1];
    word32 sigSz;
    byte msg[1] = { 0x00 };

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&ssk, 0, sizeof(ssk));
    idSz = (word32)XSTRLEN(mail);

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(pvt = wc_ecc_new_point());
    ExpectIntEQ(mp_init(&ssk), MP_OKAY);

    for (i = 0; i < (int)(sizeof(curves) / sizeof(curves[0])); i++) {
        verified = 0;
        XMEMSET(&key, 0, sizeof(key));
        ExpectIntEQ(wc_InitEccsiKey_ex(&key, 32, curves[i], HEAP_HINT,
            INVALID_DEVID), 0);
        ExpectIntEQ(wc_MakeEccsiKey(&key, &rng), 0);
        ExpectIntEQ(wc_MakeEccsiPair(&key, &rng, WC_HASH_TYPE_SHA256, id,
            idSz, &ssk, pvt), 0);
        valid = 0;
        ExpectIntEQ(wc_ValidateEccsiPair(&key, WC_HASH_TYPE_SHA256, id, idSz,
            &ssk, pvt, &valid), 0);
        ExpectIntEQ(valid, 1);
        valid = 0;
        ExpectIntEQ(wc_ValidateEccsiPvt(&key, pvt, &valid), 0);
        ExpectIntEQ(valid, 1);
        ExpectIntEQ(wc_HashEccsiId(&key, WC_HASH_TYPE_SHA256, id, idSz, pvt,
            hash, &hashSz), 0);
        ExpectIntEQ(wc_SetEccsiHash(&key, hash, hashSz), 0);
        ExpectIntEQ(wc_SetEccsiPair(&key, &ssk, pvt), 0);
        sigSz = sizeof(sig);
        ExpectIntEQ(wc_SignEccsiHash(&key, &rng, WC_HASH_TYPE_SHA256, msg,
            (word32)sizeof(msg), sig, &sigSz), 0);
        ExpectIntEQ(wc_VerifyEccsiHash(&key, WC_HASH_TYPE_SHA256, msg,
            (word32)sizeof(msg), sig, sigSz, &verified), 0);
        ExpectIntEQ(verified, 1);
        wc_FreeEccsiKey(&key);
    }

    if (pvt != NULL) {
        wc_ecc_del_point(pvt);
    }
    mp_free(&ssk);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* wc_FreeEccsiKey() must wipe the SSK before releasing it. Only the heap math
 * backend keeps mp_int digits in a separate allocation, so only there can a
 * free hook see what is handed back to the allocator. WOLFSSL_CHECK_MEM_ZERO
 * and WOLFSSL_MEMORY_LOG put a header in front of each allocation, so the free
 * hook would never be handed key.ssk.dp itself. Platforms whose XFREE skips
 * the hooks entirely are detected at run time by eccsi_zero_probe(). */
#if defined(WOLFCRYPT_HAVE_ECCSI) && defined(WOLFCRYPT_ECCSI_CLIENT) && \
    defined(USE_INTEGER_HEAP_MATH) && defined(USE_WOLFSSL_MEMORY) && \
    !defined(WOLFSSL_NO_MALLOC) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_CHECK_MEM_ZERO) && !defined(WOLFSSL_MEMORY_LOG)
#define TEST_ECCSI_FREE_ZEROIZE

/* These callback types take (func, line) too under WOLFSSL_DEBUG_MEMORY. */
#ifdef WOLFSSL_DEBUG_MEMORY
    #define ECCSI_ZERO_CB_TAIL   , const char* func, unsigned int line
    #define ECCSI_ZERO_CB_ARGS   , func, line
#else
    #define ECCSI_ZERO_CB_TAIL
    #define ECCSI_ZERO_CB_ARGS
#endif

/* The hooks delegate to the allocators that were installed before the test
 * (e.g. WOLFSSL_TRACK_MEMORY's), so blocks that outlive the test, such as
 * cached ECC curve values, can still be freed by them later. */
static wolfSSL_Malloc_cb  eccsi_zero_prev_mc;
static wolfSSL_Free_cb    eccsi_zero_prev_fc;
static wolfSSL_Realloc_cb eccsi_zero_prev_rc;

/* State for eccsi_zero_probe(). */
static int         eccsi_zero_probing;
static const void* eccsi_zero_probe_alloc;
static int         eccsi_zero_probe_freed;

static const void* eccsi_zero_watch;
static size_t      eccsi_zero_watchSz;
static int         eccsi_zero_seen;
static int         eccsi_zero_clean;

static void* eccsi_zero_malloc_cb(size_t size ECCSI_ZERO_CB_TAIL)
{
    void* p;

    if (eccsi_zero_prev_mc != NULL) {
        p = eccsi_zero_prev_mc(size ECCSI_ZERO_CB_ARGS);
    }
    else {
        p = malloc(size);
    }
    if (eccsi_zero_probing && (eccsi_zero_probe_alloc == NULL)) {
        eccsi_zero_probe_alloc = p;
    }
    return p;
}

static void eccsi_zero_free_cb(void* ptr ECCSI_ZERO_CB_TAIL)
{
    if (eccsi_zero_probing && (ptr != NULL) &&
            (ptr == eccsi_zero_probe_alloc)) {
        eccsi_zero_probe_freed = 1;
    }
    if ((ptr != NULL) && (ptr == eccsi_zero_watch)) {
        const byte* p = (const byte*)ptr;
        size_t i;
        byte acc = 0;

        for (i = 0; i < eccsi_zero_watchSz; i++) {
            acc |= p[i];
        }
        eccsi_zero_seen = 1;
        eccsi_zero_clean = (acc == 0);
    }
    if (eccsi_zero_prev_fc != NULL) {
        eccsi_zero_prev_fc(ptr ECCSI_ZERO_CB_ARGS);
    }
    else {
        free(ptr);
    }
}

static void* eccsi_zero_realloc_cb(void* ptr, size_t size ECCSI_ZERO_CB_TAIL)
{
    if (eccsi_zero_prev_rc != NULL) {
        return eccsi_zero_prev_rc(ptr, size ECCSI_ZERO_CB_ARGS);
    }
    return realloc(ptr, size);
}

/* Checks that XMALLOC()/XFREE() reach the hooks with the pointer unchanged.
 * Returns 1 when they do and 0 when both bypass the hooks, as on platforms
 * that map them to an OS or pool allocator (see types.h); the wipe cannot be
 * observed there. Returns -1 when the hooks are reached but see a different
 * pointer, or only one of the pair reaches them: that is a failure. */
static int eccsi_zero_probe(void)
{
    void* probe;
    int ret;

    eccsi_zero_probe_alloc = NULL;
    eccsi_zero_probe_freed = 0;
    eccsi_zero_probing = 1;
    probe = XMALLOC(8, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (probe == NULL) {
        ret = -1;
    }
    else {
        ret = (eccsi_zero_probe_alloc == probe) ? 1 :
              (eccsi_zero_probe_alloc == NULL) ? 0 : -1;
        XFREE(probe, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (eccsi_zero_probe_freed != ret) {
            ret = -1;
        }
    }
    eccsi_zero_probing = 0;
    return ret;
}
#endif

int test_wc_Eccsi_FreeZeroizesSsk(void)
{
    EXPECT_DECLS;
#if defined(TEST_ECCSI_FREE_ZEROIZE) && defined(USE_WOLFSSL_MEMORY)
    EccsiKey key;
    WC_RNG rng;
    mp_int ssk;
    ecc_point* pvt = NULL;
    char mail[] = "test@wolfssl.com";
    int hooked = 0;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&ssk, 0, sizeof(ssk));
    eccsi_zero_watch = NULL;
    eccsi_zero_watchSz = 0;
    eccsi_zero_seen = 0;
    eccsi_zero_clean = 0;
    eccsi_zero_prev_mc = NULL;
    eccsi_zero_prev_fc = NULL;
    eccsi_zero_prev_rc = NULL;

    ExpectIntEQ(wolfSSL_GetAllocators(&eccsi_zero_prev_mc,
        &eccsi_zero_prev_fc, &eccsi_zero_prev_rc), 0);
    ExpectIntEQ(wolfSSL_SetAllocators(eccsi_zero_malloc_cb,
        eccsi_zero_free_cb, eccsi_zero_realloc_cb), 0);
    if (EXPECT_SUCCESS()) {
        hooked = eccsi_zero_probe();
        ExpectIntGE(hooked, 0);
    }

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(pvt = wc_ecc_new_point());
    ExpectIntEQ(mp_init(&ssk), MP_OKAY);
    ExpectIntEQ(wc_InitEccsiKey(&key, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_MakeEccsiKey(&key, &rng), 0);
    ExpectIntEQ(wc_MakeEccsiPair(&key, &rng, WC_HASH_TYPE_SHA256,
        (byte*)mail, (word32)XSTRLEN(mail), &ssk, pvt), 0);
    ExpectIntEQ(wc_SetEccsiPair(&key, &ssk, pvt), 0);

    /* The key's copy of the SSK lives in its own digit allocation. */
    ExpectFalse(mp_iszero(&key.ssk));
    ExpectNotNull(key.ssk.dp);
    if (EXPECT_SUCCESS()) {
        eccsi_zero_watch = key.ssk.dp;
        eccsi_zero_watchSz = (size_t)key.ssk.used * sizeof(mp_digit);
    }

    wc_FreeEccsiKey(&key);
    eccsi_zero_watch = NULL;

    if (hooked == 1) {
        ExpectIntEQ(eccsi_zero_seen, 1);
        ExpectIntEQ(eccsi_zero_clean, 1);
    }

    if (pvt != NULL) {
        wc_ecc_del_point(pvt);
    }
    mp_forcezero(&ssk);
    wc_FreeRng(&rng);
    (void)wolfSSL_SetAllocators(eccsi_zero_prev_mc, eccsi_zero_prev_fc,
        eccsi_zero_prev_rc);
    /* Report the test as skipped, not passed, where XMALLOC() and XFREE()
     * bypass the hooks. */
    if ((hooked == 0) && EXPECT_SUCCESS()) {
        return TEST_SKIPPED;
    }
#endif
    return EXPECT_RESULT();
}

/* A pair is valid only with its own SSK, PVT and identity, and the key is
 * usable after validating. */
int test_wc_Eccsi_ValidatePair(void)
{
    EXPECT_DECLS;
#if defined(WOLFCRYPT_HAVE_ECCSI) && defined(WOLFCRYPT_ECCSI_KMS) && \
    defined(WOLFCRYPT_ECCSI_CLIENT)
    EccsiKey kms;
    EccsiKey client;
    WC_RNG rng;
    mp_int ssk;
    mp_int sskOther;
    ecc_point* pvt = NULL;
    ecc_point* pvtOther = NULL;
    char mail[] = "a@wolfssl.com";
    char mailOther[] = "b@wolfssl.com";
    byte pubKey[32 * 2];
    word32 pubKeySz = (word32)sizeof(pubKey);
    byte hash[WC_MAX_DIGEST_SIZE];
    byte hashSz = 0;
    byte sig[32 * 4 + 1];
    word32 sigSz = (word32)sizeof(sig);
    byte msg[4] = { 0x01, 0x02, 0x03, 0x04 };
    int valid = 0;
    int verified = 0;
    int i;

    XMEMSET(&kms, 0, sizeof(kms));
    XMEMSET(&client, 0, sizeof(client));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&ssk, 0, sizeof(ssk));
    XMEMSET(&sskOther, 0, sizeof(sskOther));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(mp_init(&ssk), MP_OKAY);
    ExpectIntEQ(mp_init(&sskOther), MP_OKAY);
    ExpectNotNull(pvt = wc_ecc_new_point());
    ExpectNotNull(pvtOther = wc_ecc_new_point());
    ExpectIntEQ(wc_InitEccsiKey(&kms, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_InitEccsiKey(&client, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_MakeEccsiKey(&kms, &rng), 0);
    ExpectIntEQ(wc_ExportEccsiPublicKey(&kms, pubKey, &pubKeySz, 1), 0);
    ExpectIntEQ(wc_ImportEccsiPublicKey(&client, pubKey, pubKeySz, 1), 0);
    ExpectIntEQ(wc_MakeEccsiPair(&kms, &rng, WC_HASH_TYPE_SHA256,
        (byte*)mail, (word32)XSTRLEN(mail), &ssk, pvt), 0);
    ExpectIntEQ(wc_MakeEccsiPair(&kms, &rng, WC_HASH_TYPE_SHA256,
        (byte*)mailOther, (word32)XSTRLEN(mailOther), &sskOther, pvtOther),
        0);

    /* Validating repeatedly gives the same answer. */
    for (i = 0; i < 2; i++) {
        ExpectIntEQ(wc_ValidateEccsiPair(&client, WC_HASH_TYPE_SHA256,
            (byte*)mail, (word32)XSTRLEN(mail), &ssk, pvt, &valid), 0);
        ExpectIntEQ(valid, 1);
        ExpectIntEQ(wc_ValidateEccsiPair(&client, WC_HASH_TYPE_SHA256,
            (byte*)mail, (word32)XSTRLEN(mail), &sskOther, pvt, &valid), 0);
        ExpectIntEQ(valid, 0);
        ExpectIntEQ(wc_ValidateEccsiPair(&client, WC_HASH_TYPE_SHA256,
            (byte*)mail, (word32)XSTRLEN(mail), &ssk, pvtOther, &valid), 0);
        ExpectIntEQ(valid, 0);
        ExpectIntEQ(wc_ValidateEccsiPair(&client, WC_HASH_TYPE_SHA256,
            (byte*)mailOther, (word32)XSTRLEN(mailOther), &ssk, pvt, &valid),
            0);
        ExpectIntEQ(valid, 0);
    }
    ExpectIntEQ(wc_ValidateEccsiPair(&kms, WC_HASH_TYPE_SHA256,
        (byte*)mail, (word32)XSTRLEN(mail), &ssk, pvt, &valid), 0);
    ExpectIntEQ(valid, 1);

    ExpectIntEQ(wc_HashEccsiId(&client, WC_HASH_TYPE_SHA256, (byte*)mail,
        (word32)XSTRLEN(mail), pvt, hash, &hashSz), 0);
    ExpectIntEQ(wc_SetEccsiPair(&client, &ssk, pvt), 0);
    ExpectIntEQ(wc_SignEccsiHash(&client, &rng, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sig, &sigSz), 0);
    ExpectIntEQ(wc_VerifyEccsiHash(&client, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sig, sigSz, &verified), 0);
    ExpectIntEQ(verified, 1);

    wc_FreeEccsiKey(&client);
    wc_FreeEccsiKey(&kms);
    wc_ecc_del_point(pvtOther);
    wc_ecc_del_point(pvt);
    mp_free(&sskOther);
    mp_free(&ssk);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* The identity hash is only used to verify with the PVT it was calculated
 * with on the verifying key. */
int test_wc_Eccsi_VerifyHashPvt(void)
{
    EXPECT_DECLS;
#if defined(WOLFCRYPT_HAVE_ECCSI) && defined(WOLFCRYPT_ECCSI_KMS) && \
    defined(WOLFCRYPT_ECCSI_CLIENT)
    EccsiKey kms;
    EccsiKey kms2;
    EccsiKey ver;
    WC_RNG rng;
    mp_int sskA;
    mp_int sskB;
    mp_int y;
    mp_int t;
    mp_int n;
    mp_int hs;
    mp_int a;
    mp_int prime;
    ecc_point* pvtA = NULL;
    ecc_point* pvtB = NULL;
    ecc_point* g = NULL;
    ecc_point* pvtF = NULL;
    byte ksak[32];
    word32 ksakSz = (word32)sizeof(ksak);
    byte sigF[32 * 4 + 1];
    word32 sigFSz = (word32)sizeof(sigF);
    char mailA[] = "a@wolfssl.com";
    char mailB[] = "b@wolfssl.com";
    byte pubKey[32 * 2];
    word32 pubKeySz = (word32)sizeof(pubKey);
    byte pubKey2[32 * 2];
    word32 pubKey2Sz = (word32)sizeof(pubKey2);
    byte pubKeyX[32 * 2 + 1];
    word32 pubKeyXSz = (word32)sizeof(pubKeyX);
    byte key2[32 * 3];
    word32 key2Sz = (word32)sizeof(key2);
    byte hashA[WC_MAX_DIGEST_SIZE];
    byte hashB[WC_MAX_DIGEST_SIZE];
    byte hashSz = 0;
    byte sigA[32 * 4 + 1];
    byte sigB[32 * 4 + 1];
    word32 sigASz = (word32)sizeof(sigA);
    word32 sigBSz = (word32)sizeof(sigB);
    byte msg[4] = { 0x01, 0x02, 0x03, 0x04 };
    int verified = 0;

    XMEMSET(&kms, 0, sizeof(kms));
    XMEMSET(&kms2, 0, sizeof(kms2));
    XMEMSET(&ver, 0, sizeof(ver));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(hashA, 0, sizeof(hashA));
    XMEMSET(hashB, 0, sizeof(hashB));
    XMEMSET(&sskA, 0, sizeof(sskA));
    XMEMSET(&sskB, 0, sizeof(sskB));
    XMEMSET(&y, 0, sizeof(y));
    XMEMSET(&t, 0, sizeof(t));
    XMEMSET(&n, 0, sizeof(n));
    XMEMSET(&hs, 0, sizeof(hs));
    XMEMSET(&a, 0, sizeof(a));
    XMEMSET(&prime, 0, sizeof(prime));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(mp_init(&sskA), MP_OKAY);
    ExpectIntEQ(mp_init(&sskB), MP_OKAY);
    ExpectIntEQ(mp_init_multi(&y, &t, &n, &hs, &a, &prime), MP_OKAY);
    ExpectNotNull(pvtA = wc_ecc_new_point());
    ExpectNotNull(pvtB = wc_ecc_new_point());
    ExpectIntEQ(wc_InitEccsiKey(&kms, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_InitEccsiKey(&kms2, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_InitEccsiKey(&ver, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_MakeEccsiKey(&kms, &rng), 0);
    ExpectIntEQ(wc_ExportEccsiPublicKey(&kms, pubKey, &pubKeySz, 1), 0);
    ExpectIntEQ(wc_ImportEccsiPublicKey(&ver, pubKey, pubKeySz, 1), 0);

    ExpectIntEQ(wc_MakeEccsiPair(&kms, &rng, WC_HASH_TYPE_SHA256,
        (byte*)mailA, (word32)XSTRLEN(mailA), &sskA, pvtA), 0);
    ExpectIntEQ(wc_MakeEccsiPair(&kms, &rng, WC_HASH_TYPE_SHA256,
        (byte*)mailB, (word32)XSTRLEN(mailB), &sskB, pvtB), 0);

    ExpectIntEQ(wc_HashEccsiId(&kms, WC_HASH_TYPE_SHA256, (byte*)mailA,
        (word32)XSTRLEN(mailA), pvtA, hashA, &hashSz), 0);
    ExpectIntEQ(wc_SetEccsiPair(&kms, &sskA, pvtA), 0);
    ExpectIntEQ(wc_SignEccsiHash(&kms, &rng, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigA, &sigASz), 0);
    ExpectIntEQ(wc_HashEccsiId(&kms, WC_HASH_TYPE_SHA256, (byte*)mailB,
        (word32)XSTRLEN(mailB), pvtB, hashB, &hashSz), 0);
    ExpectIntEQ(wc_SetEccsiPair(&kms, &sskB, pvtB), 0);
    ExpectIntEQ(wc_SignEccsiHash(&kms, &rng, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigB, &sigBSz), 0);

    /* A hash that was only set has no PVT to check the signature against. */
    ExpectIntEQ(wc_SetEccsiHash(&ver, hashA, hashSz), 0);
    verified = 1;
    ExpectIntEQ(wc_VerifyEccsiHash(&ver, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigA, sigASz, &verified),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(verified, 0);

    ExpectIntEQ(wc_HashEccsiId(&ver, WC_HASH_TYPE_SHA256, (byte*)mailA,
        (word32)XSTRLEN(mailA), pvtA, hashA, &hashSz), 0);
    ExpectIntEQ(wc_VerifyEccsiHash(&ver, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigA, sigASz, &verified), 0);
    ExpectIntEQ(verified, 1);
    /* Setting the hash that was calculated keeps its PVT. */
    ExpectIntEQ(wc_SetEccsiHash(&ver, hashA, hashSz), 0);
    ExpectIntEQ(wc_VerifyEccsiHash(&ver, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigA, sigASz, &verified), 0);
    ExpectIntEQ(verified, 1);
    ExpectIntEQ(wc_VerifyEccsiHash(&ver, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigB, sigBSz, &verified), 0);
    ExpectIntEQ(verified, 0);

    /* Setting another hash does not carry over the PVT of the first. */
    ExpectIntEQ(wc_SetEccsiHash(&ver, hashB, hashSz), 0);
    verified = 1;
    ExpectIntEQ(wc_VerifyEccsiHash(&ver, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigB, sigBSz, &verified),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(verified, 0);
    /* Nor does setting only the start of the first. */
    ExpectIntEQ(wc_SetEccsiHash(&ver, hashA, (byte)(hashSz - 1)), 0);
    verified = 1;
    ExpectIntEQ(wc_VerifyEccsiHash(&ver, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigA, sigASz, &verified),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(verified, 0);
    ExpectIntEQ(wc_SetEccsiHash(&ver, hashA, hashSz), 0);
    ExpectIntEQ(wc_VerifyEccsiHash(&ver, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigA, sigASz, &verified), 0);
    ExpectIntEQ(verified, 1);

    /* Only the hash calculated last keeps its PVT. */
    ExpectIntEQ(wc_HashEccsiId(&ver, WC_HASH_TYPE_SHA256, (byte*)mailB,
        (word32)XSTRLEN(mailB), pvtB, hashB, &hashSz), 0);
    ExpectIntEQ(wc_SetEccsiHash(&ver, hashA, hashSz), 0);
    verified = 1;
    ExpectIntEQ(wc_VerifyEccsiHash(&ver, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigA, sigASz, &verified),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(verified, 0);
    ExpectIntEQ(wc_HashEccsiId(&ver, WC_HASH_TYPE_SHA256, (byte*)mailA,
        (word32)XSTRLEN(mailA), pvtA, hashA, &hashSz), 0);
    ExpectIntEQ(wc_VerifyEccsiHash(&ver, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigA, sigASz, &verified), 0);
    ExpectIntEQ(verified, 1);

    /* Importing the same KPAK again keeps the hash, another one does not. */
    ExpectIntEQ(wc_ImportEccsiPublicKey(&ver, pubKey, pubKeySz, 1), 0);
    ExpectIntEQ(wc_VerifyEccsiHash(&ver, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigA, sigASz, &verified), 0);
    ExpectIntEQ(verified, 1);
    /* So does the same KPAK as an uncompressed point, and a bad length. */
    ExpectIntEQ(wc_ExportEccsiPublicKey(&kms, pubKeyX, &pubKeyXSz, 0), 0);
    ExpectIntEQ(wc_ImportEccsiPublicKey(&ver, pubKeyX, pubKeyXSz, 1), 0);
    ExpectIntEQ(wc_ImportEccsiPublicKey(&ver, pubKey, pubKeySz - 1, 1),
        WC_NO_ERR_TRACE(BUFFER_E));
    verified = 0;
    ExpectIntEQ(wc_VerifyEccsiHash(&ver, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigA, sigASz, &verified), 0);
    ExpectIntEQ(verified, 1);
    ExpectIntEQ(wc_MakeEccsiKey(&kms2, &rng), 0);
    ExpectIntEQ(wc_ExportEccsiPublicKey(&kms2, pubKey2, &pubKey2Sz, 1), 0);
    ExpectIntEQ(wc_ImportEccsiPublicKey(&ver, pubKey2, pubKey2Sz, 1), 0);
    verified = 1;
    ExpectIntEQ(wc_VerifyEccsiHash(&ver, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigA, sigASz, &verified),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(verified, 0);
    ExpectIntEQ(wc_ImportEccsiPublicKey(&ver, pubKey, pubKeySz, 1), 0);
    ExpectIntEQ(wc_HashEccsiId(&ver, WC_HASH_TYPE_SHA256, (byte*)mailA,
        (word32)XSTRLEN(mailA), pvtA, hashA, &hashSz), 0);
    ExpectIntEQ(wc_ExportEccsiKey(&kms2, key2, &key2Sz), 0);
    ExpectIntEQ(wc_ImportEccsiKey(&ver, key2, key2Sz), 0);
    verified = 1;
    ExpectIntEQ(wc_VerifyEccsiHash(&ver, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigA, sigASz, &verified),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(verified, 0);
    ExpectIntEQ(wc_ImportEccsiPublicKey(&ver, pubKey, pubKeySz, 1), 0);
    ExpectIntEQ(wc_HashEccsiId(&ver, WC_HASH_TYPE_SHA256, (byte*)mailA,
        (word32)XSTRLEN(mailA), pvtA, hashA, &hashSz), 0);

    /* A pair made up to hold with the hash of A, PVT' = [(y - KSAK) / HS]G
     * and SSK' = y, signs over another PVT: that signature is not verified. */
    ExpectNotNull(g = wc_ecc_new_point());
    ExpectNotNull(pvtF = wc_ecc_new_point());
    ExpectIntEQ(wc_ecc_export_private_only(&kms.ecc, ksak, &ksakSz), 0);
    ExpectIntEQ(mp_read_unsigned_bin(&t, ksak, ksakSz), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&n, kms.ecc.dp->order, MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&a, kms.ecc.dp->Af, MP_RADIX_HEX), MP_OKAY);
    ExpectIntEQ(mp_read_radix(&prime, kms.ecc.dp->prime, MP_RADIX_HEX),
        MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(&hs, hashA, hashSz), MP_OKAY);
    ExpectIntEQ(mp_set(&y, 0x1234), MP_OKAY);
    /* y - KSAK mod n, as y + (n - KSAK): every math build has these. */
    ExpectIntEQ(mp_sub(&n, &t, &t), MP_OKAY);
    ExpectIntEQ(mp_addmod(&y, &t, &n, &t), MP_OKAY);
    ExpectIntEQ(mp_invmod(&hs, &n, &hs), MP_OKAY);
    ExpectIntEQ(mp_mulmod(&t, &hs, &n, &t), MP_OKAY);
    if (g != NULL) {
        ExpectIntEQ(mp_read_radix(g->x, kms.ecc.dp->Gx, MP_RADIX_HEX),
            MP_OKAY);
        ExpectIntEQ(mp_read_radix(g->y, kms.ecc.dp->Gy, MP_RADIX_HEX),
            MP_OKAY);
        ExpectIntEQ(mp_set(g->z, 1), MP_OKAY);
    }
    ExpectIntEQ(wc_ecc_mulmod(&t, g, pvtF, &a, &prime, 1), MP_OKAY);
    ExpectIntEQ(wc_SetEccsiPair(&kms, &y, pvtF), 0);
    ExpectIntEQ(wc_SetEccsiHash(&kms, hashA, hashSz), 0);
    ExpectIntEQ(wc_SignEccsiHash(&kms, &rng, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigF, &sigFSz), 0);
    verified = 1;
    ExpectIntEQ(wc_VerifyEccsiHash(&ver, WC_HASH_TYPE_SHA256, msg,
        (word32)sizeof(msg), sigF, sigFSz, &verified), 0);
    ExpectIntEQ(verified, 0);

    wc_FreeEccsiKey(&ver);
    wc_FreeEccsiKey(&kms2);
    wc_FreeEccsiKey(&kms);
    wc_ecc_del_point(pvtF);
    wc_ecc_del_point(g);
    wc_ecc_del_point(pvtB);
    wc_ecc_del_point(pvtA);
    mp_free(&prime);
    mp_free(&a);
    mp_free(&hs);
    mp_free(&n);
    mp_free(&t);
    mp_free(&y);
    mp_free(&sskB);
    mp_free(&sskA);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}
