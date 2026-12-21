/* test_signature.c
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

#include <wolfssl/wolfcrypt/signature.h>
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#ifdef HAVE_FALCON
    #include <wolfssl/wolfcrypt/falcon.h>
#endif
#include <tests/api/api.h>
#include <tests/api/test_signature.h>
#include <tests/api/test_falcon.h>

/* Nominal digest size the wrapper rates WC_SIG_MIN_HASH_TYPE at, whether or
 * not that hash is compiled in. */
#define TEST_SIG_FLOOR_SZ                                                   \
    ((WC_SIG_MIN_HASH_TYPE == WC_HASH_TYPE_MD2 ||                           \
      WC_SIG_MIN_HASH_TYPE == WC_HASH_TYPE_MD4 ||                           \
      WC_SIG_MIN_HASH_TYPE == WC_HASH_TYPE_MD5) ? 16 :                      \
     (WC_SIG_MIN_HASH_TYPE == WC_HASH_TYPE_SHA ||                           \
      WC_SIG_MIN_HASH_TYPE == WC_HASH_TYPE_MD5_SHA) ? 20 :                  \
     (WC_SIG_MIN_HASH_TYPE == WC_HASH_TYPE_SHA224 ||                        \
      WC_SIG_MIN_HASH_TYPE == WC_HASH_TYPE_SHA512_224 ||                    \
      WC_SIG_MIN_HASH_TYPE == WC_HASH_TYPE_SHA3_224) ? 28 :                 \
     (WC_SIG_MIN_HASH_TYPE == WC_HASH_TYPE_SHA384 ||                        \
      WC_SIG_MIN_HASH_TYPE == WC_HASH_TYPE_SHA3_384) ? 48 :                 \
     (WC_SIG_MIN_HASH_TYPE == WC_HASH_TYPE_SHA512 ||                        \
      WC_SIG_MIN_HASH_TYPE == WC_HASH_TYPE_SHA3_512 ||                      \
      WC_SIG_MIN_HASH_TYPE == WC_HASH_TYPE_BLAKE2B ||                       \
      WC_SIG_MIN_HASH_TYPE == WC_HASH_TYPE_SHAKE256) ? 64 : 32)

/* Testing wc_SignatureGetSize() for signature type ECC */
int test_wc_SignatureGetSize_ecc(void)
{
    EXPECT_DECLS;
#if !defined(NO_SIG_WRAPPER) && defined(HAVE_ECC) && !defined(NO_ECC256)
    enum wc_SignatureType sig_type;
    word32 key_len;
    ecc_key ecc;
    const char* qx =
        "fa2737fb93488d19caef11ae7faf6b7f4bcd67b286e3fc54e8a65c2b74aeccb0";
    const char* qy =
        "d4ccd6dae698208aa8c3a6f39e45510d03be09b2f124bfc067856c324f9b4d09";
    const char* d =
        "be34baa8d040a3b991f9075b56ba292f755b90e4b6dc10dad36715c33cfdac25";

    XMEMSET(&ecc, 0, sizeof(ecc_key));

    ExpectIntEQ(wc_ecc_init(&ecc), 0);
    ExpectIntEQ(wc_ecc_import_raw(&ecc, qx, qy, d, "SECP256R1"), 0);
    /* Input for signature type ECC */
    sig_type = WC_SIGNATURE_TYPE_ECC;
    key_len = sizeof(ecc_key);
    ExpectIntGT(wc_SignatureGetSize(sig_type, &ecc, key_len), 0);

    /* Test bad args */
    /* // NOLINTBEGIN(clang-analyzer-optin.core.EnumCastOutOfRange) */
    sig_type = (enum wc_SignatureType) 100;
    /* // NOLINTEND(clang-analyzer-optin.core.EnumCastOutOfRange) */
    ExpectIntEQ(wc_SignatureGetSize(sig_type, &ecc, key_len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    sig_type = WC_SIGNATURE_TYPE_ECC;
    ExpectIntEQ(wc_SignatureGetSize(sig_type, NULL, key_len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    key_len = (word32)0;
    ExpectIntEQ(wc_SignatureGetSize(sig_type, &ecc, key_len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* key_len must be exactly sizeof(ecc_key): one less or one more is invalid */
    key_len = (word32)(sizeof(ecc_key) - 1);
    ExpectIntEQ(wc_SignatureGetSize(sig_type, &ecc, key_len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    key_len = (word32)(sizeof(ecc_key) + 1);
    ExpectIntEQ(wc_SignatureGetSize(sig_type, &ecc, key_len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    DoExpectIntEQ(wc_ecc_free(&ecc), 0);
#endif /* !NO_SIG_WRAPPER && HAVE_ECC && !NO_ECC256 */
    return EXPECT_RESULT();
} /* END test_wc_SignatureGetSize_ecc() */

/* Testing wc_SignatureGetSize() for signature type rsa */
int test_wc_SignatureGetSize_rsa(void)
{
    EXPECT_DECLS;
#if !defined(NO_SIG_WRAPPER) && !defined(NO_RSA)
    enum wc_SignatureType sig_type;
    word32 key_len;
    word32 idx = 0;
    RsaKey rsa_key;
    byte* tmp = NULL;
    size_t bytes;

    XMEMSET(&rsa_key, 0, sizeof(RsaKey));

    #ifdef USE_CERT_BUFFERS_1024
        bytes = (size_t)sizeof_client_key_der_1024;
        if (bytes < (size_t)sizeof_client_key_der_1024)
            bytes = (size_t)sizeof_client_cert_der_1024;
    #elif defined(USE_CERT_BUFFERS_2048)
        bytes = (size_t)sizeof_client_key_der_2048;
        if (bytes < (size_t)sizeof_client_cert_der_2048)
            bytes = (size_t)sizeof_client_cert_der_2048;
    #else
        bytes = FOURK_BUF;
    #endif

    ExpectNotNull(tmp = (byte*)XMALLOC(bytes, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (tmp != NULL) {
    #ifdef USE_CERT_BUFFERS_1024
        XMEMCPY(tmp, client_key_der_1024, (size_t)sizeof_client_key_der_1024);
    #elif defined(USE_CERT_BUFFERS_2048)
        XMEMCPY(tmp, client_key_der_2048, (size_t)sizeof_client_key_der_2048);
    #elif !defined(NO_FILESYSTEM)
        XFILE file = XBADFILE;
        ExpectTrue((file = XFOPEN(clientKey, "rb")) != XBADFILE);
        ExpectIntGT(bytes = (size_t)XFREAD(tmp, 1, FOURK_BUF, file), 0);
        if (file != XBADFILE) {
            XFCLOSE(file);
        }
    #else
        ExpectFail();
    #endif
    }

    ExpectIntEQ(wc_InitRsaKey_ex(&rsa_key, HEAP_HINT, testDevId), 0);
    ExpectIntEQ(wc_RsaPrivateKeyDecode(tmp, &idx, &rsa_key, (word32)bytes), 0);
    /* Input for signature type RSA */
    sig_type = WC_SIGNATURE_TYPE_RSA;
    key_len = sizeof(RsaKey);
    ExpectIntGT(wc_SignatureGetSize(sig_type, &rsa_key, key_len), 0);

    /* Test bad args */
    /* // NOLINTBEGIN(clang-analyzer-optin.core.EnumCastOutOfRange) */
    sig_type = (enum wc_SignatureType)100;
    /* // NOLINTEND(clang-analyzer-optin.core.EnumCastOutOfRange) */
    ExpectIntEQ(wc_SignatureGetSize(sig_type, &rsa_key, key_len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    sig_type = WC_SIGNATURE_TYPE_RSA;
    ExpectIntEQ(wc_SignatureGetSize(sig_type, NULL, key_len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    key_len = (word32)0;
    ExpectIntEQ(wc_SignatureGetSize(sig_type, &rsa_key, key_len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* key_len must be exactly sizeof(RsaKey): one less or one more is invalid */
    key_len = (word32)(sizeof(RsaKey) - 1);
    ExpectIntEQ(wc_SignatureGetSize(sig_type, &rsa_key, key_len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    key_len = (word32)(sizeof(RsaKey) + 1);
    ExpectIntEQ(wc_SignatureGetSize(sig_type, &rsa_key, key_len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    DoExpectIntEQ(wc_FreeRsaKey(&rsa_key), 0);
    XFREE(tmp, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif /* !NO_SIG_WRAPPER && !NO_RSA */
    return EXPECT_RESULT();
} /* END test_wc_SignatureGetSize_rsa(void) */

int test_wc_falcon_sign_verify(void)
{
    EXPECT_DECLS;
#ifdef TEST_FALCON_HAVE_SIGN
    /* Whichever level this build has; --enable-falcon=level1 / =level5 drops
     * the other, and wc_falcon_set_level() then rejects it. */
#ifndef WOLFSSL_NO_FALCON_LEVEL1
    const byte level = FALCON_LEVEL1;
    const byte* benchKey = bench_falcon_level1_key;
    const word32 benchKeySz = (word32)sizeof_bench_falcon_level1_key;
#else
    const byte level = FALCON_LEVEL5;
    const byte* benchKey = bench_falcon_level5_key;
    const word32 benchKeySz = (word32)sizeof_bench_falcon_level5_key;
#endif
    falcon_key key;
    WC_RNG rng;
    byte sig[FALCON_MAX_SIG_SIZE];
    word32 sigLen = (word32)sizeof(sig);
    word32 idx = 0;
    int verified = 0;
    static const byte msg[] = "wolfssl falcon coverage";

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_falcon_init(&key), 0);
    ExpectIntEQ(wc_falcon_set_level(&key, level), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* Use the embedded benchmark key rather than generating one: this is a
     * wrapper-level smoke test (the native suite lives in test_falcon.c), so
     * a fixed key keeps it fast and deterministic. */
    ExpectIntEQ(wc_Falcon_PrivateKeyDecode(benchKey, &idx, &key, benchKeySz),
        0);

    ExpectIntGT(wc_falcon_size(&key), 0);
    ExpectIntGT(wc_falcon_pub_size(&key), 0);
    ExpectIntGT(wc_falcon_priv_size(&key), 0);
    ExpectIntGT(wc_falcon_sig_size(&key), 0);
    ExpectIntEQ(wc_falcon_sign_msg(msg, (word32)sizeof(msg), sig, &sigLen,
        &key, &rng), 0);
    ExpectIntEQ(wc_falcon_verify_msg(sig, sigLen, msg, (word32)sizeof(msg),
        &verified, &key), 0);
    ExpectIntEQ(verified, 1);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_falcon_free(&key);
#endif
    return EXPECT_RESULT();
}

/* Decision coverage for the wc_Signature{Verify,Generate}{,Hash,_ex}()
 * dispatch wrapper: argument-check independence pairs, sig_type switch
 * dispatch (including the sig_type-NONE/default arm and unsupported-type
 * arms), hash-type/size validation, and the RSA_W_ENC DigestInfo
 * checks.
 *
 * Also covers, for the ECC and plain-RSA verify paths in
 * wolfcrypt/src/signature.c:
 *   - "(ret != 0 || is_valid_sig != 1)" (ECC): both independence pairs,
 *     via a corrupted-signature call (ret != 0, masking is_valid_sig) and
 *     a wrong-data call (ret == 0, is_valid_sig == 0).
 *   - "((word32)ret == hash_len && XMEMCMP(...) == 0)" (RSA): the
 *     XMEMCMP-operand independence pair, via a wrong-data call that
 *     decrypts to a correct-length but mismatching plaintext.
 * NOT closeable: "(ret >= 0 && plain_ptr)" (RSA) - in this software-only
 * build (no crypto-cb/hardware backend), wc_RsaSSL_VerifyInline() only
 * ever assigns plain_ptr when it returns ret >= 0 (see wc_RsaUnPad_ex's
 * caller in rsa.c), so the two operands are perfectly coupled and cannot
 * be toggled independently: a structurally-complementary pair. */
int test_wc_SignatureDecisionCoverage(void)
{
    EXPECT_DECLS;
#ifndef NO_SIG_WRAPPER
#ifdef HAVE_ECC
    {
        ecc_key ecc;
        enum wc_SignatureType sig_type = WC_SIGNATURE_TYPE_ECC;
        word32 key_len = (word32)sizeof(ecc_key);
        int eccSigMax = 0;
        /* Non-zero: wc_ecc_sign_hash() rejects an all-0's digest with
         * ECC_BAD_ARG_E (unless WC_ALLOW_ECC_ZERO_HASH), and this buffer
         * is used both for arg-check calls (content irrelevant) and for
         * a genuine sign at the end of this block. */
        byte hash[WC_SHA256_DIGEST_SIZE];
        word32 hash_len = (word32)sizeof(hash);
        byte sig[128] = {0};
        word32 sig_len;
        const char* qx =
            "fa2737fb93488d19caef11ae7faf6b7f4bcd67b286e3fc54e8a65c2b74aeccb0";
        const char* qy =
            "d4ccd6dae698208aa8c3a6f39e45510d03be09b2f124bfc067856c324f9b4d09";
        const char* d =
            "be34baa8d040a3b991f9075b56ba292f755b90e4b6dc10dad36715c33cfdac25";

        XMEMSET(&ecc, 0, sizeof(ecc));
        XMEMSET(hash, 0x11, sizeof(hash));
        ExpectIntEQ(wc_ecc_init(&ecc), 0);
        ExpectIntEQ(wc_ecc_import_raw(&ecc, qx, qy, d, "SECP256R1"), 0);
        ExpectIntGT(eccSigMax = wc_SignatureGetSize(sig_type, &ecc, key_len),
            0);
        sig_len = (word32)eccSigMax;

        /* wc_SignatureVerifyHash(): argument-check independence pairs.
         * Each call flips exactly one operand of the arg-check OR-chain
         * while holding the others at a valid value. */
        ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256, sig_type,
            NULL, hash_len, sig, sig_len, &ecc, key_len),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256, sig_type,
            hash, 0, sig, sig_len, &ecc, key_len),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256, sig_type,
            hash, hash_len, NULL, sig_len, &ecc, key_len),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256, sig_type,
            hash, hash_len, sig, 0, &ecc, key_len),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256, sig_type,
            hash, hash_len, sig, sig_len, NULL, key_len),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256, sig_type,
            hash, hash_len, sig, sig_len, &ecc, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
        /* A nonzero short key reaches the size check in the wrapper. */
        ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256, sig_type,
            hash, hash_len, sig, sig_len, &ecc, key_len - 1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

        /* sig_len greater than wc_SignatureGetSize() allows */
        ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256, sig_type,
            hash, hash_len, sig, (word32)(eccSigMax + 100000), &ecc,
            key_len), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* Invalid/unsupported hash type: wc_HashGetDigestSize() < 0 */
        ExpectIntEQ(wc_SignatureVerifyHash((enum wc_HashType)999, sig_type,
            hash, hash_len, sig, sig_len, &ecc, key_len),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* hash_len mismatch on the non-RSA_W_ENC path -> BAD_LENGTH_E */
        ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256, sig_type,
            hash, (word32)(hash_len - 1), sig, sig_len, &ecc, key_len),
            WC_NO_ERR_TRACE(BAD_LENGTH_E));

        /* wc_SignatureVerify(): same argument-check independence pairs at
         * the data (pre-hash) level, plus a genuine sign/verify-mismatch
         * (SIG_VERIFY_E) and the weak-hash rejection. */
        {
            byte data[16];
            word32 data_len = (word32)sizeof(data);
            WC_RNG rng;

            XMEMSET(data, 0x5A, sizeof(data));
            XMEMSET(&rng, 0, sizeof(rng));
            ExpectIntEQ(wc_InitRng(&rng), 0);

            ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256, sig_type,
                NULL, data_len, sig, sig_len, &ecc, key_len),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256, sig_type,
                data, 0, sig, sig_len, &ecc, key_len),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256, sig_type,
                data, data_len, NULL, sig_len, &ecc, key_len),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256, sig_type,
                data, data_len, sig, 0, &ecc, key_len),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256, sig_type,
                data, data_len, sig, sig_len, NULL, key_len),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256, sig_type,
                data, data_len, sig, sig_len, &ecc, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
            ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256, sig_type,
                data, data_len, sig, sig_len, &ecc, key_len - 1),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

            /* sig_len too large for the key/sig_type */
            ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256, sig_type,
                data, data_len, sig, (word32)(eccSigMax + 100000), &ecc,
                key_len), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

            /* Invalid hash type */
            ExpectIntEQ(wc_SignatureVerify((enum wc_HashType)999, sig_type,
                data, data_len, sig, sig_len, &ecc, key_len),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#ifndef NO_SHA
            /* Hash weaker than WC_SIG_MIN_HASH_TYPE (default SHA-256)
             * rejected by wc_SignatureCheckHashStrength(). Only assert
             * when SHA-1 is below the effective floor of this build. */
            if (TEST_SIG_FLOOR_SZ > WC_SHA_DIGEST_SIZE) {
                ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA, sig_type,
                    data, data_len, sig, sig_len, &ecc, key_len),
                    WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            }
#endif

            /* Real signature that fails verification: SIG_VERIFY_E.
             * Corrupting the leading DER SEQUENCE-tag byte makes
             * wc_ecc_verify_hash() itself fail (ret != 0): independence
             * pair (true side) for the "ret != 0" operand of
             * "(ret != 0 || is_valid_sig != 1)", masking is_valid_sig. */
            {
                byte realSig[128] = {0};
                word32 realSigLen = (word32)sizeof(realSig);

                ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256,
                    sig_type, data, data_len, realSig, &realSigLen, &ecc,
                    key_len, &rng), 0);
                realSig[0] = (byte)(realSig[0] ^ 0xFF);
                ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256, sig_type,
                    data, data_len, realSig, realSigLen, &ecc, key_len),
                    WC_NO_ERR_TRACE(SIG_VERIFY_E));
            }

            /* A syntactically-valid signature (untouched DER encoding) that
             * mathematically fails verification because it was generated
             * over DIFFERENT data: wc_ecc_verify_hash() itself returns
             * ret == 0 but sets is_valid_sig to 0 -> independence pair
             * (true side) for the "is_valid_sig != 1" operand, with
             * "ret != 0" held false this time. */
            {
                byte otherData[16];
                byte realSig2[128] = {0};
                word32 realSig2Len = (word32)sizeof(realSig2);

                XMEMSET(otherData, 0xA5, sizeof(otherData));
                ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256,
                    sig_type, data, data_len, realSig2, &realSig2Len, &ecc,
                    key_len, &rng), 0);
                ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256, sig_type,
                    otherData, (word32)sizeof(otherData), realSig2,
                    realSig2Len, &ecc, key_len),
                    WC_NO_ERR_TRACE(SIG_VERIFY_E));
            }

            DoExpectIntEQ(wc_FreeRng(&rng), 0);
        }

        /* wc_SignatureGenerateHash_ex(): argument checks (mirrors the
         * VerifyHash pairs above, plus the sig / sig_len pointer split),
         * the sig_type switch default arm (reachable here, unlike in
         * VerifyHash, because the size guard is '*sig_len < GetSize()'
         * rather than 'sig_len > GetSize()': a positive *sig_len is never
         * less than GetSize()'s negative BAD_FUNC_ARG for an invalid
         * sig_type), and the verify-flag independence pair. */
        {
            byte genSig[128] = {0};
            word32 genSigLen = (word32)eccSigMax;
            WC_RNG rng;

            XMEMSET(&rng, 0, sizeof(rng));
            ExpectIntEQ(wc_InitRng(&rng), 0);

            ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
                sig_type, NULL, hash_len, genSig, &genSigLen, &ecc, key_len,
                &rng, 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
                sig_type, hash, 0, genSig, &genSigLen, &ecc, key_len,
                &rng, 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
                sig_type, hash, hash_len, NULL, &genSigLen, &ecc, key_len,
                &rng, 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
                sig_type, hash, hash_len, genSig, NULL, &ecc, key_len,
                &rng, 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            {
                word32 zeroLen = 0;
                ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
                    sig_type, hash, hash_len, genSig, &zeroLen, &ecc,
                    key_len, &rng, 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            }
            ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
                sig_type, hash, hash_len, genSig, &genSigLen, NULL, key_len,
                &rng, 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
                sig_type, hash, hash_len, genSig, &genSigLen, &ecc, 0,
                &rng, 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

            /* *sig_len too small for key/sig_type */
            {
                word32 tinyLen = 1;
                ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
                    sig_type, hash, hash_len, genSig, &tinyLen, &ecc,
                    key_len, &rng, 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            }

            /* Invalid hash type */
            {
                word32 lenCopy = (word32)eccSigMax;
                ExpectIntEQ(wc_SignatureGenerateHash_ex(
                    (enum wc_HashType)999, sig_type, hash, hash_len, genSig,
                    &lenCopy, &ecc, key_len, &rng, 1),
                    WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            }

            /* sig_type NONE reaches the switch() default arm (see comment
             * above); asserts a genuinely different decision than the
             * arg-check/size-check BAD_FUNC_ARG returns above. */
            {
                word32 lenCopy = (word32)eccSigMax;
                ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
                    WC_SIGNATURE_TYPE_NONE, hash, hash_len, genSig, &lenCopy,
                    &ecc, key_len, &rng, 1),
                    WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            }

            /* verify == 0: skip the internal round-trip verify even though
             * ret == 0 (independence pair on the verify operand; the ret
             * operand is exercised by the BAD_FUNC_ARG cases above, all
             * called with verify == 1). */
            genSigLen = (word32)eccSigMax;
            ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
                sig_type, hash, hash_len, genSig, &genSigLen, &ecc, key_len,
                &rng, 0), 0);

            DoExpectIntEQ(wc_FreeRng(&rng), 0);
        }

        /* wc_SignatureGenerate(): mirrors the argument checks above at the
         * data (pre-hash) level. */
        {
            byte data[16];
            word32 data_len = (word32)sizeof(data);
            byte genSig[128] = {0};
            word32 genSigLen = (word32)eccSigMax;
            WC_RNG rng;

            XMEMSET(data, 0xA5, sizeof(data));
            XMEMSET(&rng, 0, sizeof(rng));
            ExpectIntEQ(wc_InitRng(&rng), 0);

            ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256, sig_type,
                NULL, data_len, genSig, &genSigLen, &ecc, key_len, &rng),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256, sig_type,
                data, 0, genSig, &genSigLen, &ecc, key_len, &rng),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256, sig_type,
                data, data_len, NULL, &genSigLen, &ecc, key_len, &rng),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256, sig_type,
                data, data_len, genSig, NULL, &ecc, key_len, &rng),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            {
                word32 zeroLen = 0;
                ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256,
                    sig_type, data, data_len, genSig, &zeroLen, &ecc,
                    key_len, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            }
            ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256, sig_type,
                data, data_len, genSig, &genSigLen, NULL, key_len, &rng),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256, sig_type,
                data, data_len, genSig, &genSigLen, &ecc, 0, &rng),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

            /* *sig_len too small */
            {
                word32 tinyLen = 1;
                ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256,
                    sig_type, data, data_len, genSig, &tinyLen, &ecc,
                    key_len, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            }

            /* Invalid hash type */
            {
                word32 lenCopy = (word32)eccSigMax;
                ExpectIntEQ(wc_SignatureGenerate((enum wc_HashType)999,
                    sig_type, data, data_len, genSig, &lenCopy, &ecc,
                    key_len, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            }

#ifndef NO_SHA
            /* Weak hash rejected before any hashing/signing occurs. Only
             * assert when SHA-1 is below the effective floor of this
             * build. */
            if (TEST_SIG_FLOOR_SZ > WC_SHA_DIGEST_SIZE) {
                word32 lenCopy = (word32)eccSigMax;
                ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA, sig_type,
                    data, data_len, genSig, &lenCopy, &ecc, key_len, &rng),
                    WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            }
#endif
            DoExpectIntEQ(wc_FreeRng(&rng), 0);
        }

        DoExpectIntEQ(wc_ecc_free(&ecc), 0);
    }
#endif /* HAVE_ECC */

#ifndef NO_RSA
    {
        RsaKey rsa_key;
        word32 idx = 0;
        byte* tmp = NULL;
        size_t bytes;
        word32 key_len = (word32)sizeof(RsaKey);
        int rsaSigMax = 0;
        byte hashGarbage[32];
        byte sigBuf[1] = {0};

        XMEMSET(&rsa_key, 0, sizeof(RsaKey));
        XMEMSET(hashGarbage, 0xEE, sizeof(hashGarbage));

    #ifdef USE_CERT_BUFFERS_1024
        bytes = (size_t)sizeof_client_key_der_1024;
    #elif defined(USE_CERT_BUFFERS_2048)
        bytes = (size_t)sizeof_client_key_der_2048;
    #else
        bytes = FOURK_BUF;
    #endif

        ExpectNotNull(tmp = (byte*)XMALLOC(bytes, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        if (tmp != NULL) {
        #ifdef USE_CERT_BUFFERS_1024
            XMEMCPY(tmp, client_key_der_1024,
                (size_t)sizeof_client_key_der_1024);
        #elif defined(USE_CERT_BUFFERS_2048)
            XMEMCPY(tmp, client_key_der_2048,
                (size_t)sizeof_client_key_der_2048);
        #elif !defined(NO_FILESYSTEM)
            XFILE file = XBADFILE;
            ExpectTrue((file = XFOPEN(clientKey, "rb")) != XBADFILE);
            ExpectIntGT(bytes = (size_t)XFREAD(tmp, 1, FOURK_BUF, file), 0);
            if (file != XBADFILE) {
                XFCLOSE(file);
            }
        #else
            ExpectFail();
        #endif
        }

        ExpectIntEQ(wc_InitRsaKey_ex(&rsa_key, HEAP_HINT, testDevId), 0);
        ExpectIntEQ(wc_RsaPrivateKeyDecode(tmp, &idx, &rsa_key,
            (word32)bytes), 0);
        ExpectIntGT(rsaSigMax = wc_SignatureGetSize(
            WC_SIGNATURE_TYPE_RSA_W_ENC, &rsa_key, key_len), 0);

        /* Non-DER hash_data for RSA_W_ENC -> ASN_PARSE_E */
        ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256,
            WC_SIGNATURE_TYPE_RSA_W_ENC, hashGarbage,
            (word32)sizeof(hashGarbage), sigBuf, (word32)sizeof(sigBuf),
            &rsa_key, key_len), WC_NO_ERR_TRACE(ASN_PARSE_E));

#if !defined(NO_ASN) && !defined(NO_SHA)
        /* Well-formed DigestInfo (built for a SHA-256-sized digest) but
         * verified as SHA-1 -> ASN_PARSE_E, or BAD_FUNC_ARG when SHA-1 is
         * below the hash-strength floor */
        {
            byte digest[WC_SHA256_DIGEST_SIZE] = {0};
            byte encoded[MAX_DER_DIGEST_SZ] = {0};
            int oid = 0;
            word32 encLen = 0;
            int shaErr = (TEST_SIG_FLOOR_SZ > WC_SHA_DIGEST_SIZE) ?
                WC_NO_ERR_TRACE(BAD_FUNC_ARG) : WC_NO_ERR_TRACE(ASN_PARSE_E);

            XMEMSET(digest, 0x11, sizeof(digest));
            ExpectIntGE(oid = wc_HashGetOID(WC_HASH_TYPE_SHA256), 0);
            ExpectIntGT((int)(encLen = wc_EncodeSignature(encoded, digest,
                (word32)sizeof(digest), oid)), 0);

            ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA,
                WC_SIGNATURE_TYPE_RSA_W_ENC, encoded, encLen, sigBuf,
                (word32)sizeof(sigBuf), &rsa_key, key_len), shaErr);
        }
#endif /* !NO_ASN && !NO_SHA */

        /* Plain RSA: a syntactically-valid signature whose decrypted,
         * unpadded plaintext is exactly hash_len bytes (so
         * "(word32)ret == hash_len" is true) but whose content does not
         * match hash_data, because the signature was generated over
         * DIFFERENT data: independence pair (false side) for the
         * "XMEMCMP(...) == 0" operand, with "(word32)ret == hash_len" held
         * true -> SIG_VERIFY_E. The true/true (matching) side is exercised
         * by the plain-RSA round trip in test_wc_SignatureFeatureCoverage().
         */
        {
            WC_RNG rng;
            byte data[16];
            byte otherData[16];
            word32 data_len = (word32)sizeof(data);
            byte realSig[512] = {0};
            word32 realSigLen = (word32)sizeof(realSig);

            XMEMSET(data, 0x24, sizeof(data));
            XMEMSET(otherData, 0x99, sizeof(otherData));
            XMEMSET(&rng, 0, sizeof(rng));
            ExpectIntEQ(wc_InitRng(&rng), 0);

            ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256,
                WC_SIGNATURE_TYPE_RSA, data, data_len, realSig, &realSigLen,
                &rsa_key, key_len, &rng), 0);
            ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256,
                WC_SIGNATURE_TYPE_RSA, otherData, (word32)sizeof(otherData),
                realSig, realSigLen, &rsa_key, key_len),
                WC_NO_ERR_TRACE(SIG_VERIFY_E));
            DoExpectIntEQ(wc_FreeRng(&rng), 0);
        }

        DoExpectIntEQ(wc_FreeRsaKey(&rsa_key), 0);
        XFREE(tmp, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif /* !NO_RSA */
#endif /* !NO_SIG_WRAPPER */
    return EXPECT_RESULT();
} /* END test_wc_SignatureDecisionCoverage() */

/* Feature/positive-path coverage for wc_Signature{Verify,Generate}{,Hash,_ex}():
 * full sign+verify round trips for each supported sig_type (ECC, RSA,
 * RSA_W_ENC), and the verify-flag "true" independence pair (the "false"
 * pair is exercised in test_wc_SignatureDecisionCoverage()). */
int test_wc_SignatureFeatureCoverage(void)
{
    EXPECT_DECLS;
#ifndef NO_SIG_WRAPPER
#ifdef HAVE_ECC
    {
        ecc_key ecc;
        WC_RNG rng;
        enum wc_SignatureType sig_type = WC_SIGNATURE_TYPE_ECC;
        word32 key_len = (word32)sizeof(ecc_key);
        byte data[32];
        word32 data_len = (word32)sizeof(data);
        byte sig[128] = {0};
        word32 sig_len;
        const char* qx =
            "fa2737fb93488d19caef11ae7faf6b7f4bcd67b286e3fc54e8a65c2b74aeccb0";
        const char* qy =
            "d4ccd6dae698208aa8c3a6f39e45510d03be09b2f124bfc067856c324f9b4d09";
        const char* d =
            "be34baa8d040a3b991f9075b56ba292f755b90e4b6dc10dad36715c33cfdac25";

        XMEMSET(&ecc, 0, sizeof(ecc));
        XMEMSET(data, 0x42, sizeof(data));
        XMEMSET(&rng, 0, sizeof(rng));

        ExpectIntEQ(wc_ecc_init(&ecc), 0);
        ExpectIntEQ(wc_ecc_import_raw(&ecc, qx, qy, d, "SECP256R1"), 0);
        ExpectIntEQ(wc_InitRng(&rng), 0);

        /* wc_SignatureGetSize(): positive path for ECC */
        ExpectIntGT(wc_SignatureGetSize(sig_type, &ecc, key_len), 0);

        /* Full generate+verify round trip via the data-level API (default
         * verify == 1): exercises the "ret == 0 && verify" true branch,
         * where the internal wc_SignatureVerifyHash() round-trip call
         * itself succeeds. */
        sig_len = (word32)sizeof(sig);
        ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256, sig_type,
            data, data_len, sig, &sig_len, &ecc, key_len, &rng), 0);
        ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256, sig_type,
            data, data_len, sig, sig_len, &ecc, key_len), 0);

        /* Hash-level round trip, independently confirming the sig that
         * wc_SignatureGenerateHash_ex() produced with verify == 0 (see
         * test_wc_SignatureDecisionCoverage()) is a valid signature. */
        {
            byte hash[WC_SHA256_DIGEST_SIZE] = {0};
            byte sig2[128] = {0};
            word32 sig2_len = (word32)sizeof(sig2);

            ExpectIntEQ(wc_Hash(WC_HASH_TYPE_SHA256, data, data_len, hash,
                (word32)sizeof(hash)), 0);
            ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
                sig_type, hash, (word32)sizeof(hash), sig2, &sig2_len, &ecc,
                key_len, &rng, 0), 0);
            ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256, sig_type,
                hash, (word32)sizeof(hash), sig2, sig2_len, &ecc, key_len),
                0);

            /* Hash length that does not match hash_type */
            sig2_len = (word32)sizeof(sig2);
            ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
                sig_type, hash, (word32)sizeof(hash) - 1, sig2, &sig2_len,
                &ecc, key_len, &rng, 0), WC_NO_ERR_TRACE(BAD_LENGTH_E));
        }

        DoExpectIntEQ(wc_FreeRng(&rng), 0);
        DoExpectIntEQ(wc_ecc_free(&ecc), 0);
    }
#endif /* HAVE_ECC */

#ifndef NO_RSA
    {
        RsaKey rsa_key;
        WC_RNG rng;
        word32 idx = 0;
        byte* tmp = NULL;
        size_t bytes;
        word32 key_len = (word32)sizeof(RsaKey);
        byte data[32];
        word32 data_len = (word32)sizeof(data);
        byte sig[512] = {0};
        word32 sig_len;

        XMEMSET(&rsa_key, 0, sizeof(RsaKey));
        XMEMSET(data, 0x24, sizeof(data));
        XMEMSET(&rng, 0, sizeof(rng));

    #ifdef USE_CERT_BUFFERS_1024
        bytes = (size_t)sizeof_client_key_der_1024;
    #elif defined(USE_CERT_BUFFERS_2048)
        bytes = (size_t)sizeof_client_key_der_2048;
    #else
        bytes = FOURK_BUF;
    #endif

        ExpectNotNull(tmp = (byte*)XMALLOC(bytes, HEAP_HINT,
            DYNAMIC_TYPE_TMP_BUFFER));
        if (tmp != NULL) {
        #ifdef USE_CERT_BUFFERS_1024
            XMEMCPY(tmp, client_key_der_1024,
                (size_t)sizeof_client_key_der_1024);
        #elif defined(USE_CERT_BUFFERS_2048)
            XMEMCPY(tmp, client_key_der_2048,
                (size_t)sizeof_client_key_der_2048);
        #elif !defined(NO_FILESYSTEM)
            XFILE file = XBADFILE;
            ExpectTrue((file = XFOPEN(clientKey, "rb")) != XBADFILE);
            ExpectIntGT(bytes = (size_t)XFREAD(tmp, 1, FOURK_BUF, file), 0);
            if (file != XBADFILE) {
                XFCLOSE(file);
            }
        #else
            ExpectFail();
        #endif
        }

        ExpectIntEQ(wc_InitRsaKey_ex(&rsa_key, HEAP_HINT, testDevId), 0);
        ExpectIntEQ(wc_RsaPrivateKeyDecode(tmp, &idx, &rsa_key,
            (word32)bytes), 0);
        ExpectIntEQ(wc_InitRng(&rng), 0);

        /* wc_SignatureGetSize(): positive path for RSA */
        ExpectIntGT(wc_SignatureGetSize(WC_SIGNATURE_TYPE_RSA, &rsa_key,
            key_len), 0);

        /* Plain RSA (PKCS#1 v1.5, no DigestInfo wrapper) round trip */
        sig_len = (word32)sizeof(sig);
        ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256,
            WC_SIGNATURE_TYPE_RSA, data, data_len, sig, &sig_len, &rsa_key,
            key_len, &rng), 0);
        ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256,
            WC_SIGNATURE_TYPE_RSA, data, data_len, sig, sig_len, &rsa_key,
            key_len), 0);

        /* Plain RSA hash length that does not match hash_type */
        sig_len = (word32)sizeof(sig);
        ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
            WC_SIGNATURE_TYPE_RSA, data, data_len - 1, sig, &sig_len,
            &rsa_key, key_len, &rng, 0), WC_NO_ERR_TRACE(BAD_LENGTH_E));

#ifndef NO_ASN
        /* RSA_W_ENC round trip: true branch of
         * "hash_enc_len += MAX_DER_DIGEST_ASN_SZ", wc_SignatureDerEncode()'s
         * success path, and the RSA_W_ENC DigestInfo check success path in
         * wc_SignatureVerifyHash() (complementing the ASN_PARSE_E
         * failure paths in test_wc_SignatureDecisionCoverage()).
         */
        {
            byte sigEnc[512] = {0};
            word32 sigEncLen = (word32)sizeof(sigEnc);

            ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256,
                WC_SIGNATURE_TYPE_RSA_W_ENC, data, data_len, sigEnc,
                &sigEncLen, &rsa_key, key_len, &rng), 0);
            ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256,
                WC_SIGNATURE_TYPE_RSA_W_ENC, data, data_len, sigEnc,
                sigEncLen, &rsa_key, key_len), 0);
        }

        /* RSA_W_ENC hash API input checks */
        {
            byte hash[WC_SHA256_DIGEST_SIZE];
            byte enc[MAX_DER_DIGEST_SZ];
            word32 encLen = 0;
            byte sigData[512] = {0};
            word32 sigDataLen = (word32)sizeof(sigData);
        #if !defined(NO_MD5) && !defined(NO_SHA)
            byte md5Sha[WC_MD5_DIGEST_SIZE + WC_SHA_DIGEST_SIZE];
            /* MD5||SHA-1 is rated as SHA-1 by the hash-strength floor */
            int md5ShaErr = (TEST_SIG_FLOOR_SZ > WC_SHA_DIGEST_SIZE) ?
                WC_NO_ERR_TRACE(BAD_FUNC_ARG) : WC_NO_ERR_TRACE(HASH_TYPE_E);
        #endif
        #ifdef WOLFSSL_SM3
            byte encSm3[18 + WC_SM3_DIGEST_SIZE] = {
                0x30, 0x30, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x81, 0x1c, 0xcf,
                0x55, 0x01, 0x83, 0x11, 0x05, 0x00, 0x04, 0x20
            };
        #endif

            ExpectIntEQ(wc_Hash(WC_HASH_TYPE_SHA256, data, data_len, hash,
                (word32)sizeof(hash)), 0);
            ExpectIntGT((int)(encLen = wc_EncodeSignature(enc, hash,
                (word32)sizeof(hash), wc_HashGetOID(WC_HASH_TYPE_SHA256))),
                0);

            /* Same signature as the data API */
            ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256,
                WC_SIGNATURE_TYPE_RSA_W_ENC, data, data_len, sigData,
                &sigDataLen, &rsa_key, key_len, &rng), 0);
            sig_len = (word32)sizeof(sig);
            ExpectIntEQ(wc_SignatureGenerateHash(WC_HASH_TYPE_SHA256,
                WC_SIGNATURE_TYPE_RSA_W_ENC, enc, encLen, sig, &sig_len,
                &rsa_key, key_len, &rng), 0);
            ExpectIntEQ(sig_len, sigDataLen);
            ExpectBufEQ(sig, sigData, sig_len);
            ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256,
                WC_SIGNATURE_TYPE_RSA_W_ENC, enc, encLen, sig, sig_len,
                &rsa_key, key_len), 0);

            /* Bare hash is rejected before signing */
            sig_len = (word32)sizeof(sig);
            ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
                WC_SIGNATURE_TYPE_RSA_W_ENC, hash, (word32)sizeof(hash), sig,
                &sig_len, &rsa_key, key_len, &rng, 0),
                WC_NO_ERR_TRACE(ASN_PARSE_E));
            ExpectIntEQ(sig_len, (word32)sizeof(sig));
            ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256,
                WC_SIGNATURE_TYPE_RSA_W_ENC, hash, (word32)sizeof(hash),
                sigData, sigDataLen, &rsa_key, key_len),
                WC_NO_ERR_TRACE(ASN_PARSE_E));

            /* Input shorter than the digest */
            sig_len = (word32)sizeof(sig);
            ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
                WC_SIGNATURE_TYPE_RSA_W_ENC, hash, (word32)sizeof(hash) - 1,
                sig, &sig_len, &rsa_key, key_len, &rng, 0),
                WC_NO_ERR_TRACE(ASN_PARSE_E));
            ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256,
                WC_SIGNATURE_TYPE_RSA_W_ENC, hash, (word32)sizeof(hash) - 1,
                sigData, sigDataLen, &rsa_key, key_len),
                WC_NO_ERR_TRACE(ASN_PARSE_E));

            /* Layout 30 31 30 0d 06 09 <oid> 05 00 04 20 <digest> */
            /* Same-length DigestInfo with the AES-128-CBC OID */
            if (EXPECT_SUCCESS()) {
                enc[encLen - sizeof(hash) - 6] = 0x01;
                enc[encLen - sizeof(hash) - 5] = 0x02;
            }
            sig_len = (word32)sizeof(sig);
            ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
                WC_SIGNATURE_TYPE_RSA_W_ENC, enc, encLen, sig, &sig_len,
                &rsa_key, key_len, &rng, 0), WC_NO_ERR_TRACE(ASN_PARSE_E));
            ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256,
                WC_SIGNATURE_TYPE_RSA_W_ENC, enc, encLen, sigData, sigDataLen,
                &rsa_key, key_len), WC_NO_ERR_TRACE(ASN_PARSE_E));

        #ifdef HAVE_BLAKE2B
            /* Hash type without a DigestInfo OID */
            sig_len = (word32)sizeof(sig);
            ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_BLAKE2B,
                WC_SIGNATURE_TYPE_RSA_W_ENC, enc, encLen, sig, &sig_len,
                &rsa_key, key_len, &rng, 0), WC_NO_ERR_TRACE(HASH_TYPE_E));
            ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_BLAKE2B,
                WC_SIGNATURE_TYPE_RSA_W_ENC, enc, encLen, sigData, sigDataLen,
                &rsa_key, key_len), WC_NO_ERR_TRACE(HASH_TYPE_E));
        #endif

        #if !defined(NO_MD5) && !defined(NO_SHA)
            /* MD5||SHA-1 has no DigestInfo OID */
            ExpectIntEQ(wc_Hash(WC_HASH_TYPE_MD5_SHA, data, data_len, md5Sha,
                (word32)sizeof(md5Sha)), 0);
            ExpectIntGT((int)(encLen = wc_EncodeSignature(enc, md5Sha,
                (word32)sizeof(md5Sha), wc_HashGetOID(WC_HASH_TYPE_MD5_SHA))),
                0);
            sig_len = (word32)sizeof(sig);
            ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_MD5_SHA,
                WC_SIGNATURE_TYPE_RSA_W_ENC, enc, encLen, sig, &sig_len,
                &rsa_key, key_len, &rng, 0), md5ShaErr);
            ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_MD5_SHA,
                WC_SIGNATURE_TYPE_RSA_W_ENC, enc, encLen, sigData, sigDataLen,
                &rsa_key, key_len), md5ShaErr);
            sig_len = (word32)sizeof(sig);
            ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_MD5_SHA,
                WC_SIGNATURE_TYPE_RSA_W_ENC, data, data_len, sig, &sig_len,
                &rsa_key, key_len, &rng), md5ShaErr);
        #endif

        #ifdef WOLFSSL_SM3
            /* SM3 DigestInfo OID is not supported */
            sig_len = (word32)sizeof(sig);
            ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SM3,
                WC_SIGNATURE_TYPE_RSA_W_ENC, encSm3, (word32)sizeof(encSm3),
                sig, &sig_len, &rsa_key, key_len, &rng, 0),
                WC_NO_ERR_TRACE(HASH_TYPE_E));
            ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SM3,
                WC_SIGNATURE_TYPE_RSA_W_ENC, encSm3, (word32)sizeof(encSm3),
                sigData, sigDataLen, &rsa_key, key_len),
                WC_NO_ERR_TRACE(HASH_TYPE_E));
        #endif
        }
#endif /* !NO_ASN */

        DoExpectIntEQ(wc_FreeRng(&rng), 0);
        DoExpectIntEQ(wc_FreeRsaKey(&rsa_key), 0);
        XFREE(tmp, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif /* !NO_RSA */
#endif /* !NO_SIG_WRAPPER */
    return EXPECT_RESULT();
} /* END test_wc_SignatureFeatureCoverage() */

/* Hash-strength floor and signature length checks on all entry points */
int test_wc_SignatureHashStrength(void)
{
    EXPECT_DECLS;
#if !defined(NO_SIG_WRAPPER) && defined(HAVE_ECC) && \
    defined(HAVE_ECC_SIGN) && defined(HAVE_ECC_VERIFY) && \
    !defined(NO_ECC256) && !defined(NO_SHA256) && !defined(WC_NO_RNG)
    ecc_key ecc;
    WC_RNG rng;
    word32 key_len = (word32)sizeof(ecc_key);
    byte data[32];
    byte hash[WC_SHA256_DIGEST_SIZE];
    byte sig[ECC_MAX_SIG_SIZE];
    word32 sig_len = (word32)sizeof(sig);
    int min_sz;
#if !defined(NO_SHA)
    byte sha1[WC_SHA_DIGEST_SIZE];
    byte sig2[ECC_MAX_SIG_SIZE];
    word32 sig2_len;
#endif
    const char* qx =
        "fa2737fb93488d19caef11ae7faf6b7f4bcd67b286e3fc54e8a65c2b74aeccb0";
    const char* qy =
        "d4ccd6dae698208aa8c3a6f39e45510d03be09b2f124bfc067856c324f9b4d09";
    const char* d =
        "be34baa8d040a3b991f9075b56ba292f755b90e4b6dc10dad36715c33cfdac25";

    XMEMSET(&ecc, 0, sizeof(ecc));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(data, 0x3c, sizeof(data));

    ExpectIntEQ(wc_ecc_init(&ecc), 0);
    ExpectIntEQ(wc_ecc_import_raw(&ecc, qx, qy, d, "SECP256R1"), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_Hash(WC_HASH_TYPE_SHA256, data, (word32)sizeof(data), hash,
        (word32)sizeof(hash)), 0);

    /* The floor applies by nominal size even when its hash is not
     * compiled in. */
    min_sz = TEST_SIG_FLOOR_SZ;
    if (min_sz > WC_SHA256_DIGEST_SIZE) {
        ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256,
            WC_SIGNATURE_TYPE_ECC, data, (word32)sizeof(data), sig, &sig_len,
            &ecc, key_len, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        sig_len = (word32)sizeof(sig);
        ExpectIntEQ(wc_SignatureGenerateHash(WC_HASH_TYPE_SHA256,
            WC_SIGNATURE_TYPE_ECC, hash, (word32)sizeof(hash), sig, &sig_len,
            &ecc, key_len, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }
    else {
        ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256,
            WC_SIGNATURE_TYPE_ECC, data, (word32)sizeof(data), sig, &sig_len,
            &ecc, key_len, &rng), 0);

        /* sig_len past INT_MAX must not pass the maximum size check */
        ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256,
            WC_SIGNATURE_TYPE_ECC, data, (word32)sizeof(data), sig,
            (word32)0x80000000UL, &ecc, key_len),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256,
            WC_SIGNATURE_TYPE_ECC, hash, (word32)sizeof(hash), sig,
            (word32)0xFFFFFFFFUL, &ecc, key_len),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    #if !defined(NO_SHA)
        if (min_sz > WC_SHA_DIGEST_SIZE) {
            /* Pre-computed hash APIs enforce the floor too */
            ExpectIntEQ(wc_Hash(WC_HASH_TYPE_SHA, data, (word32)sizeof(data),
                sha1, (word32)sizeof(sha1)), 0);
            sig2_len = (word32)sizeof(sig2);
            ExpectIntEQ(wc_SignatureGenerateHash(WC_HASH_TYPE_SHA,
                WC_SIGNATURE_TYPE_ECC, sha1, (word32)sizeof(sha1), sig2,
                &sig2_len, &ecc, key_len, &rng),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            sig2_len = (word32)sizeof(sig2);
            ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA,
                WC_SIGNATURE_TYPE_ECC, sha1, (word32)sizeof(sha1), sig2,
                &sig2_len, &ecc, key_len, &rng, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_SignatureVerifyHash(WC_HASH_TYPE_SHA,
                WC_SIGNATURE_TYPE_ECC, sha1, (word32)sizeof(sha1), sig,
                sig_len, &ecc, key_len), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        #if !defined(NO_MD5)
            /* MD5||SHA-1 is rated as SHA-1, not by its 36-byte size */
            sig2_len = (word32)sizeof(sig2);
            ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_MD5_SHA,
                WC_SIGNATURE_TYPE_ECC, data, (word32)sizeof(data), sig2,
                &sig2_len, &ecc, key_len, &rng),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_MD5_SHA,
                WC_SIGNATURE_TYPE_ECC, data, (word32)sizeof(data), sig,
                sig_len, &ecc, key_len), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        #endif
        }
    #endif
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    DoExpectIntEQ(wc_ecc_free(&ecc), 0);
#endif
    return EXPECT_RESULT();
}

/* Non-blocking RSA through the signature wrapper: the caller re-calls on
 * MP_WOULDBLOCK and the operation must not use a buffer freed between calls.
 */
int test_wc_SignatureRsaNonBlock(void)
{
    EXPECT_DECLS;
#if !defined(NO_SIG_WRAPPER) && !defined(NO_RSA) && \
    defined(WC_RSA_NONBLOCK) && !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(NO_SHA256) && \
    !defined(WC_NO_RNG) && !defined(USE_CERT_BUFFERS_1024) && \
    (defined(USE_CERT_BUFFERS_2048) || !defined(NO_FILESYSTEM))
    RsaKey key;
    RsaNb nb;
    WC_RNG rng;
    byte* der = NULL;
    word32 derSz = 0;
    word32 idx = 0;
    word32 keyLen = (word32)sizeof(RsaKey);
    byte data[32];
    byte hash[WC_SHA256_DIGEST_SIZE];
    byte sig[512];
    word32 sigLen = (word32)sizeof(sig);
    byte* other = NULL;
    word32 i;
    int ret;
#if !defined(USE_CERT_BUFFERS_2048)
    XFILE file = XBADFILE;
#endif

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(data, 0x5a, sizeof(data));

    /* Init first so the final wc_FreeRsaKey() is safe on any early failure.
     * INVALID_DEVID: drive the non-blocking state machine directly. */
    ExpectIntEQ(wc_InitRsaKey_ex(&key, HEAP_HINT, INVALID_DEVID), 0);

#ifdef USE_CERT_BUFFERS_2048
    der = (byte*)client_key_der_2048;
    derSz = (word32)sizeof_client_key_der_2048;
#else
    ExpectNotNull(der = (byte*)XMALLOC(FOURK_BUF, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectTrue((file = XFOPEN(clientKey, "rb")) != XBADFILE);
    if (der != NULL && file != XBADFILE) {
        derSz = (word32)XFREAD(der, 1, FOURK_BUF, file);
    }
    if (file != XBADFILE) {
        XFCLOSE(file);
    }
    ExpectIntGT(derSz, 0);
#endif

    ExpectIntEQ(wc_RsaPrivateKeyDecode(der, &idx, &key, derSz), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_Hash(WC_HASH_TYPE_SHA256, data, (word32)sizeof(data), hash,
        (word32)sizeof(hash)), 0);

    ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256,
        WC_SIGNATURE_TYPE_RSA, data, (word32)sizeof(data), sig, &sigLen, &key,
        keyLen, &rng), 0);

    ExpectIntEQ(wc_RsaSetNonBlock(&key, &nb), 0);

    /* Valid signature. Between calls allocate a block the size of the
     * wrapper's temporary buffer and check the resumed operation did not
     * write into it. */
    do {
        ret = wc_SignatureVerify(WC_HASH_TYPE_SHA256, WC_SIGNATURE_TYPE_RSA,
            data, (word32)sizeof(data), sig, sigLen, &key, keyLen);
        if (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK) && other == NULL) {
            other = (byte*)XMALLOC(sigLen, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
            if (other != NULL) {
                XMEMSET(other, 0xa5, sigLen);
            }
        }
    } while (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK));
    ExpectIntEQ(ret, 0);
    /* The verify yielded at least once and the canary was allocated. */
    ExpectNotNull(other);
    if (other != NULL) {
        for (i = 0; i < sigLen; i++) {
            if (other[i] != 0xa5) {
                break;
            }
        }
        ExpectIntEQ(i, sigLen);
        XFREE(other, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        other = NULL;
    }

    do {
        ret = wc_SignatureVerifyHash(WC_HASH_TYPE_SHA256,
            WC_SIGNATURE_TYPE_RSA, hash, (word32)sizeof(hash), sig, sigLen,
            &key, keyLen);
    } while (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK));
    ExpectIntEQ(ret, 0);

    /* Altered data */
    data[0] ^= 0x01;
    do {
        ret = wc_SignatureVerify(WC_HASH_TYPE_SHA256, WC_SIGNATURE_TYPE_RSA,
            data, (word32)sizeof(data), sig, sigLen, &key, keyLen);
    } while (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK));
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(SIG_VERIFY_E));
    data[0] ^= 0x01;

    /* Generate, including the self-check verify, with the non-blocking key */
    XMEMSET(sig, 0, sizeof(sig));
    sigLen = (word32)sizeof(sig);
    do {
        ret = wc_SignatureGenerate(WC_HASH_TYPE_SHA256, WC_SIGNATURE_TYPE_RSA,
            data, (word32)sizeof(data), sig, &sigLen, &key, keyLen, &rng);
    } while (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK));
    ExpectIntEQ(ret, 0);

    ExpectIntEQ(wc_RsaSetNonBlock(&key, NULL), 0);
    ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256, WC_SIGNATURE_TYPE_RSA,
        data, (word32)sizeof(data), sig, sigLen, &key, keyLen), 0);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
#ifndef USE_CERT_BUFFERS_2048
    XFREE(der, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#endif
#endif
    return EXPECT_RESULT();
}

/* Non-blocking ECC through the signature wrapper: MP_WOULDBLOCK is returned
 * to the caller, which calls again until the verify completes. */
int test_wc_SignatureEccNonBlock(void)
{
    EXPECT_DECLS;
#if !defined(NO_SIG_WRAPPER) && defined(HAVE_ECC) && \
    defined(HAVE_ECC_SIGN) && defined(HAVE_ECC_VERIFY) && \
    defined(WC_ECC_NONBLOCK) && defined(WOLFSSL_HAVE_SP_ECC) && \
    defined(WOLFSSL_SP_NONBLOCK) && !defined(WOLFSSL_SP_NO_256) && \
    !defined(NO_ECC256) && !defined(NO_SHA256) && !defined(WC_NO_RNG)
    ecc_key key;
    ecc_nb_ctx_t nb;
    WC_RNG rng;
    word32 keyLen = (word32)sizeof(ecc_key);
    byte data[32];
    byte sig[ECC_MAX_SIG_SIZE];
    word32 sigLen = (word32)sizeof(sig);
    int count = 0;
    int ret;
    const char* qx =
        "fa2737fb93488d19caef11ae7faf6b7f4bcd67b286e3fc54e8a65c2b74aeccb0";
    const char* qy =
        "d4ccd6dae698208aa8c3a6f39e45510d03be09b2f124bfc067856c324f9b4d09";
    const char* d =
        "be34baa8d040a3b991f9075b56ba292f755b90e4b6dc10dad36715c33cfdac25";

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(data, 0x5a, sizeof(data));

    /* INVALID_DEVID: drive the non-blocking state machine directly. */
    ExpectIntEQ(wc_ecc_init_ex(&key, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_ecc_import_raw(&key, qx, qy, d, "SECP256R1"), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    ExpectIntEQ(wc_SignatureGenerate(WC_HASH_TYPE_SHA256,
        WC_SIGNATURE_TYPE_ECC, data, (word32)sizeof(data), sig, &sigLen, &key,
        keyLen, &rng), 0);

    ExpectIntEQ(wc_ecc_set_nonblock(&key, &nb), 0);

    do {
        ret = wc_SignatureVerify(WC_HASH_TYPE_SHA256, WC_SIGNATURE_TYPE_ECC,
            data, (word32)sizeof(data), sig, sigLen, &key, keyLen);
        count++;
    } while (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK));
    ExpectIntEQ(ret, 0);
    ExpectIntGT(count, 1);

    data[0] ^= 0x01;
    do {
        ret = wc_SignatureVerify(WC_HASH_TYPE_SHA256, WC_SIGNATURE_TYPE_ECC,
            data, (word32)sizeof(data), sig, sigLen, &key, keyLen);
    } while (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK));
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(SIG_VERIFY_E));
    data[0] ^= 0x01;

    /* Generate, including the self-check verify, with the non-blocking key */
    sigLen = (word32)sizeof(sig);
    do {
        ret = wc_SignatureGenerate(WC_HASH_TYPE_SHA256, WC_SIGNATURE_TYPE_ECC,
            data, (word32)sizeof(data), sig, &sigLen, &key, keyLen, &rng);
    } while (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK));
    ExpectIntEQ(ret, 0);

    ExpectIntEQ(wc_ecc_set_nonblock(&key, NULL), 0);
    ExpectIntEQ(wc_SignatureVerify(WC_HASH_TYPE_SHA256, WC_SIGNATURE_TYPE_ECC,
        data, (word32)sizeof(data), sig, sigLen, &key, keyLen), 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    DoExpectIntEQ(wc_ecc_free(&key), 0);
#endif
    return EXPECT_RESULT();
}

/* A signature that fails the post-sign self-check is wiped and its length
 * cleared. The key signs with one scalar and verifies with another's point. */
int test_wc_SignatureGenerateHash_selfCheckWipe(void)
{
    EXPECT_DECLS;
#if !defined(NO_SIG_WRAPPER) && defined(HAVE_ECC) && defined(HAVE_ECC_SIGN) && \
    defined(HAVE_ECC_VERIFY) && !defined(NO_ECC256) && !defined(NO_SHA256) && \
    !defined(WC_NO_RNG) && !defined(WOLFSSL_VALIDATE_ECC_IMPORT) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    ecc_key keyA;
    ecc_key keyB;
    ecc_key key;
    WC_RNG rng;
    byte priv[32];
    word32 privSz = (word32)sizeof(priv);
    byte pub[65];
    word32 pubSz = (word32)sizeof(pub);
    byte hash[WC_SHA256_DIGEST_SIZE];
    byte sig[ECC_MAX_SIG_SIZE];
    word32 sigLen;
    word32 i;
    byte nonZero = 0;

    XMEMSET(&keyA, 0, sizeof(keyA));
    XMEMSET(&keyB, 0, sizeof(keyB));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(hash, 0x5a, sizeof(hash));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&keyA), 0);
    ExpectIntEQ(wc_ecc_init(&keyB), 0);
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, 32, &keyA), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, 32, &keyB), 0);
    ExpectIntEQ(wc_ecc_export_private_only(&keyA, priv, &privSz), 0);
    ExpectIntEQ(wc_ecc_export_x963(&keyB, pub, &pubSz), 0);
    ExpectIntEQ(wc_ecc_import_private_key(priv, privSz, pub, pubSz, &key), 0);

    sigLen = (word32)sizeof(sig);
    ExpectIntEQ(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
        WC_SIGNATURE_TYPE_ECC, hash, (word32)sizeof(hash), sig, &sigLen, &key,
        (word32)sizeof(key), &rng, 0), 0);
    ExpectIntGT(sigLen, 0);

    XMEMSET(sig, 0, sizeof(sig));
    sigLen = (word32)sizeof(sig);
    ExpectIntNE(wc_SignatureGenerateHash_ex(WC_HASH_TYPE_SHA256,
        WC_SIGNATURE_TYPE_ECC, hash, (word32)sizeof(hash), sig, &sigLen, &key,
        (word32)sizeof(key), &rng, 1), 0);
    ExpectIntEQ(sigLen, 0);
    for (i = 0; i < (word32)sizeof(sig); i++) {
        nonZero |= sig[i];
    }
    ExpectIntEQ(nonZero, 0);

    ForceZero(priv, sizeof(priv));
    DoExpectIntEQ(wc_ecc_free(&key), 0);
    DoExpectIntEQ(wc_ecc_free(&keyB), 0);
    DoExpectIntEQ(wc_ecc_free(&keyA), 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}
