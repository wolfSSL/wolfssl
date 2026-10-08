/* test_coding.c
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
#include <wolfssl/wolfcrypt/coding.h>
#include <tests/api/api.h>
#include <tests/api/test_coding.h>
#ifdef OPENSSL_EXTRA
    #include <wolfssl/openssl/evp.h>
#endif

/*
 * MC/DC DecisionCoverage for wolfcrypt/src/coding.c (Base64 / Base16).
 *
 * Base64_SkipNewline() is WOLFSSL_LOCAL (hidden visibility): it is NOT called
 * directly here (that would break the shared shared-lib CI), it is exercised
 * only indirectly via Base64_Decode() on inputs containing embedded
 * whitespace / CR / LF, in test_wc_Base64_DecodeWhitespaceCoverage below.
 */

/* Input ending part way through a group, after each of its first three
 * characters (trailing spaces keep the decode loop going): an error for
 * Base64_Decode(), held back for the next call when streaming. A bad line
 * ending there is an error either way. */
int test_wc_Base64_DecodeGroupCut(void)
{
    EXPECT_DECLS;
#if !defined(NO_CODING) && defined(WOLFSSL_BASE64_DECODE)
    static const char* const cut[] = { "Y   ", "YW  ", "YWJ " };
    static const char* const bad[] = { "Y\rXX", "YW\rXX", "YWJ\rX" };
    byte   out[16];
    word32 outLen;
    size_t k;

    for (k = 0; k < sizeof(cut) / sizeof(cut[0]); k++) {
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Decode((const byte*)cut[k],
            (word32)XSTRLEN(cut[k]), out, &outLen),
            WC_NO_ERR_TRACE(BUFFER_E));
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Decode((const byte*)bad[k],
            (word32)XSTRLEN(bad[k]), out, &outLen),
            WC_NO_ERR_TRACE(ASN_INPUT_E));
    }
    /* Output buffer exactly the decoded size: no room for a NUL. */
    out[3] = 0xA5;
    outLen = 3;
    ExpectIntEQ(Base64_Decode((const byte*)"YWJj", 4, out, &outLen), 0);
    ExpectIntEQ(outLen, 3);
    ExpectIntEQ(out[3], 0xA5);
#if defined(OPENSSL_EXTRA)
    {
        /* A whole group first, so the chunk goes to the bulk decoder. */
        static const char* const held[] = { "YWJjY   ", "YWJjYW  ",
                                            "YWJjYWJ " };

        for (k = 0; k < sizeof(held) / sizeof(held[0]); k++) {
            EVP_ENCODE_CTX* ctx = NULL;
            int outl = 0;

            ExpectNotNull(ctx = EVP_ENCODE_CTX_new());
            EVP_DecodeInit(ctx);
            ExpectIntGE(EVP_DecodeUpdate(ctx, out, &outl,
                (const unsigned char*)held[k], (int)XSTRLEN(held[k])), 0);
            ExpectIntEQ(outl, 3);
            EVP_DecodeInit(ctx);
            outl = 0;
            ExpectIntEQ(EVP_DecodeUpdate(ctx, out, &outl,
                (const unsigned char*)bad[k], (int)XSTRLEN(bad[k])), -1);
            EVP_ENCODE_CTX_free(ctx);
        }
    }
#endif
#endif
    return EXPECT_RESULT();
}

/* Exercises the argument-check OR, the padding logic, the bad-character and
 * short-output-buffer branches of Base64_Decode() (constant-time path) and
 * Base64_Decode_nonCT() (table path). */
int test_wc_Base64_DecodeDecisionCoverage(void)
{
    EXPECT_DECLS;
#if !defined(NO_CODING) && defined(WOLFSSL_BASE64_DECODE)
    /* "TWFu" -> "Man" */
    const byte good[]  = { 'T', 'W', 'F', 'u' };
    byte out[8];
    word32 outLen;

    /* --- argument-check decision: (in==NULL && inLen>0) || out==NULL ||
     *     outLen==NULL --- independence pair for each operand */
    /* in==NULL, inLen>0  -> true  (BAD_FUNC_ARG) */
    outLen = (word32)sizeof(out);
    ExpectIntEQ(Base64_Decode(NULL, 4, out, &outLen),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* in!=NULL, inLen>0  -> the (in==NULL && inLen>0) sub-term is false */
    outLen = (word32)sizeof(out);
    ExpectIntEQ(Base64_Decode(good, (word32)sizeof(good), out, &outLen), 0);
    /* in==NULL, inLen==0 -> (in==NULL && inLen>0) false; other operands false */
    outLen = (word32)sizeof(out);
    ExpectIntEQ(Base64_Decode(NULL, 0, out, &outLen), 0);
    /* out==NULL alone -> true */
    outLen = (word32)sizeof(out);
    ExpectIntEQ(Base64_Decode(good, (word32)sizeof(good), NULL, &outLen),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* outLen==NULL alone -> true */
    ExpectIntEQ(Base64_Decode(good, (word32)sizeof(good), out, NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* --- valid decode, verify result --- */
    outLen = (word32)sizeof(out);
    ExpectIntEQ(Base64_Decode(good, (word32)sizeof(good), out, &outLen), 0);
    ExpectIntEQ(outLen, 3);
    ExpectIntEQ(XMEMCMP(out, "Man", 3), 0);

    /* --- padding decisions --- */
    /* pad3 && pad4 : "TQ==" -> "M" (1 byte) */
    {
        const byte p2[] = { 'T', 'Q', '=', '=' };
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Decode(p2, (word32)sizeof(p2), out, &outLen), 0);
        ExpectIntEQ(outLen, 1);
        ExpectIntEQ(out[0], 'M');
    }
    /* !pad3 && pad4 : "TWE=" -> "Ma" (2 bytes) */
    {
        const byte p1[] = { 'T', 'W', 'E', '=' };
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Decode(p1, (word32)sizeof(p1), out, &outLen), 0);
        ExpectIntEQ(outLen, 2);
        ExpectIntEQ(XMEMCMP(out, "Ma", 2), 0);
    }
    /* pad3 && !pad4 : illegal -> ASN_INPUT_E */
    {
        const byte bad[] = { 'T', 'W', '=', 'u' };
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Decode(bad, (word32)sizeof(bad), out, &outLen),
                    WC_NO_ERR_TRACE(ASN_INPUT_E));
    }

    /* --- bad character (not in alphabet) -> ASN_INPUT_E --- */
    {
        const byte bad[] = { 'T', '@', 'F', 'u' };
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Decode(bad, (word32)sizeof(bad), out, &outLen),
                    WC_NO_ERR_TRACE(ASN_INPUT_E));
    }

    /* --- output buffer too small -> BUFFER_E --- */
    outLen = 1;
    ExpectIntEQ(Base64_Decode(good, (word32)sizeof(good), out, &outLen),
                WC_NO_ERR_TRACE(BUFFER_E));

    /* --- trailing non-whitespace after a full quantum -> ASN_INPUT_E --- */
    {
        const byte tr[] = { 'T', 'W', 'F', 'u', '!' };
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Decode(tr, (word32)sizeof(tr), out, &outLen),
                    WC_NO_ERR_TRACE(ASN_INPUT_E));
    }

    /* --- table (non constant-time) decode path --- */
    outLen = (word32)sizeof(out);
    ExpectIntEQ(Base64_Decode_nonCT(good, (word32)sizeof(good), out, &outLen),
                0);
    ExpectIntEQ(outLen, 3);
    ExpectIntEQ(XMEMCMP(out, "Man", 3), 0);

    /* --- Base64_Decode_nonCT argument-check decision (own MC/DC, table path
     * is a distinct function from the constant-time one above):
     * (in==NULL && inLen>0) || out==NULL || outLen==NULL --- */
    /* in==NULL, inLen>0  -> true  (BAD_FUNC_ARG) */
    outLen = (word32)sizeof(out);
    ExpectIntEQ(Base64_Decode_nonCT(NULL, 4, out, &outLen),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* in==NULL, inLen==0 -> (in==NULL && inLen>0) false; other operands
     * false too -> overall false, succeeds with empty output */
    outLen = (word32)sizeof(out);
    ExpectIntEQ(Base64_Decode_nonCT(NULL, 0, out, &outLen), 0);
    ExpectIntEQ(outLen, 0);
    /* out==NULL alone -> true */
    outLen = (word32)sizeof(out);
    ExpectIntEQ(Base64_Decode_nonCT(good, (word32)sizeof(good), NULL,
                &outLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* outLen==NULL alone -> true */
    ExpectIntEQ(Base64_Decode_nonCT(good, (word32)sizeof(good), out, NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* --- Base64_Decode_nonCT bad-character OR (e1==BAD||e2==BAD||e3==BAD||
     * e4==BAD): each position isolated so its independence pair is shown
     * against the all-good decode above. ':' (0x3A) is in the table's
     * range but maps to BAD, and unlike '=' it can't be mistaken for
     * padding, so it isolates e2/e3/e4 without tripping the pad3/pad4
     * logic. */
    {
        const byte badE2[] = { 'T', ':', 'F', 'u' };
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Decode_nonCT(badE2, (word32)sizeof(badE2), out,
                    &outLen), WC_NO_ERR_TRACE(ASN_INPUT_E));
    }
    {
        const byte badE3[] = { 'T', 'W', ':', 'u' };
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Decode_nonCT(badE3, (word32)sizeof(badE3), out,
                    &outLen), WC_NO_ERR_TRACE(ASN_INPUT_E));
    }
    {
        const byte badE4[] = { 'T', 'W', 'F', ':' };
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Decode_nonCT(badE4, (word32)sizeof(badE4), out,
                    &outLen), WC_NO_ERR_TRACE(ASN_INPUT_E));
    }
#endif
    return EXPECT_RESULT();
}

/* Drives Base64_SkipNewline() (indirectly) through Base64_Decode(): embedded
 * spaces, LF, CR LF, and the "not enough buffer" / bad-EOL branches. */
int test_wc_Base64_DecodeWhitespaceCoverage(void)
{
    EXPECT_DECLS;
#if !defined(NO_CODING) && defined(WOLFSSL_BASE64_DECODE)
    byte out[16];
    word32 outLen;

    /* LF between quanta: "TWFu\nTWFu" -> "ManMan" */
    {
        const byte in[] = { 'T','W','F','u','\n','T','W','F','u' };
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Decode(in, (word32)sizeof(in), out, &outLen), 0);
        ExpectIntEQ(outLen, 6);
        ExpectIntEQ(XMEMCMP(out, "ManMan", 6), 0);
    }
    /* CR LF sequence between quanta */
    {
        const byte in[] = { 'T','W','F','u','\r','\n','T','W','F','u' };
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Decode(in, (word32)sizeof(in), out, &outLen), 0);
        ExpectIntEQ(outLen, 6);
        ExpectIntEQ(XMEMCMP(out, "ManMan", 6), 0);
    }
    /* embedded spaces (skipped as whitespace) */
    {
        const byte in[] = { 'T','W','F','u',' ',' ','T','W','F','u' };
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Decode(in, (word32)sizeof(in), out, &outLen), 0);
        ExpectIntEQ(outLen, 6);
    }
    /* CR not followed by LF -> bad end of line -> ASN_INPUT_E */
    {
        const byte in[] = { 'T','W','F','u','\r','x','T','u' };
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Decode(in, (word32)sizeof(in), out, &outLen),
                    WC_NO_ERR_TRACE(ASN_INPUT_E));
    }
    /* trailing whitespace after final quantum is tolerated */
    {
        const byte in[] = { 'T','W','F','u','\n' };
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Decode(in, (word32)sizeof(in), out, &outLen), 0);
        ExpectIntEQ(outLen, 3);
    }
    /* LF followed by a space, followed by more data: exercises the
     * "while (len && curChar == ' ')" trailing-space-skip loop in
     * Base64_SkipNewline() with BOTH independence pairs in one call --
     * the loop first sees (len>0, curChar==' ') -> true (enters, consumes
     * the space) and then, once curChar becomes the next real character
     * 'T', sees (len>0, curChar==' ') -> false (exits without a further
     * iteration). */
    {
        const byte in[] = { 'T','W','F','u','\n',' ','T','W','F','u' };
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Decode(in, (word32)sizeof(in), out, &outLen), 0);
        ExpectIntEQ(outLen, 6);
        ExpectIntEQ(XMEMCMP(out, "ManMan", 6), 0);
    }
#endif
    return EXPECT_RESULT();
}

/* Base64_Encode / Base64_EncodeEsc / Base64_Encode_NoNl:
 * arg checks, length-only (out==NULL) path, buffer-too-small, escape logic. */
int test_wc_Base64_EncodeDecisionCoverage(void)
{
    EXPECT_DECLS;
#if !defined(NO_CODING) && defined(WOLFSSL_BASE64_ENCODE)
    const byte in[]   = { 'M', 'a', 'n' };
    byte out[64];
    word32 outLen;

    /* in==NULL && inLen>0 -> BAD_FUNC_ARG */
    outLen = (word32)sizeof(out);
    ExpectIntEQ(Base64_Encode(NULL, 3, out, &outLen),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* outLen==NULL -> BAD_FUNC_ARG */
    ExpectIntEQ(Base64_Encode(in, (word32)sizeof(in), out, NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* out==NULL -> length-only query returns LENGTH_ONLY_E and sets outLen */
    outLen = 0;
    ExpectIntEQ(Base64_Encode(in, (word32)sizeof(in), NULL, &outLen),
                WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    ExpectIntGT(outLen, 0);

    /* output buffer too small -> BAD_FUNC_ARG */
    outLen = 2;
    ExpectIntEQ(Base64_Encode(in, (word32)sizeof(in), out, &outLen),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* valid encode with trailing newline (WC_STD_ENC) */
    outLen = (word32)sizeof(out);
    ExpectIntEQ(Base64_Encode(in, (word32)sizeof(in), out, &outLen), 0);
    ExpectIntGT(outLen, 0);

    /* valid encode without newline (WC_NO_NL_ENC) -> "TWFu" */
    outLen = (word32)sizeof(out);
    ExpectIntEQ(Base64_Encode_NoNl(in, (word32)sizeof(in), out, &outLen), 0);
    ExpectIntEQ(outLen, 4);
    ExpectIntEQ(XMEMCMP(out, "TWFu", 4), 0);

    /* escaped-newline encode (WC_ESC_NL_ENC): a payload long enough to force a
     * line break drives the CEscape() '\n' -> "%0A" and '+' / '=' escapes. */
    {
        byte big[80];
        byte enc[512];
        word32 i;
        for (i = 0; i < (word32)sizeof(big); i++)
            big[i] = (byte)(0xF8 + (i & 0x7)); /* yields '+' and '/' indices */
        outLen = (word32)sizeof(enc);
        ExpectIntEQ(Base64_EncodeEsc(big, (word32)sizeof(big), enc, &outLen), 0);
        ExpectIntGT(outLen, 0);
    }

    /* --- DoBase64_Encode() "(in==NULL && inLen>0)" independence: hold
     * in==NULL fixed, vary inLen. With inLen==0 the sub-term is false, so
     * (unlike the inLen>0 case above) argument validation does not reject
     * it; the call proceeds all the way to the final "i != outSz" sanity
     * check (see below), which non-obviously trips for an empty, WC_STD_ENC
     * encode because a lone trailing '\n' is still appended while the
     * pre-computed outSz for zero input is 0. */
    {
        byte enc[8];
        outLen = (word32)sizeof(enc);
        ExpectIntEQ(Base64_Encode(NULL, 0, enc, &outLen),
                    WC_NO_ERR_TRACE(ASN_INPUT_E));
    }
    /* Same empty-input edge case, but WC_ESC_NL_ENC: the trailing '\n' is
     * escaped to the 3-byte "%0A", which happens to match outSz's escaped
     * bookkeeping, so this succeeds -- independence pair for the
     * "escaped != 1" operand of the final sanity check (holding "i !=
     * outSz" and "ret == 0" at the same values as the case directly
     * above). */
    {
        byte enc[8];
        outLen = (word32)sizeof(enc);
        ExpectIntEQ(Base64_EncodeEsc(NULL, 0, enc, &outLen), 0);
        ExpectIntEQ(outLen, 3);
        ExpectIntEQ(XMEMCMP(enc, "%0A", 3), 0);
    }

    /* --- exact-multiple-of-line-length input (48 bytes == 16 groups of 3,
     * BASE64_LINE_SZ/4 == 16 groups per line): the newline-insertion check
     * "escaped != WC_NO_NL_ENC && (++n % (BASE64_LINE_SZ/4)) == 0 && inLen"
     * hits the line boundary exactly when there is no input left, so its
     * "inLen" operand is false here (no embedded newline is inserted --
     * only the single unconditional trailing one). Pairs with the
     * mid-buffer newlines already produced by the "big" EncodeEsc case
     * above, where inLen is still nonzero at the line boundary. */
    {
        byte in48[48];
        byte enc[128];
        word32 i;
        int nlCount = 0;

        XMEMSET(enc, 0, sizeof(enc));
        for (i = 0; i < (word32)sizeof(in48); i++)
            in48[i] = (byte)(i + 1);
        outLen = (word32)sizeof(enc);
        ExpectIntEQ(Base64_Encode(in48, (word32)sizeof(in48), enc, &outLen),
                    0);
        if (EXPECT_SUCCESS()) {
            for (i = 0; i < outLen; i++) {
                if (enc[i] == '\n')
                    nlCount++;
            }
            /* exactly one (trailing) newline -- none inserted mid-stream */
            ExpectIntEQ(nlCount, 1);
            ExpectIntEQ(enc[outLen - 1], '\n');
        }
    }

    /* --- force a BUFFER_E from CEscape() inside the *main* while loop
     * (not the tail), so DoBase64_Encode()'s "if (inLen && ret == 0)"
     * decision is reached with inLen still nonzero (the failing group's
     * 3 bytes were never subtracted from inLen) and ret != 0: the
     * independence pair for "ret == 0", holding "inLen" true, against the
     * "big" EncodeEsc case above (inLen true, ret == 0 true). Four
     * repeats of a 3-byte pattern chosen so every group encodes to
     * '+','+','A','+' (three escapes needing 3 bytes each): outLen is
     * sized to the *unescaped* precomputed size (which under-counts the
     * '+' escape overhead), so the second group's 4th escape overflows
     * mid-group. */
    {
        const byte plusIn[12] = { 0xFB, 0xE0, 0x3E, 0xFB, 0xE0, 0x3E,
                                  0xFB, 0xE0, 0x3E, 0xFB, 0xE0, 0x3E };
        byte enc[32];
        outLen = 19; /* == precomputed outSz for 12 bytes, WC_ESC_NL_ENC */
        ExpectIntEQ(Base64_EncodeEsc(plusIn, (word32)sizeof(plusIn), enc,
                    &outLen), WC_NO_ERR_TRACE(BUFFER_E));
    }
#endif
    return EXPECT_RESULT();
}

/* Base16_Encode / Base16_Decode: arg checks, single-byte decode, odd-length,
 * bad-character, short-buffer, and a round-trip. */
int test_wc_Base16DecisionCoverage(void)
{
    EXPECT_DECLS;
#if !defined(NO_CODING) && defined(WOLFSSL_BASE16)
    const byte raw[] = { 0x0A, 0xB3, 0xFF };
    byte hex[8];
    byte back[8];
    word32 hexLen;
    word32 backLen;

    /* --- Base16_Encode arg checks --- */
    hexLen = (word32)sizeof(hex);
    ExpectIntEQ(Base16_Encode(NULL, 3, hex, &hexLen),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    hexLen = (word32)sizeof(hex);
    ExpectIntEQ(Base16_Encode(raw, 3, NULL, &hexLen),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(Base16_Encode(raw, 3, hex, NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* output too small (*outLen < 2*inLen) -> BAD_FUNC_ARG */
    hexLen = 2;
    ExpectIntEQ(Base16_Encode(raw, 3, hex, &hexLen),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* --- valid encode (buffer has room, so a NUL is appended and counted) --- */
    hexLen = (word32)sizeof(hex);
    ExpectIntEQ(Base16_Encode(raw, (word32)sizeof(raw), hex, &hexLen), 0);
    ExpectIntEQ(hexLen, 7); /* 6 hex chars + appended NUL terminator */
    ExpectIntEQ(XMEMCMP(hex, "0AB3FF", 6), 0);

    /* --- Base16_Decode arg checks --- */
    backLen = (word32)sizeof(back);
    ExpectIntEQ(Base16_Decode(NULL, 6, back, &backLen),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    backLen = (word32)sizeof(back);
    ExpectIntEQ(Base16_Decode(hex, 6, NULL, &backLen),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(Base16_Decode(hex, 6, back, NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* odd length (>1) -> BAD_FUNC_ARG */
    backLen = (word32)sizeof(back);
    ExpectIntEQ(Base16_Decode(hex, 3, back, &backLen),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* --- "inLen == 1 && *outLen && in" independence for *outLen: hold
     * inLen==1 (true) fixed, force *outLen == 0 (false); the single-byte
     * fast path above already showed inLen==1 && *outLen(true) && in
     * -> true (decoded 'A' directly), so this closes the *outLen operand.
     * Falls through to the "inLen % 2" check, where inLen==1 is odd. */
    {
        const byte one[] = { 'A' };
        backLen = 0;
        ExpectIntEQ(Base16_Decode(one, 1, back, &backLen),
                    WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

    /* output too small -> BUFFER_E */
    backLen = 1;
    ExpectIntEQ(Base16_Decode(hex, 6, back, &backLen),
                WC_NO_ERR_TRACE(BUFFER_E));

    /* single-byte decode path: "A" -> 0x0A */
    {
        const byte one[] = { 'A' };
        backLen = (word32)sizeof(back);
        ExpectIntEQ(Base16_Decode(one, 1, back, &backLen), 0);
        ExpectIntEQ(backLen, 1);
        ExpectIntEQ(back[0], 0x0A);
    }

    /* bad character -> ASN_INPUT_E ('G' is out of the hex alphabet) */
    {
        const byte bad[] = { 'G', 'G' };
        backLen = (word32)sizeof(back);
        ExpectIntEQ(Base16_Decode(bad, 2, back, &backLen),
                    WC_NO_ERR_TRACE(ASN_INPUT_E));
    }

    /* --- "b == BAD || b2 == BAD" independence for b2: the case above has
     * BOTH nibbles bad (b == BAD already true, masking b2); pair a good
     * first nibble with a bad second nibble so only b2's operand drives
     * the (still true) decision, against the all-good round-trip decode
     * below where both are false. */
    {
        const byte bad[] = { '0', 'G' };
        backLen = (word32)sizeof(back);
        ExpectIntEQ(Base16_Decode(bad, 2, back, &backLen),
                    WC_NO_ERR_TRACE(ASN_INPUT_E));
    }

    /* --- round-trip decode of the earlier encode --- */
    backLen = (word32)sizeof(back);
    ExpectIntEQ(Base16_Decode(hex, 6, back, &backLen), 0);
    ExpectIntEQ(backLen, 3);
    ExpectIntEQ(XMEMCMP(back, raw, 3), 0);
#endif
    return EXPECT_RESULT();
}

/* wc_Utf8_DecodeChar: arg checks, the one to four octet forms, and every
 * encoding RFC 3629 Sec. 3 requires a decoder to reject. */
int test_wc_Utf8_DecodeChar(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_UTF8_DECODE
    /* "A", U+00C4, U+20AC, U+10348 */
    static const byte good[] = { 0x41, 0xc3, 0x84, 0xe2, 0x82, 0xac,
                                 0xf0, 0x90, 0x8d, 0x88 };
    /* Each entry is one octet sequence that must not decode. */
    static const byte overlongNul[]  = { 0xc0, 0x80 };             /* U+0000 */
    static const byte overlongA[]    = { 0xc1, 0x81 };             /* "A" */
    static const byte overlongEuro[] = { 0xf0, 0x82, 0x82, 0xac }; /* U+20AC */
    static const byte surrogate[]    = { 0xed, 0xa0, 0x80 };       /* U+D800 */
    static const byte tooBig[] = { 0xf4, 0x90, 0x80, 0x80 }; /* U+110000 */
    static const byte lead5[]        = { 0xf8, 0x88, 0x80, 0x80, 0x80 };
    static const byte lone[]         = { 0x80, 0x80 };
    static const byte badCont[]      = { 0xc3, 0x41 };
    word32 idx;
    word32 cp;

    /* --- arg checks --- */
    idx = 0;
    cp = 0;
    ExpectIntEQ(wc_Utf8_DecodeChar(NULL, sizeof(good), &idx, &cp),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Utf8_DecodeChar(good, sizeof(good), NULL, &cp),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Utf8_DecodeChar(good, sizeof(good), &idx, NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Nothing left to decode. */
    idx = (word32)sizeof(good);
    ExpectIntEQ(wc_Utf8_DecodeChar(good, (word32)sizeof(good), &idx, &cp),
                WC_NO_ERR_TRACE(BUFFER_E));

    /* --- the one, two, three and four octet forms in one pass --- */
    idx = 0;
    ExpectIntEQ(wc_Utf8_DecodeChar(good, (word32)sizeof(good), &idx, &cp), 0);
    ExpectIntEQ(cp, 0x41);
    ExpectIntEQ(idx, 1);
    ExpectIntEQ(wc_Utf8_DecodeChar(good, (word32)sizeof(good), &idx, &cp), 0);
    ExpectIntEQ(cp, 0xc4);
    ExpectIntEQ(idx, 3);
    ExpectIntEQ(wc_Utf8_DecodeChar(good, (word32)sizeof(good), &idx, &cp), 0);
    ExpectIntEQ(cp, 0x20ac);
    ExpectIntEQ(idx, 6);
    ExpectIntEQ(wc_Utf8_DecodeChar(good, (word32)sizeof(good), &idx, &cp), 0);
    ExpectIntEQ(cp, 0x10348);
    ExpectIntEQ(idx, 10);
    ExpectIntEQ(wc_Utf8_DecodeChar(good, (word32)sizeof(good), &idx, &cp),
                WC_NO_ERR_TRACE(BUFFER_E));

    /* --- a truncated sequence is short of input, not invalid --- */
    idx = 1;
    ExpectIntEQ(wc_Utf8_DecodeChar(good, 2, &idx, &cp),
                WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(idx, 1);
    idx = 6;
    ExpectIntEQ(wc_Utf8_DecodeChar(good, 9, &idx, &cp),
                WC_NO_ERR_TRACE(BUFFER_E));

    /* --- encodings that must not decode to a character --- */
    idx = 0;
    ExpectIntEQ(wc_Utf8_DecodeChar(overlongNul, (word32)sizeof(overlongNul),
                &idx, &cp), WC_NO_ERR_TRACE(ASN_INPUT_E));
    /* The index does not move, so a caller can recover as it sees fit. */
    ExpectIntEQ(idx, 0);
    ExpectIntEQ(wc_Utf8_DecodeChar(overlongA, (word32)sizeof(overlongA),
                &idx, &cp), WC_NO_ERR_TRACE(ASN_INPUT_E));
    ExpectIntEQ(wc_Utf8_DecodeChar(overlongEuro, (word32)sizeof(overlongEuro),
                &idx, &cp), WC_NO_ERR_TRACE(ASN_INPUT_E));
    ExpectIntEQ(wc_Utf8_DecodeChar(surrogate, (word32)sizeof(surrogate),
                &idx, &cp), WC_NO_ERR_TRACE(ASN_INPUT_E));
    ExpectIntEQ(wc_Utf8_DecodeChar(tooBig, (word32)sizeof(tooBig),
                &idx, &cp), WC_NO_ERR_TRACE(ASN_INPUT_E));
    ExpectIntEQ(wc_Utf8_DecodeChar(lead5, (word32)sizeof(lead5),
                &idx, &cp), WC_NO_ERR_TRACE(ASN_INPUT_E));
    ExpectIntEQ(wc_Utf8_DecodeChar(lone, (word32)sizeof(lone),
                &idx, &cp), WC_NO_ERR_TRACE(ASN_INPUT_E));
    ExpectIntEQ(wc_Utf8_DecodeChar(badCont, (word32)sizeof(badCont),
                &idx, &cp), WC_NO_ERR_TRACE(ASN_INPUT_E));
    ExpectIntEQ(idx, 0);

    /* --- the largest and smallest code point of each form --- */
    {
        static const byte edge[] = {
            0x00,                    /* U+0000 */
            0x7f,                    /* U+007F */
            0xc2, 0x80,              /* U+0080 */
            0xdf, 0xbf,              /* U+07FF */
            0xe0, 0xa0, 0x80,        /* U+0800 */
            0xef, 0xbf, 0xbf,        /* U+FFFF */
            0xf0, 0x90, 0x80, 0x80,  /* U+10000 */
            0xf4, 0x8f, 0xbf, 0xbf   /* U+10FFFF */
        };
        static const word32 want[] = { 0x0000, 0x007f, 0x0080, 0x07ff,
                                       0x0800, 0xffff, 0x10000, 0x10ffff };
        int i;

        idx = 0;
        for (i = 0; i < (int)(sizeof(want) / sizeof(want[0])); i++) {
            ExpectIntEQ(wc_Utf8_DecodeChar(edge, (word32)sizeof(edge), &idx,
                        &cp), 0);
            ExpectIntEQ(cp, want[i]);
        }
        ExpectIntEQ(idx, (word32)sizeof(edge));
    }
#endif
    return EXPECT_RESULT();
}

/*
 * Known-answer vectors for the base64 encoders, produced independently of
 * wolfSSL. Lengths 45 to 49 and 96 to 97 straddle the 64-character line.
 */
int test_wc_Base64_EncodeKnownAnswer(void)
{
    EXPECT_DECLS;
#if !defined(NO_CODING) && defined(WOLFSSL_BASE64_ENCODE)
    static const struct {
        word32      inLen;
        byte        in[100];
        const char* std;    /* Base64_Encode      */
        const char* esc;    /* Base64_EncodeEsc   */
        const char* nonl;   /* Base64_Encode_NoNl */
    } vec[] = {
        { 1, { 0x66 },
          "Zg==\n", "Zg%3D%3D%0A", "Zg==" },
        { 2, { 0x66, 0x6F },
          "Zm8=\n", "Zm8%3D%0A", "Zm8=" },
        { 3, { 0x66, 0x6F, 0x6F },
          "Zm9v\n", "Zm9v%0A", "Zm9v" },
        { 6, { 0x66, 0x6F, 0x6F, 0x62, 0x61, 0x72 },
          "Zm9vYmFy\n", "Zm9vYmFy%0A", "Zm9vYmFy" },
        /* 48 bytes: exactly one full line, so no break is emitted inside. */
        { 48, { 0x03, 0x0A, 0x11, 0x18, 0x1F, 0x26, 0x2D, 0x34, 0x3B, 0x42,
                0x49, 0x50, 0x57, 0x5E, 0x65, 0x6C, 0x73, 0x7A, 0x81, 0x88,
                0x8F, 0x96, 0x9D, 0xA4, 0xAB, 0xB2, 0xB9, 0xC0, 0xC7, 0xCE,
                0xD5, 0xDC, 0xE3, 0xEA, 0xF1, 0xF8, 0xFF, 0x06, 0x0D, 0x14,
                0x1B, 0x22, 0x29, 0x30, 0x37, 0x3E, 0x45, 0x4C },
          "AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dzj6vH4/wYNFBsiKTA3PkVM\n",
          "AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dzj6vH4/wYNFBsiKTA3PkVM"
          "%0A",
          "AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dzj6vH4/wYNFBsiKTA3PkVM" },
        /* 49 bytes: one byte past the line, so a break then a padded group. */
        { 49, { 0x03, 0x0A, 0x11, 0x18, 0x1F, 0x26, 0x2D, 0x34, 0x3B, 0x42,
                0x49, 0x50, 0x57, 0x5E, 0x65, 0x6C, 0x73, 0x7A, 0x81, 0x88,
                0x8F, 0x96, 0x9D, 0xA4, 0xAB, 0xB2, 0xB9, 0xC0, 0xC7, 0xCE,
                0xD5, 0xDC, 0xE3, 0xEA, 0xF1, 0xF8, 0xFF, 0x06, 0x0D, 0x14,
                0x1B, 0x22, 0x29, 0x30, 0x37, 0x3E, 0x45, 0x4C, 0x53 },
          "AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dzj6vH4/wYNFBsiKTA3PkVM\n"
          "Uw==\n",
          "AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dzj6vH4/wYNFBsiKTA3PkVM"
          "%0AUw%3D%3D%0A",
          "AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dzj6vH4/wYNFBsiKTA3PkVM"
          "Uw==" },
        /* Has '+' and '=', which only the escaped encoder rewrites. */
        { 10, { 0xFB, 0xFF, 0xBF, 0xFF, 0xEF, 0xFF, 0x00, 0x00, 0x00, 0xFF },
          "+/+//+//AAAA/w==\n",
          "%2B/%2B//%2B//AAAA/w%3D%3D%0A",
          "+/+//+//AAAA/w==" }
    };
    byte   out[256];
    word32 outLen;
    size_t v;

    for (v = 0; v < sizeof(vec) / sizeof(vec[0]); v++) {
        word32 expSz;

        /* Base64_Encode */
        expSz = (word32)XSTRLEN(vec[v].std);
        XMEMSET(out, 0xCC, sizeof(out));
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Encode(vec[v].in, vec[v].inLen, out, &outLen), 0);
        ExpectIntEQ(outLen, expSz);
        ExpectIntEQ(XMEMCMP(out, vec[v].std, expSz), 0);

        /* The size query has to agree with what the encode produced. */
        outLen = 0;
        ExpectIntEQ(Base64_Encode(vec[v].in, vec[v].inLen, NULL, &outLen),
            WC_NO_ERR_TRACE(LENGTH_ONLY_E));
        ExpectIntEQ(outLen, expSz);

        /* An output buffer one byte short must be refused. */
        outLen = expSz - 1;
        ExpectIntLT(Base64_Encode(vec[v].in, vec[v].inLen, out, &outLen), 0);

        /* Base64_Encode_NoNl */
        expSz = (word32)XSTRLEN(vec[v].nonl);
        XMEMSET(out, 0xCC, sizeof(out));
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_Encode_NoNl(vec[v].in, vec[v].inLen, out, &outLen),
            0);
        ExpectIntEQ(outLen, expSz);
        ExpectIntEQ(XMEMCMP(out, vec[v].nonl, expSz), 0);

        /* Base64_EncodeEsc */
        expSz = (word32)XSTRLEN(vec[v].esc);
        XMEMSET(out, 0xCC, sizeof(out));
        outLen = (word32)sizeof(out);
        ExpectIntEQ(Base64_EncodeEsc(vec[v].in, vec[v].inLen, out, &outLen), 0);
        ExpectIntEQ(outLen, expSz);
        ExpectIntEQ(XMEMCMP(out, vec[v].esc, expSz), 0);
    }
#endif
    return EXPECT_RESULT();
}
