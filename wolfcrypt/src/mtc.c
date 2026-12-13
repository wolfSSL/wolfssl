/* mtc.c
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

/*
 * DESCRIPTION
 * Relying party side of Merkle Tree Certificates,
 * draft-ietf-plants-merkle-tree-certs-08:
 *   - Section 4:   subtrees, subtree inclusion and consistency proofs and
 *                  covering an interval with two subtrees.
 *   - Section 5.3: the CosignedSubtree signature input.
 *   - Section 6.2: decoding the MTCProof.
 *   - Section 7:   relying party configuration and certificate signature
 *                  verification.
 *
 * Certificates whose issuer is a configured Merkle Tree CA are verified by
 * ParseCertRelative() in asn.c through wc_MtcCa_VerifyTbs().
 */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_MTC) && defined(WOLFSSL_ASN_TEMPLATE) && !defined(NO_ASN)

#include <wolfssl/wolfcrypt/mtc.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/hash.h>

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#ifdef NO_SHA256
    #error Merkle Tree Certificates require SHA-256
#endif

/* Domain separation label of a CosignedSubtree: "subtree/v1\n\0". */
static const byte mtcSubtreeLabel[WC_MTC_SUBTREE_LABEL_SZ] = {
    0x73, 0x75, 0x62, 0x74, 0x72, 0x65, 0x65, 0x2f, 0x76, 0x31, 0x0a, 0x00
};

/* DER encoding of the AlgorithmIdentifier id-alg-mtcProof
 * (1.3.6.1.5.5.7.6.67) with absent parameters. */
static const byte mtcProofAlgId[] = {
    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43
};

/* DER encoding of the OBJECT IDENTIFIER id-rdna-trustAnchorID
 * (1.3.6.1.5.5.7.25.3). */
static const byte mtcTaiAttrOid[] = {
    0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03
};

/* Length of a trust anchor ID name excluding the trust anchor ID:
 * SEQUENCE, SET and SEQUENCE headers, the attribute type OID and the
 * RELATIVE-OID header. */
#define MTC_TAI_NAME_HDR_SZ     (2 + 2 + 2 + (word32)sizeof(mtcTaiAttrOid) + 2)

/* DER tags used in the TBSCertificate. */
#define MTC_TAG_SEQ             (ASN_SEQUENCE | ASN_CONSTRUCTED)
#define MTC_TAG_VERSION         (ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 0)
#define MTC_TAG_ISSUER_UID      (ASN_CONTEXT_SPECIFIC | 1)
#define MTC_TAG_SUBJECT_UID     (ASN_CONTEXT_SPECIFIC | 2)
#define MTC_TAG_EXTENSIONS      (ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 3)

/* Largest MTCLogEntry - Section 5.2.1. */
#define MTC_MAX_LOG_ENTRY_SZ    0xFFFFU


/******************************************************************************
 * Encoding helpers
 ******************************************************************************/

static word32 MtcGetU16(const byte* in)
{
    return ((word32)in[0] << 8) | (word32)in[1];
}

static word32 MtcGetU24(const byte* in)
{
    return ((word32)in[0] << 16) | ((word32)in[1] << 8) | (word32)in[2];
}

static word64 MtcGetU48(const byte* in)
{
    word64 v = 0;
    int i;

    for (i = 0; i < 6; i++) {
        v = (v << 8) | (word64)in[i];
    }
    return v;
}

static void MtcPutU64(word64 v, byte* out)
{
    int i;

    for (i = 7; i >= 0; i--) {
        out[i] = (byte)v;
        v >>= 8;
    }
}

/* Number of bits needed to represent n - BIT_WIDTH(n). */
static word32 MtcBitWidth(word64 n)
{
    word32 w = 0;

    while (n != 0) {
        w++;
        n >>= 1;
    }
    return w;
}

/* Read a DER identifier and length. Only low tag numbers and definite,
 * minimally encoded lengths are accepted. On success, *idx is the index of
 * the contents and the contents fit in the buffer.
 */
static int MtcGetHeader(const byte* in, word32 inSz, word32* idx, byte* tag,
    word32* len)
{
    word32 i = *idx;
    word32 l;
    byte b;

    if (i >= inSz) {
        return ASN_PARSE_E;
    }
    *tag = in[i++];
    if ((*tag & ASN_TYPE_MASK) == ASN_TYPE_MASK) {
        return ASN_PARSE_E;
    }
    if (i >= inSz) {
        return ASN_PARSE_E;
    }
    b = in[i++];
    if (b < ASN_LONG_LENGTH) {
        l = b;
    }
    else {
        word32 n = (word32)(b & 0x7f);
        word32 k;

        /* Indefinite or too long length, or leading zero. */
        if ((n == 0) || (n > 4) || (inSz - i < n) || (in[i] == 0)) {
            return ASN_PARSE_E;
        }
        l = 0;
        for (k = 0; k < n; k++) {
            l = (l << 8) | in[i++];
        }
        /* Short form must be used for lengths less than 128. */
        if (l < ASN_LONG_LENGTH) {
            return ASN_PARSE_E;
        }
    }
    if (l > inSz - i) {
        return ASN_PARSE_E;
    }
    *len = l;
    *idx = i;
    return 0;
}

/* Read a DER element with the expected tag. On success, *idx is after the
 * element and elem and elemSz reference the whole element.
 */
static int MtcGetElement(const byte* in, word32 inSz, word32* idx,
    byte expTag, const byte** elem, word32* elemSz)
{
    word32 start = *idx;
    word32 i = *idx;
    word32 len = 0;
    byte tag = 0;
    int ret;

    ret = MtcGetHeader(in, inSz, &i, &tag, &len);
    if ((ret == 0) && (tag != expTag)) {
        ret = ASN_PARSE_E;
    }
    if (ret == 0) {
        i += len;
        *elem = in + start;
        *elemSz = i - start;
        *idx = i;
    }
    return ret;
}


/******************************************************************************
 * Hashing
 ******************************************************************************/

/* Get the digest size of a supported issuance log hash. */
static int MtcHashSize(enum wc_HashType hashType, word32* hashSz)
{
    /* Only id-pe-mtcCertificationAuthority-SHA256 is defined. */
    if (hashType != WC_HASH_TYPE_SHA256) {
        return BAD_FUNC_ARG;
    }
    *hashSz = WC_SHA256_DIGEST_SIZE;
    return 0;
}

/* out = HASH(prefix || a || b). out may alias a or b. */
static int MtcHashNode(wc_HashAlg* hash, enum wc_HashType hashType,
    byte prefix, const byte* a, word32 aSz, const byte* b, word32 bSz,
    byte* out)
{
    int ret;

    ret = wc_HashInit_ex(hash, hashType, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_HashUpdate(hash, hashType, &prefix, 1);
        if ((ret == 0) && (aSz > 0)) {
            ret = wc_HashUpdate(hash, hashType, a, aSz);
        }
        if ((ret == 0) && (bSz > 0)) {
            ret = wc_HashUpdate(hash, hashType, b, bSz);
        }
        if (ret == 0) {
            ret = wc_HashFinal(hash, hashType, out);
        }
        (void)wc_HashFree(hash, hashType);
    }
    return ret;
}

int wc_MtcHashLeaf(enum wc_HashType hashType, const byte* entry,
    word32 entrySz, byte* out)
{
    WC_DECLARE_VAR(hash, wc_HashAlg, 1, NULL);
    word32 hashSz;
    int ret;

    if ((out == NULL) || ((entry == NULL) && (entrySz > 0))) {
        return BAD_FUNC_ARG;
    }
    ret = MtcHashSize(hashType, &hashSz);
    if (ret != 0) {
        return ret;
    }
    WC_ALLOC_VAR_EX(hash, wc_HashAlg, 1, NULL, DYNAMIC_TYPE_HASHES,
        return MEMORY_E);
    ret = MtcHashNode(hash, hashType, 0x00, entry, entrySz, NULL, 0, out);
    WC_FREE_VAR_EX(hash, NULL, DYNAMIC_TYPE_HASHES);
    return ret;
}

int wc_MtcHashChildren(enum wc_HashType hashType, const byte* left,
    const byte* right, byte* out)
{
    WC_DECLARE_VAR(hash, wc_HashAlg, 1, NULL);
    word32 hashSz;
    int ret;

    if ((left == NULL) || (right == NULL) || (out == NULL)) {
        return BAD_FUNC_ARG;
    }
    ret = MtcHashSize(hashType, &hashSz);
    if (ret != 0) {
        return ret;
    }
    WC_ALLOC_VAR_EX(hash, wc_HashAlg, 1, NULL, DYNAMIC_TYPE_HASHES,
        return MEMORY_E);
    ret = MtcHashNode(hash, hashType, 0x01, left, hashSz, right, hashSz, out);
    WC_FREE_VAR_EX(hash, NULL, DYNAMIC_TYPE_HASHES);
    return ret;
}


/******************************************************************************
 * Subtrees - Section 4
 ******************************************************************************/

/* Section 4.1. Handles BIT_CEIL(end - start) overflowing. */
int wc_MtcIsValidSubtree(word64 start, word64 end)
{
    word64 size;
    word64 mask = 0;

    if (start > end) {
        return 0;
    }
    size = end - start;
    if (size > (((word64)1) << 63)) {
        /* BIT_CEIL(size) is 2^64 and only zero is a multiple of it. */
        return (start == 0);
    }
    /* mask = BIT_CEIL(size) - 1 */
    if (size > 1) {
        mask = (((word64)1) << MtcBitWidth(size - 1)) - 1;
    }
    return ((start & mask) == 0);
}

/* Section 4.5.1. */
int wc_MtcFindSubtrees(word64 start, word64 end, word64* leftStart,
    word64* leftEnd, word64* rightStart, word64* rightEnd)
{
    word64 last;
    word64 mask;
    word64 mid;
    word32 split;
    word32 leftSplit;

    if ((leftStart == NULL) || (leftEnd == NULL) || (rightStart == NULL) ||
            (rightEnd == NULL) || (start > end)) {
        return BAD_FUNC_ARG;
    }

    if (end - start <= 1) {
        *leftStart = start;
        *leftEnd = end;
        *rightStart = end;
        *rightEnd = end;
        return 0;
    }

    last = end - 1;
    /* Height at which the paths to start and last diverge. */
    split = MtcBitWidth(start ^ last) - 1;
    mask = (((word64)1) << split) - 1;
    /* Leftmost leaf of the divergence point's right branch. */
    mid = last & ~mask;
    /* Height of the lowest common ancestor of [start, mid). */
    leftSplit = MtcBitWidth(~start & mask);
    *leftStart = start & ~((((word64)1) << leftSplit) - 1);
    *leftEnd = mid;
    *rightStart = mid;
    *rightEnd = end;
    return 0;
}

/* Section 4.3.2. r receives the expected subtree hash. */
static int MtcEvalInclusion(wc_HashAlg* hash, enum wc_HashType hashType,
    word32 hashSz, word64 start, word64 end, word64 index,
    const byte* entryHash, const byte* proof, word32 proofSz, byte* r)
{
    word64 fn;
    word64 sn;
    word32 i;
    int ret = 0;

    /* Step 1. */
    if ((!wc_MtcIsValidSubtree(start, end)) || (index < start) ||
            (index >= end)) {
        WOLFSSL_MSG("MTC inclusion proof: invalid subtree or index");
        return ASN_SIG_CONFIRM_E;
    }
    if ((proofSz % hashSz) != 0) {
        WOLFSSL_MSG("MTC inclusion proof: not a whole number of hashes");
        return ASN_SIG_CONFIRM_E;
    }

    /* Steps 2 and 3. */
    fn = index - start;
    sn = end - start - 1;
    XMEMMOVE(r, entryHash, hashSz);

    /* Step 4. */
    for (i = 0; (ret == 0) && (i < proofSz); i += hashSz) {
        const byte* p = proof + i;

        if (sn == 0) {
            WOLFSSL_MSG("MTC inclusion proof: too long");
            ret = ASN_SIG_CONFIRM_E;
            break;
        }
        if (((fn & 1) != 0) || (fn == sn)) {
            ret = MtcHashNode(hash, hashType, 0x01, p, hashSz, r, hashSz, r);
            /* fn is not zero as fn == sn == 0 was rejected above. */
            while ((fn & 1) == 0) {
                fn >>= 1;
                sn >>= 1;
            }
        }
        else {
            ret = MtcHashNode(hash, hashType, 0x01, r, hashSz, p, hashSz, r);
        }
        fn >>= 1;
        sn >>= 1;
    }

    /* Step 5. */
    if ((ret == 0) && (sn != 0)) {
        WOLFSSL_MSG("MTC inclusion proof: too short");
        ret = ASN_SIG_CONFIRM_E;
    }
    return ret;
}

int wc_MtcEvalInclusionProof(enum wc_HashType hashType, word64 start,
    word64 end, word64 index, const byte* entryHash, const byte* proof,
    word32 proofSz, byte* subtreeHash)
{
    WC_DECLARE_VAR(hash, wc_HashAlg, 1, NULL);
    word32 hashSz;
    int ret;

    if ((entryHash == NULL) || (subtreeHash == NULL) ||
            ((proof == NULL) && (proofSz > 0))) {
        return BAD_FUNC_ARG;
    }
    ret = MtcHashSize(hashType, &hashSz);
    if (ret != 0) {
        return ret;
    }
    WC_ALLOC_VAR_EX(hash, wc_HashAlg, 1, NULL, DYNAMIC_TYPE_HASHES,
        return MEMORY_E);
    ret = MtcEvalInclusion(hash, hashType, hashSz, start, end, index,
        entryHash, proof, proofSz, subtreeHash);
    WC_FREE_VAR_EX(hash, NULL, DYNAMIC_TYPE_HASHES);
    return ret;
}

/* Section 4.3.3. */
int wc_MtcVerifyInclusionProof(enum wc_HashType hashType, word64 start,
    word64 end, word64 index, const byte* entryHash, const byte* proof,
    word32 proofSz, const byte* subtreeHash)
{
    byte expected[WC_MTC_MAX_HASH_SIZE];
    word32 hashSz;
    int ret;

    if (subtreeHash == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = MtcHashSize(hashType, &hashSz);
    if (ret == 0) {
        ret = wc_MtcEvalInclusionProof(hashType, start, end, index, entryHash,
            proof, proofSz, expected);
    }
    if ((ret == 0) &&
            (ConstantCompare(expected, subtreeHash, (int)hashSz) != 0)) {
        ret = ASN_SIG_CONFIRM_E;
    }
    return ret;
}

/* Section 4.4.3. */
static int MtcVerifyConsistency(wc_HashAlg* hash, enum wc_HashType hashType,
    word32 hashSz, word64 n, word64 start, word64 end, const byte* proof,
    word32 proofSz, const byte* nodeHash, const byte* rootHash)
{
    byte fr[WC_MTC_MAX_HASH_SIZE];
    byte sr[WC_MTC_MAX_HASH_SIZE];
    word64 fn;
    word64 sn;
    word64 tn;
    word32 i = 0;
    int ret = 0;

    /* Step 1. */
    if ((!wc_MtcIsValidSubtree(start, end)) || (end > n)) {
        WOLFSSL_MSG("MTC consistency proof: invalid subtree");
        return ASN_SIG_CONFIRM_E;
    }
    if ((proofSz % hashSz) != 0) {
        WOLFSSL_MSG("MTC consistency proof: not a whole number of hashes");
        return ASN_SIG_CONFIRM_E;
    }

    /* Step 2. */
    if (start == end) {
        if (proofSz != 0) {
            return ASN_SIG_CONFIRM_E;
        }
        /* fr = HASH() - the hash of the empty string. */
        ret = wc_HashInit_ex(hash, hashType, NULL, INVALID_DEVID);
        if (ret == 0) {
            ret = wc_HashFinal(hash, hashType, fr);
            (void)wc_HashFree(hash, hashType);
        }
        if ((ret == 0) && (ConstantCompare(fr, nodeHash, (int)hashSz) != 0)) {
            ret = ASN_SIG_CONFIRM_E;
        }
        return ret;
    }

    /* Step 3. */
    fn = start;
    sn = end - 1;
    tn = n - 1;
    /* Steps 4 and 5. */
    if (sn == tn) {
        while (fn != sn) {
            fn >>= 1;
            sn >>= 1;
            tn >>= 1;
        }
    }
    else {
        while ((fn != sn) && ((sn & 1) != 0)) {
            fn >>= 1;
            sn >>= 1;
            tn >>= 1;
        }
    }

    /* Steps 6 and 7. */
    if (fn == sn) {
        XMEMCPY(fr, nodeHash, hashSz);
        XMEMCPY(sr, nodeHash, hashSz);
    }
    else {
        if (proofSz == 0) {
            return ASN_SIG_CONFIRM_E;
        }
        XMEMCPY(fr, proof, hashSz);
        XMEMCPY(sr, proof, hashSz);
        i = hashSz;
    }

    /* Step 8. */
    for (; (ret == 0) && (i < proofSz); i += hashSz) {
        const byte* c = proof + i;

        if (tn == 0) {
            WOLFSSL_MSG("MTC consistency proof: too long");
            ret = ASN_SIG_CONFIRM_E;
            break;
        }
        if (((sn & 1) != 0) || (sn == tn)) {
            if (fn < sn) {
                ret = MtcHashNode(hash, hashType, 0x01, c, hashSz, fr, hashSz,
                    fr);
            }
            if (ret == 0) {
                ret = MtcHashNode(hash, hashType, 0x01, c, hashSz, sr, hashSz,
                    sr);
            }
            /* sn is not zero as sn == tn == 0 was rejected above. */
            while ((sn & 1) == 0) {
                fn >>= 1;
                sn >>= 1;
                tn >>= 1;
            }
        }
        else {
            ret = MtcHashNode(hash, hashType, 0x01, sr, hashSz, c, hashSz, sr);
        }
        fn >>= 1;
        sn >>= 1;
        tn >>= 1;
    }

    /* Step 9. */
    if ((ret == 0) && ((tn != 0) ||
            (ConstantCompare(fr, nodeHash, (int)hashSz) != 0) ||
            (ConstantCompare(sr, rootHash, (int)hashSz) != 0))) {
        ret = ASN_SIG_CONFIRM_E;
    }
    return ret;
}

int wc_MtcVerifySubtreeConsistency(enum wc_HashType hashType, word64 n,
    word64 start, word64 end, const byte* proof, word32 proofSz,
    const byte* nodeHash, const byte* rootHash)
{
    WC_DECLARE_VAR(hash, wc_HashAlg, 1, NULL);
    word32 hashSz;
    int ret;

    if ((nodeHash == NULL) || (rootHash == NULL) ||
            ((proof == NULL) && (proofSz > 0))) {
        return BAD_FUNC_ARG;
    }
    ret = MtcHashSize(hashType, &hashSz);
    if (ret != 0) {
        return ret;
    }
    WC_ALLOC_VAR_EX(hash, wc_HashAlg, 1, NULL, DYNAMIC_TYPE_HASHES,
        return MEMORY_E);
    ret = MtcVerifyConsistency(hash, hashType, hashSz, n, start, end, proof,
        proofSz, nodeHash, rootHash);
    WC_FREE_VAR_EX(hash, NULL, DYNAMIC_TYPE_HASHES);
    return ret;
}


/******************************************************************************
 * Trust anchor IDs
 ******************************************************************************/

/* Check the binary representation of a trust anchor ID: the contents octets
 * of a DER encoded RELATIVE-OID - one or more minimally encoded base-128
 * components.
 */
static int MtcCheckTai(const byte* tai, word32 taiSz)
{
    word32 i;
    int first = 1;

    if ((tai == NULL) || (taiSz == 0)) {
        return ASN_PARSE_E;
    }
    for (i = 0; i < taiSz; i++) {
        /* Leading 0x80 is not minimally encoded. */
        if (first && (tai[i] == 0x80)) {
            return ASN_PARSE_E;
        }
        first = ((tai[i] & 0x80) == 0);
    }
    /* Last component must be complete. */
    return first ? 0 : ASN_PARSE_E;
}

/* Write the decimal representation of v. Returns the number of digits. */
static word32 MtcDecimal(word64 v, char* out)
{
    char tmp[20];
    word32 n = 0;
    word32 i;

    do {
        tmp[n++] = (char)('0' + (int)(v % 10));
        v /= 10;
    } while (v != 0);
    if (out != NULL) {
        for (i = 0; i < n; i++) {
            out[i] = tmp[n - 1 - i];
        }
    }
    return n;
}

int wc_MtcTaiToString(const byte* tai, word32 taiSz, char* out, word32* outSz)
{
    char digits[20];
    word64 v = 0;
    word32 len = 0;
    word32 i;
    int ret;

    if (outSz == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = MtcCheckTai(tai, taiSz);
    if (ret != 0) {
        return ret;
    }

    for (i = 0; i < taiSz; i++) {
        /* Components are limited to 64 bits. */
        if (v > (WC_MTC_MAX_SERIAL >> 7)) {
            WOLFSSL_MSG("Trust anchor ID component too large");
            return ASN_PARSE_E;
        }
        v = (v << 7) | (word64)(tai[i] & 0x7f);
        if ((tai[i] & 0x80) == 0) {
            word32 d = MtcDecimal(v, digits);

            if (len != 0) {
                if ((out != NULL) && (len < *outSz)) {
                    out[len] = '.';
                }
                len++;
            }
            if ((out != NULL) && (len + d <= *outSz)) {
                XMEMCPY(out + len, digits, d);
            }
            len += d;
            v = 0;
        }
    }

    if (out != NULL) {
        if (len > *outSz) {
            return BUFFER_E;
        }
        if (len < *outSz) {
            out[len] = '\0';
        }
    }
    *outSz = len;
    return 0;
}

/* Append a base-128 component. */
static int MtcPutComponent(word64 v, byte* out, word32 outSz, word32* idx)
{
    byte tmp[10];
    word32 n = 0;
    word32 i;

    do {
        tmp[n++] = (byte)(v & 0x7f);
        v >>= 7;
    } while (v != 0);
    if (outSz - *idx < n) {
        return BUFFER_E;
    }
    for (i = 0; i < n; i++) {
        out[(*idx)++] = (byte)(tmp[n - 1 - i] | ((i < n - 1) ? 0x80 : 0x00));
    }
    return 0;
}

int wc_MtcTaiFromString(const char* str, byte* out, word32* outSz)
{
    word32 idx = 0;
    word32 i = 0;
    int ret = 0;

    if ((str == NULL) || (out == NULL) || (outSz == NULL)) {
        return BAD_FUNC_ARG;
    }

    for (;;) {
        word64 v = 0;
        word32 digits = 0;

        while ((str[i] >= '0') && (str[i] <= '9')) {
            word64 d = (word64)(str[i] - '0');

            /* No leading zeros in a decimal representation. */
            if ((digits == 1) && (v == 0)) {
                return ASN_PARSE_E;
            }
            if ((v > WC_MTC_MAX_SERIAL / 10) ||
                    (v * 10 > WC_MTC_MAX_SERIAL - d)) {
                return ASN_PARSE_E;
            }
            v = v * 10 + d;
            digits++;
            i++;
        }
        if (digits == 0) {
            return ASN_PARSE_E;
        }
        ret = MtcPutComponent(v, out, *outSz, &idx);
        if (ret != 0) {
            return ret;
        }
        if (str[i] == '\0') {
            break;
        }
        if (str[i] != '.') {
            return ASN_PARSE_E;
        }
        i++;
    }

    *outSz = idx;
    return 0;
}

int wc_MtcMakeLogId(const byte* caId, word32 caIdSz, word32 logNumber,
    byte* out, word32* outSz)
{
    word32 idx;
    int ret;

    if ((caId == NULL) || (out == NULL) || (outSz == NULL) ||
            (logNumber == 0) || (logNumber > WC_MTC_MAX_LOG_NUMBER)) {
        return BAD_FUNC_ARG;
    }
    ret = MtcCheckTai(caId, caIdSz);
    if (ret != 0) {
        return ret;
    }
    /* CA ID followed by the components logs(0) and the log number. */
    if (*outSz < caIdSz + 1) {
        return BUFFER_E;
    }
    XMEMCPY(out, caId, caIdSz);
    out[caIdSz] = 0x00;
    idx = caIdSz + 1;
    ret = MtcPutComponent(logNumber, out, *outSz, &idx);
    if (ret == 0) {
        *outSz = idx;
    }
    return ret;
}

/* Write the header of a trust anchor ID name for a trust anchor ID of the
 * given length. */
static void MtcTaiNameHeader(word32 taiSz, byte* out)
{
    word32 i = 0;

    out[i++] = MTC_TAG_SEQ;
    out[i++] = (byte)(MTC_TAI_NAME_HDR_SZ - 2 + taiSz);
    out[i++] = ASN_SET | ASN_CONSTRUCTED;
    out[i++] = (byte)(MTC_TAI_NAME_HDR_SZ - 4 + taiSz);
    out[i++] = MTC_TAG_SEQ;
    out[i++] = (byte)(MTC_TAI_NAME_HDR_SZ - 6 + taiSz);
    XMEMCPY(out + i, mtcTaiAttrOid, sizeof(mtcTaiAttrOid));
    i += (word32)sizeof(mtcTaiAttrOid);
    out[i++] = ASN_RELATIVE_OID;
    out[i] = (byte)taiSz;
}

int wc_MtcCaIdToName(const byte* caId, word32 caIdSz, byte* out,
    word32* outSz)
{
    int ret;

    if ((out == NULL) || (outSz == NULL)) {
        return BAD_FUNC_ARG;
    }
    ret = MtcCheckTai(caId, caIdSz);
    if ((ret == 0) && (caIdSz > WC_MTC_MAX_TAI_SZ)) {
        ret = ASN_PARSE_E;
    }
    if ((ret == 0) && (*outSz < MTC_TAI_NAME_HDR_SZ + caIdSz)) {
        ret = BUFFER_E;
    }
    if (ret == 0) {
        MtcTaiNameHeader(caIdSz, out);
        XMEMCPY(out + MTC_TAI_NAME_HDR_SZ, caId, caIdSz);
        *outSz = MTC_TAI_NAME_HDR_SZ + caIdSz;
    }
    return ret;
}

/* The name has a single RDN holding a single id-rdna-trustAnchorID attribute
 * whose value is a RELATIVE-OID. With at most 32 bytes of trust anchor ID all
 * lengths are in short form, so comparing against the only DER encoding is a
 * strict DER parse.
 */
int wc_MtcCaIdFromName(const byte* name, word32 nameSz, byte* caId,
    word32* caIdSz)
{
    byte hdr[MTC_TAI_NAME_HDR_SZ];
    word32 taiSz;
    int ret;

    if ((name == NULL) || (caId == NULL) || (caIdSz == NULL)) {
        return BAD_FUNC_ARG;
    }
    if ((nameSz <= MTC_TAI_NAME_HDR_SZ) ||
            (nameSz > MTC_TAI_NAME_HDR_SZ + WC_MTC_MAX_TAI_SZ)) {
        return ASN_PARSE_E;
    }
    taiSz = nameSz - MTC_TAI_NAME_HDR_SZ;
    MtcTaiNameHeader(taiSz, hdr);
    if (XMEMCMP(hdr, name, MTC_TAI_NAME_HDR_SZ) != 0) {
        return ASN_PARSE_E;
    }
    ret = MtcCheckTai(name + MTC_TAI_NAME_HDR_SZ, taiSz);
    if ((ret == 0) && (*caIdSz < taiSz)) {
        ret = BUFFER_E;
    }
    if (ret == 0) {
        XMEMCPY(caId, name + MTC_TAI_NAME_HDR_SZ, taiSz);
        *caIdSz = taiSz;
    }
    return ret;
}

int wc_MtcCaIdFromCert(const byte* cert, word32 certSz, byte* caId,
    word32* caIdSz)
{
    const byte* elem = NULL;
    word32 elemSz = 0;
    word32 idx = 0;
    word32 len = 0;
    word32 end = 0;
    byte tag = 0;
    int i;
    int ret;

    if ((cert == NULL) || (caId == NULL) || (caIdSz == NULL)) {
        return BAD_FUNC_ARG;
    }

    /* Certificate ::= SEQUENCE - using all of the data. */
    ret = MtcGetHeader(cert, certSz, &idx, &tag, &len);
    if ((ret == 0) && ((tag != MTC_TAG_SEQ) || (idx + len != certSz))) {
        ret = ASN_PARSE_E;
    }
    /* tbsCertificate */
    if (ret == 0) {
        ret = MtcGetHeader(cert, certSz, &idx, &tag, &len);
    }
    if ((ret == 0) && (tag != MTC_TAG_SEQ)) {
        ret = ASN_PARSE_E;
    }
    if (ret == 0) {
        end = idx + len;
        /* version [0] EXPLICIT Version DEFAULT v1 */
        if ((idx < end) && (cert[idx] == MTC_TAG_VERSION)) {
            ret = MtcGetElement(cert, end, &idx, MTC_TAG_VERSION, &elem,
                &elemSz);
        }
    }
    /* serialNumber */
    if (ret == 0) {
        ret = MtcGetElement(cert, end, &idx, ASN_INTEGER, &elem, &elemSz);
    }
    /* signature, issuer, validity and then subject */
    for (i = 0; (ret == 0) && (i < 4); i++) {
        ret = MtcGetElement(cert, end, &idx, MTC_TAG_SEQ, &elem, &elemSz);
    }
    if (ret == 0) {
        ret = wc_MtcCaIdFromName(elem, elemSz, caId, caIdSz);
    }
    return ret;
}


/******************************************************************************
 * CosignedSubtree - Section 5.3.1
 ******************************************************************************/

/* Write an opaque<1..2^8-1> holding "oid/1.3.6.1.4.1." and the ASCII
 * representation of the trust anchor ID. */
static int MtcPutName(const byte* id, word32 idSz, byte* out, word32 outSz,
    word32* idx)
{
    word32 strSz = 0;
    int ret;

    ret = wc_MtcTaiToString(id, idSz, NULL, &strSz);
    if (ret != 0) {
        return ret;
    }
    if (WC_MTC_OID_PREFIX_SZ + strSz > 0xFF) {
        WOLFSSL_MSG("MTC cosigner name or log origin too long");
        return BUFFER_E;
    }
    if (outSz - *idx < 1 + WC_MTC_OID_PREFIX_SZ + strSz) {
        return BUFFER_E;
    }
    out[(*idx)++] = (byte)(WC_MTC_OID_PREFIX_SZ + strSz);
    XMEMCPY(out + *idx, WC_MTC_OID_PREFIX, WC_MTC_OID_PREFIX_SZ);
    *idx += WC_MTC_OID_PREFIX_SZ;
    ret = wc_MtcTaiToString(id, idSz, (char*)(out + *idx), &strSz);
    if (ret == 0) {
        *idx += strSz;
    }
    return ret;
}

int wc_MtcEncodeCosignedSubtree(const byte* cosignerId, word32 cosignerIdSz,
    word64 timestamp, const byte* logId, word32 logIdSz, word64 start,
    word64 end, const byte* subtreeHash, word32 hashSz, byte* out,
    word32* outSz)
{
    word32 idx = 0;
    int ret;

    if ((cosignerId == NULL) || (logId == NULL) || (subtreeHash == NULL) ||
            (hashSz == 0) || (out == NULL) || (outSz == NULL)) {
        return BAD_FUNC_ARG;
    }

    if (*outSz < WC_MTC_SUBTREE_LABEL_SZ) {
        return BUFFER_E;
    }
    XMEMCPY(out, mtcSubtreeLabel, WC_MTC_SUBTREE_LABEL_SZ);
    idx = WC_MTC_SUBTREE_LABEL_SZ;

    ret = MtcPutName(cosignerId, cosignerIdSz, out, *outSz, &idx);
    if ((ret == 0) && (*outSz - idx < 8)) {
        ret = BUFFER_E;
    }
    if (ret == 0) {
        MtcPutU64(timestamp, out + idx);
        idx += 8;
        ret = MtcPutName(logId, logIdSz, out, *outSz, &idx);
    }
    if ((ret == 0) && (*outSz - idx < 16 + hashSz)) {
        ret = BUFFER_E;
    }
    if (ret == 0) {
        MtcPutU64(start, out + idx);
        idx += 8;
        MtcPutU64(end, out + idx);
        idx += 8;
        XMEMCPY(out + idx, subtreeHash, hashSz);
        idx += hashSz;
        *outSz = idx;
    }
    return ret;
}


/******************************************************************************
 * MTCProof - Section 6.2
 ******************************************************************************/

/* Check a list of MTCLogEntryExtension: well formed, in ascending order of
 * extension_type and without duplicates - Section 5.2.1. */
static int MtcCheckEntryExtensions(const byte* in, word32 inSz)
{
    word32 i = 0;
    word32 prevType = 0;
    int first = 1;

    while (i < inSz) {
        word32 type;
        word32 len;

        if (inSz - i < 4) {
            return ASN_PARSE_E;
        }
        type = MtcGetU16(in + i);
        len = MtcGetU16(in + i + 2);
        i += 4;
        if (inSz - i < len) {
            return ASN_PARSE_E;
        }
        i += len;
        if ((!first) && (type <= prevType)) {
            WOLFSSL_MSG("MTC log entry extensions not in ascending order");
            return ASN_PARSE_E;
        }
        prevType = type;
        first = 0;
    }
    return 0;
}

/* Read the cosignature at *idx in the signatures field. */
static int MtcGetCosignature(const byte* in, word32 inSz, word32* idx,
    wc_MtcCosignature* sig)
{
    word32 i = *idx;
    word32 len;

    /* TrustAnchorID cosigner_id<1..2^8-1> */
    if (inSz - i < 1) {
        return ASN_PARSE_E;
    }
    len = in[i++];
    if ((len == 0) || (inSz - i < len)) {
        return ASN_PARSE_E;
    }
    sig->cosignerId = in + i;
    sig->cosignerIdSz = len;
    i += len;
    /* opaque signature<0..2^16-1> */
    if (inSz - i < 2) {
        return ASN_PARSE_E;
    }
    len = MtcGetU16(in + i);
    i += 2;
    if (inSz - i < len) {
        return ASN_PARSE_E;
    }
    sig->signature = in + i;
    sig->signatureSz = len;
    *idx = i + len;
    return 0;
}

int wc_MtcDecodeProof(const byte* in, word32 inSz, word32 hashSz,
    wc_MtcProof* proof)
{
    wc_MtcCosignature prev;
    wc_MtcCosignature cur;
    word32 idx = 0;
    word32 len;
    word32 i;
    int ret;

    if ((in == NULL) || (proof == NULL) || (hashSz == 0)) {
        return BAD_FUNC_ARG;
    }
    XMEMSET(proof, 0, sizeof(*proof));

    /* MTCLogEntryExtension extensions<0..2^16-1> */
    if (inSz < 2) {
        return ASN_PARSE_E;
    }
    len = MtcGetU16(in);
    if (inSz - 2 < len) {
        return ASN_PARSE_E;
    }
    ret = MtcCheckEntryExtensions(in + 2, len);
    if (ret != 0) {
        return ret;
    }
    proof->extensions = in;
    proof->extensionsSz = 2 + len;
    idx = 2 + len;

    /* uint48 start; uint48 end; */
    if (inSz - idx < 12) {
        return ASN_PARSE_E;
    }
    proof->start = MtcGetU48(in + idx);
    proof->end = MtcGetU48(in + idx + 6);
    idx += 12;

    /* opaque inclusion_proof<0..2^16-1> */
    if (inSz - idx < 2) {
        return ASN_PARSE_E;
    }
    len = MtcGetU16(in + idx);
    idx += 2;
    if ((inSz - idx < len) || ((len % hashSz) != 0)) {
        return ASN_PARSE_E;
    }
    proof->inclusionProof = in + idx;
    proof->inclusionProofSz = len;
    idx += len;

    /* Cosignature signatures<0..2^24-1> */
    if (inSz - idx < 3) {
        return ASN_PARSE_E;
    }
    len = MtcGetU24(in + idx);
    idx += 3;
    if (inSz - idx < len) {
        return ASN_PARSE_E;
    }
    proof->signatures = in + idx;
    proof->signaturesSz = len;
    idx += len;

    /* No data after the MTCProof. */
    if (idx != inSz) {
        WOLFSSL_MSG("Data after MTCProof");
        return ASN_PARSE_E;
    }

    /* Each cosigner_id must come strictly after the previous one: shorter
     * before longer and lexicographically when the same length. */
    XMEMSET(&prev, 0, sizeof(prev));
    i = 0;
    while (i < proof->signaturesSz) {
        ret = MtcGetCosignature(proof->signatures, proof->signaturesSz, &i,
            &cur);
        if (ret != 0) {
            return ret;
        }
        if ((proof->numSignatures > 0) &&
                ((cur.cosignerIdSz < prev.cosignerIdSz) ||
                 ((cur.cosignerIdSz == prev.cosignerIdSz) &&
                  (XMEMCMP(prev.cosignerId, cur.cosignerId,
                           cur.cosignerIdSz) >= 0)))) {
            WOLFSSL_MSG("MTCProof cosigner IDs duplicated or not ordered");
            return ASN_PARSE_E;
        }
        prev = cur;
        proof->numSignatures++;
    }

    return 0;
}

int wc_MtcProofNextCosignature(const wc_MtcProof* proof, word32* idx,
    wc_MtcCosignature* sig)
{
    if ((proof == NULL) || (idx == NULL) || (sig == NULL)) {
        return BAD_FUNC_ARG;
    }
    if (*idx >= proof->signaturesSz) {
        return BUFFER_E;
    }
    return MtcGetCosignature(proof->signatures, proof->signaturesSz, idx, sig);
}


/******************************************************************************
 * Relying party configuration - Section 7.1
 ******************************************************************************/

static int MtcCaLockWr(wc_MtcCa* ca)
{
#ifndef SINGLE_THREADED
    if (wc_LockRwLock_Wr(&ca->lock) != 0) {
        return BAD_MUTEX_E;
    }
#endif
    (void)ca;
    return 0;
}

static int MtcCaLockRd(wc_MtcCa* ca)
{
#ifndef SINGLE_THREADED
    if (wc_LockRwLock_Rd(&ca->lock) != 0) {
        return BAD_MUTEX_E;
    }
#endif
    (void)ca;
    return 0;
}

static void MtcCaUnlock(wc_MtcCa* ca)
{
#ifndef SINGLE_THREADED
    (void)wc_UnLockRwLock(&ca->lock);
#endif
    (void)ca;
}

int wc_MtcCa_Init(wc_MtcCa* ca, const byte* caId, word32 caIdSz,
    enum wc_HashType hashType, void* heap)
{
    int ret;

    if ((ca == NULL) || (caId == NULL) || (caIdSz == 0) ||
            (caIdSz > WC_MTC_MAX_TAI_SZ)) {
        return BAD_FUNC_ARG;
    }
    XMEMSET(ca, 0, sizeof(*ca));
    ret = MtcCheckTai(caId, caIdSz);
    if (ret == 0) {
        ret = MtcHashSize(hashType, &ca->hashSz);
    }
    if (ret == 0) {
        XMEMCPY(ca->caId, caId, caIdSz);
        ca->caIdSz = caIdSz;
        ca->hashType = hashType;
        ca->minSerial = WC_MTC_MIN_SERIAL;
        ca->maxSerial = WC_MTC_MAX_SERIAL;
        ca->requireCaCosigner = 1;
        ca->quorum = 0;
        ca->heap = heap;
    #ifndef SINGLE_THREADED
        if (wc_InitRwLock(&ca->lock) != 0) {
            ret = BAD_MUTEX_E;
        }
    #endif
    }
    if (ret == 0) {
        ca->lockInit = 1;
    }
    return ret;
}

void wc_MtcCa_Free(wc_MtcCa* ca)
{
    word32 i;

    if (ca == NULL) {
        return;
    }
    for (i = 0; i < ca->cosignersCnt; i++) {
        XFREE(ca->cosigners[i].key, ca->heap, DYNAMIC_TYPE_PUBLIC_KEY);
        XFREE(ca->cosigners[i].sigParams, ca->heap, DYNAMIC_TYPE_PUBLIC_KEY);
    }
    XFREE(ca->cosigners, ca->heap, DYNAMIC_TYPE_SIGNER);
    XFREE(ca->subtrees, ca->heap, DYNAMIC_TYPE_SIGNER);
    XFREE(ca->revoked, ca->heap, DYNAMIC_TYPE_SIGNER);
    ca->cosigners = NULL;
    ca->subtrees = NULL;
    ca->revoked = NULL;
    ca->cosignersCnt = 0;
    ca->subtreesCnt = 0;
    ca->revokedCnt = 0;
#ifndef SINGLE_THREADED
    if (ca->lockInit) {
        (void)wc_FreeRwLock(&ca->lock);
    }
#endif
    ca->lockInit = 0;
}

/* Grow an array by one element, copying the existing elements. */
static int MtcGrow(void** arr, word32 cnt, word32 elemSz, void* heap)
{
    byte* n = (byte*)XMALLOC((size_t)(cnt + 1) * elemSz, heap,
        DYNAMIC_TYPE_SIGNER);

    if (n == NULL) {
        return MEMORY_E;
    }
    if (cnt > 0) {
        XMEMCPY(n, *arr, (size_t)cnt * elemSz);
    }
    XMEMSET(n + (size_t)cnt * elemSz, 0, elemSz);
    XFREE(*arr, heap, DYNAMIC_TYPE_SIGNER);
    *arr = n;
    (void)heap;
    return 0;
}

static const wc_MtcCosigner* MtcFindCosigner(const wc_MtcCa* ca,
    const byte* id, word32 idSz)
{
    word32 i;

    for (i = 0; i < ca->cosignersCnt; i++) {
        if ((ca->cosigners[i].idSz == idSz) &&
                (XMEMCMP(ca->cosigners[i].id, id, idSz) == 0)) {
            return &ca->cosigners[i];
        }
    }
    return NULL;
}

int wc_MtcCa_AddCosignerKey(wc_MtcCa* ca, const byte* id, word32 idSz,
    word32 keyOID, const byte* key, word32 keySz, word32 sigOID,
    const byte* sigParams, word32 sigParamsSz)
{
    wc_MtcCosigner c;
    int ret;

    if ((ca == NULL) || (id == NULL) || (idSz == 0) ||
            (idSz > WC_MTC_MAX_TAI_SZ) || (key == NULL) || (keySz == 0) ||
            ((sigParams == NULL) && (sigParamsSz > 0))) {
        return BAD_FUNC_ARG;
    }
    if (MtcCheckTai(id, idSz) != 0) {
        return BAD_FUNC_ARG;
    }

    XMEMSET(&c, 0, sizeof(c));
    XMEMCPY(c.id, id, idSz);
    c.idSz = idSz;
    c.keyOID = keyOID;
    c.sigOID = sigOID;
    c.keySz = keySz;
    c.key = (byte*)XMALLOC(keySz, ca->heap, DYNAMIC_TYPE_PUBLIC_KEY);
    if (c.key == NULL) {
        return MEMORY_E;
    }
    XMEMCPY(c.key, key, keySz);
    if (sigParamsSz > 0) {
        c.sigParams = (byte*)XMALLOC(sigParamsSz, ca->heap,
            DYNAMIC_TYPE_PUBLIC_KEY);
        if (c.sigParams == NULL) {
            XFREE(c.key, ca->heap, DYNAMIC_TYPE_PUBLIC_KEY);
            return MEMORY_E;
        }
        XMEMCPY(c.sigParams, sigParams, sigParamsSz);
        c.sigParamsSz = sigParamsSz;
    }

    ret = MtcCaLockWr(ca);
    if (ret == 0) {
        if (MtcFindCosigner(ca, id, idSz) != NULL) {
            WOLFSSL_MSG("MTC cosigner already configured");
            ret = BAD_STATE_E;
        }
        else if (ca->cosignersCnt >= WOLFSSL_MTC_MAX_COSIGNERS) {
            ret = BUFFER_E;
        }
        else {
            ret = MtcGrow((void**)&ca->cosigners, ca->cosignersCnt,
                (word32)sizeof(wc_MtcCosigner), ca->heap);
        }
        if (ret == 0) {
            ca->cosigners[ca->cosignersCnt++] = c;
        }
        MtcCaUnlock(ca);
    }
    if (ret != 0) {
        XFREE(c.key, ca->heap, DYNAMIC_TYPE_PUBLIC_KEY);
        XFREE(c.sigParams, ca->heap, DYNAMIC_TYPE_PUBLIC_KEY);
    }
    return ret;
}

int wc_MtcCa_AddCosigner(wc_MtcCa* ca, const byte* id, word32 idSz,
    const byte* spki, word32 spkiSz, word32 sigOID)
{
    byte* key = NULL;
    word32 keySz = 0;
    word32 keyOID = 0;
    int ret;

    if ((ca == NULL) || (spki == NULL) || (spkiSz == 0)) {
        return BAD_FUNC_ARG;
    }
    ret = MtcDecodeCosignerKey(spki, spkiSz, sigOID, ca->heap, &keyOID, &key,
        &keySz);
    if (ret == 0) {
        ret = wc_MtcCa_AddCosignerKey(ca, id, idSz, keyOID, key, keySz, sigOID,
            NULL, 0);
    }
    XFREE(key, ca->heap, DYNAMIC_TYPE_PUBLIC_KEY);
    return ret;
}

int wc_MtcCa_SetPolicy(wc_MtcCa* ca, int requireCaCosigner, word32 quorum)
{
    int ret;

    /* A policy that requires no signatures would accept any subtree. */
    if ((ca == NULL) || ((!requireCaCosigner) && (quorum == 0)) ||
            (quorum > WOLFSSL_MTC_MAX_COSIGNERS)) {
        return BAD_FUNC_ARG;
    }
    ret = MtcCaLockWr(ca);
    if (ret == 0) {
        ca->requireCaCosigner = (byte)(requireCaCosigner != 0);
        ca->quorum = quorum;
        MtcCaUnlock(ca);
    }
    return ret;
}

int wc_MtcCa_SetSerialBounds(wc_MtcCa* ca, word64 minSerial, word64 maxSerial)
{
    int ret;

    if ((ca == NULL) || (minSerial > maxSerial)) {
        return BAD_FUNC_ARG;
    }
    ret = MtcCaLockWr(ca);
    if (ret == 0) {
        ca->minSerial = minSerial;
        ca->maxSerial = maxSerial;
        MtcCaUnlock(ca);
    }
    return ret;
}

int wc_MtcCa_AddRevokedRange(wc_MtcCa* ca, word64 first, word64 last)
{
    int ret;

    if ((ca == NULL) || (first > last)) {
        return BAD_FUNC_ARG;
    }
    ret = MtcCaLockWr(ca);
    if (ret == 0) {
        if (ca->revokedCnt >= WOLFSSL_MTC_MAX_REVOKED_RANGES) {
            ret = BUFFER_E;
        }
        else {
            ret = MtcGrow((void**)&ca->revoked, ca->revokedCnt,
                (word32)sizeof(wc_MtcSerialRange), ca->heap);
        }
        if (ret == 0) {
            ca->revoked[ca->revokedCnt].first = first;
            ca->revoked[ca->revokedCnt].last = last;
            ca->revokedCnt++;
        }
        MtcCaUnlock(ca);
    }
    return ret;
}

int wc_MtcCa_AddTrustedSubtree(wc_MtcCa* ca, word32 logNumber, word64 start,
    word64 end, const byte* hash, word32 hashSz)
{
    word32 i;
    int ret;

    if ((ca == NULL) || (hash == NULL) || (hashSz != ca->hashSz) ||
            (logNumber == 0) || (logNumber > WC_MTC_MAX_LOG_NUMBER) ||
            (end > WC_MTC_INDEX_MASK) || (!wc_MtcIsValidSubtree(start, end))) {
        return BAD_FUNC_ARG;
    }
    /* An empty subtree, e.g. the right subtree of a single element interval,
     * contains no entries. */
    if (start == end) {
        return 0;
    }

    ret = MtcCaLockWr(ca);
    if (ret != 0) {
        return ret;
    }
    for (i = 0; i < ca->subtreesCnt; i++) {
        wc_MtcTrustedSubtree* s = &ca->subtrees[i];

        if ((s->logNumber == logNumber) && (s->start == start) &&
                (s->end == end)) {
            /* Subtrees of an append-only log never change. */
            if (XMEMCMP(s->hash, hash, hashSz) != 0) {
                WOLFSSL_MSG("Trusted subtree already present with other hash");
                ret = BAD_STATE_E;
            }
            MtcCaUnlock(ca);
            return ret;
        }
    }
    if (ca->subtreesCnt >= WOLFSSL_MTC_MAX_TRUSTED_SUBTREES) {
        ret = BUFFER_E;
    }
    else {
        ret = MtcGrow((void**)&ca->subtrees, ca->subtreesCnt,
            (word32)sizeof(wc_MtcTrustedSubtree), ca->heap);
    }
    if (ret == 0) {
        wc_MtcTrustedSubtree* s = &ca->subtrees[ca->subtreesCnt++];

        s->logNumber = logNumber;
        s->start = start;
        s->end = end;
        XMEMCPY(s->hash, hash, hashSz);
    }
    MtcCaUnlock(ca);
    return ret;
}

int wc_MtcCa_ClearTrustedSubtrees(wc_MtcCa* ca)
{
    int ret;

    if (ca == NULL) {
        return BAD_FUNC_ARG;
    }
    ret = MtcCaLockWr(ca);
    if (ret == 0) {
        XFREE(ca->subtrees, ca->heap, DYNAMIC_TYPE_SIGNER);
        ca->subtrees = NULL;
        ca->subtreesCnt = 0;
        MtcCaUnlock(ca);
    }
    return ret;
}


/******************************************************************************
 * Certificate verification - Section 7.2
 ******************************************************************************/

/* Fields of a TBSCertificate. Elements reference the whole DER element. */
typedef struct MtcTbs {
    const byte* version;        /* NULL when absent. */
    word32      versionSz;
    const byte* issuer;
    word32      issuerSz;
    const byte* validity;
    word32      validitySz;
    const byte* subject;
    word32      subjectSz;
    const byte* spki;
    word32      spkiSz;
    const byte* spkiAlgo;
    word32      spkiAlgoSz;
    /* issuerUniqueID, subjectUniqueID and extensions. */
    const byte* rest;
    word32      restSz;
    word64      serial;
} MtcTbs;

/* Decode a serialNumber as an unsigned 64-bit integer. Steps 3 of
 * Section 7.2, re-parsed as DER per Section 12.6. */
static int MtcGetSerial(const byte* elem, word32 elemSz, word64* serial)
{
    word32 i = 0;
    word32 len = 0;
    byte tag = 0;
    word64 v = 0;
    int ret;

    ret = MtcGetHeader(elem, elemSz, &i, &tag, &len);
    if ((ret == 0) && ((tag != ASN_INTEGER) || (len == 0))) {
        ret = ASN_PARSE_E;
    }
    /* Minimal encoding. */
    if ((ret == 0) && (len > 1) &&
            (((elem[i] == 0x00) && ((elem[i + 1] & 0x80) == 0)) ||
             ((elem[i] == 0xff) && ((elem[i + 1] & 0x80) != 0)))) {
        ret = ASN_PARSE_E;
    }
    if (ret == 0) {
        if ((elem[i] & 0x80) != 0) {
            WOLFSSL_MSG("MTC serial number is negative");
            ret = ASN_SIG_CONFIRM_E;
        }
        else {
            if (elem[i] == 0x00) {
                i++;
                len--;
            }
            if (len > 8) {
                WOLFSSL_MSG("MTC serial number greater than 2^64-1");
                ret = ASN_SIG_CONFIRM_E;
            }
        }
    }
    if (ret == 0) {
        while (len-- > 0) {
            v = (v << 8) | elem[i++];
        }
        *serial = v;
    }
    return ret;
}

/* Split a TBSCertificate into the fields needed for the log entry. Checks
 * the signature field is id-alg-mtcProof with absent parameters (step 1).
 */
static int MtcParseTbs(const byte* tbs, word32 tbsSz, MtcTbs* t)
{
    const byte* elem = NULL;
    word32 elemSz = 0;
    word32 idx = 0;
    word32 len = 0;
    word32 end;
    word32 spkiIdx = 0;
    byte tag = 0;
    int ret;

    XMEMSET(t, 0, sizeof(*t));

    /* TBSCertificate ::= SEQUENCE - using all of the data. */
    ret = MtcGetHeader(tbs, tbsSz, &idx, &tag, &len);
    if ((ret == 0) && ((tag != MTC_TAG_SEQ) || (idx + len != tbsSz))) {
        ret = ASN_PARSE_E;
    }
    end = tbsSz;

    /* version [0] EXPLICIT Version DEFAULT v1 */
    if ((ret == 0) && (idx < end) && (tbs[idx] == MTC_TAG_VERSION)) {
        ret = MtcGetElement(tbs, end, &idx, MTC_TAG_VERSION, &t->version,
            &t->versionSz);
    }
    /* serialNumber CertificateSerialNumber */
    if (ret == 0) {
        ret = MtcGetElement(tbs, end, &idx, ASN_INTEGER, &elem, &elemSz);
    }
    if (ret == 0) {
        ret = MtcGetSerial(elem, elemSz, &t->serial);
    }
    /* signature AlgorithmIdentifier - Step 1: exactly id-alg-mtcProof. */
    if (ret == 0) {
        ret = MtcGetElement(tbs, end, &idx, MTC_TAG_SEQ, &elem, &elemSz);
    }
    if ((ret == 0) && ((elemSz != (word32)sizeof(mtcProofAlgId)) ||
            (XMEMCMP(elem, mtcProofAlgId, sizeof(mtcProofAlgId)) != 0))) {
        WOLFSSL_MSG("TBSCertificate signature is not id-alg-mtcProof");
        ret = ASN_SIG_OID_E;
    }
    /* issuer Name */
    if (ret == 0) {
        ret = MtcGetElement(tbs, end, &idx, MTC_TAG_SEQ, &t->issuer,
            &t->issuerSz);
    }
    /* validity Validity */
    if (ret == 0) {
        ret = MtcGetElement(tbs, end, &idx, MTC_TAG_SEQ, &t->validity,
            &t->validitySz);
    }
    /* subject Name */
    if (ret == 0) {
        ret = MtcGetElement(tbs, end, &idx, MTC_TAG_SEQ, &t->subject,
            &t->subjectSz);
    }
    /* subjectPublicKeyInfo SubjectPublicKeyInfo */
    if (ret == 0) {
        spkiIdx = idx;
        ret = MtcGetElement(tbs, end, &idx, MTC_TAG_SEQ, &t->spki, &t->spkiSz);
    }
    if (ret == 0) {
        /* algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING */
        word32 i = spkiIdx;
        word32 spkiEnd = idx;

        ret = MtcGetHeader(tbs, spkiEnd, &i, &tag, &len);
        if (ret == 0) {
            ret = MtcGetElement(tbs, spkiEnd, &i, MTC_TAG_SEQ, &t->spkiAlgo,
                &t->spkiAlgoSz);
        }
        if (ret == 0) {
            ret = MtcGetElement(tbs, spkiEnd, &i, ASN_BIT_STRING, &elem,
                &elemSz);
        }
        if ((ret == 0) && (i != spkiEnd)) {
            ret = ASN_PARSE_E;
        }
    }
    /* issuerUniqueID [1], subjectUniqueID [2], extensions [3] - each
     * optional and in order. Hashed as received. */
    if (ret == 0) {
        static const byte restTags[3] = {
            MTC_TAG_ISSUER_UID, MTC_TAG_SUBJECT_UID, MTC_TAG_EXTENSIONS
        };
        word32 next = 0;

        t->rest = tbs + idx;
        t->restSz = end - idx;
        while ((ret == 0) && (idx < end)) {
            while ((next < 3) && (tbs[idx] != restTags[next])) {
                next++;
            }
            if (next == 3) {
                ret = ASN_PARSE_E;
            }
            else {
                ret = MtcGetElement(tbs, end, &idx, restTags[next], &elem,
                    &elemSz);
                next++;
            }
        }
    }
    return ret;
}

/* Steps 7 to 9 - hash the MTCLogEntry built from the TBSCertificate in a
 * single pass:
 *   HASH(0x00 || extensions || tbs_cert_entry(1) || version || issuer ||
 *        validity || subject || subjectPublicKeyAlgorithm ||
 *        OCTET STRING(HASH(subjectPublicKeyInfo)) || remainder)
 */
static int MtcEntryHash(wc_HashAlg* hash, const wc_MtcCa* ca, const MtcTbs* t,
    const wc_MtcProof* proof, byte* out)
{
    static const byte entryType[2] = { 0x00, WC_MTC_TBS_CERT_ENTRY };
    byte spkiHash[WC_MTC_MAX_HASH_SIZE];
    byte hdr[2];
    byte prefix = 0x00;
    enum wc_HashType ht = ca->hashType;
    word32 entrySz;
    int ret;

    /* An MTCLogEntry's size must not exceed 2^16-1 bytes - Section 5.2.1. */
    entrySz = proof->extensionsSz + 2 + t->versionSz + t->issuerSz +
        t->validitySz + t->subjectSz + t->spkiAlgoSz + 2 + ca->hashSz +
        t->restSz;
    if (entrySz > MTC_MAX_LOG_ENTRY_SZ) {
        WOLFSSL_MSG("MTC log entry too large");
        return ASN_SIG_CONFIRM_E;
    }

    /* subjectPublicKeyInfoHash: hash of the DER encoded SPKI. */
    ret = wc_Hash(ht, t->spki, t->spkiSz, spkiHash, ca->hashSz);
    if (ret != 0) {
        return ret;
    }
    /* OCTET STRING header - hash length is less than 128. */
    hdr[0] = ASN_OCTET_STRING;
    hdr[1] = (byte)ca->hashSz;

    ret = wc_HashInit_ex(hash, ht, NULL, INVALID_DEVID);
    if (ret != 0) {
        return ret;
    }
    ret = wc_HashUpdate(hash, ht, &prefix, 1);
    if (ret == 0) {
        ret = wc_HashUpdate(hash, ht, proof->extensions, proof->extensionsSz);
    }
    if (ret == 0) {
        ret = wc_HashUpdate(hash, ht, entryType, sizeof(entryType));
    }
    if ((ret == 0) && (t->versionSz > 0)) {
        ret = wc_HashUpdate(hash, ht, t->version, t->versionSz);
    }
    if (ret == 0) {
        ret = wc_HashUpdate(hash, ht, t->issuer, t->issuerSz);
    }
    if (ret == 0) {
        ret = wc_HashUpdate(hash, ht, t->validity, t->validitySz);
    }
    if (ret == 0) {
        ret = wc_HashUpdate(hash, ht, t->subject, t->subjectSz);
    }
    if (ret == 0) {
        ret = wc_HashUpdate(hash, ht, t->spkiAlgo, t->spkiAlgoSz);
    }
    if (ret == 0) {
        ret = wc_HashUpdate(hash, ht, hdr, sizeof(hdr));
    }
    if (ret == 0) {
        ret = wc_HashUpdate(hash, ht, spkiHash, ca->hashSz);
    }
    if ((ret == 0) && (t->restSz > 0)) {
        ret = wc_HashUpdate(hash, ht, t->rest, t->restSz);
    }
    if (ret == 0) {
        ret = wc_HashFinal(hash, ht, out);
    }
    (void)wc_HashFree(hash, ht);
    return ret;
}

/* Verify a signature by a configured cosigner over a CosignedSubtree. */
static int MtcCheckCosignature(const wc_MtcCa* ca, const wc_MtcCosigner* c,
    const byte* logId, word32 logIdSz, word64 timestamp, word64 start,
    word64 end, const byte* subtreeHash, const byte* sig, word32 sigSz)
{
    WC_DECLARE_VAR(msg, byte, WC_MTC_MAX_COSIGNED_SUBTREE_SZ, 0);
    WC_DECLARE_VAR(sigCtx, SignatureCtx, 1, 0);
    word32 msgSz = WC_MTC_MAX_COSIGNED_SUBTREE_SZ;
    int ret = 0;

    if (sigSz == 0) {
        return ASN_SIG_CONFIRM_E;
    }

    WC_ALLOC_VAR_EX(msg, byte, WC_MTC_MAX_COSIGNED_SUBTREE_SZ, ca->heap,
        DYNAMIC_TYPE_TMP_BUFFER, return MEMORY_E);
    WC_ALLOC_VAR_EX(sigCtx, SignatureCtx, 1, ca->heap, DYNAMIC_TYPE_SIGNATURE,
        ret = MEMORY_E);

    if (ret == 0) {
        ret = wc_MtcEncodeCosignedSubtree(c->id, c->idSz, timestamp, logId,
            logIdSz, start, end, subtreeHash, ca->hashSz, msg, &msgSz);
    }
    if (ret == 0) {
        InitSignatureCtx(sigCtx, ca->heap, INVALID_DEVID);
        ret = ConfirmSignature(sigCtx, msg, msgSz, c->key, c->keySz,
            c->keyOID, sig, sigSz, c->sigOID, c->sigParams, c->sigParamsSz,
            NULL);
        /* No async event to complete a pending operation with INVALID_DEVID.
         */
        if (ret == WC_NO_ERR_TRACE(WC_PENDING_E)) {
            ret = ASN_SIG_CONFIRM_E;
        }
        FreeSignatureCtx(sigCtx);
    }

    WC_FREE_VAR_EX(sigCtx, ca->heap, DYNAMIC_TYPE_SIGNATURE);
    WC_FREE_VAR_EX(msg, ca->heap, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}

int wc_MtcCa_VerifyCosignature(wc_MtcCa* ca, const byte* cosignerId,
    word32 cosignerIdSz, word32 logNumber, word64 timestamp, word64 start,
    word64 end, const byte* subtreeHash, word32 hashSz, const byte* sig,
    word32 sigSz)
{
    byte logId[WC_MTC_MAX_LOG_ID_SZ];
    word32 logIdSz = (word32)sizeof(logId);
    const wc_MtcCosigner* c;
    int ret;

    if ((ca == NULL) || (cosignerId == NULL) || (subtreeHash == NULL) ||
            (hashSz != ca->hashSz) || ((sig == NULL) && (sigSz > 0)) ||
            (!wc_MtcIsValidSubtree(start, end))) {
        return BAD_FUNC_ARG;
    }
    /* A timestamped signature is over a checkpoint - Section 5.3.1. */
    if ((timestamp != 0) && (start != 0)) {
        return BAD_FUNC_ARG;
    }
    ret = wc_MtcMakeLogId(ca->caId, ca->caIdSz, logNumber, logId, &logIdSz);
    if (ret != 0) {
        return ret;
    }

    ret = MtcCaLockRd(ca);
    if (ret == 0) {
        c = MtcFindCosigner(ca, cosignerId, cosignerIdSz);
        if (c == NULL) {
            WOLFSSL_MSG("MTC cosigner not configured");
            ret = BAD_FUNC_ARG;
        }
        else {
            ret = MtcCheckCosignature(ca, c, logId, logIdSz, timestamp, start,
                end, subtreeHash, sig, sigSz);
            if ((ret != 0) && (ret != WC_NO_ERR_TRACE(MEMORY_E))) {
                ret = ASN_SIG_CONFIRM_E;
            }
        }
        MtcCaUnlock(ca);
    }
    return ret;
}

/* Whether the serial number is revoked - Step 4. */
static int MtcSerialRevoked(const wc_MtcCa* ca, word64 serial)
{
    word32 i;

    /* Revoked ranges [0, minSerial) and [maxSerial+1, 2^64). */
    if ((serial < ca->minSerial) || (serial > ca->maxSerial)) {
        return 1;
    }
    for (i = 0; i < ca->revokedCnt; i++) {
        if ((serial >= ca->revoked[i].first) &&
                (serial <= ca->revoked[i].last)) {
            return 1;
        }
    }
    return 0;
}

/* Step 12 - check the cosignatures meet the cosigner policy. */
static int MtcCheckPolicy(const wc_MtcCa* ca, const wc_MtcProof* proof,
    const byte* logId, word32 logIdSz, const byte* subtreeHash)
{
    wc_MtcCosignature sig;
    word32 idx = 0;
    word32 cnt = 0;
    int caOk = 0;
    int ret = 0;

    while (((ca->requireCaCosigner && !caOk) || (cnt < ca->quorum)) &&
            (wc_MtcProofNextCosignature(proof, &idx, &sig) == 0)) {
        const wc_MtcCosigner* c;
        int isCa;
        int err;

        c = MtcFindCosigner(ca, sig.cosignerId, sig.cosignerIdSz);
        if (c == NULL) {
            /* Unrecognized cosigners, including GREASE, are ignored. */
            continue;
        }
        isCa = (c->idSz == ca->caIdSz) &&
               (XMEMCMP(c->id, ca->caId, ca->caIdSz) == 0);
        /* Only verify signatures that count towards the policy. */
        if (isCa ? (!ca->requireCaCosigner) : (cnt >= ca->quorum)) {
            continue;
        }
        /* Timestamp is zero for subtree signatures in certificates. */
        err = MtcCheckCosignature(ca, c, logId, logIdSz, 0, proof->start,
            proof->end, subtreeHash, sig.signature, sig.signatureSz);
        if (err == 0) {
            if (isCa) {
                caOk = 1;
            }
            else {
                cnt++;
            }
        }
        else if (err == WC_NO_ERR_TRACE(MEMORY_E)) {
            ret = err;
            break;
        }
        else {
            WOLFSSL_MSG("MTC cosignature from trusted cosigner invalid");
        }
    }

    if ((ret == 0) && ((ca->requireCaCosigner && !caOk) ||
            (cnt < ca->quorum))) {
        WOLFSSL_MSG("MTC cosignatures do not satisfy the cosigner policy");
        ret = ASN_SIG_CONFIRM_E;
    }
    return ret;
}

int wc_MtcCa_VerifyTbs(wc_MtcCa* ca, const byte* tbs, word32 tbsSz,
    const byte* sigBits, word32 sigBitsSz)
{
    WC_DECLARE_VAR(hash, wc_HashAlg, 1, 0);
    MtcTbs t;
    wc_MtcProof proof;
    byte name[MTC_TAI_NAME_HDR_SZ + WC_MTC_MAX_TAI_SZ];
    word32 nameSz = (word32)sizeof(name);
    byte logId[WC_MTC_MAX_LOG_ID_SZ];
    word32 logIdSz = (word32)sizeof(logId);
    byte entryHash[WC_MTC_MAX_HASH_SIZE];
    byte subtreeHash[WC_MTC_MAX_HASH_SIZE];
    word64 index = 0;
    word32 logNumber = 0;
    word32 i;
    int locked = 0;
    int ret;

    if ((ca == NULL) || (tbs == NULL) || (tbsSz == 0) || (sigBits == NULL)) {
        return BAD_FUNC_ARG;
    }

    /* Step 2: signatureValue is a whole number of octets holding exactly one
     * MTCProof. */
    if ((sigBitsSz < 1) || (sigBits[0] != 0)) {
        WOLFSSL_MSG("MTC signatureValue not a multiple of 8 bits");
        return ASN_PARSE_E;
    }
    ret = wc_MtcDecodeProof(sigBits + 1, sigBitsSz - 1, ca->hashSz, &proof);

    /* Step 1 and the fields of the TBSCertificate. */
    if (ret == 0) {
        ret = MtcParseTbs(tbs, tbsSz, &t);
    }
    /* The issuer is the CA ID as a distinguished name; the log ID is
     * constructed from it (step 6). */
    if (ret == 0) {
        ret = wc_MtcCaIdToName(ca->caId, ca->caIdSz, name, &nameSz);
    }
    if ((ret == 0) && ((t.issuerSz != nameSz) ||
            (XMEMCMP(t.issuer, name, nameSz) != 0))) {
        WOLFSSL_MSG("MTC issuer is not the CA ID");
        ret = ASN_SIG_CONFIRM_E;
    }

    /* Step 5. */
    if (ret == 0) {
        index = t.serial & WC_MTC_INDEX_MASK;
        logNumber = (word32)(t.serial >> WC_MTC_INDEX_BITS);
        if (logNumber == 0) {
            WOLFSSL_MSG("MTC log number is zero");
            ret = ASN_SIG_CONFIRM_E;
        }
    }
    /* Step 6. */
    if (ret == 0) {
        ret = wc_MtcMakeLogId(ca->caId, ca->caIdSz, logNumber, logId,
            &logIdSz);
    }

    if (ret == 0) {
        WC_ALLOC_VAR_EX(hash, wc_HashAlg, 1, ca->heap, DYNAMIC_TYPE_HASHES,
            ret = MEMORY_E);
    }
    /* Steps 7 to 9. */
    if (ret == 0) {
        ret = MtcEntryHash(hash, ca, &t, &proof, entryHash);
    }
    /* Step 10. */
    if (ret == 0) {
        ret = MtcEvalInclusion(hash, ca->hashType, ca->hashSz, proof.start,
            proof.end, index, entryHash, proof.inclusionProof,
            proof.inclusionProofSz, subtreeHash);
    }

    if (ret == 0) {
        ret = MtcCaLockRd(ca);
        locked = (ret == 0);
    }
    /* Step 4. */
    if ((ret == 0) && MtcSerialRevoked(ca, t.serial)) {
        WOLFSSL_MSG("MTC serial number in revoked range");
        ret = ASN_SIG_CONFIRM_E;
    }
    if (ret == 0) {
        const wc_MtcTrustedSubtree* trusted = NULL;

        /* Step 11. */
        for (i = 0; i < ca->subtreesCnt; i++) {
            const wc_MtcTrustedSubtree* s = &ca->subtrees[i];

            if ((s->logNumber == logNumber) && (s->start == proof.start) &&
                    (s->end == proof.end)) {
                trusted = s;
                break;
            }
        }
        if (trusted != NULL) {
            if (ConstantCompare(trusted->hash, subtreeHash,
                    (int)ca->hashSz) != 0) {
                WOLFSSL_MSG("MTC subtree hash does not match trusted subtree");
                ret = ASN_SIG_CONFIRM_E;
            }
        }
        /* Step 12. */
        else {
            ret = MtcCheckPolicy(ca, &proof, logId, logIdSz, subtreeHash);
        }
    }
    if (locked) {
        MtcCaUnlock(ca);
    }

    WC_FREE_VAR_EX(hash, ca->heap, DYNAMIC_TYPE_HASHES);
    return ret;
}

int wc_MtcCa_VerifyCert(wc_MtcCa* ca, const byte* cert, word32 certSz)
{
    const byte* tbs = NULL;
    word32 tbsSz = 0;
    const byte* algo = NULL;
    word32 algoSz = 0;
    word32 idx = 0;
    word32 len = 0;
    word32 sigIdx;
    byte tag = 0;
    int ret;

    if ((ca == NULL) || (cert == NULL) || (certSz == 0)) {
        return BAD_FUNC_ARG;
    }

    /* Certificate ::= SEQUENCE - using all of the data. */
    ret = MtcGetHeader(cert, certSz, &idx, &tag, &len);
    if ((ret == 0) && ((tag != MTC_TAG_SEQ) || (idx + len != certSz))) {
        ret = ASN_PARSE_E;
    }
    /* tbsCertificate */
    if (ret == 0) {
        ret = MtcGetElement(cert, certSz, &idx, MTC_TAG_SEQ, &tbs, &tbsSz);
    }
    /* signatureAlgorithm - also id-alg-mtcProof - Section 6.2. */
    if (ret == 0) {
        ret = MtcGetElement(cert, certSz, &idx, MTC_TAG_SEQ, &algo, &algoSz);
    }
    if ((ret == 0) && ((algoSz != (word32)sizeof(mtcProofAlgId)) ||
            (XMEMCMP(algo, mtcProofAlgId, sizeof(mtcProofAlgId)) != 0))) {
        ret = ASN_SIG_OID_E;
    }
    /* signatureValue BIT STRING */
    if (ret == 0) {
        ret = MtcGetHeader(cert, certSz, &idx, &tag, &len);
    }
    if ((ret == 0) && ((tag != ASN_BIT_STRING) || (idx + len != certSz))) {
        ret = ASN_PARSE_E;
    }
    if (ret == 0) {
        sigIdx = idx;
        ret = wc_MtcCa_VerifyTbs(ca, tbs, tbsSz, cert + sigIdx, len);
    }
    return ret;
}

#endif /* WOLFSSL_MTC && WOLFSSL_ASN_TEMPLATE && !NO_ASN */
