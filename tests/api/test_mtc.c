/* test_mtc.c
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

/* Tests of Merkle Tree Certificates verification
 * (draft-ietf-plants-merkle-tree-certs-08).
 *
 * The test code contains its own Merkle Tree and issuance logic - building log
 * entries, subtree hashes, inclusion proofs, consistency proofs and
 * cosignatures - written independently of the library, which only verifies.
 */

#include <tests/unit.h>

#include <tests/utils.h>
#include <tests/api/api.h>
#include <tests/api/test_mtc.h>

#ifdef WOLFSSL_MTC
    #include <wolfssl/wolfcrypt/mtc.h>
    #include <wolfssl/wolfcrypt/asn.h>
    #include <wolfssl/wolfcrypt/sha256.h>
    #include <wolfssl/wolfcrypt/error-crypt.h>
    #include <wolfssl/wolfcrypt/random.h>
    #ifdef HAVE_ED25519
        #include <wolfssl/wolfcrypt/ed25519.h>
    #endif
    #ifdef WOLFSSL_HAVE_MLDSA
        #include <wolfssl/wolfcrypt/wc_mldsa.h>
    #endif
#endif

#ifdef WOLFSSL_MTC

#define MTC_HSZ                 WC_SHA256_DIGEST_SIZE

/* Certificates are built at runtime with Ed25519 cosigners. */
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_SIGN) && \
    defined(HAVE_ED25519_VERIFY) && defined(HAVE_ED25519_KEY_EXPORT) && \
    !defined(WC_NO_RNG)
    #define MTC_TEST_CERTS
#endif
#if defined(MTC_TEST_CERTS) && defined(WOLFSSL_HAVE_MLDSA) && \
    !defined(WOLFSSL_MLDSA_NO_SIGN) && !defined(WOLFSSL_MLDSA_NO_VERIFY) && \
    !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && !defined(WOLFSSL_MLDSA_NO_ASN1) && \
    defined(WC_ENABLE_ASYM_KEY_EXPORT) && !defined(WOLFSSL_NO_ML_DSA_44)
    #define MTC_TEST_MLDSA
#endif

/******************************************************************************
 * Reference Merkle Tree (RFC 9162 and Section 4)
 ******************************************************************************/

#define MTC_TREE_MAX_LEAVES     130
#define MTC_TREE_LEVELS         8
#define MTC_MAX_PROOF_HASHES    32

/* Hashes of all full, aligned nodes of a tree. */
typedef struct MtcTestTree {
    word32 n;
    byte   node[MTC_TREE_LEVELS][MTC_TREE_MAX_LEAVES][MTC_HSZ];
} MtcTestTree;

/* out = SHA-256(a || b || c) */
static int mtc_sha256(const byte* a, word32 aSz, const byte* b, word32 bSz,
    const byte* c, word32 cSz, byte* out)
{
    wc_Sha256 sha;
    int ret;

    ret = wc_InitSha256(&sha);
    if ((ret == 0) && (aSz > 0)) {
        ret = wc_Sha256Update(&sha, a, aSz);
    }
    if ((ret == 0) && (bSz > 0)) {
        ret = wc_Sha256Update(&sha, b, bSz);
    }
    if ((ret == 0) && (cSz > 0)) {
        ret = wc_Sha256Update(&sha, c, cSz);
    }
    if (ret == 0) {
        ret = wc_Sha256Final(&sha, out);
    }
    wc_Sha256Free(&sha);
    return ret;
}

/* Leaf hash of an entry: SHA-256(0x00 || entry). */
static int mtc_leaf_hash(const byte* entry, word32 entrySz, byte* out)
{
    static const byte zero = 0x00;

    return mtc_sha256(&zero, 1, entry, entrySz, NULL, 0, out);
}

/* Build the full nodes of a tree from the leaf hashes in node[0]. */
static int mtc_tree_build(MtcTestTree* t, word32 n)
{
    static const byte one = 0x01;
    word32 lvl;
    word32 i;
    int ret = 0;

    t->n = n;
    for (lvl = 1; (ret == 0) && (lvl < MTC_TREE_LEVELS); lvl++) {
        for (i = 0; (ret == 0) && (((i + 1) << lvl) <= n); i++) {
            ret = mtc_sha256(&one, 1, t->node[lvl - 1][2 * i], MTC_HSZ,
                t->node[lvl - 1][2 * i + 1], MTC_HSZ, t->node[lvl][i]);
        }
    }
    return ret;
}

/* Largest power of two smaller than n (n > 1). */
static word32 mtc_split(word32 n)
{
    word32 k = 1;

    while (k * 2 < n) {
        k *= 2;
    }
    return k;
}

/* MTH(D[a:b]) for a valid subtree [a, b). */
static int mtc_tree_mth(const MtcTestTree* t, word32 a, word32 b, byte* out)
{
    static const byte one = 0x01;
    word32 n = b - a;
    byte l[MTC_HSZ];
    byte r[MTC_HSZ];
    word32 k;
    int ret;

    if (n == 0) {
        return mtc_sha256(NULL, 0, NULL, 0, NULL, 0, out);
    }
    if ((n & (n - 1)) == 0) {
        word32 lvl = 0;

        while (((word32)1 << lvl) < n) {
            lvl++;
        }
        if ((a & (n - 1)) != 0) {
            return -1;
        }
        XMEMCPY(out, t->node[lvl][a >> lvl], MTC_HSZ);
        return 0;
    }
    k = mtc_split(n);
    ret = mtc_tree_mth(t, a, a + k, l);
    if (ret == 0) {
        ret = mtc_tree_mth(t, a + k, b, r);
    }
    if (ret == 0) {
        ret = mtc_sha256(&one, 1, l, MTC_HSZ, r, MTC_HSZ, out);
    }
    return ret;
}

/* Inclusion proof of entry m in D[a:b] - PATH of RFC 9162. */
static int mtc_tree_path(const MtcTestTree* t, word32 a, word32 b, word32 m,
    byte* out, word32* cnt)
{
    word32 n = b - a;
    word32 k;
    int ret;

    if (n <= 1) {
        return 0;
    }
    if (*cnt >= MTC_MAX_PROOF_HASHES) {
        return -1;
    }
    k = mtc_split(n);
    if (m < a + k) {
        ret = mtc_tree_path(t, a, a + k, m, out, cnt);
        if (ret == 0) {
            ret = mtc_tree_mth(t, a + k, b, out + (*cnt) * MTC_HSZ);
        }
    }
    else {
        ret = mtc_tree_path(t, a + k, b, m, out, cnt);
        if (ret == 0) {
            ret = mtc_tree_mth(t, a, a + k, out + (*cnt) * MTC_HSZ);
        }
    }
    if (ret == 0) {
        (*cnt)++;
    }
    return ret;
}

/* SUBTREE_SUBPROOF of Section 4.4.1 - the tree is D[lo:hi]. */
static int mtc_tree_subproof(const MtcTestTree* t, word32 start, word32 end,
    word32 lo, word32 hi, int known, byte* out, word32* cnt)
{
    word32 k;
    int ret;

    if (*cnt >= MTC_MAX_PROOF_HASHES) {
        return -1;
    }
    if ((start == lo) && (end == hi)) {
        if (!known) {
            ret = mtc_tree_mth(t, lo, hi, out + (*cnt) * MTC_HSZ);
            if (ret == 0) {
                (*cnt)++;
            }
            return ret;
        }
        return 0;
    }
    k = mtc_split(hi - lo);
    if (end <= lo + k) {
        ret = mtc_tree_subproof(t, start, end, lo, lo + k, known, out, cnt);
        if (ret == 0) {
            ret = mtc_tree_mth(t, lo + k, hi, out + (*cnt) * MTC_HSZ);
        }
    }
    else if (lo + k <= start) {
        ret = mtc_tree_subproof(t, start, end, lo + k, hi, known, out, cnt);
        if (ret == 0) {
            ret = mtc_tree_mth(t, lo, lo + k, out + (*cnt) * MTC_HSZ);
        }
    }
    else {
        /* start == lo */
        ret = mtc_tree_subproof(t, lo + k, end, lo + k, hi, 0, out, cnt);
        if (ret == 0) {
            ret = mtc_tree_mth(t, lo, lo + k, out + (*cnt) * MTC_HSZ);
        }
    }
    if (ret == 0) {
        (*cnt)++;
    }
    return ret;
}

/* SUBTREE_PROOF(start, end, D_n) */
static int mtc_tree_consistency(const MtcTestTree* t, word32 n, word32 start,
    word32 end, byte* out, word32* cnt)
{
    *cnt = 0;
    if (start == end) {
        return 0;
    }
    return mtc_tree_subproof(t, start, end, 0, n, 1, out, cnt);
}

/* Append a lower case hex encoding. */
static word32 mtc_hex(const byte* in, word32 inSz, char* out)
{
    static const char hexChars[] = "0123456789abcdef";
    word32 i;

    for (i = 0; i < inSz; i++) {
        out[2 * i] = hexChars[in[i] >> 4];
        out[2 * i + 1] = hexChars[in[i] & 0xf];
    }
    return 2 * inSz;
}

static int mtc_hex_eq(const byte* hash, const char* hex)
{
    char buf[2 * MTC_HSZ + 1];

    buf[mtc_hex(hash, MTC_HSZ, buf)] = '\0';
    return XSTRCMP(buf, hex) == 0;
}

/* Tree over d[i] = i, as used by the accumulated test vectors. */
static MtcTestTree* mtc_tree_vectors(void)
{
    MtcTestTree* t;
    word32 i;

    t = (MtcTestTree*)XMALLOC(sizeof(MtcTestTree), NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    if (t == NULL) {
        return NULL;
    }
    XMEMSET(t, 0, sizeof(*t));
    for (i = 0; i < MTC_TREE_MAX_LEAVES; i++) {
        byte d = (byte)i;

        if (mtc_leaf_hash(&d, 1, t->node[0][i]) != 0) {
            XFREE(t, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            return NULL;
        }
    }
    if (mtc_tree_build(t, MTC_TREE_MAX_LEAVES) != 0) {
        XFREE(t, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return NULL;
    }
    return t;
}
#endif /* WOLFSSL_MTC */


/******************************************************************************
 * Subtrees
 ******************************************************************************/

int test_wc_MtcSubtreeValidity(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_MTC
    const word64 one = 1;

    /* Section 4.1 examples. */
    ExpectIntEQ(wc_MtcIsValidSubtree(4, 8), 1);
    ExpectIntEQ(wc_MtcIsValidSubtree(8, 13), 1);
    ExpectIntEQ(wc_MtcIsValidSubtree(0, 13), 1);
    ExpectIntEQ(wc_MtcIsValidSubtree(1, 5), 0);
    ExpectIntEQ(wc_MtcIsValidSubtree(7, 9), 0);
    ExpectIntEQ(wc_MtcIsValidSubtree(5, 5), 1);
    ExpectIntEQ(wc_MtcIsValidSubtree(7, 8), 1);
    ExpectIntEQ(wc_MtcIsValidSubtree(9, 8), 0);
    ExpectIntEQ(wc_MtcIsValidSubtree(0, ~(word64)0), 1);

    /* Appendix C.2.1 - valid. */
    ExpectIntEQ(wc_MtcIsValidSubtree(0, (one << 47) + 1), 1);
    ExpectIntEQ(wc_MtcIsValidSubtree(0, (one << 48) - 1), 1);
    ExpectIntEQ(wc_MtcIsValidSubtree(0, (one << 62) + 1), 1);
    ExpectIntEQ(wc_MtcIsValidSubtree(0, (one << 63) - 1), 1);
    ExpectIntEQ(wc_MtcIsValidSubtree(0, (one << 63) + 1), 1);
    ExpectIntEQ(wc_MtcIsValidSubtree(0, ~(word64)0), 1);
    /* Appendix C.2.1 - not valid. */
    ExpectIntEQ(wc_MtcIsValidSubtree(one << 46, (one << 47) + 1), 0);
    ExpectIntEQ(wc_MtcIsValidSubtree(one << 46, (one << 48) - 1), 0);
    ExpectIntEQ(wc_MtcIsValidSubtree(one << 61, (one << 62) + 1), 0);
    ExpectIntEQ(wc_MtcIsValidSubtree(one << 61, (one << 63) - 1), 0);
    ExpectIntEQ(wc_MtcIsValidSubtree(one << 62, (one << 63) + 1), 0);
    ExpectIntEQ(wc_MtcIsValidSubtree(one << 62, ~(word64)0), 0);
    /* Size of exactly 2^63. */
    ExpectIntEQ(wc_MtcIsValidSubtree(one << 63, ~(word64)0), 1);
    ExpectIntEQ(wc_MtcIsValidSubtree(1, (one << 63) + 1), 0);
#endif
    return EXPECT_RESULT();
}

int test_wc_MtcFindSubtrees(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_MTC
    /* Appendix C.2.4: start, end, left start, left end (right start), right
     * end (always end). */
    static const word64 v[][4] = {
        { 0x0, W64LIT(0x800000000000), 0x0, W64LIT(0x400000000000) },
        { W64LIT(0x500000000000), W64LIT(0xd00000000000),
          W64LIT(0x400000000000), W64LIT(0x800000000000) },
        { W64LIT(0x7fffffffffff), W64LIT(0x800000000001),
          W64LIT(0x7fffffffffff), W64LIT(0x800000000000) },
        { W64LIT(0xfffffffffffe), W64LIT(0xffffffffffff),
          W64LIT(0xfffffffffffe), W64LIT(0xffffffffffff) },
        { W64LIT(0xffffffffffff), W64LIT(0xffffffffffff),
          W64LIT(0xffffffffffff), W64LIT(0xffffffffffff) },
        { 0x0, W64LIT(0x4000000000000000), 0x0, W64LIT(0x2000000000000000) },
        { W64LIT(0x2800000000000000), W64LIT(0x6800000000000000),
          W64LIT(0x2000000000000000), W64LIT(0x4000000000000000) },
        { W64LIT(0x3fffffffffffffff), W64LIT(0x4000000000000001),
          W64LIT(0x3fffffffffffffff), W64LIT(0x4000000000000000) },
        { W64LIT(0x7ffffffffffffffe), W64LIT(0x7fffffffffffffff),
          W64LIT(0x7ffffffffffffffe), W64LIT(0x7fffffffffffffff) },
        { W64LIT(0x7fffffffffffffff), W64LIT(0x7fffffffffffffff),
          W64LIT(0x7fffffffffffffff), W64LIT(0x7fffffffffffffff) },
        { 0x0, W64LIT(0x8000000000000000), 0x0, W64LIT(0x4000000000000000) },
        { W64LIT(0x5000000000000000), W64LIT(0xd000000000000000),
          W64LIT(0x4000000000000000), W64LIT(0x8000000000000000) },
        { W64LIT(0x7fffffffffffffff), W64LIT(0x8000000000000001),
          W64LIT(0x7fffffffffffffff), W64LIT(0x8000000000000000) },
        { W64LIT(0xfffffffffffffffe), W64LIT(0xffffffffffffffff),
          W64LIT(0xfffffffffffffffe), W64LIT(0xffffffffffffffff) },
        { W64LIT(0xffffffffffffffff), W64LIT(0xffffffffffffffff),
          W64LIT(0xffffffffffffffff), W64LIT(0xffffffffffffffff) },
        /* Section 4.5.1: [5, 13) covered by [4, 8) and [8, 13). */
        { 5, 13, 4, 8 },
    };
    word64 ls = 0;
    word64 le = 0;
    word64 rs = 0;
    word64 re = 0;
    size_t i;

    for (i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        ExpectIntEQ(wc_MtcFindSubtrees(v[i][0], v[i][1], &ls, &le, &rs, &re),
            0);
        ExpectTrue(ls == v[i][2]);
        ExpectTrue(le == v[i][3]);
        ExpectTrue(rs == v[i][3]);
        ExpectTrue(re == v[i][1]);
        ExpectIntEQ(wc_MtcIsValidSubtree(ls, le), 1);
        ExpectIntEQ(wc_MtcIsValidSubtree(rs, re), 1);
    }

    ExpectIntEQ(wc_MtcFindSubtrees(2, 1, &ls, &le, &rs, &re),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcFindSubtrees(1, 2, NULL, &le, &rs, &re),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    return EXPECT_RESULT();
}

/* Appendix C.1 accumulated test vectors, plus checking every proof and
 * mutations of it with the library. */
int test_wc_MtcAccumulatedVectors(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_MTC
    MtcTestTree* t = NULL;
    wc_Sha256 acc;
    byte digest[MTC_HSZ];
    byte hash[MTC_HSZ];
    byte root[MTC_HSZ];
    byte leaf[MTC_HSZ];
    byte* proof = NULL;
    char* line = NULL;
    word32 proofSz;
    word32 cnt = 0;
    word32 n;
    word32 start;
    word32 end;
    word32 index;
    word32 i;
    int len;
    int failures = 0;

    ExpectNotNull(t = mtc_tree_vectors());
    ExpectNotNull(proof = (byte*)XMALLOC((MTC_MAX_PROOF_HASHES + 1) * MTC_HSZ,
        NULL, DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(line = (char*)XMALLOC(4096, NULL, DYNAMIC_TYPE_TMP_BUFFER));

    /* C.1.1 Subtree Hashes */
    ExpectIntEQ(wc_InitSha256(&acc), 0);
    for (end = 0; EXPECT_SUCCESS() && (end <= MTC_TREE_MAX_LEAVES); end++) {
        for (start = 0; EXPECT_SUCCESS() && (start <= end); start++) {
            if (!wc_MtcIsValidSubtree(start, end)) {
                continue;
            }
            ExpectIntEQ(mtc_tree_mth(t, start, end, hash), 0);
            len = XSNPRINTF(line, 4096, "[%u, %u) ", start, end);
            len += (int)mtc_hex(hash, MTC_HSZ, line + len);
            line[len++] = '\n';
            ExpectIntEQ(wc_Sha256Update(&acc, (byte*)line, (word32)len), 0);
        }
    }
    ExpectIntEQ(wc_Sha256Final(&acc, digest), 0);
    wc_Sha256Free(&acc);
    ExpectTrue(mtc_hex_eq(digest,
        "b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81"));

    /* C.1.2 Subtree Inclusion Proofs */
    ExpectIntEQ(wc_InitSha256(&acc), 0);
    for (end = 0; EXPECT_SUCCESS() && (end <= MTC_TREE_MAX_LEAVES); end++) {
        for (start = 0; EXPECT_SUCCESS() && (start <= end); start++) {
            if (!wc_MtcIsValidSubtree(start, end)) {
                continue;
            }
            ExpectIntEQ(mtc_tree_mth(t, start, end, hash), 0);
            for (index = start; EXPECT_SUCCESS() && (index < end); index++) {
                cnt = 0;
                ExpectIntEQ(mtc_tree_path(t, start, end, index, proof, &cnt),
                    0);
                proofSz = cnt * MTC_HSZ;
                len = XSNPRINTF(line, 4096, "%u [%u, %u)", index, start, end);
                for (i = 0; i < cnt; i++) {
                    line[len++] = ' ';
                    len += (int)mtc_hex(proof + i * MTC_HSZ, MTC_HSZ,
                        line + len);
                }
                line[len++] = '\n';
                ExpectIntEQ(wc_Sha256Update(&acc, (byte*)line, (word32)len),
                    0);

                /* The proof verifies and mutations of it fail. */
                XMEMCPY(leaf, t->node[0][index], MTC_HSZ);
                if (wc_MtcVerifyInclusionProof(WC_HASH_TYPE_SHA256, start,
                        end, index, leaf, proof, proofSz, hash) != 0) {
                    failures++;
                }
                if ((proofSz > 0) && ((wc_MtcEvalInclusionProof(
                        WC_HASH_TYPE_SHA256, start, end, index, leaf, proof,
                        proofSz - 1, root) == 0) ||
                    (wc_MtcEvalInclusionProof(WC_HASH_TYPE_SHA256, start,
                        end, index, leaf, proof, proofSz - MTC_HSZ,
                        root) == 0))) {
                    failures++;
                }
                XMEMSET(proof + proofSz, 0x5a, MTC_HSZ);
                if ((wc_MtcEvalInclusionProof(WC_HASH_TYPE_SHA256, start,
                        end, index, leaf, proof, proofSz + 1, root) == 0) ||
                    (wc_MtcEvalInclusionProof(WC_HASH_TYPE_SHA256, start,
                        end, index, leaf, proof, proofSz + MTC_HSZ,
                        root) == 0)) {
                    failures++;
                }
                /* Wrong entry hash. */
                leaf[0] ^= 0x01;
                if (wc_MtcVerifyInclusionProof(WC_HASH_TYPE_SHA256, start,
                        end, index, leaf, proof, proofSz, hash) == 0) {
                    failures++;
                }
            }
            /* Index outside of the subtree. */
            if (wc_MtcEvalInclusionProof(WC_HASH_TYPE_SHA256, start, end, end,
                    leaf, proof, 0, root) == 0) {
                failures++;
            }
        }
    }
    ExpectIntEQ(wc_Sha256Final(&acc, digest), 0);
    wc_Sha256Free(&acc);
    ExpectTrue(mtc_hex_eq(digest,
        "ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f"));
    ExpectIntEQ(failures, 0);

    /* C.1.3 Subtree Consistency Proofs */
    ExpectIntEQ(wc_InitSha256(&acc), 0);
    for (n = 0; EXPECT_SUCCESS() && (n <= MTC_TREE_MAX_LEAVES); n++) {
        ExpectIntEQ(mtc_tree_mth(t, 0, n, root), 0);
        for (end = 0; EXPECT_SUCCESS() && (end <= n); end++) {
            for (start = 0; EXPECT_SUCCESS() && (start <= end); start++) {
                if (!wc_MtcIsValidSubtree(start, end)) {
                    continue;
                }
                ExpectIntEQ(mtc_tree_consistency(t, n, start, end, proof,
                    &cnt), 0);
                proofSz = cnt * MTC_HSZ;
                len = XSNPRINTF(line, 4096, "[%u, %u) %u", start, end, n);
                for (i = 0; i < cnt; i++) {
                    line[len++] = ' ';
                    len += (int)mtc_hex(proof + i * MTC_HSZ, MTC_HSZ,
                        line + len);
                }
                line[len++] = '\n';
                ExpectIntEQ(wc_Sha256Update(&acc, (byte*)line, (word32)len),
                    0);

                ExpectIntEQ(mtc_tree_mth(t, start, end, hash), 0);
                if (wc_MtcVerifySubtreeConsistency(WC_HASH_TYPE_SHA256, n,
                        start, end, proof, proofSz, hash, root) != 0) {
                    failures++;
                }
                if ((proofSz > 0) && ((wc_MtcVerifySubtreeConsistency(
                        WC_HASH_TYPE_SHA256, n, start, end, proof,
                        proofSz - 1, hash, root) == 0) ||
                    (wc_MtcVerifySubtreeConsistency(WC_HASH_TYPE_SHA256, n,
                        start, end, proof, proofSz - MTC_HSZ, hash,
                        root) == 0))) {
                    failures++;
                }
                XMEMSET(proof + proofSz, 0xa5, MTC_HSZ);
                if ((wc_MtcVerifySubtreeConsistency(WC_HASH_TYPE_SHA256, n,
                        start, end, proof, proofSz + 1, hash, root) == 0) ||
                    (wc_MtcVerifySubtreeConsistency(WC_HASH_TYPE_SHA256, n,
                        start, end, proof, proofSz + MTC_HSZ, hash,
                        root) == 0)) {
                    failures++;
                }
                hash[MTC_HSZ - 1] ^= 0x80;
                if (wc_MtcVerifySubtreeConsistency(WC_HASH_TYPE_SHA256, n,
                        start, end, proof, proofSz, hash, root) == 0) {
                    failures++;
                }
                hash[MTC_HSZ - 1] ^= 0x80;
                if (start != end) {
                    root[0] ^= 0x01;
                    if (wc_MtcVerifySubtreeConsistency(WC_HASH_TYPE_SHA256,
                            n, start, end, proof, proofSz, hash, root) == 0) {
                        failures++;
                    }
                    root[0] ^= 0x01;
                }
            }
        }
        /* Subtree beyond the tree. */
        if (wc_MtcVerifySubtreeConsistency(WC_HASH_TYPE_SHA256, n, n,
                n + 1, proof, 0, hash, root) == 0) {
            failures++;
        }
    }
    ExpectIntEQ(wc_Sha256Final(&acc, digest), 0);
    wc_Sha256Free(&acc);
    ExpectTrue(mtc_hex_eq(digest,
        "10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74"));
    ExpectIntEQ(failures, 0);

    /* C.1.4 Efficient Covering Subtrees */
    ExpectIntEQ(wc_InitSha256(&acc), 0);
    for (end = 0; EXPECT_SUCCESS() && (end <= MTC_TREE_MAX_LEAVES); end++) {
        for (start = 0; EXPECT_SUCCESS() && (start <= end); start++) {
            word64 ls = 0;
            word64 le = 0;
            word64 rs = 0;
            word64 re = 0;

            ExpectIntEQ(wc_MtcFindSubtrees(start, end, &ls, &le, &rs, &re),
                0);
            len = XSNPRINTF(line, 4096, "[%u, %u) [%u, %u)\n", (word32)ls,
                (word32)le, (word32)rs, (word32)re);
            ExpectIntEQ(wc_Sha256Update(&acc, (byte*)line, (word32)len), 0);
        }
    }
    ExpectIntEQ(wc_Sha256Final(&acc, digest), 0);
    wc_Sha256Free(&acc);
    ExpectTrue(mtc_hex_eq(digest,
        "7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0"));

    /* Bad arguments. */
    ExpectIntEQ(wc_MtcEvalInclusionProof(WC_HASH_TYPE_SHA256, 0, 1, 0, NULL,
        NULL, 0, root), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcEvalInclusionProof(WC_HASH_TYPE_SHA384, 0, 1, 0, leaf,
        NULL, 0, root), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcVerifySubtreeConsistency(WC_HASH_TYPE_SHA256, 1, 0, 1,
        NULL, 0, NULL, root), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    XFREE(line, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(proof, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(t, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#ifdef WOLFSSL_MTC
/* Number of hashes in an inclusion proof - Appendix B.3. */
static word32 mtc_inclusion_len(word64 start, word64 end, word64 index)
{
    word64 fn = index - start;
    word64 sn = end - start - 1;
    word64 x = fn ^ sn;
    word32 l1 = 0;
    word32 l2 = 0;

    while (x != 0) {
        l1++;
        x >>= 1;
    }
    x = (l1 < 64) ? (fn >> l1) : 0;
    while (x != 0) {
        l2 += (word32)(x & 1);
        x >>= 1;
    }
    return l1 + l2;
}
#endif

/* Inclusion proofs in very large subtrees: the proof evaluates with exactly
 * the expected number of hashes and fails with one more or one less. */
int test_wc_MtcLargeInclusionProofs(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_MTC
    static const word64 v[][3] = {
        /* start, end, index */
        { 0, W64LIT(0xffffffffffff), W64LIT(0xfffffffffffe) },
        { 0, W64LIT(0xffffffffffff), 0 },
        { 0, W64LIT(0xffffffffffff), W64LIT(0x7fffffffffff) },
        { W64LIT(0x800000000000), W64LIT(0xc00000000001),
          W64LIT(0xc00000000000) },
        { W64LIT(0x800000000000), W64LIT(0xc00000000001),
          W64LIT(0x812345678901) },
        { 0, W64LIT(0x8000000000000001), W64LIT(0x8000000000000000) },
        { 0, W64LIT(0xffffffffffffffff), W64LIT(0xfffffffffffffffe) },
        { 0, W64LIT(0xffffffffffffffff), W64LIT(0x5555555555555555) },
        { W64LIT(0x8000000000000000), W64LIT(0xffffffffffffffff),
          W64LIT(0xfedcba9876543210) },
    };
    byte proof[66 * MTC_HSZ];
    byte entry[MTC_HSZ];
    byte out[MTC_HSZ];
    size_t i;
    word32 l;

    XMEMSET(entry, 0x11, sizeof(entry));
    for (i = 0; i < sizeof(proof); i++) {
        proof[i] = (byte)i;
    }
    for (i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        l = mtc_inclusion_len(v[i][0], v[i][1], v[i][2]);
        ExpectIntLE(l, 64);
        ExpectIntEQ(wc_MtcEvalInclusionProof(WC_HASH_TYPE_SHA256, v[i][0],
            v[i][1], v[i][2], entry, proof, l * MTC_HSZ, out), 0);
        ExpectIntEQ(wc_MtcVerifyInclusionProof(WC_HASH_TYPE_SHA256, v[i][0],
            v[i][1], v[i][2], entry, proof, l * MTC_HSZ, out), 0);
        ExpectIntNE(wc_MtcEvalInclusionProof(WC_HASH_TYPE_SHA256, v[i][0],
            v[i][1], v[i][2], entry, proof, (l + 1) * MTC_HSZ, out), 0);
        if (l > 0) {
            ExpectIntNE(wc_MtcEvalInclusionProof(WC_HASH_TYPE_SHA256,
                v[i][0], v[i][1], v[i][2], entry, proof, (l - 1) * MTC_HSZ,
                out), 0);
        }
    }
    /* Not a valid subtree. */
    ExpectIntEQ(wc_MtcEvalInclusionProof(WC_HASH_TYPE_SHA256,
        W64LIT(0x400000000000), W64LIT(0x800000000001),
        W64LIT(0x400000000000), entry, proof, MTC_HSZ, out),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
#endif
    return EXPECT_RESULT();
}


/******************************************************************************
 * Trust anchor IDs and CosignedSubtree
 ******************************************************************************/

int test_wc_MtcTrustAnchorIds(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_MTC
    /* 32473.1 - Section 4 of draft-ietf-tls-trust-anchor-ids. */
    static const byte tai[] = { 0x81, 0xfd, 0x59, 0x01 };
    /* 32473.100.0.8 - log 8 of CA 32473.100. */
    static const byte logId8[] = { 0x81, 0xfd, 0x59, 0x64, 0x00, 0x08 };
    /* Name of 32473.1: RDN with id-rdna-trustAnchorID RELATIVE-OID. */
    static const byte name[] = {
        0x30, 0x14, 0x31, 0x12, 0x30, 0x10,
        0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03,
        0x0d, 0x04, 0x81, 0xfd, 0x59, 0x01
    };
    static const byte badTai1[] = { 0x80, 0x01 };      /* not minimal */
    static const byte badTai2[] = { 0x81, 0xfd };       /* truncated */
    static const byte bigTai[] = {                    /* 2^64 - too big */
        0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00
    };
    static const byte maxTai[] = {                    /* 2^64-1 */
        0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
    };
    byte buf[64];
    word32 bufSz;
    char str[64];
    word32 strSz;

    strSz = sizeof(str);
    ExpectIntEQ(wc_MtcTaiToString(tai, sizeof(tai), str, &strSz), 0);
    ExpectIntEQ(strSz, 7);
    ExpectStrEQ(str, "32473.1");
    strSz = 0;
    ExpectIntEQ(wc_MtcTaiToString(tai, sizeof(tai), NULL, &strSz), 0);
    ExpectIntEQ(strSz, 7);
    strSz = 6;
    ExpectIntEQ(wc_MtcTaiToString(tai, sizeof(tai), str, &strSz),
        WC_NO_ERR_TRACE(BUFFER_E));
    strSz = sizeof(str);
    ExpectIntEQ(wc_MtcTaiToString(maxTai, sizeof(maxTai), str, &strSz), 0);
    ExpectStrEQ(str, "18446744073709551615");
    strSz = sizeof(str);
    ExpectIntEQ(wc_MtcTaiToString(badTai1, sizeof(badTai1), str, &strSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_MtcTaiToString(badTai2, sizeof(badTai2), str, &strSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_MtcTaiToString(bigTai, sizeof(bigTai), str, &strSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_MtcTaiToString(tai, 0, str, &strSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));

    bufSz = sizeof(buf);
    ExpectIntEQ(wc_MtcTaiFromString("32473.1", buf, &bufSz), 0);
    ExpectBufEQ(buf, tai, sizeof(tai));
    ExpectIntEQ(bufSz, sizeof(tai));
    bufSz = sizeof(buf);
    ExpectIntEQ(wc_MtcTaiFromString("18446744073709551615", buf, &bufSz), 0);
    ExpectIntEQ(bufSz, sizeof(maxTai));
    ExpectBufEQ(buf, maxTai, sizeof(maxTai));
    bufSz = sizeof(buf);
    ExpectIntEQ(wc_MtcTaiFromString("18446744073709551616", buf, &bufSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_MtcTaiFromString("", buf, &bufSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_MtcTaiFromString("1..2", buf, &bufSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_MtcTaiFromString("1.", buf, &bufSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_MtcTaiFromString("01", buf, &bufSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_MtcTaiFromString("1.a", buf, &bufSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    bufSz = 3;
    ExpectIntEQ(wc_MtcTaiFromString("32473.1", buf, &bufSz),
        WC_NO_ERR_TRACE(BUFFER_E));
    bufSz = sizeof(buf);
    ExpectIntEQ(wc_MtcTaiFromString("0.0", buf, &bufSz), 0);
    ExpectIntEQ(bufSz, 2);

    /* Log ID - Section 5.2 and the example of Section 8.2. */
    bufSz = sizeof(buf);
    ExpectIntEQ(wc_MtcMakeLogId(logId8, 4, 8, buf, &bufSz), 0);
    ExpectIntEQ(bufSz, sizeof(logId8));
    ExpectBufEQ(buf, logId8, sizeof(logId8));
    bufSz = sizeof(buf);
    ExpectIntEQ(wc_MtcMakeLogId(tai, sizeof(tai), 65535, buf, &bufSz), 0);
    ExpectIntEQ(bufSz, sizeof(tai) + 4);
    strSz = sizeof(str);
    ExpectIntEQ(wc_MtcTaiToString(buf, bufSz, str, &strSz), 0);
    ExpectStrEQ(str, "32473.1.0.65535");
    ExpectIntEQ(wc_MtcMakeLogId(tai, sizeof(tai), 0, buf, &bufSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcMakeLogId(tai, sizeof(tai), 65536, buf, &bufSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Distinguished names. */
    bufSz = sizeof(buf);
    ExpectIntEQ(wc_MtcCaIdToName(tai, sizeof(tai), buf, &bufSz), 0);
    ExpectIntEQ(bufSz, sizeof(name));
    ExpectBufEQ(buf, name, sizeof(name));
    bufSz = sizeof(buf);
    ExpectIntEQ(wc_MtcCaIdFromName(name, sizeof(name), buf, &bufSz), 0);
    ExpectIntEQ(bufSz, sizeof(tai));
    ExpectBufEQ(buf, tai, sizeof(tai));
    if (EXPECT_SUCCESS()) {
        byte bad[sizeof(name)];
        size_t i;

        /* Any change to the structure is rejected. */
        for (i = 0; i < sizeof(name) - sizeof(tai); i++) {
            XMEMCPY(bad, name, sizeof(name));
            bad[i] ^= 0x01;
            bufSz = sizeof(buf);
            ExpectIntEQ(wc_MtcCaIdFromName(bad, sizeof(bad), buf, &bufSz),
                WC_NO_ERR_TRACE(ASN_PARSE_E));
        }
        /* Invalid trust anchor ID in the name. */
        XMEMCPY(bad, name, sizeof(name));
        bad[sizeof(name) - 1] = 0x81;
        bufSz = sizeof(buf);
        ExpectIntEQ(wc_MtcCaIdFromName(bad, sizeof(bad), buf, &bufSz),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
        bufSz = sizeof(buf);
        ExpectIntEQ(wc_MtcCaIdFromName(name, sizeof(name) - 1, buf, &bufSz),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
    }
#endif
    return EXPECT_RESULT();
}

int test_wc_MtcCosignedSubtree(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_MTC
    static const byte cosigner[] = { 0x81, 0xfd, 0x59, 0x01 };
    static const byte logId[] = { 0x81, 0xfd, 0x59, 0x01, 0x00, 0x01 };
    static const char cosignerName[] = "oid/1.3.6.1.4.1.32473.1";
    static const char logOrigin[] = "oid/1.3.6.1.4.1.32473.1.0.1";
    byte hash[MTC_HSZ];
    byte exp[128];
    byte out[WC_MTC_MAX_COSIGNED_SUBTREE_SZ];
    word32 outSz;
    word32 i = 0;

    XMEMSET(hash, 0xab, sizeof(hash));
    /* Expected encoding built by hand. */
    XMEMCPY(exp, "subtree/v1\n", 11);
    exp[11] = 0x00;
    i = 12;
    exp[i++] = (byte)XSTRLEN(cosignerName);
    XMEMCPY(exp + i, cosignerName, XSTRLEN(cosignerName));
    i += (word32)XSTRLEN(cosignerName);
    XMEMSET(exp + i, 0, 7);
    exp[i + 7] = 0x2a;                          /* timestamp 42 */
    i += 8;
    exp[i++] = (byte)XSTRLEN(logOrigin);
    XMEMCPY(exp + i, logOrigin, XSTRLEN(logOrigin));
    i += (word32)XSTRLEN(logOrigin);
    XMEMSET(exp + i, 0, 16);
    exp[i + 7] = 0x08;                          /* start 8 */
    exp[i + 15] = 0x0d;                         /* end 13 */
    i += 16;
    XMEMCPY(exp + i, hash, MTC_HSZ);
    i += MTC_HSZ;

    outSz = sizeof(out);
    ExpectIntEQ(wc_MtcEncodeCosignedSubtree(cosigner, sizeof(cosigner), 42,
        logId, sizeof(logId), 8, 13, hash, MTC_HSZ, out, &outSz), 0);
    ExpectIntEQ(outSz, i);
    ExpectBufEQ(out, exp, i);

    outSz = i - 1;
    ExpectIntEQ(wc_MtcEncodeCosignedSubtree(cosigner, sizeof(cosigner), 42,
        logId, sizeof(logId), 8, 13, hash, MTC_HSZ, out, &outSz),
        WC_NO_ERR_TRACE(BUFFER_E));
    outSz = sizeof(out);
    ExpectIntEQ(wc_MtcEncodeCosignedSubtree(NULL, sizeof(cosigner), 42,
        logId, sizeof(logId), 8, 13, hash, MTC_HSZ, out, &outSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcEncodeCosignedSubtree(logId, 1, 42, logId,
        sizeof(logId), 8, 13, hash, MTC_HSZ, out, &outSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
#endif
    return EXPECT_RESULT();
}

#ifdef WOLFSSL_MTC
/* MTCProof for [0, 1) with empty signatures from the cosigner IDs given. */
static word32 mtc_proof_ids(const byte* const* ids, const word32* idSzs,
    int n, byte* out)
{
    word32 l = 0;
    word32 sigsIdx;
    word32 sigsSz;
    int i;

    out[l++] = 0x00;
    out[l++] = 0x00;
    XMEMSET(out + l, 0, 12);
    out[l + 11] = 0x01;
    l += 12;
    out[l++] = 0x00;
    out[l++] = 0x00;
    sigsIdx = l;
    l += 3;
    for (i = 0; i < n; i++) {
        out[l++] = (byte)idSzs[i];
        XMEMCPY(out + l, ids[i], idSzs[i]);
        l += idSzs[i];
        out[l++] = 0x00;
        out[l++] = 0x00;
    }
    sigsSz = l - sigsIdx - 3;
    out[sigsIdx] = (byte)(sigsSz >> 16);
    out[sigsIdx + 1] = (byte)(sigsSz >> 8);
    out[sigsIdx + 2] = (byte)sigsSz;
    return l;
}
#endif

int test_wc_MtcDecodeProof(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_MTC
    byte buf[256];
    wc_MtcProof proof;
    wc_MtcCosignature sig;
    word32 idx;
    word32 i = 0;

    /* extensions: type 1 "ab", type 7 empty */
    buf[i++] = 0x00; buf[i++] = 0x0a;
    buf[i++] = 0x00; buf[i++] = 0x01; buf[i++] = 0x00; buf[i++] = 0x02;
    buf[i++] = 'a'; buf[i++] = 'b';
    buf[i++] = 0x00; buf[i++] = 0x07; buf[i++] = 0x00; buf[i++] = 0x00;
    /* start 8, end 13 */
    XMEMSET(buf + i, 0, 12);
    buf[i + 5] = 8;
    buf[i + 11] = 13;
    i += 12;
    /* inclusion proof: one hash */
    buf[i++] = 0x00; buf[i++] = MTC_HSZ;
    XMEMSET(buf + i, 0x33, MTC_HSZ);
    i += MTC_HSZ;
    /* signatures: id 05 sig "x", id 81 01 sig "" */
    buf[i++] = 0x00; buf[i++] = 0x00; buf[i++] = 10;
    buf[i++] = 1; buf[i++] = 0x05; buf[i++] = 0x00; buf[i++] = 0x01;
    buf[i++] = 'x';
    buf[i++] = 2; buf[i++] = 0x81; buf[i++] = 0x01; buf[i++] = 0x00;
    buf[i++] = 0x00;

    ExpectIntEQ(wc_MtcDecodeProof(buf, i, MTC_HSZ, &proof), 0);
    ExpectIntEQ(proof.extensionsSz, 12);
    ExpectTrue(proof.extensions == buf);
    ExpectTrue(proof.start == 8);
    ExpectTrue(proof.end == 13);
    ExpectIntEQ(proof.inclusionProofSz, MTC_HSZ);
    ExpectIntEQ(proof.numSignatures, 2);
    idx = 0;
    ExpectIntEQ(wc_MtcProofNextCosignature(&proof, &idx, &sig), 0);
    ExpectIntEQ(sig.cosignerIdSz, 1);
    ExpectIntEQ(sig.signatureSz, 1);
    ExpectIntEQ(wc_MtcProofNextCosignature(&proof, &idx, &sig), 0);
    ExpectIntEQ(sig.cosignerIdSz, 2);
    ExpectIntEQ(sig.signatureSz, 0);
    ExpectIntEQ(wc_MtcProofNextCosignature(&proof, &idx, &sig),
        WC_NO_ERR_TRACE(BUFFER_E));

    /* Trailing data. */
    buf[i] = 0;
    ExpectIntEQ(wc_MtcDecodeProof(buf, i + 1, MTC_HSZ, &proof),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    /* Every truncation fails. */
    if (EXPECT_SUCCESS()) {
        word32 j;

        for (j = 0; j < i; j++) {
            ExpectIntEQ(wc_MtcDecodeProof(buf, j, MTC_HSZ, &proof),
                WC_NO_ERR_TRACE(ASN_PARSE_E));
        }
    }
    /* Inclusion proof not a whole number of hashes. */
    ExpectIntEQ(wc_MtcDecodeProof(buf, i, 31, &proof),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    /* Extensions out of order. */
    buf[3] = 0x08;
    ExpectIntEQ(wc_MtcDecodeProof(buf, i, MTC_HSZ, &proof),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    /* Duplicate extensions. */
    buf[3] = 0x07;
    ExpectIntEQ(wc_MtcDecodeProof(buf, i, MTC_HSZ, &proof),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    buf[3] = 0x01;
    ExpectIntEQ(wc_MtcDecodeProof(buf, i, MTC_HSZ, &proof), 0);

    /* Cosigner ID ordering: shorter first, then lexicographic. */
    {
        static const byte id05[] = { 0x05 };
        static const byte id8101[] = { 0x81, 0x01 };
        static const byte id8102[] = { 0x81, 0x02 };
        const byte* ids[2];
        word32 idSzs[2];

        ids[0] = id05; idSzs[0] = 1; ids[1] = id8101; idSzs[1] = 2;
        i = mtc_proof_ids(ids, idSzs, 2, buf);
        ExpectIntEQ(wc_MtcDecodeProof(buf, i, MTC_HSZ, &proof), 0);
        ids[0] = id8101; idSzs[0] = 2; ids[1] = id05; idSzs[1] = 1;
        i = mtc_proof_ids(ids, idSzs, 2, buf);
        ExpectIntEQ(wc_MtcDecodeProof(buf, i, MTC_HSZ, &proof),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
        ids[0] = id8101; idSzs[0] = 2; ids[1] = id8102; idSzs[1] = 2;
        i = mtc_proof_ids(ids, idSzs, 2, buf);
        ExpectIntEQ(wc_MtcDecodeProof(buf, i, MTC_HSZ, &proof), 0);
        ids[0] = id8102; idSzs[0] = 2; ids[1] = id8101; idSzs[1] = 2;
        i = mtc_proof_ids(ids, idSzs, 2, buf);
        ExpectIntEQ(wc_MtcDecodeProof(buf, i, MTC_HSZ, &proof),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
        ids[0] = id8101; idSzs[0] = 2; ids[1] = id8101; idSzs[1] = 2;
        i = mtc_proof_ids(ids, idSzs, 2, buf);
        ExpectIntEQ(wc_MtcDecodeProof(buf, i, MTC_HSZ, &proof),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
        /* Empty cosigner ID. */
        ids[0] = id05; idSzs[0] = 0;
        i = mtc_proof_ids(ids, idSzs, 1, buf);
        ExpectIntEQ(wc_MtcDecodeProof(buf, i, MTC_HSZ, &proof),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
    }
    ExpectIntEQ(wc_MtcDecodeProof(NULL, i, MTC_HSZ, &proof),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    return EXPECT_RESULT();
}


/******************************************************************************
 * Certificates
 ******************************************************************************/

#ifdef MTC_TEST_CERTS

#define MTC_DER_MAX             8192

/* CA 32473.1 and other trust anchor IDs used. */
static const byte mtcCaId[] = { 0x81, 0xfd, 0x59, 0x01 };
static const byte mtcOtherCaId[] = { 0x81, 0xfd, 0x59, 0x03 };
static const byte mtcWitnessId[] = { 0x81, 0xfd, 0x59, 0x02 };
static const byte mtcGreaseId[] = { 0x81, 0xfd, 0x59, 0x63 };
static const char mtcCaName[] = "oid/1.3.6.1.4.1.32473.1";
static const char mtcWitnessName[] = "oid/1.3.6.1.4.1.32473.2";

/* AlgorithmIdentifiers. */
static const byte mtcAlgProof[] = {
    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43
};
static const byte mtcAlgUnsigned[] = {
    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x24
};
static const byte mtcAlgEd25519[] = {
    0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70
};
static const byte mtcAlgEcdsaSha256[] = {
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02
};

/* Write a DER length. */
static word32 mtc_der_len(byte* out, word32 len)
{
    if (len < 0x80) {
        out[0] = (byte)len;
        return 1;
    }
    if (len < 0x100) {
        out[0] = 0x81;
        out[1] = (byte)len;
        return 2;
    }
    out[0] = 0x82;
    out[1] = (byte)(len >> 8);
    out[2] = (byte)len;
    return 3;
}

/* Write a DER element. content may overlap out. */
static word32 mtc_der(byte* out, byte tag, const byte* content, word32 len)
{
    byte hdr[4];
    word32 h;

    hdr[0] = tag;
    h = 1 + mtc_der_len(hdr + 1, len);
    XMEMMOVE(out + h, content, len);
    XMEMCPY(out, hdr, h);
    return h + len;
}

/* Name with a single id-rdna-trustAnchorID attribute. */
static word32 mtc_tai_name(const byte* tai, word32 taiSz, byte* out)
{
    static const byte attr[] = {
        0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03
    };
    byte tmp[64];
    word32 l;

    XMEMCPY(tmp, attr, sizeof(attr));
    l = sizeof(attr);
    l += mtc_der(tmp + l, ASN_RELATIVE_OID, tai, taiSz);
    l = mtc_der(tmp, ASN_SEQUENCE | ASN_CONSTRUCTED, tmp, l);
    l = mtc_der(tmp, ASN_SET | ASN_CONSTRUCTED, tmp, l);
    return mtc_der(out, ASN_SEQUENCE | ASN_CONSTRUCTED, tmp, l);
}

/* Name with a single common name. */
static word32 mtc_cn_name(const char* cn, byte* out)
{
    static const byte attr[] = { 0x06, 0x03, 0x55, 0x04, 0x03 };
    byte tmp[64];
    word32 l;

    XMEMCPY(tmp, attr, sizeof(attr));
    l = sizeof(attr);
    l += mtc_der(tmp + l, ASN_UTF8STRING, (const byte*)cn,
        (word32)XSTRLEN(cn));
    l = mtc_der(tmp, ASN_SEQUENCE | ASN_CONSTRUCTED, tmp, l);
    l = mtc_der(tmp, ASN_SET | ASN_CONSTRUCTED, tmp, l);
    return mtc_der(out, ASN_SEQUENCE | ASN_CONSTRUCTED, tmp, l);
}

/* Validity: 2020-01-01 to 2049-12-31. */
static word32 mtc_validity(byte* out)
{
    byte tmp[40];
    word32 l = 0;

    l += mtc_der(tmp + l, ASN_UTC_TIME, (const byte*)"200101000000Z", 13);
    l += mtc_der(tmp + l, ASN_UTC_TIME, (const byte*)"491231235959Z", 13);
    return mtc_der(out, ASN_SEQUENCE | ASN_CONSTRUCTED, tmp, l);
}

/* Positive INTEGER. */
static word32 mtc_der_uint(word64 v, byte* out)
{
    byte tmp[9];
    word32 l = 0;
    int i;

    for (i = 56; i >= 0; i -= 8) {
        byte b = (byte)(v >> i);

        if ((l == 0) && (b == 0) && (i > 0)) {
            continue;
        }
        if ((l == 0) && ((b & 0x80) != 0)) {
            tmp[l++] = 0x00;
        }
        tmp[l++] = b;
    }
    return mtc_der(out, ASN_INTEGER, tmp, l);
}

/* Fields of a TBSCertificate. */
typedef struct MtcTbsParts {
    byte   version[8];
    word32 versionSz;
    byte   serial[16];
    word32 serialSz;
    byte   sigAlg[16];
    word32 sigAlgSz;
    byte   issuer[64];
    word32 issuerSz;
    byte   validity[40];
    word32 validitySz;
    byte   subject[64];
    word32 subjectSz;
    byte   spki[1400];
    word32 spkiSz;
    byte   exts[160];
    word32 extsSz;
} MtcTbsParts;

static void mtc_parts_set(MtcTbsParts* p, word64 serial, const byte* issuerId,
    word32 issuerIdSz, const byte* spki, word32 spkiSz)
{
    /* SubjectAltName dNSName mtc.example */
    static const byte san[] = {
        0x30, 0x16, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x0f, 0x30, 0x0d,
        0x82, 0x0b, 'm', 't', 'c', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e'
    };
    static const byte ver[] = { 0xa0, 0x03, 0x02, 0x01, 0x02 };
    byte tmp[160];
    word32 l;

    XMEMCPY(p->version, ver, sizeof(ver));
    p->versionSz = sizeof(ver);
    p->serialSz = mtc_der_uint(serial, p->serial);
    XMEMCPY(p->sigAlg, mtcAlgProof, sizeof(mtcAlgProof));
    p->sigAlgSz = sizeof(mtcAlgProof);
    p->issuerSz = mtc_tai_name(issuerId, issuerIdSz, p->issuer);
    p->validitySz = mtc_validity(p->validity);
    p->subjectSz = mtc_cn_name("mtc.example", p->subject);
    XMEMCPY(p->spki, spki, spkiSz);
    p->spkiSz = spkiSz;
    l = mtc_der(tmp, ASN_SEQUENCE | ASN_CONSTRUCTED, san, sizeof(san));
    p->extsSz = mtc_der(p->exts, ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 3,
        tmp, l);
}

static word32 mtc_tbs(const MtcTbsParts* p, byte* out)
{
    byte* tmp = out + 8;
    word32 l = 0;

    XMEMCPY(tmp + l, p->version, p->versionSz);   l += p->versionSz;
    XMEMCPY(tmp + l, p->serial, p->serialSz);     l += p->serialSz;
    XMEMCPY(tmp + l, p->sigAlg, p->sigAlgSz);     l += p->sigAlgSz;
    XMEMCPY(tmp + l, p->issuer, p->issuerSz);     l += p->issuerSz;
    XMEMCPY(tmp + l, p->validity, p->validitySz); l += p->validitySz;
    XMEMCPY(tmp + l, p->subject, p->subjectSz);   l += p->subjectSz;
    XMEMCPY(tmp + l, p->spki, p->spkiSz);         l += p->spkiSz;
    XMEMCPY(tmp + l, p->exts, p->extsSz);         l += p->extsSz;
    return mtc_der(out, ASN_SEQUENCE | ASN_CONSTRUCTED, tmp, l);
}

/* Add an authority key identifier extension naming the issuer by its CA ID,
 * as CAs do (Section 5.5). */
static void mtc_parts_add_akid(MtcTbsParts* p, const byte* id, word32 idSz)
{
    static const byte san[] = {
        0x30, 0x16, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x0f, 0x30, 0x0d,
        0x82, 0x0b, 'm', 't', 'c', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e'
    };
    static const byte akidOid[] = { 0x06, 0x03, 0x55, 0x1d, 0x23 };
    byte akid[48];
    byte tmp[160];
    word32 a;
    word32 l;

    /* AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] } */
    a = mtc_der(akid, ASN_CONTEXT_SPECIFIC | 0, id, idSz);
    a = mtc_der(akid, ASN_SEQUENCE | ASN_CONSTRUCTED, akid, a);
    a = mtc_der(akid, ASN_OCTET_STRING, akid, a);
    XMEMMOVE(akid + sizeof(akidOid), akid, a);
    XMEMCPY(akid, akidOid, sizeof(akidOid));
    a = mtc_der(akid, ASN_SEQUENCE | ASN_CONSTRUCTED, akid,
        a + (word32)sizeof(akidOid));

    XMEMCPY(tmp, san, sizeof(san));
    XMEMCPY(tmp + sizeof(san), akid, a);
    l = mtc_der(tmp, ASN_SEQUENCE | ASN_CONSTRUCTED, tmp,
        (word32)sizeof(san) + a);
    p->extsSz = mtc_der(p->exts, ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 3,
        tmp, l);
}

/* MTCLogEntry of type tbs_cert_entry built from the TBSCertificate fields -
 * Section 5.2.1. */
static int mtc_log_entry(const MtcTbsParts* p, const byte* ext, word32 extSz,
    byte* out, word32* outSz)
{
    word32 l = 0;
    word32 algSz;
    int ret;

    out[l++] = (byte)(extSz >> 8);
    out[l++] = (byte)extSz;
    XMEMCPY(out + l, ext, extSz);                 l += extSz;
    out[l++] = 0x00;
    out[l++] = 0x01;
    XMEMCPY(out + l, p->version, p->versionSz);   l += p->versionSz;
    XMEMCPY(out + l, p->issuer, p->issuerSz);     l += p->issuerSz;
    XMEMCPY(out + l, p->validity, p->validitySz); l += p->validitySz;
    XMEMCPY(out + l, p->subject, p->subjectSz);   l += p->subjectSz;
    /* subjectPublicKeyAlgorithm - SPKI's algorithm (short lengths). */
    {
        word32 hdr = (p->spki[1] < 0x80) ? 2 : (2 + (p->spki[1] & 0x7f));

        algSz = 2 + p->spki[hdr + 1];
        XMEMCPY(out + l, p->spki + hdr, algSz);   l += algSz;
    }
    /* subjectPublicKeyInfoHash */
    out[l++] = ASN_OCTET_STRING;
    out[l++] = MTC_HSZ;
    ret = mtc_sha256(p->spki, p->spkiSz, NULL, 0, NULL, 0, out + l);
    l += MTC_HSZ;
    XMEMCPY(out + l, p->exts, p->extsSz);         l += p->extsSz;
    *outSz = l;
    return ret;
}

/* Signers of the subtree in an MTCProof. */
#define MTC_SIG_CA          0x01
#define MTC_SIG_WITNESS     0x02
#define MTC_SIG_GREASE      0x04
#define MTC_SIG_BAD_CA      0x08    /* Corrupt CA signature. */
#define MTC_SIG_UNORDERED   0x10    /* Witness before CA. */
#define MTC_SIG_MLDSA       0x20    /* Witness is the ML-DSA-44 cosigner. */

/* Changes made after the entry was logged. */
#define MTC_MUT_NONE        0
#define MTC_MUT_SUBJECT     1
#define MTC_MUT_SERIAL      2
#define MTC_MUT_PROOF_SHORT 3
#define MTC_MUT_UNUSED_BITS 4
#define MTC_MUT_TRAILING    5
#define MTC_MUT_SPKI        6
#define MTC_MUT_SIGALG      7
#define MTC_MUT_EXT         8
#define MTC_MUT_OUTER_ALG   9

typedef struct MtcLeafOpts {
    word32      logNumber;
    word32      signLogNumber;  /* Log number signed for - 0 for logNumber */
    word32      index;
    word32      start;
    word32      end;
    int         sigs;
    const byte* ext;            /* MTCLogEntry extensions */
    word32      extSz;
    int         mutate;
    const byte* issuerId;       /* NULL for mtcCaId */
    word32      issuerIdSz;
    int         akid;           /* Add an AKID holding the issuer's CA ID */
} MtcLeafOpts;

typedef struct MtcTestCtx {
    WC_RNG       rng;
    ed25519_key  caKey;
    ed25519_key  witnessKey;
    ed25519_key  leafKey;
    byte         caSpki[64];
    word32       caSpkiSz;
    byte         witnessSpki[64];
    word32       witnessSpkiSz;
    byte         leafSpki[64];
    word32       leafSpkiSz;
    byte         leafKeyDer[128];
    word32       leafKeyDerSz;
#ifdef MTC_TEST_MLDSA
    wc_MlDsaKey  mldsaKey;
    byte*        mldsaSpki;
    word32       mldsaSpkiSz;
#endif
    MtcTestTree* tree;
    int          init;
} MtcTestCtx;

#define MTC_LOG_SIZE        13

static void mtc_ctx_free(MtcTestCtx* c)
{
    if (c->init) {
        wc_ed25519_free(&c->caKey);
        wc_ed25519_free(&c->witnessKey);
        wc_ed25519_free(&c->leafKey);
    #ifdef MTC_TEST_MLDSA
        wc_MlDsaKey_Free(&c->mldsaKey);
        XFREE(c->mldsaSpki, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    #endif
        wc_FreeRng(&c->rng);
    }
    XFREE(c->tree, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    c->tree = NULL;
    c->init = 0;
}

static int mtc_ctx_init(MtcTestCtx* c)
{
    int ret;
    int sz;

    XMEMSET(c, 0, sizeof(*c));
    ret = wc_InitRng(&c->rng);
    if (ret != 0) {
        return ret;
    }
    c->init = 1;
    ret = wc_ed25519_init(&c->caKey);
    if (ret == 0) {
        ret = wc_ed25519_init(&c->witnessKey);
    }
    if (ret == 0) {
        ret = wc_ed25519_init(&c->leafKey);
    }
#ifdef MTC_TEST_MLDSA
    if (ret == 0) {
        ret = wc_MlDsaKey_Init(&c->mldsaKey, NULL, INVALID_DEVID);
    }
#endif
    if (ret == 0) {
        ret = wc_ed25519_make_key(&c->rng, ED25519_KEY_SIZE, &c->caKey);
    }
    if (ret == 0) {
        ret = wc_ed25519_make_key(&c->rng, ED25519_KEY_SIZE, &c->witnessKey);
    }
    if (ret == 0) {
        ret = wc_ed25519_make_key(&c->rng, ED25519_KEY_SIZE, &c->leafKey);
    }
    if (ret == 0) {
        sz = wc_Ed25519PublicKeyToDer(&c->caKey, c->caSpki,
            sizeof(c->caSpki), 1);
        ret = (sz > 0) ? 0 : -1;
        c->caSpkiSz = (word32)sz;
    }
    if (ret == 0) {
        sz = wc_Ed25519PublicKeyToDer(&c->witnessKey, c->witnessSpki,
            sizeof(c->witnessSpki), 1);
        ret = (sz > 0) ? 0 : -1;
        c->witnessSpkiSz = (word32)sz;
    }
    if (ret == 0) {
        sz = wc_Ed25519PublicKeyToDer(&c->leafKey, c->leafSpki,
            sizeof(c->leafSpki), 1);
        ret = (sz > 0) ? 0 : -1;
        c->leafSpkiSz = (word32)sz;
    }
    if (ret == 0) {
        sz = wc_Ed25519KeyToDer(&c->leafKey, c->leafKeyDer,
            sizeof(c->leafKeyDer));
        ret = (sz > 0) ? 0 : -1;
        c->leafKeyDerSz = (word32)sz;
    }
#ifdef MTC_TEST_MLDSA
    if (ret == 0) {
        ret = wc_MlDsaKey_SetParams(&c->mldsaKey, WC_ML_DSA_44);
    }
    if (ret == 0) {
        ret = wc_MlDsaKey_MakeKey(&c->mldsaKey, &c->rng);
    }
    if (ret == 0) {
        c->mldsaSpki = (byte*)XMALLOC(2048, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        ret = (c->mldsaSpki != NULL) ? 0 : MEMORY_E;
    }
    if (ret == 0) {
        sz = wc_MlDsaKey_PublicKeyToDer(&c->mldsaKey, c->mldsaSpki, 2048, 1);
        ret = (sz > 0) ? 0 : -1;
        c->mldsaSpkiSz = (word32)sz;
    }
#endif
    if (ret == 0) {
        c->tree = (MtcTestTree*)XMALLOC(sizeof(MtcTestTree), NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
        ret = (c->tree != NULL) ? 0 : MEMORY_E;
    }
    if (ret != 0) {
        mtc_ctx_free(c);
    }
    return ret;
}

/* CosignedSubtree built by hand - Section 5.3.1. */
static word32 mtc_cosigned(const char* cosignerName, word32 logNumber,
    word64 timestamp, word64 start, word64 end, const byte* hash, byte* out)
{
    char origin[48];
    word32 l = 0;
    word32 sl;
    int i;

    (void)XSNPRINTF(origin, sizeof(origin), "oid/1.3.6.1.4.1.32473.1.0.%u",
        logNumber);
    XMEMCPY(out, "subtree/v1\n", 11);
    out[11] = 0x00;
    l = 12;
    sl = (word32)XSTRLEN(cosignerName);
    out[l++] = (byte)sl;
    XMEMCPY(out + l, cosignerName, sl);
    l += sl;
    for (i = 56; i >= 0; i -= 8) {
        out[l++] = (byte)(timestamp >> i);
    }
    sl = (word32)XSTRLEN(origin);
    out[l++] = (byte)sl;
    XMEMCPY(out + l, origin, sl);
    l += sl;
    for (i = 56; i >= 0; i -= 8) {
        out[l++] = (byte)(start >> i);
    }
    for (i = 56; i >= 0; i -= 8) {
        out[l++] = (byte)(end >> i);
    }
    XMEMCPY(out + l, hash, MTC_HSZ);
    return l + MTC_HSZ;
}

static int mtc_sign(MtcTestCtx* c, int which, const byte* msg, word32 msgSz,
    byte* sig, word32* sigSz)
{
#ifdef MTC_TEST_MLDSA
    if (which == MTC_SIG_MLDSA) {
        return wc_MlDsaKey_SignCtx(&c->mldsaKey, NULL, 0, sig, sigSz, msg,
            msgSz, &c->rng);
    }
#endif
    return wc_ed25519_sign_msg(msg, msgSz, sig, sigSz,
        (which == MTC_SIG_CA) ? &c->caKey : &c->witnessKey);
}

/* Append a Cosignature. */
static word32 mtc_put_cosig(byte* out, const byte* id, word32 idSz,
    const byte* sig, word32 sigSz)
{
    word32 l = 0;

    out[l++] = (byte)idSz;
    XMEMCPY(out + l, id, idSz);
    l += idSz;
    out[l++] = (byte)(sigSz >> 8);
    out[l++] = (byte)sigSz;
    XMEMCPY(out + l, sig, sigSz);
    return l + sigSz;
}

/* Issue a Merkle Tree Certificate in a log of MTC_LOG_SIZE entries.
 * Optionally returns the subtree hash. */
static int mtc_make_leaf(MtcTestCtx* c, const MtcLeafOpts* o, byte* cert,
    word32* certSz, byte* subtreeHashOut)
{
    MtcTbsParts* p = NULL;
    byte* entry = NULL;
    byte* tmp = NULL;
    byte* sigs = NULL;
    byte msg[WC_MTC_MAX_COSIGNED_SUBTREE_SZ];
    byte path[MTC_MAX_PROOF_HASHES * MTC_HSZ];
    byte subtreeHash[MTC_HSZ];
    byte caSig[ED25519_SIG_SIZE];
    word32 caSigSz = sizeof(caSig);
    byte* wSig = NULL;
    word32 wSigSz = 4096;
    word32 entrySz = 0;
    word32 pathCnt = 0;
    word32 sigsSz = 0;
    word32 msgSz;
    word32 l;
    word32 i;
    word32 signLog = (o->signLogNumber != 0) ? o->signLogNumber :
        o->logNumber;
    word64 serial = ((word64)o->logNumber << 48) | o->index;
    int witness = (o->sigs & MTC_SIG_MLDSA) ? MTC_SIG_MLDSA : MTC_SIG_WITNESS;
    int ret = 0;

    p = (MtcTbsParts*)XMALLOC(sizeof(*p), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    entry = (byte*)XMALLOC(MTC_DER_MAX, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    tmp = (byte*)XMALLOC(MTC_DER_MAX, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    sigs = (byte*)XMALLOC(MTC_DER_MAX, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wSig = (byte*)XMALLOC(wSigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if ((p == NULL) || (entry == NULL) || (tmp == NULL) || (sigs == NULL) ||
            (wSig == NULL)) {
        ret = MEMORY_E;
    }

    /* Log the entry. */
    if (ret == 0) {
        mtc_parts_set(p, serial,
            (o->issuerId != NULL) ? o->issuerId : mtcCaId,
            (o->issuerId != NULL) ? o->issuerIdSz : (word32)sizeof(mtcCaId),
            c->leafSpki, c->leafSpkiSz);
        if (o->akid) {
            mtc_parts_add_akid(p,
                (o->issuerId != NULL) ? o->issuerId : mtcCaId,
                (o->issuerId != NULL) ? o->issuerIdSz :
                    (word32)sizeof(mtcCaId));
        }
        ret = mtc_log_entry(p, o->ext, o->extSz, entry, &entrySz);
    }
    for (i = 0; (ret == 0) && (i < MTC_LOG_SIZE); i++) {
        if (i == o->index) {
            ret = mtc_leaf_hash(entry, entrySz, c->tree->node[0][i]);
        }
        else {
            /* Other entries: null_entry with a distinguishing extension. */
            byte other[10] = { 0x00, 0x06, 0xf0, 0x00, 0x00, 0x02, 0x00, 0x00,
                               0x00, 0x00 };

            other[7] = (byte)i;
            ret = mtc_leaf_hash(other, sizeof(other), c->tree->node[0][i]);
        }
    }
    if (ret == 0) {
        ret = mtc_tree_build(c->tree, MTC_LOG_SIZE);
    }
    if (ret == 0) {
        ret = mtc_tree_mth(c->tree, o->start, o->end, subtreeHash);
    }
    if (ret == 0) {
        ret = mtc_tree_path(c->tree, o->start, o->end, o->index, path,
            &pathCnt);
    }
    if ((ret == 0) && (subtreeHashOut != NULL)) {
        XMEMCPY(subtreeHashOut, subtreeHash, MTC_HSZ);
    }

    /* Cosign the subtree. */
    if ((ret == 0) && (o->sigs & (MTC_SIG_CA | MTC_SIG_BAD_CA))) {
        msgSz = mtc_cosigned(mtcCaName, signLog, 0, o->start, o->end,
            subtreeHash, msg);
        ret = mtc_sign(c, MTC_SIG_CA, msg, msgSz, caSig, &caSigSz);
        if (o->sigs & MTC_SIG_BAD_CA) {
            caSig[0] ^= 0x01;
        }
    }
    if ((ret == 0) && (o->sigs & (MTC_SIG_WITNESS | MTC_SIG_MLDSA))) {
        msgSz = mtc_cosigned(mtcWitnessName, signLog, 0, o->start, o->end,
            subtreeHash, msg);
        ret = mtc_sign(c, witness, msg, msgSz, wSig, &wSigSz);
    }
    if ((ret == 0) && (o->sigs & MTC_SIG_UNORDERED)) {
        sigsSz += mtc_put_cosig(sigs + sigsSz, mtcWitnessId,
            sizeof(mtcWitnessId), wSig, wSigSz);
        sigsSz += mtc_put_cosig(sigs + sigsSz, mtcCaId, sizeof(mtcCaId), caSig,
            caSigSz);
    }
    else if (ret == 0) {
        if (o->sigs & (MTC_SIG_CA | MTC_SIG_BAD_CA)) {
            sigsSz += mtc_put_cosig(sigs + sigsSz, mtcCaId, sizeof(mtcCaId),
                caSig, caSigSz);
        }
        if (o->sigs & (MTC_SIG_WITNESS | MTC_SIG_MLDSA)) {
            sigsSz += mtc_put_cosig(sigs + sigsSz, mtcWitnessId,
                sizeof(mtcWitnessId), wSig, wSigSz);
        }
        if (o->sigs & MTC_SIG_GREASE) {
            sigsSz += mtc_put_cosig(sigs + sigsSz, mtcGreaseId,
                sizeof(mtcGreaseId), (const byte*)"grease", 6);
        }
    }

    /* Changes after logging. */
    if (ret == 0) {
        switch (o->mutate) {
            case MTC_MUT_SUBJECT:
                p->subjectSz = mtc_cn_name("mtc.exampld", p->subject);
                break;
            case MTC_MUT_SERIAL:
                p->serialSz = mtc_der_uint(serial + 1, p->serial);
                break;
            case MTC_MUT_SPKI:
                XMEMCPY(p->spki, c->witnessSpki, c->witnessSpkiSz);
                break;
            case MTC_MUT_SIGALG:
            {
                /* id-alg-mtcProof with NULL parameters. */
                static const byte algNull[] = {
                    0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05,
                    0x07, 0x06, 0x43, 0x05, 0x00
                };
                XMEMCPY(p->sigAlg, algNull, sizeof(algNull));
                p->sigAlgSz = sizeof(algNull);
                break;
            }
            case MTC_MUT_PROOF_SHORT:
                if (pathCnt > 0) {
                    pathCnt--;
                }
                break;
            default:
                break;
        }
    }

    /* MTCProof */
    if (ret == 0) {
        const byte* ext = o->ext;
        word32 extSz = o->extSz;

        if (o->mutate == MTC_MUT_EXT) {
            extSz = 0;
        }
        l = 0;
        tmp[l++] = (o->mutate == MTC_MUT_UNUSED_BITS) ? 0x01 : 0x00;
        tmp[l++] = (byte)(extSz >> 8);
        tmp[l++] = (byte)extSz;
        XMEMCPY(tmp + l, ext, extSz);
        l += extSz;
        for (i = 0; i < 6; i++) {
            tmp[l++] = (byte)((word64)o->start >> (40 - 8 * i));
        }
        for (i = 0; i < 6; i++) {
            tmp[l++] = (byte)((word64)o->end >> (40 - 8 * i));
        }
        tmp[l++] = (byte)((pathCnt * MTC_HSZ) >> 8);
        tmp[l++] = (byte)(pathCnt * MTC_HSZ);
        XMEMCPY(tmp + l, path, pathCnt * MTC_HSZ);
        l += pathCnt * MTC_HSZ;
        tmp[l++] = (byte)(sigsSz >> 16);
        tmp[l++] = (byte)(sigsSz >> 8);
        tmp[l++] = (byte)sigsSz;
        XMEMCPY(tmp + l, sigs, sigsSz);
        l += sigsSz;
        if (o->mutate == MTC_MUT_TRAILING) {
            tmp[l++] = 0x00;
        }
        if (o->mutate == MTC_MUT_UNUSED_BITS) {
            /* Last byte must have its unused bit clear. */
            tmp[l++] = 0x00;
        }

        /* Certificate */
        i = mtc_tbs(p, cert);
        if (o->mutate == MTC_MUT_OUTER_ALG) {
            XMEMCPY(cert + i, mtcAlgUnsigned, sizeof(mtcAlgUnsigned));
            i += sizeof(mtcAlgUnsigned);
        }
        else {
            XMEMCPY(cert + i, p->sigAlg, p->sigAlgSz);
            i += p->sigAlgSz;
        }
        i += mtc_der(cert + i, ASN_BIT_STRING, tmp, l);
        *certSz = mtc_der(cert, ASN_SEQUENCE | ASN_CONSTRUCTED, cert, i);
    }

    XFREE(wSig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(sigs, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(entry, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(p, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}

/* Default options: entry 10 of log 1 in the subtree [8, 13) signed by the CA.
 */
static void mtc_opts(MtcLeafOpts* o, int sigs)
{
    XMEMSET(o, 0, sizeof(*o));
    o->logNumber = 1;
    o->index = 10;
    o->start = 8;
    o->end = 13;
    o->sigs = sigs;
}

/* Options of a Merkle Tree CA certificate. */
#define MTC_CA_NONCRIT      0x01
#define MTC_CA_LOW_MIN      0x02
#define MTC_CA_BAD_SIGALG   0x04
#define MTC_CA_NO_KEYCERT   0x08
#define MTC_CA_CN_SUBJECT   0x10
#define MTC_CA_NO_EXT       0x20
#define MTC_CA_WITNESS_KEY  0x40
#define MTC_CA_SKID         0x80    /* SKID holding the CA ID */

/* An unsigned (RFC 9925 style) CA certificate for a Merkle Tree CA - Section
 * 5.5. */
static int mtc_make_ca(MtcTestCtx* c, const byte* caId, word32 caIdSz,
    int flags, byte* out, word32* outSz)
{
    const byte* spki = (flags & MTC_CA_WITNESS_KEY) ? c->witnessSpki :
        c->caSpki;
    word32 spkiSz = (flags & MTC_CA_WITNESS_KEY) ? c->witnessSpkiSz :
        c->caSpkiSz;
    static const byte bc[] = {
        0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04,
        0x05, 0x30, 0x03, 0x01, 0x01, 0xff
    };
    static const byte ku[] = {
        0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04,
        0x04, 0x03, 0x02, 0x01, 0x06
    };
    static const byte kuNoCertSign[] = {
        0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04,
        0x04, 0x03, 0x02, 0x07, 0x80
    };
    static const byte mtcExtOid[] = {
        0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x26
    };
    static const byte crit[] = { 0x01, 0x01, 0xff };
    static const byte ver[] = { 0xa0, 0x03, 0x02, 0x01, 0x02 };
    byte val[64];
    byte ext[96];
    byte exts[160];
    byte name[64];
    byte* tbs = out + 16;
    word32 nameSz;
    word32 l;
    word32 e;
    word32 t = 0;

    /* MTCCertificationAuthority */
    l = 0;
    if (flags & MTC_CA_BAD_SIGALG) {
        XMEMCPY(val, mtcAlgEcdsaSha256, sizeof(mtcAlgEcdsaSha256));
        l += sizeof(mtcAlgEcdsaSha256);
    }
    else {
        XMEMCPY(val, mtcAlgEd25519, sizeof(mtcAlgEd25519));
        l += sizeof(mtcAlgEd25519);
    }
    l += mtc_der_uint((flags & MTC_CA_LOW_MIN) ? 1 : WC_MTC_MIN_SERIAL,
        val + l);
    l += mtc_der_uint(WC_MTC_MAX_SERIAL, val + l);
    l = mtc_der(val, ASN_SEQUENCE | ASN_CONSTRUCTED, val, l);
    /* Extension */
    e = 0;
    XMEMCPY(ext, mtcExtOid, sizeof(mtcExtOid));
    e += sizeof(mtcExtOid);
    if (!(flags & MTC_CA_NONCRIT)) {
        XMEMCPY(ext + e, crit, sizeof(crit));
        e += sizeof(crit);
    }
    e += mtc_der(ext + e, ASN_OCTET_STRING, val, l);
    e = mtc_der(ext, ASN_SEQUENCE | ASN_CONSTRUCTED, ext, e);
    /* Extensions */
    l = 0;
    XMEMCPY(exts + l, bc, sizeof(bc));
    l += sizeof(bc);
    if (flags & MTC_CA_NO_KEYCERT) {
        XMEMCPY(exts + l, kuNoCertSign, sizeof(kuNoCertSign));
        l += sizeof(kuNoCertSign);
    }
    else {
        XMEMCPY(exts + l, ku, sizeof(ku));
        l += sizeof(ku);
    }
    if (!(flags & MTC_CA_NO_EXT)) {
        XMEMCPY(exts + l, ext, e);
        l += e;
    }
    if (flags & MTC_CA_SKID) {
        /* SubjectKeyIdentifier: the CA ID (Section 5.5) */
        static const byte skidOid[] = { 0x06, 0x03, 0x55, 0x1d, 0x0e };
        byte skid[48];
        word32 k;

        k = mtc_der(skid, ASN_OCTET_STRING, caId, caIdSz);
        k = mtc_der(skid, ASN_OCTET_STRING, skid, k);
        XMEMMOVE(skid + sizeof(skidOid), skid, k);
        XMEMCPY(skid, skidOid, sizeof(skidOid));
        k = mtc_der(skid, ASN_SEQUENCE | ASN_CONSTRUCTED, skid,
            k + (word32)sizeof(skidOid));
        XMEMCPY(exts + l, skid, k);
        l += k;
    }
    l = mtc_der(exts, ASN_SEQUENCE | ASN_CONSTRUCTED, exts, l);
    l = mtc_der(exts, ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 3, exts, l);

    if (flags & MTC_CA_CN_SUBJECT) {
        nameSz = mtc_cn_name("MTC CA", name);
    }
    else {
        nameSz = mtc_tai_name(caId, caIdSz, name);
    }

    XMEMCPY(tbs + t, ver, sizeof(ver));                 t += sizeof(ver);
    t += mtc_der_uint(1, tbs + t);
    XMEMCPY(tbs + t, mtcAlgUnsigned, sizeof(mtcAlgUnsigned));
    t += sizeof(mtcAlgUnsigned);
    XMEMCPY(tbs + t, name, nameSz);                     t += nameSz;
    t += mtc_validity(tbs + t);
    XMEMCPY(tbs + t, name, nameSz);                     t += nameSz;
    XMEMCPY(tbs + t, spki, spkiSz);                     t += spkiSz;
    XMEMCPY(tbs + t, exts, l);                          t += l;
    t = mtc_der(out, ASN_SEQUENCE | ASN_CONSTRUCTED, tbs, t);
    XMEMCPY(out + t, mtcAlgUnsigned, sizeof(mtcAlgUnsigned));
    t += sizeof(mtcAlgUnsigned);
    out[t++] = ASN_BIT_STRING;
    out[t++] = 0x01;
    out[t++] = 0x00;
    *outSz = mtc_der(out, ASN_SEQUENCE | ASN_CONSTRUCTED, out, t);
    return 0;
}

/* A certificate directly signed by the CA's key with Ed25519. */
static int mtc_make_direct(MtcTestCtx* c, byte* out, word32* outSz)
{
    MtcTbsParts p;
    byte sig[ED25519_SIG_SIZE + 1];
    word32 sigSz = ED25519_SIG_SIZE;
    word32 l;
    int ret;

    mtc_parts_set(&p, ((word64)1 << 48) | 10, mtcCaId, sizeof(mtcCaId),
        c->leafSpki, c->leafSpkiSz);
    XMEMCPY(p.sigAlg, mtcAlgEd25519, sizeof(mtcAlgEd25519));
    p.sigAlgSz = sizeof(mtcAlgEd25519);
    l = mtc_tbs(&p, out);
    ret = wc_ed25519_sign_msg(out, l, sig + 1, &sigSz, &c->caKey);
    if (ret == 0) {
        sig[0] = 0x00;
        XMEMCPY(out + l, mtcAlgEd25519, sizeof(mtcAlgEd25519));
        l += sizeof(mtcAlgEd25519);
        l += mtc_der(out + l, ASN_BIT_STRING, sig, sigSz + 1);
        *outSz = mtc_der(out, ASN_SEQUENCE | ASN_CONSTRUCTED, out, l);
    }
    return ret;
}

/* Issue with options and verify with the wolfCrypt API. */
static int mtc_verify_opts(MtcTestCtx* c, wc_MtcCa* ca, const MtcLeafOpts* o,
    byte* cert)
{
    word32 certSz = 0;
    int ret;

    ret = mtc_make_leaf(c, o, cert, &certSz, NULL);
    if (ret == 0) {
        ret = wc_MtcCa_VerifyCert(ca, cert, certSz);
    }
    return ret;
}

static int mtc_verify_sigs(MtcTestCtx* c, wc_MtcCa* ca, int sigs, byte* cert)
{
    MtcLeafOpts o;

    mtc_opts(&o, sigs);
    return mtc_verify_opts(c, ca, &o, cert);
}

static int mtc_verify_mut(MtcTestCtx* c, wc_MtcCa* ca, int mutate, byte* cert)
{
    MtcLeafOpts o;

    mtc_opts(&o, MTC_SIG_CA);
    o.mutate = mutate;
    return mtc_verify_opts(c, ca, &o, cert);
}
#endif /* MTC_TEST_CERTS */

int test_wc_MtcCa_Config(void)
{
    EXPECT_DECLS;
#ifdef MTC_TEST_CERTS
    MtcTestCtx c;
    wc_MtcCa ca;
    byte hash[MTC_HSZ];
    byte badSpki[64];

    XMEMSET(&ca, 0, sizeof(ca));
    XMEMSET(hash, 0, sizeof(hash));
    ExpectIntEQ(mtc_ctx_init(&c), 0);

    ExpectIntEQ(wc_MtcCa_Init(NULL, mtcCaId, sizeof(mtcCaId),
        WC_HASH_TYPE_SHA256, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcCa_Init(&ca, mtcCaId, sizeof(mtcCaId),
        WC_HASH_TYPE_SHA384, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcCa_Init(&ca, (const byte*)"\x80\x01", 2,
        WC_HASH_TYPE_SHA256, NULL), WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_MtcCa_Init(&ca, mtcCaId, sizeof(mtcCaId),
        WC_HASH_TYPE_SHA256, NULL), 0);
    ExpectTrue(ca.minSerial == WC_MTC_MIN_SERIAL);
    ExpectTrue(ca.maxSerial == WC_MTC_MAX_SERIAL);
    ExpectIntEQ(ca.requireCaCosigner, 1);

    /* Cosigners. */
    ExpectIntEQ(wc_MtcCa_AddCosigner(&ca, mtcCaId, sizeof(mtcCaId), c.caSpki,
        c.caSpkiSz, CTC_ED25519), 0);
    ExpectIntEQ(wc_MtcCa_AddCosigner(&ca, mtcCaId, sizeof(mtcCaId),
        c.witnessSpki, c.witnessSpkiSz, CTC_ED25519),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(wc_MtcCa_AddCosigner(&ca, mtcWitnessId, sizeof(mtcWitnessId),
        c.witnessSpki, c.witnessSpkiSz, CTC_SHA256wECDSA),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    XMEMCPY(badSpki, c.witnessSpki, c.witnessSpkiSz);
    ExpectIntNE(wc_MtcCa_AddCosigner(&ca, mtcWitnessId, sizeof(mtcWitnessId),
        badSpki, c.witnessSpkiSz - 1, CTC_ED25519), 0);
    ExpectIntEQ(wc_MtcCa_AddCosigner(&ca, (const byte*)"\x81", 1,
        c.witnessSpki, c.witnessSpkiSz, CTC_ED25519),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcCa_AddCosigner(&ca, mtcWitnessId, sizeof(mtcWitnessId),
        c.witnessSpki, c.witnessSpkiSz, CTC_ED25519), 0);
    ExpectIntEQ(ca.cosignersCnt, 2);

    /* Policy. */
    ExpectIntEQ(wc_MtcCa_SetPolicy(&ca, 0, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcCa_SetPolicy(&ca, 1, WOLFSSL_MTC_MAX_COSIGNERS + 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcCa_SetPolicy(&ca, 0, 1), 0);
    ExpectIntEQ(wc_MtcCa_SetPolicy(&ca, 1, 0), 0);

    /* Serial bounds and revoked ranges. */
    ExpectIntEQ(wc_MtcCa_SetSerialBounds(&ca, 10, 9),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcCa_SetSerialBounds(&ca, WC_MTC_MIN_SERIAL,
        WC_MTC_MAX_SERIAL), 0);
    ExpectIntEQ(wc_MtcCa_AddRevokedRange(&ca, 5, 4),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcCa_AddRevokedRange(&ca, 4, 4), 0);

    /* Trusted subtrees. */
    ExpectIntEQ(wc_MtcCa_AddTrustedSubtree(&ca, 1, 1, 5, hash, MTC_HSZ),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcCa_AddTrustedSubtree(&ca, 0, 0, 4, hash, MTC_HSZ),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcCa_AddTrustedSubtree(&ca, 1, 0, 4, hash, MTC_HSZ - 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcCa_AddTrustedSubtree(&ca, 1, 0,
        WC_MTC_INDEX_MASK + 1, hash, MTC_HSZ), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcCa_AddTrustedSubtree(&ca, 1, 4, 4, hash, MTC_HSZ), 0);
    ExpectIntEQ(ca.subtreesCnt, 0);
    ExpectIntEQ(wc_MtcCa_AddTrustedSubtree(&ca, 1, 0, 4, hash, MTC_HSZ), 0);
    ExpectIntEQ(wc_MtcCa_AddTrustedSubtree(&ca, 1, 0, 4, hash, MTC_HSZ), 0);
    ExpectIntEQ(ca.subtreesCnt, 1);
    hash[0] = 1;
    ExpectIntEQ(wc_MtcCa_AddTrustedSubtree(&ca, 1, 0, 4, hash, MTC_HSZ),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(wc_MtcCa_AddTrustedSubtree(&ca, 2, 0, 4, hash, MTC_HSZ), 0);
    ExpectIntEQ(ca.subtreesCnt, 2);
    ExpectIntEQ(wc_MtcCa_ClearTrustedSubtrees(&ca), 0);
    ExpectIntEQ(ca.subtreesCnt, 0);

    wc_MtcCa_Free(&ca);
    wc_MtcCa_Free(NULL);
    mtc_ctx_free(&c);
#endif
    return EXPECT_RESULT();
}

/* CA ID from the subject of a Merkle Tree CA certificate. */
int test_wc_MtcCaIdFromCert(void)
{
    EXPECT_DECLS;
#ifdef MTC_TEST_CERTS
    MtcTestCtx c;
    byte* der = NULL;
    word32 derSz = 0;
    byte id[WC_MTC_MAX_TAI_SZ];
    word32 idSz = sizeof(id);

    ExpectIntEQ(mtc_ctx_init(&c), 0);
    ExpectNotNull(der = (byte*)XMALLOC(MTC_DER_MAX, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId), 0, der, &derSz), 0);

    ExpectIntEQ(wc_MtcCaIdFromCert(NULL, derSz, id, &idSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcCaIdFromCert(der, derSz, NULL, &idSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcCaIdFromCert(der, derSz, id, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MtcCaIdFromCert(der, 0, id, &idSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_MtcCaIdFromCert(der, derSz - 1, id, &idSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    idSz = sizeof(mtcCaId) - 1;
    ExpectIntEQ(wc_MtcCaIdFromCert(der, derSz, id, &idSz),
        WC_NO_ERR_TRACE(BUFFER_E));
    idSz = sizeof(id);
    ExpectIntEQ(wc_MtcCaIdFromCert(der, derSz, id, &idSz), 0);
    ExpectIntEQ(idSz, sizeof(mtcCaId));
    ExpectBufEQ(id, mtcCaId, sizeof(mtcCaId));

    /* The subject must be a trust anchor ID name. */
    ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId), MTC_CA_CN_SUBJECT,
        der, &derSz), 0);
    idSz = sizeof(id);
    ExpectIntEQ(wc_MtcCaIdFromCert(der, derSz, id, &idSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));

    /* Issued certificates have a CN subject. */
    {
        MtcLeafOpts o;

        mtc_opts(&o, MTC_SIG_CA);
        ExpectIntEQ(mtc_make_leaf(&c, &o, der, &derSz, NULL), 0);
        idSz = sizeof(id);
        ExpectIntEQ(wc_MtcCaIdFromCert(der, derSz, id, &idSz),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
    }

    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    mtc_ctx_free(&c);
#endif
    return EXPECT_RESULT();
}

int test_wc_MtcCa_VerifyCert(void)
{
    EXPECT_DECLS;
#ifdef MTC_TEST_CERTS
    MtcTestCtx c;
    wc_MtcCa ca;
    MtcLeafOpts o;
    byte* cert = NULL;
    word32 certSz = 0;
    byte subtreeHash[MTC_HSZ];
    byte msg[WC_MTC_MAX_COSIGNED_SUBTREE_SZ];
    byte root[MTC_HSZ];
    byte sig[ED25519_SIG_SIZE];
    word32 sigSz = sizeof(sig);
    word32 msgSz;
    /* MTCLogEntry extensions: type 1 "ab" and type 0xf000 empty. */
    static const byte ext[] = {
        0x00, 0x01, 0x00, 0x02, 'a', 'b', 0xf0, 0x00, 0x00, 0x00
    };
    static const byte extUnsorted[] = {
        0xf0, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 'a', 'b'
    };

    XMEMSET(&ca, 0, sizeof(ca));
    ExpectIntEQ(mtc_ctx_init(&c), 0);
    ExpectNotNull(cert = (byte*)XMALLOC(MTC_DER_MAX, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_MtcCa_Init(&ca, mtcCaId, sizeof(mtcCaId),
        WC_HASH_TYPE_SHA256, NULL), 0);
    ExpectIntEQ(wc_MtcCa_AddCosigner(&ca, mtcCaId, sizeof(mtcCaId), c.caSpki,
        c.caSpkiSz, CTC_ED25519), 0);

    /* Standalone certificate signed by the CA cosigner. */
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA, cert), 0);
    /* TBSCertificate and signatureValue API. */
    mtc_opts(&o, MTC_SIG_CA);
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, NULL), 0);
    ExpectIntEQ(wc_MtcCa_VerifyCert(&ca, cert, certSz), 0);
    ExpectIntEQ(wc_MtcCa_VerifyCert(&ca, cert, certSz - 1),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_MtcCa_VerifyCert(NULL, cert, certSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Changes to the certificate after it was logged. */
    ExpectIntEQ(mtc_verify_mut(&c, &ca, MTC_MUT_SUBJECT, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(mtc_verify_mut(&c, &ca, MTC_MUT_SERIAL, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(mtc_verify_mut(&c, &ca, MTC_MUT_SPKI, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(mtc_verify_mut(&c, &ca, MTC_MUT_PROOF_SHORT, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(mtc_verify_mut(&c, &ca, MTC_MUT_UNUSED_BITS, cert),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(mtc_verify_mut(&c, &ca, MTC_MUT_TRAILING, cert),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(mtc_verify_mut(&c, &ca, MTC_MUT_SIGALG, cert),
        WC_NO_ERR_TRACE(ASN_SIG_OID_E));
    ExpectIntEQ(mtc_verify_mut(&c, &ca, MTC_MUT_OUTER_ALG, cert),
        WC_NO_ERR_TRACE(ASN_SIG_OID_E));

    /* Issuer must be the CA ID. */
    mtc_opts(&o, MTC_SIG_CA);
    o.issuerId = mtcOtherCaId;
    o.issuerIdSz = sizeof(mtcOtherCaId);
    ExpectIntEQ(mtc_verify_opts(&c, &ca, &o, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));

    /* Log entry extensions are carried in the MTCProof. */
    mtc_opts(&o, MTC_SIG_CA);
    o.ext = ext;
    o.extSz = sizeof(ext);
    ExpectIntEQ(mtc_verify_opts(&c, &ca, &o, cert), 0);
    o.mutate = MTC_MUT_EXT;
    ExpectIntEQ(mtc_verify_opts(&c, &ca, &o, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    o.mutate = MTC_MUT_NONE;
    o.ext = extUnsorted;
    o.extSz = sizeof(extUnsorted);
    ExpectIntEQ(mtc_verify_opts(&c, &ca, &o, cert),
        WC_NO_ERR_TRACE(ASN_PARSE_E));

    /* Other entries and subtrees. */
    mtc_opts(&o, MTC_SIG_CA);
    o.index = 12;
    ExpectIntEQ(mtc_verify_opts(&c, &ca, &o, cert), 0);
    o.index = 0;
    o.start = 0;
    o.end = 13;
    ExpectIntEQ(mtc_verify_opts(&c, &ca, &o, cert), 0);
    o.index = 5;
    o.start = 4;
    o.end = 8;
    ExpectIntEQ(mtc_verify_opts(&c, &ca, &o, cert), 0);
    o.index = 7;
    o.start = 7;
    o.end = 8;
    ExpectIntEQ(mtc_verify_opts(&c, &ca, &o, cert), 0);

    /* Log number: zero is not valid; signatures are bound to the log. */
    mtc_opts(&o, MTC_SIG_CA);
    o.logNumber = 0;
    ExpectIntEQ(mtc_verify_opts(&c, &ca, &o, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    o.logNumber = 2;
    ExpectIntEQ(mtc_verify_opts(&c, &ca, &o, cert), 0);
    o.signLogNumber = 1;
    ExpectIntEQ(mtc_verify_opts(&c, &ca, &o, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    o.logNumber = 65535;
    o.signLogNumber = 0;
    ExpectIntEQ(mtc_verify_opts(&c, &ca, &o, cert), 0);

    /* Cosignatures. */
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, 0, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_GREASE, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA | MTC_SIG_GREASE, cert),
        0);
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_BAD_CA, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_WITNESS, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    /* Unrecognized witness ignored. */
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA | MTC_SIG_WITNESS, cert),
        0);
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA | MTC_SIG_WITNESS |
        MTC_SIG_UNORDERED, cert), WC_NO_ERR_TRACE(ASN_PARSE_E));

    /* Policy: CA and one witness. */
    ExpectIntEQ(wc_MtcCa_AddCosigner(&ca, mtcWitnessId, sizeof(mtcWitnessId),
        c.witnessSpki, c.witnessSpkiSz, CTC_ED25519), 0);
    ExpectIntEQ(wc_MtcCa_SetPolicy(&ca, 1, 1), 0);
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_WITNESS, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA | MTC_SIG_WITNESS, cert),
        0);
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA | MTC_SIG_WITNESS |
        MTC_SIG_GREASE, cert), 0);
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_BAD_CA | MTC_SIG_WITNESS,
        cert), WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    /* Two witnesses required but only one trusted. */
    ExpectIntEQ(wc_MtcCa_SetPolicy(&ca, 1, 2), 0);
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA | MTC_SIG_WITNESS, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    /* Witness only. */
    ExpectIntEQ(wc_MtcCa_SetPolicy(&ca, 0, 1), 0);
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_WITNESS, cert), 0);
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(wc_MtcCa_SetPolicy(&ca, 1, 0), 0);

    /* Landmark-relative certificate: no signatures, trusted subtree. */
    mtc_opts(&o, 0);
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, subtreeHash), 0);
    ExpectIntEQ(wc_MtcCa_VerifyCert(&ca, cert, certSz),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(wc_MtcCa_AddTrustedSubtree(&ca, 2, 8, 13, subtreeHash,
        MTC_HSZ), 0);
    ExpectIntEQ(wc_MtcCa_VerifyCert(&ca, cert, certSz),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(wc_MtcCa_AddTrustedSubtree(&ca, 1, 8, 13, subtreeHash,
        MTC_HSZ), 0);
    ExpectIntEQ(wc_MtcCa_VerifyCert(&ca, cert, certSz), 0);
    /* A trusted subtree is used instead of signatures, even when present. */
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_BAD_CA, cert), 0);
    /* A trusted subtree that doesn't match fails even with signatures. */
    ExpectIntEQ(wc_MtcCa_ClearTrustedSubtrees(&ca), 0);
    subtreeHash[0] ^= 0x01;
    ExpectIntEQ(wc_MtcCa_AddTrustedSubtree(&ca, 1, 8, 13, subtreeHash,
        MTC_HSZ), 0);
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(wc_MtcCa_ClearTrustedSubtrees(&ca), 0);
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA, cert), 0);

    /* Revoked serial numbers. */
    ExpectIntEQ(wc_MtcCa_SetSerialBounds(&ca, ((word64)1 << 48) | 11,
        WC_MTC_MAX_SERIAL), 0);
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(wc_MtcCa_SetSerialBounds(&ca, WC_MTC_MIN_SERIAL,
        ((word64)1 << 48) | 9), 0);
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(wc_MtcCa_SetSerialBounds(&ca, WC_MTC_MIN_SERIAL,
        WC_MTC_MAX_SERIAL), 0);
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA, cert), 0);
    ExpectIntEQ(wc_MtcCa_AddRevokedRange(&ca, ((word64)1 << 48) | 10,
        ((word64)1 << 48) | 10), 0);
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    /* Other entries not affected. */
    mtc_opts(&o, MTC_SIG_CA);
    o.index = 11;
    ExpectIntEQ(mtc_verify_opts(&c, &ca, &o, cert), 0);

    /* Checkpoint cosignature - Section 7.4. */
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(mtc_tree_mth(c.tree, 0, MTC_LOG_SIZE, root), 0);
        msgSz = mtc_cosigned(mtcWitnessName, 1, 1700000000, 0, MTC_LOG_SIZE,
            root, msg);
        ExpectIntEQ(wc_ed25519_sign_msg(msg, msgSz, sig, &sigSz,
            &c.witnessKey), 0);
        ExpectIntEQ(wc_MtcCa_VerifyCosignature(&ca, mtcWitnessId,
            sizeof(mtcWitnessId), 1, 1700000000, 0, MTC_LOG_SIZE, root,
            MTC_HSZ, sig, sigSz), 0);
        ExpectIntEQ(wc_MtcCa_VerifyCosignature(&ca, mtcWitnessId,
            sizeof(mtcWitnessId), 1, 1700000001, 0, MTC_LOG_SIZE, root,
            MTC_HSZ, sig, sigSz), WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
        ExpectIntEQ(wc_MtcCa_VerifyCosignature(&ca, mtcWitnessId,
            sizeof(mtcWitnessId), 2, 1700000000, 0, MTC_LOG_SIZE, root,
            MTC_HSZ, sig, sigSz), WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
        ExpectIntEQ(wc_MtcCa_VerifyCosignature(&ca, mtcCaId,
            sizeof(mtcCaId), 1, 1700000000, 0, MTC_LOG_SIZE, root,
            MTC_HSZ, sig, sigSz), WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
        ExpectIntEQ(wc_MtcCa_VerifyCosignature(&ca, mtcGreaseId,
            sizeof(mtcGreaseId), 1, 1700000000, 0, MTC_LOG_SIZE, root,
            MTC_HSZ, sig, sigSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_MtcCa_VerifyCosignature(&ca, mtcWitnessId,
            sizeof(mtcWitnessId), 1, 1700000000, 8, 13, root,
            MTC_HSZ, sig, sigSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

#ifdef MTC_TEST_MLDSA
    /* ML-DSA-44 witness. */
    wc_MtcCa_Free(&ca);
    ExpectIntEQ(wc_MtcCa_Init(&ca, mtcCaId, sizeof(mtcCaId),
        WC_HASH_TYPE_SHA256, NULL), 0);
    ExpectIntEQ(wc_MtcCa_AddCosigner(&ca, mtcCaId, sizeof(mtcCaId), c.caSpki,
        c.caSpkiSz, CTC_ED25519), 0);
    ExpectIntEQ(wc_MtcCa_AddCosigner(&ca, mtcWitnessId, sizeof(mtcWitnessId),
        c.mldsaSpki, c.mldsaSpkiSz, CTC_ML_DSA_44), 0);
    ExpectIntEQ(wc_MtcCa_SetPolicy(&ca, 1, 1), 0);
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA | MTC_SIG_MLDSA, cert), 0);
    ExpectIntEQ(mtc_verify_sigs(&c, &ca, MTC_SIG_CA | MTC_SIG_WITNESS, cert),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
#endif

    wc_MtcCa_Free(&ca);
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    mtc_ctx_free(&c);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CertManagerMtc(void)
{
    EXPECT_DECLS;
#if defined(MTC_TEST_CERTS) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY)
    MtcTestCtx c;
    MtcLeafOpts o;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    byte* ca = NULL;
    byte* cert = NULL;
    word32 caSz = 0;
    word32 certSz = 0;
    byte subtreeHash[MTC_HSZ];

    ExpectIntEQ(mtc_ctx_init(&c), 0);
    ExpectNotNull(ca = (byte*)XMALLOC(MTC_DER_MAX, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(cert = (byte*)XMALLOC(MTC_DER_MAX, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(cm = wolfSSL_CertManagerNew());

    /* Invalid Merkle Tree CA certificates are not loaded. */
    ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId), MTC_CA_NONCRIT, ca,
        &caSz), 0);
    ExpectIntNE(wolfSSL_CertManagerLoadCABuffer(cm, ca, caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId), MTC_CA_LOW_MIN, ca,
        &caSz), 0);
    ExpectIntNE(wolfSSL_CertManagerLoadCABuffer(cm, ca, caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId), MTC_CA_BAD_SIGALG,
        ca, &caSz), 0);
    ExpectIntNE(wolfSSL_CertManagerLoadCABuffer(cm, ca, caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId), MTC_CA_NO_KEYCERT,
        ca, &caSz), 0);
    ExpectIntNE(wolfSSL_CertManagerLoadCABuffer(cm, ca, caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId), MTC_CA_CN_SUBJECT,
        ca, &caSz), 0);
    ExpectIntNE(wolfSSL_CertManagerLoadCABuffer(cm, ca, caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    /* A CA that is not a Merkle Tree CA doesn't accept MTCProofs. */
    ExpectIntEQ(mtc_make_ca(&c, mtcOtherCaId, sizeof(mtcOtherCaId),
        MTC_CA_NO_EXT | MTC_CA_WITNESS_KEY, ca, &caSz), 0);
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, ca, caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    mtc_opts(&o, MTC_SIG_CA);
    o.issuerId = mtcOtherCaId;
    o.issuerIdSz = sizeof(mtcOtherCaId);
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, NULL), 0);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(wolfSSL_CertManagerMtcSetPolicy(cm, mtcOtherCaId,
        sizeof(mtcOtherCaId), 1, 0), WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));

    /* The Merkle Tree CA. */
    ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId), 0, ca, &caSz), 0);
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, ca, caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    /* Standalone certificate. */
    mtc_opts(&o, MTC_SIG_CA);
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, subtreeHash), 0);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    o.mutate = MTC_MUT_SUBJECT;
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, NULL), 0);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    o.mutate = MTC_MUT_TRAILING;
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, NULL), 0);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_PARSE_E));

    /* The Merkle Tree CA's key must not directly sign certificates. */
    ExpectIntEQ(mtc_make_direct(&c, cert, &certSz), 0);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_SIG_OID_E));

    /* Witness required. */
    ExpectIntEQ(wolfSSL_CertManagerMtcAddCosigner(NULL, mtcCaId,
        sizeof(mtcCaId), mtcWitnessId, sizeof(mtcWitnessId), c.witnessSpki,
        c.witnessSpkiSz, CTC_ED25519), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CertManagerMtcAddCosigner(cm, mtcCaId,
        sizeof(mtcCaId), mtcWitnessId, sizeof(mtcWitnessId), c.witnessSpki,
        c.witnessSpkiSz, CTC_ED25519), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerMtcSetPolicy(cm, mtcCaId, sizeof(mtcCaId),
        1, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerMtcSetPolicy(cm, mtcCaId, sizeof(mtcCaId),
        0, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    mtc_opts(&o, MTC_SIG_CA);
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, NULL), 0);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    mtc_opts(&o, MTC_SIG_CA | MTC_SIG_WITNESS | MTC_SIG_GREASE);
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, NULL), 0);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    /* Landmark-relative certificate. */
    mtc_opts(&o, 0);
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, subtreeHash), 0);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(wolfSSL_CertManagerMtcAddTrustedSubtree(cm, mtcCaId,
        sizeof(mtcCaId), 1, 8, 13, subtreeHash, MTC_HSZ), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerMtcClearTrustedSubtrees(cm, mtcCaId,
        sizeof(mtcCaId)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));

    /* Revoked range. */
    ExpectIntEQ(wolfSSL_CertManagerMtcSetPolicy(cm, mtcCaId, sizeof(mtcCaId),
        1, 0), WOLFSSL_SUCCESS);
    mtc_opts(&o, MTC_SIG_CA);
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, NULL), 0);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerMtcAddRevokedRange(cm, mtcCaId,
        sizeof(mtcCaId), ((word64)1 << 48), ((word64)2 << 48) - 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    o.logNumber = 2;
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, NULL), 0);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    /* Unloading the CA removes its configuration. */
    ExpectIntEQ(wolfSSL_CertManagerUnloadCAs(cm), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerMtcSetPolicy(cm, mtcCaId, sizeof(mtcCaId),
        1, 0), WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));

    wolfSSL_CertManagerFree(cm);
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    mtc_ctx_free(&c);
#endif
    return EXPECT_RESULT();
}

/* Certificates name their CA in an AKID holding the CA ID. The CA is found
 * whether or not its certificate has a SKID (Section 5.5). */
int test_wolfSSL_CertManagerMtc_akid(void)
{
    EXPECT_DECLS;
#if defined(MTC_TEST_CERTS) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY)
    MtcTestCtx c;
    MtcLeafOpts o;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    byte* ca = NULL;
    byte* cert = NULL;
    word32 caSz = 0;
    word32 certSz = 0;
    int skid;

    ExpectIntEQ(mtc_ctx_init(&c), 0);
    ExpectNotNull(ca = (byte*)XMALLOC(MTC_DER_MAX, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(cert = (byte*)XMALLOC(MTC_DER_MAX, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    mtc_opts(&o, MTC_SIG_CA);
    o.akid = 1;
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, NULL), 0);

    for (skid = 0; skid <= 1; skid++) {
        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId),
            skid ? MTC_CA_SKID : 0, ca, &caSz), 0);
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, ca, caSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        wolfSSL_CertManagerFree(cm);
        cm = NULL;
    }

    /* A CA of that name that isn't a Merkle Tree CA still needs its key to
     * match the AKID. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId),
        MTC_CA_NO_EXT | MTC_CA_WITNESS_KEY, ca, &caSz), 0);
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, ca, caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));
    wolfSSL_CertManagerFree(cm);

    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    mtc_ctx_free(&c);
#endif
    return EXPECT_RESULT();
}

/* Only one Merkle Tree CA with a CA ID is loaded, so the configuration set
 * for the CA ID applies to all certificates naming it. */
int test_wolfSSL_CertManagerMtc_dupCaId(void)
{
    EXPECT_DECLS;
#if defined(MTC_TEST_CERTS) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CM_VERIFY)
    MtcTestCtx c;
    MtcLeafOpts o;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    byte* ca = NULL;
    byte* cert = NULL;
    word32 caSz = 0;
    word32 certSz = 0;

    ExpectIntEQ(mtc_ctx_init(&c), 0);
    ExpectNotNull(ca = (byte*)XMALLOC(MTC_DER_MAX, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(cert = (byte*)XMALLOC(MTC_DER_MAX, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(cm = wolfSSL_CertManagerNew());

    ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId), 0, ca, &caSz), 0);
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, ca, caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    /* Loading the same CA certificate again changes nothing. */
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, ca, caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    /* Another CA certificate with the CA ID, without and with a SKID
     * matching the certificates' AKID, is not loaded. */
    ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId), MTC_CA_WITNESS_KEY,
        ca, &caSz), 0);
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, ca, caSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(DUPE_ENTRY_E));
    ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId),
        MTC_CA_WITNESS_KEY | MTC_CA_SKID, ca, &caSz), 0);
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, ca, caSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(DUPE_ENTRY_E));

    /* A revoked range set for the CA ID applies to its certificates. */
    mtc_opts(&o, MTC_SIG_CA);
    o.akid = 1;
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, NULL), 0);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerMtcAddRevokedRange(cm, mtcCaId,
        sizeof(mtcCaId), ((word64)1 << 48), ((word64)2 << 48) - 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));

    /* Once the CA is unloaded, another CA certificate with the CA ID can be
     * loaded. */
    ExpectIntEQ(wolfSSL_CertManagerUnloadCAs(cm), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, ca, caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    wolfSSL_CertManagerFree(cm);
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    mtc_ctx_free(&c);
#endif
    return EXPECT_RESULT();
}

/* wc_CheckCertSignature(), which TLS uses with WOLFSSL_SMALL_CERT_VERIFY,
 * verifies certificates issued by a Merkle Tree CA as path validation does:
 * with the MTCProof and the CA's configuration, never with the CA's key. */
int test_wc_CheckCertSignature_mtc(void)
{
    EXPECT_DECLS;
#if defined(MTC_TEST_CERTS) && !defined(NO_CERTS) && \
    (defined(WOLFSSL_SMALL_CERT_VERIFY) || defined(OPENSSL_EXTRA))
    MtcTestCtx c;
    MtcLeafOpts o;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    byte* ca = NULL;
    byte* cert = NULL;
    word32 caSz = 0;
    word32 certSz = 0;
    const byte* caKey = NULL;
    word32 caKeySz = 0;
    byte subtreeHash[MTC_HSZ];

    ExpectIntEQ(mtc_ctx_init(&c), 0);
    ExpectNotNull(ca = (byte*)XMALLOC(MTC_DER_MAX, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(cert = (byte*)XMALLOC(MTC_DER_MAX, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId), 0, ca, &caSz), 0);
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, ca, caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);

    /* Standalone certificate. */
    mtc_opts(&o, MTC_SIG_CA);
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, NULL), 0);
    ExpectIntEQ(wc_CheckCertSignature_ex(cert, certSz, NULL, cm, &caKey,
        &caKeySz), 0);
    ExpectNotNull(caKey);
    ExpectIntGT(caKeySz, 0);
    o.mutate = MTC_MUT_SUBJECT;
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, NULL), 0);
    ExpectIntEQ(wc_CheckCertSignature_ex(cert, certSz, NULL, cm, &caKey,
        &caKeySz), WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectNull(caKey);

    /* The Merkle Tree CA's key must not directly sign certificates. */
    ExpectIntEQ(mtc_make_direct(&c, cert, &certSz), 0);
    ExpectIntEQ(wc_CheckCertSignature(cert, certSz, NULL, cm),
        WC_NO_ERR_TRACE(ASN_SIG_OID_E));

    /* Landmark-relative certificate: needs a trusted subtree. */
    mtc_opts(&o, 0);
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, subtreeHash), 0);
    ExpectIntEQ(wc_CheckCertSignature(cert, certSz, NULL, cm),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
    ExpectIntEQ(wolfSSL_CertManagerMtcAddTrustedSubtree(cm, mtcCaId,
        sizeof(mtcCaId), 1, 8, 13, subtreeHash, MTC_HSZ), WOLFSSL_SUCCESS);
    ExpectIntEQ(wc_CheckCertSignature(cert, certSz, NULL, cm), 0);

    /* Revoked serial numbers are rejected. */
    ExpectIntEQ(wolfSSL_CertManagerMtcAddRevokedRange(cm, mtcCaId,
        sizeof(mtcCaId), ((word64)1 << 48), ((word64)2 << 48) - 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wc_CheckCertSignature(cert, certSz, NULL, cm),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));

    wolfSSL_CertManagerFree(cm);
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    mtc_ctx_free(&c);
#endif
    return EXPECT_RESULT();
}

/* A saved cert cache leaves out Merkle Tree CAs: restored without their
 * configuration, their cosigner keys would sign certificates directly. */
int test_wolfSSL_Mtc_certCache(void)
{
    EXPECT_DECLS;
#if defined(MTC_TEST_CERTS) && defined(PERSIST_CERT_CACHE) && \
    !defined(NO_CERTS) && !defined(NO_WOLFSSL_CM_VERIFY) && \
    !defined(NO_TLS) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(NO_WOLFSSL_SERVER))
    MtcTestCtx c;
    MtcLeafOpts o;
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    byte* ca = NULL;
    byte* cert = NULL;
    byte* direct = NULL;
    byte* cache = NULL;
    word32 caSz = 0;
    word32 certSz = 0;
    word32 directSz = 0;
    int emptySz = 0;
    int cacheSz = 0;
    int used = 0;

    ExpectIntEQ(mtc_ctx_init(&c), 0);
    ExpectNotNull(ca = (byte*)XMALLOC(MTC_DER_MAX, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(cert = (byte*)XMALLOC(MTC_DER_MAX, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(direct = (byte*)XMALLOC(MTC_DER_MAX, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
#ifndef NO_WOLFSSL_CLIENT
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
#else
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
#endif
    ExpectNotNull(cm = wolfSSL_CTX_GetCertManager(ctx));
    ExpectIntGT(emptySz = wolfSSL_CTX_get_cert_cache_memsize(ctx), 0);

    mtc_opts(&o, MTC_SIG_CA);
    ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, NULL), 0);
    ExpectIntEQ(mtc_make_direct(&c, direct, &directSz), 0);

    /* A Merkle Tree CA isn't saved. */
    ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId), 0, ca, &caSz), 0);
    ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx, ca, (long)caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_get_cert_cache_memsize(ctx), emptySz);
    /* Other CAs are. */
    ExpectIntEQ(mtc_make_ca(&c, mtcOtherCaId, sizeof(mtcOtherCaId),
        MTC_CA_NO_EXT | MTC_CA_WITNESS_KEY, ca, &caSz), 0);
    ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx, ca, (long)caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntGT(cacheSz = wolfSSL_CTX_get_cert_cache_memsize(ctx), emptySz);

    ExpectNotNull(cache = (byte*)XMALLOC((size_t)cacheSz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wolfSSL_CTX_memsave_cert_cache(ctx, cache, cacheSz, &used),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(used, cacheSz);
    ExpectIntEQ(wolfSSL_CTX_memrestore_cert_cache(ctx, cache, cacheSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_get_cert_cache_memsize(ctx), cacheSz);

    /* After restoring, the Merkle Tree CA is gone rather than an ordinary CA
     * that accepts certificates signed with its key. */
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, direct, directSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));
    ExpectIntEQ(wolfSSL_CertManagerMtcSetPolicy(cm, mtcCaId, sizeof(mtcCaId),
        1, 0), WC_NO_ERR_TRACE(ASN_NO_SIGNER_E));

    /* Loading its CA certificate again restores it. */
    ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId), 0, ca, &caSz), 0);
    ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx, ca, (long)caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, direct, directSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(ASN_SIG_OID_E));

    wolfSSL_CTX_free(ctx);
    XFREE(cache, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(direct, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    mtc_ctx_free(&c);
#endif
    return EXPECT_RESULT();
}

/* A TLS 1.3 client verifies a server's Merkle Tree Certificate. A certificate
 * signed directly with the Merkle Tree CA's key is rejected, including by
 * the WOLFSSL_SMALL_CERT_VERIFY path. */
int test_wolfSSL_Mtc_tls13(void)
{
    EXPECT_DECLS;
#if defined(MTC_TEST_CERTS) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    MtcTestCtx c;
    MtcLeafOpts o;
    int i;

    ExpectIntEQ(mtc_ctx_init(&c), 0);
    for (i = 0; i < 3; i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX* ctx_c = NULL;
        WOLFSSL_CTX* ctx_s = NULL;
        WOLFSSL* ssl_c = NULL;
        WOLFSSL* ssl_s = NULL;
        byte* ca = NULL;
        byte* cert = NULL;
        word32 caSz = 0;
        word32 certSz = 0;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectNotNull(ca = (byte*)XMALLOC(MTC_DER_MAX, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectNotNull(cert = (byte*)XMALLOC(MTC_DER_MAX, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectIntEQ(mtc_make_ca(&c, mtcCaId, sizeof(mtcCaId), 0, ca, &caSz),
            0);
        if (i == 2) {
            ExpectIntEQ(mtc_make_direct(&c, cert, &certSz), 0);
        }
        else {
            mtc_opts(&o, MTC_SIG_CA);
            if (i == 1) {
                o.mutate = MTC_MUT_SUBJECT;
            }
            ExpectIntEQ(mtc_make_leaf(&c, &o, cert, &certSz, NULL), 0);
        }
        ExpectIntEQ(test_memio_setup_ex(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfTLSv1_3_client_method, wolfTLSv1_3_server_method,
            ca, (int)caSz, cert, (int)certSz, c.leafKeyDer,
            (int)c.leafKeyDerSz), 0);
        /* Verify the server - not the default with OpenSSL compatibility. */
        wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, NULL);
        if (i == 0) {
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        }
        else {
            ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, 0), (i == 1) ?
                WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E) :
                WC_NO_ERR_TRACE(ASN_SIG_OID_E));
        }

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
        XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    mtc_ctx_free(&c);
#endif
    return EXPECT_RESULT();
}
