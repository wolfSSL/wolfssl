/* mtc.h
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

/*!
    \file wolfssl/wolfcrypt/mtc.h

    Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs-08) -
    relying party (verification) side only.

    Provides:
      - The subtree primitives of Section 4: subtree validity, subtree
        inclusion proof evaluation and verification, subtree consistency proof
        verification and the covering of an interval with two subtrees.
      - Trust anchor ID conversions used to build cosigner names and log
        origins (Section 5.3.1).
      - The CosignedSubtree signature input (Section 5.3.1).
      - MTCProof decoding (Section 6.2).
      - A relying party configuration for one Merkle Tree CA (Section 7.1) and
        the certificate signature verification procedure of Section 7.2.

    Issuance (logs, proof generation, signing, landmark allocation, ACME) is
    not implemented.
*/

#ifndef WOLF_CRYPT_MTC_H
#define WOLF_CRYPT_MTC_H

#include <wolfssl/wolfcrypt/types.h>

#ifdef WOLFSSL_MTC

#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/wc_port.h>

#ifndef WORD64_AVAILABLE
    #error Merkle Tree Certificates require 64-bit integer support
#endif
#ifndef WOLFSSL_ASN_TEMPLATE
    #error Merkle Tree Certificates require the ASN.1 template implementation
#endif
#ifdef NO_ASN
    #error Merkle Tree Certificates require ASN.1 support
#endif

#ifdef __cplusplus
    extern "C" {
#endif

/* Largest hash supported for the issuance log. Only SHA-256 is defined by
 * id-pe-mtcCertificationAuthority-SHA256. */
#define WC_MTC_MAX_HASH_SIZE        32
/* Maximum length of the binary representation of a trust anchor ID. */
#define WC_MTC_MAX_TAI_SZ           32
/* Maximum length of a log ID: CA ID, the component 0 and a log number of at
 * most 2^16-1 (three base-128 bytes). */
#define WC_MTC_MAX_LOG_ID_SZ        (WC_MTC_MAX_TAI_SZ + 4)
/* Largest log number. */
#define WC_MTC_MAX_LOG_NUMBER       0xFFFFU
/* Number of bits of a serial number holding the entry index. */
#define WC_MTC_INDEX_BITS           48
/* Mask of the entry index in a serial number. */
#define WC_MTC_INDEX_MASK           ((((word64)1) << WC_MTC_INDEX_BITS) - 1)
/* mtcMinSerial and mtcMaxSerial of the MTCCertificationAuthority. */
#define WC_MTC_MIN_SERIAL           (((word64)1) << WC_MTC_INDEX_BITS)
#define WC_MTC_MAX_SERIAL           (~((word64)0))
/* Prefix of cosigner names and log origins: "oid/" and the PEN arc. */
#define WC_MTC_OID_PREFIX           "oid/1.3.6.1.4.1."
#define WC_MTC_OID_PREFIX_SZ        16
/* CosignedSubtree label: "subtree/v1\n\0". */
#define WC_MTC_SUBTREE_LABEL_SZ     12
/* Largest CosignedSubtree: label, two names of up to 255 bytes with length
 * prefixes, timestamp, start, end and hash. */
#define WC_MTC_MAX_COSIGNED_SUBTREE_SZ \
    (WC_MTC_SUBTREE_LABEL_SZ + 1 + 255 + 8 + 1 + 255 + 8 + 8 + \
     WC_MTC_MAX_HASH_SIZE)

/* MTCLogEntryType values. */
#define WC_MTC_NULL_ENTRY           0
#define WC_MTC_TBS_CERT_ENTRY       1

/* Limits on relying party state per CA. */
#ifndef WOLFSSL_MTC_MAX_COSIGNERS
    #define WOLFSSL_MTC_MAX_COSIGNERS           16
#endif
#ifndef WOLFSSL_MTC_MAX_TRUSTED_SUBTREES
    /* Two subtrees per active landmark - see Section 6.4.2. */
    #define WOLFSSL_MTC_MAX_TRUSTED_SUBTREES    1024
#endif
#ifndef WOLFSSL_MTC_MAX_REVOKED_RANGES
    #define WOLFSSL_MTC_MAX_REVOKED_RANGES      256
#endif


/* A decoded MTCProof (Section 6.2). Pointers reference the encoded data. */
typedef struct wc_MtcProof {
    /* The extensions field, including its two-byte length prefix, as it is
     * hashed into the MTCLogEntry. */
    const byte* extensions;
    word32      extensionsSz;
    word64      start;
    word64      end;
    /* Concatenated hashes of the inclusion proof. */
    const byte* inclusionProof;
    word32      inclusionProofSz;
    /* Contents of the signatures field (without the length prefix). */
    const byte* signatures;
    word32      signaturesSz;
    word32      numSignatures;
} wc_MtcProof;

/* A Cosignature of an MTCProof. Pointers reference the encoded data. */
typedef struct wc_MtcCosignature {
    const byte* cosignerId;     /* Binary trust anchor ID. */
    word32      cosignerIdSz;
    const byte* signature;
    word32      signatureSz;
} wc_MtcCosignature;

/* A trusted cosigner (Section 5.3 and 7.3). */
typedef struct wc_MtcCosigner {
    byte   id[WC_MTC_MAX_TAI_SZ];   /* Binary trust anchor ID. */
    word32 idSz;
    word32 keyOID;                  /* Key type, e.g. ML_DSA_44k. */
    word32 sigOID;                  /* Signature algorithm, e.g.
                                     * CTC_ML_DSA_44. */
    byte*  key;                     /* Public key in the form the certificate
                                     * decoder stores it. */
    word32 keySz;
    byte*  sigParams;               /* Signature algorithm parameters. */
    word32 sigParamsSz;
} wc_MtcCosigner;

/* A trusted subtree (Section 7.4). */
typedef struct wc_MtcTrustedSubtree {
    word64 start;
    word64 end;
    word32 logNumber;
    byte   hash[WC_MTC_MAX_HASH_SIZE];
} wc_MtcTrustedSubtree;

/* An inclusive range of revoked serial numbers (Section 7.5). */
typedef struct wc_MtcSerialRange {
    word64 first;
    word64 last;
} wc_MtcSerialRange;

/* Relying party configuration for one Merkle Tree CA (Section 7.1).
 *
 * The cosigner whose ID is the CA ID is the CA cosigner. The default policy
 * requires a valid signature from the CA cosigner only.
 */
typedef struct wc_MtcCa {
    byte                  caId[WC_MTC_MAX_TAI_SZ];
    word32                caIdSz;
    enum wc_HashType      hashType;
    word32                hashSz;
    /* Serial numbers outside [minSerial, maxSerial] are revoked. */
    word64                minSerial;
    word64                maxSerial;
    /* Cosigner policy. */
    byte                  requireCaCosigner;
    word32                quorum;   /* Valid signatures from cosigners other
                                     * than the CA cosigner required. */
    wc_MtcCosigner*       cosigners;
    word32                cosignersCnt;
    wc_MtcTrustedSubtree* subtrees;
    word32                subtreesCnt;
    wc_MtcSerialRange*    revoked;
    word32                revokedCnt;
    void*                 heap;
#ifndef SINGLE_THREADED
    wolfSSL_RwLock        lock;
#endif
    WC_BITFIELD           lockInit:1;
} wc_MtcCa;


/* Subtrees - Section 4. */

/*!
    \ingroup MTC
    \brief Check whether [start, end) is a valid subtree (Section 4.1).

    \return 1 when valid.
    \return 0 when not valid.
*/
WOLFSSL_API int wc_MtcIsValidSubtree(word64 start, word64 end);

/*!
    \ingroup MTC
    \brief Select the two subtrees, left and right, that efficiently cover
    [start, end) (Section 4.5.1).

    \return 0 on success.
    \return BAD_FUNC_ARG when start is greater than end or a pointer is NULL.
*/
WOLFSSL_API int wc_MtcFindSubtrees(word64 start, word64 end,
    word64* leftStart, word64* leftEnd, word64* rightStart, word64* rightEnd);

/*!
    \ingroup MTC
    \brief Hash an entry as a leaf: HASH(0x00 || entry).
*/
WOLFSSL_API int wc_MtcHashLeaf(enum wc_HashType hashType, const byte* entry,
    word32 entrySz, byte* out);

/*!
    \ingroup MTC
    \brief Hash two child nodes: HASH(0x01 || left || right).
*/
WOLFSSL_API int wc_MtcHashChildren(enum wc_HashType hashType,
    const byte* left, const byte* right, byte* out);

/*!
    \ingroup MTC
    \brief Evaluate a subtree inclusion proof (Section 4.3.2).

    \param [in]  hashType     Hash function of the log.
    \param [in]  start        Start of the subtree.
    \param [in]  end          End of the subtree.
    \param [in]  index        Index of the entry.
    \param [in]  entryHash    Hash of the entry.
    \param [in]  proof        Concatenated hashes of the inclusion proof.
    \param [in]  proofSz      Length of proof in bytes.
    \param [out] subtreeHash  Expected subtree hash.

    \return 0 on success.
    \return ASN_SIG_CONFIRM_E when proof evaluation fails.
    \return BAD_FUNC_ARG when a parameter is invalid.
*/
WOLFSSL_API int wc_MtcEvalInclusionProof(enum wc_HashType hashType,
    word64 start, word64 end, word64 index, const byte* entryHash,
    const byte* proof, word32 proofSz, byte* subtreeHash);

/*!
    \ingroup MTC
    \brief Verify a subtree inclusion proof (Section 4.3.3).

    \return 0 when the entry is contained in the subtree.
    \return ASN_SIG_CONFIRM_E when verification fails.
    \return BAD_FUNC_ARG when a parameter is invalid.
*/
WOLFSSL_API int wc_MtcVerifyInclusionProof(enum wc_HashType hashType,
    word64 start, word64 end, word64 index, const byte* entryHash,
    const byte* proof, word32 proofSz, const byte* subtreeHash);

/*!
    \ingroup MTC
    \brief Verify a subtree consistency proof between the subtree
    [start, end) with hash nodeHash and the tree of n elements with hash
    rootHash (Section 4.4.3).

    With start of zero this verifies a Merkle consistency proof of RFC 9162
    between the trees of size end and n.

    \return 0 when the proof is accepted.
    \return ASN_SIG_CONFIRM_E when verification fails.
    \return BAD_FUNC_ARG when a parameter is invalid.
*/
WOLFSSL_API int wc_MtcVerifySubtreeConsistency(enum wc_HashType hashType,
    word64 n, word64 start, word64 end, const byte* proof, word32 proofSz,
    const byte* nodeHash, const byte* rootHash);


/* Trust anchor IDs. */

/*!
    \ingroup MTC
    \brief Convert the binary representation of a trust anchor ID to its
    ASCII, dotted decimal, representation. Components larger than 2^64-1 are
    not supported.

    \param [in]      tai    Binary trust anchor ID.
    \param [in]      taiSz  Length of tai.
    \param [out]     out    Buffer for the string. NUL terminated when space.
                            May be NULL to get the length.
    \param [in, out] outSz  On in, size of out. On out, length of string
                            without NUL terminator.

    \return 0 on success.
    \return ASN_PARSE_E when the trust anchor ID is invalid.
    \return BUFFER_E when out is too small.
*/
WOLFSSL_API int wc_MtcTaiToString(const byte* tai, word32 taiSz, char* out,
    word32* outSz);

/*!
    \ingroup MTC
    \brief Convert the ASCII representation of a trust anchor ID (e.g.
    "32473.1") to its binary representation.

    \return 0 on success.
    \return ASN_PARSE_E when the string is not a valid trust anchor ID.
    \return BUFFER_E when out is too small.
*/
WOLFSSL_API int wc_MtcTaiFromString(const char* str, byte* out, word32* outSz);

/*!
    \ingroup MTC
    \brief Construct the log ID of log logNumber of a CA (Section 5.2).

    \return 0 on success.
    \return BAD_FUNC_ARG when the log number is zero or out of range.
    \return BUFFER_E when out is too small.
*/
WOLFSSL_API int wc_MtcMakeLogId(const byte* caId, word32 caIdSz,
    word32 logNumber, byte* out, word32* outSz);

/*!
    \ingroup MTC
    \brief Get the CA ID from a PKIX distinguished name holding a single
    id-rdna-trustAnchorID attribute (Section 4.1 of
    draft-ietf-tls-trust-anchor-ids).

    \param [in]      name    DER encoding of the Name.
    \param [in]      nameSz  Length of name.
    \param [out]     caId    Buffer for the binary trust anchor ID.
    \param [in, out] caIdSz  On in, size of caId. On out, length of CA ID.

    \return 0 on success.
    \return ASN_PARSE_E when name is not a trust anchor ID name.
    \return BUFFER_E when caId is too small.
*/
WOLFSSL_API int wc_MtcCaIdFromName(const byte* name, word32 nameSz,
    byte* caId, word32* caIdSz);

/*!
    \ingroup MTC
    \brief Encode the PKIX distinguished name of a CA ID.

    \return 0 on success.
    \return BUFFER_E when out is too small.
*/
WOLFSSL_API int wc_MtcCaIdToName(const byte* caId, word32 caIdSz, byte* out,
    word32* outSz);

/*!
    \ingroup MTC
    \brief Get the CA ID of a Merkle Tree CA certificate (Section 5.5) from
    its subject name. Use it to name the CA in the
    wolfSSL_CertManagerMtc*() APIs after loading its certificate.

    Only the subject is checked. The Merkle Tree CA extension and the other
    CA requirements are checked when the certificate is loaded as a trust
    anchor.

    \param [in]      cert    DER encoding of the certificate.
    \param [in]      certSz  Length of cert.
    \param [out]     caId    Buffer for the binary trust anchor ID.
    \param [in, out] caIdSz  On in, size of caId. On out, length of CA ID.

    \return 0 on success.
    \return ASN_PARSE_E when cert is not a certificate or its subject is not
            a trust anchor ID name.
    \return BUFFER_E when caId is too small.
*/
WOLFSSL_API int wc_MtcCaIdFromCert(const byte* cert, word32 certSz,
    byte* caId, word32* caIdSz);


/* Signatures - Section 5.3.1. */

/*!
    \ingroup MTC
    \brief Encode the CosignedSubtree that a cosigner signs.

    \param [in]      cosignerId    Binary trust anchor ID of the cosigner.
    \param [in]      cosignerIdSz  Length of cosignerId.
    \param [in]      timestamp     Signing time or zero.
    \param [in]      logId         Binary trust anchor ID of the log.
    \param [in]      logIdSz       Length of logId.
    \param [in]      start         Start of the subtree.
    \param [in]      end           End of the subtree.
    \param [in]      subtreeHash   Hash of the subtree.
    \param [in]      hashSz        Length of the hash.
    \param [out]     out           Buffer for the encoding.
    \param [in, out] outSz         On in, size of out. On out, length.

    \return 0 on success.
    \return ASN_PARSE_E when an ID is invalid.
    \return BUFFER_E when out is too small or a name is too long.
*/
WOLFSSL_API int wc_MtcEncodeCosignedSubtree(const byte* cosignerId,
    word32 cosignerIdSz, word64 timestamp, const byte* logId, word32 logIdSz,
    word64 start, word64 end, const byte* subtreeHash, word32 hashSz,
    byte* out, word32* outSz);


/* MTCProof - Section 6.2. */

/*!
    \ingroup MTC
    \brief Decode an MTCProof. Rejects trailing data, malformed or unsorted
    extensions, an inclusion proof that is not a whole number of hashes and
    cosignatures that are not strictly ordered by cosigner ID.

    \return 0 on success.
    \return ASN_PARSE_E when the encoding is invalid.
*/
WOLFSSL_API int wc_MtcDecodeProof(const byte* in, word32 inSz, word32 hashSz,
    wc_MtcProof* proof);

/*!
    \ingroup MTC
    \brief Get the next cosignature of a decoded MTCProof.

    \param [in]      proof  Decoded MTCProof.
    \param [in, out] idx    Offset into signatures. Start at zero.
    \param [out]     sig    Cosignature.

    \return 0 on success.
    \return BUFFER_E when there are no more cosignatures.
*/
WOLFSSL_API int wc_MtcProofNextCosignature(const wc_MtcProof* proof,
    word32* idx, wc_MtcCosignature* sig);


/* Relying party - Section 7. */

/*!
    \ingroup MTC
    \brief Initialize the relying party configuration of a Merkle Tree CA.

    The serial number bounds are set to [2^48, 2^64-1] and the policy to
    requiring the CA cosigner only. The CA cosigner must be added with
    wc_MtcCa_AddCosigner() using the CA ID as the cosigner ID.

    \param [out] ca        CA configuration.
    \param [in]  caId      Binary CA ID.
    \param [in]  caIdSz    Length of CA ID.
    \param [in]  hashType  Hash function of the CA's issuance logs.
    \param [in]  heap      Dynamic memory hint.

    \return 0 on success.
    \return BAD_FUNC_ARG when a parameter is invalid.
    \return ASN_PARSE_E when the CA ID is not a valid trust anchor ID.
*/
WOLFSSL_API int wc_MtcCa_Init(wc_MtcCa* ca, const byte* caId, word32 caIdSz,
    enum wc_HashType hashType, void* heap);

/*!
    \ingroup MTC
    \brief Free the dynamic data of a CA configuration.
*/
WOLFSSL_API void wc_MtcCa_Free(wc_MtcCa* ca);

/*!
    \ingroup MTC
    \brief Add a trusted cosigner.

    \param [in] ca      CA configuration.
    \param [in] id      Binary trust anchor ID of the cosigner. The CA ID
                        identifies the CA cosigner.
    \param [in] idSz    Length of id.
    \param [in] spki    DER encoded SubjectPublicKeyInfo of the cosigner.
    \param [in] spkiSz  Length of spki.
    \param [in] sigOID  Signature algorithm, e.g. CTC_ML_DSA_44, CTC_ED25519
                        or CTC_SHA256wECDSA.

    \return 0 on success.
    \return BAD_FUNC_ARG when a parameter is invalid or the signature
            algorithm does not match the key.
    \return BAD_STATE_E when the cosigner ID is already configured.
*/
WOLFSSL_API int wc_MtcCa_AddCosigner(wc_MtcCa* ca, const byte* id,
    word32 idSz, const byte* spki, word32 spkiSz, word32 sigOID);

/*!
    \ingroup MTC
    \brief Set the cosigner policy.

    \param [in] ca                 CA configuration.
    \param [in] requireCaCosigner  Whether a valid CA cosigner signature is
                                   required.
    \param [in] quorum             Number of distinct trusted cosigners, other
                                   than the CA cosigner, with valid signatures
                                   required.

    \return 0 on success.
    \return BAD_FUNC_ARG when the policy would accept no signatures.
*/
WOLFSSL_API int wc_MtcCa_SetPolicy(wc_MtcCa* ca, int requireCaCosigner,
    word32 quorum);

/*!
    \ingroup MTC
    \brief Set the minimum and maximum serial numbers accepted, e.g. from the
    minSerial and maxSerial of the MTCCertificationAuthority extension.
*/
WOLFSSL_API int wc_MtcCa_SetSerialBounds(wc_MtcCa* ca, word64 minSerial,
    word64 maxSerial);

/*!
    \ingroup MTC
    \brief Revoke the serial numbers [first, last] (Section 7.5).
*/
WOLFSSL_API int wc_MtcCa_AddRevokedRange(wc_MtcCa* ca, word64 first,
    word64 last);

/*!
    \ingroup MTC
    \brief Add a trusted subtree (Section 7.4). The caller is responsible for
    having validated the subtree against its cosigner requirements, e.g. with
    wc_MtcVerifySubtreeConsistency() and cosigned checkpoints.

    \return 0 on success.
    \return BAD_FUNC_ARG when a parameter is invalid or the subtree is not a
            valid subtree.
    \return BAD_STATE_E when the subtree is already trusted with a different
            hash.
    \return BUFFER_E when the maximum number of trusted subtrees is reached.
*/
WOLFSSL_API int wc_MtcCa_AddTrustedSubtree(wc_MtcCa* ca, word32 logNumber,
    word64 start, word64 end, const byte* hash, word32 hashSz);

/*!
    \ingroup MTC
    \brief Remove all trusted subtrees.
*/
WOLFSSL_API int wc_MtcCa_ClearTrustedSubtrees(wc_MtcCa* ca);

/*!
    \ingroup MTC
    \brief Verify a cosignature of a cosigner configured with the CA over a
    subtree of one of the CA's logs. A non-zero timestamp verifies a
    checkpoint signature (Section 5.3.1), e.g. when validating trusted
    subtrees against a reference checkpoint (Section 7.4).

    \return 0 when the signature is valid.
    \return ASN_SIG_CONFIRM_E when the signature is invalid.
    \return BAD_FUNC_ARG when the cosigner is not configured or a parameter is
            invalid.
*/
WOLFSSL_API int wc_MtcCa_VerifyCosignature(wc_MtcCa* ca,
    const byte* cosignerId, word32 cosignerIdSz, word32 logNumber,
    word64 timestamp, word64 start, word64 end, const byte* subtreeHash,
    word32 hashSz, const byte* sig, word32 sigSz);

/*!
    \ingroup MTC
    \brief Verify the signature of a DER encoded Merkle Tree Certificate
    issued by the CA (Section 7.2). Only the signature is verified - other
    path validation checks, such as validity dates, are the caller's.

    \return 0 when the signature is valid.
    \return ASN_SIG_CONFIRM_E when verification fails.
    \return ASN_PARSE_E when the certificate or MTCProof is invalid.
*/
WOLFSSL_API int wc_MtcCa_VerifyCert(wc_MtcCa* ca, const byte* cert,
    word32 certSz);

/*!
    \ingroup MTC
    \brief Verify the signature of a Merkle Tree Certificate given the DER
    encoding of the TBSCertificate and the contents of the signatureValue BIT
    STRING, including the leading unused bits octet (Section 7.2).
*/
WOLFSSL_API int wc_MtcCa_VerifyTbs(wc_MtcCa* ca, const byte* tbs,
    word32 tbsSz, const byte* sigBits, word32 sigBitsSz);


/* Internal. */
WOLFSSL_LOCAL int wc_MtcCa_AddCosignerKey(wc_MtcCa* ca, const byte* id,
    word32 idSz, word32 keyOID, const byte* key, word32 keySz, word32 sigOID,
    const byte* sigParams, word32 sigParamsSz);

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* WOLFSSL_MTC */

#endif /* WOLF_CRYPT_MTC_H */
