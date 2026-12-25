#!/usr/bin/env python3
#
# gen-mtc-certs.py
#
# Copyright (C) 2006-2026 wolfSSL Inc.
#
# This file is part of wolfSSL.
#
# wolfSSL is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# wolfSSL is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA

"""Generate test Merkle Tree Certificates.

The format is that of draft-ietf-plants-merkle-tree-certs-08.

This is a minimal, test-only Merkle Tree CA. It is independent of wolfSSL so
the files it writes can check wolfSSL's relying party implementation. It is
not an implementation of the CA side of the protocol: there is no persistent
log, no checkpoint publishing and no cosigner protocol.

Requires Python 3 and the 'cryptography' package. All keys are ECDSA P-256 so
the certificates verify with a default wolfSSL build plus --enable-mtc.

The issuance log (log number 1 of CA 32473.1) has 13 entries. Entry 10 is the
server's certificate; the others are null entries.

  * The previous checkpoint was at tree size 8, so the CA covers [8, 13) with
    the subtrees [8, 12) and [12, 13) (Section 4.5). The standalone
    certificate uses [8, 12), cosigned by the CA and by witness 32473.2.
  * Landmark 1 has tree size 13. Its landmark subtrees, [0, 8) and [8, 13),
    are the relying party's trusted subtrees. The landmark-relative
    certificate uses [8, 13) and has no cosignatures.

Files written (all in the output directory):

  ca-cert.pem / .der        Merkle Tree CA certificate (Section 5.5), unsigned
                            (RFC 9925). Load it as a trust anchor.
  witness-pub.pem / .der    Public key of cosigner 32473.2.
  server-cert.pem / .der    Standalone certificate for "localhost".
  server-landmark-cert.pem / .der
                            Landmark-relative certificate for "localhost".
  server-key.pem / .der     Private key of both server certificates.
  trusted-subtrees.txt      Landmark 1's subtrees: log start end hash.
"""

import argparse
import base64
import datetime
import hashlib
import os
import sys

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
except ImportError:
    sys.exit("gen-mtc-certs.py needs the Python 'cryptography' package")

CA_ID = "32473.1"
WITNESS_ID = "32473.2"
LOG_NUMBER = 1
LOG_SIZE = 13
ENTRY_INDEX = 10
PREV_CHECKPOINT = 8
LANDMARK = 1
LANDMARK_TREE_SIZE = 13
SERVER_NAME = "localhost"

OID_PREFIX = "oid/1.3.6.1.4.1."

# AlgorithmIdentifiers, DER.
ALG_MTC_PROOF = bytes.fromhex("300a06082b06010505070643")   # id-alg-mtcProof
ALG_UNSIGNED = bytes.fromhex("300a06082b06010505070624")    # id-alg-unsigned
ALG_ECDSA_SHA256 = bytes.fromhex("300a06082a8648ce3d040302")


# ----------------------------------------------------------------------------
# DER

def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der(tag, content):
    return bytes([tag]) + der_len(len(content)) + content


def seq(*items):
    return der(0x30, b"".join(items))


def der_uint(v):
    b = v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return der(0x02, b)


def base128(v):
    out = [v & 0x7F]
    v >>= 7
    while v:
        out.append(0x80 | (v & 0x7F))
        v >>= 7
    return bytes(reversed(out))


def oid(dotted):
    c = [int(x) for x in dotted.split(".")]
    return der(0x06, bytes([40 * c[0] + c[1]]) +
               b"".join(base128(x) for x in c[2:]))


def der_read(buf, off):
    """Return (tag, header length, content length) of the element at off."""
    tag = buf[off]
    n = buf[off + 1]
    if n < 0x80:
        return tag, 2, n
    k = n & 0x7F
    return tag, 2 + k, int.from_bytes(buf[off + 2:off + 2 + k], "big")


def der_children(elem):
    """Split the contents of a constructed element into its elements."""
    _, h, n = der_read(elem, 0)
    out = []
    off = h
    while off < h + n:
        _, eh, en = der_read(elem, off)
        out.append(elem[off:off + eh + en])
        off += eh + en
    return out


def pem(label, data):
    b = base64.b64encode(data).decode()
    lines = [b[i:i + 64] for i in range(0, len(b), 64)]
    return ("-----BEGIN %s-----\n%s\n-----END %s-----\n" %
            (label, "\n".join(lines), label)).encode()


# ----------------------------------------------------------------------------
# Trust anchor IDs (draft-ietf-tls-trust-anchor-ids Section 4)

def tai(ascii_id):
    """Binary trust anchor ID: RELATIVE-OID contents octets."""
    return b"".join(base128(int(x)) for x in ascii_id.split("."))


def tai_name(ascii_id):
    """Name with one id-rdna-trustAnchorID attribute (a RELATIVE-OID)."""
    attr = seq(oid("1.3.6.1.5.5.7.25.3"), der(0x0D, tai(ascii_id)))
    return seq(der(0x31, attr))


def cn_name(cn):
    attr = seq(oid("2.5.4.3"), der(0x0C, cn.encode()))
    return seq(der(0x31, attr))


# ----------------------------------------------------------------------------
# Merkle trees (Section 4, RFC 9162 Section 2.1)

def H(data):
    return hashlib.sha256(data).digest()


def split_point(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(leaves, a, b):
    n = b - a
    if n == 0:
        return H(b"")
    if n == 1:
        return leaves[a]
    k = split_point(n)
    return H(b"\x01" + mth(leaves, a, a + k) + mth(leaves, a + k, b))


def inclusion_path(leaves, m, a, b):
    """Subtree inclusion proof of entry m in [a, b) - Section 4.3."""
    n = b - a
    if n <= 1:
        return []
    k = split_point(n)
    if m < a + k:
        return inclusion_path(leaves, m, a, a + k) + [mth(leaves, a + k, b)]
    return inclusion_path(leaves, m, a + k, b) + [mth(leaves, a, a + k)]


def is_valid_subtree(start, end):
    """Section 4.1."""
    if start >= end:
        return False
    n = end - start
    size = 1 if n <= 1 else 1 << (n - 1).bit_length()
    return start % size == 0


def find_subtrees(start, end):
    """The two subtrees that cover [start, end) - Section 4.5.1."""
    if end - start <= 1:
        return (start, end), (end, end)
    last = end - 1
    split = (start ^ last).bit_length() - 1
    mask = (1 << split) - 1
    mid = last & ~mask
    left_split = (~start & mask).bit_length()
    left_start = start & ~((1 << left_split) - 1)
    return (left_start, mid), (mid, end)


# ----------------------------------------------------------------------------
# Merkle Tree Certificates

def utc_time(t):
    return der(0x17, t.strftime("%y%m%d%H%M%SZ").encode())


def validity(not_before, not_after):
    return seq(utc_time(not_before), utc_time(not_after))


def spki_der(key):
    return key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)


def null_entry():
    """MTCLogEntry: no extensions, type null_entry(0)."""
    return b"\x00\x00" + b"\x00\x00"


def tbs_cert_entry(fields, extensions=b""):
    """MTCLogEntry of type tbs_cert_entry(1) - Section 5.2.1.

    The data is the contents octets of a TBSCertificateLogEntry: the
    TBSCertificate without the serial number and signature fields, and with
    the public key replaced by its algorithm and hash.
    """
    spki = fields["spki"]
    spki_alg = der_children(spki)[0]
    return (len(extensions).to_bytes(2, "big") + extensions +
            b"\x00\x01" +
            fields["version"] + fields["issuer"] + fields["validity"] +
            fields["subject"] + spki_alg + der(0x04, H(spki)) +
            fields["extensions"])


def tbs_certificate(fields):
    return seq(fields["version"], fields["serial"], ALG_MTC_PROOF,
               fields["issuer"], fields["validity"], fields["subject"],
               fields["spki"], fields["extensions"])


def cosigned_subtree(cosigner_id, log_id, start, end, subtree_hash):
    """CosignedSubtree - Section 5.3.1. timestamp is zero for subtrees."""
    name = (OID_PREFIX + cosigner_id).encode()
    origin = (OID_PREFIX + log_id).encode()
    return (b"subtree/v1\n\x00" +
            bytes([len(name)]) + name +
            (0).to_bytes(8, "big") +
            bytes([len(origin)]) + origin +
            start.to_bytes(8, "big") + end.to_bytes(8, "big") +
            subtree_hash)


def mtc_proof(start, end, path, cosignatures, extensions=b""):
    """MTCProof - Section 6.2. cosignatures is a list of (id, signature)."""
    # Ordered by cosigner ID: shorter first, then lexicographically.
    cosignatures = sorted(cosignatures, key=lambda c: (len(c[0]), c[0]))
    sigs = b"".join(bytes([len(i)]) + i + len(s).to_bytes(2, "big") + s
                    for i, s in cosignatures)
    proof = b"".join(path)
    return (len(extensions).to_bytes(2, "big") + extensions +
            start.to_bytes(6, "big") + end.to_bytes(6, "big") +
            len(proof).to_bytes(2, "big") + proof +
            len(sigs).to_bytes(3, "big") + sigs)


def certificate(tbs, proof):
    return seq(tbs, ALG_MTC_PROOF, der(0x03, b"\x00" + proof))


def server_extensions(name, ca_id):
    san = seq(oid("2.5.29.17"), der(0x04, seq(der(0x82, name.encode()))))
    # keyUsage digitalSignature, critical.
    ku = seq(oid("2.5.29.15"), der(0x01, b"\xff"),
             der(0x04, der(0x03, b"\x07\x80")))
    eku = seq(oid("2.5.29.37"), der(0x04, seq(oid("1.3.6.1.5.5.7.3.1"))))
    # authorityKeyIdentifier: the CA ID, matching the CA's SKID.
    akid = seq(oid("2.5.29.35"), der(0x04, seq(der(0x80, tai(ca_id)))))
    return der(0xA3, seq(san, ku, eku, akid))


def mtc_ca_certificate(ca_id, spki, not_before, not_after):
    """Merkle Tree CA certificate - Section 5.5. Unsigned per RFC 9925."""
    bc = seq(oid("2.5.29.19"), der(0x01, b"\xff"),
             der(0x04, seq(der(0x01, b"\xff"))))
    # keyUsage keyCertSign and cRLSign, critical.
    ku = seq(oid("2.5.29.15"), der(0x01, b"\xff"),
             der(0x04, der(0x03, b"\x01\x06")))
    mtc_ca = seq(ALG_ECDSA_SHA256, der_uint(1 << 48),
                 der_uint((1 << 64) - 1))
    # subjectKeyIdentifier: the CA ID (Section 5.5).
    skid = seq(oid("2.5.29.14"), der(0x04, der(0x04, tai(ca_id))))
    ext = seq(oid("1.3.6.1.5.5.7.1.38"), der(0x01, b"\xff"),
              der(0x04, mtc_ca))
    name = tai_name(ca_id)
    tbs = seq(der(0xA0, der_uint(2)), der_uint(1), ALG_UNSIGNED, name,
              validity(not_before, not_after), name, spki,
              der(0xA3, seq(bc, ku, ext, skid)))
    return seq(tbs, ALG_UNSIGNED, der(0x03, b"\x00"))


def write(out_dir, name, data):
    with open(os.path.join(out_dir, name), "wb") as f:
        f.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("-o", "--out", default=os.path.dirname(
        os.path.abspath(__file__)), help="output directory")
    parser.add_argument("--days", type=int, default=730,
                        help="validity period in days (default 730)")
    args = parser.parse_args()

    now = datetime.datetime.now(datetime.timezone.utc).replace(
        hour=0, minute=0, second=0, microsecond=0)
    not_before = now - datetime.timedelta(days=1)
    not_after = now + datetime.timedelta(days=args.days)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    witness_key = ec.generate_private_key(ec.SECP256R1())
    server_key = ec.generate_private_key(ec.SECP256R1())

    log_id = "%s.0.%d" % (CA_ID, LOG_NUMBER)
    serial = (LOG_NUMBER << 48) | ENTRY_INDEX
    fields = {
        "version": der(0xA0, der_uint(2)),
        "serial": der_uint(serial),
        "issuer": tai_name(CA_ID),
        "validity": validity(not_before, not_after),
        "subject": cn_name(SERVER_NAME),
        "spki": spki_der(server_key),
        "extensions": server_extensions(SERVER_NAME, CA_ID),
    }

    # The issuance log.
    entries = [null_entry() for _ in range(LOG_SIZE)]
    entries[ENTRY_INDEX] = tbs_cert_entry(fields)
    leaves = [H(b"\x00" + e) for e in entries]

    # Standalone certificate: the subtree covering ENTRY_INDEX among those
    # added since the previous checkpoint, signed by the CA and the witness.
    covering = [s for s in find_subtrees(PREV_CHECKPOINT, LOG_SIZE)
                if s[0] <= ENTRY_INDEX < s[1]][0]
    start, end = covering
    assert is_valid_subtree(start, end)
    subtree_hash = mth(leaves, start, end)
    path = inclusion_path(leaves, ENTRY_INDEX, start, end)
    cosigs = []
    for cid, key in ((CA_ID, ca_key), (WITNESS_ID, witness_key)):
        msg = cosigned_subtree(cid, log_id, start, end, subtree_hash)
        cosigs.append((tai(cid), key.sign(msg, ec.ECDSA(hashes.SHA256()))))
    tbs = tbs_certificate(fields)
    standalone = certificate(tbs, mtc_proof(start, end, path, cosigs))

    # Landmark-relative certificate: landmark 0 has tree size 0, so landmark
    # 1's subtrees cover [0, LANDMARK_TREE_SIZE) - Section 6.4.
    landmark_subtrees = [s for s in find_subtrees(0, LANDMARK_TREE_SIZE)
                         if s[0] < s[1]]
    lstart, lend = [s for s in landmark_subtrees
                    if s[0] <= ENTRY_INDEX < s[1]][0]
    lpath = inclusion_path(leaves, ENTRY_INDEX, lstart, lend)
    landmark = certificate(tbs, mtc_proof(lstart, lend, lpath, []))

    ca_spki = spki_der(ca_key)
    ca_cert = mtc_ca_certificate(CA_ID, ca_spki, not_before, not_after)
    witness_spki = spki_der(witness_key)
    server_key_der = server_key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())

    out = args.out
    os.makedirs(out, exist_ok=True)
    write(out, "ca-cert.der", ca_cert)
    write(out, "ca-cert.pem", pem("CERTIFICATE", ca_cert))
    write(out, "witness-pub.der", witness_spki)
    write(out, "witness-pub.pem", pem("PUBLIC KEY", witness_spki))
    write(out, "server-cert.der", standalone)
    write(out, "server-cert.pem", pem("CERTIFICATE", standalone))
    write(out, "server-landmark-cert.der", landmark)
    write(out, "server-landmark-cert.pem", pem("CERTIFICATE", landmark))
    write(out, "server-key.der", server_key_der)
    write(out, "server-key.pem", pem("PRIVATE KEY", server_key_der))

    lines = ["# Trusted subtrees of CA %s: landmark %d of log %d." %
             (CA_ID, LANDMARK, LOG_NUMBER),
             "# <log number> <start> <end> <subtree hash, hex>"]
    for s, e in landmark_subtrees:
        lines.append("%d %d %d %s" % (LOG_NUMBER, s, e,
                                      mth(leaves, s, e).hex()))
    write(out, "trusted-subtrees.txt", ("\n".join(lines) + "\n").encode())

    print("CA %s, log %d: entry %d (serial 0x%x)" %
          (CA_ID, LOG_NUMBER, ENTRY_INDEX, serial))
    print("  standalone:        subtree [%d, %d), cosigners %s, %s" %
          (start, end, CA_ID, WITNESS_ID))
    print("  landmark-relative: subtree [%d, %d) of landmark %d" %
          (lstart, lend, LANDMARK))
    print("Wrote files to %s" % out)


if __name__ == "__main__":
    main()
