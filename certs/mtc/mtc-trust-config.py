#!/usr/bin/env python3
#
# mtc-trust-config.py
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

"""Build relying party trust material for a Merkle Tree CA.

Writes what examples/mtc/mtc_client needs to trust one Merkle Tree CA
(draft-ietf-plants-merkle-tree-certs) from a published cosigner list, such as
Chrome's:

  <ca-id>-ca.pem                Merkle Tree CA certificate (Section 5.5),
                                unsigned (RFC 9925), for -A.
  <mirror-id>-mirror.pem        Public key of each mirror, for -W.
  <ca-id>-log<n>-subtrees.txt   The log's active landmark subtrees, for -L.

Nothing downloaded is trusted until it is checked:

  1. Each key must match the SHA-256 fingerprint in the cosigner list.
  2. The log's latest checkpoint must be signed by the CA and by at least
     --quorum of the listed mirrors (Section 5.3.1 signatures).
  3. The landmark list must strictly follow Section 6.4.3.
  4. Each active landmark subtree hash is computed from the log's tiles and
     proven consistent with the signed checkpoint with a subtree consistency
     proof (Sections 4.4 and 7.4), so the tiles need not be trusted.

The subtrees file goes stale as landmarks expire: run this again to refresh
it. The cosigner list itself is trusted as given; a list fetched over HTTPS
is only as trustworthy as its server.

Requires Python 3 and the 'cryptography' package (version 45 or later for
ML-DSA). It is independent of wolfSSL.

Example, for TrustAsia's test CA 44494.3.1.4:

  ./mtc-trust-config.py 44494.3.1.4 -o trustasia
"""

import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
except ImportError:
    sys.exit("mtc-trust-config.py needs the Python 'cryptography' package")
try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:
    mldsa = None

DEFAULT_COSIGNERS = "https://www.gstatic.com/mtcs/cosigners/v1/cosigners.json"
DEFAULT_KEYS = "https://www.gstatic.com/mtcs/cosigners/v1/cosigners.pem"
OID_PREFIX = "oid/1.3.6.1.4.1."
USER_AGENT = "wolfssl-mtc-trust-config"
TILE_HEIGHT = 8
TILE_WIDTH = 1 << TILE_HEIGHT
HASH_SZ = 32


class TrustError(Exception):
    pass


# ----------------------------------------------------------------------------
# Fetching

def fetch(src, what):
    """Read a URL or a local file."""
    if re.match(r"^https?://", src):
        req = urllib.request.Request(src, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            raise TrustError("%s: HTTP %d from %s" % (what, e.code, src))
        except urllib.error.URLError as e:
            raise TrustError("%s: cannot fetch %s: %s" % (what, src, e.reason))
    try:
        with open(src, "rb") as f:
            return f.read()
    except OSError as e:
        raise TrustError("%s: %s" % (what, e))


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


def der_time(t):
    """UTCTime before 2050, GeneralizedTime after (RFC 5280 4.1.2.5)."""
    if t.year < 2050:
        return der(0x17, t.strftime("%y%m%d%H%M%SZ").encode())
    return der(0x18, t.strftime("%Y%m%d%H%M%SZ").encode())


def pem(label, data):
    b = base64.b64encode(data).decode()
    lines = [b[i:i + 64] for i in range(0, len(b), 64)]
    return ("-----BEGIN %s-----\n%s\n-----END %s-----\n" %
            (label, "\n".join(lines), label)).encode()


# ----------------------------------------------------------------------------
# Trust anchor IDs (draft-ietf-tls-trust-anchor-ids Section 4)

def check_tai(ascii_id):
    if not re.match(r"^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*$", ascii_id):
        raise TrustError("invalid trust anchor ID %r" % ascii_id)
    return ascii_id


def tai_name(ascii_id):
    """Name with one id-rdna-trustAnchorID attribute (a RELATIVE-OID)."""
    rel = b"".join(base128(int(x)) for x in ascii_id.split("."))
    return seq(der(0x31, seq(oid("1.3.6.1.5.5.7.25.3"), der(0x0D, rel))))


# ----------------------------------------------------------------------------
# Keys and signatures

# Signature algorithm of each supported key: (AlgorithmIdentifier,
# mtc_client -W name).
MLDSA_ALGS = {
    44: (seq(oid("2.16.840.1.101.3.4.3.17")), "mldsa44"),
    65: (seq(oid("2.16.840.1.101.3.4.3.18")), "mldsa65"),
    87: (seq(oid("2.16.840.1.101.3.4.3.19")), "mldsa87"),
}
ECDSA_ALGS = {
    "secp256r1": (seq(oid("1.2.840.10045.4.3.2")), "ecdsa-sha256",
                  hashes.SHA256),
    "secp384r1": (seq(oid("1.2.840.10045.4.3.3")), "ecdsa-sha384",
                  hashes.SHA384),
    "secp521r1": (seq(oid("1.2.840.10045.4.3.4")), "ecdsa-sha512",
                  hashes.SHA512),
}


class Cosigner:
    def __init__(self, entry, spki):
        self.id = check_tai(entry["base_id"])
        self.name = entry.get("friendly_name", self.id)
        self.spki = spki
        try:
            self.key = serialization.load_der_public_key(spki)
        except (ValueError, TypeError) as e:
            raise TrustError("%s: unsupported key: %s" % (self.name, e))
        self.alg_id, self.alg_name, self.hash = self._alg()

    def _alg(self):
        if isinstance(self.key, ed25519.Ed25519PublicKey):
            return seq(oid("1.3.101.112")), "ed25519", None
        if isinstance(self.key, ec.EllipticCurvePublicKey):
            alg = ECDSA_ALGS.get(self.key.curve.name)
            if alg is not None:
                return alg
        if mldsa is not None:
            for level, cls in ((44, "MLDSA44PublicKey"),
                               (65, "MLDSA65PublicKey"),
                               (87, "MLDSA87PublicKey")):
                if isinstance(self.key, getattr(mldsa, cls, ())):
                    return MLDSA_ALGS[level] + (None,)
        raise TrustError("%s: unsupported key type %s" %
                         (self.name, type(self.key).__name__))

    def verify(self, sig, msg):
        try:
            if self.hash is not None:
                self.key.verify(sig, msg, ec.ECDSA(self.hash()))
            else:
                self.key.verify(sig, msg)
        except InvalidSignature:
            return False
        return True


def load_keys(text):
    """Map SHA-256 fingerprint to SPKI DER, checking each fingerprint."""
    keys = {}
    blocks = re.findall(r"-----BEGIN PUBLIC KEY-----\s*(.*?)\s*"
                        r"-----END PUBLIC KEY-----", text, re.S)
    for b64 in blocks:
        spki = base64.b64decode("".join(b64.split()))
        keys[hashlib.sha256(spki).hexdigest()] = spki
    return keys


def current_state(entry):
    history = sorted(entry.get("state_history", []),
                     key=lambda h: h.get("state_start", ""))
    return history[-1] if history else {}


def cosigned_subtree(cosigner_id, log_origin, timestamp, start, end, h):
    """CosignedSubtree - Section 5.3.1."""
    name = (OID_PREFIX + cosigner_id).encode()
    origin = log_origin.encode()
    return (b"subtree/v1\n\x00" +
            bytes([len(name)]) + name +
            timestamp.to_bytes(8, "big") +
            bytes([len(origin)]) + origin +
            start.to_bytes(8, "big") + end.to_bytes(8, "big") + h)


# ----------------------------------------------------------------------------
# Merkle trees (Section 4)

def H(data):
    return hashlib.sha256(data).digest()


def largest_pow2_below(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def is_valid_subtree(start, end):
    """Section 4.1, including empty subtrees."""
    if start > end:
        return False
    n = end - start
    if n > (1 << 63):
        return start == 0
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
    return (start & ~((1 << left_split) - 1), mid), (mid, end)


def verify_subtree_consistency(n, start, end, proof, node_hash, root_hash):
    """Verify a subtree consistency proof - Section 4.4.3."""
    if not is_valid_subtree(start, end) or end > n:
        return False
    if start == end:
        return not proof and node_hash == H(b"")
    proof = list(proof)
    fn, sn, tn = start, end - 1, n - 1
    if sn == tn:
        while fn != sn:
            fn, sn, tn = fn >> 1, sn >> 1, tn >> 1
    else:
        while fn != sn and (sn & 1):
            fn, sn, tn = fn >> 1, sn >> 1, tn >> 1
    if fn == sn:
        fr = sr = node_hash
    else:
        if not proof:
            return False
        fr = sr = proof.pop(0)
    for c in proof:
        if tn == 0:
            return False
        if (sn & 1) or sn == tn:
            if fn < sn:
                fr = H(b"\x01" + c + fr)
            sr = H(b"\x01" + c + sr)
            while not (sn & 1) and sn != 0:
                fn, sn, tn = fn >> 1, sn >> 1, tn >> 1
        else:
            sr = H(b"\x01" + sr + c)
        fn, sn, tn = fn >> 1, sn >> 1, tn >> 1
    return tn == 0 and fr == node_hash and sr == root_hash


class TileLog:
    """Hashes of a tlog-tiles log (c2sp.org/tlog-tiles) of a given size.
    Tiles are fetched as needed; they need not be trusted, as every hash
    used is checked against the signed checkpoint."""

    def __init__(self, prefix, size):
        self.prefix = prefix
        self.size = size
        self.tiles = {}

    @staticmethod
    def _index(n):
        s = "%03d" % (n % 1000)
        n //= 1000
        while n > 0:
            s = "x%03d/%s" % (n % 1000, s)
            n //= 1000
        return s

    def _tile(self, level, index):
        key = (level, index)
        if key in self.tiles:
            return self.tiles[key]
        count = self.size >> (TILE_HEIGHT * level)
        width = min(TILE_WIDTH, count - index * TILE_WIDTH)
        if width <= 0:
            raise TrustError("tile %d/%d is beyond the tree" % (level, index))
        url = "%s/tile/%d/%s" % (self.prefix, level, self._index(index))
        try:
            data = fetch(url + ("" if width == TILE_WIDTH else
                                ".p/%d" % width), "tile")
        except TrustError:
            if width == TILE_WIDTH:
                raise
            # The log has grown: the partial tile may be replaced by a full
            # one, which starts with the same hashes.
            data = fetch(url, "tile")
        if len(data) < width * HASH_SZ:
            raise TrustError("tile %d/%d is too short" % (level, index))
        hashes_ = [data[i * HASH_SZ:(i + 1) * HASH_SZ] for i in range(width)]
        self.tiles[key] = hashes_
        return hashes_

    def _node(self, height, index):
        """Hash of the full node at height covering leaves
        [index << height, (index + 1) << height)."""
        level, sub = divmod(height, TILE_HEIGHT)
        first = index << sub
        hs = self._tile(level, first // TILE_WIDTH)
        off = first % TILE_WIDTH
        layer = hs[off:off + (1 << sub)]
        if len(layer) != (1 << sub):
            raise TrustError("node %d/%d is not in the log" % (height, index))
        while len(layer) > 1:
            layer = [H(b"\x01" + layer[i] + layer[i + 1])
                     for i in range(0, len(layer), 2)]
        return layer[0]

    def mth(self, start, end):
        """MTH(D[start:end]) of a subtree of the tree."""
        n = end - start
        if n == 0:
            return H(b"")
        if n & (n - 1) == 0:
            height = n.bit_length() - 1
            return self._node(height, start >> height)
        k = largest_pow2_below(n)
        return H(b"\x01" + self.mth(start, start + k) +
                 self.mth(start + k, end))

    def subtree_proof(self, start, end):
        """SUBTREE_PROOF(start, end, D_n) - Section 4.4.1."""
        if start == end:
            return []
        return self._subproof(start, end, 0, self.size, True)

    def _subproof(self, start, end, lo, hi, omit):
        if start == lo and end == hi:
            return [] if omit else [self.mth(lo, hi)]
        k = largest_pow2_below(hi - lo)
        if end <= lo + k:
            return (self._subproof(start, end, lo, lo + k, omit) +
                    [self.mth(lo + k, hi)])
        if lo + k <= start:
            return (self._subproof(start, end, lo + k, hi, omit) +
                    [self.mth(lo, lo + k)])
        return (self._subproof(lo + k, end, lo + k, hi, False) +
                [self.mth(lo, lo + k)])


# ----------------------------------------------------------------------------
# Checkpoints and landmarks

def parse_checkpoint(text, origin):
    """A signed note (c2sp.org/signed-note) holding a checkpoint
    (c2sp.org/tlog-checkpoint). Returns the size, root hash and the
    signatures by cosigner name."""
    if not text.endswith("\n"):
        raise TrustError("checkpoint does not end with a newline")
    body, sep, sigs = text.partition("\n\n")
    if not sep:
        raise TrustError("checkpoint has no signatures")
    lines = body.split("\n")
    if len(lines) < 3:
        raise TrustError("checkpoint body is too short")
    if lines[0] != origin:
        raise TrustError("checkpoint is for %r, expected %r" %
                         (lines[0], origin))
    if not re.match(r"^(0|[1-9][0-9]*)$", lines[1]):
        raise TrustError("invalid checkpoint tree size")
    size = int(lines[1])
    try:
        root = base64.b64decode(lines[2], validate=True)
    except ValueError:
        root = b""
    if len(root) != HASH_SZ:
        raise TrustError("invalid checkpoint root hash")
    found = {}
    for line in sigs.rstrip("\n").split("\n"):
        m = re.match(r"^— (\S+) (\S+)$", line)
        if m is None:
            raise TrustError("malformed checkpoint signature line")
        try:
            raw = base64.b64decode(m.group(2), validate=True)
        except ValueError:
            continue
        # key ID (4) || timestamp (8) || signature
        if len(raw) > 12:
            found.setdefault(m.group(1), []).append(
                (int.from_bytes(raw[4:12], "big"), raw[12:]))
    return size, root, found


def parse_landmarks(text, now):
    """The landmark list format of Section 6.4.3. Returns
    [(number, tree size, expiry)] newest first."""
    dec = r"(0|[1-9][0-9]*)"
    if not text.endswith("\n"):
        raise TrustError("landmarks: does not end with a newline")
    lines = text[:-1].split("\n")
    if not re.match("^%s$" % dec, lines[0]):
        raise TrustError("landmarks: invalid header")
    latest = int(lines[0])
    if latest > (1 << 48) - 1:
        raise TrustError("landmarks: landmark number too large")
    if len(lines) - 1 > latest + 1:
        raise TrustError("landmarks: too many lines")
    out = []
    for i, line in enumerate(lines[1:]):
        m = re.match("^%s %s$" % (dec, dec), line)
        if m is None:
            raise TrustError("landmarks: invalid line %r" % line)
        size, expiry = int(m.group(1)), int(m.group(2))
        if size > (1 << 48) - 1:
            raise TrustError("landmarks: tree size too large")
        if out and not (size < out[-1][1] and expiry <= out[-1][2]):
            raise TrustError("landmarks: not in decreasing order")
        out.append((latest - i, size, expiry))
    if not out or all(expiry > now for _, _, expiry in out):
        raise TrustError("landmarks: no expired landmark")
    return out


# ----------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        epilog="See the top of this script for what is checked.")
    parser.add_argument("ca", help="CA ID, e.g. 44494.3.1.4")
    parser.add_argument("-o", "--out", default=".",
                        help="output directory (default: current directory)")
    parser.add_argument("--log", type=int,
                        help="log number (default: the CA's min_log_number)")
    parser.add_argument("--quorum", type=int, default=1,
                        help="mirror signatures the checkpoint needs besides "
                             "the CA's (default 1)")
    parser.add_argument("--cosigners", default=DEFAULT_COSIGNERS,
                        help="cosigner list, URL or file (default: %s)" %
                             DEFAULT_COSIGNERS)
    parser.add_argument("--keys", default=DEFAULT_KEYS,
                        help="cosigner keys, URL or file (default: %s)" %
                             DEFAULT_KEYS)
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="also print the consistency proofs")
    args = parser.parse_args()

    try:
        run(args)
    except TrustError as e:
        sys.exit("error: %s" % e)


def run(args):
    now = int(time.time())
    ca_id = check_tai(args.ca)

    # Cosigners, with keys checked against their fingerprints.
    try:
        listing = json.loads(fetch(args.cosigners, "cosigner list"))
    except ValueError as e:
        raise TrustError("cosigner list: %s" % e)
    keys = load_keys(fetch(args.keys, "cosigner keys").decode("ascii"))

    def cosigner(entry):
        spki = keys.get(entry.get("key_sha256", "").lower())
        if spki is None:
            raise TrustError("%s: no key with SHA-256 %s" %
                             (entry.get("base_id"), entry.get("key_sha256")))
        return Cosigner(entry, spki)

    issuers = [e for e in listing.get("issuers", [])
               if e.get("base_id") == ca_id]
    if not issuers:
        raise TrustError("CA %s is not in the cosigner list" % ca_id)
    ca_entry = issuers[0]
    state = current_state(ca_entry)
    if state.get("state") != "USABLE":
        raise TrustError("CA %s is %s" % (ca_id, state.get("state")))
    spec = ca_entry.get("spec_version")
    if spec not in ("DRAFT07", "DRAFT08"):
        raise TrustError("CA %s uses %s, not draft-07/08" % (ca_id, spec))
    ca = cosigner(ca_entry)
    mirrors = [cosigner(e) for e in listing.get("mirrors", [])
               if current_state(e).get("state") == "USABLE"]

    log = args.log if args.log is not None else \
        int(ca_entry.get("min_log_number", 1))
    if not 1 <= log <= 0xFFFF:
        raise TrustError("invalid log number %d" % log)
    log_id = "%s.0.%d" % (ca_id, log)
    prefix = "%s/%d" % (ca_entry["base_url"].rstrip("/"), log)
    print("%s (%s), log %d at %s" % (ca.name, ca_id, log, prefix))

    # The checkpoint, signed by the CA and a quorum of mirrors.
    size, root, sigs = parse_checkpoint(
        fetch(prefix + "/checkpoint", "checkpoint").decode("utf-8"),
        OID_PREFIX + log_id)

    def signed_by(c):
        for ts, sig in sigs.get(OID_PREFIX + c.id, []):
            msg = cosigned_subtree(c.id, OID_PREFIX + log_id, ts, 0, size,
                                   root)
            if c.verify(sig, msg):
                return ts
        return None

    ts = signed_by(ca)
    if ts is None:
        raise TrustError("checkpoint is not signed by the CA")
    print("Checkpoint: tree size %d, signed by the CA %s" %
          (size, time.strftime("at %Y-%m-%d %H:%M UTC", time.gmtime(ts))
           if ts else "(no timestamp)"))
    if args.verbose:
        print("  root %s" % root.hex())
    signers = []
    for m in mirrors:
        if signed_by(m) is not None:
            signers.append(m)
            print("  and by mirror %s (%s)" % (m.name, m.id))
    if len(signers) < args.quorum:
        raise TrustError("checkpoint has %d mirror signature(s), %d needed" %
                         (len(signers), args.quorum))

    # Active landmarks and their subtrees, proven consistent with it.
    landmarks = parse_landmarks(
        fetch(prefix + "/landmarks", "landmarks").decode("ascii"), now)
    tiles = TileLog(prefix, size)
    subtrees = []
    for i, (number, lsize, expiry) in enumerate(landmarks):
        if expiry <= now:
            break
        prev = landmarks[i + 1][1]
        if lsize > size:
            raise TrustError("landmark %d is newer than the checkpoint" %
                             number)
        for start, end in find_subtrees(prev, lsize):
            if start == end:
                continue
            node = tiles.mth(start, end)
            proof = tiles.subtree_proof(start, end)
            if not verify_subtree_consistency(size, start, end, proof, node,
                                              root):
                raise TrustError("landmark %d subtree [%d, %d) is not "
                                 "consistent with the checkpoint" %
                                 (number, start, end))
            subtrees.append((number, expiry, start, end, node))
            if args.verbose:
                print("  landmark %d [%d, %d) %s proof %s" %
                      (number, start, end, node.hex(),
                       "".join(p.hex() for p in proof) or "-"))
    numbers = sorted({s[0] for s in subtrees})
    if not numbers:
        print("Active landmarks: none")
    elif len(numbers) <= 4:
        print("Active landmarks: %s" % ", ".join(str(n) for n in numbers))
    else:
        print("Active landmarks: %d, from %d to %d (%d subtrees)" %
              (len(numbers), numbers[0], numbers[-1], len(subtrees)))

    # Write the files.
    os.makedirs(args.out, exist_ok=True)

    min_serial = log << 48
    usable = [h.get("state_start", "") for h in ca_entry["state_history"]
              if h.get("state") == "USABLE"]
    try:
        not_before = datetime.datetime.strptime(min(usable),
                                                "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        not_before = datetime.datetime(1970, 1, 1)
    not_after = datetime.datetime(9999, 12, 31, 23, 59, 59)
    name = tai_name(ca_id)
    bc = seq(oid("2.5.29.19"), der(0x01, b"\xff"),
             der(0x04, seq(der(0x01, b"\xff"))))
    ku = seq(oid("2.5.29.15"), der(0x01, b"\xff"),
             der(0x04, der(0x03, b"\x01\x06")))
    mtc = seq(oid("1.3.6.1.5.5.7.1.38"), der(0x01, b"\xff"),
              der(0x04, seq(ca.alg_id, der_uint(min_serial),
                            der_uint((1 << 64) - 1))))
    # subjectKeyIdentifier: the CA ID (Section 5.5), which certificates name
    # in their authority key identifier.
    skid = seq(oid("2.5.29.14"), der(0x04, der(0x04, b"".join(
        base128(int(x)) for x in ca_id.split(".")))))
    unsigned = seq(oid("1.3.6.1.5.5.7.6.36"))
    tbs = seq(der(0xA0, der_uint(2)), der_uint(1), unsigned, name,
              seq(der_time(not_before), der_time(not_after)), name, ca.spki,
              der(0xA3, seq(bc, ku, mtc, skid)))
    ca_file = os.path.join(args.out, "%s-ca.pem" % ca_id)
    with open(ca_file, "wb") as f:
        f.write(pem("CERTIFICATE", seq(tbs, unsigned, der(0x03, b"\x00"))))

    mirror_files = []
    for m in mirrors:
        path = os.path.join(args.out, "%s-mirror.pem" % m.id)
        with open(path, "wb") as f:
            f.write(pem("PUBLIC KEY", m.spki))
        mirror_files.append((m, path))

    sub_file = os.path.join(args.out, "%s-log%d-subtrees.txt" % (ca_id, log))
    with open(sub_file, "w") as f:
        f.write("# %s (%s), log %d: active landmark subtrees.\n" %
                (ca.name, ca_id, log))
        f.write("# Consistent with the checkpoint of tree size %d signed by "
                "the CA and %s.\n" %
                (size, ", ".join(m.id for m in signers) or "no mirror"))
        f.write("# <log number> <start> <end> <subtree hash>\n")
        for number, expiry, start, end, node in subtrees:
            f.write("# landmark %d, expires %s\n" % (number, time.strftime(
                "%Y-%m-%d %H:%M UTC", time.gmtime(expiry))))
            f.write("%d %d %d %s\n" % (log, start, end, node.hex()))

    print("Wrote %s, %s and %d mirror key(s)" %
          (ca_file, sub_file, len(mirror_files)))
    if subtrees:
        first = min(subtrees, key=lambda s: s[1])
        print("Landmarks expire from %s: run again before then." %
              time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(first[1])))
    latest = max((s[0] for s in subtrees), default=None)
    cmd = ["./examples/mtc/mtc_client -h <host> -p 443", "-A " + ca_file]
    cmd += ["-W %s,%s,%s" % (m.id, m.alg_name, p) for m, p in mirror_files]
    if args.quorum > 0:
        cmd.append("-q %d" % args.quorum)
    cmd.append("-L " + sub_file)
    if latest is not None:
        cmd.append("-T %s.2.%d.%d" % (ca_id, log, latest))
    print("\nTo connect:\n  " + " \\\n      ".join(cmd))
    if ca_entry.get("realm") == "UNTRUSTED_VALIDATION_ONLY":
        print("\nNote: the cosigner list marks this CA as "
              "UNTRUSTED_VALIDATION_ONLY: for testing, not for real trust.")


if __name__ == "__main__":
    main()
