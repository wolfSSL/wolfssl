#!/usr/bin/env python3
# wycheproof.py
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
"""Run the Project Wycheproof test vectors against wolfCrypt.

    wycheproof.py --driver ./wycheproof_driver --vectors wycheproof/testvectors_v1

Each vector file is mapped to operations of wycheproof_driver (a small C
program linked with wolfSSL), and every test's outcome is compared with
the vector's "result":

    valid       wolfCrypt must accept it and produce the expected output
    invalid     wolfCrypt must reject it
    acceptable  either outcome passes (both are counted)

Known, reviewed deviations are listed in expected_failures.txt with the
reason for each. The run fails on any other failure, and also on a listed
deviation that no longer fails, so that the list stays accurate.

Only the Python standard library is used.
"""

import argparse
import concurrent.futures
import fnmatch
import json
import os
import re
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))


# ------------------------------------------------------------ driver ---

class Driver:
    """One wycheproof_driver process; one request line, one reply line."""

    def __init__(self, path):
        self.p = subprocess.Popen([path], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True,
                                  bufsize=1)

    def call(self, *args, extra_lines=()):
        line = " ".join(a if a != "" else "-" for a in args)
        self.p.stdin.write(line + "\n")
        for e in extra_lines:
            self.p.stdin.write(e + "\n")
        self.p.stdin.flush()
        reply = self.p.stdout.readline()
        if not reply:
            raise RuntimeError("driver exited on: " + line[:200])
        parts = reply.split()
        if parts[0] == "OK":
            return Reply(True, ["" if x == "-" else x for x in parts[1:]])
        return Reply(False, parts[1:])

    def close(self):
        self.p.stdin.close()
        self.p.wait()


class Reply:
    def __init__(self, ok, vals):
        self.ok = ok
        self.vals = vals

    @property
    def unsupported(self):
        return not self.ok and self.vals[:1] == ["UNSUPPORTED"]

    @property
    def accepted(self):
        """For verify operations: OK 01 means the signature is valid."""
        return self.ok and self.vals[:1] == ["01"]

    def __getitem__(self, i):
        return self.vals[i]


class Unsupported(Exception):
    """The test (or file) exercises something wolfCrypt does not offer."""


# Outcome of one test: True = accepted with the expected output, False =
# rejected, or a string = accepted but with a wrong output (always a failure).

def require(reply):
    if reply.unsupported:
        raise Unsupported("not compiled in")
    return reply


def h(s):
    """Wycheproof hex fields may be absent or empty."""
    return s if s else ""


def same(value, t, key, why):
    """Accepted with the expected output; a missing field (common in
    invalid tests) only requires acceptance."""
    if key not in t or t[key] is None:
        return True
    return True if value == t[key] else why


def strip_leading_zeros(hexstr):
    s = hexstr.lstrip("0")
    if len(s) % 2:
        s = "0" + s
    return s


def ascii_hex(s):
    return s.encode().hex()


# ---------------------------------------------------------- handlers ---

AEAD_ALGS = {
    "aes_gcm": "AES-GCM",
    "aes_ccm": "AES-CCM",
    "aes_eax": "AES-EAX",
    "chacha20_poly1305": "CHACHA20-POLY1305",
    "xchacha20_poly1305": "XCHACHA20-POLY1305",
    "ascon_sp800_232_aead128": "ASCON-AEAD128",
    "aead_aes_siv_cmac": "AEAD-AES-SIV-CMAC",
}


def aead(d, alg, g, t):
    r = require(d.call("AEAD", alg, "D", t["key"], h(t["iv"]), h(t["aad"]),
                       h(t["ct"]), h(t["tag"])))
    if not r.ok:
        return False
    if same(r[0], t, "msg", 0) is not True:
        return "decrypted to the wrong plaintext"
    if t["result"] != "invalid":
        e = d.call("AEAD", alg, "E", t["key"], h(t["iv"]), h(t["aad"]),
                   h(t["msg"]), str(len(t["tag"]) // 2))
        if not e.ok:
            return "decrypts, but encrypt fails (%s)" % " ".join(e.vals)
        if e[0] != t["ct"] or e[1] != t["tag"]:
            return "encrypt gives a different ciphertext or tag"
    return True


def daead(d, g, t):
    r = require(d.call("DAEAD", "D", t["key"], h(t["aad"]), h(t["ct"])))
    if not r.ok:
        return False
    if same(r[0], t, "msg", 0) is not True:
        return "decrypted to the wrong plaintext"
    if t["result"] != "invalid":
        e = d.call("DAEAD", "E", t["key"], h(t["aad"]), h(t["msg"]))
        if not e.ok or e[0] != t["ct"]:
            return "encrypt gives a different result"
    return True


def ind_cpa(d, op, alg, g, t):
    args = [op] + ([alg] if alg else [])
    iv = h(t["iv"])
    if op == "XTS" and len(iv) < 32:
        # A short XTS IV is the low-order bytes of the little-endian
        # 128-bit tweak (IEEE 1619 data unit number).
        iv = iv + "0" * (32 - len(iv))
    r = require(d.call(*args, "D", t["key"], iv, h(t["ct"])))
    if not r.ok:
        return False
    if same(r[0], t, "msg", 0) is not True:
        return "decrypted to the wrong plaintext"
    if t["result"] != "invalid":
        e = d.call(*args, "E", t["key"], iv, h(t["msg"]))
        if not e.ok or e[0] != t["ct"]:
            return "encrypt gives a different ciphertext"
    return True


def keywrap(d, g, t):
    r = require(d.call("KW", "U", t["key"], h(t["ct"])))
    if not r.ok:
        return False
    if same(r[0], t, "msg", 0) is not True:
        return "unwrapped to the wrong key"
    if t["result"] != "invalid":
        e = d.call("KW", "W", t["key"], h(t["msg"]))
        if not e.ok or e[0] != t["ct"]:
            return "wrap gives a different result"
    return True


def mac(d, alg, g, t):
    r = require(d.call("MAC", alg, h(t["key"]), h(t["msg"]),
                       str(g["tagSize"] // 8)))
    return r.ok and r[0] == t.get("tag")


def gmac(d, g, t):
    return require(d.call("GMAC", t["key"], h(t["iv"]), h(t["msg"]),
                          h(t["tag"]))).accepted


def hkdf(d, hashname, g, t):
    r = require(d.call("HKDF", hashname, h(t["ikm"]), h(t["salt"]),
                       h(t["info"]), str(t["size"])))
    if not r.ok:
        return False
    return same(r[0], t, "okm", "wrong output")


def pbkdf2(d, hashname, g, t):
    r = require(d.call("PBKDF2", hashname, h(t["password"]), h(t["salt"]),
                       str(t["iterationCount"]), str(t["dkLen"])))
    if not r.ok:
        return False
    return same(r[0], t, "dk", "wrong output")


def stream(d, g, t):
    alg = "XCHACHA20" if g["algorithm"] == "XChaCha20" else "CHACHA20"
    r = require(d.call("STREAM", alg, t["key"], t["iv"], t["initialCounter"],
                       h(t["msg"])))
    if not r.ok:
        return False
    return same(r[0], t, "ct", "wrong keystream")


def wolf_curve(name):
    return {"curve25519": "X25519", "curve448": "X448"}.get(name,
                                                            name.upper())


def check_curve(d, name):
    if not d.call("CURVE", wolf_curve(name)).ok:
        raise Unsupported("curve %s not compiled in" % name)


def ecdh(d, fmt, g, t):
    check_curve(d, g["curve"])
    if fmt == "PEM":
        priv, pub = ascii_hex(t["private"]), ascii_hex(t["public"])
    else:
        priv, pub = strip_leading_zeros(t["private"]), h(t["public"])
    r = require(d.call("ECDH", fmt, wolf_curve(g["curve"]), priv, pub))
    if not r.ok:
        return False
    return same(r[0], t, "shared", "wrong shared secret")


def ecdsa(d, fmt, g, t):
    check_curve(d, g["publicKey"]["curve"])
    return require(d.call("ECDSA", fmt, g["sha"], g["publicKeyDer"],
                          h(t["msg"]), h(t["sig"]))).accepted


def eddsa(d, g, t):
    which = "ED25519" if g["publicKey"]["curve"] == "edwards25519" else "ED448"
    return require(d.call("EDDSA", which, g["publicKey"]["pk"], h(t["msg"]),
                          h(t["sig"]))).accepted


def xdh(d, fmt, g, t):
    if fmt == "PEM":
        priv, pub = ascii_hex(t["private"]), ascii_hex(t["public"])
    else:
        priv, pub = h(t["private"]), h(t["public"])
    r = require(d.call("XDH", fmt, wolf_curve(g["curve"]), priv, pub))
    if not r.ok:
        return False
    return same(r[0], t, "shared", "wrong shared secret")


def rsa_pub(g):
    return g.get("publicKeyDer") or g["publicKeyAsn"]


def rsa_pkcs1_verify(d, g, t):
    return require(d.call("RSAPKCS1V", g["sha"], rsa_pub(g), h(t["msg"]),
                          h(t["sig"]))).accepted


def rsa_pkcs1_sign(d, g, t):
    r = require(d.call("RSAPKCS1S", g["sha"], g["privateKeyPkcs8"],
                       h(t["msg"])))
    if not r.ok:
        return False
    return same(r[0], t, "sig", "different signature")


def rsa_pss_verify(d, g, t):
    if g.get("mgf", "MGF1") != "MGF1":
        raise Unsupported("MGF %s" % g.get("mgf"))
    return require(d.call("RSAPSSV", g["sha"], g["mgfSha"], str(g["sLen"]),
                          rsa_pub(g), h(t["msg"]), h(t["sig"]))).accepted


def rsa_oaep(d, g, t):
    r = require(d.call("RSAOAEPD", g["sha"], g["mgfSha"], g["privateKeyPkcs8"],
                       h(t["label"]), h(t["ct"])))
    if not r.ok:
        return False
    return same(r[0], t, "msg", "decrypted to the wrong message")


def rsa_pkcs1_decrypt(d, g, t):
    r = require(d.call("RSAPKCS1D", g["privateKeyPkcs8"], h(t["ct"])))
    if not r.ok:
        return False
    return same(r[0], t, "msg", "decrypted to the wrong message")


def dsa(d, fmt, g, t):
    return require(d.call("DSAV", fmt, g["sha"], g["publicKeyDer"],
                          h(t["msg"]), h(t["sig"]))).accepted


def primality(d, g, t):
    v = t["value"]
    if v and int(v[0], 16) >= 8:
        # A negative number (two's complement): not prime by definition,
        # and wolfCrypt has no signed input to test.
        raise Unsupported("negative value")
    return require(d.call("PRIME", strip_leading_zeros(v) or "00")).accepted


def mlkem_keygen(d, g, t):
    r = require(d.call("MLKEMKG", g["parameterSet"], t["seed"]))
    if not r.ok:
        return False
    return True if (r[0], r[1]) == (t["ek"], t["dk"]) else "different keys"


def mlkem_encaps(d, g, t):
    r = require(d.call("MLKEMENC", g["parameterSet"], h(t["ek"]), h(t["m"])))
    if not r.ok:
        return False
    if t["result"] == "invalid":
        return True
    return True if (r[0], r[1]) == (t["c"], t["K"]) else "different c or K"


def mlkem_decaps_seed(d, g, t):
    r = require(d.call("MLKEMSDEC", g["parameterSet"], h(t["seed"]),
                       h(t["c"])))
    if not r.ok:
        return False
    if t["result"] == "invalid":
        return True
    return same(r[0], t, "K", "different shared secret")


def mlkem_decaps_dk(d, g, t):
    r = require(d.call("MLKEMDEC", g["parameterSet"], h(t["dk"]), h(t["c"])))
    if not r.ok:
        return False
    if t["result"] == "invalid":
        return True
    return same(r[0], t, "K", "different shared secret")


def mldsa_verify(d, g, t):
    pset = g.get("parameterSet") or mldsa_set(g)
    return require(d.call("MLDSAV", pset, g["publicKey"], h(t["msg"]),
                          h(t.get("ctx", "")), h(t["sig"]))).accepted


def mldsa_set(g):
    """The parameter set is only in the file name (mldsa_44_...)."""
    return "ML-DSA-" + g["_file"].split("_")[1]


def mldsa_sign(d, seeded, g, t):
    pset = g.get("parameterSet") or mldsa_set(g)
    kind, key = ("SEED", g["privateSeed"]) if seeded else ("SK",
                                                            g["privateKey"])
    rnd = t.get("rnd", "00" * 32)
    if "msg" in t:
        r = require(d.call("MLDSAS", pset, kind, key, h(t["msg"]),
                           h(t.get("ctx", "")), rnd))
    elif "mu" in t:
        r = require(d.call("MLDSAMU", pset, kind, key, t["mu"], rnd))
    else:
        raise Unsupported("no message")
    if not r.ok:
        return False
    if "sig" not in t or not t["sig"]:
        return True
    return same(r[0], t, "sig", "different signature")


def hpke_open(d, g, t):
    r = require(d.call("HPKEOPEN", str(g["kemId"]), str(g["kdfId"]),
                       str(g["aeadId"]), t["skRm"], t["pkRm"], t["enc"],
                       h(t["info"]), h(t["aad"]), h(t["ct"])))
    if not r.ok:
        return False
    return same(r[0], t, "pt", "decrypted to the wrong plaintext")


def hpke_sequence(d, g, t):
    msgs = t["decryptions"]
    lines = ["%d %s %s" % (m["sequenceNumber"], h(m["aad"]) or "-",
                           h(m["ct"]) or "-") for m in msgs]
    r = require(d.call("HPKESEQ", str(g["kemId"]), str(g["kdfId"]),
                       str(g["aeadId"]), t["skRm"], t["pkRm"], t["enc"],
                       h(t["info"]), str(len(msgs)), extra_lines=lines))
    if not r.ok:
        return False
    # The test passes only if every message has its expected outcome.
    if len(r.vals) != len(msgs):
        return "driver returned %d results for %d messages" % (len(r.vals),
                                                              len(msgs))
    for m, v in zip(msgs, r.vals):
        opened = not v.startswith("ERR:")
        want = m["result"] != "invalid"
        if opened and (v if v != "-" else "") != h(m["pt"]):
            return "message %d decrypted wrongly" % m["sequenceNumber"]
        if m["result"] != "acceptable" and opened != want:
            return False if want else "message %d accepted" % \
                m["sequenceNumber"]
    return True


# File name pattern -> handler(driver, group, test), or a string giving the
# reason the file is not run. First match wins.
def build_table():
    t = []
    for prefix, alg in AEAD_ALGS.items():
        t.append((prefix + "_test.json",
                  lambda d, g, x, a=alg: aead(d, a, g, x)))
    t += [
        ("aes_siv_cmac_test.json", daead),
        ("aes_cbc_pkcs5_test.json",
         lambda d, g, x: ind_cpa(d, "CBC", "AES", g, x)),
        ("camellia_cbc_pkcs5_test.json",
         lambda d, g, x: ind_cpa(d, "CBC", "CAMELLIA", g, x)),
        ("aes_xts_test.json", lambda d, g, x: ind_cpa(d, "XTS", None, g, x)),
        ("aes_wrap_test.json", keywrap),
        ("aes_cmac_test.json", lambda d, g, x: mac(d, "AES-CMAC", g, x)),
        ("hmac_sm3_test.json", "SM3 is in the separate wolfsm package"),
        ("kmac128_no_customization_test.json",
         lambda d, g, x: mac(d, "KMAC128", g, x)),
        ("kmac256_no_customization_test.json",
         lambda d, g, x: mac(d, "KMAC256", g, x)),
        ("siphash_2_4_test.json", lambda d, g, x: mac(d, "SIPHASH-2-4", g, x)),
        ("aes_gmac_test.json", gmac),
        ("chacha20_counter_test.json", stream),
        ("ecdh_*_webcrypto_test.json", "JWK keys: no JWK parser in wolfCrypt"),
        ("ecdh_sect*", "binary curves are not implemented"),
        ("ecdh_*_ecpoint_test.json", lambda d, g, x: ecdh(d, "POINT", g, x)),
        ("ecdh_*_pem_test.json", lambda d, g, x: ecdh(d, "PEM", g, x)),
        ("ecdh_*_test.json", lambda d, g, x: ecdh(d, "DER", g, x)),
        ("ecdsa_*_bitcoin_test.json",
         "Bitcoin's low-S rule is a policy wolfCrypt does not implement"),
        ("ecdsa_*_p1363_test.json", lambda d, g, x: ecdsa(d, "P1363", g, x)),
        ("ecdsa_*_test.json", lambda d, g, x: ecdsa(d, "DER", g, x)),
        ("ed25519_to_x25519_test.json",
         "no Ed25519-to-X25519 key conversion API"),
        ("ed25519_test.json", eddsa),
        ("ed448_test.json", eddsa),
        ("x25519_jwk_test.json", "JWK keys: no JWK parser in wolfCrypt"),
        ("x448_jwk_test.json", "JWK keys: no JWK parser in wolfCrypt"),
        ("x25519_asn_test.json", lambda d, g, x: xdh(d, "DER", g, x)),
        ("x448_asn_test.json", lambda d, g, x: xdh(d, "DER", g, x)),
        ("x25519_pem_test.json", lambda d, g, x: xdh(d, "PEM", g, x)),
        ("x448_pem_test.json", lambda d, g, x: xdh(d, "PEM", g, x)),
        ("x25519_test.json", lambda d, g, x: xdh(d, "RAW", g, x)),
        ("x448_test.json", lambda d, g, x: xdh(d, "RAW", g, x)),
        ("rsa_three_primes_*", "multi-prime RSA is not implemented"),
        ("rsa_signature_*_test.json", rsa_pkcs1_verify),
        ("rsa_pkcs1_*_sig_gen_test.json", rsa_pkcs1_sign),
        ("rsa_pkcs1_*_test.json", rsa_pkcs1_decrypt),
        ("rsa_pss_*_test.json", rsa_pss_verify),
        ("rsa_oaep_*_test.json", rsa_oaep),
        ("dsa_*_p1363_test.json", lambda d, g, x: dsa(d, "P1363", g, x)),
        ("dsa_*_test.json", lambda d, g, x: dsa(d, "DER", g, x)),
        ("primality_test.json", primality),
        ("mlkem_*_keygen_seed_test.json", mlkem_keygen),
        ("mlkem_*_encaps_test.json", mlkem_encaps),
        ("mlkem_*_semi_expanded_decaps_test.json", mlkem_decaps_dk),
        ("mlkem_*_test.json", mlkem_decaps_seed),
        ("mldsa_*_verify_test.json", mldsa_verify),
        ("mldsa_*_sign_seed_test.json",
         lambda d, g, x: mldsa_sign(d, True, g, x)),
        ("mldsa_*_sign_noseed_test.json",
         lambda d, g, x: mldsa_sign(d, False, g, x)),
        ("hpke_*_encap_test.json",
         "needs a deterministic ephemeral key (DeriveKeyPair), not in the API"),
        ("hpke_*_decrypt_test.json", hpke_open),
        ("hpke_*_sequence_test.json", hpke_sequence),
        ("pbes2_*", "PBES2 with raw parameters has no API; PBKDF2 and "
                    "AES-CBC are tested on their own"),
    ]
    for name, hashname in [("sha1", "SHA-1"), ("sha224", "SHA-224"),
                           ("sha256", "SHA-256"), ("sha384", "SHA-384"),
                           ("sha512", "SHA-512"),
                           ("sha512_224", "SHA-512/224"),
                           ("sha512_256", "SHA-512/256"),
                           ("sha3_224", "SHA3-224"), ("sha3_256", "SHA3-256"),
                           ("sha3_384", "SHA3-384"), ("sha3_512", "SHA3-512")]:
        t.append(("hmac_%s_test.json" % name,
                  lambda d, g, x, a="HMAC-" + hashname: mac(d, a, g, x)))
        t.append(("hkdf_%s_test.json" % name,
                  lambda d, g, x, a=hashname: hkdf(d, a, g, x)))
        t.append(("pbkdf2_hmac%s_test.json" % name.replace("_", ""),
                  lambda d, g, x, a=hashname: pbkdf2(d, a, g, x)))
    return t


TABLE = build_table()

NOT_IN_WOLFCRYPT = {
    "a128cbc_hs256", "a192cbc_hs384", "a256cbc_hs512", "aegis128L",
    "aegis128", "aegis256", "aes_ff1", "aes_gcm_siv", "aes_kwp", "aria",
    "ascon128", "ascon128a", "ascon80pq", "bls", "c2sp_chunked", "camellia_ccm",
    "camellia_cmac", "camellia_wrap", "ec_prime_order_curves", "json_web",
    "morus", "ristretto255", "seed_", "siphash_1_3", "siphash_4_8",
    "siphashx", "sm4", "vmac", "xchacha20_poly1305_secretstream",
}


def handler_for(fname):
    for pat, hnd in TABLE:
        if fnmatch.fnmatchcase(fname, pat):
            return hnd
    base = fname[:-len("_test.json")] if fname.endswith("_test.json") else \
        fname
    for p in NOT_IN_WOLFCRYPT:
        if base.startswith(p):
            return "not implemented in wolfCrypt"
    return "no handler in this runner"


# ---------------------------------------------------- expected failures ---

def parse_ids(spec):
    ids = set()
    for part in spec.split(","):
        if "-" in part:
            a, b = part.split("-")
            ids.update(range(int(a), int(b) + 1))
        elif part:
            ids.add(int(part))
    return ids


def load_expected(path, tags):
    """Lines: [<tag>] <file glob> <tcIds> <reason...>; '#' starts a comment.
    A line that starts with [<tag>] only applies when that tag was given
    with --tag (for deviations that depend on the build).
    Returns a list of (glob, set of tcIds)."""
    exp = []
    if not path or not os.path.exists(path):
        return exp
    with open(path) as f:
        for n, raw in enumerate(f, 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            m = re.match(r"\[([\w.-]+)\]\s+(.*)", line)
            if m:
                if m.group(1) not in tags:
                    continue
                line = m.group(2)
            parts = line.split(None, 2)
            if len(parts) < 3:
                sys.exit("%s:%d: expected '<file> <tcIds> <reason>'" % (path, n))
            exp.append((parts[0], parse_ids(parts[1])))
    return exp


def expected_ids(expected, fname):
    ids = set()
    for pat, s in expected:
        if fnmatch.fnmatchcase(fname, pat):
            ids |= s
    return ids


def compress_ids(ids):
    ids = sorted(ids)
    out, i = [], 0
    while i < len(ids):
        j = i
        while j + 1 < len(ids) and ids[j + 1] == ids[j] + 1:
            j += 1
        out.append(str(ids[i]) if i == j else "%d-%d" % (ids[i], ids[j]))
        i = j + 1
    return ",".join(out)


# ------------------------------------------------------------- runner ---

class FileResult:
    def __init__(self, name):
        self.name = name
        self.skipped = None          # reason the whole file was not run
        self.passed = 0
        self.acceptable = 0
        self.unsupported = 0
        self.failures = {}           # tcId -> description
        self.xfail = 0
        self.xpass = []              # listed as expected failure, now passes


def run_file(driver_path, vectors, fname, expected):
    res = FileResult(fname)
    hnd = handler_for(fname)
    if isinstance(hnd, str):
        res.skipped = hnd
        return res
    with open(os.path.join(vectors, fname)) as f:
        data = json.load(f)
    exp = expected_ids(expected, fname)
    d = Driver(driver_path)
    try:
        for g in data["testGroups"]:
            g["_file"] = fname
            for t in g["tests"]:
                try:
                    got = hnd(d, g, t)
                except Unsupported:
                    res.unsupported += 1
                    continue
                except (KeyError, ValueError, IndexError, TypeError) as e:
                    got = "harness error: %r" % e
                want = t["result"]
                tc = t["tcId"]
                if want == "acceptable":
                    if isinstance(got, str):
                        ok, why = False, got
                    else:
                        # Either outcome passes, but a listed deviation that
                        # no longer fails is still stale.
                        if tc in exp:
                            res.xpass.append(tc)
                        res.acceptable += 1
                        continue
                elif want == "valid":
                    ok = got is True
                    why = got if isinstance(got, str) else "rejected"
                else:
                    ok = got is False
                    why = got if isinstance(got, str) else "accepted"
                if ok:
                    if tc in exp:
                        res.xpass.append(tc)
                    res.passed += 1
                elif tc in exp:
                    res.xfail += 1
                else:
                    flags = ",".join(t.get("flags", []))
                    res.failures[tc] = "%s (%s; %s) %s" % (
                        why, want, flags, t.get("comment", ""))
    finally:
        d.close()
    return res


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--driver", default=os.path.join(HERE,
                                                     "wycheproof_driver"))
    ap.add_argument("--vectors", required=True,
                    help="the testvectors_v1 directory of a Wycheproof "
                         "checkout")
    ap.add_argument("--tag", action="append", default=[],
                    help="apply the [TAG] lines of the expected failures "
                         "file (repeatable)")
    ap.add_argument("--expected", default=os.path.join(HERE,
                                                       "expected_failures.txt"))
    ap.add_argument("--write-failures", metavar="FILE",
                    help="write every failure in expected_failures format "
                         "(to review, then merge by hand)")
    ap.add_argument("-k", dest="pattern", default="*",
                    help="only run files matching this glob")
    ap.add_argument("-j", dest="jobs", type=int, default=os.cpu_count() or 2)
    ap.add_argument("-v", dest="verbose", action="store_true",
                    help="list every failing test")
    args = ap.parse_args()

    files = sorted(f for f in os.listdir(args.vectors)
                   if f.endswith(".json") and
                   fnmatch.fnmatchcase(f, args.pattern))
    if not files:
        sys.exit("no vector files match %r in %s" % (args.pattern,
                                                     args.vectors))
    expected = load_expected(args.expected, set(args.tag))

    results = []
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
        futs = [ex.submit(run_file, args.driver, args.vectors, f, expected)
                for f in files]
        for fu in futs:
            results.append(fu.result())

    total = dict(passed=0, acceptable=0, unsupported=0, xfail=0, fail=0,
                 xpass=0)
    skipped = {}
    for r in results:
        if r.skipped:
            skipped.setdefault(r.skipped, []).append(r.name)
            continue
        total["passed"] += r.passed
        total["acceptable"] += r.acceptable
        total["unsupported"] += r.unsupported
        total["xfail"] += r.xfail
        total["fail"] += len(r.failures)
        total["xpass"] += len(r.xpass)
        status = "FAIL" if r.failures or r.xpass else "ok"
        print("%-4s %-52s pass %5d  acceptable %4d  known %4d  fail %4d%s" % (
            status, r.name, r.passed, r.acceptable, r.xfail, len(r.failures),
            ("  not run %d" % r.unsupported) if r.unsupported else ""))
        shown = r.failures.items() if args.verbose else \
            list(r.failures.items())[:5]
        for tc, why in shown:
            print("       tcId %d: %s" % (tc, why))
        if not args.verbose and len(r.failures) > 5:
            print("       ... %d more (use -v)" % (len(r.failures) - 5))
        if r.xpass:
            print("       listed in %s but now pass: %s" % (
                os.path.basename(args.expected), compress_ids(r.xpass)))

    print()
    for why, names in sorted(skipped.items()):
        print("not run (%s): %d files" % (why, len(names)))
        if args.verbose:
            print("    " + " ".join(names))
    print("\ntests: %(passed)d passed, %(acceptable)d acceptable, "
          "%(xfail)d known deviations, %(fail)d failed, %(xpass)d listed "
          "deviations now pass, %(unsupported)d not run" % total)

    if args.write_failures:
        with open(args.write_failures, "w") as f:
            for r in results:
                if r.failures:
                    f.write("%s %s TODO\n" % (r.name,
                                              compress_ids(r.failures)))
    return 1 if total["fail"] or total["xpass"] else 0


if __name__ == "__main__":
    sys.exit(main())
