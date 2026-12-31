# Merkle Tree Certificates client example

`mtc_client` is a TLS client that authenticates a server holding a Merkle Tree
certificate, as defined in
[draft-ietf-plants-merkle-tree-certs-08](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/).
wolfSSL implements the relying party (client) side only.

## Build

```sh
./configure --enable-mtc --enable-sessioncerts
make
```

`--enable-mtc` also turns on `--enable-trust-anchor-ids`, which the client
uses to ask servers for a Merkle Tree certificate (see below).

`--enable-sessioncerts` is optional. With it, the client prints how the
server's certificate was authenticated: its log number and entry, its subtree,
and its cosigners. Without it, the client only reports that the certificate
was verified.

The test certificates use ECDSA P-256, so no other options are needed. With
CMake, configure with `-DWOLFSSL_MTC=yes`.

## Running against a test MTC server

wolfSSL has no MTC server of its own, and none is needed. The server side of
MTC is an ordinary TLS server that sends a Merkle Tree certificate, so the
stock example server works with the test files in `certs/mtc`. Run these
commands from the wolfSSL root directory.

Start a server with the standalone certificate:

```sh
./examples/server/server -v 4 -d -c certs/mtc/server-cert.pem \
    -k certs/mtc/server-key.pem
```

Connect with the default options. The client trusts Merkle Tree CA 32473.1
from `certs/mtc/ca-cert.pem` and needs the CA's own cosignature:

```sh
./examples/mtc/mtc_client
```

```
Trusting Merkle Tree CA 32473.1
Standalone certificates need the CA's cosignature
Connecting to localhost port 11111
Connected with TLSv1.3, TLS13-AES256-GCM-SHA384
Server certificate verified for localhost
Merkle Tree certificate:
  log 1, entry 10
  subtree [8, 12), 2 inclusion proof hash(es)
  authenticated by cosignatures (standalone certificate)
  2 cosignature(s):
    32473.1 (the CA)
    32473.2 (not trusted, ignored)
Server replied: I hear you fa shizzle!
```

The example server handles one connection and then exits. Restart it before
each of the runs below, or add `-i` to keep it running. With `-i` it still
exits when a handshake fails.

Also require a signature from witness cosigner 32473.2:

```sh
./examples/mtc/mtc_client -W 32473.2,ecdsa-sha256,certs/mtc/witness-pub.pem -q 1
```

Without `-W`, a quorum of 1 can't be met, so the handshake fails:

```sh
./examples/mtc/mtc_client -q 1
```

Treat the server's serial number (log 1, entry 10) as revoked; the handshake
fails:

```sh
./examples/mtc/mtc_client -R 0x100000000000a
```

### Landmark-relative certificates

A landmark-relative certificate has no cosignatures. It verifies only if the
client already trusts the landmark subtree that the certificate's inclusion
proof leads to. Start the server with that certificate:

```sh
./examples/server/server -v 4 -d -c certs/mtc/server-landmark-cert.pem \
    -k certs/mtc/server-key.pem
```

Then give the client landmark 1's subtrees:

```sh
./examples/mtc/mtc_client -L certs/mtc/trusted-subtrees.txt
```

```
...
Merkle Tree certificate:
  log 1, entry 10
  subtree [8, 13), 3 inclusion proof hash(es)
  authenticated by a trusted subtree (landmark-relative certificate)
  0 cosignature(s)
```

Without `-L`, the same server is rejected.

## Options

| Option | Meaning |
|---|---|
| `-h <host>`, `-p <port>` | Server to connect to. Default `localhost`, `11111`. |
| `-n <name>` | Name the certificate must match. Default: the host. |
| `-A <file>` | Merkle Tree CA certificate, PEM or DER. Default `certs/mtc/ca-cert.pem`. |
| `-W <id>,<alg>,<file>` | Trust cosigner `<id>` with the public key in `<file>`. `<alg>` is one of `ecdsa-sha256`, `ecdsa-sha384`, `ecdsa-sha512`, `ed25519`, `ed448`, `mldsa44`, `mldsa65` or `mldsa87`. May be repeated. |
| `-q <n>` | Cosignatures needed from trusted cosigners other than the CA. Default 0. |
| `-N` | Do not require the CA's cosignature. Needs `-q 1` or more. |
| `-L <file>` | Trusted subtrees, one per line: `<log number> <start> <end> <hash in hex>`. |
| `-R <first>[-<last>]` | Revoked serial numbers, decimal or `0x` hex. May be repeated. |
| `-T <id>` | Also request trust anchor `<id>`, such as a landmark group, in the TLS `trust_anchors` extension. The CA ID is always requested. May be repeated. |
| `-m <msg>` | Message to send after the handshake. |

When verification fails, the client reports `ASN_SIG_CONFIRM_E` ("ASN sig
error, confirm failure") whatever the reason. Build wolfSSL with
`--enable-debug` and call `wolfSSL_Debugging_ON()` to log the reason.

## How it works

Loading the CA certificate with `wolfSSL_CTX_load_verify_buffer()` makes it a
trust anchor, as for any other CA. Because of its critical Merkle Tree CA
extension, wolfSSL treats it as a Merkle Tree CA. The CA's public key and
signature algorithm become the CA cosigner. wolfSSL then verifies certificates
from that CA with the procedure in Section 7.2 of the draft instead of
checking a signature.

`wc_MtcCaIdFromCert()` gets the CA ID from the CA certificate. The rest of the
configuration is applied to the CA through the certificate manager, using that
ID:

- `wolfSSL_CertManagerMtcAddCosigner()` trusts another cosigner (`-W`).
- `wolfSSL_CertManagerMtcSetPolicy()` sets which cosignatures a standalone
  certificate needs (`-q`, `-N`).
- `wolfSSL_CertManagerMtcAddTrustedSubtree()` adds a trusted subtree (`-L`).
- `wolfSSL_CertManagerMtcAddRevokedRange()` revokes serial numbers (`-R`).

Configuration can be changed while connections are being verified.

The configuration belongs to the CA ID, so only one CA certificate with a
given CA ID is loaded. A second one, for example with a new key, is refused
with `DUPE_ENTRY_E`. If its SKID matches the loaded one's, as when both use
the CA ID (Section 5.5), it is skipped as already loaded, like any CA. To
replace the CA certificate, unload the CAs first. A cert cache saved with
`PERSIST_CERT_CACHE` (`wolfSSL_CTX_save_cert_cache()`) leaves Merkle Tree CAs
out, because their configuration isn't saved. After restoring a cache, load
the CA certificate and apply its configuration again.

Because the CA is an ordinary trust anchor, `examples/client/client -A
certs/mtc/ca-cert.pem` also verifies the standalone certificate, using the
default policy.

### Asking a server for a Merkle Tree certificate

A server that also has an ordinary X.509 certificate sends a Merkle Tree
certificate only when the ClientHello asks for one, in the TLS 1.3
`trust_anchors` extension (draft-ietf-tls-trust-anchor-ids, codepoint 0xca34
until one is assigned). The client asks with
`wolfSSL_CTX_UseTrustAnchorId()`:

- The CA ID (here 32473.1), always sent, asks for a standalone certificate.
- A landmark group, `<CA ID>.2.<log>.<landmark>` such as `-T 32473.1.2.1.10`,
  asks for a landmark-relative certificate from that landmark or an earlier
  one (Section 8.2.1 of the draft). Only ask for it when `-L` has those
  landmarks' subtrees.

The client prints what the server said back:
`wolfSSL_TrustAnchorIdMatched()` reports whether the server marked its
certificate as matching, and `wolfSSL_GetAvailableTrustAnchorId()` lists the
IDs the server offers. That list is also there after a failed handshake, to
retry with an ID the client trusts (Section 5.6 of the trust anchor IDs
draft). The example server ignores the extension, so the runs above print
neither.

### Trusting a real Merkle Tree CA

`certs/mtc/mtc-trust-config.py` builds the client's trust material for one
CA from a published cosigner list, by default Chrome's
(`https://www.gstatic.com/mtcs/cosigners/v1/cosigners.json` and `.pem`). It
needs Python 3 and the `cryptography` package, and works without wolfSSL.

```sh
python3 certs/mtc/mtc-trust-config.py 44494.3.1.4 -o trustasia
```

It writes:

- `<CA ID>-ca.pem`, an MTC CA certificate holding the CA's key, for `-A`;
- `<mirror ID>-mirror.pem`, each listed mirror's key, for `-W`;
- `<CA ID>-log<n>-subtrees.txt`, the log's active landmark subtrees, for
  `-L`;

and prints the matching `mtc_client` command.

Nothing it downloads is used unchecked:

- each key must match its SHA-256 fingerprint in the list;
- the log's latest checkpoint must be signed by the CA and by `--quorum`
  mirrors (default 1);
- the landmark list must follow Section 6.4.3 exactly;
- each landmark subtree hash is computed from the log's tiles and proven
  consistent with the signed checkpoint (Sections 4.4 and 7.4).

Landmarks expire, so run it again before the date it prints. The cosigner
list itself is trusted as fetched.

The CAs in Chrome's list use ML-DSA-44 keys: build wolfSSL with
`--enable-mldsa`.

The `-T` in the printed command asks for the latest landmark group, as
Chrome does. A server sends a landmark-relative certificate only for a group
or landmark ID that covers it, so ask for the right CA: a server may hold a
certificate from only one of an operator's CAs.

## Limitations

- wolfSSL implements only the client side of `trust_anchors`. A wolfSSL
  server ignores the extension in a ClientHello.
- With ECH, `trust_anchors` is sent in the outer ClientHello as well as the
  inner one.
- The client does not fetch or update trusted subtrees (Section 7.4). It reads
  them from the `-L` file.
- POSIX sockets only.

## Test files

`certs/mtc/gen-mtc-certs.py` regenerates the files in `certs/mtc` with new
keys. It needs Python 3 and the `cryptography` package. It is a minimal
test-only CA that is independent of wolfSSL. In its issuance log for CA
32473.1, entry 10 of log 1 is the server's certificate:

| File | Contents |
|---|---|
| `ca-cert.pem` | Merkle Tree CA certificate (Section 5.5), unsigned (RFC 9925) |
| `witness-pub.pem` | Public key of cosigner 32473.2 |
| `server-cert.pem` | Standalone certificate, subtree [8, 12), cosigned by 32473.1 and 32473.2 |
| `server-landmark-cert.pem` | Landmark-relative certificate, subtree [8, 13) of landmark 1 |
| `server-key.pem` | Server private key for both certificates |
| `trusted-subtrees.txt` | Landmark 1's subtrees [0, 8) and [8, 13) |

The certificates are valid for two years from when they were generated.
