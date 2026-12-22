#!/bin/bash
#
# Generate test certificates for self-issued intermediate handling in
# wolfSSL_X509_verify_cert().
#
# A self-issued certificate has matching issuer and subject names. Only a
# self-signed one is also signed by its own key. RFC 5280 6.1.4 (l) keeps a
# self-issued intermediate out of the pathLenConstraint count, so it must be
# usable to build a path, while a cert that is not self-signed must never end
# the path as its own issuer.
#
# Output files (certs only, keys use temp files):
#   root.pem                 - Trusted root CA
#   forged-chain.pem         - EE, then the self-issued CA whose key signed
#                              it. The CA's AKID equals its own SKID, but it
#                              is signed by a key that is not given out.
#   forged-nokid-chain.pem   - As forged-chain.pem, without key identifiers
#   untrusted-chain.pem      - EE, then the self-signed root that signed it,
#                              which is never trusted
#   pl-*-chain.pem           - Server chains (leaf first) under root.pem whose
#                              leaf key is ../ecc-key.pem. "SI" is a
#                              self-issued cert with a new key:
#     pl-ok0-chain.pem       - ICA pathlen:0 -> SI -> leaf (valid)
#     pl-ok1-chain.pem       - ICA pathlen:1 -> SI -> CA -> leaf (valid)
#     pl-over0-chain.pem     - ICA pathlen:0 -> SI -> CA -> leaf (invalid)
#     pl-over1-chain.pem     - ICA pathlen:1 -> SI -> CA -> CA -> leaf
#                              (invalid)
#     pl-sipl0-chain.pem     - ICA -> SI pathlen:0 -> CA -> leaf (invalid)
#   nc-root.pem              - Trusted root that permits only the dNSName
#                              example.com, same key and subject as
#                              pl-cm-anchor.pem
#   nc-sub.pem               - CA for other.test, issued by nc-root.pem
#   nc-*-chain.pem           - Server chains (leaf first) under nc-root.pem
#                              whose leaf key is ../ecc-key.pem. "SI" is a
#                              self-issued CA for other.test with a new key.
#                              RFC 5280 6.1.4 only exempts a self-issued cert
#                              from name constraints when it is not the last
#                              cert of the path:
#     nc-ok-chain.pem        - SI -> leaf for example.com (valid)
#     nc-bad-chain.pem       - SI -> leaf for other.test (invalid)
#     nc-final-chain.pem     - Self-issued CA for other.test as the last
#                              cert (invalid)
#   akid-si.pem              - CA for other.test whose issuer and subject are
#                              its own name, signed by the key of both roots
#                              and found by AKID only (with
#                              WOLFSSL_ALLOW_AKID_SKID_MATCH). It is not
#                              self-issued with respect to either root.
#   akid-sub.pem             - CA for other.test named as the roots, with
#                              another issuer name, signed by the roots' key.
#                              It is not self-issued.
#   pl-cm-anchor.pem         - Root, pathlen:0, for a CertManager that holds
#                              it without its DER
#   pl-cm-*-chain.pem        - Chains (leaf first) under pl-cm-anchor.pem
#                              whose leaf key is ../ecc-key.pem. "SI" is a
#                              self-issued CA with a new key:
#     pl-cm-ok-chain.pem     - SI -> leaf (valid)
#     pl-cm-over-chain.pem   - SI -> CA -> leaf (invalid)
#     pl-cm-exp-over-chain.pem
#                            - expired SI -> CA -> leaf (invalid, also when
#                              the expiry is waived)

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
x509_help="$(openssl x509 -help 2>&1)"
if [[ $x509_help != *-not_before* || $x509_help != *-not_after* ]]; then
    echo "The expired fixture needs openssl x509 -not_before and -not_after." >&2
    exit 1
fi

DAYS=7300
KEYID_FORGED="AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD"
TMP="$(mktemp -d)"
TMP="$(cd "$TMP" && pwd)"
trap 'rm -rf "$TMP"' EXIT
# Keep the existing chains together until every replacement is ready.
mkdir "$TMP/output"
cd "$TMP/output"

genkey() {
    openssl ecparam -name prime256v1 -genkey -noout -out "$TMP/$1.key"
}

# $1 out cert, $2 subject, $3 subject key, $4 issuer cert, $5 issuer key,
# $6 serial, $7 extensions, $8... extra openssl x509 options
issue() {
    openssl req -new -key "$TMP/$3.key" -subj "$2" -out "$TMP/req.csr"
    printf '%b\n' "$7" > "$TMP/ext.cnf"
    openssl x509 -req -in "$TMP/req.csr" -CA "$4" -CAkey "$TMP/$5.key" \
        -set_serial "$6" -days "$DAYS" -sha256 -extfile "$TMP/ext.cnf" \
        -out "$1" "${@:8}"
}

CA_KU="keyUsage=critical,keyCertSign,cRLSign"
CA_EXT="basicConstraints=critical,CA:TRUE\n$CA_KU"
CA_PL1="basicConstraints=critical,CA:TRUE,pathlen:1\n$CA_KU"
CA_PL0="basicConstraints=critical,CA:TRUE,pathlen:0\n$CA_KU"
KID_EXT="subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid"
NOKID_EXT="subjectKeyIdentifier=none\nauthorityKeyIdentifier=none"
EE_EXT="basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:example.com"

echo "[1/7] Trusted root"
genkey root
openssl req -x509 -new -key "$TMP/root.key" -days "$DAYS" -sha256 \
    -subj "/O=wolfSSL Test/CN=Self-Issued Test Root" -set_serial 1 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -out root.pem

echo "[2/7] Forged self-issued CAs signed by an undisclosed key"
FORGED="/O=wolfSSL Test/CN=Forged Self-Issued CA"
FORGEDN="/O=wolfSSL Test/CN=Forged Self-Issued CA No KID"
genkey hidden
genkey forged
genkey leaf
openssl req -x509 -new -key "$TMP/hidden.key" -days "$DAYS" -sha256 \
    -subj "$FORGED" -set_serial 10 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "subjectKeyIdentifier=$KEYID_FORGED" -out "$TMP/hidden.pem"
issue "$TMP/forged-ca.pem" "$FORGED" forged "$TMP/hidden.pem" hidden 11 \
    "$CA_EXT\nsubjectKeyIdentifier=$KEYID_FORGED\nauthorityKeyIdentifier=keyid"
issue "$TMP/forged-leaf.pem" "/O=wolfSSL Test/CN=example.com" leaf \
    "$TMP/forged-ca.pem" forged 12 "$EE_EXT\n$KID_EXT"
cat "$TMP/forged-leaf.pem" "$TMP/forged-ca.pem" > forged-chain.pem
openssl req -x509 -new -key "$TMP/hidden.key" -days "$DAYS" -sha256 \
    -subj "$FORGEDN" -set_serial 13 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "subjectKeyIdentifier=none" -out "$TMP/hidden-nokid.pem"
issue "$TMP/forged-nokid-ca.pem" "$FORGEDN" forged "$TMP/hidden-nokid.pem" \
    hidden 14 "$CA_EXT\n$NOKID_EXT"
issue "$TMP/forged-nokid-leaf.pem" "/O=wolfSSL Test/CN=example.com" leaf \
    "$TMP/forged-nokid-ca.pem" forged 15 "$EE_EXT\n$NOKID_EXT"
cat "$TMP/forged-nokid-leaf.pem" "$TMP/forged-nokid-ca.pem" \
    > forged-nokid-chain.pem

echo "[3/7] Untrusted self-signed root"
genkey untrusted
openssl req -x509 -new -key "$TMP/untrusted.key" -days "$DAYS" -sha256 \
    -subj "/O=wolfSSL Test/CN=Untrusted Self-Signed Root" -set_serial 16 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$TMP/untrusted-root.pem"
issue "$TMP/untrusted-leaf.pem" "/O=wolfSSL Test/CN=example.com" leaf \
    "$TMP/untrusted-root.pem" untrusted 17 "$EE_EXT\n$KID_EXT"
cat "$TMP/untrusted-leaf.pem" "$TMP/untrusted-root.pem" > untrusted-chain.pem

echo "[4/7] Path length chains with self-issued intermediates"
cp "$SCRIPT_DIR/../ecc-key.pem" "$TMP/plleaf.key"
PL="/O=wolfSSL Test/CN=Rollover CA"
for k in plica plsi sub1 sub2; do
    genkey "$k"
done
# Use the same name and key to vary path length with the same lower chain.
issue "$TMP/ica0.pem" "$PL" plica root.pem root 18 "$CA_PL0\n$KID_EXT"
issue "$TMP/ica1.pem" "$PL" plica root.pem root 21 "$CA_PL1\n$KID_EXT"
issue "$TMP/ica.pem" "$PL" plica root.pem root 25 "$CA_EXT\n$KID_EXT"
issue "$TMP/si.pem" "$PL" plsi "$TMP/ica.pem" plica 19 "$CA_EXT\n$KID_EXT"
issue "$TMP/si0.pem" "$PL" plsi "$TMP/ica.pem" plica 26 "$CA_PL0\n$KID_EXT"
issue "$TMP/sub1.pem" "$PL Sub1" sub1 "$TMP/si.pem" plsi 23 "$CA_EXT\n$KID_EXT"
issue "$TMP/sub2.pem" "$PL Sub2" sub2 "$TMP/sub1.pem" sub1 24 \
    "$CA_EXT\n$KID_EXT"
EE="/O=wolfSSL Test/CN=example.com"
issue "$TMP/l0.pem" "$EE" plleaf "$TMP/si.pem" plsi 28 "$EE_EXT\n$KID_EXT"
issue "$TMP/l1.pem" "$EE" plleaf "$TMP/sub1.pem" sub1 29 "$EE_EXT\n$KID_EXT"
issue "$TMP/l2.pem" "$EE" plleaf "$TMP/sub2.pem" sub2 31 "$EE_EXT\n$KID_EXT"
cat "$TMP/l0.pem" "$TMP/si.pem" > pl-cm-ok-chain.pem
cat "$TMP/l1.pem" "$TMP/sub1.pem" "$TMP/si.pem" > pl-cm-over-chain.pem
cat pl-cm-ok-chain.pem "$TMP/ica0.pem" > pl-ok0-chain.pem
cat pl-cm-over-chain.pem "$TMP/ica0.pem" > pl-over0-chain.pem
cat pl-cm-over-chain.pem "$TMP/ica1.pem" > pl-ok1-chain.pem
cat "$TMP/l2.pem" "$TMP/sub2.pem" "$TMP/sub1.pem" "$TMP/si.pem" \
    "$TMP/ica1.pem" > pl-over1-chain.pem
cat "$TMP/l1.pem" "$TMP/sub1.pem" "$TMP/si0.pem" "$TMP/ica.pem" \
    > pl-sipl0-chain.pem

echo "[5/7] Path length under a CertManager anchor"
openssl req -x509 -new -key "$TMP/plica.key" -days "$DAYS" -sha256 \
    -subj "$PL" -set_serial 43 \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" -out pl-cm-anchor.pem
issue "$TMP/expired.pem" "$PL" plsi pl-cm-anchor.pem plica 51 \
    "$CA_EXT\n$KID_EXT" -not_before 20200101000000Z -not_after 20210101000000Z
cat "$TMP/l1.pem" "$TMP/sub1.pem" "$TMP/expired.pem" > pl-cm-exp-over-chain.pem

echo "[6/7] Name constraints"
NC_SAN="subjectAltName=DNS:other.test"
genkey ncsi
genkey ncsub
openssl req -x509 -new -key "$TMP/plica.key" -days "$DAYS" -sha256 \
    -subj "$PL" -set_serial 33 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "nameConstraints=critical,permitted;DNS:example.com" \
    -addext "subjectKeyIdentifier=hash" -out nc-root.pem
issue "$TMP/ncsi.pem" "$PL" ncsi nc-root.pem plica 34 \
    "$CA_EXT\n$KID_EXT\n$NC_SAN"
issue nc-sub.pem "/O=wolfSSL Test/CN=Self-Issued NC Sub" ncsub nc-root.pem \
    plica 35 "$CA_EXT\n$KID_EXT\n$NC_SAN"
issue "$TMP/ncok.pem" "/O=wolfSSL Test/CN=example.com" plleaf "$TMP/ncsi.pem" \
    ncsi 36 "$EE_EXT\n$KID_EXT"
issue "$TMP/ncbad.pem" "/O=wolfSSL Test/CN=other.test" plleaf \
    "$TMP/ncsi.pem" ncsi 37 \
    "basicConstraints=CA:FALSE\n$KID_EXT\n$NC_SAN"
issue nc-final-chain.pem "$PL" plleaf nc-root.pem plica 38 \
    "$CA_EXT\n$KID_EXT\n$NC_SAN"
cat "$TMP/ncok.pem" "$TMP/ncsi.pem" > nc-ok-chain.pem
cat "$TMP/ncbad.pem" "$TMP/ncsi.pem" > nc-bad-chain.pem

echo "[7/7] Self-issued names under a CA found by key id"
AKID_SI="/O=wolfSSL Test/CN=AKID Matched Self-Issued CA"
genkey akidsi
# Only gives akid-si.pem its issuer name and the roots' key id.
openssl req -x509 -new -key "$TMP/plica.key" -days "$DAYS" -sha256 \
    -subj "$AKID_SI" -set_serial 41 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "subjectKeyIdentifier=hash" -out "$TMP/akidname.pem"
issue akid-si.pem "$AKID_SI" akidsi "$TMP/akidname.pem" plica 42 \
    "$CA_EXT\n$KID_EXT\n$NC_SAN"
# Only gives akid-sub.pem another issuer name and the roots' key id.
genkey akidsub
openssl req -x509 -new -key "$TMP/plica.key" -days "$DAYS" -sha256 \
    -subj "/O=wolfSSL Test/CN=AKID Other Name" -set_serial 48 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "subjectKeyIdentifier=hash" -out "$TMP/akidother.pem"
issue akid-sub.pem "$PL" akidsub "$TMP/akidother.pem" plica 49 \
    "$CA_EXT\n$KID_EXT\n$NC_SAN"

cp ./*.pem "$SCRIPT_DIR/"
echo "Done"
