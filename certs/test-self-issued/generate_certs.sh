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
#   ica.pem                  - ICA, pathlen:1, issued by root
#   ica-rekey.pem            - Self-issued ICA, pathlen:1, new key, signed by
#                              ica.pem's key
#   ica-pathlen0.pem         - ICA, pathlen:0, signed by ica-rekey.pem's key
#   leaf.pem                 - EE for example.com, signed by ica-pathlen0.pem
#   forged-ca.pem            - Self-issued, AKID equal to its own SKID, but
#                              signed by a key that is not given out
#   forged-leaf.pem          - EE signed by forged-ca.pem's key
#   forged-nokid-ca.pem      - As forged-ca.pem, without key identifiers
#   forged-nokid-leaf.pem    - EE signed by forged-nokid-ca.pem's key
#   untrusted-root.pem       - Self-signed root that is never trusted
#   untrusted-leaf.pem       - EE signed by untrusted-root.pem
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
#                              example.com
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

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

DAYS=7300
KEYID_FORGED="AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

genkey() {
    openssl ecparam -name prime256v1 -genkey -noout -out "$TMP/$1.key"
}

# $1 out cert, $2 subject, $3 subject key, $4 issuer cert, $5 issuer key,
# $6 serial, $7 extensions
issue() {
    openssl req -new -key "$TMP/$3.key" -subj "$2" -out "$TMP/req.csr"
    printf '%b\n' "$7" > "$TMP/ext.cnf"
    openssl x509 -req -in "$TMP/req.csr" -CA "$4" -CAkey "$TMP/$5.key" \
        -set_serial "$6" -days "$DAYS" -sha256 -extfile "$TMP/ext.cnf" \
        -out "$1"
}

CA_KU="keyUsage=critical,keyCertSign,cRLSign"
CA_EXT="basicConstraints=critical,CA:TRUE\n$CA_KU"
CA_PL1="basicConstraints=critical,CA:TRUE,pathlen:1\n$CA_KU"
CA_PL0="basicConstraints=critical,CA:TRUE,pathlen:0\n$CA_KU"
KID_EXT="subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid"
NOKID_EXT="subjectKeyIdentifier=none\nauthorityKeyIdentifier=none"
EE_EXT="basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:example.com"

echo "[1/6] Trusted root"
genkey root
openssl req -x509 -new -key "$TMP/root.key" -days "$DAYS" -sha256 \
    -subj "/O=wolfSSL Test/CN=Self-Issued Test Root" -set_serial 1 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -out root.pem

echo "[2/6] Chain with a self-issued intermediate"
ICA="/O=wolfSSL Test/CN=Self-Issued Test ICA"
genkey ica
genkey ica-rekey
genkey ica0
genkey leaf
issue ica.pem "$ICA" ica root.pem root 2 \
    "$CA_PL1\n$KID_EXT"
issue ica-rekey.pem "$ICA" ica-rekey ica.pem ica 3 \
    "$CA_PL1\n$KID_EXT"
issue ica-pathlen0.pem "/O=wolfSSL Test/CN=Self-Issued Test ICA pathlen 0" \
    ica0 ica-rekey.pem ica-rekey 4 "$CA_PL0\n$KID_EXT"
issue leaf.pem "/O=wolfSSL Test/CN=example.com" leaf ica-pathlen0.pem ica0 5 \
    "$EE_EXT\n$KID_EXT"

echo "[3/6] Forged self-issued CAs signed by an undisclosed key"
FORGED="/O=wolfSSL Test/CN=Forged Self-Issued CA"
FORGEDN="/O=wolfSSL Test/CN=Forged Self-Issued CA No KID"
genkey hidden
genkey forged
openssl req -x509 -new -key "$TMP/hidden.key" -days "$DAYS" -sha256 \
    -subj "$FORGED" -set_serial 10 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "subjectKeyIdentifier=$KEYID_FORGED" -out "$TMP/hidden.pem"
issue forged-ca.pem "$FORGED" forged "$TMP/hidden.pem" hidden 11 \
    "$CA_EXT\nsubjectKeyIdentifier=$KEYID_FORGED\nauthorityKeyIdentifier=keyid"
issue forged-leaf.pem "/O=wolfSSL Test/CN=example.com" leaf forged-ca.pem \
    forged 12 "$EE_EXT\n$KID_EXT"
openssl req -x509 -new -key "$TMP/hidden.key" -days "$DAYS" -sha256 \
    -subj "$FORGEDN" -set_serial 13 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "subjectKeyIdentifier=none" -out "$TMP/hidden-nokid.pem"
issue forged-nokid-ca.pem "$FORGEDN" forged "$TMP/hidden-nokid.pem" hidden 14 \
    "$CA_EXT\n$NOKID_EXT"
issue forged-nokid-leaf.pem "/O=wolfSSL Test/CN=example.com" leaf \
    forged-nokid-ca.pem forged 15 "$EE_EXT\n$NOKID_EXT"

echo "[4/6] Untrusted self-signed root"
genkey untrusted
openssl req -x509 -new -key "$TMP/untrusted.key" -days "$DAYS" -sha256 \
    -subj "/O=wolfSSL Test/CN=Untrusted Self-Signed Root" -set_serial 16 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -out untrusted-root.pem
issue untrusted-leaf.pem "/O=wolfSSL Test/CN=example.com" leaf \
    untrusted-root.pem untrusted 17 "$EE_EXT\n$KID_EXT"

echo "[5/6] Path length chains with self-issued intermediates"
cp ../ecc-key.pem "$TMP/plleaf.key"
PL="/O=wolfSSL Test/CN=Self-Issued PL"
for k in plica0 plica1 plica plsi0 plsi1 plsipl0 plsub0 plsub1 plsub2 plsubd; do
    genkey $k
done
issue "$TMP/plica0.pem" "$PL ICA0" plica0 root.pem root 18 "$CA_PL0\n$KID_EXT"
issue "$TMP/plsi0.pem" "$PL ICA0" plsi0 "$TMP/plica0.pem" plica0 19 \
    "$CA_EXT\n$KID_EXT"
issue "$TMP/plsub0.pem" "$PL Sub0" plsub0 "$TMP/plsi0.pem" plsi0 20 \
    "$CA_EXT\n$KID_EXT"
issue "$TMP/plica1.pem" "$PL ICA1" plica1 root.pem root 21 "$CA_PL1\n$KID_EXT"
issue "$TMP/plsi1.pem" "$PL ICA1" plsi1 "$TMP/plica1.pem" plica1 22 \
    "$CA_EXT\n$KID_EXT"
issue "$TMP/plsub1.pem" "$PL Sub1" plsub1 "$TMP/plsi1.pem" plsi1 23 \
    "$CA_EXT\n$KID_EXT"
issue "$TMP/plsub2.pem" "$PL Sub2" plsub2 "$TMP/plsub1.pem" plsub1 24 \
    "$CA_EXT\n$KID_EXT"
issue "$TMP/plica.pem" "$PL ICA" plica root.pem root 25 "$CA_EXT\n$KID_EXT"
issue "$TMP/plsipl0.pem" "$PL ICA" plsipl0 "$TMP/plica.pem" plica 26 \
    "$CA_PL0\n$KID_EXT"
issue "$TMP/plsubd.pem" "$PL SubD" plsubd "$TMP/plsipl0.pem" plsipl0 27 \
    "$CA_EXT\n$KID_EXT"
# $1 chain name, $2 issuer name, $3 serial, $4... intermediates
plchain() {
    local name=$1 ica=$2 serial=$3
    shift 3
    issue "$TMP/$name-leaf.pem" "/O=wolfSSL Test/CN=example.com" plleaf \
        "$TMP/$ica.pem" "$ica" "$serial" "$EE_EXT\n$KID_EXT"
    cat "$TMP/$name-leaf.pem" "$@" > "pl-$name-chain.pem"
}
plchain ok0 plsi0 28 "$TMP/plsi0.pem" "$TMP/plica0.pem"
plchain ok1 plsub1 29 "$TMP/plsub1.pem" "$TMP/plsi1.pem" "$TMP/plica1.pem"
plchain over0 plsub0 30 "$TMP/plsub0.pem" "$TMP/plsi0.pem" "$TMP/plica0.pem"
plchain over1 plsub2 31 "$TMP/plsub2.pem" "$TMP/plsub1.pem" "$TMP/plsi1.pem" \
    "$TMP/plica1.pem"
plchain sipl0 plsubd 32 "$TMP/plsubd.pem" "$TMP/plsipl0.pem" "$TMP/plica.pem"

echo "[6/6] Name constraints with self-issued certs"
NC="/O=wolfSSL Test/CN=Self-Issued NC Root"
NC_SAN="subjectAltName=DNS:other.test"
genkey ncroot
genkey ncsi
genkey ncsub
openssl req -x509 -new -key "$TMP/ncroot.key" -days "$DAYS" -sha256 \
    -subj "$NC" -set_serial 33 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "nameConstraints=critical,permitted;DNS:example.com" \
    -out nc-root.pem
issue "$TMP/ncsi.pem" "$NC" ncsi nc-root.pem ncroot 34 \
    "$CA_EXT\n$KID_EXT\n$NC_SAN"
issue nc-sub.pem "/O=wolfSSL Test/CN=Self-Issued NC Sub" ncsub nc-root.pem \
    ncroot 35 "$CA_EXT\n$KID_EXT\n$NC_SAN"
issue "$TMP/ncok.pem" "/O=wolfSSL Test/CN=example.com" plleaf "$TMP/ncsi.pem" \
    ncsi 36 "$EE_EXT\n$KID_EXT"
issue "$TMP/ncbad.pem" "/O=wolfSSL Test/CN=other.test" plleaf \
    "$TMP/ncsi.pem" ncsi 37 \
    "basicConstraints=CA:FALSE\n$KID_EXT\n$NC_SAN"
issue nc-final-chain.pem "$NC" plleaf nc-root.pem ncroot 38 \
    "$CA_EXT\n$KID_EXT\n$NC_SAN"
cat "$TMP/ncok.pem" "$TMP/ncsi.pem" > nc-ok-chain.pem
cat "$TMP/ncbad.pem" "$TMP/ncsi.pem" > nc-bad-chain.pem

echo "Done"
