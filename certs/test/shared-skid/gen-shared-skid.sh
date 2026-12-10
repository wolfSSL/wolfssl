#!/usr/bin/env bash
#
# gen-shared-skid.sh
# Generate test certs for CAs that share a Subject Key Identifier.
#
# root-a       self-signed CA, CN=Shared SKID Root A, key 1, SKID 5A...
# root-b       self-signed CA, CN=Shared SKID Root B, key 1, SKID 5A...
#              Same key and SKID as root-a, different subject name.
# root-c       self-signed CA, CN=Shared SKID Root C, key 2, SKID 5A...
#              Same SKID as root-a but a different key.
# int-a        CA issued by root-a (AKID 5A...).
# int-b        CA issued by root-b (AKID 5A...).
# crl-b        CRL issued by root-b (AKID 5A...), revokes nothing.
# issuer-y     self-signed CA, CN=Shared SKID Issuer Y, key 3, SKID 7E...
# mismatch-leaf
#              server cert naming issuer-y as issuer, but signed with key 1
#              and with AKID 5A... (root-a's SKID). Its own SKID is 7E...,
#              the same as issuer-y's. root-a holds the key that signed it,
#              issuer-y is the CA it names: no trusted CA both is named as
#              its issuer and verifies its signature, so it must be
#              rejected. mismatch-leaf-key.pem is its key.
# good-leaf    server cert issued by issuer-y, with mismatch-leaf's key.
# akid-miss-leaf
#              server cert naming issuer-y as issuer and signed with its key,
#              but with an AKID (3C...) that no CA has. With an AKID, a CA
#              found by name alone is not its issuer, so it must be rejected.
#              It has mismatch-leaf's key.
# akid-name-leaf
#              server cert issued by issuer-y and signed with its key. Its AKID
#              has a key identifier (3C...) that no CA has, and the issuer
#              name and serial number of issuer-y. With WOLFSSL_AKID_NAME,
#              those find issuer-y. It has mismatch-leaf's key.
# issuer-zx    self-signed CA, CN=Shared SKID Issuer Z, key 4, SKID BB...
# issuer-zy    self-signed CA, CN=Shared SKID Issuer Z, key 5, SKID 66...
#              Same subject name as issuer-zx, a different key and SKID.
#              A search by name over the CA table meets issuer-zx first
#              (row 0) and issuer-zy last (row 10).
# split-leaf   server cert issued by issuer-zx, with no AKID. Its own SKID
#              is 66..., issuer-zy's. Found by name, issuer-zx verifies its
#              signature; found through its own SKID, issuer-zy is taken as
#              its issuer and does not. It must be rejected, so the CA whose
#              constraints are applied is never one that did not sign it.
#              It has mismatch-leaf's key.
# short-root   self-signed CA, CN=Shared SKID Short Root, key 6, an 8-byte
#              SKID 5C...
# short-akid-leaf
#              server cert signed with key 6, with an 8-byte AKID (5C...),
#              naming as issuer CN=Shared SKID Short Other, which no CA has.
#              Only WOLFSSL_ALLOW_AKID_SKID_MATCH finds short-root as its
#              issuer, by the AKID alone. A key identifier that is not
#              KEYID_SIZE bytes is stored hashed, on the CA and in the cert.
# ocsp-int-a-resp.der, ocsp-int-b-resp.der
#              OCSP responses saying int-a and int-b are good, signed by
#              root-a and root-b themselves, with a responder ID by key hash
#              (the same for both roots) and no certs. No nextUpdate.
#
# A certificate manager must keep root-a, root-b and root-c all, and pick
# the one named as issuer, whatever order they are loaded in. All keys but
# mismatch-leaf's are made fresh in a temp dir and removed once the certs are
# made.

set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

SKID=5A:5A:5A:5A:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF
YSKID=7E:7E:7E:7E:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF
ZXSKID=BB:BB:BB:BB:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF
ZYSKID=66:66:66:66:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF
SHORTSKID=5C:5C:5C:5C:01:02:03:04

cat > "$WORK/ext.cnf" <<CNF
[req]
distinguished_name = dn
prompt = no
[dn]
[root]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = $SKID
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[root_y]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = $YSKID
[root_miss]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = 3C:3C:3C:3C:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF
[root_zx]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = $ZXSKID
[root_zy]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = $ZYSKID
[root_short]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = $SHORTSKID
[leaf_akid_name]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always, issuer:always
[leaf_split]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
subjectKeyIdentifier = $ZYSKID
[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
subjectKeyIdentifier = $YSKID
authorityKeyIdentifier = keyid:always
[leaf_ok]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[ca_crl]
database = $WORK/index.txt
crlnumber = $WORK/crlnumber
default_md = sha256
default_crl_days = 7300
crl_extensions = crl_ext
[crl_ext]
authorityKeyIdentifier = keyid:always
CNF

# $1 key-path  $2 name  $3 out  $4 serial  [$5 extensions, default root]
root(){
    openssl req -new -x509 -key "$1" -subj "/O=wolfSSL/CN=Shared SKID $2" \
        -days 7300 -sha256 -set_serial "$4" -config "$WORK/ext.cnf" \
        -extensions "${5:-root}" -out "$3"
}

# $1 key-path  $2 name  $3 issuer-cert  $4 issuer-key-path  $5 out  $6 serial
child(){
    openssl req -new -key "$1" -subj "/O=wolfSSL/CN=Shared SKID $2" \
        -config "$WORK/ext.cnf" -out "$WORK/c.csr"
    openssl x509 -req -in "$WORK/c.csr" -CA "$3" -CAkey "$4" \
        -set_serial "$6" -days 7300 -sha256 -extfile "$WORK/ext.cnf" \
        -extensions ca -out "$5"
}

for k in root1 root2 root3 root4 root5 root6 int-a int-b; do
    openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/$k-key.pem"
done

root "$WORK/root1-key.pem" "Root A" "$DIR/root-a-cert.pem" 1
root "$WORK/root1-key.pem" "Root B" "$DIR/root-b-cert.pem" 2
root "$WORK/root2-key.pem" "Root C" "$DIR/root-c-cert.pem" 3
child "$WORK/int-a-key.pem" "Intermediate A" "$DIR/root-a-cert.pem" \
    "$WORK/root1-key.pem" "$DIR/int-a-cert.pem" 4
child "$WORK/int-b-key.pem" "Intermediate B" "$DIR/root-b-cert.pem" \
    "$WORK/root1-key.pem" "$DIR/int-b-cert.pem" 5

# Only signs mismatch-leaf: issuer-y's name, root-a's key and SKID.
root "$WORK/root3-key.pem" "Issuer Y" "$DIR/issuer-y-cert.pem" 6 root_y
root "$WORK/root1-key.pem" "Issuer Y" "$WORK/signer-cert.pem" 7
openssl ecparam -name prime256v1 -genkey -noout \
    -out "$DIR/mismatch-leaf-key.pem"
openssl req -new -key "$DIR/mismatch-leaf-key.pem" \
    -subj "/O=wolfSSL/CN=example.com" -config "$WORK/ext.cnf" \
    -out "$WORK/c.csr"
openssl x509 -req -in "$WORK/c.csr" -CA "$WORK/signer-cert.pem" \
    -CAkey "$WORK/root1-key.pem" -set_serial 8 -days 7300 -sha256 \
    -extfile "$WORK/ext.cnf" -extensions leaf \
    -out "$DIR/mismatch-leaf-cert.pem"
openssl x509 -req -in "$WORK/c.csr" -CA "$DIR/issuer-y-cert.pem" \
    -CAkey "$WORK/root3-key.pem" -set_serial 9 -days 7300 -sha256 \
    -extfile "$WORK/ext.cnf" -extensions leaf_ok \
    -out "$DIR/good-leaf-cert.pem"
# Only signs akid-miss-leaf: issuer-y's name and key, an unknown SKID.
root "$WORK/root3-key.pem" "Issuer Y" "$WORK/signer-miss-cert.pem" 10 root_miss
openssl x509 -req -in "$WORK/c.csr" -CA "$WORK/signer-miss-cert.pem" \
    -CAkey "$WORK/root3-key.pem" -set_serial 11 -days 7300 -sha256 \
    -extfile "$WORK/ext.cnf" -extensions leaf_ok \
    -out "$DIR/akid-miss-leaf-cert.pem"

# Only signs akid-name-leaf: issuer-y's name, key and serial, an unknown SKID.
root "$WORK/root3-key.pem" "Issuer Y" "$WORK/signer-name-cert.pem" 6 root_miss
openssl x509 -req -in "$WORK/c.csr" -CA "$WORK/signer-name-cert.pem" \
    -CAkey "$WORK/root3-key.pem" -set_serial 15 -days 7300 -sha256 \
    -extfile "$WORK/ext.cnf" -extensions leaf_akid_name \
    -out "$DIR/akid-name-leaf-cert.pem"

# split-leaf: issuer-zx's name and key, issuer-zy's SKID as its own.
root "$WORK/root4-key.pem" "Issuer Z" "$DIR/issuer-zx-cert.pem" 12 root_zx
root "$WORK/root5-key.pem" "Issuer Z" "$DIR/issuer-zy-cert.pem" 13 root_zy
openssl x509 -req -in "$WORK/c.csr" -CA "$DIR/issuer-zx-cert.pem" \
    -CAkey "$WORK/root4-key.pem" -set_serial 14 -days 7300 -sha256 \
    -extfile "$WORK/ext.cnf" -extensions leaf_split \
    -out "$DIR/split-leaf-cert.pem"

# short-akid-leaf: short-root's key and SKID, a name no CA has.
root "$WORK/root6-key.pem" "Short Root" "$DIR/short-root-cert.pem" 16 \
    root_short
root "$WORK/root6-key.pem" "Short Other" "$WORK/signer-short-cert.pem" 17 \
    root_short
openssl x509 -req -in "$WORK/c.csr" -CA "$WORK/signer-short-cert.pem" \
    -CAkey "$WORK/root6-key.pem" -set_serial 18 -days 7300 -sha256 \
    -extfile "$WORK/ext.cnf" -extensions leaf_ok \
    -out "$DIR/short-akid-leaf-cert.pem"

# $1 name (a or b)  $2 serial (hex)
ocsp_resp(){
    subj=$(openssl x509 -in "$DIR/int-$1-cert.pem" -noout -subject \
        -nameopt compat | sed 's/^subject=//')
    printf 'V\t390101000000Z\t\t%s\tunknown\t%s\n' "$2" "$subj" \
        > "$WORK/ocsp-index.txt"
    openssl ocsp -issuer "$DIR/root-$1-cert.pem" \
        -cert "$DIR/int-$1-cert.pem" -no_nonce -reqout "$WORK/req.der"
    openssl ocsp -index "$WORK/ocsp-index.txt" -CA "$DIR/root-$1-cert.pem" \
        -rsigner "$DIR/root-$1-cert.pem" -rkey "$WORK/root1-key.pem" \
        -reqin "$WORK/req.der" -resp_key_id -resp_no_certs \
        -respout "$DIR/ocsp-int-$1-resp.der"
}
ocsp_resp a 04
ocsp_resp b 05

: > "$WORK/index.txt"
echo 01 > "$WORK/crlnumber"
openssl ca -gencrl -config "$WORK/ext.cnf" -name ca_crl \
    -cert "$DIR/root-b-cert.pem" -keyfile "$WORK/root1-key.pem" \
    -out "$DIR/crl-b.pem"
