#!/usr/bin/env bash
#
# gen-nc-ancestor.sh
# Re-sign the NameConstraints ancestor-walk test certs from committed
# keys. Cert SKIDs are stable across runs; 01-uri-permit-ca and its
# permissive sibling are pinned to satisfy the AKID-disambiguation test.

set -e

check_result(){
    if [ $1 -ne 0 ]; then
        echo "$2 Failed, Abort"
        exit 1
    else
        echo "$2 Succeeded!"
    fi
}

DIR="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Issue a child cert from $issuer_cert/$issuer_key.
# $1 child-key  $2 subject-CN  $3 out-cert  $4 ext-file  $5 ext-section  $6 serial
mkchild(){
    local child_key=$1 cn=$2 out=$3 extfile=$4 extsec=$5 serial=$6
    openssl req -new -key "$child_key" -out "$WORK/child.csr" \
        -subj "/C=US/O=NC Tests/CN=$cn" -config "$extfile"
    check_result $? "$(basename "$out"): csr"
    openssl x509 -req -in "$WORK/child.csr" \
        -CA "$issuer_cert" -CAkey "$issuer_key" \
        -set_serial "$serial" -out "$out" -days 7300 -sha256 \
        -extfile "$extfile" -extensions "$extsec"
    check_result $? "$(basename "$out"): sign"
    rm -f "$WORK/child.csr"
}

# ---- ext configs ----

cat > "$WORK/root.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF

cat > "$WORK/uri-permit-ca.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
[v3_uri_permit]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
nameConstraints = critical, permitted;URI:.example.com
EOF

cat > "$WORK/uri-permit-ca-critext.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
[v3_uri_permit_critext]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
1.2.3.4.5.6.7.8 = critical, DER:05:00
nameConstraints = critical, permitted;URI:.example.com
EOF

cat > "$WORK/sub-ca-nonc.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
[v3_sub_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

cat > "$WORK/selfissued-ca.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
[v3_selfissued_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = 11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11
authorityKeyIdentifier = keyid
EOF

cat > "$WORK/selfloop-ca.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
[v3_selfloop_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = 22:22:22:00:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22
authorityKeyIdentifier = issuer:always
EOF

cat > "$WORK/akid-alt-issuer.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
[v3_akid_name_alt]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = 44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44
[v3_akid_skid_alt]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF

cat > "$WORK/akid-sub-ca.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
[v3_akid_name_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = 33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33
authorityKeyIdentifier = keyid, issuer:always
[v3_akid_skid_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = 55:55:55:55:55:55:55:55:55:55:55:55:55:55:55:55:55:55:55:55
authorityKeyIdentifier = keyid
EOF

cat > "$WORK/leaf-attacker.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
[v3_leaf_attacker]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = critical, URI:https://attacker.com/leaf
EOF

cat > "$WORK/leaf-critext.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
[v3_leaf_critext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
1.2.3.4.5.6.7.8 = critical, DER:05:00
subjectAltName = critical, URI:https://attacker.com/leaf
EOF

cat > "$WORK/leaf-valid.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
[v3_leaf_valid]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = critical, URI:https://benign.example.com/
EOF

# ---- 00 root (self-signed) ----

openssl req -new -x509 -key "$DIR/00-root-key.pem" \
    -out "$DIR/00-root-cert.pem" \
    -subj "/C=US/O=NC Tests/CN=NC Test Root" \
    -config "$WORK/root.cnf" -extensions v3_ca \
    -set_serial 0x10 -days 7300 -sha256
check_result $? "00-root-cert.pem"

# ---- 01 uri-permit-ca (permits URI:.example.com), issued by root ----

issuer_cert="$DIR/00-root-cert.pem"
issuer_key="$DIR/00-root-key.pem"
mkchild "$DIR/01-uri-permit-ca-key.pem" "URI Permit CA" \
    "$DIR/01-uri-permit-ca-cert.pem" "$WORK/uri-permit-ca.cnf" \
    v3_uri_permit 0x11

# ---- 01 uri-permit-ca-critext: uri-permit-ca with an unknown critical
# extension ahead of its name constraints, issued by root ----

mkchild "$DIR/01-uri-permit-ca-key.pem" "URI Permit CA" \
    "$DIR/01-uri-permit-ca-critext-cert.pem" \
    "$WORK/uri-permit-ca-critext.cnf" v3_uri_permit_critext 0x16

# ---- 00 uri-permit-ca-permissive (same-DN distractor, self-signed) ----

openssl req -new -x509 -key "$DIR/00-uri-permit-ca-permissive-key.pem" \
    -out "$DIR/00-uri-permit-ca-permissive-cert.pem" \
    -subj "/C=US/O=NC Tests/CN=URI Permit CA" \
    -config "$WORK/root.cnf" -extensions v3_ca \
    -set_serial 0x12 -days 7300 -sha256
check_result $? "00-uri-permit-ca-permissive-cert.pem"

# ---- 02 benign-sub-ca (no NC), issued by uri-permit-ca ----

issuer_cert="$DIR/01-uri-permit-ca-cert.pem"
issuer_key="$DIR/01-uri-permit-ca-key.pem"
mkchild "$DIR/02-benign-sub-ca-key.pem" "Benign Sub CA" \
    "$DIR/02-benign-sub-ca-cert.pem" "$WORK/sub-ca-nonc.cnf" \
    v3_sub_ca 0x20

# ---- 03 leaf-attacker (URI violates grandparent's permit), issued by sub-ca ----

issuer_cert="$DIR/02-benign-sub-ca-cert.pem"
issuer_key="$DIR/02-benign-sub-ca-key.pem"
mkchild "$DIR/03-leaf-attacker-key.pem" "NC Test Attacker Leaf" \
    "$WORK/03-leaf-cert.pem" "$WORK/leaf-attacker.cnf" \
    v3_leaf_attacker 0x30

# ---- 03 valid-leaf (URI inside permit), issued by sub-ca ----

mkchild "$DIR/03-valid-leaf-key.pem" "NC Test Valid Leaf" \
    "$DIR/03-valid-leaf-cert.pem" "$WORK/leaf-valid.cnf" \
    v3_leaf_valid 0x31

# ---- 01 uri-permit-ca-selfissued: subject == issuer == uri-permit-ca's DN
# and uri-permit-ca's key, no NC, distinct SKID. Issued by uri-permit-ca,
# so it reaches a peer in the chain below it. ----

issuer_cert="$DIR/01-uri-permit-ca-cert.pem"
issuer_key="$DIR/01-uri-permit-ca-key.pem"
mkchild "$DIR/01-uri-permit-ca-key.pem" "URI Permit CA" \
    "$DIR/01-uri-permit-ca-selfissued-cert.pem" "$WORK/selfissued-ca.cnf" \
    v3_selfissued_ca 0x13

# ---- 03 leaves issued by the self-issued CA ----

issuer_cert="$DIR/01-uri-permit-ca-selfissued-cert.pem"
issuer_key="$DIR/01-uri-permit-ca-key.pem"
mkchild "$DIR/03-leaf-attacker-key.pem" "NC Test Attacker Leaf" \
    "$DIR/03-selfissued-leaf-cert.pem" "$WORK/leaf-attacker.cnf" \
    v3_leaf_attacker 0x32
mkchild "$DIR/03-valid-leaf-key.pem" "NC Test Valid Leaf" \
    "$DIR/03-selfissued-valid-leaf-cert.pem" "$WORK/leaf-valid.cnf" \
    v3_leaf_valid 0x33

# ---- 01 uri-permit-ca-selfloop: same DN as uri-permit-ca, own key, and an
# AKID with no keyIdentifier. Its SKID is pinned to uri-permit-ca's CA-table
# row (first 4 bytes big-endian, modulo 11) so a name lookup reaches it
# first. ----

issuer_cert="$DIR/01-uri-permit-ca-cert.pem"
issuer_key="$DIR/01-uri-permit-ca-key.pem"
mkchild "$DIR/01-uri-permit-ca-selfloop-key.pem" "URI Permit CA" \
    "$DIR/01-uri-permit-ca-selfloop-cert.pem" "$WORK/selfloop-ca.cnf" \
    v3_selfloop_ca 0x14

issuer_cert="$DIR/01-uri-permit-ca-selfloop-cert.pem"
issuer_key="$DIR/01-uri-permit-ca-selfloop-key.pem"
mkchild "$DIR/03-leaf-attacker-key.pem" "NC Test Attacker Leaf" \
    "$DIR/03-selfloop-leaf-cert.pem" "$WORK/leaf-attacker.cnf" \
    v3_leaf_attacker 0x34
mkchild "$DIR/03-valid-leaf-key.pem" "NC Test Valid Leaf" \
    "$DIR/03-selfloop-valid-leaf-cert.pem" "$WORK/leaf-valid.cnf" \
    v3_leaf_valid 0x35

# ---- 02 akid-name-ca: AKID keyIdentifier matches no CA; only its AKID
# issuer and serial lead to uri-permit-ca (WOLFSSL_AKID_NAME). Signed via a
# copy of uri-permit-ca with another SKID. ----

issuer_cert="$DIR/00-root-cert.pem"
issuer_key="$DIR/00-root-key.pem"
mkchild "$DIR/01-uri-permit-ca-key.pem" "URI Permit CA" \
    "$WORK/akid-name-alt-cert.pem" "$WORK/akid-alt-issuer.cnf" \
    v3_akid_name_alt 0x11

issuer_cert="$WORK/akid-name-alt-cert.pem"
issuer_key="$DIR/01-uri-permit-ca-key.pem"
mkchild "$DIR/02-benign-sub-ca-key.pem" "AKID Name CA" \
    "$DIR/02-akid-name-ca-cert.pem" "$WORK/akid-sub-ca.cnf" \
    v3_akid_name_ca 0x21

issuer_cert="$DIR/02-akid-name-ca-cert.pem"
issuer_key="$DIR/02-benign-sub-ca-key.pem"
mkchild "$DIR/03-leaf-attacker-key.pem" "NC Test Attacker Leaf" \
    "$DIR/03-akid-name-leaf-cert.pem" "$WORK/leaf-attacker.cnf" \
    v3_leaf_attacker 0x36
mkchild "$DIR/03-valid-leaf-key.pem" "NC Test Valid Leaf" \
    "$DIR/03-akid-name-valid-leaf-cert.pem" "$WORK/leaf-valid.cnf" \
    v3_leaf_valid 0x37

# ---- 02 akid-skid-ca: AKID matches uri-permit-ca's SKID but its issuer
# name does not (WOLFSSL_ALLOW_AKID_SKID_MATCH). Signed via a renamed copy
# of uri-permit-ca. ----

issuer_cert="$DIR/00-root-cert.pem"
issuer_key="$DIR/00-root-key.pem"
mkchild "$DIR/01-uri-permit-ca-key.pem" "URI Permit CA Renamed" \
    "$WORK/akid-skid-alt-cert.pem" "$WORK/akid-alt-issuer.cnf" \
    v3_akid_skid_alt 0x15

issuer_cert="$WORK/akid-skid-alt-cert.pem"
issuer_key="$DIR/01-uri-permit-ca-key.pem"
mkchild "$DIR/02-benign-sub-ca-key.pem" "AKID SKID Match CA" \
    "$DIR/02-akid-skid-ca-cert.pem" "$WORK/akid-sub-ca.cnf" \
    v3_akid_skid_ca 0x22

issuer_cert="$DIR/02-akid-skid-ca-cert.pem"
issuer_key="$DIR/02-benign-sub-ca-key.pem"
mkchild "$DIR/03-leaf-attacker-key.pem" "NC Test Attacker Leaf" \
    "$DIR/03-akid-skid-leaf-cert.pem" "$WORK/leaf-attacker.cnf" \
    v3_leaf_attacker 0x38
mkchild "$DIR/03-valid-leaf-key.pem" "NC Test Valid Leaf" \
    "$DIR/03-akid-skid-valid-leaf-cert.pem" "$WORK/leaf-valid.cnf" \
    v3_leaf_valid 0x39

# ---- 03 critext-leaf: attacker leaf with an unknown critical extension ahead
# of its subjectAltName, which must still be decoded ----

issuer_cert="$DIR/02-benign-sub-ca-cert.pem"
issuer_key="$DIR/02-benign-sub-ca-key.pem"
mkchild "$DIR/03-leaf-attacker-key.pem" "NC Test Crit Ext Leaf" \
    "$DIR/03-critext-leaf-cert.pem" "$WORK/leaf-critext.cnf" \
    v3_leaf_critext 0x3A

# ---- 02 nested-nc-ca: a second CA permitting URI:.example.com, issued by
# uri-permit-ca, above an unconstrained CA and an attacker leaf ----

issuer_cert="$DIR/01-uri-permit-ca-cert.pem"
issuer_key="$DIR/01-uri-permit-ca-key.pem"
mkchild "$DIR/03-valid-leaf-key.pem" "Nested NC CA" \
    "$DIR/02-nested-nc-ca-cert.pem" "$WORK/uri-permit-ca.cnf" \
    v3_uri_permit 0x23

issuer_cert="$DIR/02-nested-nc-ca-cert.pem"
issuer_key="$DIR/03-valid-leaf-key.pem"
mkchild "$DIR/01-uri-permit-ca-selfloop-key.pem" "Nested Sub CA" \
    "$DIR/03-nested-sub-ca-cert.pem" "$WORK/sub-ca-nonc.cnf" \
    v3_sub_ca 0x24

issuer_cert="$DIR/03-nested-sub-ca-cert.pem"
issuer_key="$DIR/01-uri-permit-ca-selfloop-key.pem"
mkchild "$DIR/03-leaf-attacker-key.pem" "NC Test Attacker Leaf" \
    "$DIR/04-nested-leaf-cert.pem" "$WORK/leaf-attacker.cnf" \
    v3_leaf_attacker 0x3B

# ---- Concatenated bundle: attacker leaf + benign-sub-ca + uri-permit-ca ----

cat "$WORK/03-leaf-cert.pem" \
    "$DIR/02-benign-sub-ca-cert.pem" \
    "$DIR/01-uri-permit-ca-cert.pem" \
    > "$DIR/03-leaf-chain.pem"
check_result $? "03-leaf-chain.pem"

# ---- Bundles under uri-permit-ca-critext: a leaf + benign-sub-ca +
# uri-permit-ca-critext ----

cat "$WORK/03-leaf-cert.pem" \
    "$DIR/02-benign-sub-ca-cert.pem" \
    "$DIR/01-uri-permit-ca-critext-cert.pem" \
    > "$DIR/03-leaf-chain-critext-ca.pem"
check_result $? "03-leaf-chain-critext-ca.pem"
cat "$DIR/03-valid-leaf-cert.pem" \
    "$DIR/02-benign-sub-ca-cert.pem" \
    "$DIR/01-uri-permit-ca-critext-cert.pem" \
    > "$DIR/03-valid-leaf-chain-critext-ca.pem"
check_result $? "03-valid-leaf-chain-critext-ca.pem"

echo "Generated chain in $DIR/"
ls -la "$DIR/"
