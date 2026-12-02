#!/bin/sh
#
# test_gen_crt_bundle.sh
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
#
# Run gen_crt_bundle.py for each Kconfig bundle mode, as the ESP-IDF
# CMakeLists.txt does, and check the certificate count in the output.
#
# Requires python with the cryptography package (e.g. after ESP-IDF export.sh).
# Usage: test_gen_crt_bundle.sh [python]

DIR=$(cd "$(dirname "$0")" && pwd)
PY=${1:-python3}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
FAILED=0
PYENV=

# Number of certificates in the given PEM files.
pem_count() {
    cat "$@" | grep -c -- "-----BEGIN CERTIFICATE-----"
}

# run_mode <name> <expected count> <gen_crt_bundle.py args...>
run_mode() {
    NAME=$1
    EXPECT=$2
    shift 2
    rm -f "$WORK/x509_crt_bundle_wolfssl"
    # shellcheck disable=SC2086 # PYENV is empty or one VAR=value word
    if ! (cd "$WORK" && env $PYENV "$PY" "$DIR/gen_crt_bundle.py" -q "$@"); then
        echo "FAIL $NAME: gen_crt_bundle.py exited non-zero"
        FAILED=1
        return
    fi
    # The bundle starts with a big-endian 16-bit certificate count.
    # shellcheck disable=SC2046 # split od output into the two bytes
    set -- $(od -An -tu1 -N2 "$WORK/x509_crt_bundle_wolfssl")
    GOT=$(( $1 * 256 + $2 ))
    if [ "$GOT" -ne "$EXPECT" ]; then
        echo "FAIL $NAME: $GOT certificates, expected $EXPECT"
        FAILED=1
    else
        echo "ok   $NAME: $GOT certificates"
    fi
}

ALL="$DIR/cacrt_all.pem"
LOCAL="$DIR/cacrt_local.pem"
DEPRECATED="$DIR/cacrt_deprecated.pem"
CSV="$DIR/cmn_crt_authorities.csv"

N_ALL=$(pem_count "$ALL")
N_LOCAL=$(pem_count "$LOCAL")
N_DEPRECATED=$(pem_count "$DEPRECATED")
# Every distinct name in the CSV's second column must match one cert in
# cacrt_all.pem. Count them the way gen_crt_bundle.py reads them.
N_CMN=$("$PY" -c 'import csv, sys
rows = csv.reader(open(sys.argv[1], encoding="utf-8"))
next(rows)
print(len({row[1] for row in rows if row}))' "$CSV")

# The roots excluded on purpose (see README.md) must not be in any input.
# The old Firmaprofesional root shares its name with the current one;
# gen_crt_bundle.py fails on such a duplicate subject (tested below), and the
# host test's order check is a second safeguard.
for pem in "$ALL" "$LOCAL" "$DEPRECATED"; do
    openssl crl2pkcs7 -nocrl -certfile "$pem" |
        openssl pkcs7 -print_certs -noout
done > "$WORK/subjects"
# Without every subject, a missing name below would prove nothing.
N_SUBJECTS=$(grep -c '^subject=' "$WORK/subjects")
if [ "$N_SUBJECTS" -ne $(( N_ALL + N_LOCAL + N_DEPRECATED )) ]; then
    echo "FAIL read $N_SUBJECTS certificate subjects with openssl"
    FAILED=1
fi
for cn in "emSign ECC Root CA - G3" "AAA Certificate Services" \
          "E-Tugra Global Root CA RSA v3" "E-Tugra Global Root CA ECC v3" \
          "Entrust Root Certification Authority" \
          "Entrust Root Certification Authority - G2" \
          "Entrust Root Certification Authority - EC1" \
          "Entrust Root Certification Authority - G4" \
          "Entrust.net Certification Authority (2048)" \
          "AffirmTrust Commercial" "AffirmTrust Networking" \
          "AffirmTrust Premium" "AffirmTrust Premium ECC"; do
    if grep -q "^subject=.*CN *= *$cn\$" "$WORK/subjects"; then
        echo "FAIL excluded root is back: $cn"
        FAILED=1
    else
        echo "ok   excluded: $cn"
    fi
done

run_mode "FULL" $(( N_ALL + N_LOCAL )) \
    --input "$ALL" "$LOCAL"
run_mode "FULL+DEPRECATED" $(( N_ALL + N_LOCAL + N_DEPRECATED )) \
    --input "$ALL" "$LOCAL" "$DEPRECATED"
run_mode "CMN" $(( N_CMN + N_LOCAL )) \
    --input "$ALL" "$LOCAL" --filter "$CSV"
run_mode "CMN+DEPRECATED" $(( N_CMN + N_LOCAL + N_DEPRECATED )) \
    --input "$ALL" "$LOCAL" "$DEPRECATED" --filter "$CSV"

# Bundles include roots with serial number 0, which cryptography warns about.
# Generation must still work when warnings are errors.
PYENV=PYTHONWARNINGS=error
run_mode "FULL+DEPRECATED (warnings as errors)" \
    $(( N_ALL + N_LOCAL + N_DEPRECATED )) \
    --input "$ALL" "$LOCAL" "$DEPRECATED"
PYENV=

# reject <name> [--expect <message>] <gen_crt_bundle.py args...>: generation
# must fail rather than drop roots, with an InputError (exit 2) rather than a
# traceback, and print <message> when given.
reject() {
    NAME=$1
    shift
    EXPECT_MSG=
    if [ "$1" = "--expect" ]; then
        EXPECT_MSG=$2
        shift 2
    fi
    OUT=$(cd "$WORK" && "$PY" "$DIR/gen_crt_bundle.py" -q "$@" 2>&1)
    RC=$?
    if [ "$RC" -eq 0 ]; then
        echo "FAIL $NAME was accepted"
        FAILED=1
    elif [ "$RC" -ne 2 ]; then
        echo "FAIL $NAME: exit $RC, expected an InputError (2): $OUT"
        FAILED=1
    elif [ -n "$EXPECT_MSG" ] &&
            ! printf '%s\n' "$OUT" | grep -qF -- "$EXPECT_MSG"; then
        echo "FAIL $NAME failed without \"$EXPECT_MSG\": $OUT"
        FAILED=1
    else
        echo "ok   rejected: $NAME"
    fi
}

# One name that matches nothing, next to all the real ones.
{ cat "$CSV"; printf 'nobody,No Such Root CA\n'; } > "$WORK/bad.csv"
reject "unmatched filter name" --input "$ALL" --filter "$WORK/bad.csv"
{ cat "$CSV"; printf 'nobody\n'; } > "$WORK/short.csv"
reject "one-column filter row" --input "$ALL" --filter "$WORK/short.csv"
# Blank lines in the filter file are skipped.
{ cat "$CSV"; printf '\n'; } > "$WORK/blank.csv"
run_mode "CMN, filter with a blank line" $(( N_CMN + N_LOCAL )) \
    --input "$ALL" "$LOCAL" --filter "$WORK/blank.csv"
: > "$WORK/empty.pem"
reject "PEM input with no certificate" --input "$ALL" "$WORK/empty.pem"
# Only an empty cacrt_local.pem is allowed, not one with an unreadable cert.
mkdir "$WORK/local"
sed 's/^-----BEGIN CERTIFICATE-----$/& /' "$ALL" > "$WORK/local/cacrt_local.pem"
reject "unreadable cacrt_local.pem" --input "$ALL" "$WORK/local/cacrt_local.pem"
# The callback finds a root by its subject: a repeated cert is dropped, but
# two different certs with one subject (here the self-signed test root and
# its cross-sign) must fail.
run_mode "FULL with a repeated input" $(( N_ALL + N_LOCAL )) \
    --input "$ALL" "$LOCAL" "$ALL"
awk '/BEGIN CERT/ {n++} n == 2' "$DIR/test/certs/x_ok.pem" > "$WORK/cross.pem"
if [ "$(pem_count "$WORK/cross.pem")" -ne 1 ]; then
    echo "FAIL cross.pem: expected the one cross-sign from x_ok.pem"
    FAILED=1
fi
reject "two certificates with one subject" \
    --expect "Duplicate certificate subject" \
    --input "$DIR/test/certs/test_roots.pem" "$WORK/cross.pem"

# Subjects the sort key cannot render as wolfSSL does: a givenName (wolfSSL
# renders it only with WOLFSSL_CERT_NAME_ALL) and a BMPString CN (wolfSSL
# copies the bytes; cryptography decodes them). Both must be refused, not
# sorted wrong.
openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/rk.key"
openssl req -x509 -new -key "$WORK/rk.key" -subj "/GN=x/CN=gn" -days 1 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$WORK/gn_root.pem" 2>/dev/null
printf '[req]\ndistinguished_name=dn\nprompt=no\nstring_mask=pkix\n[dn]\nCN=bmp@x\n' \
    > "$WORK/bmp.cnf"
openssl req -x509 -new -key "$WORK/rk.key" -config "$WORK/bmp.cnf" -days 1 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$WORK/bmp_root.pem" 2>/dev/null
reject "givenName subject" \
    --expect "does not render as wolfSSL does" \
    --input "$ALL" "$WORK/gn_root.pem"
reject "BMPString subject" \
    --expect "does not render as wolfSSL does" \
    --input "$ALL" "$WORK/bmp_root.pem"
# A subject past WC_ASN_NAME_MAX: GetRDN() would drop RDNs, so refuse it.
# Six 60-byte OUs, since a single attribute is capped at 64 bytes.
OU60=$(printf 'o%.0s' $(seq 1 60))
LONG="/OU=$OU60/OU=$OU60/OU=$OU60/OU=$OU60/OU=$OU60/OU=$OU60/CN=long"
openssl req -x509 -new -key "$WORK/rk.key" -subj "$LONG" -days 1 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$WORK/long_root.pem" 2>/dev/null
reject "subject longer than wolfSSL keeps" \
    --expect "longer than wolfSSL keeps" \
    --input "$ALL" "$WORK/long_root.pem"
# A pilot attribute (arc 2) that wolfSSL's GetRDN() does not know fails the
# whole cert, so the root could never be found. openssl cannot write one, so
# build the cert with the cryptography package the generator already needs.
"$PY" - "$WORK/pilot_root.pem" <<'EOF'
import datetime, sys
from cryptography import x509
from cryptography.x509.oid import NameOID, ObjectIdentifier
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
key = ec.generate_private_key(ec.SECP256R1())
name = x509.Name([
    x509.NameAttribute(ObjectIdentifier('0.9.2342.19200300.100.1.2'), 'p'),
    x509.NameAttribute(NameOID.COMMON_NAME, 'pilot'),
])
now = datetime.datetime(2026, 1, 1)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(1)
        .not_valid_before(now).not_valid_after(now.replace(year=2126))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None),
                       critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False,
                                     True, True, False, False), critical=True)
        .sign(key, hashes.SHA256()))
open(sys.argv[1], 'wb').write(cert.public_bytes(serialization.Encoding.PEM))
EOF
reject "pilot attribute wolfSSL does not parse" \
    --expect "does not parse" \
    --input "$ALL" "$WORK/pilot_root.pem"

exit $FAILED
