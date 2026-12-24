#!/bin/sh

# gencrls, crl config already done, see taoCerts.txt for setup
check_result(){
    if [ $1 -ne 0 ]; then
        echo "Step failed, Abort"
        exit 1
    else
        echo "Step Succeeded!"
    fi
}

setup_files() {
    #set up the file system for updating the crls
    echo "setting up the file system for generating the crls..."
    echo ""
    mkdir demoCA || exit 1
    touch ./demoCA/index.txt || exit 1
    touch ./index.txt || exit 1
    touch ../crl/index.txt || exit 1
    touch ./crlnumber || exit 1
    touch ../crl/crlnumber || exit 1
    echo "01" >> crlnumber || exit 1
    echo "01" >> ../crl/crlnumber || exit 1
    touch ./blank.index.txt || exit 1
    touch ./demoCA/index.txt.attr || exit 1
    touch ../crl/index.txt.attr || exit 1
}

cleanup_files() {
    rm blank.index.txt || exit 1
    rm index.* || exit 1
    rm crlnumber* || exit 1
    rm -rf demoCA || exit 1
    echo "Removed ../wolfssl.cnf, blank.index.txt, index.*, crlnumber*, demoCA/"
    echo "        ../crl/index.txt"
    echo ""
    exit 0
}
trap cleanup_files EXIT

#setup the files
setup_files

# caCrl
# revoke server-revoked-cert.pem
echo "Step 1"
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out crl2.pem -keyfile ../client-key.pem -cert ../client-cert.pem
check_result $?

echo "Step 2"
openssl ca -config ../renewcerts/wolfssl.cnf -revoke ../server-revoked-cert.pem -keyfile ../ca-key.pem -cert ../ca-cert.pem
check_result $?

echo "Step 3"
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out crl.pem -keyfile ../ca-key.pem -cert ../ca-cert.pem
check_result $?

# metadata
echo "Step 4"
openssl crl -in crl.pem -text > tmp
check_result $?
mv tmp crl.pem
# install (only needed if working outside wolfssl)
#cp crl.pem ~/wolfssl/certs/crl/crl.pem

# crl2 create
echo "Step 5"
openssl crl -in crl.pem -text > tmp
check_result $?
echo "Step 6"
openssl crl -in crl2.pem -text >> tmp
check_result $?
mv tmp crl2.pem

# caCrl server revoked
echo "Step 7"
openssl ca -config ../renewcerts/wolfssl.cnf -revoke ../server-cert.pem -keyfile ../ca-key.pem -cert ../ca-cert.pem
check_result $?

# caCrl server revoked generation
echo "Step 8"
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out crl.revoked -keyfile ../ca-key.pem -cert ../ca-cert.pem
check_result $?

# metadata
echo "Step 9"
openssl crl -in crl.revoked -text > tmp
check_result $?
mv tmp crl.revoked
# install (only needed if working outside wolfssl)
#cp crl.revoked ~/wolfssl/certs/crl/crl.revoked


# remove revoked so next time through the normal CA won't have server revoked
cp blank.index.txt demoCA/index.txt

# revoke the general server cert
echo "Step 10"
openssl ca -config ../renewcerts/wolfssl.cnf -revoke ../server-cert.pem -keyfile ../ca-key.pem -cert ../ca-cert.pem
check_result $?

echo "Step 11"
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out extra-crls/general-server-crl.pem -keyfile ../ca-key.pem -cert ../ca-cert.pem
check_result $?

# remove revoked so next time through the normal CA won't have server revoked
cp blank.index.txt demoCA/index.txt

echo "Step 12"
# revoke an intermediate cert
openssl ca -config ../renewcerts/wolfssl.cnf -revoke ../intermediate/ca-int-cert.pem -keyfile ../ca-key.pem -cert ../ca-cert.pem
# Outlives ca-int.pem, so a test can check it after ca-int.pem expires
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 7300 -out extra-crls/ca-int-cert-revoked.pem -keyfile ../ca-key.pem -cert ../ca-cert.pem

# remove revoked so next time through the normal CA won't have server revoked
cp blank.index.txt demoCA/index.txt

# caEccCrl
echo "Step 13"
openssl ca -config ../renewcerts/wolfssl.cnf -revoke ../server-revoked-cert.pem -keyfile ../ca-ecc-key.pem -cert ../ca-ecc-cert.pem
check_result $?

echo "Step 14"
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out caEccCrl.pem -keyfile ../ca-ecc-key.pem -cert ../ca-ecc-cert.pem
check_result $?

# metadata
echo "Step 15"
openssl crl -in caEccCrl.pem -text > tmp
check_result $?
mv tmp caEccCrl.pem
# install (only needed if working outside wolfssl)
#cp caEccCrl.pem ~/wolfssl/certs/crl/caEccCrl.pem

# caEcc384Crl
# server-revoked-cert.pem is already revoked in Step 10
#openssl ca -config ../renewcerts/wolfssl.cnf -revoke ../server-revoked-cert.pem -keyfile ../ca-ecc384-key.pem -cert ../ca-ecc384-cert.pem

echo "Step 16"
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out caEcc384Crl.pem -keyfile ../ca-ecc384-key.pem -cert ../ca-ecc384-cert.pem
check_result $?

# metadata
echo "Step 17"
openssl crl -in caEcc384Crl.pem -text > tmp
check_result $?
mv tmp caEcc384Crl.pem
# install (only needed if working outside wolfssl)
#cp caEcc384Crl.pem ~/wolfssl/certs/crl/caEcc384Crl.pem

# cliCrl
echo "Step 18"
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out cliCrl.pem -keyfile ../client-key.pem -cert ../client-cert.pem
check_result $?

# metadata
echo "Step 19"
openssl crl -in cliCrl.pem -text > tmp
check_result $?
mv tmp cliCrl.pem
# install (only needed if working outside wolfssl)
#cp cliCrl.pem ~/wolfssl/certs/crl/cliCrl.pem

# eccCliCRL
echo "Step 20"
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out eccCliCRL.pem -keyfile ../ecc-client-key.pem -cert ../client-ecc-cert.pem
check_result $?

# metadata
echo "Step 21"
openssl crl -in eccCliCRL.pem -text > tmp
check_result $?
mv tmp eccCliCRL.pem
# install (only needed if working outside wolfssl)
#cp eccCliCRL.pem ~/wolfssl/certs/crl/eccCliCRL.pem

# eccSrvCRL
echo "Step 22"
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out eccSrvCRL.pem -keyfile ../ecc-key.pem -cert ../server-ecc.pem
check_result $?

# metadata
echo "Step 23"
openssl crl -in eccSrvCRL.pem -text > tmp
check_result $?
mv tmp eccSrvCRL.pem
# install (only needed if working outside wolfssl)
#cp eccSrvCRL.pem ~/wolfssl/certs/crl/eccSrvCRL.pem

# caEccCrl
echo "Step 24"
openssl ca -config ./wolfssl.cnf -gencrl -crldays 1000 -out caEccCrl.pem -keyfile ../ca-ecc-key.pem -cert ../ca-ecc-cert.pem
check_result $?

# ca-ecc384-cert
echo "Step 25"
openssl ca -config ./wolfssl.cnf -gencrl -crldays 1000 -out caEcc384Crl.pem -keyfile ../ca-ecc384-key.pem -cert ../ca-ecc384-cert.pem
check_result $?

# create crl and crl2 der files for unit test
echo "Step 26"
openssl crl -in crl.pem -inform PEM -out crl.der -outform DER
openssl crl -in crl2.pem -inform PEM -out crl2.der -outform DER
openssl crl -in caEccCrl.pem -inform PEM -out caEccCrl.der -outform DER
cat crl.der crl2.der > crl-chain.der

# clear state for RSA-PSS revoke
cp blank.index.txt demoCA/index.txt

echo "Step 27 RSA-PSS revoke"
openssl ca -config ../renewcerts/wolfssl.cnf -revoke ../rsapss/server-rsapss.pem -keyfile ../rsapss/ca-rsapss-priv.pem -cert ../rsapss/ca-rsapss.pem
check_result $?

echo "Step 28 RSA-PSS"
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out crl_rsapss.pem -keyfile ../rsapss/ca-rsapss-priv.pem -cert ../rsapss/ca-rsapss.pem
check_result $?

# metadata
echo "Step 29"
openssl crl -in crl_rsapss.pem -text > tmp
check_result $?
mv tmp crl_rsapss.pem

echo "Step 29 large CRL number( = 20 octets )"
echo d8afada7f08b38e6178bd0e5cd7b0df80071ba74 > crlnumber
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out extra-crls/large_crlnum.pem -keyfile ../ca-key.pem -cert ../ca-cert.pem
check_result $?

# metadata
echo "Step 29"
openssl crl -in extra-crls/large_crlnum.pem -text > tmp
check_result $?
mv tmp extra-crls/large_crlnum.pem

echo "Step 30 large CRL number( > 20 octets )"
echo 8bc28c3b3f7a6344cd464a9fdc837f2009deb94fd3 > crlnumber
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out extra-crls/large_crlnum2.pem -keyfile ../ca-key.pem -cert ../ca-cert.pem
check_result $?

# metadata
echo "Step 31"
openssl crl -in extra-crls/large_crlnum2.pem -text > tmp
check_result $?
mv tmp extra-crls/large_crlnum2.pem

# OCSP root-ca CRL (empty, no revocations)
cp blank.index.txt demoCA/index.txt
echo "01" > crlnumber

echo "Step 32a OCSP root-ca CRL"
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out ../ocsp/root-ca-crl.pem -keyfile ../ocsp/root-ca-key.pem -cert ../ocsp/root-ca-cert.pem
check_result $?

# metadata
echo "Step 32a OCSP root-ca CRL metadata"
openssl crl -in ../ocsp/root-ca-crl.pem -text > tmp
check_result $?
mv tmp ../ocsp/root-ca-crl.pem

# OCSP root-ca CRL revoking intermediate1
cp blank.index.txt demoCA/index.txt
echo "01" > crlnumber

echo "Step 32b OCSP root-ca CRL revoking intermediate1"
openssl ca -config ../renewcerts/wolfssl.cnf -revoke ../ocsp/intermediate1-ca-cert.pem -keyfile ../ocsp/root-ca-key.pem -cert ../ocsp/root-ca-cert.pem
check_result $?

echo "Step 32b OCSP root-ca CRL revoking intermediate1, gencrl"
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out ../ocsp/root-ca-crl-revoked.pem -keyfile ../ocsp/root-ca-key.pem -cert ../ocsp/root-ca-cert.pem
check_result $?

# metadata
echo "Step 32b OCSP root-ca CRL revoking intermediate1, metadata"
openssl crl -in ../ocsp/root-ca-crl-revoked.pem -text > tmp
check_result $?
mv tmp ../ocsp/root-ca-crl-revoked.pem

# OCSP intermediate1-ca CRL (empty, no revocations)
cp blank.index.txt demoCA/index.txt
echo "01" > crlnumber

echo "Step 32c OCSP intermediate1-ca CRL"
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out ../ocsp/intermediate1-ca-crl.pem -keyfile ../ocsp/intermediate1-ca-key.pem -cert ../ocsp/intermediate1-ca-cert.pem
check_result $?

# metadata
echo "Step 32c OCSP intermediate1-ca CRL metadata"
openssl crl -in ../ocsp/intermediate1-ca-crl.pem -text > tmp
check_result $?
mv tmp ../ocsp/intermediate1-ca-crl.pem

# OCSP intermediate1-ca CRL revoking server1
cp blank.index.txt demoCA/index.txt
echo "01" > crlnumber

echo "Step 32d OCSP intermediate1-ca CRL revoking server1"
openssl ca -config ../renewcerts/wolfssl.cnf -revoke ../ocsp/server1-cert.pem -keyfile ../ocsp/intermediate1-ca-key.pem -cert ../ocsp/intermediate1-ca-cert.pem
check_result $?

echo "Step 32d OCSP intermediate1-ca CRL revoking server1, gencrl"
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out ../ocsp/intermediate1-ca-crl-revoked.pem -keyfile ../ocsp/intermediate1-ca-key.pem -cert ../ocsp/intermediate1-ca-cert.pem
check_result $?

# metadata
echo "Step 32d OCSP intermediate1-ca CRL revoking server1, metadata"
openssl crl -in ../ocsp/intermediate1-ca-crl-revoked.pem -text > tmp
check_result $?
mv tmp ../ocsp/intermediate1-ca-crl-revoked.pem

cp blank.index.txt demoCA/index.txt

echo "Step 33 larger CRL number( 57 octets )"
python3 -c "print('4' * 114)" > crlnumber # 0x41 * 57 = 114 hex chars crlnumber
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out extra-crls/crlnum_57oct.pem -keyfile ../ca-key.pem -cert ../ca-cert.pem
check_result $?
# metadata
echo "Step 34"
openssl crl -in extra-crls/crlnum_57oct.pem -text > tmp
check_result $?
mv tmp extra-crls/crlnum_57oct.pem

echo "Step 35 larger CRL number( 64 octets )"
python3 -c "print('4' * 128)" > crlnumber # 0x41 * 64 = 128 hex chars crlnumber
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 1000 -out extra-crls/crlnum_64oct.pem -keyfile ../ca-key.pem -cert ../ca-cert.pem
check_result $?

# metadata
echo "Step 36"
openssl crl -in extra-crls/crlnum_64oct.pem -text > tmp
check_result $?
mv tmp extra-crls/crlnum_64oct.pem

# CRL with revoked-entry reason extension for parser/cleanup tests.
cp blank.index.txt demoCA/index.txt
# Reset CRL number state so this test fixture is independent of the
# preceding large-CRL-number steps.
echo "01" > crlnumber
echo "01" > ../crl/crlnumber
echo "Step 37 reason-extension CRL revoke"
openssl ca -config ../renewcerts/wolfssl.cnf -revoke ../server-cert.pem \
    -crl_reason keyCompromise -keyfile ../ca-key.pem -cert ../ca-cert.pem
check_result $?

echo "Step 38 reason-extension CRL"
openssl ca -config ../renewcerts/wolfssl.cnf -gencrl -crldays 3650 \
    -out crl_reason.pem -keyfile ../ca-key.pem -cert ../ca-cert.pem
check_result $?

# metadata
echo "Step 39"
openssl crl -in crl_reason.pem -text > tmp
check_result $?
mv tmp crl_reason.pem
cp blank.index.txt demoCA/index.txt

# CRL whose 8 octet authority key id has leading, interior and trailing zeros
echo "Step 40 zero octet authority key id CRL"
cat > akid.cnf <<'EOF'
[ ca ]
default_ca = CA_default
[ CA_default ]
database = ./demoCA/index.txt
crlnumber = ./crlnumber
default_md = sha256
crl_extensions = crl_ext
[ crl_ext ]
authorityKeyIdentifier = keyid:always
[ req ]
distinguished_name = dn
prompt = no
[ dn ]
CN = wolfSSL AKID Zero Octets CA
[ akid_ca ]
basicConstraints = critical,CA:true
keyUsage = critical,cRLSign,keyCertSign
subjectKeyIdentifier = 00:01:00:03:04:05:06:00
EOF
echo "01" > crlnumber
openssl req -new -x509 -config akid.cnf -extensions akid_ca \
    -key ../ca-key.pem -days 3650 -out akid-ca.pem
check_result $?
openssl ca -config akid.cnf -gencrl -crldays 3650 -keyfile ../ca-key.pem \
    -cert akid-ca.pem -out extra-crls/akid_zero_octets.pem
check_result $?

# metadata
echo "Step 41"
openssl crl -in extra-crls/akid_zero_octets.pem -text > tmp
check_result $?
mv tmp extra-crls/akid_zero_octets.pem
rm -f akid.cnf akid-ca.pem
cp blank.index.txt demoCA/index.txt

# v1 CRLs without a CRL number, ordered by thisUpdate when loaded.
# -crl_lastupdate and -crl_nextupdate need OpenSSL 3.0 or later.
echo "Step 42 CRLs without a CRL number"
cat > nonum.cnf <<'EOF'
[ ca ]
default_ca = CA_default
[ CA_default ]
database = ./demoCA/index.txt
default_md = sha256
EOF
openssl ca -config nonum.cnf -gencrl -keyfile ../ca-key.pem \
    -cert ../ca-cert.pem -crl_lastupdate 19990101000000Z \
    -crl_nextupdate 20491231235959Z -out extra-crls/crl_nonum_1999.pem
check_result $?
openssl ca -config nonum.cnf -revoke ../server-cert.pem \
    -keyfile ../ca-key.pem -cert ../ca-cert.pem
check_result $?
openssl ca -config nonum.cnf -gencrl -keyfile ../ca-key.pem \
    -cert ../ca-cert.pem -crl_lastupdate 20400101000000Z \
    -crl_nextupdate 20491231235959Z -out extra-crls/crl_nonum_new.pem
check_result $?
openssl ca -config nonum.cnf -gencrl -keyfile ../ca-key.pem \
    -cert ../ca-cert.pem -crl_lastupdate 20500101000000Z \
    -crl_nextupdate 20510101000000Z -out extra-crls/crl_nonum_gt.pem
check_result $?

# metadata
echo "Step 43"
for f in 1999 new gt; do
    openssl crl -in extra-crls/crl_nonum_$f.pem -text > tmp
    check_result $?
    mv tmp extra-crls/crl_nonum_$f.pem
done
rm -f nonum.cnf
cp blank.index.txt demoCA/index.txt

exit 0
