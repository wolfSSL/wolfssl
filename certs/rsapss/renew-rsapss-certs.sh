#!/usr/bin/env bash

check_result(){
    if [ $1 -ne 0 ]; then
        echo "Failed at \"$2\", Abort"
        exit 1
    else
        echo "Step Succeeded!"
    fi
}

############################################################
####### update the self-signed root-rsapss.pem #############
############################################################
echo "Updating root-rsapss.pem"
echo ""
#pipe the following arguments to openssl req...
echo -e "US\\nMontana\\nBozeman\\nwolfSSL_RSA-PSS\\nRoot-RSA-PSS\\nwww.wolfssl.com\\nfacts@wolfssl.com\\n.\\n.\\n" | \
openssl req -new -key root-rsapss-priv.pem -config ../renewcerts/wolfssl.cnf -nodes -out root-rsapss.csr
check_result $? "Generate request"

openssl x509 -req -in root-rsapss.csr -days 1000 -extfile ../renewcerts/wolfssl.cnf -extensions ca_ecc_cert -signkey root-rsapss-priv.pem -out root-rsapss.pem
check_result $? "Generate certificate"
rm root-rsapss.csr

openssl x509 -in root-rsapss.pem -outform DER > root-rsapss.der
check_result $? "Convert to DER"
openssl x509 -in root-rsapss.pem -text > tmp.pem
check_result $? "Add text"
mv tmp.pem root-rsapss.pem
echo "End of section"
echo "---------------------------------------------------------------------"

############################################################
####### update ca-rsapss.pem signed by root ################
############################################################
echo "Updating ca-rsapss.pem"
echo ""
#pipe the following arguments to openssl req...
echo -e "US\\nMontana\\nBozeman\\nwolfSSL_RSAPSS\\nCA-RSAPSS\\nwww.wolfssl.com\\nfacts@wolfssl.com\\n\\n\\n\\n" | openssl req -new -key ca-rsapss-priv.pem -config ../renewcerts/wolfssl.cnf -nodes -out ca-rsapss.csr
check_result $? "Generate request"

openssl x509 -req -in ca-rsapss.csr -days 1000 -extfile ../renewcerts/wolfssl.cnf -extensions ca_ecc_cert -CA root-rsapss.pem -CAkey root-rsapss-priv.pem -set_serial 01 -out ca-rsapss.pem
check_result $? "Generate certificate"
rm ca-rsapss.csr

openssl x509 -in ca-rsapss.pem -outform DER > ca-rsapss.der
check_result $? "Convert to DER"
openssl x509 -in ca-rsapss.pem -text > tmp.pem
check_result $? "Add text"
mv tmp.pem ca-rsapss.pem
echo "End of section"
echo "---------------------------------------------------------------------"

############################################################
####### update server-mix-rsapss.pem signed by ca ##########
############################################################
echo "Updating server-mix-rsapss.pem"
echo ""
#pipe the following arguments to openssl req...
echo -e "US\\nMontana\\nBozeman\\nwolfSSL_RSAPSS\\nServer-MIX-RSAPSS\\nwww.wolfssl.com\\nfacts@wolfssl.com\\n\\n\\n\\n" | openssl req -new -key ../server-key.pem -config ../renewcerts/wolfssl.cnf -nodes -out server-mix-rsapss.csr
check_result $? "Generate request"

openssl x509 -req -in server-mix-rsapss.csr -days 1000 -extfile ../renewcerts/wolfssl.cnf -extensions server_ecc -CA ../ca-cert.pem -CAkey ../ca-key.pem -sigopt rsa_padding_mode:pss -set_serial 01 -out server-mix-rsapss-cert.pem
check_result $? "Generate certificate"
rm server-mix-rsapss.csr

openssl x509 -in server-mix-rsapss-cert.pem -text > tmp.pem
check_result $? "Add text"
mv tmp.pem server-mix-rsapss-cert.pem
echo "End of section"
echo "---------------------------------------------------------------------"

############################################################
####### update server-rsapss.pem signed by ca ##############
############################################################
echo "Updating server-rsapss.pem"
echo ""
#pipe the following arguments to openssl req...
echo -e "US\\nMontana\\nBozeman\\nwolfSSL_RSAPSS\\nServer-RSAPSS\\nwww.wolfssl.com\\nfacts@wolfssl.com\\n\\n\\n\\n" | openssl req -new -key server-rsapss-priv.pem -config ../renewcerts/wolfssl.cnf -nodes -out server-rsapss.csr
check_result $? "Generate request"

openssl x509 -req -in server-rsapss.csr -days 1000 -extfile ../renewcerts/wolfssl.cnf -extensions server_ecc -CA ca-rsapss.pem -CAkey ca-rsapss-priv.pem -set_serial 01 -out server-rsapss-cert.pem
check_result $? "Generate certificate"
rm server-rsapss.csr

openssl x509 -in server-rsapss-cert.pem -outform DER > server-rsapss.der
check_result $? "Convert to DER"
openssl x509 -in server-rsapss-cert.pem -text > tmp.pem
check_result $? "Add text"
mv tmp.pem server-rsapss-cert.pem
cat server-rsapss-cert.pem ca-rsapss.pem > server-rsapss.pem
check_result $? "Add CA into server cert"
echo "End of section"
echo "---------------------------------------------------------------------"

############################################################
####### update the self-signed client-rsapss.pem ###########
############################################################
echo "Updating client-rsapss.pem"
echo ""
#pipe the following arguments to openssl req...
echo -e "US\\nMontana\\nBozeman\\nwolfSSL_RSAPSS\\nClient-RSAPSS\\nwww.wolfssl.com\\nfacts@wolfssl.com\\n\\n\\n\\n" | openssl req -new -key client-rsapss-priv.pem -config ../renewcerts/wolfssl.cnf -nodes -out client-rsapss.csr
check_result $? "Generate request"

openssl x509 -req -in client-rsapss.csr -days 1000 -extfile ../renewcerts/wolfssl.cnf -extensions wolfssl_opts -signkey client-rsapss-priv.pem -out client-rsapss.pem
check_result $? "Generate certificate"
rm client-rsapss.csr

openssl x509 -in client-rsapss.pem -outform DER > client-rsapss.der
check_result $? "Convert to DER"
openssl x509 -in client-rsapss.pem -text > tmp.pem
check_result $? "Add text"
mv tmp.pem client-rsapss.pem
echo "End of section"
echo "---------------------------------------------------------------------"


################################################################################
# 3072-bit keys. RSA-PSS with SHA-384
################################################################################

############################################################
###### update the self-signed root-3072-rsapss.pem #########
############################################################
echo "Updating root-3072-rsapss.pem"
echo ""
#pipe the following arguments to openssl req...
echo -e "US\\nMontana\\nBozeman\\nwolfSSL_RSA-PSS\\nRoot-RSA-PSS\\nwww.wolfssl.com\\nfacts@wolfssl.com\\n.\\n.\\n" | \
openssl req -new -key root-3072-rsapss-priv.pem -config ../renewcerts/wolfssl.cnf -nodes -out root-3072-rsapss.csr
check_result $? "Generate request"

openssl x509 -req -in root-3072-rsapss.csr -days 1000 -extfile ../renewcerts/wolfssl.cnf -extensions ca_ecc_cert -signkey root-3072-rsapss-priv.pem -sha384 -out root-3072-rsapss.pem
check_result $? "Generate certificate"
rm root-3072-rsapss.csr

openssl x509 -in root-3072-rsapss.pem -outform DER > root-3072-rsapss.der
check_result $? "Convert to DER"
openssl x509 -in root-3072-rsapss.pem -text > tmp.pem
check_result $? "Add text"
mv tmp.pem root-3072-rsapss.pem
echo "End of section"
echo "---------------------------------------------------------------------"

############################################################
###### update ca-3072-rsapss.pem signed by root ############
############################################################
echo "Updating ca-3072-rsapss.pem"
echo ""
#pipe the following arguments to openssl req...
echo -e "US\\nMontana\\nBozeman\\nwolfSSL_RSAPSS\\nCA-RSAPSS\\nwww.wolfssl.com\\nfacts@wolfssl.com\\n\\n\\n\\n" | openssl req -new -key ca-3072-rsapss-priv.pem -config ../renewcerts/wolfssl.cnf -nodes -out ca-3072-rsapss.csr
check_result $? "Generate request"

openssl x509 -req -in ca-3072-rsapss.csr -days 1000 -extfile ../renewcerts/wolfssl.cnf -extensions ca_ecc_cert -CA root-3072-rsapss.pem -CAkey root-3072-rsapss-priv.pem -sha384 -set_serial 01 -out ca-3072-rsapss.pem
check_result $? "Generate certificate"
rm ca-3072-rsapss.csr

openssl x509 -in ca-3072-rsapss.pem -outform DER > ca-3072-rsapss.der
check_result $? "Convert to DER"
openssl x509 -in ca-3072-rsapss.pem -text > tmp.pem
check_result $? "Add text"
mv tmp.pem ca-3072-rsapss.pem
echo "End of section"
echo "---------------------------------------------------------------------"

############################################################
###### update server-3072-rsapss.pem signed by ca ##########
############################################################
echo "Updating server-3072-rsapss.pem"
echo ""
#pipe the following arguments to openssl req...
echo -e "US\\nMontana\\nBozeman\\nwolfSSL_RSAPSS\\nServer-RSAPSS\\nwww.wolfssl.com\\nfacts@wolfssl.com\\n\\n\\n\\n" | openssl req -new -key server-3072-rsapss-priv.pem -config ../renewcerts/wolfssl.cnf -nodes -out server-3072-rsapss.csr
check_result $? "Generate request"

openssl x509 -req -in server-3072-rsapss.csr -days 1000 -extfile ../renewcerts/wolfssl.cnf -extensions server_ecc -CA ca-3072-rsapss.pem -CAkey ca-3072-rsapss-priv.pem -sha384 -set_serial 01 -out server-3072-rsapss-cert.pem
check_result $? "Generate certificate"
rm server-3072-rsapss.csr

openssl x509 -in server-3072-rsapss-cert.pem -outform DER > server-3072-rsapss.der
check_result $? "Convert to DER"
openssl x509 -in server-3072-rsapss-cert.pem -text > tmp.pem
check_result $? "Add text"
mv tmp.pem server-3072-rsapss-cert.pem
cat server-3072-rsapss-cert.pem ca-3072-rsapss.pem > server-3072-rsapss.pem
check_result $? "Add CA into server cert"
echo "End of section"
echo "---------------------------------------------------------------------"

############################################################
###### update the self-signed client-3072-rsapss.pem #######
############################################################
echo "Updating client-3072-rsapss.pem"
echo ""
#pipe the following arguments to openssl req...
echo -e "US\\nMontana\\nBozeman\\nwolfSSL_RSAPSS\\nClient-RSAPSS\\nwww.wolfssl.com\\nfacts@wolfssl.com\\n\\n\\n\\n" | openssl req -new -key client-3072-rsapss-priv.pem -config ../renewcerts/wolfssl.cnf -nodes -out client-3072-rsapss.csr
check_result $? "Generate request"

openssl x509 -req -in client-3072-rsapss.csr -days 1000 -extfile ../renewcerts/wolfssl.cnf -extensions wolfssl_opts -signkey client-3072-rsapss-priv.pem -sha384 -out client-3072-rsapss.pem
check_result $? "Generate certificate"
rm client-3072-rsapss.csr

openssl x509 -in client-3072-rsapss.pem -outform DER > client-3072-rsapss.der
check_result $? "Convert to DER"
openssl x509 -in client-3072-rsapss.pem -text > tmp.pem
check_result $? "Add text"
mv tmp.pem client-3072-rsapss.pem
echo "End of section"
echo "---------------------------------------------------------------------"

############################################################
###### ecc-leaf-rsapss.pem: P-256 leaf signed by ca ########
############################################################
# Drives RSA-PSS cert verify with a tiny ECC leaf key in
# examples/tls13/tls13_memio.c.
echo "Updating ecc-leaf-rsapss.pem"
echo ""
cat > ecc-leaf.ext <<EOF
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
openssl req -new -key ../ecc-key.pem -subj "/CN=localhost" -out ecc-leaf-rsapss.csr
check_result $? "Generate request"

openssl x509 -req -in ecc-leaf-rsapss.csr -days 3650 -extfile ecc-leaf.ext -CA ca-rsapss.pem -CAkey ca-rsapss-priv.pem -sigopt rsa_padding_mode:pss -CAcreateserial -out ecc-leaf-rsapss.pem
check_result $? "Generate certificate"
rm -f ecc-leaf-rsapss.csr ecc-leaf.ext ca-rsapss.srl
echo "End of section"
echo "---------------------------------------------------------------------"

############################################################
###### leaves that test the PSS key parameter binding ######
############################################################
# ecc-leaf-rsapss-*.pem, crl-rsapss-salt20.pem, ocsp-resp-rsapss-salt20.der and
# root-rsapss-self-*.pem are signed outside ca-rsapss's key parameters
# through a plain RSA twin of it. Needs OpenSSL 3.0 or later.
echo "Updating PSS key parameter leaves"
echo ""
pss_clean() {
    rm -f pss-leaf.csr pss-leaf.ext pss-crl.cnf pss-index.txt* pss-crlnumber* \
        pss-ocsp.req \
        ca-rsapss-twin.pem ca-rsapss-twin-priv.pem ca-rsapss-twin-priv.pem.bak
}
trap pss_clean EXIT
cat > pss-leaf.ext <<EOF
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
openssl req -new -key client-rsapss-priv.pem -subj "/CN=client-rsapss-by-rsa" -out pss-leaf.csr
check_result $? "Generate request"
openssl x509 -req -in pss-leaf.csr -days 3650 -extfile pss-leaf.ext -CA ../ca-cert.pem -CAkey ../ca-key.pem -sha256 -set_serial 0x5053 -out client-rsapss-by-rsa.pem
check_result $? "Generate certificate"

openssl rsa -in ca-rsapss-priv.pem -traditional -out ca-rsapss-twin-priv.pem
check_result $? "Convert CA key"
sed -i.bak 's/RSA-PSS PRIVATE KEY/RSA PRIVATE KEY/' ca-rsapss-twin-priv.pem
check_result $? "Relabel CA key"
openssl x509 -in ca-rsapss.pem -key ca-rsapss-twin-priv.pem -out ca-rsapss-twin.pem
check_result $? "Generate twin CA"
openssl x509 -new -subj "/CN=rsapss-self-salt20" -key ca-rsapss-twin-priv.pem -force_pubkey ca-rsapss-key.pem -days 3650 -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_mgf1_md:sha256 -sigopt rsa_pss_saltlen:20 -set_serial 0x5054 -out root-rsapss-self-salt20.pem
check_result $? "Generate self-issued certificate"
openssl x509 -new -subj "/CN=rsapss-self-pkcs1" -key ca-rsapss-twin-priv.pem -force_pubkey ca-rsapss-key.pem -days 3650 -sha256 -set_serial 0x5055 -out root-rsapss-self-pkcs1.pem
check_result $? "Generate self-issued certificate"
openssl req -new -key ../ecc-key.pem -subj "/CN=localhost" -out pss-leaf.csr
check_result $? "Generate request"
for leaf in sha384:sha384:sha256:32 mgf384:sha256:sha384:32 salt20:sha256:sha256:20
do
    IFS=: read -r name md mgf salt <<< "$leaf"
    openssl x509 -req -in pss-leaf.csr -days 3650 -extfile pss-leaf.ext -CA ca-rsapss-twin.pem -CAkey ca-rsapss-twin-priv.pem -$md -sigopt rsa_padding_mode:pss -sigopt rsa_mgf1_md:$mgf -sigopt rsa_pss_saltlen:$salt -set_serial 03 -out ecc-leaf-rsapss-$name.pem
    check_result $? "Generate certificate"
done

cat > pss-crl.cnf <<EOF
[ ca ]
default_ca = pss
[ pss ]
database = pss-index.txt
crlnumber = pss-crlnumber
default_md = sha256
default_crl_days = 3650
EOF
: > pss-index.txt
echo 01 > pss-crlnumber
openssl ca -config pss-crl.cnf -gencrl -keyfile ca-rsapss-twin-priv.pem -cert ca-rsapss-twin.pem -sigopt rsa_padding_mode:pss -sigopt rsa_mgf1_md:sha256 -sigopt rsa_pss_saltlen:20 -out crl-rsapss-salt20.pem
check_result $? "Generate CRL"

serial=$(openssl x509 -in server-rsapss.pem -noout -serial | cut -d= -f2)
subj=$(openssl x509 -in server-rsapss.pem -noout -subject -nameopt compat | sed 's/^subject=//')
printf 'V\t991231235959Z\t\t%s\tunknown\t%s\n' "$serial" "$subj" > pss-index.txt
openssl ocsp -issuer ca-rsapss.pem -cert server-rsapss.pem -no_nonce -reqout pss-ocsp.req
check_result $? "Generate OCSP request"
openssl ocsp -index pss-index.txt -CA ca-rsapss.pem -rsigner ca-rsapss.pem -rkey ca-rsapss-priv.pem -reqin pss-ocsp.req -resp_no_certs -ndays 3650 -respout ocsp-resp-rsapss.der
check_result $? "Generate OCSP response"
openssl ocsp -index pss-index.txt -CA ca-rsapss.pem -rsigner ca-rsapss-twin.pem -rkey ca-rsapss-twin-priv.pem -rsigopt rsa_padding_mode:pss -rsigopt rsa_mgf1_md:sha256 -rsigopt rsa_pss_saltlen:20 -reqin pss-ocsp.req -resp_no_certs -ndays 3650 -respout ocsp-resp-rsapss-salt20.der
check_result $? "Generate OCSP response"
echo "End of section"
echo "---------------------------------------------------------------------"
