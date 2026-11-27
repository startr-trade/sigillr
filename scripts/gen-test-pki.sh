#!/bin/sh
# Test PKI fixtures for FEAT-016 and FEAT-017. Usage: scripts/gen-test-pki.sh
# Run by hand (openssl 3.5 or later); the output under crates/sigillr/tests/fixtures/pki/ is committed.
# Every key here is a test-only key, named *.test-key.pem, and excluded from secret scanning by path.
#
# What it makes (all P-256 unless named otherwise, fixed validity windows so tests are reproducible):
#   root, int            root CA and intermediate CA (int issues every CA leaf)
#   ca_good              CA-issued client leaf; OCSP status good
#   ca_revoked           CA-issued client leaf; revoked in the CA database and listed in int.crl
#   ca_unknown           CA-issued client leaf; dropped from the CA database, so OCSP answers unknown
#   s1 .. s4             self-signed client certificates
#   s_rsa, rsa1024       self-signed RSA-2048 and RSA-1024 (the latter must be refused as WeakRsa)
#   expired              self-signed, valid for one month only
#   server_public        server certificate for sigillr.test, localhost and 127.0.0.1
#   server_login         server certificate for login.sigillr.test
# CA leaves carry AIA http://ocsp.sigillr-test.invalid/ and CDP http://crl.sigillr-test.invalid/int.crl
# (served in-process by FEAT-017's fixture fetcher, never over the network) and a subject with a
# made-up legal name and an email SAN, so tests can prove neither is ever kept.
set -eu

ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT_DIR/crates/sigillr/tests/fixtures/pki"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

CA_START=20250101000000Z
CA_END=20450101000000Z
START=20260101000000Z
END=20360101000000Z
EXPIRED_END=20260201000000Z

rm -rf "$OUT"
mkdir -p "$OUT/ca"
: > "$OUT/ca/index.txt"
echo 1000 > "$OUT/ca/serial"
echo 1000 > "$OUT/ca/crlnumber"

cat > "$WORK/openssl.cnf" <<EOF
[ ca ]
default_ca = int_ca

[ int_ca ]
dir              = $OUT/ca
database         = \$dir/index.txt
serial           = \$dir/serial
crlnumber        = \$dir/crlnumber
new_certs_dir    = $WORK
certificate      = $OUT/int.cert.pem
private_key      = $OUT/int.test-key.pem
default_md       = sha256
policy           = policy_any
unique_subject   = no
copy_extensions  = none
email_in_dn      = no

[ policy_any ]
countryName            = optional
organizationName       = optional
organizationalUnitName = optional
commonName             = supplied

[ req ]
distinguished_name = dn
prompt             = no
[ dn ]
CN = placeholder

[ root_ext ]
basicConstraints       = critical, CA:true
keyUsage               = critical, keyCertSign, cRLSign
subjectKeyIdentifier   = hash

[ int_ext ]
basicConstraints       = critical, CA:true, pathlen:0
keyUsage               = critical, keyCertSign, cRLSign
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid

[ client_ext ]
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature
extendedKeyUsage       = clientAuth
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid
subjectAltName         = email:erika.testperson@example.invalid
authorityInfoAccess    = OCSP;URI:http://ocsp.sigillr-test.invalid/
crlDistributionPoints  = URI:http://crl.sigillr-test.invalid/int.crl

[ self_ext ]
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature
extendedKeyUsage       = clientAuth
subjectKeyIdentifier   = hash

[ server_public_ext ]
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature
extendedKeyUsage       = serverAuth
subjectAltName         = DNS:sigillr.test, DNS:localhost, IP:127.0.0.1

[ server_login_ext ]
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature
extendedKeyUsage       = serverAuth
subjectAltName         = DNS:login.sigillr.test
EOF
CNF="$WORK/openssl.cnf"

p256() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }
rsa() { openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:"$2" -out "$1" 2>/dev/null; }

# Root CA, self-signed.
p256 "$OUT/root.test-key.pem"
openssl req -config "$CNF" -new -x509 -key "$OUT/root.test-key.pem" -subj "/O=Sigillr Test/CN=Sigillr Test Root CA" \
  -not_before "$CA_START" -not_after "$CA_END" -extensions root_ext -sha256 -out "$OUT/root.cert.pem"

# Intermediate CA, signed by the root.
p256 "$OUT/int.test-key.pem"
openssl req -config "$CNF" -new -key "$OUT/int.test-key.pem" -subj "/O=Sigillr Test/CN=Sigillr Test Intermediate CA" \
  -out "$WORK/int.csr"
openssl x509 -req -in "$WORK/int.csr" -CA "$OUT/root.cert.pem" -CAkey "$OUT/root.test-key.pem" \
  -set_serial 1 -not_before "$CA_START" -not_after "$CA_END" -extfile "$CNF" -extensions int_ext -sha256 \
  -out "$OUT/int.cert.pem" 2>/dev/null

# A leaf issued by the intermediate: issue NAME EXT SUBJECT
issue() {
  p256 "$OUT/$1.test-key.pem"
  openssl req -config "$CNF" -new -key "$OUT/$1.test-key.pem" -subj "$3" -out "$WORK/$1.csr"
  openssl ca -config "$CNF" -batch -notext -extensions "$2" -startdate "$START" -enddate "$END" \
    -in "$WORK/$1.csr" -out "$OUT/$1.cert.pem" 2>/dev/null
  cat "$OUT/$1.cert.pem" "$OUT/int.cert.pem" > "$OUT/$1.chain.pem"
}

issue ca_good client_ext "/C=XX/O=Example Test Holding/CN=Erika Testperson Good"
issue ca_revoked client_ext "/C=XX/O=Example Test Holding/CN=Erika Testperson Revoked"
issue ca_unknown client_ext "/C=XX/O=Example Test Holding/CN=Erika Testperson Unknown"
issue server_public server_public_ext "/CN=sigillr.test"
issue server_login server_login_ext "/CN=login.sigillr.test"

openssl ca -config "$CNF" -revoke "$OUT/ca_revoked.cert.pem" -crl_reason keyCompromise 2>/dev/null
# ca_unknown: drop its line from the database, so an index-based OCSP responder answers unknown.
UNKNOWN_SERIAL=$(openssl x509 -in "$OUT/ca_unknown.cert.pem" -noout -serial | cut -d= -f2)
# The revocation date is fixed too (1 June 2026), so the CRL does not depend on the day it was made.
grep -v "	$UNKNOWN_SERIAL	" "$OUT/ca/index.txt" \
  | awk 'BEGIN { FS = OFS = "\t" } $1 == "R" { $3 = "260601000000Z,keyCompromise" } { print }' > "$WORK/index.txt"
cp "$WORK/index.txt" "$OUT/ca/index.txt"
openssl ca -config "$CNF" -gencrl -crl_lastupdate "$START" -crl_nextupdate "$END" -out "$OUT/int.crl.pem" 2>/dev/null
openssl crl -in "$OUT/int.crl.pem" -outform DER -out "$OUT/int.crl"
rm -f "$OUT/ca/"*.old "$OUT/ca/index.txt.attr"

# A self-signed client certificate: selfsigned NAME KEYKIND NOT_AFTER SUBJECT
selfsigned() {
  case "$2" in
    p256) p256 "$OUT/$1.test-key.pem" ;;
    rsa*) rsa "$OUT/$1.test-key.pem" "${2#rsa}" ;;
  esac
  openssl req -config "$CNF" -new -x509 -key "$OUT/$1.test-key.pem" -subj "$4" \
    -not_before "$START" -not_after "$3" -extensions self_ext -sha256 -out "$OUT/$1.cert.pem"
}

selfsigned s1 p256 "$END" "/CN=Sigillr Fixture Person One"
selfsigned s2 p256 "$END" "/CN=Sigillr Fixture Person Two"
selfsigned s3 p256 "$END" "/CN=Sigillr Fixture Person Three"
selfsigned s4 p256 "$END" "/CN=Sigillr Fixture Person Four"
selfsigned s_rsa rsa2048 "$END" "/CN=Sigillr Fixture Person Rsa"
selfsigned rsa1024 rsa1024 "$END" "/CN=Sigillr Fixture Person Weak Rsa"
selfsigned expired p256 "$EXPIRED_END" "/CN=Sigillr Fixture Person Expired"

echo "test PKI written to $OUT"
