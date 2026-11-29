#!/bin/sh
# Test PKI fixtures for FEAT-016, FEAT-017, FEAT-020 and FTR-011.
# Usage: scripts/gen-test-pki.sh [--revocation-only | --s-short-only | --renewal-only]
# --revocation-only remakes only FEAT-017's OCSP responses and CRLs over the committed CA files.
# --s-short-only makes only FEAT-020's s_short, leaving every other file as committed.
# --renewal-only makes only FTR-011's renewal files (below) over the committed keys and CA files.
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
#   s_short              self-signed, valid 20 days (31 May to 20 June 2026), around the tests'
#                        clock start of 1 June 2026: a grant made with it ends with it (FEAT-020)
#   server_public        server certificate for sigillr.test, localhost and 127.0.0.1
#   server_login         server certificate for login.sigillr.test
#   ocsp_responder       delegated OCSP responder, issued by int, EKU OCSPSigning (FEAT-017)
#   ocsp_*.der           OCSP responses (FEAT-017): ocsp_good_ca_good, ocsp_revoked_ca_revoked,
#                        ocsp_unknown_ca_unknown (signed by int), ocsp_good_ca_good_delegated (signed
#                        by ocsp_responder), ocsp_good_ca_good_unrelated (signed by s1: must be refused)
#   int_stale.crl        nextUpdate 1 February 2026, already past at the fixture epoch
#   int_delta.crl        a delta CRL (deltaCRLIndicator); int_indirect.crl: IDP indirectCRL
#   revocation.epoch     the OCSP responses' thisUpdate (RFC 3339): the revocation tests' fixture
#                        epoch; the responses' nextUpdate is 7 days after it
# FTR-011 (renewal: a new certificate over the same key, a new serial, notAfter 90 days later):
#   ca_good_renewed      ca_good's key, issued by int; OCSP good
#   ca_good_renewed_int2 ca_good's key, issued by int2 (a second intermediate under the root); OCSP good
#   ca_good_renewed_untrusted  ca_good's key, issued by untrusted_ca (not under the root)
#   ca_revoked_renewed   ca_revoked's key, issued by int; revoked (keyCompromise), OCSP revoked
#   ca_good2             another CA-issued leaf (a second identity's key); OCSP good
#   ca_good2_renewed     ca_good2's key, issued by int; OCSP good
#   ca_good_ceased       ca_good's key, issued by int; revoked (cessationOfOperation), OCSP revoked:
#                        another certificate over a bound key revoked for a reason that is not a
#                        compromise (refused, nothing published)
#   ca_good_superseded   ca_good's key, issued by int; revoked (superseded), OCSP revoked: another
#                        certificate's superseded revocation (refused, nothing published)
#   ocsp_superseded_ca_good.der  ca_good itself revoked as superseded (the CA renewed it): the
#                        recorded certificate's superseded revocation suspends the key
#   s1_remade            s1's key, self-signed again
#   int2, untrusted_ca   the second intermediate, and a CA outside the trust anchors
#   ocsp_good_ca_good_renewed.der, ocsp_good_ca_good_renewed_int2.der (signed by int2),
#   ocsp_good_ca_good2.der, ocsp_good_ca_good2_renewed.der, ocsp_revoked_ca_revoked_renewed.der,
#   ocsp_revoked_ca_good_ceased.der, ocsp_revoked_ca_good_superseded.der
#   int_renewal.crl, int2.crl  CRLs valid until 2045 (int's lists ca_revoked and ca_revoked_renewed),
#                        for tests whose clock is past the first certificates' notAfter
#   renewal.epoch        the renewal OCSP responses' thisUpdate (RFC 3339); revocation.epoch is kept.
#                        A test using both sets starts its clock at the later epoch (each set is
#                        valid for 7 days from its own).
# The renewal serials are fixed (0x2011 to 0x2019) and not taken from the CA database, which stays
# as committed.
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
S_SHORT_START=20260531000000Z
S_SHORT_END=20260620000000Z

RENEWED_START=20260301000000Z
RENEWED_END=20360331000000Z

MODE=all
[ "${1:-}" = "--revocation-only" ] && MODE=revocation
[ "${1:-}" = "--s-short-only" ] && MODE=s_short
[ "${1:-}" = "--renewal-only" ] && MODE=renewal

if [ "$MODE" = all ]; then
rm -rf "$OUT"
mkdir -p "$OUT/ca"
: > "$OUT/ca/index.txt"
echo 1000 > "$OUT/ca/serial"
echo 1000 > "$OUT/ca/crlnumber"
fi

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

if [ "$MODE" = all ]; then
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

fi

# A self-signed client certificate: selfsigned NAME KEYKIND NOT_AFTER SUBJECT [NOT_BEFORE]
selfsigned() {
  case "$2" in
    p256) p256 "$OUT/$1.test-key.pem" ;;
    rsa*) rsa "$OUT/$1.test-key.pem" "${2#rsa}" ;;
  esac
  openssl req -config "$CNF" -new -x509 -key "$OUT/$1.test-key.pem" -subj "$4" \
    -not_before "${5:-$START}" -not_after "$3" -extensions self_ext -sha256 -out "$OUT/$1.cert.pem"
}

if [ "$MODE" = all ] || [ "$MODE" = s_short ]; then
selfsigned s_short p256 "$S_SHORT_END" "/CN=Sigillr Fixture Person Short" "$S_SHORT_START"
fi
[ "$MODE" = s_short ] && exit 0

# FTR-011: renewal fixtures over the committed (or just made) keys and CA files.
# leaf NAME KEY SUBJECT CA_CERT CA_KEY SERIAL START END: a client leaf over KEY's key.
leaf() {
  openssl req -config "$CNF" -new -key "$OUT/$2.test-key.pem" -subj "$3" -out "$WORK/$1.csr"
  openssl x509 -req -in "$WORK/$1.csr" -CA "$4" -CAkey "$5" -set_serial "$6" \
    -not_before "$7" -not_after "$8" -extfile "$CNF" -extensions client_ext -sha256 \
    -out "$OUT/$1.cert.pem" 2>/dev/null
  cat "$OUT/$1.cert.pem" "$4" > "$OUT/$1.chain.pem"
}
# entry FILE STATUS SERIALHEX REVOKED SUBJECT: a line of an OCSP/CRL database.
entry() { printf '%s\t%s\t%s\t%s\tunknown\t%s\n' "$2" 360331000000Z "$4" "$3" "$5" >> "$1"; }
# respond_r NAME LEAF ISSUER ISSUER_KEY INDEX: an OCSP response for LEAF, signed by its issuer.
respond_r() {
  openssl ocsp -issuer "$3" -cert "$OUT/$2.cert.pem" -no_nonce -reqout "$WORK/$1.req" >/dev/null
  openssl ocsp -index "$5" -CA "$3" -rsigner "$3" -rkey "$4" \
    -reqin "$WORK/$1.req" -ndays 7 -respout "$OUT/$1.der" >/dev/null
}
# crl_r NAME CA_CERT CA_KEY INDEX: a CRL over INDEX, valid from START to CA_END.
crl_r() {
  mkdir -p "$WORK/$1.db"
  cp "$4" "$WORK/$1.db/index.txt"
  cp "$4.attr" "$WORK/$1.db/index.txt.attr"
  echo 2011 > "$WORK/$1.db/crlnumber"
  sed -e "s|^dir *= .*|dir              = $WORK/$1.db|" \
      -e "s|^certificate *= .*|certificate      = $2|" \
      -e "s|^private_key *= .*|private_key      = $3|" "$CNF" > "$WORK/$1.cnf"
  openssl ca -config "$WORK/$1.cnf" -gencrl -crl_lastupdate "$START" -crl_nextupdate "$CA_END" \
    -out "$WORK/$1.crl.pem" 2>/dev/null
  openssl crl -in "$WORK/$1.crl.pem" -outform DER -out "$OUT/$1.crl"
}
renewal() {
  GOOD="/C=XX/O=Example Test Holding/CN=Erika Testperson Good"
  REVOKED="/C=XX/O=Example Test Holding/CN=Erika Testperson Revoked"
  GOOD2="/C=XX/O=Example Test Holding/CN=Erika Testperson Good Two"
  INT="$OUT/int.cert.pem"; INT_KEY="$OUT/int.test-key.pem"

  # int2: a second intermediate under the root.
  p256 "$OUT/int2.test-key.pem"
  openssl req -config "$CNF" -new -key "$OUT/int2.test-key.pem" \
    -subj "/O=Sigillr Test/CN=Sigillr Test Intermediate CA 2" -out "$WORK/int2.csr"
  openssl x509 -req -in "$WORK/int2.csr" -CA "$OUT/root.cert.pem" -CAkey "$OUT/root.test-key.pem" \
    -set_serial 2 -not_before "$CA_START" -not_after "$CA_END" -extfile "$CNF" -extensions int_ext \
    -sha256 -out "$OUT/int2.cert.pem" 2>/dev/null
  # untrusted_ca: a CA that is not under the root (its issuer is not accepted).
  p256 "$OUT/untrusted_ca.test-key.pem"
  openssl req -config "$CNF" -new -x509 -key "$OUT/untrusted_ca.test-key.pem" \
    -subj "/O=Sigillr Test/CN=Sigillr Test Untrusted CA" -not_before "$CA_START" -not_after "$CA_END" \
    -extensions root_ext -sha256 -out "$OUT/untrusted_ca.cert.pem"

  p256 "$OUT/ca_good2.test-key.pem"
  leaf ca_good_renewed ca_good "$GOOD" "$INT" "$INT_KEY" 0x2011 "$RENEWED_START" "$RENEWED_END"
  leaf ca_good_renewed_int2 ca_good "$GOOD" "$OUT/int2.cert.pem" "$OUT/int2.test-key.pem" 0x2012 \
    "$RENEWED_START" "$RENEWED_END"
  leaf ca_good_renewed_untrusted ca_good "$GOOD" "$OUT/untrusted_ca.cert.pem" \
    "$OUT/untrusted_ca.test-key.pem" 0x2013 "$RENEWED_START" "$RENEWED_END"
  leaf ca_revoked_renewed ca_revoked "$REVOKED" "$INT" "$INT_KEY" 0x2014 "$RENEWED_START" "$RENEWED_END"
  leaf ca_good2 ca_good2 "$GOOD2" "$INT" "$INT_KEY" 0x2015 "$START" "$END"
  leaf ca_good2_renewed ca_good2 "$GOOD2" "$INT" "$INT_KEY" 0x2016 "$RENEWED_START" "$RENEWED_END"
  leaf ca_good_ceased ca_good "$GOOD" "$INT" "$INT_KEY" 0x2018 "$RENEWED_START" "$RENEWED_END"
  leaf ca_good_superseded ca_good "$GOOD" "$INT" "$INT_KEY" 0x2019 "$RENEWED_START" "$RENEWED_END"

  # s1_remade: s1's key, self-signed again with a later end.
  openssl req -config "$CNF" -new -x509 -key "$OUT/s1.test-key.pem" -subj "/CN=Sigillr Fixture Person One" \
    -set_serial 0x2017 -not_before "$RENEWED_START" -not_after "$RENEWED_END" -extensions self_ext \
    -sha256 -out "$OUT/s1_remade.cert.pem"

  # The databases the responses and CRLs are made from (int's keeps its committed revocation).
  grep '^R' "$OUT/ca/index.txt" > "$WORK/int_r.txt"
  entry "$WORK/int_r.txt" V 2011 "" "$GOOD"
  entry "$WORK/int_r.txt" R 2014 260601000000Z,keyCompromise "$REVOKED"
  entry "$WORK/int_r.txt" V 2015 "" "$GOOD2"
  entry "$WORK/int_r.txt" V 2016 "" "$GOOD2"
  entry "$WORK/int_r.txt" R 2018 260601000000Z,cessationOfOperation "$GOOD"
  entry "$WORK/int_r.txt" R 2019 260601000000Z,superseded "$GOOD"
  # ca_good (serial 1000) revoked as superseded, in a database of its own.
  : > "$WORK/int_s.txt"
  entry "$WORK/int_s.txt" R 1000 260601000000Z,superseded "$GOOD"
  : > "$WORK/int2_r.txt"
  entry "$WORK/int2_r.txt" V 2012 "" "$GOOD"
  # A key renewed under one subject has two lines with it.
  echo "unique_subject = no" > "$WORK/int_r.txt.attr"
  echo "unique_subject = no" > "$WORK/int2_r.txt.attr"

  respond_r ocsp_good_ca_good_renewed ca_good_renewed "$INT" "$INT_KEY" "$WORK/int_r.txt"
  respond_r ocsp_good_ca_good_renewed_int2 ca_good_renewed_int2 "$OUT/int2.cert.pem" \
    "$OUT/int2.test-key.pem" "$WORK/int2_r.txt"
  respond_r ocsp_good_ca_good2 ca_good2 "$INT" "$INT_KEY" "$WORK/int_r.txt"
  respond_r ocsp_good_ca_good2_renewed ca_good2_renewed "$INT" "$INT_KEY" "$WORK/int_r.txt"
  respond_r ocsp_revoked_ca_revoked_renewed ca_revoked_renewed "$INT" "$INT_KEY" "$WORK/int_r.txt"
  respond_r ocsp_revoked_ca_good_ceased ca_good_ceased "$INT" "$INT_KEY" "$WORK/int_r.txt"
  respond_r ocsp_revoked_ca_good_superseded ca_good_superseded "$INT" "$INT_KEY" "$WORK/int_r.txt"
  respond_r ocsp_superseded_ca_good ca_good "$INT" "$INT_KEY" "$WORK/int_s.txt"
  crl_r int_renewal "$INT" "$INT_KEY" "$WORK/int_r.txt"
  crl_r int2 "$OUT/int2.cert.pem" "$OUT/int2.test-key.pem" "$WORK/int2_r.txt"

  R_UPDATE=$(openssl ocsp -respin "$OUT/ocsp_good_ca_good_renewed.der" -resp_text -noverify 2>/dev/null \
    | sed -n 's/^ *This Update: //p' | head -n 1)
  date -u -d "$R_UPDATE" +%Y-%m-%dT%H:%M:%SZ > "$OUT/renewal.epoch"
}
if [ "$MODE" = renewal ]; then
  renewal
  echo "renewal fixtures written to $OUT"
  exit 0
fi

if [ "$MODE" = all ]; then

selfsigned s1 p256 "$END" "/CN=Sigillr Fixture Person One"
selfsigned s2 p256 "$END" "/CN=Sigillr Fixture Person Two"
selfsigned s3 p256 "$END" "/CN=Sigillr Fixture Person Three"
selfsigned s4 p256 "$END" "/CN=Sigillr Fixture Person Four"
selfsigned s_rsa rsa2048 "$END" "/CN=Sigillr Fixture Person Rsa"
selfsigned rsa1024 rsa1024 "$END" "/CN=Sigillr Fixture Person Weak Rsa"
selfsigned expired p256 "$EXPIRED_END" "/CN=Sigillr Fixture Person Expired"
fi

# FEAT-017: OCSP responses and CRLs, made over the CA files above without changing them (the CA
# database is copied, so its CRL number and serial stay as committed).
cp -r "$OUT/ca" "$WORK/ca17"
sed "s|^dir *= .*|dir              = $WORK/ca17|" "$CNF" > "$WORK/ca17.cnf"
cat >> "$WORK/ca17.cnf" <<EOF

[ ocsp_ext ]
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature
extendedKeyUsage       = OCSPSigning
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid

[ crl_delta ]
2.5.29.27 = critical, ASN1:INTEGER:1000

[ crl_indirect ]
2.5.29.28 = critical, DER:30038401FF
EOF
CNF17="$WORK/ca17.cnf"

p256 "$OUT/ocsp_responder.test-key.pem"
openssl req -config "$CNF" -new -key "$OUT/ocsp_responder.test-key.pem" \
  -subj "/O=Sigillr Test/CN=Sigillr Test OCSP Responder" -out "$WORK/ocsp_responder.csr"
openssl x509 -req -in "$WORK/ocsp_responder.csr" -CA "$OUT/int.cert.pem" -CAkey "$OUT/int.test-key.pem" \
  -set_serial 0x5017 -not_before "$CA_START" -not_after "$CA_END" -extfile "$CNF17" -extensions ocsp_ext \
  -sha256 -out "$OUT/ocsp_responder.cert.pem" 2>/dev/null

# respond NAME LEAF SIGNER_CERT SIGNER_KEY: an OCSP response for LEAF from the CA database.
respond() {
  openssl ocsp -issuer "$OUT/int.cert.pem" -cert "$OUT/$2.cert.pem" -no_nonce -reqout "$WORK/$1.req" >/dev/null
  openssl ocsp -index "$WORK/ca17/index.txt" -CA "$OUT/int.cert.pem" -rsigner "$3" -rkey "$4" \
    -reqin "$WORK/$1.req" -ndays 7 -respout "$OUT/$1.der" >/dev/null
}

respond ocsp_good_ca_good ca_good "$OUT/int.cert.pem" "$OUT/int.test-key.pem"
respond ocsp_revoked_ca_revoked ca_revoked "$OUT/int.cert.pem" "$OUT/int.test-key.pem"
respond ocsp_unknown_ca_unknown ca_unknown "$OUT/int.cert.pem" "$OUT/int.test-key.pem"
respond ocsp_good_ca_good_delegated ca_good "$OUT/ocsp_responder.cert.pem" "$OUT/ocsp_responder.test-key.pem"
respond ocsp_good_ca_good_unrelated ca_good "$OUT/s1.cert.pem" "$OUT/s1.test-key.pem"

# The fixture epoch: the thisUpdate the responses carry.
THIS_UPDATE=$(openssl ocsp -respin "$OUT/ocsp_good_ca_good.der" -resp_text -noverify 2>/dev/null \
  | sed -n 's/^ *This Update: //p' | head -n 1)
date -u -d "$THIS_UPDATE" +%Y-%m-%dT%H:%M:%SZ > "$OUT/revocation.epoch"

# crl NAME LASTUPDATE NEXTUPDATE [EXTS]
crl() {
  openssl ca -config "$CNF17" -gencrl -crl_lastupdate "$2" -crl_nextupdate "$3" ${4:+-crlexts "$4"} \
    -out "$WORK/$1.crl.pem" 2>/dev/null
  openssl crl -in "$WORK/$1.crl.pem" -outform DER -out "$OUT/$1.crl"
}

crl int_stale "$START" 20260201000000Z
crl int_delta "$START" "$END" crl_delta
crl int_indirect "$START" "$END" crl_indirect

[ "$MODE" = all ] && renewal

echo "test PKI written to $OUT"
