#!/bin/sh
# Sigstore resolver fixtures for FEAT-043: a Fulcio-like chain and the signing certificates the
# resolver tests read. Usage: scripts/gen-sigstore-fixture.sh
# Run by hand (openssl 3.5 or later); the output under crates/sigillr/tests/all/fixtures/sigstore/ is
# committed. Only certificates are kept: every private key is made in a temporary directory and
# deleted on exit, so the fixtures can never sign anything new. Nothing is downloaded.
#
# Windows are fixed so the tests are reproducible: roots to 2056, intermediates to 2046, and each
# leaf lives ten minutes on 1 June 2026, as a Fulcio leaf lives minutes. The tests judge a chain at
# the leaf's notBefore, so a leaf long past its window still resolves.
#
# Every leaf (P-256) is issued as Fulcio issues one for a sigillr login: no subject, a critical SAN
# otherName 1.3.6.1.4.1.57264.1.7 (UTF8String "<user_id>!<subject domain>"), the issuer extension
# 1.3.6.1.4.1.57264.1.8 (UTF8String), keyUsage digitalSignature and EKU codeSigning, unless named.
# The issuer is https://sigillr.test and the subject domain sigillr.test (the temporary registry's
# origin in the tests), unless named.
#
# What it makes (roots and intermediates are P-384):
#   root.pem               the anchor (CA, keyCertSign)
#   intermediate.pem       issued by root (CA, pathlen 0, keyCertSign, EKU codeSigning, as Fulcio's)
#   roots.pem              root and intermediate: the trust bundle the resolver tests load
#   alice.pem              leaf for alice, issued by intermediate
#   carol.pem              leaf for carol (the tests disable carol's identity)
#   nobody.pem             leaf for nobody (no such identity)
#   wrong_issuer.pem       leaf for alice whose issuer extension is https://other.example
#   wrong_subject_domain.pem  leaf whose SAN is alice!other.example
#   no_code_signing.pem    leaf for alice with no extended key usage
#   untrusted_root.pem     another anchor, outside roots.pem
#   untrusted.pem          leaf for alice issued by untrusted_root
#   non_ca_intermediate.pem  issued by root with basicConstraints cA false
#   roots_non_ca.pem       root and non_ca_intermediate
#   non_ca.pem             leaf for alice issued by non_ca_intermediate
#   wrong_eku_intermediate.pem  issued by root, CA, EKU serverAuth only
#   roots_wrong_eku.pem    root and wrong_eku_intermediate
#   wrong_eku_path.pem     leaf for alice issued by wrong_eku_intermediate
#   expired_intermediate.pem  issued by root, CA, valid only during 2025
#   roots_expired_intermediate.pem  root and expired_intermediate
#   expired_intermediate_leaf.pem  leaf for alice issued by expired_intermediate (in 2026)
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/crates/sigillr/tests/all/fixtures/sigstore"
mkdir -p "$out"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

ISSUER="https://sigillr.test"
DOMAIN="sigillr.test"
LEAF_FROM="20260601100000Z"
LEAF_TO="20260601101000Z"

key() { # name curve
  openssl ecparam -name "$2" -genkey -noout -out "$tmp/$1.key" 2>/dev/null
  openssl ec -in "$tmp/$1.key" -pubout -out "$tmp/$1.pub" 2>/dev/null
}

ca_ext() { # file ca pathlen eku
  {
    printf '[v3]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always\n'
    if [ "$2" = "true" ]; then
      printf 'basicConstraints = critical, CA:TRUE, pathlen:%s\n' "$3"
      printf 'keyUsage = critical, keyCertSign, cRLSign\n'
    else
      printf 'basicConstraints = critical, CA:FALSE\n'
      printf 'keyUsage = critical, digitalSignature, keyCertSign\n'
    fi
    [ -n "$4" ] && printf 'extendedKeyUsage = %s\n' "$4"
    :
  } >"$1"
}

# root name subject from to
selfsigned() {
  key "$1" secp384r1
  {
    printf '[v3]\nsubjectKeyIdentifier = hash\n'
    printf 'basicConstraints = critical, CA:TRUE, pathlen:1\nkeyUsage = critical, keyCertSign, cRLSign\n'
  } >"$tmp/$1.ext"
  openssl x509 -new -key "$tmp/$1.key" -subj "$2" -set_serial "0x$(openssl rand -hex 8)" \
    -not_before "$3" -not_after "$4" -sha384 -extfile "$tmp/$1.ext" -extensions v3 -out "$out/$1.pem"
}

# intermediate name subject issuer from to ca eku
intermediate() {
  key "$1" secp384r1
  ca_ext "$tmp/$1.ext" "$6" 0 "$7"
  openssl x509 -new -force_pubkey "$tmp/$1.pub" -subj "$2" -CA "$out/$3.pem" -CAkey "$tmp/$3.key" \
    -set_serial "0x$(openssl rand -hex 8)" -not_before "$4" -not_after "$5" -sha384 \
    -extfile "$tmp/$1.ext" -extensions v3 -out "$out/$1.pem"
}

# leaf name issuer-cert san oidc-issuer eku
leaf() {
  key "$1" prime256v1
  {
    printf '[v3]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always\n'
    printf 'basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\n'
    [ -n "$5" ] && printf 'extendedKeyUsage = %s\n' "$5"
    printf 'subjectAltName = critical, otherName:1.3.6.1.4.1.57264.1.7;UTF8:%s\n' "$3"
    printf '1.3.6.1.4.1.57264.1.8 = ASN1:UTF8String:%s\n' "$4"
  } >"$tmp/$1.ext"
  openssl x509 -new -force_pubkey "$tmp/$1.pub" -subj "/" -CA "$out/$2.pem" -CAkey "$tmp/$2.key" \
    -set_serial "0x$(openssl rand -hex 8)" -not_before "$LEAF_FROM" -not_after "$LEAF_TO" -sha384 \
    -extfile "$tmp/$1.ext" -extensions v3 -out "$out/$1.pem"
}

selfsigned root "/O=sigillr test/CN=sigstore fixture root" 20260101000000Z 20560101000000Z
intermediate intermediate "/O=sigillr test/CN=sigstore fixture intermediate" root \
  20260101000000Z 20460101000000Z true codeSigning
cat "$out/root.pem" "$out/intermediate.pem" >"$out/roots.pem"

leaf alice intermediate "alice!$DOMAIN" "$ISSUER" codeSigning
leaf carol intermediate "carol!$DOMAIN" "$ISSUER" codeSigning
leaf nobody intermediate "nobody!$DOMAIN" "$ISSUER" codeSigning
leaf wrong_issuer intermediate "alice!$DOMAIN" "https://other.example" codeSigning
leaf wrong_subject_domain intermediate "alice!other.example" "$ISSUER" codeSigning
leaf no_code_signing intermediate "alice!$DOMAIN" "$ISSUER" ""

selfsigned untrusted_root "/O=sigillr test/CN=sigstore fixture untrusted root" 20260101000000Z 20560101000000Z
leaf untrusted untrusted_root "alice!$DOMAIN" "$ISSUER" codeSigning

intermediate non_ca_intermediate "/O=sigillr test/CN=sigstore fixture non-CA intermediate" root \
  20260101000000Z 20460101000000Z false codeSigning
cat "$out/root.pem" "$out/non_ca_intermediate.pem" >"$out/roots_non_ca.pem"
leaf non_ca non_ca_intermediate "alice!$DOMAIN" "$ISSUER" codeSigning

intermediate wrong_eku_intermediate "/O=sigillr test/CN=sigstore fixture serverAuth intermediate" root \
  20260101000000Z 20460101000000Z true serverAuth
cat "$out/root.pem" "$out/wrong_eku_intermediate.pem" >"$out/roots_wrong_eku.pem"
leaf wrong_eku_path wrong_eku_intermediate "alice!$DOMAIN" "$ISSUER" codeSigning

intermediate expired_intermediate "/O=sigillr test/CN=sigstore fixture expired intermediate" root \
  20250101000000Z 20260101000000Z true codeSigning
cat "$out/root.pem" "$out/expired_intermediate.pem" >"$out/roots_expired_intermediate.pem"
leaf expired_intermediate_leaf expired_intermediate "alice!$DOMAIN" "$ISSUER" codeSigning

# The chain must verify where it should, at a time inside the leaves' window.
at="$(date -u -d 2026-06-01T10:05:00Z +%s)"
openssl verify -attime "$at" -purpose any -CAfile "$out/root.pem" -untrusted "$out/intermediate.pem" \
  "$out/alice.pem" >/dev/null
echo "gen-sigstore-fixture: wrote $(ls "$out" | grep -c '\.pem$') certificates to crates/sigillr/tests/all/fixtures/sigstore/"
