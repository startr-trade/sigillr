#!/usr/bin/env bash
# Signs a file with your own certificate against the local Sigstore stack (DEF-048), then verifies
# the signature and resolves the signing certificate. cosign runs as cosign.sh sets it up (its own
# HOME, the stack's CA, nothing else from the environment) plus the desktop's variables, and opens
# the sign-in through an xdg-open placed first on PATH that starts the chosen browser with your
# real HOME, so the browser holding your certificate opens. Linux; the stack must be up.
#
#   make sigstore-sign FILE=<file> [SIGSTORE_BROWSER=chromium] [SIGSTORE_CALLBACK_PORT=18999]
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

file="${1:-}"
if [ -z "$file" ] || [ ! -f "$file" ]; then
  fail "usage: make sigstore-sign FILE=<file>"
fi
if [ ! -f "$state/env" ] || [ ! -x "$COSIGN_BIN" ] || [ ! -f "$state/signing_config.json" ]; then
  fail "the local Sigstore stack is not up: run make sigstore-up"
fi
answers 5555 /api/v2/configuration || fail "Fulcio does not answer on $host_ip:5555: run make sigstore-up"

# The browser: SIGSTORE_BROWSER, or the first one found that keeps certificates.
browser="${SIGSTORE_BROWSER:-}"
if [ -z "$browser" ]; then
  for b in chromium google-chrome microsoft-edge firefox; do
    if command -v "$b" >/dev/null; then
      browser="$b"
      break
    fi
  done
fi
if [ -z "$browser" ] || ! command -v "$browser" >/dev/null; then
  fail "no browser found: set SIGSTORE_BROWSER to the browser holding your certificate"
fi
browser="$(command -v "$browser")"

shim="$state/shim"
mkdir -p "$shim"
# shellcheck disable=SC2016 # "$@" is for the written script
printf '#!/bin/sh\n# Written by scripts/sigstore/sign.sh: opens the sign-in in your browser.\nHOME=%q exec %q "$@"\n' \
  "$HOME" "$browser" >"$shim/xdg-open"
chmod +x "$shim/xdg-open"

cosign() {
  env -i PATH="$shim:$PATH" HOME="$state/home" SSL_CERT_FILE="$state/ca.pem" \
    DISPLAY="${DISPLAY:-}" WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-}" \
    XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-}" DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-}" \
    "$COSIGN_BIN" "$@"
}

issuer=https://sigillr.localhost:8443
port="${SIGSTORE_CALLBACK_PORT:-18999}"
bundle="$file.sigstore.json"
echo "Sign in with your certificate in $browser. It must be registered on https://login.sigillr.localhost:8443,"
echo "a registry of its own: sign in there once first if it is not."
cosign sign-blob --yes --fulcio-auth-flow normal --signing-config "$state/signing_config.json" \
  --oidc-client-id sigstore --oidc-redirect-url "http://127.0.0.1:$port/auth/callback" \
  --bundle "$bundle" "$file" || fail "cosign could not sign $file"
ok "signed: $bundle"

cert="$state/signing-cert.pem"
jq -r '.verificationMaterial.certificate.rawBytes' "$bundle" | base64 -d |
  openssl x509 -inform DER -out "$cert" || fail "no signing certificate in $bundle"
identity="$(openssl x509 -in "$cert" -noout -ext subjectAltName |
  sed -n 's/.*1\.3\.6\.1\.4\.1\.57264\.1\.7:*\([^,]*\).*/\1/p' | head -n 1)"
[ -n "$identity" ] || fail "the signing certificate names no identity"

cosign verify-blob --bundle "$bundle" --use-signed-timestamps \
  --certificate-oidc-issuer "$issuer" --certificate-identity "$identity" "$file" ||
  fail "the signature does not verify for $identity"
ok "verified for $identity"

answer="$(curl -sS --cacert "$state/ca.pem" --resolve "sigillr.localhost:8443:$host_ip" \
  "$issuer/v1/sigstore/resolve" -H 'Content-Type: application/json' \
  -d "{\"certificate\": $(jq -Rs . <"$cert")}")" || fail "Sigillr does not answer the resolve"
echo "$answer" | jq .
[ "$(echo "$answer" | jq -r '.user_id // empty')" = "${identity%%!*}" ] ||
  fail "the resolve does not name ${identity%%!*}"
ok "resolved to ${identity%%!*}"
