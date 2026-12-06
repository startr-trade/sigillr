#!/usr/bin/env bash
# cosign's own home for the local Sigstore test (FEAT-025): the pinned cosign (fetch.sh) trusts the
# local TUF root, and a signing config names the port-forwarded Fulcio, Rekor v2 and TSA, and
# Sigillr as the OIDC provider (DEF-046: cosign 3 refuses --oidc-issuer beside a signing config). cosign
# runs with HOME=.sigstore/home and nothing else from the caller's environment but PATH, so the
# developer's real Sigstore cache is untouched. Run by up.sh after the port-forwards.
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

home="$state/home"
mkdir -p "$home"
cosign() { env -i PATH="$PATH" HOME="$home" "$COSIGN_BIN" "$@"; }

rm -rf "$home/.sigstore"
run cosign cosign initialize --mirror "http://$host_ip:8081" --root "$state/root.json"
t="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
run cosign cosign signing-config create \
  --oidc-provider="url=https://sigillr.localhost:8443,api-version=1,start-time=$t,operator=local" \
  --fulcio="url=http://$host_ip:5555,api-version=1,start-time=$t,operator=local" \
  --rekor="url=http://$host_ip:3000,api-version=2,start-time=$t,operator=local" \
  --rekor-config=ANY \
  --tsa="url=http://$host_ip:3001/api/v1/timestamp,api-version=1,start-time=$t,operator=local" \
  --tsa-config=ANY \
  --out "$state/signing_config.json"
ok "cosign $COSIGN_VERSION: TUF root from the local mirror, signing config in .sigstore/signing_config.json"
