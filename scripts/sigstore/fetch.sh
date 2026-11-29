#!/usr/bin/env bash
# The one place the local Sigstore test downloads (FEAT-025): kind, cosign and the eight manifests,
# each checked at once against its sha256 in versions.env; a mismatch deletes the file and fails.
# A file already present is checked again, not refetched. Needs curl and sha256sum.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
# shellcheck source=versions.env
. "$here/versions.env"
bin="$root/.sigstore/bin"
dl="$root/.sigstore/dl"
mkdir -p "$bin" "$dl"

# get <url> <file> <name of the versions.env key holding its sha256>
get() {
  local url="$1" out="$2" want_SHA256="${!3}"
  if [ -f "$out" ] && echo "$want_SHA256  $out" | sha256sum -c --status - 2>/dev/null; then
    return 0
  fi
  rm -f "$out"
  curl -fsSL --retry 3 -o "$out.part" "$url"
  if ! echo "$want_SHA256  $out.part" | sha256sum -c --status -; then
    rm -f "$out.part"
    echo "FAIL: $(basename "$out"): sha256 does not match versions.env $3 ($url)"
    exit 1
  fi
  mv "$out.part" "$out"
}

gh=https://github.com
get "$gh/kubernetes-sigs/kind/releases/download/$KIND_VERSION/kind-linux-amd64" "$bin/kind" KIND_SHA256
get "$gh/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-amd64" "$bin/cosign" COSIGN_SHA256
chmod 0755 "$bin/kind" "$bin/cosign"

kn="$gh/knative/serving/releases/download/knative-v$KNATIVE_VERSION"
get "$kn/serving-crds.yaml" "$dl/serving-crds.yaml" KNATIVE_SERVING_CRDS_SHA256
get "$kn/serving-core.yaml" "$dl/serving-core.yaml" KNATIVE_SERVING_CORE_SHA256
get "$gh/knative-extensions/net-kourier/releases/download/knative-v$KNATIVE_VERSION/kourier.yaml" \
  "$dl/kourier.yaml" KOURIER_SHA256

sc="$gh/sigstore/scaffolding/releases/download/$SCAFFOLDING_VERSION"
get "$sc/release-fulcio.yaml" "$dl/release-fulcio.yaml" SCAFFOLDING_FULCIO_SHA256
get "$sc/release-ctlog.yaml" "$dl/release-ctlog.yaml" SCAFFOLDING_CTLOG_SHA256
get "$sc/release-rekor-tiles.yaml" "$dl/release-rekor-tiles.yaml" SCAFFOLDING_REKOR_TILES_SHA256
get "$sc/release-tsa.yaml" "$dl/release-tsa.yaml" SCAFFOLDING_TSA_SHA256
get "$sc/release-tuf.yaml" "$dl/release-tuf.yaml" SCAFFOLDING_TUF_SHA256

echo "OK: fetched and checked kind $KIND_VERSION, cosign $COSIGN_VERSION, Knative $KNATIVE_VERSION, scaffolding $SCAFFOLDING_VERSION"
