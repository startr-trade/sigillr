#!/usr/bin/env bash
# Generate the Go, TypeScript and Python transport clients (FTR-017) from the verifier contract,
# crates/sigillr-api/openapi-verifier.json (as rewritten to 3.0.3 by spec30.sh), with the OpenAPI Generator image pinned in
# clients/generator.lock. Each tree is labelled transport only.
#
# Usage: scripts/clients/generate.sh <outdir>     (writes <outdir>/go, typescript, python)
#
# Needs Docker; run it under the machine's lock (`heavy docker`). It is not part of `make ci`:
# `make clients` and the release's clients job run it. The output is never committed.
set -euo pipefail

out=${1:?usage: scripts/clients/generate.sh <outdir>}
root=$(cd "$(dirname "$0")/../.." && pwd)
lock() { sed -n "s/^$1=//p" "$root/clients/generator.lock"; }
image=$(lock image)
[ -n "$image" ] || { echo "clients/generator.lock names no image" >&2; exit 1; }
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml")
[ -n "$version" ] || { echo "no workspace version in Cargo.toml" >&2; exit 1; }
line="Transport only: this client makes the two lookups and fetches the instance document, and decodes the answers. It does not implement the rules a verifier needs (cache lifetime, stale answers, CA status, pinning); see the guide page 'Write a verifier in any language' and the conformance vectors."

mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# OpenAPI Generator mis-handles the 3.1 file (typescript-fetch), so every generator reads the
# 3.0.3 rewrite of scripts/clients/spec30.sh.
"$root/scripts/clients/spec30.sh" "$root/crates/sigillr-api/openapi-verifier.json" > "$work/openapi.json"

for lang in go typescript python; do
  case $lang in
    go) generator=go ;;
    typescript) generator=typescript-fetch ;;
    python) generator=python ;;
  esac
  sed "s/@VERSION@/$version/g" "$root/clients/$lang.yaml" > "$work/$lang.yaml"
  rm -rf "${out:?}/$lang"
  mkdir -p "$out/$lang"
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$work:/spec:ro" -v "$out/$lang:/out" \
    "$image" generate -i /spec/openapi.json -g "$generator" \
    -c "/spec/$lang.yaml" -o /out > "$work/$lang.log" 2>&1 \
    || { cat "$work/$lang.log" >&2; echo "generating the $lang client failed" >&2; exit 1; }
  cp "$root/clients/TRANSPORT-ONLY.md" "$out/$lang/README-TRANSPORT-ONLY.md"
  { printf '%s\n\n' "$line"; cat "$out/$lang/README.md" 2>/dev/null || true; } > "$work/README.md"
  mv "$work/README.md" "$out/$lang/README.md"
  echo "generated $out/$lang"
done
