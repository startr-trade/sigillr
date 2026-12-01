#!/usr/bin/env bash
# Check that the generated transport clients build (FTR-017): `go build ./...`,
# `tsc --noEmit` and `python -m compileall -q`, each in the toolchain image pinned in
# clients/generator.lock. Each tree is built in a scratch copy, so <outdir> is left as generated.
#
# Usage: scripts/clients/check-build.sh <outdir>     (the folder generate.sh wrote)
#
# Needs Docker and the network (Go modules, the TypeScript compiler); run it under the machine's
# lock (`heavy docker`). It is not part of `make ci`.
set -euo pipefail

out=${1:?usage: scripts/clients/check-build.sh <outdir>}
root=$(cd "$(dirname "$0")/../.." && pwd)
lock() { sed -n "s/^$1=//p" "$root/clients/generator.lock"; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
run() { docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp "$@"; }

for lang in go typescript python; do
  [ -d "$out/$lang" ] || { echo "$out/$lang is missing: run generate.sh first" >&2; exit 1; }
  cp -R "$out/$lang" "$work/$lang"
done

run -e GOCACHE=/tmp/gocache -e GOPATH=/tmp/gopath -e GOFLAGS=-mod=mod -e GOTOOLCHAIN=local \
  -v "$work/go:/src" -w /src "$(lock go)" sh -c 'go mod tidy && go build ./...'
echo "go: builds"

run -v "$work/typescript:/src" -w /src "$(lock node)" sh -c \
  "npm install --no-save --no-audit --no-fund --ignore-scripts typescript@$(lock typescript) >/dev/null && npx --no-install tsc --noEmit -p ."
echo "typescript: builds"

run -v "$work/python:/src" -w /src "$(lock python)" python -m compileall -q .
echo "python: builds"
