#!/usr/bin/env bash
# Evidence that the image-scan gate stops (FEAT-023 R-2): build a throwaway image on a base with known
# fixable high and critical findings, scan it with the same Trivy invocation as the release's
# image-scan job and an empty ignore file, and require exit code 1. Fails if the scan passes.
#
#   scripts/image-scan-selftest.sh
#
# Needs docker; uses trivy from PATH, or else the aquasec/trivy image of the version trivy-action
# v0.36.0 installs (0.70.0), pinned by digest.
set -euo pipefail

tmp="$(mktemp -d)"
tag="sigillr-scan-selftest:$$"
# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
  docker image rm -f "$tag" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

# alpine 3.10 is long out of support and carries fixable HIGH and CRITICAL findings.
cat >"$tmp/Dockerfile" <<'DOCKERFILE'
FROM alpine:3.10@sha256:451eee8bedcb2f029756dc3e9d73bab0e7943c1ac55cff3a4861c52a0fdd3e98
DOCKERFILE
docker build -q -t "$tag" "$tmp" >/dev/null
docker save -o "$tmp/image.tar" "$tag"
printf 'vulnerabilities: []\n' >"$tmp/trivyignore.yaml"

chmod -R a+rX "$tmp"
scan() { # <dir holding image.tar and trivyignore.yaml>
  # shellcheck disable=SC2054 # HIGH,CRITICAL is one argument
  local a=(image --input "$1/image.tar" --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1
    --ignorefile "$1/trivyignore.yaml" --quiet)
  printf '%s\n' "${a[@]}"
}
set +e
if command -v trivy >/dev/null 2>&1; then
  mapfile -t args < <(scan "$tmp")
  trivy "${args[@]}"
else
  mapfile -t args < <(scan /work)
  docker run --rm -v "$tmp:/work:ro" \
    aquasec/trivy:0.70.0@sha256:be1190afcb28352bfddc4ddeb71470835d16462af68d310f9f4bca710961a41e "${args[@]}"
fi
code=$?
set -e

if [ "$code" -eq 1 ]; then
  echo "image-scan-selftest: passed (the scan of the vulnerable image exited 1)"
  exit 0
fi
echo "image-scan-selftest: FAIL: the scan of a vulnerable image exited $code, not 1" >&2
exit 1
