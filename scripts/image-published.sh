#!/usr/bin/env bash
# Is the image <image>:<tag> published? Usage: scripts/image-published.sh <image> <tag>
# Exit 0: published. Exit 3: the registry has no such manifest. Exit 1: any other answer, so the
# caller cannot tell. Reads GITHUB_TOKEN (required) and CURL (default curl). For the Linux runner
# (GNU base64).
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <image> <tag>" >&2
  exit 2
fi
image="$1"
tag="$2"
: "${GITHUB_TOKEN:?GITHUB_TOKEN is required}"
CURL="${CURL:-curl}"
retry_seconds="${RETRY_SECONDS:-10}"

host="${image%%/*}"
path="${image#*/}"
url="https://${host}/v2/${path}/manifests/${tag}"
auth="$(printf %s "$GITHUB_TOKEN" | base64 -w0)"
accept='application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json'

tries=0
while :; do
  tries=$((tries + 1))
  status=""
  rc=0
  status="$("$CURL" -sS --head -o /dev/null -w '%{http_code}' --max-time 30 \
    -H "Authorization: Bearer ${auth}" -H "Accept: ${accept}" "$url")" || rc=$?
  if [ "$rc" -eq 0 ]; then
    case "$status" in
      200)
        echo "${image}:${tag}: published"
        exit 0
        ;;
      404)
        echo "${image}:${tag}: no such manifest"
        exit 3
        ;;
    esac
  else
    status="curl failed ($rc)"
  fi
  case "$status" in
    5* | curl*)
      if [ "$tries" -lt 3 ]; then
        sleep "$retry_seconds"
        continue
      fi
      ;;
  esac
  echo "${image}:${tag}: registry answered ${status}; cannot tell whether it is published"
  exit 1
done
