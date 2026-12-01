#!/usr/bin/env bash
# The digests of a multi-platform image's OCI archive (FTR-023 R-2): the image index and the
# linux/amd64 and linux/arm64 images it lists, as `index=`, `amd64=` and `arm64=` lines for
# $GITHUB_OUTPUT. It exits 1, naming what it found, unless the archive holds exactly one image
# index whose entries are exactly those two platforms.
#
# Usage: scripts/image-digests.sh <oci-archive>   (needs tar and jq)
set -euo pipefail

archive="${1:?usage: scripts/image-digests.sh <oci-archive>}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
tar -xf "$archive" -C "$work" index.json

count="$(jq '.manifests | length' "$work/index.json")"
if [ "$count" != 1 ]; then
  echo "$archive: index.json lists ${count} entries, not one image index" >&2
  exit 1
fi
media="$(jq -r '.manifests[0].mediaType' "$work/index.json")"
if [ "$media" != application/vnd.oci.image.index.v1+json ]; then
  echo "$archive: index.json's entry is ${media}, not an image index" >&2
  exit 1
fi
index="$(jq -r '.manifests[0].digest' "$work/index.json")"
case "$index" in
  sha256:[0-9a-f]*) ;;
  *) echo "$archive: the index digest ${index} is not sha256" >&2; exit 1 ;;
esac
blob="blobs/sha256/${index#sha256:}"
tar -xf "$archive" -C "$work" "$blob"

platforms="$(jq -r '[.manifests[] | "\(.platform.os // "?")/\(.platform.architecture // "?")"] | join(" ")' "$work/$blob")"
if [ "$platforms" != "linux/amd64 linux/arm64" ] && [ "$platforms" != "linux/arm64 linux/amd64" ]; then
  echo "$archive: the image index lists ${platforms:-no platform}, not exactly linux/amd64 and linux/arm64" >&2
  exit 1
fi
echo "index=${index}"
for arch in amd64 arm64; do
  digest="$(jq -r --arg arch "$arch" '.manifests[] | select(.platform.os == "linux" and .platform.architecture == $arch) | .digest' "$work/$blob")"
  echo "${arch}=${digest}"
done
