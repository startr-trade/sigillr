#!/usr/bin/env bash
# A linux/arm64 test image on an x86_64 machine (FTR-023 R-10), tagged sigillr:dev-arm64: the
# binary is cross-compiled in the pinned bookworm builder image (the Dockerfile's `chef` stage),
# which runs on this machine's own processor, and the image build only copies (BIN=bin-prebuilt).
# No arm64 instruction is run, so no emulator is needed. This is a test image, not the release's
# build: the release compiles each platform natively. It links bookworm's glibc, which the image
# has; the script stops if the binary needs a newer one. It pushes nothing.
#
# Usage: scripts/image-arm64.sh   (from the repository root; `make image-arm64`)
set -euo pipefail

cd "$(dirname "$0")/.."
BUILDER="$(sed -n 's/^FROM \([^ ]*\) AS chef$/\1/p' Dockerfile)"
if [ -z "$BUILDER" ]; then
  echo "the Dockerfile has no \`FROM <image> AS chef\` line" >&2
  exit 1
fi
TAG=sigillr:dev-arm64

# 1. The binary, its library and the library's package record, in the builder, as root (apt), on
# this machine's processor; the files are handed back to the caller's user. The folders are made
# here first, so the ones the builder adds below them are the only ones it owns.
mkdir -p prebuilt target
docker run --rm -v "$PWD":/src -w /src \
  -v sigillr-arm64-cargo:/usr/local/cargo/registry \
  -e RUSTUP_TOOLCHAIN=1.99.0 -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
  "$BUILDER" sh -c '
    set -eu
    dpkg --add-architecture arm64
    apt-get update
    apt-get install -y --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross libgcc-s1:arm64
    rustup target add aarch64-unknown-linux-gnu
    CARGO_TARGET_DIR=target/arm64-cross \
      CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
      cargo build --release --locked -p sigillr --target aarch64-unknown-linux-gnu
    rm -rf prebuilt/arm64
    mkdir -p prebuilt/arm64/lib/aarch64-linux-gnu
    aarch64-linux-gnu-strip -o prebuilt/arm64/sigillr target/arm64-cross/aarch64-unknown-linux-gnu/release/sigillr
    cp /lib/aarch64-linux-gnu/libgcc_s.so.1 prebuilt/arm64/lib/aarch64-linux-gnu/
    dpkg-query -s libgcc-s1:arm64 > prebuilt/arm64/libgcc-s1.status
    chown -R "$HOST_UID:$HOST_GID" prebuilt/arm64 target/arm64-cross
    # The image is bookworm: glibc 2.36. A binary that needs a newer symbol version cannot start there.
    newest="$(aarch64-linux-gnu-readelf -V prebuilt/arm64/sigillr | grep -o "GLIBC_2\.[0-9]*" | sed "s/GLIBC_2\.//" | sort -n | tail -n 1)"
    if [ -z "$newest" ] || [ "$newest" -gt 36 ]; then
      echo "the arm64 binary needs GLIBC_2.${newest:-?}; the image has 2.36" >&2
      exit 1
    fi
    echo "the arm64 binary needs GLIBC_2.${newest} at most"
  '

# 2. The image: copies only.
docker buildx build --platform linux/arm64 --build-arg BIN=bin-prebuilt --load -t "$TAG" .

# 3. It is an arm64 image.
test "$(docker image inspect "$TAG" --format '{{.Architecture}}')" = arm64
echo "built $TAG (linux/arm64)"
echo "to try it on an ARM cluster: docker tag $TAG <registry>/sigillr:<tag> && docker push <registry>/sigillr:<tag>"
