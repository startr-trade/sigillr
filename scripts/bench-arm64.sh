#!/usr/bin/env bash
# MNT-008: the benches as a linux/arm64 test image, sigillr-bench:dev-arm64, for the bench Job of
# deploy/measure (scripts/measure-cluster.sh benches). As scripts/image-arm64.sh does for the
# service: the bench executables are cross-compiled in the pinned bookworm builder image (the
# Dockerfile's `chef` stage), which runs on this machine's own processor, and the image build only
# copies them onto the service image's distroless base with the same libgcc_s.so.1. No arm64
# instruction is run, so no emulator is needed. It pushes nothing.
#
# MNT-012: the crates built are the ones deploy/measure/bench-set.txt names (every bench of the
# workspace), not a fixed five; `--packages` prints that list and builds nothing.
#
# Usage: scripts/bench-arm64.sh   (from the repository root; `make bench-arm64`)
set -euo pipefail

cd "$(dirname "$0")/.."
# The `-p` list: one per crate that has a row in the set file.
packages() {
	grep -v '^#' deploy/measure/bench-set.txt | tail -n +2 | cut -f1 | sort -u | sed 's/^/-p /' | tr '\n' ' '
}
if [ "${1:-}" = --packages ]; then
	packages
	echo
	exit 0
fi
BENCH_PKGS="$(packages)"
BUILDER="$(sed -n 's/^FROM \([^ ]*\) AS chef$/\1/p' Dockerfile)"
if [ -z "$BUILDER" ]; then
	echo "the Dockerfile has no \`FROM <image> AS chef\` line" >&2
	exit 1
fi
BASE="$(sed -n 's/^FROM \([^ ]*\) AS runtime$/\1/p' Dockerfile)"
if [ -z "$BASE" ]; then
	echo "the Dockerfile has no \`FROM <image> AS runtime\` line" >&2
	exit 1
fi
command -v jq >/dev/null || {
	echo "jq is needed to read cargo's JSON messages" >&2
	exit 1
}
TAG=sigillr-bench:dev-arm64
OUT=prebuilt/bench

# 1. The bench executables, in the builder, as root (apt), on this machine's processor. cargo's
# JSON messages name each executable; the files are handed back to the caller's user.
mkdir -p prebuilt target/arm64-bench
docker run --rm -v "$PWD":/src -w /src \
	-v sigillr-arm64-cargo:/usr/local/cargo/registry \
	-e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" -e BENCH_PKGS="$BENCH_PKGS" \
	"$BUILDER" sh -c '
    set -eu
    dpkg --add-architecture arm64
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross libgcc-s1:arm64 >/dev/null
    rustup target add aarch64-unknown-linux-gnu
    CARGO_TARGET_DIR=target/arm64-bench \
      CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
      cargo bench --no-run --locked --message-format=json --target aarch64-unknown-linux-gnu \
        $BENCH_PKGS \
        > target/arm64-bench/messages.json
    mkdir -p prebuilt/bench-lib
    cp /lib/aarch64-linux-gnu/libgcc_s.so.1 prebuilt/bench-lib/
    dpkg-query -s libgcc-s1:arm64 > prebuilt/bench-lib/libgcc-s1.status
    chown -R "$HOST_UID:$HOST_GID" prebuilt/bench-lib target/arm64-bench
  '

# 2. Each bench executable as prebuilt/bench/<bench name> (cargo's hash suffix dropped).
rm -rf "$OUT"
mkdir -p "$OUT"
jq -r 'select(.reason == "compiler-artifact" and (.target.kind | index("bench")) and .executable != null)
  | "\(.target.name)\t\(.executable)"' target/arm64-bench/messages.json |
	while IFS=$'\t' read -r name exe; do
		cp "${exe#/src/}" "$OUT/$name"
		echo "bench $name"
	done
[ -n "$(ls -A "$OUT")" ] || {
	echo "cargo built no bench executable" >&2
	exit 1
}
cp prebuilt/bench-lib/libgcc_s.so.1 prebuilt/bench-lib/libgcc-s1.status "$OUT/"

# DEF-044: the fixture files the login, sigstore and revocation benches read. They name them by
# `env!("CARGO_MANIFEST_DIR")`, which step 1 compiled as /src/crates/<crate>, so the image holds
# them at that very path: each bench crate's directory (the `..` of the path resolves through it)
# and the fixture folders under /src/crates/sigillr/tests/all/fixtures.
FIXTURES=prebuilt/bench-src
rm -rf "$FIXTURES"
mkdir -p "$FIXTURES/crates/sigillr/tests/all/fixtures"
for crate in $(packages | sed 's/-p //g'); do
	mkdir -p "$FIXTURES/crates/$crate"
	touch "$FIXTURES/crates/$crate/.bench"
done
for dir in pki sigstore; do
	cp -r "crates/sigillr/tests/all/fixtures/$dir" "$FIXTURES/crates/sigillr/tests/all/fixtures/"
done

# 3. The image: copies only, onto the service image's base, with the service image's environment
# (its `ENV` lines, such as the malloc arenas of DEF-044 T9), so the benches run as the service does.
RUNTIME_ENV="$(sed -n '/ AS runtime$/,$ { /^ENV /{ :a; /\\$/{ N; ba }; p } }' Dockerfile)"
docker buildx build --platform linux/arm64 --load -t "$TAG" --build-context fixtures="$FIXTURES" -f - "$OUT" <<EOF
FROM $BASE
$RUNTIME_ENV
COPY --chmod=0755 . /bench/
COPY libgcc_s.so.1 /lib/aarch64-linux-gnu/libgcc_s.so.1
COPY libgcc-s1.status /var/lib/dpkg/status.d/libgcc-s1
COPY --from=fixtures . /src/
WORKDIR /bench
EOF

test "$(docker image inspect "$TAG" --format '{{.Architecture}}')" = arm64
echo "built $TAG (linux/arm64)"
echo "to run it on the cluster, push it and give the bench Job its digest:"
echo "  docker tag $TAG <registry>/sigillr-bench:<tag> && docker push <registry>/sigillr-bench:<tag>"
echo "  SIGILLR_MEASURE_BENCH_IMAGE=<registry>/sigillr-bench SIGILLR_MEASURE_BENCH_DIGEST=<sha256 hex> scripts/measure-cluster.sh benches"
