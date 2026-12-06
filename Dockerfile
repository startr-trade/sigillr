# syntax=docker/dockerfile:1
# sigillr container image (FEAT-023). Build: docker build -t sigillr:dev .
# Both bases are pinned by digest (B-039); the weekly image scan (image-scan.yml) catches a stale one.

# MNT-007: where the runtime stage takes the binary from. `bin-source` (the default) compiles it in the
# builder below; `bin-prebuilt` takes the release's already built, stripped binary from prebuilt/
# (`docker build --build-arg BIN=bin-prebuilt`), so the release compiles it once for the archive and
# the image. FTR-023: `bin-prebuilt` reads prebuilt/<TARGETARCH>/, one folder per platform of a
# multi-platform build. Both put sigillr, libgcc-s1.status and lib/<multiarch triple>/libgcc_s.so.1
# in /out.
ARG BIN=bin-source

FROM rust:1.99.0-bookworm@sha256:114c7a4425406451c2866b6aafe69fe29b1b298832db1277d411ac73c82d04d6 AS chef
ENV CARGO_INCREMENTAL=0 \
    CARGO_PROFILE_RELEASE_DEBUG=0
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    cargo install cargo-chef --locked --version 0.1.78
WORKDIR /src

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /src/recipe.json recipe.json
# The dependency layer.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    cargo chef cook --release --locked -p sigillr --recipe-path recipe.json
COPY . .
# A cache mount is not in the layer, so the binary is copied out of target/ in the same RUN.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    cargo build --release --locked -p sigillr \
    && strip /src/target/release/sigillr \
    && mkdir -p /out \
    && cp /src/target/release/sigillr /out/sigillr \
    && triple="$(gcc -print-multiarch)" && mkdir -p "/out/lib/$triple" && cp "/lib/$triple/libgcc_s.so.1" "/out/lib/$triple/" \
    && dpkg-query -s libgcc-s1 > /out/libgcc-s1.status

FROM builder AS bin-source

FROM scratch AS bin-prebuilt
ARG TARGETARCH
COPY prebuilt/${TARGETARCH}/ /out/

# `COPY --from` takes no variable, so the chosen stage gets one fixed name.
FROM ${BIN} AS bin

# DEF-019: the base without OpenSSL, which sigillr never loads. The binary needs the C library (in
# the base) and libgcc_s.so.1, copied below from the builder (the same Debian release) together with
# its package record, so the image scan and the SBOM list and check it. Each platform's builder
# supplies its own library, at its own multiarch path under /lib, and its own record (FTR-023).
FROM gcr.io/distroless/base-nossl-debian12:nonroot@sha256:be40c00dfabd86576d92666e87e406714d5618342de1a0c213ad232de255172e AS runtime
ARG VERSION=0.0.0-dev
ARG REVISION=unknown
ARG CREATED=unknown
LABEL org.opencontainers.image.title="sigillr" \
      org.opencontainers.image.description="A public identity registry: register your certificate's key under a pseudonym, and let anyone check it" \
      org.opencontainers.image.source="https://github.com/startr-trade/sigillr" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.created="${CREATED}"
COPY --chmod=0755 --from=bin /out/sigillr /sigillr
COPY --from=bin /out/lib/ /lib/
COPY --from=bin /out/libgcc-s1.status /var/lib/dpkg/status.d/libgcc-s1
COPY crates/sigillr-pki/public-roots/SOURCE crates/sigillr-pki/public-roots/LICENSE-CDLA-Permissive-2.0 /usr/share/doc/sigillr/public-roots/
COPY crates/sigillr-account/data/PLACES-NOTICE.txt /usr/share/doc/sigillr/places/
# DEF-044 T9, glibc's heap: two malloc arenas, not one for each thread that allocates, and a fixed
# mmap threshold of 128 KiB, so a large block freed goes back to the system instead of raising the
# threshold and leaving the next ones in the heap. On the cluster's nodes, with glibc's defaults,
# a registry sync's heap stood about 100 MiB higher and a packing pass left about 120 MiB behind.
ENV MALLOC_ARENA_MAX=2 \
    MALLOC_MMAP_THRESHOLD_=131072
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/sigillr"]
CMD ["serve"]
