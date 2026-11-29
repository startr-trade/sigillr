# syntax=docker/dockerfile:1
# sigillr container image (FEAT-023). Build: docker build -t sigillr:dev .
# Both bases are pinned by digest (B-039); the weekly image scan (image-scan.yml) catches a stale one.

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
    && cp /src/target/release/sigillr /out/sigillr

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS runtime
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
COPY --from=builder /out/sigillr /sigillr
COPY crates/sigillr-pki/public-roots/SOURCE crates/sigillr-pki/public-roots/LICENSE-CDLA-Permissive-2.0 /usr/share/doc/sigillr/public-roots/
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/sigillr"]
CMD ["serve"]
