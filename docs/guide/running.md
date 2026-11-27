# Running an instance

Sigillr is written in Rust. This page covers what works today and what later releases add.

## Install

Build from source with a recent stable Rust toolchain. Clone
`https://github.com/startr-trade/sigillr`, then from the checkout:

```sh
cargo build --release --locked
./target/release/sigillr --help
```

## Preparing the index

The relational index is disposable and is rebuilt from the registry. A migration job runs
`sigillr index prepare` before a rollout. It verifies the registry, builds the next index schema
from its head and exits 0 printing `prepared at <commit>: <n> identities, <k> keys in <s> s`. It
never swaps, so a running service is not disturbed; the new version swaps the schema in when it
starts. Running it twice is safe.

```sh
SIGILLR_INDEX_DATABASE_URL=postgres://… sigillr index prepare --from /var/lib/sigillr/registry
sigillr index status    # live and next schema hashes, the commit, the lag behind the head
```

Both commands read `SIGILLR_INDEX_DATABASE_URL` and take the registry from `--from` or
`SIGILLR_REGISTRY_PATH`.

## What later releases add

The current build is the workspace skeleton: it has the command-line entry point and nothing that
serves requests yet. Later releases add, in order, the registry repository and index, mutual-TLS
login and key registration, public verification, revocation checks (CRL and OCSP), and the OpenID
Connect provider. Each release's notes are under [Release notes](releases/README.md).

The settings an instance will take are listed in [Configuration](configuration.md).

## Publishing this guide

The guide is built with [mdBook](https://rust-lang.github.io/mdBook/) (`make docs`, or
`mdbook build docs/guide`) and published to GitHub Pages by `.github/workflows/docs.yml`. GitHub
Pages must be enabled once for the repository: Settings, Pages, Source "GitHub Actions". That
switch belongs to the repository owner.
