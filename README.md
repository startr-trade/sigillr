<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/startr-trade/sigillr/main/assets/brand/sigillr-lockup-dark.svg">
    <img src="https://raw.githubusercontent.com/startr-trade/sigillr/main/assets/brand/sigillr-lockup-light.svg" alt="Sigillr" width="360">
  </picture>
</p>

<p align="center">
  <b>A seal you can check, with nothing personal behind it.</b>
</p>

Sigillr is a public identity registry. People and organisations register the public keys of their certificates under a pseudonymous user_id, log in with the certificate they belong to, and let anyone verify which identity a key or certificate is bound to. It is also an OpenID Connect provider whose ID tokens carry only its issuer and the user_id. It holds no personally identifiable data.

![The account page of a registered identity](docs/guide/images/screens/account-1280.png)

Documentation: <https://sigillr.startr.trade> (the user guide sources are in [docs/guide/](docs/guide/)). To contribute, see [CONTRIBUTING](CONTRIBUTING.md); to report a vulnerability, see [SECURITY](SECURITY.md).

## Status

Released version: 0.2.0

For a person:

- Register the public key of a certificate under a pseudonymous user_id, and log in with that certificate (mutual TLS).
- Bind an SSH signing key by signing a single-use challenge, and see your identity on a public page in the browser (FEAT-041, FTR-019).
- See the services you authorised and revoke any of them; report an impersonation or appeal a refused name without an account (FEAT-027, FEAT-048).
- Recover an identity with a second factor (an authenticator code, recovery codes or a passkey).

For a maintainer:

- Look up a key, a certificate or a user_id and get the bound identity and its status, in a browser or as JSON.
- Write a verifier in any language from a guide page, 33 conformance vectors and generated Go, TypeScript and Python clients (FTR-017).
- Verify the registry's git history, and check an instance against the document it publishes about itself (FTR-006).
- Use Sigillr as an OpenID Connect provider whose ID tokens carry only its issuer and the user_id; clients can revoke and introspect tokens (FEAT-029).

For an operator:

- Run it from the container image for linux/amd64 and linux/arm64, or with the quickstart on Linux, macOS and Windows (FTR-014, FTR-023).
- Run it on Kubernetes with the OpenTofu module: OpenBao in the cluster, an optional S3 audit store, a packed registry, capacity alerts and a sizing page (DEF-026, DEF-027, FTR-026, MNT-008).
- Install the `sigillr` command with `cargo install sigillr`, a binary from GitHub Releases, or `install.sh` / `install.ps1`.
- Each release carries checksums, an SBOM and a build-provenance attestation.

Read the [user guide](docs/guide/).

The public instance, sigillr.provr.dev, is run by provr and is being deployed; the addresses in this guide's examples answer once it runs.

Everything else is planned: see [the roadmap](docs/guide/roadmap.md).

## Install

```sh
cargo install sigillr
```

Or one of the prebuilt binaries for Linux (x86_64 and arm64), macOS and Windows from [GitHub Releases](https://github.com/startr-trade/sigillr/releases/latest).

Build from source, then ask the command what it does:

```sh
cargo build --release --locked
./target/release/sigillr --help
```

See [Running an instance](docs/guide/running.md) for how to run it.

## Quick start

Start a local Sigillr and register an identity you can look up, with one command (needs Docker, `openssl`, `ssh-keygen` and `curl`):

```sh
git clone https://github.com/startr-trade/sigillr && cd sigillr && scripts/quickstart.sh
```

On Windows, run `scripts\quickstart.ps1` in PowerShell (see [the guide](docs/guide/quickstart.md#on-windows)), or the bash script in WSL 2.

It makes a self-signed certificate, signs up with it over mutual TLS and prints the lookup answer for its key; everything stays on your machine. See [the quickstart guide](docs/guide/quickstart.md).

## What Sigillr gives a project and what it costs

A project that accepts keys or signatures can ask one question, whose key is this, and get the bound pseudonym and the key's status, revocations and expiry included. It no longer has to collect email addresses or keep its own list of keys. The cost is on the person: what they publish stays in a public git history for good, and an answer says a key is bound to a pseudonym, never who the person is. An operator pays with PostgreSQL, a Transit engine and an audit bucket.

## How Sigillr differs

- You log in with the certificate whose key you register.
- Every binding is in a public git history that anyone can read and copy.
- It holds no personal data.

See [how Sigillr compares](docs/guide/comparison.md).

## What an answer proves

An answer says a key is bound to a pseudonymous `user_id`, and in what state. It does not say who the person is. See [the threat model](docs/guide/threat-model.md).

## Taking part

Read [Taking part](docs/guide/contributing.md) and [CONTRIBUTING](CONTRIBUTING.md). Planned work is on the [public board](https://github.com/startr-trade/sigillr-board). Report a vulnerability privately: see [SECURITY](SECURITY.md).

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

The public root bundle in `crates/sigillr-pki/public-roots/` is CCADB data under CDLA-Permissive-2.0; its licence text ships beside it. No crate carries that licence.
