<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/startr-trade/sigillr/main/assets/brand/sigillr-lockup-dark.svg">
    <img src="https://raw.githubusercontent.com/startr-trade/sigillr/main/assets/brand/sigillr-lockup-light.svg" alt="Sigillr" width="360">
  </picture>
</p>

<p align="center">
  <b>A seal you can check, with nothing personal behind it.</b>
</p>

Sigillr is a public identity registry. People register the public keys of their certificates under a pseudonymous user_id, log in with the certificate, and let anyone verify which identity a key or certificate is bound to. It is also an OpenID Connect provider whose ID tokens carry only its issuer and the user_id. It holds no personally identifiable data.

![The account page of a registered identity](docs/guide/images/screens/account-1280.png)

Documentation: <https://sigillr.startr.trade> (the user guide sources are in [docs/guide/](docs/guide/)). To contribute, see [CONTRIBUTING](CONTRIBUTING.md); to report a vulnerability, see [SECURITY](SECURITY.md).

## Status

Released version: 0.2.3

For a person:

- Register the public key of a certificate under a pseudonymous user_id, and log in with that certificate (mutual TLS). A new sign-up is provisional until a second login or key (FTR-022).
- Edit your pseudonym and tags, revoke a key, retire or disable the identity (FEAT-039, FEAT-030, FEAT-036).
- Bind an SSH signing key, join an organisation, appear in the directory, and use a NIP-05 name (FEAT-041, FTR-019, FEAT-046, FEAT-047, FEAT-044).
- Manage it all from an account dashboard (FTR-027).
- Revoke the services you authorised; report an impersonation or appeal a refused name (FEAT-027, FEAT-048).
- Recover an identity with a second factor.

For a maintainer:

- Look up a key, certificate or user_id and get the bound identity and its status.
- Write a verifier in any language from a guide page, conformance vectors and generated clients (FTR-017).
- Check signed git commits against the registry with plain git (FTR-005).
- Resolve a Sigstore signature to an identity, and read an identity's did:web document (FEAT-043, FEAT-042).
- Verify the registry's git history, or serve a read-only mirror (FTR-006, FTR-002).
- Use Sigillr as an OpenID Connect provider whose ID tokens carry only its issuer and the user_id (FEAT-029).

For an operator:

- Run the container image (amd64 and arm64) or the quickstart on Linux, macOS and Windows (FTR-014, FTR-023).
- Run it on Kubernetes with the OpenTofu module, with OpenBao in the cluster, an optional S3 audit store, capacity alerts and a sizing page (DEF-026, DEF-027, FTR-026, MNT-008).
- Build the index and pack the registry for a million identities, with the budgets on the sizing page (FTR-024, FTR-025).
- Install the `sigillr` command with `cargo install sigillr`, GitHub Releases, or `install.sh` / `install.ps1`.
- Each release carries checksums, an SBOM and a provenance attestation.

The public instance, sigillr.provr.dev, is run by provr and is being deployed; the addresses in this guide's examples answer once it runs.

Everything else is planned: see [the roadmap](docs/guide/roadmap.md).

## Install

```sh
cargo install sigillr
```

Or one of the prebuilt binaries for Linux (x86_64 and arm64), macOS and Windows from [GitHub Releases](https://github.com/startr-trade/sigillr/releases/latest).

Or build from source:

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

It makes a self-signed certificate, signs up with it and prints the lookup answer for its key; everything stays on your machine. See [the quickstart guide](docs/guide/quickstart.md).

## What Sigillr gives a project and what it costs

A project that accepts keys or signatures asks one question, whose key is this, and gets the bound pseudonym and the key's status. It collects no email addresses and keeps no list of keys. A mirror or plain git answers without a call to the service. The cost: what a person publishes stays in a public git history for good, a disabled identity stays disabled, an answer never says who the person is, and an operator runs PostgreSQL and a Transit engine.

## How Sigillr differs

- You log in with the certificate whose key you register.
- Every binding is in a public git history that anyone can read and copy.
- It holds no personal data.

See [how Sigillr compares](docs/guide/comparison.md).

## What an answer proves

An answer says a key is bound to a pseudonymous `user_id`, and in what state. It does not say who the person is. See [the threat model](docs/guide/threat-model.md).

## Taking part

Read [Taking part](docs/guide/contributing.md) and [CONTRIBUTING](CONTRIBUTING.md). Work is on the [public board](https://github.com/startr-trade/sigillr-board). Report a vulnerability privately: see [SECURITY](SECURITY.md).

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

The public root bundle in `crates/sigillr-pki/public-roots/` is CCADB data under CDLA-Permissive-2.0; its licence text ships beside it. No crate carries that licence.

The place-name list in `crates/sigillr-account/data/` is GeoNames data under CC BY 4.0; its attribution, `PLACES-NOTICE.txt`, ships beside it.
