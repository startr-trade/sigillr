# sigillr-pki

Certificates as the server sees them (parse, classify, fingerprint, trust anchors, the crypto facade).

This crate is an internal part of the [Sigillr](https://github.com/startr-trade/sigillr) server. It is
published on crates.io only so that `cargo install sigillr` can build the server. Its API can change
in any release, with no stability promise and no deprecation period.

Programs that look up keys or identities should use the
[`sigillr-client`](https://crates.io/crates/sigillr-client) crate or Sigillr's lookup API, not this crate.

Licensed under MIT OR Apache-2.0, at your option.
